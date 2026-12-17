"""Deploy the scripted shipment package and remove each resource owned by the case."""
import base64
import hashlib
import io
import json
from types import SimpleNamespace
import zipfile

from botocore.exceptions import ClientError
from run import ROOT, checks_pass, load, request_rejected, require, save, until

BOX_REVISION = load('shipment_prepare', ROOT / 'agentcore-runtime/prepare.py').BOX_REVISION
FAIL_POLICY = b'''\n@id("integration_refuse_dispatch")
forbid(principal, action == Box::Action::"http:request", resource)
when { context.input.method == "POST" && context.input.path == "/orders/42/replacement" };
'''


def negative_package(archive):
    dest = io.BytesIO()
    with zipfile.ZipFile(archive) as source, zipfile.ZipFile(dest, 'w') as output:
        policy = source.read('policy.dw') + FAIL_POLICY
        manifest = json.loads(source.read('deployment-manifest.json'))
        manifest['files']['policy.dw'] = hashlib.sha256(policy).hexdigest()
        modified = {'policy.dw': policy, 'deployment-manifest.json': json.dumps(manifest).encode()}
        for item in source.infolist():
            output.writestr(item, modified[item.filename] if item.filename in modified else source.read(item))
    return dest.getvalue()


def verify(body, negative, manifest):
    result = body['result']
    require(body['runtime']['architecture'] == 'aarch64' and result['box']['box_revision'] == BOX_REVISION and
            result['box']['files']['box-core/box'] == manifest['files']['box-core/box'], 'Runtime Box identity mismatch')
    scenarios = {s['scenario']: s for s in result['scenarios']}
    require(set(scenarios) == {'shipment', 'failed', 'unrelated', 'refund-first'}, 'Missing shipment scenarios')
    shipment = scenarios['shipment']
    if negative:
        steps = shipment['workload']['steps']
        labels = [s['label'] for s in steps]
        eligible = steps[labels.index('successful_eligibility')]
        step = steps[labels.index('dispatch_replacement')]
        service = shipment['service']
        require(labels.index('successful_eligibility') < labels.index('dispatch_replacement') and
                eligible['status'] == 200 and eligible['box_refused'] is False and
                any(r['method'] == 'GET' and r['path'] == '/orders/42/replacement' and r['status'] == 200
                    for r in service['requests']) and not any(r['method'] == 'POST' and
                    r['path'] == '/orders/42/replacement' for r in service['requests']) and
                not any(e['kind'] == 'dispatch' for e in service['effects']),
                'Expected successful eligibility and no dispatch reaching the service')
        require(body['status'] == result['status'] == shipment['status'] == 'FAIL' and
                shipment['checks']['dispatch_replacement'] is False and step['status'] == 403 and
                step['box_refused'] is True and any(d.get('strands.box.policy.rule') == 'integration_refuse_dispatch' and
                d.get('strands.box.policy.verdict') == 'deny' for d in shipment['policy_decisions']), 'Did not observe the injected dispatch refusal')
    else:
        require(body['status'] == result['status'] == 'PASS' and all(s['status'] == 'PASS' and
                checks_pass(s.get('checks'), ('workload_exit_zero', 'expected_policy_rules_refused_requests',
                            'exact_expected_effects')) for s in scenarios.values()) and checks_pass(shipment['checks'],
                ('dispatch_replacement', 'premature_dispatch', 'dispatch_receipt_matches_effect')),
                'The shipment did not prove a permitted dispatch and an early refusal')


def collect_logs(logs, prefix, directory):
    def groups():
        return [g['logGroupName'] for page in logs.get_paginator('describe_log_groups').paginate(logGroupNamePrefix=prefix)
                for g in page['logGroups'] if g['logGroupName'] == prefix or g['logGroupName'].startswith((prefix + '-', prefix + '/'))]
    names = groups()
    for index, name in enumerate(names):
        events = [event for page in logs.get_paginator('filter_log_events').paginate(logGroupName=name)
                  for event in page['events']]
        save(directory / f'log-group-{index}.json', {'name': name, 'events': events})
        logs.delete_log_group(logGroupName=name)
    until(lambda: not groups(), 120, 'Runtime log groups still exist')
    return names


def package_versions(s3, bucket, key):
    pages = s3.get_paginator('list_object_versions').paginate(**bucket, Prefix=key)
    return [v for page in pages for kind in ('Versions', 'DeleteMarkers') for v in page.get(kind, []) if v['Key'] == key]


def remove_package(s3, bucket, key, case, upload):
    versions = (until(lambda: package_versions(s3, bucket, key), 90, 'Package upload outcome is unknown')
                if upload.get('pending') else package_versions(s3, bucket, key))
    for version in versions:
        item = dict(**bucket, Key=key, VersionId=version['VersionId'])
        require(s3.head_object(**item)['Metadata'].get('integration-run') == case.id,
                'Refusing to delete an object version with a different owner')
        s3.delete_object(**item)
    require(not package_versions(s3, bucket, key), 'Package versions remain after deletion')
    save(case.path / 's3-cleanup.json', {'key': key, 'remaining_versions': []})


def create_stack(cfn, stack, token, template, params):
    try:
        response = cfn.create_stack(
            StackName=stack['name'], TemplateBody=json.dumps(template), Capabilities=['CAPABILITY_IAM'],
            Parameters=[{'ParameterKey': k, 'ParameterValue': v} for k, v in params.items()],
            Tags=[{'Key': 'BoxIntegrationRun', 'Value': token}], ClientRequestToken=token)
    except ClientError as error:
        if request_rejected(error):
            stack['create_rejected'] = True
        raise
    stack['id'] = response['StackId']


def remove_stack(cfn, control, iam, logs, stack, case):
    def lookup():
        try:
            return cfn.describe_stacks(StackName=stack.get('id', stack['name']))['Stacks'][0]
        except ClientError as error:
            detail = error.response['Error']
            if detail['Code'] == 'ValidationError' and 'does not exist' in detail['Message']:
                return None
            raise

    if stack.get('create_rejected'):
        existing = lookup()
        if existing is None:
            save(case.path / 'stack-cleanup.json', {'stack': 'absent', 'create_rejected': True})
            return
        raise ValueError('CreateStack was rejected and a stack exists at that name; leaving it untouched')

    result = until(lookup, 90, 'Could not establish ownership or absence after the stack creation request')
    require({'Key': 'BoxIntegrationRun', 'Value': case.id} in result['Tags'], 'Stack ownership mismatch')
    stack_id = result['StackId']
    errors = []
    resources = []
    try:
        resources = cfn.list_stack_resources(StackName=stack_id)['StackResourceSummaries']
        save(case.path / 'stack-resources.json', resources)
        events = cfn.describe_stack_events(StackName=stack_id)['StackEvents']
        save(case.path / 'stack-events.json', events)
    except Exception as error:
        errors.append(f'Stack diagnostics: {error}')
    cfn.delete_stack(StackName=stack_id)
    cfn.get_waiter('stack_delete_complete').wait(StackName=stack_id, WaiterConfig={'Delay': 5, 'MaxAttempts': 180})
    status = cfn.describe_stacks(StackName=stack_id)['Stacks'][0]['StackStatus']
    require(status == 'DELETE_COMPLETE', 'Stack deletion was not confirmed')
    outcome = {'stack': status}
    ids = {r['LogicalResourceId']: r.get('PhysicalResourceId') for r in resources}
    role = stack.get('execution_role') or ids.get('ExecutionRole')
    rid = stack.get('runtime_id') or ids.get('ShipmentRuntime')
    try:
        require(role, 'Missing the execution role identity')
        try:
            iam.get_role(RoleName=role)
        except iam.exceptions.NoSuchEntityException:
            outcome['role'] = 'absent'
        else:
            raise ValueError('Execution role remains')
    except Exception as error:
        errors.append(f'Execution role: {error}')
    try:
        require(rid, 'Missing the Runtime identity')
        def absent():
            try:
                control.get_agent_runtime(agentRuntimeId=rid)
            except control.exceptions.ResourceNotFoundException:
                return True
            return False
        until(absent, 180, 'Runtime deletion was not confirmed')
        outcome['runtime'] = 'absent'
        outcome['removed_log_groups'] = collect_logs(logs, '/aws/bedrock-agentcore/runtimes/' + rid, case.path)
    except Exception as error:
        errors.append(f'Runtime and logs: {error}')
    save(case.path / 'stack-cleanup.json', {**outcome, 'errors': errors})
    require(not errors, '; '.join(errors))


def prepare(args, session):
    example = load('runtime_example', ROOT / 'agentcore-runtime/deploy-runtime.py')
    package = example.package(args.evidence / 'package')
    require(package['manifest']['box_revision'] == BOX_REVISION, 'Prepare the pinned shipment binary bundle')
    s3, cfn = session.client('s3'), session.client('cloudformation')
    control, iam, logs = session.client('bedrock-agentcore-control'), session.client('iam'), session.client('logs')
    bucket = dict(Bucket=args.bucket, ExpectedBucketOwner=args.account)
    location = s3.get_bucket_location(**bucket)['LocationConstraint']
    region = 'eu-west-1' if location == 'EU' else (location or 'us-east-1')
    require(region == args.region, 'The package bucket must be in the Runtime region')
    archive = args.evidence / 'package/runtime.zip'

    def run(case):
        data = negative_package(archive) if case.negative else archive.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        key = f'box-shipment-example/{case.id}/{digest}/runtime.zip'
        name = 'BoxShipmentDemo' + case.id
        template = example.template()
        template['Parameters']['PackageKey']['AllowedPattern'] = 'box-shipment-example/[a-f0-9]{32}/[a-f0-9]{64}/runtime.zip'
        save(case.path / 'template.json', template)
        save(case.path / 'artifact.json', {'sha256': digest, 'box_revision': BOX_REVISION, 'negative_policy': case.negative})

        require(not package_versions(s3, bucket, key), 'The test package key exists')
        upload = {'bucket': args.bucket, 'key': key, 'pending': True}
        case.track('package', upload, lambda: remove_package(s3, bucket, key, case, upload))
        try:
            s3.put_object(**bucket, Key=key, Body=data, IfNoneMatch='*', Metadata={'integration-run': case.id},
                          ChecksumSHA256=base64.b64encode(hashlib.sha256(data).digest()).decode())
        except ClientError as error:
            if request_rejected(error):
                upload['pending'] = False
            raise
        upload['pending'] = False
        stack = {'name': name, 'request_token': case.id}

        case.track('stack', stack, lambda: remove_stack(cfn, control, iam, logs, stack, case))
        params = {'RuntimeName': name, 'PackageBucket': args.bucket, 'PackageKey': key}
        create_stack(cfn, stack, case.id, template, params)
        case.flush()
        cfn.get_waiter('stack_create_complete').wait(StackName=stack['id'], WaiterConfig={'Delay': 5, 'MaxAttempts': 180})
        result = cfn.describe_stacks(StackName=stack['id'])['Stacks'][0]
        outputs = {x['OutputKey']: x['OutputValue'] for x in result['Outputs']}
        stack['runtime_id'] = outputs['RuntimeId']
        remote = control.get_agent_runtime(agentRuntimeId=stack['runtime_id'])
        stack['execution_role'] = remote['roleArn'].rsplit('/', 1)[-1]
        case.flush()
        require(remote.get('platformVersion') == 'V2', 'Expected a V2 Runtime; use the pinned deployment SDK')
        source = remote['agentRuntimeArtifact']['codeConfiguration']['code']['s3']
        require(source['bucket'] == args.bucket and source['prefix'] == key, 'Runtime package mismatch')
        arn = example.validate_runtime_arn(remote['agentRuntimeArn'], args.account, args.region, name)
        save(case.path / 'deployment-receipt.json', {'stack': name, 'region': args.region, 'runtime_arn': arn,
                                                     'package_sha256': digest, 'runtime': remote})
        opts = SimpleNamespace(**vars(args), output_dir=case.path, stack_name=name, example='shipment')
        case.deployed()

        def stop():
            for path in (case.path / 'invocations').glob('*.json'):
                opts.receipt = path
                example.stop(opts)
        case.track('sessions', 'invocations/*.json', stop)
        try:
            invocation = example.invoke(opts)
        except RuntimeError:
            if not case.negative:
                raise
            invocation = json.loads((case.path / 'invocation-shipment-receipt.json').read_text())
            require(invocation['invocation_status'] == 'failed', 'Invocation did not return a workload failure')
        verify(invocation['result'], case.negative, package['manifest'])
        case.verified(case.path / 'invocation-shipment-receipt.json')
    return run
