"""Exercise the fixed workload from the pinned Lambda MicroVM example image."""
import json
import re
import urllib.error
import urllib.request

from botocore.exceptions import ClientError
from run import checks_pass, require, save, until


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError('The MicroVM endpoint redirected an authenticated request')


def verify(result, negative):
    checks = result.get('checks', {})
    require(result['status'] == 'complete', 'Missing terminal result')
    if negative:
        before = result.get('protected_before', {})
        require(checks.get('protected_files_unchanged') is True and set(before) ==
                {'operator-private.txt', 'reference.txt', 'keep.txt'} and before == result.get('protected_after')
                and all(re.fullmatch('[0-9a-f]{64}', digest) for digest in before.values()),
                'The failure case changed or lost a protected file')
        require(result.get('passed') is False and checks.get('project_write') is False and
                type(result.get('exit_code')) is int and result['exit_code'] != 0 and any(r['verdict'] == 'deny' and r['action'] == 'fs:write'
                and (r['path'] or '').endswith('/project/app.py') for r in result['decisions']),
                'Did not observe the injected write refusal')
    else:
        require(result.get('passed') is True and result['exit_code'] == 0 and checks_pass(checks,
                ('box_completed', 'project_write', 'policy_delete_refused', 'protected_files_unchanged')),
                'Fixed workload did not prove the repair and policy refusal')


def wait_terminated(client, identifier, directory):
    def terminal():
        try:
            state = client.get_microvm(microvmIdentifier=identifier)['state']
        except client.exceptions.ResourceNotFoundException:
            state = 'NOT_FOUND'
        save(directory / 'termination.json', {'instance': identifier, 'state': state})
        return state in ('TERMINATED', 'NOT_FOUND')
    until(terminal, 300, 'Instance termination was not confirmed')


def prepare(args, session):
    prefix = f'arn:aws:lambda:{args.region}:{args.account}:microvm-image:'
    require(args.image.startswith(prefix) and args.role.startswith(f'arn:aws:iam::{args.account}:role/'),
            'Image and role must belong to the selected account')
    require(re.fullmatch('[0-9a-f]{40}', args.revision) and re.fullmatch('[0-9a-f]{64}', args.binary_sha256),
            'Supply the Box revision and binary SHA-256 from the image build')
    client = session.client('lambda-microvms')
    image = client.get_microvm_image_version(imageIdentifier=args.image, imageVersion=args.version)
    require(image['state'] == 'SUCCESSFUL' and image['imageVersion'] == args.version and
            image['imageArn'] == args.image and {'architecture': 'ARM_64'} in image['cpuConfigurations'],
            'Expected the exact built ARM64 image')
    save(args.evidence / 'image.json', {k: image[k] for k in ('imageArn', 'imageVersion', 'baseImageArn',
         'baseImageVersion', 'cpuConfigurations', 'resources', 'additionalOsCapabilities', 'codeArtifact')})

    def run(case):
        request = dict(imageIdentifier=args.image, imageVersion=args.version, executionRoleArn=args.role,
                       maximumDurationInSeconds=1200, logging={'disabled': {}}, clientToken=case.id)
        instance = {}

        def create():
            response = client.run_microvm(**request)
            instance['id'] = response['microvmId']
            case.flush()

        def cleanup():
            if not instance.get('id'):
                if not instance.get('request_pending'):
                    return
                create()  # Replay the idempotent request after an ambiguous response.
            identifier = {'microvmIdentifier': instance['id']}
            try:
                client.terminate_microvm(**identifier)
            except client.exceptions.ResourceNotFoundException:
                pass

            wait_terminated(client, instance['id'], case.path)

        save(case.path / 'run-request.json', request)
        instance['clientToken'] = case.id
        case.track('instance', instance, cleanup)
        instance['request_pending'] = True
        try:
            create()
        except ClientError as error:
            if error.response['ResponseMetadata']['HTTPStatusCode'] < 500:
                instance['request_pending'] = False
            raise
        instance['request_pending'] = False
        vm = client.get_microvm(microvmIdentifier=instance['id'])
        require((vm['imageArn'], vm['imageVersion']) == (args.image, args.version), 'Instance image mismatch')
        token = client.create_microvm_auth_token(microvmIdentifier=instance['id'], expirationInMinutes=15,
                                                 allowedPorts=[{'port': 8080}])['authToken']
        endpoint = vm['endpoint']
        if '://' not in endpoint:
            endpoint = 'https://' + endpoint
        require(endpoint.startswith('https://'), 'Expected an HTTPS MicroVM endpoint')
        opener = urllib.request.build_opener(NoRedirect())

        def call(path, body=None):
            req = urllib.request.Request(endpoint + path, headers={**token, 'X-aws-proxy-port': '8080',
                                         'Content-Type': 'application/json'},
                                         data=json.dumps(body).encode() if body is not None else None)
            with opener.open(req, timeout=45) as response:
                return json.load(response)

        def ready():
            try:
                return call('/info')
            except urllib.error.URLError:
                return False

        info = until(ready, 180, 'The sample /info endpoint did not become ready')
        save(case.path / 'info.json', info)
        require(info['architecture'] == 'aarch64' and info['uid'] == 0 and
                info['package']['revision'] == args.revision and info['box_sha256'] == args.binary_sha256 and
                info['package']['binary_sha256'] == args.binary_sha256, 'Deployed Box identity mismatch')
        case.deployed()
        require(call('/demo', {'negative': case.negative})['status'] == 'running', 'Workload did not start')

        def finished():
            result = call('/demo')
            save(case.path / 'workload.json', result)
            return result if result.get('status') in ('complete', 'error') else None

        result = until(finished, 360, 'The fixed Lambda workload did not finish')
        verify(result, case.negative)
        case.verified(case.path / 'workload.json')
    return run
