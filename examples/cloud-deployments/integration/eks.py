"""Run the scripted Box Job in an existing EKS namespace."""
import json
import re
import subprocess
from types import SimpleNamespace
from urllib.parse import urlsplit

from run import ROOT, checks_pass, load, require, save, until


def verify_context(config, cluster):
    name = config.get('tls-server-name') or urlsplit(config['server']).hostname
    require(urlsplit(config['server']).scheme == 'https' and name == urlsplit(cluster['endpoint']).hostname and
            not config.get('insecure-skip-tls-verify') and
            config.get('certificate-authority-data') == cluster['certificateAuthority']['data'],
            'Kubernetes context does not authenticate the selected EKS cluster')


def verify_image(pods, image):
    require(bool(pods) and all([c['image'] for c in pod['spec']['containers'] if c['name'] == 'workload']
                               == [image] for pod in pods), 'Deployed workload container image mismatch')


def verify_result(code, receipt, state, pods, final_job, negative):
    require(not receipt.get('incomplete') and not receipt.get('error'), 'EKS monitoring did not complete cleanly')
    require(state.get('architecture') == 'aarch64' and re.fullmatch(r'[0-9a-f]{40}', state.get('revision') or '') and state.get('passed') is True and
            checks_pass(state.get('checks'), ('box_completed', 'project_write', 'policy_delete_refused',
                                              'protected_files_unchanged')), 'Missing scripted Box checks or revision')
    codes = [cs['state']['terminated']['exitCode'] for p in pods for cs in p['status']['containerStatuses']
             if cs['name'] == 'workload']
    if negative:
        require(code == 1 and receipt['passed'] is False and codes == [42] and final_job['status'].get('failed'),
                'Expected the injected container exit 42 and a failed Job')
    else:
        require(code == 0 and receipt['passed'] is True and codes == [0], 'The deployed Job did not complete')


def remove_job(call, label, name, directory):
    def lookup():
        return json.loads(call('get', 'jobs', '-l', label, '-o', 'json'))['items']

    if (directory / name / 'submitted-job.json').is_file():
        owned = lookup()
    else:
        owned = until(lookup, 90, 'Job creation outcome is unknown; inspect the recorded name and label')
    require(all(x['metadata']['name'] == name for x in owned), 'Unexpected Job with the run label')
    # Delete by the unique run label even after an ambiguous creation response.
    try:
        if owned:
            save(directory / 'final-job.json', owned[0])
    finally:
        call('delete', 'jobs', '-l', label, '--ignore-not-found', '--cascade=foreground',
             '--wait=true', '--timeout=60s')

    def absent():
        job = call('get', 'job', name, '--ignore-not-found', '-o', 'name').strip()
        pods = json.loads(call('get', 'pods', '-l', 'job-name=' + name, '-o', 'json'))['items']
        save(directory / 'cleanup.json', {'job': job, 'pods': [p['metadata']['name'] for p in pods]})
        return not job and not pods
    until(absent, 75, 'The Job or one of its Pods still exists')


def prepare(args, session):
    require(re.fullmatch(r'[^\s@]+@sha256:[a-f0-9]{64}', args.image), 'Use an image digest')
    cluster = session.client('eks').describe_cluster(name=args.cluster)['cluster']
    kubectl = ['kubectl', '--context', args.context, '--namespace', args.namespace, '--request-timeout=15s']

    def call(*command):
        result = subprocess.run(kubectl + list(command), capture_output=True, text=True, timeout=75)
        require(result.returncode == 0, result.stderr.strip() or f'kubectl {command[0]} exited {result.returncode}')
        return result.stdout

    config = json.loads(call('config', 'view', '--minify', '--flatten', '--raw',
                             '-o', 'jsonpath={.clusters[0].cluster}'))
    verify_context(config, cluster)
    call('get', 'namespace', args.namespace, '-o', 'name')
    save(args.evidence / 'cluster.json', {k: cluster[k] for k in ('arn', 'version', 'platformVersion', 'status')})
    runner = load('eks_example', ROOT / 'eks/run.py')
    options = SimpleNamespace(namespace=args.namespace, image=args.image, mode='scripted', image_pull_secret=None,
                              context=args.context, service_account=None)

    def run(case):
        job = runner.manifest(options)
        name = 'box-integration-' + case.id
        job['metadata'].pop('generateName')
        job['metadata'].update(name=name, labels={'box-integration-run': case.id})
        if case.negative:
            container = job['spec']['template']['spec']['containers'][0]
            container.update(command=['/bin/sh', '-c'], args=['/usr/bin/python3.12 /app/practice.py && exit 42'])
        label = 'box-integration-run=' + case.id
        dest = case.path / name

        save(case.path / 'requested-job.json', job)
        def track_submission():
            case.track('job', {'name': name, 'namespace': args.namespace, 'context': args.context},
                       lambda: remove_job(call, label, name, case.path))
        code = runner.run_job(options, job, evidence_root=case.path, before_create=track_submission)
        receipt = json.loads((dest / 'receipt.json').read_text())
        result = json.loads((dest / 'stdout.json').read_text())
        state = result.get('state', result)
        pods = json.loads((dest / 'pods.json').read_text())['items']
        verify_image(pods, args.image)
        case.deployed()
        final_job = json.loads((dest / 'job.json').read_text())
        verify_result(code, receipt, state, pods, final_job, case.negative)
        case.verified(dest / 'stdout.json')
    return run
