#!/usr/bin/env python3
"""Run both lifecycle cases for one live Box deployment target."""
import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import signal
import subprocess
import sys
import time
import traceback
import uuid

ROOT = Path(__file__).resolve().parent.parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def save(path, value):
    temporary = path.with_suffix(path.suffix + '.tmp')
    temporary.write_text(json.dumps(value, indent=2, default=str) + '\n')
    temporary.replace(path)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def until(probe, seconds, description, interval=3):
    deadline = time.monotonic() + seconds
    while True:
        value = probe()
        if value:
            return value
        if time.monotonic() >= deadline:
            raise TimeoutError(description)
        time.sleep(interval)


def request_rejected(error):
    response = error.response
    metadata = response.get('ResponseMetadata', {})
    return (metadata.get('RetryAttempts', 0) == 0 and metadata.get('HTTPStatusCode') in (400, 403) and
            response['Error']['Code'] in ('AccessDenied', 'AccessDeniedException', 'ValidationError',
                'ValidationException', 'AlreadyExistsException', 'InsufficientCapabilitiesException'))


def checks_pass(checks, required):
    return (isinstance(checks, dict) and set(required) <= checks.keys()
            and all(value is True for value in checks.values()))


class ExpectedWorkloadFailure(Exception):
    """The target verifier identified the deliberate failure in the workload result."""


class Case:
    def __init__(self, path, negative):
        self.path = path
        path.mkdir()
        self.negative = negative
        self.id = uuid.uuid4().hex
        self.cleaners = []
        self.record = {'id': self.id, 'deployment': 'incomplete', 'workload': 'incomplete',
                       'cleanup': 'incomplete', 'status': 'incomplete', 'resources': {}}
        self.flush()

    def flush(self):
        save(self.path / 'case.json', self.record)

    def track(self, name, identity, cleanup):
        self.cleaners.append((name, cleanup))
        self.record['resources'][name] = identity
        self.flush()

    def deployed(self):
        self.record['deployment'] = 'passed'
        self.flush()

    def verified(self, receipt):
        require(self.record['deployment'] == 'passed' and self.cleaners and receipt.is_file(),
                'Missing deployment, cleanup registration, or workload receipt')
        self.record['workload_evidence'] = str(receipt.relative_to(self.path))
        if self.negative:
            raise ExpectedWorkloadFailure()
        self.record['workload'] = 'passed'

    def execute(self, run):
        try:
            run(self)
            require(self.record['workload'] == 'passed' and not self.negative,
                    'The case ended before verifying its workload')
        except ExpectedWorkloadFailure:
            if self.negative and 'workload_evidence' in self.record:
                self.record['workload'] = 'expected failure verified'
            else:
                self.record['error'] = 'Unexpected failure signal without verified workload evidence'
        except (Exception, KeyboardInterrupt):
            stage = 'workload' if self.record['deployment'] == 'passed' else 'deployment'
            self.record[stage] = 'failed'
            self.record['error'] = traceback.format_exc()
        finally:
            errors = {}
            for name, clean in reversed(self.cleaners):
                try:
                    clean()
                except (Exception, KeyboardInterrupt):
                    errors[name] = traceback.format_exc()
            self.record['cleanup_errors'] = errors
            self.record['cleanup'] = ('failed' if errors else 'passed') if self.cleaners else 'skipped'
            self.record['status'] = 'passed' if (self.record['cleanup'] == 'passed' and
                                                  'error' not in self.record) else 'failed'
            self.flush()
        return self.record['status'] == 'passed'


def checkout_evidence(root, target):
    git = ['git', '-C', str(root)]
    revision = subprocess.check_output([*git, 'rev-parse', 'HEAD'], text=True).strip()
    status = subprocess.check_output([*git, 'status', '--porcelain=v1', '--untracked-files=normal'], text=True).splitlines()
    sources = {'run.py': root / 'integration/run.py'}
    adapter = target.replace('-', '_') + '.py'
    sources[adapter] = root / 'integration' / adapter
    helpers = {'eks': ('eks/run.py',), 'runtime': ('agentcore-runtime/prepare.py', 'agentcore-runtime/deploy-runtime.py'),
               'lambda-microvm': ()}
    for name in helpers[target]:
        sources[name] = root / name
    return {'checkout': revision, 'checkout_status': status,
            'runner_sha256': {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in sources.items()}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--account', required=True)
    parser.add_argument('--region', required=True)
    parser.add_argument('--profile')
    parser.add_argument('--evidence', type=Path, required=True, help='New directory for this run')
    sub = parser.add_subparsers(dest='target', required=True)
    eks = sub.add_parser('eks')
    eks.add_argument('--cluster', required=True)
    eks.add_argument('--context', required=True)
    eks.add_argument('--namespace', required=True)
    eks.add_argument('--image', required=True, help='Registry reference including @sha256:digest')
    runtime = sub.add_parser('runtime')
    runtime.add_argument('--bucket', required=True)
    vm = sub.add_parser('lambda-microvm')
    vm.add_argument('--image', required=True, help='MicroVM image ARN')
    vm.add_argument('--version', required=True)
    vm.add_argument('--role', required=True)
    vm.add_argument('--revision', required=True, help='40-character Box source revision')
    vm.add_argument('--binary-sha256', required=True)
    args = parser.parse_args()
    os.umask(0o077)
    args.evidence = args.evidence.resolve()
    args.evidence.mkdir(parents=True, exist_ok=False)
    report = {'status': 'incomplete', 'target': args.target, 'cases': {},
              'started': datetime.now(timezone.utc).isoformat(), 'command': shlex.join(sys.argv)}
    dest = args.evidence / 'result.json'
    try:
        report.update(checkout_evidence(ROOT, args.target))
        save(dest, report)
        import boto3
        require(re.fullmatch(r'\d{12}', args.account), 'Supply the target account ID')
        session = boto3.Session(profile_name=args.profile, region_name=args.region)
        require(session.client('sts').get_caller_identity()['Account'] == args.account,
                'Credentials belong to another AWS account')
        module = load('target', Path(__file__).with_name(args.target.replace('-', '_') + '.py'))
        run_case = module.prepare(args, session)
    except (Exception, KeyboardInterrupt):
        report.update(status='incomplete', error=traceback.format_exc(), cases={'success': 'skipped', 'failure': 'skipped'})
    else:
        for name in ('success', 'failure'):
            case = Case(args.evidence / name, name == 'failure')
            ok = case.execute(run_case)
            report['cases'][name] = case.record['status']
            save(dest, report)
            if not ok:
                if name == 'success':
                    report['cases']['failure'] = 'skipped'
                break
        report['status'] = 'passed' if list(report['cases'].values()) == ['passed', 'passed'] else 'failed'
    report['finished'] = datetime.now(timezone.utc).isoformat()
    save(dest, report)
    print(f"{args.target}: {report['status']} ({dest})")
    return 0 if report['status'] == 'passed' else 1


if __name__ == '__main__':
    def interrupt(signum, frame):
        raise KeyboardInterrupt('Termination requested')
    signal.signal(signal.SIGTERM, interrupt)
    sys.exit(main())
