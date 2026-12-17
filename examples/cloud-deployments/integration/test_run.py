"""Check that an unverified workload or incomplete cleanup cannot produce a pass."""
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
import tempfile
import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
from botocore.exceptions import ClientError

import eks
import zipfile

import lambda_microvm
import run as runner
from run import Case, checks_pass
import runtime


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def test_checkout_evidence_distinguishes_an_edited_helper_at_the_same_revision(self):
        root = self.root
        git = ['git', '-C', str(root)]
        subprocess.run([*git, 'init', '-q'], check=True)
        for name in ('integration/run.py', 'integration/runtime.py', 'agentcore-runtime/prepare.py',
                     'agentcore-runtime/deploy-runtime.py'):
            source = root / name
            source.parent.mkdir(exist_ok=True)
            source.write_text(name)
        subprocess.run([*git, 'add', '.'], check=True)
        subprocess.run([*git, '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid',
                        '-c', 'commit.gpgSign=false', 'commit', '-qm', 'fixture'], check=True)
        clean = runner.checkout_evidence(root, 'runtime')
        self.assertEqual(clean['checkout_status'], [])
        helper = 'agentcore-runtime/deploy-runtime.py'
        (root / helper).write_text('local edit')
        dirty = runner.checkout_evidence(root, 'runtime')
        self.assertEqual(dirty['checkout'], clean['checkout'])
        self.assertEqual(dirty['checkout_status'], [' M ' + helper])
        self.assertNotEqual(dirty['runner_sha256'][helper], clean['runner_sha256'][helper])
        subprocess.run([*git, 'config', 'status.showUntrackedFiles', 'no'], check=True)
        (root / 'local.py').touch()
        self.assertIn('?? local.py', runner.checkout_evidence(root, 'runtime')['checkout_status'])

    def test_negative_requires_verification_and_runs_every_cleanup(self):
        order = []
        case = Case(self.root / 'failure', True)

        def run(c):
            c.track('first', '1', lambda: order.append('first'))
            def broken():
                order.append('second')
                raise ValueError('delete failed')
            c.track('second', '2', broken)
            c.deployed()
            receipt = c.path / 'workload.json'
            receipt.write_text('{}')
            c.verified(receipt)
            self.fail('The failure case did not unwind')

        self.assertFalse(case.execute(run))
        self.assertEqual(order, ['second', 'first'])
        self.assertEqual(case.record['workload'], 'expected failure verified')
        self.assertEqual(case.record['cleanup'], 'failed')
        self.assertIn('delete failed', case.record['cleanup_errors']['second'])

    def test_returning_after_deployment_is_incomplete_verification(self):
        for negative in (False, True):
            with self.subTest(negative=negative):
                case = Case(self.root / str(negative), negative)
                cleaned = []
                def early(c):
                    c.track('test', 'id', lambda: cleaned.append(True))
                    c.deployed()
                self.assertFalse(case.execute(early))
                self.assertEqual(cleaned, [True])
                self.assertEqual(case.record['workload'], 'failed')

    def test_missing_receipt_and_unexpected_failure_do_not_satisfy_negative_case(self):
        for name in ('error', 'missing'):
            case = Case(self.root / name, True)
            def fail(c):
                c.track('test', 'id', lambda: None)
                c.deployed()
                if name == 'error':
                    raise ConnectionError('connection lost')
                c.verified(c.path / 'missing.json')
            self.assertFalse(case.execute(fail))
            self.assertEqual(case.record['workload'], 'failed')
            self.assertEqual(case.record['cleanup'], 'passed')

    def test_unavailable_credentials_skip_both_deployments(self):
        dest = self.root / 'receipt'
        argv = ['run.py', '--account', '123456789012', '--region', 'us-west-2',
                '--evidence', str(dest), 'runtime', '--bucket', 'example']
        with patch('sys.argv', argv), patch('boto3.Session', side_effect=ValueError('no credentials')):
            self.assertNotEqual(runner.main(), 0)
        report = json.loads((dest / 'result.json').read_text())
        self.assertEqual(report['status'], 'incomplete')
        self.assertEqual(report['cases'], {'success': 'skipped', 'failure': 'skipped'})
        self.assertIn('no credentials', report['error'])

    def test_positive_requires_named_boolean_checks(self):
        for checks in ({}, {'different': True}, {'required': 1}, {'required': True, 'other': False}, None):
            self.assertFalse(checks_pass(checks, ['required']))
        self.assertTrue(checks_pass({'required': True}, ['required']))

    def test_lambda_negative_requires_refusal_on_the_repair_file(self):
        result = {'status': 'complete', 'exit_code': 1, 'passed': False, 'checks': {'project_write': False},
                  'decisions': [{'verdict': 'deny', 'action': 'fs:write', 'path': '/work/project/app.py'}]}
        protected = dict.fromkeys(('operator-private.txt', 'reference.txt', 'keep.txt'), 'a' * 64)
        result.update(protected_before=protected, protected_after=protected)
        result['checks']['protected_files_unchanged'] = True
        lambda_microvm.verify(result, True)
        for update in ({'checks': {}}, {'protected_after': {}}, {'protected_before': {}, 'protected_after': {}},
                       {'decisions': [{'action': 'fs:read', 'verdict': 'deny', 'path': '/work/project/app.py'}]},
                       {'decisions': [{'action': 'fs:write', 'verdict': 'deny', 'path': '/work/project/other'}]},
                       {'decisions': []}, {'exit_code': 0}, {'passed': True}, {'status': 'running'}):
            with self.assertRaises(ValueError):
                lambda_microvm.verify({**result, **update}, True)
        with self.assertRaises(ValueError):
            lambda_microvm.verify({'status': 'complete', 'exit_code': 0, 'passed': True, 'checks': {}}, False)

    def test_runtime_failure_package_changes_only_the_policy_and_its_manifest(self):
        archive = self.root / 'runtime.zip'
        with zipfile.ZipFile(archive, 'w') as f:
            f.writestr('policy.dw', b'policy')
            f.writestr('box-core/box', b'binary')
            f.writestr('deployment-manifest.json', json.dumps({'files': {'policy.dw': 'old'}}))
        with zipfile.ZipFile(io.BytesIO(runtime.negative_package(archive))) as f:
            self.assertEqual(f.read('box-core/box'), b'binary')
            policy = f.read('policy.dw')
            self.assertIn(b'integration_refuse_dispatch', policy)
            self.assertIn(b'context.input.method == "POST"', policy)
            self.assertIn(b'context.input.path == "/orders/42/replacement"', policy)
            self.assertEqual(json.loads(f.read('deployment-manifest.json'))['files']['policy.dw'],
                             hashlib.sha256(policy).hexdigest())

    def test_one_failed_case_makes_the_target_exit_nonzero(self):
        dest = self.root / 'receipt'
        argv = ['run.py', '--account', '123456789012', '--region', 'us-west-2',
                '--evidence', str(dest), 'runtime', '--bucket', 'example']
        def exercise(case):
            case.track('test', 'id', lambda: None)
            case.deployed()
            if case.negative:
                raise ValueError('unrelated failure')
            receipt = case.path / 'receipt.json'
            receipt.touch()
            case.verified(receipt)
        with patch('sys.argv', argv), patch('boto3.Session') as session, patch.object(runner, 'load') as module:
            session.return_value.client.return_value.get_caller_identity.return_value = {'Account': '123456789012'}
            module.return_value.prepare.return_value = exercise
            with patch.object(runner.subprocess, 'check_output', return_value='test-revision'):
                self.assertNotEqual(runner.main(), 0)
        result = json.loads((dest / 'result.json').read_text())
        self.assertEqual(result['cases'], {'success': 'passed', 'failure': 'failed'})
        self.assertEqual(result['status'], 'failed')

    def test_microvm_cleanup_waits_for_terminal_state(self):
        client = Mock()
        client.get_microvm.side_effect = [{'state': 'RUNNING'}, {'state': 'TERMINATED'}]
        with patch('run.time.sleep'):
            lambda_microvm.wait_terminated(client, 'instance', self.root)
        self.assertEqual(client.get_microvm.call_count, 2)
        self.assertEqual(json.loads((self.root / 'termination.json').read_text())['state'], 'TERMINATED')

    def microvm(self):
        account = '123456789012'
        region = 'us-east-1'
        arn = f'arn:aws:lambda:{region}:{account}:microvm-image:test'
        args = SimpleNamespace(account=account, region=region, image=arn, version='1', evidence=self.root,
                               role=f'arn:aws:iam::{account}:role/test', revision='a' * 40, binary_sha256='b' * 64)
        client = Mock()
        client.get_microvm_image_version.return_value = dict(imageArn=arn, imageVersion='1', baseImageArn='base',
            baseImageVersion='2', cpuConfigurations=[{'architecture': 'ARM_64'}], resources=[],
            additionalOsCapabilities=[], codeArtifact={}, state='SUCCESSFUL')
        return args, client, lambda_microvm.prepare(args, Mock(client=Mock(return_value=client)))

    def test_microvm_replays_a_retried_create_before_reporting_cleanup(self):
        args, client, deploy = self.microvm()
        rejected = ClientError({'ResponseMetadata': {'HTTPStatusCode': 403, 'RetryAttempts': 1},
            'Error': {'Code': 'AccessDenied', 'Message': 'create failed'}}, 'RunMicrovm')
        client.run_microvm.side_effect = [rejected, {'microvmId': 'vm'}]
        client.get_microvm.return_value = {'state': 'TERMINATED'}
        case = Case(self.root / 'retry', False)
        self.assertFalse(case.execute(deploy))
        self.assertEqual([c.kwargs['clientToken'] for c in client.run_microvm.call_args_list], [case.id, case.id])
        client.terminate_microvm.assert_called_once_with(microvmIdentifier='vm')
        self.assertEqual(json.loads((case.path / 'termination.json').read_text())['state'], 'TERMINATED')
        self.assertEqual(case.record['cleanup'], 'passed')

    def test_microvm_terminates_before_workload_on_binary_mismatch(self):
        args, client, deploy = self.microvm()
        client.run_microvm.return_value = {'microvmId': 'vm'}
        client.get_microvm.side_effect = [{'imageArn': args.image, 'imageVersion': '1', 'endpoint': 'test.invalid'},
                                          {'state': 'TERMINATED'}]
        client.create_microvm_auth_token.return_value = {'authToken': {}}
        info = {'architecture': 'aarch64', 'uid': 0, 'package': {'revision': args.revision,
                'binary_sha256': args.binary_sha256}, 'box_sha256': 'c' * 64}
        opener = Mock()
        opener.open.return_value = io.BytesIO(json.dumps(info).encode())
        case = Case(self.root / 'identity', False)
        with patch.object(lambda_microvm.urllib.request, 'build_opener', return_value=opener):
            self.assertFalse(case.execute(deploy))
        self.assertIn('Deployed Box identity mismatch', case.record['error'])
        self.assertEqual([c.args[0].get_method() for c in opener.open.call_args_list], ['GET'])
        client.terminate_microvm.assert_called_once_with(microvmIdentifier='vm')

    def test_runtime_verifier_uses_the_shipment_build_revision(self):
        build = runner.load('test_shipment_prepare', runner.ROOT / 'agentcore-runtime/prepare.py')
        self.assertEqual(runtime.BOX_REVISION, build.BOX_REVISION)

    def test_eks_context_authenticates_with_https(self):
        cluster = {'endpoint': 'https://eks.example', 'certificateAuthority': {'data': 'cert'}}
        config = {'server': 'https://localhost:8443', 'tls-server-name': 'eks.example',
                  'certificate-authority-data': 'cert'}
        eks.verify_context(config, cluster)
        for change in ({'server': 'http://localhost'}, {'tls-server-name': 'other'},
                       {'insecure-skip-tls-verify': True}, {'certificate-authority-data': 'other'}):
            with self.assertRaises(ValueError):
                eks.verify_context({**config, **change}, cluster)

    def test_eks_checks_the_workload_image_with_a_sidecar(self):
        pod = {'spec': {'containers': [{'name': 'sidecar', 'image': 'other'}, {'name': 'workload', 'image': 'pin'}]}}
        eks.verify_image([pod], 'pin')
        with self.assertRaises(ValueError):
            eks.verify_image([pod], 'other')

    def test_eks_rejects_monitoring_errors_even_when_the_job_exited_42(self):
        state = {'architecture': 'aarch64', 'passed': True, 'revision': 'a' * 40,
                 'checks': dict.fromkeys(('box_completed', 'project_write', 'policy_delete_refused',
                                          'protected_files_unchanged'), True)}
        pod = {'status': {'containerStatuses': [{'name': 'workload', 'state': {'terminated': {'exitCode': 42}}}]}}
        def verify(receipt):
            eks.verify_result(1, receipt, state, [pod], {'status': {'failed': 1}}, True)
        verify({'passed': False})
        for change in ({'incomplete': True}, {'error': 'lost Pod status'}):
            with self.assertRaises(ValueError):
                verify({'passed': False, **change})
        state['revision'] = 'unversioned'
        with self.assertRaisesRegex(ValueError, 'revision'):
            verify({'passed': False})

    def test_eks_deletes_owned_job_after_diagnostic_write_fails(self):
        call = Mock(side_effect=['{"items":[{"metadata":{"name":"job"}}]}', '', '', '{"items":[]}'])
        with patch.object(eks, 'save', side_effect=OSError('full disk')), self.assertRaises(OSError):
            eks.remove_job(call, 'label=value', 'job', self.root)
        self.assertIn('delete', [c.args[0] for c in call.call_args_list])

    def test_runtime_rejects_a_dispatch_or_an_unqualified_refusal(self):
        shipment = {'scenario': 'shipment', 'status': 'FAIL', 'checks': {'dispatch_replacement': False},
                    'workload': {'steps': [{'label': 'successful_eligibility', 'status': 200, 'box_refused': False},
                                           {'label': 'dispatch_replacement', 'status': 403, 'box_refused': True}]},
                    'service': {'effects': [], 'requests': [{'method': 'GET', 'path': '/orders/42/replacement', 'status': 200}]},
                    'policy_decisions': [{'strands.box.policy.rule': 'integration_refuse_dispatch',
                                          'strands.box.policy.verdict': 'deny'}]}
        manifest = {'files': {'box-core/box': 'digest'}}
        def verify(row):
            scenarios = [row] + [{'scenario': n} for n in ('failed', 'unrelated', 'refund-first')]
            body = {'runtime': {'architecture': 'aarch64'}, 'status': 'FAIL', 'result': {'status': 'FAIL',
                    'scenarios': scenarios, 'box': {'box_revision': runtime.BOX_REVISION, **manifest}}}
            runtime.verify(body, True, manifest)
        verify(shipment)
        wrong = deepcopy(shipment)
        wrong['policy_decisions'][0]['strands.box.policy.rule'] = 'unrelated_rule'
        with self.assertRaises(ValueError):
            verify(wrong)
        wrong = deepcopy(shipment)
        wrong['service']['effects'].append({'kind': 'dispatch'})
        with self.assertRaises(ValueError):
            verify(wrong)
        wrong = deepcopy(shipment)
        wrong['workload']['steps'][0]['status'] = 409
        with self.assertRaises(ValueError):
            verify(wrong)

    def test_runtime_reports_remaining_package_versions(self):
        s3 = Mock()
        s3.head_object.return_value = {'Metadata': {'integration-run': 'id'}}
        case = SimpleNamespace(id='id', path=self.root)
        with patch.object(runtime, 'package_versions', return_value=[{'VersionId': 'version'}]), self.assertRaises(ValueError):
            runtime.remove_package(s3, {'Bucket': 'bucket'}, 'key', case, {'pending': False})
        s3.delete_object.assert_called_once_with(Bucket='bucket', Key='key', VersionId='version')

    def test_ambiguous_job_and_package_creation_cannot_pass_on_empty_lists(self):
        case = SimpleNamespace(id='id', path=self.root)
        with patch('run.time.monotonic', side_effect=[0, 100]), self.assertRaisesRegex(TimeoutError, 'Job creation'):
            eks.remove_job(Mock(return_value='{"items":[]}'), 'label=id', 'job', self.root)
        with patch('run.time.monotonic', side_effect=[0, 100]), patch.object(runtime, 'package_versions', return_value=[]), self.assertRaisesRegex(TimeoutError, 'Package upload'):
            runtime.remove_package(Mock(), {}, 'key', case, {'pending': True})

    def test_runtime_identity_is_required_even_when_role_deletion_is_confirmed(self):
        case = SimpleNamespace(id='id', path=self.root)
        cfn, iam = Mock(), Mock()
        iam.exceptions.NoSuchEntityException = LookupError
        iam.get_role.side_effect = LookupError()
        cfn.describe_stacks.side_effect = [{'Stacks': [{'Tags': [{'Key': 'BoxIntegrationRun', 'Value': 'id'}],
                        'StackId': 'stack'}]}, {'Stacks': [{'StackStatus': 'DELETE_COMPLETE'}]}]
        cfn.list_stack_resources.return_value = {'StackResourceSummaries': []}
        with self.assertRaisesRegex(ValueError, 'Missing the Runtime identity'):
            runtime.remove_stack(cfn, Mock(), iam, Mock(), {'name': 'test', 'execution_role': 'role'}, case)
        self.assertEqual(json.loads((self.root / 'stack-cleanup.json').read_text())['role'], 'absent')

    def test_stack_create_disposition_controls_the_absence_check(self):
        missing = ClientError({'Error': {'Code': 'ValidationError', 'Message': 'Stack does not exist'}}, 'DescribeStacks')
        for error_code, status, retries, definite in (('AccessDenied', 403, 0, True), ('ValidationError', 400, 0, True),
                ('RequestTimeout', 400, 0, False), ('InternalFailure', 500, 0, False), ('AccessDenied', 403, 1, False)):
            with self.subTest(error=error_code, retries=retries):
                case = Case(self.root / (error_code + str(retries)), False)
                stack = {'name': 'test-stack'}
                cfn = Mock()
                cfn.create_stack.side_effect = ClientError({'ResponseMetadata': {'HTTPStatusCode': status,
                    'RetryAttempts': retries}, 'Error': {'Code': error_code, 'Message': 'error'}}, 'CreateStack')
                cfn.describe_stacks.side_effect = missing
                def deploy(c):
                    c.track('stack', stack, lambda: runtime.remove_stack(cfn, None, None, None, stack, c))
                    runtime.create_stack(cfn, stack, c.id, {}, {})
                with patch('run.time.monotonic', side_effect=[0, 100]):
                    self.assertFalse(case.execute(deploy))
                self.assertEqual(case.record['deployment'], 'failed')
                self.assertEqual(case.record['cleanup'], 'passed' if definite else 'failed')
                cfn.describe_stacks.assert_called_once_with(StackName='test-stack')
                cfn.delete_stack.assert_not_called()
                if definite:
                    self.assertEqual(json.loads((case.path / 'stack-cleanup.json').read_text())['stack'], 'absent')

    def test_existing_stack_without_matching_ownership_is_preserved(self):
        case = SimpleNamespace(id='id', path=self.root)
        for rejected in (True, False):
            cfn = Mock()
            cfn.describe_stacks.return_value = {'Stacks': [{'Tags': [], 'StackId': 'other'}]}
            with self.assertRaises(ValueError):
                runtime.remove_stack(cfn, None, None, None, {'name': 'test', 'create_rejected': rejected}, case)
            cfn.delete_stack.assert_not_called()

    def test_stack_cleanup_requires_both_identities_and_survives_missing_diagnostics(self):
        case = SimpleNamespace(id='id', path=self.root)
        cfn = Mock()
        missing = ClientError({'Error': {'Code': 'ValidationError', 'Message': 'Stack does not exist'}}, 'DescribeStacks')
        cfn.describe_stacks.side_effect = [missing, {'Stacks': [{'Tags': [{'Key': 'BoxIntegrationRun', 'Value': 'id'}],
                                             'StackId': 'stack'}]}, {'Stacks': [{'StackStatus': 'DELETE_COMPLETE'}]}]
        cfn.list_stack_resources.return_value = {'StackResourceSummaries': []}
        cfn.describe_stack_events.side_effect = RuntimeError('event access denied')
        with patch('run.time.sleep'), self.assertRaisesRegex(ValueError, 'Missing the execution role identity'):
            runtime.remove_stack(cfn, Mock(), Mock(), Mock(), {'name': 'test'}, case)
        cfn.delete_stack.assert_called_once_with(StackName='stack')
        outcome = json.loads((self.root / 'stack-cleanup.json').read_text())
        self.assertIn('Stack diagnostics: event access denied', outcome['errors'])
        self.assertEqual(outcome['stack'], 'DELETE_COMPLETE')


if __name__ == '__main__':
    unittest.main()
