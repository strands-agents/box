"""Exercise the packaged Lambda HTTP contract without AWS credentials."""
import hashlib
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen
import zipfile

import lambda_microvm
from run import ROOT, load

builder = load('image_package', ROOT / 'integration/lambda-image/package.py')


class LambdaImageTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.build = self.root / 'box-core'
        self.build.mkdir()
        self.manifest = {'box_revision': 'a' * 40, 'files': {}}
        for name in ('box', 'strands-box-contain-trampoline', 'strands-box-sock-alias'):
            data = b'\x7fELF\x02\x01' + bytes(12) + b'\xb7\x00' + name.encode()
            (self.build / name).write_bytes(data)
            self.manifest['files']['box-core/' + name] = hashlib.sha256(data).hexdigest()
        (self.root / 'binary-manifest.json').write_text(json.dumps(self.manifest))
        self.archive = self.root / 'source.zip'

    def test_package_checks_helper_bytes_and_architecture_before_writing(self):
        helper = self.build / 'strands-box-sock-alias'
        original = helper.read_bytes()
        for data, reason in ((original + b'x', 'digest mismatch'), (bytes(len(original)), 'ARM64')):
            helper.write_bytes(data)
            with self.assertRaisesRegex(ValueError, reason):
                builder.package(self.root, self.archive)
            self.assertFalse(self.archive.exists())

    def test_failure_policy_written_for_negative_workload_only(self):
        practice = load('test_practice', ROOT / 'eks/app/practice.py')
        for negative in (True, False):
            work = self.root / str(negative)
            work.mkdir()
            with patch.object(practice.os, 'getuid', return_value=0), patch.object(practice.tempfile, 'mkdtemp', return_value=str(work)), patch.object(practice.subprocess, 'Popen', side_effect=OSError('stop before Box')):
                # The operator control runs before the Box process.
                with patch.object(practice.subprocess, 'run') as control:
                    control.return_value.returncode = 0
                    practice.run_demo(microvm=True, negative=negative)
            policy = (work / 'policy.dw').read_text()
            self.assertEqual('forbid(principal, action == Box::Action::"fs:write", resource)' in policy, negative)

    def test_packaged_app_serves_identity_and_accepts_one_fixed_workload(self):
        identity = builder.package(self.root, self.archive)
        files = self.root / 'image'
        with zipfile.ZipFile(self.archive) as archive:
            archive.extractall(files)
        practice = load('boxed_practice', files / 'practice.py')
        with patch.dict(sys.modules, practice=practice):
            app = load('lambda_app', files / 'app.py')
        practice.BOX = files / 'box-core/box'
        hooks = ThreadingHTTPServer(('127.0.0.1', 0), app.BuildHooks)
        self.addCleanup(hooks.server_close)
        hook_thread = threading.Thread(target=hooks.serve_forever)
        hook_thread.start()
        self.addCleanup(hook_thread.join)
        self.addCleanup(hooks.shutdown)
        for hook in ('ready', 'validate'):
            url = f'http://127.0.0.1:{hooks.server_port}/aws/lambda-microvms/runtime/v1/{hook}'
            with urlopen(Request(url, data=b'{}'), timeout=5) as response:
                self.assertEqual(response.status, 200)
        server = ThreadingHTTPServer(('127.0.0.1', 0), app.Handler)
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        url = 'http://127.0.0.1:' + str(server.server_port)

        def call(path, body=None):
            request = Request(url + path, data=None if body is None else json.dumps(body).encode())
            with urlopen(request, timeout=5) as response:
                return response.status, json.load(response)

        info = call('/info')[1]
        self.assertEqual(info['package'], identity)
        self.assertEqual(info['box_sha256'], self.manifest['files']['box-core/box'])
        practice.BOX.write_bytes(b'changed after packaging')
        changed = call('/info')[1]
        self.assertEqual(changed['package'], identity)
        self.assertNotEqual(changed['box_sha256'], identity['binary_sha256'])
        with self.assertRaises(HTTPError) as bad:
            call('/demo', {'negative': 'false'})
        self.assertEqual(bad.exception.code, 400)
        for negative in (False, True):
            with self.subTest(negative=negative):
                practice.STATE.clear()
                done = threading.Event()
                def exercise(*, microvm, negative):
                    with practice.LOCK:
                        practice.STATE.update(status='complete', received=[microvm, negative])
                    done.set()
                with patch.object(practice, 'run_demo', side_effect=exercise):
                    self.assertEqual(call('/demo', {'negative': negative}), (202, {'status': 'running'}))
                    self.assertTrue(done.wait(5))
                receipt = call('/demo')[1]
                self.assertEqual(receipt['received'], [True, negative])
                with self.assertRaises((ValueError, KeyError)):
                    lambda_microvm.verify(receipt, negative)
                with self.assertRaises(HTTPError) as repeated:
                    call('/demo', {'negative': negative})
                self.assertEqual(repeated.exception.code, 409)
