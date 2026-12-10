import base64
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest

SCRIPT = Path(__file__).with_name('upstream-sync.sh')
SOURCE = 'strands-agents/box'
COPY = 'someone/box-copy'


def git(*args, cwd=None, env=None):
    return subprocess.run(
        ['git', *args], cwd=cwd, env=env, check=True, capture_output=True, text=True
    ).stdout.strip()


class UpstreamSyncTest(unittest.TestCase):
    copy_name = COPY

    def setUp(self):
        self.tmp = TemporaryDirectory()
        root = Path(self.tmp.name)
        self.server = root / 'server'
        self.source = self.server / f'{SOURCE}.git'
        self.copy = self.server / f'{self.copy_name}.git'
        for bare in (self.source, self.copy):
            bare.mkdir(parents=True)
            git('init', '-q', '--bare', '-b', 'main', str(bare))
        self.work = root / 'work'
        git('init', '-q', '-b', 'main', str(self.work))
        git('config', 'user.email', 'test@example.com', cwd=self.work)
        git('config', 'user.name', 'test', cwd=self.work)
        git('remote', 'add', 'source', str(self.source), cwd=self.work)
        self.log = root / 'git-argv.log'
        self.bin = root / 'bin'
        self.bin.mkdir()
        wrapper = self.bin / 'git'
        wrapper.write_text(
            '#!/bin/sh\n'
            f'printf "%s\\037" "$@" >> "{self.log}"\n'
            f'printf "\\n" >> "{self.log}"\n'
            f'exec "{shutil.which("git")}" "$@"\n'
        )
        wrapper.chmod(0o755)
        self.commit('first')
        git('tag', '-a', 'v0.1.0', '-m', 'v0.1.0', cwd=self.work)
        self.publish()

    def tearDown(self):
        self.tmp.cleanup()

    def commit(self, name):
        (self.work / name).write_text(name)
        git('add', name, cwd=self.work)
        git('commit', '-q', '-m', name, cwd=self.work)
        return git('rev-parse', 'HEAD', cwd=self.work)

    def publish(self):
        git('push', '-q', '--follow-tags', 'source', 'main', cwd=self.work)

    def run_sync(self, source=SOURCE, token=None):
        env = {
            'PATH': f"{self.bin}{os.pathsep}{os.environ['PATH']}",
            'HOME': self.tmp.name,
            'GIT_CONFIG_NOSYSTEM': '1',
            'GITHUB_SERVER_URL': f'file://{self.server}',
            'GITHUB_REPOSITORY': self.copy_name,
            'GITHUB_TOKEN': 'github-token',
            'UPSTREAM_SYNC_SOURCE': source,
        }
        if token:
            env['UPSTREAM_SYNC_TOKEN'] = token
        return subprocess.run(
            ['bash', str(SCRIPT)], env=env, capture_output=True, text=True
        )

    def copy_ref(self, ref):
        return subprocess.run(
            ['git', '--git-dir', str(self.copy), 'rev-parse', '--verify', '-q', ref],
            capture_output=True,
            text=True,
        ).stdout.strip()

    def reject_pushes(self, message):
        hook = self.copy / 'hooks' / 'pre-receive'
        hook.write_text(f'#!/bin/sh\necho "{message}" >&2\nexit 1\n')
        hook.chmod(0o755)

    def git_calls(self):
        return [line.split('\x1f')[:-1] for line in self.log.read_text().splitlines()]

    def headers_for(self, url):
        calls = [call for call in self.git_calls() if url in call]
        self.assertTrue(calls, url)
        return [
            [arg for arg in call if 'extraheader' in arg.lower()] for call in calls
        ]

    def test_empty_copy_gets_main_and_tags(self):
        result = self.run_sync()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.copy_ref('main'), git('rev-parse', 'main', cwd=self.work))
        self.assertEqual(self.copy_ref('v0.1.0'), git('rev-parse', 'v0.1.0', cwd=self.work))

    def test_second_run_changes_nothing(self):
        self.run_sync()
        result = self.run_sync()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Already in sync', result.stdout)

    def test_fast_forwards_main_and_adds_new_tags(self):
        self.run_sync()
        head = self.commit('second')
        git('tag', 'v0.2.0', cwd=self.work)
        self.publish()
        git('push', '-q', 'source', 'v0.2.0', cwd=self.work)
        result = self.run_sync()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.copy_ref('main'), head)
        self.assertEqual(self.copy_ref('v0.2.0'), head)

    def test_refuses_a_copy_with_its_own_commits_on_main(self):
        self.run_sync()
        git('push', '-q', str(self.copy), 'main', cwd=self.work)
        local = self.commit('copy-only')
        git('push', '-q', str(self.copy), 'main', cwd=self.work)
        git('reset', '-q', '--hard', 'HEAD~1', cwd=self.work)
        self.commit('upstream-only')
        self.publish()
        result = self.run_sync()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('only fast-forwards', result.stdout)
        self.assertEqual(self.copy_ref('main'), local)

    def test_refuses_a_moved_tag_and_pushes_nothing(self):
        self.run_sync()
        old = self.copy_ref('main')
        self.commit('second')
        git('tag', '-f', '-a', 'v0.1.0', '-m', 'moved', cwd=self.work)
        git('push', '-q', '-f', 'source', 'main', 'v0.1.0', cwd=self.work)
        result = self.run_sync()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('v0.1.0', result.stdout)
        self.assertEqual(self.copy_ref('main'), old)

    def test_refuses_to_sync_a_repository_with_itself(self):
        result = self.run_sync(source=self.copy_name.upper())
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('names this repository', result.stdout)
        self.assertEqual(self.copy_ref('main'), '')

    def test_refuses_a_source_that_is_not_owner_and_name(self):
        for source in ('box', 'a/b/c', 'a/b c', '../x', 'a/..', 'a_b/c'):
            with self.subTest(source=source):
                result = self.run_sync(source=source)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('must be owner/name', result.stdout)

    def test_workflow_refusal_without_a_token_names_the_secret(self):
        self.reject_pushes('refusing to allow a GitHub App to create or update workflow')
        result = self.run_sync()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Add an UPSTREAM_SYNC_TOKEN secret', result.stdout)

    def test_workflow_refusal_with_a_token_does_not_blame_the_missing_secret(self):
        self.reject_pushes('refusing to allow a GitHub App to create or update workflow')
        result = self.run_sync(token='sync-token')
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('Add an UPSTREAM_SYNC_TOKEN secret', result.stdout)
        self.assertIn('with UPSTREAM_SYNC_TOKEN was refused', result.stdout)

    def test_ruleset_refusal_names_the_bypass(self):
        self.reject_pushes('GH013: Repository rule violations found for refs/heads/main.')
        result = self.run_sync()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Add an UPSTREAM_SYNC_TOKEN secret whose owner can bypass it', result.stdout)
        self.assertNotIn('changed workflow files', result.stdout)

    def test_ruleset_refusal_with_a_token_names_that_token(self):
        self.reject_pushes('GH013: Repository rule violations found for refs/heads/main.')
        result = self.run_sync(token='sync-token')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('owner of UPSTREAM_SYNC_TOKEN bypass it', result.stdout)

    def test_a_refused_tag_keeps_main_unchanged(self):
        self.run_sync()
        old = self.copy_ref('main')
        self.commit('second')
        git('tag', 'v0.2.0', cwd=self.work)
        self.publish()
        git('push', '-q', 'source', 'v0.2.0', cwd=self.work)
        hook = self.copy / 'hooks' / 'update'
        hook.write_text('#!/bin/sh\ncase "$1" in refs/tags/*) exit 1;; esac\n')
        hook.chmod(0o755)
        result = self.run_sync()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.copy_ref('main'), old)

    def test_credential_goes_only_to_the_copy(self):
        for token, expected in ((None, 'github-token'), ('sync-token', 'sync-token')):
            with self.subTest(token=token):
                self.log.write_text('')
                self.copy_ref_reset()
                result = self.run_sync(token=token)
                self.assertEqual(result.returncode, 0, result.stderr)
                basic = base64.b64encode(f'x-access-token:{expected}'.encode()).decode()
                for headers in self.headers_for(f'file://{self.copy}'):
                    self.assertEqual(
                        headers,
                        [f'http.file://{self.copy}.extraheader=AUTHORIZATION: basic {basic}'],
                    )
                for headers in self.headers_for(f'file://{self.source}'):
                    self.assertEqual(headers, [])

    def copy_ref_reset(self):
        shutil.rmtree(self.copy)
        self.copy.mkdir(parents=True)
        git('init', '-q', '--bare', '-b', 'main', str(self.copy))


class WorkflowNamedCopyTest(UpstreamSyncTest):
    """A copy whose name contains "workflow" must not read every refusal as a workflow-file refusal."""

    copy_name = 'someone/box-workflows'


if __name__ == '__main__':
    unittest.main()
