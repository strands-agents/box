import os
import re
import unittest
from fnmatch import fnmatchcase
from pathlib import Path
from urllib.error import HTTPError
from unittest.mock import Mock, call, patch

import apply_maintainer_request as worker


class TestWorkflow(unittest.TestCase):
    def test_worker_changes_trigger_read_only_preview(self):
        path = Path(__file__).resolve().parents[1] / '.github/workflows/review-queue.yml'
        workflow = path.read_text()
        filters = workflow.split('  pull_request:\n', 1)[1].split('  schedule:\n', 1)[0]
        patterns = re.findall(r'^      - (.+)$', filters, re.MULTILINE)
        for changed in ('.github/workflows/review-queue.yml', '.github/workflows/maintainer-writes.yml',
                        'scripts/apply_maintainer_request.py', 'scripts/test_apply_maintainer_request.py'):
            with self.subTest(changed=changed):
                self.assertTrue(any(fnmatchcase(changed, pattern) for pattern in patterns))
        preview = workflow.split('  preview:\n', 1)[1].split('\n  deliver:', 1)[0]
        self.assertIn("if: github.event_name == 'pull_request'", preview)
        self.assertNotIn(': write', preview)
        self.assertIn('working-directory: scripts\n        run: python3 -m unittest test_apply_maintainer_request', preview)


class TestGitHubWrites(unittest.TestCase):
    request = {'action': 'label', 'number': 23, 'request_id': 'a' * 64, 'lease': 'b' * 32,
               'value': 'needs/docs'}
    marker = '<!-- box-maintainer-request:' + request['request_id'] + ' -->'

    def test_label_lookup_and_retry(self):
        api = Mock(side_effect=[{'labels': []}, {'name': 'Needs/Docs'}, {},
                                {'labels': [{'name': 'Needs/Docs'}]}, {'name': 'Needs/Docs'}])
        for _ in range(2):
            self.assertEqual(worker.apply(self.request, api), 'applied')
        reads = [call('/issues/23'), call('/labels/needs%2Fdocs')]
        self.assertEqual(api.call_args_list, reads + [call('/issues/23/labels', {'labels': ['Needs/Docs']})] + reads)

    def test_failed_finish_retries_without_duplicating_comment(self):
        request = dict(self.request, action='comment', requester_login='verified-dev', value='Please ask @another-dev.')
        retry = dict(request, lease='c' * 32, requester_login='renamed-dev')
        foreign = {'user': {'login': 'someone-else'}, 'body': self.marker}
        other_request = {'user': {'login': 'github-actions[bot]'}, 'body': self.marker.replace('a' * 64, 'd' * 64)}
        prior = [foreign, other_request, {'user': None, 'body': self.marker}]
        body = 'Requested by @verified-dev via Slack.\n\nPlease ask @another-dev.\n\n' + self.marker
        existing = {'user': {'login': 'github-actions[bot]'}, 'body': body}
        api = Mock(side_effect=[{'pull_request': {}}, prior, {}, {'pull_request': {}}, [foreign] * 100, [existing], {}])
        broker = Mock(side_effect=[{'request': request}, RuntimeError('completion failed'),
                                   {'request': retry}, {'ok': True}, {'request': None}])
        with patch.object(worker, 'github', api), patch.object(worker, 'broker', broker):
            with self.assertRaisesRegex(RuntimeError, 'completion failed'):
                worker.main()
            worker.main()
        reads = [call('/issues/23'), call('/issues/23/comments?per_page=100&page=1')]
        self.assertEqual(api.call_args_list, reads + [call('/issues/23/comments', {'body': body})]
                         + reads + [call('/issues/23/comments?per_page=100&page=2')])
        finish = {'op': 'finish', 'request_id': request['request_id'], 'lease': request['lease'], 'outcome': 'applied'}
        claim = call({'op': 'claim'})
        self.assertEqual(broker.call_args_list, [claim, call(finish), claim, call(dict(finish, lease=retry['lease'])), claim])

    def test_comment_without_usable_attribution_stays_queued(self):
        for login in (None, '', 42, 'name\nanother', 'team/name', '@someone', 'a' * 40):
            request = dict(self.request, action='comment')
            if login is not None:
                request['requester_login'] = login
            with self.subTest(login=login), patch.object(worker, 'github') as api, \
                    patch.object(worker, 'broker', return_value={'request': request}) as broker:
                with self.assertRaisesRegex(RuntimeError, 'valid GitHub login'):
                    worker.main()
                api.assert_not_called()
                broker.assert_called_once_with({'op': 'claim'})

    def test_invalid_targets_and_arguments(self):
        for values, item in [({'action': 'comment'}, {}), ({}, {'pull_request': {}}),
                             ({'value': 'x' * 51}, {}), ({'value': 'a\nb'}, {}),
                             ({'action': 'comment', 'value': 'x' * 4001}, {'pull_request': {}})]:
            with self.subTest(values=values):
                api = Mock(return_value=item)
                self.assertEqual(worker.apply(dict(self.request, requester_login='verified-dev', **values), api), 'invalid')
                self.assertEqual(api.call_args_list, [call('/issues/23')])
        for values in [{'action': 'merge'}, {'number': 0}, {'number': 10**9}, {'number': True},
                       {'number': None}, {'value': ' '}, {'value': None}]:
            with self.subTest(values=values):
                api = Mock()
                self.assertEqual(worker.apply(dict(self.request, **values), api), 'invalid')
                api.assert_not_called()

    def test_unusable_claim_stops_before_github(self):
        for key in ('lease', 'request_id'):
            for value in (None, '', 'wrong'):
                request = self.request.copy()
                if value is None:
                    del request[key]
                else:
                    request[key] = value
                with self.subTest(key=key, value=value), patch.object(worker, 'github') as api, \
                        patch.object(worker, 'broker', return_value={'request': request}) as broker:
                    with self.assertRaisesRegex(RuntimeError, 'invalid claim'):
                        worker.main()
                    api.assert_not_called()
                    broker.assert_called_once_with({'op': 'claim'})

    def test_missing_argument_completes_as_invalid(self):
        request = self.request.copy()
        del request['number']
        with patch.object(worker, 'github') as api, \
                patch.object(worker, 'broker', side_effect=[{'request': request}, {'ok': True}, {'request': None}]) as broker:
            worker.main()
            api.assert_not_called()
            self.assertEqual(broker.call_args_list[1], call({'op': 'finish', 'request_id': request['request_id'],
                                                             'lease': request['lease'], 'outcome': 'invalid'}))

    def test_github_errors_finish_only_permanent_targets(self):
        for code in (301, 404, 410, 403, 422, 429, 500):
            error = HTTPError('https://api.github.com', code, 'error', {}, None)
            replies = [{'request': self.request}, {'ok': True}, {'request': None}]
            with self.subTest(code=code), patch.object(worker, 'github', side_effect=error) as api, \
                    patch.object(worker, 'broker', side_effect=replies) as broker:
                if code in (301, 404, 410):
                    worker.main()
                    finish = {'op': 'finish', 'request_id': self.request['request_id'],
                              'lease': self.request['lease'], 'outcome': 'invalid'}
                    self.assertEqual(broker.call_args_list, [call({'op': 'claim'}), call(finish), call({'op': 'claim'})])
                else:
                    with self.assertRaisesRegex(RuntimeError, str(code)):
                        worker.main()
                    broker.assert_called_once_with({'op': 'claim'})
                api.assert_called_once_with('/issues/23')

    def test_failed_broker_does_not_log_lease(self):
        event = {'op': 'finish', 'lease': self.request['lease']}
        with patch.dict(os.environ, BOX_WRITE_BROKER='example-function'), \
                patch.object(worker.subprocess, 'run', return_value=Mock(returncode=1)) as invoke:
            with self.assertRaisesRegex(RuntimeError, '^The maintainer request broker failed$'):
                worker.broker(event)
            self.assertFalse(invoke.call_args.kwargs.get('check'))
            self.assertTrue(invoke.call_args.kwargs['capture_output'])
