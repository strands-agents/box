"""Check that a snapshot only reports revisions that still need review."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from review_readiness import review_evidence, strandly_evidence
import collect_review_queue as queue
from review_publication import WORKFLOW, candidate_runs, parser_review_head


class ReviewQueueTests(unittest.TestCase):
    def approval_review(self, login, when='2026-12-09T13:00:00Z', state='APPROVED', kind='User'):
        return {'state': state, 'submittedAt': when, 'author': {'login': login, '__typename': kind}}

    def connection(self, nodes, next_cursor=None):
        return {'nodes': nodes, 'pageInfo': {'hasNextPage': next_cursor is not None, 'endCursor': next_cursor}}

    def approval_pr(self, number, reviews, **changes):
        return dict({'id': 'PR_id', 'number': number, 'author': {'login': 'author'}, 'state': 'OPEN',
                     'updatedAt': '2026-12-09T14:59:00Z', 'mergedAt': None, 'reviewDecision': 'APPROVED',
                     'reviews': self.connection(reviews)}, **changes)

    def github_page(self, data):
        return subprocess.CompletedProcess('gh', 0, json.dumps({'data': data}), '')

    def test_report_credits_use_latest_human_writer_opinions_across_pages(self):
        review = self.approval_review
        pr = self.approval_pr
        start = queue.epoch('2026-12-09T13:00:00Z')
        opinions = [review('ada'), review('author'), review('strandly-the-agent'), review('strandly-box'),
                    review('old', '2026-12-09T12:59:59Z'), review('bot', kind='Bot'),
                    review('comment', state='COMMENTED'), review('former', state='DISMISSED')]
        first = pr(1, [])
        first['reviews'] = self.connection(opinions, 'opinions-2')
        blocked = [pr(2, [review('lee')], reviewDecision='REVIEW_REQUIRED'),
                   pr(3, [review('lee')], reviewDecision='CHANGES_REQUESTED'),
                   pr(4, [review('lee'), review('lin', state='CHANGES_REQUESTED')])]
        merge_time = '2026-12-09T14:00:00Z'
        merged = pr(5, [review('lin', merge_time), review('late', '2026-12-09T14:00:01Z')],
                    state='MERGED', mergedAt=merge_time)
        pages = [dict(repository={'pullRequests': self.connection([first], 'prs-2')}),
                 dict(node={'page': self.connection([review('second')])}),
                 dict(repository={'pullRequests': self.connection(blocked, 'prs-3')}),
                 dict(repository={'pullRequests': self.connection([merged, pr(6, [], updatedAt='2026-12-09T12:59:59Z')], 'unused')})]
        with patch.object(queue, 'gh', side_effect=[self.github_page(page) for page in pages]) as gh:
            result = queue.report_approvals(start + 7200)
        self.assertEqual(result, {'1': {'merged': False, 'reviewers': {'ada': start, 'second': start}},
                                  '5': {'merged': True, 'reviewers': {'lin': start + 3600}}})
        first_request, opinions_request, second_request, third_request = [call.args for call in gh.call_args_list]
        query = next(arg for arg in first_request if arg.startswith('query='))
        self.assertIn('states:[OPEN,MERGED]', query)
        self.assertIn('field:UPDATED_AT,direction:DESC', query)
        self.assertIn('latestOpinionatedReviews(first:100,writersOnly:true)', query)
        self.assertIn('latestOpinionatedReviews(first:100,writersOnly:true,after:$cursor)', ' '.join(opinions_request))
        self.assertIn('cursor=opinions-2', opinions_request)
        self.assertIn('after=prs-2', second_request)
        self.assertIn('after=prs-3', third_request)

    def test_summer_report_starts_at_five_pacific_and_spans_midnight(self):
        for observed in ('2026-07-02T12:00:00Z', '2026-07-03T11:59:59Z'):
            first = '2026-07-02T12:00:00Z'
            pr = self.approval_pr(8, [self.approval_review('ada', first),
                                      self.approval_review('earlier', '2026-07-02T11:59:59Z')], updatedAt=first)
            page = self.github_page(dict(repository={'pullRequests': self.connection([pr])}))
            with self.subTest(observed=observed), patch.object(queue, 'gh', return_value=page):
                self.assertEqual(queue.report_approvals(queue.epoch(observed)),
                                 {'8': {'merged': False, 'reviewers': {'ada': queue.epoch(first)}}})

    def test_changes_after_observation_require_a_new_snapshot(self):
        after = '2026-12-09T15:00:01Z'
        review = self.approval_review('ada')
        for pr in (self.approval_pr(1, [review], state='MERGED', mergedAt=after),
                   self.approval_pr(1, [self.approval_review('ada', after)]),
                   self.approval_pr(1, [], updatedAt=after, reviewDecision='CHANGES_REQUESTED')):
            page = self.github_page(dict(repository={'pullRequests': self.connection([pr])}))
            with self.subTest(pr=pr), patch.object(queue, 'gh', return_value=page), self.assertRaises(queue.SnapshotChanged):
                queue.report_approvals(queue.epoch('2026-12-09T15:00:00Z'))

    def test_collector_writes_credit_after_retry_and_checks_preview(self):
        evidence = {'8': {'merged': False, 'reviewers': {'ada': 11}}}
        base = dict(repository=queue.REPO, rows=[], open_numbers=[8], blocked_numbers=[8], waiting=[])
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'snapshot.json'
            with patch('sys.argv', ['collector', str(output)]), patch('builtins.print'), \
                    patch.object(queue, 'collect', side_effect=[dict(base, observed=10), dict(base, observed=11)]), \
                    patch.object(queue, 'report_approvals', side_effect=[queue.SnapshotChanged(), evidence]) as fetch:
                queue.main()
            self.assertEqual([call.args for call in fetch.call_args_list], [(10,), (11,)])
            snapshot = json.loads(output.read_text())
            self.assertEqual(snapshot, dict(base, approvals=evidence, observed=11, preview=True))
            queue.verify_preview(snapshot, dict(base, approvals=evidence))
            for mismatch in (base, dict(base, approvals={}), dict(base, approvals={'8': dict(merged=True, reviewers={'ada': 11})})):
                with self.subTest(mismatch=mismatch), self.assertRaisesRegex(ValueError, 'reviewer credit'):
                    queue.verify_preview(snapshot, mismatch)
            queue.verify_preview(base, base)

    def test_only_the_trusted_review_workflow_can_supply_a_run_by_id(self):
        when = '2026-12-02T18:55:39Z'
        run = dict(id=9, path=f'.github/workflows/{WORKFLOW}', head_branch='main',
                   event='workflow_dispatch', head_repository={'full_name': queue.REPO})
        def response(body):
            return subprocess.CompletedProcess('gh', 0, json.dumps(body), '')
        for change in ({}, {'path': '.github/workflows/other.yml'}, {'head_branch': 'other'},
                       {'event': 'pull_request'}, {'head_repository': {'full_name': 'fork/project'}}):
            with patch.object(queue, 'gh', side_effect=[response(dict(run, **change)), response([{'workflow_runs': []}])]) as api:
                self.assertEqual(list(candidate_runs(api, when, ('9', '9'))), [] if change else [run])
                self.assertIn(f'repos/{queue.REPO}/actions/runs/9', api.call_args_list[0].args)

    def test_real_issue_comment_assessments_need_a_verified_current_revision(self):
        head = 'e3cab9c' + '7' * 33
        comment = {'author': {'login': 'github-actions', '__typename': 'Bot'}, 'createdAt': 'now'}
        for text in ('Approve', 'Approve (re-review of `e3cab9c`)',
                     'Approve (reviewed head `e3cab9c`, the changes since `943aa5b5`)',
                     'Approve (comment only; nothing blocks the merge)',
                     'Approve, with one non-blocking inline suggestion.', 'Approve (no blocking findings)',
                     'Approve (pending maintainer interface approval)', 'Approve (as a comment; no remaining findings)',
                     'Approve from the review side.', 'Approve. Tests cover what happens if the file is missing.',
                     'Approve (re-review at e3cab9c), pending the maintainer approval'):
            event = dict(comment, body='**Assessment**: ' + text)
            with self.subTest(text=text):
                self.assertEqual(strandly_evidence([event], head, lambda e: head), ('', 'now'))
                self.assertEqual(strandly_evidence([event], 'a' * 40, lambda e: head)[0],
                                 'Waiting for Strandly on this commit')
                self.assertEqual(strandly_evidence([event], head)[0], 'Strandly assessment needs verification')
        for text in ('Approve-leaning', 'Approve if fixed', 'Approve (only if tests pass)',
                     'Approve (reviewed head e3cab9c), pending a fix for the failing test.',
                     'Approve (no blocking findings) if tests pass', 'Request Changes', 'Comment',
                     'Approve (reviewed head `1234567`)'):
            later = dict(comment, body='**Assessment**: ' + text)
            self.assertTrue(strandly_evidence([event, later], head, lambda e: head)[0], text)
        for author in ({'login': 'contributor'}, {'login': 'github-actions', '__typename': 'User'}):
            self.assertTrue(strandly_evidence([dict(event, author=author)], head, lambda e: head)[0])
        self.assertTrue(strandly_evidence([dict(event, lastEditedAt='later')], head, lambda e: head)[0])

    def test_scoped_legacy_verdict_asks_for_a_new_review(self):
        event = dict(author={'login': 'github-actions', '__typename': 'Bot'}, createdAt='now')
        for heading in ('Approve for the first decision (re-review at `aafd71a`), with one non-blocking comment.',
                        'Approve for the tool-listing decision (re-review at `9715d9f`).'):
            review = dict(event, body='**Assessment**: ' + heading)
            self.assertEqual(strandly_evidence([review], 'a' * 40, lambda e: 'a' * 40),
                             ('Unclear Strandly verdict. Rerun /strands review', None))
        request = dict(event, body='**Assessment**: Request Changes')
        self.assertEqual(strandly_evidence([request], 'a' * 40)[0], 'Waiting for Strandly clearance')

    def test_only_unresolved_explicit_human_blockers_hold_an_approved_revision(self):
        event = {'author': {'login': 'strandly-the-agent'}, 'state': 'APPROVED', 'commit': {'oid': 'current'}}
        comment = {'author': {'login': 'alice', '__typename': 'User'}, 'body': '**Blocking:** please fix'}
        thread = {'isResolved': False, 'comments': {'nodes': [comment], 'pageInfo': {'hasNextPage': False}}}
        history = {'headRefOid': 'current', 'assessments': {'nodes': [event]},
                   'reviewThreads': {'nodes': [thread], 'pageInfo': {'hasNextPage': False}}}
        self.assertEqual(review_evidence(history)[0], 'Human marked a discussion blocking')
        for prefix in ('[blocking]', 'Blocker:', '**Important** (blocking):', '**Critical** (blocking):',
                       '**Suggestion** (blocking):'):
            comment['body'] = prefix + ' please fix'
            self.assertEqual(review_evidence(history)[0], 'Human marked a discussion blocking')
        thread['isResolved'] = True
        self.assertEqual(review_evidence(history)[0], '')
        thread['isResolved'] = False
        comment['body'] = '**Important** (non-blocking): please consider this'
        self.assertEqual(review_evidence(history)[0], '')
        comment['body'] = 'The previous review used **Suggestion** (blocking): as an example.'
        self.assertEqual(review_evidence(history)[0], '')

    def test_collect_reports_only_current_mergeable_pull_requests_with_passing_checks(self):
        prs = {n: dict(number=n, headRefOid="head", baseRefName="main", isDraft=False,
                       mergeable="MERGEABLE", reviewDecision="REVIEW_REQUIRED") for n in range(1, 12)}
        prs[6]["isDraft"] = True
        prs[7]["mergeable"] = "CONFLICTING"
        prs[8]["reviewDecision"] = "CHANGES_REQUESTED"
        prs[9]["mergeable"] = "UNKNOWN"
        for number in (2, 6, 7, 10, 11):
            prs[number]["reviewDecision"] = None
            prs[number]["latestOpinionatedReviews"] = {"nodes": [], "pageInfo": {"hasNextPage": False}}
        histories = []

        def respond(*args, **kwargs):
            if "--paginate" in args:
                nodes = list(prs.values())
                value = [{"data": {"repository": {"pullRequests": {"nodes": page}}}}
                         for page in (nodes[:5], nodes[5:])]
            elif args[:2] == ("pr", "checks"):
                self.assertIn("--required", args)
                n = int(args[2])
                bucket = {2: "fail", 3: "pending"}.get(n, "pass")
                value = [{"name": name, "completedAt": None if n == 5 else "time", "bucket": bucket}
                         for name in ("lint", "build")]
                if n == 10:
                    value = []
            else:
                n = int(args[-1].split("=")[1])
                histories.append(n)
                history = dict(prs[n], headRefOid="stale" if n == 4 else "head")
                history['assessments'] = {'nodes': [{'state': 'APPROVED', 'author': {'login': 'strandly-the-agent'}, 'commit': {'oid': 'head'}}]}
                history['reviewThreads'] = {'nodes': [], 'pageInfo': {'hasNextPage': False}}
                value = {"data": {"repository": {"pullRequest": history}}}
            return subprocess.CompletedProcess("gh", 0, json.dumps(value), "")

        with patch.object(queue, "gh", side_effect=respond), patch.object(queue.time, "sleep") as retry:
            snapshot = queue.collect()
        retry.assert_called_once()
        self.assertEqual(snapshot["rows"], [
            {"history": prs[n], "checks": [["build", "time"], ["lint", "time"]]} for n in (1, 11)
        ])
        self.assertEqual(snapshot["open_numbers"], list(prs))
        self.assertEqual(snapshot["blocked_numbers"], [2, 3, 6, 7, 8])
        waiting = {row["number"]: row["reason"] for row in snapshot["waiting"]}
        self.assertEqual(waiting[6], "Draft")
        self.assertEqual(waiting[7], "Merge conflict")
        self.assertEqual(waiting[2], "Required checks failed or skipped")
        self.assertEqual(len(snapshot['waiting']), len(waiting))
        self.assertEqual(set(waiting), set(prs) - {1, 11})
        self.assertCountEqual(histories, [1, 4, 9, 11, 1, 11])

    def test_missing_overall_decision_uses_latest_writer_reviews_on_both_scans(self):
        def opinions(states, next_cursor=None):
            return {"nodes": [{"state": state} for state in states],
                    "pageInfo": {"hasNextPage": bool(next_cursor), "endCursor": next_cursor}}

        def pr(number, states, *, decision=None, next_cursor=None):
            return dict(number=number, headRefOid="head", baseRefName="main", isDraft=False, mergeable="MERGEABLE",
                        reviewDecision=decision, latestOpinionatedReviews=opinions(states, next_cursor))

        before = [pr(1, ["APPROVED"]), pr(2, ["CHANGES_REQUESTED"]), pr(3, ["DISMISSED", "COMMENTED"]),
                  pr(4, ["APPROVED"], decision="REVIEW_REQUIRED"), pr(5, []),
                  pr(6, ["DISMISSED"], next_cursor="next"), pr(7, ["DISMISSED"], next_cursor="a")]
        scans = iter([before, [*before[:4], pr(5, ["APPROVED"]), *before[5:]]])
        expected_pages = iter([(6, "next", opinions(["APPROVED"])),
                               (7, "a", opinions(["DISMISSED"], "b")), (7, "b", opinions([]))] * 2)

        def respond(*args):
            query = next(arg for arg in args if arg.startswith("query="))
            self.assertIn("writersOnly:true", "".join(query.split()))
            if "--paginate" in args:
                value = [{"data": {"repository": {"pullRequests": {"nodes": next(scans)}}}}]
            else:
                number, cursor, page = next(expected_pages)
                self.assertIn(f"number={number}", args)
                self.assertIn(f"cursor={cursor}", args)
                self.assertIn("after:$cursor", "".join(query.split()))
                value = {"data": {"repository": {"pullRequest": {"latestOpinionatedReviews": page}}}}
            return subprocess.CompletedProcess("gh", 0, json.dumps(value), "")

        with patch.object(queue, "gh", side_effect=respond), \
                patch.object(queue, "required_checks", return_value={"checks": [["build", "time"]]}), \
                patch.object(queue, "check_candidate", side_effect=lambda item: {"history": {"number": item["number"]}, "checks": [["build", "time"]]}) as checks:
            snapshot = queue.collect()
        self.assertIsNone(next(expected_pages, None))
        self.assertCountEqual([call.args[0]["number"] for call in checks.call_args_list], [3, 4, 5, 7, 3, 4, 7])
        self.assertEqual([row["history"]["number"] for row in snapshot["rows"]], [3, 4, 7])
        self.assertEqual(snapshot["blocked_numbers"], [1, 2, 5, 6])

    def test_preview_matches_the_desktop_format_and_rejects_missing_or_changed_results(self):
        numbers = {"open_numbers": [1, 2], "blocked_numbers": [2]}
        checks = [["build", "today"]]
        snapshot = dict(numbers, rows=[{"history": {"number": 1}, "checks": checks}])
        preview = dict(numbers, rows=[{"number": 1, "checks": checks}])
        queue.verify_preview(snapshot, preview)
        with self.assertRaises(ValueError):
            queue.verify_preview(dict(snapshot, waiting=[]), preview)
        for invalid in ({"status": "posted"}, dict(preview, rows=None), dict(preview, rows=[]),
                        dict(preview, rows=[{"number": 1, "checks": [["build", "yesterday"]]}]),
                        dict(preview, open_numbers=[]), dict(preview, blocked_numbers=[])):
            with self.subTest(invalid=invalid), self.assertRaises((KeyError, ValueError)):
                queue.verify_preview(snapshot, invalid)

    def test_delivery_publishes_only_after_the_receiver_verifies_the_same_snapshot(self):
        repo = Path(__file__).resolve().parents[1]
        checks = [['CI Gate', 'now']]
        history = dict(number=1, headRefOid='current', baseRefName='main')
        waiting = [dict(number=2, reason='Draft')]
        snapshot = dict(rows=[dict(history=history, checks=checks)], open_numbers=[1, 2], blocked_numbers=[2],
                        preview=True, repository=queue.REPO, waiting=waiting)
        ready = dict(number=1, head='current', base='main', checks=checks)
        preview = dict(snapshot, rows=[ready])
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            (tmp / 'review-queue.json').write_text(json.dumps(snapshot))
            aws = tmp / 'aws'
            aws.write_text('''#!/usr/bin/env python3
import json, os, pathlib, sys
root = pathlib.Path(os.environ['RUNNER_TEMP'])
payload = json.loads(pathlib.Path(sys.argv[sys.argv.index('--payload') + 1][8:]).read_text())
with (root / 'calls').open('a') as f:
    print(json.dumps(payload), file=f)
response = (root / 'preview').read_text() if payload['preview'] else '{"status": "updated"}'
pathlib.Path(sys.argv[-1]).write_text(response)
print('{"StatusCode": 200}')
''')
            aws.chmod(0o755)
            for mode, returned, ok, count in (
                    ('false', preview, True, 1), ('true', preview, True, 2),
                    ('true', dict(preview, waiting=[dict(number=2, reason='Other')]), False, 1),
                    ('true', dict(preview, rows=[dict(ready, head='old')]), False, 1)):
                with self.subTest(mode=mode, returned=returned):
                    (tmp / 'calls').write_text('')
                    (tmp / 'preview').write_text(json.dumps(returned))
                    env = dict(os.environ, RUNNER_TEMP=directory, PUBLISHER='test', PUBLISH=mode,
                               PATH=directory + os.pathsep + os.environ['PATH'])
                    result = subprocess.run(['bash', 'scripts/deliver_review_queue.sh'], env=env, cwd=repo,
                                            capture_output=True, text=True)
                    self.assertEqual(result.returncode == 0, ok, result.stderr)
                    calls = [json.loads(line) for line in (tmp / 'calls').read_text().splitlines()]
                    self.assertEqual(calls, [snapshot, dict(snapshot, preview=False)][:count])

    def test_changed_or_blocked_heads_are_not_ready(self):
        pr = dict(headRefOid="head", baseRefName="main", isDraft=False,
                  mergeable="MERGEABLE", reviewDecision="REVIEW_REQUIRED")
        before = {n: dict(pr, number=n) for n in range(1, 7)}
        after = {n: dict(pr) for n, pr in before.items() if n != 6}
        after[2]["headRefOid"] = "new"
        after[3]["baseRefName"] = "release"
        after[4]["reviewDecision"] = "APPROVED"

        def checks(candidate):
            return {"blocked": True} if candidate["number"] == 5 else {"history": candidate, "checks": [["build", "time"]]}

        with patch.object(queue, "open_requests", side_effect=[before, after]), patch.object(queue, "required_checks", return_value={"checks": [["build", "time"]]}), \
                patch.object(queue, "check_candidate", side_effect=checks):
            snapshot = queue.collect()
        self.assertEqual([r["history"]["number"] for r in snapshot["rows"]], [1])
        self.assertEqual(snapshot["blocked_numbers"], [4, 5])
        self.assertEqual(snapshot["open_numbers"], [1, 2, 3, 4, 5])

    def test_github_failure_aborts_collection(self):
        failure = subprocess.CompletedProcess("gh", 1, "", "HTTP 403: unavailable")
        pr = dict(number=1, isDraft=False, mergeable="MERGEABLE", reviewDecision="REVIEW_REQUIRED")
        with patch.object(queue, "open_requests", return_value={1: pr}), patch.object(queue, "gh", return_value=failure):
            with self.assertRaises(subprocess.CalledProcessError):
                queue.collect()

    def test_missing_required_checks_cannot_mark_ready(self):
        empty = subprocess.CompletedProcess("gh", 1, "", "no required checks reported")
        with patch.object(queue, "gh", return_value=empty):
            self.assertIsNone(queue.check_candidate({"number": 1}))

    def test_final_scan_rechecks_checks_and_review_on_the_same_commit(self):
        pr = dict(number=12, headRefOid='abc', baseRefName='main', isDraft=False,
                  mergeable='MERGEABLE', reviewDecision='REVIEW_REQUIRED')
        checked = {'history': pr, 'checks': [['build', 'first pass']]}
        for latest, reason in (({'blocked': True, 'reason':'Required checks pending'}, 'Required checks pending'),
                               ({'reason': 'Human marked a discussion blocking'}, 'Human marked a discussion blocking'),
                               ({'checks': [['build', 'new pass']]}, 'Waiting for verified checks and review')):
            with self.subTest(reason=reason), patch.object(queue, 'open_requests', return_value={12: pr}), \
                    patch.object(queue, 'check_candidate', side_effect=[checked, latest]):
                snapshot = queue.collect()
                self.assertEqual(snapshot['rows'], [])
                self.assertEqual([(r['number'], r['reason']) for r in snapshot['waiting']], [(12, reason)])

    def test_formal_approval_and_human_discussions(self):
        agent = {'login':'strandly-the-agent', '__typename':'User'}
        approved = dict(author=agent,state='APPROVED',commit={'oid':'current'},submittedAt='now')
        self.assertEqual(strandly_evidence([approved], 'current'), ('', 'now'))
        self.assertTrue(strandly_evidence([approved], 'new')[0])
        self.assertTrue(strandly_evidence([approved,dict(approved,state='DISMISSED')], 'current')[0])
        self.assertTrue(strandly_evidence([dict(approved,author={'login':'github-actions','__typename':'Bot'})], 'current')[0])
        thread = dict(isResolved=False,comments={'pageInfo':{'hasNextPage':False},'nodes':[
            {'author':{'login':'alice','__typename':'User'},'body':'Can you explain this naming choice?'},
            {'author':{'login':'some-bot','__typename':'Bot'},'body':'Blocking: example'}]})
        history = dict(headRefOid='current',assessments={'nodes':[approved]},
                       reviewThreads={'nodes':[thread],'pageInfo':{'hasNextPage':False}})
        self.assertEqual(review_evidence(history), ('', 'now'))
        history['opinions'] = {'nodes':[{'author':{'login':'reader','__typename':'User'},'state':'CHANGES_REQUESTED'}]}
        self.assertEqual(review_evidence(history)[0], 'Human requested changes')

    def test_waiting_excludes_already_human_approved_even_with_a_conflict(self):
        pr = dict(number=12, headRefOid='abc',baseRefName='main',isDraft=True,
                  mergeable='CONFLICTING',reviewDecision='APPROVED',writerDecision='APPROVED')
        with patch.object(queue,'open_requests',return_value={12:pr}):
            self.assertEqual(queue.collect()['waiting'], [])

    def test_connection_pages_keep_the_original_assessment_order(self):
        owner = {'id':'pr-id','assessments':{'nodes':['new'],'pageInfo':{'hasPreviousPage':True,'startCursor':'page'}}}
        data = {'data':{'node':{'page':{'nodes':['old'],'pageInfo':{'hasPreviousPage':False}}}}}
        with patch.object(queue,'gh',return_value=subprocess.CompletedProcess('gh',0,json.dumps(data),'')) as call:
            queue.complete_connection(owner,'assessments','PullRequest','timelineItems(last:100,before:$cursor)',True)
            self.assertIn('cursor=page', call.call_args.args)
        self.assertEqual(owner['assessments']['nodes'], ['old','new'])

    def test_shared_account_signoff_requires_the_publication_receipt_for_that_url(self):
        when = '2026-12-02T18:55:39Z'
        url = f'https://github.com/{queue.REPO}/pull/597#issuecomment-12345'
        run = dict(id=9, status='completed', updated_at='2026-12-02T18:56:00Z', head_branch='main',
                   path=f'.github/workflows/{WORKFLOW}', event='workflow_dispatch', head_repository={'full_name': queue.REPO})
        job = dict(id=10,name='finalize',run_attempt=1,started_at='2026-12-02T18:55:00Z',completed_at=run['updated_at'])
        def response(body):
            return subprocess.CompletedProcess('gh',0,body,'')
        sha = 'f' * 40
        parser_group = '##[group]Run strands-agents/devtools/strands-command/actions/strands-input-parser@main'
        setup_log = '\n'.join(f'{when} {line}' for line in (
            parser_group, '  head_sha: ' + sha, '##[endgroup]',
            'Building prompts - mode: reviewer, issue: 597, is PR: true'))
        for invalid in (setup_log.replace('597', '598'), setup_log.replace('mode: reviewer', 'mode: implementer'),
                        setup_log.replace('head_sha:', 'another_input:'), setup_log.replace(parser_group, 'other step'),
                        setup_log.replace('  head_sha:', '##[endgroup]\n' + when + '   head_sha:'),
                        setup_log.replace('##[endgroup]', '  head_sha: ' + 'e' * 40 + '\n' + when + ' ##[endgroup]')):
            self.assertIsNone(parser_review_head(invalid, 597))
        setup = dict(id=11, name='setup-and-process', run_attempt=1, conclusion='success')
        for line, expected in ((f'INFO: The requested URL is {url}', None),
                               (f'{when} INFO | write_executor | Function output: Ignored: {url}', None),
                               (f'{when} INFO | write_executor | Function output: Comment added successfully: {url} (created: {when})', sha),
                               (f'{when} INFO | write_executor | Function output: PR comment added: {url}0', None),
                               (f'{when} INFO | write_executor | Function output: PR comment added: {url}', sha)):
            receipts = [response(json.dumps([{'workflow_runs': [run]}])), response(json.dumps([{'jobs': [job, setup]}])),
                        response(line), response(setup_log)]
            queue.published_review_head.cache_clear()
            with patch.object(queue, 'gh', side_effect=receipts):
                self.assertEqual(queue.verified_action_head({'createdAt': when, 'url': url}), expected)
                self.assertIsNone(queue.verified_action_head({'createdAt': when, 'url': url, 'lastEditedAt': when}))

        other = dict(run, id=8)
        calls = [response(json.dumps([{'workflow_runs': [run, other]}])),
                 response(json.dumps([{'jobs': [job, dict(setup, run_attempt=2)]}])),
                 response(f'{when} INFO | write_executor | Function output: PR comment added: {url}'),
                 response(json.dumps([{'jobs': [setup]}]))]
        queue.published_review_head.cache_clear()
        with patch.object(queue, 'gh', side_effect=calls):
            self.assertIsNone(queue.verified_action_head({'createdAt': when, 'url': url}))

    def test_collection_uses_the_reviewed_head_for_a_bare_approval(self):
        event = dict(author={'login': 'github-actions', '__typename': 'Bot'}, createdAt='now',
                     body='**Assessment**: Approve', url=f'https://github.com/{queue.REPO}/pull/1#issuecomment-2')
        pr = dict(number=1, headRefOid='head', baseRefName='main')
        history = dict(pr, assessments={'nodes': [event]},
                       reviewThreads={'nodes': [], 'pageInfo': {'hasNextPage': False}})
        api = subprocess.CompletedProcess('gh', 0, json.dumps({'data': {'repository': {'pullRequest': history}}}), '')
        with patch.object(queue, 'required_checks', return_value={'checks': [['CI Gate', 'now']]}), \
                patch.object(queue, 'gh', return_value=api), \
                patch.object(queue, 'published_review_head', side_effect=['head', 'old']) as attest:
            self.assertEqual(queue.check_candidate(pr)['history']['strandlyApprovedAt'], 'now')
            self.assertEqual(queue.check_candidate(pr)['reason'], 'Waiting for Strandly on this commit')
            attest.assert_called_with(event['url'], 'now')
