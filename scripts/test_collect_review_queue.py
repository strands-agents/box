"""Check that a snapshot only reports revisions that still need review."""

import json
import subprocess
import unittest
from unittest.mock import patch

import collect_review_queue as queue


class ReviewQueueTests(unittest.TestCase):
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
        self.assertCountEqual(histories, [1, 4, 9, 11])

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
                patch.object(queue, "check_candidate", side_effect=lambda item: {"history": {"number": item["number"]}}) as checks:
            snapshot = queue.collect()
        self.assertIsNone(next(expected_pages, None))
        self.assertCountEqual([call.args[0]["number"] for call in checks.call_args_list], [3, 4, 5, 7])
        self.assertEqual([row["history"]["number"] for row in snapshot["rows"]], [3, 4, 7])
        self.assertEqual(snapshot["blocked_numbers"], [1, 2, 5, 6])

    def test_preview_matches_the_desktop_format_and_rejects_missing_or_changed_results(self):
        numbers = {"open_numbers": [1, 2], "blocked_numbers": [2]}
        checks = [["build", "today"]]
        snapshot = dict(numbers, rows=[{"history": {"number": 1}, "checks": checks}])
        preview = dict(numbers, rows=[{"number": 1, "checks": checks}])
        queue.verify_preview(snapshot, preview)
        for invalid in ({"status": "posted"}, dict(preview, rows=None), dict(preview, rows=[]),
                        dict(preview, rows=[{"number": 1, "checks": [["build", "yesterday"]]}]),
                        dict(preview, open_numbers=[]), dict(preview, blocked_numbers=[])):
            with self.subTest(invalid=invalid), self.assertRaises((KeyError, ValueError)):
                queue.verify_preview(snapshot, invalid)

    def test_changed_or_blocked_heads_are_not_ready(self):
        pr = dict(headRefOid="head", baseRefName="main", isDraft=False,
                  mergeable="MERGEABLE", reviewDecision="REVIEW_REQUIRED")
        before = {n: dict(pr, number=n) for n in range(1, 7)}
        after = {n: dict(pr) for n, pr in before.items() if n != 6}
        after[2]["headRefOid"] = "new"
        after[3]["baseRefName"] = "release"
        after[4]["reviewDecision"] = "APPROVED"

        def checks(candidate):
            return {"blocked": True} if candidate["number"] == 5 else {"history": candidate}

        with patch.object(queue, "open_requests", side_effect=[before, after]), patch.object(queue, "check_candidate", side_effect=checks):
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
