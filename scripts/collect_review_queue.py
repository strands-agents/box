"""Collect a read-only snapshot of open Box pull requests for a review report."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import subprocess
import time


REPO = "strands-agents/box"
OPEN = """query($endCursor: String) { repository(owner:"strands-agents", name:"box") {
  pullRequests(states:OPEN,first:25,after:$endCursor) {
    pageInfo { hasNextPage endCursor }
    nodes { number isDraft reviewDecision mergeable headRefOid baseRefName
      latestOpinionatedReviews(first:10,writersOnly:true) { nodes { state } pageInfo { hasNextPage endCursor } }
    }
  }
}}"""
WRITER_REVIEWS = """query($number:Int!,$cursor:String!) { repository(owner:"strands-agents", name:"box") {
  pullRequest(number:$number) {
    latestOpinionatedReviews(first:100,after:$cursor,writersOnly:true) { nodes { state } pageInfo { hasNextPage endCursor } }
  }
}}"""
HISTORY = """query($number: Int!) { repository(owner:"strands-agents", name:"box") {
  pullRequest(number:$number) { number title body createdAt headRefOid baseRefName
    author { login } labels(first:100) { nodes { name } }
    timelineItems(last:100,itemTypes:[READY_FOR_REVIEW_EVENT,REOPENED_EVENT,
      HEAD_REF_FORCE_PUSHED_EVENT,BASE_REF_CHANGED_EVENT,REVIEW_DISMISSED_EVENT,PULL_REQUEST_REVIEW]) {
      pageInfo { hasPreviousPage } nodes { __typename
        ... on ReadyForReviewEvent { createdAt } ... on ReopenedEvent { createdAt }
        ... on HeadRefForcePushedEvent { createdAt } ... on BaseRefChangedEvent { createdAt }
        ... on ReviewDismissedEvent { createdAt } ... on PullRequestReview { state submittedAt }
      }
    }
  }
}}"""


def gh(*args, check=True):
    return subprocess.run(["gh", *args], capture_output=True, text=True, timeout=60, check=check)


def open_requests():
    pages = json.loads(gh("api", "graphql", "--paginate", "--slurp", "-f", f"query={OPEN}").stdout)
    requests = {}
    for page in pages:
        for pr in page["data"]["repository"]["pullRequests"]["nodes"]:
            pr["hasWriterDecision"] = pr["reviewDecision"] is None and has_writer_decision(pr)
            requests[pr["number"]] = pr
    return requests


def has_writer_decision(pr):
    reviews = pr["latestOpinionatedReviews"]
    while True:
        if any(review["state"] in ("APPROVED", "CHANGES_REQUESTED") for review in reviews["nodes"]):
            return True
        if not reviews["pageInfo"]["hasNextPage"]:
            return False
        response = gh("api", "graphql", "-f", f"query={WRITER_REVIEWS}", "-F", f"number={pr['number']}",
                      "-f", f"cursor={reviews['pageInfo']['endCursor']}")
        reviews = json.loads(response.stdout)["data"]["repository"]["pullRequest"]["latestOpinionatedReviews"]


def blocked(pr):
    return (pr["isDraft"] or pr["mergeable"] == "CONFLICTING"
            or pr["reviewDecision"] in ("APPROVED", "CHANGES_REQUESTED")
            or (pr["reviewDecision"] is None and pr["hasWriterDecision"]))


def candidate(pr):
    # GitHub can return null while a PR is still waiting for its first approval.
    return not blocked(pr) and pr["reviewDecision"] in ("REVIEW_REQUIRED", None)


def check_candidate(pr):
    number = str(pr["number"])
    result = gh("pr", "checks", number, "--repo", REPO, "--required", "--json", "name,bucket,completedAt", check=False)
    if not result.stdout.strip() and ("no required checks reported" in result.stderr.lower() or "no checks reported" in result.stderr.lower()):
        return None
    if not result.stdout.strip() or result.returncode not in (0, 1, 8):
        result.check_returncode()
    checks = json.loads(result.stdout)
    if not checks:
        return None
    if any(c["bucket"] != "pass" for c in checks):
        return {"blocked": True}
    if any(not c["completedAt"] for c in checks):
        return None
    response = gh("api", "graphql", "-f", f"query={HISTORY}", "-F", f"number={number}")
    history = json.loads(response.stdout)["data"]["repository"]["pullRequest"]
    if not history or revision(history) != revision(pr):
        return None
    return {"history": history, "checks": sorted([c["name"], c["completedAt"]] for c in checks)}


def revision(pr):
    return pr["headRefOid"], pr["baseRefName"]


def collect():
    before = open_requests()
    candidates = [n for n in before if candidate(before[n])]
    with ThreadPoolExecutor(max_workers=5) as pool:
        checked = dict(zip(candidates, pool.map(check_candidate, (before[n] for n in candidates))))
    after = open_requests()
    if any(candidate(pr) and pr["mergeable"] == "UNKNOWN" for pr in after.values()):
        time.sleep(2)
        after = open_requests()
    blocked_numbers = {n for n, pr in after.items() if blocked(pr) or (n in before and blocked(before[n]))}
    rows = []
    for number, result in checked.items():
        current = after.get(number)
        if not result or not current or revision(current) != revision(before[number]):
            continue
        if result.get("blocked"):
            blocked_numbers.add(number)
        elif candidate(current) and current["mergeable"] == "MERGEABLE":
            rows.append(result)
    return {"source": "github-actions", "observed": int(time.time()), "rows": rows,
            "open_numbers": sorted(after), "blocked_numbers": sorted(blocked_numbers)}


def review_checks(snapshot):
    rows = snapshot["rows"]
    if not isinstance(rows, list):
        raise ValueError("Expected a list of ready pull requests")
    return sorted((row.get("history", row)["number"], sorted(row["checks"])) for row in rows)


def verify_preview(snapshot, preview):
    if (review_checks(snapshot) != review_checks(preview)
            or sorted(snapshot["open_numbers"]) != sorted(preview["open_numbers"])
            or sorted(snapshot["blocked_numbers"]) != sorted(preview["blocked_numbers"])):
        raise ValueError("The preview differs from the submitted pull requests or required checks")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--publish", action="store_true", help="Allow the receiver to publish this snapshot.")
    mode.add_argument("--verify-preview", type=Path, help="Compare an existing snapshot with a publisher or desktop preview.")
    args = parser.parse_args()
    if args.verify_preview is not None:
        snapshot = json.loads(args.output.read_text(encoding="utf-8"))
        verify_preview(snapshot, json.loads(args.verify_preview.read_text(encoding="utf-8")))
    else:
        snapshot = collect()
        snapshot["preview"] = not args.publish
        args.output.write_text(json.dumps(snapshot, separators=(",", ":")), encoding="utf-8")
    checks = review_checks(snapshot)
    ready = [number for number, _ in checks]
    print(f"Ready ({len(ready)}): {ready}")
    for name, values in (("required checks", checks), ("open", sorted(snapshot["open_numbers"])),
                         ("blocked", sorted(snapshot["blocked_numbers"]))):
        print(f"{name} SHA-256: {hashlib.sha256(json.dumps(values).encode()).hexdigest()}")


if __name__ == "__main__":
    main()
