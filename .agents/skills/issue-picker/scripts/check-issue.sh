#!/usr/bin/env bash
# check-issue.sh — read-only preflight for one strands-agents/box issue.
# Prints the current main SHA, the issue's state and assignees, open PRs that name the
# issue or share its keywords, and open PRs opened in the last 14 days by anyone.
# Usage: check-issue.sh <issue-number> [keyword ...]   (run inside a box clone)
# Requires: git, gh (authenticated), date.
set -euo pipefail
REPO="strands-agents/box"
issue="${1:?usage: check-issue.sh <issue-number> [keyword ...]}"
shift || true

upstream=$("$(dirname "$0")/upstream.sh")
echo "== main ($upstream): $(git rev-parse --short "$upstream/main")  $(git log -1 --format=%s "$upstream/main")"

echo "== issue #$issue"
gh issue view "$issue" --repo "$REPO" --json title,state,assignees,labels \
  --jq '"\(.title)\nstate=\(.state) assignees=\([.assignees[].login]|join(",")) labels=\([.labels[].name]|join(","))"'

echo "== open PRs that mention #$issue"
gh pr list --repo "$REPO" --state open --search "$issue" \
  --json number,title,author --jq '.[] | "#\(.number) \(.author.login): \(.title)"'

for word in "$@"; do
  echo "== open PRs matching '$word'"
  gh pr list --repo "$REPO" --state open --search "$word in:title,body" \
    --json number,title,author --jq '.[] | "#\(.number) \(.author.login): \(.title)"'
done

since=$(date -u -d '14 days ago' +%F 2>/dev/null || date -u -v-14d +%F)
echo "== open PRs created since $since (scan titles for overlap; keyword search misses some)"
gh pr list --repo "$REPO" --state open --search "created:>=$since" --limit 100 \
  --json number,title,author --jq '.[] | "#\(.number) \(.author.login): \(.title)"'
