#!/usr/bin/env bash
# Summarize what changed in a strands-agents/box checkout over a range, as raw material for an
# explanation. Read-only: it runs git log and git diff only.
#
# Usage:
#   changes.sh <from-ref> [<to-ref>]          e.g. changes.sh v0.4.0
#   changes.sh --since '<date>' [<to-ref>]    e.g. changes.sh --since '14 days ago'
# <to-ref> defaults to main on the remote whose URL is strands-agents/box, fetched first.
#
# Requires: git, awk.
set -eu

to=
default_to() { echo "$("$(dirname "$0")/../../issue-picker/scripts/upstream.sh")/main"; }
if [[ ${1:-} == --since ]]; then
  [[ $# -ge 2 ]] || { echo "changes.sh: --since needs a date" >&2; exit 2; }
  since=$2; to=${3:-$(default_to)}
  from=$(git rev-list -1 --before="$since" "$to")
  [[ -n $from ]] || { echo "changes.sh: no commit on $to before $since" >&2; exit 2; }
  label="since $since"
else
  [[ $# -ge 1 ]] || { sed -n '5,9p' "$0" >&2; exit 2; }
  from=$1; to=${2:-$(default_to)}
  label="$from..$to"
fi
git rev-parse -q --verify "$from^{commit}" >/dev/null || { echo "changes.sh: unknown ref $from" >&2; exit 2; }
git rev-parse -q --verify "$to^{commit}" >/dev/null || { echo "changes.sh: unknown ref $to" >&2; exit 2; }

range="$from..$to"
count=$(git rev-list --count "$range")
echo "# Changes $label"
echo "range $(git rev-parse --short "$from")..$(git rev-parse --short "$to"), $count commit(s)"
[[ $count -eq 0 ]] && exit 0

echo
echo "## Commits by type"
# Conventional subjects: type(scope)!: text (#PR). Anything else lands under "other".
git log --no-merges --format='%h%x09%s' "$range" | awk -F'\t' '
  {
    subject = $2; type = "other"; scope = ""; breaking = ""
    if (match(subject, /^[a-z]+(\([^)]*\))?!?: /)) {
      head = substr(subject, 1, RLENGTH - 2); subject = substr(subject, RLENGTH + 1)
      if (head ~ /!$/) { breaking = " [BREAKING]"; head = substr(head, 1, length(head) - 1) }
      p = index(head, "(")
      if (p) { type = substr(head, 1, p - 1); scope = substr(head, p + 1, length(head) - p - 1) }
      else type = head
    }
    line = sprintf("- %s %s%s%s", $1, (scope != "" ? scope ": " : ""), subject, breaking)
    items[type] = items[type] "\n" line; n[type]++
  }
  END {
    split("feat fix perf refactor security docs test ci build chore other", order, " ")
    for (i = 1; i in order; i++) { t = order[i]; if (t in n) { printf "\n### %s (%d)%s\n", t, n[t], items[t]; delete n[t] } }
    for (t in n) printf "\n### %s (%d)%s\n", t, n[t], items[t]
  }'

breaking=$(git log --no-merges --format='%h %s' --grep='BREAKING CHANGE' "$range")
if [[ -n $breaking ]]; then echo; echo "## Commits with a BREAKING CHANGE footer"; echo "$breaking"; fi

echo
echo "## Areas touched (files changed per top-level area)"
git diff --name-only "$range" | awk -F/ '
  { area = ($1 == "crates" || $1 == "docs") && NF > 2 ? $1 "/" $2 : $1; c[area]++ }
  END { for (a in c) printf "%5d  %s\n", c[a], a }' | sort -rn

decisions=$(git diff "$range" -- docs/design/decisions.md docs/design/cli/decisions.md 2>/dev/null \
  | awk '/^\+\+\+ /{file=$2; next} /^\+#{2,4} /{sub(/^\+/, ""); print "- " substr(file, 3) ": " $0}')
echo
echo "## Decision entries added or retitled"
echo "${decisions:-none}"

codes=$(git diff "$range" -- docs/user/message-codes.md 2>/dev/null \
  | grep -oE '^\+.*\b[A-Z][0-9]{4}\b' | grep -oE '\b[A-Z][0-9]{4}\b' | sort -u | tr '\n' ' ')
echo
echo "## Message codes on added lines of docs/user/message-codes.md"
echo "${codes:-none}"

echo
echo "## User-facing docs changed"
git diff --stat=100 "$range" -- docs/user docs/cli README.md | sed '$d' || true

echo
echo "## Interface-freeze and security-sensitive paths changed"
git diff --name-only "$range" -- crates/containment crates/policy crates/egress-gateway crates/credentials \
  SECURITY.md .github/workflows | awk -F/ '{print "- " $0}' | head -40
