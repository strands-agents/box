#!/usr/bin/env bash
# Fetch a diff for review and split it into analyzer tasks. Read-only on the repository.
#
# Usage:
#   fetch-diff.sh --local                   staged and unstaged changes against HEAD
#   fetch-diff.sh --commit [<ref>]          one commit (default HEAD)
#   fetch-diff.sh --range <base>..<head>    a range; use <base>...<head> for a merge-base diff
#   fetch-diff.sh --pr <number> [--repo owner/name]   a GitHub pull request, through gh
# Options: --dir <repo> (default .), --max-lines <n> per task (default 600)
#
# Requires: git; gh for --pr; python3.
# Writes <out>/diff.txt and <out>/tasks.json under /tmp/diff-reviewer/<timestamp>-<id>/ and
# prints the JSON envelope {output_dir, mode, identifier, title, tasks:[{focus_files:[...]}]}.
set -euo pipefail

mode="" ref="" repo_dir=. gh_repo="" max_lines=600
while [[ $# -gt 0 ]]; do
  case $1 in
    --local) mode=local; shift ;;
    --commit) mode=commit; shift
              if [[ $# -gt 0 && $1 != --* ]]; then ref=$1; shift; fi ;;
    --range) mode=range; ref=$2; shift 2 ;;
    --pr) mode=pr; ref=$2; shift 2 ;;
    --repo) gh_repo=$2; shift 2 ;;
    --dir) repo_dir=$2; shift 2 ;;
    --max-lines) max_lines=$2; shift 2 ;;
    *) echo "fetch-diff: unknown argument $1" >&2; exit 2 ;;
  esac
done
[[ -n $mode ]] || { sed -n '4,10p' "$0" >&2; exit 2; }
[[ $mode == commit && -z $ref ]] && ref=HEAD

git_() { git -C "$repo_dir" "$@"; }
case $mode in
  local)  identifier=local; title="uncommitted changes in $(basename "$(realpath "$repo_dir")")"
          diff=$(git_ diff HEAD --no-color) ;;
  commit) identifier=$(git_ rev-parse --short "$ref"); title=$(git_ log -1 --format=%s "$ref")
          diff=$(git_ show --no-color --format= "$ref") ;;
  range)  identifier=${ref//\//_}; title="range $ref"
          diff=$(git_ diff --no-color "$ref") ;;
  pr)     command -v gh >/dev/null || { echo "fetch-diff: gh is required for --pr" >&2; exit 2; }
          args=("$ref"); [[ -n $gh_repo ]] && args+=(--repo "$gh_repo")
          identifier="PR-$ref"; title=$(gh pr view "${args[@]}" --json title -q .title)
          diff=$(gh pr diff "${args[@]}" --color=never) ;;
esac

if [[ -z $diff ]]; then
  echo "{\"error\": \"no reviewable changes for $identifier\"}"
  exit 1
fi

out="/tmp/diff-reviewer/$(date +%Y%m%d-%H%M%S)-$identifier"
mkdir -p "$out"
printf '%s\n' "$diff" > "$out/diff.txt"

python3 - "$out" "$mode" "$identifier" "$title" "$max_lines" <<'PY'
import json, re, sys
out, mode, identifier, title, max_lines = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5])
sizes, current = {}, None
for line in open(f"{out}/diff.txt", encoding="utf-8", errors="replace"):
    m = re.match(r"^diff --git a/(.+?) b/(.+)$", line)
    if m:
        current = m.group(2); sizes[current] = 0
    elif current:
        sizes[current] += 1
# Keep a directory's files together, and never split a file across tasks.
tasks, batch, total = [], [], 0
for path in sorted(sizes, key=lambda p: (p.rsplit("/", 1)[0] if "/" in p else "", p)):
    if batch and total + sizes[path] > max_lines:
        tasks.append({"focus_files": batch}); batch, total = [], 0
    batch.append(path); total += sizes[path]
if batch:
    tasks.append({"focus_files": batch})
envelope = {"output_dir": out, "mode": mode, "identifier": identifier, "title": title,
            "files": len(sizes), "diff_lines": sum(sizes.values()), "tasks": tasks}
json.dump(envelope, open(f"{out}/tasks.json", "w"), indent=2)
print(json.dumps(envelope, indent=2))
PY
