#!/usr/bin/env bash
# upstream.sh: print the name of the remote whose URL is strands-agents/box, and fetch its main.
# In a fork clone `origin` is usually the fork, whose main can be far behind.
# Usage: upstream.sh [--no-fetch]   (run inside a box clone)
# Requires: git.
set -euo pipefail
remote=$(git remote -v | awk '$2 ~ /[\/:]strands-agents\/box(\.git)?$/ && $3 == "(fetch)" {print $1; exit}')
if [[ -z $remote ]]; then
  echo "upstream.sh: no remote points at strands-agents/box;" \
    "add one: git remote add upstream https://github.com/strands-agents/box.git" >&2
  exit 2
fi
[[ ${1:-} == --no-fetch ]] || git fetch -q "$remote" main
echo "$remote"
