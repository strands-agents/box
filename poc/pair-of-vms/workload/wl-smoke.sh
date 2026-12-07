#!/usr/bin/bash
# Agent VM: does Box Shell run the dev tools? Each line goes through the bash alias to Box Shell.
B=/home/box/pair/state/bin/bash
cd /home/box/work
for c in 'ls' 'git -C semver log --oneline -1' 'cd semver && git status --short | head' 'cd semver && git log --oneline -1' 'node --version' 'npm --version' \
  'cd semver && cargo build 2>&1 | tail -5' 'cd ms && ls node_modules/.bin | head -3' 'cd ms && npx jest --version' 'cd ms && npx jest -i --env node 2>&1 | tail -8' 'cd semver && cargo test 2>&1 | tail -6'; do
  echo "### $c"; /usr/bin/timeout 600 $B -c "$c"; echo "### exit=$?"
done
