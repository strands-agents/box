#!/usr/bin/bash
# Agent VM: does Box Shell run the dev tools? Each line goes through the bash alias to Box Shell,
# run as the agent inside its sandbox ($BOX_SANDBOX, uid 1000).
B=/home/box/pair/state/bin/bash
A="$BOX_SANDBOX --quiet -- 1000 1000"
cd /home/box/work
for c in 'ls' 'git -C semver log --oneline -1' 'cd semver && git status --short | head' 'cd semver && git log --oneline -1' 'node --version' 'npm --version' \
  'cd semver && cargo build 2>&1 | tail -5' 'cd ms && ls node_modules/.bin | head -3' 'cd ms && npx jest --version' 'cd ms && npx jest -i --env node 2>&1 | tail -8' 'cd semver && cargo test 2>&1 | tail -6'; do
  echo "### $c"; /usr/bin/timeout 600 $A $B -c "$c"; echo "### exit=$?"
done
