#!/usr/bin/bash
# PROTOTYPE (exec helper): where do Box Shell's tools run, what do their writes cost in boxfs
# decisions, is a denied spawn stopped in the policy VM, and can the agent run or tamper with a
# tool itself? Each line goes through the bash alias to Box Shell in the policy VM, run as the agent
# (uid 1000) inside its sandbox. P is a test-only probe added to the sandbox's exec allowlist.
B=/home/box/pair/state/bin/bash
A="$BOX_SANDBOX --quiet -- 1000 1000"
P="$BOX_SANDBOX --quiet --exec /poc/sandbox-probe -- 1000 1000 /poc/sandbox-probe"
cd /home/box/work
sh_() { echo "### $1"; /usr/bin/timeout 600 $A $B -c "$1"; echo "### exit=$?"; }
echo "agent VM role file: $(cat /etc/box-vm-role)"
sh_ 'whereami'
echo "### the agent running the same file itself:"; $P exec /usr/local/bin/whereami
sh_ 'cd semver && git status --short | head -3'
sh_ 'cd semver && echo "exec-helper probe" >> README.md && git add README.md && git commit -q -m "exec helper probe" && git log --oneline -1'
sh_ 'cd semver && git push origin HEAD'
sh_ 'cd semver && git log --oneline -1'
# Spawn latency: 100 git --version inside one Box Shell call, timed from here.
t0=$(date +%s%N)
$A $B -c 'i=0; while [ $i -lt 100 ]; do git --version > /dev/null; i=$((i+1)); done'
t1=$(date +%s%N)
echo "latency: 100x git --version through Box Shell: $(( (t1-t0)/1000000 )) ms"
echo "### the agent running git itself:"; $P exec /usr/bin/git --version
t0=$(date +%s%N)
$A $B -c 'i=0; while [ $i -lt 100 ]; do true; i=$((i+1)); done'
t1=$(date +%s%N)
echo "latency: 100x true (a Shell builtin, no spawn): $(( (t1-t0)/1000000 )) ms"
# Tamper: the image root is read-only, so the agent can't edit its copy of a declared tool.
$P write /usr/local/bin/whereami
sh_ 'whereami'
