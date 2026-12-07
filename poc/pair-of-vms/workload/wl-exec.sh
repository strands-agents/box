#!/usr/bin/bash
# PROTOTYPE (exec helper), agent VM as uid 1000: where do Box Shell's tools run, what do their
# writes cost in vmfs decisions, is a denied spawn stopped in the policy VM, and does a tampered
# tool get refused? Each line goes through the bash alias to Box Shell in the policy VM.
B=/home/box/pair/state/bin/bash
cd /home/box/work
sh_() { echo "### $1"; /usr/bin/timeout 600 $B -c "$1"; echo "### exit=$?"; }
echo "agent VM role file: $(cat /etc/box-vm-role)"
sh_ 'whereami'
echo "### the agent running the same file itself:"; /usr/local/bin/whereami
sh_ 'cd semver && git status --short | head -3'
sh_ 'cd semver && echo "exec-helper probe" >> README.md && git add README.md && git commit -q -m "exec helper probe" && git log --oneline -1'
sh_ 'cd semver && git push origin HEAD'
sh_ 'cd semver && git log --oneline -1'
# Spawn latency: 100 git --version inside one Box Shell call, timed from here.
t0=$(date +%s%N)
$B -c 'i=0; while [ $i -lt 100 ]; do git --version > /dev/null; i=$((i+1)); done'
t1=$(date +%s%N)
echo "latency: 100x git --version through Box Shell: $(( (t1-t0)/1000000 )) ms"
t0=$(date +%s%N); i=0; while [ $i -lt 100 ]; do /usr/bin/git --version > /dev/null; i=$((i+1)); done; t1=$(date +%s%N)
echo "latency: 100x git --version run by the agent directly: $(( (t1-t0)/1000000 )) ms"
t0=$(date +%s%N)
$B -c 'i=0; while [ $i -lt 100 ]; do true; i=$((i+1)); done'
t1=$(date +%s%N)
echo "latency: 100x true (a Shell builtin, no spawn): $(( (t1-t0)/1000000 )) ms"
# Tamper: the agent's rootfs is agent-writable, so the agent edits its copy of a declared tool.
if [ -w /usr/local/bin/whereami ]; then
  cp /usr/local/bin/whereami /tmp/whereami.orig
  echo 'echo TAMPERED' >> /usr/local/bin/whereami
  sh_ 'whereami'
  echo "### the agent running its tampered copy itself:"; /usr/local/bin/whereami
  cat /tmp/whereami.orig > /usr/local/bin/whereami
  sh_ 'whereami'
else
  echo "tamper: /usr/local/bin/whereami is not writable by uid $(id -u)"
fi
