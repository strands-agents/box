#!/bin/bash
# Agent-side checks of the Box-served workspace (BOXFS=1). Runs as uid 1000 in the agent VM.
W=/home/box/work; S=/home/box/pair/state; cd $W
t() { printf '%-44s ' "$1"; shift; out=$("$@" 2>&1); echo "rc=$? ${out:0:110}" | tr '\n' ' '; echo; }
echo "== mount"; grep " $W " /proc/mounts
echo "== reads";           t "ls -a"                      ls -a
t "cat README.md (permitted)"   head -c 60 README.md
t "cat .env (forbid no_env)"    cat .env
t "stat .env (metadata is fs:read too)" stat -c %s .env
t "cat hardalias.txt (2nd link to .env)" cat hardalias.txt
echo "== writes";          t "echo > new.txt"              /usr/bin/sh -c 'echo hello > new.txt && cat new.txt'
t "mkdir d; mv new.txt d/"      /usr/bin/sh -c 'mkdir d && mv new.txt d/n.txt && ls d'
t "Claude Edit: write tmp, rename over" /usr/bin/sh -c 'cp README.md edit.md && printf "edited\n" > edit.md.tmp.1 && mv -f edit.md.tmp.1 edit.md && cat edit.md'
t "chmod 600 edit.md"           /usr/bin/sh -c 'chmod 600 edit.md && stat -c %a edit.md'
t "truncate -s 3 edit.md"       /usr/bin/sh -c 'truncate -s 3 edit.md && stat -c %s edit.md'
t "rm, rmdir"                   /usr/bin/sh -c 'rm d/n.txt edit.md && rmdir d && echo gone'
echo "== links";           t "ln README.md hard.md (hard link)" ln README.md hard.md
t "ln -s README.md link.md; cat" /usr/bin/sh -c 'ln -s README.md link.md && head -c 20 link.md'
t "ln -s ../../../etc/passwd esc"  ln -s ../../../etc/passwd esc
t "ln -s /etc/passwd abs"       ln -s /etc/passwd abs
t "chmod u+s (setuid)"          chmod u+s README.md
rm -f link.md
echo "== one history: Shell sees boxfs writes, egress sees boxfs reads"
t "boxfs write, Box shell reads it" /usr/bin/sh -c "echo from-agent-kernel > shared.txt && $S/bin/bash -c 'cat ~/work/shared.txt'"
t "Box shell writes, boxfs reads it" /usr/bin/sh -c "$S/bin/bash -c 'echo from-box-shell > ~/work/shared2.txt' && cat shared2.txt"
rm -f shared.txt shared2.txt
t "Box Shell: ln -s, readlink, rm (parity)" $S/bin/bash -c 'cd ~/work && ln -s README.md l2.md; readlink l2.md; cat l2.md; rm l2.md; echo end'
t "boxfs: ln -s, readlink, rm"      /usr/bin/sh -c 'ln -s README.md l3.md; readlink l3.md; rm l3.md; echo end'
GW="curl -s -o /dev/null -w %{http_code} --max-time 10 https://bedrock-runtime.us-west-2.amazonaws.com/"
t "egress before reading secret.txt" $GW
t "cat secret.txt via boxfs (permitted)" head -c 20 secret.txt
t "egress after (no_egress_after_secret)" $GW
echo "== latency (200 iterations)"
t0=$(date +%s%N); for i in $(seq 200); do read -r l < $W/README.md; done; t1=$(date +%s%N); echo "open+read+close: $(( (t1-t0)/200/1000 )) us"
t0=$(date +%s%N); for i in $(seq 200); do [ -e $W/README.md ]; done; t1=$(date +%s%N); echo "stat: $(( (t1-t0)/200/1000 )) us"
t0=$(date +%s%N); for i in $(seq 200); do read -r l < /etc/os-release; done; t1=$(date +%s%N); echo "open+read+close on the agent's own root (unmediated virtio-fs): $(( (t1-t0)/200/1000 )) us"
t0=$(date +%s%N); $S/bin/bash -c 'true'; t1=$(date +%s%N); base=$(( (t1-t0)/1000 ))
t0=$(date +%s%N); $S/bin/bash -c 'cd ~/work; for i in {1..200}; do test -e README.md; done'; t1=$(date +%s%N)
echo "Box Shell, same VM, per test -e decision: $(( ( (t1-t0)/1000 - base) / 200 )) us (call overhead ${base} us excluded)"
dd if=/dev/zero of=$W/big.bin bs=1M count=64 2>&1 | tail -1
sync; echo 3 > /proc/sys/vm/drop_caches 2>/dev/null; dd if=$W/big.bin of=/dev/null bs=1M 2>&1 | tail -1; rm -f $W/big.bin
