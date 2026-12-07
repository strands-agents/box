#!/bin/bash
W=/home/box/work; S=/home/box/pair/state
mount | grep -q "on $W type fuse.sshfs" || { echo "no sshfs mount"; exit 1; }
echo "native read of .env over SFTP: $(cat $W/.env)"
t0=$(date +%s%N); for i in $(seq 40); do cat $W/README.md >/dev/null; done; t1=$(date +%s%N); echo "native cat over SFTP: $(( (t1-t0)/40/1000 )) us (incl. local exec ~2ms)"
t0=$(date +%s%N); for i in $(seq 200); do read -r l < $W/README.md; done; t1=$(date +%s%N); echo "bash builtin open+read over SFTP (no exec): $(( (t1-t0)/200/1000 )) us/open"
t0=$(date +%s%N); for i in $(seq 200); do [ -e $W/README.md ]; done; t1=$(date +%s%N); echo "stat over SFTP: $(( (t1-t0)/200/1000 )) us/stat"
[ -n "$NOCLAUDE" ] || exec /poc/claude-task.sh
