#!/bin/bash
# PROTOTYPE (Firecracker): what the agent sees when the host's vufs-relay dies mid-run.
# The host kills the relay about 1 s after the "before:" line (fc-dead-run.sh).
W=/home/box/work
echo "before: $(head -c 20 $W/README.md)"
sleep 8
t0=$(date +%s%N)
out=$(timeout 15 cat $W/README.md 2>&1); rc=$?
echo "after the relay died: rc=$rc ($(( ($(date +%s%N)-t0)/1000000 )) ms) [$out]"
out=$(timeout 15 ls $W 2>&1); echo "ls after: rc=$? [$out]"
out=$(timeout 15 sh -c "echo x > $W/new.txt" 2>&1); echo "write after: rc=$? [$out]"
