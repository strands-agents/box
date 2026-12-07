#!/bin/bash
# Same bench, native Box on the host (no VMs). Run as the box workload.
S=$1; N=40
t0=$(date +%s%N); for i in $(seq $N); do $S/bin/bash -c 'true'; done; t1=$(date +%s%N)
echo "NATIVE box shell 'true' x$N: $(( (t1-t0)/N/1000 )) us/call"
t0=$(date +%s%N); for i in $(seq $N); do $S/bin/bash -c "cat $2/README.md" >/dev/null; done; t1=$(date +%s%N)
echo "NATIVE box shell 'cat README' x$N: $(( (t1-t0)/N/1000 )) us/call"
