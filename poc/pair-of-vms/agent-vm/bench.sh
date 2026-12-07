#!/bin/bash
S=/home/box/pair/state; N=${N:-40}
t0=$(date +%s%N); for i in $(seq $N); do $S/bin/bash -c 'true'; done; t1=$(date +%s%N)
echo "box shell 'true' x$N: $(( (t1-t0)/N/1000 )) us/call (agent VM -> policy VM)"
t0=$(date +%s%N); for i in $(seq $N); do $S/bin/bash -c 'cat ~/work/README.md' >/dev/null; done; t1=$(date +%s%N)
echo "box shell 'cat README' x$N: $(( (t1-t0)/N/1000 )) us/call"
t0=$(date +%s%N); for i in $(seq 20); do curl -s -o /dev/null -X POST https://bedrock-runtime.us-west-2.amazonaws.com/model/x/invoke --aws-sigv4 aws:amz:us-west-2:bedrock --user "$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY" -d '{}'; done; t1=$(date +%s%N)
echo "gateway HTTPS request x20: $(( (t1-t0)/20/1000 )) us/req"
grep MemTotal /proc/meminfo; free -m | awk '/Mem/{print "agent VM used MiB:",$3}'
