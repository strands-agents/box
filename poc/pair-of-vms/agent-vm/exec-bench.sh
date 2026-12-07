#!/bin/bash
t0=$(date +%s%N); for i in $(seq 40); do /usr/bin/true; done; t1=$(date +%s%N)
echo "agent VM local exec /usr/bin/true: $(( (t1-t0)/40/1000 )) us"
S=/home/box/pair/state
t0=$(date +%s%N); for i in $(seq 40); do socat -u /dev/null UNIX-CONNECT:$S/run/box.sock 2>/dev/null; done; t1=$(date +%s%N)
echo "agent VM socat connect+close to box.sock (exec + vsock hop): $(( (t1-t0)/40/1000 )) us"
exec /poc/claude-task.sh
