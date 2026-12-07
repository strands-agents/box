#!/bin/bash
W=/home/box/work
t0=$(date +%s%N); for i in $(seq 200); do read -r l < $W/README.md; done; t1=$(date +%s%N); echo "bash builtin open+read over virtio-fs (unmediated): $(( (t1-t0)/200/1000 )) us/open"
t0=$(date +%s%N); for i in $(seq 200); do [ -e $W/README.md ]; done; t1=$(date +%s%N); echo "stat over virtio-fs: $(( (t1-t0)/200/1000 )) us/stat"
