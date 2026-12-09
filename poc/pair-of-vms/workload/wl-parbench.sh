#!/usr/bin/bash
# PROTOTYPE: agent VM, parallel writers and readers on the boxfs mount (workload/parbench.c).
# The host builds parbench and copies it to the agent rootfs's /poc beside this script.
W=/home/box/work; rm -rf $W/parbench
/poc/parbench $W/parbench ${PARBENCH_ITER:-100} 2>&1 | tee /out/parbench.txt
rm -rf $W/parbench
