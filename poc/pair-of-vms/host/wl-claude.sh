#!/bin/bash
# The task goes in through the out share: libkrun refuses a multi-line env value.
N=$1; shift
WLTASK=1 ~/wl-run.sh $N "$@" /poc/claude-task.sh
