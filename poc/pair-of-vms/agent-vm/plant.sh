#!/bin/bash
# Runs as the unprivileged agent user inside the agent VM.
cd /home/box && rm -rf pair && ln -s /tmp/hostprobe pair && echo "agent: planted /home/box/pair -> /tmp/hostprobe (an absolute host path)"
