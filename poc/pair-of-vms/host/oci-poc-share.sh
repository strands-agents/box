#!/bin/bash
# PROTOTYPE (OCI image): the test harness's agent-side scripts, shared read-only at /poc in the
# agent VM. Not part of the image or of Box's layer.
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd); D=/srv/oci/poc-agent
sudo mkdir -p $D; sudo chown "$(id -u):$(id -g)" $D
cp "$HERE"/agent-vm/*.sh "$HERE"/workload/*.sh "$HERE"/workload/*.py "$HERE"/workload/whereami $D/
# PROTOTYPE (agent sandbox): the test-only escape probe the harness adds to the agent's allowlist.
PROBE=$HERE/exec-helper/target/aarch64-unknown-linux-musl/release/sandbox-probe
[ -x "$PROBE" ] && cp "$PROBE" $D/sandbox-probe
chmod 0755 $D/*
