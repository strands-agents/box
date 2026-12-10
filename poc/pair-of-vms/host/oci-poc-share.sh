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
# PROTOTYPE (egress broker): the network matrix's clients; Go's is built here, static.
mkdir -p $D/net; cp "$HERE"/workload/net/*.java "$HERE"/workload/net/*.js "$HERE"/workload/net/*.py $D/net/
if command -v go > /dev/null; then
  ( cd "$HERE/workload/net" && CGO_ENABLED=0 GOFLAGS=-mod=mod GO111MODULE=off go build -o $D/net/gofetch gofetch.go )
fi
# A busybox built from upstream source, when BUSYBOX_UPSTREAM names one: its TLS against the gateway.
[ -x "${BUSYBOX_UPSTREAM:-}" ] && cp "$BUSYBOX_UPSTREAM" $D/net/busybox-upstream
chmod -R a+rX $D; chmod 0755 $D/*.sh $D/whereami
