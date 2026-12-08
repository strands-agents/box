#!/bin/bash
# PROTOTYPE (OCI image): the test harness's agent-side scripts, shared read-only at /poc in the
# agent VM. Not part of the image or of Box's layer.
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd); D=/srv/oci/poc-agent
sudo mkdir -p $D; sudo chown "$(id -u):$(id -g)" $D
cp "$HERE"/agent-vm/*.sh "$HERE"/workload/*.sh "$HERE"/workload/whereami $D/
chmod 0755 $D/*
