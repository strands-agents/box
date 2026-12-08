#!/bin/bash
# PROTOTYPE (pair of VMs): assemble Box's read-only layer for the agent VM, which the agent VM
# mounts at /.box from a read-only share. Nothing in it comes from the agent image, and nothing in
# it needs the image's tools: busybox and the exec helper are static; the agent is Claude Code's
# Linux arm64 build (dynamically linked against glibc, so the image needs glibc).
# Usage: box-layer.sh HELPER CLAUDE_EXE [LAYER_DIR]   (default /srv/oci/box-layer)
set -euo pipefail
HELPER=$1 CLAUDE=$2 L=${3:-/srv/oci/box-layer}
HERE=$(cd "$(dirname "$0")/.." && pwd)
sudo rm -rf "$L.tmp"; sudo mkdir -p "$L.tmp/bin" "$L.tmp/agent"
sudo cp /usr/sbin/busybox "$L.tmp/bin/busybox"
sudo cp "$HELPER" "$L.tmp/bin/box-exec-helper"
sudo cp "$CLAUDE" "$L.tmp/agent/claude"
sudo cp "$HERE/agent-vm/image-init.sh" "$L.tmp/init.sh"
sudo chmod 0555 "$L.tmp/bin/"* "$L.tmp/agent/claude" "$L.tmp/init.sh"
( cd "$L.tmp" && sudo find . -type f ! -name LAYER -exec sha256sum {} + | sort -k2 | sudo tee LAYER > /dev/null )
sudo chown -R root:root "$L.tmp"
sudo rm -rf "$L"; sudo mv "$L.tmp" "$L"
echo "box layer $L:"; cat "$L/LAYER"
