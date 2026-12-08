#!/bin/bash
# PROTOTYPE (OCI image): a workload run with the agent VM booted from an image and the trusted VM
# booted from a rootfs with no tool or MCP programs (/srv/vm/policy-notools).
# Usage: [IMAGE=ref] [WL_TOML=..] [WL_POLICY=..] [WL_MCP=..] oci-wl.sh NAME AGENT_CMD...
set -u
REF=${IMAGE:-localhost/box-workload:poc}
ID=$(podman image inspect --format '{{.Id}}' "$REF") || exit 1
export AGENT_IMAGE=sha256:$ID POLICY_ROOT=${POLICY_ROOT:-/srv/vm/policy-notools} REMOTE_EXEC=1
export WL_TOML=${WL_TOML:-$HOME/wl/box-image.toml} WL_POLICY=${WL_POLICY:-$HOME/wl/policy-image.dw}
# IMAGE_MANIFEST_FOR=box.toml: write a manifest of this image for that box.toml first, beside the
# default one, and give the trusted VM that one.
if [ -n "${IMAGE_MANIFEST_FOR:-}" ]; then
  export IMAGE_MANIFEST_DIR=/srv/oci/manifest/$ID-$(basename "$IMAGE_MANIFEST_FOR" .toml); mkdir -p $IMAGE_MANIFEST_DIR
  python3 ~/box-oci/poc/pair-of-vms/host/image-manifest.py /srv/oci/rootfs/$ID "$IMAGE_MANIFEST_FOR" sha256:$ID "$REF" > $IMAGE_MANIFEST_DIR/manifest.json
fi
exec ~/wl-run.sh "$@"
