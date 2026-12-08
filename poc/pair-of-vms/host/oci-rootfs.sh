#!/bin/bash
# PROTOTYPE (pair of VMs): unpack an agent image into a rootfs dir keyed by its digest, add Box's
# boot stub, and write the image manifest for a box.toml.
# Usage: oci-rootfs.sh REFERENCE BOX_TOML [BUILD_CONTEXT DOCKERFILE]
#   With BUILD_CONTEXT, `podman build` makes REFERENCE first; otherwise it is pulled if absent.
# Output (paths printed at the end):
#   /srv/oci/rootfs/<id>/               the unpacked image, booted as the agent VM's root
#   /srv/oci/rootfs/<id>/.box-boot/     Box's boot stub: a static busybox and boot.sh, which mount
#                                       Box's read-only layer at /.box (see box-layer.sh)
#   /srv/oci/manifest/<id>/manifest.json  what Box in the trusted VM reads, shared read-only
# The digest is the image ID (the sha256 of its config), which names this content exactly.
set -euo pipefail
REF=$1 BOXTOML=$2
HERE=$(cd "$(dirname "$0")/.." && pwd)
if [ $# -ge 4 ]; then
  podman build -q -t "$REF" -f "$4" "$3" > /dev/null
elif ! podman image exists "$REF"; then
  podman pull -q "$REF" > /dev/null
fi
ID=$(podman image inspect --format '{{.Id}}' "$REF")
R=/srv/oci/rootfs/$ID M=/srv/oci/manifest/$ID
sudo mkdir -p /srv/oci/rootfs /srv/oci/manifest; sudo chown "$(id -u):$(id -g)" /srv/oci/rootfs /srv/oci/manifest
if [ ! -e "$R/.unpacked" ]; then
  rm -rf "$R.tmp"; mkdir -p "$R.tmp"
  C=$(podman create "$REF" /bin/true)
  # Unprivileged unpack: owners and device nodes are dropped; the VM sees host-owned files.
  podman export "$C" | tar -x -C "$R.tmp" --no-same-owner --exclude='dev/*' 2>/dev/null || true
  podman rm -f "$C" > /dev/null
  rm -rf "$R"; mv "$R.tmp" "$R"
  echo "sha256:$ID $REF $(date -u +%FT%TZ)" > "$R/.unpacked"
fi
# Box's boot stub. The image's entrypoint never runs; the VM starts this instead.
mkdir -p "$R/.box-boot" "$R/.box"
cp /usr/sbin/busybox "$R/.box-boot/busybox"
cp "$HERE/agent-vm/image-boot.sh" "$R/.box-boot/boot.sh"
mkdir -p "$M"
python3 "$HERE/host/image-manifest.py" "$R" "$BOXTOML" "sha256:$ID" "$REF" > "$M/manifest.json"
echo "image  $REF sha256:$ID"
echo "rootfs $R"
echo "manifest $M/manifest.json ($(python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print(len(d['files']),'files,',len(d['missing']),'missing')" "$M/manifest.json"))"
