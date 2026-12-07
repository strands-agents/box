#!/bin/bash
# Native Box serving vmfs on a Unix socket, then the hostile client against it. Only the grants are
# served: the workspace, a read-only and a writable root, and Claude's ~/.box-claude.
# Usage: vmfs-native-grants.sh   (DIR_FDS=4 by default, to force descriptor evictions)
set -u
D=/tmp/vmfsnat-grants-$$; mkdir -p $D
mkdir -p ~/vmfs-ro ~/vmfs-rw ~/.box-claude ~/vmfs-sibling; echo ro > ~/vmfs-ro/ro.txt; rm -f ~/vmfs-rw/* ~/.box-claude/forbidden.txt
cp "$(dirname "$0")/vmfs-native.dw" $D/policy.dw
cat > $D/box.toml <<TOML
name = "vmfsnat"
box_dir = "$D/state"
policy = "$D/policy.dw"
[agent]
command = ["/usr/bin/sleep", "40"]
workspace = "$HOME/work"
[agent.env]
PATH = "/usr/bin:/bin"
[agent.filesystem]
read = ["$HOME/work", "$HOME/vmfs-ro", "$HOME/vmfs-rw", "$HOME/.box-claude", "/usr/share/zoneinfo"]
write = ["$HOME/work", "$HOME/vmfs-rw", "$HOME/.box-claude"]
TOML
rm -f /tmp/vmfs-native.sock /tmp/vmfsnat-exports
STRANDS_BOX_VMFS=unix:/tmp/vmfs-native.sock:/tmp/vmfsnat-exports VMFS_TTL_MS=1000 VMFS_DIR_FDS=${DIR_FDS:-4} \
  ~/run/box-core/box run --config $D/box.toml > $D/box.log 2>&1 &
BOX=$!
for i in $(seq 100); do [ -S /tmp/vmfs-native.sock ] && break; sleep 0.1; done
echo "--- manifest"; cat /tmp/vmfsnat-exports
R=$D/state/private/telemetry/records.jsonl
WS=$HOME/work RO=$HOME/vmfs-ro RW=$HOME/vmfs-rw HIDDEN=$HOME/run SIBLING=$HOME/vmfs-sibling RECORDS=$R \
  FORBIDDEN=$HOME/.box-claude/forbidden.txt python3 ~/vmfs-hostile.py /tmp/vmfs-native.sock $HOME/work ${DIR_FDS:-4}
wait $BOX 2>/dev/null; sleep 1
echo "--- box.log vmfs lines"; grep "\[vmfs\]" $D/box.log | grep -v opcode | head
python3 ~/decisions.py $R | head -30
