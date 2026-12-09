#!/bin/bash
# Native Box serving boxfs on a Unix socket, then the hostile client against it. Only the grants are
# served: the workspace, a read-only and a writable root, and Claude's ~/.box-claude.
# Usage: boxfs-native-grants.sh   (DIR_FDS=4 by default, to force descriptor evictions)
set -u
D=/tmp/boxfsnat-grants-$$; mkdir -p $D
mkdir -p ~/boxfs-ro ~/boxfs-rw ~/.box-claude ~/boxfs-sibling; echo ro > ~/boxfs-ro/ro.txt; rm -f ~/boxfs-rw/* ~/.box-claude/forbidden.txt
cp "$(dirname "$0")/boxfs-native.dw" $D/policy.dw
cat > $D/box.toml <<TOML
name = "boxfsnat"
box_dir = "$D/state"
policy = "$D/policy.dw"
[agent]
command = ["/usr/bin/sleep", "40"]
workspace = "$HOME/work"
[agent.env]
PATH = "/usr/bin:/bin"
[agent.filesystem]
read = ["$HOME/work", "$HOME/boxfs-ro", "$HOME/boxfs-rw", "$HOME/.box-claude", "/usr/share/zoneinfo"]
write = ["$HOME/work", "$HOME/boxfs-rw", "$HOME/.box-claude"]
TOML
rm -f /tmp/boxfs-native.sock /tmp/boxfsnat-exports
STRANDS_BOX_BOXFS=unix:/tmp/boxfs-native.sock:/tmp/boxfsnat-exports BOXFS_TTL_MS=1000 BOXFS_DIR_FDS=${DIR_FDS:-4} \
  ~/run/box-core/box run --config $D/box.toml > $D/box.log 2>&1 &
BOX=$!
for i in $(seq 100); do [ -S /tmp/boxfs-native.sock ] && break; sleep 0.1; done
echo "--- manifest"; cat /tmp/boxfsnat-exports
R=$D/state/private/telemetry/records.jsonl
WS=$HOME/work RO=$HOME/boxfs-ro RW=$HOME/boxfs-rw HIDDEN=$HOME/run SIBLING=$HOME/boxfs-sibling RECORDS=$R \
  FORBIDDEN=$HOME/.box-claude/forbidden.txt python3 ~/boxfs-hostile.py /tmp/boxfs-native.sock $HOME/work ${DIR_FDS:-4}
wait $BOX 2>/dev/null; sleep 1
echo "--- box.log boxfs lines"; grep "\[boxfs\]" $D/box.log | grep -v opcode | head
python3 ~/decisions.py $R | head -30
