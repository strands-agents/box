#!/bin/bash
# POC real-workload run. Resets the trusted VM's workspace from ~/wl, then runs pair-run.sh.
# Usage: wl-run.sh NAME AGENT_CMD...   (results in ~/wl-out/NAME)
set -u
N=$1; shift
W=/srv/vm/policy/home/box/work
sudo rm -rf /srv/vm/policy/home/box/.box-claude
sudo rm -rf $W; mkdir -p $W; cp -a ~/wl/seed/. $W/
mkdir -p /srv/vm/policy/home/box/cargo-home /srv/vm/policy/home/box/npm-cache
O=~/wl-out/$N; rm -rf $O; mkdir -p $O; [ -n "${WLTASK:-}" ] && cp ~/wl/task.txt $O/; [ -n "${CLAUDE_ENV:-}" ] && cp $CLAUDE_ENV $O/claude-env
sudo mkdir -p /srv/vm/policy/poc/wl; sudo cp ~/wl/box.toml ~/wl/policy.dw /srv/vm/policy/poc/wl/
T0=$(date +%s)
REMOTE_EXEC=${REMOTE_EXEC:-} WL=1 BOXCFG=/poc/wl/box.toml VMFS=1 VMFS_STATE=tmpfs VMFS_TTL_MS=${VMFS_TTL_MS:-1000} OUT=$O POLICY_MEM=${POLICY_MEM:-6144} AGENT_MEM=${AGENT_MEM:-4096} BOXLOG_LINES=60 \
  ~/pair-run.sh "$@" 2>&1 | tee $O/run.log
echo "wall $(( $(date +%s) - T0 ))s" | tee -a $O/run.log
cp /srv/handoff/box.log /srv/handoff/records.jsonl /srv/handoff/fdcount $O/ 2>/dev/null
python3 ~/decisions.py $O/records.jsonl > $O/decisions.txt 2>&1
