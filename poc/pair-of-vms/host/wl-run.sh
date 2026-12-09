#!/bin/bash
# POC real-workload run. Resets the trusted VM's workspace from ~/wl, then runs pair-run.sh.
# Usage: wl-run.sh NAME AGENT_CMD...   (results in ~/wl-out/NAME)
set -u
N=$1; shift
PR=${POLICY_ROOT:-/srv/vm/policy}
W=$PR/home/box/work
sudo rm -rf $PR/home/box/.box-claude
sudo rm -rf $W; mkdir -p $W; cp -a ~/wl/seed/. $W/
mkdir -p $PR/home/box/cargo-home $PR/home/box/npm-cache
O=~/wl-out/$N; rm -rf $O; mkdir -p $O; [ -n "${WLTASK:-}" ] && cp ${WL_TASK:-$HOME/wl/task.txt} $O/task.txt; [ -n "${CLAUDE_ENV:-}" ] && cp $CLAUDE_ENV $O/claude-env
# WL_TOML and WL_POLICY name another box.toml and policy.dw pair (default ~/wl/box.toml, ~/wl/policy.dw).
sudo mkdir -p $PR/poc/wl; sudo cp ${WL_TOML:-$HOME/wl/box.toml} $PR/poc/wl/box.toml; sudo cp ${WL_POLICY:-$HOME/wl/policy.dw} $PR/poc/wl/policy.dw
[ -n "${WL_MCP:-}" ] && cp $WL_MCP $O/mcp.json
T0=$(date +%s)
POLICY_ROOT=$PR AGENT_IMAGE=${AGENT_IMAGE:-} REMOTE_EXEC=${REMOTE_EXEC:-} WL=1 BOXCFG=/poc/wl/box.toml BOXFS=1 BOXFS_STATE=tmpfs BOXFS_TTL_MS=${BOXFS_TTL_MS:-1000} OUT=$O POLICY_MEM=${POLICY_MEM:-6144} AGENT_MEM=${AGENT_MEM:-4096} BOXLOG_LINES=60 \
  ~/pair-run.sh "$@" 2>&1 | tee $O/run.log
echo "wall $(( $(date +%s) - T0 ))s" | tee -a $O/run.log
cp /srv/handoff/box.log /srv/handoff/records.jsonl /srv/handoff/fdcount $O/ 2>/dev/null
python3 ~/decisions.py $O/records.jsonl > $O/decisions.txt 2>&1
