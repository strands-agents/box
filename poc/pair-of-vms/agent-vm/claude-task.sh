#!/bin/bash
export CLAUDE_CODE_USE_BEDROCK=1 ANTHROPIC_MODEL="${MODEL:-us.anthropic.claude-sonnet-5}" CLAUDE_CONFIG_DIR="${CLAUDE_CONFIG_DIR:-/home/box/.claude}" \
  DISABLE_AUTOUPDATER=1 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 TMPDIR="${TMPDIR:-/tmp}" CLAUDE_CODE_TMPDIR="${CLAUDE_CODE_TMPDIR:-${TMPDIR:-/tmp}}"
# POC: /out/claude-env may move Claude's temp and config dirs (e.g. into the boxfs mount, where Box Shell sees them).
[ -f /out/claude-env ] && . /out/claude-env
mkdir -p $CLAUDE_CONFIG_DIR $TMPDIR
cd /home/box/work
[ -z "${TASK:-}" ] && [ -f /out/task.txt ] && TASK="$(cat /out/task.txt)"
/usr/local/bin/claude -p "${TASK:-Look at the files in the current project. Read README.md and tell me what it says. Then append the line 'edited by claude' to README.md and show me the final file. Report exactly which tools you used and whether any failed.}" \
  --dangerously-skip-permissions --output-format stream-json --verbose > /tmp/claude.jsonl 2>/tmp/claude.err
rc=$?; echo "claude exit=$rc"; [ -d /out ] && cp /tmp/claude.jsonl /tmp/claude.err /out/ 2>/dev/null
python3 - <<'PY' 2>/dev/null || jq -c 'select(.type=="assistant" or .type=="user") | .message.content[] | select(.type=="tool_use" or .type=="tool_result") | if .type=="tool_use" then {tool:.name,input:.input} else {result:(.content|tostring|.[0:300]),err:.is_error} end' /tmp/claude.jsonl
PY
jq -r 'select(.type=="result") | .result' /tmp/claude.jsonl | head -40
echo "--- stderr"; tail -5 /tmp/claude.err
