# PROTOTYPE (OCI image): run Claude Code from Box's layer (/.box/agent/claude) in the agent VM.
# Runs as root; Claude Code itself runs as uid 1000 inside $BOX_SANDBOX (see image-init.sh).
# Plain sh, so it runs in an image with no bash, jq or python. The host summarises /out/claude.jsonl.
# /out/task.txt is the prompt; /out/mcp.json, when present, is Claude's MCP config.
export CLAUDE_CODE_USE_BEDROCK=1 ANTHROPIC_MODEL="${MODEL:-us.anthropic.claude-sonnet-5}" \
  CLAUDE_CONFIG_DIR="${CLAUDE_CONFIG_DIR:-/home/box/.claude}" DISABLE_AUTOUPDATER=1 \
  CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 TMPDIR="${TMPDIR:-/tmp}" CLAUDE_CODE_TMPDIR="${CLAUDE_CODE_TMPDIR:-${TMPDIR:-/tmp}}"
mkdir -p "$CLAUDE_CONFIG_DIR" "$TMPDIR"
cd /home/box/work
TASK="$(cat /out/task.txt 2>/dev/null)"
[ -n "$TASK" ] || TASK="Run the shell command: echo hello from the box. Then report its output."
if [ -f /out/mcp.json ]; then
  set -- --mcp-config /out/mcp.json --strict-mcp-config
else
  set --
fi
$BOX_SANDBOX -- 1000 1000 /.box/agent/claude -p "$TASK" --dangerously-skip-permissions --output-format stream-json --verbose "$@" \
  > /tmp/claude.jsonl 2> /tmp/claude.err
rc=$?; echo "claude exit=$rc"
cp /tmp/claude.jsonl /tmp/claude.err /out/ 2>/dev/null
echo "--- stderr"; tail -n 5 /tmp/claude.err
