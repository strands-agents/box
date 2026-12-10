#!/usr/bin/bash
# PROTOTYPE (OCI image): a direct MCP probe through Box's alias, run as the agent inside its
# sandbox. The fetch server is a program in the agent image; Box's broker in the trusted VM decides
# every frame.
cd /home/box/work
# Arguments go to the server, matching a [mcp.fetch] command that declares them.
coproc M { $BOX_SANDBOX --quiet -- 1000 1000 /home/box/pair/state/bin/mcp-server-fetch "$@"; }
send() { echo "-> ${1:0:160}"; echo "$1" >&"${M[1]}"; }
recv() { local line; IFS= read -r -t 60 line <&"${M[0]}"; echo "<- ${line:0:600}"; }
echo "alias: $(command -v mcp-server-fetch)"
send '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"wl-mcp","version":"1"}}}'; recv
send '{"jsonrpc":"2.0","method":"notifications/initialized"}'
send '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'; recv
echo "### processes while the server runs (agent VM):"
/.box/bin/busybox ps -o pid,user,args | grep -E 'mcp-server-fetch|exec-helper' | grep -v grep
send '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fetch","arguments":{"url":"https://example.com/","max_length":400}}}'; recv
send '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"fetch","arguments":{"url":"https://example.org/","max_length":400}}}'; recv
send '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"fetch","arguments":{"url":"https://example.com/","max_length":200,"raw":true}}}'; recv
exec {M[1]}>&-
wait "$M_PID"; echo "### alias exit=$?"
