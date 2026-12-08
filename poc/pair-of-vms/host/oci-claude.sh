#!/bin/bash
# PROTOTYPE (OCI image): a Claude session in an agent VM booted from an image. Claude Code comes from
# Box's layer. Env as for oci-wl.sh, plus WL_TASK (prompt file) and WL_MCP (Claude's MCP config).
N=$1; shift
WLTASK=1 exec ~/oci-wl.sh "$N" /.box/bin/busybox sh /poc/image-claude.sh "$@"
