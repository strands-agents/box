#!/bin/sh
# PID 1 side of the policy VM (trusted). Starts Box, then bridges its agent-facing endpoints to vsock.
mount -t tmpfs tmpfs /tmp; chmod 1777 /tmp
mkdir -p /handoff && mount -t virtiofs handoff /handoff
mkdir -p /home/box/work /home/box/pair /home/box/.box-claude/config /home/box/.box-claude/tmp
chown 1000:1000 /home/box/work /home/box/pair /handoff /home/box/.box-claude /home/box/.box-claude/config /home/box/.box-claude/tmp
if [ -n "${BOXFS_LOCAL:-}" ]; then mount -t tmpfs -o mode=0755,uid=1000,gid=1000 tmpfs /home/box/work; echo local-work >> /handoff/ready.dbg; fi
# BOXFS_STATE=tmpfs: Box's own state (redb history, decision log) on local memory, fresh each run.
if [ "${BOXFS_STATE:-}" = tmpfs ]; then mount -t tmpfs -o mode=0755,uid=1000,gid=1000 tmpfs /home/box/pair; fi
if [ -n "${WL:-}" ]; then echo wl-work >> /handoff/ready.dbg; elif mount -t virtiofs work /home/box/work 2>/dev/null; then echo shared-work >> /handoff/ready.dbg; else [ -d /poc/workspace-seed ] && cp -a /poc/workspace-seed/. /home/box/work/ && chown -R 1000:1000 /home/box/work; fi
# BOXFS_PLANT=1: a pre-existing second link to .env, as a repository checkout could contain.
[ -n "${BOXFS_PLANT:-}" ] && ln -f /home/box/work/.env /home/box/work/hardalias.txt
cd /home/box/pair
# boxfs holds one O_PATH descriptor per inode the agent kernel knows; the init default hard limit is 4096.
[ -n "${WL:-}" ] && ulimit -n ${BOXFS_NOFILE:-1048576}
# BOXFS=1: Box serves the agent's grants and workspace on vsock 1028, and writes the mount manifest.
BOXFSENV=; [ -n "${BOXFS:-}" ] && BOXFSENV="STRANDS_BOX_BOXFS=vsock:1028:/handoff/boxfs-exports BOXFS_TRACE=1 BOXFS_TTL_MS=${BOXFS_TTL_MS:-0} BOXFS_DIR_FDS=${BOXFS_DIR_FDS:-}"
# REMOTE_EXEC=1: Box Shell still decides every spawn here; the admitted tool runs in the agent VM.
# CID 2 port 1029 is the host socket the agent VM's exec helper listens behind.
[ -n "${REMOTE_EXEC:-}" ] && BOXFSENV="$BOXFSENV STRANDS_BOX_REMOTE_EXEC=vsock:2:1029 REMOTE_EXEC_TRACE=1"
# AGENT_IMAGE_MANIFEST: tools and stdio MCP servers resolve in the agent image, from its manifest on
# a read-only share; this VM holds no copy of them. A stream's local end is the helper's `attach`.
if [ -n "${AGENT_IMAGE_MANIFEST:-}" ]; then
  mkdir -p /image && mount -t virtiofs -o ro image /image
  BOXFSENV="$BOXFSENV STRANDS_BOX_AGENT_IMAGE_MANIFEST=$AGENT_IMAGE_MANIFEST STRANDS_BOX_REMOTE_ATTACH=/usr/local/libexec/box-exec-helper"
fi
setpriv --reuid=1000 --regid=1000 --clear-groups env HOME=/home/box PATH=/usr/bin:/bin $BOXFSENV \
  /home/box/run/box-core/box run --config ${BOXCFG:-/poc/pv/box.toml} > /handoff/box.log 2>&1 &
BOXPID=$!
# Sample Box's open descriptors once a second (boxfs holds one per known inode).
[ -n "${WL:-}" ] && ( while kill -0 $BOXPID 2>/dev/null; do echo "$(date +%s) $(ls /proc/$BOXPID/fd 2>/dev/null | wc -l)" >> /handoff/fdcount; sleep 1; done ) &
i=0; while [ ! -s /handoff/workload.env ] && [ $i -lt 200 ]; do sleep 0.1; i=$((i+1)); done
# The proxy URL carries the run's caller credentials before the address; take the port after them.
EG=$(sed -n 's/^declare -x HTTPS_PROXY="[^"]*:\([0-9]*\)"$/\1/p' /handoff/workload.env)
OT=$(sed -n 's/^declare -x OTEL_EXPORTER_OTLP_ENDPOINT="http:\/\/127.0.0.1:\([0-9]*\)"/\1/p' /handoff/workload.env)
S=/home/box/pair/state
B="setpriv --reuid=1000 --regid=1000 --clear-groups"
$B socat VSOCK-LISTEN:1024,fork,reuseaddr UNIX-CONNECT:$S/run/box.sock 2>>/handoff/bridge.log &
$B socat VSOCK-LISTEN:1025,fork,reuseaddr TCP4:127.0.0.1:$EG 2>>/handoff/bridge.log &
$B socat VSOCK-LISTEN:1026,fork,reuseaddr TCP4:127.0.0.1:$OT 2>>/handoff/bridge.log &
# The agent VM's resolver forwards each query here as DNS over TCP; this VM's resolver answers it.
NS=$(awk '/^nameserver/{print $2; exit}' /etc/resolv.conf)
$B socat VSOCK-LISTEN:1030,fork,reuseaddr TCP4:$NS:53 2>>/handoff/bridge.log &
if [ -e /poc/sftp.on ]; then
  # Mediated-FS experiment: a path-based file protocol (SFTP) served from the policy VM over vsock.
  $B socat VSOCK-LISTEN:1027,fork,reuseaddr EXEC:"/usr/libexec/openssh/sftp-server -e -l INFO" 2>>/handoff/sftp.log &
fi
rm -rf /handoff/export; mkdir -p /handoff/export/bin /handoff/export/trust
cp -a $S/bin/. /handoff/export/bin/; cp $S/trust/cert.pem /handoff/export/trust/
if [ -n "${BOXFS_PERF:-}" ]; then
  # Profile Box while the agent runs (root may profile a non-dumpable process).
  perf record -N -a -F 999 --call-graph dwarf,16384 -o /tmp/perf.data > /handoff/perf.log 2>&1 & PERFPID=$!
  ( while [ ! -e /handoff/agent.done ]; do sleep 0.2; done; kill -INT $PERFPID; sleep 1
    perf report -i /tmp/perf.data --stdio --comm boxfs-session --children --sort symbol --percent-limit 4 -g caller,0.5,callee,function,percent --max-stack 40 > /handoff/perf.txt 2>&1 ) &
fi
echo "egress=$EG otlp=$OT" > /handoff/ready
wait $BOXPID; sleep 3; echo "box exit=$?" >> /handoff/box.log
cp $S/private/telemetry/records.jsonl /handoff/records.jsonl 2>/dev/null
