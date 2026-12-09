# PROTOTYPE (pair of VMs): Box's init in an agent VM booted from an OCI image. It runs from Box's
# read-only layer (/.box) under Box's static busybox, and uses no program from the image: the
# bridges and the privilege drop are the static exec helper, and the agent is /.box/agent/claude.
# No network; only vsock to the trusted VM's endpoints. Args: the agent command, which runs as
# root and starts the agent itself with "$BOX_SANDBOX -- 1000 1000 PROGRAM ARGS".
# PROTOTYPE (agent sandbox): the image root is read-only once every mount point exists; writable
# places are tmpfs or Box's boxfs grants. The agent runs inside `box-exec-helper sandbox`: only
# Claude Code and Box's aliases can be executed, and it can't open a vsock socket.
X=/.box/bin/box-exec-helper
mkdir -p /run 2>/dev/null; /.box/bin/busybox mount -t tmpfs -o mode=0755 tmpfs /run
/.box/bin/busybox mkdir -p /run/box/bb; /.box/bin/busybox --install -s /run/box/bb; chmod 0700 /run/box
export PATH=/run/box/bb
mount -t tmpfs tmpfs /tmp; chmod 1777 /tmp
# The image may not know uid 1000; give it a name without changing the image's own files.
for f in passwd group; do
  if ! grep -q '^[^:]*:[^:]*:1000:' /etc/$f 2>/dev/null; then
    cat /etc/$f > /run/box/$f 2>/dev/null
    [ $f = passwd ] && echo 'box:x:1000:1000:box:/home/box:/bin/sh' >> /run/box/$f || echo 'box:x:1000:' >> /run/box/$f
    mount --bind /run/box/$f /etc/$f
  fi
done
# The image this VM booted, from the host's boot arguments; the helper refuses any other.
echo "${AGENT_IMAGE:-}" > /run/box/image; chmod 0600 /run/box/image
S=/home/box/pair/state
mkdir -p /home/box/pair /contract; mount -t tmpfs -o mode=0700,uid=1000,gid=1000 tmpfs /home/box/pair
mount -t virtiofs contract /contract; mkdir -p $S/run $S/bin $S/trust
cp -a /contract/bin/. $S/bin/; cp /contract/trust/cert.pem $S/trust/; chown -R 1000:1000 /home/box/pair
# The aliases are exec-capable for the agent, so the agent must not be able to rewrite them.
chown -R 0:0 $S/bin; chmod 0555 $S/bin $S/bin/*
wenv() { sed -n "s/^declare -x $1=\"\(.*\)\"$/\1/p" /contract/workload.env; }
EG=$(wenv HTTPS_PROXY); EG=${EG##*:}; OT=$(wenv OTEL_EXPORTER_OTLP_ENDPOINT); OT=${OT##*:}
$X relay unix:$S/run/box.sock:1000 vsock:2:1024 2>/tmp/bridge.log &
$X relay tcp:127.0.0.1:$EG vsock:2:1025 2>>/tmp/bridge.log &
$X relay tcp:127.0.0.1:$OT vsock:2:1026 2>>/tmp/bridge.log &
mkdir -p /home/box/work
# The test harness's scripts (not part of the image or of Box's layer), read-only.
mkdir -p /poc; mount -t virtiofs -o ro poc /poc 2>/dev/null
if [ -n "${BOXFS:-}" ]; then
  if [ -f /contract/boxfs-exports ] && mkdir -p /.box-fs && mount -t virtiofs boxfs /.box-fs; then
    TAB=$(printf '\t')
    while IFS="$TAB" read -r p kind mode; do
      case "$p" in /*) ;; *) continue ;; esac
      if [ "$kind" = dir ]; then mkdir -p "$p"; else mkdir -p "$(dirname "$p")"; [ -e "$p" ] || touch "$p" 2>/dev/null; fi
      mount --bind "/.box-fs$p" "$p" 2>/dev/null && echo "agent: $p is served by Box ($mode)"
    done < /contract/boxfs-exports
  else
    echo "agent: no boxfs manifest; nothing is mounted"
  fi
fi
cd /home/box/work
mkdir -p /out; mount -t virtiofs out /out 2>/dev/null && chown 1000:1000 /out
# Writable scratch off the image: the tools' caches (root's: the tools run as root, so the agent
# can't plant code in them) and the agent's ~/.cache (Claude Code's MCP logs).
for d in cargo-home npm-cache .npm; do mkdir -p /home/box/$d; mount -t tmpfs -o mode=0700 tmpfs /home/box/$d; done
mkdir -p /home/box/.cache; mount -t tmpfs -o mode=0700,uid=1000,gid=1000 tmpfs /home/box/.cache
# Every mount point exists now: the image root goes read-only for everyone, root included.
mount -o remount,ro / && echo "agent: image root is read-only"
( umask 077; : > /tmp/exec-helper.log )
$X --vsock 1029 --log /tmp/exec-helper.log --sudo-uid 1000 --image /run/box/image &
sleep 0.1; echo "agent: image ${AGENT_IMAGE:-none}; exec helper on vsock 1029 ($(head -1 /tmp/exec-helper.log | cut -d' ' -f2-))"
# The workload environment, from bash's `export -p` form into plain exports.
sed -n 's/^declare -x \([A-Za-z_][A-Za-z0-9_]*\)=\(".*"\)$/export \1=\2/p' /contract/workload.env > /run/box/workload.env
# The agent's exec allowlist: Claude Code and each of Box's aliases.
EXECS="--exec /.box/agent/claude"; for f in $S/bin/*; do EXECS="$EXECS --exec $f"; done
# The launcher: the workload environment, Box's agent on PATH after Box's aliases, and the sandbox
# prefix it starts the agent with.
( . /run/box/workload.env; export PATH="$PATH:/.box/agent" BOX_AGENT=/.box/agent/claude BOX_SANDBOX="$X sandbox $EXECS"; exec "$@" )
rc=$?; echo "agent exit=$rc"
[ -d /out ] && cp /tmp/exec-helper.log /out/exec-helper.log 2>/dev/null
[ -d /out ] && ps -o pid,user,args > /out/ps-end.txt 2>/dev/null
