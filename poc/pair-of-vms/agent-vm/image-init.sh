# PROTOTYPE (pair of VMs): Box's init in an agent VM booted from an OCI image. It runs from Box's
# read-only layer (/.box) under Box's static busybox, and uses no program from the image: the
# bridges and the privilege drop are the static exec helper, and the agent is /.box/agent/claude.
# No network; only vsock to the trusted VM's endpoints. Args: the agent command, which runs as
# root and starts the agent itself with "$BOX_SANDBOX -- 1000 1000 PROGRAM ARGS".
# PROTOTYPE (agent sandbox): the image root is read-only once every mount point exists; writable
# places are tmpfs or Box's boxfs grants. The agent runs inside `box-exec-helper sandbox`: only
# Claude Code and Box's aliases can be executed, and it can't open a vsock socket.
# PROTOTYPE (egress broker): the exec helper is also the VM's network broker. The agent's sandbox
# and every program the helper spawns run under its seccomp filter, so a program that ignores the
# proxy variables still reaches the outside only through Box's gateway. Names resolve at
# 127.0.0.53 to synthetic addresses, and Box's CA joins the image's system trust store.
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
# The broker's resolver: names resolve only to synthetic addresses the broker maps back to names.
printf 'nameserver 127.0.0.53\noptions timeout:2 attempts:2\n' > /run/box/resolv.conf; chmod 0644 /run/box/resolv.conf
[ -e /etc/resolv.conf ] || [ -L /etc/resolv.conf ] || : > /etc/resolv.conf
mount --bind /run/box/resolv.conf "$(readlink -f /etc/resolv.conf 2>/dev/null || echo /etc/resolv.conf)" 2>/dev/null \
  || { rm -f /etc/resolv.conf; : > /etc/resolv.conf; mount --bind /run/box/resolv.conf /etc/resolv.conf; }
# Box's CA in the image's system trust store: the gateway terminates TLS with it, and a program that
# ignores the proxy variables often ignores the CA variables too. Each bundle file gets a copy with
# Box's CA appended, bound over it (read-only), so the image's own files are untouched.
mkdir -p /run/box/ca; n=0
for b in /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/certs/ca-certificates.crt /etc/ssl/cert.pem; do
  r=$(readlink -f "$b" 2>/dev/null) || continue; [ -f "$r" ] || continue
  grep -qxF "$r" /run/box/ca/done 2>/dev/null && continue; echo "$r" >> /run/box/ca/done
  n=$((n+1)); cat "$r" $S/trust/cert.pem > /run/box/ca/$n.pem; chmod 0444 /run/box/ca/$n.pem
  mount --bind /run/box/ca/$n.pem "$r" && mount -o remount,bind,ro "$r" && echo "agent: Box's CA added to $r"
done
# OpenSSL's default CA file, when the image has only a hashed directory there (Fedora 44 has no
# /etc/pki/tls/cert.pem): OpenSSL loads both, so the bundle with Box's CA goes at the file's path.
for f in /etc/pki/tls/cert.pem /usr/lib/ssl/cert.pem; do
  # An empty file is the mount point an earlier boot left in the image root.
  [ -d "${f%/*}" ] && [ ! -s "$f" ] && [ ! -L "$f" ] && [ -f /run/box/ca/1.pem ] || continue
  [ -e "$f" ] || : > "$f"; mount --bind /run/box/ca/1.pem "$f" && mount -o remount,bind,ro "$f" && echo "agent: Box's CA bundle at $f"
done
# Every mount point exists now: the image root goes read-only for everyone, root included.
mount -o remount,ro / && echo "agent: image root is read-only"
( umask 077; : > /tmp/exec-helper.log )
NB=/run/box/net-broker.sock
$X --vsock 1029 --log /tmp/exec-helper.log --sudo-uid 1000 --image /run/box/image --net-broker $NB &
sleep 0.2; echo "agent: image ${AGENT_IMAGE:-none}; exec helper on vsock 1029 ($(head -1 /tmp/exec-helper.log | cut -d' ' -f2-))"
# The workload environment, from bash's `export -p` form into plain exports.
sed -n 's/^declare -x \([A-Za-z_][A-Za-z0-9_]*\)=\(".*"\)$/export \1=\2/p' /contract/workload.env > /run/box/workload.env
# The agent's exec allowlist: Claude Code and each of Box's aliases.
EXECS="--net-broker $NB --exec /.box/agent/claude"; for f in $S/bin/*; do EXECS="$EXECS --exec $f"; done
# The launcher: the workload environment, Box's agent on PATH after Box's aliases, and the sandbox
# prefix it starts the agent with.
( . /run/box/workload.env; export PATH="$PATH:/.box/agent" BOX_AGENT=/.box/agent/claude BOX_SANDBOX="$X sandbox $EXECS"; exec "$@" )
rc=$?; echo "agent exit=$rc"
[ -d /out ] && cp /tmp/exec-helper.log /out/exec-helper.log 2>/dev/null
[ -d /out ] && ps -o pid,user,args > /out/ps-end.txt 2>/dev/null
