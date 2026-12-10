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
# 127.0.0.53, which forwards to the trusted VM, and Box's CA joins the image's trust stores.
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
if [ -n "${TOOL_UID:-}" ] && ! grep -q "^[^:]*:[^:]*:$TOOL_UID:" /etc/passwd; then
  cat /etc/passwd > /run/box/passwd.t; echo "boxtool:x:$TOOL_UID:$TOOL_UID:box tools:/home/box:/bin/sh" >> /run/box/passwd.t
  cat /etc/group > /run/box/group.t; echo "boxtool:x:$TOOL_UID:" >> /run/box/group.t
  for f in passwd group; do mount --bind /run/box/$f.t /etc/$f; done
fi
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
# TOOL_UID=N: tools run as uid N with file-access capabilities only, so a tool can't signal or trace
# the helper (root), and the agent (uid 1000) can't trace a tool. Their caches are that uid's.
TU=${TOOL_UID:-0}
for d in cargo-home npm-cache .npm; do mkdir -p /home/box/$d; mount -t tmpfs -o mode=0700,uid=$TU,gid=$TU tmpfs /home/box/$d; done
mkdir -p /home/box/.cache; mount -t tmpfs -o mode=0700,uid=1000,gid=1000 tmpfs /home/box/.cache
# The broker's resolver: each query is resolved in the trusted VM; the broker maps the answers back
# to their names.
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
# p11-kit's anchors, which GnuTLS and NSS read instead of a bundle file on Fedora (GNU wget is
# wget2 on GnuTLS): the image's anchors plus Box's CA, bound over the directory.
A=/etc/pki/ca-trust/source/anchors
if [ -d $A ]; then
  mkdir -p /run/box/ca/anchors; cp -a $A/. /run/box/ca/anchors/ 2>/dev/null; cp $S/trust/cert.pem /run/box/ca/anchors/strands-box-ca.pem
  chmod 0444 /run/box/ca/anchors/strands-box-ca.pem
  mount --bind /run/box/ca/anchors $A && mount -o remount,bind,ro $A && echo "agent: Box's CA is a p11-kit anchor in $A"
fi
# Java's trust store (a PKCS12 keystore, not PEM): a store holding Box's CA alone, bound over each
# JDK's cacerts. Every TLS connection ends at the gateway, which verifies the real certificate.
[ -f /contract/trust/cacerts.p12 ] && cp /contract/trust/cacerts.p12 /run/box/ca/cacerts.p12 && chmod 0444 /run/box/ca/cacerts.p12
for j in /etc/pki/ca-trust/extracted/java/cacerts /etc/ssl/certs/java/cacerts /usr/lib/jvm/*/lib/security/cacerts; do
  [ -f /run/box/ca/cacerts.p12 ] || break
  r=$(readlink -f "$j" 2>/dev/null) || continue; [ -f "$r" ] || continue
  grep -qxF "$r" /run/box/ca/done-java 2>/dev/null && continue; echo "$r" >> /run/box/ca/done-java
  mount --bind /run/box/ca/cacerts.p12 "$r" && mount -o remount,bind,ro "$r" && echo "agent: Box's CA is Java's trust store at $r"
done
# Every mount point exists now: the image root goes read-only for everyone, root included.
mount -o remount,ro / && echo "agent: image root is read-only"
( umask 077; : > /tmp/exec-helper.log )
NB=/run/box/net-broker.sock
$X --vsock 1029 --log /tmp/exec-helper.log --sudo-uid 1000 ${TOOL_UID:+--tool-uid $TOOL_UID} --image /run/box/image --net-broker $NB &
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
