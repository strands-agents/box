#!/bin/sh
# PID 1 side of the agent VM. No network; only vsock to the policy VM's bridged endpoints.
mount -t tmpfs tmpfs /tmp; chmod 1777 /tmp
S=/home/box/pair/state
mkdir -p /home/box/pair /contract; mount -t tmpfs -o mode=0700,uid=1000,gid=1000 tmpfs /home/box/pair
mount -t virtiofs contract /contract; mkdir -p $S/run $S/bin $S/trust
cp -a /contract/bin/. $S/bin/; cp /contract/trust/cert.pem $S/trust/; chown -R 1000:1000 /home/box/pair
wenv() { sed -n "s/^declare -x $1=\"\(.*\)\"$/\1/p" /contract/workload.env; }
EG=$(wenv HTTPS_PROXY); EG=${EG##*:}; OT=$(wenv OTEL_EXPORTER_OTLP_ENDPOINT); OT=${OT##*:}
socat UNIX-LISTEN:$S/run/box.sock,fork,user=1000,mode=600 VSOCK-CONNECT:2:1024 2>/tmp/bridge.log &
socat TCP4-LISTEN:$EG,bind=127.0.0.1,fork,reuseaddr VSOCK-CONNECT:2:1025 2>>/tmp/bridge.log &
socat TCP4-LISTEN:$OT,bind=127.0.0.1,fork,reuseaddr VSOCK-CONNECT:2:1026 2>>/tmp/bridge.log &
sleep 0.3
if [ -n "${SFTP_WORK:-}" ]; then
  socat TCP4-LISTEN:7000,bind=127.0.0.1,fork,reuseaddr,nodelay VSOCK-CONNECT:2:1027 2>>/tmp/bridge.log &
  sleep 0.2; mkdir -p /home/box/work
  sshfs -o directport=7000,allow_other,${SSHFS_OPTS:-cache=no} 127.0.0.1:/home/box/work /home/box/work && echo "agent: workspace is SFTP-over-vsock from the policy VM"
fi
mkdir -p /home/box/work
if [ -n "${VMFS:-}" ]; then
  # One device holds every served root at its own absolute path; the manifest says which and how.
  if [ -f /contract/vmfs-exports ] && mkdir -p /.box/fs && mount -t virtiofs vmfs /.box/fs; then
    while IFS="$(printf '\t')" read -r p kind mode; do
      case "$p" in /*) ;; *) continue ;; esac
      if [ "$kind" = dir ]; then mkdir -p "$p"; else mkdir -p "$(dirname "$p")"; [ -e "$p" ] || : > "$p"; fi
      mount --bind "/.box/fs$p" "$p" && echo "agent: $p is served by Box ($mode)"
    done < /contract/vmfs-exports
  else
    echo "agent: no vmfs manifest; nothing is mounted"
  fi
fi
mount -t virtiofs work /home/box/work 2>/dev/null && echo "agent: workspace is a shared host dir"; chown 1000:1000 /home/box/work; cd /home/box/work
mkdir -p /out; mount -t virtiofs out /out 2>/dev/null && chown 1000:1000 /out
( [ -f /contract/workload.env ] && . /contract/workload.env; exec setpriv --reuid=1000 --regid=1000 --clear-groups "$@" )
echo "agent exit=$?"
