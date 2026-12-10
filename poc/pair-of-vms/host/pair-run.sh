#!/bin/bash
# Host orchestrator (the thin host). Usage: pair-run.sh AGENT_CMD...
# PROTOTYPE (OCI image): AGENT_IMAGE=<digest> boots the agent VM from /srv/oci/rootfs/<id> with Box's
# read-only layer at /.box (BOX_LAYER), and gives the trusted VM the image manifest read-only.
# POLICY_ROOT picks the trusted VM's rootfs (default /srv/vm/policy).
set -u
ulimit -n 524288
H=/srv/handoff; P=/tmp/pair
rm -rf $H/* $P; mkdir -p $H $P
rm -f /tmp/passt.sock; passt --no-map-gw -s /tmp/passt.sock -f -q >/tmp/passt.log 2>&1 & PASST=$!
sleep 0.3
POLICY_ROOT=${POLICY_ROOT:-/srv/vm/policy}
IMG_FS=(); IMG_ENV=(); AGENT_ROOT=/srv/vm/agent; AGENT_BOOT=(/poc/agent-init.sh); AGENT_IMG=()
if [ -n "${AGENT_IMAGE:-}" ]; then
  ID=${AGENT_IMAGE#sha256:}
  IMG_FS=(--fs image:${IMAGE_MANIFEST_DIR:-/srv/oci/manifest/$ID}:ro); IMG_ENV=(--env AGENT_IMAGE_MANIFEST=/image/manifest.json)
  AGENT_ROOT=/srv/oci/rootfs/$ID; AGENT_BOOT=(/.box-boot/busybox sh /.box-boot/boot.sh)
  AGENT_IMG=(--fs boxlayer:${BOX_LAYER:-/srv/oci/box-layer}:ro --fs poc:${POC_AGENT:-/srv/oci/poc-agent}:ro --env AGENT_IMAGE=$AGENT_IMAGE)
  echo "pair: agent image $AGENT_IMAGE, trusted rootfs $POLICY_ROOT"
fi
T0=$(date +%s.%N)
~/krun-launch --root $POLICY_ROOT "${IMG_FS[@]}" "${IMG_ENV[@]}" --cpus ${POLICY_CPUS:-4} --mem ${POLICY_MEM:-2048} --net passt:/tmp/passt.sock --fs handoff:$H ${POLICY_FS:-} \
  --vsock 1024:$P/broker.sock:listen --vsock 1025:$P/egress.sock:listen --vsock 1026:$P/otlp.sock:listen --vsock 1027:$P/sftp.sock:listen \
  --vsock 1028:$P/boxfs.sock:listen --vsock 1029:$P/exec.sock --vsock 1030:$P/dns.sock:listen --env REMOTE_EXEC=${REMOTE_EXEC:-} --env BOXFS=${BOXFS:-} --env BOXFS_PLANT=${BOXFS_PLANT:-} --env BOXFS_LOCAL=${BOXFS_LOCAL:-} --env BOXFS_STATE=${BOXFS_STATE:-} --env BOXFS_PERF=${BOXFS_PERF:-} --env BOXFS_TTL_MS=${BOXFS_TTL_MS:-0} --env BOXCFG=${BOXCFG:-} --env WL=${WL:-} --env BOXFS_NOFILE=${BOXFS_NOFILE:-} --env BOXFS_DIR_FDS=${BOXFS_DIR_FDS:-} \
  -- /poc/policy-init.sh > $P/policy-console.log 2>&1 & POLICY=$!
for i in $(seq 300); do [ -e $H/ready ] && break; sleep 0.1; done
[ -e $H/ready ] || { echo "policy VM not ready"; cat $H/box.log; kill $POLICY $PASST; exit 1; }
T1=$(date +%s.%N); echo "pair: policy ready in $(echo "$T1-$T0" | bc 2>/dev/null || python3 -c "print($T1-$T0)")s ($(cat $H/ready))"
# The host never writes into the agent rootfs (guest-writable: symlinks there redirect host writes).
# The contract goes in a fresh host-owned dir, shared read-only.
C=$P/contract; mkdir -p $C/bin $C/trust
cp -a $H/export/bin/. $C/bin/; cp $H/export/trust/cert.pem $C/trust/
# Java reads a keystore, not PEM: Box's CA as a PKCS12 trust store (Box would write it beside cert.pem).
# Its certificate bag is not encrypted: the JDK opens its default store with no password.
openssl pkcs12 -export -nokeys -in $C/trust/cert.pem -out $C/trust/cacerts.p12 -jdktrust anyExtendedKeyUsage -certpbe NONE -passout pass:changeit -name box-ca 2>/dev/null
[ -f $H/boxfs-exports ] && cp $H/boxfs-exports $C/boxfs-exports
# The workload env goes in through the contract, applied to the workload only: in the VM's boot env, TMPDIR kills its init.
cp $H/workload.env $C/workload.env
FWD=(); [ -n "${BOXFS:-}" ] && FWD=(--fsfwd boxfs:$P/boxfs.sock)
~/krun-launch --root $AGENT_ROOT "${AGENT_IMG[@]}" --cpus ${AGENT_CPUS:-4} --mem ${AGENT_MEM:-2048} --net none --fs contract:$P/contract:ro ${AGENT_FS:-} "${FWD[@]}" ${OUT:+--fs out:$OUT} --env BOXFS=${BOXFS:-} --env PROBE=${PROBE:-} --env "TASK=${TASK:-}" \
  --vsock 1024:$P/broker.sock --vsock 1025:$P/egress.sock --vsock 1026:$P/otlp.sock --vsock 1027:$P/sftp.sock --vsock 1029:$P/exec.sock:listen --vsock 1030:$P/dns.sock --env TOOL_UID=${TOOL_UID:-} --env REMOTE_EXEC=${REMOTE_EXEC:-} --env SFTP_WORK=${SFTP_WORK:-} --env SSHFS_OPTS=${SSHFS_OPTS:-cache=no} \
  -- "${AGENT_BOOT[@]}" "$@"
touch $H/agent.done
wait $POLICY; kill $PASST 2>/dev/null
echo "--- policy box.log (tail)"; tail -${BOXLOG_LINES:-6} $H/box.log
