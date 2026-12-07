#!/bin/bash
# Host orchestrator (the thin host). Usage: pair-run.sh AGENT_CMD...
set -u
ulimit -n 524288
H=/srv/handoff; P=/tmp/pair
rm -rf $H/* $P; mkdir -p $H $P
rm -f /tmp/passt.sock; passt --no-map-gw -s /tmp/passt.sock -f -q >/tmp/passt.log 2>&1 & PASST=$!
sleep 0.3
T0=$(date +%s.%N)
~/krun-launch --root /srv/vm/policy --cpus ${POLICY_CPUS:-4} --mem ${POLICY_MEM:-2048} --net passt:/tmp/passt.sock --fs handoff:$H ${POLICY_FS:-} \
  --vsock 1024:$P/broker.sock:listen --vsock 1025:$P/egress.sock:listen --vsock 1026:$P/otlp.sock:listen --vsock 1027:$P/sftp.sock:listen \
  --vsock 1028:$P/vmfs.sock:listen --vsock 1029:$P/exec.sock --env REMOTE_EXEC=${REMOTE_EXEC:-} --env VMFS=${VMFS:-} --env VMFS_PLANT=${VMFS_PLANT:-} --env VMFS_LOCAL=${VMFS_LOCAL:-} --env VMFS_STATE=${VMFS_STATE:-} --env VMFS_PERF=${VMFS_PERF:-} --env VMFS_TTL_MS=${VMFS_TTL_MS:-0} --env BOXCFG=${BOXCFG:-} --env WL=${WL:-} --env VMFS_NOFILE=${VMFS_NOFILE:-} --env VMFS_DIR_FDS=${VMFS_DIR_FDS:-} \
  -- /poc/policy-init.sh > $P/policy-console.log 2>&1 & POLICY=$!
for i in $(seq 300); do [ -e $H/ready ] && break; sleep 0.1; done
[ -e $H/ready ] || { echo "policy VM not ready"; cat $H/box.log; kill $POLICY $PASST; exit 1; }
T1=$(date +%s.%N); echo "pair: policy ready in $(echo "$T1-$T0" | bc 2>/dev/null || python3 -c "print($T1-$T0)")s ($(cat $H/ready))"
# The host never writes into the agent rootfs (guest-writable: symlinks there redirect host writes).
# The contract goes in a fresh host-owned dir, shared read-only.
C=$P/contract; mkdir -p $C/bin $C/trust
cp -a $H/export/bin/. $C/bin/; cp $H/export/trust/cert.pem $C/trust/
[ -f $H/vmfs-exports ] && cp $H/vmfs-exports $C/vmfs-exports
# The workload env goes in through the contract, applied to the workload only: in the VM's boot env, TMPDIR kills its init.
cp $H/workload.env $C/workload.env
FWD=(); [ -n "${VMFS:-}" ] && FWD=(--fsfwd vmfs:$P/vmfs.sock)
~/krun-launch --root /srv/vm/agent --cpus ${AGENT_CPUS:-4} --mem ${AGENT_MEM:-2048} --net none --fs contract:$P/contract:ro ${AGENT_FS:-} "${FWD[@]}" ${OUT:+--fs out:$OUT} --env VMFS=${VMFS:-} --env PROBE=${PROBE:-} --env "TASK=${TASK:-}" \
  --vsock 1024:$P/broker.sock --vsock 1025:$P/egress.sock --vsock 1026:$P/otlp.sock --vsock 1027:$P/sftp.sock --vsock 1029:$P/exec.sock:listen --env REMOTE_EXEC=${REMOTE_EXEC:-} --env SFTP_WORK=${SFTP_WORK:-} --env SSHFS_OPTS=${SSHFS_OPTS:-cache=no} \
  -- /poc/agent-init.sh "$@"
touch $H/agent.done
wait $POLICY; kill $PASST 2>/dev/null
echo "--- policy box.log (tail)"; tail -${BOXLOG_LINES:-6} $H/box.log
