#!/bin/bash
# POC ONLY. macOS host orchestrator (the thin host) for the pair of VMs. Usage: pair-run.sh AGENT_CMD...
# Differences from host/pair-run.sh (Linux):
#  - Each VM's root is an ext4 image on virtio-blk, cloned fresh per run (APFS clone), not a host
#    directory: APFS is case-insensitive and cannot hold a Linux root's owners and device nodes.
#  - No passt: the trusted VM has no NIC here (fs path only), so the egress checks cannot pass.
#    Box still resolves its model credential at start, so it gets a static placeholder key.
set -u
ulimit -n 10240 2>/dev/null
# libkrun dlopens libkrunfw by leaf name; macOS searches only /usr/lib by default.
export DYLD_LIBRARY_PATH=/opt/homebrew/lib
D=$HOME/boxfs-macos; L=$D/krun-launch
H=$D/handoff; P=/tmp/pair
rm -rf "$H" "$P"; mkdir -p "$H" "$P" "$D/vm"
cp -c "$D/img/policy.ext4" "$D/vm/policy.ext4"; cp -c "$D/img/agent.ext4" "$D/vm/agent.ext4"
now() { perl -MTime::HiRes=time -e 'printf "%.3f\n", time'; }
T0=$(now)
"$L" --rootdisk "$D/vm/policy.ext4" --cpus 4 --mem 2048 --net none --fs handoff:"$H" \
  --vsock 1024:$P/broker.sock:listen --vsock 1025:$P/egress.sock:listen --vsock 1026:$P/otlp.sock:listen \
  --vsock 1028:$P/boxfs.sock:listen --env BOXFS=${BOXFS:-} --env BOXFS_PLANT=${BOXFS_PLANT:-} --env BOXFS_LOCAL=${BOXFS_LOCAL:-} --env BOXFS_STATE=${BOXFS_STATE:-} --env BOXFS_TTL_MS=${BOXFS_TTL_MS:-0} \
  --env AWS_ACCESS_KEY_ID=POC-PLACEHOLDER-KEY-ID --env AWS_SECRET_ACCESS_KEY=placeholder-not-a-real-key \
  -- /poc/policy-init.sh > $P/policy-console.log 2>&1 & POLICY=$!
for i in $(seq 600); do [ -e "$H/ready" ] && break; sleep 0.1; done
[ -e "$H/ready" ] || { echo "policy VM not ready"; tail -20 $P/policy-console.log; cat "$H/box.log" 2>/dev/null | tail -20; kill $POLICY; exit 1; }
T1=$(now); echo "pair: policy ready in $(echo "$T1 - $T0" | bc)s ($(cat "$H/ready"))"
C=$P/contract; mkdir -p $C/bin $C/trust
cp -a "$H/export/bin/." $C/bin/; cp "$H/export/trust/cert.pem" $C/trust/
ENVARGS=(); while IFS= read -r l; do kv=${l#declare -x }; [[ $kv == *=* ]] || continue; k=${kv%%=*}; v=${kv#*=}; v=${v#\"}; v=${v%\"}; ENVARGS+=(--env "$k=$v"); done < "$H/workload.env"
FWD=(); [ -n "${BOXFS:-}" ] && FWD=(--fsfwd boxfs:$P/boxfs.sock)
"$L" --rootdisk "$D/vm/agent.ext4" --cpus ${AGENT_CPUS:-4} --mem ${AGENT_MEM:-2048} --net none --fs contract:$P/contract:ro "${FWD[@]}" --env BOXFS=${BOXFS:-} --env "TASK=${TASK:-}" \
  --vsock 1024:$P/broker.sock --vsock 1025:$P/egress.sock --vsock 1026:$P/otlp.sock "${ENVARGS[@]}" \
  -- /poc/agent-init.sh "$@"
touch "$H/agent.done"
wait $POLICY
echo "--- policy box.log (tail)"; tail -${BOXLOG_LINES:-6} "$H/box.log"
