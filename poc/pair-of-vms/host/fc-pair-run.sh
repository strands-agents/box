#!/bin/bash
# PROTOTYPE (Firecracker): host orchestrator for the pair of VMs on Firecracker, built from the
# fork's `box` branch with its vhost-user-fs device. Usage: fc-pair-run.sh AGENT_CMD...
# Scope: the file path only. The agent's boxfs mount goes agent kernel -> Firecracker
# vhost-user-fs -> vufs-relay (host) -> trusted VM's vsock 1028 -> boxfs in Box. The handoff and
# contract shares are stock virtiofsd through the same device. No NIC in either VM.
set -u
ulimit -n 524288
# The musl build carries Firecracker's default seccomp filter, which allows the fs device's calls.
FC=${FC:-$HOME/fc-box/build/cargo_target/aarch64-unknown-linux-musl/release/firecracker}
FC_ARGS=${FC_ARGS:-}   # --no-seccomp for a gnu build, which has no default filter
KERNEL=${KERNEL:-$HOME/linux-6.1.195/arch/arm64/boot/Image}
RELAY=${RELAY:-$HOME/vufs-relay/target/release/vufs-relay}
VFSD=/usr/libexec/virtiofsd
# Per-user paths, so concurrent runs on one host do not share sockets or images.
H=${HANDOFF:-/srv/handoff}; P=${PAIR_DIR:-/tmp/pair}; I=${FC_IMAGES:-/srv/fc}
pids=()
cleanup() { for p in "${pids[@]}"; do kill $p 2>/dev/null; done; }
trap cleanup EXIT
rm -rf $H/* $P; mkdir -p $H $P
# A fresh writable root per run (btrfs reflink: instant).
cp --reflink=auto $I/policy.base.ext4 $P/policy.ext4; cp --reflink=auto $I/agent.base.ext4 $P/agent.ext4

vm_config() { # NAME CID CPUS MEM FS_JSON BOOT_ARGS
  cat > $P/$1.json <<JSON
{
  "boot-source": {"kernel_image_path": "$KERNEL", "boot_args": "console=ttyS0 reboot=k panic=1 init=/fc-init $6"},
  "drives": [{"drive_id": "root", "path_on_host": "$P/$1.ext4", "is_root_device": true, "is_read_only": false}],
  "machine-config": {"vcpu_count": $3, "mem_size_mib": $4},
  "vsock": {"guest_cid": $2, "uds_path": "$P/$1.vsock"},
  "fs-devices": [$5]
}
JSON
}

# Trusted VM: Box, boxfs on vsock 1028. Its handoff share is stock virtiofsd.
$VFSD --socket-path $P/vfsd-handoff.sock --shared-dir $H --tag handoff --cache never > $P/vfsd-handoff.log 2>&1 & pids+=($!)
for i in $(seq 50); do [ -S $P/vfsd-handoff.sock ] && break; sleep 0.05; done
PENV="REMOTE_EXEC= BOXFS=${BOXFS:-} BOXFS_PLANT=${BOXFS_PLANT:-} BOXFS_LOCAL=${BOXFS_LOCAL:-} BOXFS_STATE=${BOXFS_STATE:-} BOXFS_PERF= BOXFS_TTL_MS=${BOXFS_TTL_MS:-0} BOXCFG=${BOXCFG:-/poc/fc/box.toml} WL= BOXFS_NOFILE= BOXFS_DIR_FDS=${BOXFS_DIR_FDS:-}"
vm_config policy 3 ${POLICY_CPUS:-4} ${POLICY_MEM:-2048} "{\"fs_id\": \"handoff\", \"socket\": \"$P/vfsd-handoff.sock\"}" "$PENV -- /poc/policy-init.sh"
T0=$(date +%s.%N)
$FC --no-api $FC_ARGS --config-file $P/policy.json --id policy > $P/policy-console.log 2>&1 & POLICY=$!; pids+=($POLICY)
for i in $(seq 300); do [ -e $H/ready ] && break; kill -0 $POLICY 2>/dev/null || break; sleep 0.1; done
[ -e $H/ready ] || { echo "policy VM not ready"; tail -30 $P/policy-console.log; cat $H/box.log 2>/dev/null; exit 1; }
T1=$(date +%s.%N); echo "fc-pair: policy ready in $(python3 -c "print(round($T1-$T0,2))")s ($(cat $H/ready))"

# The contract, in a fresh host-owned dir shared read-only (stock virtiofsd).
C=$P/contract; mkdir -p $C/bin $C/trust
cp -a $H/export/bin/. $C/bin/; cp $H/export/trust/cert.pem $C/trust/
[ -f $H/boxfs-exports ] && cp $H/boxfs-exports $C/boxfs-exports
cp $H/workload.env $C/workload.env
$VFSD --socket-path $P/vfsd-contract.sock --shared-dir $C --tag contract --cache never --readonly > $P/vfsd-contract.log 2>&1 & pids+=($!)

# The agent's vsock ports to the trusted VM: Firecracker has no VM-to-VM vsock, so the host joins them.
python3 ~/fc-vsock-bridge.py $P/agent.vsock_1024 $P/policy.vsock 1024 $P/agent.vsock_1025 $P/policy.vsock 1025 \
  $P/agent.vsock_1026 $P/policy.vsock 1026 $P/boxfs.sock $P/policy.vsock 1028 > $P/bridge.log 2>&1 & pids+=($!)
FSJ="{\"fs_id\": \"contract\", \"socket\": \"$P/vfsd-contract.sock\"}"
if [ -n "${BOXFS:-}" ]; then
  # boxfs: the relay forwards the agent's FUSE requests, unparsed, to the trusted VM's vsock 1028.
  [ "${NO_RELAY:-}" ] || { $RELAY --socket $P/vufs.sock --tag boxfs --boxfs fc:$P/policy.vsock:1028 > $P/relay.log 2>&1 & pids+=($!); RELAYPID=$!; echo $RELAYPID > $P/relay.pid; }
  FSJ="$FSJ, {\"fs_id\": \"boxfs\", \"socket\": \"$P/vufs.sock\"}"
fi
for i in $(seq 50); do [ -S $P/vfsd-contract.sock ] && { [ -z "${BOXFS:-}" ] || [ -n "${NO_RELAY:-}" ] || [ -S $P/vufs.sock ]; } && break; sleep 0.05; done
vm_config agent 4 ${AGENT_CPUS:-4} ${AGENT_MEM:-2048} "$FSJ" "BOXFS=${BOXFS:-} BOXFS_TTL_MS=${BOXFS_TTL_MS:-0} PROBE= TOOL_UID= REMOTE_EXEC= SFTP_WORK= -- /poc/agent-init.sh $*"
[ -n "${AGENT_API:-}" ] && API=(--api-sock $P/agent.api) || API=(--no-api)
if [ -n "${AGENT_API:-}" ]; then
  $FC --api-sock $P/agent.api --config-file $P/agent.json $FC_ARGS --id agent > $P/agent-console.log 2>&1 & AGENT=$!
  echo "fc-pair: agent VM pid $AGENT, API $P/agent.api; console $P/agent-console.log"
  wait $AGENT
else
  $FC --no-api $FC_ARGS --config-file $P/agent.json --id agent 2>&1 | tee $P/agent-console.log | grep -v -E '^\[ *[0-9]+\.[0-9]+\]|^\[anonymous-instance|^20[0-9][0-9]-' 
fi
touch $H/agent.done
for i in $(seq 100); do kill -0 $POLICY 2>/dev/null || break; sleep 0.1; done
echo "--- policy box.log (tail)"; tail -${BOXLOG_LINES:-6} $H/box.log
