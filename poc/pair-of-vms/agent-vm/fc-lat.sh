#!/bin/bash
# PROTOTYPE (Firecracker): 200-iteration file latency in the agent VM, by path, as in boxfs.sh.
# boxfs (vhost-user-fs -> relay -> trusted VM), stock virtiofsd --cache never (the contract
# share, same device, no policy, on the host), and the ext4 root (virtio-block).
lat() { # LABEL FILE
  local t0 t1 l
  t0=$(date +%s%N); for i in $(seq 200); do [ -e "$2" ]; done; t1=$(date +%s%N); local s=$(( (t1-t0)/200/1000 ))
  t0=$(date +%s%N); for i in $(seq 200); do read -r l < "$2"; done; t1=$(date +%s%N)
  printf '%-44s stat %5d us   open+read+close %5d us\n' "$1" $s $(( (t1-t0)/200/1000 ))
}
lat "boxfs (TTL ${BOXFS_TTL_MS:-?} ms)" /home/box/work/README.md
lat "virtiofsd, cache never (contract share)" /contract/workload.env
lat "ext4 root (virtio-block)" /etc/os-release
W=/home/box/work
dd if=/dev/zero of=$W/big.bin bs=1M count=64 2>&1 | tail -1 | sed 's/^/boxfs 64 MiB write: /'
dd if=$W/big.bin of=/dev/null bs=1M 2>&1 | tail -1 | sed 's/^/boxfs 64 MiB read:  /'
rm -f $W/big.bin
