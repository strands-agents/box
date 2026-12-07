#!/bin/bash
# Usage: symfix-vmfs.sh prev|new — run vmfs.sh in the pair at TTL 1 s and 0 with that binary.
B=$HOME/run/box-core/box; [ "$1" = prev ] && B=$HOME/run/box-core/box.prev-c5b4541c
sudo -n cp $B /srv/vm/policy/home/box/run/box-core/box
for T in 1000 0; do
  VMFS=1 VMFS_PLANT=1 VMFS_LOCAL=1 VMFS_STATE=tmpfs VMFS_TTL_MS=$T timeout 600 ~/pair-run.sh /poc/vmfs.sh > ~/symfix-vmfs-$1-$T.log 2>&1
  echo "$1 ttl=$T rc=$? lines=$(wc -l < ~/symfix-vmfs-$1-$T.log)"
done
sudo -n cp $HOME/run/box-core/box /srv/vm/policy/home/box/run/box-core/box
