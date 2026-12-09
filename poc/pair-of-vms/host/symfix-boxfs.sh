#!/bin/bash
# Usage: symfix-boxfs.sh prev|new — run boxfs.sh in the pair at TTL 1 s and 0 with that binary.
B=$HOME/run/box-core/box; [ "$1" = prev ] && B=$HOME/run/box-core/box.prev-c5b4541c
sudo -n cp $B /srv/vm/policy/home/box/run/box-core/box
for T in 1000 0; do
  BOXFS=1 BOXFS_PLANT=1 BOXFS_LOCAL=1 BOXFS_STATE=tmpfs BOXFS_TTL_MS=$T timeout 600 ~/pair-run.sh /poc/boxfs.sh > ~/symfix-boxfs-$1-$T.log 2>&1
  echo "$1 ttl=$T rc=$? lines=$(wc -l < ~/symfix-boxfs-$1-$T.log)"
done
sudo -n cp $HOME/run/box-core/box /srv/vm/policy/home/box/run/box-core/box
