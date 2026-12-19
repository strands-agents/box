#!/bin/bash
# PROTOTYPE (Firecracker): ext4 root images from the libkrun rootfs directories, plus fc-init.
# Firecracker has no virtio-fs root; the root is a block device. Usage: fc-images.sh
# The trusted VM's source is the no-tools rootfs (the current Box build); the agent's is the plain
# agent rootfs with the current agent-side scripts installed.
set -eu
declare -A SRC=([agent]=${AGENT_SRC:-/srv/vm/agent} [policy]=${POLICY_SRC:-/srv/vm/policy-notools})
O=/srv/fc; sudo mkdir -p $O; sudo chown $(id -u):$(id -g) $O
for vm in agent policy; do
  img=$O/$vm.base.ext4; rm -f $img
  sz=$(( $(sudo du -sm ${SRC[$vm]} | cut -f1) * 2 + 1024 ))
  truncate -s ${sz}M $img
  sudo mkfs.ext4 -q -F -L $vm -d ${SRC[$vm]} $img
  m=$(mktemp -d); sudo mount -o loop $img $m
  sudo install -m 0755 ~/fc-init.sh $m/fc-init
  # The current agent-side tests (the libkrun rootfs shares /poc from the host's copy).
  [ $vm = policy ] && sudo install -D -m 0644 ~/box-fc.toml $m/poc/fc/box.toml && sudo install -m 0644 ~/policy.dw $m/poc/fc/policy.dw
  [ $vm = agent ] && sudo install -m 0755 ~/agent-init.sh ~/boxfs.sh ~/coherence.sh ~/fc-lat.sh ~/fc-dead.sh $m/poc/
  sudo umount $m; rmdir $m
  echo "$img: $(du -h --apparent-size $img | cut -f1) apparent, $(du -h $img | cut -f1) used"
done
