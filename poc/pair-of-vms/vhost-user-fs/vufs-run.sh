#!/bin/bash
# POC: boot the agent rootfs with a vhost-user-fs device served by stock virtiofsd.
# Usage: vufs-run.sh GUEST_SCRIPT   (the script is copied into the share and run from /mnt)
set -u
S=/tmp/vufs-share; P=/tmp/pair
mkdir -p $P $S
rm -f $P/vufs.sock
/usr/libexec/virtiofsd --socket-path $P/vufs.sock --shared-dir $S ${VUFS_TAG---tag vufs} --cache ${VUFS_CACHE:-never} ${VUFS_ARGS:-} >/tmp/virtiofsd.log 2>&1 &
VD=$!
for i in $(seq 50); do [ -S $P/vufs.sock ] && break; sleep 0.1; done
cp "$1" $S/.guest.sh
LD_LIBRARY_PATH=$HOME/krunfw6 VUFS_SOCKET=$P/vufs.sock ~/libkrun-main/examples/vufs_vm /srv/vm/agent /bin/sh -c 'mkdir -p /mnt && mount -t virtiofs vufs /mnt && /bin/sh /mnt/.guest.sh; echo GUEST_EXIT $?'
echo "launcher exit $?"
wait $VD; echo "virtiofsd exit $?"; tail -5 /tmp/virtiofsd.log
