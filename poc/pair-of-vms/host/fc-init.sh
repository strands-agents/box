#!/bin/sh
# PROTOTYPE (Firecracker): PID 1 in a Firecracker guest. libkrun's init did this before running the
# command; Firecracker boots the kernel straight into this script. Usage (kernel cmdline):
#   init=/fc-init K=V... -- CMD ARGS...   (K=V become this script's environment)
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mountpoint -q /dev || mount -t devtmpfs devtmpfs /dev
# devtmpfs has no /dev/fd; Box opens its policy history through /dev/fd/N (libkrun's init made these).
ln -sfn /proc/self/fd /dev/fd; ln -sf /proc/self/fd/0 /dev/stdin; ln -sf /proc/self/fd/1 /dev/stdout; ln -sf /proc/self/fd/2 /dev/stderr
mkdir -p /dev/pts /dev/shm && mount -t devpts devpts /dev/pts && mount -t tmpfs tmpfs /dev/shm
mount -t cgroup2 cgroup2 /sys/fs/cgroup 2>/dev/null
ip link set lo up 2>/dev/null || ifconfig lo up 2>/dev/null
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root
"$@"
rc=$?
echo "fc-init: $1 exited rc=$rc"
sync
# Power off: Firecracker exits when the guest resets (reboot=k); sysrq o is PSCI SYSTEM_OFF.
echo o > /proc/sysrq-trigger 2>/dev/null
sleep 1
exit $rc
