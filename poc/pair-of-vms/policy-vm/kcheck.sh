#!/bin/sh
ls -l /proc/config.gz 2>&1
zcat /proc/config.gz 2>/dev/null | grep -E "CONFIG_(USER_NS|NET_NS|PID_NS|SECCOMP|SECCOMP_FILTER|BPF_SYSCALL|BPF_LSM|SECURITY_LANDLOCK|LSM|FUSE_FS|VIRTIO_FS|OVERLAY_FS|VSOCKETS|VIRTIO_VSOCKETS|CGROUPS)="
echo "lsm: $(cat /sys/kernel/security/lsm 2>&1)"
grep Seccomp /proc/self/status
unshare -Urnp --fork --mount-proc true && echo unshare_ok
ip -br a
getent hosts example.com || echo no_dns
