#!/bin/sh
mount -t securityfs none /sys/kernel/security 2>/dev/null; echo "lsm: $(cat /sys/kernel/security/lsm 2>&1)"
mount -t tmpfs tmpfs /tmp; chmod 1777 /tmp
cd /home/box/run && exec setpriv --reuid=1000 --regid=1000 --clear-groups env HOME=/home/box PATH=/usr/bin:/bin sh /home/box/native-example.sh
