echo "--- mounts"; grep vufs /proc/mounts
echo "--- ls"; ls -la /mnt
echo "--- cat"; cat /mnt/hello.txt
echo "--- write"; echo "written by the guest $(date +%s)" > /mnt/from-guest.txt && cat /mnt/from-guest.txt
mkdir /mnt/d && mv /mnt/from-guest.txt /mnt/d/ && ls /mnt/d && rm -r /mnt/d/../d && echo "mkdir/mv/rm ok"
echo "written again" > /mnt/from-guest.txt
