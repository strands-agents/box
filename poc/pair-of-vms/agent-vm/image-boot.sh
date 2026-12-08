# PROTOTYPE (pair of VMs): Box's boot stub in the agent image's rootfs (/.box-boot). It mounts Box's
# read-only layer at /.box and hands over to Box's init there. Run as `/.box-boot/busybox sh` so it
# needs nothing from the image.
B=/.box-boot/busybox
$B mkdir -p /.box
$B mount -t virtiofs -o ro boxlayer /.box || { echo "boot: no Box layer"; exit 1; }
exec /.box/bin/busybox sh /.box/init.sh "$@"
