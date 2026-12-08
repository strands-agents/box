# PROTOTYPE (agent sandbox): how long would hashing the whole image take at boot? Run as root in an
# agent VM booted from the image (no Box needed): files and bytes on the root, then two passes of
# sha256 over every regular file (cold, then warm page cache), with the image's own sha256sum.
cd /
echo "files: $(find / -xdev -type f | wc -l), bytes: $(du -sxb / | cut -f1)"
for pass in cold warm; do
  t0=$(date +%s%N)
  find / -xdev -type f -print0 | xargs -0 -P "$(nproc)" -n 256 sha256sum > /dev/null 2>&1
  t1=$(date +%s%N); echo "hash pass ($pass, $(nproc) CPUs): $(( (t1-t0)/1000000 )) ms"
done
