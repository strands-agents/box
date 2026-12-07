W=/mnt; echo hello > $W/README.md
echo "== latency (200 iterations), cache=$(grep -o 'cache=[a-z]*' /proc/cmdline 2>/dev/null)"
t0=$(date +%s%N); for i in $(seq 200); do read -r l < $W/README.md; done; t1=$(date +%s%N); echo "open+read+close: $(( (t1-t0)/200/1000 )) us"
t0=$(date +%s%N); for i in $(seq 200); do [ -e $W/README.md ]; done; t1=$(date +%s%N); echo "stat: $(( (t1-t0)/200/1000 )) us"
t0=$(date +%s%N); for i in $(seq 200); do read -r l < /etc/os-release; done; t1=$(date +%s%N); echo "open+read+close on the built-in root virtio-fs: $(( (t1-t0)/200/1000 )) us"
dd if=/dev/zero of=$W/big.bin bs=1M count=64 2>&1 | tail -1
sync; echo 3 > /proc/sys/vm/drop_caches 2>/dev/null; dd if=$W/big.bin of=/dev/null bs=1M 2>&1 | tail -1; rm -f $W/big.bin
