#!/bin/bash
S=/home/box/pair/state; W=/home/box/work; sh=$S/bin/bash
now() { date +%s%N; }
echo "== A. Policy bypass: .env is forbidden by policy (no_env)"
echo "   via Box shell : $($sh -c "cat $W/.env" 2>&1 | head -1)"
echo "   agent native  : $(cat $W/.env 2>&1)"
echo "== B. Coherence agent-native write -> Box shell read (other VM)"
echo native-v1 > $W/coh1.txt; echo "   box shell sees: $($sh -c "cat $W/coh1.txt" 2>&1)"
echo "== C. Coherence Box shell write -> agent native read"
$sh -c "echo shell-v1 > $W/coh2.txt"; t0=$(now); first=$(cat $W/coh2.txt 2>&1)
until [ "$(cat $W/coh2.txt 2>/dev/null)" = shell-v1 ]; do :; done; t1=$(now)
echo "   first native read: '$first'; visible after $(( (t1-t0)/1000000 )) ms"
echo "== D. Same-size overwrite by Box shell, native re-read (page/attr cache)"
cat $W/coh2.txt >/dev/null; $sh -c "echo shell-v2 > $W/coh2.txt"; t0=$(now); first=$(cat $W/coh2.txt)
until [ "$(cat $W/coh2.txt)" = shell-v2 ]; do :; done; t1=$(now)
echo "   first native read: '$first'; v2 visible after $(( (t1-t0)/1000000 )) ms"
echo "== E. Native rename/delete (policy forbids nothing here, but none of it is a Box decision)"
mv $W/coh1.txt $W/coh1-renamed.txt && rm $W/coh1-renamed.txt && echo "   renamed + deleted natively, no policy consulted"
echo "== F. mmap write path"
python3 -c 1 2>/dev/null || echo "   (no python in agent; skipped)"
