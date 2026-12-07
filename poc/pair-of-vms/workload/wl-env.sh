#!/usr/bin/bash
# PROTOTYPE (exec helper), agent VM as uid 1000: what environment does a remote tool receive, and
# does a cancelled command end the remote program?
B=/home/box/pair/state/bin/bash
cd /home/box/work
echo "### a tool's environment, as the helper composed it (node prints it)"
$B -c "node -e 'for (const [k, v] of Object.entries(process.env).sort()) console.log(k + \"=\" + v)'"
echo "### can the agent read a root tool's environment? (a long node, then /proc/<pid>/environ)"
$B -c "node -e 'setTimeout(() => {}, 4000)'" &
sleep 2; p=$(pgrep -u 0 -f "setTimeout" | head -1); echo "tool pid=$p owner=$(stat -c %U /proc/$p 2>/dev/null)"; cat /proc/$p/environ 2>&1 | head -c 120; echo; wait
echo "### cancellation: the agent stops its Box Shell client while a 30 s remote program runs"
$B -c "node -e 'setTimeout(() => {}, 30000)'" & c=$!
sleep 2; echo "root node before: $(pgrep -u 0 -c -f setTimeout)"; t0=$(date +%s%N); kill $c; wait $c; echo "client rc=$?"
for i in $(seq 50); do [ "$(pgrep -u 0 -c -f setTimeout)" = 0 ] && break; sleep 0.1; done; t1=$(date +%s%N)
echo "root node after: $(pgrep -u 0 -c -f setTimeout) (gone within $(( (t1-t0)/1000000 )) ms)"
