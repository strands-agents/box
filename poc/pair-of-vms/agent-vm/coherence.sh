#!/bin/bash
# Agent-side check: a file Box Shell renames or replaces under a name the agent's kernel has cached.
W=/home/box/work; S=/home/box/pair/state; cd $W
sh=$S/bin/bash
r() { printf '%-58s ' "$1"; shift; out=$("$@" 2>&1); echo "rc=$? [$out]" | tr '\n' ' '; echo; }
echo "== Box Shell: mv A B, then a new A (TTL ${BOXFS_TTL_MS:-?} ms)"
echo orig-A > A.txt; stat -c %i A.txt > /dev/null; cat A.txt > /dev/null
$sh -c 'cd ~/work && mv A.txt B.txt && echo new-A > A.txt'
r "at once: cat A.txt (want new-A)" cat A.txt
r "at once: cat B.txt (want orig-A)" cat B.txt
sleep 1.2
r "after 1.2 s: cat A.txt (want new-A)" cat A.txt
r "after 1.2 s: cat B.txt (want orig-A)" cat B.txt
rm -f A.txt B.txt
echo "== Box Shell: replace C in place (write temp, rename over)"
echo orig-C > C.txt; stat -c %i C.txt > /dev/null; cat C.txt > /dev/null
$sh -c 'cd ~/work && printf "new-C\n" > C.txt.tmp && mv -f C.txt.tmp C.txt'
r "at once: cat C.txt (want new-C)" cat C.txt
r "at once: stat -c %s C.txt (want 6)" stat -c %s C.txt
sleep 1.2
r "after 1.2 s: cat C.txt (want new-C)" cat C.txt
rm -f C.txt
echo "== agent mv, then Box Shell reads both names"
echo orig-D > D.txt; mv D.txt E.txt
r "agent: cat E.txt after its own mv (want orig-D)" cat E.txt
r "Box Shell: cat E.txt (want orig-D)" $sh -c 'cat ~/work/E.txt'
rm -f E.txt
echo "== Box Shell renames a directory the agent has cached, while its descriptor is evicted"
mkdir -p dirA/sub && echo in-A > dirA/sub/f.txt; cat dirA/sub/f.txt > /dev/null
for i in $(seq 1 ${EVICT:-40}); do mkdir -p ev/d$i; stat ev/d$i > /dev/null; done
$sh -c 'cd ~/work && mv dirA dirB && mkdir -p dirA/sub && echo new-A > dirA/sub/f.txt'
r "at once: cat dirA/sub/f.txt (want new-A)" cat dirA/sub/f.txt
r "at once: cat dirB/sub/f.txt (want in-A)" cat dirB/sub/f.txt
sleep 1.2
r "after 1.2 s: cat dirA/sub/f.txt (want new-A)" cat dirA/sub/f.txt
r "after 1.2 s: cat dirB/sub/f.txt (want in-A)" cat dirB/sub/f.txt
rm -rf dirA dirB ev
