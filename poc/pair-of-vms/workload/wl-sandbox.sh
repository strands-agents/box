#!/usr/bin/bash
# PROTOTYPE (agent sandbox): can the agent, inside its sandbox, run an image program without Box
# Shell, reach the trusted VM's vsock ports directly, or change a file in the image? The probe
# (/poc/sandbox-probe, test only) is added to the sandbox's exec allowlist and tries each escape as
# uid 1000. The last lines show the same things outside the sandbox, for contrast.
S=/home/box/pair/state
P="$BOX_SANDBOX --exec /poc/sandbox-probe -- 1000 1000 /poc/sandbox-probe"
Q="$BOX_SANDBOX --quiet --exec /poc/sandbox-probe -- 1000 1000 /poc/sandbox-probe"
LDSO=$(readlink -f /lib/ld-linux-aarch64.so.1)
LIBC=$(readlink -f /usr/lib64/libc.so.6)
cd /home/box/work
echo "### exec"
$P exec /usr/bin/git --version
$Q exec /usr/bin/bash -c 'echo bash ran'
$Q exec /.box/bin/busybox echo busybox ran
$Q exec /.box/bin/box-exec-helper relay unix:/tmp/x vsock:2:1029
$Q exec $LDSO /usr/bin/git --version
$Q tmpexec /usr/bin/git /tmp
$Q tmpexec /usr/bin/git /home/box/work
$Q memfd /usr/bin/git --version
$Q memfd-ldso $LDSO /usr/bin/git --version
$Q mmapx /usr/bin/git
$Q mmapx $LIBC
$Q userns
echo "### the allowed path: the bash alias, so Box Shell decides the spawn"
$BOX_SANDBOX --quiet -- 1000 1000 $S/bin/bash -c 'git --version'
echo "### vsock and io_uring"
$Q vsock 2 1029
$Q vsock 2 1024
$Q iouring
echo "### writes to the image"
$Q write /usr/local/bin/whereami
$Q write /usr/bin/git
$Q write $LIBC
$Q create /usr/bin/new-tool
$Q write $S/bin/bash
$Q create $S/bin/git
$Q create /tmp/scratch-ok
$Q create /home/box/.cache/scratch-ok
echo "### writes as root, outside the sandbox"
( echo x >> /usr/local/bin/whereami ) 2>&1 | sed 's/^/root: /'
echo "### outside the sandbox, uid 1000 only (contrast)"
/.box/bin/box-exec-helper drop 1000 1000 /poc/sandbox-probe vsock 2 1029
/.box/bin/box-exec-helper drop 1000 1000 /poc/sandbox-probe vsock 2 1024
/.box/bin/box-exec-helper drop 1000 1000 /poc/sandbox-probe exec /usr/bin/git --version
echo "### cost of entering the sandbox (20 starts each)"
t0=$(date +%s%N); for i in $(seq 20); do $Q iouring > /dev/null; done; t1=$(date +%s%N)
for i in $(seq 20); do /.box/bin/box-exec-helper drop 1000 1000 /poc/sandbox-probe iouring > /dev/null; done; t2=$(date +%s%N)
echo "sandbox start: $(( (t1-t0)/20000 )) us each; plain drop: $(( (t2-t1)/20000 )) us each"
