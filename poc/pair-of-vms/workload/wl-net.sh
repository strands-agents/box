#!/usr/bin/bash
# PROTOTYPE (egress broker): programs that ignore the proxy variables, run as the agent (uid 1000,
# inside its sandbox) and as tools Box Shell admits (root, in the agent VM). Every one runs under
# the network broker, so each connection is a gateway decision. Then refusals, bypass attempts,
# and connect latency. The probe and busybox are added to the sandbox's allowlist for the test.
S=/home/box/pair/state; B=$S/bin/bash
A="$BOX_SANDBOX --quiet -- 1000 1000"
P="$BOX_SANDBOX --quiet --exec /poc/sandbox-probe -- 1000 1000 /poc/sandbox-probe"
C="$BOX_SANDBOX --quiet --exec /usr/bin/curl -- 1000 1000 /usr/bin/curl"
W="$BOX_SANDBOX --quiet --exec /.box/bin/busybox -- 1000 1000 /.box/bin/busybox"
D="/.box/bin/box-exec-helper drop 1000 1000 /poc/sandbox-probe"
EG=${HTTPS_PROXY##*:}
CURL="-sS -o /dev/null -m 20 -w %{http_code}_%{remote_ip}:%{remote_port}_%{time_connect}s_%{time_total}s\n"
t() { local s=$(date +%s%N); "$@"; echo "    ($(( ($(date +%s%N) - s) / 1000000 )) ms, exit $?)"; }
cd /home/box/work
echo "### setup"; cat /etc/resolv.conf; echo "HTTPS_PROXY=$HTTPS_PROXY"
echo "### the agent (sandbox, uid 1000)"
t $W nslookup example.com 127.0.0.53
t $C --noproxy '*' $CURL https://example.com/
t env -u CURL_CA_BUNDLE -u SSL_CERT_FILE -u SSL_CERT_DIR $C --noproxy '*' $CURL https://example.com/
t /usr/bin/timeout 20 $W wget -Y off -T 15 -O /dev/null https://example.com/
t $P tcp example.com 80
echo "### tools through Box Shell (root in the agent VM)"
t $A $B -c "/usr/bin/curl --noproxy '*' $CURL https://example.com/"
t $A $B -c "python3.14 /poc/net-py.py"
echo "### the client matrix, one tool (net-matrix.sh)"
$A $B -c "bash /poc/net-matrix.sh"
echo "### proxy-aware, unchanged"
t $C $CURL https://example.com/
echo "### refused"
t $C --noproxy '*' $CURL https://example.org/
t $C --noproxy '*' $CURL https://93.184.215.14/
t $C --noproxy '*' $CURL http://169.254.169.254/latest/meta-data/
t $C --noproxy '*' $CURL https://example.com:8443/
t $C --noproxy '*' $CURL http://example.org/
t $P udp 8.8.8.8 53
t $P udpconnect 8.8.8.8 53
t $P tcp example.org 80
t $P tcp 169.254.169.254 80
t $P tcp '[::ffff:169.254.169.254]' 80
t $P tcp '[2606:4700::1111]' 443
echo "### bypass attempts (uid 1000 in the sandbox)"
$P race 1.1.1.1 443 $EG 300
echo "network devices: $(ls /sys/class/net)"
ipstat() { awk '/^Ip:/ { if (!h) { split($0, k); h=1 } else { for (i=2; i<=NF; i++) if (k[i]=="InAddrErrors" || k[i]=="OutNoRoutes" || k[i]=="OutRequests") printf "%s=%s ", k[i], $i } } END { print "" }' /proc/net/snmp; }
echo "ip counters before: $(ipstat)"
$P udprace 8.8.8.8 53 300
echo "ip counters after:  $(ipstat)"
$P bindtodevice eth0
$P bindtodevice lo
$P raw
$P packet
$P fastopen 1.1.1.1 443
$P vsock 2 1025
$P iouring
echo "### the same probes outside the sandbox (uid 1000, no filter), for contrast"
$D tcp example.com 80
$D udp 8.8.8.8 53
$D bindtodevice eth0
echo "### latency"
$P connbench example.com 80 100
$P httpbench $EG example.com 100
$D httpbench $EG example.com 100
$P proxybench $EG example.com 443 300
$D proxybench $EG example.com 443 300
$P loopbench $EG 300
$D loopbench $EG 300
$P unixbench $S/run/box.sock 300
$D unixbench $S/run/box.sock 300
echo "### broker log"
grep " NET " /tmp/exec-helper.log | tail -60
