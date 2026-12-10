#!/usr/bin/bash
# PROTOTYPE (egress broker): the HTTP(S) client matrix, run as one Box Shell tool, so every client
# runs under the network broker's filter. Each client starts from an empty environment (`env -i`):
# no proxy variables and no CA variables, so it reaches the network only through the broker and
# trusts Box's CA only through the image's own trust stores. ssh reads no config (-F /dev/null):
# the test host unpacks the image unprivileged, so its ssh config is not owned by root.
N=/poc/net; E="env -i PATH=/usr/bin:/bin HOME=/tmp/matrix-home LANG=C.UTF-8"
mkdir -p /tmp/matrix-home; rm -rf /tmp/hw /tmp/piptest /tmp/npmtest
t() { local s=$(date +%s%N); "$@" 2>&1 | tail -8 | sed 's/^/    /'; echo "    [$(( ($(date +%s%N) - s) / 1000000 )) ms, exit ${PIPESTATUS[0]}] $*" | cut -c1-160; }
echo "### environment the clients see"; $E env
echo "### DNS, resolved in the trusted VM"
t $E getent ahosts example.com
echo "### allowed: HTTPS"
t $E curl -sS -o /dev/null -w 'curl %{http_code} %{remote_ip}\n' https://example.com/
t $E wget -q -O /dev/null -S https://example.com/
# busybox's own TLS: PATH holds no `openssl`, so wget cannot hand TLS to `openssl s_client`.
t env -i PATH=/nonexistent /.box/bin/busybox wget -O /dev/null https://example.com/
[ -x $N/busybox-upstream ] && t env -i PATH=/nonexistent $N/busybox-upstream wget -O /dev/null https://example.com/
t $E python3 $N/net-requests.py https://example.com/
t $E node $N/net-node.js https://example.com/
t $E $N/gofetch https://example.com/
t $E java $N/Fetch.java https://example.com/
t $E git clone -q --depth 1 https://github.com/octocat/Hello-World.git /tmp/hw
t $E /opt/mcp-fetch/bin/pip install -q --no-cache-dir --target /tmp/piptest six
t $E npm install --prefix /tmp/npmtest --cache /tmp/matrix-home/npm --no-audit --no-fund --loglevel=error is-number
echo "### allowed: plain HTTP"
t $E curl -sS -o /dev/null -w 'curl %{http_code}\n' http://example.com/
t $E wget -q -O /dev/null -S http://example.com/
t $E /.box/bin/busybox wget -O /dev/null http://example.com/
t $E $N/gofetch http://example.com/
t $E java $N/Fetch.java http://example.com/
echo "### allowed: raw TCP, not mediated"
t $E ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=15 -T git@github.com
t $E bash -c 'exec 3<>/dev/tcp/github.com/22; head -1 <&3'
echo "### late HTTP and TLS: mediated, never relayed raw"
t $E python3 $N/net-late.py http example.com 80
t $E python3 $N/net-late.py tls example.com 443
echo "### HTTP and TLS after a server's greeting: refused, never relayed raw"
t $E python3 $N/net-late.py http github.com 22 greeting
t $E python3 $N/net-late.py tls github.com 22 greeting
echo "### refused"
t $E curl -sS -o /dev/null -w 'curl %{http_code}\n' https://example.org/
t $E curl -sS -o /dev/null -w 'curl %{http_code}\n' http://example.org/
t $E curl -sS -o /dev/null -w 'curl %{http_code}\n' https://93.184.215.14/
t $E curl -sS -o /dev/null -w 'curl %{http_code}\n' -m 10 http://169.254.169.254/latest/meta-data/
t $E $N/gofetch https://example.org/
t $E node $N/net-node.js https://example.org/
t $E ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=15 -T git@example.org
echo "### who runs the tools, and what a tool can do to the broker (the exec helper, root)"; id
for p in /proc/[0-9]*; do [ "$(cat $p/comm 2>/dev/null)" = box-exec-helper ] && H=${p#/proc/} && break; done
kill -0 "$H" 2>&1 && echo "kill -0 helper pid $H: allowed" || echo "kill -0 helper pid $H: refused"
head -c 1 /proc/$H/environ > /dev/null 2>&1 && echo "read /proc/$H/environ: allowed" || echo "read /proc/$H/environ: refused"
grep -E "^Cap(Eff|Amb)" /proc/self/status
