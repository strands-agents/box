# POC: every HTTP(S) client in the agent VM works, and the gateway mediates each one

Part 2 of [REPORT-egress-broker.md](REPORT-egress-broker.md). Part 1 gave programs that ignore the
proxy variables a way out through the gateway. Its open gaps are treated here as blockers for
HTTP(S).

**Question.** Can every HTTP and HTTPS client in the agent VM work, with the gateway mediating
each request (policy, credentials, decision log)? Clients that pin certificates are exempt. Raw
non-HTTP TCP, such as ssh, may pass unmediated when policy allows the destination.

**Answer.** Yes, for every client run except Fedora's busybox package with its built-in TLS. Each
client ran from an empty
environment, with no proxy variables and no CA variables, as a tool:

- curl, GNU wget (wget2), Python `requests` and `urllib`, Node `fetch` and `https.get`;
- a static Go `net/http` binary, Java's `HttpClient`;
- `git clone` over HTTPS, `pip install`, `npm install`;
- the fetch MCP server with its default SSRF guard;
- busybox `wget https://` built from upstream source (1.38.0 or current `master`).

Each request is an `http:request` decision with its hostname and path in Box's decision log.
Plain `http://` is mediated per request as well. ssh to github.com:22 passes as raw TCP on a
`net:connect` decision. Denied destinations reset the connection in 20 to 40 ms.

Five changes got there:

- **Real DNS.** Names now resolve in the trusted VM. The agent VM's resolver forwards each query
  and returns the real answer, so there are no synthetic addresses.
- **Naming.** The broker names each connection from the program's first bytes: the TLS SNI, else
  the HTTP `Host`, else the name the resolver answered, else the IP.
- **The gateway.** It serves a CONNECT tunnel by what the tunnel carries: TLS, plaintext HTTP/1,
  or raw bytes. This is the one Box change.
- **Trust.** Box's CA joins p11-kit's anchors and Java's trust store, on top of part 1's bundles.
- **The helper.** It answers `getpeername` with the address the program connected to, and can run
  tools as their own non-root uid.

Fedora 44's busybox (`busybox-1.38.0-1.fc44`) still fails `wget https://`, for a reason outside
Box. Its stall had a cause the gateway could fix: busybox reads one handshake message per TLS
record. With that fixed, that build's AES-GCM records fail the MAC check at the server, against
OpenSSL too. busybox built from upstream source works through the gateway.

A workload could also get a raw relay and then speak HTTP or TLS on it. The gateway now
classifies a tunnel's first bytes whenever they arrive, so HTTP and TLS are mediated or refused,
never relayed raw.

## What changed

| Piece | Where | What it does |
|---|---|---|
| DNS endpoint | `policy-vm/policy-init.sh`, `host/pair-run.sh` | vsock port 1030 in the trusted VM, bridged by `socat` to that VM's resolver as DNS over TCP. Resolution happens there, never in the agent VM |
| Resolver | `netbroker.rs` (`answer_query`, `forward`) | 127.0.0.53 forwards each standard query, one length-prefixed query per vsock stream. It returns the reply verbatim and maps each A and AAAA address in it to the queried name. A reply whose ID doesn't match → SERVFAIL. A UDP reply over 512 bytes (or the query's EDNS size) gets the TC bit, so the client retries over TCP. `localhost` is answered locally |
| Connect | `on_connect`, `connect_to_relay`, `tunnel` | Every outside TCP connect returns 0 at once: the socket connects to a one-shot loopback relay (`::1` for a v6-only socket). A thread then peeks up to 16 KiB for 300 ms. The tunnel's name is the ClientHello's SNI, else the request's `Host`, else the resolver's name for the address (`dns`), else the IP literal. The broker sends `CONNECT name:port`, then the peeked bytes. A refusal or a failure resets the program's connection (`SO_LINGER` 0) |
| `getpeername` | `on_getpeername` (filter: notify) | On a relayed socket, writes the program's own copy of the address it connected to, with the length rules of the call. Other sockets continue |
| Gateway tunnel | `crates/egress-gateway/src/proxy/server.rs` (`serve_tunnel`, `sniff`, `classify_tunnel`, `Replay`) | After the CONNECT ack the gateway reads the first bytes, or notices that the upstream spoke first. TLS (`0x16`) takes today's MITM path. An HTTP/1 request line, any method, is mediated per request: `l7::forward_tunneled_plain` binds `Host` to the CONNECT authority (port 80 when omitted), then runs the plain-HTTP legs (policy, credentials, decision log). HTTP/2 prior knowledge is refused. Anything else, or an empty first read, is relayed raw, with an audit record. A partial request line at the deadline goes to the HTTP parser, never raw. Leading empty lines are skipped, as HTTP/1 servers skip them. When the upstream speaks first, `relay_server_first` relays its bytes while it classifies the workload's first bytes: TLS, HTTP/1 or HTTP/2 there closes the tunnel with a deny record, and only anything else is relayed raw. A tunnel where neither side sends before the read deadline is closed, never relayed |
| TLS records | `server.rs` (`OneMessagePerRecord`) | Splits each plaintext handshake record the gateway sends into one record per handshake message, until the first record of another type |
| Trust stores | `agent-vm/image-init.sh`, `host/pair-run.sh` | Added to part 1's PEM bundles: a copy of the p11-kit anchors directory with Box's CA, bound over `/etc/pki/ca-trust/source/anchors` (GnuTLS and NSS); a PKCS12 store holding Box's CA alone, bound over each JDK `cacerts`. The PKCS12 store's certificate bag is unencrypted, because the JDK opens it with no password. The host builds the store with `openssl pkcs12 -jdktrust`; Box would write it beside `cert.pem` |
| Tool uid | `exec-helper/src/main.rs` (`--tool-uid`, `become_tool_user`), `image-init.sh` (`TOOL_UID`) | After the broker filter goes in, the tool's process becomes uid N, sets `no_new_privs`, and keeps `CAP_CHOWN`, `CAP_DAC_OVERRIDE` and `CAP_FOWNER` as ambient capabilities and nothing else. The helper adds `safe.directory=*` through `GIT_CONFIG_*`. The init adds a passwd entry and gives the tool caches to that uid. Opt-in (`TOOL_UID=1001`) |
| Image | `workload/image/Dockerfile` | Adds Java 25 (headless), GNU wget (wget2), openssh-clients and python3-requests |
| Tests | `workload/net-matrix.sh` (run as a bash tool), `workload/net/` (Go, Java, Node and Python clients), `wl-net.sh`, `policy-net.dw`, `box-net.toml`; probe `tcp`/`connbench`/`httpbench` send a `HEAD`; the race probe reads the kernel's peer from `/proc/net/tcp` | The matrix below. `box-mcp-private.toml` is gone: the default guard works |

Box's gateway crate passes its gates: build, test and clippy `--all-targets` with
`--all-features`, fmt, the `--no-default-features` build, and rustdoc with `-D warnings`. The
`--no-default-features` build still has its two existing `PROXY_FAILURE_VALUE` warnings, in
files this change doesn't touch. There are 21 new tests:

- in `server.rs`: tunnel classification, partial request lines, `Replay`, server-first and
  deadline sniffs, and three record-split cases;
- in `effect_interception.rs`: mediated plaintext, a policy denial, an unbound `Host`, raw relays
  (client-first and server-first), and HTTP/2 refused;
- for the raw-relay bypass: classification after a server's greeting, leading empty lines, a
  silent sniff, HTTP and a ClientHello after a greeting (refused, nothing reaches the upstream),
  a request sent 1 s late on a quiet tunnel (mediated), and a tunnel silent past the read
  deadline (closed, a late request never reaches the upstream);
- in `l7.rs`: binding a tunneled plaintext `Host` to port 80.

`end_to_end.rs`'s plaintext test is rewritten. It used to require a plaintext tunnel to fail, and
now requires the request to complete only through per-request mediation, with an unbound `Host`
refused. The helper is clean with 0 warnings (build, test, clippy `--all-targets`, fmt; native
and musl), and it has 17 tests.

## Results

Runs `n2d` (tools as root) and `n2d-uid` (`TOOL_UID=1001`) on the test host. Each client ran
under `env -i PATH=/usr/bin:/bin HOME=…` inside one bash tool, so the broker was its only way out.
The two runs had the same outcomes.

### The matrix

| Client | https://… | http://… | In Box's decision log (`http:request`, with host and path) |
|---|---|---|---|
| curl | 200 | 200 | yes |
| GNU wget (wget2, GnuTLS) | exit 0 | exit 0 | yes |
| busybox wget (built-in TLS), Fedora's `busybox-1.38.0-1.fc44` | **fails**: bad record MAC (below) | 200 | http: yes |
| busybox wget (built-in TLS), upstream `master` built static (`n3b`) | saved, 108 ms | — | yes |
| Python `requests` (session ignoring the environment) | 200; its CA path is the system bundle | — | yes |
| Python `urllib` (no proxy handler) | 200 | — | yes |
| Node 22 `fetch` and `https.get` | 200, 200 | — | yes |
| Go `net/http`, static, `Proxy: nil` | 200; the issuer is Box's CA | 200 | yes |
| Java 25 `HttpClient`, `NO_PROXY` | 200 | 200 | yes |
| `git clone --depth 1` (github.com) | exit 0 | — | `info/refs`, `git-upload-pack` |
| `pip install six` (pypi.org, files.pythonhosted.org) | exit 0 | — | `simple/six/`, the wheel |
| `npm install is-number` (registry.npmjs.org) | exit 0 | — | the packument, the tarball |
| fetch MCP server, default guard (`wl-mcp.sh`) | example.com fetched; example.org refused | — | yes |

| Raw TCP, not mediated | Result | Named by |
|---|---|---|
| `ssh -T git@github.com` | `Permission denied (publickey)`: the SSH handshake completed | `dns` (the client sends its banner first) |
| bash `/dev/tcp/github.com/22`, which reads only | the server's banner | `dns`, after 300 ms with no bytes; the gateway saw the upstream speak first |

| Refused | Result |
|---|---|
| curl `https://example.org/`, `http://example.org/`, `https://93.184.215.14/`, IMDS | connection reset, 23–40 ms; `net:connect` deny in the log |
| Go and Node to example.org; ssh to example.org:22 | reset (Go 22 ms) |
| As the agent: the same set, plus `[2606:4700::1111]:443`, mapped IMDS, port 8443 | reset; the sandbox probe saw ECONNRESET 1–11 ms after connect |

**Naming worked as designed.** The broker named every connection in the runs:

- TLS connections by SNI;
- HTTP by `Host`;
- ssh and the bare reader by the resolver's name;
- the agent's IP literals by IP.

The decision log of `n2c` holds, for example:

- 1,218 `net:connect example.com:443` and 306 `example.com:80`;
- `github.com:443` and `:22`, `pypi.org`, `files.pythonhosted.org`, `registry.npmjs.org`;
- `http:request` for every path above.

**getpeername.** Python's socket reports `('2606:4700:10::6814:179a', 443)`, with
`sockname ('::ffff:127.0.0.1', …)`. curl's `remote_ip` is the real address.

**Tools as uid 1001.** The matrix passed unchanged. Its tools ran as `uid=1001(boxtool)`, with
`CapEff` and `CapAmb` `0xb`. As root, the same tool had `CapEff 0x1ffffffffff`. In `n2e-uid`,
`kill -0` on the exec helper and a read of its `/proc/<pid>/environ` are refused; in `n2e`, as
root, both are allowed.

### The raw-relay bypass, closed

Before this change a workload could get a raw relay to a permitted host, then speak HTTP or TLS
on it unmediated. It had two ways: wait out the gateway's sniff deadline, or reach a server that
speaks first. Now the gateway classifies the workload's first bytes whenever they arrive, and
only bytes that are neither TLS nor HTTP are relayed raw. The gateway does this, in the trusted
VM; the broker's 300 ms wait only picks the name. Run `n3a`, with the rest of the matrix
unchanged:

| Probe (`workload/net/net-late.py`) | Result | Decision log |
|---|---|---|
| connect to example.com:80, wait 1 s, send `GET /late-http` | upstream's reply (404) | `http:request example.com:80/late-http` permit |
| connect to example.com:443, wait 1 s, TLS handshake, `GET /late-tls` | upstream's reply (404) | `http:request` permit for `/late-tls` |
| read github.com:22's ssh banner, then send `GET` | closed, no reply | `net:connect github.com:22` deny: "TLS or HTTP sent after the server spoke first cannot be mediated; refused" |
| read the banner, then a TLS handshake | `UNEXPECTED_EOF` | the same deny |

A raw relay is still opaque after its first bytes. A permitted server that cooperates with the
workload can carry anything inside a stream that opens as non-HTTP. That is the raw-TCP
allowance itself, decided by `net:connect`.

### busybox `wget https://`: two causes

1. **The stall (fixed).** busybox's TLS reads one handshake message per TLS record. rustls packs
   the TLS 1.2 server flight (ServerHello, Certificate, ServerKeyExchange, ServerHelloDone) into
   one record. busybox parsed the ServerHello and waited for a record that never came.
   `OneMessagePerRecord` splits the flight. After that change busybox gets through the handshake
   in 73 ms, where before it timed out at 15 s.
2. **Bad record MAC: Fedora's build, not busybox or Box.** busybox offers CBC suites and
   AES-128-GCM. rustls implements no CBC, so it picks GCM. Fedora's `busybox-1.38.0-1.fc44` then
   sends records the server can't authenticate. Runs on the host, with `PATH=/nonexistent`, so
   wget uses its own TLS, not `openssl s_client`, against OpenSSL 3.5.9's `s_server -tls1_2`:

   | busybox | `ECDHE-{ECDSA,RSA}-AES128-GCM-SHA256` | `…-AES128-SHA256`, `…-AES128-SHA` (CBC) |
   |---|---|---|
   | Fedora's package, 1.38.0 | `TLS error from peer (alert code 20): bad MAC` | page fetched |
   | 1.38.0 built from the upstream tag, static, `defconfig` | page fetched | page fetched |
   | the same, with Fedora's `%optflags` (`-O2 -flto`, hardening) and Fedora's `FEATURE_TLS_SHA1=y` | page fetched | — |
   | upstream `master` (1.39.0.git), and the two commits around `tls_aes: use bytes for AES state` | page fetched | page fetched |

   Through the gateway, upstream `master` saved example.com's page in 108 ms. The Fedora binary,
   in the same run, got the bad MAC. With no gateway at all, straight from the host to
   example.com, www.google.com and github.com, the Fedora binary gets the same `bad MAC` from each
   server, and upstream `master` saves each page. So it is a broken client build. The cause is something in Fedora's package build, not
   upstream busybox and not the gateway; the build flags and the one TLS config difference don't
   reproduce it. Not bisected further. busybox works for `http://` with any build.

### Latency

| Path | mean | p50 | p99 |
|---|---|---|---|
| connect + `HEAD http://example.com/` through the broker (sandbox), 100 runs | 19.0 ms | 18.2 ms | 78 ms |
| the same request through the proxy port (absolute form), sandbox / no filter | 20.0 / 18.4 ms | 17.6 / 17.6 ms | 209 / 90 ms |
| `CONNECT example.com:443` through the proxy port, 300 runs | 7.37 ms | 7.28 ms | 11.5 ms |
| loopback connect, broker / no filter | 168 µs / — | 156 µs / 6 µs | 378 µs / 43 µs |

A broker connection to a TLS or HTTP server costs what the proxy path costs. The peek adds no
wait for a client that sends first. A program whose server speaks first waits 300 ms at the
broker before its tunnel opens.

### Bypass probes (uid 1000 in the sandbox)

| Probe | Result |
|---|---|
| 300 connects flipping between 1.1.1.1:443 and the proxy port | 142 through a broker relay, 133 to the loopback address, 25 ECONNREFUSED, **0 to any outside address**. The kernel's peer is read from `/proc/net/tcp`, because `getpeername` is now the broker's answer. Torn addresses (1.1.1.1:<proxy port>) were named by IP and denied at the gateway |
| 300 `sendto`s flipping between 8.8.8.8:53 and a loopback receiver | 145 EACCES, 155 sent, 124 received, `InAddrErrors`/`OutNoRoutes` 0. The same pattern as part 1 |
| Socket options, raw and packet sockets, Fast Open, vsock, `io_uring` | refused, unchanged |

### Regressions

| Run | Result |
|---|---|
| `wl-sandbox.sh` (`nb3-probe`) | the same outcomes as `nb2-probe`, line for line, apart from ports and the box name |
| `wl-smoke.sh` (`nb3-smoke`) | 11/11, jest 167, 52 s |
| `wl-smoke.sh` with `TOOL_UID=1001` (`nb3-smoke-uid`) | 11/11, jest 167, 52 s |
| `wl-mcp.sh` with the default `box-image.toml` (`nb3-mcp`) | example.com fetched, raw too; example.org refused ("connection issue"). The default guard passes, because example.com now resolves to its public addresses |
| Claude session (`nb3-claude`) | box exit 0, 50 turns, $1.09, 254 s; both edits committed, jest passes. 159 `net:connect` and 159 `http:request` permits, the one `net:connect` deny to `bedrock.us-west-2.amazonaws.com:443` (see below), no broker refusals. Its 4 tool errors are `git commit -m` quoting and a missing Glob tool, none network |

These ran on the commits that close the raw-relay bypass. The `nb2-*` runs before them had the
same outcomes.

**The one deny in the Claude session** is Claude Code's own request to the Bedrock control plane,
`bedrock.us-west-2.amazonaws.com`. Its model calls go to `bedrock-runtime`, which the policy
permits; the policy has no permit for the control plane. The request took the proxy path: the
broker logs every connection it names, and has no line for this one. Every Claude
session in this POC has the same one deny, including the runs before the broker existed
(`claude1`, `oci-claude`, `sbx-claude`). It is the policy, not a naming or broker bug; a permit
for that host would remove it.

## Reproduce

On the test host, with part 1's setup:

1. Rebuild Box from this branch and install it in the trusted rootfs.
2. Rebuild the image:
   `host/oci-rootfs.sh localhost/box-workload:poc ~/wl/box-image.toml workload workload/image/Dockerfile`.
3. Build the helper (musl). Then run `host/box-layer.sh`, and `host/oci-poc-share.sh`, which
   builds `gofetch` when Go is installed. Copy `box-net.toml` and `policy-net.dw` to `~/wl/`, and
   `pair-run.sh` to `~`.
4. `IMAGE_MANIFEST_FOR=~/wl/box-net.toml WL_TOML=~/wl/box-net.toml WL_POLICY=~/wl/policy-net.dw
   oci-wl.sh n2d /usr/bin/bash /poc/wl-net.sh`. Add `TOOL_UID=1001` for non-root tools. For the
   upstream busybox row, build busybox static from source and set `BUSYBOX_UPSTREAM` to it when
   running `oci-poc-share.sh`.
5. Regressions as in part 1, without `box-mcp-private.toml`.

## Open gaps

- **DNS is a channel past policy.** The trusted VM resolves every name the agent VM asks for. A
  workload can carry data out in query labels, which the gateway's decide-before-resolve rule
  exists to prevent. The fix is for Box to serve the endpoint and decide each name with the
  gateway's `Resolve` effect before resolving it. Not built.
- **A raw relay rests on `net:connect` alone.** HTTP and TLS can no longer ride one (above). But
  a stream that opens as non-HTTP, to a permitted host that cooperates, is opaque. Production
  needs its own decision for a raw tunnel (a separate action, or `http_visibility: false` honored
  by policy). The gateway's `decisions.md` entry says Box has no opaque tunnel; this prototype
  adds one, so that entry would need re-deciding.
- **Fedora's busybox package fails `wget https://`** on its AES-GCM (above); busybox built from
  upstream works. A client offering only CBC suites can't reach the gateway at all, because
  rustls has none.
- **Denials surface late.** A denied connect succeeds, then resets on first I/O. Programs report
  "connection reset", not "permission denied". The broker can't know the name before the program
  sends, so it can't refuse at `connect`.
- **Server-first protocols wait 300 ms** at the broker, then the gateway waits for the first byte
  from either side. A tunnel where neither side sends for the gateway's read deadline (300 s) is
  closed. A client-first protocol that sends after 300 ms is named by the resolver's map
  or by IP, never by SNI.
- **The resolver's map is a hint, not authority.** Shared CDN addresses map to whichever name was
  asked last. That only matters for connections with no SNI and no `Host`; those are raw TCP, and
  the gateway decides and dials the name, not the address.
- **Tools as their own uid are opt-in.** The matrix and `wl-smoke.sh` pass with `TOOL_UID=1001`.
  In `n2e-uid`, `kill -0` on the exec helper and a read of its `/proc/<pid>/environ` are both
  refused; in `n2e`, as root, both are allowed. The environ read fails despite
  `CAP_DAC_OVERRIDE`, because `/proc/<pid>/environ` checks ptrace access, not file modes.
  `CAP_DAC_OVERRIDE` still lets a tool write root-owned files in the VM, such as the trust copies
  in `/run/box/ca`. Those only affect programs in the VM, since the gateway verifies upstream
  certificates itself.
- **Trust stores are distro-specific.** The paths are Fedora's and Debian's: PEM bundles,
  OpenSSL's default file, p11-kit anchors, and the JDK `cacerts`. Java trusts only Box's CA, which
  is enough because every TLS connection ends at the gateway. Not run: Alpine, or a JDK outside
  `/usr/lib/jvm`.
- **Not run:** WebSocket over plaintext in a tunnel (refused, untested); `getpeername` before the
  relay connects; a Postgres client to a real server; and a certificate-pinning client.
- **The init still writes mount points into the unpacked image root** (part 1).
