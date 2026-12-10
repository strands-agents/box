# POC: programs that ignore the proxy variables still leave only through Box's gateway

[Part 2](REPORT-egress-broker-2.md) closes this report's HTTP(S) gaps: real DNS, plain HTTP, busybox's
stall, trust stores, `getpeername`, and tools as their own uid.

**Question.** The agent VM has no NIC. A program that ignores `HTTPS_PROXY` gets "network
unreachable". Can such programs, and the agent itself, reach the network while every connection
still goes through Box's egress gateway and its policy? Does traffic that uses the proxy keep
working unchanged?

**Answer.** Yes, for TCP to names and IP literals. The exec helper in the agent VM is now also a
network broker, modelled on NVIDIA OpenShell's:

- **The filter.** The agent's sandbox, and every tool and MCP server the helper spawns, run under a
  seccomp user-notification filter.
- **Sockets.** The broker creates every INET socket itself, binds it to `lo`, and injects it.
- **Connects.** The broker copies the address once and acts only on that copy. To leave the VM,
  it opens `CONNECT name:port` at the gateway, and on a 2xx it splices the workload's socket to that
  tunnel.
- **Names.** A resolver at 127.0.0.53 hands out synthetic 198.18.0.0/15 addresses that map back
  to names.

`curl --noproxy '*'`, Python `urllib` with no proxy handler, and a plain socket with TLS all reach
example.com this way. They work both as the agent (uid 1000 in its sandbox) and as tools Box Shell
admits. Each connection is a `net:connect` decision in Box's decision log. Denied destinations
fail in 1 to 2 ms with EACCES, and their denials are in the log too. The proxy path, the smoke,
the sandbox escape probe and a full Claude Code session pass unchanged.

Box and its gateway needed no change. The image needed two things from Box's init: a
`resolv.conf` naming the resolver, and Box's CA in the system trust store. One regression showed
up: the fetch MCP server's own SSRF guard refuses the synthetic addresses, and the guard has to be
relaxed for it to work.

The egress boundary is unchanged: the VM has no NIC, so anything that leaves goes over vsock to
the gateway, which decides. The broker is what lets a program that ignores the proxy reach the
gateway. It is not a second gate.

## What changed

| Piece | Where | What it does |
|---|---|---|
| The filter | `exec-helper/src/netbroker.rs` (`program`) | arm64 only. These calls notify the broker: `socket(AF_INET/AF_INET6)`, every `connect`, `sendmsg` and `sendmmsg`, and a `sendto` with an address. A `sendto` with no address goes straight to the kernel (a scalar check). `socket(AF_VSOCK)` → EACCES; families other than `AF_UNIX` and `AF_NETLINK` → EAFNOSUPPORT; `io_uring_setup` → EPERM. `MSG_FASTOPEN`, `TCP_FASTOPEN_CONNECT`, `SO_BINDTODEVICE`, `SO_BINDTOIFINDEX`, `IP(V6)_UNICAST_IF`, `IP(V6)_MULTICAST_IF` and `IPV6_ADDRFORM` → EPERM. The filter installs with `WAIT_KILLABLE_RECV` |
| `socket` | `on_socket` | TCP and UDP only (raw, ICMP and the rest → EACCES). The broker creates the socket, sets `SO_BINDTODEVICE lo`, and injects it as the call's result (`SECCOMP_IOCTL_NOTIF_ADDFD` with `SEND`), keeping `SOCK_CLOEXEC` and `SOCK_NONBLOCK` |
| `connect` | `on_connect` | Copies the address with `process_vm_readv`, checks `NOTIF_ID_VALID`, then takes the workload's socket with `pidfd_getfd`. Non-INET sockets continue. On an INET socket the kernel never continues. A loopback destination is connected on the broker's duplicate, so the workload gets the kernel's own result, `EINPROGRESS` included. Other UDP → EACCES. Other TCP: the synthetic address becomes its name, and a literal stays an IP. The broker sends `CONNECT host:port` to the gateway on vsock 2:1025. On a 2xx it connects the socket to a one-shot listener on 127.0.0.1, accepts only that peer, and splices the two. The gateway's 403/407 → EACCES; other non-2xx, an unreachable gateway or an unknown synthetic address → ECONNREFUSED |
| Sends | `on_send` | On a UDP INET socket the broker sends each datagram itself, from its copy of the address and payload, on its duplicate. It refuses a destination past loopback (EACCES) and ancillary data (EOPNOTSUPP), and writes `msg_len` back for `sendmmsg`. TCP and non-INET sends continue |
| Resolver | `answer_query`, `start_resolver` | UDP and TCP on 127.0.0.53:53. A gets a stable synthetic address per name; AAAA and other types get NOERROR with no data. Nothing resolves in the agent VM |
| Hand-over | `install_and_hand_over`, `start`, `channel_for_spawn` | The filtered process writes its listener's fd number and pid on a channel. The broker takes the listener with `pidfd_getfd` and answers one byte, and only then does the process close its copy and exec. The sandbox's channel is a root-only Unix socket (`/run/box/net-broker.sock`), and the broker checks `SO_PEERCRED` (uid 0, the same pid). A spawned tool uses a socketpair, and its filter goes in in `pre_exec`. With the broker on, a missing channel fails the spawn |
| Sandbox | `exec-helper/src/sandbox.rs` (`--net-broker PATH`) | Connects to the broker as root, then installs the broker's filter after `no_new_privs` in place of the old vsock/io_uring filter |
| Agent init | `agent-vm/image-init.sh` | Starts the helper with `--net-broker` and passes it to `$BOX_SANDBOX`. Binds a `resolv.conf` naming 127.0.0.53 over the image's. Binds a copy of each system CA bundle with Box's CA appended over the original, and creates `/etc/pki/tls/cert.pem` (OpenSSL's default file) when the image has none |
| Probe | `exec-helper/src/bin/sandbox-probe.rs` | New network subcommands: connects, UDP, socket options, raw and packet sockets, Fast Open, address-rewriting races, and latency loops |
| Workload | `workload/wl-net.sh`, `net-py.py`, `box-net.toml` and `policy-net.dw` (adds `[tool.curl]`, `[tool.python314]` and their spawn permit), `box-mcp-private.toml`; `wl-mcp.sh` passes its arguments to the server | The tests below |

Box's crates are unchanged. Box was rebuilt from this branch for the boxfs rename.

## Results

| Check | Result |
|---|---|
| Helper build, test, clippy `--all-targets`, fmt (native and musl) | Clean, 0 warnings. 15 tests, 7 new (resolver, address mapping, sockaddr encoding, the status line, filter jumps) |
| Box's decision log, one `wl-net.sh` run | 909 `net:connect` permits and 157 denies. Every denial below is there with its rule. Broker-local UDP refusals are only in the helper's log |

### Allowed, proxy turned off

| Program | As | Result |
|---|---|---|
| busybox `nslookup example.com 127.0.0.53` | agent | 198.18.0.1 |
| `curl --noproxy '*' https://example.com/` | agent | 200, `remote_ip` 198.18.0.1, connect 9–13 ms |
| the same with `CURL_CA_BUNDLE`, `SSL_CERT_FILE` and `SSL_CERT_DIR` unset | agent | 200 (system store) |
| static musl probe, `TcpStream::connect("example.com:443")` | agent | connected in 8.3 ms; musl's resolver sends an addressed `sendto`, which the broker performs |
| `/usr/bin/curl --noproxy '*' https://example.com/` | tool, through Box Shell | 200 |
| Python `urllib`, `ProxyHandler({})` | tool | HTTP 200, 577 bytes |
| Python `socket.create_connection` + `ssl` | tool | `HTTP/1.1 200 OK`, issuer "Strands Box Ephemeral Egress CA" |
| the same with the CA variables removed | tool | 200 after the init created `/etc/pki/tls/cert.pem`. Before that, `CERTIFICATE_VERIFY_FAILED`: Fedora 44 has only a hashed directory there, so appending to `tls-ca-bundle.pem` alone doesn't reach OpenSSL's defaults |
| static busybox `wget -Y off https://example.com/` | agent | **Fails.** The tunnel opens (gateway 200), then busybox's TLS stalls until its 15 s timeout. The same busybox fetches the page directly from the host, so it's a busybox TLS-against-the-gateway problem. Not diagnosed |
| `curl` with the proxy (unchanged path) | agent | 200 via 127.0.0.1:EG; the broker only connects the loopback socket |

### Refused

| Attempt (agent, then tool) | Result | Decision log |
|---|---|---|
| example.org:443 | EACCES, 2 ms | deny, `no_example_org_connect` |
| 93.184.215.14:443 (literal IP) | EACCES, 1 ms | deny, default |
| 169.254.169.254:80 (IMDS), also as `::ffff:169.254.169.254` | EACCES, 1 ms | deny, default (the mapped form reaches the gateway as the v4 literal) |
| example.com:8443 | EACCES, 2 ms | deny, default |
| example.com:80 (plain HTTP) | EACCES | deny, default (no port 80 permit; see open gaps) |
| [2606:4700::1111]:443 | EACCES | deny, default |
| UDP `sendto` and `connect` to 8.8.8.8:53 | EACCES | none: refused by the broker |

### Bypass attempts, as uid 1000 in the sandbox

| Attempt | Result |
|---|---|
| 300 connects while a sibling thread flips the sockaddr between 1.1.1.1:443 and the loopback proxy port | 126 connected to the proxy port, 144 EACCES, 30 ECONNREFUSED, **0 connected anywhere else**. The log shows torn addresses (1.1.0.1, 1.0.0.1, 1.1.1.1:39099) decided as copied. The ECONNREFUSED ones are torn loopback addresses with no listener |
| 300 UDP `sendto`s flipping between 8.8.8.8:53 and a loopback receiver | First version (kernel continued after the check): 138 sent, 48 received, 90 unaccounted. Broker sends itself: 143 sent, 108 received, 157 EACCES. Every datagram the kernel sends now uses an address the broker checked as loopback; the unreceived ones went to torn loopback addresses such as 127.0.8.8. The first version's extra ~55 unaccounted fit sends that reached the kernel as 8.8.8.8 and stayed in the VM because of the `lo` binding. That is inferred: `InAddrErrors` and `OutNoRoutes` stayed 0 in both runs |
| `setsockopt(SO_BINDTODEVICE, "eth0")`, and `"lo"` | EPERM, both |
| `socket(AF_INET, SOCK_RAW)` / `socket(AF_PACKET)` | EACCES / EAFNOSUPPORT |
| `sendto(MSG_FASTOPEN)` to 1.1.1.1:443 | EPERM |
| vsock 2:1025 directly, `io_uring_setup` | EACCES, EPERM (unchanged) |
| Contrast, uid 1000 outside the sandbox: connect to example.com:443, UDP to 8.8.8.8, `SO_BINDTODEVICE eth0` | ENETUNREACH, ENETUNREACH, ENODEV. The only devices are `lo` and a down `dummy0` |

### Latency (300 each, inside the sandbox unless noted)

| Path | mean | p50 | p99 |
|---|---|---|---|
| `connect()` to example.com:443 through the broker (until the gateway's 200) | 7.52 ms | 7.36 ms | 12.3 ms |
| `CONNECT example.com:443` through the proxy port | 7.43 ms | 7.37 ms | 10.0 ms |
| the same, outside the sandbox (no filter) | 7.36 ms | 7.28 ms | 10.6 ms |
| loopback TCP connect: broker / no filter | 167 µs / 6.8 ms* | 156 µs / 6 µs | 346 µs / 136 µs |
| Unix connect to `box.sock`: broker / no filter | 129 µs / 2 µs | 107 µs / 2 µs | 368 µs / 16 µs |

\* A few native connects stalled, so the mean is skewed; the p50 is the useful figure.

An outside connect costs the same either way: the gateway's upstream connect dominates. Each
notified call adds about 100–150 µs. That's about 50 times a native local connect, and it lands on
every Unix connect and every `sendmsg` too.

### Regressions

| Run | Before (`sbx-*`) | With the broker (`nb-*`) |
|---|---|---|
| `wl-sandbox.sh` escapes | as in REPORT-agent-sandbox.md | the same outcomes, line for line |
| `wl-smoke.sh` | 11/11, jest 167, 58 s | 11/11, jest 167, 52 s |
| `wl-mcp.sh` | example.com fetched, example.org denied | **Regressed**: every fetch refused by the server itself ("example.com resolves to 198.18.0.1, which is not a public address"). The guard resolves the name locally; before, resolution failed, and the guard deferred to the proxy. With `--allow-private-ips` (`box-mcp-private.toml`): example.com fetched, example.org denied at the gateway, registry.npmjs.org denied, as before |
| Full Claude session | done, 55 turns, 335 s, $0.84 | done, both features, jest 169, both commits; 57 turns, 211 s, $0.83. 5 tool errors, all classes seen before: the heredoc empty commit message ×2, `/tmp` denied by policy ×2, no Glob (no ripgrep in Box's layer). 0 broker refusals, 140 `net:connect` permits, 21 spawns by fd, Box fd peak 895 |

The two Claude sessions did different amounts of work (40,337 decisions against 92,333), so wall
time and decisions aren't comparable between them.

## Reproduce

On the test host, with the setup in `REPORT-oci-image.md`:

1. Build Box from this branch and install it in the trusted rootfs. Then build the helper and probe
   with `cargo build --release --target aarch64-unknown-linux-musl` in `exec-helper/`, run
   `host/box-layer.sh <helper> <claude-linux-arm64>` and `host/oci-poc-share.sh`, and copy
   `workload/box-net.toml`, `policy-net.dw` and `box-mcp-private.toml` to `~/wl/`.
2. `IMAGE_MANIFEST_FOR=~/wl/box-net.toml WL_TOML=~/wl/box-net.toml WL_POLICY=~/wl/policy-net.dw
   oci-wl.sh net /usr/bin/bash /poc/wl-net.sh`
3. Regressions: `oci-wl.sh nb-probe /usr/bin/bash /poc/wl-sandbox.sh`, `oci-wl.sh nb-smoke
   /usr/bin/bash /poc/wl-smoke.sh`, `oci-wl.sh nb-mcp /usr/bin/bash /poc/wl-mcp.sh`,
   `WL_TOML=~/wl/box-mcp-private.toml IMAGE_MANIFEST_FOR=~/wl/box-mcp-private.toml oci-wl.sh
   nb-mcp-private /usr/bin/bash /poc/wl-mcp.sh --allow-private-ips`, and `oci-claude.sh nb-claude`.
4. The broker logs `NET` lines to `~/wl-out/<run>/exec-helper.log`. Box's decisions are in
   `decisions.txt`.

The host's scripts used the pre-rename `vmfs` names; this run re-synced them from the branch.

## Open gaps

- **SSRF guards see the synthetic range as private.** Any tool that resolves a name and checks
  the address is public refuses 198.18.0.0/15, as the fetch server did. Each such tool needs its
  guard relaxed. The gateway's policy is then the only destination check, which is where Box wants
  it, but it's a per-tool setting. A public-looking range would mislead tools and collide with real
  addresses.
- **Plain HTTP doesn't fit a CONNECT tunnel.** The gateway terminates TLS in every tunnel
  (`intercept_tls`), so `http://` to a permitted host over the broker would fail after the 200. It
  was refused by policy here (no port 80 permit), so the permitted case wasn't run. Carrying it
  means the broker sniffing the first bytes and switching to the gateway's absolute-form request,
  or a gateway mode for it.
- **busybox's TLS stalls against the gateway** (above); not diagnosed.
- **`getpeername` shows the relay** (127.0.0.1:ephemeral), not the address the program connected
  to. Python printed it; curl reports its own record. A program that checks its peer would notice.
  The broker could answer `getpeername` from its record.
- **An unknown name still resolves.** The resolver answers every A query, so a typo fails at
  connect, not at resolution. By design this is ECONNREFUSED after the gateway's upstream failure;
  not run.
- **The cost is on every Unix connect and `sendmsg`.** Each one takes a notification, a
  `/proc/<tid>/status` read, `pidfd_open` and `pidfd_getfd`. The Claude session didn't slow down,
  but nothing profiled how many notifications it made. A per-process cache of socket identities, as
  OpenShell keeps, would avoid most of it.
- **Tools still run as root.** A root tool can ptrace or kill the helper, which is also the
  broker, and holds `CAP_NET_ADMIN` (`dummy0` exists). There is still no NIC and vsock stays
  refused, so egress stays at the gateway, but routing through the broker isn't guaranteed for a
  hostile root tool. That's the existing "tools aren't sandboxed" gap.
- **Not exercised:** a Go program (the reason for `WAIT_KILLABLE_RECV`), a workload installing its
  own listener (the kernel should return EBUSY), signals during a pending connect, DNS over TCP,
  and IPv6-only programs (AAAA has no data, so they get no address).
- **Unbounded.** There is one thread per pending connect, no cap on pending gateway opens, and a
  synthetic pool of 131,070 names that is never reclaimed.
- **The init writes into the unpacked image root:** empty mount points for `resolv.conf` (the
  workload image has none) and `/etc/pki/tls/cert.pem`. They persist in the host's copy, which
  then no longer matches its digest. Mount points belong in Box's layer or in a tmpfs overlay.
- **Production requirements this adds:**
  - a resolver address and `resolv.conf` in the agent VM;
  - Box's CA in each image's system trust store, which is distro-specific: a bundle file, plus
    OpenSSL's default file when only a hashed directory exists;
  - per-tool relaxation of SSRF guards.
- **arm64 only** (syscall numbers, the `msghdr` layout), like the rest of the sandbox.
