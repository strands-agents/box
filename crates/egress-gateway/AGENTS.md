# Egress gateway guidance

Policy reaches this crate through mandatory `EffectInterceptor`; capabilities can mutate or refuse,
never authorize. Keep dependency direction `policy -> egress-gateway -> credentials`.
The root freeze covers this facade.

## Boundary traps

- Decide the host before DNS, then each pinned address before dialing. The decided address must be
  the dialed address. Policy owns metadata-address rules; the gateway's own-listener refusal is a
  separate, exact deny-only guard, not a destination list to grow.
- Bind intercepted HTTP authority to the admitted CONNECT destination.
- Keep the caller check strict when `expected_token` is set: a caller that omits
  `Proxy-Authorization` gets the `407` challenge. Decide it on the request line and that header
  alone, before `read_request` and before any effect. Otherwise a refused caller makes the gateway
  buffer a body. Record only a caller that presented other credentials, under a fresh `RequestId`.
  A record for a caller with none shows a denial for each `git` command that succeeds, because
  `git` sends its credentials after the challenge. A reused `RequestId` puts trace fields of the
  caller's choice into a record of the box. The check is a deny-only floor: it never allows, and it
  does not replace the network confinement of the workload.
- Keep the `host.box.internal` spelling aligned with Box. Its loopback plaintext credential
  exception requires exact routes and no backend; it does not generalize to arbitrary HTTP hosts.
- Log the pre-mutation `workload_path`, never the credential-bearing rewritten target. Attempts
  carry no secret headers. An HTTP attempt lends the body it forwards, and a permit may label the
  response body; neither holds a secret, because no credential edit changes a body and the response
  is lent after redaction. Avoid `Debug` on request/header containers.
- Keep `escapes_backend_prefix` strict under a backend `path_prefix`. Policy judges the canonical
  path, but a backend can fold a spelling the gateway keeps into `..` after the join. So the rule
  refuses every segment that starts with `..` once each `%20`, `%2B`, and `+` is removed, whatever
  follows. This covers path parameters (`..;`), leading and trailing spaces, and suffixes a backend
  strips (`..::$INDEX_ALLOCATION`, `..+`). It also refuses a raw `;` and named escaped octets: a
  second decode (`%252e`), an escaped delimiter (`%2F`, `%5C`, `%3B`), a control octet, and an octet
  at or above `0x80`. The octet list is a denylist, so a new backend fold needs a new entry. Benign
  escapes such as `%3A` in a Bedrock model ID, and `%20` inside a name, still pass.
- Reserve enough header and coalesced-body capacity before copying secrets. Reallocation leaves
  un-wiped prefixes despite `Zeroizing`. `Target::path`/`query` and the CA library's private key
  remain wiping gaps; do not turn partial wiping into a completeness claim.
- Upstream bytes need `ResponseRelease`; `WorkloadResponse::bare` and `refusal` are only for static,
  secret-free gateway responses. Scrub before release, preserving cross-chunk matches and refusing
  encoded bodies the scrubber cannot inspect. After a WebSocket upgrade, bytes pass unscrubbed.
- Keep the upstream deadline through body receipt and downstream backpressure. After downstream
  abandonment, drain upstream within the same runtime and connection slot so the outcome records
  actual completion or failure, not merely the last successful downstream write. Shutdown is the
  exception: it closes an upstream socket whose response head arrived, and the outcome records that.
- Preserve both capability pattern checks. Collision detection counts setters, not query strips;
  a strip and add deliberately share a target. Decode query keys before stripping them.
- A WebSocket relay requires a validated handshake and matching `101` response. Keep ordinary
  responses `Connection: close`; hyper's `keep_alive(false)` also disables upgrades. Accept TLS
  on `Upgraded`, retaining hyper's buffered bytes or the early ClientHello disappears.
- Shutdown must self-connect over `BoundTransport`. Reducing it to a TCP port deadlocks `Drop`
  when the listener is an AF_UNIX socket.

Keep remote MCP catalogs scoped to the forwarded endpoint and protocol session. Match each catalog reply to its request identifier.

## TCP latency

Keep `TCP_NODELAY` on accepted and upstream TCP sockets under the root rule. Historical paired
measurements found about 50 ms extra latency on small HTTPS requests to four Cloudflare origins
and 17 ms to Bedrock without it (macOS release build, four pairs each). On Linux loopback, a stream
emitting every 10 ms delivered its first chunk at about 53 ms without it and 10.5 ms with it
(two passes of 30 requests). These measurements justify the option, not a performance guarantee.

## Verification beyond the root gates

Also build with `--no-default-features` to keep the TLS feature boundary intact, and run rustdoc
with warnings denied. Secret-buffer, response-release, and shutdown tests protect boundaries;
retain them when changing transport plumbing.
