# Egress Gateway

`strands-box-egress-gateway` is the outbound boundary of the Strands box. Its
default adapter listens locally, forwards authorized
traffic, applies credential mutations, and emits secret-free audit records.

Authorization is supplied by the caller as an `EffectInterceptor` — the policy
engine's seam. This crate holds no allow/deny authority: it cannot widen what
policy permits. A credential capability has no allow to return: the most it can
return is a list of edits or a fault. `AuditDecision` does carry `Allow` and
`Deny`; it records a decision made elsewhere and authorizes nothing.

Audience: Rust developers composing the Strands box outbound boundary and
operators inspecting egress decisions.

## Public Interface

The crate root is the complete public API — 40 names, 34 unconditional and 6
behind the `tls-intercept` feature:

| Area | Items |
|---|---|
| Audit values | `AuditDecision`, `EgressDecision`, `RequestId` |
| Boundary values | `HeaderMap`, `InterceptedRequest`, `InterceptedResponse`, `Mutation`, `MutationTarget`, `Target` |
| Credential mutators | `CapabilitySet`, `CredentialCapability` |
| Host spelling | `is_bindable_host`, `normalize_host` |
| Effect lifecycle | `EffectAttempt`, `EffectInterceptor`, `HttpPathContext`, `EffectOutcome`, `EffectPermit`, `McpFrame`, `McpListReply`, `McpSource`, `ReplyObserver` |
| Remote MCP | `McpTarget`, `McpTargetIdentity`, `canonicalize_mcp_frame`, `canonicalize_resource_uri`, `mcp_denial_response`, `refuse_duplicate_mcp_keys` |
| Audit seam | `Emitter`, `StubEmitter` |
| Errors | `FailureCategory`, `PROXY_ORIGIN_HEADER`, `PROXY_ORIGIN_VALUE`, `ProxyError`, `Result` |
| Default adapter | `BackendDial`, `HostRoots`, `MitmConfig`, `MitmHandle`, `MitmInterceptor`, `ResponseLimits` |

`AuditDecision` is the one renamed export: the item is `audit::Decision`.

The default adapter items are available with the default-on `tls-intercept`
feature.

## Authorization

An `EffectInterceptor` decides whether the gateway may forward a request. For a path that
servers split in more than one way, the gateway first calls `check_ambiguous_http_path` before
attaching a credential. `HttpPathContext::ambiguous_spelling` names what it looks for.
The default implementation refuses the request. If your interceptor supports host-wide access,
override the method to return `Ok(())` when access is independent of the path. The method must not
claim a permit or record an event. `intercept` records the ordinary decision once.

For a request whose `X-HTTP-Method-Override`, `X-HTTP-Method`, or `X-Method-Override` header names
another method than its request line, the gateway first calls `check_http_method_in_header` once
for each such method. The default implementation refuses the request. Override it to return
`Ok(())` when the request is decided alike for both methods, now and by any later rule that reads
the recorded method. It must not claim a permit or record an event either.

```rust
pub trait EffectInterceptor: Send + Sync {
    fn check_ambiguous_http_path(&self, _request: HttpPathContext<'_>) -> io::Result<()> {
        Err(io::ErrorKind::PermissionDenied.into())
    }
    fn check_http_method_in_header(
        &self,
        _request: HttpPathContext<'_>,
        _path: &str,
        _named: &str,
    ) -> io::Result<()> {
        Err(io::ErrorKind::PermissionDenied.into())
    }
    fn intercept(&self, effect: &EffectAttempt<'_>) -> io::Result<Box<dyn EffectPermit>>;
}

pub trait EffectPermit: Send {
    fn record_outcome(self: Box<Self>, outcome: EffectOutcome) -> io::Result<()>;
    fn mark_indeterminate(self: Box<Self>);
    fn reply_observer(&mut self, request_id: Option<&str>) -> Option<Box<dyn ReplyObserver>> {
        None
    }
}

pub trait ReplyObserver: Send {
    fn complete(&mut self, reply: &[u8]) -> bool { false }
    fn finished(self: Box<Self>, reply: &[u8]);
    fn abandoned(self: Box<Self>);
}
```

The seam speaks `std::io::Result`, not `ProxyError`. There are three attempt
kinds, and the proxy presents each one immediately before its effect:

| Attempt | Fields | Reported when |
|---|---|---|
| `EffectAttempt::Connect` | `host`, `port`, `address`, `http_visibility` | before one upstream socket opens, once per pinned address |
| `EffectAttempt::HttpRequest` | `host`, `port`, `method`, `path`, `body_bytes`, `intercepted`, `mcp`, `mcp_source`, `websocket` | after the request is serialized, before it is written |
| `EffectAttempt::ResponseRelease` | `host`, `port`, `method`, `path`, `status` | after header controls and required catalog capture, before the workload receives bytes |

HTTP routing fields carry no credential header or body content. `path` excludes the
query string and is the path the workload sent, captured before any credential
edit. It holds a character such as `@` or `:` as itself where the workload sent its
percent-escape; the server receives the escape. `HttpRequest::body_bytes` is the complete
request body length. Response release requires no upfront body length.

For an MCP request, `HttpRequest::mcp_source` identifies the HTTP method, upstream scheme, host, port,
and the forwarded path and query after credential edits and any backend prefix. Backend routing and
HTTP-to-HTTPS upgrades determine these upstream values; the logical policy routing fields stay unchanged.
The source metadata contains an endpoint digest rather than the forwarded path and query. The effect's
existing `path` field keeps the value described above. The source also carries the request's single
`Mcp-Session-Id`, when present. Its `Debug` implementation redacts that value.

The corresponding `McpListReply` carries the same endpoint digest and session, the request's
JSON-RPC identifier as JSON text, and its pagination cursor. The consumer must match the reply
identifier and keep catalogs separate by source. A `tools/list` request must name JSON-RPC 2.0,
carry a string or integer identifier, and use a string cursor when present. The gateway refuses
ambiguous or invalid session headers before forwarding the request.

Both `EffectPermit` methods consume `self: Box<Self>`, so one permit reaches
exactly one terminal transition. The proxy reports `EffectOutcome::Connected`,
`ConnectFailed`, `Replied`, `Completed`, `Failed`, `Partial`, or `Indeterminate`. A dropped
permit becomes `mark_indeterminate`, so an early return or a panic still reports. A host that
fails to resolve reports `ConnectFailed` on its `Resolve` permit.

For an MCP `tools/call`, a permit can return a `ReplyObserver` from `reply_observer`, and the
proxy asks the server for an uncompressed reply. The proxy copies the reply as it passes to the
workload, after credential redaction, up to the response body limit. It calls `finished` with the
copy when the stream ends, or as soon as `complete` says the copy holds the answer, so the observer
does not wait for a stream the server holds open. The permit's outcome still waits for that stream
to end. It calls `abandoned` when the reply goes over the limit, the upstream fails, or the
workload goes away. All copies held at once share a budget of four times the limit, so concurrent
tool calls cannot make the gateway hold a full copy per connection; a reply that would go over it
is abandoned, and still reaches the workload whole. A dropped observer is abandoned too.

Response delivery counts include accepted HTTP headers and framing. A source failure after a
flushed prefix records incomplete delivery; an earlier flush does not make the response complete.

An `io::ErrorKind::PermissionDenied` from `intercept` blocks the effect. For a
connect, that happens before any upstream socket opens. Both adapter constructors
take an `Arc<dyn EffectInterceptor>`, so an adapter with no authorization is
unconstructible.

## Destination Decisions

Every connection is decided twice through `EffectInterceptor`: on the host before resolution, and
on each resolved, pinned address before its socket opens. The gateway holds no destination deny
list of its own. A metadata or link-local address is refused by a policy `forbid` on
`context.input.ip4` or `context.input.ip6`, one clause per address family.

## Credential Mutators

`CapabilitySet::new` takes one `CredentialCapability` per credential. Several capabilities on one
destination pattern are one route's credentials: each attaches its own, and a signing credential
signs last, over the request the others edited. `validate` refuses one vault registered twice on
one pattern, and attachments from overlapping patterns still collide and fail closed.
A capability returns either its mutations — empty when it does not apply to the
exchange — or a fault on a credential integrity failure such as a phantom
mismatch, an ambiguous binding, or a signer error. It cannot authorize.

The response leg follows the host and port, not the route's path. Every response from a host and
port is scanned for each fixed secret and kept token a capability can send there, on any path. Another port of
the host is not scanned. What that changes for a
workload, and what is not scanned, is in
[Responses from a route's host](../../docs/user/egress.md#responses-from-a-routes-host).

The intercepting gateway keeps the scrubber for a rotating token, and for the credentials a
signed AWS request carried, with the request through response delivery. The separate
`apply_to_request` and `apply_to_response` calls cannot carry that state.
`apply_to_request` refuses rotating credentials before applying any edits. It still signs an AWS
request, but `apply_to_response` does not scan its response for the signing credentials.
The gateway also removes `Set-Cookie` from the response to a request whose `Cookie` header a
credential took over, and `apply_to_response` keeps it.

Any fault denies the exchange, whatever the order of the capabilities.
`apply_to_request` and `apply_to_response` apply the mutations only when no
capability faults. Two set-like mutations on one header, path, or query
parameter fail closed as a mutation collision; one capability's own
strip-then-set swap is not a collision. A response header is scrubbed by every matching
capability at once, with `ResponseRedactor::redact_header_all` over its original value, so one
route's credentials write one edit per header value and do not collide.

`CapabilitySet::validate` enforces one capability per destination pattern, and
nothing else. A duplicate is a `ProxyError::Config` before the adapter starts.
There is no visibility check: every connection is terminated and inspected
([no connection is opaque](../../docs/design/decisions.md#no-connection-is-opaque-to-the-boundary)),
so plaintext is always available to a capability.

The proxy answers a refusal with a static, secret-free diagnostic. Such a
diagnostic is trusted boundary output and does not enter `ResponseRelease`, so a
denied effect needs no authorization to report. Upstream response bytes always
enter `ResponseRelease` before workload delivery.

## Destination Matching

A capability governs the requests its `credentials::DestinationPattern` matches.
This crate adds no matcher of its own. `Target::as_destination()` borrows a `Target` as a
`credentials::Destination` (`host`, `port`, `path`), with the path the server receives. The
adapter matches the path that `EffectAttempt::HttpRequest` reports instead, and a
capability whose pattern does not match returns no request mutations. On the
response leg the caller passes the request's target to `apply_to_response`, because
a response has no target of its own; the scrub follows that target's host and port.

`DestinationPattern::parse` reads `host[:port][/path]`:

| Written | Matches |
|---|---|
| `api.stripe.com` | that host only, case-insensitively |
| `*.openai.com` | any strict sub-domain, never the apex `openai.com` |
| `*` | every host |
| `api.stripe.com:8443` | port `8443` exactly |
| `api.stripe.com` | port `443` or `80`, and no other |
| `api.stripe.com/v1/` | any path under the prefix `/v1/` |
| `api.stripe.com/v1/chat` | `/v1/chat`, `/v1/chat/completions`, `/v1/chat?x=1`; not `/v1/chatbot` |
| `api.stripe.com/*.json` | any path ending `.json` |

`matches` ANDs the host, the port, and the path, so each component only narrows.
A wildcard host does not widen the port: `*` alone still refuses port `8080`. Host
matching is case-insensitive; path matching is case-sensitive. `parse` rejects an
empty host, a bare `*.`, a second `*`, a `*` outside the leading `*.` form, and a
port that is not a `u16`. A pattern whose path holds the percent-escape of a character that a
path can hold as itself, such as `%40` for `@`, matches no request.

## Default Adapter

Two constructors start the adapter, and both require the authorization seam:

```text
MitmInterceptor::start(MitmConfig, CapabilitySet, Arc<dyn EffectInterceptor>)
    -> Result<MitmHandle>

MitmInterceptor::start_with(MitmConfig, CapabilitySet, Arc<dyn EffectInterceptor>,
                            Box<dyn Emitter>, Option<&File>)
    -> Result<MitmHandle>
```

`start` installs an emitter that drops each durable record, and no CA file.
`start_with` takes the `Emitter`, and optionally an already-open file for the
public interception CA.
Both validate the `CapabilitySet`, generate the ephemeral CA, build the additive
upstream trust bundle, bind exactly one transport, and spawn the accept loop:

```rust
use std::io;
use std::sync::Arc;

use egress_gateway::{
    CapabilitySet, EffectAttempt, EffectInterceptor, EffectOutcome, EffectPermit, MitmConfig,
    MitmHandle, MitmInterceptor,
};

/// Denies every connect and records nothing for the legs it admits.
struct DenyConnect;

struct DiscardPermit;

impl EffectPermit for DiscardPermit {
    fn record_outcome(self: Box<Self>, _outcome: EffectOutcome) -> io::Result<()> {
        Ok(())
    }

    fn mark_indeterminate(self: Box<Self>) {}
}

impl EffectInterceptor for DenyConnect {
    fn intercept(&self, effect: &EffectAttempt<'_>) -> io::Result<Box<dyn EffectPermit>> {
        match effect {
            EffectAttempt::Connect { host, port, .. } => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("no rule permits {host}:{port}"),
            )),
            _ => Ok(Box::new(DiscardPermit)),
        }
    }
}

fn start() -> egress_gateway::Result<MitmHandle> {
    MitmInterceptor::start(
        MitmConfig::default(),
        CapabilitySet::default(),
        Arc::new(DenyConnect),
    )
}
```

`EffectAttempt` is `#[non_exhaustive]`, so an implementation needs a wildcard arm.

`MitmConfig` has thirteen fields:

| Field | Type | Default |
|---|---|---|
| `bind_addr` | `SocketAddr` | `127.0.0.1:0` |
| `unix_socket_path` | `Option<PathBuf>` | `None` |
| `intercept_ca_dir` | `Option<PathBuf>` | `None` |
| `response_limits` | `ResponseLimits` | `max_body_bytes: 16 MiB` |
| `expected_token` | `Option<String>` | `None` |
| `upstream_ca_pems` | `Vec<String>` | empty |
| `upstream_host_roots` | `bool` | `false` |
| `dns_overrides` | `Vec<(String, IpAddr)>` | empty |
| `upstream_read_deadline` | `Duration` | 300 s |
| `max_connections` | `usize` | `256` |
| `mcp_servers` | `Vec<(String, String)>` | empty |
| `backends` | `Vec<(DestinationPattern, BackendDial)>` | empty |
| `upgrade_http` | `Vec<String>` | empty |

`unix_socket_path` selects the transport. `None` binds a localhost `TcpListener`
at `bind_addr`; `Some(path)` binds only a `UnixListener`, at mode `0600`, and
never a TCP port. Every admitted connection is terminated and inspected, so TLS
interception is not selective. The adapter is thread-per-connection, and
`max_connections` bounds the thread count. `upstream_host_roots` adds the host's trusted roots,
read once at start by `rustls-native-certs`, to the built-in roots and `upstream_ca_pems`; a
certificate that does not parse as a root is skipped. `upstream_read_deadline` sets one absolute deadline for
upstream TLS, request transmission, and complete response receipt.
Arriving chunks do not reset it. If delivery has started, expiry closes the incomplete response.
Once upstream receipt finishes, this deadline does not bound the final workload write.
After a WebSocket opens, the same value is also its idle limit. The gateway ends both connections
when no byte moves in either direction for that long, and each byte starts the wait again.
`box.toml` exposes no key for it.

Responses stream through bounded buffers, including credentialed responses and ordinary HTTP MCP
results. Credential controls scrub headers before release and body chunks before delivery, including
matches across chunk boundaries. A nonempty encoded response to a credentialed request, or from a
host and port whose responses are scanned, is refused.
`ResponseLimits::max_body_bytes` bounds collected requests and HTTP MCP `tools/list` responses;
its default remains 16 MiB. A request body over it with a `Content-Length` streams to the upstream
instead of being collected, unless a credential route, a backend, or an MCP server needs the whole
body; a chunked body over it is refused. Catalog pages retain the existing capture and schema-staging order.

The request outcome is recorded when the upstream response completes, fails, or reaches its deadline.
After a workload disconnect or a response refusal, the connection discards the remaining upstream
body under the same deadline and connection limit before recording the request outcome.
`shutdown()` interrupts the upstream socket once the response head has arrived, so a body that never
ends fails at once; a request still awaiting its head keeps the deadline.
A received status is retained even if the body fails. HTTP MCP calls use this same timing; their
recorded outcome does not prove tool success. A framing error or unsupported trailer closes the
response, which may already have delivered a processed prefix.

`backends` re-routes a destination: a request whose destination matches a `BackendDial`'s pattern is
dialled to that backend instead, the backend host is presented on the upstream leg, and the backend
path prefix joins in front of the agent's path. The host decision still runs on the original
destination and the address decision on the backend address, so policy judges the agent's intent.

`upgrade_http` lists hosts whose plain `http://` request to port 80 the gateway decides and sends as
`https://` on port 443. Every decision sees port 443, as for a `CONNECT` to the host, and the
upstream leg speaks TLS against the same roots, with the host as SNI and `Host`. A backend that
matches the host on 443 still re-routes it. The workload's leg stays plain, so `intercepted` is
`false` and a credential-matched request is refused.

`dns_overrides` maps a host to one address with no DNS lookup; policy decides the host before the
map and the mapped address after it. A credential-matched plain `http://` request is refused,
except to `host.box.internal` when
`dns_overrides` maps it to loopback, no backend re-routes it, and every matching pattern names it
exactly. The gateway refuses, before policy, any dial to its own TCP listening address.

`expected_token` is the caller check. When it is `Some`, a `CONNECT` and a plain request must carry those credentials in `Proxy-Authorization`, bare or after a `Basic` or `Bearer` scheme. Set it to the credentials alone. The adapter refuses to start, with `ProxyError::Config`, on a value that is empty, that has whitespace at either end, that holds a character other than visible ASCII, a space, or a tab, or that starts with a `Basic` or `Bearer` scheme. An empty value would match an empty header. No caller can present a value of the second or the third kind. A value that holds the scheme, such as `Basic dG9r`, matches only a header that states a scheme twice, such as `Basic Basic dG9r`, and no client sends that. The gateway compares the credentials byte for byte and decodes nothing. A caller without them gets `407` with `Proxy-Authenticate: Basic realm="strands-box"`. A caller that sent no `Proxy-Authorization` leaves no record, because a client such as `git` sends the header only after that challenge. A caller that sent one with other credentials, or with a value that is not text, makes the gateway emit one deny decision for the destination the caller named. The record holds no trace field that the caller sent. The challenge comes before every policy decision and before the gateway reads a request body, so the request raises no effect. `None` makes no caller check.

`MitmHandle` exposes `port()`, `unix_socket_path()`, `intercept_ca_path()`,
`env_vars()`, `upstream_host_roots()`, and `shutdown()`. `upstream_host_roots()` returns a
`#[non_exhaustive]` `HostRoots`, with the roots added from the host, the certificates skipped, and
the errors the store reported, when the gateway read the host's trust.
`env_vars()` returns the four `HTTP_PROXY`/`HTTPS_PROXY` spellings on the TCP
transport and no proxy variable on AF_UNIX. It adds `SSL_CERT_FILE` on both
transports when a CA directory is configured. It adds no credentials to those
URLs, so the code that sets `expected_token` writes them itself. `Drop` shuts the adapter down and
joins the accept thread. A successful wakeup connection stays open until the
accept thread exits. A failed wakeup connection or an exhausted connection limit
can still block shutdown.

## Errors

`ProxyError::http_status` maps proxy failures to workload-facing status codes:

| Status | Variants |
|---|---|
| `403` | `ControlDenied` |
| `502` | `UpstreamConnect`, `Intercept`, `ResponseLimit`, `Io` |
| `503` | `Config`, `Bind` |
| its inner error's | `Classified` |

A failure the gateway answers itself carries `x-strands-box-egress: failed` and a body of one
`FailureCategory` word, never the error's text. `Classified` records the category where the
failure happened; `ProxyError::category` gives `could-not-complete` for any other variant.

`ProxyError` is `#[non_exhaustive]`. `Result<T>` is the crate alias for
`std::result::Result<T, ProxyError>`.
