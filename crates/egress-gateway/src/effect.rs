//! Domain-neutral interception of outbound effects.

use std::io;
use std::net::SocketAddr;

use crate::mcp::{ambiguous_split, compared_path, decodes_to_utf8};

/// The MCP call on an `HttpRequest` whose destination is a configured remote MCP server.
///
/// `server` is **config-assigned** (the name of the matched destination, keyed by the host the
/// connection reached); it is never read from the frame, so an agent cannot borrow another server's
/// identity. `method` is the JSON-RPC method, available on every variant (derived, or stored on the
/// `List`/other catch-all). The per-item identity (`tool`/`prompt`/`uri`) and `args` are workload-
/// controlled; `args` is present only where the method carries them (`tools/call`, `prompts/get`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum McpFrame<'a> {
    /// `tools/call` — `context.input.tool` + the raw arguments JSON for the per-tool typed gate.
    ToolCall {
        /// Config-assigned server name.
        server: &'a str,
        /// The tool the call names (`params.name`).
        tool: &'a str,
        /// The tool's `params.arguments` as JSON text (`{}` when none). Kept whole so the policy's
        /// schema-bound parse types enums, sets, and nested objects — not only scalars.
        arguments: &'a str,
    },
    /// `prompts/get` — `context.input.prompt`. Prompt args ride the coarse `mcp:call` gate by name,
    /// so they are not carried here.
    PromptGet {
        /// Config-assigned server name.
        server: &'a str,
        /// The prompt the call names (`params.name`).
        prompt: &'a str,
    },
    /// `resources/read` — `context.input.uri`, no args.
    ResourceRead {
        /// Config-assigned server name.
        server: &'a str,
        /// The resource URI (`params.uri`).
        uri: &'a str,
    },
    /// `*/list` and other decided methods with no per-item identity — `context.input.method` only.
    List {
        /// Config-assigned server name.
        server: &'a str,
        /// The JSON-RPC method (`tools/list`, `prompts/list`, `resources/list`, …).
        method: &'a str,
    },
}

impl<'a> McpFrame<'a> {
    /// The config-assigned server name — `context.input.server`.
    pub fn server(&self) -> &'a str {
        match self {
            Self::ToolCall { server, .. }
            | Self::PromptGet { server, .. }
            | Self::ResourceRead { server, .. }
            | Self::List { server, .. } => server,
        }
    }

    /// The JSON-RPC method — `context.input.method`, present on every frame. Derived for the named
    /// variants (the variant is the method), carried explicitly for the `List`/other catch-all.
    pub fn method(&self) -> &'a str {
        match self {
            Self::ToolCall { .. } => "tools/call",
            Self::PromptGet { .. } => "prompts/get",
            Self::ResourceRead { .. } => "resources/read",
            Self::List { method, .. } => method,
        }
    }
}

impl std::fmt::Debug for McpFrame<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `server` and `method` are safe (config-assigned / a bounded protocol verb). The per-item
        // identity and args are workload-controlled (`params.*`), so they are redacted rather than
        // printed: an attempt's Debug must stay secret-free. The audit names them through the
        // decision record.
        f.debug_struct("McpFrame")
            .field("server", &self.server())
            .field("method", &self.method())
            .field("identity", &"<redacted>")
            .field("args", &"<redacted>")
            .finish()
    }
}

/// The remote MCP endpoint and protocol session used for catalog discovery and tool calls.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct McpSource<'a> {
    /// An opaque digest of the HTTP method, connected scheme, host, port, and forwarded path and query.
    pub endpoint: [u8; 32],
    /// The single `Mcp-Session-Id` header the request carries, when present.
    pub session: Option<&'a str>,
}

impl std::fmt::Debug for McpSource<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpSource")
            .field("endpoint", &"<opaque>")
            .field("session", &self.session.map(|_| "<redacted>"))
            .finish()
    }
}

/// What the gateway holds of a request body when policy decides the request, or of a response
/// body before it reaches the workload.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BodyContent<'a> {
    /// The whole body, as the workload sent it or as it would receive it.
    Held(&'a [u8]),
    /// The body declares a content coding, so its bytes are not its content.
    Encoded,
    /// The body is over the gateway's read limit, so it streams unread.
    Unread,
    /// The response is an event stream, which holding would stall; it streams unread.
    Streamed,
    /// The response is a range of a larger body, so its bytes are not the whole content.
    Partial,
}

impl std::fmt::Debug for BodyContent<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Held(body) => write!(f, "Held(<{} bytes>)", body.len()),
            Self::Encoded => f.write_str("Encoded"),
            Self::Unread => f.write_str("Unread"),
            Self::Streamed => f.write_str("Streamed"),
            Self::Partial => f.write_str("Partial"),
        }
    }
}

/// An outbound operation presented immediately before its external effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EffectAttempt<'a> {
    /// Resolving a destination host, decided before any DNS query leaves the box. A decision only: its
    /// permit receives no outcome.
    Resolve {
        /// The logical destination host from the CONNECT request.
        host: &'a str,
        /// The logical destination port.
        port: u16,
    },
    /// Opening one upstream socket after resolution and hard controls.
    Connect {
        /// The logical destination host from the CONNECT request.
        host: &'a str,
        /// The logical destination port.
        port: u16,
        /// The exact pinned address this socket attempt will use.
        address: SocketAddr,
        /// Whether this connection will expose HTTP request and response effects.
        http_visibility: bool,
    },
    /// Sending one serialized HTTP request to the upstream.
    HttpRequest {
        /// The logical destination host.
        host: &'a str,
        /// The logical destination port.
        port: u16,
        /// The request method after request controls have run.
        method: &'a str,
        /// The request path after request controls have run, without its query.
        path: &'a str,
        /// The request body length.
        body_bytes: usize,
        /// The request body the gateway forwards, lent for this decision only: the workload's own
        /// bytes, or the canonical frame of a rewritten MCP message. No credential edit changes a
        /// request body, so it holds no secret of the box.
        body: BodyContent<'a>,
        /// Whether the plaintext was seen through TLS interception. A CONNECT/TLS route terminates
        /// TLS to inspect the request, so it is `true`; a plain-HTTP route was never encrypted, so it
        /// is `false`. Feeds the policy's `intercepted` input, so a rule can distinguish the two.
        intercepted: bool,
        /// The MCP frame this request carries, when its destination is a configured remote MCP
        /// server; `None` otherwise. Present drives the `mcp:call` gate alongside `http:request`.
        mcp: Option<McpFrame<'a>>,
        /// The actual endpoint and protocol session for `mcp`, without exposing the request query.
        mcp_source: Option<McpSource<'a>>,
        /// Whether this is a WebSocket handshake, which `websocket:connect` decides.
        websocket: bool,
    },
    /// Returning one serialized, governed HTTP response to the workload.
    ResponseRelease {
        /// The logical destination host of the originating request.
        host: &'a str,
        /// The logical destination port of the originating request.
        port: u16,
        /// The originating request method.
        method: &'a str,
        /// The originating request path, without its query.
        path: &'a str,
        /// The governed response status.
        status: u16,
    },
}

/// The observed result of an admitted outbound effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EffectOutcome {
    /// The upstream socket opened and connected to this actual peer.
    Connected(SocketAddr),
    /// No upstream socket opened.
    ConnectFailed(io::ErrorKind),
    /// The complete prepared message was accepted and flushed.
    Completed(usize),
    /// The complete prepared request was accepted and flushed, and the upstream replied.
    Replied {
        /// Bytes of the request the operating system accepted.
        accepted_bytes: usize,
        /// The upstream's reply status.
        status: u16,
    },
    /// A message write failed before any bytes were accepted.
    Failed {
        /// Bytes accepted before the failure. This is zero for this variant.
        accepted_bytes: usize,
        /// The write failure category.
        error_kind: io::ErrorKind,
    },
    /// A message write failed after accepting a non-zero prefix.
    Partial {
        /// Bytes accepted before the failure.
        accepted_bytes: usize,
        /// The write failure category.
        error_kind: io::ErrorKind,
    },
    /// Delivery became uncertain after this many bytes were accepted.
    Indeterminate {
        /// Bytes accepted before delivery became uncertain.
        accepted_bytes: usize,
    },
}

/// One `tools/list` reply from a remote MCP server, with the request it answers.
#[derive(Clone, Copy)]
pub struct McpListReply<'a> {
    /// The same endpoint digest carried by the originating request's `McpSource`.
    pub endpoint: [u8; 32],
    /// The originating JSON-RPC identifier serialized as JSON, preserving its string or number type.
    pub request_id: &'a str,
    /// The `Mcp-Session-Id` the request carried.
    pub session: Option<&'a str>,
    /// The `params.cursor` the request carried.
    pub cursor: Option<&'a str>,
    /// The reply body, as plain JSON or as Server-Sent Events.
    pub body: &'a [u8],
}

/// The non-path inputs to an HTTP path restriction, available before credentials are attached.
#[derive(Clone, Copy, Debug)]
pub struct HttpPathContext<'a> {
    /// The admitted destination host.
    pub host: &'a str,
    /// The admitted destination port.
    pub port: u16,
    /// The workload's HTTP method.
    pub method: &'a str,
    /// The number of bytes in the body to be forwarded.
    pub body_bytes: usize,
    /// Whether Box intercepted TLS.
    pub intercepted: bool,
    /// Whether the request is a WebSocket upgrade.
    pub websocket: bool,
}

impl HttpPathContext<'_> {
    /// What in a canonical URL path servers can read as another path, or `None` when they agree on it.
    pub fn ambiguous_spelling(path: &str) -> Option<&'static str> {
        if path.contains("//") {
            return Some("a repeated slash, which a server can merge");
        }
        ambiguous_split(path)
            .or_else(|| {
                (!decodes_to_utf8(path))
                    .then_some("an escape that is not UTF-8, which servers decode differently")
            })
            .or_else(|| {
                (compared_path(path) != path).then_some(
                    "an escape of a character that a path also holds as it is, which a server can \
                     decode",
                )
            })
    }
}

/// Intercepts an outbound effect immediately before the proxy performs it.
pub trait EffectInterceptor: Send + Sync {
    /// Check an ambiguous HTTP path before credential edits, without claiming a permit or recording a request.
    fn check_ambiguous_http_path(&self, _request: HttpPathContext<'_>) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "interceptor cannot verify path-independent access",
        ))
    }

    /// Obtain the permit that must receive the effect's terminal outcome.
    fn intercept(&self, effect: &EffectAttempt<'_>) -> io::Result<Box<dyn EffectPermit>>;

    /// Observe one `tools/list` reply from a remote MCP server, before the workload receives it.
    fn stage_mcp_catalog(&self, _server: &str, _reply: McpListReply<'_>) -> io::Result<()> {
        Ok(())
    }

    /// Whether a permit for an HTTP request to `host` may label its response, so the gateway asks
    /// the upstream for an uncompressed one before it signs and sends the request.
    fn labels_responses(&self, _host: &str) -> bool {
        false
    }
}

/// Correlates one admitted outbound effect with its eventual outcome.
pub trait EffectPermit: Send {
    /// Record the observed result after the proxy attempted the admitted effect.
    fn record_outcome(self: Box<Self>, outcome: EffectOutcome) -> io::Result<()>;

    /// Mark a claimed effect that ended without a terminal outcome.
    fn mark_indeterminate(self: Box<Self>);

    /// The observer for this request's reply body, given the JSON text of its JSON-RPC `id`.
    fn reply_observer(&mut self, _request_id: Option<&str>) -> Option<Box<dyn ReplyObserver>> {
        None
    }

    /// The longest response body this request's permit labels before its outcome records, or
    /// `None` when it labels none, so the gateway holds the response only when this asks.
    fn response_limit(&self) -> Option<usize> {
        None
    }

    /// Label the response body `content` before this permit's outcome records it, and before the
    /// workload receives any of it.
    fn label_response(&mut self, _content: BodyContent<'_>) {}
}

/// Receives a copy of one request's reply body, after redaction, as it passes to the workload.
pub trait ReplyObserver: Send {
    /// Whether the reply so far, which only grows between calls, already holds the answer.
    fn complete(&mut self, _reply: &[u8]) -> bool {
        false
    }

    /// The reply so far, once the stream ended or [`Self::complete`] said it holds the answer.
    fn finished(self: Box<Self>, reply: &[u8]);

    /// The reply did not finish: the workload went away, or the reply was over the limit.
    fn abandoned(self: Box<Self>);
}

/// Makes the permit's indeterminate transition automatic on every early exit.
#[cfg(feature = "tls-intercept")]
pub(crate) struct ClaimedEffectPermit {
    permit: Option<Box<dyn EffectPermit>>,
}

#[cfg(feature = "tls-intercept")]
impl ClaimedEffectPermit {
    pub(crate) fn new(permit: Box<dyn EffectPermit>) -> Self {
        Self {
            permit: Some(permit),
        }
    }

    pub(crate) fn reply_observer(
        &mut self,
        request_id: Option<&str>,
    ) -> Option<Box<dyn ReplyObserver>> {
        self.permit.as_mut()?.reply_observer(request_id)
    }

    pub(crate) fn response_limit(&self) -> Option<usize> {
        self.permit.as_ref()?.response_limit()
    }

    pub(crate) fn label_response(&mut self, content: BodyContent<'_>) {
        if let Some(permit) = self.permit.as_mut() {
            permit.label_response(content);
        }
    }

    pub(crate) fn record_outcome(mut self, outcome: EffectOutcome) -> io::Result<()> {
        self.permit
            .take()
            .expect("claimed effect permit is present")
            .record_outcome(outcome)
    }
}

#[cfg(feature = "tls-intercept")]
impl Drop for ClaimedEffectPermit {
    fn drop(&mut self) {
        if let Some(permit) = self.permit.take() {
            permit.mark_indeterminate();
        }
    }
}

#[cfg(all(test, feature = "tls-intercept"))]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingPermit {
        recorded: Arc<AtomicUsize>,
        indeterminate: Arc<AtomicUsize>,
    }

    impl EffectPermit for CountingPermit {
        fn record_outcome(self: Box<Self>, _outcome: EffectOutcome) -> io::Result<()> {
            self.recorded.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn mark_indeterminate(self: Box<Self>) {
            self.indeterminate.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn permit(
        recorded: &Arc<AtomicUsize>,
        indeterminate: &Arc<AtomicUsize>,
    ) -> ClaimedEffectPermit {
        ClaimedEffectPermit::new(Box::new(CountingPermit {
            recorded: recorded.clone(),
            indeterminate: indeterminate.clone(),
        }))
    }

    #[test]
    fn recording_is_the_only_terminal_transition() {
        let recorded = Arc::new(AtomicUsize::new(0));
        let indeterminate = Arc::new(AtomicUsize::new(0));

        permit(&recorded, &indeterminate)
            .record_outcome(EffectOutcome::Completed(4))
            .unwrap();

        assert_eq!(recorded.load(Ordering::SeqCst), 1);
        assert_eq!(indeterminate.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn dropping_a_claim_marks_it_indeterminate_once() {
        let recorded = Arc::new(AtomicUsize::new(0));
        let indeterminate = Arc::new(AtomicUsize::new(0));

        drop(permit(&recorded, &indeterminate));

        assert_eq!(recorded.load(Ordering::SeqCst), 0);
        assert_eq!(indeterminate.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_name_in_any_language_is_read_alike_and_an_escape_that_is_not_utf8_is_not() {
        for path in [
            "/",
            "/wiki/Z%C3%BCrich",
            "/docs/%E8%B3%87%E6%96%99.pdf",
            "/repos/o/r/contents/My%20File.md",
            "/model/a.b-v1:0/converse",
            "/a+b/a..b",
        ] {
            assert_eq!(HttpPathContext::ambiguous_spelling(path), None, "{path}");
        }
        for path in [
            "/labels//blue",
            "/labels%3Fblue",
            "/labels%23blue",
            "/labels%C0%AFblue",
            "/labels%3Ablue",
        ] {
            assert!(
                HttpPathContext::ambiguous_spelling(path).is_some(),
                "{path}"
            );
        }
    }
}
