//! The v1 MITM proxy adapter.

pub(crate) mod body;
pub(crate) mod ca;
pub(crate) mod connect;
mod diagnostic;
mod handle;
pub(crate) mod http1;
pub(crate) mod l7;
pub(crate) mod listener;
mod resolve;
pub(crate) mod tls;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use rustls::ClientConfig;

use self::ca::EphemeralCa;
use self::handle::BoundTransport;
use crate::audit::EgressDecision;
use crate::capability::CapabilitySet;
use crate::effect::EffectInterceptor;
use crate::error::{ProxyError, Result};
use crate::seams::Emitter;

pub use handle::MitmHandle;
pub use tls::HostRoots;

/// Size limits for captured requests and MCP catalog responses.
#[derive(Debug, Clone)]
pub struct ResponseLimits {
    /// Maximum captured request or processed `tools/list` body bytes.
    pub max_body_bytes: usize,
}

impl Default for ResponseLimits {
    fn default() -> Self {
        Self {
            max_body_bytes: 16 * 1024 * 1024,
        }
    }
}

/// Configuration for the MITM adapter.
#[derive(Debug, Clone)]
pub struct MitmConfig {
    /// The TCP address to bind (defaults to `127.0.0.1:0` — an ephemeral localhost port).
    /// Used **only** when [`unix_socket_path`](Self::unix_socket_path) is `None`; in the
    /// AF_UNIX-only pin mode no TCP listener is bound at all and this field is ignored.
    pub bind_addr: SocketAddr,
    /// When `Some(path)`, bind **only** an AF_UNIX socket at `path` and never a `TcpListener`:
    /// the sole reachable egress for a workload contained by the seccomp pin, which cannot create
    /// an `AF_INET` socket to reach a TCP port at all. Defaults to `None` — every existing caller keeps
    /// today's TCP-only behavior unchanged. The socket file is created
    /// mode `0600`; `bind_ports`/DNS-rebind concerns do not apply to a filesystem-scoped socket.
    pub unix_socket_path: Option<PathBuf>,
    /// Where to write the public ephemeral CA cert; `None` keeps it in memory only.
    pub intercept_ca_dir: Option<PathBuf>,
    /// Body capture limits, which do not cap streamed responses.
    pub response_limits: ResponseLimits,
    /// The credentials alone that every caller must present in `Proxy-Authorization`, bare or after
    /// a `Basic` or `Bearer` scheme; `None` makes no caller check, and startup refuses a value that
    /// is empty, that no header could hold, or that starts with one of those schemes.
    pub expected_token: Option<String>,
    /// Extra CA certificates (PEM) added to the **additive** upstream trust bundle — a
    /// deployment's private CA, or a corporate root the box must trust for the upstream leg. Added on
    /// top of the system roots; never replaces them.
    pub upstream_ca_pems: Vec<String>,
    /// Add the host's own trusted roots (the macOS keychain, or the Linux bundle) to the upstream
    /// trust bundle, on top of the built-in roots.
    pub upstream_host_roots: bool,
    /// Static host→IP overrides applied at resolve time (a supervisor-provided pinned endpoint map —
    /// split-horizon DNS, or a fixed upstream address). When a host is present here it resolves to the
    /// mapped IP with no DNS lookup; the DNS-rebind pin still holds since the connect uses only
    /// the pinned address.
    pub dns_overrides: Vec<(String, std::net::IpAddr)>,
    /// The longest one exchange waits on its upstream socket in total;
    /// defaults to 300 seconds.
    pub upstream_read_deadline: std::time::Duration,
    /// The maximum number of connections handled concurrently. The adapter is thread-per-connection
    /// (each with its own small runtime), so this bounds the thread count: excess connections wait
    /// for a slot rather than spawning unbounded OS threads. The workload is contained but *untrusted*
    /// (it is the very thing this crate exists to contain), so the cap is a hard backpressure limit,
    /// not an optimization. Defaults to 256.
    pub max_connections: usize,
    /// Remote MCP servers, as `(route, name)` pairs, where a route is a host optionally followed by a
    /// path prefix, such as `mcp.example.com` or `mcp.example.com/foo`. A request whose host and
    /// canonical path match a route is treated as an MCP stream for the server `name`: the L7 leg
    /// parses the JSON-RPC frame and raises an `mcp:call` decision alongside `http:request`. The name
    /// is **config-assigned** — it is keyed by where the request goes and is never read from the
    /// frame, so an agent cannot borrow another server's identity. A route matches on every port of
    /// its host, and its path prefix matches on a segment boundary; a route with no path claims every
    /// path. Routes of different servers must not overlap. Empty means no remote MCP servers.
    pub mcp_servers: Vec<(String, String)>,
    /// Per-destination backend re-routes. A request whose destination matches the pattern is dialed to
    /// the [`BackendDial`] instead of the original destination, and the backend is presented on the
    /// upstream leg (SNI, certificate, and `Host`). The host decision still runs on the original
    /// destination, and the address decision on the backend address. Empty means no re-route, and
    /// every existing caller keeps today's behavior unchanged.
    pub backends: Vec<(credentials::DestinationPattern, BackendDial)>,
    /// Hosts whose plain `http://` request to port 80 the gateway decides and sends as `https://` on
    /// port 443. The gateway speaks TLS upstream against the same roots as a CONNECT, with the host as
    /// SNI, and the workload's leg stays plain, so a credential on such a request is still refused.
    /// Matched as a whole host, without regard to case or a trailing dot. Empty means no upgrade, and
    /// every existing caller keeps today's behavior unchanged.
    pub upgrade_http: Vec<String>,
}

/// Where a re-routed destination dials, and how the upstream leg speaks to it.
#[derive(Debug, Clone)]
pub struct BackendDial {
    /// The backend host to dial, resolve, and present on the upstream leg.
    pub host: String,
    /// The backend port to dial.
    pub port: u16,
    /// Whether the upstream leg speaks TLS (the backend scheme is `https`).
    pub tls: bool,
    /// A path prefix the gateway prepends to the agent's request path, normalized to empty or
    /// `/segment...` with no trailing slash. Empty means the agent's path is forwarded unchanged.
    pub path_prefix: String,
}

/// The exact host a backend pattern names, dropping an optional `:port`. A backend destination is
/// validated to an exact host (optional port), with no path and no wildcard, so `as_written` is
/// `host` or `host:port`.
fn backend_pattern_host(pattern: &credentials::DestinationPattern) -> String {
    let written = pattern.as_written();
    match written.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            host.to_string()
        }
        _ => written,
    }
}

impl Default for MitmConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            unix_socket_path: None,
            intercept_ca_dir: None,
            response_limits: ResponseLimits::default(),
            expected_token: None,
            upstream_ca_pems: Vec::new(),
            upstream_host_roots: false,
            dns_overrides: Vec::new(),
            upstream_read_deadline: std::time::Duration::from_secs(300),
            max_connections: 256,
            mcp_servers: Vec::new(),
            backends: Vec::new(),
            upgrade_http: Vec::new(),
        }
    }
}

/// The reserved name of the surrounding OS's loopback, the one host a plaintext credential may reach
/// (docs/design/decisions.md#a-secret-rides-only-tls).
pub(crate) const HOST_LOOPBACK_NAME: &str = "host.box.internal";

/// The shared, read-only state every connection handler borrows (behind an `Arc`).
pub(crate) struct SharedState {
    /// Part B — the controls this adapter drives.
    controls: CapabilitySet,
    /// The adapter config.
    pub(crate) config: MitmConfig,
    /// The ephemeral session CA.
    pub(crate) ca: EphemeralCa,
    /// The upstream (client) TLS config with the additive trust bundle.
    pub(crate) upstream_config: Arc<ClientConfig>,
    /// The final outbound decision emitter.
    emitter: Box<dyn Emitter>,
    /// The authorization authority for every outbound effect.
    effect_interceptor: Arc<dyn EffectInterceptor>,
    /// The bytes every reply observer's copy may hold at once.
    pub(crate) reply_copies: Arc<body::CopyBudget>,
    /// The TCP address this gateway listens on, which it never dials; `None` for AF_UNIX.
    pub(crate) listening: Option<SocketAddr>,
}

impl SharedState {
    /// The pinned IP override for `host`, if the supervisor configured one (split-horizon / fixed
    /// endpoint map). `None` falls back to normal resolution.
    fn dns_override(&self, host: &str) -> Option<std::net::IpAddr> {
        self.config
            .dns_overrides
            .iter()
            .find(|(h, _)| h.eq_ignore_ascii_case(host))
            .map(|(_, ip)| *ip)
    }

    /// Whether a dial to `address`, in any spelling of a local address, reaches this gateway's own
    /// listener.
    fn is_own_listener(&self, address: SocketAddr) -> bool {
        // An IPv4-mapped address dials its IPv4 address, and a dial to the unspecified address
        // reaches a local listener, so both compare as the local address they reach.
        let local = |ip: std::net::IpAddr| ip.is_loopback() || ip.is_unspecified();
        self.listening.is_some_and(|listening| {
            let (dialed, bound) = (address.ip().to_canonical(), listening.ip().to_canonical());
            listening.port() == address.port()
                && (dialed == bound
                    || (bound.is_unspecified() && local(dialed))
                    || (dialed.is_unspecified() && local(bound)))
        })
    }

    /// Whether `host` is the reserved loopback name, mapped to a loopback address and not
    /// re-routed to a backend.
    pub(crate) fn is_mapped_host_loopback(
        &self,
        host: &str,
        backend: Option<&BackendDial>,
    ) -> bool {
        host == HOST_LOOPBACK_NAME
            && backend.is_none()
            && self.dns_override(host).is_some_and(|ip| ip.is_loopback())
    }

    /// The backend `host:port` dials to, if the original destination `host:port` re-routes. Matched by
    /// the same [`DestinationPattern`](credentials::DestinationPattern) the credential layer uses, so a
    /// backend applies to exactly the destinations policy and credentials consider. `None` leaves the
    /// dial on the original destination.
    fn backend_for(&self, host: &str, port: u16) -> Option<&BackendDial> {
        let target = crate::boundary::Target::new(host, port);
        let destination = target.as_destination();
        self.config
            .backends
            .iter()
            .find(|(pattern, _)| pattern.matches(&destination))
            .map(|(_, dial)| dial)
    }

    /// Whether some backend entry re-routes `host` on ANY port. A re-routed host must never fall
    /// through to a direct dial, so a CONNECT to such a host on a port no entry covers fails closed
    /// rather than reach the original destination.
    fn host_reroutes(&self, host: &str) -> bool {
        self.config.backends.iter().any(|(pattern, _)| {
            connect::same_host(backend_pattern_host(pattern).trim_start_matches('.'), host)
        })
    }

    /// Where a request to `host` at the canonical `path` stands among the remote MCP servers.
    ///
    /// An entry names a host, optionally followed by a path prefix; it matches on any port. The path
    /// matches by the segment-boundary rule of [`DestinationPattern`](credentials::DestinationPattern),
    /// so `/foo` claims `/foo` and `/foo/x` but not `/foobar`, and an entry with no path claims every
    /// path. The name is config-assigned, keyed by where the request goes — never read from the
    /// frame — so an agent cannot claim a different server by putting a name in the JSON-RPC body.
    /// Box's loader refuses two servers whose entries overlap, so every entry a request matches
    /// names one server.
    fn mcp_route_for(&self, host: &str, path: &str) -> McpRoute<'_> {
        let mut host_claimed = false;
        for (configured, name) in &self.config.mcp_servers {
            let (configured_host, prefix) = split_mcp_route(configured);
            if !connect::same_host(configured_host, host) {
                continue;
            }
            if mcp_path_matches(prefix, path) {
                return McpRoute::Server(name);
            }
            host_claimed = true;
        }
        if host_claimed {
            McpRoute::Unclaimed
        } else {
            McpRoute::NotMcp
        }
    }

    /// The remote MCP server configured for a request to `host` at the canonical `path`, if any.
    #[cfg(test)]
    fn mcp_server_for(&self, host: &str, path: &str) -> Option<&str> {
        match self.mcp_route_for(host, path) {
            McpRoute::Server(name) => Some(name),
            McpRoute::Unclaimed | McpRoute::NotMcp => None,
        }
    }
}

/// Where one request stands among the configured remote MCP servers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum McpRoute<'a> {
    /// The named server claims the request's host and path; its frames raise `mcp:call`.
    Server(&'a str),
    /// A server names the host but no server claims the path, so an MCP act there is refused.
    Unclaimed,
    /// No server names the host; the request is a plain `http:request`.
    NotMcp,
}

/// A remote MCP server entry split into its host and its path prefix, which is empty or starts
/// with `/`.
fn split_mcp_route(route: &str) -> (&str, &str) {
    route.find('/').map_or((route, ""), |at| route.split_at(at))
}

/// Whether the request `path` falls under the MCP path `prefix`, by the path rule of a
/// [`DestinationPattern`](credentials::DestinationPattern); an empty prefix claims every path.
fn mcp_path_matches(prefix: &str, path: &str) -> bool {
    if prefix.is_empty() {
        return true;
    }
    // A `*` host and the default web port make the pattern's host and port halves match any
    // request, so only its path half decides; the host is compared above with `same_host`.
    credentials::DestinationPattern::parse(&format!("*{prefix}")).is_ok_and(|pattern| {
        pattern.matches(&credentials::Destination {
            host: "mcp.invalid",
            port: 443,
            path,
        })
    })
}

/// The one listener the adapter bound, before its accept loop starts.
enum Bound {
    /// A TCP listener and the address it bound.
    Tcp(std::net::TcpListener, SocketAddr),
    /// An AF_UNIX listener and its path.
    Unix(std::os::unix::net::UnixListener, PathBuf),
}

/// The emitter [`MitmInterceptor::start`] installs: it drops each record, so nothing grows unread.
struct Discard;

impl Emitter for Discard {
    fn emit(&self, _: EgressDecision) {}
}

/// The v1 MITM proxy adapter. Started with [`start`](Self::start).
pub struct MitmInterceptor;

impl MitmInterceptor {
    /// Start the adapter: validate the credential injection against the adapter's max visibility,
    /// build the ephemeral CA and upstream trust bundle, bind `127.0.0.1:0`, spawn the accept loop,
    /// and return a [`MitmHandle`].
    pub fn start(
        config: MitmConfig,
        credentials: CapabilitySet,
        effect_interceptor: Arc<dyn EffectInterceptor>,
    ) -> Result<MitmHandle> {
        let emitter = Box::new(Discard);
        Self::start_with(config, credentials, effect_interceptor, emitter, None)
    }

    /// [`start`](Self::start) with an explicit decision [`Emitter`], and optionally an already-open
    /// file for the public interception CA.
    pub fn start_with(
        config: MitmConfig,
        controls: CapabilitySet,
        effect_interceptor: Arc<dyn EffectInterceptor>,
        emitter: Box<dyn Emitter>,
        ca_file: Option<&std::fs::File>,
    ) -> Result<MitmHandle> {
        // The MITM adapter's max visibility is `Http` when tls-intercept is on (this compile), so a
        // Control needing Http is satisfiable. Validate the set fail-closed.
        controls.validate()?;
        if let Some(fault) = config
            .expected_token
            .as_deref()
            .and_then(connect::expected_token_fault)
        {
            return Err(ProxyError::Config(format!("expected_token {fault}")));
        }

        // Ephemeral CA. Its public cert path (if a dir was configured) is the SSL_CERT_FILE.
        let ca = EphemeralCa::generate(config.intercept_ca_dir.as_deref(), ca_file)?;
        let ca_path = ca.ca_path().map(|p| p.to_path_buf());

        // Upstream additive trust bundle: the built-in roots, the host's roots when asked, and
        // any configured extra CA PEMs (a fixture's CA).
        let (upstream_config, host_roots) =
            tls::upstream_client_config(&config.upstream_ca_pems, config.upstream_host_roots)?;
        let upstream_config = Arc::new(upstream_config);

        // Bind exactly one transport, before the state, so the state holds the address it must
        // never dial. `unix_socket_path: Some(path)` binds ONLY an AF_UNIX socket — no
        // `TcpListener` is created in that mode — since a workload contained by the seccomp pin
        // cannot reach a TCP port at all. `None` (the default) binds `127.0.0.1:0`.
        let bound = match &config.unix_socket_path {
            None => {
                let listener = std::net::TcpListener::bind(config.bind_addr)
                    .map_err(|e| ProxyError::Bind(format!("binding {}: {e}", config.bind_addr)))?;
                let address = listener
                    .local_addr()
                    .map_err(|e| ProxyError::Bind(format!("reading bound addr: {e}")))?;
                Bound::Tcp(listener, address)
            }
            Some(path) => {
                // AF_UNIX-only pin: bind ONLY the UnixListener, never a TcpListener.
                let listener = std::os::unix::net::UnixListener::bind(path).map_err(|e| {
                    ProxyError::Bind(format!("binding AF_UNIX socket {}: {e}", path.display()))
                })?;
                // Restrict the socket file to owner-only: DAC is the entire mechanism
                // scoping which endpoint can reach the proxy — nothing else gates this connect(),
                // so getting this mode wrong (e.g. 0666) silently reopens a
                // same-host lateral-movement path. There is a brief, unavoidable TOCTOU window between
                // `bind()` creating the file and this call tightening it (umask manipulation around the
                // bind is left as a v1 limitation). A bind failure already returned above.
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(
                    |e| {
                        ProxyError::Bind(format!(
                            "setting 0600 on AF_UNIX socket {}: {e}",
                            path.display()
                        ))
                    },
                )?;
                Bound::Unix(listener, path.clone())
            }
        };

        let state = Arc::new(SharedState {
            controls,
            config: config.clone(),
            ca,
            upstream_config,
            emitter,
            effect_interceptor,
            reply_copies: Arc::new(body::CopyBudget::for_limit(
                config.response_limits.max_body_bytes,
            )),
            listening: match &bound {
                Bound::Tcp(_, address) => Some(*address),
                Bound::Unix(..) => None,
            },
        });

        let connections = Arc::new(listener::Connections::new(config.max_connections));

        // Each arm records the transport it bound so the handle never guesses.
        let (transport, accept_thread) = match bound {
            Bound::Tcp(listener, address) => {
                let accept_thread = {
                    let state = state.clone();
                    let connections = connections.clone();
                    std::thread::spawn(move || {
                        listener::accept_loop(listener.incoming(), state, connections, false)
                    })
                };
                (BoundTransport::Tcp(address.port()), accept_thread)
            }
            Bound::Unix(listener, path) => {
                let accept_thread = {
                    let state = state.clone();
                    let connections = connections.clone();
                    std::thread::spawn(move || {
                        listener::accept_loop(listener.incoming(), state, connections, true)
                    })
                };
                (BoundTransport::Unix(path), accept_thread)
            }
        };

        Ok(MitmHandle::new(
            transport,
            ca_path,
            connections,
            accept_thread,
            host_roots,
        ))
    }
}
