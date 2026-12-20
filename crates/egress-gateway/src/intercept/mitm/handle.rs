//! [`MitmHandle`] — the supervisor's control surface for a running adapter.

use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;

use super::listener::Connections;

/// Which transport the adapter actually bound.
pub(super) enum BoundTransport {
    /// A TCP listener at the address it bound (the default mode).
    Tcp(SocketAddr),
    /// A single AF_UNIX listener at this filesystem path (the pin mode).
    Unix(PathBuf),
}

/// The running MITM adapter's control surface.
pub struct MitmHandle {
    transport: BoundTransport,
    ca_path: Option<PathBuf>,
    connections: Arc<Connections>,
    accept_thread: Option<JoinHandle<()>>,
    shutdown_connection: OnceLock<OwnedFd>,
    host_roots: Option<super::tls::HostRoots>,
}

impl MitmHandle {
    /// Build a handle over a running adapter's parts (called by `MitmInterceptor::start`).
    pub(super) fn new(
        transport: BoundTransport,
        ca_path: Option<PathBuf>,
        connections: Arc<Connections>,
        accept_thread: JoinHandle<()>,
        host_roots: Option<super::tls::HostRoots>,
    ) -> Self {
        Self {
            transport,
            ca_path,
            connections,
            accept_thread: Some(accept_thread),
            shutdown_connection: OnceLock::new(),
            host_roots,
        }
    }

    /// What the gateway took from the host's trust store, when it read it.
    pub fn upstream_host_roots(&self) -> Option<&super::tls::HostRoots> {
        self.host_roots.as_ref()
    }

    /// The port the proxy is listening on, if it bound a `TcpListener`.
    pub fn port(&self) -> Option<u16> {
        match self.transport {
            BoundTransport::Tcp(address) => Some(address.port()),
            BoundTransport::Unix(_) => None,
        }
    }

    /// The AF_UNIX socket path the proxy is listening on, if configured for the pin.
    pub fn unix_socket_path(&self) -> Option<&Path> {
        match &self.transport {
            BoundTransport::Tcp(_) => None,
            BoundTransport::Unix(path) => Some(path),
        }
    }

    /// The path to the **public** ephemeral CA cert to install in the box trust store, if a CA dir
    /// was configured. `None` when the CA is memory-only.
    pub fn intercept_ca_path(&self) -> Option<&Path> {
        self.ca_path.as_deref()
    }

    /// The env vars that pin the workload's HTTP client to the proxy and its trust store, with no
    /// credentials in the proxy URLs: the code that sets `expected_token` writes its own.
    pub fn env_vars(&self) -> Vec<(String, String)> {
        let mut vars = match &self.transport {
            BoundTransport::Tcp(address) => {
                let proxy = format!("http://{}", local_dial(*address));
                vec![
                    ("HTTP_PROXY".to_string(), proxy.clone()),
                    ("HTTPS_PROXY".to_string(), proxy.clone()),
                    ("http_proxy".to_string(), proxy.clone()),
                    ("https_proxy".to_string(), proxy),
                ]
            }
            BoundTransport::Unix(_) => Vec::new(),
        };
        if let Some(cert) = &self.ca_path {
            vars.push(("SSL_CERT_FILE".to_string(), cert.display().to_string()));
        }
        vars
    }

    /// Stop admission, interrupt client sockets, and wake the listener; `Drop` joins its workers.
    pub fn shutdown(&self) {
        if !self.connections.shutdown() {
            return; // already shutting down
        }
        // Keep the wakeup connection open until the accept thread exits.
        let connection = match &self.transport {
            BoundTransport::Tcp(address) => {
                std::net::TcpStream::connect(local_dial(*address)).map(OwnedFd::from)
            }
            BoundTransport::Unix(path) => UnixStream::connect(path).map(OwnedFd::from),
        };
        if let Ok(connection) = connection {
            let _ = self.shutdown_connection.set(connection);
        }
    }
}

/// The address a local client dials to reach a TCP listener bound at `bound`.
fn local_dial(bound: SocketAddr) -> SocketAddr {
    // An unspecified bind is dialed at the IPv4 loopback, which a dual-stack listener also accepts.
    if bound.ip().is_unspecified() {
        SocketAddr::from((Ipv4Addr::LOCALHOST, bound.port()))
    } else {
        bound
    }
}

impl Drop for MitmHandle {
    /// Shut down and join the accept thread and its connection workers on drop.
    fn drop(&mut self) {
        self.shutdown();
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv6Addr};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;
    use crate::capability::CapabilitySet;
    use crate::effect::{EffectAttempt, EffectInterceptor, EffectPermit};
    use crate::intercept::mitm::{MitmConfig, MitmInterceptor};

    /// A short, unique AF_UNIX socket path under the temp dir. Kept short deliberately: `sun_path` is
    /// capped (~104 bytes on macOS, 108 on Linux), so a long tempdir base plus a long filename would
    /// overflow the bind. The counter + pid keep parallel test runs from colliding.
    fn unique_sock_path() -> PathBuf {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!("slc-{}-{n}.sock", std::process::id()))
    }

    /// Mirror `listener::accept_loop`'s stop-poll + blocking-accept shape: block in `accept()` and only
    /// recheck `stop` when a connection wakes the loop. This is exactly the structure `shutdown()` must
    /// unblock, so the drop-does-not-hang test exercises the real regression rather than a stand-in.
    fn unix_handle() -> (MitmHandle, PathBuf) {
        let path = unique_sock_path();
        // A stale socket file from a crashed prior run would fail bind; clear it first (best-effort).
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let connections = Arc::new(Connections::new(1));
        let accept_thread = {
            let connections = connections.clone();
            std::thread::spawn(move || {
                for incoming in listener.incoming() {
                    if connections.is_stopped() {
                        break;
                    }
                    drop(incoming);
                }
            })
        };
        let handle = MitmHandle::new(
            BoundTransport::Unix(path.clone()),
            None,
            connections,
            accept_thread,
            None,
        );
        (handle, path)
    }

    /// A TCP-transport handle, recorded as bound at `ip`, whose accept thread on `127.0.0.1`
    /// mirrors the same stop-poll shape.
    fn tcp_handle(ip: IpAddr) -> MitmHandle {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = SocketAddr::new(ip, listener.local_addr().unwrap().port());
        let connections = Arc::new(Connections::new(1));
        let accept_thread = {
            let connections = connections.clone();
            std::thread::spawn(move || {
                for incoming in listener.incoming() {
                    if connections.is_stopped() {
                        break;
                    }
                    drop(incoming);
                }
            })
        };
        MitmHandle::new(
            BoundTransport::Tcp(address),
            None,
            connections,
            accept_thread,
            None,
        )
    }

    /// `port()`/`unix_socket_path()` each report the transport actually bound.
    #[test]
    fn accessors_report_per_transport() {
        let tcp = tcp_handle(Ipv4Addr::LOCALHOST.into());
        assert!(tcp.port().is_some_and(|p| p > 0), "TCP reports its port");
        assert!(tcp.unix_socket_path().is_none(), "TCP has no socket path");

        let (unix, path) = unix_handle();
        assert_eq!(unix.port(), None, "AF_UNIX has no TCP port");
        assert_eq!(
            unix.unix_socket_path(),
            Some(path.as_path()),
            "AF_UNIX reports its socket path"
        );
    }

    /// `env_vars()` still emits the four proxy vars on the TCP path…
    #[test]
    fn env_vars_emit_proxy_vars_under_tcp() {
        let handle = tcp_handle(Ipv4Addr::LOCALHOST.into());
        let env: HashMap<_, _> = handle.env_vars().into_iter().collect();
        for k in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
            assert!(env.contains_key(k), "TCP mode must emit {k}");
        }
    }

    /// …and omits them entirely under the AF_UNIX-only pin. No proxy-URL syntax for
    /// an AF_UNIX socket is invented; `SSL_CERT_FILE` (when set) is unaffected — none is set here.
    #[test]
    fn env_vars_omit_proxy_vars_under_af_unix() {
        let (handle, _path) = unix_handle();
        let env: HashMap<_, _> = handle.env_vars().into_iter().collect();
        for k in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
            assert!(!env.contains_key(k), "AF_UNIX mode must omit {k}");
        }
    }

    /// `Drop` (via `shutdown()`) must
    /// unblock the AF_UNIX accept loop over `UnixStream`, not the old `TcpStream::connect` that would
    /// never wake it. Bounded so a regression fails this test rather than hanging the whole suite.
    #[test]
    fn drop_does_not_hang_under_af_unix() {
        let (handle, _path) = unix_handle();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            drop(handle); // shutdown() self-connects over UnixStream, unblocking accept()
            let _ = tx.send(());
        });
        assert!(
            rx.recv_timeout(Duration::from_secs(5)).is_ok(),
            "MitmHandle::drop() must not hang under the AF_UNIX-only pin (a regression)"
        );
    }

    struct Refuse;

    impl EffectInterceptor for Refuse {
        fn intercept(&self, _: &EffectAttempt<'_>) -> std::io::Result<Box<dyn EffectPermit>> {
            Err(std::io::ErrorKind::PermissionDenied.into())
        }
    }

    /// A gateway bound to a second loopback address names that address in its proxy URLs and
    /// wakes its own listener on drop. Required setup: `::1` or `127.0.0.2`.
    #[test]
    fn a_gateway_bound_off_127_0_0_1_names_and_wakes_its_own_address() {
        let mut errors = Vec::new();
        let (handle, ip) = [
            IpAddr::from(Ipv6Addr::LOCALHOST),
            Ipv4Addr::new(127, 0, 0, 2).into(),
        ]
        .into_iter()
        .find_map(|ip| {
            let config = MitmConfig {
                bind_addr: SocketAddr::new(ip, 0),
                ..MitmConfig::default()
            };
            match MitmInterceptor::start(config, CapabilitySet::default(), Arc::new(Refuse)) {
                Ok(handle) => Some((handle, ip)),
                Err(error) => {
                    errors.push(format!("{ip}: {error}"));
                    None
                }
            }
        })
        .unwrap_or_else(|| panic!("required setup: no second loopback address: {errors:?}"));
        let bound = SocketAddr::new(ip, handle.port().unwrap());
        let proxy = handle
            .env_vars()
            .into_iter()
            .find(|(name, _)| name == "HTTPS_PROXY")
            .map(|(_, url)| url);
        assert_drop_returns(handle, &format!("a listener on {bound}"));
        assert_eq!(proxy, Some(format!("http://{bound}")));
    }

    /// An unspecified bind of either family is named and woken at `127.0.0.1`.
    #[test]
    fn an_unspecified_bind_is_named_and_woken_at_the_ipv4_loopback() {
        for ip in [
            IpAddr::from(Ipv4Addr::UNSPECIFIED),
            Ipv6Addr::UNSPECIFIED.into(),
        ] {
            let handle = tcp_handle(ip);
            let port = handle.port().unwrap();
            let env: HashMap<_, _> = handle.env_vars().into_iter().collect();
            assert_drop_returns(handle, &format!("a listener bound at {ip}"));
            assert_eq!(
                env["HTTPS_PROXY"],
                format!("http://127.0.0.1:{port}"),
                "bound at {ip}"
            );
        }
    }

    /// Drop `handle` on its own thread, and fail if `Drop` has not returned within five seconds.
    fn assert_drop_returns(handle: MitmHandle, listener: &str) {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            drop(handle);
            let _ = tx.send(());
        });
        assert!(
            rx.recv_timeout(Duration::from_secs(5)).is_ok(),
            "MitmHandle::drop() must wake {listener}"
        );
    }
}
