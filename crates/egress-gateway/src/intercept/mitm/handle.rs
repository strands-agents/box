//! [`MitmHandle`] — the supervisor's control surface for a running adapter.

use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;

use super::listener::Connections;

/// The running MITM adapter's control surface.
pub struct MitmHandle {
    port: u16,
    ca_path: Option<PathBuf>,
    connections: Arc<Connections>,
    accept_thread: Option<JoinHandle<()>>,
    shutdown_connection: OnceLock<TcpStream>,
    host_roots: Option<super::tls::HostRoots>,
}

impl MitmHandle {
    /// Build a handle over a running adapter's parts (called by `MitmInterceptor::start`).
    pub(super) fn new(
        port: u16,
        ca_path: Option<PathBuf>,
        connections: Arc<Connections>,
        accept_thread: JoinHandle<()>,
        host_roots: Option<super::tls::HostRoots>,
    ) -> Self {
        Self {
            port,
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

    /// The localhost port the proxy is listening on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The path to the **public** ephemeral CA cert to install in the box trust store, if a CA dir
    /// was configured. `None` when the CA is memory-only.
    pub fn intercept_ca_path(&self) -> Option<&Path> {
        self.ca_path.as_deref()
    }

    /// The env vars that pin the workload's HTTP client to the proxy and its trust store, with no
    /// credentials in the proxy URLs: the code that sets `expected_token` writes its own.
    pub fn env_vars(&self) -> Vec<(String, String)> {
        let proxy = format!("http://127.0.0.1:{}", self.port);
        let mut vars = vec![
            ("HTTP_PROXY".to_string(), proxy.clone()),
            ("HTTPS_PROXY".to_string(), proxy.clone()),
            ("http_proxy".to_string(), proxy.clone()),
            ("https_proxy".to_string(), proxy),
        ];
        if let Some(cert) = &self.ca_path {
            vars.push(("SSL_CERT_FILE".to_string(), cert.display().to_string()));
        }
        vars
    }

    /// Stop admission, interrupt client sockets and each upstream that has replied, and wake the
    /// listener; `Drop` joins its workers.
    pub fn shutdown(&self) {
        if !self.connections.shutdown() {
            return; // already shutting down
        }
        // Keep the wakeup connection open until the accept thread exits.
        if let Ok(connection) = TcpStream::connect(("127.0.0.1", self.port)) {
            let _ = self.shutdown_connection.set(connection);
        }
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
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;

    /// Mirror `listener::accept_loop`'s stop-poll + blocking-accept shape: block in `accept()` and only
    /// recheck `stop` when a connection wakes the loop. This is exactly the structure `shutdown()` must
    /// unblock, so the drop-does-not-hang test exercises the real regression rather than a stand-in.
    fn listening_handle() -> MitmHandle {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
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
        MitmHandle::new(port, None, connections, accept_thread, None)
    }

    /// `env_vars()` names the bound port in each of the four proxy variables.
    #[test]
    fn env_vars_emit_the_proxy_vars() {
        let handle = listening_handle();
        let proxy = format!("http://127.0.0.1:{}", handle.port());
        let env: HashMap<_, _> = handle.env_vars().into_iter().collect();
        for k in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
            assert_eq!(env.get(k), Some(&proxy), "{k}");
        }
    }

    /// `Drop` (via `shutdown()`) must unblock the accept loop. Bounded so a regression fails this test
    /// rather than hanging the whole suite.
    #[test]
    fn drop_does_not_hang() {
        let handle = listening_handle();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            drop(handle); // shutdown() connects to the listener, unblocking accept()
            let _ = tx.send(());
        });
        assert!(
            rx.recv_timeout(Duration::from_secs(5)).is_ok(),
            "MitmHandle::drop() must not hang"
        );
    }
}
