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
