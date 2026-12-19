//! The workload side: hyper reads each request and writes each response.

use std::cell::{Cell, RefCell};
use std::future::Future;
use std::io;
use std::net::TcpStream;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;

use hyper::body::{Body, Incoming};
use hyper::header::{HeaderName, HeaderValue, PROXY_AUTHORIZATION};
use hyper::upgrade::OnUpgrade;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::Sleep;
use tokio_rustls::TlsAcceptor;

use crate::audit::{Decision as AuditDecision, RequestId};
use crate::client::http::{ResponseCompletion, ResponseProgress, ResponseState};
use crate::error::{ProxyError, Result};
use crate::intercept::mitm::body::ResponseBody;
use crate::intercept::mitm::connect::{self, ConnectRequest, Invited, Uninvited};
use crate::intercept::mitm::l7::{self, WorkloadResponse};
use crate::intercept::mitm::listener::{emit_connect_decision, open_governed_upstream};
use crate::intercept::mitm::{BackendDial, SharedState, http1, tls};
use crate::proxy::websocket::{self, Handshake};
use crate::transport::socket::{self, Counted, HeadCopy, MAX_HEAD_BYTES, Socket, WriteCount};

/// Serve one connection. `connect_only` refuses plain HTTP, for the AF_UNIX transport.
pub(crate) fn serve_connection<C: Socket>(
    client: C,
    state: &SharedState,
    connect_only: bool,
) -> Result<()> {
    socket::block_on(async {
        let client = client
            .into_async()
            .map_err(|e| ProxyError::Io(format!("client socket: {e}")))?;
        let tunnel = Cell::new(None);
        let completion = ResponseCompletion::default();
        serve(client, &completion, |request, head| {
            first_request(request, head, state, connect_only, &tunnel, &completion)
        })
        .await?;
        match tunnel.take() {
            Some(tunnel) => serve_tunnel(tunnel, state).await,
            None => Ok(()),
        }
    })?
}

/// An admitted CONNECT: the pending upgrade, and the open upstream.
struct Tunnel {
    upgrade: OnUpgrade,
    connect: ConnectRequest,
    upstream: TcpStream,
    /// The backend the upstream leg presents, or `None` when the dial stays on the original
    /// destination.
    backend: Option<BackendDial>,
    correlation: RequestId,
}

/// Answer the first request on a connection: a CONNECT, or a plain-HTTP absolute-form request.
async fn first_request(
    mut request: Request<Incoming>,
    head: Vec<u8>,
    state: &SharedState,
    connect_only: bool,
    tunnel: &Cell<Option<Tunnel>>,
    completion: &ResponseCompletion,
) -> Result<WorkloadResponse> {
    // Read before `read_request` strips this hop-by-hop header.
    // A value that is not text reads as empty, which no expected token is, so it counts as
    // credentials that are not this box's.
    let presented = request
        .headers()
        .get(PROXY_AUTHORIZATION)
        .map(|value| value.to_str().map_or("", str::trim));
    let caller = connect::check_caller(state, presented);
    if request.method() == Method::CONNECT {
        let Some((host, port)) = request
            .uri()
            .authority()
            .and_then(|authority| connect::parse_authority(authority.as_str(), None))
        else {
            return Ok(WorkloadResponse::bare(400));
        };
        let connect = ConnectRequest { host, port };
        let invited = match caller {
            Ok(invited) => invited,
            Err(uninvited) => return Ok(challenge(state, &connect, uninvited)),
        };
        let correlation = RequestId::unique();
        // Open the upstream before the CONNECT ack, so a denial opens no socket.
        let (upstream, backend) = match admit(state, &connect, &correlation, None, invited) {
            Ok(opened) => opened,
            Err(refusal) => return Ok(*refusal),
        };

        // A TLS tunnel is terminated and inspected, a plaintext HTTP/1 tunnel is mediated per
        // request, and only a tunnel carrying neither is relayed raw on this connect decision.
        tunnel.set(Some(Tunnel {
            upgrade: hyper::upgrade::on(&mut request),
            connect,
            upstream,
            backend,
            correlation,
        }));
        // The upstream is open; acknowledge the CONNECT.
        return Ok(WorkloadResponse::connected());
    }
    if connect_only {
        return Ok(WorkloadResponse::bare(400));
    }
    let invited = match caller {
        Ok(invited) => invited,
        Err(uninvited) => {
            // Answered on the request line alone: a refused caller's body is never read.
            let Some((host, port, _)) = connect::parse_absolute_target(&request.uri().to_string())
            else {
                return Ok(WorkloadResponse::bare(400));
            };
            let (connect, _) = connect::plain_destination(&state.config.upgrade_http, host, port);
            return Ok(challenge(state, &connect, uninvited));
        }
    };

    // A plain `http://` request: the same decisions, with no TLS and no CONNECT ack.
    let handshake =
        (websocket::classify(&request) != Handshake::None).then(|| request.method().clone());
    let max_body = state.config.response_limits.max_body_bytes;
    let Ok(parsed) = http1::read_request(&head, request.into_body(), max_body).await else {
        return Ok(WorkloadResponse::bare(400));
    };
    // Only an absolute-form target names a destination.
    let Some((host, port, origin_target)) = connect::parse_absolute_target(&parsed.target) else {
        return Ok(WorkloadResponse::bare(400));
    };
    // A listed host's port 80 is decided and sent as port 443 over TLS, exactly as a CONNECT to it.
    let (connect, upgraded) = connect::plain_destination(&state.config.upgrade_http, host, port);
    let correlation = RequestId::unique().with_headers(&parsed.headers);
    let refused = handshake.map(|method| (method, l7::judged_path(&origin_target)));
    let refused = refused
        .as_ref()
        .map(|(method, path)| (method.as_str(), path.as_str()));
    let (upstream, backend) = match admit(state, &connect, &correlation, refused, invited) {
        Ok(opened) => opened,
        Err(refusal) => return Ok(*refusal),
    };
    let forwarded = l7::forward_plain(
        upstream,
        backend.as_ref(),
        &connect,
        parsed,
        origin_target,
        upgraded,
        state,
        correlation,
        completion,
    )
    .await;
    Ok(answered(&connect, backend.as_ref(), forwarded))
}

/// The forwarded response, or a failure that says why, with the reason and any backend on stderr.
fn answered(
    connect: &ConnectRequest,
    backend: Option<&BackendDial>,
    forwarded: Result<WorkloadResponse>,
) -> WorkloadResponse {
    forwarded.unwrap_or_else(|error| {
        let via = backend
            .map(|dial| format!(" (backend {}:{})", dial.host, dial.port))
            .unwrap_or_default();
        diagnostics::diag!(
            B0501,
            "egress request to {}:{}{via} failed: {error}",
            connect.host,
            connect.port
        );
        WorkloadResponse::failure(error.http_status(), error.to_string().as_bytes())
    })
}

/// The challenge that answers `caller`, with a record on `connect` for a caller that presented
/// credentials of its own.
fn challenge(state: &SharedState, connect: &ConnectRequest, caller: Uninvited) -> WorkloadResponse {
    if let Some(reason) = caller.recorded_reason() {
        // A fresh id: the record holds no trace field that the refused caller sent.
        emit_connect_decision(
            state,
            connect,
            AuditDecision::Deny,
            reason,
            RequestId::unique(),
        );
    }
    WorkloadResponse::proxy_authentication_required()
}

/// The connect decisions, then the pinned upstream socket, for a caller that passed the caller
/// check. The optional [`BackendDial`] names the backend the upstream leg must present when the
/// destination re-routes.
fn admit(
    state: &SharedState,
    connect: &ConnectRequest,
    correlation: &RequestId,
    plain_handshake: Option<(&str, &str)>,
    invited: Invited,
) -> std::result::Result<(TcpStream, Option<BackendDial>), Box<WorkloadResponse>> {
    if let Some(request) = plain_handshake {
        return Err(Box::new(l7::deny(
            state,
            connect,
            request,
            "websocket: handshake on a plaintext request",
            correlation.clone(),
            WorkloadResponse::refusal(403, b"WebSocket requires TLS"),
        )));
    }
    open_governed_upstream(state, connect, correlation, invited)
        .map_err(|error| Box::new(error.response()))
}

/// What an admitted tunnel carries, judged from the first bytes the workload sends.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Carried {
    /// A TLS record: terminated and inspected.
    Tls,
    /// An HTTP/1 request line: mediated per request.
    Http,
    /// An HTTP/2 prior-knowledge preface, which the gateway cannot mediate in plaintext.
    Refused,
    /// Anything else, or a workload that closed before sending: relayed raw.
    Other,
    /// The upstream spoke first: relayed raw only if the workload's first bytes are `Other`.
    ServerFirst,
    /// Neither side sent a byte before the deadline: closed, never relayed.
    Silent,
}

/// The longest request line the sniff reads before it hands the tunnel to the HTTP/1 parser.
const MAX_SNIFF: usize = 8 * 1024;

/// Classify a tunnel's first bytes, or `None` when more bytes are needed to tell.
fn classify_tunnel(first: &[u8]) -> Option<Carried> {
    // HTTP/1 servers skip empty lines before a request line, so the sniff does too.
    let Some(start) = first.iter().position(|&b| b != b'\r' && b != b'\n') else {
        return if first.len() < MAX_SNIFF {
            None
        } else {
            Some(Carried::Http)
        };
    };
    let first = &first[start..];
    let lead = first[0];
    if lead == 0x16 {
        return Some(Carried::Tls);
    }
    let tchar = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    // method SP target SP "HTTP/" digit "." ; anything off that shape is not HTTP/1.
    let Some(method_end) = first.iter().position(|&b| !tchar(b)) else {
        return if first.len() <= 32 {
            None
        } else {
            Some(Carried::Other)
        };
    };
    if method_end == 0 || method_end > 32 || first[method_end] != b' ' {
        return Some(Carried::Other);
    }
    let rest = &first[method_end + 1..];
    let Some(target_end) = rest
        .iter()
        .position(|&b| b == b' ' || b < 0x21 || b == 0x7f)
    else {
        return if first.len() < MAX_SNIFF {
            None
        } else {
            Some(Carried::Http)
        };
    };
    if target_end == 0 || rest[target_end] != b' ' {
        return Some(Carried::Other);
    }
    let version = &rest[target_end + 1..];
    let expected: &[u8] = b"HTTP/";
    let seen = version.len().min(expected.len());
    if version[..seen] != expected[..seen] {
        return Some(Carried::Other);
    }
    match version.get(expected.len()) {
        None => None,
        Some(b'1') => Some(Carried::Http),
        Some(b'2') if first.starts_with(b"PRI ") => Some(Carried::Refused),
        Some(_) => Some(Carried::Other),
    }
}

/// A stream that returns `prefix` before the bytes still unread in `inner`.
struct Replay<T> {
    prefix: Vec<u8>,
    read: usize,
    inner: T,
}

impl<T: AsyncRead + Unpin> AsyncRead for Replay<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read < self.prefix.len() {
            let take = (self.prefix.len() - self.read).min(buf.remaining());
            let start = self.read;
            buf.put_slice(&self.prefix[start..start + take]);
            self.read += take;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Replay<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The largest TLS record payload: 2^14 bytes.
const MAX_RECORD: usize = 16 * 1024;

/// A writer that splits each plaintext TLS handshake record into one record per handshake message.
/// rustls packs a TLS 1.2 server flight (ServerHello, Certificate, ServerKeyExchange,
/// ServerHelloDone) into one record; small TLS stacks such as busybox's read one message per
/// record and wait forever for the next. Record boundaries carry no meaning in TLS, so the split is
/// transparent. The first record of another type ends the split, and every byte after it passes
/// through untouched.
struct OneMessagePerRecord<T> {
    inner: T,
    /// Bytes written but not yet framed into whole records.
    unframed: Vec<u8>,
    /// Framed bytes not yet written to `inner`.
    framed: Vec<u8>,
    /// Bytes still to come of a handshake message that began in an earlier record.
    message_left: usize,
    splitting: bool,
}

impl<T> OneMessagePerRecord<T> {
    fn new(inner: T) -> Self {
        Self {
            inner,
            unframed: Vec::new(),
            framed: Vec::new(),
            message_left: 0,
            splitting: true,
        }
    }

    /// Frame every whole record in `unframed` into `framed`.
    fn frame(&mut self) {
        while self.splitting && self.unframed.len() >= 5 {
            let length = u16::from_be_bytes([self.unframed[3], self.unframed[4]]) as usize;
            if self.unframed[0] != 22 || length > MAX_RECORD {
                self.splitting = false;
                break;
            }
            if self.unframed.len() < 5 + length {
                return;
            }
            let record: Vec<u8> = self.unframed.drain(..5 + length).collect();
            let (header, mut payload) = (&record[..3], &record[5..]);
            while !payload.is_empty() {
                let (take, whole) = if self.message_left > 0 {
                    (self.message_left.min(payload.len()), self.message_left)
                } else if payload.len() >= 4 {
                    let whole =
                        4 + u32::from_be_bytes([0, payload[1], payload[2], payload[3]]) as usize;
                    (whole.min(payload.len()), whole)
                } else {
                    (payload.len(), payload.len())
                };
                self.message_left = whole - take;
                self.framed.extend_from_slice(header);
                self.framed.extend_from_slice(&(take as u16).to_be_bytes());
                self.framed.extend_from_slice(&payload[..take]);
                payload = &payload[take..];
            }
        }
        if !self.splitting {
            self.framed.append(&mut self.unframed);
        }
    }

    /// Write `framed` to `inner` until it is empty or `inner` is not ready.
    fn drain(&mut self, cx: &mut std::task::Context<'_>) -> Poll<io::Result<()>>
    where
        T: AsyncWrite + Unpin,
    {
        while !self.framed.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.framed) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(written)) => {
                    self.framed.drain(..written);
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for OneMessagePerRecord<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for OneMessagePerRecord<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if !this.splitting && this.framed.is_empty() {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        // Hold at most a few records: earlier bytes must reach the workload first.
        if this.framed.len() + this.unframed.len() > 4 * MAX_RECORD {
            match this.drain(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        this.unframed.extend_from_slice(buf);
        this.frame();
        match this.drain(cx) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            _ => Poll::Ready(Ok(buf.len())),
        }
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        // A partial record at flush goes out as it is: the peer is waiting for it.
        if !this.unframed.is_empty() {
            this.splitting = false;
            this.frame();
        }
        match this.drain(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match this.drain(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

/// Judge first bytes that never classified: none gives `empty`; a partial line goes to HTTP/1.
fn unfinished(first: &[u8], empty: Carried) -> Carried {
    // A partial request line is handed to the HTTP/1 parser, never relayed raw.
    if first.is_empty() {
        empty
    } else {
        Carried::Http
    }
}

/// Relay the upstream's bytes while reading the workload's first bytes until they classify.
async fn classify_after_greeting<R, W, S>(
    from_client: &mut R,
    to_client: &mut W,
    from_server: &mut S,
    limit: std::time::Duration,
) -> io::Result<(Vec<u8>, Carried)>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    S: AsyncRead + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut first = Vec::new();
    let mut chunk = [0u8; 2048];
    let mut greeting = vec![0u8; 16 * 1024];
    let mut server_open = true;
    let mut deadline = tokio::time::Instant::now() + limit;
    loop {
        tokio::select! {
            read = from_client.read(&mut chunk) => {
                let read = read?;
                if read == 0 {
                    return Ok((first.clone(), unfinished(&first, Carried::Other)));
                }
                first.extend_from_slice(&chunk[..read]);
                if let Some(carried) = classify_tunnel(&first) {
                    return Ok((first, carried));
                }
            }
            read = from_server.read(&mut greeting), if server_open => {
                let read = read?;
                if read == 0 {
                    server_open = false;
                    to_client.shutdown().await?;
                } else {
                    to_client.write_all(&greeting[..read]).await?;
                    to_client.flush().await?;
                }
                if first.is_empty() {
                    deadline = tokio::time::Instant::now() + limit;
                }
            }
            () = tokio::time::sleep_until(deadline) => {
                return Ok((first.clone(), unfinished(&first, Carried::Silent)));
            }
        }
    }
}

/// Relay a server-first protocol raw, or refuse it when the workload answers in TLS or HTTP.
async fn relay_server_first<C>(
    client: C,
    connect: ConnectRequest,
    upstream: TcpStream,
    correlation: RequestId,
    state: &SharedState,
) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    let limit = state.config.upstream_read_deadline;
    let mut upstream = upstream
        .into_async()
        .map_err(|e| ProxyError::Io(format!("upstream socket: {e}")))?;
    let (mut from_client, mut to_client) = tokio::io::split(client);
    let (mut from_server, _) = upstream.split();
    let (first, carried) =
        classify_after_greeting(&mut from_client, &mut to_client, &mut from_server, limit)
            .await
            .map_err(|e| ProxyError::Io(format!("tunnel sniff: {e}")))?;
    match carried {
        Carried::Other | Carried::Silent => {
            l7::emit_decision(
                state,
                &connect,
                ("", "/"),
                AuditDecision::Allow,
                "tunnel: the server spoke first and the workload sent neither TLS nor HTTP; relayed raw",
                correlation,
            );
            if carried == Carried::Silent {
                return Ok(());
            }
            upstream
                .write_all(&first)
                .await
                .map_err(|e| ProxyError::Io(format!("tunnel relay: {e}")))?;
            websocket::run(from_client.unsplit(to_client), upstream, limit).await;
        }
        _ => l7::emit_decision(
            state,
            &connect,
            ("", "/"),
            AuditDecision::Deny,
            "tunnel: TLS or HTTP sent after the server spoke first cannot be mediated; refused",
            correlation,
        ),
    }
    Ok(())
}

/// Read the workload's first bytes until they classify, or report that the upstream spoke first.
async fn sniff<C: AsyncRead + Unpin>(
    client: &mut C,
    upstream: &std::net::TcpStream,
    limit: std::time::Duration,
) -> io::Result<(Vec<u8>, Carried)> {
    use tokio::io::AsyncReadExt;
    let probe = upstream.try_clone()?.into_async()?;
    let mut first = Vec::new();
    let mut chunk = [0u8; 2048];
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        tokio::select! {
            read = client.read(&mut chunk) => {
                let read = read?;
                if read == 0 {
                    return Ok((first.clone(), unfinished(&first, Carried::Other)));
                }
                first.extend_from_slice(&chunk[..read]);
                if let Some(carried) = classify_tunnel(&first) {
                    return Ok((first, carried));
                }
            }
            // Only a server-first protocol sends before the client: SSH, SMTP, a database greeting.
            ready = probe.readable(), if first.is_empty() => {
                ready?;
                return Ok((first, Carried::ServerFirst));
            }
            () = tokio::time::sleep_until(deadline) => {
                return Ok((first.clone(), unfinished(&first, Carried::Silent)));
            }
        }
    }
}

/// Serve an admitted tunnel by what it carries.
async fn serve_tunnel(tunnel: Tunnel, state: &SharedState) -> Result<()> {
    let raw = tunnel
        .upgrade
        .await
        .map_err(|e| ProxyError::Io(format!("CONNECT upgrade: {e}")))?;
    let mut raw = TokioIo::new(raw);
    let limit = state.config.upstream_read_deadline;
    let (prefix, carried) = sniff(&mut raw, &tunnel.upstream, limit)
        .await
        .map_err(|e| ProxyError::Io(format!("tunnel sniff: {e}")))?;
    let client = Replay {
        prefix,
        read: 0,
        inner: raw,
    };
    let Tunnel {
        connect,
        upstream,
        backend,
        correlation,
        ..
    } = tunnel;
    match carried {
        Carried::Tls => intercept_tls(client, connect, upstream, backend, correlation, state).await,
        Carried::Http => {
            mediate_plain(client, connect, upstream, backend, correlation, state).await
        }
        Carried::Refused => {
            l7::emit_decision(
                state,
                &connect,
                ("PRI", "*"),
                AuditDecision::Deny,
                "tunnel: HTTP/2 prior knowledge cannot be mediated in plaintext",
                correlation,
            );
            Ok(())
        }
        Carried::ServerFirst => {
            relay_server_first(client, connect, upstream, correlation, state).await
        }
        // Nothing was sent either way: closed, so late bytes are never relayed unclassified.
        Carried::Silent => Ok(()),
        Carried::Other => {
            // Neither TLS nor HTTP/1: the connect decision already admitted this destination.
            l7::emit_decision(
                state,
                &connect,
                ("", "/"),
                AuditDecision::Allow,
                "tunnel: neither TLS nor HTTP/1; relayed raw on the connect decision",
                correlation,
            );
            let upstream = upstream
                .into_async()
                .map_err(|e| ProxyError::Io(format!("upstream socket: {e}")))?;
            websocket::run(client, upstream, limit).await;
            Ok(())
        }
    }
}

/// Serve one plaintext HTTP/1 request carried in the tunnel, bound to the CONNECT authority.
async fn mediate_plain<S>(
    client: S,
    connect: ConnectRequest,
    upstream: TcpStream,
    backend: Option<BackendDial>,
    correlation: RequestId,
    state: &SharedState,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let completion = ResponseCompletion::default();
    let completion = &completion;
    serve(client, completion, |request, head| async move {
        if websocket::classify(&request) != Handshake::None {
            let path = l7::judged_path(&request.uri().to_string());
            return Ok(l7::deny(
                state,
                &connect,
                (request.method().as_str(), &path),
                "websocket: handshake on a plaintext request",
                correlation,
                WorkloadResponse::refusal(403, b"WebSocket requires TLS"),
            ));
        }
        let max_body = state.config.response_limits.max_body_bytes;
        let parsed = match http1::read_request(&head, request.into_body(), max_body).await {
            Ok(parsed) => parsed,
            Err(error) => {
                return Ok(WorkloadResponse::refusal(400, error.to_string().as_bytes()));
            }
        };
        let forwarded = l7::forward_tunneled_plain(
            upstream,
            backend.as_ref(),
            &connect,
            parsed,
            state,
            correlation,
            completion,
        )
        .await;
        Ok(answered(&connect, backend.as_ref(), forwarded))
    })
    .await
}

/// Terminate the workload's TLS in the tunnel, and serve its request.
async fn intercept_tls<S>(
    raw: S,
    connect: ConnectRequest,
    upstream: TcpStream,
    backend: Option<BackendDial>,
    correlation: RequestId,
    state: &SharedState,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let server_config = tls::server_config_for_host(&state.ca, &connect.host)?;
    let client = TlsAcceptor::from(Arc::new(server_config))
        .accept(OneMessagePerRecord::new(raw))
        .await
        .map_err(|e| ProxyError::Intercept(format!("server TLS handshake: {e}")))?;
    let completion = ResponseCompletion::default();
    let (completion, pending) = (&completion, &Cell::new(None));
    serve(client, completion, |mut request, head| async move {
        let handshake = websocket::classify(&request)
            .map(|key| websocket::Upgrade::new(key, hyper::upgrade::on(&mut request)));
        let max_body = state.config.response_limits.max_body_bytes;
        let parsed = match http1::read_request(&head, request.into_body(), max_body).await {
            Ok(parsed) => parsed,
            Err(error) => {
                return Ok(WorkloadResponse::refusal(400, error.to_string().as_bytes()));
            }
        };
        let forwarded = l7::forward_tls(
            (parsed, handshake),
            upstream,
            backend.as_ref(),
            &connect,
            state,
            correlation,
            completion,
        )
        .await;
        let mut response = answered(&connect, backend.as_ref(), forwarded);
        pending.set(response.relay.take());
        Ok(response)
    })
    .await?;
    match pending.take() {
        Some(relay) => relay.serve(state.config.upstream_read_deadline).await,
        None => Ok(()),
    }
}

/// Serve one request with hyper, and record the release outcome once the response is written.
async fn serve<S, H, F>(client: S, completion: &ResponseCompletion, handle: H) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    H: FnOnce(Request<Incoming>, Vec<u8>) -> F,
    F: Future<Output = Result<WorkloadResponse>>,
{
    let writes = WriteCount::default();
    let head = HeadCopy::default();
    let stream = Counted::new(client, writes.clone(), Some(head.clone()));
    let handle = Cell::new(Some(handle));
    let release = Cell::new(None);
    let progress = RefCell::new(None::<(ResponseProgress, Pin<Box<Sleep>>)>);
    let progress = &progress;
    let (handle, release, writes, head) = (&handle, &release, &writes, &head);
    let service = hyper::service::service_fn(move |request| async move {
        let handle = handle
            .take()
            .ok_or_else(|| ProxyError::Intercept("one request per connection".to_string()))?;
        let head = head
            .take()
            .ok_or_else(|| ProxyError::Intercept("HTTP head exceeds limit".to_string()))?;
        let mut response = handle(request, head).await?;
        if let Some(permit) = response.release.take() {
            release.set(Some((permit, writes.get().accepted)));
        }
        if let Some(receipt) = response.progress.take() {
            let deadline = Box::pin(tokio::time::sleep_until(receipt.deadline));
            *progress.borrow_mut() = Some((receipt, deadline));
        }
        Ok::<_, ProxyError>(hyper_response(response))
    });
    let mut connection = Box::pin(
        hyper::server::conn::http1::Builder::new()
            .half_close(true)
            .auto_date_header(false)
            .max_headers(64)
            .max_buf_size(MAX_HEAD_BYTES)
            .serve_connection(TokioIo::new(stream), service)
            .with_upgrades(),
    );
    let mut shutdown_failed = false;
    let served = std::future::poll_fn(|cx| {
        if let Poll::Ready(result) = connection.as_mut().poll(cx) {
            shutdown_failed = result.as_ref().is_err_and(hyper::Error::is_shutdown);
            return Poll::Ready(
                result.map_err(|error| io::Error::new(socket::error_kind(&error), error)),
            );
        }
        if let Some((receipt, deadline)) = progress.borrow_mut().as_mut()
            && matches!(receipt.state(), ResponseState::Receiving)
            && deadline.as_mut().poll(cx).is_ready()
        {
            receipt.fail(io::ErrorKind::TimedOut);
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "upstream deadline passed",
            )));
        }
        Poll::Pending
    })
    .await;
    drop(connection);
    let release = release.take().map(|(permit, start)| {
        let mut error = served.as_ref().err().map(io::Error::kind);
        let mut complete = served.is_ok() || shutdown_failed;
        if let Some((receipt, _)) = progress.borrow().as_ref() {
            match receipt.state() {
                ResponseState::Received => {}
                ResponseState::Receiving => complete = false,
                ResponseState::Failed(kind) => {
                    complete = false;
                    error = Some(kind);
                }
            }
        }
        (
            permit,
            writes.get().response_outcome(start, error, complete),
        )
    });
    let drained = completion.finish().await;
    if let Some((permit, outcome)) = release {
        permit.record_outcome(outcome).map_err(|error| {
            ProxyError::Io(format!(
                "recording governed response outcome after I/O: {error}"
            ))
        })?;
    }
    served
        .and(drained)
        .map_err(|error| ProxyError::Io(format!("serving the workload: {error}")))
}

/// The response as hyper writes it. hyper frames a body itself, so a stale length is dropped.
fn hyper_response(response: WorkloadResponse) -> Response<ResponseBody> {
    let keep_length = response.body.is_end_stream() && response.status != 204;
    let mut out = Response::new(response.body);
    *out.status_mut() = StatusCode::from_u16(response.status).unwrap_or(StatusCode::BAD_GATEWAY);
    *out.extensions_mut() = response.header_case;
    if response.status != 101 {
        let close = HeaderValue::from_static("close");
        out.headers_mut().insert(hyper::header::CONNECTION, close);
    }
    if let Some(reason) = response.reason {
        out.extensions_mut()
            .insert(hyper::ext::ReasonPhrase::from_static(reason.as_bytes()));
    }
    for (name, value) in response.headers.iter() {
        if name.eq_ignore_ascii_case("content-length") && !keep_length {
            continue;
        }
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_bytes(value.as_bytes()),
        ) {
            out.headers_mut().append(name, value);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::task::Context;

    use tokio::io::ReadBuf;

    use super::*;
    use crate::boundary::HeaderMap;
    use crate::effect::{ClaimedEffectPermit, EffectOutcome, EffectPermit};

    fn response(status: u16, body: &[u8]) -> WorkloadResponse {
        let mut headers = HeaderMap::new();
        headers.set("Content-Length", "42");
        WorkloadResponse {
            status,
            reason: None,
            headers,
            body: body.to_vec().into(),
            release: None,
            header_case: Default::default(),
            progress: None,
            relay: None,
        }
    }

    /// An empty body keeps the length a `HEAD` response states; any other length goes.
    #[test]
    fn an_empty_body_keeps_the_stated_length() {
        let length = |status, body: &[u8]| {
            hyper_response(response(status, body))
                .headers()
                .get("content-length")
                .map(|value| value.to_str().unwrap().to_string())
        };
        assert_eq!(length(200, b"").as_deref(), Some("42"));
        assert_eq!(length(200, b"abc"), None);
        assert_eq!(length(204, b""), None);
    }

    #[test]
    fn a_shutdown_error_after_a_full_flush_keeps_the_release_completed() {
        struct ShutdownFails {
            request: &'static [u8],
            written: Arc<Mutex<Vec<u8>>>,
            flushed: bool,
        }

        impl AsyncRead for ShutdownFails {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buffer: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let length = self.request.len().min(buffer.remaining());
                buffer.put_slice(&self.request[..length]);
                self.request = &self.request[length..];
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for ShutdownFails {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                bytes: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.written.lock().unwrap().extend_from_slice(bytes);
                self.flushed = false;
                Poll::Ready(Ok(bytes.len()))
            }

            fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                self.flushed = true;
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                assert!(self.flushed, "HTTP delivery must flush before shutdown");
                Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)))
            }
        }

        struct RecordingPermit(Arc<Mutex<Vec<EffectOutcome>>>);

        impl EffectPermit for RecordingPermit {
            fn record_outcome(self: Box<Self>, outcome: EffectOutcome) -> io::Result<()> {
                self.0.lock().unwrap().push(outcome);
                Ok(())
            }

            fn mark_indeterminate(self: Box<Self>) {
                self.0
                    .lock()
                    .unwrap()
                    .push(EffectOutcome::Indeterminate { accepted_bytes: 0 });
            }
        }

        let written = Arc::new(Mutex::new(Vec::new()));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let permit = ClaimedEffectPermit::new(Box::new(RecordingPermit(outcomes.clone())));
        let transport = ShutdownFails {
            request: b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
            written: written.clone(),
            flushed: false,
        };
        let completion = ResponseCompletion::default();
        let error = socket::block_on(serve(transport, &completion, |_, _| async move {
            let mut reply = response(200, b"complete body");
            reply.release = Some(permit);
            Ok(reply)
        }))
        .unwrap()
        .unwrap_err();

        assert!(
            matches!(error, ProxyError::Io(ref message) if message.contains("shutting down")),
            "the shutdown failure must still reach the caller: {error}"
        );
        let written = written.lock().unwrap();
        assert!(written.starts_with(b"HTTP/1.1 200 "));
        assert!(written.ends_with(b"\r\n\r\ncomplete body"));
        assert_eq!(
            *outcomes.lock().unwrap(),
            vec![EffectOutcome::Completed(written.len())]
        );
    }

    #[test]
    fn a_tunnel_is_classified_by_its_first_bytes() {
        assert_eq!(classify_tunnel(b"\x16\x03\x01"), Some(Carried::Tls));
        let get = b"GET /index.html HTTP/1.1\r\nHost: a\r\n";
        assert_eq!(classify_tunnel(get), Some(Carried::Http));
        // An unregistered method is still HTTP/1 and is mediated, never relayed raw.
        assert_eq!(
            classify_tunnel(b"PROPFIND / HTTP/1.1\r\n"),
            Some(Carried::Http)
        );
        assert_eq!(
            classify_tunnel(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"),
            Some(Carried::Refused)
        );
        assert_eq!(
            classify_tunnel(b"SSH-2.0-OpenSSH_9.6\r\n"),
            Some(Carried::Other)
        );
        assert_eq!(
            classify_tunnel(b"\x00\x00\x00\x08\x04\xd2\x16\x2f"),
            Some(Carried::Other)
        );
        assert_eq!(classify_tunnel(b"GET / FTP/1.0\r\n"), Some(Carried::Other));
        // Servers skip empty lines before a request line, so a CRLF lead cannot dodge mediation.
        assert_eq!(
            classify_tunnel(b"\r\n\r\nGET / HTTP/1.1\r\n"),
            Some(Carried::Http)
        );
        assert_eq!(classify_tunnel(b"\r\n"), None);
    }

    #[test]
    fn a_partial_request_line_waits_for_more_bytes() {
        for partial in [
            &b""[..],
            b"G",
            b"GET",
            b"GET ",
            b"GET /pa",
            b"GET / HT",
            b"GET / HTTP/",
        ] {
            assert_eq!(classify_tunnel(partial), None, "{partial:?}");
        }
        // A request line longer than the sniff goes to the HTTP/1 parser, which bounds it.
        let mut long = b"GET /".to_vec();
        long.resize(MAX_SNIFF, b'a');
        assert_eq!(classify_tunnel(&long), Some(Carried::Http));
    }

    #[test]
    fn replay_returns_the_sniffed_bytes_before_the_rest() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut near, far) = tokio::io::duplex(64);
        let read = socket::block_on(async move {
            let mut replay = Replay {
                prefix: b"GET ".to_vec(),
                read: 0,
                inner: far,
            };
            near.write_all(b"/ HTTP/1.1").await.unwrap();
            drop(near);
            let mut all = Vec::new();
            replay.read_to_end(&mut all).await.unwrap();
            all
        })
        .unwrap();
        assert_eq!(read, b"GET / HTTP/1.1");
    }

    #[test]
    fn a_server_that_speaks_first_is_relayed_raw() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        std::io::Write::write_all(&mut server, b"SSH-2.0-test\r\n").unwrap();
        let (_near, mut far) = tokio::io::duplex(64);
        let (first, carried) = socket::block_on(async move {
            sniff(&mut far, &upstream, std::time::Duration::from_secs(5)).await
        })
        .unwrap()
        .unwrap();
        assert_eq!(
            (first.as_slice(), carried),
            (&b""[..], Carried::ServerFirst)
        );
    }

    #[test]
    fn a_tunnel_where_nothing_is_sent_is_silent_at_the_deadline() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let _server = listener.accept().unwrap();
        let (_near, mut far) = tokio::io::duplex(64);
        let (first, carried) = socket::block_on(async move {
            sniff(&mut far, &upstream, std::time::Duration::from_millis(50)).await
        })
        .unwrap()
        .unwrap();
        assert_eq!((first.as_slice(), carried), (&b""[..], Carried::Silent));
    }

    /// Feed `greeting` from the server, then `client` after the greeting, and classify.
    fn after_greeting(
        greeting: &'static [u8],
        client: &'static [u8],
    ) -> (Vec<u8>, Vec<u8>, Carried) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        socket::block_on(async move {
            let (mut workload, mut gateway_side) = tokio::io::duplex(1 << 16);
            let (mut server, mut server_side) = tokio::io::duplex(1 << 16);
            server.write_all(greeting).await.unwrap();
            let (mut from_client, mut to_client) = tokio::io::split(&mut gateway_side);
            let classify = classify_after_greeting(
                &mut from_client,
                &mut to_client,
                &mut server_side,
                std::time::Duration::from_secs(5),
            );
            let speak = async {
                let mut seen = vec![0u8; greeting.len()];
                workload.read_exact(&mut seen).await.unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                workload.write_all(client).await.unwrap();
                seen
            };
            let (classified, seen) = tokio::join!(classify, speak);
            let (first, carried) = classified.unwrap();
            (seen, first, carried)
        })
        .unwrap()
    }

    #[test]
    fn tls_or_http_after_a_server_greeting_classifies_for_refusal() {
        for (client, expected) in [
            (&b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"[..], Carried::Http),
            (b"\x16\x03\x01\x00\x05", Carried::Tls),
            (b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", Carried::Refused),
            (b"SSH-2.0-mine\r\n", Carried::Other),
        ] {
            let (seen, first, carried) = after_greeting(b"SSH-2.0-test\r\n", client);
            assert_eq!(
                seen, b"SSH-2.0-test\r\n",
                "the greeting reaches the workload first"
            );
            assert_eq!((first.as_slice(), carried), (client, expected));
        }
    }

    #[test]
    fn a_silent_client_and_server_end_the_sniff_at_the_deadline() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let _server = listener.accept().unwrap();
        use tokio::io::AsyncWriteExt;
        let (mut near, mut far) = tokio::io::duplex(64);
        let (first, carried) = socket::block_on(async move {
            near.write_all(b"GET /").await.unwrap();
            let sniffed = sniff(&mut far, &upstream, std::time::Duration::from_millis(50)).await;
            drop(near);
            sniffed
        })
        .unwrap()
        .unwrap();
        assert_eq!((first.as_slice(), carried), (&b"GET /"[..], Carried::Http));
    }

    /// Write `writes` through the splitter and return what reached the peer.
    fn split(writes: &[&[u8]]) -> Vec<u8> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let writes: Vec<Vec<u8>> = writes.iter().map(|w| w.to_vec()).collect();
        socket::block_on(async move {
            let (near, mut far) = tokio::io::duplex(1 << 20);
            let mut writer = OneMessagePerRecord::new(near);
            for write in writes {
                writer.write_all(&write).await.unwrap();
            }
            writer.flush().await.unwrap();
            drop(writer);
            let mut out = Vec::new();
            far.read_to_end(&mut out).await.unwrap();
            out
        })
        .unwrap()
    }

    fn record(kind: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![kind, 3, 3];
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn message(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![kind, 0];
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn a_server_flight_in_one_record_leaves_as_one_record_per_message() {
        let (hello, certificate, done) = (
            message(2, &[1; 70]),
            message(11, &[2; 300]),
            message(14, &[]),
        );
        let flight = [hello.clone(), certificate.clone(), done.clone()].concat();
        let after = record(20, &[1]);
        let out = split(&[&record(22, &flight), &after]);
        let expected = [
            record(22, &hello),
            record(22, &certificate),
            record(22, &done),
            after,
        ]
        .concat();
        assert_eq!(out, expected);
    }

    #[test]
    fn a_message_fragmented_across_records_keeps_its_fragments() {
        let certificate = message(11, &[3; 100]);
        let (first, rest) = certificate.split_at(40);
        let done = message(14, &[]);
        let out = split(&[&record(22, first), &record(22, &[rest, &done].concat())]);
        let expected = [record(22, first), record(22, rest), record(22, &done)].concat();
        assert_eq!(out, expected);
    }

    #[test]
    fn bytes_after_the_handshake_pass_through_unchanged() {
        let application = record(23, &[9; 64]);
        let handshake_lookalike = record(22, &[message(2, &[1]), message(14, &[])].concat());
        let out = split(&[&application, &handshake_lookalike]);
        assert_eq!(out, [application, handshake_lookalike].concat());
    }
}
