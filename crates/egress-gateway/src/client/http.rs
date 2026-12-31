//! The upstream side: TLS to the pinned upstream, and hyper's client.

use std::cell::Cell;
use std::io;
use std::net::TcpStream;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker, ready};

use http_body_util::{BodyExt, Empty};
use hyper::Request;
use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep, timeout_at};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::effect::{ClaimedEffectPermit, EffectOutcome};
use crate::error::{FailureCategory, ProxyError, Result};
use crate::intercept::mitm::SharedState;
use crate::intercept::mitm::http1::{self, ResponseHead, StreamedBody};
use crate::intercept::mitm::listener::UpstreamCut;
use crate::proxy::websocket::{Relay, Upgrade};
use crate::transport::socket::{self, Counted, MAX_HEAD_BYTES, Socket, SocketShutdown, WriteCount};

/// The pinned upstream socket, and the deadline of the one exchange on it.
pub(crate) struct Upstream<'a> {
    socket: TcpStream,
    /// Interrupts `socket` after hyper owns it.
    interrupt: SocketShutdown,
    /// The name to verify, when the exchange runs inside TLS.
    tls: Option<ServerName<'static>>,
    deadline: Instant,
    completion: &'a ResponseCompletion,
}

/// Why an exchange got no response head, and the I/O kind to record.
type NoResponse = (io::ErrorKind, ProxyError);

/// The request body the upstream receives: bytes the gateway holds, or a body it streams.
pub(crate) enum RequestBody {
    /// The whole body, wiped after it is written.
    Buffered(Zeroizing<Vec<u8>>),
    /// A body forwarded as the workload sends it, never held whole.
    Streamed(StreamedBody),
}

impl From<Zeroizing<Vec<u8>>> for RequestBody {
    fn from(body: Zeroizing<Vec<u8>>) -> Self {
        Self::Buffered(body)
    }
}

impl<'a> Upstream<'a> {
    /// `socket` is the pinned socket the listener opened. A TLS failure drops the exchange.
    pub(crate) fn new(
        socket: TcpStream,
        tls: Option<ServerName<'static>>,
        state: &SharedState,
        completion: &'a ResponseCompletion,
    ) -> io::Result<Self> {
        Ok(Self {
            interrupt: socket.shutdown_handle()?,
            socket,
            tls,
            deadline: Instant::now() + state.config.upstream_read_deadline,
            completion,
        })
    }

    /// Send the serialized request and receive the response head under the exchange deadline.
    pub(crate) async fn send(
        self,
        state: &SharedState,
        method: &str,
        head: Zeroizing<String>,
        body: RequestBody,
        handshake: Option<Upgrade>,
    ) -> (EffectOutcome, Result<UpstreamResponse>) {
        let Self {
            socket,
            interrupt,
            tls,
            deadline,
            completion,
        } = self;
        let writes = WriteCount::default();
        let status = Cell::new(None);
        let exchange = async {
            let lost = |what: &str, error: io::Error, category: FailureCategory| {
                let failure = ProxyError::Io(format!("{what}: {error}")).classified(category);
                (error.kind(), failure)
            };
            let tcp = socket.into_async().map_err(|e| {
                let category = FailureCategory::of_kind(e.kind());
                lost("upstream socket", e, category)
            })?;
            let request = (method, head, body, handshake);
            match tls {
                None => round_trip(tcp, &writes, request, &status, deadline).await,
                Some(name) => {
                    let tls = TlsConnector::from(state.upstream_config.clone())
                        .connect(name, tcp)
                        .await
                        .map_err(|e| {
                            let category = tls_category(&e);
                            lost("upstream TLS handshake", e, category)
                        })?;
                    round_trip(tls, &writes, request, &status, deadline).await
                }
            }
        };
        let (kind, response) = match timeout_at(deadline, exchange).await {
            Ok(Ok(response)) => (None, Ok(response)),
            Ok(Err((kind, error))) => (Some(kind), Err(error)),
            Err(_) => (
                Some(io::ErrorKind::TimedOut),
                Err(ProxyError::Io("upstream deadline passed".to_string())
                    .classified(FailureCategory::TimedOut)),
            ),
        };
        let outcome = match status.get() {
            Some(status) => EffectOutcome::Replied {
                accepted_bytes: writes.get().accepted,
                status,
            },
            None => writes.get().outcome(0, kind),
        };
        if let Ok(response) = &response {
            completion.body.set(Some(response.body.clone()));
            // Not before the head: a cut then would lose the status that policy can read later.
            if let Some(cut) = completion.cut.take() {
                cut.arm(interrupt);
            }
        }
        (outcome, response)
    }
}

/// An upstream response whose body retains the connection and its absolute deadline.
pub(crate) struct UpstreamResponse {
    pub(crate) head: ResponseHead,
    pub(crate) body: UpstreamBody,
    pub(crate) relay: Option<Relay>,
}

/// The connection's upstream response, retained until receipt ends even if delivery stops.
// without a cut, shutdown cannot end the response
#[cfg_attr(test, derive(Default))]
pub(crate) struct ResponseCompletion {
    body: Cell<Option<UpstreamBody>>,
    /// Armed with the upstream socket once the response head arrives.
    cut: Cell<Option<UpstreamCut>>,
}

impl ResponseCompletion {
    /// A completion whose response shutdown can end through `cut`.
    pub(crate) fn new(cut: UpstreamCut) -> Self {
        Self {
            body: Cell::default(),
            cut: Cell::new(Some(cut)),
        }
    }

    pub(crate) async fn finish(&self) -> io::Result<()> {
        if let Some(mut body) = self.body.take() {
            while let Some(frame) = body.frame().await {
                frame?;
            }
        }
        Ok(())
    }
}

/// Whether the upstream body finished or failed independently of downstream writes.
#[derive(Clone, Copy)]
pub(crate) enum ResponseState {
    Receiving,
    Received,
    Failed(io::ErrorKind),
}

/// The upstream receipt state shared by its body and the workload connection.
#[derive(Clone)]
pub(crate) struct ResponseProgress {
    pub(crate) deadline: Instant,
    state: Arc<Mutex<ResponseState>>,
}

impl ResponseProgress {
    fn new(deadline: Instant, received: bool) -> Self {
        Self {
            deadline,
            state: Arc::new(Mutex::new(if received {
                ResponseState::Received
            } else {
                ResponseState::Receiving
            })),
        }
    }

    pub(crate) fn state(&self) -> ResponseState {
        *self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn received(&self) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if matches!(*state, ResponseState::Receiving) {
            *state = ResponseState::Received;
        }
    }

    pub(crate) fn fail(&self, kind: io::ErrorKind) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if !matches!(*state, ResponseState::Failed(_)) {
            *state = ResponseState::Failed(kind);
        }
    }
}

/// Send `request` through hyper. hyper never wipes its buffers, so it gets a stand-in, and
/// [`Prepared`] writes the real bytes.
async fn round_trip<S>(
    upstream: S,
    writes: &WriteCount,
    (method, head, body, handshake): (&str, Zeroizing<String>, RequestBody, Option<Upgrade>),
    status: &Cell<Option<u16>>,
    deadline: Instant,
) -> std::result::Result<UpstreamResponse, NoResponse>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let lost = |error: hyper::Error| {
        let kind = socket::error_kind(&error);
        let category = if error.is_incomplete_message() {
            FailureCategory::ClosedWithoutReply
        } else if error.is_parse_too_large() {
            FailureCategory::ResponseTooLarge
        } else {
            FailureCategory::of_kind(kind)
        };
        let failure = ProxyError::Io(format!("upstream exchange: {error}")).classified(category);
        (kind, failure)
    };
    let stand_in = Request::builder()
        .method(method)
        .uri("/")
        .body(Empty::<Bytes>::new())
        .map_err(|e| {
            let error = ProxyError::Intercept(format!("upstream request: {e}"));
            (io::ErrorKind::InvalidInput, error)
        })?;
    let upstream = Prepared::new(Counted::new(upstream, writes.clone(), None), head, body);
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .preserve_header_case(true)
        .max_headers(64)
        .max_buf_size(MAX_HEAD_BYTES)
        .handshake(TokioIo::new(upstream))
        .await
        .map_err(lost)?;
    let mut driver = ConnectionDriver(Some(Box::pin(async move {
        let _ = connection.with_upgrades().await;
    })));
    let mut response = {
        let mut response = std::pin::pin!(sender.send_request(stand_in));
        std::future::poll_fn(|cx| {
            driver.poll(cx);
            response.as_mut().poll(cx)
        })
        .await
        .map_err(lost)?
    };
    status.set(Some(response.status().as_u16()));
    let upgrade = (response.status() == hyper::StatusCode::SWITCHING_PROTOCOLS)
        .then(|| hyper::upgrade::on(&mut response));
    let (head, body, switched) =
        http1::read_response_head(response, handshake.as_ref().map(Upgrade::key))
            .map_err(|error| (io::ErrorKind::InvalidData, error))?;
    // Only a checked `101` gives `switched`, and only a request with a handshake can pass the check.
    let relay = match switched.zip(handshake).zip(upgrade) {
        Some(((switched, handshake), mut upgrade)) => Some(
            handshake.relay(
                switched,
                std::future::poll_fn(|cx| {
                    driver.poll(cx);
                    Pin::new(&mut upgrade).poll(cx)
                })
                .await
                .map_err(lost)?,
            ),
        ),
        None => None,
    };
    let progress = ResponseProgress::new(deadline, body.is_end_stream());
    Ok(UpstreamResponse {
        head,
        body: UpstreamBody(Arc::new(Mutex::new(ResponseReader {
            body,
            driver,
            _sender: sender,
            progress,
            deadline: Box::pin(tokio::time::sleep_until(deadline)),
            request: None,
        }))),
        relay,
    })
}

/// The upstream connection future, polled only when its response is requested.
struct ConnectionDriver(Option<Pin<Box<dyn Future<Output = ()> + Send>>>);

impl ConnectionDriver {
    fn poll(&mut self, cx: &mut Context<'_>) {
        if let Some(driver) = &mut self.0
            && driver.as_mut().poll(cx).is_ready()
        {
            self.0 = None;
        }
    }
}

/// A response reader shared with the connection that must finish it.
#[derive(Clone)]
pub(crate) struct UpstreamBody(Arc<Mutex<ResponseReader>>);

impl UpstreamBody {
    pub(crate) fn progress(&self) -> ResponseProgress {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .progress
            .clone()
    }

    pub(crate) fn track_request(
        &mut self,
        permit: ClaimedEffectPermit,
        outcome: EffectOutcome,
    ) -> io::Result<()> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .track_request(permit, outcome)
    }
}

impl Body for UpstreamBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        Pin::new(&mut *self.0.lock().unwrap_or_else(|e| e.into_inner())).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).size_hint()
    }
}

/// The upstream connection and the permit whose outcome follows response receipt.
struct ResponseReader {
    body: Incoming,
    driver: ConnectionDriver,
    _sender: SendRequest<Empty<Bytes>>,
    pub(crate) progress: ResponseProgress,
    deadline: Pin<Box<Sleep>>,
    request: Option<(ClaimedEffectPermit, EffectOutcome)>,
}

impl ResponseReader {
    fn track_request(
        &mut self,
        permit: ClaimedEffectPermit,
        outcome: EffectOutcome,
    ) -> io::Result<()> {
        self.request = Some((permit, outcome));
        if matches!(self.progress.state(), ResponseState::Received) {
            self.record_request_outcome()?;
        }
        Ok(())
    }

    fn record_request_outcome(&mut self) -> io::Result<()> {
        if let Some((permit, outcome)) = self.request.take() {
            permit
                .record_outcome(outcome)
                .map_err(|_| io::Error::other("recording upstream request outcome failed"))?;
        }
        Ok(())
    }
}

impl Drop for ResponseReader {
    fn drop(&mut self) {
        if self.record_request_outcome().is_err() {
            diagnostics::diag!(P0301, "recording upstream request outcome failed");
        }
    }
}

impl Body for ResponseReader {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        let this = self.get_mut();
        let frame = if let ResponseState::Failed(kind) = this.progress.state() {
            Some(Err(io::Error::from(kind)))
        } else if matches!(this.progress.state(), ResponseState::Receiving)
            && this.deadline.as_mut().poll(cx).is_ready()
        {
            this.progress.fail(io::ErrorKind::TimedOut);
            Some(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "upstream deadline passed",
            )))
        } else {
            this.driver.poll(cx);
            match ready!(Pin::new(&mut this.body).poll_frame(cx)) {
                Some(Err(error)) => {
                    this.progress.fail(socket::error_kind(&error));
                    Some(Err(io::Error::other(error)))
                }
                Some(Ok(frame))
                    if frame
                        .trailers_ref()
                        .is_some_and(|trailers| !trailers.is_empty()) =>
                {
                    this.progress.fail(io::ErrorKind::InvalidData);
                    Some(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "chunked trailers are not supported",
                    )))
                }
                frame => {
                    if frame.is_none() || this.body.is_end_stream() {
                        this.progress.received();
                    }
                    frame.map(|frame| frame.map_err(io::Error::other))
                }
            }
        };
        if !matches!(this.progress.state(), ResponseState::Receiving)
            && let Err(error) = this.record_request_outcome()
        {
            this.progress.fail(error.kind());
            return Poll::Ready(Some(Err(error)));
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// The owned request bytes written in place of hyper's stand-in and wiped after flushing.
struct Prepared<S> {
    inner: S,
    head: Zeroizing<String>,
    body: Zeroizing<Vec<u8>>,
    /// A streamed body, written after `head` once `body` is empty.
    streamed: Option<Streaming>,
    sent: usize,
    flushed: bool,
    reader: Option<Waker>,
}

/// A streamed body's unread frames, the chunk being written, and the bytes still owed.
struct Streaming {
    body: http_body_util::combinators::BoxBody<Bytes, io::Error>,
    chunk: Bytes,
    remaining: usize,
}

impl Streaming {
    /// The next bytes to write, `None` once the declared length is written, or `Pending` while the
    /// workload has sent nothing new.
    fn poll_chunk(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<&[u8]>>> {
        while self.chunk.is_empty() {
            if self.remaining == 0 {
                return Poll::Ready(Ok(None));
            }
            match ready!(Pin::new(&mut self.body).poll_frame(cx)) {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        if data.len() > self.remaining {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "request body exceeds its Content-Length",
                            )));
                        }
                        self.remaining -= data.len();
                        self.chunk = data;
                    }
                }
                Some(Err(error)) => return Poll::Ready(Err(error)),
                None => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "request body ended before its Content-Length",
                    )));
                }
            }
        }
        Poll::Ready(Ok(Some(&self.chunk)))
    }
}

impl<S> Prepared<S> {
    fn new(inner: S, head: Zeroizing<String>, body: RequestBody) -> Self {
        let (body, streamed) = match body {
            RequestBody::Buffered(body) => (body, None),
            RequestBody::Streamed(StreamedBody { len, body }) => (
                Zeroizing::default(),
                Some(Streaming {
                    body,
                    chunk: Bytes::new(),
                    remaining: len,
                }),
            ),
        };
        Self {
            inner,
            head,
            body,
            streamed,
            sent: 0,
            flushed: false,
            reader: None,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prepared<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.flushed {
            this.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prepared<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        stand_in: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.flushed {
            return Pin::new(&mut this.inner).poll_write(cx, stand_in);
        }
        loop {
            let held = match this.sent.checked_sub(this.head.len()) {
                None => &this.head.as_bytes()[this.sent..],
                Some(at) => &this.body[at..],
            };
            let (rest, streaming) = match (held.is_empty(), this.streamed.as_mut()) {
                (false, _) => (held, false),
                (true, Some(streamed)) => match ready!(streamed.poll_chunk(cx))? {
                    Some(chunk) => (chunk, true),
                    None => (&[][..], false),
                },
                (true, None) => (held, false),
            };
            if rest.is_empty() {
                ready!(Pin::new(&mut this.inner).poll_flush(cx))?;
                this.flushed = true;
                this.head = Zeroizing::default();
                this.body = Zeroizing::default();
                this.streamed = None;
                if let Some(reader) = this.reader.take() {
                    reader.wake();
                }
                return Poll::Ready(Ok(stand_in.len()));
            }
            let written = ready!(Pin::new(&mut this.inner).poll_write(cx, rest))?;
            if written == 0 {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
            }
            match (streaming, this.streamed.as_mut()) {
                (true, Some(streamed)) => streamed.chunk = streamed.chunk.slice(written..),
                _ => this.sent += written,
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// The category of a failed upstream TLS handshake, naming the certificate's fault when rustls
/// gives one.
fn tls_category(error: &io::Error) -> FailureCategory {
    use rustls::{CertificateError, Error};
    let rustls = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<Error>());
    match rustls {
        Some(Error::InvalidCertificate(fault)) => match fault {
            CertificateError::Expired | CertificateError::ExpiredContext { .. } => {
                FailureCategory::CertificateExpired
            }
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                FailureCategory::CertificateWrongName
            }
            CertificateError::UnknownIssuer => FailureCategory::CertificateUnknownIssuer,
            _ => FailureCategory::CertificateRefused,
        },
        Some(_) => FailureCategory::TlsHandshake,
        None => match FailureCategory::of_kind(error.kind()) {
            FailureCategory::CouldNotComplete => FailureCategory::TlsHandshake,
            category => category,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A certificate fault from rustls is named by kind, so the workload learns which fault it was
    /// from a fixed word and never the certificate's own text.
    #[test]
    fn an_upstream_certificate_fault_is_named_by_kind() {
        use rustls::{CertificateError, Error};
        let failed = |error: Error| io::Error::new(io::ErrorKind::InvalidData, error);
        for (error, category) in [
            (
                Error::InvalidCertificate(CertificateError::Expired),
                FailureCategory::CertificateExpired,
            ),
            (
                Error::InvalidCertificate(CertificateError::NotValidForName),
                FailureCategory::CertificateWrongName,
            ),
            (
                Error::InvalidCertificate(CertificateError::UnknownIssuer),
                FailureCategory::CertificateUnknownIssuer,
            ),
            (
                Error::InvalidCertificate(CertificateError::BadSignature),
                FailureCategory::CertificateRefused,
            ),
            (Error::HandshakeNotComplete, FailureCategory::TlsHandshake),
        ] {
            assert_eq!(tls_category(&failed(error)), category);
        }
        assert_eq!(
            tls_category(&io::Error::from(io::ErrorKind::ConnectionReset)),
            FailureCategory::ClosedWithoutReply
        );
    }

    /// The context forms rustls uses for an expired or misnamed certificate name the same fault
    /// as the bare forms, and a handshake that fails with no rustls error is named by its I/O
    /// kind, or as a failed handshake when the kind names nothing.
    #[test]
    fn every_form_of_a_handshake_failure_is_named() {
        use rustls::pki_types::{ServerName, UnixTime};
        use rustls::{AlertDescription, CertificateError, Error};
        let failed = |error: Error| io::Error::new(io::ErrorKind::InvalidData, error);
        let now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(2_000_000_000));
        let then = UnixTime::since_unix_epoch(std::time::Duration::from_secs(1_000_000_000));
        for (error, category) in [
            (
                Error::InvalidCertificate(CertificateError::ExpiredContext {
                    time: now,
                    not_after: then,
                }),
                FailureCategory::CertificateExpired,
            ),
            (
                Error::InvalidCertificate(CertificateError::NotValidForNameContext {
                    expected: ServerName::try_from("a.example").unwrap(),
                    presented: vec!["evil.example".to_string()],
                }),
                FailureCategory::CertificateWrongName,
            ),
            (
                Error::InvalidCertificate(CertificateError::Revoked),
                FailureCategory::CertificateRefused,
            ),
            (
                Error::InvalidCertificate(CertificateError::NotValidYet),
                FailureCategory::CertificateRefused,
            ),
            (
                Error::AlertReceived(AlertDescription::HandshakeFailure),
                FailureCategory::TlsHandshake,
            ),
            (Error::DecryptError, FailureCategory::TlsHandshake),
        ] {
            assert_eq!(tls_category(&failed(error)), category);
        }
        for (kind, category) in [
            (
                io::ErrorKind::UnexpectedEof,
                FailureCategory::ClosedWithoutReply,
            ),
            (io::ErrorKind::TimedOut, FailureCategory::TimedOut),
            (io::ErrorKind::InvalidData, FailureCategory::TlsHandshake),
            (io::ErrorKind::Other, FailureCategory::TlsHandshake),
        ] {
            assert_eq!(tls_category(&io::Error::from(kind)), category, "{kind:?}");
        }
        // A non-rustls error inside the I/O error is not a certificate fault.
        assert_eq!(
            tls_category(&io::Error::other("certificate expired")),
            FailureCategory::TlsHandshake
        );
    }

    const HEAD: &[u8] =
        b"POST /v1 HTTP/1.1\r\nAuthorization: Bearer real\r\nConnection: close\r\nContent-Length: 2\r\n\r\n";

    /// Run one exchange against an upstream that answers `response`.
    fn answered_with(
        response: &[u8],
    ) -> (
        Vec<u8>,
        std::result::Result<Vec<u8>, NoResponse>,
        Option<u16>,
        usize,
    ) {
        socket::block_on(async {
            let (gateway, mut upstream) = tokio::io::duplex(256 * 1024);
            let status = Cell::new(None);
            let writes = WriteCount::default();
            let server = async {
                let mut seen = vec![0u8; HEAD.len() + 2];
                upstream.read_exact(&mut seen).await.unwrap();
                let _ = upstream.write_all(response).await;
                let _ = upstream.shutdown().await;
                let mut rest = Vec::new();
                let _ = upstream.read_to_end(&mut rest).await;
                seen.extend(rest);
                seen
            };
            let client = async {
                let response = round_trip(
                    gateway,
                    &writes,
                    (
                        "POST",
                        Zeroizing::new(std::str::from_utf8(HEAD).unwrap().to_string()),
                        Zeroizing::new(b"ok".to_vec()).into(),
                        None,
                    ),
                    &status,
                    Instant::now() + std::time::Duration::from_secs(5),
                )
                .await?;
                http1::collect(response.body, 1024)
                    .await
                    .map_err(|error| (io::ErrorKind::InvalidData, error))
            };
            let (result, seen) = tokio::join!(client, server);
            (seen, result, status.get(), writes.get().accepted)
        })
        .unwrap()
    }

    /// The upstream receives the box's bytes and never hyper's stand-in.
    #[test]
    fn the_upstream_receives_the_box_bytes_not_the_stand_in() {
        let (seen, result, status, accepted) =
            answered_with(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nyes");
        assert_eq!(seen, [HEAD, b"ok"].concat(), "exactly the box's bytes");
        assert_eq!(accepted, HEAD.len() + 2);
        assert_eq!(status, Some(200));
        assert_eq!(result.unwrap(), b"yes");
    }

    #[test]
    fn a_response_that_fails_after_its_head_keeps_its_status() {
        let (_, result, status, _) =
            answered_with(b"HTTP/1.1 500 Internal\r\nContent-Length: 100\r\n\r\nshort");
        assert!(result.is_err());
        assert_eq!(status, Some(500));

        let (_, result, status, _) = answered_with(b"HTTP/1.1 5");
        assert!(result.is_err());
        assert_eq!(status, None);
    }

    /// The category an exchange is named by depends on how the upstream ended it: closing before
    /// a whole head is `closed-without-reply`, a head too large or with too many headers is
    /// `response-too-large`, and text that is not HTTP is `could-not-complete`.
    #[test]
    fn an_exchange_that_ends_without_a_response_is_named_by_how_it_ended() {
        let mut oversized = b"HTTP/1.1 200 OK\r\nX-Big: ".to_vec();
        oversized.extend(std::iter::repeat_n(b'a', 2 * MAX_HEAD_BYTES));
        oversized.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
        let mut many = b"HTTP/1.1 200 OK\r\n".to_vec();
        for n in 0..100 {
            many.extend_from_slice(format!("X-{n}: v\r\n").as_bytes());
        }
        many.extend_from_slice(b"Content-Length: 0\r\n\r\n");
        for (response, category) in [
            (&many[..], FailureCategory::ResponseTooLarge),
            (&b""[..], FailureCategory::ClosedWithoutReply),
            (b"HTTP/1.1 5", FailureCategory::ClosedWithoutReply),
            (
                b"HTTP/1.1 200 OK\r\nContent-Le",
                FailureCategory::ClosedWithoutReply,
            ),
            (&oversized[..], FailureCategory::ResponseTooLarge),
            (
                b"SSH-2.0-evil\x1b[2J\r\n\r\n",
                FailureCategory::CouldNotComplete,
            ),
        ] {
            let (_, result, _, _) = answered_with(response);
            let Err((_, error)) = result else {
                panic!("{response:?} answered");
            };
            assert_eq!(error.category(), category, "{error}");
        }
    }

    #[test]
    fn an_upgrade_response_is_refused() {
        let (_, result, _, _) = answered_with(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n",
        );
        assert!(result.is_err());
    }

    /// A head can pass [`MAX_HEAD_BYTES`] by one read, so twice the limit is refused.
    #[test]
    fn an_oversized_response_head_is_refused() {
        let mut response = b"HTTP/1.1 200 OK\r\nX-Big: ".to_vec();
        response.extend(std::iter::repeat_n(b'a', 2 * MAX_HEAD_BYTES));
        response.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
        let (_, result, status, _) = answered_with(&response);
        assert!(result.is_err());
        assert_eq!(status, None);
    }

    /// hyper keeps every framing header of a response, so the box's rules see them and refuse.
    #[test]
    fn a_response_that_states_two_framings_is_refused() {
        for response in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"[..],
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok",
        ] {
            let (_, result, status, _) = answered_with(response);
            assert!(matches!(result, Err((_, ProxyError::Intercept(_)))));
            assert_eq!(status, Some(200));
        }
    }

    /// A streamed body of `frames` that declares `len`.
    fn streaming(len: usize, frames: &'static [u8]) -> Streaming {
        Streaming {
            body: http_body_util::Full::new(Bytes::from_static(frames))
                .map_err(|never| match never {})
                .boxed(),
            chunk: Bytes::new(),
            remaining: len,
        }
    }

    /// Every byte of `streamed` up to its declared length, or the error that ended it.
    fn drain(mut streamed: Streaming) -> io::Result<Vec<u8>> {
        socket::block_on(async {
            let mut out = Vec::new();
            loop {
                let next = std::future::poll_fn(|cx| {
                    streamed
                        .poll_chunk(cx)
                        .map_ok(|chunk| chunk.map(<[u8]>::to_vec))
                })
                .await?;
                match next {
                    Some(chunk) => {
                        out.extend(&chunk);
                        streamed.chunk = Bytes::new();
                    }
                    None => return Ok(out),
                }
            }
        })
        .expect("a runtime")
    }

    #[test]
    fn a_streamed_body_yields_exactly_its_declared_length() {
        assert_eq!(drain(streaming(5, b"hello")).unwrap(), b"hello");
    }

    #[test]
    fn a_streamed_body_longer_than_its_declared_length_fails() {
        let error = drain(streaming(4, b"hello")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_streamed_body_that_ends_before_its_declared_length_fails() {
        let error = drain(streaming(9, b"hello")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }
}
