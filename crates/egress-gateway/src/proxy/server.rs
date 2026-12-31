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

use crate::audit::{Decision as AuditDecision, RequestId};
use crate::client::http::{ResponseCompletion, ResponseProgress, ResponseState};
use crate::error::{ProxyError, Result};
use crate::intercept::mitm::body::ResponseBody;
use crate::intercept::mitm::connect::{self, ConnectRequest, Invited, Uninvited};
use crate::intercept::mitm::l7::{self, WorkloadResponse};
use crate::intercept::mitm::listener::{
    UpstreamCut, emit_connect_decision, open_governed_upstream,
};
use crate::intercept::mitm::{BackendDial, SharedState, handshake_note, http1, tls};
use crate::proxy::websocket::{self, Handshake};
use crate::transport::socket::{self, Counted, HeadCopy, MAX_HEAD_BYTES, Socket, WriteCount};

/// Serve one connection. `connect_only` refuses plain HTTP, for the AF_UNIX transport.
pub(crate) fn serve_connection<C: Socket>(
    client: C,
    state: &SharedState,
    connect_only: bool,
    cut: UpstreamCut,
) -> Result<()> {
    socket::block_on(async {
        let client = client
            .into_async()
            .map_err(|e| ProxyError::Io(format!("client socket: {e}")))?;
        let tunnel = Cell::new(None);
        let completion = ResponseCompletion::new(cut);
        serve(client, &completion, |request, head| {
            first_request(request, head, state, connect_only, &tunnel, &completion)
        })
        .await?;
        match tunnel.take() {
            Some(tunnel) => intercept_tls(tunnel, state, &completion).await,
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

        // Every tunnel is terminated and inspected. A TLS failure drops it, never a downgrade.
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
        // The workload gets the category's word only: the reason can carry an origin's text.
        WorkloadResponse::failure(error.http_status(), error.category().word().as_bytes())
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

/// Terminate the workload's TLS in the tunnel, and serve its request.
async fn intercept_tls(
    tunnel: Tunnel,
    state: &SharedState,
    completion: &ResponseCompletion,
) -> Result<()> {
    let server_config = tls::server_config_for_host(&state.ca, &tunnel.connect.host)?;
    let raw = tunnel
        .upgrade
        .await
        .map_err(|e| ProxyError::Io(format!("CONNECT upgrade: {e}")))?;
    let client = match handshake_note::accept(TokioIo::new(raw), Arc::new(server_config)).await {
        Ok(client) => client,
        Err((stage, error)) => {
            let (host, failure) = (&tunnel.connect.host, handshake_note::Failure::of(&error));
            // A shutdown closes every client socket, so the handshake it ends is not the
            // workload's doing.
            if failure.worth_noting(stage)
                && !state.connections.is_stopped()
                && state.noted_handshakes.first(host, failure)
            {
                // A stderr that cannot be written loses the note, as for every message.
                let _ = handshake_note::write_note(
                    &mut diagnostics::stderr(),
                    host,
                    tunnel.connect.port,
                    failure,
                    &error,
                );
            }
            return Err(ProxyError::Intercept(format!(
                "server TLS handshake: {error}"
            )));
        }
    };
    let Tunnel {
        connect,
        upstream,
        backend,
        correlation,
        ..
    } = tunnel;
    let pending = &Cell::new(None);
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

    /// A failed exchange tells the workload only its category's word, so text from an origin's
    /// certificate or the gateway's internals never reaches it; the reason stays on stderr.
    #[test]
    fn a_failed_exchange_tells_the_workload_only_its_category() {
        let connect = ConnectRequest {
            host: "api.example.com".to_string(),
            port: 443,
        };
        let reason = "upstream TLS handshake: certificate is only valid for \u{1b}[31mevil.example";
        let error = ProxyError::Io(reason.to_string())
            .classified(crate::FailureCategory::CertificateWrongName);
        let answer = answered(&connect, None, Err(error));
        assert_eq!(answer.status, 502);
        assert_eq!(
            answer.headers.get(crate::PROXY_ORIGIN_HEADER),
            Some(crate::PROXY_FAILURE_VALUE)
        );
        let body = crate::transport::socket::block_on(crate::intercept::mitm::http1::collect(
            answer.body,
            1024,
        ))
        .unwrap()
        .unwrap();
        assert_eq!(body, b"certificate-wrong-name");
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
}
