//! The L7 interception path: run the request/response legs, forward.

use std::borrow::Cow;
use std::io;
use std::net::TcpStream;

use http_body_util::BodyExt;
use zeroize::Zeroizing;

use crate::audit::RequestId;

use super::body::ResponseBody;
use super::connect::{ConnectRequest, parse_authority, same_host};
use super::{BackendDial, SharedState, http1};
use crate::audit::Decision as AuditDecision;
use crate::audit::EgressDecision;
use crate::boundary::{HeaderMap, InterceptedRequest, Target};
use crate::client::http::{RequestBody, ResponseCompletion, ResponseProgress, Upstream};
use crate::effect::{
    ClaimedEffectPermit, EffectAttempt, HttpPathContext, McpFrame, McpListReply, McpSource,
};
use crate::error::{ProxyError, Result};
use crate::mcp::{
    McpTarget, McpTargetIdentity, ambiguous_split, canonicalize_mcp_frame, compared_path,
    mcp_denial_response, normalize_path,
};
use crate::proxy::websocket::{self, Handshake};

/// Check the CONNECT binding of a request read in a TLS tunnel, then run [`run_l7_legs`].
///
/// `request` is the parsed request and its WebSocket handshake. When `backend` re-routes the
/// destination, the upstream leg presents the backend host (SNI, certificate, and `Host`); the
/// client leg's binding is still checked against the original CONNECT authority, so a workload
/// cannot pivot.
pub(crate) async fn forward_tls(
    (mut parsed, handshake): (http1::ParsedRequest, Handshake<websocket::Upgrade>),
    upstream: TcpStream,
    backend: Option<&BackendDial>,
    connect: &ConnectRequest,
    state: &SharedState,
    correlation: RequestId,
    completion: &ResponseCompletion,
) -> Result<WorkloadResponse> {
    // The upstream leg presents the backend host when a backend re-routes, else the original
    // destination. A TLS backend terminates a fresh handshake to the backend's own certificate; a
    // plaintext backend forwards without one. With no backend the client's CONNECT leg is mirrored.
    // The TLS name is checked before any request effect.
    let (upstream_host, upstream_tls) = match backend {
        Some(dial) => (dial.host.as_str(), dial.tls),
        None => (connect.host.as_str(), true),
    };
    let upstream = make_upstream(upstream, upstream_host, upstream_tls, state, completion)?;
    let correlation = correlation.with_headers(&parsed.headers);
    // Pre-leg binding: the inner request must name the CONNECT authority, before any mutation.
    if let Err(error) =
        validate_request_binding(connect, &parsed.method, &parsed.target, &parsed.headers)
    {
        let refusal = WorkloadResponse::refusal(error.http_status(), b"request authority rejected");
        let request = (parsed.method.as_str(), parsed.target.as_str());
        let reason = error.to_string();
        return Ok(deny(state, connect, request, &reason, correlation, refusal));
    }
    let target = std::mem::take(&mut parsed.target);
    let originally_empty_query = has_empty_query(&target);
    let streamed = parsed.streamed.take();
    let req = intercepted_request(connect, &target, parsed);

    // The post-mutation binding re-check is TLS-only, so it rides in as a closure rather than as a
    // flag inside the shared core.
    run_l7_legs(
        connect,
        backend,
        (req, streamed),
        originally_empty_query,
        upstream,
        // The workload connection is the CONNECT/TLS tunnel, regardless of the backend scheme.
        true,
        upstream_tls,
        state,
        correlation,
        handshake,
        |method, target, headers| validate_request_binding(connect, method, target, headers),
    )
    .await
}

/// Build the upstream leg: a TLS handshake to `host`'s certificate, or a plaintext forward.
fn make_upstream<'a>(
    socket: TcpStream,
    host: &str,
    tls: bool,
    state: &SharedState,
    completion: &'a ResponseCompletion,
) -> Result<Upstream<'a>> {
    let server_name = if tls {
        Some(
            rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|_| {
                ProxyError::UpstreamConnect(format!("invalid upstream host {host}"))
            })?,
        )
    } else {
        None
    };
    Upstream::new(socket, server_name, state, completion)
        .map_err(|e| ProxyError::Io(format!("upstream socket: {e}")))
}

/// The `Host` authority a re-routed request presents to the backend: `host`, or `host:port` when the
/// port is not the scheme's default.
fn backend_host_header(dial: &BackendDial) -> String {
    let default_port = if dial.tls { 443 } else { 80 };
    if dial.port == default_port {
        dial.host.clone()
    } else {
        format!("{}:{}", dial.host, dial.port)
    }
}

/// Run the request and response legs, and return the response for the workload. `revalidate`
/// re-checks the CONNECT binding after the credential edit; plain HTTP passes a no-op.
#[allow(clippy::too_many_arguments)]
async fn run_l7_legs(
    connect: &ConnectRequest,
    backend: Option<&BackendDial>,
    (mut req, streamed): (InterceptedRequest, Option<http1::StreamedBody>),
    originally_empty_query: bool,
    upstream: Upstream<'_>,
    // Whether the WORKLOAD connection (agent→box) is TLS, read from the caller — a CONNECT tunnel
    // (`forward_tls`) is `true`, a plain-HTTP request (`forward_plain`) is `false`. NOT the backend
    // leg's transport: with a re-route the box→backend leg may differ in scheme, so the plaintext
    // floor and the judged transport must read the workload side instead.
    intercepted: bool,
    upstream_tls: bool,
    state: &SharedState,
    correlation: RequestId,
    handshake: Handshake<websocket::Upgrade>,
    revalidate: impl FnOnce(&str, &str, &HeaderMap) -> Result<()>,
) -> Result<WorkloadResponse> {
    let correlation = correlation.with_headers(&req.headers);
    let mcp = state.mcp_server_for(&connect.host).is_some();
    let correlation = if mcp {
        correlation.with_mcp(&req.body)
    } else {
        correlation
    };
    // Canonicalize the request path ONCE, before it is judged (`workload_path`), matched for
    // credentials (`Target::compared`), or forwarded (`reconstruct_target`) — so the box judges,
    // matches, and forwards one path. Percent-decodes only unreserved octets (never `%2F`, which
    // would change segment structure) and removes dot-segments, closing the "judge one spelling,
    // forward another" gap where `/%61dmin` or `/x/../admin` dodges a path `forbid` yet the origin
    // routes to `/admin`. The server receives these bytes. The judge and the credential match read
    // them through `compared_path`, so `/%40a` and `/@a` are one name there. The query is left
    // untouched — a `UrlPath` credential can live there, and it is deliberately kept out of the
    // judged path.
    req.target.path = match canonicalize_request_path(&req.target.path) {
        Ok(path) => path,
        Err(reason) => {
            let refusal = WorkloadResponse::refusal(403, b"request path is not a valid address");
            let request = (req.method.as_str(), req.target.path.as_str());
            return Ok(deny(state, connect, request, &reason, correlation, refusal));
        }
    };

    // The method, and the path that rules and records read, captured BEFORE any credential mutation
    // is applied.
    //
    // A `UrlPath` credential splices the secret into the path, so after the request edits
    // `req.target.path` *is* the secret. Every authorization and decision input below reads this
    // value instead, so an attempt or a durable record never carries credential material.
    let method = req.method.clone();
    let workload_path = compared_path(&req.target.path);
    let refuse = |reason: &str, refusal: WorkloadResponse| {
        let request = (method.as_str(), workload_path.as_str());
        deny(
            state,
            connect,
            request,
            reason,
            correlation.clone(),
            refusal,
        )
    };

    let handshake = match handshake {
        Handshake::None => None,
        Handshake::Malformed(why) => {
            let refusal = WorkloadResponse::refusal(400, b"malformed WebSocket handshake");
            return Ok(refuse(why, refusal));
        }
        Handshake::WebSocket(_) if mcp => {
            let refusal = WorkloadResponse::refusal(403, b"WebSocket refused for an MCP server");
            return Ok(refuse(
                "websocket: handshake to a remote MCP server",
                refusal,
            ));
        }
        Handshake::WebSocket(upgrade) => Some(upgrade),
    };
    let websocket = handshake.is_some();

    let body_bytes = |held: usize| streamed.as_ref().map_or(held, |streamed| streamed.len);

    // A secret rides only TLS: refuse on the same canonical target the credential match below sees.
    // The one exception is the reserved loopback name, when it is mapped to loopback, not
    // re-routed, and every matching route names it exactly: that plaintext leg never leaves the
    // surrounding OS (docs/design/decisions.md#a-secret-rides-only-tls).
    let compared = req.target.compared();
    let destination = compared.as_destination();
    let credentialed = state.controls.matches_any(&destination);
    let stays_on_host_loopback = state.is_mapped_host_loopback(&connect.host, backend)
        && state
            .controls
            .every_match_names_host(&destination, super::HOST_LOOPBACK_NAME);
    if !intercepted && credentialed && !stays_on_host_loopback {
        return Ok(refuse(
            "credential would attach on a plaintext request; refused — a secret must ride TLS",
            WorkloadResponse::refusal(403, b"credential not permitted on a plaintext request"),
        ));
    }

    // A body over the read limit streams only when nothing before the upstream needs it whole: a
    // credential (a SigV4 route hashes the payload), a backend re-route (which may sign it), and an
    // MCP server (whose frame is classified) all read `req.body`, so each keeps the limit. A
    // WebSocket handshake with a body never reaches here: the handshake check above refuses it.
    if let Some(streamed) = &streamed
        && let Some(reason) = unstreamable(mcp, backend.is_some(), credentialed)
    {
        return Ok(WorkloadResponse::refusal(
            400,
            format!(
                "request body length {} exceeds limit {} {reason}",
                streamed.len, state.config.response_limits.max_body_bytes
            )
            .as_bytes(),
        ));
    }
    // A frame to a remote MCP server is read below as UTF-8. A server that reads it in another
    // charset the request names could find another method or item in it, so that request is
    // refused first, as a frame the classifier cannot read is, whatever its body holds.
    if mcp && names_other_charset(&req.headers) {
        return Ok(refuse(
            &format!("MCP frame refused: {OTHER_CHARSET_REASON}"),
            WorkloadResponse::refusal(403, b"MCP frame refused"),
        ));
    }
    // The frame is also read as the bytes the request carries. A server that decodes them under
    // a `Content-Encoding` the request names could find another frame, so that request is
    // refused the same way.
    if mcp && crate::capability::content_encoding(&req.headers).is_some() {
        return Ok(refuse(
            &format!("MCP frame refused: {CONTENT_CODING_REASON}"),
            WorkloadResponse::refusal(403, b"MCP frame refused"),
        ));
    }
    // Remote MCP door: if this destination is a configured MCP server, classify the JSON-RPC frame
    // so the `mcp:call` gate can run alongside `http:request`. The `server` is config-assigned (the
    // matched host's name), never read from the body, so an agent cannot borrow another server's
    // identity. A frame the classifier refuses — unparseable, a batch, a client-sent response, or an
    // act frame naming no item — is fail-closed here, before the request is authorized or forwarded.
    // A protocol-floor frame (`ping`, `server/discover`) yields no target and stays a plain
    // `http:request`.
    let mcp_target: Option<(&str, McpTarget)> = match state.mcp_server_for(&connect.host) {
        Some(server) => match McpTarget::of_http_request(&req.body) {
            Ok(Some(target)) => Some((server, target)),
            Ok(None) => None,
            Err(error) => {
                return Ok(refuse(
                    &format!("MCP frame refused: {error}"),
                    WorkloadResponse::refusal(403, b"MCP frame refused"),
                ));
            }
        },
        None => None,
    };
    let canonical_body = match &mcp_target {
        Some((_, target)) if matches!(target.identity, McpTargetIdentity::Resource(_)) => {
            canonicalize_mcp_frame(&req.body)
        }
        _ => None,
    };
    let forwarded_bytes = canonical_body.as_ref().map_or(req.body.len(), Vec::len);
    // Policy decides the method of the request line, and a server can act on one that a header
    // names. So policy is asked first, without a record, whether it decides that method alike; the
    // request is refused where it does not, before a credential is attached, as an ambiguous path is.
    for (header, named) in methods_named_in_headers(&method, &req.headers) {
        let context = HttpPathContext {
            host: &connect.host,
            port: connect.port,
            method: &method,
            body_bytes: body_bytes(forwarded_bytes),
            intercepted,
            websocket,
        };
        let checked =
            state
                .effect_interceptor
                .check_http_method_in_header(context, &workload_path, &named);
        if let Err(error) = checked {
            let body =
                format!("policy depends on the request method, and {header} names another one");
            return Ok(refuse(
                &format!(
                    "{error}, and {header} names another one; refused — a server can act on the \
                     method a header names"
                ),
                WorkloadResponse::refusal(403, body.as_bytes()),
            ));
        }
    }
    let mut response_checks = match state.controls.prepare_http_request(
        &mut req,
        body_bytes(forwarded_bytes),
        intercepted,
        websocket,
        |context| state.effect_interceptor.check_ambiguous_http_path(context),
    ) {
        Ok(response_checks) => response_checks,
        Err(reason) => {
            return Ok(refuse(
                &reason,
                WorkloadResponse::refusal(403, b"blocked by egress control"),
            ));
        }
    };

    // A capability may annotate this allow — an advisory credential injection records that a secret
    // was attached against an absent or unrecognised placeholder. Journalled on the allow decision
    // below, so the injection is reconstructable (destination, reason, and requester correlation).
    let allow_reason = req.advisory_note.take().unwrap_or_default();

    // Serialize the fully mutated request before claiming its effect permit.
    // The target the upstream receives. A backend may prepend a path prefix, so the agent's
    // `/zen` leaves as `/github/zen`. This is the box's action: `workload_path` above (what policy
    // and audit judge) stays the agent's own path, and the credential match already ran on it. An
    // explicitly empty query is preserved through `originally_empty_query`.
    let backend_prefix = backend.map(|dial| dial.path_prefix.as_str()).unwrap_or("");
    if !backend_prefix.is_empty()
        && let Some(reason) = escapes_backend_prefix(&workload_path)
    {
        return Ok(refuse(
            &reason,
            WorkloadResponse::refusal(403, b"request path is not a valid address"),
        ));
    }
    let fwd_target = prefixed_target(backend_prefix, &req.target, originally_empty_query);
    if let Err(error) = revalidate(&method, &fwd_target, &req.headers) {
        return Ok(refuse(
            &error.to_string(),
            WorkloadResponse::refusal(error.http_status(), b"request authority rejected"),
        ));
    }
    // A re-route presents the backend host to the backend, AFTER the binding re-check above has
    // confirmed the workload named the original destination. The `Host` the workload sent is the
    // original (and stays the authorized, judged, and credential-matched identity); only the byte
    // that leaves for the backend names the backend, so the backend's own edge routes and validates
    // on its own name
    // (docs/design/decisions.md#a-re-routed-request-presents-the-backend-as-its-origin).
    if let Some(dial) = backend {
        req.headers.set("Host", backend_host_header(dial));
    }
    // The reply to an MCP frame is read by the policy: a tool call's into history, and a catalog
    // into the staged schema. Ask for it uncompressed; otherwise the workload could hide its own
    // reply from history, or fail a catalog's staging and leave a rule unenforced, by asking for a
    // compressed one.
    if mcp_target.is_some() {
        req.headers.set("Accept-Encoding", "identity");
    }

    let list_request = if mcp_target
        .as_ref()
        .is_some_and(|(_, target)| target.method() == "tools/list")
    {
        match parse_list_request(&req.body) {
            Ok(request) => Some(request),
            Err(reason) => {
                return Ok(refuse(
                    reason,
                    WorkloadResponse::refusal(403, b"MCP frame refused"),
                ));
            }
        }
    } else {
        None
    };

    let forwarded_body = canonical_body.map_or(Cow::Borrowed(req.body.as_slice()), Cow::Owned);
    // A re-routed request whose backend `auth` is `aws://` is SigV4-signed here, over the backend
    // host and the forwarded bytes — AFTER the `Host` rewrite and the phantom strip, so the signature
    // covers exactly what the backend receives
    // (docs/design/decisions.md#where-a-re-route-signs-a-backend-auth-of-aws). A backend with no
    // signing auth produces no edits. The mutations only set headers, so they touch fields disjoint
    // from the `forwarded_body` borrow of `req.body`.
    if let Some(dial) = backend {
        let original = credentials::Destination {
            host: &connect.host,
            port: connect.port,
            path: &workload_path,
        };
        match state.controls.backend_signature_mutations(
            &original,
            &method,
            req.headers.iter(),
            dial,
            &fwd_target,
            &forwarded_body,
        ) {
            Ok((mutations, redactors)) => {
                for mutation in mutations {
                    mutation.apply(&mut req.headers, &mut req.target);
                }
                // The backend can echo its signing credentials, so its response is scanned too.
                response_checks.extend(redactors);
            }
            Err(reason) => {
                return Ok(refuse(
                    &reason,
                    WorkloadResponse::refusal(403, b"blocked by egress control"),
                ));
            }
        }
    }
    let mcp_source = if mcp_target.is_some() {
        let session = match mcp_request_session(&req.headers) {
            Ok(session) => session,
            Err(reason) => {
                return Ok(refuse(
                    reason,
                    WorkloadResponse::refusal(403, b"MCP frame refused"),
                ));
            }
        };
        Some(McpSource {
            endpoint: mcp_endpoint(connect, backend, &method, &fwd_target, upstream_tls),
            session,
        })
    } else {
        None
    };
    let prepared_request = http1::write_request(
        &method,
        &fwd_target,
        &req.headers,
        body_bytes(forwarded_body.len()),
        websocket,
    )?;
    let request_attempt = EffectAttempt::HttpRequest {
        host: &connect.host,
        port: connect.port,
        method: &method,
        path: &workload_path,
        body_bytes: body_bytes(forwarded_body.len()),
        intercepted,
        websocket,
        mcp: mcp_target.as_ref().map(|(server, target)| {
            let server = *server;
            match &target.identity {
                McpTargetIdentity::Tool(tool) => McpFrame::ToolCall {
                    server,
                    tool: tool.as_str(),
                    arguments: target.arguments.as_str(),
                },
                McpTargetIdentity::Prompt(prompt) => McpFrame::PromptGet {
                    server,
                    prompt: prompt.as_str(),
                },
                McpTargetIdentity::Resource(uri) => McpFrame::ResourceRead {
                    server,
                    uri: uri.as_str(),
                },
                McpTargetIdentity::Method(method) => McpFrame::List {
                    server,
                    method: method.as_str(),
                },
            }
        }),
        mcp_source,
    };
    let mut request_permit = match claim_effect(state, &request_attempt) {
        Ok(permit) => permit,
        Err(error) => {
            let mcp_request = state.mcp_server_for(&connect.host).map(|_| &req.body[..]);
            return Ok(refuse(
                &format!("request effect interception failed: {error}"),
                interceptor_error(&error, mcp_request),
            ));
        }
    };
    let request = (method.as_str(), workload_path.as_str());
    emit_decision(
        state,
        connect,
        request,
        AuditDecision::Allow,
        &allow_reason,
        correlation.clone(),
    );
    // A tool call's reply goes to the request permit's observer once it has reached the workload.
    let reply_observer = mcp_target
        .as_ref()
        .filter(|(_, target)| target.method() == "tools/call")
        .and_then(|_| {
            let request_id = serde_json::from_slice::<serde_json::Value>(&req.body)
                .ok()
                .and_then(|request| request.get("id").map(ToString::to_string));
            request_permit.reply_observer(request_id.as_deref())
        });
    // The request permit follows the upstream exchange through its terminal response.
    let forwarded_body = match (streamed, forwarded_body) {
        (Some(streamed), _) => RequestBody::Streamed(streamed),
        (None, Cow::Owned(body)) => Zeroizing::new(body).into(),
        (None, Cow::Borrowed(_)) => Zeroizing::new(std::mem::take(&mut req.body)).into(),
    };
    let (outcome, response) = upstream
        .send(state, &method, prepared_request, forwarded_body, handshake)
        .await;
    let response = match response {
        Ok(response) => response,
        Err(error) => {
            request_permit.record_outcome(outcome).map_err(|_| {
                ProxyError::Io("recording upstream request outcome failed".to_string())
            })?;
            return Err(error);
        }
    };
    let relay = response.relay;
    let mut head = response.head;
    let mut body = response.body;
    body.track_request(request_permit, outcome)
        .map_err(|error| ProxyError::Io(error.to_string()))?;
    // Only the gateway claims a refusal, so a relayed response never carries the marker. An origin
    // that set it would otherwise make a permitted answer read as a denial, with its own first body
    // line as the reason.
    head.headers.remove(crate::PROXY_ORIGIN_HEADER);

    let controls = match response_checks.controls(head.status, &mut head.headers) {
        Ok(controls) => controls,
        // The request has been sent; the workload gets the rule that refused the response.
        Err(refusal) => return Ok(WorkloadResponse::refusal(403, refusal.body())),
    };
    if controls.requires_empty_body {
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|error| {
                let kind = crate::transport::socket::error_kind(&error);
                ProxyError::Io(format!("upstream body: {error}"))
                    .classified(crate::FailureCategory::of_kind(kind).mid_body())
            })?;
            if frame.data_ref().is_some_and(|data| !data.is_empty()) {
                return Ok(WorkloadResponse::refusal(
                    403,
                    b"response blocked by egress control",
                ));
            }
        }
    }
    let mut progress = Some(body.progress());
    let mut body = ResponseBody::streaming(body, controls.redactors);
    if let Some(observer) = reply_observer {
        body = body.observed(
            observer,
            state.config.response_limits.max_body_bytes,
            std::sync::Arc::clone(&state.reply_copies),
        );
    }

    // Lazy remote MCP discovery: on the workload's `tools/list` to a configured MCP server, stage
    // the response catalog into the authority so the server's per-tool actions reach runtime
    // (docs/design/decisions.md#remote-tool-schemas-are-discovered-at-runtime-in-memory).
    // Best-effort: a staging failure warns and the catalog still returns.
    if let Some((server, _)) = &mcp_target
        && let Some(source) = mcp_source
        && let Some(request) = &list_request
    {
        let captured = http1::collect(body, state.config.response_limits.max_body_bytes).await?;
        if let Err(error) = state.effect_interceptor.stage_mcp_catalog(
            server,
            McpListReply {
                endpoint: source.endpoint,
                request_id: &request.id,
                session: source.session,
                cursor: request.cursor.as_deref(),
                body: &captured,
            },
        ) {
            diagnostics::diag!(
                B0401,
                "staging remote MCP catalog for {server:?} failed: {error}"
            );
        }
        body = captured.into();
        progress = None;
    }

    // Claim release before the workload can receive any processed upstream bytes.
    let response_attempt = EffectAttempt::ResponseRelease {
        host: &connect.host,
        port: connect.port,
        method: &method,
        path: &workload_path,
        status: head.status,
    };
    let response_permit = match claim_effect(state, &response_attempt) {
        Ok(permit) => permit,
        Err(error) => return Ok(interceptor_error(&error, None)),
    };
    if relay.is_some() {
        head.headers.set("Upgrade", "websocket");
        head.headers.set("Connection", "Upgrade");
    }

    Ok(WorkloadResponse {
        status: head.status,
        reason: None,
        headers: head.headers,
        body,
        release: Some(response_permit),
        header_case: head.header_case,
        progress,
        relay,
    })
}

/// Run [`run_l7_legs`] for a plain-HTTP request; `origin_target` is its `/path?query`. When `backend`
/// re-routes the destination, the upstream leg dials the backend (with TLS when the backend scheme is
/// `https`), and `run_l7_legs` rewrites `Host` to the backend. `upgraded` marks a request to a host in
/// [`MitmConfig::upgrade_http`](super::MitmConfig::upgrade_http), whose upstream leg speaks TLS.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn forward_plain(
    upstream: TcpStream,
    backend: Option<&BackendDial>,
    connect: &ConnectRequest,
    parsed: http1::ParsedRequest,
    origin_target: String,
    upgraded: bool,
    state: &SharedState,
    correlation: RequestId,
    completion: &ResponseCompletion,
) -> Result<WorkloadResponse> {
    let (upstream_host, upstream_tls) = plain_upstream_leg(backend, &connect.host, upgraded);
    let upstream = make_upstream(upstream, upstream_host, upstream_tls, state, completion)?;
    let originally_empty_query = has_empty_query(&origin_target);
    let streamed = parsed.streamed;
    let parsed = http1::ParsedRequest {
        streamed: None,
        ..parsed
    };
    let mut req = intercepted_request(connect, &origin_target, parsed);

    // Bind the `Host` header to the URL authority the gateway judged. A plain-HTTP request carries its
    // destination twice — in the absolute-form request line and in `Host` — and the workload controls
    // both. The TLS path re-checks that they agree (`validate_request_binding`); the plain path has no
    // CONNECT authority to bind against, so it normalizes instead: rewrite `Host` to the URL host, so
    // the destination the box authorized is the one the upstream routes on (no vhost smuggling).
    //
    req.headers
        .set("Host", plain_host_header(connect, upgraded));

    run_l7_legs(
        connect,
        backend,
        (req, streamed),
        originally_empty_query,
        upstream,
        // The workload connection is plain HTTP, regardless of the backend scheme.
        false,
        upstream_tls,
        state,
        correlation,
        Handshake::None,
        |_method, _target, _headers| Ok(()),
    )
    .await
}

/// The host a plain-HTTP request's upstream leg presents, and whether that leg speaks TLS. A backend
/// decides both. Without one, an upgraded request speaks TLS to its own host, checked against the
/// gateway's upstream roots, and any other request forwards over plaintext.
fn plain_upstream_leg<'a>(
    backend: Option<&'a BackendDial>,
    host: &'a str,
    upgraded: bool,
) -> (&'a str, bool) {
    match backend {
        Some(dial) => (dial.host.as_str(), dial.tls),
        None => (host, upgraded),
    }
}

/// The `Host` a plain-HTTP request carries upstream: the authority the gateway judged, without the
/// port when it is the default of the upstream scheme.
///
/// Plain HTTP's only default is 80, so `http://host:443/` keeps `:443`: 443 is not the default
/// under the `http` scheme, and a dropped port would name a different authority than the one
/// authorized. An upgraded request goes upstream as `https` on 443, so its `Host` is the bare host.
fn plain_host_header(connect: &ConnectRequest, upgraded: bool) -> String {
    let default_port = if upgraded {
        super::connect::HTTPS_PORT
    } else {
        super::connect::HTTP_PORT
    };
    if connect.port == default_port {
        connect.host.clone()
    } else {
        format!("{}:{}", connect.host, connect.port)
    }
}

/// Why a body over the read limit cannot stream to this destination, or `None` when it can.
fn unstreamable(mcp: bool, backend: bool, credential: bool) -> Option<&'static str> {
    if mcp {
        Some("for an MCP server, whose frames the gateway reads whole")
    } else if backend {
        Some("for a re-routed destination, which may sign the body")
    } else if credential {
        Some("for a destination with a credential, which may sign the body")
    } else {
        None
    }
}

/// The boundary request for `parsed`, sent to `connect` with the origin-form `target`.
fn intercepted_request(
    connect: &ConnectRequest,
    target: &str,
    parsed: http1::ParsedRequest,
) -> InterceptedRequest {
    let (path, query) = split_target(target);
    InterceptedRequest {
        target: Target {
            host: connect.host.clone(),
            port: connect.port,
            path,
            query,
        },
        method: parsed.method,
        headers: parsed.headers,
        body: parsed.body,
        advisory_note: None,
    }
}

/// The response to the workload: a gateway diagnostic, or the governed response.
pub(crate) struct WorkloadResponse {
    pub(crate) status: u16,
    /// A reason phrase in place of the standard one.
    pub(crate) reason: Option<&'static str>,
    pub(crate) headers: HeaderMap,
    pub(crate) body: ResponseBody,
    /// The claimed release of a governed response, recorded once hyper has written it.
    pub(crate) release: Option<ClaimedEffectPermit>,
    /// The upstream's header case. Without it, hyper writes header names in lowercase.
    pub(crate) header_case: hyper::http::Extensions,
    pub(crate) progress: Option<ResponseProgress>,
    pub(crate) relay: Option<websocket::Relay>,
}

impl WorkloadResponse {
    /// A refusal the gateway originates.
    pub(crate) fn refusal(status: u16, body: &[u8]) -> Self {
        Self::originated(status, crate::PROXY_ORIGIN_VALUE, body)
    }

    /// A failure the gateway originates, for a request it did not refuse but could not complete.
    pub(crate) fn failure(status: u16, body: &[u8]) -> Self {
        Self::originated(status, crate::PROXY_FAILURE_VALUE, body)
    }

    /// A response the gateway originates, marked `origin`, outside the response-release lifecycle.
    fn originated(status: u16, origin: &str, body: &[u8]) -> Self {
        Self {
            reason: None,
            headers: proxy_originated_headers(origin),
            body: body.to_vec().into(),
            ..Self::bare(status)
        }
    }

    /// A proxy-level refusal with no body, with the gateway's lowercase reason phrase.
    pub(crate) fn bare(status: u16) -> Self {
        let reason = match status {
            400 => Some("bad request"),
            407 => Some("proxy authentication required"),
            502 => Some("bad gateway"),
            _ => None,
        };
        Self {
            status,
            reason,
            headers: HeaderMap::new(),
            body: Vec::new().into(),
            release: None,
            header_case: hyper::http::Extensions::new(),
            progress: None,
            relay: None,
        }
    }

    /// The challenge that answers a caller without this box's proxy credentials.
    pub(crate) fn proxy_authentication_required() -> Self {
        let mut headers = HeaderMap::new();
        headers.set("proxy-authenticate", r#"Basic realm="strands-box""#);
        Self {
            headers,
            ..Self::bare(407)
        }
    }

    /// The CONNECT acknowledgement: the tunnel is open.
    pub(crate) fn connected() -> Self {
        Self {
            reason: Some("Connection Established"),
            ..Self::bare(200)
        }
    }
}

/// Claim one effect from the authorization authority.
fn claim_effect(
    state: &SharedState,
    attempt: &EffectAttempt<'_>,
) -> io::Result<ClaimedEffectPermit> {
    state
        .effect_interceptor
        .intercept(attempt)
        .map(ClaimedEffectPermit::new)
}

/// The response to an effect refusal or a static interceptor failure.
pub(super) fn interceptor_error(error: &io::Error, mcp_request: Option<&[u8]>) -> WorkloadResponse {
    if error.kind() != io::ErrorKind::PermissionDenied {
        let word = crate::FailureCategory::CouldNotComplete.word();
        return WorkloadResponse::failure(502, word.as_bytes());
    }
    let message = super::diagnostic::denial_message(error);
    if let Some(response) = mcp_request.and_then(|request| mcp_denial_response(request, &message)) {
        let mut refusal = WorkloadResponse::refusal(403, response.as_bytes());
        refusal
            .headers
            .set("Content-Type", "application/json".to_string());
        refusal
    } else {
        WorkloadResponse::refusal(403, message.as_bytes())
    }
}

/// The headers every response the gateway originates carries, and no relayed response does.
fn proxy_originated_headers(origin: &str) -> crate::boundary::HeaderMap {
    let mut headers = crate::boundary::HeaderMap::new();
    headers.set(crate::PROXY_ORIGIN_HEADER, origin.to_string());
    headers
}

/// Emit one final egress decision about `request`, its method and path, on `connect`.
pub(crate) fn emit_decision(
    state: &SharedState,
    connect: &ConnectRequest,
    (method, path): (&str, &str),
    decision: AuditDecision,
    reason: &str,
    correlation: RequestId,
) {
    state.emitter.emit(EgressDecision {
        host: connect.host.clone(),
        port: connect.port,
        method: method.to_string(),
        path: path.to_string(),
        decision,
        reason: reason.to_string(),
        correlation,
    });
}

/// The request headers that some servers read the method from, in place of the request line.
const METHOD_HEADERS: [&str; 3] = [
    "X-HTTP-Method-Override",
    "X-HTTP-Method",
    "X-Method-Override",
];

/// Each method other than `method` that one of [`METHOD_HEADERS`] in `headers` names, in upper case, with that header.
fn methods_named_in_headers(method: &str, headers: &HeaderMap) -> Vec<(&'static str, String)> {
    let mut named = Vec::new();
    for (name, value) in headers.iter() {
        let Some(header) = METHOD_HEADERS
            .into_iter()
            .find(|header| is_spelling_of(name, header))
        else {
            continue;
        };
        // A server can read a list as any of its parts and can drop what stands around a method,
        // such as quotes or a parameter, so each run of token characters is a method the header
        // names.
        for part in value.split(|written: char| !is_token_char(written)) {
            let part = part.to_ascii_uppercase();
            if !part.is_empty()
                && !part.eq_ignore_ascii_case(method)
                && !named.contains(&(header, part.clone()))
            {
                named.push((header, part));
            }
        }
    }
    named
}

/// Whether `written` can be part of a method: a letter, a digit, or one of the marks a token
/// may hold.
fn is_token_char(written: char) -> bool {
    written.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(written)
}

/// Whether `name` is `header` in any letter case, counting `_` as the `-` that some servers read
/// it as.
fn is_spelling_of(name: &str, header: &str) -> bool {
    name.len() == header.len()
        && name.bytes().zip(header.bytes()).all(|(written, expected)| {
            written.eq_ignore_ascii_case(&expected) || (written == b'_' && expected == b'-')
        })
}

/// Record the denial of `request` on `connect`, and return `refusal`, the response that answers it.
pub(crate) fn deny(
    state: &SharedState,
    connect: &ConnectRequest,
    request: (&str, &str),
    reason: &str,
    correlation: RequestId,
    refusal: WorkloadResponse,
) -> WorkloadResponse {
    emit_decision(
        state,
        connect,
        request,
        AuditDecision::Deny,
        reason,
        correlation,
    );
    refusal
}

/// The RFC 3986 normal form of an origin-form request path, `/` when it is empty, or why it is refused.
fn canonicalize_request_path(path: &str) -> std::result::Result<String, String> {
    let normal = normalize_path(path)?;
    Ok(if normal.is_empty() {
        "/".to_string()
    } else {
        normal
    })
}

struct ListRequest {
    id: String,
    cursor: Option<String>,
}

fn parse_list_request(body: &[u8]) -> std::result::Result<ListRequest, &'static str> {
    let request: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| "MCP tools/list request is invalid JSON")?;
    let object = request
        .as_object()
        .ok_or("MCP tools/list request must be an object")?;
    if object.get("jsonrpc").and_then(serde_json::Value::as_str) != Some("2.0") {
        return Err("MCP tools/list request must name JSON-RPC version 2.0");
    }
    let id = object
        .get("id")
        .filter(|id| id.is_string() || id.is_i64() || id.is_u64())
        .ok_or("MCP tools/list request must carry a string or integer identifier")?
        .to_string();
    let cursor = match object.get("params") {
        None => None,
        Some(serde_json::Value::Object(params)) => match params.get("cursor") {
            None => None,
            Some(serde_json::Value::String(cursor)) => Some(cursor.clone()),
            Some(_) => return Err("MCP tools/list cursor must be a string"),
        },
        Some(_) => return Err("MCP tools/list params must be an object"),
    };
    Ok(ListRequest { id, cursor })
}

/// Why an MCP request whose `Content-Type` names a charset other than UTF-8 is refused, in fixed
/// words: the name is the workload's text, and stays out of the reason.
const OTHER_CHARSET_REASON: &str = "an MCP request whose Content-Type names a charset other than \
     UTF-8 is refused: the box reads the body as UTF-8 and a server could read it as another \
     message, so the box cannot judge it";

/// Why an MCP request that names a `Content-Encoding` other than `identity` is refused, in fixed
/// words: the name is the workload's text, and stays out of the reason.
const CONTENT_CODING_REASON: &str = "an MCP request that names a Content-Encoding other than \
     identity is refused: the box reads the body as it is sent and a server could decode it into \
     another message, so the box cannot judge it";

/// Whether any `Content-Type` header of a request names a charset other than UTF-8.
fn names_other_charset(headers: &HeaderMap) -> bool {
    headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .flat_map(|(_, value)| crate::charset::named_in(value))
        .any(|charset| !crate::charset::is_utf8(charset))
}

fn mcp_request_session(headers: &HeaderMap) -> std::result::Result<Option<&str>, &'static str> {
    let mut values = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("mcp-session-id"))
        .map(|(_, value)| value);
    let session = values.next();
    if values.next().is_some() {
        return Err("MCP request must carry at most one session identifier");
    }
    if session.is_some_and(|value| {
        value.is_empty() || !value.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
    }) {
        return Err("MCP session identifier must contain visible ASCII characters");
    }
    Ok(session)
}

fn mcp_endpoint(
    connect: &ConnectRequest,
    backend: Option<&BackendDial>,
    method: &str,
    forwarded_target: &str,
    upstream_tls: bool,
) -> [u8; 32] {
    let (host, port) = backend.map_or((connect.host.as_str(), connect.port), |dial| {
        (dial.host.as_str(), dial.port)
    });
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    context.update(b"strands-box/mcp-endpoint/v1");
    context.update(&[u8::from(upstream_tls)]);
    context.update(&port.to_be_bytes());
    for value in [
        method.as_bytes(),
        host.as_bytes(),
        forwarded_target.as_bytes(),
    ] {
        context.update(&(value.len() as u64).to_be_bytes());
        context.update(value);
    }
    let digest = context.finish();
    let mut endpoint = [0; 32];
    endpoint.copy_from_slice(digest.as_ref());
    endpoint
}

/// Why a canonical path could resolve outside a backend path prefix, or `None` when it cannot.
fn escapes_backend_prefix(path: &str) -> Option<String> {
    let non_ascii = || {
        path.split('%')
            .skip(1)
            .any(|escape| escape.as_bytes().first() >= Some(&b'8'))
            .then_some("an encoded non-ASCII octet, which a server can decode to a separator")
    };
    let spelling = ambiguous_split(path).or_else(non_ascii)?;
    Some(format!(
        "a re-routed path under a backend prefix may not carry {spelling}: the backend could \
         resolve it outside the prefix"
    ))
}

pub(crate) fn judged_path(target: &str) -> String {
    let (path, _) = split_target(target);
    canonicalize_request_path(&path).map_or(path, |canonical| compared_path(&canonical))
}

/// Split an origin-form request target into `(path, query)`.
fn split_target(target: &str) -> (String, String) {
    match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.to_string(), String::new()),
    }
}

/// Keep an explicitly empty query distinct from an absent query before [`split_target`] runs.
fn has_empty_query(target: &str) -> bool {
    target
        .split_once('?')
        .is_some_and(|(_, query)| query.is_empty())
}

/// The origin-form target the upstream receives, with a backend path `prefix` prepended. An empty
/// `prefix` forwards the agent's target unchanged; otherwise `/zen` becomes `/github/zen`. A target
/// that is not origin-form (the `*` of `OPTIONS *`) takes no prefix, because a prefix only composes
/// with a path. `originally_empty_query` preserves an explicitly empty query through the rebuild.
fn prefixed_target(prefix: &str, target: &Target, originally_empty_query: bool) -> String {
    let origin = reconstruct_target(target, originally_empty_query);
    if prefix.is_empty() || !origin.starts_with('/') {
        origin
    } else {
        format!("{prefix}{origin}")
    }
}

/// Reconstruct the origin-form target (`path[?query]`) from a (possibly mutated) [`Target`].
fn reconstruct_target(target: &Target, originally_empty_query: bool) -> String {
    if !target.query.is_empty() {
        format!("{}?{}", target.path, target.query)
    } else if originally_empty_query && !target.path.contains('?') {
        // Preserve the workload's empty delimiter, including across header or path edits. A path
        // rewrite can itself supply a query; do not append a second delimiter to that replacement.
        // Stripping the last parameter from an originally nonempty query still removes its `?`.
        format!("{}?", target.path)
    } else {
        target.path.clone()
    }
}

/// Require the inner HTTP request to name the authority admitted by CONNECT.
fn validate_request_binding(
    connect: &ConnectRequest,
    method: &str,
    target: &str,
    headers: &HeaderMap,
) -> Result<()> {
    if target == "*" {
        if !method.eq_ignore_ascii_case("OPTIONS") {
            return Err(ProxyError::ControlDenied(
                "asterisk-form request target is only valid for OPTIONS".to_string(),
            ));
        }
    } else if !target.starts_with('/') || target.starts_with("//") {
        return Err(ProxyError::ControlDenied(
            "intercepted TLS requires an origin-form request target".to_string(),
        ));
    }

    let mut hosts = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("host"));
    let Some((_, host_value)) = hosts.next() else {
        return Err(ProxyError::ControlDenied(
            "intercepted HTTP/1 request is missing Host".to_string(),
        ));
    };
    if hosts.next().is_some() || host_value.contains(',') {
        return Err(ProxyError::ControlDenied(
            "intercepted HTTP/1 request has multiple Host authorities".to_string(),
        ));
    }

    let Some((host, port)) = parse_authority(host_value, Some(443)) else {
        return Err(ProxyError::ControlDenied(
            "intercepted HTTP/1 request has a malformed Host authority".to_string(),
        ));
    };
    if port != connect.port || !same_host(&host, &connect.host) {
        return Err(ProxyError::ControlDenied(
            "intercepted HTTP/1 Host does not match CONNECT authority".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sent_headers(pairs: &[(&str, &str)]) -> HeaderMap {
        HeaderMap::from_pairs(
            pairs
                .iter()
                .map(|(name, value)| ((*name).to_string(), (*value).to_string())),
        )
    }

    fn named(method: &str, pairs: &[(&str, &str)]) -> Vec<(&'static str, String)> {
        methods_named_in_headers(method, &sent_headers(pairs))
    }

    #[test]
    fn a_method_that_a_header_names_is_found_in_each_spelling_of_the_header() {
        for (name, header) in [
            ("X-HTTP-Method-Override", "X-HTTP-Method-Override"),
            ("x-http-method-override", "X-HTTP-Method-Override"),
            ("X_HTTP_METHOD_OVERRIDE", "X-HTTP-Method-Override"),
            ("X-Http_Method-override", "X-HTTP-Method-Override"),
            ("X-HTTP-Method", "X-HTTP-Method"),
            ("x_http_method", "X-HTTP-Method"),
            ("X-Method-Override", "X-Method-Override"),
            ("x-METHOD_override", "X-Method-Override"),
        ] {
            let sent = [("Accept", "*/*"), (name, "DELETE")];
            assert_eq!(
                named("POST", &sent),
                [(header, "DELETE".to_string())],
                "{name}"
            );
            assert_eq!(named("DELETE", &sent), [], "{name}");
            assert_eq!(named("delete", &sent), [], "{name}");
        }
    }

    #[test]
    fn a_method_that_a_header_names_is_read_in_upper_case_from_each_part_of_the_value() {
        let name = "X-HTTP-Method-Override";
        for same in [
            "POST",
            "post",
            "Post",
            " POST",
            "POST\t",
            "POST,post",
            "",
            " ",
            ",",
        ] {
            assert_eq!(named("POST", &[(name, same)]), [], "{same:?}");
        }
        for (value, methods) in [
            ("delete", vec!["DELETE"]),
            ("Delete", vec!["DELETE"]),
            ("POS", vec!["POS"]),
            ("POSTS", vec!["POSTS"]),
            ("POST, DELETE", vec!["DELETE"]),
            ("DELETE,PUT", vec!["DELETE", "PUT"]),
            ("put\tPOST delete", vec!["PUT", "DELETE"]),
            ("DELETE, delete", vec!["DELETE"]),
            ("\"DELETE\"", vec!["DELETE"]),
            ("(DELETE)", vec!["DELETE"]),
            ("DELETE;q=1", vec!["DELETE", "Q", "1"]),
            ("DELETE/1", vec!["DELETE", "1"]),
            ("DELETE\u{a0}", vec!["DELETE"]),
            ("M-SEARCH", vec!["M-SEARCH"]),
        ] {
            let expected: Vec<_> = methods
                .into_iter()
                .map(|method| (name, method.to_string()))
                .collect();
            assert_eq!(named("POST", &[(name, value)]), expected, "{value:?}");
        }
    }

    #[test]
    fn each_header_that_names_another_method_is_reported_in_the_order_sent() {
        let sent = [
            ("X-Method-Override", "POST"),
            ("X-HTTP-Method", "PUT"),
            ("X-HTTP-Method-Override", "DELETE"),
            ("x-http-method", "put"),
            ("X-HTTP-Method-Override", "PUT"),
        ];
        assert_eq!(
            named("POST", &sent),
            [
                ("X-HTTP-Method", "PUT".to_string()),
                ("X-HTTP-Method-Override", "DELETE".to_string()),
                ("X-HTTP-Method-Override", "PUT".to_string()),
            ]
        );
        assert_eq!(named("POST", &[]), []);
    }

    #[test]
    fn a_name_that_only_resembles_one_of_the_headers_is_not_read() {
        for name in [
            "X-HTTP-Method-Overrid",
            "X-HTTP-Method-Overrides",
            "X-HTTP-Method-Overridf",
            "XHTTP-Method-Override",
            "X-HTTP-Method Override",
            "X-HTTP-Method.Override",
            "X-HTTP-Methods",
            "X-Method",
            "Method-Override",
            "X--Method-Override",
        ] {
            assert_eq!(named("POST", &[(name, "DELETE")]), [], "{name}");
        }
    }

    #[test]
    fn catalog_endpoint_identity_separates_scheme_authority_path_and_query() {
        let connection = connect("tools.example", 443);
        let target = "/mcp?tenant=one";
        let identity = mcp_endpoint(&connection, None, "POST", target, true);
        assert_eq!(
            identity,
            mcp_endpoint(&connection, None, "POST", target, true)
        );
        assert_ne!(
            identity,
            mcp_endpoint(&connection, None, "POST", target, false)
        );
        assert_ne!(
            identity,
            mcp_endpoint(&connection, None, "GET", target, true)
        );
        assert_ne!(
            identity,
            mcp_endpoint(&connect("other.example", 443), None, "POST", target, true)
        );
        assert_ne!(
            identity,
            mcp_endpoint(&connect("tools.example", 8443), None, "POST", target, true)
        );
        for other in ["/other?tenant=one", "/mcp?tenant=two", "/mc?ptenant=one"] {
            assert_ne!(
                identity,
                mcp_endpoint(&connection, None, "POST", other, true)
            );
        }
        assert_ne!(
            mcp_endpoint(&connection, None, "POST", "/mcp", true),
            mcp_endpoint(&connection, None, "POST", "/mcp?", true)
        );
    }

    #[test]
    fn list_requests_retain_identifier_type_and_cursor() {
        for (id, expected) in [
            (serde_json::json!(1), "1"),
            (serde_json::json!("1"), "\"1\""),
        ] {
            let body = serde_json::json!({"jsonrpc":"2.0", "id":id, "method":"tools/list", "params":{"cursor":"next"}});
            let request = parse_list_request(&serde_json::to_vec(&body).unwrap()).unwrap();
            assert_eq!(request.id, expected);
            assert_eq!(request.cursor.as_deref(), Some("next"));
        }
        let request =
            parse_list_request(br#"{"jsonrpc":"2.0","id":7,"method":"tools/list"}"#).unwrap();
        assert!(request.cursor.is_none());
    }

    #[test]
    fn malformed_list_requests_cannot_become_catalog_discovery() {
        for body in [
            serde_json::json!({"id":1,"method":"tools/list"}),
            serde_json::json!({"jsonrpc":"1.0","id":1,"method":"tools/list"}),
            serde_json::json!({"jsonrpc":"2.0","method":"tools/list"}),
            serde_json::json!({"jsonrpc":"2.0","id":null,"method":"tools/list"}),
            serde_json::json!({"jsonrpc":"2.0","id":true,"method":"tools/list"}),
            serde_json::json!({"jsonrpc":"2.0","id":[],"method":"tools/list"}),
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":null}),
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":null}}),
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":1}}),
        ] {
            assert!(
                parse_list_request(&serde_json::to_vec(&body).unwrap()).is_err(),
                "{body}"
            );
        }
    }

    #[test]
    fn mcp_session_identity_refuses_ambiguous_or_invalid_headers() {
        assert_eq!(mcp_request_session(&HeaderMap::new()).unwrap(), None);
        let valid =
            HeaderMap::from_pairs([("Mcp-Session-Id".to_string(), "opaque-value".to_string())]);
        assert_eq!(mcp_request_session(&valid).unwrap(), Some("opaque-value"));
        for value in ["", "with space", "with\tcontrol", "café"] {
            let headers =
                HeaderMap::from_pairs([("Mcp-Session-Id".to_string(), value.to_string())]);
            assert!(mcp_request_session(&headers).is_err());
        }
        let duplicate = HeaderMap::from_pairs([
            ("Mcp-Session-Id".to_string(), "first".to_string()),
            ("mcp-session-id".to_string(), "second".to_string()),
        ]);
        assert!(mcp_request_session(&duplicate).is_err());
    }

    /// A charset other than UTF-8 is found in any `Content-Type` header, under any letter case of
    /// the header's name, and a header of another name is not read.
    #[test]
    fn a_charset_other_than_utf8_is_found_in_every_content_type() {
        let headers = |pairs: &[(&str, &str)]| {
            HeaderMap::from_pairs(
                pairs
                    .iter()
                    .map(|(name, value)| (name.to_string(), value.to_string())),
            )
        };
        for other in [
            &[("Content-Type", "application/json; charset=utf-7")][..],
            &[("content-type", "application/json; charset=utf-7")],
            &[("CONTENT-TYPE", "text/plain;charset=\"ISO-8859-1\"")],
            &[(
                "Content-Type",
                "application/json; charset=utf-8; charset=utf-7",
            )],
            &[("Content-Type", "application/json; charset=utf-8,utf-7")],
            &[
                ("Content-Type", "application/json; charset=utf-8"),
                ("Accept", "application/json"),
                ("content-type", "application/json; charset=utf-16"),
            ],
        ] {
            assert!(names_other_charset(&headers(other)), "{other:?}");
        }
        for utf8 in [
            &[][..],
            &[("Content-Type", "application/json")],
            &[("Content-Type", "application/json; charset=utf-8")],
            &[("Content-Type", "application/json; charset=\"UTF8\"")],
            &[("Content-Type", "application/json; charset=")],
            &[
                ("Content-Type", "application/json; charset=utf-8"),
                ("content-type", "application/json; charset=utf8"),
            ],
            &[
                ("Content-Type", "application/json"),
                ("Accept", "application/json; charset=utf-7"),
                ("Accept-Charset", "utf-7"),
                ("X-Content-Type", "application/json; charset=utf-7"),
            ],
        ] {
            assert!(!names_other_charset(&headers(utf8)), "{utf8:?}");
        }
    }

    /// An upgraded request speaks TLS to its own host; a backend still decides the leg.
    #[test]
    fn an_upgraded_plain_request_speaks_tls_to_its_own_host() {
        assert_eq!(
            plain_upstream_leg(None, "static.rust-lang.org", true),
            ("static.rust-lang.org", true)
        );
        assert_eq!(
            plain_upstream_leg(None, "example.com", false),
            ("example.com", false),
            "a request that is not upgraded forwards over plaintext, as before"
        );
        let dial = BackendDial {
            host: "gw.example.com".to_string(),
            port: 8080,
            tls: false,
            path_prefix: String::new(),
        };
        assert_eq!(
            plain_upstream_leg(Some(&dial), "static.rust-lang.org", true),
            ("gw.example.com", false),
            "a backend of the upgraded destination decides the leg, as for a CONNECT to it"
        );
    }

    /// The plain-HTTP `Host` omits only the upstream scheme's default port.
    #[test]
    fn a_plain_host_header_omits_the_upstream_schemes_default_port() {
        let to = |port| ConnectRequest {
            host: "static.rust-lang.org".to_string(),
            port,
        };
        assert_eq!(plain_host_header(&to(80), false), "static.rust-lang.org");
        assert_eq!(
            plain_host_header(&to(443), false),
            "static.rust-lang.org:443",
            "`http://host:443/` keeps its port, because 443 is not plain HTTP's default"
        );
        assert_eq!(
            plain_host_header(&to(8080), false),
            "static.rust-lang.org:8080"
        );
        assert_eq!(
            plain_host_header(&to(443), true),
            "static.rust-lang.org",
            "an upgraded request goes upstream as https on 443, so its Host is the bare host"
        );
    }

    #[test]
    fn a_path_a_backend_could_fold_out_of_its_prefix_is_refused() {
        for path in [
            "/..;/admin",
            "/..;x/admin",
            "/a;b",
            "/.../admin",
            "/..../admin",
            "/a/...",
            "/..%20/admin",
            "/.%20./admin",
            "/...%20/admin",
            "/%20../admin",
            "/%252e%252e/admin",
            "/a%252Fb",
            "/a%255Cb",
            "/a%2Fb",
            "/a%5cb",
            "/a%C0%AFb",
            "/a%00b",
            "/a%09b",
            "/a%7Fb",
            "/..%3B/admin",
            "/..%3F/admin",
            "/..%23/admin",
            "/a/..b/c",
            "/..::$INDEX_ALLOCATION/x",
            "/..%3A%3A$INDEX_ALLOCATION/x",
            "/..+/x",
            "/..%2B/x",
            "/..~/x",
            "/..,/x",
            "/%2E%2Ex/admin",
            "/+..+/x",
            "/%2B../x",
            "/%2b../x",
            "/+../x",
            "/%20+%2B../x",
        ] {
            let canonical = canonicalize_request_path(path);
            assert!(
                escapes_backend_prefix(&canonical).is_some(),
                "{path:?} canonicalizes to {canonical:?}"
            );
        }
    }

    #[test]
    fn a_path_that_stays_under_a_backend_prefix_passes() {
        for path in [
            "/model/a.b-v1%3A0/converse",
            "/a.b/c",
            "/v1.2/x",
            "/.hidden/x",
            "/a..b/c",
            "/a/b../c",
            "/.a.b/c",
            "/a+b/c",
            "/+/x",
            "/+.hidden/x",
            "/repos/o/r/contents/docs/My%20File.md",
            "/v1.0/me/drive/root:/My%20Documents/a.docx:/content",
            "/.%20/x",
            "/",
        ] {
            let canonical = canonicalize_request_path(path);
            assert_eq!(
                escapes_backend_prefix(&canonical),
                None,
                "{path:?} canonicalizes to {canonical:?}"
            );
        }
    }

    /// A backend path prefix is prepended to the agent's path; an empty prefix forwards unchanged.
    #[test]
    fn prefixed_target_prepends_the_backend_prefix() {
        let mut t = Target::new("api.github.com".to_string(), 443);
        t.path = "/zen".to_string();
        assert_eq!(prefixed_target("/github", &t, false), "/github/zen");
        assert_eq!(prefixed_target("", &t, false), "/zen");

        // The query rides along after the joined path.
        t.path = "/search".to_string();
        t.query = "q=rust".to_string();
        assert_eq!(
            prefixed_target("/github", &t, false),
            "/github/search?q=rust"
        );

        // A root request under a prefix keeps one slash from the agent path.
        t.path = "/".to_string();
        t.query = String::new();
        assert_eq!(prefixed_target("/github", &t, false), "/github/");

        // An `OPTIONS *` asterisk-form target is not origin-form, so a prefix does not compose with
        // it: forward `*` unchanged rather than the malformed `/github*`.
        t.path = "*".to_string();
        t.query = String::new();
        assert_eq!(prefixed_target("/github", &t, false), "*");
    }

    /// The backend `Host` header omits the scheme's default port and keeps any other.
    #[test]
    fn backend_host_header_omits_the_default_port() {
        let dial = |host: &str, port, tls| BackendDial {
            host: host.to_string(),
            port,
            tls,
            path_prefix: String::new(),
        };
        assert_eq!(
            backend_host_header(&dial("gw.example.com", 443, true)),
            "gw.example.com"
        );
        assert_eq!(
            backend_host_header(&dial("gw.example.com", 8443, true)),
            "gw.example.com:8443"
        );
        assert_eq!(
            backend_host_header(&dial("gw.example.com", 80, false)),
            "gw.example.com"
        );
        assert_eq!(
            backend_host_header(&dial("gw.example.com", 8080, false)),
            "gw.example.com:8080"
        );
        // A TLS backend on port 80 is not the default for https, so the port is kept.
        assert_eq!(
            backend_host_header(&dial("gw.example.com", 80, true)),
            "gw.example.com:80"
        );
    }

    /// **A gateway-originated response carries the marker.** The client turns the marker into an
    /// error, so a refusal or a failure this gateway writes must name itself, and say which it is.
    #[test]
    fn a_gateway_response_carries_the_marker() {
        for (error, origin) in [
            (
                io::Error::new(io::ErrorKind::PermissionDenied, "refused"),
                crate::PROXY_ORIGIN_VALUE,
            ),
            (io::Error::other("unavailable"), crate::PROXY_FAILURE_VALUE),
        ] {
            let response = interceptor_error(&error, None);
            assert_eq!(
                response.headers.get(crate::PROXY_ORIGIN_HEADER),
                Some(origin),
                "{error}"
            );
        }
    }

    #[test]
    fn interceptor_diagnostics_bound_and_escape_denials_without_exposing_failures() {
        let frame = br#"{"jsonrpc":"2.0","id":7,"method":"tools/list"}"#;
        for request in [None, Some(frame.as_slice())] {
            let error = io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refused\n\u{1b}\u{202e}{}", "🦀".repeat(5000)),
            );
            let response = interceptor_error(&error, request);
            assert_eq!(response.status, 403);
            let bytes = crate::transport::socket::block_on(http1::collect(response.body, 16384))
                .unwrap()
                .unwrap();
            let body = std::str::from_utf8(&bytes).unwrap();
            let decoded: serde_json::Value;
            let message = if request.is_some() {
                decoded = serde_json::from_str(body).unwrap();
                decoded["error"]["message"].as_str().unwrap()
            } else {
                body
            };
            assert!(message.starts_with(r"refused\n\u{1b}\u{202e}"));
            assert!(message.ends_with("..."));
            assert!(message.len() <= 8192);
            assert!(!message.chars().any(char::is_control));
            assert!(!message.contains('\u{202e}'));

            let response = interceptor_error(&io::Error::other("private backend failure"), request);
            assert_eq!(response.status, 502);
            let bytes = crate::transport::socket::block_on(http1::collect(response.body, 16384))
                .unwrap()
                .unwrap();
            assert_eq!(
                bytes,
                crate::FailureCategory::CouldNotComplete.word().as_bytes()
            );
        }
    }

    /// FIX B (finding 1): the judged path is percent-decoded (unreserved only) so `/%61dmin` cannot
    /// dodge a `forbid "/admin*"` while the origin routes to `/admin`.
    #[test]
    fn canonicalize_decodes_unreserved_percent_escapes() {
        assert_eq!(canonicalize_request_path("/%61dmin"), "/admin");
        assert_eq!(canonicalize_request_path("/%61%64min"), "/admin");
    }

    /// The canonical path of a spelling the test expects to be valid.
    fn canonicalize_request_path(path: &str) -> String {
        super::canonicalize_request_path(path).unwrap()
    }

    #[test]
    fn canonicalize_request_path_is_idempotent() {
        for spelling in crate::mcp::generated_spellings() {
            for path in [spelling.clone(), format!("/{spelling}")] {
                if let Ok(once) = super::canonicalize_request_path(&path) {
                    assert_eq!(
                        super::canonicalize_request_path(&once),
                        Ok(once.clone()),
                        "{path:?}"
                    );
                }
            }
        }
    }

    /// The compared path is its own compared and canonical form, and servers split it where they
    /// split the path that is sent.
    #[test]
    fn a_compared_path_is_stable_and_splits_as_the_forwarded_path_does() {
        for spelling in crate::mcp::generated_spellings() {
            if let Ok(forwarded) = super::canonicalize_request_path(&format!("/{spelling}")) {
                let compared = compared_path(&forwarded);
                assert_eq!(compared_path(&compared), compared, "{forwarded:?}");
                assert_eq!(canonicalize_request_path(&compared), compared);
                assert_eq!(
                    escapes_backend_prefix(&compared),
                    escapes_backend_prefix(&forwarded),
                    "{forwarded:?}"
                );
            }
        }
    }

    #[test]
    fn a_path_that_is_not_rfc_3986_is_refused() {
        for path in ["/%", "/%4", "/%zz", "/a%%41", "/a#b", "/a b", "/\u{e9}"] {
            assert!(super::canonicalize_request_path(path).is_err(), "{path:?}");
        }
    }

    /// FIX B: dot-segments are removed, so `/tmp/../etc/passwd` cannot dodge a `forbid` on `/etc/*`.
    #[test]
    fn canonicalize_removes_dot_segments() {
        assert_eq!(
            canonicalize_request_path("/tmp/../etc/passwd"),
            "/etc/passwd"
        );
        assert_eq!(canonicalize_request_path("/a/./b"), "/a/b");
        assert_eq!(canonicalize_request_path("/a/b/../../c"), "/c");
    }

    /// FIX B: a reserved octet stays encoded — `%2F` must NOT become `/`, or segment structure would
    /// change and open a different gap.
    #[test]
    fn canonicalize_keeps_reserved_octets_encoded() {
        assert_eq!(canonicalize_request_path("/a%2Fb"), "/a%2Fb");
        // hex is normalized to uppercase, but the octet stays encoded.
        assert_eq!(canonicalize_request_path("/a%2fb"), "/a%2Fb");
    }

    /// FIX B: canonicalization is path-only; the query rides through `split_target`/`reconstruct`
    /// untouched (a credential may live in the query — kept out of the judged path).
    #[test]
    fn canonicalize_is_path_only_query_untouched() {
        let (path, query) = split_target("/x?%61=%62");
        assert_eq!(canonicalize_request_path(&path), "/x");
        assert_eq!(query, "%61=%62", "the query is not canonicalized");
        let mut target = Target::new("h".to_string(), 443);
        target.path = canonicalize_request_path(&path);
        target.query = query;
        assert_eq!(
            reconstruct_target(&target, false),
            "/x?%61=%62",
            "the forwarded target keeps the canonical path and the verbatim query"
        );
    }

    #[test]
    fn forwarding_preserves_empty_and_absent_queries_through_request_edits() {
        use crate::boundary::Mutation;

        let header = || Mutation::SetHeader {
            name: "Authorization".into(),
            value: Zeroizing::new("fixture".into()),
        };
        let strip = || Mutation::StripQueryParam { name: "key".into() };
        let add = || Mutation::AddQueryParam {
            name: "key".into(),
            value: Zeroizing::new("value".into()),
        };
        let rewrite = |path: &str| Mutation::RewritePath {
            path: Zeroizing::new(path.into()),
        };
        for (original, mutations, expected) in [
            ("/report?", vec![], "/report?"),
            ("/report", vec![], "/report"),
            ("/report??", vec![], "/report??"),
            ("/report?format=text", vec![], "/report?format=text"),
            ("/report?", vec![header()], "/report?"),
            ("/report?", vec![strip()], "/report?"),
            ("/report?key=placeholder", vec![strip()], "/report"),
            ("/report?", vec![add()], "/report?key=value"),
            (
                "/report?key=placeholder",
                vec![strip(), add()],
                "/report?key=value",
            ),
            ("/report?", vec![rewrite("/replacement")], "/replacement?"),
            (
                "/report?",
                vec![rewrite("/replacement?token")],
                "/replacement?token",
            ),
        ] {
            let (path, query) = split_target(original);
            let mut target = Target::new("notes", 443);
            target.path = path;
            target.query = query;
            let mut headers = HeaderMap::default();
            for mutation in mutations {
                mutation.apply(&mut headers, &mut target);
            }
            assert_eq!(
                reconstruct_target(&target, has_empty_query(original)),
                expected,
                "forwarded target after edits to {original}"
            );
        }
    }

    fn connect(host: &str, port: u16) -> ConnectRequest {
        ConnectRequest {
            host: host.to_string(),
            port,
        }
    }

    fn headers(values: &[&str]) -> HeaderMap {
        HeaderMap::from_pairs(
            values
                .iter()
                .map(|value| ("Host".to_string(), (*value).to_string())),
        )
    }

    #[test]
    fn request_binding_accepts_case_default_port_and_bracketed_ipv6() {
        assert!(
            validate_request_binding(
                &connect("Api.Example.com", 443),
                "GET",
                "/v1",
                &headers(&["api.example.COM"]),
            )
            .is_ok()
        );
        assert!(
            validate_request_binding(
                &connect("2001:db8::1", 8443),
                "GET",
                "/v1",
                &headers(&["[2001:db8::1]:8443"]),
            )
            .is_ok()
        );
    }

    #[test]
    fn request_binding_rejects_authority_pivots() {
        let bound = connect("api.example.com", 443);
        for (target, hosts) in [
            ("/", vec!["metadata.google.internal"]),
            ("/", vec!["api.example.com", "metadata.google.internal"]),
            (
                "http://169.254.169.254/latest/meta-data",
                vec!["api.example.com"],
            ),
            (
                "//169.254.169.254/latest/meta-data",
                vec!["api.example.com"],
            ),
        ] {
            assert!(
                validate_request_binding(&bound, "GET", target, &headers(&hosts)).is_err(),
                "target={target:?}, hosts={hosts:?}"
            );
        }
    }
}
