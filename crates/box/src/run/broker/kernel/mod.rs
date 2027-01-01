//! The hosted Shell's network: HTTP through this box's egress gateway
//! (docs/design/decisions.md#shell-network-goes-through-the-egress-gateway).

use std::io;

use strands_shell::os::{HttpRequest, HttpResponse};

use crate::run::broker::shell::EgressRouting;

mod failure;
mod tunnel;

#[cfg(test)]
mod tests;

/// One Call's route to the egress gateway, carrying the Call's trace context.
pub(super) struct GatewayNetwork {
    egress: EgressRouting,
    correlation: telemetry::Correlation,
}

impl GatewayNetwork {
    pub(super) fn new(egress: EgressRouting, correlation: telemetry::Correlation) -> Self {
        Self {
            egress,
            correlation,
        }
    }
}

#[async_trait::async_trait]
impl box_shell::Network for GatewayNetwork {
    async fn send(&self, mut request: HttpRequest) -> io::Result<HttpResponse> {
        name_shell_call(&self.correlation, &mut request.headers);
        self.correlation.inject_http(&mut request.headers);
        self.correlation.scope(send(&self.egress, request)).await
    }
}

/// Name the shell call a request belongs to, for the gateway to record. A name a command wrote
/// itself is removed first, so only the one Box minted for this call is sent.
pub(super) fn name_shell_call(
    correlation: &telemetry::Correlation,
    headers: &mut Vec<(String, String)>,
) {
    headers.retain(|(name, _)| !name.eq_ignore_ascii_case(egress_gateway::SHELL_CALL_HEADER));
    if let Some(call) = correlation.shell_call_name() {
        headers.push((
            egress_gateway::SHELL_CALL_HEADER.to_string(),
            call.to_string(),
        ));
    }
}

/// Refuse a gateway CA that no client can trust.
pub(super) fn verify_gateway_ca(egress: &EgressRouting) -> io::Result<()> {
    gateway_client(egress)
        .and_then(|_| tunnel::tls_connector(egress))
        .map(drop)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

/// A client that dials only the gateway, trusts only its CA, and follows no redirect.
fn gateway_client(egress: &EgressRouting) -> io::Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .proxy(reqwest::Proxy::all(&egress.proxy_target).map_err(io::Error::other)?)
        .tls_built_in_root_certs(false)
        .add_root_certificate(
            reqwest::Certificate::from_pem(&egress.ca_pem).map_err(io::Error::other)?,
        )
        .build()
        .map_err(io::Error::other)
}

/// Send one request through the gateway, which alone decides it; `req.insecure` is not read.
async fn send(egress: &EgressRouting, req: HttpRequest) -> io::Result<HttpResponse> {
    let method: reqwest::Method = req.method.parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("bad HTTP method: {}", req.method),
        )
    })?;
    if let Ok(url) = url::Url::parse(&req.url)
        && url.scheme() == "https"
    {
        return tunnel::send(egress, method, &url, req).await;
    }
    let authority = authority_of(&req.url);
    let mut request = gateway_client(egress)?.request(method, &req.url);
    for (name, value) in &req.headers {
        request = request.header(name.as_str(), value.as_str());
    }
    if needs_zero_length(&req) {
        request = request.header(hyper::header::CONTENT_LENGTH, "0");
    }
    if let Some(body) = req.body {
        request = request.body(body);
    }
    let response = request.send().await.map_err(|error| {
        let step = if error.is_connect() {
            failure::Step::Connect
        } else {
            failure::Step::Request
        };
        let category = failure::category_of(&error);
        failure::transport(step, &authority, category, error)
    })?;
    shell_response(response.into(), req.max_response, &authority).await
}

/// The `host:port` a URL names, for a failure message; the URL as given when it names none.
fn authority_of(url: &str) -> String {
    match url::Url::parse(url) {
        Ok(parsed) => match (parsed.host(), parsed.port_or_known_default()) {
            (Some(url::Host::Ipv6(address)), Some(port)) => format!("[{address}]:{port}"),
            (Some(host), Some(port)) => format!("{host}:{port}"),
            _ => "the requested URL".to_string(),
        },
        Err(_) => "the requested URL".to_string(),
    }
}

/// Whether `req` carries an empty body that no header states the length of.
fn needs_zero_length(req: &HttpRequest) -> bool {
    req.body.as_ref().is_some_and(Vec::is_empty)
        && !req
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("content-length"))
}

/// The Shell's view of a gateway `response`; a response the gateway wrote becomes an error.
async fn shell_response<B>(
    response: hyper::Response<B>,
    max_response: usize,
    authority: &str,
) -> io::Result<HttpResponse>
where
    B: hyper::body::Body<Data = bytes::Bytes>,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    if let Some(kind) = gateway_error_kind(response.headers()) {
        return Err(read_gateway_error(kind, response.into_body(), authority).await);
    }
    let status = response.status();
    let version = match response.version() {
        hyper::Version::HTTP_2 => "2",
        hyper::Version::HTTP_11 => "1.1",
        _ => "1.0",
    };
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_str().unwrap_or("").to_string()))
        .collect();
    let body = read_body(response.into_body(), max_response, authority).await?;
    Ok(HttpResponse {
        status: status.as_u16(),
        headers,
        body,
        version: version.to_string(),
        reason: status.canonical_reason().unwrap_or("").to_string(),
    })
}

/// The error kind of a response the gateway wrote, or `None` for one it relayed: `PermissionDenied`
/// for a refusal, so `curl` exits 1, and `Other` for a failure, so `curl` exits 6.
fn gateway_error_kind(headers: &hyper::HeaderMap) -> Option<io::ErrorKind> {
    let origin = headers.get(egress_gateway::PROXY_ORIGIN_HEADER)?;
    Some(if origin == egress_gateway::PROXY_ORIGIN_VALUE {
        io::ErrorKind::PermissionDenied
    } else {
        io::ErrorKind::Other
    })
}

/// The most bytes of a gateway-originated body read before its first line is reported.
const MAX_GATEWAY_ERROR: usize = 16 * 1024;

/// The `kind` error a gateway-originated `body` states, read to `MAX_GATEWAY_ERROR` bytes at most.
async fn read_gateway_error<B>(kind: io::ErrorKind, body: B, authority: &str) -> io::Error
where
    B: hyper::body::Body<Data = bytes::Bytes>,
{
    use http_body_util::BodyExt as _;
    let mut body = std::pin::pin!(body);
    let mut read = Vec::new();
    while read.len() < MAX_GATEWAY_ERROR
        && let Some(Ok(frame)) = body.frame().await
    {
        if let Ok(chunk) = frame.into_data() {
            let room = MAX_GATEWAY_ERROR - read.len();
            read.extend_from_slice(&chunk[..chunk.len().min(room)]);
        }
    }
    gateway_error(kind, &String::from_utf8_lossy(&read), authority)
}

/// Read `body`, refusing one longer than `limit` bytes when `limit` is not zero.
async fn read_body<B>(body: B, limit: usize, authority: &str) -> io::Result<Vec<u8>>
where
    B: hyper::body::Body<Data = bytes::Bytes>,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    use http_body_util::BodyExt as _;
    let mut body = std::pin::pin!(body);
    let mut read = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|error| {
            let category = failure::body_category(&error);
            failure::transport(failure::Step::Body, authority, category, error)
        })?;
        if let Ok(chunk) = frame.into_data() {
            if limit > 0 && read.len() + chunk.len() > limit {
                let category = egress_gateway::FailureCategory::ResponseTooLarge;
                return Err(io::Error::other(failure::message(
                    failure::Step::Body,
                    category,
                    authority,
                )));
            }
            read.extend_from_slice(&chunk);
        }
    }
    Ok(read)
}

/// The `kind` error a gateway-originated `body` states, as the workload reads it: a refusal keeps
/// the policy's own words, and a failure becomes the template for the category it names.
fn gateway_error(kind: io::ErrorKind, body: &str, authority: &str) -> io::Error {
    if kind != io::ErrorKind::PermissionDenied {
        return failure::reported(failure::Step::Gateway, body, authority);
    }
    let fallback = "the egress gateway refused this request";
    let reason = body
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or(fallback);
    io::Error::new(kind, reason)
}

#[cfg(test)]
mod failure_text_tests {
    use super::*;

    /// A failure names the URL's host and port only: credentials in the URL, its path, and its
    /// query never appear, an IPv6 host is bracketed, and a URL that does not parse is named as
    /// such rather than echoed.
    #[test]
    fn a_failure_names_only_the_urls_host_and_port() {
        for (url, authority) in [
            ("http://a.example/x?token=secret", "a.example:80"),
            ("https://a.example/", "a.example:443"),
            ("http://user:pass@a.example:8080/", "a.example:8080"),
            ("http://[2001:db8::1]:81/", "[2001:db8::1]:81"),
            ("http://10.0.0.1/", "10.0.0.1:80"),
            ("http://B\u{fc}cher.Example/", "xn--bcher-kva.example:80"),
            ("not a url \u{1b}[2J", "the requested URL"),
            ("ftp-ish://a.example/", "the requested URL"),
        ] {
            assert_eq!(authority_of(url), authority, "{url:?}");
        }
    }

    /// Only the gateway's marker decides a response is its own: `refused` is a refusal, any
    /// other value a failure, and no marker leaves the response to the workload.
    #[test]
    fn the_marker_alone_decides_a_refusal_from_a_failure() {
        let kind = |value: Option<&str>| {
            let mut headers = hyper::HeaderMap::new();
            if let Some(value) = value {
                headers.insert(egress_gateway::PROXY_ORIGIN_HEADER, value.parse().unwrap());
            }
            gateway_error_kind(&headers)
        };
        assert_eq!(kind(Some("refused")), Some(io::ErrorKind::PermissionDenied));
        assert_eq!(kind(Some("failed")), Some(io::ErrorKind::Other));
        assert_eq!(kind(Some("anything")), Some(io::ErrorKind::Other));
        assert_eq!(kind(None), None);
    }

    /// A refusal keeps the policy's first line and exits 1; a failure whose body is a refusal's
    /// text, or the word `refused`, is still a failure and never reads as a refusal.
    #[test]
    fn a_failure_body_never_becomes_a_refusal() {
        let refusal = gateway_error(
            io::ErrorKind::PermissionDenied,
            "\nblocked by policy rule 3\nmore",
            "a.example:80",
        );
        assert_eq!(refusal.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(refusal.to_string(), "blocked by policy rule 3");
        let empty = gateway_error(io::ErrorKind::PermissionDenied, "", "a.example:80");
        assert_eq!(empty.to_string(), "the egress gateway refused this request");
        for body in ["refused", "blocked by policy rule 3", "connection-refused"] {
            let failure = gateway_error(io::ErrorKind::Other, body, "a.example:80");
            assert_ne!(failure.kind(), io::ErrorKind::PermissionDenied, "{body}");
            assert!(
                failure.to_string().starts_with(
                    "the egress gateway could not complete the request to a.example:80: "
                ),
                "{failure}"
            );
        }
    }
}
