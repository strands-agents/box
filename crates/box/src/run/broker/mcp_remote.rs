//! Discovery-only MCP client over Streamable HTTP, for `policy generate-schema`.
//!
//! | Step | Frame |
//! |---|---|
//! | open the session | `initialize`, capturing the `Mcp-Session-Id` response header |
//! | confirm the handshake | `notifications/initialized` |
//! | enumerate | `tools/list`, following `nextCursor` |
//!
//! **Not the agent, and no gateway in the path.** This runs before any box, so it reaches the
//! server directly and attaches the resolved credential itself. Its `tools/list` output has the
//! same shape the stdio door returns, so `generate_mcp_schema` consumes either unchanged.

use std::io;
use std::time::Duration;

use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderName, HeaderValue};
use serde_json::{Value, json};

/// The MCP protocol version offered at `initialize` — the latest this client understands. The
/// server may answer with its own; the negotiated version is then carried on `MCP-Protocol-Version`.
const PROTOCOL_VERSION: &str = "2025-06-18";

/// The session header a Streamable-HTTP server returns at `initialize` and expects on every later
/// request. Matched case-insensitively by `reqwest`'s header map.
const SESSION_HEADER: &str = "mcp-session-id";

/// How long the whole discovery exchange may take.
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(30);

/// A pagination bound, so a server that always returns a cursor cannot loop forever.
const MAX_PAGES: usize = 100;

/// The most characters of a server's reply a discovery error prints.
const REPLY_LIMIT: usize = 256;

/// What a discovery error prints in place of a credential value that a server's reply repeats.
const REDACTED: &str = "[REDACTED]";

/// The most redirects one request with a key follows.
const MAX_KEYED_REDIRECTS: usize = 10;

/// List a remote MCP server's tools over Streamable HTTP.
///
/// `auth` is each `(header, value)` attached to every request, resolved by the caller from the
/// server's credentials. Returns the aggregated response shaped as
/// `{"result":{"tools":[...]}}`.
/// A key goes only over HTTPS, or over plain HTTP to `host.box.internal` on this machine's
/// loopback, and a request with a key follows a redirect only to the scheme, host and port of its
/// first URL, so a key stays on the server the entry names. A request with no key follows
/// redirects.
pub(crate) async fn list_tools(url: &str, auth: Vec<(String, String)>) -> io::Result<Value> {
    let client = client(url, !auth.is_empty())?.build().map_err(other)?;
    discover(&client, url, &auth).await
}

/// Run the discovery exchange on `client`: `initialize`, `notifications/initialized`, then every
/// `tools/list` page.
async fn discover(
    client: &reqwest::Client,
    url: &str,
    auth: &[(String, String)],
) -> io::Result<Value> {
    let init = post(
        client,
        url,
        PROTOCOL_VERSION,
        auth,
        None,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {
                    "name": "strands-box-generate-mcp-schemas",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        }),
    )
    .await?;
    let session = init
        .headers()
        .get(SESSION_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    // Adopt the version the server answered with, matching how a full MCP client negotiates. Absent
    // one, keep what was offered.
    let negotiated = reply(init, auth)
        .await?
        .get("result")
        .and_then(|result| result.get("protocolVersion"))
        .and_then(Value::as_str)
        .map_or_else(|| PROTOCOL_VERSION.to_string(), str::to_string);

    post(
        client,
        url,
        &negotiated,
        auth,
        session.as_deref(),
        &json!({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}),
    )
    .await?;

    let mut tools = Vec::new();
    let mut cursor: Option<String> = None;
    for id in 0..MAX_PAGES {
        let params = cursor
            .as_ref()
            .map_or_else(|| json!({}), |cursor| json!({"cursor": cursor}));
        let response = post(
            client,
            url,
            &negotiated,
            auth,
            session.as_deref(),
            &json!({"jsonrpc": "2.0", "id": id + 2, "method": "tools/list", "params": params}),
        )
        .await?;
        let message = reply(response, auth).await?;
        let result = message
            .get("result")
            .and_then(Value::as_object)
            .ok_or_else(|| invalid("MCP tools/list result is not an object"))?;
        let page = result
            .get("tools")
            .and_then(Value::as_array)
            .ok_or_else(|| invalid("MCP tools/list result has no tools array"))?;
        tools.extend(page.iter().cloned());
        match result.get("nextCursor").and_then(Value::as_str) {
            Some(next) => cursor = Some(next.to_string()),
            None => return Ok(json!({"result": {"tools": tools}})),
        }
    }
    Err(invalid(format!(
        "MCP tools/list did not terminate within {MAX_PAGES} pages"
    )))
}

/// The builder of the discovery client for `url`. The host is read as `reqwest` will dial it, so
/// the check and the connection see one host. With a key (`keyed`), the client follows a redirect
/// only as [`follows_with_a_key`] allows, reaches `host.box.internal` only at `127.0.0.1` and never
/// through a proxy, as in a box, and refuses plain HTTP to any other host. With no key, it follows
/// redirects and the proxy variables.
fn client(url: &str, keyed: bool) -> io::Result<reqwest::ClientBuilder> {
    let parsed = reqwest::Url::parse(url).map_err(other)?;
    let mut builder = reqwest::Client::builder().timeout(DISCOVERY_TIMEOUT);
    if keyed {
        // A redirect that is not followed returns its own reply, so the error names its status
        // and the host it points at.
        builder = builder.redirect(reqwest::redirect::Policy::custom(|attempt| {
            if follows_with_a_key(attempt.status(), attempt.previous(), attempt.url()) {
                attempt.follow()
            } else {
                attempt.stop()
            }
        }));
    }
    // Keyed by the host exactly as the URL spells it, trailing dot included, so the override is
    // the lookup `reqwest` makes.
    let host_loopback = match parsed.host() {
        Some(url::Host::Domain(domain)) if keyed && names_host_loopback(domain) => Some(domain),
        _ => None,
    };
    if let (Some(domain), Some(port)) = (host_loopback, parsed.port_or_known_default()) {
        let address = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
        // A proxy from the environment would receive the request, plain text and key included,
        // instead of 127.0.0.1.
        builder = builder.resolve(domain, address).no_proxy();
    }
    if keyed && parsed.scheme() != "https" && host_loopback.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{url} is plain HTTP, and the server's credential is sent only over HTTPS, or \
                 over HTTP to {loopback}: write a server on this machine as {loopback}:<port>",
                loopback = crate::record::config::egress::HOST_LOOPBACK_NAME
            ),
        ));
    }
    Ok(builder)
}

/// Whether a request with a key follows a redirect with `status` to `next`, after the URLs in
/// `previous`: only a 307 or 308, which repeat the POST and its body, to the scheme, host and port
/// of the first URL, and at most [`MAX_KEYED_REDIRECTS`] times.
fn follows_with_a_key(
    status: reqwest::StatusCode,
    previous: &[reqwest::Url],
    next: &reqwest::Url,
) -> bool {
    // A 301, 302 or 303 turns the POST into a GET with no body, which is not a discovery request.
    let repeats_the_post = matches!(
        status,
        reqwest::StatusCode::TEMPORARY_REDIRECT | reqwest::StatusCode::PERMANENT_REDIRECT
    );
    let same_origin = previous
        .first()
        .is_some_and(|first| first.origin() == next.origin());
    repeats_the_post && same_origin && previous.len() <= MAX_KEYED_REDIRECTS
}

/// Whether `domain`, a host as `reqwest::Url` parses it (in lower case), is `host.box.internal`,
/// with or without a trailing dot.
fn names_host_loopback(domain: &str) -> bool {
    domain.strip_suffix('.').unwrap_or(domain) == crate::record::config::egress::HOST_LOOPBACK_NAME
}

/// POST one JSON-RPC frame, carrying the negotiated protocol version, the session, and optional
/// credential.
async fn post(
    client: &reqwest::Client,
    url: &str,
    version: &str,
    auth: &[(String, String)],
    session: Option<&str>,
    body: &Value,
) -> io::Result<reqwest::Response> {
    let mut request = client
        .post(url)
        .header(CONTENT_TYPE, "application/json")
        .header(ACCEPT, "application/json, text/event-stream")
        .header("MCP-Protocol-Version", version)
        .json(body);
    if let Some(session) = session {
        request = request.header(SESSION_HEADER, session);
    }
    for (name, value) in auth {
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(other)?;
        let value = HeaderValue::from_str(value).map_err(other)?;
        request = request.header(name, value);
    }
    request.send().await.map_err(|error| {
        // `port` is `None` for 443, the default port of `https`.
        let custom_https_port = reqwest::Url::parse(url)
            .is_ok_and(|parsed| parsed.scheme() == "https" && parsed.port().is_some());
        // Only a destination with a credential gets HTTPS on a port other than 443.
        if custom_https_port {
            io::Error::other(format!(
                "{error}; a server with a credential on a host that is not this machine is reached \
                 over HTTPS on every port"
            ))
        } else {
            other(error)
        }
    })
}

/// Read one JSON-RPC message from a response that is either `application/json` or an SSE stream,
/// where the error for a status that is not a success prints the reply with no value of `auth`.
async fn reply(response: reqwest::Response, auth: &[(String, String)]) -> io::Result<Value> {
    let status = response.status();
    // A redirect names only the host it points at: its path or query can hold anything.
    let redirect = if status.is_redirection() {
        response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|location| location.to_str().ok())
            .and_then(|location| response.url().join(location).ok())
            .and_then(|target| target.host_str().map(|host| format!(" to host {host}")))
            .unwrap_or_default()
    } else {
        String::new()
    };
    let event_stream = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|content_type| content_type.contains("text/event-stream"));
    let body = response.text().await.map_err(other)?;
    if !status.is_success() {
        return Err(invalid(format!(
            "MCP server returned HTTP {status}{redirect}: {}",
            bounded(&without_keys(&body, auth))
        )));
    }
    if event_stream {
        // Streamable HTTP carries the JSON-RPC message in an SSE `data:` line. Return the first
        // one that is a response (a `result` or an `error`), skipping any keep-alive or progress.
        for line in body.lines() {
            let Some(data) = line.trim_start().strip_prefix("data:") else {
                continue;
            };
            if let Ok(message) = serde_json::from_str::<Value>(data.trim())
                && (message.get("result").is_some() || message.get("error").is_some())
            {
                return Ok(message);
            }
        }
        return Err(invalid("no JSON-RPC response found in the MCP SSE stream"));
    }
    if body.trim().is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_str(&body).map_err(other)
}

/// `body` with [`REDACTED`] in place of each value in `auth`, and of the part of a value after its
/// last space, which is the token of a value such as `Bearer <token>`.
fn without_keys(body: &str, auth: &[(String, String)]) -> String {
    let mut text = body.to_string();
    for (_, value) in auth {
        // The whole value goes first, so a scheme word such as `Bearer` goes with its token.
        let token = value.rsplit(' ').next().unwrap_or_default();
        for key in [value.as_str(), token] {
            if !key.is_empty() {
                text = text.replace(key, REDACTED);
            }
        }
    }
    text
}

/// `body` trimmed, then cut to [`REPLY_LIMIT`] characters and marked with `...` when cut.
fn bounded(body: &str) -> String {
    let body = body.trim();
    match body.char_indices().nth(REPLY_LIMIT) {
        Some((end, _)) => format!("{}...", &body[..end]),
        None => body.to_string(),
    }
}

fn other<E: std::fmt::Display>(error: E) -> io::Error {
    io::Error::other(error.to_string())
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refusal(url: &str, keyed: bool) -> Option<String> {
        client(url, keyed).err().map(|error| error.to_string())
    }

    #[test]
    fn a_key_goes_over_plain_http_only_to_host_box_internal() {
        for url in [
            "http://mcp.example.com:8080/mcp",
            "http://mcp.example.com/mcp",
            "HTTP://MCP.example.com:8080/mcp",
            "http://10.0.0.5:8080/mcp",
            "http://127.0.0.1:8080/mcp",
            "http://[::1]:8080/mcp",
            "http://localhost:8080/mcp",
            "http://host.box.internal.example.com:8080/mcp",
            "http://host.box.internal..:8080/mcp",
        ] {
            assert_eq!(
                refusal(url, true).as_deref(),
                Some(
                    format!(
                        "{url} is plain HTTP, and the server's credential is sent only over \
                         HTTPS, or over HTTP to host.box.internal: write a server on this \
                         machine as host.box.internal:<port>"
                    )
                    .as_str()
                ),
            );
            assert_eq!(refusal(url, false), None, "no key, no refusal: {url}");
        }
        for url in [
            "https://mcp.example.com:8443/mcp",
            "https://127.0.0.1:8443/mcp",
            "http://host.box.internal:4259/mcp",
            "http://Host.Box.Internal.:4259/mcp",
        ] {
            assert_eq!(refusal(url, true), None, "{url}");
        }
    }

    #[test]
    fn a_key_follows_a_redirect_only_to_the_origin_of_the_first_url() {
        let url = |text: &str| reqwest::Url::parse(text).expect("a URL");
        let first = [url("https://mcp.example.com:8443/mcp")];
        let follows = |status: u16, next: &str| {
            let status = reqwest::StatusCode::from_u16(status).expect("a status");
            follows_with_a_key(status, &first, &url(next))
        };
        for status in [307, 308] {
            for next in [
                "https://mcp.example.com:8443/mcp/",
                "https://MCP.example.com:8443/v2/mcp?page=1",
            ] {
                assert!(follows(status, next), "{status} to {next}");
            }
            for next in [
                "http://mcp.example.com:8443/mcp/",
                "https://mcp.example.com/mcp/",
                "https://mcp.example.com:8444/mcp/",
                "https://mcp.example.com.:8443/mcp/",
                "https://other.example.com:8443/mcp/",
                "https://mcp.example.com.other.example.com:8443/mcp/",
                "https://127.0.0.1:8443/mcp/",
            ] {
                assert!(!follows(status, next), "{status} to {next}");
            }
        }
        // Every other status in the 300 range stops, on the same origin too: a 301, 302 or 303
        // would turn the POST into a GET.
        for status in [300, 301, 302, 303, 304, 305] {
            assert!(
                !follows(status, "https://mcp.example.com:8443/mcp/"),
                "{status}"
            );
        }
        // The first URL is the one compared: a hop cannot move the origin for the hops after it.
        let moved = [
            url("https://mcp.example.com:8443/mcp"),
            url("https://other.example.com:8443/mcp"),
        ];
        assert!(!follows_with_a_key(
            reqwest::StatusCode::TEMPORARY_REDIRECT,
            &moved,
            &url("https://other.example.com:8443/mcp/")
        ));
        let hops = |count: usize| vec![url("https://mcp.example.com:8443/mcp"); count];
        let next = url("https://mcp.example.com:8443/mcp/");
        assert!(follows_with_a_key(
            reqwest::StatusCode::TEMPORARY_REDIRECT,
            &hops(MAX_KEYED_REDIRECTS),
            &next
        ));
        assert!(!follows_with_a_key(
            reqwest::StatusCode::TEMPORARY_REDIRECT,
            &hops(MAX_KEYED_REDIRECTS + 1),
            &next
        ));
    }

    #[test]
    fn a_reply_in_an_error_holds_no_credential_value() {
        let auth = [
            (
                "Authorization".to_string(),
                "Bearer fake-reply-token".to_string(),
            ),
            ("x-api-key".to_string(), "fake-reply-key".to_string()),
        ];
        assert_eq!(
            without_keys(
                "denied: Bearer fake-reply-token, token fake-reply-token, key fake-reply-key",
                &auth
            ),
            "denied: [REDACTED], token [REDACTED], key [REDACTED]"
        );
        assert_eq!(without_keys("denied", &auth), "denied");
        assert_eq!(
            without_keys("denied: fake-reply-key", &[]),
            "denied: fake-reply-key"
        );
        // A value is replaced before the reply is cut, so the cut leaves no part of one.
        let long = format!("{}fake-reply-key", "a".repeat(REPLY_LIMIT - 4));
        assert_eq!(
            bounded(&without_keys(&long, &auth)),
            format!("{}[RED...", "a".repeat(REPLY_LIMIT - 4))
        );
        // An empty value replaces nothing.
        let empty = [("x-api-key".to_string(), String::new())];
        assert_eq!(without_keys("denied", &empty), "denied");
    }

    /// One request an HTTPS test server read: its JSON-RPC method and its `x-api-key` header.
    #[cfg(feature = "test-support")]
    struct Seen {
        method: String,
        key: Option<String>,
    }

    /// Read one HTTP/1.1 request from `stream`, or `None` once the client closed it.
    #[cfg(feature = "test-support")]
    fn read_request(stream: &mut impl std::io::BufRead) -> Option<Seen> {
        let mut length = 0;
        let mut key = None;
        let mut first = true;
        loop {
            let mut line = String::new();
            if stream.read_line(&mut line).ok()? == 0 {
                return None;
            }
            let line = line.trim_end();
            if line.is_empty() && !first {
                break;
            }
            first = false;
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    length = value.trim().parse().ok()?;
                } else if name.eq_ignore_ascii_case("x-api-key") {
                    key = Some(value.trim().to_string());
                }
            }
        }
        let mut body = vec![0; length];
        stream.read_exact(&mut body).ok()?;
        let body: Value = serde_json::from_slice(&body).ok()?;
        Some(Seen {
            method: body["method"].as_str()?.to_string(),
            key,
        })
    }

    /// **A key reaches an HTTPS server on a custom port**: a keyed destination `<host>:<port>` off
    /// this machine is reached at `https://<host>:<port>/mcp`, discovery completes over TLS, and
    /// each request carries the key.
    #[cfg(feature = "test-support")]
    #[test]
    fn a_keyed_https_server_on_a_custom_port_is_discovered() {
        use std::io::Write as _;
        use std::sync::Arc;

        let name = "mcp.example.test";
        let leaf =
            rcgen::generate_simple_self_signed(vec![name.to_string()]).expect("a certificate");
        let root = reqwest::Certificate::from_der(leaf.cert.der()).expect("a root certificate");
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(leaf.signing_key.serialize_der().into());
        let config = Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![leaf.cert.der().clone()], key)
                .expect("server TLS config"),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the server");
        let address = listener.local_addr().expect("an address");
        assert_ne!(address.port(), 443);
        let (sender, seen) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                let config = Arc::clone(&config);
                let sender = sender.clone();
                std::thread::spawn(move || {
                    let tls = rustls::StreamOwned::new(
                        rustls::ServerConnection::new(config).expect("a TLS server"),
                        stream,
                    );
                    let mut tls = std::io::BufReader::new(tls);
                    while let Some(request) = read_request(&mut tls) {
                        let body = match request.method.as_str() {
                            "initialize" => json!({"jsonrpc": "2.0", "id": 1, "result": {
                                "protocolVersion": PROTOCOL_VERSION,
                                "capabilities": {"tools": {}},
                                "serverInfo": {"name": "tls-test", "version": "0.1"}
                            }})
                            .to_string(),
                            "tools/list" => json!({"jsonrpc": "2.0", "id": 2, "result": {
                                "tools": [{"name": "lookup", "inputSchema": {"type": "object"}}]
                            }})
                            .to_string(),
                            _ => String::new(),
                        };
                        let status = if body.is_empty() {
                            "202 Accepted"
                        } else {
                            "200 OK"
                        };
                        sender.send(request).expect("report the request");
                        let answer = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n\
                             Content-Length: {}\r\n\r\n{body}",
                            body.len()
                        );
                        let tls = tls.get_mut();
                        tls.write_all(answer.as_bytes()).expect("write the answer");
                        tls.flush().expect("flush the answer");
                    }
                });
            }
        });

        let url =
            crate::record::config::remote_mcp_url(&format!("{name}:{}", address.port()), true);
        assert_eq!(url, format!("https://{name}:{}/mcp", address.port()));
        let client = client(&url, true)
            .expect("a key may go over HTTPS on any port")
            .tls_built_in_root_certs(false)
            .add_root_certificate(root)
            .resolve(name, address)
            .no_proxy()
            .build()
            .expect("a client");
        let auth = [("x-api-key".to_string(), "fake-custom-port-key".to_string())];
        let tools = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime")
            .block_on(discover(&client, &url, &auth))
            .expect("discovery over HTTPS on a custom port");

        assert_eq!(tools["result"]["tools"][0]["name"], "lookup", "{tools}");
        let seen: Vec<Seen> = seen.try_iter().collect();
        assert_eq!(
            seen.iter()
                .map(|request| request.method.as_str())
                .collect::<Vec<_>>(),
            ["initialize", "notifications/initialized", "tools/list"]
        );
        assert!(
            seen.iter()
                .all(|request| request.key.as_deref() == Some("fake-custom-port-key")),
            "every request carries the key"
        );
    }
}
