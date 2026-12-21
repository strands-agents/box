//! A declared body route hands policy the body's declared fields, or why it refused the body.

#![cfg(feature = "tls-intercept")]

mod harness;

use std::io;
use std::sync::{Arc, Mutex};

use egress_gateway::{
    CapabilitySet, EffectAttempt, EffectInterceptor, EffectOutcome, EffectPermit, HttpBody,
    HttpBodyFieldSpec, HttpBodyKind, HttpBodyRoute, HttpBodyValue, MitmConfig, MitmInterceptor,
};

use harness::{TlsUpstream, WorkloadClient};

/// What one `HttpRequest` attempt carried about its body, owned.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Seen {
    None,
    Fields(Vec<(String, String)>),
    Refused(String),
}

#[derive(Clone, Default)]
struct BodyRecorder {
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl EffectInterceptor for BodyRecorder {
    fn intercept(&self, attempt: &EffectAttempt<'_>) -> io::Result<Box<dyn EffectPermit>> {
        if let EffectAttempt::HttpRequest { body, .. } = attempt {
            let seen = match body {
                None => Seen::None,
                Some(HttpBody::Fields(fields)) => Seen::Fields(
                    fields
                        .iter()
                        .map(|field| {
                            let value = match &field.value {
                                HttpBodyValue::String(value) => value.clone(),
                                HttpBodyValue::Long(value) => value.to_string(),
                                HttpBodyValue::Bool(value) => value.to_string(),
                                HttpBodyValue::StringSet(values) => values.join(","),
                                _ => panic!("unexpected future body value"),
                            };
                            (field.name.clone(), value)
                        })
                        .collect(),
                ),
                Some(HttpBody::Refused(refusal)) => Seen::Refused(refusal.to_string()),
                Some(_) => panic!("unexpected future body"),
            };
            self.seen.lock().unwrap().push(seen);
        }
        Ok(Box::new(Permit))
    }
}

struct Permit;

impl EffectPermit for Permit {
    fn record_outcome(self: Box<Self>, _outcome: EffectOutcome) -> io::Result<()> {
        Ok(())
    }

    fn mark_indeterminate(self: Box<Self>) {}
}

fn route(host: &str, port: u16) -> HttpBodyRoute {
    HttpBodyRoute::new(
        &[format!("{host}:{port}/v1/")],
        vec!["POST".to_string()],
        1024,
        vec![HttpBodyFieldSpec {
            name: "space".to_string(),
            pointer: "/filter/space".to_string(),
            kind: HttpBodyKind::String,
        }],
    )
    .unwrap()
}

/// `headers` with `Content-Type: application/json` unless they name a Content-Type.
fn with_json<'a>(headers: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    let mut headers = headers.to_vec();
    if !headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("content-type"))
    {
        headers.push(("Content-Type", "application/json"));
    }
    headers
}

/// One request a test sends: its method, path, headers, and body.
type Sent<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)], &'a [u8]);

/// Send each `(method, path, headers, body)` through a gateway with one body route, and return
/// what each request's attempt carried.
fn through_gateway(requests: &[Sent<'_>], max_read: Option<usize>) -> Vec<Seen> {
    let host = "body.test";
    let upstream = TlsUpstream::start(host);
    let recorder = BodyRecorder::default();
    let mut config = MitmConfig {
        upstream_ca_pems: vec![upstream.ca_pem()],
        dns_overrides: vec![(host.to_string(), "127.0.0.1".parse().unwrap())],
        http_body_routes: vec![route(host, upstream.port())],
        ..MitmConfig::default()
    };
    if let Some(limit) = max_read {
        config.response_limits.max_body_bytes = limit;
    }
    let handle =
        MitmInterceptor::start(config, CapabilitySet::default(), Arc::new(recorder.clone()))
            .unwrap();
    for (method, path, headers, body) in requests {
        let mut client = WorkloadClient::connect(handle.port().unwrap(), host, upstream.port());
        client.send_request(method, path, &with_json(headers), body);
        assert_eq!(client.read_status(), 200, "{method} {path}");
    }
    recorder.seen.lock().unwrap().clone()
}

#[test]
fn a_matching_request_carries_its_declared_fields_and_another_carries_none() {
    let body = br#"{"filter":{"space":"X"},"other":"not declared"}"#;
    let seen = through_gateway(
        &[
            ("POST", "/v1/search", &[], body),
            ("POST", "/v1/search", &[], br#"{"filter":{}}"#),
            ("POST", "/v2/search", &[], body),
            ("PUT", "/v1/search", &[], body),
        ],
        None,
    );
    assert_eq!(
        seen,
        vec![
            Seen::Fields(vec![("space".to_string(), "X".to_string())]),
            Seen::Fields(Vec::new()),
            Seen::None,
            Seen::None,
        ]
    );
}

#[test]
fn a_body_the_route_cannot_read_reaches_policy_as_a_refusal() {
    let seen = through_gateway(
        &[
            ("POST", "/v1/search", &[("Content-Encoding", "gzip")], b"{}"),
            ("POST", "/v1/search", &[], b"[1]"),
            ("POST", "/v1/search", &[], br#"{"filter":{"space":7}}"#),
        ],
        None,
    );
    assert_eq!(
        seen,
        vec![
            Seen::Refused(
                "the body has a Content-Encoding other than identity, so the box cannot read it"
                    .to_string()
            ),
            Seen::Refused("the body is not a JSON object".to_string()),
            Seen::Refused("body field `space` is not a string".to_string()),
        ]
    );
}

/// A body too large for the gateway to hold still reaches policy, as a refusal, rather than being
/// refused by the gateway, so log-only mode decides it like any other policy denial.
#[test]
fn a_body_over_the_read_limit_reaches_policy_as_too_large() {
    let body = vec![b' '; 4096];
    let seen = through_gateway(&[("POST", "/v1/search", &[], &body)], Some(2048));
    assert_eq!(
        seen,
        vec![Seen::Refused(
            "the body is larger than 1024 bytes".to_string()
        )]
    );
}

/// A WebSocket handshake is `websocket:connect`, which reads no body, so a route that matches it
/// leaves its `body` out, while a plain request on the same route carries its fields.
#[test]
fn a_websocket_handshake_on_a_matching_route_carries_no_body() {
    let host = "body.test";
    let upstream = TlsUpstream::start(host);
    let recorder = BodyRecorder::default();
    let get_route = HttpBodyRoute::new(
        &[format!("{host}:{}/v1/", upstream.port())],
        vec!["GET".to_string()],
        1024,
        vec![HttpBodyFieldSpec {
            name: "space".to_string(),
            pointer: "/filter/space".to_string(),
            kind: HttpBodyKind::String,
        }],
    )
    .unwrap();
    let config = MitmConfig {
        upstream_ca_pems: vec![upstream.ca_pem()],
        dns_overrides: vec![(host.to_string(), "127.0.0.1".parse().unwrap())],
        http_body_routes: vec![get_route],
        ..MitmConfig::default()
    };
    let handle =
        MitmInterceptor::start(config, CapabilitySet::default(), Arc::new(recorder.clone()))
            .unwrap();

    let mut client = WorkloadClient::connect(handle.port().unwrap(), host, upstream.port());
    client.send_request(
        "GET",
        "/v1/search",
        &with_json(&[]),
        br#"{"filter":{"space":"X"}}"#,
    );
    assert_eq!(client.read_status(), 200);

    let mut client = WorkloadClient::connect(handle.port().unwrap(), host, upstream.port());
    client.send_request(
        "GET",
        "/v1/socket",
        &[
            ("Connection", "Upgrade"),
            ("Upgrade", "websocket"),
            ("Sec-WebSocket-Version", "13"),
            ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
        ],
        b"",
    );
    // The upstream answers `200`, not `101`, so the gateway refuses the reply; only the attempt
    // matters here.
    let _ = client.read_status();

    assert_eq!(
        *recorder.seen.lock().unwrap(),
        vec![
            Seen::Fields(vec![("space".to_string(), "X".to_string())]),
            Seen::None,
        ]
    );
}
