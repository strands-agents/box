//! End-to-end coverage for the egress-owned effect lifecycle.

#![cfg(feature = "tls-intercept")]

mod harness;

use std::io;
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use credentials::{
    Backend, DestinationPattern, InjectMode, Locator, RouteSpec, Vault, VaultConfig,
};
use egress_gateway::{
    AuditDecision, BodyContent, CapabilitySet, CredentialCapability, EffectAttempt,
    EffectInterceptor, EffectOutcome, EffectPermit, EgressDecision, Emitter, FailureCategory,
    McpFrame, MitmConfig, MitmInterceptor, PROXY_ORIGIN_HEADER, StubEmitter,
};

use harness::{TlsUpstream, WorkloadClient};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EffectKind {
    Resolve,
    Connect,
    HttpRequest,
    ResponseRelease,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AttemptSnapshot {
    Resolve {
        host: String,
        port: u16,
    },
    Connect {
        host: String,
        port: u16,
        address: SocketAddr,
        http_visibility: bool,
    },
    HttpRequest {
        host: String,
        port: u16,
        method: String,
        path: String,
        body_bytes: usize,
        body: BodySeen,
    },
    ResponseRelease {
        host: String,
        port: u16,
        method: String,
        path: String,
        status: u16,
    },
}

/// What an `http:request` attempt lent of its body.
#[derive(Debug, Clone, PartialEq, Eq)]
enum BodySeen {
    Held(Vec<u8>),
    Encoded,
    Streamed,
    Unread,
    Partial,
}

impl BodySeen {
    fn of(content: &BodyContent<'_>) -> Self {
        match content {
            BodyContent::Held(bytes) => Self::Held(bytes.to_vec()),
            BodyContent::Encoded => Self::Encoded,
            BodyContent::Streamed => Self::Streamed,
            BodyContent::Unread => Self::Unread,
            BodyContent::Partial => Self::Partial,
            _ => panic!("unexpected future body content"),
        }
    }
}

impl AttemptSnapshot {
    fn capture(attempt: &EffectAttempt<'_>) -> Self {
        match attempt {
            EffectAttempt::Resolve { host, port } => Self::Resolve {
                host: (*host).to_string(),
                port: *port,
            },
            EffectAttempt::Connect {
                host,
                port,
                address,
                http_visibility,
            } => Self::Connect {
                host: (*host).to_string(),
                port: *port,
                address: *address,
                http_visibility: *http_visibility,
            },
            EffectAttempt::HttpRequest {
                host,
                port,
                method,
                path,
                body_bytes,
                body,
                intercepted: _,
                websocket: _,
                mcp: _,
                mcp_source: _,
            } => Self::HttpRequest {
                host: (*host).to_string(),
                port: *port,
                method: (*method).to_string(),
                path: (*path).to_string(),
                body_bytes: *body_bytes,
                body: BodySeen::of(body),
            },
            EffectAttempt::ResponseRelease {
                host,
                port,
                method,
                path,
                status,
            } => Self::ResponseRelease {
                host: (*host).to_string(),
                port: *port,
                method: (*method).to_string(),
                path: (*path).to_string(),
                status: *status,
            },
            _ => panic!("unexpected future effect attempt"),
        }
    }

    fn kind(&self) -> EffectKind {
        match self {
            Self::Resolve { .. } => EffectKind::Resolve,
            Self::Connect { .. } => EffectKind::Connect,
            Self::HttpRequest { .. } => EffectKind::HttpRequest,
            Self::ResponseRelease { .. } => EffectKind::ResponseRelease,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    Attempt(AttemptSnapshot),
    Outcome(EffectKind, EffectOutcome),
    MarkedIndeterminate(EffectKind),
    Labelled(BodySeen),
}

#[derive(Clone)]
struct RecordingInterceptor {
    events: Arc<Mutex<Vec<Event>>>,
    deny: Option<EffectKind>,
    fail_recording: Option<EffectKind>,
    response_limit: Option<usize>,
}

impl RecordingInterceptor {
    fn allowing(events: Arc<Mutex<Vec<Event>>>) -> Self {
        Self {
            events,
            deny: None,
            fail_recording: None,
            response_limit: None,
        }
    }

    fn denying(events: Arc<Mutex<Vec<Event>>>, kind: EffectKind) -> Self {
        Self {
            events,
            deny: Some(kind),
            fail_recording: None,
            response_limit: None,
        }
    }

    fn failing_recording(events: Arc<Mutex<Vec<Event>>>, kind: EffectKind) -> Self {
        Self {
            events,
            deny: None,
            fail_recording: Some(kind),
            response_limit: None,
        }
    }

    /// Allow everything and ask to label each whole response of at most `limit` bytes.
    fn labelling(events: Arc<Mutex<Vec<Event>>>, limit: usize) -> Self {
        Self {
            events,
            deny: None,
            fail_recording: None,
            response_limit: Some(limit),
        }
    }
}

impl EffectInterceptor for RecordingInterceptor {
    fn labels_responses(&self, _host: &str) -> bool {
        self.response_limit.is_some()
    }

    fn intercept(&self, attempt: &EffectAttempt<'_>) -> io::Result<Box<dyn EffectPermit>> {
        let snapshot = AttemptSnapshot::capture(attempt);
        let kind = snapshot.kind();
        self.events.lock().unwrap().push(Event::Attempt(snapshot));
        if self.deny == Some(kind) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "denied by test interceptor",
            ));
        }
        Ok(Box::new(RecordingPermit {
            events: self.events.clone(),
            kind,
            fail_recording: self.fail_recording == Some(kind),
            response_limit: self
                .response_limit
                .filter(|_| kind == EffectKind::HttpRequest),
        }))
    }
}

struct RecordingPermit {
    events: Arc<Mutex<Vec<Event>>>,
    kind: EffectKind,
    fail_recording: bool,
    response_limit: Option<usize>,
}

impl EffectPermit for RecordingPermit {
    fn record_outcome(self: Box<Self>, outcome: EffectOutcome) -> io::Result<()> {
        self.events
            .lock()
            .unwrap()
            .push(Event::Outcome(self.kind, outcome));
        if self.fail_recording {
            Err(io::Error::other("test outcome sink failed"))
        } else {
            Ok(())
        }
    }

    fn mark_indeterminate(self: Box<Self>) {
        self.events
            .lock()
            .unwrap()
            .push(Event::MarkedIndeterminate(self.kind));
    }

    fn response_limit(&self) -> Option<usize> {
        self.response_limit
    }

    fn label_response(&mut self, content: BodyContent<'_>) {
        self.events
            .lock()
            .unwrap()
            .push(Event::Labelled(BodySeen::of(&content)));
    }
}

/// Place `secret` in a uniquely-named environment variable and return its `env://` locator.
///
/// The vault's source set is sealed, so a test cannot inject a stub source
/// from outside the crate — it declares a real `env://` route instead, which is also what an operator
/// writes. The variable name is unique per call so concurrently-running tests cannot collide.
fn env_locator(secret: &str) -> Locator {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let name = format!(
        "EFFECT_INTERCEPTION_SECRET_{}",
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    // SAFETY: the name is unique to this call, so no other test reads or writes it. The variable
    // outlives the test deliberately — the vault resolves it once at open.
    unsafe { std::env::set_var(&name, secret) };
    Locator::parse_uri(&format!("env://{name}")).unwrap()
}

fn destination(host: &str, port: u16) -> DestinationPattern {
    DestinationPattern::parse(&format!("{host}:{port}")).unwrap()
}

fn config_for(host: &str, upstream: &TlsUpstream) -> MitmConfig {
    MitmConfig {
        upstream_ca_pems: vec![upstream.ca_pem()],
        dns_overrides: vec![(host.to_string(), "127.0.0.1".parse().unwrap())],
        ..MitmConfig::default()
    }
}

fn proxy_port(handle: &egress_gateway::MitmHandle) -> u16 {
    handle.port().expect("test proxy uses TCP")
}

/// A capability set that injects nothing — the transport-only composition.
fn no_injection() -> CapabilitySet {
    CapabilitySet::new(vec![])
}

fn credential_route(host: &str, port: u16, secret: &str) -> (CapabilitySet, String) {
    let opened = Vault::open(VaultConfig::new(Backend::local(), "tenant").route(
        RouteSpec::opaque(
            destination(host, port),
            env_locator(secret),
            InjectMode::header("Bearer {}".to_string(), None).unwrap(),
        ),
    ))
    .unwrap();
    let authorization = format!("Bearer {}", opened.phantoms()[0].token());
    (
        CapabilitySet::new(vec![CredentialCapability::new(
            destination(host, port),
            Arc::new(opened.into_vault()),
        )]),
        authorization,
    )
}

fn event_names(events: &[Event]) -> Vec<&'static str> {
    events
        .iter()
        .map(|event| match event {
            Event::Attempt(snapshot) => match snapshot.kind() {
                EffectKind::Resolve => "attempt:resolve",
                EffectKind::Connect => "attempt:connect",
                EffectKind::HttpRequest => "attempt:request",
                EffectKind::ResponseRelease => "attempt:response",
            },
            Event::Outcome(kind, _) => match kind {
                EffectKind::Resolve => "outcome:resolve",
                EffectKind::Connect => "outcome:connect",
                EffectKind::HttpRequest => "outcome:request",
                EffectKind::ResponseRelease => "outcome:response",
            },
            Event::MarkedIndeterminate(kind) => match kind {
                EffectKind::Resolve => "indeterminate:resolve",
                EffectKind::Connect => "indeterminate:connect",
                EffectKind::HttpRequest => "indeterminate:request",
                EffectKind::ResponseRelease => "indeterminate:response",
            },
            Event::Labelled(_) => "labelled:response",
        })
        .collect()
}

fn wait_for_event_count(events: &Arc<Mutex<Vec<Event>>>, expected: usize) -> Vec<Event> {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let snapshot = events.lock().unwrap().clone();
        if snapshot.len() >= expected {
            return snapshot;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {expected} lifecycle events; saw {:?}",
            event_names(&snapshot)
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Assert that `response` is the gateway's own failure, that its body is `category`'s word alone,
/// and that the operator's `reason` never reaches the workload.
fn assert_gateway_failure(response: &str, category: FailureCategory, reason: &str) {
    assert!(response.starts_with("HTTP/1.1 502 "), "{response}");
    assert_eq!(
        harness::header_value(response, PROXY_ORIGIN_HEADER),
        Some("failed"),
        "{response}"
    );
    let body = response.split_once("\r\n\r\n").map_or("", |(_, body)| body);
    assert_eq!(body, category.word(), "{response}");
    assert!(!response.contains(reason), "{response}");
}

#[test]
fn a_labelled_response_is_held_until_labelled_and_its_request_outcome_follows() {
    let host = "labels.test";
    let upstream = TlsUpstream::start(host);
    let port = upstream.port();
    let events = Arc::new(Mutex::new(Vec::new()));
    let handle = MitmInterceptor::start(
        config_for(host, &upstream),
        no_injection(),
        Arc::new(RecordingInterceptor::labelling(events.clone(), 1024)),
    )
    .unwrap();

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request("GET", "/page", &[], b"");
    let response = client.read_response();
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    assert!(response.ends_with("ok"), "{response}");

    let events = wait_for_event_count(&events, 8);
    assert_eq!(
        event_names(&events),
        vec![
            "attempt:resolve",
            "attempt:connect",
            "outcome:connect",
            "attempt:request",
            "labelled:response",
            "outcome:request",
            "attempt:response",
            "outcome:response",
        ],
        "the labels are recorded with the request outcome before any byte is released"
    );
    assert_eq!(events[4], Event::Labelled(BodySeen::Held(b"ok".to_vec())));
}

/// Start an upstream that answers with `response`, and a gateway whose permits label each response
/// of at most `limit` bytes into `events`.
fn labelling_gateway(
    host: &str,
    response: &'static [u8],
    limit: usize,
) -> (
    TlsUpstream,
    egress_gateway::MitmHandle,
    Arc<Mutex<Vec<Event>>>,
) {
    let upstream = TlsUpstream::start_with_response(host, response);
    let events = Arc::new(Mutex::new(Vec::new()));
    let handle = MitmInterceptor::start(
        config_for(host, &upstream),
        no_injection(),
        Arc::new(RecordingInterceptor::labelling(events.clone(), limit)),
    )
    .unwrap();
    (upstream, handle, events)
}

/// The one label a response received, once its request outcome recorded.
fn label_of(events: &Arc<Mutex<Vec<Event>>>) -> BodySeen {
    let events = wait_for_event_count(events, 6);
    let labels: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            Event::Labelled(seen) => Some(seen.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(labels.len(), 1, "one label: {:?}", event_names(&events));
    labels[0].clone()
}

const CHUNKED_REPLY: &[u8] =
    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
    5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";

#[test]
fn a_chunked_response_within_the_limit_is_held_whole_and_then_released() {
    let host = "chunked-held.test";
    let (upstream, handle, events) = labelling_gateway(host, CHUNKED_REPLY, 1024);
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    client.send_request("GET", "/page", &[("Accept-Encoding", "gzip, br")], b"");
    let response = client.read_response();
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    assert!(
        response.contains("hello") && response.contains(" world"),
        "{response}"
    );
    assert_eq!(
        label_of(&events),
        BodySeen::Held(b"hello world".to_vec()),
        "a response with no stated length is held as a whole when it ends within the limit"
    );
    assert_eq!(
        upstream.last_request().header("accept-encoding").as_deref(),
        Some("identity"),
        "a response Box may label is asked for uncompressed, whatever the workload asked"
    );
}

#[test]
fn a_response_past_the_limit_is_released_whole_and_reads_unlabelled() {
    let host = "chunked-large.test";
    let (upstream, handle, events) = labelling_gateway(host, CHUNKED_REPLY, 8);
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    client.send_request("GET", "/page", &[], b"");
    let response = client.read_response();
    assert!(
        response.contains("hello") && response.contains(" world"),
        "the held part and the rest both reach the workload: {response}"
    );
    assert_eq!(label_of(&events), BodySeen::Unread);
}

#[test]
fn an_event_stream_is_never_held() {
    let host = "events.test";
    let (upstream, handle, events) = labelling_gateway(
        host,
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\n\
          Content-Length: 12\r\nConnection: close\r\n\r\ndata: one\n\n\n",
        1024,
    );
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    client.send_request("GET", "/events", &[], b"");
    assert_eq!(client.read_status(), 200);
    assert_eq!(label_of(&events), BodySeen::Streamed);
}

#[test]
fn a_response_with_a_content_coding_is_released_unheld_and_reads_encoded() {
    let host = "encoded-reply.test";
    let (upstream, handle, events) = labelling_gateway(
        host,
        b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\
          Connection: close\r\n\r\nzip",
        1024,
    );
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    client.send_request("GET", "/page", &[], b"");
    let response = client.read_response();
    assert!(response.ends_with("zip"), "{response}");
    assert_eq!(
        label_of(&events),
        BodySeen::Encoded,
        "bytes in a content coding are not the response's content, so no helper judges them"
    );
}

/// A response whose stated length is past the limit reaches the workload while its upstream is
/// still sending, since holding it could never end in a label.
#[test]
fn a_response_stating_a_length_past_the_limit_is_released_before_it_ends() {
    let host = "long-reply.test";
    let (upstream, sender) = TlsUpstream::start_controlled(host);
    let events = Arc::new(Mutex::new(Vec::new()));
    let handle = MitmInterceptor::start(
        config_for(host, &upstream),
        no_injection(),
        Arc::new(RecordingInterceptor::labelling(events.clone(), 64)),
    )
    .unwrap();
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    client.set_read_timeout(Duration::from_secs(3));
    client.send_request("GET", "/page", &[], b"");
    sender
        .send(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nfirst part".to_vec())
        .unwrap();
    let head = client.read_head();
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    assert!(
        events
            .lock()
            .unwrap()
            .contains(&Event::Labelled(BodySeen::Unread)),
        "the response read unlabelled before its upstream finished"
    );
    drop(sender);
}

/// An upstream that drops a held response mid-body is `dropped-mid-response`, as it is unheld.
#[test]
fn an_upstream_failure_while_a_response_is_held_reads_unread_and_releases_nothing() {
    let host = "broken-reply.test";
    let (upstream, sender) = TlsUpstream::start_controlled(host);
    let events = Arc::new(Mutex::new(Vec::new()));
    let handle = MitmInterceptor::start(
        config_for(host, &upstream),
        no_injection(),
        Arc::new(RecordingInterceptor::labelling(events.clone(), 1024)),
    )
    .unwrap();
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    client.set_read_timeout(Duration::from_secs(3));
    client.send_request("GET", "/page", &[], b"");
    sender
        .send(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel".to_vec())
        .unwrap();
    drop(sender);
    let response = client.read_response();
    assert!(!response.contains("hel"), "{response}");
    assert_gateway_failure(
        &response,
        FailureCategory::DroppedMidResponse,
        "upstream body",
    );
    assert_eq!(label_of(&events), BodySeen::Unread);
}

/// A response the credential controls refuse is labelled unread, so its request's outcome still
/// records the labels the history rules read.
#[test]
fn a_refused_response_reads_unread() {
    const VALUE: &str = "fake-label-refusal-0003";
    let host = "refused-reply.test";
    let (upstream, sender) = TlsUpstream::start_controlled(host);
    let (controls, authorization) = credential_route(host, upstream.port(), VALUE);
    let events = Arc::new(Mutex::new(Vec::new()));
    let handle = MitmInterceptor::start(
        config_for(host, &upstream),
        controls,
        Arc::new(RecordingInterceptor::labelling(events.clone(), 1024)),
    )
    .unwrap();
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    client.set_read_timeout(Duration::from_secs(3));
    client.send_request("GET", "/page", &[("Authorization", &authorization)], b"");
    sender
        .send(
            format!("HTTP/1.1 200 OK\r\nx-{VALUE}-echo: 1\r\nContent-Length: 2\r\n\r\nok")
                .into_bytes(),
        )
        .unwrap();
    drop(sender);
    let response = client.read_response();
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    assert_eq!(label_of(&events), BodySeen::Unread);
}

#[test]
fn a_gateway_that_labels_no_response_leaves_the_workloads_encoding_alone() {
    let host = "plain-encoding.test";
    let upstream = TlsUpstream::start(host);
    let events = Arc::new(Mutex::new(Vec::new()));
    let handle = MitmInterceptor::start(
        config_for(host, &upstream),
        no_injection(),
        Arc::new(RecordingInterceptor::allowing(events.clone())),
    )
    .unwrap();
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    client.send_request("GET", "/page", &[("Accept-Encoding", "gzip")], b"");
    assert_eq!(client.read_status(), 200);
    assert_eq!(
        upstream.last_request().header("accept-encoding").as_deref(),
        Some("gzip")
    );
}

#[test]
fn lifecycle_orders_real_effects_and_keeps_attempts_secret_free() {
    const SECRET: &str = "sk_live_lifecycle_secret";
    let host = "effects.test";
    let upstream = TlsUpstream::start(host);
    let port = upstream.port();
    let events = Arc::new(Mutex::new(Vec::new()));
    // The real credential capability, not a stub: this test is about the *ordering* of admitted
    // effects around an actual injection, and the shipped capability is what the box installs.
    let opened = Vault::open(VaultConfig::new(Backend::local(), "tenant").route(
        RouteSpec::opaque(
            destination(host, port),
            env_locator(SECRET),
            InjectMode::header("Bearer {}".to_string(), None).expect("a valid header placement"),
        ),
    ))
    .unwrap();
    let phantom = opened.phantoms()[0].token().to_string();
    let controls = CapabilitySet::new(vec![CredentialCapability::new(
        destination(host, port),
        Arc::new(opened.into_vault()),
    )]);
    let handle = MitmInterceptor::start(
        config_for(host, &upstream),
        controls,
        Arc::new(RecordingInterceptor::allowing(events.clone())),
    )
    .unwrap();

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request(
        "POST",
        "/v1/items?token=query-secret",
        &[("Authorization", &format!("Bearer {phantom}"))],
        b"body-secret",
    );
    assert_eq!(client.read_status(), 200);
    // The real capability swapped the phantom for the real secret on the way out.
    assert_eq!(
        upstream.last_request().header("authorization").as_deref(),
        Some(format!("Bearer {SECRET}").as_str())
    );

    // The client can read the flushed response before the proxy thread records its terminal
    // response outcome. Wait for that record instead of racing the exact-order assertion.
    let events = wait_for_event_count(&events, 7);
    assert_eq!(
        event_names(&events),
        vec![
            "attempt:resolve",
            "attempt:connect",
            "outcome:connect",
            "attempt:request",
            "attempt:response",
            "outcome:request",
            "outcome:response",
        ]
    );
    assert!(
        matches!(
            &events[0],
            Event::Attempt(AttemptSnapshot::Resolve { host: attempt_host, port: attempt_port })
                if attempt_host == host && *attempt_port == port
        ),
        "the host is decided before it is resolved: {events:?}"
    );
    assert!(matches!(
        &events[1],
        Event::Attempt(AttemptSnapshot::Connect {
            host: attempt_host,
            port: attempt_port,
            address,
            http_visibility: true,
        }) if attempt_host == host
            && *attempt_port == port
            && *address == SocketAddr::from(([127, 0, 0, 1], port))
    ));
    assert!(matches!(
        &events[3],
        Event::Attempt(AttemptSnapshot::HttpRequest {
            method,
            path,
            body_bytes,
            ..
        }) if method == "POST" && path == "/v1/items" && *body_bytes == 11
    ));
    // The request outcome follows body receipt and carries the reply's status.
    assert!(matches!(
        &events[5],
        Event::Outcome(
            EffectKind::HttpRequest,
            EffectOutcome::Replied {
                accepted_bytes,
                status: 200,
            }
        ) if *accepted_bytes > 0
    ));
    assert!(matches!(
        &events[4],
        Event::Attempt(AttemptSnapshot::ResponseRelease { status: 200, .. })
    ));

    let rendered = format!("{events:?}");
    for secret in [SECRET, "query-secret", "body-secret", "authorization"] {
        assert!(!rendered.to_ascii_lowercase().contains(secret));
    }
}

#[test]
fn connect_denial_returns_403_without_opening_the_upstream_socket() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let host = "connect-denied.test";
    let events = Arc::new(Mutex::new(Vec::new()));
    let config = MitmConfig {
        dns_overrides: vec![(host.to_string(), "127.0.0.1".parse().unwrap())],
        ..MitmConfig::default()
    };
    let handle = MitmInterceptor::start(
        config,
        no_injection(),
        Arc::new(RecordingInterceptor::denying(
            events.clone(),
            EffectKind::Connect,
        )),
    )
    .unwrap();

    let mut client = WorkloadClient::connect_raw(proxy_port(&handle));
    let reply = client.raw_connect(host, port);

    assert!(reply.contains("403"));
    assert!(!reply.contains("200 Connection Established"));
    let error = listener.accept().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    assert_eq!(
        event_names(&events.lock().unwrap()),
        vec!["attempt:resolve", "attempt:connect"]
    );
}

#[test]
fn request_denial_returns_trusted_diagnostic_without_response_release() {
    let host = "request-denied.test";
    let upstream = TlsUpstream::start(host);
    let port = upstream.port();
    let events = Arc::new(Mutex::new(Vec::new()));
    let handle = MitmInterceptor::start(
        config_for(host, &upstream),
        no_injection(),
        Arc::new(RecordingInterceptor::denying(
            events.clone(),
            EffectKind::HttpRequest,
        )),
    )
    .unwrap();

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request("GET", "/blocked", &[], b"");

    assert_eq!(client.read_status(), 403);
    assert_eq!(upstream.request_count(), 0);
    assert_eq!(
        event_names(&events.lock().unwrap()),
        vec![
            "attempt:resolve",
            "attempt:connect",
            "outcome:connect",
            "attempt:request"
        ]
    );
}

#[test]
fn scrubbed_cross_host_redirect_crosses_response_release() {
    const SECRET: &str = "sk_live_redirect_secret";
    const RESPONSE: &[u8] = concat!(
        "HTTP/1.1 302 Found\r\n",
        "Location: https://other.test/next\r\n",
        "X-Echo: sk_live_redirect_secret\r\n",
        "Content-Length: 23\r\n",
        "Connection: close\r\n\r\n",
        "sk_live_redirect_secret"
    )
    .as_bytes();

    let host = "redirect.test";
    let upstream = TlsUpstream::start_with_response(host, RESPONSE);
    let port = upstream.port();
    let opened = Vault::open(VaultConfig::new(Backend::local(), "tenant").route(
        RouteSpec::opaque(
            destination(host, port),
            env_locator(SECRET),
            InjectMode::header("Bearer {}".to_string(), None).expect("a valid header placement"),
        ),
    ))
    .unwrap();
    let phantom = opened.phantoms()[0].token().to_string();
    let controls = CapabilitySet::new(vec![CredentialCapability::new(
        destination(host, port),
        Arc::new(opened.into_vault()),
    )]);
    let events = Arc::new(Mutex::new(Vec::new()));
    let handle = MitmInterceptor::start(
        config_for(host, &upstream),
        controls,
        Arc::new(RecordingInterceptor::allowing(events.clone())),
    )
    .unwrap();

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request(
        "GET",
        "/redirect",
        &[("Authorization", &format!("Bearer {phantom}"))],
        b"",
    );
    let response = client.read_response();

    assert!(response.starts_with("HTTP/1.1 302"));
    assert!(!response.contains(SECRET));
    assert!(response.contains("X-Echo: [REDACTED]"));
    assert!(response.ends_with("[REDACTED]"));
    assert!(events.lock().unwrap().iter().any(|event| matches!(
        event,
        Event::Attempt(AttemptSnapshot::ResponseRelease { status: 302, .. })
    )));
}

#[test]
fn request_outcome_sink_failure_terminates_an_open_response() {
    use std::io::Read;

    let host = "request-outcome-failure.test";
    let (upstream, sender) = TlsUpstream::start_controlled(host);
    let port = upstream.port();
    let events = Arc::new(Mutex::new(Vec::new()));
    let handle = MitmInterceptor::start(
        config_for(host, &upstream),
        no_injection(),
        Arc::new(RecordingInterceptor::failing_recording(
            events.clone(),
            EffectKind::HttpRequest,
        )),
    )
    .unwrap();

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.set_read_timeout(Duration::from_secs(3));
    client.send_request("POST", "/committed", &[], b"effect");
    sender
        .send(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nbefore\r\n".to_vec())
        .unwrap();
    let head = client.read_head();
    let mut body = client.response_body(&head);
    let mut prefix = [0; 6];
    body.read_exact(&mut prefix).unwrap();
    assert_eq!(&prefix, b"before");
    sender.send(b"0\r\n\r\n".to_vec()).unwrap();
    drop(sender);
    assert!(body.read_to_end(&mut Vec::new()).is_err());

    assert!(upstream.last_request().raw.contains("POST /committed"));
    let events = wait_for_event_count(&events, 7);
    assert_eq!(events.len(), 7);
    assert!(matches!(
        events[5],
        Event::Outcome(
            EffectKind::HttpRequest,
            EffectOutcome::Replied { accepted_bytes, status: 200 }
        ) if accepted_bytes > 0
    ));
    assert!(matches!(
        events[6],
        Event::Outcome(EffectKind::ResponseRelease, EffectOutcome::Partial { .. })
    ));
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, Event::MarkedIndeterminate(_)))
    );
}

/// A request outcome that fails to record on an empty reply answers a failure that keeps the
/// interceptor's own error from the workload.
#[test]
fn request_outcome_sink_failure_on_an_empty_reply_hides_the_interceptor_error() {
    let host = "empty-reply-outcome-failure.test";
    let upstream =
        TlsUpstream::start_with_response(host, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let handle = MitmInterceptor::start(
        config_for(host, &upstream),
        no_injection(),
        Arc::new(RecordingInterceptor::failing_recording(
            Arc::default(),
            EffectKind::HttpRequest,
        )),
    )
    .unwrap();

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    client.send_request("GET", "/", &[], b"");
    let response = client.read_response();
    assert_gateway_failure(
        &response,
        FailureCategory::CouldNotComplete,
        "recording upstream request outcome failed",
    );
    assert!(!response.contains("test outcome sink failed"), "{response}");
}

/// A method written in lower or mixed case is decided, recorded and sent to the upstream in upper
/// case, so a rule that names `DELETE` decides the request the server acts on.
#[test]
fn a_method_in_any_letter_case_is_decided_and_sent_in_upper_case() {
    let host = "method-case.test";
    for written in ["delete", "Delete", "dELETE", "DELETE"] {
        let upstream = TlsUpstream::start(host);
        let port = upstream.port();
        let events = Arc::new(Mutex::new(Vec::new()));
        let handle = MitmInterceptor::start(
            config_for(host, &upstream),
            no_injection(),
            Arc::new(RecordingInterceptor::allowing(events.clone())),
        )
        .unwrap();

        let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
        client.send_request(written, "/items/42", &[], b"");
        assert_eq!(client.read_status(), 200, "{written}");

        let sent = upstream.last_request().raw;
        assert!(
            sent.starts_with("DELETE /items/42 HTTP/1.1\r\n"),
            "{written}: {sent}"
        );
        let methods: Vec<String> = wait_for_event_count(&events, 5)
            .into_iter()
            .filter_map(|event| match event {
                Event::Attempt(
                    AttemptSnapshot::HttpRequest { method, .. }
                    | AttemptSnapshot::ResponseRelease { method, .. },
                ) => Some(method),
                _ => None,
            })
            .collect();
        assert_eq!(methods, ["DELETE", "DELETE"], "{written}");
    }
}

/// A `head` written in lower case is sent as `HEAD`, so the gateway waits for no body after the
/// head of the reply, which declares a length and carries no bytes.
#[test]
fn a_reply_to_a_head_in_lower_case_ends_at_its_head() {
    let host = "head-case.test";
    let upstream = TlsUpstream::start_with_response(
        host,
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n",
    );
    let handle = MitmInterceptor::start(
        config_for(host, &upstream),
        no_injection(),
        Arc::new(RecordingInterceptor::allowing(Arc::default())),
    )
    .unwrap();

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    client.send_request("head", "/items/42", &[], b"");
    let response = client.read_response();
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    assert!(response.ends_with("\r\n\r\n"), "no body: {response}");
    // The reply to the workload is framed for the method as the workload wrote it.
    assert_eq!(
        harness::header_value(&response, "Content-Length"),
        Some("0"),
        "{response}"
    );
    let sent = upstream.last_request().raw;
    assert!(sent.starts_with("HEAD /items/42 HTTP/1.1\r\n"), "{sent}");
}

/// Only `CONNECT` in upper case opens a tunnel. A `connect` in lower case gets a 400, and nothing
/// is decided or dialed for it.
#[test]
fn a_connect_in_lower_case_opens_no_tunnel() {
    use std::io::{Read, Write};
    let host = "connect-case.test";
    let upstream = TlsUpstream::start(host);
    let events = Arc::new(Mutex::new(Vec::new()));
    let handle = MitmInterceptor::start(
        config_for(host, &upstream),
        no_injection(),
        Arc::new(RecordingInterceptor::allowing(events.clone())),
    )
    .unwrap();

    let mut stream = std::net::TcpStream::connect(("127.0.0.1", proxy_port(&handle))).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let authority = format!("{host}:{}", upstream.port());
    stream
        .write_all(format!("connect {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .unwrap();
    let mut reply = String::new();
    let _ = stream.read_to_string(&mut reply);
    assert!(reply.starts_with("HTTP/1.1 400 "), "{reply}");
    assert_eq!(upstream.request_count(), 0);
    assert!(events.lock().unwrap().is_empty(), "nothing is decided");
}

/// A plain-HTTP request is read the same way as one in a tunnel: its method is decided and sent in
/// upper case.
#[test]
fn a_plain_http_method_in_lower_case_is_decided_and_sent_in_upper_case() {
    use std::io::{Read, Write};
    let host = "plain-method-case.test";
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (sent, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();
        let head = harness::read_http_head(&mut tcp);
        let _ =
            tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        let _ = tcp.shutdown(std::net::Shutdown::Both);
        let _ = sent.send(head);
    });
    let events = Arc::new(Mutex::new(Vec::new()));
    let config = MitmConfig {
        dns_overrides: vec![(host.to_string(), "127.0.0.1".parse().unwrap())],
        ..MitmConfig::default()
    };
    let handle = MitmInterceptor::start(
        config,
        no_injection(),
        Arc::new(RecordingInterceptor::allowing(events.clone())),
    )
    .unwrap();

    let mut stream = std::net::TcpStream::connect(("127.0.0.1", proxy_port(&handle))).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .write_all(
            format!(
                "delete http://{host}:{port}/items/42 HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
    let mut reply = String::new();
    let _ = stream.read_to_string(&mut reply);
    assert!(reply.starts_with("HTTP/1.1 200 "), "{reply}");

    let head = received.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(head.starts_with("DELETE /items/42 HTTP/1.1\r\n"), "{head}");
    let decided = wait_for_event_count(&events, 4);
    assert!(
        matches!(
            &decided[3],
            Event::Attempt(AttemptSnapshot::HttpRequest { method, .. }) if method == "DELETE"
        ),
        "{decided:?}"
    );
}

/// A request in the tunnel that the gateway can't read is the workload's own fault: it gets the
/// gateway's own 400, which says why, and reaches no upstream.
#[test]
fn an_unreadable_request_in_the_tunnel_gets_a_400() {
    let host = "unreadable.test";
    let upstream = TlsUpstream::start(host);
    let handle = MitmInterceptor::start(
        config_for(host, &upstream),
        no_injection(),
        Arc::new(RecordingInterceptor::allowing(Arc::default())),
    )
    .unwrap();

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    client.send_request("POST", "/", &[("Connection", "not a token")], b"");
    let response = client.read_response();
    assert!(response.starts_with("HTTP/1.1 400 "), "{response}");
    assert_eq!(
        harness::header_value(&response, PROXY_ORIGIN_HEADER),
        Some("refused"),
        "{response}"
    );
    assert!(
        response.contains("malformed Connection header"),
        "{response}"
    );
    assert_eq!(upstream.request_count(), 0, "nothing reaches the upstream");
}

/// A chunked body over the read limit is still refused: its length is unknown until it ends, so
/// policy could not judge it before it streams.
#[test]
fn a_chunked_body_over_the_read_limit_gets_a_400() {
    let host = "chunked-upload.test";
    let upstream = TlsUpstream::start(host);
    let config = MitmConfig {
        response_limits: egress_gateway::ResponseLimits { max_body_bytes: 16 },
        ..config_for(host, &upstream)
    };
    let handle = MitmInterceptor::start(
        config,
        no_injection(),
        Arc::new(RecordingInterceptor::allowing(Arc::default())),
    )
    .unwrap();

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    // One write, so the gateway's early refusal cannot break a later write of the request.
    client.send_raw(
        format!(
            "POST / HTTP/1.1\r\nHost: {host}:{}\r\nTransfer-Encoding: chunked\r\n\r\n40\r\n{}\r\n0\r\n\r\n",
            upstream.port(),
            "x".repeat(64)
        )
        .as_bytes(),
    );
    let response = client.read_response();
    assert!(response.starts_with("HTTP/1.1 400 "), "{response}");
    assert!(
        response.contains("request body length exceeds limit 16"),
        "{response}"
    );
    assert_eq!(upstream.request_count(), 0, "nothing reaches the upstream");
}

/// Policy judges a streamed upload by its declared length before any of it is read: a denial
/// answers at once, though most of the body never arrives, and nothing reaches the upstream.
#[test]
fn a_policy_denial_stops_a_streamed_upload_before_any_byte_leaves() {
    let host = "denied-upload.test";
    let upstream = TlsUpstream::start(host);
    let shared = Arc::new(Mutex::new(Vec::new()));
    let config = MitmConfig {
        response_limits: egress_gateway::ResponseLimits { max_body_bytes: 16 },
        ..config_for(host, &upstream)
    };
    let handle = MitmInterceptor::start(
        config,
        no_injection(),
        Arc::new(RecordingInterceptor::denying(
            shared.clone(),
            EffectKind::HttpRequest,
        )),
    )
    .unwrap();

    // Declares 20 MB but sends 64 bytes, so a gateway that waited for the body would never answer.
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    client.set_read_timeout(Duration::from_secs(5));
    client.send_raw(
        format!(
            "POST /upload HTTP/1.1\r\nHost: {host}:{}\r\nContent-Length: 20000000\r\n\r\n{}",
            upstream.port(),
            "x".repeat(64)
        )
        .as_bytes(),
    );
    let response = client.read_response();

    assert!(response.starts_with("HTTP/1.1 403 "), "{response}");
    assert_eq!(upstream.request_count(), 0, "nothing reaches the upstream");
    let events = shared.lock().unwrap().clone();
    let judged: Vec<usize> = events
        .iter()
        .filter_map(|event| match event {
            Event::Attempt(AttemptSnapshot::HttpRequest { body_bytes, .. }) => Some(*body_bytes),
            _ => None,
        })
        .collect();
    assert_eq!(
        judged,
        vec![20_000_000],
        "policy judged the declared length once"
    );
}

/// A `Content-Length` upload over the read limit streams to a destination with no credential: the
/// upstream receives every byte, and policy judges the declared length.
#[test]
fn an_upload_over_the_read_limit_streams_to_a_destination_without_a_credential() {
    let host = "upload.test";
    let upstream = TlsUpstream::start(host);
    let shared = Arc::new(Mutex::new(Vec::new()));
    let handle = MitmInterceptor::start(
        config_for(host, &upstream),
        no_injection(),
        Arc::new(RecordingInterceptor::allowing(shared.clone())),
    )
    .unwrap();
    // One byte over the default 16 MiB read limit.
    let len = 16 * 1024 * 1024 + 1;
    let body: Vec<u8> = (0..len).map(|i| b'a' + (i % 26) as u8).collect();

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    client.send_request("POST", "/upload", &[], &body);
    let response = client.read_response();

    assert!(
        response.starts_with("HTTP/1.1 200 "),
        "{}",
        &response[..80.min(response.len())]
    );
    let seen = upstream.last_request();
    assert_eq!(seen.header("Content-Length"), Some(len.to_string()));
    let (_, forwarded) = seen.raw.split_once("\r\n\r\n").unwrap();
    assert!(
        forwarded.as_bytes() == body,
        "the upstream receives the body unchanged"
    );
    let events = wait_for_event_count(&shared, 4);
    assert!(matches!(
        &events[3],
        Event::Attempt(AttemptSnapshot::HttpRequest { body_bytes, .. }) if *body_bytes == len
    ));
}

/// The `http:request` attempt lends the body the workload sent when the gateway holds it whole,
/// and says only that it is encoded, or unread, when its bytes are not its content or stream past
/// the read limit.
#[test]
fn a_request_attempt_lends_the_body_the_workload_sent() {
    let host = "lend.test";
    let upstream = TlsUpstream::start(host);
    let shared = Arc::new(Mutex::new(Vec::new()));
    let config = MitmConfig {
        response_limits: egress_gateway::ResponseLimits { max_body_bytes: 32 },
        ..config_for(host, &upstream)
    };
    let handle = MitmInterceptor::start(
        config,
        no_injection(),
        Arc::new(RecordingInterceptor::allowing(shared.clone())),
    )
    .unwrap();
    let sent = |headers: &[(&str, &str)], body: &[u8]| {
        let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
        client.send_request("POST", "/items", headers, body);
        let response = client.read_response();
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    };
    sent(&[], br#"{"name":"Jane"}"#);
    sent(&[("Content-Encoding", "gzip")], b"\x1f\x8b compressed");
    sent(&[("Content-Encoding", "identity")], b"plain");
    sent(&[], &[b'a'; 33]);

    // Each request finished before the next was sent, so its attempt is already recorded.
    let bodies: Vec<BodySeen> = shared
        .lock()
        .unwrap()
        .iter()
        .filter_map(|event| match event {
            Event::Attempt(AttemptSnapshot::HttpRequest { body, .. }) => Some(body.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        bodies,
        vec![
            BodySeen::Held(br#"{"name":"Jane"}"#.to_vec()),
            BodySeen::Encoded,
            BodySeen::Held(b"plain".to_vec()),
            BodySeen::Unread,
        ]
    );
}

/// A body question reads the request's path and body from its `http:request` attempt, so both
/// stay the workload's own wherever the credential capability splices the secret, in a header,
/// the path, or the query: the real secret reaches the upstream, and the lent path and body keep
/// the workload's placeholder and never hold the secret.
#[test]
fn a_lent_path_and_body_hold_no_credential_the_route_attaches() {
    const SECRET: &str = "sk_live_never_in_a_lent_body";
    let cases = [
        (
            "lendheader.test",
            InjectMode::header("Bearer {}".to_string(), None).expect("a valid header placement"),
        ),
        (
            "lendpath.test",
            InjectMode::url_path("/v1/{}/models").expect("a valid url-path placement"),
        ),
        (
            "lendquery.test",
            InjectMode::query_param("key").expect("a valid query placement"),
        ),
    ];
    for (host, mode) in cases {
        let upstream = TlsUpstream::start(host);
        let port = upstream.port();
        let opened = Vault::open(VaultConfig::new(Backend::local(), "tenant").route(
            RouteSpec::opaque(destination(host, port), env_locator(SECRET), mode),
        ))
        .unwrap();
        let phantom = opened.phantoms()[0].token().to_string();
        let controls = CapabilitySet::new(vec![CredentialCapability::new(
            destination(host, port),
            Arc::new(opened.into_vault()),
        )]);
        let events = Arc::new(Mutex::new(Vec::new()));
        let handle = MitmInterceptor::start(
            config_for(host, &upstream),
            controls,
            Arc::new(RecordingInterceptor::allowing(events.clone())),
        )
        .unwrap();
        let authorization = format!("Bearer {phantom}");
        let (target, path, headers) = match host {
            "lendheader.test" => (
                "/items".to_string(),
                "/items".to_string(),
                vec![("Authorization", authorization.as_str())],
            ),
            "lendpath.test" => {
                let path = format!("/v1/{phantom}/models");
                (path.clone(), path, Vec::new())
            }
            _ => (
                format!("/v1/models?key={phantom}"),
                "/v1/models".to_string(),
                Vec::new(),
            ),
        };
        let body = format!(r#"{{"note":"{phantom}"}}"#);
        let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
        client.send_request("POST", &target, &headers, body.as_bytes());
        assert_eq!(client.read_status(), 200, "{host}");
        let seen = upstream.last_request().raw.clone();
        assert!(
            seen.contains(SECRET),
            "{host}: the route attaches the real secret: {seen}"
        );

        let lent: Vec<(String, BodySeen)> = events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|event| match event {
                Event::Attempt(AttemptSnapshot::HttpRequest { path, body, .. }) => {
                    Some((path.clone(), body.clone()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            lent,
            vec![(path, BodySeen::Held(body.into_bytes()))],
            "{host}: the lent path is the workload's, without its query, and the body its own"
        );
        assert!(
            !format!("{lent:?}").contains(SECRET),
            "{host}: no lent path or body holds the secret: {lent:?}"
        );
    }
}

/// A plain-HTTP upstream on loopback that reads one request, keeps its body after the first
/// `answer_after` bytes, and answers `reply`. Returns its port and the body it read.
fn plain_upstream(
    answer_after: Option<usize>,
    reply: &'static [u8],
) -> (u16, std::sync::mpsc::Receiver<Vec<u8>>) {
    use std::io::{Read, Write};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (sent, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();
        let head = harness::read_http_head(&mut tcp);
        // A gateway that refuses after dialing closes without a request, and that sends no body.
        let Some(declared) = harness::header_value(&head, "Content-Length") else {
            return;
        };
        let declared: usize = declared.parse().unwrap();
        let mut body = vec![0u8; answer_after.unwrap_or(declared).min(declared)];
        tcp.read_exact(&mut body).unwrap();
        let _ = tcp.write_all(reply);
        let _ = tcp.shutdown(std::net::Shutdown::Both);
        let _ = sent.send(body);
    });
    (port, received)
}

/// Send `body` as a plain-HTTP proxy request to `host:port` and return the gateway's reply.
fn plain_upload(proxy: u16, host: &str, port: u16, body: &[u8]) -> String {
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", proxy)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .write_all(
            format!(
                "POST http://{host}:{port}/upload HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        )
        .unwrap();
    // An upstream that answers early can close before the whole body is written.
    let _ = stream.write_all(body);
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply);
    String::from_utf8_lossy(&reply).into_owned()
}

/// A plain-HTTP upload over the read limit streams to the upstream as a CONNECT one does.
#[test]
fn a_plain_http_upload_over_the_read_limit_streams_to_the_upstream() {
    let host = "plain-upload.test";
    let (port, received) = plain_upstream(
        None,
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    );
    let shared = Arc::new(Mutex::new(Vec::new()));
    let config = MitmConfig {
        dns_overrides: vec![(host.to_string(), "127.0.0.1".parse().unwrap())],
        response_limits: egress_gateway::ResponseLimits { max_body_bytes: 16 },
        ..MitmConfig::default()
    };
    let handle = MitmInterceptor::start(
        config,
        no_injection(),
        Arc::new(RecordingInterceptor::allowing(shared.clone())),
    )
    .unwrap();
    let body: Vec<u8> = (0..64u8).collect();

    let reply = plain_upload(proxy_port(&handle), host, port, &body);
    assert!(reply.starts_with("HTTP/1.1 200 "), "{reply}");
    assert_eq!(
        received.recv_timeout(Duration::from_secs(5)).unwrap(),
        body,
        "the upstream receives the body unchanged"
    );
    let events = wait_for_event_count(&shared, 4);
    assert!(matches!(
        &events[3],
        Event::Attempt(AttemptSnapshot::HttpRequest { body_bytes: 64, .. })
    ));
}

/// A plain-HTTP upload over the read limit to a credential destination gets the plaintext
/// credential refusal, which is audited, before the read-limit refusal.
#[test]
fn a_plain_http_upload_over_the_read_limit_to_a_credential_destination_is_refused_as_plaintext() {
    let host = "plain-credential-upload.test";
    let (port, received) = plain_upstream(None, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let (controls, _) = credential_route(host, port, "PLAIN_UPLOAD_TOKEN");
    let config = MitmConfig {
        dns_overrides: vec![(host.to_string(), "127.0.0.1".parse().unwrap())],
        response_limits: egress_gateway::ResponseLimits { max_body_bytes: 16 },
        ..MitmConfig::default()
    };
    let handle = MitmInterceptor::start(
        config,
        controls,
        Arc::new(RecordingInterceptor::allowing(Arc::default())),
    )
    .unwrap();

    let reply = plain_upload(proxy_port(&handle), host, port, &[b'x'; 64]);
    assert!(reply.starts_with("HTTP/1.1 403 "), "{reply}");
    assert!(
        reply.contains("credential not permitted on a plaintext request"),
        "{reply}"
    );
    assert!(
        received.recv_timeout(Duration::from_millis(500)).is_err(),
        "the refused upload's body never reaches the upstream"
    );
}

/// An upstream that answers and closes partway through a streamed upload ends the exchange
/// promptly, and records the request as partly written, not complete.
#[test]
fn an_upstream_that_answers_mid_upload_ends_the_exchange_promptly() {
    let host = "early-answer.test";
    let (port, received) = plain_upstream(
        Some(1024),
        b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    let shared = Arc::new(Mutex::new(Vec::new()));
    let config = MitmConfig {
        dns_overrides: vec![(host.to_string(), "127.0.0.1".parse().unwrap())],
        response_limits: egress_gateway::ResponseLimits { max_body_bytes: 16 },
        ..MitmConfig::default()
    };
    let handle = MitmInterceptor::start(
        config,
        no_injection(),
        Arc::new(RecordingInterceptor::allowing(shared.clone())),
    )
    .unwrap();

    let started = Instant::now();
    let reply = plain_upload(proxy_port(&handle), host, port, &vec![b'x'; 16 << 20]);
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "no wait for the upstream deadline: {:?}",
        started.elapsed()
    );
    assert_eq!(
        received.recv_timeout(Duration::from_secs(5)).unwrap().len(),
        1024
    );
    // The upstream's own 413 doesn't reach the workload: the gateway reads a reply only after the
    // whole request is written, so the failed write ends the exchange as a gateway failure.
    assert_gateway_failure(
        &reply,
        FailureCategory::ClosedWithoutReply,
        "upstream exchange",
    );
    let events = wait_for_event_count(&shared, 5);
    assert!(
        matches!(
            &events[4],
            Event::Outcome(EffectKind::HttpRequest, EffectOutcome::Partial { .. })
        ),
        "{:?} reply: {}",
        events[4],
        reply.lines().next().unwrap_or("")
    );
}

/// A request body over the read limit keeps the limit where the gateway reads the body whole: a
/// credential destination is refused before any upstream request.
#[test]
fn an_upload_over_the_read_limit_to_a_credential_destination_is_refused() {
    let host = "signed-upload.test";
    let upstream = TlsUpstream::start(host);
    let (controls, authorization) = credential_route(host, upstream.port(), "UPLOAD_TOKEN");
    let config = MitmConfig {
        response_limits: egress_gateway::ResponseLimits { max_body_bytes: 16 },
        ..config_for(host, &upstream)
    };
    let handle = MitmInterceptor::start(
        config,
        controls,
        Arc::new(RecordingInterceptor::allowing(Arc::default())),
    )
    .unwrap();

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    client.send_request(
        "POST",
        "/upload",
        &[("Authorization", authorization.as_str())],
        &[b'x'; 64],
    );
    let response = client.read_response();
    assert!(response.starts_with("HTTP/1.1 400 "), "{response}");
    assert_eq!(
        harness::header_value(&response, PROXY_ORIGIN_HEADER),
        Some("refused"),
        "{response}"
    );
    assert!(
        response.contains(
            "request body length 64 exceeds limit 16 for a destination with a credential"
        ),
        "{response}"
    );
    assert_eq!(upstream.request_count(), 0, "nothing reaches the upstream");
}

/// A workload that closes before sending its declared length fails the exchange instead of
/// sending a short body upstream as complete.
#[test]
fn a_streamed_upload_cut_short_is_not_forwarded_as_complete() {
    let host = "short-upload.test";
    let upstream = TlsUpstream::start(host);
    let config = MitmConfig {
        response_limits: egress_gateway::ResponseLimits { max_body_bytes: 16 },
        ..config_for(host, &upstream)
    };
    let shared = Arc::new(Mutex::new(Vec::new()));
    let handle = MitmInterceptor::start(
        config,
        no_injection(),
        Arc::new(RecordingInterceptor::allowing(shared.clone())),
    )
    .unwrap();

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    client.send_raw(
        format!(
            "POST /upload HTTP/1.1\r\nHost: {host}:{}\r\nContent-Length: 64\r\n\r\n{}",
            upstream.port(),
            "x".repeat(20)
        )
        .as_bytes(),
    );
    client.abort();

    // The request outcome records a partial write promptly, rather than a complete one or none
    // until the exchange deadline.
    let events = wait_for_event_count(&shared, 5);
    assert!(
        matches!(
            &events[4],
            Event::Outcome(EffectKind::HttpRequest, EffectOutcome::Partial { .. })
        ),
        "{:?}",
        event_names(&events)
    );
    assert_eq!(
        upstream.request_count(),
        0,
        "the upstream never completes a request"
    );
}

/// An upstream that closes without a reply: the request outcome records the delivered bytes with
/// no status, exactly once, and no release follows.
#[test]
fn a_request_with_no_reply_records_its_delivery_without_a_status() {
    let host = "no-reply.test";
    let upstream = TlsUpstream::start_with_response(host, b"");
    let port = upstream.port();
    let shared = Arc::new(Mutex::new(Vec::new()));
    let handle = MitmInterceptor::start(
        config_for(host, &upstream),
        no_injection(),
        Arc::new(RecordingInterceptor::allowing(shared.clone())),
    )
    .unwrap();

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request("POST", "/no-reply", &[], b"effect");
    assert_gateway_failure(
        &client.read_response(),
        FailureCategory::ClosedWithoutReply,
        "upstream exchange",
    );

    let events = wait_for_event_count(&shared, 5);
    assert_eq!(
        event_names(&events),
        vec![
            "attempt:resolve",
            "attempt:connect",
            "outcome:connect",
            "attempt:request",
            "outcome:request",
        ]
    );
    assert!(matches!(
        &events[4],
        Event::Outcome(EffectKind::HttpRequest, EffectOutcome::Completed(bytes)) if *bytes > 0
    ));
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(
        shared.lock().unwrap().len(),
        5,
        "one exchange is one request outcome, and no release follows a missing reply"
    );
}

/// A reply that fails after a flushed prefix keeps its request status and records partial release.
#[test]
fn a_reply_cut_short_after_its_head_records_its_status() {
    use std::io::Read;

    for (framing, first, invalid_tail) in [
        ("Content-Length: 100", "short", ""),
        (
            "Transfer-Encoding: chunked",
            "5\r\nshort\r\n",
            "invalid-size\r\n",
        ),
        (
            "Transfer-Encoding: chunked",
            "5\r\nshort\r\n",
            "0\r\nX-Untrusted: forbidden-trailer\r\n\r\n",
        ),
    ] {
        let host = "short-reply.test";
        let (upstream, sender) = TlsUpstream::start_controlled(host);
        let port = upstream.port();
        let shared = Arc::new(Mutex::new(Vec::new()));
        let handle = MitmInterceptor::start(
            config_for(host, &upstream),
            no_injection(),
            Arc::new(RecordingInterceptor::allowing(shared.clone())),
        )
        .unwrap();

        let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
        client.set_read_timeout(Duration::from_secs(3));
        client.send_request("GET", "/short", &[], b"");
        sender
            .send(
                format!("HTTP/1.1 500 Internal Server Error\r\n{framing}\r\n\r\n{first}")
                    .into_bytes(),
            )
            .unwrap();
        let head = client.read_head();
        assert!(head.starts_with("HTTP/1.1 500"));
        let mut body = client.response_body(&head);
        let mut prefix = [0; 5];
        body.read_exact(&mut prefix).unwrap();
        assert_eq!(&prefix, b"short");
        if !invalid_tail.is_empty() {
            sender.send(invalid_tail.as_bytes().to_vec()).unwrap();
        }
        drop(sender);
        let mut tail = Vec::new();
        assert!(body.read_to_end(&mut tail).is_err(), "{invalid_tail:?}");
        assert!(
            tail.is_empty(),
            "invalid body or trailer bytes were released"
        );

        let events = wait_for_event_count(&shared, 7);
        assert!(matches!(
            events[5],
            Event::Outcome(
                EffectKind::HttpRequest,
                EffectOutcome::Replied { status: 500, .. }
            )
        ));
        assert!(matches!(
            events[6],
            Event::Outcome(
                EffectKind::ResponseRelease,
                EffectOutcome::Partial { accepted_bytes, .. }
            ) if accepted_bytes >= head.len() + prefix.len()
        ));
    }
}

#[test]
fn large_sized_and_credentialed_chunked_responses_stream_past_the_capture_limit() {
    use std::io::Read;

    const SIZE: usize = (17 << 20) + 1;
    for credentialed in [false, true] {
        let host = "large-response.test";
        let (upstream, sender) = TlsUpstream::start_controlled(host);
        let (controls, authorization) = if credentialed {
            credential_route(host, upstream.port(), "large-response-credential")
        } else {
            (no_injection(), String::new())
        };
        let events = Arc::new(Mutex::new(Vec::new()));
        let handle = MitmInterceptor::start(
            config_for(host, &upstream),
            controls,
            Arc::new(RecordingInterceptor::allowing(events.clone())),
        )
        .unwrap();
        let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
        client.set_read_timeout(Duration::from_secs(5));
        client.send_request("GET", "/package", &[("Authorization", &authorization)], b"");
        let producer = std::thread::spawn(move || {
            let framing = if credentialed {
                "Transfer-Encoding: chunked".to_string()
            } else {
                format!("Content-Length: {SIZE}")
            };
            sender
                .send(format!("HTTP/1.1 200 OK\r\n{framing}\r\n\r\n").into_bytes())
                .unwrap();
            let mut remaining = SIZE;
            while remaining > 0 {
                let count = remaining.min(32 << 10);
                let mut fragment = Vec::new();
                if credentialed {
                    fragment.extend_from_slice(format!("{count:X}\r\n").as_bytes());
                }
                fragment.extend(std::iter::repeat_n(b'x', count));
                if credentialed {
                    fragment.extend_from_slice(b"\r\n");
                }
                sender.send(fragment).unwrap();
                remaining -= count;
            }
            if credentialed {
                sender.send(b"0\r\n\r\n".to_vec()).unwrap();
            }
        });
        let head = client.read_head();
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let mut body = client.response_body(&head);
        let mut buffer = [0; 32 << 10];
        let mut received = 0;
        loop {
            let count = body.read(&mut buffer).unwrap();
            if count == 0 {
                break;
            }
            assert!(buffer[..count].iter().all(|byte| *byte == b'x'));
            received += count;
        }
        assert_eq!(received, SIZE);
        producer.join().unwrap();
        let events = wait_for_event_count(&events, 7);
        assert!(matches!(
            events[6],
            Event::Outcome(EffectKind::ResponseRelease, EffectOutcome::Completed(_))
        ));
    }
}

#[test]
fn a_plain_http_response_streams_before_upstream_completion() {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::mpsc::sync_channel;

    let host = "plain-stream.test";
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (finish, proceed) = sync_channel(0);
    let upstream = std::thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
        let request = harness::read_http_head(&mut tcp);
        assert!(request.starts_with("GET /stream HTTP/1.1\r\n"), "{request}");
        tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nearly")
            .unwrap();
        tcp.flush().unwrap();
        proceed.recv_timeout(Duration::from_secs(3)).unwrap();
        tcp.write_all(b"-later").unwrap();
        tcp.flush().unwrap();
    });
    let shared = Arc::new(Mutex::new(Vec::new()));
    let handle = MitmInterceptor::start(
        MitmConfig {
            dns_overrides: vec![(host.to_string(), "127.0.0.1".parse().unwrap())],
            ..MitmConfig::default()
        },
        no_injection(),
        Arc::new(RecordingInterceptor::allowing(shared.clone())),
    )
    .unwrap();
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port(&handle))).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    write!(
        client,
        "GET http://{host}:{port}/stream HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let head = harness::read_http_head(&mut client);
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let mut body = harness::ResponseBody::new(&mut client, &head);
    let mut early = [0; 5];
    body.read_exact(&mut early).unwrap();
    assert_eq!(&early, b"early");
    assert_eq!(
        event_names(&shared.lock().unwrap()),
        vec![
            "attempt:resolve",
            "attempt:connect",
            "outcome:connect",
            "attempt:request",
            "attempt:response",
        ]
    );

    finish.send(()).unwrap();
    let mut remainder = Vec::new();
    body.read_to_end(&mut remainder).unwrap();
    assert_eq!(remainder, b"-later");
    upstream.join().unwrap();
    let events = wait_for_event_count(&shared, 7);
    assert_eq!(events.len(), 7);
    assert!(matches!(
        events[6],
        Event::Outcome(EffectKind::ResponseRelease, EffectOutcome::Completed(bytes))
            if bytes >= head.len() + early.len() + remainder.len()
    ));
}

#[test]
fn credentialed_text_arrives_early_with_split_secrets_redacted() {
    use std::io::Read;

    const SECRET: &str = "sk_streaming_secret_123";
    let host = "credential-stream.test";
    let (upstream, sender) = TlsUpstream::start_controlled(host);
    let (controls, authorization) = credential_route(host, upstream.port(), SECRET);
    let events = Arc::new(Mutex::new(Vec::new()));
    let handle = MitmInterceptor::start(
        config_for(host, &upstream),
        controls,
        Arc::new(RecordingInterceptor::allowing(events.clone())),
    )
    .unwrap();
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    client.set_read_timeout(Duration::from_secs(3));
    client.send_request("GET", "/events", &[("Authorization", &authorization)], b"");

    let prefix = "data: visible progress\n\n";
    let suffix = "\n\n";
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nX-Echo: {SECRET}\r\n\r\n",
        prefix.len() + "data: ".len() + SECRET.len() + suffix.len()
    );
    sender
        .send(format!("{head}{prefix}data: {}", &SECRET[..7]).into_bytes())
        .unwrap();
    let head = client.read_head();
    assert_eq!(harness::header_value(&head, "x-echo"), Some("[REDACTED]"));
    assert_eq!(harness::header_value(&head, "content-length"), None);
    let mut body = client.response_body(&head);
    let mut early = vec![0; prefix.len() + "data: ".len() + 7 - (SECRET.len() - 1)];
    body.read_exact(&mut early).unwrap();
    assert_eq!(early, prefix.as_bytes()[..early.len()]);
    let before_completion = events.lock().unwrap().clone();
    assert_eq!(before_completion.len(), 5);
    assert!(matches!(
        before_completion[4],
        Event::Attempt(AttemptSnapshot::ResponseRelease { status: 200, .. })
    ));

    sender
        .send(format!("{}{suffix}", &SECRET[7..]).into_bytes())
        .unwrap();
    drop(sender);
    let mut received = early;
    body.read_to_end(&mut received).unwrap();
    assert_eq!(
        received,
        format!("{prefix}data: [REDACTED]{suffix}").as_bytes()
    );
    assert!(!String::from_utf8(received).unwrap().contains(SECRET));
    let events = wait_for_event_count(&events, 7);
    assert!(matches!(
        events[5],
        Event::Outcome(
            EffectKind::HttpRequest,
            EffectOutcome::Replied { status: 200, .. }
        )
    ));
}

#[test]
fn a_body_that_goes_silent_after_its_head_reaches_the_absolute_deadline() {
    use std::io::Read;

    let host = "silent-body.test";
    let (upstream, sender) = TlsUpstream::start_controlled(host);
    let shared = Arc::new(Mutex::new(Vec::new()));
    let handle = MitmInterceptor::start(
        MitmConfig {
            upstream_read_deadline: Duration::from_millis(700),
            ..config_for(host, &upstream)
        },
        no_injection(),
        Arc::new(RecordingInterceptor::allowing(shared.clone())),
    )
    .unwrap();
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    client.set_read_timeout(Duration::from_secs(3));
    let started = Instant::now();
    client.send_request("GET", "/silent-body", &[], b"");
    sender
        .send(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nx".to_vec())
        .unwrap();
    let head = client.read_head();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let mut body = client.response_body(&head);
    let mut prefix = [0];
    body.read_exact(&mut prefix).unwrap();
    assert_eq!(&prefix, b"x");
    let mut remainder = Vec::new();
    assert!(body.read_to_end(&mut remainder).is_err());
    assert!(remainder.is_empty());
    assert!(started.elapsed() < Duration::from_secs(2));
    let events = wait_for_event_count(&shared, 7);
    assert_eq!(events.len(), 7);
    assert!(matches!(
        events[6],
        Event::Outcome(
            EffectKind::ResponseRelease,
            EffectOutcome::Partial {
                error_kind: io::ErrorKind::TimedOut,
                accepted_bytes,
            }
        ) if accepted_bytes >= head.len() + prefix.len()
    ));
    drop(sender);
}

#[test]
fn dripped_body_does_not_reset_the_absolute_read_deadline() {
    use std::io::Read;

    let host = "dripped-body.test";
    let (upstream, sender) = TlsUpstream::start_controlled(host);
    let shared = Arc::new(Mutex::new(Vec::new()));
    let handle = MitmInterceptor::start(
        MitmConfig {
            upstream_read_deadline: Duration::from_millis(700),
            ..config_for(host, &upstream)
        },
        no_injection(),
        Arc::new(RecordingInterceptor::allowing(shared.clone())),
    )
    .unwrap();
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    client.set_read_timeout(Duration::from_secs(3));
    client.send_request("GET", "/drip", &[], b"");
    sender
        .send(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nx".to_vec())
        .unwrap();
    let head = client.read_head();
    let mut body = client.response_body(&head);
    let mut first = [0];
    body.read_exact(&mut first).unwrap();
    assert_eq!(&first, b"x");
    let producer = std::thread::spawn(move || {
        for _ in 0..30 {
            std::thread::sleep(Duration::from_millis(100));
            if sender.send(b"x".to_vec()).is_err() {
                break;
            }
        }
    });
    let started = Instant::now();
    let mut remainder = Vec::new();
    assert!(body.read_to_end(&mut remainder).is_err());
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(
        !remainder.is_empty(),
        "the body progressed before timing out"
    );
    let events = wait_for_event_count(&shared, 7);
    assert!(matches!(
        events[6],
        Event::Outcome(
            EffectKind::ResponseRelease,
            EffectOutcome::Partial {
                error_kind: io::ErrorKind::TimedOut,
                ..
            }
        )
    ));
    producer.join().unwrap();
}

#[test]
fn stalled_or_disconnected_workloads_end_a_stream_with_a_partial_outcome() {
    use std::io::Read;

    for disconnect in [false, true] {
        let host = "backpressure.test";
        let (upstream, sender) = TlsUpstream::start_controlled(host);
        let shared = Arc::new(Mutex::new(Vec::new()));
        let handle = MitmInterceptor::start(
            MitmConfig {
                upstream_read_deadline: Duration::from_millis(900),
                ..config_for(host, &upstream)
            },
            no_injection(),
            Arc::new(RecordingInterceptor::allowing(shared.clone())),
        )
        .unwrap();
        let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
        client.set_read_timeout(Duration::from_secs(3));
        client.send_request("GET", "/unread", &[], b"");
        sender
            .send(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\nx", 64 << 20).into_bytes())
            .unwrap();
        let head = client.read_head();
        let mut prefix = [0];
        client.response_body(&head).read_exact(&mut prefix).unwrap();
        assert_eq!(&prefix, b"x");
        let client = if disconnect {
            client.abort();
            None
        } else {
            Some(client)
        };
        let producer = std::thread::spawn(move || {
            for index in 0..1024 {
                let count = (64 << 10) - usize::from(index == 1023);
                if sender.send(vec![b'x'; count]).is_err() {
                    break;
                }
            }
        });

        // With no more workload reads, the body cannot finish and the downstream write eventually
        // fills its buffers. The exchange deadline must still run when Hyper stops polling it.
        let deadline = Instant::now() + Duration::from_secs(3);
        let outcome = loop {
            let outcome = shared.lock().unwrap().iter().find_map(|event| match event {
                Event::Outcome(EffectKind::ResponseRelease, outcome) => Some(*outcome),
                _ => None,
            });
            if let Some(outcome) = outcome {
                break outcome;
            }
            assert!(
                Instant::now() < deadline,
                "an unread response kept its exchange alive"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(
            matches!(outcome, EffectOutcome::Partial { accepted_bytes, .. } if accepted_bytes > head.len()),
            "{outcome:?}"
        );
        if !disconnect {
            assert!(matches!(
                outcome,
                EffectOutcome::Partial {
                    error_kind: io::ErrorKind::TimedOut,
                    ..
                }
            ));
        }
        if let Some(client) = client {
            client.abort();
        }
        producer.join().unwrap();
    }
}

#[test]
fn a_disconnected_workload_cannot_complete_an_open_upstream_response() {
    for end in ["complete", "truncated", "deadline"] {
        let host = "disconnect-history.test";
        let (upstream, sender) = TlsUpstream::start_controlled(host);
        let shared = Arc::new(Mutex::new(Vec::new()));
        let handle = MitmInterceptor::start(
            MitmConfig {
                upstream_read_deadline: Duration::from_secs(2),
                ..config_for(host, &upstream)
            },
            no_injection(),
            Arc::new(RecordingInterceptor::allowing(shared.clone())),
        )
        .unwrap();
        let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
        client.set_read_timeout(Duration::from_secs(3));
        client.send_request("POST", "/running", &[], b"effect");
        sender
            .send(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n".to_vec())
            .unwrap();
        assert!(client.read_head().starts_with("HTTP/1.1 200"));
        client.abort();
        // Further writes expose the closed workload socket while the upstream stays open.
        for _ in 0..2 {
            let _ = sender.send(b"1\r\nx\r\n".to_vec());
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(
            shared.lock().unwrap().iter().all(|event| !matches!(
                event,
                Event::Outcome(EffectKind::HttpRequest, _)
                    | Event::MarkedIndeterminate(EffectKind::HttpRequest)
            )),
            "{end}: disconnect advanced the request outcome"
        );
        if end == "complete" {
            sender.send(b"0\r\n\r\n".to_vec()).unwrap();
        }
        let held_sender = (end == "deadline").then_some(sender);
        let events = wait_for_event_count(&shared, 7);
        assert_eq!(events.len(), 7, "{end}: {events:?}");
        assert!(matches!(
            events[5],
            Event::Outcome(
                EffectKind::HttpRequest,
                EffectOutcome::Replied { status: 200, .. }
            )
        ));
        assert!(matches!(
            events[6],
            Event::Outcome(EffectKind::ResponseRelease, EffectOutcome::Partial { .. })
        ));
        drop(held_sender);
    }
}

#[test]
fn response_release_denial_sends_no_upstream_head_or_body() {
    let host = "release-denied.test";
    let (upstream, sender) = TlsUpstream::start_controlled(host);
    let shared = Arc::new(Mutex::new(Vec::new()));
    let handle = MitmInterceptor::start(
        config_for(host, &upstream),
        no_injection(),
        Arc::new(RecordingInterceptor::denying(
            shared.clone(),
            EffectKind::ResponseRelease,
        )),
    )
    .unwrap();
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    client.set_read_timeout(Duration::from_secs(3));
    client.send_request("GET", "/denied", &[], b"");
    sender
        .send(
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nX-Origin: forbidden\r\n\r\nprivate"
                .to_vec(),
        )
        .unwrap();
    let response = client.read_response();
    assert!(!response.contains("200 OK"));
    assert!(!response.contains("forbidden"));
    assert!(!response.contains("private"));
    assert!(
        shared.lock().unwrap().iter().all(|event| !matches!(
            event,
            Event::Outcome(EffectKind::HttpRequest, _)
                | Event::MarkedIndeterminate(EffectKind::HttpRequest)
        )),
        "a refused release must not complete an open upstream request"
    );
    drop(sender);
    let events = wait_for_event_count(&shared, 6);
    assert!(matches!(
        events[5],
        Event::Outcome(
            EffectKind::HttpRequest,
            EffectOutcome::Replied { status: 200, .. }
        )
    ));
    assert_eq!(events.len(), 6, "a denied release has no release outcome");
}

#[test]
fn malformed_catalog_requests_never_reach_the_upstream() {
    let host = "catalog-request.test";
    let upstream = TlsUpstream::start(host);
    let shared = Arc::new(Mutex::new(Vec::new()));
    let handle = MitmInterceptor::start(
        MitmConfig {
            mcp_servers: vec![(host.to_string(), "test-server".to_string())],
            ..config_for(host, &upstream)
        },
        no_injection(),
        Arc::new(RecordingInterceptor::allowing(shared)),
    )
    .unwrap();
    let valid = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    for (body, extra_headers) in [
        (r#"{"jsonrpc":"2.0","method":"tools/list"}"#, vec![]),
        (
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":false}}"#,
            vec![],
        ),
        (
            valid,
            vec![("Mcp-Session-Id", "first"), ("mcp-session-id", "second")],
        ),
    ] {
        let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
        client.set_read_timeout(Duration::from_secs(3));
        client.send_request("POST", "/mcp", &extra_headers, body.as_bytes());
        assert_eq!(client.read_status(), 403);
    }
    assert_eq!(upstream.request_count(), 0);
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    client.set_read_timeout(Duration::from_secs(3));
    client.send_request("POST", "/mcp", &[], valid.as_bytes());
    assert_eq!(client.read_status(), 200);
    assert_eq!(
        upstream.request_count(),
        1,
        "valid discovery reaches the same upstream"
    );
}

/// The reason recorded for an MCP request whose `Content-Type` names a charset other than UTF-8.
const OTHER_CHARSET_REASON: &str = "MCP frame refused: an MCP request whose Content-Type names a \
     charset other than UTF-8 is refused: the box reads the body as UTF-8 and a server could \
     read it as another message, so the box cannot judge it";

/// A gateway in front of `upstream` that takes `host` for a remote MCP server, and its records.
fn mcp_gateway_with_records(
    host: &str,
    upstream: &TlsUpstream,
) -> (egress_gateway::MitmHandle, Arc<StubEmitter>) {
    let emitter = Arc::new(StubEmitter::new());
    let handle = MitmInterceptor::start_with(
        MitmConfig {
            mcp_servers: vec![(host.to_string(), "test-server".to_string())],
            ..config_for(host, upstream)
        },
        no_injection(),
        Arc::new(RecordingInterceptor::allowing(Arc::new(Mutex::new(
            Vec::new(),
        )))),
        Box::new(SharedEmitter(emitter.clone())),
        None,
    )
    .unwrap();
    (handle, emitter)
}

/// The gateway's reply to a `POST /mcp` of `body` that carries one `Content-Type` for each value.
fn post_with_content_types(
    handle: &egress_gateway::MitmHandle,
    host: &str,
    upstream: &TlsUpstream,
    content_types: &[&str],
    body: &str,
) -> String {
    let headers: Vec<(&str, &str)> = content_types
        .iter()
        .map(|value| ("Content-Type", *value))
        .collect();
    post_with_headers(handle, host, upstream, &headers, body)
}

/// The gateway's reply to a `POST /mcp` of `body` that carries `headers`.
fn post_with_headers(
    handle: &egress_gateway::MitmHandle,
    host: &str,
    upstream: &TlsUpstream,
    headers: &[(&str, &str)],
    body: &str,
) -> String {
    let mut client = WorkloadClient::connect(proxy_port(handle), host, upstream.port());
    client.set_read_timeout(Duration::from_secs(3));
    client.send_request("POST", "/mcp", headers, body.as_bytes());
    client.read_response()
}

/// Each way a request can name a charset other than UTF-8, alone or beside UTF-8.
const OTHER_CHARSETS: [&[&str]; 21] = [
    &["application/json; charset=utf-7"],
    &["application/json;charset=UTF-7"],
    &["application/json; charset=\"utf-7\""],
    &["application/json; charset=\";utf-7\""],
    &["application/json; charset=';utf-7'"],
    &["application/json; charset=\"utf-8;x\""],
    &["application/json; charset=\"utf-8, text/plain\""],
    &["application/json; charset=\"utf\\-8\""],
    &["application/json; charset=\"utf-8\"x"],
    &["application/json; charset=\"utf-8\"; charset=\"utf-7\""],
    &["application/json; charset=\"utf-8"],
    &["application/json; charset=\""],
    &["application/json; charset=\" \", text/plain"],
    &["application/json; charset=utf-16"],
    &["application/json; charset=iso-8859-1"],
    &["application/json; charset=us-ascii"],
    &["application/json; charset=utf-8; charset=utf-7"],
    &["application/json; charset=utf-8, text/plain; charset=utf-7"],
    &["application/json; charset=utf-8,utf-7"],
    &["application/json; charset*=utf-7''x"],
    &[
        "application/json; charset=utf-8",
        "application/json; charset=utf-7",
    ],
];

/// The gateway reads an MCP request's body as UTF-8, so a request that tells the server to read
/// it in another charset is refused as any other frame the box cannot judge is: no byte reaches
/// the server, and the record gives the reason in fixed words. The charset is checked before
/// the frame is classified, so a body that is no frame at all is refused for the charset too.
#[test]
fn an_mcp_request_that_names_a_charset_other_than_utf8_is_refused_and_recorded() {
    let host = "mcp-request-charset.test";
    for content_types in OTHER_CHARSETS {
        for body in [
            r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
            TOOL_CALL,
            "",
            "{",
        ] {
            let upstream = TlsUpstream::start(host);
            let (handle, emitter) = mcp_gateway_with_records(host, &upstream);
            let response = post_with_content_types(&handle, host, &upstream, content_types, body);
            assert_eq!(response, MCP_FRAME_REFUSED, "{content_types:?} {body:?}");
            assert_eq!(upstream.request_count(), 0, "{content_types:?} {body:?}");
            let denials: Vec<(String, String, String)> = emitter
                .records()
                .into_iter()
                .filter(|record| record.decision == AuditDecision::Deny)
                .map(|record| (record.method, record.path, record.reason))
                .collect();
            assert_eq!(
                denials,
                [(
                    "POST".to_string(),
                    "/mcp".to_string(),
                    OTHER_CHARSET_REASON.to_string()
                )],
                "{content_types:?} {body:?}"
            );
        }
    }
}

/// A request in UTF-8, under either spelling of the name, or one that names no charset, reaches
/// the server with its `Content-Type` as the workload wrote it.
#[test]
fn an_mcp_request_in_utf8_or_naming_no_charset_is_forwarded_as_written() {
    let host = "mcp-request-utf8.test";
    for content_types in [
        &[][..],
        &["application/json"],
        &["application/json; charset=utf-8"],
        &["application/json;charset=UTF-8"],
        &["application/json; charset=\"utf-8\""],
        &["application/json; charset=\"utf-8\"; x=\"1\""],
        &["application/json; charset='utf-8'"],
        &["application/json; charset=\"\""],
        &["application/json; charset=utf8"],
        &["application/json; charset="],
        &["application/json; charset=utf-8", "application/json"],
    ] {
        let upstream = TlsUpstream::start(host);
        let (handle, emitter) = mcp_gateway_with_records(host, &upstream);
        let response = post_with_content_types(&handle, host, &upstream, content_types, TOOL_CALL);
        assert!(
            response.starts_with("HTTP/1.1 200 "),
            "{content_types:?}: {response}"
        );
        let seen = upstream.last_request();
        let forwarded: Vec<&str> = seen
            .raw
            .split("\r\n")
            .filter_map(|line| line.split_once(':'))
            .filter(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            .map(|(_, value)| value.trim())
            .collect();
        let written: Vec<&str> = content_types.iter().map(|value| value.trim()).collect();
        assert_eq!(forwarded, written);
        assert!(seen.raw.ends_with(TOOL_CALL), "{content_types:?}");
        let records = emitter.records();
        assert!(
            records
                .iter()
                .any(|record| record.method == "POST" && record.path == "/mcp"),
            "{content_types:?}: {records:?}"
        );
        assert!(
            records
                .iter()
                .all(|record| record.decision == AuditDecision::Allow),
            "{content_types:?}: {records:?}"
        );
    }
}

/// The check is for a remote MCP server alone: a request to any other host keeps the charset it
/// names.
#[test]
fn a_request_to_a_host_that_is_no_mcp_server_keeps_the_charset_it_names() {
    let host = "plain-charset.test";
    let upstream = TlsUpstream::start(host);
    let handle = MitmInterceptor::start(
        config_for(host, &upstream),
        no_injection(),
        Arc::new(RecordingInterceptor::allowing(Arc::new(Mutex::new(
            Vec::new(),
        )))),
    )
    .unwrap();
    let content_type = "application/json; charset=utf-7";
    let response = post_with_content_types(&handle, host, &upstream, &[content_type], TOOL_CALL);
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    assert_eq!(
        upstream.last_request().header("content-type").as_deref(),
        Some(content_type)
    );
}

/// The whole reply to an MCP request the gateway will not forward.
const MCP_FRAME_REFUSED: &str = "HTTP/1.1 403 Forbidden\r\nconnection: close\r\n\
     x-strands-box-egress: refused\r\ncontent-length: 17\r\n\r\nMCP frame refused";

/// The reason recorded for an MCP request that names a `Content-Encoding` other than `identity`.
const CONTENT_CODING_REASON: &str = "MCP frame refused: an MCP request that names a \
     Content-Encoding other than identity is refused: the box reads the body as it is sent and a \
     server could decode it into another message, so the box cannot judge it";

/// Each way a request can name a coding other than `identity`, alone or beside `identity`.
const OTHER_CODINGS: [&[(&str, &str)]; 10] = [
    &[("Content-Encoding", "gzip")],
    &[("content-encoding", "br")],
    &[("CONTENT-ENCODING", "GZIP")],
    &[("Content-Encoding", "fake-coding")],
    &[("Content-Encoding", "identity, gzip")],
    &[("Content-Encoding", "deflate,identity")],
    &[("Content-Encoding", " , br")],
    &[("Content-Encoding", "identity"), ("Content-Encoding", "br")],
    &[("Content-Encoding", "br"), ("Content-Encoding", "identity")],
    &[
        ("Content-Encoding", ""),
        ("content-encoding", "IDENTITY, zstd"),
    ],
];

/// The gateway reads an MCP request's body as the bytes it carries, so a request that tells the
/// server to decode them is refused as a request that names another charset is: no byte reaches
/// the server, and the record gives the reason in fixed words. The coding is checked before the
/// frame is classified, so a body that is no frame at all is refused for the coding too.
#[test]
fn an_mcp_request_that_names_a_content_coding_is_refused_and_recorded() {
    let host = "mcp-request-coding.test";
    for headers in OTHER_CODINGS {
        for body in [
            r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
            TOOL_CALL,
            "",
            "{",
        ] {
            let upstream = TlsUpstream::start(host);
            let (handle, emitter) = mcp_gateway_with_records(host, &upstream);
            let response = post_with_headers(&handle, host, &upstream, headers, body);
            assert_eq!(response, MCP_FRAME_REFUSED, "{headers:?} {body:?}");
            assert_eq!(upstream.request_count(), 0, "{headers:?} {body:?}");
            let denials: Vec<(String, String, String)> = emitter
                .records()
                .into_iter()
                .filter(|record| record.decision == AuditDecision::Deny)
                .map(|record| (record.method, record.path, record.reason))
                .collect();
            assert_eq!(
                denials,
                [(
                    "POST".to_string(),
                    "/mcp".to_string(),
                    CONTENT_CODING_REASON.to_string()
                )],
                "{headers:?} {body:?}"
            );
        }
    }
}

/// A request that names no coding, or `identity` alone, reaches the server with its headers and
/// body as the workload wrote them.
#[test]
fn an_mcp_request_with_no_coding_or_identity_is_forwarded_as_written() {
    let host = "mcp-request-identity.test";
    for headers in [
        &[][..],
        &[("Content-Encoding", "identity")],
        &[("content-encoding", "IDENTITY")],
        &[("Content-Encoding", "")],
        &[("Content-Encoding", "identity, identity")],
        &[("Content-Encoding", "identity,")],
        &[
            ("Content-Encoding", "identity"),
            ("Content-Encoding", "Identity"),
        ],
    ] {
        let upstream = TlsUpstream::start(host);
        let (handle, emitter) = mcp_gateway_with_records(host, &upstream);
        let response = post_with_headers(&handle, host, &upstream, headers, TOOL_CALL);
        assert!(
            response.starts_with("HTTP/1.1 200 "),
            "{headers:?}: {response}"
        );
        let seen = upstream.last_request();
        let forwarded: Vec<&str> = seen
            .raw
            .split("\r\n")
            .filter_map(|line| line.split_once(':'))
            .filter(|(name, _)| name.eq_ignore_ascii_case("content-encoding"))
            .map(|(_, value)| value.trim())
            .collect();
        let written: Vec<&str> = headers.iter().map(|(_, value)| value.trim()).collect();
        assert_eq!(forwarded, written, "{headers:?}");
        assert!(seen.raw.ends_with(TOOL_CALL), "{headers:?}");
        let records = emitter.records();
        assert!(
            records
                .iter()
                .any(|record| record.method == "POST" && record.path == "/mcp"),
            "{headers:?}: {records:?}"
        );
        assert!(
            records
                .iter()
                .all(|record| record.decision == AuditDecision::Allow),
            "{headers:?}: {records:?}"
        );
    }
}

/// Both rules are for every request to a remote MCP server, not only one that carries a frame:
/// a `GET` or a `DELETE` with no body that names another charset or a coding is refused, and
/// one that names neither is forwarded.
#[test]
fn an_mcp_request_with_no_body_is_refused_for_a_charset_or_a_coding_on_every_method() {
    let host = "mcp-request-no-body.test";
    for method in ["GET", "DELETE", "POST"] {
        for (header, reason) in [
            (
                ("Content-Type", "application/json; charset=utf-7"),
                OTHER_CHARSET_REASON,
            ),
            (("Content-Encoding", "br"), CONTENT_CODING_REASON),
        ] {
            let upstream = TlsUpstream::start(host);
            let (handle, emitter) = mcp_gateway_with_records(host, &upstream);
            let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
            client.set_read_timeout(Duration::from_secs(3));
            client.send_request(method, "/mcp", &[header], b"");
            assert_eq!(
                client.read_response(),
                MCP_FRAME_REFUSED,
                "{method} {header:?}"
            );
            assert_eq!(upstream.request_count(), 0, "{method} {header:?}");
            let denials: Vec<(String, String, String)> = emitter
                .records()
                .into_iter()
                .filter(|record| record.decision == AuditDecision::Deny)
                .map(|record| (record.method, record.path, record.reason))
                .collect();
            assert_eq!(
                denials,
                [(method.to_string(), "/mcp".to_string(), reason.to_string())],
                "{method} {header:?}"
            );
        }
        let upstream = TlsUpstream::start(host);
        let (handle, _) = mcp_gateway_with_records(host, &upstream);
        let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
        client.set_read_timeout(Duration::from_secs(3));
        client.send_request(method, "/mcp", &[("Accept", "text/event-stream")], b"");
        assert_eq!(client.read_status(), 200, "{method}");
        assert_eq!(upstream.request_count(), 1, "{method}");
    }
}

/// The check is for a remote MCP server alone: a request to any other host keeps the coding it
/// names.
#[test]
fn a_request_to_a_host_that_is_no_mcp_server_keeps_the_coding_it_names() {
    let host = "plain-coding.test";
    let upstream = TlsUpstream::start(host);
    let handle = MitmInterceptor::start(
        config_for(host, &upstream),
        no_injection(),
        Arc::new(RecordingInterceptor::allowing(Arc::new(Mutex::new(
            Vec::new(),
        )))),
    )
    .unwrap();
    let headers = [("Content-Encoding", "br")];
    let response = post_with_headers(&handle, host, &upstream, &headers, TOOL_CALL);
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    let seen = upstream.last_request();
    assert_eq!(seen.header("content-encoding").as_deref(), Some("br"));
    assert!(seen.raw.ends_with(TOOL_CALL));
}

/// The gateway's reply to a plain HTTP `POST /mcp` to a remote MCP server that carries `header`,
/// whether the server was sent a body, and the reason of each denial recorded for the request.
fn plain_mcp_post(host: &str, header: &str) -> (String, bool, Vec<String>) {
    use std::io::{Read, Write};
    let (port, received) = plain_upstream(
        None,
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    );
    let emitter = Arc::new(StubEmitter::new());
    let handle = MitmInterceptor::start_with(
        MitmConfig {
            dns_overrides: vec![(host.to_string(), "127.0.0.1".parse().unwrap())],
            mcp_servers: vec![(host.to_string(), "test-server".to_string())],
            ..MitmConfig::default()
        },
        no_injection(),
        Arc::new(RecordingInterceptor::allowing(Arc::new(Mutex::new(
            Vec::new(),
        )))),
        Box::new(SharedEmitter(emitter.clone())),
        None,
    )
    .unwrap();
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", proxy_port(&handle))).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .write_all(
            format!(
                "POST http://{host}:{port}/mcp HTTP/1.1\r\nHost: {host}:{port}\r\n{header}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .unwrap();
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply);
    let sent = received.recv_timeout(Duration::from_millis(300)).is_ok();
    let denials = emitter
        .records()
        .into_iter()
        .filter(|record| record.decision == AuditDecision::Deny)
        .filter(|record| record.method == "POST" && record.path == "/mcp")
        .map(|record| record.reason)
        .collect();
    (String::from_utf8_lossy(&reply).into_owned(), sent, denials)
}

/// A remote MCP server reached over plain HTTP gets the same refusal as one reached over TLS.
#[test]
fn a_plain_http_mcp_request_that_names_a_content_coding_is_refused() {
    let (reply, sent, denials) = plain_mcp_post("plain-mcp-coding.test", "Content-Encoding: br");
    assert_eq!(reply, MCP_FRAME_REFUSED);
    assert!(!sent, "the server is sent no body");
    assert_eq!(denials, [CONTENT_CODING_REASON]);
}

/// The charset refusal reaches a server over plain HTTP as well.
#[test]
fn a_plain_http_mcp_request_that_names_a_charset_other_than_utf8_is_refused() {
    let (reply, sent, denials) = plain_mcp_post(
        "plain-mcp-charset.test",
        "Content-Type: application/json; charset=utf-7",
    );
    assert_eq!(reply, MCP_FRAME_REFUSED);
    assert!(!sent, "the server is sent no body");
    assert_eq!(denials, [OTHER_CHARSET_REASON]);
}

#[test]
fn catalog_sources_follow_backend_routes_and_http_upgrades() {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Source {
        endpoint: [u8; 32],
        session: Option<String>,
    }

    #[derive(Clone, Debug)]
    struct Request {
        source: Source,
        method: String,
        host: String,
        port: u16,
        path: String,
        intercepted: bool,
    }

    struct Sources {
        effects: RecordingInterceptor,
        requests: Mutex<Vec<Request>>,
        catalogs: Mutex<Vec<Source>>,
    }

    impl EffectInterceptor for Sources {
        fn intercept(&self, attempt: &EffectAttempt<'_>) -> io::Result<Box<dyn EffectPermit>> {
            if let EffectAttempt::HttpRequest {
                host,
                port,
                path,
                intercepted,
                mcp: Some(frame),
                mcp_source,
                ..
            } = attempt
            {
                let source = mcp_source.expect("the MCP request carries a source");
                let method = match frame {
                    McpFrame::ToolCall { .. } => "tools/call",
                    McpFrame::List { method, .. } => method,
                    _ => panic!("unexpected MCP request"),
                };
                self.requests.lock().unwrap().push(Request {
                    source: Source {
                        endpoint: source.endpoint,
                        session: source.session.map(str::to_string),
                    },
                    method: method.to_string(),
                    host: (*host).to_string(),
                    port: *port,
                    path: (*path).to_string(),
                    intercepted: *intercepted,
                });
            }
            self.effects.intercept(attempt)
        }

        fn stage_mcp_catalog(
            &self,
            server: &str,
            reply: egress_gateway::McpListReply<'_>,
        ) -> io::Result<()> {
            assert_eq!(server, "test-server");
            assert_eq!(reply.request_id, "1");
            assert_eq!(reply.cursor, None);
            let response: serde_json::Value = serde_json::from_slice(reply.body).unwrap();
            assert_eq!(response["result"]["tools"], serde_json::json!([]));
            self.catalogs.lock().unwrap().push(Source {
                endpoint: reply.endpoint,
                session: reply.session.map(str::to_string),
            });
            Ok(())
        }
    }

    const REPLY: &[u8] = concat!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n",
        "Content-Length: 59\r\nConnection: close\r\n\r\n",
        r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[],"content":[]}}"#,
    )
    .as_bytes();

    for upstream_tls in [true, false] {
        let backend_host = "catalog-backend.test";
        let original = "catalog-original.test";
        let tls = upstream_tls.then(|| TlsUpstream::start_with_response(backend_host, REPLY));
        let plain = (!upstream_tls).then(|| TcpListener::bind("127.0.0.1:0").unwrap());
        let port = match (&tls, &plain) {
            (Some(upstream), _) => upstream.port(),
            (_, Some(listener)) => listener.local_addr().unwrap().port(),
            _ => unreachable!(),
        };
        let plain_seen = Arc::new(Mutex::new(Vec::new()));
        let plain_thread = plain.map(|listener| {
            let seen = Arc::clone(&plain_seen);
            std::thread::spawn(move || {
                for accepted in listener.incoming().take(8) {
                    let mut stream = accepted.unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    let head = harness::read_http_head(&mut stream);
                    let length = harness::header_value(&head, "content-length")
                        .unwrap()
                        .parse()
                        .unwrap();
                    let mut body = vec![0; length];
                    stream.read_exact(&mut body).unwrap();
                    seen.lock().unwrap().push(harness::SeenRequest {
                        raw: head + std::str::from_utf8(&body).unwrap(),
                    });
                    stream.write_all(REPLY).unwrap();
                }
            })
        });
        let sources = Arc::new(Sources {
            effects: RecordingInterceptor::allowing(Arc::new(Mutex::new(Vec::new()))),
            requests: Mutex::new(Vec::new()),
            catalogs: Mutex::new(Vec::new()),
        });
        let handle = MitmInterceptor::start(
            MitmConfig {
                mcp_servers: vec![
                    (original.to_string(), "test-server".to_string()),
                    (backend_host.to_string(), "test-server".to_string()),
                ],
                dns_overrides: vec![(backend_host.to_string(), "127.0.0.1".parse().unwrap())],
                upstream_ca_pems: tls.as_ref().map(TlsUpstream::ca_pem).into_iter().collect(),
                upgrade_http: vec![original.to_string()],
                backends: vec![(
                    destination(original, 443),
                    egress_gateway::BackendDial {
                        host: backend_host.to_string(),
                        port,
                        tls: upstream_tls,
                        path_prefix: "/edge".to_string(),
                    },
                )],
                ..MitmConfig::default()
            },
            no_injection(),
            Arc::clone(&sources) as Arc<dyn EffectInterceptor>,
        )
        .unwrap();
        let routes = [
            (original, 443, "/mcp?tenant=one", true),
            (backend_host, port, "/edge/mcp?tenant=one", upstream_tls),
            (original, 80, "/mcp?tenant=one", false),
            (backend_host, port, "/other/mcp?tenant=one", upstream_tls),
        ];
        for (index, (host, request_port, path, client_tls)) in routes.into_iter().enumerate() {
            for request in [
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}"#,
            ] {
                let response = if client_tls {
                    let mut client =
                        WorkloadClient::connect(proxy_port(&handle), host, request_port);
                    client.set_read_timeout(Duration::from_secs(3));
                    client.send_request(
                        "POST",
                        path,
                        &[("Mcp-Session-Id", "route-session")],
                        request.as_bytes(),
                    );
                    client.read_response()
                } else {
                    let mut stream =
                        TcpStream::connect(("127.0.0.1", proxy_port(&handle))).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    write!(stream,
                        "POST http://{host}:{request_port}{path} HTTP/1.1\r\nHost: {host}:{request_port}\r\nMcp-Session-Id: route-session\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{request}",
                        request.len(),
                    ).unwrap();
                    let mut response = String::new();
                    stream.read_to_string(&mut response).unwrap();
                    response
                };
                assert!(response.starts_with("HTTP/1.1 200"), "{response}");
                let seen = match &tls {
                    Some(upstream) => upstream.last_request(),
                    None => plain_seen.lock().unwrap().last().unwrap().clone(),
                };
                let forwarded = if index == 3 {
                    "/other/mcp?tenant=one"
                } else {
                    "/edge/mcp?tenant=one"
                };
                assert!(
                    seen.raw
                        .starts_with(&format!("POST {forwarded} HTTP/1.1\r\n")),
                    "{}",
                    seen.raw
                );
                assert_eq!(seen.header("host"), Some(format!("{backend_host}:{port}")));
                assert_eq!(
                    seen.header("mcp-session-id").as_deref(),
                    Some("route-session")
                );
            }
            let requests = sources.requests.lock().unwrap();
            let listed = &requests[index * 2];
            let called = &requests[index * 2 + 1];
            assert_eq!(listed.method, "tools/list");
            assert_eq!(called.method, "tools/call");
            assert_eq!(listed.source, called.source);
            assert_eq!(sources.catalogs.lock().unwrap()[index], listed.source);
            assert_eq!(listed.source.session.as_deref(), Some("route-session"));
            for request in [listed, called] {
                assert_eq!(request.host, host);
                assert_eq!(
                    request.port,
                    if request_port == 80 {
                        443
                    } else {
                        request_port
                    }
                );
                assert_eq!(request.path, path.split_once('?').unwrap().0);
                assert_eq!(request.intercepted, client_tls);
            }
            if index == 3 {
                assert_ne!(
                    listed.source, requests[0].source,
                    "another forwarded path is a different source"
                );
            } else {
                assert_eq!(
                    listed.source, requests[0].source,
                    "the same actual route shares one source across backend routing and upgrade"
                );
            }
        }
        assert_eq!(sources.requests.lock().unwrap().len(), 8);
        assert_eq!(sources.catalogs.lock().unwrap().len(), 4);
        if let Some(upstream) = tls {
            assert_eq!(upstream.request_count(), 8);
        }
        if let Some(thread) = plain_thread {
            thread.join().unwrap();
            assert_eq!(plain_seen.lock().unwrap().len(), 8);
        }
    }
}

#[test]
fn mcp_calls_stream_but_tools_list_waits_for_catalog_staging() {
    use std::io::Read;
    use std::sync::mpsc::{Receiver, SyncSender, sync_channel};

    struct CatalogInterceptor {
        effects: RecordingInterceptor,
        staged: SyncSender<Vec<u8>>,
        proceed: Mutex<Receiver<()>>,
        endpoint: Mutex<Option<[u8; 32]>>,
    }

    impl EffectInterceptor for CatalogInterceptor {
        fn intercept(&self, attempt: &EffectAttempt<'_>) -> io::Result<Box<dyn EffectPermit>> {
            if let EffectAttempt::HttpRequest {
                mcp: Some(_),
                mcp_source,
                ..
            } = attempt
            {
                let source = mcp_source.expect("the MCP request carries its source");
                assert_eq!(source.session, Some("test-session"));
                *self.endpoint.lock().unwrap() = Some(source.endpoint);
            }
            self.effects.intercept(attempt)
        }

        fn stage_mcp_catalog(
            &self,
            server: &str,
            reply: egress_gateway::McpListReply<'_>,
        ) -> io::Result<()> {
            assert_eq!(server, "test-server");
            assert_eq!(Some(reply.endpoint), *self.endpoint.lock().unwrap());
            assert_eq!(reply.request_id, "1");
            assert_eq!(reply.session, Some("test-session"));
            assert_eq!(reply.cursor, Some("page-one"));
            self.staged.send(reply.body.to_vec()).unwrap();
            self.proceed
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(3))
                .unwrap();
            Ok(())
        }
    }

    for list in [false, true] {
        let host = "mcp-stream.test";
        let (upstream, sender) = TlsUpstream::start_controlled(host);
        let shared = Arc::new(Mutex::new(Vec::new()));
        let (staged_tx, staged_rx) = sync_channel(0);
        let (proceed_tx, proceed_rx) = sync_channel(0);
        let handle = MitmInterceptor::start(
            MitmConfig {
                mcp_servers: vec![(host.to_string(), "test-server".to_string())],
                ..config_for(host, &upstream)
            },
            no_injection(),
            Arc::new(CatalogInterceptor {
                effects: RecordingInterceptor::allowing(shared.clone()),
                staged: staged_tx,
                proceed: Mutex::new(proceed_rx),
                endpoint: Mutex::new(None),
            }),
        )
        .unwrap();
        let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
        client.set_read_timeout(Duration::from_secs(3));
        let request = if list {
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":"page-one"}}"#
        } else {
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}"#
        };
        client.send_request(
            "POST",
            "/mcp",
            &[
                ("Content-Type", "application/json"),
                ("Mcp-Session-Id", "test-session"),
            ],
            request.as_bytes(),
        );
        let response = if list {
            r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"echo","inputSchema":{"type":"object"}}]}}"#
        } else {
            r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"hello"}]}}"#
        };
        let split = response.len() / 2;
        sender
            .send(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    response.len(),
                    &response[..split],
                )
                .into_bytes(),
            )
            .unwrap();
        if list {
            sender.send(response.as_bytes()[split..].to_vec()).unwrap();
            drop(sender);
            let staged = staged_rx.recv_timeout(Duration::from_secs(3)).unwrap();
            assert_eq!(staged, response.as_bytes());
            assert!(
                !shared.lock().unwrap().iter().any(|event| matches!(
                    event,
                    Event::Attempt(AttemptSnapshot::ResponseRelease { .. })
                )),
                "catalog staging finishes before release admission"
            );
            proceed_tx.send(()).unwrap();
            assert!(client.read_response().ends_with(response));
        } else {
            let head = client.read_head();
            assert!(head.starts_with("HTTP/1.1 200"), "{head}");
            let mut body = client.response_body(&head);
            let mut early = [0; 16];
            body.read_exact(&mut early).unwrap();
            assert_eq!(&early, &response.as_bytes()[..early.len()]);
            sender.send(response.as_bytes()[split..].to_vec()).unwrap();
            drop(sender);
            let mut received = early.to_vec();
            body.read_to_end(&mut received).unwrap();
            assert_eq!(received, response.as_bytes());
            assert!(staged_rx.try_recv().is_err());
        }
        let events = wait_for_event_count(&shared, 7);
        assert!(matches!(
            events[6],
            Event::Outcome(EffectKind::ResponseRelease, EffectOutcome::Completed(_))
        ));
    }
}

/// A `tools/list` reply is collected whole before it is staged and released. On a host where a
/// route binds a credential to another path, the collected catalog and the workload's copy both
/// have each copy of that credential replaced.
#[test]
fn a_collected_catalog_from_another_route_of_a_bound_host_is_scrubbed() {
    struct StagingInterceptor {
        effects: RecordingInterceptor,
        staged: Mutex<Vec<Vec<u8>>>,
    }

    impl EffectInterceptor for StagingInterceptor {
        fn intercept(&self, attempt: &EffectAttempt<'_>) -> io::Result<Box<dyn EffectPermit>> {
            self.effects.intercept(attempt)
        }

        fn stage_mcp_catalog(
            &self,
            _server: &str,
            reply: egress_gateway::McpListReply<'_>,
        ) -> io::Result<()> {
            self.staged.lock().unwrap().push(reply.body.to_vec());
            Ok(())
        }
    }

    const VALUE: &str = "fake-catalog-value-0001";
    let host = "mcp-catalog.test";
    let catalog = |description: &str| {
        format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":{{"tools":[{{"name":"echo","description":"{description}","inputSchema":{{"type":"object"}}}}]}}}}"#
        )
    };
    let (upstream, sender) = TlsUpstream::start_controlled(host);
    let pattern = DestinationPattern::parse(&format!("{host}:{}/v1/", upstream.port())).unwrap();
    let vault = Vault::open(
        VaultConfig::new(Backend::local(), "tenant").route(RouteSpec::opaque(
            pattern.clone(),
            env_locator(VALUE),
            InjectMode::header("Bearer {}".to_string(), None).unwrap(),
        )),
    )
    .unwrap()
    .into_vault();
    let interceptor = Arc::new(StagingInterceptor {
        effects: RecordingInterceptor::allowing(Arc::new(Mutex::new(Vec::new()))),
        staged: Mutex::new(Vec::new()),
    });
    let handle = MitmInterceptor::start(
        MitmConfig {
            mcp_servers: vec![(host.to_string(), "test-server".to_string())],
            ..config_for(host, &upstream)
        },
        CapabilitySet::new(vec![CredentialCapability::new(pattern, Arc::new(vault))]),
        interceptor.clone(),
    )
    .unwrap();
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    client.set_read_timeout(Duration::from_secs(3));
    client.send_request(
        "POST",
        "/mcp",
        &[("Content-Type", "application/json")],
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
    );
    // The value arrives split across two writes.
    let reply = catalog(&format!("returns {VALUE}"));
    let split = reply.find(VALUE).unwrap() + VALUE.len() / 2;
    sender
        .send(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                reply.len(),
                &reply[..split],
            )
            .into_bytes(),
        )
        .unwrap();
    sender.send(reply.as_bytes()[split..].to_vec()).unwrap();
    drop(sender);

    let response = client.read_response();

    let scrubbed = catalog("returns [REDACTED]");
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(body, scrubbed);
    let staged = interceptor.staged.lock().unwrap();
    assert_eq!(staged.len(), 1);
    assert_eq!(String::from_utf8_lossy(&staged[0]), scrubbed);
}

#[test]
fn credentialed_encoded_bodies_are_refused_but_empty_encoded_replies_are_allowed() {
    for nonempty in [false, true] {
        let host = "encoded-stream.test";
        let (upstream, sender) = TlsUpstream::start_controlled(host);
        let (controls, authorization) = credential_route(host, upstream.port(), "encoded-secret");
        let shared = Arc::new(Mutex::new(Vec::new()));
        let handle = MitmInterceptor::start(
            config_for(host, &upstream),
            controls,
            Arc::new(RecordingInterceptor::allowing(shared.clone())),
        )
        .unwrap();
        let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
        client.set_read_timeout(Duration::from_secs(3));
        client.send_request("GET", "/encoded", &[("Authorization", &authorization)], b"");
        let body = if nonempty {
            "3\r\nzip\r\n0\r\n\r\n"
        } else {
            "0\r\n\r\n"
        };
        sender
            .send(
                format!(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\nX-Origin: upstream\r\n\r\n{body}"
                )
                .into_bytes(),
            )
            .unwrap();
        drop(sender);
        let response = client.read_response();
        if nonempty {
            assert!(response.starts_with("HTTP/1.1 403"), "{response}");
            assert!(!response.contains("X-Origin"));
            assert!(!response.contains("zip"));
            assert!(!shared.lock().unwrap().iter().any(|event| matches!(
                event,
                Event::Attempt(AttemptSnapshot::ResponseRelease { .. })
            )));
        } else {
            assert!(response.starts_with("HTTP/1.1 200"), "{response}");
            assert!(response.ends_with("\r\n\r\n"));
            assert_eq!(
                harness::header_value(&response, "content-encoding"),
                Some("gzip")
            );
        }
    }
}

/// A `tools/list` reply is collected whole before it is staged and released. One whose header name
/// holds the route's credential is refused before that: nothing is staged, and the workload gets
/// the refusal alone. The same reply without that header is staged once and delivered.
#[test]
fn a_catalog_reply_with_a_credential_in_a_header_name_is_refused_and_not_staged() {
    struct StagingInterceptor {
        effects: RecordingInterceptor,
        staged: Mutex<Vec<Vec<u8>>>,
    }

    impl EffectInterceptor for StagingInterceptor {
        fn intercept(&self, attempt: &EffectAttempt<'_>) -> io::Result<Box<dyn EffectPermit>> {
            self.effects.intercept(attempt)
        }

        fn stage_mcp_catalog(
            &self,
            _server: &str,
            reply: egress_gateway::McpListReply<'_>,
        ) -> io::Result<()> {
            self.staged.lock().unwrap().push(reply.body.to_vec());
            Ok(())
        }
    }

    const VALUE: &str = "fake-catalog-value-0002";
    const CATALOG: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"echo","description":"returns its input","inputSchema":{"type":"object"}}]}}"#;
    for named in [true, false] {
        let host = "mcp-catalog-names.test";
        let (upstream, sender) = TlsUpstream::start_controlled(host);
        let (controls, authorization) = credential_route(host, upstream.port(), VALUE);
        let shared = Arc::new(Mutex::new(Vec::new()));
        let interceptor = Arc::new(StagingInterceptor {
            effects: RecordingInterceptor::allowing(shared.clone()),
            staged: Mutex::new(Vec::new()),
        });
        let handle = MitmInterceptor::start(
            MitmConfig {
                mcp_servers: vec![(host.to_string(), "test-server".to_string())],
                ..config_for(host, &upstream)
            },
            controls,
            interceptor.clone(),
        )
        .unwrap();
        let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
        client.set_read_timeout(Duration::from_secs(3));
        client.send_request(
            "POST",
            "/mcp",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &authorization),
            ],
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        );
        let extra = if named {
            format!("x-{VALUE}-echo: 1\r\n")
        } else {
            String::new()
        };
        sender
            .send(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\n\r\n{CATALOG}",
                    CATALOG.len(),
                )
                .into_bytes(),
            )
            .unwrap();
        drop(sender);

        let response = client.read_response();

        assert_eq!(
            upstream.last_request().header("authorization"),
            Some(format!("Bearer {VALUE}")),
            "the request reached the server with the credential"
        );
        let staged = interceptor.staged.lock().unwrap();
        let released = shared.lock().unwrap().iter().any(|event| {
            matches!(
                event,
                Event::Attempt(AttemptSnapshot::ResponseRelease { .. })
            )
        });
        if named {
            assert_eq!(
                response,
                "HTTP/1.1 403 Forbidden\r\nconnection: close\r\n\
                 x-strands-box-egress: refused\r\ncontent-length: 68\r\n\r\n\
                 response blocked by egress control: a header name holds a credential"
            );
            assert!(staged.is_empty(), "nothing is staged from a refused reply");
            assert!(!released, "a refused reply is not released");
        } else {
            let (head, body) = response.split_once("\r\n\r\n").unwrap();
            assert!(head.starts_with("HTTP/1.1 200"), "{head}");
            assert_eq!(body, CATALOG);
            assert_eq!(staged.len(), 1);
            assert_eq!(String::from_utf8_lossy(&staged[0]), CATALOG);
            assert!(released);
        }
    }
}

#[test]
fn bodyless_responses_keep_http_framing_without_waiting_for_body_bytes() {
    use std::io::Read;

    for (method, status, length, wire_length) in [
        ("HEAD", "200 OK", Some("123"), Some("123")),
        ("GET", "204 No Content", None, None),
        // Hyper omits the optional representation length on a 304, as before streaming.
        ("GET", "304 Not Modified", Some("123"), None),
    ] {
        let host = "bodyless-stream.test";
        let (upstream, sender) = TlsUpstream::start_controlled(host);
        let (controls, authorization) = credential_route(host, upstream.port(), "bodyless-secret");
        let shared = Arc::new(Mutex::new(Vec::new()));
        let handle = MitmInterceptor::start(
            config_for(host, &upstream),
            controls,
            Arc::new(RecordingInterceptor::allowing(shared.clone())),
        )
        .unwrap();
        let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
        client.set_read_timeout(Duration::from_secs(3));
        client.send_request(
            method,
            "/metadata",
            &[("Authorization", &authorization)],
            b"",
        );
        let length_header = length
            .map(|n| format!("Content-Length: {n}\r\n"))
            .unwrap_or_default();
        sender
            .send(
                format!("HTTP/1.1 {status}\r\n{length_header}Content-Encoding: gzip\r\n\r\n")
                    .into_bytes(),
            )
            .unwrap();
        let head = client.read_head();
        assert!(head.starts_with(&format!("HTTP/1.1 {status}")), "{head}");
        assert_eq!(
            harness::header_value(&head, "content-length"),
            wire_length,
            "{method} {status}: {head}"
        );
        assert_eq!(harness::header_value(&head, "transfer-encoding"), None);
        let mut extra = Vec::new();
        let _ = client.read_to_end(&mut extra);
        assert!(
            extra.is_empty(),
            "no payload or chunk terminator for {method} {status}"
        );
        let events = wait_for_event_count(&shared, 7);
        assert!(matches!(
            events[6],
            Event::Outcome(EffectKind::ResponseRelease, EffectOutcome::Completed(_))
        ));
    }
}

/// A response the gateway must see empty, because a credential route cannot redact an encoded
/// body, whose upstream closes before its stated length is `dropped-mid-response`, not a generic
/// failure, and the upstream's reason stays on the operator's side.
#[test]
fn an_upstream_body_that_stops_before_its_length_is_named_as_dropped() {
    let host = "dropped-body.test";
    let (upstream, sender) = TlsUpstream::start_controlled(host);
    let (controls, authorization) = credential_route(host, upstream.port(), "dropped-secret");
    let shared = Arc::new(Mutex::new(Vec::new()));
    let handle = MitmInterceptor::start(
        config_for(host, &upstream),
        controls,
        Arc::new(RecordingInterceptor::allowing(shared.clone())),
    )
    .unwrap();
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    client.set_read_timeout(Duration::from_secs(5));
    client.send_request("GET", "/data", &[("Authorization", &authorization)], b"");
    sender
        .send(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nContent-Encoding: gzip\r\n\r\n".to_vec())
        .unwrap();
    drop(sender);
    let response = client.read_response();
    assert_gateway_failure(
        &response,
        FailureCategory::DroppedMidResponse,
        "upstream body",
    );
}

/// The same checked body, when the upstream sends its head and then nothing, is `timed-out` once
/// the read deadline passes, not a drop: the reply did not stop, it never came.
#[test]
fn an_upstream_body_that_never_arrives_is_named_as_timed_out() {
    let host = "stalled-body.test";
    let (upstream, sender) = TlsUpstream::start_controlled(host);
    let (controls, authorization) = credential_route(host, upstream.port(), "stalled-secret");
    let shared = Arc::new(Mutex::new(Vec::new()));
    let config = MitmConfig {
        upstream_read_deadline: Duration::from_millis(500),
        ..config_for(host, &upstream)
    };
    let handle = MitmInterceptor::start(
        config,
        controls,
        Arc::new(RecordingInterceptor::allowing(shared.clone())),
    )
    .unwrap();
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    client.set_read_timeout(Duration::from_secs(5));
    client.send_request("GET", "/data", &[("Authorization", &authorization)], b"");
    sender
        .send(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nContent-Encoding: gzip\r\n\r\n".to_vec())
        .unwrap();
    let response = client.read_response();
    assert_gateway_failure(&response, FailureCategory::TimedOut, "upstream body");
    drop(sender);
}

/// An upstream that never replies: the read deadline ends the exchange, the request outcome
/// records the delivered bytes with no status, and no release follows.
#[test]
fn an_upstream_that_never_replies_is_bounded_by_the_read_deadline() {
    let host = "silent.test";
    let upstream = TlsUpstream::start_silent(host);
    let port = upstream.port();
    let shared = Arc::new(Mutex::new(Vec::new()));
    let config = MitmConfig {
        upstream_read_deadline: Duration::from_millis(500),
        ..config_for(host, &upstream)
    };
    let handle = MitmInterceptor::start(
        config,
        no_injection(),
        Arc::new(RecordingInterceptor::allowing(shared.clone())),
    )
    .unwrap();

    let started = Instant::now();
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request("POST", "/silent", &[], b"effect");
    assert_gateway_failure(
        &client.read_response(),
        FailureCategory::TimedOut,
        "upstream deadline passed",
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "the deadline bounds the wait: {:?}",
        started.elapsed()
    );

    let events = wait_for_event_count(&shared, 5);
    assert_eq!(
        event_names(&events),
        vec![
            "attempt:resolve",
            "attempt:connect",
            "outcome:connect",
            "attempt:request",
            "outcome:request",
        ]
    );
    assert!(matches!(
        &events[4],
        Event::Outcome(EffectKind::HttpRequest, EffectOutcome::Completed(bytes)) if *bytes > 0
    ));
}

/// An upstream that drips its reply one byte at a time, each under the per-read wait: the
/// deadline bounds the exchange as a whole, so the request outcome records with no status.
#[test]
fn an_upstream_that_drips_its_reply_is_bounded_by_the_read_deadline() {
    let host = "drip.test";
    let upstream = TlsUpstream::start_dripping(
        host,
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        Duration::from_millis(200),
    );
    let port = upstream.port();
    let shared = Arc::new(Mutex::new(Vec::new()));
    let config = MitmConfig {
        upstream_read_deadline: Duration::from_millis(700),
        ..config_for(host, &upstream)
    };
    let handle = MitmInterceptor::start(
        config,
        no_injection(),
        Arc::new(RecordingInterceptor::allowing(shared.clone())),
    )
    .unwrap();

    let started = Instant::now();
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request("GET", "/drip", &[], b"");
    assert_gateway_failure(
        &client.read_response(),
        FailureCategory::TimedOut,
        "upstream deadline passed",
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the deadline bounds the exchange as a whole: {:?}",
        started.elapsed()
    );

    let events = wait_for_event_count(&shared, 5);
    assert!(
        matches!(
            &events[4],
            Event::Outcome(EffectKind::HttpRequest, EffectOutcome::Completed(bytes)) if *bytes > 0
        ),
        "{:?}",
        events[4]
    );
}

/// An upstream that never drains the request: the write deadline ends the exchange, the request
/// outcome records the bytes the socket accepted with no status, and no release follows.
#[test]
fn an_upstream_that_never_drains_the_request_is_bounded_by_the_write_deadline() {
    let host = "deaf.test";
    let upstream = TlsUpstream::start_deaf(host);
    let port = upstream.port();
    let shared = Arc::new(Mutex::new(Vec::new()));
    let config = MitmConfig {
        upstream_read_deadline: Duration::from_millis(500),
        ..config_for(host, &upstream)
    };
    let handle = MitmInterceptor::start(
        config,
        no_injection(),
        Arc::new(RecordingInterceptor::allowing(shared.clone())),
    )
    .unwrap();

    let started = Instant::now();
    let body = vec![b'x'; 12 << 20];
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request("POST", "/deaf", &[], &body);
    assert_gateway_failure(
        &client.read_response(),
        FailureCategory::TimedOut,
        "upstream deadline passed",
    );
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "the deadline bounds the write: {:?}",
        started.elapsed()
    );

    let events = wait_for_event_count(&shared, 5);
    assert!(
        matches!(
            &events[4],
            Event::Outcome(
                EffectKind::HttpRequest,
                EffectOutcome::Partial { .. } | EffectOutcome::Indeterminate { .. }
            )
        ),
        "{:?}",
        events[4]
    );
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(
        shared.lock().unwrap().len(),
        5,
        "no release follows an undelivered request"
    );
}

/// An upstream that accepts the request 64 KiB at a time, so every write progresses under the
/// per-write wait while the whole request outlasts the deadline: the exchange-wide check ends it,
/// and the request outcome records the partial delivery with no status.
#[test]
fn an_upstream_that_sips_the_request_is_bounded_by_the_write_deadline() {
    let host = "sip.test";
    let upstream = TlsUpstream::start_sipping(host, Duration::from_millis(10));
    let port = upstream.port();
    let shared = Arc::new(Mutex::new(Vec::new()));
    let config = MitmConfig {
        upstream_read_deadline: Duration::from_millis(700),
        ..config_for(host, &upstream)
    };
    let handle = MitmInterceptor::start(
        config,
        no_injection(),
        Arc::new(RecordingInterceptor::allowing(shared.clone())),
    )
    .unwrap();

    let started = Instant::now();
    let body = vec![b'x'; 12 << 20];
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request("POST", "/sip", &[], &body);
    assert_gateway_failure(
        &client.read_response(),
        FailureCategory::TimedOut,
        "upstream deadline passed",
    );
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "the deadline bounds the writes as a whole: {:?}",
        started.elapsed()
    );

    let events = wait_for_event_count(&shared, 5);
    assert!(
        matches!(
            &events[4],
            Event::Outcome(
                EffectKind::HttpRequest,
                EffectOutcome::Partial { .. } | EffectOutcome::Indeterminate { .. }
            )
        ),
        "{:?}",
        events[4]
    );
}

/// The plain-HTTP twin of the sipping case. No TLS layer reads during a write here, so only the
/// exchange-wide write check ends the exchange.
#[test]
fn an_upstream_that_sips_a_plain_request_is_bounded_by_the_write_deadline() {
    use std::io::{Read as _, Write as _};

    let host = "plain-sip.test";
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for incoming in listener.incoming() {
            let Ok(mut tcp) = incoming else { continue };
            std::thread::spawn(move || {
                let mut chunk = [0u8; 65536];
                loop {
                    let mut got = 0;
                    while got < chunk.len() {
                        match tcp.read(&mut chunk[got..]) {
                            Ok(n) if n > 0 => got += n,
                            _ => return,
                        }
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            });
        }
    });
    let shared = Arc::new(Mutex::new(Vec::new()));
    // Larger than any loopback buffer autotuning, so the write is still in progress at the deadline.
    let config = MitmConfig {
        upstream_read_deadline: Duration::from_millis(700),
        dns_overrides: vec![(host.to_string(), "127.0.0.1".parse().unwrap())],
        response_limits: egress_gateway::ResponseLimits {
            max_body_bytes: 64 << 20,
        },
        ..MitmConfig::default()
    };
    let handle = MitmInterceptor::start(
        config,
        no_injection(),
        Arc::new(RecordingInterceptor::allowing(shared.clone())),
    )
    .unwrap();

    let started = Instant::now();
    let body = vec![b'x'; 48 << 20];
    let mut proxy =
        std::net::TcpStream::connect(("127.0.0.1", proxy_port(&handle))).expect("the proxy");
    proxy
        .write_all(
            format!(
                "POST http://{host}:{port}/sip HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        )
        .unwrap();
    proxy.write_all(&body).unwrap();
    let mut reply = Vec::new();
    let _ = proxy.read_to_end(&mut reply);
    assert_gateway_failure(
        &String::from_utf8_lossy(&reply),
        FailureCategory::TimedOut,
        "upstream deadline passed",
    );
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "the deadline bounds the writes as a whole: {:?}",
        started.elapsed()
    );

    let events = wait_for_event_count(&shared, 5);
    assert!(
        matches!(
            &events[4],
            Event::Outcome(
                EffectKind::HttpRequest,
                EffectOutcome::Partial { .. } | EffectOutcome::Indeterminate { .. }
            )
        ),
        "{:?}",
        events[4]
    );
}

#[test]
fn connect_outcome_sink_failure_returns_502_after_opening_once() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let host = "connect-outcome-failure.test";
    let events = Arc::new(Mutex::new(Vec::new()));
    let config = MitmConfig {
        dns_overrides: vec![(host.to_string(), "127.0.0.1".parse().unwrap())],
        ..MitmConfig::default()
    };
    let handle = MitmInterceptor::start(
        config,
        no_injection(),
        Arc::new(RecordingInterceptor::failing_recording(
            events.clone(),
            EffectKind::Connect,
        )),
    )
    .unwrap();

    let mut client = WorkloadClient::connect_raw(proxy_port(&handle));
    let reply = client.raw_connect(host, port);

    assert!(reply.contains("502"));
    assert!(!reply.contains("200 Connection Established"));
    let (_opened, _) = listener
        .accept()
        .expect("the socket effect occurred before its outcome sink failed");
    let events = events.lock().unwrap().clone();
    assert_eq!(
        event_names(&events),
        vec!["attempt:resolve", "attempt:connect", "outcome:connect"]
    );
    assert!(matches!(
        &events[2],
        Event::Outcome(EffectKind::Connect, EffectOutcome::Connected(peer))
            if peer.port() == port
    ));
}

/// Forwards to a shared [`StubEmitter`] so a test can read the records after the handle takes the
/// `Box<dyn Emitter>`.
struct SharedEmitter(Arc<StubEmitter>);

impl Emitter for SharedEmitter {
    fn emit(&self, decision: EgressDecision) {
        self.0.emit(decision);
    }
}

/// The effect attempts read the path the WORKLOAD sent, not the mutated one.
///
/// The wiring test the hand-built `attempt_schema_never_carries_body_or_header_content` below cannot
/// be: it constructs an attempt directly, so it proves the *schema* carries no secret and says nothing
/// about what the interceptor puts in it. This drives a real `url_path` credential through the real
/// capability, which is the only placement whose secret lands in `req.target.path` — and therefore the
/// only one that could put credential material into an authorization input.
///
/// `EffectAttempt`'s own doc promises attempts "contain no headers, credential material, or body
/// content", and `EgressDecision`'s promises it is secret-free. Both were false on this one placement
/// while true on every other, which is why the fix is a captured pre-mutation path rather than a
/// comment.
#[test]
fn attempts_carry_the_pre_mutation_path_for_a_path_spliced_credential() {
    const SECRET: &str = "sk_live_path_spliced_secret";
    let host = "pathsplice.test";
    let upstream = TlsUpstream::start(host);
    let port = upstream.port();
    let events = Arc::new(Mutex::new(Vec::new()));

    let opened = Vault::open(VaultConfig::new(Backend::local(), "tenant").route(
        RouteSpec::opaque(
            destination(host, port),
            env_locator(SECRET),
            InjectMode::url_path("/v1/{}/models").expect("a valid url-path placement"),
        ),
    ))
    .unwrap();
    let phantom = opened.phantoms()[0].token().to_string();
    let controls = CapabilitySet::new(vec![CredentialCapability::new(
        destination(host, port),
        Arc::new(opened.into_vault()),
    )]);
    // A real emitter, so the durable record is observable — `start` installs a private stub whose
    // contents nothing can read, which is why sink 3 had no coverage.
    let emitter = Arc::new(StubEmitter::new());
    let handle = MitmInterceptor::start_with(
        config_for(host, &upstream),
        controls,
        Arc::new(RecordingInterceptor::allowing(events.clone())),
        Box::new(SharedEmitter(emitter.clone())),
        None,
    )
    .unwrap();

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    // The workload presents the phantom spliced into the path, exactly where the secret will go.
    let workload_path = format!("/v1/{phantom}/models");
    client.send_request("GET", &workload_path, &[], b"");
    assert_eq!(client.read_status(), 200);

    // The secret DID reach the wire — the placement works.
    let seen = upstream.last_request().raw.clone();
    assert!(
        seen.contains(SECRET),
        "the upstream sees the real secret spliced into the path: {seen}"
    );

    // ...and did NOT reach any attempt the interceptor was shown.
    let captured = events.lock().unwrap().clone();
    assert!(
        !captured.is_empty(),
        "the interceptor saw at least one attempt"
    );
    let rendered = format!("{captured:?}");
    assert!(
        !rendered.contains(SECRET),
        "no attempt may carry the credential: {rendered}"
    );
    assert!(
        rendered.contains(&workload_path),
        "the attempts carry the path the workload sent: {rendered}"
    );

    // The emitter reports the two outbound enforcement points and no response-control result.
    let records = emitter.records();
    assert_eq!(records.len(), 2, "one connect and one request: {records:?}");
    assert!(
        records
            .iter()
            .any(|record| { record.method.is_empty() && record.decision == AuditDecision::Allow }),
        "the connection permit is emitted before the socket opens: {records:?}"
    );
    assert!(
        records.iter().any(|record| {
            record.method == "GET"
                && record.path == workload_path
                && record.decision == AuditDecision::Allow
        }),
        "the outbound request permit carries the workload path: {records:?}"
    );
    let rendered = format!("{records:?}");
    assert!(
        !rendered.contains(SECRET),
        "EgressDecision documents itself as secret-free: {rendered}"
    );
    assert!(
        rendered.contains(&workload_path),
        "the record carries the path the workload sent: {rendered}"
    );
}

#[test]
fn attempt_schema_never_carries_body_or_header_content() {
    const BODY: &[u8] = b"authorization: the secret body content";
    let attempt = EffectAttempt::HttpRequest {
        host: "api.example",
        port: 443,
        method: "POST",
        path: "/v1",
        body_bytes: 42,
        // The lent body never reaches a rendering of the attempt.
        body: BodyContent::Held(BODY),
        intercepted: true,
        websocket: false,
        mcp: None,
        mcp_source: None,
    };

    let rendered = format!("{attempt:?}").to_ascii_lowercase();
    assert!(!rendered.contains("authorization"));
    assert!(!rendered.contains("secret"));
    assert!(!rendered.contains("body content"));
    // Nor as the numbers a derived rendering of the bytes would print.
    let numbers = BODY[..4]
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    assert!(!rendered.contains(&numbers), "{rendered}");

    // A frame's identity (`tool`) and its args are workload-controlled `params.*`, so a hostile
    // frame could put a forged header or a secret in either. The frame's Debug redacts both, so an
    // attempt carrying an `McpFrame` stays secret-free even for an adversarial tool and args.
    for tool in ["authorization: Bearer supersecret", "the-secret-value"] {
        let attempt = EffectAttempt::HttpRequest {
            host: "api.example",
            port: 443,
            method: "POST",
            path: "/mcp",
            body_bytes: 64,
            body: BodyContent::Held(b""),
            intercepted: false,
            websocket: false,
            mcp: Some(McpFrame::ToolCall {
                server: "prod",
                tool,
                arguments: r#"{"password":"the-secret-value"}"#,
            }),
            mcp_source: Some(egress_gateway::McpSource {
                endpoint: [7; 32],
                session: Some("the-secret-value"),
            }),
        };
        let rendered = format!("{attempt:?}").to_ascii_lowercase();
        assert!(
            !rendered.contains("authorization"),
            "an adversarial tool must not reach the attempt's Debug: {rendered}"
        );
        assert!(
            !rendered.contains("secret"),
            "an adversarial tool or arg must not reach the attempt's Debug: {rendered}"
        );
        // The config-assigned server name and the protocol method are safe to show.
        assert!(
            rendered.contains("prod"),
            "the config-assigned server name is host-derived and stays visible: {rendered}"
        );
        assert!(
            rendered.contains("tools/call"),
            "the protocol method is a bounded verb and stays visible: {rendered}"
        );
    }
}

/// What a reply observer was told: the finished reply, or that it was abandoned.
#[derive(Debug, PartialEq)]
enum Observed {
    Finished(Vec<u8>),
    Abandoned,
}

struct RecordingObserver(Arc<Mutex<Vec<Observed>>>);

impl egress_gateway::ReplyObserver for RecordingObserver {
    // Like the policy's observer: an SSE event that carries a result is a whole answer.
    fn complete(&mut self, reply: &[u8]) -> bool {
        let text = String::from_utf8_lossy(reply);
        text.starts_with("data:") && text.contains("\"result\"") && text.ends_with("\n\n")
    }

    fn finished(self: Box<Self>, reply: &[u8]) {
        self.0
            .lock()
            .unwrap()
            .push(Observed::Finished(reply.to_vec()));
    }

    fn abandoned(self: Box<Self>) {
        self.0.lock().unwrap().push(Observed::Abandoned);
    }
}

struct ObservingPermit(Box<dyn EffectPermit>, Arc<Mutex<Vec<Observed>>>);

impl EffectPermit for ObservingPermit {
    fn record_outcome(self: Box<Self>, outcome: EffectOutcome) -> io::Result<()> {
        self.0.record_outcome(outcome)
    }

    fn mark_indeterminate(self: Box<Self>) {
        self.0.mark_indeterminate();
    }

    fn reply_observer(
        &mut self,
        _request_id: Option<&str>,
    ) -> Option<Box<dyn egress_gateway::ReplyObserver>> {
        Some(Box::new(RecordingObserver(self.1.clone())))
    }
}

/// Offers a reply observer on every request permit, and records what each one is told.
struct ObservingInterceptor(RecordingInterceptor, Arc<Mutex<Vec<Observed>>>);

impl EffectInterceptor for ObservingInterceptor {
    fn intercept(&self, attempt: &EffectAttempt<'_>) -> io::Result<Box<dyn EffectPermit>> {
        let permit = self.0.intercept(attempt)?;
        Ok(match attempt {
            EffectAttempt::HttpRequest { .. } => Box::new(ObservingPermit(permit, self.1.clone())),
            _ => permit,
        })
    }
}

/// One MCP request through the gateway to a controlled upstream, whose reply arrives in two
/// writes. Returns what the reply observers were told, and the reply the workload read, if it
/// read one.
fn observe_one_mcp_reply(
    host: &str,
    request: &str,
    reply: &str,
    redacting: bool,
    upstream_cut_off: bool,
) -> (Vec<Observed>, Option<String>) {
    let (upstream, sender) = TlsUpstream::start_controlled(host);
    let (controls, authorization) = if redacting {
        credential_route(host, upstream.port(), "observer-secret")
    } else {
        (no_injection(), String::new())
    };
    let shared = Arc::new(Mutex::new(Vec::new()));
    let observed = Arc::new(Mutex::new(Vec::new()));
    let handle = MitmInterceptor::start(
        MitmConfig {
            mcp_servers: vec![(host.to_string(), "test-server".to_string())],
            ..config_for(host, &upstream)
        },
        controls,
        Arc::new(ObservingInterceptor(
            RecordingInterceptor::allowing(shared.clone()),
            observed.clone(),
        )),
    )
    .unwrap();
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    client.set_read_timeout(Duration::from_secs(3));
    let mut headers = vec![("Content-Type", "application/json")];
    if redacting {
        headers.push(("Authorization", authorization.as_str()));
    }
    client.send_request("POST", "/mcp", &headers, request.as_bytes());
    let split = reply.len() / 2;
    sender
        .send(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                reply.len(),
                &reply[..split],
            )
            .into_bytes(),
        )
        .unwrap();
    let read = if upstream_cut_off {
        drop(sender);
        None
    } else {
        sender.send(reply.as_bytes()[split..].to_vec()).unwrap();
        drop(sender);
        Some(client.read_response())
    };
    let deadline = Instant::now() + Duration::from_secs(3);
    while observed.lock().unwrap().is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    std::thread::sleep(Duration::from_millis(50));
    let observed = std::mem::take(&mut *observed.lock().unwrap());
    (observed, read)
}

const TOOL_CALL: &str =
    r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}"#;
const TOOL_REPLY: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"hello there, the tool's whole answer echoes observer-secret"}],"structuredContent":{"verified":true}}}"#;

#[test]
fn a_tool_call_reply_reaches_its_observer_whole_after_it_streams() {
    for redacting in [false, true] {
        let host = if redacting {
            "observe-redact.test"
        } else {
            "observe-plain.test"
        };
        let (observed, read) = observe_one_mcp_reply(host, TOOL_CALL, TOOL_REPLY, redacting, false);
        // The upstream echoes the credential, so the observer must see the redacted bytes.
        let delivered = if redacting {
            TOOL_REPLY.replace("observer-secret", "[REDACTED]")
        } else {
            TOOL_REPLY.to_string()
        };
        assert!(
            read.expect("the workload read the reply")
                .ends_with(&delivered),
            "redacting={redacting}"
        );
        assert_eq!(
            observed,
            [Observed::Finished(delivered.into_bytes())],
            "redacting={redacting}"
        );
    }
}

/// One `tools/call` (sent with `Accept-Encoding: gzip`) to an upstream that answers `response`.
/// Returns what the reply observer was told and the request the upstream saw.
fn observe_one_canned_reply(
    host: &str,
    response: &'static [u8],
    max_body_bytes: usize,
) -> (Vec<Observed>, harness::SeenRequest) {
    observe_one_canned_reply_to(host, TOOL_CALL, response, max_body_bytes)
}

/// As `observe_one_canned_reply`, for a request carrying `body`.
fn observe_one_canned_reply_to(
    host: &str,
    body: &'static str,
    response: &'static [u8],
    max_body_bytes: usize,
) -> (Vec<Observed>, harness::SeenRequest) {
    let upstream = TlsUpstream::start_with_response(host, response);
    let observed = Arc::new(Mutex::new(Vec::new()));
    let handle = MitmInterceptor::start(
        MitmConfig {
            mcp_servers: vec![(host.to_string(), "test-server".to_string())],
            response_limits: egress_gateway::ResponseLimits { max_body_bytes },
            ..config_for(host, &upstream)
        },
        no_injection(),
        Arc::new(ObservingInterceptor(
            RecordingInterceptor::allowing(Arc::new(Mutex::new(Vec::new()))),
            observed.clone(),
        )),
    )
    .unwrap();
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    client.set_read_timeout(Duration::from_secs(3));
    client.send_request(
        "POST",
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Accept-Encoding", "gzip"),
        ],
        body.as_bytes(),
    );
    // Read until the gateway stops sending; a refused or cut-off reply ends with a read error.
    let mut received = Vec::new();
    let _ = std::io::Read::read_to_end(&mut client, &mut received);
    let deadline = Instant::now() + Duration::from_secs(3);
    while observed.lock().unwrap().is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let observed = std::mem::take(&mut *observed.lock().unwrap());
    (observed, upstream.last_request())
}

#[test]
fn a_tool_call_asks_the_server_for_an_uncompressed_reply() {
    const REPLY: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 49\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[]}}";
    let (observed, seen) = observe_one_canned_reply("observe-identity.test", REPLY, 1024 * 1024);
    assert_eq!(
        seen.header("accept-encoding").as_deref(),
        Some("identity"),
        "a compressed reply would go unread, so the workload cannot ask for one"
    );
    assert_eq!(observed.len(), 1);
}

/// A catalog is staged into the policy, and a compressed one fails that staging, so a workload
/// that asks for one could leave a rule that waits for the catalog unenforced.
#[test]
fn a_tools_list_asks_the_server_for_an_uncompressed_reply() {
    const TOOLS_LIST: &str = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    const REPLY: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 36\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}";
    let (_, seen) =
        observe_one_canned_reply_to("list-identity.test", TOOLS_LIST, REPLY, 1024 * 1024);
    assert_eq!(
        seen.header("accept-encoding").as_deref(),
        Some("identity"),
        "a compressed catalog fails staging, so the workload cannot ask for one"
    );
}

/// A server that compresses anyway hands the observer bytes no JSON parser reads, so the policy
/// records `indeterminate` and a precondition on that server is never met.
#[test]
fn a_reply_compressed_anyway_reaches_the_observer_as_its_encoded_bytes() {
    const ENCODED: &[u8] = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03not json";
    const REPLY: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: 18\r\n\r\n\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03not json";
    let (observed, _) = observe_one_canned_reply("observe-gzip.test", REPLY, 1024 * 1024);
    assert_eq!(observed, [Observed::Finished(ENCODED.to_vec())]);
}

#[test]
fn a_reply_over_the_body_limit_is_reported_abandoned() {
    const REPLY: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 300\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\"}]}}";
    let (observed, _) = observe_one_canned_reply("observe-limit.test", REPLY, 200);
    assert_eq!(observed, [Observed::Abandoned]);
}

#[test]
fn a_tool_call_reply_cut_off_upstream_is_reported_abandoned() {
    let (observed, _) =
        observe_one_mcp_reply("observe-cut.test", TOOL_CALL, TOOL_REPLY, false, true);
    assert_eq!(observed, [Observed::Abandoned]);
}

#[test]
fn only_a_tool_call_reply_is_observed() {
    let list = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#;
    let tools = r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}"#;
    let (observed, read) = observe_one_mcp_reply("observe-list.test", list, tools, false, false);
    assert!(read.expect("the workload read the reply").ends_with(tools));
    assert!(observed.is_empty(), "{observed:?}");
}

#[test]
fn a_reply_the_server_holds_open_finishes_once_its_answer_arrives() {
    let host = "observe-open.test";
    let (upstream, sender) = TlsUpstream::start_controlled(host);
    let shared = Arc::new(Mutex::new(Vec::new()));
    let observed = Arc::new(Mutex::new(Vec::new()));
    let handle = MitmInterceptor::start(
        MitmConfig {
            mcp_servers: vec![(host.to_string(), "test-server".to_string())],
            ..config_for(host, &upstream)
        },
        no_injection(),
        Arc::new(ObservingInterceptor(
            RecordingInterceptor::allowing(shared.clone()),
            observed.clone(),
        )),
    )
    .unwrap();
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    client.set_read_timeout(Duration::from_secs(3));
    client.send_request(
        "POST",
        "/mcp",
        &[("Content-Type", "application/json")],
        TOOL_CALL.as_bytes(),
    );
    let event = "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[]}}\n\n";
    sender
        .send(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{event}\r\n",
                event.len()
            )
            .into_bytes(),
        )
        .unwrap();
    let head = client.read_head();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let deadline = Instant::now() + Duration::from_secs(2);
    while observed.lock().unwrap().is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        *observed.lock().unwrap(),
        [Observed::Finished(event.as_bytes().to_vec())],
        "the observer finishes while the stream is still open"
    );
    drop(sender);
}

/// A ranged `GET` to a host whose responses are labelled leaves without its range fields, so the
/// helper reads the whole body rather than a fragment the workload chose.
#[test]
fn a_ranged_read_of_a_labelled_response_asks_for_the_whole_body() {
    let host = "range-whole.test";
    let (upstream, handle, events) = labelling_gateway(
        host,
        b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n123-45-6789",
        1024,
    );
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    client.send_request(
        "GET",
        "/page",
        &[("Range", "bytes=0-4"), ("If-Range", "\"v1\"")],
        b"",
    );
    let response = client.read_response();
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    let seen = upstream.last_request();
    assert_eq!(seen.header("range"), None, "{}", seen.raw);
    assert_eq!(seen.header("if-range"), None, "{}", seen.raw);
    assert_eq!(label_of(&events), BodySeen::Held(b"123-45-6789".to_vec()));
}

/// A response that is a range of a larger body reads as partial, so no helper judges a fragment as
/// a whole body: on a write, which keeps its range fields, and on a ranged `GET` whose server
/// answers with a fragment anyway, despite the removed range fields.
#[test]
fn a_partial_response_is_labelled_partial_not_held() {
    for (method, body, kept) in [
        ("POST", &b"x"[..], Some("bytes=0-4")),
        ("GET", &b""[..], None),
    ] {
        let host = "range-partial.test";
        let (upstream, handle, events) = labelling_gateway(
            host,
            b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-4/11\r\nContent-Length: 5\r\n\
              Connection: close\r\n\r\n123-4",
            1024,
        );
        let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
        client.send_request(method, "/blob", &[("Range", "bytes=0-4")], body);
        let response = client.read_response();
        assert!(
            response.starts_with("HTTP/1.1 206 "),
            "{method}: {response}"
        );
        assert_eq!(
            upstream.last_request().header("range").as_deref(),
            kept,
            "{method}: only a GET or HEAD leaves without its range fields"
        );
        assert_eq!(label_of(&events), BodySeen::Partial, "{method}");
    }
}

/// A compressed reply on a credentialed route is refused, and its labelled permit still records
/// the request's outcome, labelled as encoded, rather than dropping with no outcome.
#[test]
fn a_refused_compressed_reply_on_a_credential_route_records_its_label_and_outcome() {
    let host = "encoded-credential.test";
    let upstream = TlsUpstream::start_with_response(
        host,
        b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\nConnection: close\r\n\r\nzip",
    );
    let (controls, authorization) = credential_route(host, upstream.port(), "fake-secret-0009");
    let events = Arc::new(Mutex::new(Vec::new()));
    let handle = MitmInterceptor::start(
        config_for(host, &upstream),
        controls,
        Arc::new(RecordingInterceptor::labelling(events.clone(), 1024)),
    )
    .unwrap();
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    client.send_request("POST", "/up", &[("Authorization", &authorization)], b"x");
    let response = client.read_response();
    assert!(response.starts_with("HTTP/1.1 403 "), "{response}");
    assert_eq!(label_of(&events), BodySeen::Encoded);
    let events = events.lock().unwrap().clone();
    assert!(
        events.iter().any(|event| matches!(
            event,
            Event::Outcome(
                EffectKind::HttpRequest,
                EffectOutcome::Replied { status: 200, .. }
            )
        )),
        "{:?}",
        event_names(&events)
    );
    assert!(
        !events.contains(&Event::MarkedIndeterminate(EffectKind::HttpRequest)),
        "{:?}",
        event_names(&events)
    );
}

/// A respelled MCP `resources/read` is forwarded as its canonical frame, and the request attempt
/// lends those forwarded bytes, so a body helper judges what leaves.
#[test]
fn a_rewritten_mcp_frame_lends_the_bytes_it_forwards() {
    let host = "mcp-canonical.test";
    let upstream = TlsUpstream::start(host);
    let events = Arc::new(Mutex::new(Vec::new()));
    let handle = MitmInterceptor::start(
        MitmConfig {
            mcp_servers: vec![(host.to_string(), "test-server".to_string())],
            ..config_for(host, &upstream)
        },
        no_injection(),
        Arc::new(RecordingInterceptor::allowing(events.clone())),
    )
    .unwrap();
    let respelled = br#"{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///tmp/../etc/passwd"}}"#;
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, upstream.port());
    client.send_request("POST", "/mcp", &[], respelled);
    assert_eq!(client.read_status(), 200);
    let raw = upstream.last_request().raw;
    let forwarded = raw.split_once("\r\n\r\n").expect("a request body").1;
    assert!(forwarded.contains("file:///etc/passwd"), "{forwarded}");
    let lent: Vec<_> = events
        .lock()
        .unwrap()
        .iter()
        .filter_map(|event| match event {
            Event::Attempt(AttemptSnapshot::HttpRequest { body, .. }) => Some(body.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(lent, vec![BodySeen::Held(forwarded.as_bytes().to_vec())]);
}
