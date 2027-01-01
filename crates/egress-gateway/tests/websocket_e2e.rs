#![cfg(feature = "tls-intercept")]

mod harness;

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use credentials::{
    Backend, DestinationPattern, InjectMode, Locator, RouteSpec, Vault, VaultConfig,
};
use egress_gateway::{
    AuditDecision, BackendDial, CapabilitySet, CredentialCapability, EffectAttempt,
    EffectInterceptor, EffectOutcome, EffectPermit, MitmConfig, MitmInterceptor, ResponseLimits,
    StubEmitter,
};
use harness::{SeenRequest, TlsUpstream, UpstreamTls, WorkloadClient, header_value};

const HOST: &str = "realtime.example.test";
const BACKEND: &str = "gw.example.test";
const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
const LIMIT: usize = 1024;
const SECRET: &str = "sk_live_REALSECRET";
const ENDED: Frame = (true, 0xF, Vec::new());

#[derive(Default)]
struct Decisions(Arc<Mutex<Vec<String>>>);

/// Every permit asks to label a response of at most this many bytes, so a test shows that the
/// gateway never holds or labels what it relays as a WebSocket.
const LABEL_LIMIT: usize = 1024;

impl EffectInterceptor for Decisions {
    fn labels_responses(&self, _host: &str) -> bool {
        true
    }

    fn intercept(&self, attempt: &EffectAttempt<'_>) -> io::Result<Box<dyn EffectPermit>> {
        let EffectAttempt::HttpRequest { websocket, .. } = attempt else {
            return Ok(Box::new(Logged(None)));
        };
        let entry = format!("http websocket={websocket}");
        self.0.lock().unwrap().push(entry.clone());
        Ok(Box::new(Logged(Some((entry, Arc::clone(&self.0))))))
    }
}

struct Logged(Option<(String, Arc<Mutex<Vec<String>>>)>);

impl EffectPermit for Logged {
    fn record_outcome(self: Box<Self>, outcome: EffectOutcome) -> io::Result<()> {
        if let Some((entry, log)) = self.0 {
            log.lock().unwrap().push(format!("{entry} -> {outcome:?}"));
        }
        Ok(())
    }

    fn mark_indeterminate(self: Box<Self>) {}

    fn response_limit(&self) -> Option<usize> {
        self.0.as_ref().map(|_| LABEL_LIMIT)
    }

    fn label_response(&mut self, content: egress_gateway::BodyContent<'_>) {
        if let Some((entry, log)) = &self.0 {
            log.lock()
                .unwrap()
                .push(format!("{entry} labelled {content:?}"));
        }
    }
}

const WORKLOAD_KEY: [u8; 4] = [1, 2, 3, 4];

type Frame = (bool, u8, Vec<u8>);

fn frame(fin: bool, opcode: u8, payload: &[u8], mask: bool) -> Vec<u8> {
    let mut out = vec![u8::from(fin) << 7 | opcode];
    let bit = u8::from(mask) << 7;
    match payload.len() {
        len @ 0..=125 => out.push(bit | len as u8),
        len @ 126..=0xffff => {
            out.push(bit | 126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        len => {
            out.push(bit | 127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
    }
    let key = if mask { WORKLOAD_KEY } else { [0; 4] };
    if mask {
        out.extend_from_slice(&key);
    }
    out.extend(payload.iter().zip(key.iter().cycle()).map(|(b, k)| b ^ k));
    out
}

fn read_frame(stream: &mut impl Read) -> Option<Frame> {
    read_frame_masked(stream, false)
}

fn read_frame_masked(stream: &mut impl Read, masked: bool) -> Option<Frame> {
    let mut head = [0; 2];
    stream.read_exact(&mut head).ok()?;
    let mut len = usize::from(head[1] & 0x7f);
    if len == 126 {
        let mut extended = [0; 2];
        stream.read_exact(&mut extended).ok()?;
        len = usize::from(u16::from_be_bytes(extended));
    }
    let mut key = [0; 4];
    if (head[1] & 0x80 != 0) != masked {
        return None;
    }
    if masked {
        stream.read_exact(&mut key).ok()?;
        (key == WORKLOAD_KEY).then_some(())?;
    }
    let mut payload = vec![0; len];
    stream.read_exact(&mut payload).ok()?;
    let payload = payload.iter().zip(key.iter().cycle()).map(|(b, k)| b ^ k);
    Some((head[0] & 0x80 != 0, head[0] & 0x0f, payload.collect()))
}

fn echo(frames: Arc<Mutex<Vec<Frame>>>) -> impl Fn(&mut UpstreamTls, &SeenRequest) + Send + Sync {
    move |tls, _| {
        let head = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Accept: {ACCEPT}\r\nX-Echo: {SECRET}\r\n\r\n"
        );
        tls.write_all(head.as_bytes()).unwrap();
        while let Some((fin, opcode, payload)) = read_frame_masked(tls, true) {
            frames.lock().unwrap().push((fin, opcode, payload.clone()));
            let (opcode, reply) = match &payload[..] {
                b"leak" => (opcode, format!("token={SECRET}").into_bytes()),
                b"big" => (2, vec![7; 300]),
                _ => (opcode, payload),
            };
            let _ = tls.write_all(&frame(fin, opcode, &reply, false));
            if opcode == 8 {
                break;
            }
        }
        frames.lock().unwrap().push(ENDED);
    }
}

#[derive(Clone, Copy)]
enum Route {
    Direct,
    Backend,
    BackendCookie,
    Mcp,
    Cookie,
}

struct Session {
    gateway: egress_gateway::MitmHandle,
    upstream: TlsUpstream,
    client: WorkloadClient,
    policy: Arc<Mutex<Vec<String>>>,
    records: StubEmitter,
    phantom: Option<String>,
}

impl Session {
    fn start(
        credential: bool,
        limit: usize,
        handler: impl Fn(&mut UpstreamTls, &SeenRequest) + Send + Sync + 'static,
    ) -> Self {
        Self::open(
            credential,
            limit,
            Route::Direct,
            MitmConfig::default().upstream_read_deadline,
            handler,
        )
    }

    fn open(
        credential: bool,
        limit: usize,
        route: Route,
        idle: Duration,
        handler: impl Fn(&mut UpstreamTls, &SeenRequest) + Send + Sync + 'static,
    ) -> Self {
        let backend = match route {
            Route::Backend | Route::BackendCookie => Some(BACKEND),
            Route::Direct | Route::Mcp | Route::Cookie => None,
        };
        let upstream = TlsUpstream::start_custom(backend.unwrap_or(HOST), handler);
        let port = upstream.port();
        let (controls, phantom) = match (credential, backend) {
            (false, _) => (CapabilitySet::default(), None),
            (true, None) if matches!(route, Route::Cookie) => controls(port, cookie_route),
            (true, None) => controls(port, RouteSpec::opaque),
            (true, Some(_)) if matches!(route, Route::BackendCookie) => {
                backend_cookie_controls(port)
            }
            (true, Some(_)) => controls(port, RouteSpec::box_owned),
        };
        let backends = backend.map(|host| {
            let dial = BackendDial {
                host: host.to_string(),
                port,
                tls: true,
                path_prefix: "/rt".to_string(),
            };
            (destination(port), dial)
        });
        let config = MitmConfig {
            upstream_ca_pems: vec![upstream.ca_pem()],
            dns_overrides: vec![(
                backend.unwrap_or(HOST).to_string(),
                "127.0.0.1".parse().unwrap(),
            )],
            backends: backends.into_iter().collect(),
            mcp_servers: match route {
                Route::Mcp => vec![(HOST.to_string(), "realtime-mcp".to_string())],
                Route::Direct | Route::Backend | Route::BackendCookie | Route::Cookie => Vec::new(),
            },
            response_limits: ResponseLimits {
                max_body_bytes: limit,
            },
            upstream_read_deadline: idle,
            upgrade_http: vec![HOST.to_string()],
            ..MitmConfig::default()
        };
        let policy = Decisions::default();
        let log = Arc::clone(&policy.0);
        let records = StubEmitter::new();
        let gateway = MitmInterceptor::start_with(
            config,
            controls,
            Arc::new(policy),
            Box::new(records.clone()),
            None,
        )
        .unwrap();
        let client = WorkloadClient::connect(gateway.port().unwrap(), HOST, upstream.port());
        client.set_read_timeout(Duration::from_secs(5));
        Self {
            gateway,
            upstream,
            client,
            policy: log,
            records,
            phantom,
        }
    }

    fn handshake(&mut self, extra: &str) -> String {
        self.handshake_as("GET", extra)
    }

    /// Send a handshake whose method is written as `method`, and return the head of the reply.
    fn handshake_as(&mut self, method: &str, extra: &str) -> String {
        let port = self.upstream.port();
        self.client.send_raw(
            format!(
                "{method} /v1/realtime HTTP/1.1\r\nHost: {HOST}:{port}\r\nUpgrade: websocket\r\n\
                 Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {KEY}\r\n\
                 {extra}\r\n"
            )
            .as_bytes(),
        );
        self.client.read_head()
    }

    fn handshake_with_credential(&mut self) -> String {
        let phantom = self.phantom.clone().unwrap();
        let head = self.handshake(&format!("Authorization: Bearer {phantom}\r\n"));
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");
        head
    }

    fn send(&mut self, fin: bool, opcode: u8, payload: &[u8]) {
        self.client.send_raw(&frame(fin, opcode, payload, true));
    }

    fn denials(&self) -> Vec<String> {
        let records = self.records.records().into_iter();
        let denials = records.filter(|record| record.decision == AuditDecision::Deny);
        denials.map(|record| record.reason).collect()
    }

    fn decided(&self) -> Vec<String> {
        self.policy.lock().unwrap().clone()
    }
}

fn close(code: u16) -> Vec<u8> {
    code.to_be_bytes().to_vec()
}

fn ended(frames: &Mutex<Vec<Frame>>) -> bool {
    for _ in 0..100 {
        if frames.lock().unwrap().last() == Some(&ENDED) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

#[test]
fn one_decision_admits_the_websocket_and_its_frames_pass_as_they_are() {
    let frames = Arc::new(Mutex::new(Vec::new()));
    let mut session = Session::start(false, LIMIT, echo(Arc::clone(&frames)));
    let head = session.handshake("Sec-WebSocket-Extensions: permessage-deflate\r\n");
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    assert_eq!(header_value(&head, "upgrade"), Some("websocket"));
    let seen = session.upstream.last_request();
    assert_eq!(seen.header("upgrade").as_deref(), Some("websocket"));
    assert_eq!(
        seen.header("sec-websocket-extensions").as_deref(),
        Some("permessage-deflate")
    );

    let sent: [Frame; 4] = [
        (false, 1, b"hel".to_vec()),
        (true, 9, b"p".to_vec()),
        (true, 0, b"lo".to_vec()),
        (true, 8, close(1000)),
    ];
    for (fin, opcode, payload) in &sent {
        session.send(*fin, *opcode, payload);
    }
    for expected in &sent {
        assert_eq!(read_frame(&mut session.client).as_ref(), Some(expected));
    }
    assert!(ended(&frames));
    assert_eq!(*frames.lock().unwrap(), [&sent[..], &[ENDED]].concat());
    let decided = session.decided();
    assert_eq!(decided.len(), 2, "{decided:?}");
    assert_eq!(decided[0], "http websocket=true");
    assert!(decided[1].ends_with("status: 101 }"), "{decided:?}");
    assert!(session.denials().is_empty());
}

/// A handshake whose method is written in lower or mixed case is read as `GET`, like any other
/// request: it gets the one WebSocket decision, and the server receives `GET`.
#[test]
fn a_handshake_method_in_any_letter_case_is_read_as_get() {
    for written in ["get", "Get"] {
        let frames = Arc::new(Mutex::new(Vec::new()));
        let mut session = Session::start(false, LIMIT, echo(Arc::clone(&frames)));
        let head = session.handshake_as(written, "");
        assert!(head.starts_with("HTTP/1.1 101"), "{written}: {head}");
        let seen = session.upstream.last_request().raw;
        assert!(
            seen.starts_with("GET /v1/realtime HTTP/1.1\r\n"),
            "{written}: {seen}"
        );

        let sent: Frame = (true, 1, b"hello".to_vec());
        session.send(sent.0, sent.1, &sent.2);
        assert_eq!(read_frame(&mut session.client), Some(sent), "{written}");
        session.send(true, 8, &close(1000));
        assert!(ended(&frames), "{written}");
        assert_eq!(session.decided()[0], "http websocket=true", "{written}");
        assert!(session.denials().is_empty(), "{written}");
    }
}

/// Another method stays a malformed handshake however it is written.
#[test]
fn a_handshake_with_another_method_is_refused_however_it_is_written() {
    for written in ["POST", "post"] {
        let mut session = Session::start(false, LIMIT, echo(Arc::default()));
        let head = session.handshake_as(written, "Content-Length: 0\r\n");
        assert!(head.starts_with("HTTP/1.1 400"), "{written}: {head}");
        assert_eq!(
            session.denials(),
            ["websocket: handshake method is not GET"],
            "{written}"
        );
        assert_eq!(session.upstream.request_count(), 0, "{written}");
    }
}

#[test]
fn the_credential_is_removed_from_the_101_and_server_frames_pass_as_they_are() {
    let mut session = Session::start(true, 50, echo(Arc::default()));
    let head = session.handshake_with_credential();
    assert_eq!(header_value(&head, "x-echo"), Some("[REDACTED]"));
    let seen = session.upstream.last_request();
    assert_eq!(
        seen.header("authorization"),
        Some(format!("Bearer {SECRET}"))
    );
    session.send(true, 1, b"leak");
    assert_eq!(
        read_frame(&mut session.client),
        Some((true, 1, format!("token={SECRET}").into_bytes()))
    );
    session.send(true, 1, b"big");
    assert_eq!(
        read_frame(&mut session.client),
        Some((true, 2, vec![7; 300]))
    );
    assert!(session.denials().is_empty());
}

#[test]
fn a_new_set_cookie_on_the_101_reaches_the_workload() {
    let mut session = Session::start(true, 50, |tls, _| {
        let head = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Accept: {ACCEPT}\r\nSet-Cookie: session=session-new-4567; Path=/\r\n\r\n"
        );
        tls.write_all(head.as_bytes()).unwrap();
        while read_frame_masked(tls, true).is_some() {}
    });
    let head = session.handshake_with_credential();
    // An `Authorization` route does not take over the `Cookie` header, so `Set-Cookie` on the `101`
    // still reaches the workload.
    assert_eq!(
        header_value(&head, "set-cookie"),
        Some("session=session-new-4567; Path=/")
    );
}

#[test]
fn a_cookie_route_removes_set_cookie_from_the_101() {
    let handler = |tls: &mut UpstreamTls, _: &SeenRequest| {
        let head = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Accept: {ACCEPT}\r\nSet-Cookie: session=session-new-4567; Path=/\r\n\r\n"
        );
        tls.write_all(head.as_bytes()).unwrap();
        while read_frame_masked(tls, true).is_some() {}
    };
    let idle = MitmConfig::default().upstream_read_deadline;
    let mut session = Session::open(true, 50, Route::Cookie, idle, handler);
    let phantom = session.phantom.clone().unwrap();
    let head = session.handshake(&format!("Cookie: session={phantom}\r\n"));
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    let seen = session.upstream.last_request();
    assert_eq!(seen.header("cookie"), Some(format!("session={SECRET}")));
    assert_eq!(header_value(&head, "set-cookie"), None);
}

#[test]
fn a_rerouted_cookie_route_removes_set_cookie_from_the_101() {
    let handler = |tls: &mut UpstreamTls, _: &SeenRequest| {
        let head = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Accept: {ACCEPT}\r\nSet-Cookie: session=session-new-4567; Path=/\r\n\r\n"
        );
        tls.write_all(head.as_bytes()).unwrap();
        while read_frame_masked(tls, true).is_some() {}
    };
    let idle = MitmConfig::default().upstream_read_deadline;
    let mut session = Session::open(true, 50, Route::BackendCookie, idle, handler);
    // The strip is unconditional, so the workload can send a made-up placeholder.
    let head = session.handshake("Cookie: session=strands_box_workloadphantom; mine=1\r\n");
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    let seen = session.upstream.last_request();
    assert_eq!(
        seen.header("authorization"),
        Some(format!("Bearer {SECRET}"))
    );
    assert_eq!(seen.header("cookie"), None);
    assert_eq!(header_value(&head, "set-cookie"), None);
}

#[test]
fn a_handshake_to_an_mcp_server_host_is_refused_with_403() {
    let mut session = Session::open(
        false,
        LIMIT,
        Route::Mcp,
        MitmConfig::default().upstream_read_deadline,
        echo(Arc::default()),
    );
    let head = session.handshake("");
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
    assert_eq!(
        session.denials(),
        ["websocket: handshake to a remote MCP server"]
    );
    assert!(session.decided().is_empty());
    assert_eq!(session.upstream.request_count(), 0);
}

#[test]
fn a_plain_handshake_is_refused_with_403() {
    let session = Session::start(false, LIMIT, echo(Arc::default()));
    let direct = format!("{HOST}:{}", session.upstream.port());
    for (authority, method) in [(direct.as_str(), "GET"), (HOST, "get")] {
        let mut plain = TcpStream::connect(("127.0.0.1", session.gateway.port().unwrap())).unwrap();
        let handshake = format!(
            "{method} http://{authority}/v1%3Arealtime?access_token=abc HTTP/1.1\r\nHost: {authority}\r\n\
             Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: {KEY}\r\n\r\n"
        );
        plain.write_all(handshake.as_bytes()).unwrap();
        let head = harness::read_http_head(&mut plain);
        assert!(head.starts_with("HTTP/1.1 403"), "{authority}: {head}");
    }
    let records = session.records.records().into_iter();
    let denied = records.filter(|record| record.decision == AuditDecision::Deny);
    // The record names the method in upper case, however the workload wrote it.
    assert_eq!(
        denied
            .map(|record| (record.method, record.path))
            .collect::<Vec<_>>(),
        [
            ("GET".to_string(), "/v1:realtime".to_string()),
            ("GET".to_string(), "/v1:realtime".to_string())
        ]
    );
    assert!(session.decided().is_empty());
    assert_eq!(session.upstream.request_count(), 0);
}

fn destination(port: u16) -> DestinationPattern {
    DestinationPattern::parse(&format!("{HOST}:{port}")).unwrap()
}

fn secret(port: u16) -> Locator {
    let variable = format!("WEBSOCKET_E2E_SECRET_{port}");
    unsafe { std::env::set_var(&variable, SECRET) };
    Locator::parse_uri(&format!("env://{variable}")).unwrap()
}

/// An opaque route that places the secret in the `Cookie` header, whatever `_inject` says.
fn cookie_route(pattern: DestinationPattern, locator: Locator, _inject: InjectMode) -> RouteSpec {
    let inject = InjectMode::header("session={}", Some("Cookie".to_string())).unwrap();
    RouteSpec::opaque(pattern, locator, inject)
}

fn controls(
    port: u16,
    route: fn(DestinationPattern, Locator, InjectMode) -> RouteSpec,
) -> (CapabilitySet, Option<String>) {
    let inject = InjectMode::header("Bearer {}".to_string(), None).unwrap();
    let route = route(destination(port), secret(port), inject);
    let opened = Vault::open(VaultConfig::new(Backend::local(), "tenant").route(route)).unwrap();
    let phantom = opened
        .phantoms()
        .first()
        .map(|phantom| phantom.token().to_string());
    let store = Arc::new(opened.into_vault());
    let controls = CapabilitySet::new(vec![CredentialCapability::new(destination(port), store)]);
    (controls, phantom)
}

/// One backend vault with the destination's placeholder in `Cookie` and the backend credential in `Authorization`.
fn backend_cookie_controls(port: u16) -> (CapabilitySet, Option<String>) {
    let cookie = InjectMode::header("session={}", Some("Cookie".to_string())).unwrap();
    let bearer = InjectMode::header("Bearer {}", None).unwrap();
    let placeholder = RouteSpec::strip_phantom(destination(port), cookie);
    let backend = RouteSpec::box_owned(destination(port), secret(port), bearer);
    let config = VaultConfig::new(Backend::local(), "tenant")
        .route(placeholder)
        .route(backend);
    let store = Arc::new(Vault::open(config).unwrap().into_vault());
    let controls = CapabilitySet::new(vec![CredentialCapability::new(destination(port), store)]);
    (controls, None)
}

#[test]
fn a_websocket_through_a_backend_reroute_reaches_the_backend_and_is_judged_on_the_original() {
    let mut session = Session::open(
        true,
        LIMIT,
        Route::Backend,
        MitmConfig::default().upstream_read_deadline,
        echo(Arc::default()),
    );
    let head = session.handshake("");
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    let seen = session.upstream.last_request();
    let port = session.upstream.port();
    assert_eq!(seen.header("host"), Some(format!("{BACKEND}:{port}")));
    assert!(
        seen.raw.starts_with("GET /rt/v1/realtime "),
        "{:?}",
        seen.raw.lines().next()
    );
    assert_eq!(
        seen.header("authorization"),
        Some(format!("Bearer {SECRET}"))
    );

    session.send(true, 1, b"hi");
    assert_eq!(
        read_frame(&mut session.client),
        Some((true, 1, b"hi".to_vec()))
    );
    let records = session.records.records();
    assert!(records.iter().any(|record| record.host == HOST));
    assert!(!records.iter().any(|record| record.host == BACKEND));
}

#[test]
fn a_workload_drop_ends_the_server_connection() {
    let frames = Arc::new(Mutex::new(Vec::new()));
    let mut session = Session::start(false, LIMIT, echo(Arc::clone(&frames)));
    assert!(session.handshake("").starts_with("HTTP/1.1 101"));
    session.client.abort();
    assert!(ended(&frames));
    assert_eq!(*frames.lock().unwrap(), [ENDED]);
}

#[test]
fn an_idle_websocket_ends_both_connections() {
    let frames = Arc::new(Mutex::new(Vec::new()));
    let idle = Duration::from_millis(500);
    let mut session = Session::open(false, LIMIT, Route::Direct, idle, echo(Arc::clone(&frames)));
    assert!(session.handshake("").starts_with("HTTP/1.1 101"));
    session.send(true, 1, b"hi");
    assert_eq!(
        read_frame(&mut session.client),
        Some((true, 1, b"hi".to_vec()))
    );
    let waited = std::time::Instant::now();
    assert_eq!(read_frame(&mut session.client), None);
    assert!(
        waited.elapsed() < Duration::from_secs(3),
        "{:?}",
        waited.elapsed()
    );
    assert!(ended(&frames));
    assert!(session.denials().is_empty());
}

#[test]
fn a_malformed_handshake_is_refused_with_400() {
    let mut session = Session::start(false, LIMIT, echo(Arc::default()));
    let head = session.handshake("Sec-WebSocket-Version: 8\r\n");
    assert!(head.starts_with("HTTP/1.1 400"), "{head}");
    assert_eq!(
        session.denials(),
        ["websocket: handshake version is not 13"]
    );
    assert!(session.decided().is_empty());
    assert_eq!(session.upstream.request_count(), 0);
}

#[test]
fn a_101_that_does_not_switch_to_websocket_is_refused() {
    let mut session = Session::start(false, LIMIT, |tls, _| {
        tls.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n\r\n",
        )
        .unwrap();
    });
    let head = session.handshake("");
    assert!(head.starts_with("HTTP/1.1 502"), "{head}");
}

#[test]
fn a_101_with_the_wrong_accept_is_refused() {
    for accept in ["", "Sec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n"] {
        let mut session = Session::start(false, LIMIT, move |tls, _| {
            let head = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                 Connection: Upgrade\r\n{accept}\r\n"
            );
            tls.write_all(head.as_bytes()).unwrap();
        });
        let head = session.handshake("");
        assert!(head.starts_with("HTTP/1.1 502"), "{head}");
    }
}

/// `Connection` can name the accept, and the gateway strips each field that it names.
#[test]
fn a_101_whose_connection_names_the_accept_is_refused() {
    let mut session = Session::start(false, LIMIT, |tls, _| {
        let head = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
             Connection: Upgrade, Sec-WebSocket-Accept\r\nSec-WebSocket-Accept: {ACCEPT}\r\n\r\n"
        );
        tls.write_all(head.as_bytes()).unwrap();
    });
    let head = session.handshake("");
    assert!(head.starts_with("HTTP/1.1 502"), "{head}");
}

#[test]
fn a_reply_to_a_handshake_with_no_body_framing_is_refused() {
    let mut session = Session::start(false, LIMIT, |tls, _| {
        tls.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\nno").unwrap();
        std::thread::sleep(Duration::from_secs(2));
    });
    let head = session.handshake("");
    assert!(head.starts_with("HTTP/1.1 502"), "{head}");
}

/// Send a `Content-Length` body over the session's 16-byte limit, with `extra` header lines, and
/// return the gateway's whole reply.
fn send_over_limit(session: &mut Session, request_line: &str, extra: &str) -> String {
    let port = session.upstream.port();
    session.client.send_raw(
        format!(
            "{request_line}\r\nHost: {HOST}:{port}\r\n{extra}Content-Length: 64\r\n\r\n{}",
            "x".repeat(64)
        )
        .as_bytes(),
    );
    session.client.read_response()
}

/// A body over the read limit to an MCP server keeps the limit, because the gateway classifies the
/// whole frame before it forwards it.
#[test]
fn an_upload_over_the_read_limit_to_an_mcp_server_is_refused() {
    let deadline = MitmConfig::default().upstream_read_deadline;
    let mut session = Session::open(false, 16, Route::Mcp, deadline, echo(Arc::default()));
    let reply = send_over_limit(&mut session, "POST /mcp HTTP/1.1", "");
    assert!(reply.starts_with("HTTP/1.1 400"), "{reply}");
    assert!(
        reply.contains("request body length 64 exceeds limit 16 for an MCP server"),
        "{reply}"
    );
    assert_eq!(session.upstream.request_count(), 0);
}

/// A body over the read limit to a re-routed destination keeps the limit, because a backend `auth`
/// may sign the whole body.
#[test]
fn an_upload_over_the_read_limit_to_a_re_routed_destination_is_refused() {
    let deadline = MitmConfig::default().upstream_read_deadline;
    let mut session = Session::open(false, 16, Route::Backend, deadline, echo(Arc::default()));
    let reply = send_over_limit(&mut session, "POST /upload HTTP/1.1", "");
    assert!(reply.starts_with("HTTP/1.1 400"), "{reply}");
    assert!(
        reply.contains("request body length 64 exceeds limit 16 for a re-routed destination"),
        "{reply}"
    );
    assert_eq!(session.upstream.request_count(), 0);
}

/// A WebSocket handshake that declares a body over the read limit is refused as malformed, so its
/// body never streams.
#[test]
fn a_websocket_handshake_with_a_body_over_the_read_limit_is_refused() {
    let mut session = Session::start(false, 16, echo(Arc::default()));
    let reply = send_over_limit(
        &mut session,
        "GET /v1/realtime HTTP/1.1",
        &format!(
            "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: {KEY}\r\n"
        ),
    );
    assert!(reply.starts_with("HTTP/1.1 400"), "{reply}");
    assert!(reply.contains("malformed WebSocket handshake"), "{reply}");
    assert_eq!(session.upstream.request_count(), 0);
}
