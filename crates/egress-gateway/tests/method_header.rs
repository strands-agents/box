//! A request whose header names a method, sent through the gateway to a server that acts on it.
//!
//! Some servers take the method of a request from `X-HTTP-Method-Override`, `X-HTTP-Method`, or
//! `X-Method-Override` in place of the request line. The gateway asks policy whether it decides
//! that method as it decides the request line's, and refuses the request where it does not. Each
//! test compares what such a server receives and the whole reply the workload reads.

#![cfg(feature = "tls-intercept")]

mod harness;

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use credentials::{
    Backend, DestinationPattern, InjectMode, Locator, RouteSpec, Vault, VaultConfig,
};
use egress_gateway::{
    AuditDecision, CapabilitySet, CredentialCapability, EffectAttempt, EffectInterceptor,
    EffectOutcome, EffectPermit, EgressDecision, HttpPathContext, MitmConfig, MitmHandle,
    MitmInterceptor, StubEmitter,
};
use harness::{TlsUpstream, WorkloadClient};

const HOST: &str = "api.items.test";

/// Each header a server can read a method from, in the letter cases a client can write.
const SPELLINGS: [&str; 10] = [
    "X-HTTP-Method-Override",
    "x-http-method-override",
    "X-HTTP-METHOD-OVERRIDE",
    "X-Http-Method-Override",
    "X-HTTP-Method",
    "x-http-method",
    "X-Method-Override",
    "x-method-override",
    "X-METHOD-OVERRIDE",
    "X_HTTP_Method_Override",
];

/// The header each spelling in [`SPELLINGS`] is one spelling of, as a refusal names it.
fn named(spelling: &str) -> &'static str {
    match spelling.to_ascii_lowercase().replace('_', "-").as_str() {
        "x-http-method-override" => "X-HTTP-Method-Override",
        "x-http-method" => "X-HTTP-Method",
        "x-method-override" => "X-Method-Override",
        other => panic!("{other} is not a header these tests send"),
    }
}

/// The whole reply to a request the gateway refuses for the method `header` names.
fn refusal(header: &str) -> String {
    let body = format!("policy depends on the request method, and {header} names another one");
    format!(
        "HTTP/1.1 403 Forbidden\r\nconnection: close\r\nx-strands-box-egress: refused\r\n\
         content-length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// The reason a decision record gives for that refusal, after what the policy answered.
fn refusal_reason(answer: &str, header: &str) -> String {
    format!(
        "{answer}, and {header} names another one; refused — a server can act on the method a \
         header names"
    )
}

const READS_THE_METHOD: &str = "the test policy reads the method";

/// The method a server that reads these headers acts on: the last one a header names, or the
/// request line's.
fn acted_method(head: &str) -> String {
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut method = request_line
        .split(' ')
        .next()
        .unwrap_or_default()
        .to_string();
    for line in lines.take_while(|line| !line.is_empty()) {
        if let Some((name, value)) = line.split_once(':')
            && matches!(
                name.to_ascii_lowercase().replace('_', "-").as_str(),
                "x-http-method-override" | "x-http-method" | "x-method-override"
            )
        {
            method = value.trim().to_ascii_uppercase();
        }
    }
    method
}

/// The reply of a server that acted on `method`, as the workload reads it through the gateway.
fn delivered(method: &str) -> String {
    let body = format!("ran {method}");
    format!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn reply_to(head: &str) -> Vec<u8> {
    let body = format!("ran {}", acted_method(head));
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// A TLS server that acts on the method a header names and says which method it ran.
fn acting_upstream() -> TlsUpstream {
    TlsUpstream::start_custom(HOST, |tls, request| {
        let _ = tls.write_all(&reply_to(&request.raw));
        let _ = tls.flush();
    })
}

/// A plain-HTTP server that acts on the method a header names and says which method it ran.
struct PlainOrigin {
    port: u16,
    heads: Arc<Mutex<Vec<String>>>,
}

impl PlainOrigin {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let heads = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&heads);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut reader = BufReader::new(stream);
                let mut head = String::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    head.push_str(&line);
                }
                if head.is_empty() {
                    continue;
                }
                let reply = reply_to(&head);
                record.lock().unwrap().push(head);
                let _ = reader.get_mut().write_all(&reply);
            }
        });
        Self { port, heads }
    }

    fn heads(&self) -> Vec<String> {
        self.heads.lock().unwrap().clone()
    }
}

/// One question the gateway put to the policy about a method that a header names.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Asked {
    method: String,
    path: String,
    named: String,
    websocket: bool,
}

fn asked(method: &str, named: &str) -> Asked {
    Asked {
        method: method.to_string(),
        path: "/items/42".to_string(),
        named: named.to_string(),
        websocket: false,
    }
}

/// A stand-in for a policy that permits every request, except one whose method is `forbidden`.
///
/// It decides a method that a header names as it decides one on the request line, and keeps
/// each question it is asked and the method of each request it decides.
#[derive(Default)]
struct MethodPolicy {
    forbidden: Option<&'static str>,
    decided: Mutex<Vec<String>>,
    asked: Mutex<Vec<Asked>>,
}

impl MethodPolicy {
    /// A permit for the whole host, and a rule that forbids `DELETE`.
    fn no_delete() -> Arc<Self> {
        Arc::new(Self {
            forbidden: Some("DELETE"),
            ..Self::default()
        })
    }

    /// A permit for the whole host, and no rule that reads the method.
    fn whole_host() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn decided(&self) -> Vec<String> {
        self.decided.lock().unwrap().clone()
    }

    fn asked(&self) -> Vec<Asked> {
        self.asked.lock().unwrap().clone()
    }

    fn forbids(&self, method: &str) -> bool {
        self.forbidden == Some(method)
    }
}

impl EffectInterceptor for MethodPolicy {
    fn check_http_method_in_header(
        &self,
        request: HttpPathContext<'_>,
        path: &str,
        named: &str,
    ) -> io::Result<()> {
        self.asked.lock().unwrap().push(Asked {
            method: request.method.to_string(),
            path: path.to_string(),
            named: named.to_string(),
            websocket: request.websocket,
        });
        if self.forbids(request.method) != self.forbids(named) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                READS_THE_METHOD,
            ));
        }
        Ok(())
    }

    fn intercept(&self, attempt: &EffectAttempt<'_>) -> io::Result<Box<dyn EffectPermit>> {
        if let EffectAttempt::HttpRequest { method, .. } = attempt {
            self.decided.lock().unwrap().push((*method).to_string());
            if self.forbids(method) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "the test policy forbids this method",
                ));
            }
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

struct Gateway {
    handle: MitmHandle,
    policy: Arc<MethodPolicy>,
    records: StubEmitter,
}

impl Gateway {
    /// Start a gateway under [`MethodPolicy::no_delete`].
    fn start(ca_pems: Vec<String>, controls: CapabilitySet) -> Self {
        Self::start_under(MethodPolicy::no_delete(), ca_pems, controls)
    }

    /// Start a gateway that resolves [`HOST`] to loopback and trusts `ca_pems`.
    fn start_under(
        policy: Arc<MethodPolicy>,
        ca_pems: Vec<String>,
        controls: CapabilitySet,
    ) -> Self {
        let records = StubEmitter::new();
        let interceptor = Arc::clone(&policy) as Arc<dyn EffectInterceptor>;
        let handle = start(interceptor, ca_pems, controls, &records);
        Self {
            handle,
            policy,
            records,
        }
    }

    fn port(&self) -> u16 {
        self.handle.port().expect("a TCP gateway")
    }

    /// The decision records of requests, leaving out those of connections.
    fn request_records(&self) -> Vec<EgressDecision> {
        request_records(&self.records)
    }

    /// One request inside a `CONNECT` to `upstream`; returns the whole reply.
    fn tls_exchange(
        &self,
        upstream: &TlsUpstream,
        method: &str,
        headers: &[(&str, &str)],
    ) -> String {
        let mut client = WorkloadClient::connect(self.port(), HOST, upstream.port());
        client.send_request(method, "/items/42", headers, b"");
        client.read_response()
    }

    /// One plain `http://` request to `origin`; returns the whole reply.
    fn plain_exchange(&self, origin: &PlainOrigin, method: &str, headers: &str) -> String {
        let port = origin.port;
        let mut tcp = TcpStream::connect(("127.0.0.1", self.port())).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let request = format!(
            "{method} http://{HOST}:{port}/items/42 HTTP/1.1\r\nHost: {HOST}:{port}\r\n{headers}\
             Content-Length: 0\r\nConnection: close\r\n\r\n"
        );
        tcp.write_all(request.as_bytes()).unwrap();
        let mut reply = Vec::new();
        let _ = tcp.read_to_end(&mut reply);
        String::from_utf8_lossy(&reply).into_owned()
    }
}

fn start(
    interceptor: Arc<dyn EffectInterceptor>,
    ca_pems: Vec<String>,
    controls: CapabilitySet,
    records: &StubEmitter,
) -> MitmHandle {
    let config = MitmConfig {
        upstream_ca_pems: ca_pems,
        dns_overrides: vec![(HOST.to_string(), "127.0.0.1".parse().unwrap())],
        ..MitmConfig::default()
    };
    MitmInterceptor::start_with(
        config,
        controls,
        interceptor,
        Box::new(records.clone()),
        None,
    )
    .unwrap()
}

fn request_records(records: &StubEmitter) -> Vec<EgressDecision> {
    records
        .records()
        .into_iter()
        .filter(|record| !record.method.is_empty())
        .collect()
}

/// The one request record of `gateway`, which must be the refusal for `header` of a `method`
/// request.
fn assert_refusal_recorded(gateway: &Gateway, method: &str, header: &str, case: &str) {
    let records = gateway.request_records();
    assert_eq!(records.len(), 1, "{case}: {records:?}");
    let record = &records[0];
    assert_eq!(record.decision, AuditDecision::Deny, "{case}");
    assert_eq!(record.method, method, "{case}");
    assert_eq!(record.path, "/items/42", "{case}");
    assert_eq!(
        record.reason,
        refusal_reason(READS_THE_METHOD, header),
        "{case}"
    );
}

/// The fixture server acts on the method a header names, so the tests below show what a refusal
/// prevents.
#[test]
fn the_fixture_server_acts_on_the_method_a_header_names() {
    let post = "POST /items/42 HTTP/1.1\r\nHost: h\r\n";
    assert_eq!(acted_method(&format!("{post}\r\n")), "POST");
    for spelling in SPELLINGS {
        let head = format!("{post}{spelling}: delete\r\n\r\n");
        assert_eq!(acted_method(&head), "DELETE", "{spelling}");
    }
    let near = format!("{post}X-HTTP-Method-Overridf: DELETE\r\n\r\n");
    assert_eq!(acted_method(&near), "POST");
}

/// Under a rule that forbids `DELETE`, a `POST` inside a `CONNECT` whose header names `DELETE`
/// is refused under each spelling of the header, so the server never acts on that method.
#[test]
fn a_header_that_names_a_method_decided_differently_is_refused_inside_a_connect() {
    for spelling in SPELLINGS {
        let upstream = acting_upstream();
        let gateway = Gateway::start(vec![upstream.ca_pem()], CapabilitySet::default());

        let reply = gateway.tls_exchange(&upstream, "POST", &[(spelling, "DELETE")]);

        assert_eq!(reply, refusal(named(spelling)), "{spelling}");
        assert_eq!(upstream.request_count(), 0, "{spelling}");
        assert_eq!(
            gateway.policy.asked(),
            [asked("POST", "DELETE")],
            "{spelling}"
        );
        assert_eq!(gateway.policy.decided(), Vec::<String>::new(), "{spelling}");
        assert_refusal_recorded(&gateway, "POST", named(spelling), spelling);
    }
}

/// A plain `http://` `POST` whose header names `DELETE` is refused as one inside a `CONNECT` is.
#[test]
fn a_plain_http_header_that_names_a_method_decided_differently_is_refused() {
    for spelling in SPELLINGS {
        let origin = PlainOrigin::start();
        let gateway = Gateway::start(Vec::new(), CapabilitySet::default());

        let reply = gateway.plain_exchange(&origin, "POST", &format!("{spelling}: DELETE\r\n"));

        assert_eq!(reply, refusal(named(spelling)), "{spelling}");
        assert_eq!(origin.heads(), Vec::<String>::new(), "{spelling}");
        assert_eq!(
            gateway.policy.asked(),
            [asked("POST", "DELETE")],
            "{spelling}"
        );
        assert_eq!(gateway.policy.decided(), Vec::<String>::new(), "{spelling}");
        assert_refusal_recorded(&gateway, "POST", named(spelling), spelling);
    }
}

/// A client that sends a long `GET` as a `POST` with `x-http-method-override: GET` reaches the
/// server as written under a permit for the whole host: policy is asked about `GET` without a
/// record, and decides the `POST` once.
#[test]
fn a_header_that_names_a_method_decided_alike_reaches_the_server_as_written() {
    let upstream = acting_upstream();
    let gateway = Gateway::start_under(
        MethodPolicy::whole_host(),
        vec![upstream.ca_pem()],
        CapabilitySet::default(),
    );
    let mut client = WorkloadClient::connect(gateway.port(), HOST, upstream.port());
    client.send_request(
        "POST",
        "/items/42",
        &[
            ("x-http-method-override", "GET"),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        b"q=fake-long-query&fields=id",
    );

    assert_eq!(client.read_response(), delivered("GET"));
    assert_eq!(
        upstream.last_request().raw,
        format!(
            "POST /items/42 HTTP/1.1\r\nHost: {HOST}:{}\r\nx-http-method-override: GET\r\n\
             content-type: application/x-www-form-urlencoded\r\nConnection: close\r\n\
             Content-Length: 27\r\n\r\n\
             q=fake-long-query&fields=id",
            upstream.port()
        )
    );
    assert_eq!(
        gateway.policy.asked(),
        [Asked {
            method: "POST".to_string(),
            path: "/items/42".to_string(),
            named: "GET".to_string(),
            websocket: false,
        }]
    );
    assert_eq!(gateway.policy.decided(), ["POST"]);
    let records = gateway.request_records();
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0].decision, AuditDecision::Allow);
    assert_eq!(records[0].method, "POST");
}

/// The same request over plain `http://` reaches the server as written.
#[test]
fn a_plain_http_header_that_names_a_method_decided_alike_reaches_the_server_as_written() {
    let origin = PlainOrigin::start();
    let gateway = Gateway::start_under(
        MethodPolicy::whole_host(),
        Vec::new(),
        CapabilitySet::default(),
    );

    let reply = gateway.plain_exchange(&origin, "POST", "x-http-method-override: GET\r\n");

    assert_eq!(reply, delivered("GET"));
    let heads = origin.heads();
    assert_eq!(heads.len(), 1, "{heads:?}");
    assert!(heads[0].starts_with("POST /items/42 HTTP/1.1\r\n"));
    assert!(heads[0].contains("\r\nx-http-method-override: GET\r\n"));
    assert_eq!(gateway.policy.asked(), [asked("POST", "GET")]);
    assert_eq!(gateway.policy.decided(), ["POST"]);
}

/// Under a rule that forbids `DELETE`, a header that names a method the rule does not forbid is
/// sent on, whatever the request line's method, and one that crosses the rule is refused.
#[test]
fn a_header_is_refused_only_where_the_two_methods_are_decided_differently() {
    for (method, value, refused) in [
        ("POST", "PUT", false),
        ("POST", "PATCH", false),
        ("POST", "GET", false),
        ("GET", "POST", false),
        ("PUT", "patch", false),
        ("GET", "DELETE", true),
        ("PUT", "delete", true),
        ("OPTIONS", "DELETE", true),
        ("DELETE", "POST", true),
    ] {
        let upstream = acting_upstream();
        let gateway = Gateway::start(vec![upstream.ca_pem()], CapabilitySet::default());

        let reply = gateway.tls_exchange(&upstream, method, &[("X-Method-Override", value)]);

        let case = format!("{method} with {value}");
        let other = value.to_ascii_uppercase();
        assert_eq!(gateway.policy.asked(), [asked(method, &other)], "{case}");
        if refused {
            assert_eq!(reply, refusal("X-Method-Override"), "{case}");
            assert_eq!(upstream.request_count(), 0, "{case}");
            assert_eq!(gateway.policy.decided(), Vec::<String>::new(), "{case}");
            assert_refusal_recorded(&gateway, method, "X-Method-Override", &case);
        } else {
            assert_eq!(reply, delivered(&other), "{case}");
            let seen = upstream.last_request();
            assert_eq!(seen.header("X-Method-Override").as_deref(), Some(value));
            assert_eq!(gateway.policy.decided(), [method], "{case}");
        }
    }
}

/// Each part of a value is a method the header names: policy is asked about each part that is
/// not the request line's method, in upper case, without the marks around it, and an empty value
/// names none.
#[test]
fn each_part_of_a_header_value_is_a_method_the_header_names() {
    let cases: [(&str, &[&str], bool); 12] = [
        ("delete", &["DELETE"], true),
        ("\"DELETE\"", &["DELETE"], true),
        ("DELETE;q=1", &["DELETE"], true),
        ("PUT;q=1", &["PUT", "Q", "1"], false),
        ("Delete", &["DELETE"], true),
        ("POST, DELETE", &["DELETE"], true),
        ("PUT,DELETE", &["PUT", "DELETE"], true),
        ("PUT DELETE GET", &["PUT", "DELETE"], true),
        ("PUT, GET", &["PUT", "GET"], false),
        ("POSTS", &["POSTS"], false),
        ("", &[], false),
        ("post,POST", &[], false),
    ];
    for (value, parts, refused) in cases {
        let upstream = acting_upstream();
        let gateway = Gateway::start(vec![upstream.ca_pem()], CapabilitySet::default());

        let reply = gateway.tls_exchange(&upstream, "POST", &[("X-HTTP-Method-Override", value)]);

        let expected: Vec<_> = parts.iter().map(|part| asked("POST", part)).collect();
        assert_eq!(gateway.policy.asked(), expected, "{value:?}");
        if refused {
            assert_eq!(reply, refusal("X-HTTP-Method-Override"), "{value:?}");
            assert_eq!(upstream.request_count(), 0, "{value:?}");
            assert_eq!(gateway.policy.decided(), Vec::<String>::new(), "{value:?}");
        } else {
            assert!(
                reply.starts_with("HTTP/1.1 200 OK\r\n"),
                "{value:?}: {reply}"
            );
            assert_eq!(upstream.request_count(), 1, "{value:?}");
            assert_eq!(gateway.policy.decided(), ["POST"], "{value:?}");
        }
    }
}

/// When a header is repeated, or two of the headers are sent, one value that names a method
/// decided differently refuses the request wherever it sits, and the refusal names its header.
#[test]
fn a_repeated_header_is_refused_when_any_value_names_a_method_decided_differently() {
    let cases: [(&[(&str, &str)], &str); 6] = [
        (
            &[
                ("X-HTTP-Method-Override", "POST"),
                ("X-HTTP-Method-Override", "DELETE"),
            ],
            "X-HTTP-Method-Override",
        ),
        (
            &[
                ("X-HTTP-Method-Override", "DELETE"),
                ("X-HTTP-Method-Override", "POST"),
            ],
            "X-HTTP-Method-Override",
        ),
        (
            &[
                ("X-HTTP-Method-Override", "PUT"),
                ("x-http-method-override", "DELETE"),
            ],
            "X-HTTP-Method-Override",
        ),
        (
            &[
                ("X-HTTP-Method-Override", "POST"),
                ("X-HTTP-Method", "DELETE"),
            ],
            "X-HTTP-Method",
        ),
        (
            &[
                ("X-Method-Override", "PUT"),
                ("User-Agent", "fake-client/1.0"),
                ("X-HTTP-Method", "POST"),
                ("X-HTTP-Method-Override", "DELETE"),
            ],
            "X-HTTP-Method-Override",
        ),
        (
            &[("X-Method-Override", "DELETE"), ("X-HTTP-Method", "DELETE")],
            "X-Method-Override",
        ),
    ];
    for (headers, header) in cases {
        let upstream = acting_upstream();
        let gateway = Gateway::start(vec![upstream.ca_pem()], CapabilitySet::default());

        let reply = gateway.tls_exchange(&upstream, "POST", headers);

        assert_eq!(reply, refusal(header), "{headers:?}");
        assert_eq!(upstream.request_count(), 0, "{headers:?}");
        assert_eq!(
            gateway.policy.decided(),
            Vec::<String>::new(),
            "{headers:?}"
        );
        assert_refusal_recorded(&gateway, "POST", header, &format!("{headers:?}"));
    }
}

/// A header that names the method of the request line, in any letter case and with spaces
/// around it, is sent on as the workload wrote it, and policy is asked nothing about it.
#[test]
fn a_header_that_names_the_request_method_reaches_the_server_as_written() {
    for (spelling, value) in [
        ("X-HTTP-Method-Override", "POST"),
        ("x-http-method-override", "post"),
        ("X-HTTP-Method", "Post"),
        ("X-Method-Override", " POST\t"),
        ("X_HTTP_Method_Override", "POST"),
    ] {
        let upstream = acting_upstream();
        let gateway = Gateway::start(vec![upstream.ca_pem()], CapabilitySet::default());

        let reply = gateway.tls_exchange(&upstream, "POST", &[(spelling, value)]);

        let case = format!("{spelling}: {value:?}");
        assert_eq!(reply, delivered("POST"), "{case}");
        let seen = upstream.last_request();
        assert!(
            seen.raw.starts_with("POST /items/42 HTTP/1.1\r\n"),
            "{case}"
        );
        assert!(
            seen.raw
                .contains(&format!("\r\n{spelling}: {}\r\n", value.trim())),
            "{case}: {:?}",
            seen.raw
        );
        assert_eq!(gateway.policy.asked(), [], "{case}");
        assert_eq!(gateway.policy.decided(), ["POST"], "{case}");
        let records = gateway.request_records();
        assert_eq!(records.len(), 1, "{case}");
        assert_eq!(records[0].decision, AuditDecision::Allow, "{case}");
    }
}

/// A request with none of the headers, and one whose header only resembles one of them, is not
/// held to the rule: policy is asked nothing, decides the request by its request line, and the
/// server receives every header.
#[test]
fn a_request_without_such_a_header_is_decided_by_its_request_line_alone() {
    let upstream = acting_upstream();
    let gateway = Gateway::start(vec![upstream.ca_pem()], CapabilitySet::default());

    assert_eq!(
        gateway.tls_exchange(&upstream, "POST", &[]),
        delivered("POST")
    );
    for name in [
        "X-HTTP-Method-Overridf",
        "X-HTTP-Method-Overrides",
        "X-HTTP-Methods",
        "X-Method",
        "HTTP-Method-Override",
        "X-HTTP-Method-Override-Token",
        "X-HTTP-Method.Override",
    ] {
        let reply = gateway.tls_exchange(&upstream, "POST", &[(name, "DELETE")]);

        assert_eq!(reply, delivered("POST"), "{name}");
        let seen = upstream.last_request();
        assert_eq!(seen.header(name).as_deref(), Some("DELETE"), "{name}");
    }
    assert_eq!(gateway.policy.asked(), []);
    assert_eq!(gateway.policy.decided(), ["POST"; 8]);

    // The rule on the method still decides a request by its request line.
    let reply = gateway.tls_exchange(&upstream, "DELETE", &[]);
    assert!(reply.starts_with("HTTP/1.1 403 "), "{reply}");
    assert_eq!(upstream.request_count(), 8);
}

/// A policy stand-in that permits every request and does not answer the question about a
/// method in a header.
struct NoAnswer;

impl EffectInterceptor for NoAnswer {
    fn intercept(&self, _attempt: &EffectAttempt<'_>) -> io::Result<Box<dyn EffectPermit>> {
        Ok(Box::new(Permit))
    }
}

/// A policy stand-in that permits every request and fails to answer the question.
struct BrokenAnswer;

impl EffectInterceptor for BrokenAnswer {
    fn check_http_method_in_header(
        &self,
        _request: HttpPathContext<'_>,
        _path: &str,
        _named: &str,
    ) -> io::Result<()> {
        Err(io::Error::other("the test policy could not evaluate"))
    }

    fn intercept(&self, _attempt: &EffectAttempt<'_>) -> io::Result<Box<dyn EffectPermit>> {
        Ok(Box::new(Permit))
    }
}

/// An interceptor that gives no answer, or fails to give one, refuses the request: only an
/// answer that both methods are decided alike sends it on.
#[test]
fn a_header_that_names_another_method_is_refused_without_an_answer_from_policy() {
    let cases: [(Arc<dyn EffectInterceptor>, &str); 2] = [
        (
            Arc::new(NoAnswer),
            "interceptor cannot verify method-independent access",
        ),
        (Arc::new(BrokenAnswer), "the test policy could not evaluate"),
    ];
    for (interceptor, answer) in cases {
        let upstream = acting_upstream();
        let records = StubEmitter::new();
        let handle = start(
            interceptor,
            vec![upstream.ca_pem()],
            CapabilitySet::default(),
            &records,
        );
        let mut client = WorkloadClient::connect(handle.port().unwrap(), HOST, upstream.port());
        client.send_request("POST", "/items/42", &[("X-HTTP-Method", "GET")], b"");

        assert_eq!(client.read_response(), refusal("X-HTTP-Method"), "{answer}");
        assert_eq!(upstream.request_count(), 0, "{answer}");
        let records = request_records(&records);
        assert_eq!(records.len(), 1, "{answer}: {records:?}");
        assert_eq!(records[0].decision, AuditDecision::Deny, "{answer}");
        assert_eq!(
            records[0].reason,
            refusal_reason(answer, "X-HTTP-Method"),
            "{answer}"
        );

        // A request with no such header is not asked about.
        let mut client = WorkloadClient::connect(handle.port().unwrap(), HOST, upstream.port());
        client.send_request("POST", "/items/42", &[], b"");
        assert_eq!(client.read_response(), delivered("POST"), "{answer}");
    }
}

static NEXT_SECRET: AtomicU32 = AtomicU32::new(0);

/// Controls with one credential route for `pattern`, and the placeholder that the workload sends.
fn credential_route(pattern: &str, secret: &str) -> (CapabilitySet, String) {
    let name = format!(
        "METHOD_HEADER_TEST_SECRET_{}",
        NEXT_SECRET.fetch_add(1, Ordering::Relaxed)
    );
    // SAFETY: the name is unique to this call, so no other test reads or writes it.
    unsafe { std::env::set_var(&name, secret) };
    let pattern = DestinationPattern::parse(pattern).unwrap();
    let opened = Vault::open(VaultConfig::new(Backend::local(), "tenant").route(
        RouteSpec::opaque(
            pattern.clone(),
            Locator::parse_uri(&format!("env://{name}")).unwrap(),
            InjectMode::header("Bearer {}".to_string(), None).unwrap(),
        ),
    ))
    .unwrap();
    let placeholder = opened.phantoms()[0].token().to_string();
    let controls = CapabilitySet::new(vec![CredentialCapability::new(
        pattern,
        Arc::new(opened.into_vault()),
    )]);
    (controls, placeholder)
}

/// On a credential route neither a refused request nor the credential reaches the server; a
/// header that names a method decided alike is sent on with the credential.
#[test]
fn a_header_that_names_a_method_decided_differently_is_refused_on_a_credential_route() {
    const SECRET: &str = "fake-items-credential-0001";
    for spelling in SPELLINGS {
        let upstream = acting_upstream();
        let pattern = format!("{HOST}:{}", upstream.port());
        let (controls, placeholder) = credential_route(&pattern, SECRET);
        let gateway = Gateway::start(vec![upstream.ca_pem()], controls);
        let authorization = format!("Bearer {placeholder}");

        let reply = gateway.tls_exchange(
            &upstream,
            "POST",
            &[("Authorization", &authorization), (spelling, "DELETE")],
        );

        assert_eq!(reply, refusal(named(spelling)), "{spelling}");
        assert_eq!(upstream.request_count(), 0, "{spelling}");
        assert_eq!(gateway.policy.decided(), Vec::<String>::new(), "{spelling}");
        assert_refusal_recorded(&gateway, "POST", named(spelling), spelling);

        let reply = gateway.tls_exchange(
            &upstream,
            "POST",
            &[("Authorization", &authorization), (spelling, "PUT")],
        );

        // A reply on a credential route is scanned for the credential and sent on in chunks.
        assert_eq!(
            reply,
            "HTTP/1.1 200 OK\r\nConnection: close\r\ntransfer-encoding: chunked\r\n\r\nran PUT",
            "{spelling}"
        );
        let seen = upstream.last_request();
        assert_eq!(
            seen.header("authorization").as_deref(),
            Some("Bearer fake-items-credential-0001"),
            "{spelling}"
        );
        assert_eq!(seen.header(spelling).as_deref(), Some("PUT"), "{spelling}");
    }
}

/// The refusal comes before a credential route's own checks: a path that servers split in more
/// than one way, on a route limited to a path, is refused for its header, not for the path.
#[test]
fn a_header_is_refused_before_the_checks_of_a_credential_route() {
    const SECRET: &str = "fake-items-credential-0002";
    let upstream = acting_upstream();
    let pattern = format!("{HOST}:{}/items/*", upstream.port());
    let (controls, placeholder) = credential_route(&pattern, SECRET);
    let gateway = Gateway::start(vec![upstream.ca_pem()], controls);
    let mut client = WorkloadClient::connect(gateway.port(), HOST, upstream.port());
    client.send_request(
        "POST",
        "/items//42",
        &[
            ("Authorization", &format!("Bearer {placeholder}")),
            ("X-HTTP-Method-Override", "DELETE"),
        ],
        b"",
    );

    assert_eq!(client.read_response(), refusal("X-HTTP-Method-Override"));
    assert_eq!(upstream.request_count(), 0);
    let records = gateway.request_records();
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(
        records[0].reason,
        refusal_reason(READS_THE_METHOD, "X-HTTP-Method-Override")
    );
}

fn handshake(port: u16, header: &str) -> String {
    format!(
        "GET /items/42 HTTP/1.1\r\nHost: {HOST}:{port}\r\nConnection: Upgrade\r\n\
         Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n{header}\r\n"
    )
}

/// A WebSocket handshake whose header names a method decided differently from its `GET` is
/// refused with the same reply, and policy is asked about it as a WebSocket.
#[test]
fn a_websocket_handshake_whose_header_names_a_method_decided_differently_is_refused() {
    let upstream = acting_upstream();
    let gateway = Gateway::start(vec![upstream.ca_pem()], CapabilitySet::default());
    let mut client = WorkloadClient::connect(gateway.port(), HOST, upstream.port());
    client.send_raw(handshake(upstream.port(), "X-HTTP-Method-Override: DELETE\r\n").as_bytes());

    let mut reply = String::new();
    let _ = client.read_to_string(&mut reply);

    assert_eq!(reply, refusal("X-HTTP-Method-Override"));
    assert_eq!(upstream.request_count(), 0);
    assert_eq!(
        gateway.policy.asked(),
        [Asked {
            websocket: true,
            ..asked("GET", "DELETE")
        }]
    );
    assert_eq!(gateway.policy.decided(), Vec::<String>::new());
    assert_refusal_recorded(&gateway, "GET", "X-HTTP-Method-Override", "handshake");
}
