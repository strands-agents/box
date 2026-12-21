//! Request-body conditions on `http:request`, through the real MITM gateway and the shipped
//! `EgressPolicyInterceptor`:
//!
//! ```text
//! workload --TLS or plain--> gateway reads the declared fields --> PolicyEngine decides
//! ```
//!
//! A body the gateway cannot read reaches the authority as a refusal, which it records and denies
//! as a `forbid`. Log-only mode lets that denial through like any other recorded policy denial.

#![cfg(feature = "egress-adapter")]

#[path = "../../egress-gateway/tests/harness/mod.rs"]
mod harness;

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dogwood_local_engine::DurableTemporalEngine;
use egress_gateway::{
    CapabilitySet, HttpBodyFieldSpec, HttpBodyKind, HttpBodyRoute, MitmConfig, MitmHandle,
    MitmInterceptor,
};
use policy::{
    Decision, DecisionObserver, DenyReason, EgressPolicyInterceptor, GovernedBox, HttpBodyFields,
    HttpBodyType, Operator, Policy, PolicyEngine, Principal, RuleId, ToolGrammars,
};

use harness::{TlsUpstream, WorkloadClient};

const TRANSPORT: &str = r#"
permit(principal, action == Box::Action::"net:connect", resource);
"#;

const BODY_RULES: &str = r#"
permit(principal, action == Box::Action::"http:request", resource)
when { context.input has body && context.input.body has space && context.input.body.space == "X" };

permit(principal, action == Box::Action::"http:request", resource)
when { context.input has body && context.input.body has labels
       && context.input.body.labels.containsAll(["a", "b"]) };

forbid(principal, action == Box::Action::"http:request", resource)
when { context.input has body && context.input.body has limit && context.input.body.limit > 10 };

forbid(principal, action == Box::Action::"http:request", resource)
when { context.input has body && context.input.body has draft && context.input.body.draft };
"#;

fn declared() -> HttpBodyFields {
    HttpBodyFields::new([
        ("space".to_string(), HttpBodyType::String),
        ("limit".to_string(), HttpBodyType::Long),
        ("draft".to_string(), HttpBodyType::Bool),
        ("labels".to_string(), HttpBodyType::StringSet),
    ])
    .expect("the fields are valid")
}

fn route(destination: &str) -> HttpBodyRoute {
    let field = |name: &str, pointer: &str, kind| HttpBodyFieldSpec {
        name: name.to_string(),
        pointer: pointer.to_string(),
        kind,
    };
    HttpBodyRoute::new(
        &[destination.to_string()],
        vec!["POST".to_string()],
        256,
        vec![
            field("space", "/filter/space", HttpBodyKind::String),
            field("limit", "/limit", HttpBodyKind::Long),
            field("draft", "/draft", HttpBodyKind::Bool),
            field("labels", "/labels", HttpBodyKind::StringSet),
        ],
    )
    .unwrap()
}

fn sources(rules: &str) -> Vec<Policy> {
    vec![Policy {
        origin: PathBuf::from("body.dw"),
        text: format!("{TRANSPORT}{rules}"),
    }]
}

#[derive(Default)]
struct Verdicts(Mutex<Vec<(String, Decision)>>);

impl DecisionObserver for Verdicts {
    fn observed(&self, action: &str, _resource: &str, decision: &Decision) {
        self.0
            .lock()
            .unwrap()
            .push((action.to_string(), decision.clone()));
    }
}

impl Verdicts {
    fn http(&self) -> Vec<Decision> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|(action, _)| action.ends_with("http:request\""))
            .map(|(_, decision)| decision.clone())
            .collect()
    }
}

struct Gateway {
    handle: MitmHandle,
    verdicts: Arc<Verdicts>,
    _history: tempfile::TempDir,
}

fn open(rules: &str, log_only: bool) -> (PolicyEngine, tempfile::TempDir) {
    let history = tempfile::tempdir().unwrap();
    let path = history.path().join("dogwood.redb");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .unwrap();
    let engine = PolicyEngine::open_staged_file_with_declarations(
        &Operator::unanchored(),
        sources(rules),
        ToolGrammars::default(),
        &declared(),
        file,
        path,
    )
    .expect("the policy opens with the declared fields");
    (if log_only { engine.log_only() } else { engine }, history)
}

fn gateway(rules: &str, log_only: bool, config: MitmConfig) -> Gateway {
    let (engine, history) = open(rules, log_only);
    let verdicts = Arc::new(Verdicts::default());
    let engine = Arc::new(engine.observed_by(verdicts.clone()));
    let interceptor = EgressPolicyInterceptor::into_handle(
        engine,
        Principal::agent(),
        GovernedBox::assigned("test-box"),
    );
    let handle =
        MitmInterceptor::start(config, CapabilitySet::default(), interceptor).expect("starts");
    Gateway {
        handle,
        verdicts,
        _history: history,
    }
}

fn tls_config(host: &str, upstream: &TlsUpstream) -> MitmConfig {
    MitmConfig {
        upstream_ca_pems: vec![upstream.ca_pem()],
        dns_overrides: vec![(host.to_string(), "127.0.0.1".parse().unwrap())],
        http_body_routes: vec![route(&format!("{host}:{}/v1/", upstream.port()))],
        ..MitmConfig::default()
    }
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

/// One request's headers.
type Headers<'a> = &'a [(&'a str, &'a str)];

/// One request a test sends: its headers and body.
type Sent<'a> = (Headers<'a>, &'a [u8]);

/// Send each body through TLS interception and return each status and the gateway's reply text.
fn send_tls(
    gateway: &Gateway,
    host: &str,
    upstream: &TlsUpstream,
    requests: &[Sent<'_>],
) -> Vec<(u16, String)> {
    requests
        .iter()
        .map(|(headers, body)| {
            let mut client =
                WorkloadClient::connect(gateway.handle.port().unwrap(), host, upstream.port());
            client.send_request("POST", "/v1/search", &with_json(headers), body);
            let response = client.read_response();
            let status = response[9..12].parse().unwrap();
            (status, response)
        })
        .collect()
}

#[test]
fn string_long_bool_and_string_set_conditions_decide_an_intercepted_request() {
    let host = "body.test";
    let upstream = TlsUpstream::start(host);
    let gateway = gateway(BODY_RULES, false, tls_config(host, &upstream));
    let cases: &[(&[u8], u16)] = &[
        (br#"{"filter":{"space":"X"}}"#, 200),
        (br#"{"filter":{"space":"Y"}}"#, 403),
        (br#"{"filter":{"space":"X"},"limit":5}"#, 200),
        (br#"{"filter":{"space":"X"},"limit":11}"#, 403),
        (br#"{"filter":{"space":"X"},"draft":true}"#, 403),
        (br#"{"labels":["a","b","c"]}"#, 200),
        (br#"{"labels":["a"]}"#, 403),
        // A body with no declared field reaches policy with an empty `body`: no permit matches.
        (br#"{"other":"X"}"#, 403),
    ];
    let requests: Vec<Sent<'_>> = cases.iter().map(|(body, _)| (&[][..], *body)).collect();
    let statuses: Vec<u16> = send_tls(&gateway, host, &upstream, &requests)
        .into_iter()
        .map(|(status, _)| status)
        .collect();
    let expected: Vec<u16> = cases.iter().map(|(_, status)| *status).collect();
    assert_eq!(statuses, expected);
    assert_eq!(
        upstream.request_count(),
        expected.iter().filter(|status| **status == 200).count(),
        "a denied request never reaches the upstream"
    );
}

/// Each body the gateway cannot read is a recorded `forbid` of the authority, and fails closed.
#[test]
fn each_unreadable_body_is_a_recorded_forbid_that_fails_closed_when_enforced() {
    let host = "closed.test";
    let upstream = TlsUpstream::start(host);
    // This rule permits every request; only the body refusal can deny one.
    let gateway = gateway(
        r#"permit(principal, action == Box::Action::"http:request", resource);"#,
        false,
        tls_config(host, &upstream),
    );
    let large = format!(r#"{{"filter":{{"space":"{}"}}}}"#, "X".repeat(300));
    let cases: &[(Headers<'_>, &[u8], &str)] = &[
        (
            &[("Content-Encoding", "gzip")],
            br#"{"filter":{"space":"X"}}"#,
            "Content-Encoding",
        ),
        (&[], b"not json", "is not JSON"),
        (&[], br#"["X"]"#, "is not a JSON object"),
        (
            &[],
            br#"{"filter":{"space":"X","space":"secret-copy"}}"#,
            "names one key twice",
        ),
        (
            &[],
            br#"{"filter":{"space":"X","Space":"secret-copy"}}"#,
            "differs from a declared field's key only in case",
        ),
        (
            &[],
            "{\"filter\":{\"space\":\"X\",\"\u{17f}pace\":\"secret-copy\"}}".as_bytes(),
            "differs from a declared field's key only in case",
        ),
        (
            &[("Content-Type", "application/x-www-form-urlencoded")],
            b"filter=secret-copy",
            "Content-Type is not application/json",
        ),
        (&[], br#"{"filter":{"space":7}}"#, "`space` is not a string"),
        (
            &[],
            br#"{"filter":{"space":null}}"#,
            "`space` is not a string",
        ),
        (&[], br#"{"limit":1.5}"#, "`limit` is not an integer"),
        (&[], br#"{"labels":["a",2]}"#, "`labels` is not an array"),
        (&[], large.as_bytes(), "larger than 256 bytes"),
    ];
    let requests: Vec<Sent<'_>> = cases
        .iter()
        .map(|(headers, body, _)| (*headers, *body))
        .collect();
    let responses = send_tls(&gateway, host, &upstream, &requests);
    for ((status, response), (_, body, reason)) in responses.iter().zip(cases) {
        assert_eq!(*status, 403, "{response}");
        assert!(response.contains(RuleId::HTTP_BODY_REFUSED), "{response}");
        assert!(response.contains(reason), "{reason}: {response}");
        assert_eq!(
            response.matches("The request body was refused").count(),
            1,
            "the denial says why once: {response}"
        );
        assert!(
            !response.contains("secret-copy"),
            "a refusal quotes no body content: {response}"
        );
        let _ = body;
    }
    assert_eq!(
        upstream.request_count(),
        0,
        "no refused body leaves the box"
    );
    let verdicts = gateway.verdicts.http();
    assert_eq!(verdicts.len(), cases.len());
    for verdict in verdicts {
        assert!(
            matches!(
                &verdict,
                Decision::Deny { reason: DenyReason::Forbidden, rule, .. }
                    if rule.as_str() == RuleId::HTTP_BODY_REFUSED
            ),
            "{verdict:?}"
        );
    }
}

/// Log-only mode records a refused body as the denial it would have been, and forwards it.
#[test]
fn log_only_mode_records_a_refused_body_as_a_would_deny_and_forwards_it() {
    let host = "logonly.test";
    let upstream = TlsUpstream::start(host);
    let gateway = gateway(BODY_RULES, true, tls_config(host, &upstream));
    let responses = send_tls(
        &gateway,
        host,
        &upstream,
        &[
            (&[], b"not json"),
            (&[], br#"{"filter":{"space":"Y"}}"#),
            (&[], br#"{"filter":{"space":"X"}}"#),
        ],
    );
    let statuses: Vec<u16> = responses.iter().map(|(status, _)| *status).collect();
    assert_eq!(statuses, [200, 200, 200], "log-only forwards every request");
    assert_eq!(upstream.request_count(), 3);
    let verdicts = gateway.verdicts.http();
    assert!(
        matches!(
            &verdicts[0],
            Decision::Allow { rule, would_deny: Some(DenyReason::Forbidden), .. }
                if rule.as_str() == RuleId::HTTP_BODY_REFUSED
        ),
        "the refused body is a recorded would-deny: {:?}",
        verdicts[0]
    );
    assert_eq!(
        verdicts[0]
            .attribution()
            .iter()
            .map(|policy| policy.description.as_deref())
            .collect::<Vec<_>>(),
        [Some("The request body was refused: the body is not JSON.")],
        "the would-deny says why the body was refused"
    );
    assert_eq!(
        verdicts[1].would_deny(),
        Some(&DenyReason::NoMatch),
        "{:?}",
        verdicts[1]
    );
    assert_eq!(verdicts[2].would_deny(), None, "{:?}", verdicts[2]);
}

/// A plain-HTTP upstream on loopback that answers every request `200` and counts the requests.
fn plain_upstream() -> (u16, Arc<Mutex<usize>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(Mutex::new(0));
    let seen = count.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut tcp) = stream else { return };
            let head = harness::read_http_head(&mut tcp);
            // A gateway that refuses after dialing closes without a request.
            if head.is_empty() {
                continue;
            }
            let length: usize = harness::header_value(&head, "Content-Length")
                .map_or(0, |value| value.parse().unwrap());
            let mut body = vec![0; length];
            let _ = tcp.read_exact(&mut body);
            *seen.lock().unwrap() += 1;
            let _ = tcp
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });
    (port, count)
}

fn plain_status(proxy: u16, host: &str, port: u16, body: &[u8]) -> u16 {
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", proxy)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .write_all(
            format!(
                "POST http://{host}:{port}/v1/search HTTP/1.1\r\nHost: {host}:{port}\r\n\
                 Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        )
        .unwrap();
    stream.write_all(body).unwrap();
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply);
    String::from_utf8_lossy(&reply)[9..12].parse().unwrap()
}

#[test]
fn a_plain_http_body_is_read_and_decided_the_same_way() {
    let host = "plain.test";
    let (port, count) = plain_upstream();
    let gateway = gateway(
        BODY_RULES,
        false,
        MitmConfig {
            dns_overrides: vec![(host.to_string(), "127.0.0.1".parse().unwrap())],
            http_body_routes: vec![route(&format!("{host}:{port}/v1/"))],
            ..MitmConfig::default()
        },
    );
    let proxy = gateway.handle.port().unwrap();
    assert_eq!(
        plain_status(proxy, host, port, br#"{"filter":{"space":"X"}}"#),
        200
    );
    assert_eq!(
        plain_status(proxy, host, port, br#"{"filter":{"space":"Y"}}"#),
        403
    );
    assert_eq!(plain_status(proxy, host, port, b"[]"), 403);
    assert_eq!(*count.lock().unwrap(), 1);
}

/// A temporal rule reads a declared value from the durable history of an earlier request.
#[test]
fn a_temporal_rule_reads_a_declared_value_from_history() {
    let host = "history.test";
    let upstream = TlsUpstream::start(host);
    let rules = r#"
permit(principal, action == Box::Action::"http:request", resource);

forbid(principal, action == Box::Action::"http:request", resource)
when temporal {
    formerly within 3600s (
        Box::Action::"http:request"::request{ input.body.space: "Z" }
    )
};
"#;
    let gateway = gateway(rules, false, tls_config(host, &upstream));
    let statuses: Vec<u16> = send_tls(
        &gateway,
        host,
        &upstream,
        &[
            (&[], br#"{"filter":{"space":"X"}}"#),
            (&[], br#"{"filter":{"space":"Z"}}"#),
            (&[], br#"{"filter":{"space":"X"}}"#),
        ],
    )
    .into_iter()
    .map(|(status, _)| status)
    .collect();
    // `formerly` includes the request being decided, which is recorded first, so the request naming
    // Z is forbidden by its own record. The third names X and is forbidden only by the second's.
    assert_eq!(
        statuses,
        [200, 403, 403],
        "a request after one naming space Z is forbidden by its recorded value"
    );
}

#[test]
fn a_rule_on_an_undeclared_field_or_on_body_with_no_declaration_is_refused_by_every_loader() {
    let operator = Operator::unanchored();
    let grammars = ToolGrammars::default();
    // A read or a `has` guard of a field no table declares is a load error, so a misspelled
    // guarded rule can't load and never fire.
    let undeclared = r#"permit(principal, action == Box::Action::"http:request", resource)
when { context.input has body && context.input.body.team == "X" };"#;
    let space = r#"permit(principal, action == Box::Action::"http:request", resource)
when { context.input.body.space == "X" };"#;
    let guarded = r#"permit(principal, action == Box::Action::"http:request", resource)
when { context.input has body && context.input.body has space && context.input.body.space == "X" };"#;
    let guarded_misspelled = r#"forbid(principal, action == Box::Action::"http:request", resource)
when { context.input has body && context.input.body has spcae && context.input.body.spcae == "X" };"#;
    let temporal = |field: &str| {
        format!(
            r#"forbid(principal, action == Box::Action::"http:request", resource)
when temporal {{ formerly within 3600s ( Box::Action::"http:request"::request{{ input.body.{field}: "X" }} ) }};"#
        )
    };
    let temporal_declared = temporal("space");
    let temporal_misspelled = temporal("spcae");
    let on_websocket = r#"permit(principal, action == Box::Action::"websocket:connect", resource)
when { context.input.body.space == "X" };"#;
    for (rules, declarations, loads) in [
        (undeclared, declared(), false),
        (space, HttpBodyFields::default(), false),
        (on_websocket, declared(), false),
        (guarded, declared(), true),
        (guarded, HttpBodyFields::default(), false),
        (guarded_misspelled, declared(), false),
        (&temporal_declared, declared(), true),
        (&temporal_misspelled, declared(), false),
    ] {
        let validated = PolicyEngine::validate_with_declarations(
            &operator,
            &sources(rules),
            &grammars,
            &declarations,
        );
        let checked = PolicyEngine::check_with_declarations(
            &operator,
            &sources(rules),
            true,
            &grammars,
            &declarations,
        );
        let staged = PolicyEngine::check_with_declarations(
            &operator,
            &sources(rules),
            false,
            &grammars,
            &declarations,
        );
        let history = tempfile::tempdir().unwrap();
        let path = history.path().join("dogwood.redb");
        let opened = PolicyEngine::open_staged_file_with_declarations(
            &operator,
            sources(rules),
            ToolGrammars::default(),
            &declarations,
            std::fs::File::options()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&path)
                .unwrap(),
            path,
        );
        assert_eq!(validated.is_ok(), loads, "validate: {rules}");
        assert_eq!(checked.errors().is_empty(), loads, "check: {rules}");
        assert_eq!(staged.errors().is_empty(), loads, "staged check: {rules}");
        assert_eq!(opened.is_ok(), loads, "open: {rules}");
    }
}

/// A body value of a type the engine wasn't opened with fails the request schema gate, so a rule
/// that reads only `has body` doesn't admit a body the declarations never described.
#[test]
fn a_body_value_the_declarations_do_not_type_fails_the_request_schema_gate() {
    let host = "body.test";
    let upstream = TlsUpstream::start(host);
    let mismatched = HttpBodyRoute::new(
        &[format!("{host}:{}/v1/", upstream.port())],
        vec!["POST".to_string()],
        256,
        vec![HttpBodyFieldSpec {
            name: "space".to_string(),
            pointer: "/filter/space".to_string(),
            kind: HttpBodyKind::Long,
        }],
    )
    .unwrap();
    let config = MitmConfig {
        http_body_routes: vec![mismatched],
        ..tls_config(host, &upstream)
    };
    let gateway = gateway(
        r#"permit(principal, action == Box::Action::"http:request", resource)
           when { context.input has body };"#,
        false,
        config,
    );
    let statuses: Vec<u16> = send_tls(
        &gateway,
        host,
        &upstream,
        &[
            (&[], br#"{"other":1}"#),
            (&[], br#"{"filter":{"space":7}}"#),
        ],
    )
    .into_iter()
    .map(|(status, _)| status)
    .collect();
    assert_eq!(statuses, [200, 403]);
    assert_eq!(upstream.request_count(), 1);
}

/// The declared body type is part of the action schema the history stores, declared once, and a
/// reopen with the same declarations leaves that schema as it was.
#[test]
fn the_history_stores_the_declared_body_type_in_its_action_schema_across_a_reopen() {
    let history = tempfile::tempdir().unwrap();
    let path = history.path().join("dogwood.redb");
    let open_once = || {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .unwrap();
        drop(
            PolicyEngine::open_staged_file_with_declarations(
                &Operator::unanchored(),
                sources(BODY_RULES),
                ToolGrammars::default(),
                &declared(),
                file,
                path.clone(),
            )
            .expect("the policy opens with the declared fields"),
        );
        DurableTemporalEngine::open(&path, 10_000)
            .expect("the store reopens")
            .action_schema()
            .expect("the history holds an action schema")
    };
    let first = open_once();
    assert_eq!(
        first.matches("body?: HttpRequestBody").count(),
        1,
        "{first}"
    );
    assert_eq!(first.matches("type HttpRequestBody").count(), 1, "{first}");
    let second = open_once();
    assert_eq!(
        second, first,
        "a reopen with the same declarations changes nothing"
    );
}

/// An authored `forbid` that matches a request whose body was refused keeps its own attribution.
#[test]
fn an_authored_forbid_on_a_refused_body_keeps_its_own_rule() {
    let host = "body.test";
    let upstream = TlsUpstream::start(host);
    let gateway = gateway(
        r#"permit(principal, action == Box::Action::"http:request", resource);
@id("no_search")
forbid(principal, action == Box::Action::"http:request", resource)
when { context.input.path == "/v1/search" };"#,
        false,
        tls_config(host, &upstream),
    );
    let responses = send_tls(&gateway, host, &upstream, &[(&[], b"not json")]);
    assert_eq!(responses[0].0, 403, "{}", responses[0].1);
    assert!(responses[0].1.contains("no_search"), "{}", responses[0].1);
    assert!(
        responses[0]
            .1
            .contains("The request body was refused: the body is not JSON."),
        "an authored forbid's denial still says why the body was refused: {}",
        responses[0].1
    );
    assert!(
        matches!(
            &gateway.verdicts.http()[..],
            [Decision::Deny { reason: DenyReason::Forbidden, rule, .. }]
                if rule.as_str() != RuleId::HTTP_BODY_REFUSED
        ),
        "{:?}",
        gateway.verdicts.http()
    );
}

/// A temporal rule on `http:request::response` reads the declared value the request carried.
#[test]
fn a_temporal_rule_on_a_response_reads_the_requests_declared_value() {
    let host = "response.test";
    let upstream = TlsUpstream::start(host);
    let rules = r#"
permit(principal, action == Box::Action::"http:request", resource);

forbid(principal, action == Box::Action::"http:request", resource)
when temporal {
    formerly within 3600s (
        Box::Action::"http:request"::response{ input.body.space: "Z" }
    )
};
"#;
    let gateway = gateway(rules, false, tls_config(host, &upstream));
    let statuses: Vec<u16> = send_tls(
        &gateway,
        host,
        &upstream,
        &[
            (&[], br#"{"filter":{"space":"Y"}}"#),
            (&[], br#"{"filter":{"space":"Z"}}"#),
            (&[], br#"{"filter":{"space":"Y"}}"#),
        ],
    )
    .into_iter()
    .map(|(status, _)| status)
    .collect();
    // The second request's response records `space: "Z"`, so the third is refused.
    assert_eq!(statuses, [200, 200, 403]);
}

/// A `Content-Length` body over the gateway's hold limit on a matching route reaches policy as too
/// large: enforcing mode refuses it, and log-only mode forwards it unread.
#[test]
fn a_streamed_body_on_a_matching_route_is_refused_when_enforced_and_forwarded_in_log_only() {
    let large = vec![b' '; 4096];
    for (log_only, status, forwarded) in [(false, 403, 0), (true, 200, 1)] {
        let host = "stream.test";
        let upstream = TlsUpstream::start(host);
        let mut config = tls_config(host, &upstream);
        config.response_limits.max_body_bytes = 2048;
        let gateway = gateway(
            r#"permit(principal, action == Box::Action::"http:request", resource);"#,
            log_only,
            config,
        );
        let responses = send_tls(&gateway, host, &upstream, &[(&[], &large)]);
        assert_eq!(
            responses[0].0, status,
            "log-only {log_only}: {}",
            responses[0].1
        );
        if !log_only {
            assert!(
                responses[0].1.contains("larger than 256 bytes"),
                "{}",
                responses[0].1
            );
        }
        assert_eq!(upstream.request_count(), forwarded, "log-only {log_only}");
    }
}

/// In log-only mode a would-denied request is forwarded, so its `::response` carries its declared
/// body too, and a temporal rule on that response sees it.
#[test]
fn a_log_only_would_deny_records_its_body_on_its_response() {
    let host = "logonly-response.test";
    let upstream = TlsUpstream::start(host);
    let rules = r#"
permit(principal, action == Box::Action::"http:request", resource)
when { context.input has body && context.input.body has space && context.input.body.space == "Y" };

forbid(principal, action == Box::Action::"http:request", resource)
when temporal {
    formerly within 3600s (
        Box::Action::"http:request"::response{ input.body.space: "Z" }
    )
};
"#;
    let gateway = gateway(rules, true, tls_config(host, &upstream));
    let statuses: Vec<u16> = send_tls(
        &gateway,
        host,
        &upstream,
        &[
            (&[], br#"{"filter":{"space":"Z"}}"#),
            (&[], br#"{"filter":{"space":"Y"}}"#),
        ],
    )
    .into_iter()
    .map(|(status, _)| status)
    .collect();
    assert_eq!(statuses, [200, 200], "log-only forwards both");
    let verdicts = gateway.verdicts.http();
    assert_eq!(
        verdicts[0].would_deny(),
        Some(&DenyReason::NoMatch),
        "{:?}",
        verdicts[0]
    );
    assert_eq!(
        verdicts[1].would_deny(),
        Some(&DenyReason::Forbidden),
        "the forwarded request's response recorded `space: \"Z\"`: {:?}",
        verdicts[1]
    );
}
