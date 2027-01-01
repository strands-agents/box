//! A request whose header names another method than its request line, through the gateway and
//! the policy engine to a server that acts on the header.

#![cfg(feature = "egress-adapter")]

#[path = "../../egress-gateway/tests/harness/mod.rs"]
mod harness;
mod support;

use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use egress_gateway::{
    AuditDecision, CapabilitySet, EgressDecision, MitmConfig, MitmHandle, MitmInterceptor,
    StubEmitter,
};
use harness::{TlsUpstream, WorkloadClient};
use policy::{
    Decision, DecisionObserver, DenyReason, EgressPolicyInterceptor, GovernedBox, Policy, Principal,
};

const HOST: &str = "api.items.test";

const CONNECT: &str = r#"
permit(principal, action == Box::Action::"net:connect", resource)
when { context.input.host == "api.items.test" };
"#;

/// A permit for every request to the host.
const WHOLE_HOST: &str = r#"
@id("items")
permit(principal, action == Box::Action::"http:request", resource)
when { context.input.host == "api.items.test" };
"#;

/// A rule that forbids `DELETE` on the host.
const NO_DELETE: &str = r#"
@id("no_delete")
forbid(principal, action == Box::Action::"http:request", resource)
when { context.input.host == "api.items.test" && context.input.method == "DELETE" };
"#;

/// A policy that permits only `GET` and `POST` on the host, each by a rule of its own.
const GET_AND_POST: &str = r#"
@id("items_read")
permit(principal, action == Box::Action::"http:request", resource)
when { context.input.host == "api.items.test" && context.input.method == "GET" };

@id("items_post")
permit(principal, action == Box::Action::"http:request", resource)
when { context.input.host == "api.items.test" && context.input.method == "POST" };
"#;

const HEADERS: [&str; 3] = [
    "X-HTTP-Method-Override",
    "X-HTTP-Method",
    "X-Method-Override",
];

/// The method a server that reads [`HEADERS`] acts on: the one a header names, or the request
/// line's.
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
            && HEADERS
                .iter()
                .any(|header| header.eq_ignore_ascii_case(name))
        {
            method = value.trim().to_ascii_uppercase();
        }
    }
    method
}

/// A TLS server that acts on the method a header names and says which method it ran.
fn acting_upstream() -> TlsUpstream {
    TlsUpstream::start_custom(HOST, |tls, request| {
        let body = format!("ran {}", acted_method(&request.raw));
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = tls.write_all(reply.as_bytes());
        let _ = tls.flush();
    })
}

/// A gateway under the rules in `source`, with a permit to connect to the host.
fn gateway(source: &str, upstream: &TlsUpstream, log_only: bool) -> (MitmHandle, StubEmitter) {
    let (handle, records, _seen) = observed_gateway(source, upstream, log_only);
    (handle, records)
}

/// The decisions policy made on requests, each with the denial that log-only mode let through.
#[derive(Default)]
struct Seen(Mutex<Vec<(bool, Option<DenyReason>)>>);

impl DecisionObserver for Seen {
    fn observed(&self, action: &str, _resource: &str, decision: &Decision) {
        if action == r#"Box::Action::"http:request""# {
            let seen = (decision.is_allow(), decision.would_deny().cloned());
            self.0.lock().unwrap().push(seen);
        }
    }
}

/// [`gateway`], and each decision policy makes on a request.
fn observed_gateway(
    source: &str,
    upstream: &TlsUpstream,
    log_only: bool,
) -> (MitmHandle, StubEmitter, Arc<Seen>) {
    let seen = Arc::new(Seen::default());
    let engine = support::open_policy(vec![Policy {
        origin: PathBuf::from("method-header.dw"),
        text: format!("{CONNECT}{source}"),
    }])
    .unwrap()
    .observed_by(Arc::clone(&seen) as Arc<dyn DecisionObserver>);
    let engine = if log_only { engine.log_only() } else { engine };
    let config = MitmConfig {
        upstream_ca_pems: vec![upstream.ca_pem()],
        dns_overrides: vec![(HOST.to_string(), "127.0.0.1".parse().unwrap())],
        ..MitmConfig::default()
    };
    let emitter = StubEmitter::new();
    let handle = MitmInterceptor::start_with(
        config,
        CapabilitySet::default(),
        EgressPolicyInterceptor::into_handle(
            Arc::new(engine),
            Principal::agent(),
            GovernedBox::assigned("method-header"),
        ),
        Box::new(emitter.clone()),
        None,
    )
    .unwrap();
    (handle, emitter, seen)
}

/// One request for `/items/42` inside a `CONNECT`; returns the whole reply.
fn exchange(
    handle: &MitmHandle,
    upstream: &TlsUpstream,
    method: &str,
    headers: &[(&str, &str)],
) -> String {
    let mut client = WorkloadClient::connect(handle.port().unwrap(), HOST, upstream.port());
    client.send_request(method, "/items/42", headers, b"");
    client.read_response()
}

fn ran(method: &str) -> String {
    let body = format!("ran {method}");
    format!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn refusal(header: &str) -> String {
    let body = format!("policy depends on the request method, and {header} names another one");
    format!(
        "HTTP/1.1 403 Forbidden\r\nconnection: close\r\nx-strands-box-egress: refused\r\n\
         content-length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// The decision records of requests, leaving out those of connections.
fn request_records(records: &StubEmitter) -> Vec<EgressDecision> {
    records
        .records()
        .into_iter()
        .filter(|record| !record.method.is_empty())
        .collect()
}

/// Under a permit for the whole host, a long `GET` sent as a `POST` with
/// `x-http-method-override: GET` reaches the server as written, and policy decides it once, as
/// a `POST`.
#[test]
fn a_permit_for_the_whole_host_sends_on_a_header_that_names_another_method() {
    let upstream = acting_upstream();
    let (handle, records) = gateway(WHOLE_HOST, &upstream, false);
    let mut client = WorkloadClient::connect(handle.port().unwrap(), HOST, upstream.port());
    client.send_request(
        "POST",
        "/items/42",
        &[
            ("x-http-method-override", "GET"),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        b"q=fake-long-query&fields=id",
    );

    assert_eq!(client.read_response(), ran("GET"));
    assert_eq!(
        upstream.last_request().raw,
        format!(
            "POST /items/42 HTTP/1.1\r\nHost: {HOST}:{}\r\nx-http-method-override: GET\r\n\
             content-type: application/x-www-form-urlencoded\r\nConnection: close\r\n\
             Content-Length: 27\r\n\r\nq=fake-long-query&fields=id",
            upstream.port()
        )
    );
    let records = request_records(&records);
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0].decision, AuditDecision::Allow);
    assert_eq!(records[0].method, "POST");

    for header in HEADERS {
        for method in ["DELETE", "PATCH", "delete"] {
            let reply = exchange(&handle, &upstream, "POST", &[(header, method)]);
            assert_eq!(
                reply,
                ran(&method.to_ascii_uppercase()),
                "{header}: {method}"
            );
        }
    }
}

/// Under a rule that forbids `DELETE`, a `POST` whose header names `DELETE` reaches no server
/// and is recorded as a denial, and a header that names a method the rule permits is sent on.
#[test]
fn a_rule_that_forbids_a_method_refuses_a_header_that_names_that_method() {
    let upstream = acting_upstream();
    let (handle, records) = gateway(&format!("{WHOLE_HOST}{NO_DELETE}"), &upstream, false);

    assert_eq!(exchange(&handle, &upstream, "GET", &[]), ran("GET"));
    assert_eq!(exchange(&handle, &upstream, "POST", &[]), ran("POST"));
    let direct = exchange(&handle, &upstream, "DELETE", &[]);
    assert!(direct.starts_with("HTTP/1.1 403 "), "{direct}");
    assert!(direct.contains("[policy: no_delete]"), "{direct}");
    assert_eq!(upstream.request_count(), 2);

    for header in HEADERS {
        for method in ["DELETE", "delete", "PUT, DELETE"] {
            let before = request_records(&records).len();

            let reply = exchange(&handle, &upstream, "POST", &[(header, method)]);

            assert_eq!(reply, refusal(header), "{header}: {method}");
            assert_eq!(upstream.request_count(), 2, "{header}: {method}");
            let records = request_records(&records);
            assert_eq!(records.len(), before + 1, "{header}: {method}");
            let record = records.last().unwrap();
            assert_eq!(record.decision, AuditDecision::Deny, "{header}");
            assert_eq!(record.method, "POST", "{header}");
            assert_eq!(
                record.reason,
                format!(
                    "HTTP access depends on the request method, and {header} names another one; \
                     refused — a server can act on the method a header names"
                )
            );
        }
    }

    // A `DELETE` is denied as written, so one whose header names `POST` gets the rule's denial.
    let reply = exchange(&handle, &upstream, "DELETE", &[("X-HTTP-Method", "POST")]);
    assert_eq!(reply, direct);

    // The rule decides `PUT` and `GET` as it decides `POST`, so those are sent on as written.
    let put = [("X-HTTP-Method-Override", "PUT")];
    assert_eq!(exchange(&handle, &upstream, "POST", &put), ran("PUT"));
    let get = [("x-http-method-override", "get")];
    assert_eq!(exchange(&handle, &upstream, "POST", &get), ran("GET"));
    assert_eq!(upstream.request_count(), 4);
}

/// Under a policy that permits only `GET` and `POST`, each by its own rule, a `POST` whose
/// header names `GET` is sent on, and one whose header names `DELETE` or `PUT` reaches no server.
#[test]
fn a_permit_for_both_methods_sends_on_a_header_that_names_the_other() {
    let upstream = acting_upstream();
    let (handle, _records) = gateway(GET_AND_POST, &upstream, false);

    assert_eq!(exchange(&handle, &upstream, "POST", &[]), ran("POST"));
    let direct = exchange(&handle, &upstream, "DELETE", &[]);
    assert!(direct.contains("[default-deny]"), "{direct}");

    for header in HEADERS {
        let reply = exchange(&handle, &upstream, "POST", &[(header, "GET")]);
        assert_eq!(reply, ran("GET"), "{header}");
        let reply = exchange(&handle, &upstream, "GET", &[(header, "post")]);
        assert_eq!(reply, ran("POST"), "{header}");
        let before = upstream.request_count();
        for method in ["DELETE", "PUT", "delete", "GET, DELETE"] {
            let reply = exchange(&handle, &upstream, "POST", &[(header, method)]);
            assert_eq!(reply, refusal(header), "{header}: {method}");
        }
        assert_eq!(upstream.request_count(), before, "{header}");
    }
}

/// A rule on another action that reads the method of an earlier request from history refuses
/// the header, because history holds the request line's method and not the one the server ran.
#[test]
fn a_rule_that_reads_the_recorded_method_refuses_a_header_that_names_another() {
    let later = r#"
permit(principal, action == Box::Action::"fs:read", resource);

@id("no_read_after_delete")
forbid(principal, action == Box::Action::"fs:read", resource)
when temporal { formerly within 1h ( Box::Action::"http:request"::request{ input.method: "DELETE" } ) };
"#;
    let upstream = acting_upstream();
    let (handle, _records) = gateway(&format!("{WHOLE_HOST}{later}"), &upstream, false);

    assert_eq!(exchange(&handle, &upstream, "POST", &[]), ran("POST"));
    let named = [("X-HTTP-Method-Override", "GET")];
    assert_eq!(
        exchange(&handle, &upstream, "POST", &named),
        refusal("X-HTTP-Method-Override")
    );
    assert_eq!(upstream.request_count(), 1);
}

/// A history rule that counts requests to the host, whatever their method, decides both methods
/// alike, so the header is sent on; one that applies to a single method refuses it.
#[test]
fn a_history_rule_refuses_a_header_only_when_it_reads_the_method() {
    let any_method = r#"
@id("few_requests")
forbid(principal, action == Box::Action::"http:request", resource)
when temporal { formerly within 1h ( Box::Action::"http:request"::request{ input.host: "other.items.test" } ) };
"#;
    let upstream = acting_upstream();
    let (handle, _records) = gateway(&format!("{WHOLE_HOST}{any_method}"), &upstream, false);
    let named = [("X-HTTP-Method-Override", "DELETE")];
    assert_eq!(exchange(&handle, &upstream, "POST", &named), ran("DELETE"));

    let one_method = r#"
@id("no_delete_after_other")
forbid(principal, action == Box::Action::"http:request", resource)
when { context.input.method == "DELETE" }
when temporal { formerly within 1h ( Box::Action::"http:request"::request{ input.host: "other.items.test" } ) };
"#;
    let upstream = acting_upstream();
    let (handle, _records) = gateway(&format!("{WHOLE_HOST}{one_method}"), &upstream, false);
    assert_eq!(
        exchange(&handle, &upstream, "POST", &named),
        refusal("X-HTTP-Method-Override")
    );
    let put = [("X-HTTP-Method-Override", "PUT")];
    assert_eq!(exchange(&handle, &upstream, "POST", &put), ran("PUT"));
    assert_eq!(upstream.request_count(), 1);

    // A clause that compares an earlier event with the method of the request being decided
    // gives each method an answer of its own.
    let compares = r#"
@id("no_method_named_by_a_read")
forbid(principal, action == Box::Action::"http:request", resource)
when temporal { formerly within 1h ( Box::Action::"fs:read"::request{ input.path: context.input.method } ) };
"#;
    let upstream = acting_upstream();
    let (handle, _records) = gateway(&format!("{WHOLE_HOST}{compares}"), &upstream, false);
    assert_eq!(exchange(&handle, &upstream, "POST", &[]), ran("POST"));
    assert_eq!(
        exchange(&handle, &upstream, "POST", &put),
        refusal("X-HTTP-Method-Override")
    );
    assert_eq!(upstream.request_count(), 1);
}

/// Log-only mode lets a request that policy denies go ahead; a request whose header names a
/// method decided differently is still refused there, because no decision records that method.
#[test]
fn a_header_that_names_a_method_decided_differently_is_refused_in_log_only_mode() {
    let upstream = acting_upstream();
    let (handle, _records) = gateway(&format!("{WHOLE_HOST}{NO_DELETE}"), &upstream, true);

    assert_eq!(exchange(&handle, &upstream, "DELETE", &[]), ran("DELETE"));
    let named = [("X-HTTP-Method-Override", "DELETE")];
    assert_eq!(
        exchange(&handle, &upstream, "POST", &named),
        refusal("X-HTTP-Method-Override")
    );
    assert_eq!(upstream.request_count(), 1);

    let put = [("X-HTTP-Method-Override", "PUT")];
    assert_eq!(exchange(&handle, &upstream, "POST", &put), ran("PUT"));
}

/// A rule that fails to evaluate for one of the two methods decides them differently, so the
/// header is refused; a header that names a method the rule evaluates alike is sent on.
#[test]
fn a_rule_that_fails_for_one_method_refuses_a_header_that_names_that_method() {
    let fails_for_delete = r#"
@id("fails_for_delete")
forbid(principal, action == Box::Action::"http:request", resource)
when { context.input.method == "DELETE" && 9223372036854775807 + context.input.port > 0 };
"#;
    let upstream = acting_upstream();
    let (handle, _records) = gateway(&format!("{WHOLE_HOST}{fails_for_delete}"), &upstream, false);

    let named = [("X-HTTP-Method-Override", "DELETE")];
    assert_eq!(
        exchange(&handle, &upstream, "POST", &named),
        refusal("X-HTTP-Method-Override")
    );
    assert_eq!(upstream.request_count(), 0);
    let put = [("X-HTTP-Method-Override", "PUT")];
    assert_eq!(exchange(&handle, &upstream, "POST", &put), ran("PUT"));
}

/// When history still decides both methods, the header is refused if the rules that history
/// decides are not the same for both, and sent on if they are.
#[test]
fn a_header_is_refused_when_history_decides_other_rules_for_the_method_it_names() {
    let rules = r#"
@id("few_requests")
forbid(principal, action == Box::Action::"http:request", resource)
when temporal { formerly within 1h ( Box::Action::"http:request"::request{ input.host: "other.items.test" } ) };

@id("no_delete_after_other")
forbid(principal, action == Box::Action::"http:request", resource)
when { context.input.method == "DELETE" }
when temporal { formerly within 1h ( Box::Action::"fs:read"::request{ input.path: "/fake-notes" } ) };
"#;
    let upstream = acting_upstream();
    let (handle, _records) = gateway(&format!("{WHOLE_HOST}{rules}"), &upstream, false);

    let named = [("X-HTTP-Method-Override", "DELETE")];
    assert_eq!(
        exchange(&handle, &upstream, "POST", &named),
        refusal("X-HTTP-Method-Override")
    );
    assert_eq!(upstream.request_count(), 0);
    let put = [("X-HTTP-Method-Override", "PUT")];
    assert_eq!(exchange(&handle, &upstream, "POST", &put), ran("PUT"));
}

/// When history still decides both methods and the same rules are open for both, the header is
/// refused if only one of the two methods already has a permit.
#[test]
fn a_header_is_refused_when_only_the_method_it_names_already_has_a_permit() {
    let rules = r#"
@id("after_a_read")
permit(principal, action == Box::Action::"http:request", resource)
when { context.input.host == "api.items.test" }
when temporal { formerly within 1h ( Box::Action::"fs:read"::request{ input.path: "/fake-notes" } ) };

@id("items_read")
permit(principal, action == Box::Action::"http:request", resource)
when { context.input.host == "api.items.test" && context.input.method == "GET" };

@id("few_requests")
forbid(principal, action == Box::Action::"http:request", resource)
when temporal { formerly within 1h ( Box::Action::"http:request"::request{ input.host: "other.items.test" } ) };
"#;
    let upstream = acting_upstream();
    let (handle, _records) = gateway(rules, &upstream, false);

    assert_eq!(exchange(&handle, &upstream, "GET", &[]), ran("GET"));
    let named = [("X-HTTP-Method-Override", "GET")];
    assert_eq!(
        exchange(&handle, &upstream, "POST", &named),
        refusal("X-HTTP-Method-Override")
    );
    // `POST` and `PUT` are open alike, so the header is not the reason for this denial.
    let put = [("X-HTTP-Method-Override", "PUT")];
    let reply = exchange(&handle, &upstream, "POST", &put);
    assert!(reply.contains("[default-deny]"), "{reply}");
    assert_eq!(upstream.request_count(), 1);
}

/// A rule that reads recorded requests is held against the header only when it reads their
/// method and could match this request.
#[test]
fn a_rule_on_recorded_requests_refuses_a_header_only_when_it_could_read_this_request() {
    let named = [("X-HTTP-Method-Override", "GET")];
    let fs_read = r#"permit(principal, action == Box::Action::"fs:read", resource);"#;
    for (clause, expected) in [
        (
            r#"input.host: "other.items.test", input.method: "DELETE""#,
            ran("GET"),
        ),
        (r#"input.host: "api.items.test""#, ran("GET")),
        (
            r#"input.host: "api.items.test", input.method: "DELETE""#,
            refusal("X-HTTP-Method-Override"),
        ),
    ] {
        let later = format!(
            r#"
{fs_read}
@id("no_read_after_request")
forbid(principal, action == Box::Action::"fs:read", resource)
when temporal {{ formerly within 1h ( Box::Action::"http:request"::request{{ {clause} }} ) }};
"#
        );
        let upstream = acting_upstream();
        let (handle, _records) = gateway(&format!("{WHOLE_HOST}{later}"), &upstream, false);
        assert_eq!(
            exchange(&handle, &upstream, "POST", &named),
            expected,
            "{clause}"
        );
    }
}

/// A WebSocket handshake is decided as a connection, so one whose header names another method
/// is refused even where every request and connection to the host is permitted; a handshake
/// without the header is sent on.
#[test]
fn a_websocket_handshake_whose_header_names_another_method_is_refused() {
    let connections = r#"
@id("items_socket")
permit(principal, action == Box::Action::"websocket:connect", resource)
when { context.input.host == "api.items.test" };
"#;
    let upstream = acting_upstream();
    let (handle, _records) = gateway(&format!("{WHOLE_HOST}{connections}"), &upstream, false);
    let handshake = |header: &str| {
        let mut client = WorkloadClient::connect(handle.port().unwrap(), HOST, upstream.port());
        client.send_raw(
            format!(
                "GET /items/42 HTTP/1.1\r\nHost: {HOST}:{}\r\nConnection: Upgrade\r\n\
                 Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
                 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n{header}\r\n",
                upstream.port()
            )
            .as_bytes(),
        );
        client.read_response()
    };

    assert_eq!(
        handshake("X-HTTP-Method-Override: DELETE\r\n"),
        refusal("X-HTTP-Method-Override")
    );
    assert_eq!(upstream.request_count(), 0);
    assert_eq!(handshake(""), ran("GET"));
}

/// A policy that permits only `GET` on the host.
const GET_ONLY: &str = r#"
@id("items_read")
permit(principal, action == Box::Action::"http:request", resource)
when { context.input.host == "api.items.test" && context.input.method == "GET" };
"#;

/// A rule on another action that reads the method of an earlier request.
const READS_RECORDED_METHOD: &str = r#"
permit(principal, action == Box::Action::"fs:read", resource);

@id("no_read_after_delete")
forbid(principal, action == Box::Action::"fs:read", resource)
when temporal { formerly within 1h ( Box::Action::"http:request"::request{ input.method: "DELETE" } ) };
"#;

/// A `POST` that policy denies as written gets that denial and reaches no server, whatever
/// method its header names; the header is not given as the reason.
#[test]
fn a_request_denied_as_written_gets_that_denial_whatever_its_header_names() {
    for (named, more) in [("GET", ""), ("DELETE", ""), ("GET", READS_RECORDED_METHOD)] {
        let upstream = acting_upstream();
        let rules = format!("{GET_ONLY}{more}");
        let (handle, records, seen) = observed_gateway(&rules, &upstream, false);

        let reply = exchange(
            &handle,
            &upstream,
            "POST",
            &[("x-http-method-override", named)],
        );

        let denial = format!(
            "http:request gate: policy denied this operation on '{HOST}:{}/items/42' \
             [default-deny]: No permit policy matched this request.",
            upstream.port()
        );
        assert_eq!(
            reply,
            format!(
                "HTTP/1.1 403 Forbidden\r\nconnection: close\r\nx-strands-box-egress: refused\r\n\
                 content-length: {}\r\n\r\n{denial}",
                denial.len()
            ),
            "{named}"
        );
        assert_eq!(upstream.request_count(), 0, "{named}");
        let records = request_records(&records);
        assert_eq!(records.len(), 1, "{named}: {records:?}");
        assert_eq!(records[0].decision, AuditDecision::Deny, "{named}");
        assert_eq!(records[0].method, "POST", "{named}");
        assert_eq!(
            records[0].reason,
            format!("request effect interception failed: {denial}"),
            "{named}"
        );
        assert_eq!(*seen.0.lock().unwrap(), [(false, None)], "{named}");
    }
}

/// In log-only mode a `POST` that policy denies as written is sent on as written, with the
/// denial recorded, also when its header names a method that policy permits and when a rule
/// reads the method of recorded requests.
#[test]
fn a_request_denied_as_written_is_sent_on_in_log_only_mode_whatever_its_header_names() {
    for more in ["", READS_RECORDED_METHOD] {
        sent_on_in_log_only_mode(&format!("{GET_ONLY}{more}"));
    }
}

fn sent_on_in_log_only_mode(rules: &str) {
    let upstream = acting_upstream();
    let (handle, records, seen) = observed_gateway(rules, &upstream, true);
    let mut client = WorkloadClient::connect(handle.port().unwrap(), HOST, upstream.port());
    client.send_request(
        "POST",
        "/items/42",
        &[
            ("x-http-method-override", "GET"),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        b"q=fake-long-query&fields=id",
    );

    assert_eq!(client.read_response(), ran("GET"));
    assert_eq!(
        upstream.last_request().raw,
        format!(
            "POST /items/42 HTTP/1.1\r\nHost: {HOST}:{}\r\nx-http-method-override: GET\r\n\
             content-type: application/x-www-form-urlencoded\r\nConnection: close\r\n\
             Content-Length: 27\r\n\r\nq=fake-long-query&fields=id",
            upstream.port()
        )
    );
    assert_eq!(upstream.request_count(), 1);
    let records = request_records(&records);
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0].decision, AuditDecision::Allow);
    assert_eq!(records[0].method, "POST");
    assert_eq!(*seen.0.lock().unwrap(), [(true, Some(DenyReason::NoMatch))]);
}

/// A WebSocket handshake that policy denies as a connection gets that denial whatever method
/// its header names, and log-only mode sends it on as written; the header is not given as the
/// reason.
#[test]
fn a_handshake_denied_as_written_gets_that_denial_whatever_its_header_names() {
    for log_only in [false, true] {
        let upstream = acting_upstream();
        let (handle, records) = gateway(WHOLE_HOST, &upstream, log_only);
        let mut client = WorkloadClient::connect(handle.port().unwrap(), HOST, upstream.port());
        client.send_raw(
            format!(
                "GET /items/42 HTTP/1.1\r\nHost: {HOST}:{}\r\nConnection: Upgrade\r\n\
                 Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
                 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                 X-HTTP-Method-Override: DELETE\r\n\r\n",
                upstream.port()
            )
            .as_bytes(),
        );
        let reply = client.read_response();

        let records = request_records(&records);
        assert_eq!(records.len(), 1, "{records:?}");
        assert_eq!(records[0].method, "GET");
        if log_only {
            assert_eq!(reply, ran("DELETE"));
            assert_eq!(
                upstream.last_request().raw,
                format!(
                    "GET /items/42 HTTP/1.1\r\nHost: {HOST}:{}\r\nSec-WebSocket-Version: 13\r\n\
                     Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                     X-HTTP-Method-Override: DELETE\r\nUpgrade: websocket\r\n\
                     Connection: Upgrade\r\n\r\n",
                    upstream.port()
                )
            );
            assert_eq!(upstream.request_count(), 1);
            assert_eq!(records[0].decision, AuditDecision::Allow);
        } else {
            let denial = format!(
                "websocket:connect gate: policy denied this operation on \
                 '{HOST}:{}/items/42' [default-deny]: No permit policy matched this request.",
                upstream.port()
            );
            assert_eq!(
                reply,
                format!(
                    "HTTP/1.1 403 Forbidden\r\nconnection: close\r\n\
                     x-strands-box-egress: refused\r\ncontent-length: {}\r\n\r\n{denial}",
                    denial.len()
                )
            );
            assert_eq!(upstream.request_count(), 0);
            assert_eq!(records[0].decision, AuditDecision::Deny);
            assert_eq!(
                records[0].reason,
                format!("request effect interception failed: {denial}")
            );
        }
    }
}
