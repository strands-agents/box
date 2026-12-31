//! A rule on `context.input.method`, and a request whose header names another method, through the
//! gateway and the policy engine to a server that acts on the header.

#![cfg(feature = "egress-adapter")]

#[path = "../../egress-gateway/tests/harness/mod.rs"]
mod harness;
mod support;

use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use egress_gateway::{
    AuditDecision, CapabilitySet, MitmConfig, MitmHandle, MitmInterceptor, StubEmitter,
};
use harness::{TlsUpstream, WorkloadClient};
use policy::{EgressPolicyInterceptor, GovernedBox, Policy, Principal};

const HOST: &str = "api.items.test";

/// A permit for the host, and a rule that forbids `DELETE` there.
const NO_DELETE: &str = r#"
permit(principal, action == Box::Action::"net:connect", resource)
when { context.input.host == "api.items.test" };

@id("items")
permit(principal, action == Box::Action::"http:request", resource)
when { context.input.host == "api.items.test" };

@id("no_delete")
forbid(principal, action == Box::Action::"http:request", resource)
when { context.input.host == "api.items.test" && context.input.method == "DELETE" };
"#;

/// A policy that permits only `GET` and `POST` on the host.
const GET_AND_POST: &str = r#"
permit(principal, action == Box::Action::"net:connect", resource)
when { context.input.host == "api.items.test" };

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

fn gateway(source: &str, upstream: &TlsUpstream, log_only: bool) -> (MitmHandle, StubEmitter) {
    let engine = support::open_policy(vec![Policy {
        origin: PathBuf::from("method-header.dw"),
        text: source.to_string(),
    }])
    .unwrap();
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
    (handle, emitter)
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
    let body = format!("a method named in {header} must match the request line");
    format!(
        "HTTP/1.1 403 Forbidden\r\nconnection: close\r\nx-strands-box-egress: refused\r\n\
         content-length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// Under a rule that forbids `DELETE`, a `POST` whose header names `DELETE` reaches no server,
/// so a server that acts on the header runs only the methods the rule permits.
#[test]
fn a_rule_that_forbids_a_method_holds_when_a_header_names_that_method() {
    let upstream = acting_upstream();
    let (handle, records) = gateway(NO_DELETE, &upstream, false);

    assert_eq!(exchange(&handle, &upstream, "GET", &[]), ran("GET"));
    assert_eq!(exchange(&handle, &upstream, "POST", &[]), ran("POST"));
    let direct = exchange(&handle, &upstream, "DELETE", &[]);
    assert!(direct.starts_with("HTTP/1.1 403 "), "{direct}");
    assert!(direct.contains("[policy: no_delete]"), "{direct}");
    assert_eq!(upstream.request_count(), 2);

    for header in HEADERS {
        let reply = exchange(&handle, &upstream, "POST", &[(header, "DELETE")]);

        assert_eq!(reply, refusal(header), "{header}");
        assert_eq!(upstream.request_count(), 2, "{header}");
        let record = records.records().pop().unwrap();
        assert_eq!(record.decision, AuditDecision::Deny, "{header}");
        assert_eq!(record.method, "POST", "{header}");
        assert!(record.reason.starts_with(header), "{}", record.reason);
    }

    // A header that names the request line's method changes nothing.
    let same = [("X-HTTP-Method-Override", "POST")];
    assert_eq!(exchange(&handle, &upstream, "POST", &same), ran("POST"));
    assert_eq!(upstream.request_count(), 3);
}

/// Under a policy that permits only `GET` and `POST`, a `POST` whose header names `DELETE` or
/// `PUT` reaches no server.
#[test]
fn a_policy_that_permits_two_methods_holds_when_a_header_names_a_third() {
    let upstream = acting_upstream();
    let (handle, _records) = gateway(GET_AND_POST, &upstream, false);

    assert_eq!(exchange(&handle, &upstream, "POST", &[]), ran("POST"));
    let direct = exchange(&handle, &upstream, "DELETE", &[]);
    assert!(direct.contains("[default-deny]"), "{direct}");

    for header in HEADERS {
        for method in ["DELETE", "PUT", "delete"] {
            let reply = exchange(&handle, &upstream, "POST", &[(header, method)]);
            assert_eq!(reply, refusal(header), "{header}: {method}");
        }
    }
    assert_eq!(upstream.request_count(), 1);
}

/// Log-only mode lets a request that policy denies go ahead; a request whose header names
/// another method is still refused there, because policy did not decide that method.
#[test]
fn a_header_that_names_another_method_is_refused_in_log_only_mode() {
    let upstream = acting_upstream();
    let (handle, _records) = gateway(NO_DELETE, &upstream, true);

    assert_eq!(exchange(&handle, &upstream, "DELETE", &[]), ran("DELETE"));
    let reply = exchange(
        &handle,
        &upstream,
        "POST",
        &[("X-HTTP-Method-Override", "DELETE")],
    );

    assert_eq!(reply, refusal("X-HTTP-Method-Override"));
    assert_eq!(upstream.request_count(), 1);
}
