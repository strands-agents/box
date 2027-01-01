//! A `net:connect` that definitely failed records a `::response` whose `output.connected` is
//! false, so a rule that counts connects counts the failed ones.

#[allow(dead_code)]
#[path = "support/history.rs"]
mod history;
mod support;

use std::net::SocketAddr;
use std::path::PathBuf;

use dogwood_local_engine::{DurableTemporalEngine, Record};
use policy::{GovernedBox, Outcome, Policy, PolicyEngine, Principal, Request, event_schema_source};

/// The host every attempt names.
const HOST: &str = "api.example.test";

/// Three connects an hour, counted on the leg an operator keys a cap on.
const CAP_OF_THREE: &str = r#"
permit(principal == Box::Agent::"self", action == Box::Action::"net:connect", resource);
@id("connect-cap")
forbid(principal == Box::Agent::"self", action == Box::Action::"net:connect", resource)
when temporal {
  exists (total: Long). (
    (count for (t: Timepoint). where (
      formerly within 3600s (
        Box::Action::"net:connect"::response{ input.host: _ } && tp(t)
      )
    )) == total && total >= 3
  )
};
"#;

/// The Box action schema of the previous release, in which `net:connect` declares no `output`.
const PREVIOUS_RELEASE: &str = include_str!("fixtures/actions-v0.2.2.cedarschema");

/// A rule a box could hold before the change: a probe on port 9000 is refused after any connect
/// outcome to the host.
const LEGACY_PROBE: &str = r#"
permit(principal == Box::Agent::"self", action == Box::Action::"net:connect", resource);
@id("after-any-connect")
forbid(principal == Box::Agent::"self", action == Box::Action::"net:connect", resource)
when { context.input.port == 9000 }
when temporal {
    formerly within 3600s ( Box::Action::"net:connect"::response{ input.host: "api.example.test" } )
};
"#;

/// A probe on port 9000 is refused after any connect outcome to the host, one on port 9001 after a
/// connect that did not open, one on port 9002 after a connect that opened or may have opened, and
/// one on port 9003 after any connect outcome on port 9443.
const OUTCOME_PROBES: &str = r#"
permit(principal == Box::Agent::"self", action == Box::Action::"net:connect", resource);
@id("after-any-connect")
forbid(principal == Box::Agent::"self", action == Box::Action::"net:connect", resource)
when { context.input.port == 9000 }
when temporal {
    formerly within 3600s ( Box::Action::"net:connect"::response{ input.host: "api.example.test" } )
};
@id("after-a-failed-connect")
forbid(principal == Box::Agent::"self", action == Box::Action::"net:connect", resource)
when { context.input.port == 9001 }
when temporal {
    formerly within 3600s ( Box::Action::"net:connect"::response{ output.connected: false } )
};
@id("after-an-opened-connect")
forbid(principal == Box::Agent::"self", action == Box::Action::"net:connect", resource)
when { context.input.port == 9002 }
when temporal {
    formerly within 3600s ( Box::Action::"net:connect"::response{ output.connected: true } )
};
@id("after-a-connect-to-port-9443")
forbid(principal == Box::Agent::"self", action == Box::Action::"net:connect", resource)
when { context.input.port == 9003 }
when temporal {
    formerly within 3600s ( Box::Action::"net:connect"::response{ input.port: 9443 } )
};
"#;

fn open(text: &str) -> PolicyEngine {
    support::open_policy(vec![Policy {
        origin: PathBuf::from("connect-failure-history.dw"),
        text: text.to_string(),
    }])
    .expect("the policy loads")
}

/// Decide one connect to `port`, and record how its socket ended when the decision allows it.
fn connect(policy: &PolicyEngine, port: u16, connected: bool) -> bool {
    let governed = GovernedBox::assigned("test-box");
    let principal = Principal::agent();
    let address: SocketAddr = SocketAddr::new("203.0.113.7".parse().expect("an address"), port);
    let (decision, request_id) = policy.decide(
        &governed,
        &principal,
        &Request::Connect {
            host: HOST,
            ip: Some(address.ip()),
            port,
            enrichment: policy::EnrichmentFacts::none(),
        },
    );
    if !decision.is_allow() {
        return false;
    }
    policy
        .record(
            &governed,
            &principal,
            &request_id.expect("the request records"),
            &Outcome::Connect {
                host: HOST,
                port,
                address,
                connected,
            },
        )
        .expect("the outcome records");
    true
}

/// Whether a connect to `port` is permitted, recording nothing for it.
fn probe(policy: &PolicyEngine, port: u16) -> bool {
    policy
        .decide(
            &GovernedBox::assigned("test-box"),
            &Principal::agent(),
            &Request::Connect {
                host: HOST,
                ip: None,
                port,
                enrichment: policy::EnrichmentFacts::none(),
            },
        )
        .0
        .is_allow()
}

/// A workload that probes closed ports spends the cap, and stays refused for the whole window.
#[test]
fn a_response_keyed_connect_cap_counts_connects_that_did_not_open() {
    let policy = open(CAP_OF_THREE);

    let allowed: Vec<bool> = (0..24).map(|_| connect(&policy, 9443, false)).collect();

    let mut expected = vec![true, true, true];
    expected.resize(24, false);
    assert_eq!(
        allowed, expected,
        "three failed connects spend a cap of three, and every later one is refused"
    );
}

/// A rule separates a connect that did not open from one that did on `output.connected`.
#[test]
fn a_connect_outcome_records_whether_the_socket_opened() {
    for (connected, refused_port, permitted_port) in [(false, 9001, 9002), (true, 9002, 9001)] {
        let policy = open(OUTCOME_PROBES);
        assert!(probe(&policy, refused_port) && probe(&policy, permitted_port));

        assert!(connect(&policy, 443, connected));

        assert!(
            !probe(&policy, refused_port),
            "a connect with connected={connected} must record `output.connected: {connected}`"
        );
        assert!(
            probe(&policy, permitted_port),
            "a connect with connected={connected} must not record the other value"
        );
    }
}

/// History written before a failed connect became a `::response` reopens as it was recorded.
///
/// The fixture holds one opened connect and one failed connect on port 9443, captured before the
/// change: a `::response` with no `output`, and an `::error`. The store holds the previous
/// release's action schema, as a box that upgrades does. A rule on `output.connected` matches
/// neither event, because Box invents no outcome for an event that recorded none, and the captured
/// `::error` does not become a `::response`.
#[test]
fn captured_connect_events_reopen_without_gaining_an_outcome_they_never_recorded() {
    let directory = tempfile::tempdir().expect("history directory");
    let path = directory.path().join("dogwood.redb");
    drop(PolicyEngine::open(Vec::new(), &path).expect("current history generation recorded"));

    let mut old = DurableTemporalEngine::open(&path, 10_000).expect("legacy store opens");
    old.install(
        LEGACY_PROBE,
        PREVIOUS_RELEASE,
        Some(event_schema_source()),
        None,
    )
    .expect("the legacy rule installs under the previous schema");
    // Submit assigns fresh timestamps, so the hour-long windows hold on a later run. Every
    // captured field stays as recorded.
    let captured: Vec<_> = include_str!("fixtures/legacy_connect_history.jsonl")
        .lines()
        .map(|line| {
            let Record::Event(event) =
                Record::decode(line.as_bytes()).expect("captured record decodes")
            else {
                panic!("fixture contains only events")
            };
            assert!(
                event
                    .field_path(&["output".to_string(), "connected".to_string()])
                    .is_none()
            );
            old.submit(event.clone().into_builder())
                .expect("legacy event records");
            event
        })
        .collect();
    drop(old);
    let kinds: Vec<_> = captured.iter().map(|event| event.kind()).collect();
    assert_eq!(kinds, ["request", "response", "request", "error"]);
    let before = history::events(&path);
    assert_eq!(before.len(), captured.len());
    for (captured, stored) in captured.iter().zip(&before) {
        assert_eq!(
            dogwood_local_engine::event_to_json(captured),
            dogwood_local_engine::event_to_json(stored),
            "restamping must preserve every captured field"
        );
    }

    let sources = || {
        vec![Policy {
            origin: PathBuf::from("connect-failure-history.dw"),
            text: OUTCOME_PROBES.to_string(),
        }]
    };
    let engine = PolicyEngine::open(sources(), &path).expect("legacy connect events reopen");
    assert!(
        !probe(&engine, 9000),
        "the captured `::response` still counts"
    );
    assert!(
        probe(&engine, 9001) && probe(&engine, 9002),
        "a captured event recorded no `output.connected`, so neither value matches it"
    );
    assert!(
        probe(&engine, 9003),
        "the captured `::error` on port 9443 is not a `::response`, so a response rule skips it"
    );
    assert!(connect(&engine, 443, false));
    assert!(
        !probe(&engine, 9001),
        "a failed connect recorded now carries it"
    );
    drop(engine);

    let after = history::events(&path);
    assert_eq!(
        &after[..before.len()],
        &before,
        "opening and adding connect outcomes never rewrites old facts"
    );
    let engine = PolicyEngine::open(sources(), &path).expect("mixed old and new history reopens");
    assert_eq!(
        [9000, 9001, 9002, 9003].map(|port| probe(&engine, port)),
        [false, false, true, true]
    );
}
