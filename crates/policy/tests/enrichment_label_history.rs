//! Dogwood reads an enrichment label recorded on a past response as its own boolean.
//!
//! An enrichment answer is recorded under `output.enrichment.<entry>`, one boolean per declared
//! label beside `answered`. A temporal pattern on one scalar loads, where a list constant does not,
//! so a rule like "after a response held a government ID, refuse later egress" is expressible.
//! These tests pin that contract on the engine itself, with Box's pinned event schema.

use dogwood_language::{
    Authorizer, Decision, LoweredPolicySet, PolicySchema, ServiceSchema, Validator,
};
use dogwood_local_engine::LocalTemporalEngine;

const EVENTS: &str = include_str!("../schema/events.dwschema");

const SCHEMA: &str = r#"
namespace Box {
  entity Agent;
  entity Resource;

  type PiiEntry = { answered: Bool, government_id: Bool, secret: Bool };
  type Enrichment = { pii: PiiEntry };

  type NetworkRequestInput = {
    host: String,
    path: String,
    enrichment?: Enrichment
  };

  type NetworkResponseOutput = {
    status: Long,
    enrichment?: Enrichment
  };

  action "http:request" appliesTo {
    principal: Agent,
    resource: Resource,
    context: { input: NetworkRequestInput, output?: NetworkResponseOutput }
  };
}
"#;

const POLICY: &str = r#"
@id("allow_requests")
permit (principal, action == Box::Action::"http:request", resource);

@id("pii_read_ends_egress")
forbid (principal, action == Box::Action::"http:request", resource)
when { context.input.host != "allowed.example" }
when temporal {
  formerly within 3600s (Box::Action::"http:request"::response{ output.enrichment.pii.government_id: true })
};

@id("pii_out")
forbid (principal, action == Box::Action::"http:request", resource)
when { context.input has enrichment && context.input.enrichment.pii.secret };
"#;

const SCOPE: &str = r#"scope(principal: Box::Agent::"agent", resource: Box::Resource::"unused")"#;

fn engine() -> Authorizer {
    let service = ServiceSchema::builder()
        .event_schema_str(EVENTS)
        .build()
        .expect("Box's event schema builds");
    let schema = PolicySchema::from_cedarschema_str(SCHEMA).expect("the schema parses");
    let lowered = LoweredPolicySet::from_str(POLICY, &service, &schema).expect("the policy lowers");
    let result = Validator::new().validate(&lowered);
    let errors: Vec<String> = result.validation_errors().map(|e| e.to_string()).collect();
    assert!(
        result.validation_passed(),
        "the policy validates: {errors:?}"
    );
    Authorizer::builder(lowered)
        .temporal_engine(LocalTemporalEngine::new())
        .build()
        .expect("the authorizer builds")
}

fn pii(answered: bool, government_id: bool, secret: bool) -> String {
    format!(
        "{{ pii: {{ answered: {answered}, government_id: {government_id}, secret: {secret} }} }}"
    )
}

/// A response event for `host`, whose body the helper labelled with `labels`.
fn response(at: u32, host: &str, labels: &str, id: &str) -> String {
    format!(
        r#"@{at} {SCOPE} Box::Action::"http:request"::response(input: {{ host: "{host}", path: "/" }}, output: {{ status: 200, enrichment: {labels} }}, callerPrincipal: Box::Agent::"agent", callerResource: Box::Resource::"unused", requestId: "{id}")"#
    )
}

/// A request decision for `host`; `labels` is the request-leg enrichment, if any.
fn request(at: u32, host: &str, labels: Option<&str>, id: &str) -> String {
    let input = labels.map_or_else(
        || format!(r#"{{ host: "{host}", path: "/" }}"#),
        |labels| format!(r#"{{ host: "{host}", path: "/", enrichment: {labels} }}"#),
    );
    format!(
        r#"@{at} {SCOPE} request_context(input: {input}) Box::Action::"http:request"::request(input: {input}, callerPrincipal: Box::Agent::"agent", callerResource: Box::Resource::"unused", requestId: "{id}")"#
    )
}

/// Feed the trace and return the decision of each request event, in order.
fn decide(trace: &[String]) -> Vec<Decision> {
    let mut authorizer = engine();
    let events = dogwood_language::parse_trace(&trace.join("\n")).expect("the trace parses");
    events
        .iter()
        .filter_map(|event| authorizer.is_authorized(event).map(|r| r.decision()))
        .collect()
}

#[test]
fn a_temporal_rule_on_one_past_label_loads_and_refuses_later_egress() {
    let decisions = decide(&[
        request(10, "data.example", None, "r1"),
        response(11, "data.example", &pii(true, true, false), "r1"),
        request(20, "other.example", None, "r2"),
        request(21, "allowed.example", None, "r3"),
    ]);
    assert_eq!(
        decisions,
        [Decision::Allow, Decision::Deny, Decision::Allow],
        "after a response labelled government_id, egress to a host the rule does not exempt is refused"
    );
}

#[test]
fn a_response_without_the_label_leaves_later_egress_alone() {
    let decisions = decide(&[
        request(10, "data.example", None, "r1"),
        response(11, "data.example", &pii(true, false, true), "r1"),
        response(12, "data.example", &pii(false, false, false), "r1b"),
        request(20, "other.example", None, "r2"),
    ]);
    assert_eq!(
        decisions,
        [Decision::Allow, Decision::Allow],
        "another label, or an unanswered question, does not match the rule on government_id"
    );
}

#[test]
fn a_stateless_rule_reads_one_label_of_the_request() {
    let decisions = decide(&[
        request(10, "out.example", Some(&pii(true, false, true)), "r1"),
        request(11, "out.example", Some(&pii(true, true, false)), "r2"),
        request(12, "out.example", None, "r3"),
    ]);
    assert_eq!(
        decisions,
        [Decision::Deny, Decision::Allow, Decision::Allow],
        "a request labelled secret is refused; another label and no entry are not"
    );
}
