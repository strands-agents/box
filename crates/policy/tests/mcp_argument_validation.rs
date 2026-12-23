//! MCP argument-schema refusals carry bounded, value-free detail.

use std::path::PathBuf;

use policy::{
    ArgumentValidation, Decision, DenyReason, GovernedBox, MCP_ARGUMENT_VALIDATION, Policy,
    PolicyEngine, Principal, SchemaStage, generate_mcp_schema,
};
use serde_json::{Value, json};

fn engine(input: Value, rules: &str) -> (tempfile::TempDir, PolicyEngine) {
    let directory = tempfile::tempdir().expect("history directory");
    let authority = PolicyEngine::open_staged(
        &policy::Operator::unanchored(),
        vec![Policy {
            origin: PathBuf::from("policy.dw"),
            text: format!(
                r#"permit(principal, action == Box::Action::"mcp:call", resource)
                   when {{ context.input.server == "desk" }}; {rules}"#
            ),
        }],
        &directory.path().join("history.redb"),
    )
    .expect("policy opens");
    let tools = json!({"result": {"tools": [{"name": "login", "inputSchema": input}]}});
    let generated = generate_mcp_schema("desk", &tools.to_string()).expect("schema generates");
    assert_eq!(
        authority
            .stage_mcp_schema("desk", generated)
            .expect("schema stages"),
        SchemaStage::Accepted {
            authority_ready: true
        }
    );
    (directory, authority)
}

fn call(authority: &PolicyEngine, arguments: Value) -> Decision {
    authority
        .refine_tool_call(
            &GovernedBox::assigned("test-box"),
            &Principal::agent(),
            "desk",
            "login",
            &arguments,
        )
        .0
}

fn validation(decision: &Decision) -> &ArgumentValidation {
    decision
        .argument_validation()
        .unwrap_or_else(|| panic!("expected argument validation, got {decision:?}"))
}

fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "user": {"type": "string"},
            "token": {"type": "string"},
            "retries": {"type": "integer"},
            "when": {"type": "string", "format": "date-time"}
        },
        "required": ["user", "token"],
        "additionalProperties": false
    })
}

#[test]
fn a_type_mismatch_reports_path_category_and_json_types() {
    let (_directory, authority) = engine(schema(), "");
    let decision = call(
        &authority,
        json!({"user": "ada", "token": "ok", "retries": "three"}),
    );
    assert!(matches!(
        decision,
        Decision::Deny {
            reason: DenyReason::InvalidArguments,
            ..
        }
    ));
    let detail = validation(&decision);
    assert_eq!(detail.kind(), MCP_ARGUMENT_VALIDATION);
    assert_eq!(detail.path(), "retries");
    assert_eq!(detail.category(), "type_mismatch");
    assert_eq!(detail.expected(), Some("integer"));
    assert_eq!(detail.actual(), Some("string"));
}

#[test]
fn a_missing_required_field_reports_the_declared_name() {
    let (_directory, authority) = engine(schema(), "");
    let decision = call(&authority, json!({"user": "ada"}));
    let detail = validation(&decision);
    assert_eq!(detail.category(), "missing_required");
    assert_eq!(detail.path(), "token");
    assert_eq!(detail.expected(), Some("string"));
    assert_eq!(detail.actual(), None);
}

#[test]
fn an_invalid_datetime_reports_the_format_without_the_value() {
    let (_directory, authority) = engine(schema(), "");
    let secret = "sk-live-SECRET-VALUE";
    let decision = call(
        &authority,
        json!({"user": "ada", "token": "ok", "when": secret}),
    );
    let detail = validation(&decision);
    assert_eq!(detail.path(), "when");
    assert_eq!(detail.category(), "invalid_format");
    assert_eq!(detail.expected(), Some("datetime"));
    assert_eq!(detail.actual(), Some("string"));
    let rendered = format!("{decision:?} {}", detail.to_json());
    assert!(
        !rendered.contains(secret),
        "argument values must not reach the refusal: {rendered}"
    );
}

#[test]
fn raw_values_and_dynamic_property_names_are_not_reported() {
    let (_directory, authority) = engine(schema(), "");
    let secret = "Bearer leaked-credential";
    let dynamic = "password_from_user";
    let decision = call(
        &authority,
        json!({
            "user": "ada",
            "token": secret,
            dynamic: secret
        }),
    );
    let detail = validation(&decision);
    assert_eq!(detail.category(), "unexpected_field");
    assert_eq!(detail.path(), "");
    let rendered = format!("{decision:?} {} {decision}", detail.to_json());
    assert!(
        !rendered.contains(secret) && !rendered.contains(dynamic),
        "secrets and user-supplied keys must stay out of the refusal: {rendered}"
    );
}

#[test]
fn schema_refusals_policy_denials_and_engine_faults_stay_distinct() {
    let (_directory, authority) = engine(
        schema(),
        r#"forbid(principal, action == desk::Action::"login", resource)
           when { context.input.user == "blocked" };"#,
    );
    let invalid = call(&authority, json!({"user": 7, "token": "ok"}));
    assert!(matches!(
        invalid,
        Decision::Deny {
            reason: DenyReason::InvalidArguments,
            ..
        }
    ));
    assert!(invalid.argument_validation().is_some());

    let forbidden = call(&authority, json!({"user": "blocked", "token": "ok"}));
    assert!(matches!(
        forbidden,
        Decision::Deny {
            reason: DenyReason::Forbidden,
            ..
        }
    ));
    assert!(forbidden.argument_validation().is_none());
    assert!(forbidden.to_string().contains("[policy:"), "{forbidden}");
    assert!(
        !invalid
            .to_string()
            .contains("because the request could not be evaluated."),
        "{invalid}"
    );
    assert!(
        invalid
            .to_string()
            .contains("because the arguments did not match the tool schema."),
        "{invalid}"
    );
}
