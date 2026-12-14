//! A rule whose only action is reserved, two rules with one `@id`, an unknown or repeated
//! annotation, a cap
//! written as a permit beside a broader permit, or a read of the input across action families
//! refuses the load.

mod support;

use std::path::PathBuf;

use policy::{Operator, Policy, PolicyEngine, PolicyError, PolicyStagingError};

fn source(text: &str) -> Policy {
    Policy {
        origin: PathBuf::from("load-time-rule-checks.dw"),
        text: text.to_string(),
    }
}

fn open(text: &str) -> Result<PolicyEngine, PolicyError> {
    support::open_policy(vec![source(text)])
}

fn validate(text: &str) -> Result<(), PolicyError> {
    PolicyEngine::validate(&Operator::unanchored(), &[source(text)])
}

const RESERVED_ACTION: &str = r#"
    permit(principal == Box::Agent::"self", action == Box::Action::"shell:exec", resource);
    @id("other-only")
    permit(principal == Box::Agent::"self", action == Box::Action::"fs:other", resource);
"#;

fn reserved_action_refusal(result: Result<(), PolicyError>) -> String {
    match result {
        Err(PolicyError::ReservedAction(reason)) => reason,
        Err(other) => panic!("expected a reserved-action refusal, got {other}"),
        Ok(()) => panic!("a rule whose only action is fs:other must refuse the load"),
    }
}

#[test]
fn a_rule_naming_only_fs_other_is_refused_and_the_refusal_names_the_rule() {
    let reason = reserved_action_refusal(validate(RESERVED_ACTION));
    assert_eq!(
        reason,
        "rule @id(\"other-only\") (rule 2) names only the reserved action \"fs:other\"; no \
         operation raises it, so the rule cannot match; name fs:read, fs:write, fs:delete, or \
         fs:move, alone or beside fs:other"
    );
    assert_eq!(
        reserved_action_refusal(open(RESERVED_ACTION).map(|_| ())),
        reason
    );
    assert_eq!(
        PolicyError::ReservedAction(reason).to_string(),
        "policy names only a reserved action: rule @id(\"other-only\") (rule 2) names only the \
         reserved action \"fs:other\"; no operation raises it, so the rule cannot match; name \
         fs:read, fs:write, fs:delete, or fs:move, alone or beside fs:other"
    );

    let unnamed_list = reserved_action_refusal(validate(
        r#"forbid(principal, action in [Box::Action::"fs:other"], resource);"#,
    ));
    assert!(
        unnamed_list.starts_with("the forbid rule with no @id (rule 1) names only"),
        "{unnamed_list}"
    );
}

#[test]
fn a_rule_listing_fs_other_beside_a_raised_action_loads_with_no_warning() {
    let engine = open(
        r#"@id("every_fs_action")
        forbid(principal, action in [
            Box::Action::"fs:read", Box::Action::"fs:write", Box::Action::"fs:delete",
            Box::Action::"fs:move", Box::Action::"fs:other"
        ], resource)
        when { context.input.path like "~/.aws/*" };
        permit(principal, action == Box::Action::"fs:write", resource);"#,
    )
    .expect("the policy loads");
    assert!(engine.warnings().is_empty(), "{:?}", engine.warnings());
}

const SHARED_ID: &str = r#"
    permit(principal == Box::Agent::"self", action == Box::Action::"shell:exec", resource);
    permit(principal == Box::Agent::"self", action == Box::Action::"fs:read", resource);
    @id("workspace_read")
    forbid(principal == Box::Agent::"self", action == Box::Action::"fs:read", resource)
      when { context.input.path == "/home/lash/secret-a" };
    @id("workspace_read")
    forbid(principal == Box::Agent::"self", action == Box::Action::"fs:read", resource)
      when { context.input.path == "/home/lash/secret-b" };
"#;

fn shared_id_refusal(result: Result<(), PolicyError>) -> String {
    match result {
        Err(PolicyError::SharedRuleId(reason)) => reason,
        Err(other) => panic!("expected a shared-id refusal, got {other}"),
        Ok(()) => panic!("two rules with one @id must refuse the load"),
    }
}

#[test]
fn two_rules_with_one_id_are_refused_and_the_refusal_names_both_rules() {
    let reason = shared_id_refusal(validate(SHARED_ID));
    assert_eq!(
        reason,
        "@id(\"workspace_read\") is on rules 3, 4; a denial and a telemetry record name a rule \
         by its @id, so give each rule its own @id"
    );
    let error = shared_id_refusal(open(SHARED_ID).map(|_| ()));
    assert_eq!(error, reason);
    assert_eq!(
        PolicyError::SharedRuleId(reason).to_string(),
        "policy gives one @id to more than one rule: @id(\"workspace_read\") is on rules 3, 4; \
         a denial and a telemetry record name a rule by its @id, so give each rule its own @id"
    );
}

#[test]
fn every_shared_id_is_named_with_every_rule_that_carries_it() {
    let reason = shared_id_refusal(validate(
        r#"@id("a") permit(principal, action, resource);
           @id("b") permit(principal, action, resource);
           @id("a") permit(principal, action, resource);
           @id("b") permit(principal, action, resource);
           @id("a") permit(principal, action, resource);"#,
    ));
    assert!(
        reason.starts_with("@id(\"a\") is on rules 1, 3, 5; @id(\"b\") is on rules 2, 4;"),
        "{reason}"
    );
}

#[test]
fn the_staged_load_path_refuses_one_id_on_two_rules_and_counts_every_authored_rule() {
    let history = tempfile::tempdir().expect("history directory");
    let result = PolicyEngine::open_staged(
        &Operator::unanchored(),
        vec![source(
            r#"permit(principal, action == Box::Action::"shell:exec", resource);
               permit(principal, action == Box::Action::"mcp:call", resource);
               permit(principal, action == alpha::Action::"read", resource);
               @id("x") permit(principal, action == Box::Action::"fs:read", resource);
               @id("x") permit(principal, action == Box::Action::"fs:write", resource);"#,
        )],
        &history.path().join("dogwood.redb"),
    );
    match result {
        Err(PolicyStagingError::Policy(PolicyError::SharedRuleId(reason))) => {
            assert!(
                reason.starts_with("@id(\"x\") is on rules 4, 5;"),
                "{reason}"
            );
        }
        Err(other) => panic!("expected a shared-id refusal, got {other}"),
        Ok(_) => panic!("two rules with one @id must refuse the staged load"),
    }

    let history = tempfile::tempdir().expect("history directory");
    let result = PolicyEngine::open_staged(
        &Operator::unanchored(),
        vec![source(
            r#"permit(principal, action == Box::Action::"shell:exec", resource);
               permit(principal, action == alpha::Action::"read", resource);
               @id("inert") permit(principal, action == Box::Action::"fs:other", resource);"#,
        )],
        &history.path().join("dogwood.redb"),
    );
    match result {
        Err(PolicyStagingError::Policy(PolicyError::ReservedAction(reason))) => {
            assert!(
                reason.starts_with("rule @id(\"inert\") (rule 3) names only"),
                "{reason}"
            );
        }
        Err(other) => panic!("expected a reserved-action refusal, got {other}"),
        Ok(_) => panic!("a rule whose only action is fs:other must refuse the staged load"),
    }
}

#[test]
fn distinct_ids_load_and_blank_or_absent_ids_never_conflict() {
    let distinct = SHARED_ID.replacen("workspace_read", "secret_a", 1);
    validate(&distinct).expect("distinct ids validate");
    let engine = open(&distinct).expect("distinct ids load");
    assert!(engine.warnings().is_empty(), "{:?}", engine.warnings());

    let blank = r#"
        @id("") permit(principal, action == Box::Action::"fs:read", resource);
        @id("") permit(principal, action == Box::Action::"fs:write", resource);
        @id(" \t") permit(principal, action == Box::Action::"fs:delete", resource);
        permit(principal, action == Box::Action::"fs:move", resource);
        permit(principal, action == Box::Action::"shell:exec", resource);
    "#;
    validate(blank).expect("blank ids validate");
    assert!(open(blank).expect("blank ids load").warnings().is_empty());
}

const UNKNOWN_ANNOTATION: &str = r#"
    permit(principal == Box::Agent::"self", action == Box::Action::"shell:exec", resource);
    @id("no_new_dependencies")
    @reason("New dependencies need review by the team")
    forbid(principal == Box::Agent::"self", action == Box::Action::"fs:write", resource);
"#;

fn unknown_annotation_refusal(result: Result<(), PolicyError>) -> String {
    match result {
        Err(PolicyError::UnknownAnnotation(reason)) => reason,
        Err(other) => panic!("expected an unknown-annotation refusal, got {other}"),
        Ok(()) => panic!("a rule with an unknown annotation must refuse the load"),
    }
}

#[test]
fn an_unknown_annotation_is_refused_and_the_refusal_names_it_its_rule_and_a_known_name() {
    let reason = unknown_annotation_refusal(validate(UNKNOWN_ANNOTATION));
    assert_eq!(
        reason,
        "rule @id(\"no_new_dependencies\") (rule 2) carries the unknown annotation `@reason` \
         (did you mean `@description`?); Box reads only `@id` and `@description`; keep any \
         other note as a `//` comment"
    );
    assert_eq!(
        unknown_annotation_refusal(open(UNKNOWN_ANNOTATION).map(|_| ())),
        reason
    );
    assert_eq!(
        PolicyError::UnknownAnnotation(reason.clone()).to_string(),
        "policy uses an unknown annotation: rule @id(\"no_new_dependencies\") (rule 2) carries \
         the unknown annotation `@reason` (did you mean `@description`?); Box reads only `@id` \
         and `@description`; keep any other note as a `//` comment"
    );

    let check = PolicyEngine::check(&Operator::unanchored(), &[source(UNKNOWN_ANNOTATION)], true);
    let [finding] = check.errors() else {
        panic!("expected one finding, got {:?}", check.errors());
    };
    assert_eq!(
        finding.message(),
        "rule @id(\"no_new_dependencies\") (rule 2) carries the unknown annotation `@reason`"
    );
    assert_eq!(
        finding.help(),
        Some(
            "did you mean `@description`? Box reads only `@id` and `@description`; keep any \
             other note as a `//` comment"
        )
    );
    let rule = &finding.rules()[0];
    assert_eq!(
        (rule.position(), rule.id()),
        (2, Some("no_new_dependencies"))
    );

    let every_one = unknown_annotation_refusal(validate(
        r#"@ID("a") @reviewed permit(principal, action == Box::Action::"fs:read", resource);"#,
    ));
    assert_eq!(
        every_one,
        "the permit rule with no @id (rule 1) carries the unknown annotations `@ID` (did you \
         mean `@id`?) and `@reviewed` (did you mean `@description`?); Box reads only `@id` and \
         `@description`; keep any other note as a `//` comment"
    );
    assert_eq!(
        unknown_annotation_refusal(validate(
            r#"@identity("a") @idle_reason("b")
               permit(principal, action == Box::Action::"fs:read", resource);"#,
        )),
        "the permit rule with no @id (rule 1) carries the unknown annotations `@identity` (did \
         you mean `@description`?) and `@idle_reason` (did you mean `@description`?); Box reads \
         only `@id` and `@description`; keep any other note as a `//` comment"
    );
    assert_eq!(
        unknown_annotation_refusal(validate(
            r#"@owner("team-a") permit(principal, action == Box::Action::"fs:read", resource);
               @id("b") @reviewed forbid(principal, action == Box::Action::"fs:write", resource);"#,
        )),
        "the permit rule with no @id (rule 1) carries the unknown annotation `@owner` (did you \
         mean `@description`?); rule @id(\"b\") (rule 2) carries the unknown annotation \
         `@reviewed` (did you mean `@description`?); Box reads only `@id` and `@description`; \
         keep any other note as a `//` comment"
    );
}

#[test]
fn a_rule_with_only_known_annotations_loads_with_no_warning() {
    let known = UNKNOWN_ANNOTATION.replace("@reason", "@description");
    validate(&known).expect("known annotations validate");
    let engine = open(&known).expect("known annotations load");
    assert!(engine.warnings().is_empty(), "{:?}", engine.warnings());

    // The second line of the description starts with `@reason(` and is text, not an annotation.
    let two_lines = "permit(principal, action == Box::Action::\"shell:exec\", resource);
@description(\"New dependencies need review.
@reason(\\\"ask the team\\\")\")
forbid(principal, action == Box::Action::\"fs:write\", resource);";
    validate(two_lines).expect("a description over two lines validates");
    open(two_lines).expect("a description over two lines loads");
}

#[test]
fn every_staged_load_path_refuses_an_unknown_annotation_on_a_rule_that_waits_for_a_tool_schema() {
    let waiting = r#"permit(principal, action == Box::Action::"shell:exec", resource);
        @id("alpha_read") @reason("Reads need review")
        forbid(principal, action == alpha::Action::"read", resource);"#;
    let expected = "rule @id(\"alpha_read\") (rule 2) carries the unknown annotation `@reason` \
                    (did you mean `@description`?); Box reads only `@id` and `@description`; \
                    keep any other note as a `//` comment";
    assert_eq!(
        unknown_annotation_refusal(PolicyEngine::validate_staged(&[source(waiting)])),
        expected
    );
    let check = PolicyEngine::check(&Operator::unanchored(), &[source(waiting)], false);
    let [finding] = check.errors() else {
        panic!("expected one finding, got {:?}", check.errors());
    };
    assert_eq!(
        finding.message(),
        "rule @id(\"alpha_read\") (rule 2) carries the unknown annotation `@reason`"
    );
    assert_eq!(
        finding.help(),
        Some(
            "did you mean `@description`? Box reads only `@id` and `@description`; keep any \
             other note as a `//` comment"
        )
    );
    let history = tempfile::tempdir().expect("history directory");
    match PolicyEngine::open_staged(
        &Operator::unanchored(),
        vec![source(waiting)],
        &history.path().join("dogwood.redb"),
    ) {
        Err(PolicyStagingError::Policy(PolicyError::UnknownAnnotation(reason))) => {
            assert_eq!(reason, expected);
        }
        Err(other) => panic!("expected an unknown-annotation refusal, got {other}"),
        Ok(_) => panic!("a rule with an unknown annotation must refuse the staged load"),
    }
}

const REPEATED_DESCRIPTION: &str = r#"permit(principal, action, resource);
    @id("no-secrets")
    @description("first message")
    @description("second message")
    forbid(principal, action == Box::Action::"fs:read", resource);"#;

const REPEATED_ID: &str = r#"permit(principal, action, resource);
    @id("first-id")
    @id("second-id")
    @description("Secrets stay unread.")
    forbid(principal, action == Box::Action::"fs:read", resource);"#;

fn repeated_annotation_refusal(result: Result<(), PolicyError>) -> String {
    match result {
        Err(PolicyError::RepeatedAnnotation(reason)) => reason,
        Err(other) => panic!("expected a repeated-annotation refusal, got {other}"),
        Ok(()) => panic!("a rule with a repeated annotation must refuse the load"),
    }
}

#[test]
fn a_repeated_id_or_description_is_refused_and_the_refusal_names_the_rule_and_both_values() {
    let cases = [
        (
            REPEATED_DESCRIPTION,
            "rule @id(\"no-secrets\") (rule 2) carries `@description` 2 times (\"first message\", \
             \"second message\")",
            Some("no-secrets"),
        ),
        (
            REPEATED_ID,
            "rule 2 carries `@id` 2 times (\"first-id\", \"second-id\")",
            None,
        ),
    ];
    let help = "a rule carries `@id` and `@description` at most once each, so keep one";
    for (text, message, id) in cases {
        let expected = format!("{message}; {help}");
        assert_eq!(repeated_annotation_refusal(validate(text)), expected);
        assert_eq!(
            repeated_annotation_refusal(open(text).map(|_| ())),
            expected
        );
        assert_eq!(
            PolicyError::RepeatedAnnotation(expected.clone()).to_string(),
            format!("policy repeats an annotation on one rule: {expected}")
        );

        let check = PolicyEngine::check(&Operator::unanchored(), &[source(text)], true);
        let [finding] = check.errors() else {
            panic!("expected one finding, got {:?}", check.errors());
        };
        assert_eq!(finding.message(), message);
        assert_eq!(finding.help(), Some(help));
        let rule = &finding.rules()[0];
        assert_eq!((rule.position(), rule.id()), (2, id));
    }

    assert_eq!(
        repeated_annotation_refusal(validate(
            r#"@id("a") @id("b") @description("x") @description("y")
               permit(principal, action == Box::Action::"fs:read", resource);"#,
        )),
        format!(
            "rule 1 carries `@id` 2 times (\"a\", \"b\") and `@description` 2 times (\"x\", \
             \"y\"); {help}"
        )
    );
}

#[test]
fn a_repeated_id_is_refused_before_another_refusal_names_the_rule_by_its_first_id() {
    // Without the repeated-annotation pass running first, the `::error` and unknown-annotation
    // refusals name this rule `first-id`, and a decision names it `second-id`.
    let expected = "rule 2 carries `@id` 2 times (\"first-id\", \"second-id\"); a rule carries \
                    `@id` and `@description` at most once each, so keep one";
    let mcp_error = r#"permit(principal, action == Box::Action::"fs:read", resource);
        @id("first-id") @id("second-id")
        forbid(principal, action == Box::Action::"shell:exec", resource)
        when temporal { formerly within 60s ( Box::Action::"mcp:call"::error{ input.server: "alpha" } ) };"#;
    assert_eq!(repeated_annotation_refusal(validate(mcp_error)), expected);
    assert_eq!(
        repeated_annotation_refusal(PolicyEngine::validate_staged(&[source(mcp_error)])),
        expected
    );
    let unknown = r#"permit(principal, action == Box::Action::"fs:read", resource);
        @id("first-id") @id("second-id") @reviewed
        forbid(principal, action == Box::Action::"shell:exec", resource);"#;
    assert_eq!(repeated_annotation_refusal(validate(unknown)), expected);
    assert_eq!(
        repeated_annotation_refusal(PolicyEngine::validate_staged(&[source(unknown)])),
        expected
    );
}

#[test]
fn every_staged_load_path_refuses_a_repeated_annotation_on_a_rule_that_waits_for_a_tool_schema() {
    let waiting = r#"permit(principal, action == Box::Action::"shell:exec", resource);
        @id("alpha_read") @description("one") @description("two")
        forbid(principal, action == alpha::Action::"read", resource);"#;
    let expected = "rule @id(\"alpha_read\") (rule 2) carries `@description` 2 times (\"one\", \
                    \"two\"); a rule carries `@id` and `@description` at most once each, so keep \
                    one";
    assert_eq!(
        repeated_annotation_refusal(PolicyEngine::validate_staged(&[source(waiting)])),
        expected
    );
    let check = PolicyEngine::check(&Operator::unanchored(), &[source(waiting)], false);
    let [finding] = check.errors() else {
        panic!("expected one finding, got {:?}", check.errors());
    };
    assert_eq!(
        finding.message(),
        "rule @id(\"alpha_read\") (rule 2) carries `@description` 2 times (\"one\", \"two\")"
    );
    let history = tempfile::tempdir().expect("history directory");
    match PolicyEngine::open_staged(
        &Operator::unanchored(),
        vec![source(waiting)],
        &history.path().join("dogwood.redb"),
    ) {
        Err(PolicyStagingError::Policy(PolicyError::RepeatedAnnotation(reason))) => {
            assert_eq!(reason, expected);
        }
        Err(other) => panic!("expected a repeated-annotation refusal, got {other}"),
        Ok(_) => panic!("a rule with a repeated annotation must refuse the staged load"),
    }
}

/// The content writes completed in the last hour, as a temporal count compared with `{op}`.
fn completed_writes(comparison: &str) -> String {
    format!(
        r#"exists (total: Long). (
        (count for (t: Timepoint). where (
            formerly within 3600s (
                Box::Action::"fs:write"::response{{ input.path: _, input.operation: Box::FsWriteOperation::"write_content" }} && tp(t)
            )
        )) == total && total {comparison}
    )"#
    )
}

fn permit_shaped_cap(id: &str) -> String {
    format!(
        r#"@id("{id}")
permit(principal == Box::Agent::"self", action == Box::Action::"fs:write", resource)
when temporal {{ {} }};"#,
        completed_writes("< 3")
    )
}

fn inert_cap_refusal(result: Result<(), PolicyError>) -> String {
    match result {
        Err(PolicyError::InertTemporalPermit(reason)) => reason,
        Err(other) => panic!("expected an inert-cap refusal, got {other}"),
        Ok(()) => panic!("a cap written as a permit beside a broader permit must refuse the load"),
    }
}

#[test]
fn a_temporal_permit_beside_an_unconditioned_permit_for_its_action_is_refused_and_both_are_named() {
    let source = format!(
        r#"@id("writes")
permit(principal == Box::Agent::"self", action == Box::Action::"fs:write", resource);
{}"#,
        permit_shaped_cap("write_budget")
    );
    let reason = inert_cap_refusal(validate(&source));
    assert_eq!(
        reason,
        "rule @id(\"write_budget\") (rule 2) carries a temporal clause beside rule @id(\"writes\") \
         (rule 1), which permits the same action with no condition; a permit cannot narrow another \
         permit, so write the cap as a forbid"
    );
    assert_eq!(inert_cap_refusal(open(&source).map(|_| ())), reason);
    assert_eq!(
        PolicyError::InertTemporalPermit(reason).to_string(),
        "policy writes a cap as a permit: rule @id(\"write_budget\") (rule 2) carries a temporal \
         clause beside rule @id(\"writes\") (rule 1), which permits the same action with no \
         condition; a permit cannot narrow another permit, so write the cap as a forbid"
    );

    // An unconstrained scope covers the budgeted action, and a rule with no `@id` is named by its
    // position.
    let covered_by_a_catch_all = format!(
        r#"permit(principal, action, resource);
{}"#,
        permit_shaped_cap("write_budget")
    );
    let reason = inert_cap_refusal(validate(&covered_by_a_catch_all));
    assert!(
        reason.starts_with(
            "rule @id(\"write_budget\") (rule 2) carries a temporal clause beside the permit rule \
             with no @id (rule 1), which permits the same action with no condition;"
        ),
        "{reason}"
    );
}

#[test]
fn a_temporal_permit_alone_loads_with_no_warning() {
    let engine = open(&permit_shaped_cap("write_budget")).expect("a lone temporal permit loads");
    assert!(engine.warnings().is_empty(), "{:?}", engine.warnings());
}

#[test]
fn a_temporal_permit_beside_an_unconditioned_permit_for_another_action_loads_with_no_warning() {
    let source = format!(
        r#"permit(principal == Box::Agent::"self", action == Box::Action::"fs:read", resource);
permit(principal == Box::Agent::"self", action == Box::Action::"shell:exec", resource);
{}"#,
        permit_shaped_cap("write_budget")
    );
    let engine = open(&source).expect("different actions do not cover the budget");
    assert!(engine.warnings().is_empty(), "{:?}", engine.warnings());
}

#[test]
fn a_temporal_permit_beside_a_conditioned_permit_for_its_action_loads_with_a_warning() {
    let source = format!(
        r#"@id("project_writes")
permit(principal == Box::Agent::"self", action == Box::Action::"fs:write", resource)
when {{ context.input.path like "~/project/*" }};
{}"#,
        permit_shaped_cap("write_budget")
    );
    validate(&source).expect("the heuristic shape validates");
    let engine = open(&source).expect("the heuristic shape loads");
    let warnings: Vec<String> = engine.warnings().iter().map(ToString::to_string).collect();
    assert_eq!(
        warnings,
        vec![
            "rule @id(\"write_budget\") (rule 2) carries a temporal clause beside rule \
             @id(\"project_writes\") (rule 1), which also permits that action; the budget is inert \
             for every request the other rule admits, so write a cap as a forbid"
                .to_string()
        ]
    );
}

#[test]
fn a_cap_written_as_a_forbid_beside_an_unconditioned_permit_loads_with_no_warning() {
    let source = format!(
        r#"@id("writes")
permit(principal == Box::Agent::"self", action == Box::Action::"fs:write", resource);
@id("write_cap")
forbid(principal == Box::Agent::"self", action == Box::Action::"fs:write", resource)
when temporal {{ {} }};"#,
        completed_writes(">= 3")
    );
    validate(&source).expect("the recommended shape validates");
    let engine = open(&source).expect("the recommended shape loads");
    assert!(engine.warnings().is_empty(), "{:?}", engine.warnings());
}

#[test]
fn the_inert_cap_refusal_fires_before_the_engine_opens_the_history() {
    let history = tempfile::tempdir().expect("history directory");
    let path = history.path().join("dogwood.redb");
    let source = format!(
        r#"permit(principal == Box::Agent::"self", action == Box::Action::"fs:write", resource);
{}"#,
        permit_shaped_cap("write_budget")
    );
    let opened = PolicyEngine::open(vec![self::source(&source)], &path);
    inert_cap_refusal(opened.map(|_| ()));
    assert!(
        !path.exists(),
        "a refused load must not create the history file"
    );

    let staged = PolicyEngine::open_staged(
        &Operator::unanchored(),
        vec![self::source(&format!(
            r#"permit(principal, action == alpha::Action::"read", resource);
{source}"#
        ))],
        &path,
    );
    match staged {
        Err(PolicyStagingError::Policy(PolicyError::InertTemporalPermit(reason))) => {
            assert!(
                reason.starts_with("rule @id(\"write_budget\") (rule 3) carries a temporal clause"),
                "{reason}"
            );
        }
        Err(other) => panic!("expected an inert-cap refusal, got {other}"),
        Ok(_) => panic!("the staged load must refuse a cap written as a permit"),
    }
}

#[test]
fn a_sibling_whose_resource_coverage_is_undecided_warns_and_does_not_refuse() {
    let source = format!(
        r#"@id("one_resource")
permit(principal == Box::Agent::"self", action == Box::Action::"fs:write", resource == Box::Resource::"unused");
{}"#,
        permit_shaped_cap("write_budget")
    );
    validate(&source).expect("an undecided resource scope does not refuse");
    let engine = open(&source).expect("an undecided resource scope loads");
    let warnings: Vec<String> = engine.warnings().iter().map(ToString::to_string).collect();
    assert_eq!(
        warnings,
        vec![
            "rule @id(\"write_budget\") (rule 2) carries a temporal clause beside rule \
             @id(\"one_resource\") (rule 1), which also permits that action; the budget is inert \
             for every request the other rule admits, so write a cap as a forbid"
                .to_string()
        ]
    );
}

#[test]
fn a_temporal_permit_beside_an_unconditioned_permit_for_another_principal_loads_with_no_warning() {
    let source = format!(
        r#"permit(principal == Box::Agent::"other", action == Box::Action::"fs:write", resource);
{}"#,
        permit_shaped_cap("write_budget")
    );
    validate(&source).expect("another principal does not cover the budget");
    let engine = open(&source).expect("another principal loads");
    assert!(engine.warnings().is_empty(), "{:?}", engine.warnings());
}

#[test]
fn a_read_of_the_input_across_families_refuses_validate_and_open() {
    let source = r#"@id("across")
forbid(principal, action in [Box::Action::"fs:read", Box::Action::"net:connect"], resource)
when { context.input has host };"#;
    for (path, result) in [
        ("validate", validate(source)),
        ("open", open(source).map(|_| ())),
    ] {
        match result {
            Err(PolicyError::InputAcrossFamilies(reason)) => assert!(
                reason.contains("rule @id(\"across\") reads context.input.host"),
                "{path}: {reason}"
            ),
            Err(other) => panic!("{path}: expected an action-family refusal, got {other}"),
            Ok(()) => panic!("{path}: a read of the input across families must refuse the load"),
        }
    }
}

/// Cedar refuses an action list of mixed types, so such a rule never validates: it stays pending
/// and is dropped when discovery finishes, whether or not it reads the input.
#[test]
fn an_action_list_across_namespaces_refuses_validate_and_open() {
    for (label, list) in [
        (
            "a built-in action beside a tool's",
            r#"[Box::Action::"fs:read", svc::Action::"deploy"]"#,
        ),
        (
            "a built-in action beside a server labelled Tool",
            r#"[Box::Action::"http:request", Tool::Action::"read"]"#,
        ),
        (
            "a built-in action beside a tool grammar's",
            r#"[Box::Action::"fs:read", Tool::git::Action::"push"]"#,
        ),
        (
            "the tools of two servers",
            r#"[alpha::Action::"read", beta::Action::"verify"]"#,
        ),
    ] {
        let source = format!("@id(\"both_doors\")\nforbid(principal, action in {list}, resource);");
        for (path, result) in [
            ("validate", validate(&source)),
            ("open", open(&source).map(|_| ())),
        ] {
            match result {
                Err(PolicyError::MixedActionNamespaces(reason)) => assert!(
                    reason.contains("rule @id(\"both_doors\")")
                        && reason.contains("one rule for each namespace"),
                    "{label}, {path}: {reason}"
                ),
                Err(other) => panic!("{label}, {path}: expected a namespace refusal, got {other}"),
                Ok(()) => panic!("{label}, {path}: a mixed action list must refuse the load"),
            }
        }
    }
}

/// A rule that does not lower yet must not hide a mixed action list, its own or another rule's: the
/// checks before discovery judge each rule on its own, and a list needs only its rule's head, so
/// validate, check and open give one answer.
#[test]
fn a_rule_that_does_not_lower_cannot_hide_a_mixed_action_list() {
    for (label, source) in [
        (
            "another rule does not lower",
            r#"permit(principal, action == Box::Action::"fs:read", resource);

@id("both_doors")
forbid(principal, action in [Box::Action::"fs:read", svc::Action::"deploy"], resource);

permit(principal, action == other::Action::"x", resource)
when { context.input.x.unsupported() };"#,
        ),
        (
            "its own condition does not lower",
            r#"permit(principal, action == Box::Action::"http:request", resource);
permit(principal, action == Box::Action::"mcp:call", resource);
@id("both_doors") @description("a (paren) inside a string")
forbid(principal, action in [Box::Action::"http:request", svc::Action::"read"], resource)
when { context.input.x.unsupported() };"#,
        ),
    ] {
        assert!(
            matches!(
                PolicyEngine::validate_staged(&[self::source(source)]),
                Err(PolicyError::MixedActionNamespaces(_))
            ),
            "{label}: validate_staged"
        );
        let check = PolicyEngine::check(&Operator::unanchored(), &[self::source(source)], false);
        assert!(
            check
                .errors()
                .iter()
                .any(|finding| finding.message().contains("more than one namespace")),
            "{label}: check: {:?}",
            check.errors()
        );
        let history = tempfile::tempdir().expect("history directory");
        assert!(
            matches!(
                PolicyEngine::open_staged(
                    &Operator::unanchored(),
                    vec![self::source(source)],
                    &history.path().join("dogwood.redb"),
                ),
                Err(PolicyStagingError::Policy(
                    PolicyError::MixedActionNamespaces(_)
                ))
            ),
            "{label}: open_staged"
        );
    }
}

/// A list of one action type loads, however many actions it names.
#[test]
fn an_action_list_of_one_namespace_loads() {
    let source = r#"forbid(principal, action in [Box::Action::"fs:read", Box::Action::"fs:write"], resource);"#;
    validate(source).expect("one namespace validates");
    open(source).expect("one namespace opens");
}

/// A `net:connect` no longer carries `ip`, so a rule that names it is refused rather than loaded
/// and left to match nothing.
///
/// `context.input has ip` is statically false, so strict validation never typechecks the
/// comparison behind it: without this check the rule loads and silently enforces nothing.
#[test]
fn a_rule_naming_the_removed_ip_attribute_refuses_validate_and_open() {
    let source = r#"permit(principal == Box::Agent::"self", action == Box::Action::"net:connect", resource);
@id("metadata_addresses")
forbid(principal, action == Box::Action::"net:connect", resource)
when { context.input has ip && context.input.ip like "169.254.*" };"#;
    for (path, result) in [
        ("validate", validate(source)),
        ("open", open(source).map(|_| ())),
    ] {
        match result {
            Err(PolicyError::Schema(reason)) => {
                assert!(
                    reason.contains(
                        "rule @id(\"metadata_addresses\") reads context.input.ip, which no action \
                         carries"
                    ),
                    "{path}: {reason}"
                );
                assert!(
                    reason.contains(
                        "context.input.ip4 for the IPv4 address it is or carries, and as \
                         context.input.ip6 for the IPv6 wire form"
                    ),
                    "{path}: {reason}"
                );
            }
            Err(other) => panic!("{path}: expected a schema refusal, got {other}"),
            Ok(()) => panic!("{path}: a rule naming ip must refuse the load"),
        }
    }
}

/// The replacement of that rule loads, so the refusal above names a rule an operator can write.
#[test]
fn a_clause_per_address_family_loads() {
    let source = r#"permit(principal == Box::Agent::"self", action == Box::Action::"net:connect", resource);
@id("metadata_addresses")
forbid(principal, action == Box::Action::"net:connect", resource)
when {
  (context.input has ip4 && context.input.ip4 like "169.254.*") ||
  (context.input has ip6 && context.input.ip6 like "fe8*")
};"#;
    validate(source).expect("a clause per family validates");
    open(source).expect("a clause per family opens");
}
