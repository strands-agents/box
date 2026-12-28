//! The paths that a rule compares `credential_reads` and `program_path` with are judged at load
//! against the spelling a decision reads, when a program starts and on a tool grammar's actions.

use std::path::PathBuf;

use policy::{Operator, Policy, PolicyCheck, PolicyEngine, ToolGrammar, ToolGrammars};

/// The actions that carry both fields: a program's start, and a tool grammar's own actions.
const SCOPES: [&str; 5] = [
    r#"action == Box::Action::"shell:spawn""#,
    r#"action == Tool::git::Action::"push""#,
    r#"action in [Tool::git::Action::"push", Tool::git::Action::"status"]"#,
    r#"action in Tool::git::Action::"*""#,
    r#"action == Tool::git::Action::"unmodeled""#,
];

/// The advice for a literal that is no name of a credential store.
const STORE_ADVICE: &str = "write the name of the store, such as \"~/.aws\"";

/// Load one rule over `scope` for an operator whose home is `/home/op`.
fn check(scope: &str, condition: &str) -> PolicyCheck {
    check_for(
        &Operator::unanchored().anchored_at("/home/op"),
        scope,
        condition,
    )
}

fn check_for(operator: &Operator, scope: &str, condition: &str) -> PolicyCheck {
    let table: toml::Table = toml::from_str(
        "format = 1\nversion = 1\nname = \"git\"\nprogram = \"git\"\n\
         [shell.status]\nusage = \"git status\"\n[shell.push]\nusage = \"git push [<remote>]\"\n",
    )
    .expect("the grammar parses");
    let grammar = ToolGrammar::from_table(table, "tool.git.grammar").expect("the grammar loads");
    PolicyEngine::check_with_grammars(
        operator,
        &[Policy {
            origin: PathBuf::from("policy.dw"),
            text: format!(
                "@id(\"stores\")\nforbid (principal, {scope}, resource)\n\
                 when {{ context.input has credential_reads && {condition} }};"
            ),
        }],
        true,
        &ToolGrammars::new(vec![grammar]).expect("one grammar installs"),
    )
}

fn refusal(scope: &str, condition: &str) -> String {
    let checked = check(scope, condition);
    let [finding] = checked.errors() else {
        panic!(
            "{scope} {condition}: expected one refusal, got {:?}",
            checked.errors()
        );
    };
    finding.message().to_string()
}

fn assert_loads(scope: &str, condition: &str) {
    let checked = check(scope, condition);
    assert!(
        checked.errors().is_empty() && checked.warnings().is_empty(),
        "{scope} {condition}: {:?} {:?}",
        checked.errors(),
        checked.warnings()
    );
}

#[test]
fn a_spelling_no_decision_reads_is_refused_with_the_one_to_write() {
    for scope in SCOPES {
        for (literal, advice) in [
            ("/home/op/.aws", "write \"~/.aws\""),
            ("/home/op/.aws/", "write \"~/.aws\""),
            ("~/.aws/", "write \"~/.aws\""),
            ("~/./.aws", "write \"~/.aws\""),
            ("~//.aws", "write \"~/.aws\""),
            ("/home/op/./.aws", "write \"~/.aws\""),
            // Outside the home, under the home of another operator, the home itself, and relative.
            ("/mnt/keys", STORE_ADVICE),
            ("/mnt/keys/", STORE_ADVICE),
            ("/mnt//keys", STORE_ADVICE),
            ("/home/other/.aws", STORE_ADVICE),
            ("/home/op", STORE_ADVICE),
            ("~", STORE_ADVICE),
            ("~/", STORE_ADVICE),
            ("$HOME/.aws", STORE_ADVICE),
            (".aws", STORE_ADVICE),
            ("", STORE_ADVICE),
        ] {
            let text = refusal(
                scope,
                &format!("context.input.credential_reads.contains({literal:?})"),
            );
            assert!(
                text.starts_with(&format!(
                    "rule @id(\"stores\") compares context.input.credential_reads with \"{literal}\""
                )) && text.ends_with(advice),
                "{scope} {literal}: {text}"
            );
        }
    }
}

/// A load with no home cannot say which `~/…` name an absolute path has, and still refuses it.
#[test]
fn an_absolute_store_is_refused_by_a_load_with_no_home() {
    for scope in SCOPES {
        let checked = check_for(
            &Operator::unanchored(),
            scope,
            r#"context.input.credential_reads.contains("/home/op/.aws")"#,
        );
        let [finding] = checked.errors() else {
            panic!("{scope}: expected one refusal, got {:?}", checked.errors());
        };
        assert!(
            finding.message().ends_with(STORE_ADVICE),
            "{scope}: {}",
            finding.message()
        );
    }
}

#[test]
fn each_way_to_compare_the_set_is_judged() {
    for scope in SCOPES {
        for condition in [
            r#"context.input.credential_reads.containsAny(["~/.ssh", "/home/op/.aws"])"#,
            r#"context.input.credential_reads.containsAll(["~/.ssh", "/home/op/.aws"])"#,
            r#"["~/.ssh", "/home/op/.aws"].containsAny(context.input.credential_reads)"#,
            r#"["~/.ssh", "/home/op/.aws"].containsAll(context.input.credential_reads)"#,
            r#"context.input.credential_reads == ["/home/op/.aws"]"#,
            r#"["/home/op/.aws"] != context.input.credential_reads"#,
            r#"!context.input.credential_reads.contains("/home/op/.aws")"#,
            r#"{ reads: context.input.credential_reads } == { reads: ["/home/op/.aws"] }"#,
        ] {
            let text = refusal(scope, condition);
            assert!(
                text.contains("with \"/home/op/.aws\"") && text.ends_with("write \"~/.aws\""),
                "{scope} {condition}: {text}"
            );
        }
    }
}

/// A literal inside another expression would load unjudged, so the rule is refused.
#[test]
fn a_read_whose_literals_cannot_be_judged_is_refused() {
    for scope in SCOPES {
        for condition in [
            r#"context.input.credential_reads.contains(if context.input.program == "git" then "/home/op/.aws" else "~/.aws")"#,
            r#"context.input.credential_reads.contains(context.input.program)"#,
            r#"(if context.input.program == "git" then context.input.credential_reads else ["~/.aws"]).contains("/home/op/.aws")"#,
        ] {
            let text = refusal(scope, condition);
            assert!(
                text.contains("reads context.input.credential_reads in a condition whose spelling")
                    && text.ends_with(".containsAll, ==, or !=, or test it with .isEmpty"),
                "{scope} {condition}: {text}"
            );
        }
    }
}

#[test]
fn a_rule_a_decision_can_match_loads() {
    for scope in SCOPES {
        for condition in [
            "context.input.credential_reads.isEmpty()",
            "!context.input.credential_reads.isEmpty()",
            r#"context.input.credential_reads.contains("~/.aws")"#,
            r#"context.input.credential_reads.contains("~/.aws/sso/cache")"#,
            r#"["~/.aws", "~/.ssh"].containsAll(context.input.credential_reads)"#,
            r#"context.input.credential_reads == ["~/.aws"]"#,
        ] {
            assert_loads(scope, condition);
        }
    }
}

#[test]
fn a_program_path_no_decision_reads_is_refused_with_the_one_to_write() {
    for scope in SCOPES {
        for (literal, advice) in [
            ("/home/op/bin/git", "write \"~/bin/git\""),
            ("~/bin/git/", "write \"~/bin/git\""),
            ("~/./bin/git", "write \"~/bin/git\""),
            ("/usr/lib/../bin/git", "write \"/usr/bin/git\""),
            (
                "git",
                "compare with like \"*/git\" to match it in any directory",
            ),
        ] {
            let text = refusal(scope, &format!("context.input.program_path == {literal:?}"));
            assert!(
                text.starts_with(&format!(
                    "rule @id(\"stores\") compares context.input.program_path with \"{literal}\""
                )) && text.ends_with(advice),
                "{scope} {literal}: {text}"
            );
        }
        let text = refusal(scope, "context.input.program_path == context.input.program");
        assert!(
            text.contains("reads context.input.program_path in a condition whose spelling"),
            "{scope}: {text}"
        );
    }
}

#[test]
fn a_program_path_a_decision_can_read_loads() {
    for scope in SCOPES {
        for condition in [
            r#"context.input.program_path == "~/bin/git""#,
            r#"context.input.program_path == "/usr/bin/git""#,
            r#"context.input.program_path like "~/bin/*""#,
            r#"context.input.program_path like "*/git""#,
        ] {
            assert_loads(scope, condition);
        }
    }
}

/// The pattern still matches a program outside the home, so the rule loads with a warning.
#[test]
fn a_program_path_pattern_above_the_home_warns() {
    for scope in SCOPES {
        let checked = check(scope, r#"context.input.program_path like "/home/*""#);
        assert!(
            checked.errors().is_empty(),
            "{scope}: {:?}",
            checked.errors()
        );
        let [warning] = checked.warnings() else {
            panic!(
                "{scope}: expected one warning, got {:?}",
                checked.warnings()
            );
        };
        assert!(
            warning
                .message()
                .contains("so the pattern may leave the home out"),
            "{scope}: {}",
            warning.message()
        );
    }
}

/// A grammar action reports its `cwd` as an absolute path, unlike `shell:spawn`, so a rule on the
/// absolute spelling matches and must load.
#[test]
fn an_absolute_cwd_under_the_home_loads_on_a_grammar_action() {
    assert_loads(
        r#"action == Tool::git::Action::"push""#,
        r#"context.input.cwd == "/home/op/project""#,
    );
}
