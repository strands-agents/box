//! The Cedar schema fragment that a checked tool grammar generates.

use std::fmt::Write as _;

use super::Grammar;
use super::model::UNMODELED_ACTION;
use super::shell_grammar::{BASE_FIELDS, FieldKind};
#[cfg(test)]
use crate::dogwood::check_against;
#[cfg(test)]
use crate::error::PolicyError;
#[cfg(test)]
use crate::schema::{ActionSchema, composed_action_schema};
#[cfg(test)]
use crate::spelling::{Operator, PolicyWarning};

/// The namespace that holds the vocabulary of every tool grammar.
pub(crate) const TOOL_NAMESPACE: &str = "Tool";

/// The action group that holds every action of one grammar.
pub(crate) const ALL_ACTIONS: &str = "*";

impl Grammar {
    /// `Tool::<name>` for version 1, and `Tool::<name>::v<version>` after it.
    pub(crate) fn namespace(&self) -> String {
        if self.version > 1 {
            format!("{TOOL_NAMESPACE}::{}::v{}", self.name, self.version)
        } else {
            format!("{TOOL_NAMESPACE}::{}", self.name)
        }
    }

    /// The Cedar schema fragment that declares the actions and effects of this grammar.
    ///
    /// A grammar that declares no effect has no `Effect` type and no `effects` field, and
    /// `unmodeled` is outside the `"*"` group.
    pub(crate) fn schema(&self) -> String {
        let mut schema = String::new();
        let _ = writeln!(schema, "namespace {} {{", self.namespace());
        if !self.effects.is_empty() {
            let values: Vec<String> = self
                .effects
                .keys()
                .map(|effect| format!("{:?}", effect.as_str()))
                .collect();
            let _ = writeln!(schema, "  entity Effect enum [{}];", values.join(", "));
        }
        schema.push_str("  type Output = { status: Long };\n");
        let _ = writeln!(schema, "  action {ALL_ACTIONS:?};");
        let actions = self
            .shell()
            .action_fields()
            .map(|(action, fields)| (action.as_str(), fields))
            .chain([(UNMODELED_ACTION, Vec::new())]);
        for (action, fields) in actions {
            let [program, program_path, cwd, args, effects, credential_reads] = BASE_FIELDS;
            let mut record = format!(
                "{program}: String, {program_path}: String, {cwd}: String, {args}: Set<String>, \
                 {credential_reads}?: Set<String>"
            );
            if !self.effects.is_empty() {
                let _ = write!(record, ", {effects}: Set<Effect>");
            }
            for (name, kind) in fields {
                let _ = match kind {
                    FieldKind::Bool => write!(record, ", {name:?}: Bool"),
                    FieldKind::String => write!(record, ", {name:?}?: String"),
                    FieldKind::Set => write!(record, ", {name:?}: Set<String>"),
                };
            }
            let group = if action == UNMODELED_ACTION {
                String::new()
            } else {
                format!(" in [{ALL_ACTIONS:?}]")
            };
            let _ = writeln!(
                schema,
                "  action {action:?}{group} appliesTo {{ principal: [Box::Agent], \
                 resource: [Box::Resource], context: {{ input: {{ {record} }}, output?: Output }} }};"
            );
        }
        schema.push_str("}\n");
        schema
    }
}

/// The canonical schema, composed with the fragment of each grammar and then each MCP fragment.
#[cfg(test)]
pub(crate) fn grammar_action_schema(
    grammars: &[Grammar],
    mcp_schemas: &[String],
) -> Result<ActionSchema, PolicyError> {
    let fragments: Vec<String> = grammars.iter().map(Grammar::schema).collect();
    composed_action_schema(
        &crate::schema::SchemaBase::of_grammars(fragments),
        mcp_schemas,
    )
}

/// Strict-validate `source` against the canonical schema, `grammars`, and `mcp_schemas`.
#[cfg(test)]
pub(crate) fn validate_with_grammars(
    source: &str,
    grammars: &[Grammar],
    mcp_schemas: &[String],
    operator: &Operator,
) -> Result<Vec<PolicyWarning>, PolicyError> {
    let schema = grammar_action_schema(grammars, mcp_schemas)?;
    check_against(source, schema, operator, true, &[])
        .map(|(_, _, warnings)| warnings)
        .map_err(|refused| refused.into_error())
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::*;
    use crate::mcp_schema::generate_mcp_schema;

    const GRAMMARS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/grammars");

    const PUSH_TOOL: &str = r#"{"result": {"tools": [{"name": "push", "inputSchema": {
        "type": "object", "properties": {"branch": {"type": "string"}}, "required": ["branch"]}}]}}"#;

    fn valid(name: &str) -> Grammar {
        let path = Path::new(GRAMMARS)
            .join("valid")
            .join(format!("{name}.grammar.toml"));
        Grammar::load(&path).expect("the fixture grammar loads")
    }

    /// The valid fixture `name`, at major version `version`.
    fn at_version(name: &str, version: u32) -> Grammar {
        let path = Path::new(GRAMMARS)
            .join("valid")
            .join(format!("{name}.grammar.toml"));
        let text = std::fs::read_to_string(path).expect("the fixture grammar reads");
        let text: String = text
            .lines()
            .map(|line| {
                if line.starts_with("version") {
                    format!("version = {version}\n")
                } else {
                    format!("{line}\n")
                }
            })
            .collect();
        Grammar::parse(&text).expect("the fixture grammar loads at another version")
    }

    /// Every grammar that loads: each valid fixture, and each grammar beside a corpus.
    fn every_valid_grammar() -> Vec<(PathBuf, Grammar)> {
        let mut paths = Vec::new();
        for directory in ["valid", "corpus"] {
            let directory = Path::new(GRAMMARS).join(directory);
            for entry in std::fs::read_dir(&directory).expect("the fixture directory reads") {
                let path = entry.expect("a fixture entry").path();
                if path.to_string_lossy().ends_with(".grammar.toml") {
                    paths.push(path);
                }
            }
        }
        paths.sort();
        assert!(!paths.is_empty(), "no grammar loads");
        paths
            .into_iter()
            .map(|path| {
                let grammar = Grammar::load(&path).expect("the fixture grammar loads");
                (path, grammar)
            })
            .collect()
    }

    const GROUP_PREDICATE: &str =
        r#"a temporal predicate names the action group Tool::git::Action::"*""#;

    fn load(source: &str, grammars: &[Grammar], mcp_schemas: &[String]) -> Result<(), String> {
        validate_with_grammars(source, grammars, mcp_schemas, &Operator::unanchored())
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    #[test]
    fn every_valid_grammar_composes_with_the_canonical_and_an_mcp_schema_and_loads_in_dogwood() {
        let mcp = generate_mcp_schema("git", PUSH_TOOL).expect("the MCP schema generates");
        let mut failures = Vec::new();
        for (path, grammar) in every_valid_grammar() {
            let namespace = grammar.namespace();
            let source = format!(
                "permit (principal, action in {namespace}::Action::\"*\", resource);\n\
                 permit (principal, action == {namespace}::Action::\"unmodeled\", resource);\n\
                 permit (principal, action == git::Action::\"push\", resource)\n\
                 when {{ context.input.branch == \"main\" }};\n\
                 permit (principal, action == Box::Action::\"shell:spawn\", resource);\n"
            );
            let file = path.display();
            if let Err(error) = load(
                &source,
                std::slice::from_ref(&grammar),
                std::slice::from_ref(&mcp),
            ) {
                failures.push(format!("{file}: {error}"));
                continue;
            }
            let schema =
                grammar_action_schema(std::slice::from_ref(&grammar), std::slice::from_ref(&mcp))
                    .expect("the schema composes");
            let tools: Vec<String> = schema
                .tool_actions
                .iter()
                .map(ToString::to_string)
                .collect();
            if tools != [r#"git::Action::"push""#] {
                failures.push(format!("{file}: the MCP tool actions are {tools:?}"));
            }
        }

        assert!(failures.is_empty(), "\n{}", failures.join("\n"));
    }

    #[test]
    fn a_policy_loads_or_is_refused_against_the_grammars_installed() {
        let git = || valid("git");
        let cargo = || valid("cargo");
        let cases: Vec<(&str, Vec<Grammar>, &str, Option<&str>)> = vec![
            (
                "a rule loads with its grammar",
                vec![git()],
                r#"forbid (principal, action == Tool::git::Action::"push", resource)
                   when { context.input.effects.contains(Tool::git::Effect::"force_push") };"#,
                None,
            ),
            (
                "a rule is refused without its grammar",
                vec![],
                r#"forbid (principal, action == Tool::git::Action::"push", resource);"#,
                Some(r#"unrecognized action `Tool::git::Action::"push"`"#),
            ),
            (
                "a v1 rule is refused against a v2 grammar",
                vec![at_version("git", 2)],
                r#"forbid (principal, action == Tool::git::Action::"push", resource);"#,
                Some(r#"unrecognized action `Tool::git::Action::"push"`"#),
            ),
            (
                "a v2 rule loads against a v2 grammar",
                vec![at_version("git", 2)],
                r#"forbid (principal, action == Tool::git::v2::Action::"push", resource)
                   when { context.input.effects.contains(Tool::git::v2::Effect::"force_push") };"#,
                None,
            ),
            (
                "an effect rule over the group loads with two grammars",
                vec![git(), cargo()],
                r#"permit (principal, action in Tool::git::Action::"*", resource);
                   forbid (principal, action in Tool::cargo::Action::"*", resource)
                   when { context.input.effects.contains(Tool::cargo::Effect::"update_lockfile") };"#,
                None,
            ),
            (
                "a rule over the group of a grammar that is not installed is refused",
                vec![git()],
                r#"permit (principal, action in Tool::cargo::Action::"*", resource);"#,
                Some(r#"unrecognized action `Tool::cargo::Action::"*"`"#),
            ),
            (
                "an effect of another grammar is refused",
                vec![git(), cargo()],
                r#"forbid (principal, action == Tool::git::Action::"push", resource)
                   when { context.input.effects.contains(Tool::cargo::Effect::"update_lockfile") };"#,
                Some("the types Tool::cargo::Effect and Tool::git::Effect are not compatible"),
            ),
            (
                "an effect the grammar does not declare is refused",
                vec![git()],
                r#"forbid (principal, action == Tool::git::Action::"push", resource)
                   when { context.input.effects.contains(Tool::git::Effect::"delete_data") };"#,
                Some(
                    r#"entity `Tool::git::Effect::"delete_data"` is of an enumerated entity type, but `"delete_data"` is not declared as a valid eid"#,
                ),
            ),
            (
                "a field the action does not have is refused",
                vec![git()],
                r#"forbid (principal, action == Tool::git::Action::"status", resource)
                   when { context.input.force };"#,
                Some(
                    "attribute `input.force` in context for Tool::git::Action::\"status\" not found",
                ),
            ),
            (
                "an unmodeled command has the base fields only",
                vec![git()],
                r#"permit (principal, action == Tool::git::Action::"unmodeled", resource)
                   when { context.input.program == "git" && context.input.program_path == "/usr/bin/git"
                          && context.input.cwd == "/work" && context.input.args.contains("--version")
                          && context.input.effects.isEmpty() };"#,
                None,
            ),
            (
                "unmodeled takes its own permit",
                vec![git()],
                r#"permit (principal, action == Tool::git::Action::"unmodeled", resource);"#,
                None,
            ),
            (
                "a rule over two actions of one grammar reads their input",
                vec![git()],
                r#"forbid (principal, action in [Tool::git::Action::"push", Tool::git::Action::"commit"], resource)
                   when { context.input.cwd == "/work" && context.input.effects.contains(Tool::git::Effect::"skip_hooks") };"#,
                None,
            ),
            (
                "a rule over a grammar action and a Box action that reads their input is refused",
                vec![git()],
                r#"forbid (principal, action in [Tool::git::Action::"push", Box::Action::"shell:spawn"], resource)
                   when { context.input.cwd == "/work" };"#,
                Some(r#"under actions of more than one family"#),
            ),
            (
                "a rule over v1 and v2 of one grammar that reads their input is refused",
                vec![git(), at_version("git", 2)],
                r#"forbid (principal, action in [Tool::git::Action::"push", Tool::git::v2::Action::"push"], resource)
                   when { context.input.cwd == "/work" };"#,
                Some(r#"under actions of more than one family"#),
            ),
            (
                "a grammar that declares no effect has no effects field",
                vec![valid("no-effects")],
                r#"forbid (principal, action == Tool::fmt::Action::"check", resource)
                   when { context.input.effects.contains(Tool::fmt::Effect::"delete_data") };"#,
                Some(
                    "attribute `input.effects` in context for Tool::fmt::Action::\"check\" not found",
                ),
            ),
            (
                "credential_reads is optional on a grammar action",
                vec![git()],
                r#"forbid (principal, action in Tool::git::Action::"*", resource)
                   when { context.input has credential_reads
                          && context.input.credential_reads.contains("/home/a/.git-credentials") };"#,
                None,
            ),
            (
                "an unguarded read of credential_reads is refused",
                vec![git()],
                r#"forbid (principal, action == Tool::git::Action::"push", resource)
                   when { context.input.credential_reads.isEmpty() };"#,
                Some(
                    "unable to guarantee safety of access to optional attribute `input.credential_reads`",
                ),
            ),
            (
                "a temporal rule reads the exit status of a grammar action",
                vec![git(), cargo()],
                r#"forbid (principal, action == Tool::git::Action::"push", resource)
                   unless temporal {
                       formerly within 10m Tool::cargo::Action::"test"::response{ output.status: 0 }
                   };"#,
                None,
            ),
            (
                "a temporal rule over a field of a grammar action loads",
                vec![git()],
                r#"forbid (principal, action == Tool::git::Action::"push", resource)
                   when temporal {
                       formerly within 1h Tool::git::Action::"commit"::response{ input.no_verify: true }
                   };"#,
                None,
            ),
            (
                "a temporal response predicate over the group is refused",
                vec![git()],
                r#"forbid (principal, action == Tool::git::Action::"push", resource)
                   when temporal { formerly within 1h Tool::git::Action::"*"::response{} };"#,
                Some(GROUP_PREDICATE),
            ),
            (
                "a temporal request predicate over the group is refused",
                vec![git()],
                r#"@id("after_any_git")
                   forbid (principal, action == Tool::git::Action::"push", resource)
                   when temporal { formerly within 1h Tool::git::Action::"*"::request{} };"#,
                Some(
                    r#"rule @id("after_any_git") (rule 1): a temporal predicate names the action group Tool::git::Action::"*""#,
                ),
            ),
            (
                "a temporal predicate over the group of a v2 grammar is refused",
                vec![at_version("git", 2)],
                r#"forbid (principal, action == Tool::git::v2::Action::"push", resource)
                   when temporal { formerly within 1h Tool::git::v2::Action::"*"::response{} };"#,
                Some(r#"names the action group Tool::git::v2::Action::"*""#),
            ),
            (
                "a group predicate under a negation is refused",
                vec![git()],
                r#"forbid (principal, action == Tool::git::Action::"push", resource)
                   unless temporal { !(formerly within 1h Tool::git::Action::"*"::response{}) };"#,
                Some(GROUP_PREDICATE),
            ),
            (
                "a group predicate inside a count is refused",
                vec![git()],
                r#"forbid (principal, action == Tool::git::Action::"push", resource)
                   when temporal {
                       exists (total: Long). (
                           (count for (t: Timepoint). where (
                               formerly within 1h (Tool::git::Action::"*"::request{} && tp(t))
                           )) == total && total >= 3
                       )
                   };"#,
                Some(GROUP_PREDICATE),
            ),
            (
                "a group predicate on the right of since is refused",
                vec![git()],
                r#"forbid (principal, action == Tool::git::Action::"push", resource)
                   when temporal {
                       !Tool::git::Action::"status"::request{} since within 1h
                           Tool::git::Action::"*"::response{}
                   };"#,
                Some(GROUP_PREDICATE),
            ),
            (
                "a group predicate on the left of since is refused",
                vec![git()],
                r#"forbid (principal, action == Tool::git::Action::"push", resource)
                   when temporal {
                       !Tool::git::Action::"*"::request{} since within 1h
                           Tool::git::Action::"status"::response{}
                   };"#,
                Some(GROUP_PREDICATE),
            ),
            (
                "a group predicate under previous is refused",
                vec![git()],
                r#"forbid (principal, action == Tool::git::Action::"push", resource)
                   when temporal { previous within 1h Tool::git::Action::"*"::response{} };"#,
                Some(GROUP_PREDICATE),
            ),
            (
                "a rule scoped to the group with a temporal predicate over a member loads",
                vec![git(), cargo()],
                r#"forbid (principal, action in Tool::git::Action::"*", resource)
                   unless temporal {
                       formerly within 10m Tool::cargo::Action::"test"::response{ output.status: 0 }
                   };"#,
                None,
            ),
            (
                "a rule scoped to the group with no temporal clause loads",
                vec![git()],
                r#"forbid (principal, action in Tool::git::Action::"*", resource);"#,
                None,
            ),
        ];
        let mut failures = Vec::new();
        for (name, grammars, source, refused) in cases {
            match (load(source, &grammars, &[]), refused) {
                (Ok(()), None) => {}
                (Err(error), Some(expected)) if error.contains(expected) => {}
                (Ok(()), Some(_)) => {
                    failures.push(format!("{name}: loads, but expected a refusal"))
                }
                (Err(error), _) => failures.push(format!("{name}: {error}")),
            }
        }

        assert!(failures.is_empty(), "\n{}", failures.join("\n"));
    }

    #[test]
    fn a_grammar_with_many_actions_declares_no_type_per_action_and_loads() {
        const ACTIONS: usize = 200;
        let mut text =
            String::from("name = \"many\"\nprogram = \"many\"\nformat = 1\nversion = 1\n");
        for index in 0..ACTIONS {
            let _ = write!(
                text,
                "[shell.op_{index}]\nusage = \"many op-{index} [options]\"\n\
                 options.force = {{ flag = \"--force\" }}\n"
            );
        }
        let grammar = Grammar::parse(&text).expect("the generated grammar loads");
        let fragment = grammar.schema();
        let types: Vec<&str> = fragment
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("type "))
            .collect();
        let last = ACTIONS - 1;
        let source = format!(
            "permit (principal, action in Tool::many::Action::\"*\", resource);\n\
             forbid (principal, action == Tool::many::Action::\"op_{last}\", resource)\n\
             when {{ context.input.force }}\n\
             unless temporal {{\n\
                 formerly within 1h Tool::many::Action::\"op_0\"::response{{ input.force: false }}\n\
             }};\n"
        );

        assert_eq!(types, ["type Output = { status: Long };"]);
        assert_eq!(load(&source, std::slice::from_ref(&grammar), &[]), Ok(()));
    }

    #[test]
    fn every_action_of_a_grammar_is_in_its_group_and_unmodeled_is_not() {
        let grammar = valid("git-push-commit-status");
        let schema = grammar_action_schema(std::slice::from_ref(&grammar), &[])
            .expect("the schema composes");
        let entities = schema
            .cedar
            .action_entities()
            .expect("the action entities build");
        let group: cedar_policy::EntityUid = r#"Tool::git_push_commit_status::Action::"*""#
            .parse()
            .expect("the group parses");
        let mut members = Vec::new();
        for action in ["commit", "push", "status", UNMODELED_ACTION] {
            let uid: cedar_policy::EntityUid =
                format!(r#"Tool::git_push_commit_status::Action::"{action}""#)
                    .parse()
                    .expect("the action parses");
            let ancestors: Vec<_> = entities
                .ancestors(&uid)
                .expect("the action exists")
                .collect();
            if ancestors.contains(&&group) {
                members.push(action);
            }
        }

        assert_eq!(members, ["commit", "push", "status"]);
    }

    #[test]
    fn two_tools_of_an_mcp_server_labelled_tool_are_two_input_families() {
        const TOOLS: &str = r#"{"result": {"tools": [
            {"name": "read", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}},
            {"name": "write", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}}
        ]}}"#;
        let mcp = generate_mcp_schema("Tool", TOOLS).expect("the MCP schema generates");
        let source = r#"forbid (principal, action in [Tool::Action::"read", Tool::Action::"write"], resource)
                        when { context.input.path == "/etc/passwd" };"#;
        let error = load(source, &[valid("git")], std::slice::from_ref(&mcp))
            .expect_err("a rule over two MCP tools that reads their input is refused");

        assert!(
            error.contains("under actions of more than one family"),
            "{error}"
        );
    }

    #[test]
    fn a_group_predicate_is_refused_with_the_rule_the_group_and_the_reason() {
        let source = r#"@id("push_after_any_git")
            forbid (principal, action == Tool::git::Action::"push", resource)
            when temporal { formerly within 1h Tool::git::Action::"*"::response{} };"#;

        let error = validate_with_grammars(source, &[valid("git")], &[], &Operator::unanchored())
            .expect_err("a group predicate is refused");

        assert!(
            matches!(&error, PolicyError::UnsupportedClause(_)),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            "policy uses an unsupported clause: rule @id(\"push_after_any_git\") (rule 1): a \
             temporal predicate names the action group Tool::git::Action::\"*\"; the history \
             records each member action and never the group, so the predicate cannot match; \
             write one predicate for each member action"
        );
    }

    #[test]
    fn a_rule_that_names_one_group_twice_has_one_finding() {
        let source = r#"forbid (principal, action == Tool::git::Action::"push", resource)
            when temporal { formerly within 1h Tool::git::Action::"*"::response{} }
            when temporal { formerly within 1h Tool::git::Action::"*"::request{} };"#;

        let error = load(source, &[valid("git")], &[]).expect_err("a group predicate is refused");

        assert_eq!(error.matches(GROUP_PREDICATE).count(), 1, "{error}");
    }

    #[test]
    fn two_grammars_with_one_namespace_do_not_compose() {
        let grammars = [valid("git"), valid("git")];

        let error = grammar_action_schema(&grammars, &[])
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default();

        assert!(
            error.contains("duplicate namespace id: `Tool::git`"),
            "{error}"
        );
    }

    #[test]
    fn the_two_git_grammars_have_distinct_namespaces() {
        let grammars = [valid("git"), valid("git-push-commit-status")];

        assert!(grammar_action_schema(&grammars, &[]).is_ok());
    }

    #[test]
    fn version_one_has_no_suffix_and_a_later_version_names_itself() {
        assert_eq!(valid("git").namespace(), "Tool::git");
        assert_eq!(at_version("git", 2).namespace(), "Tool::git::v2");
        assert_eq!(at_version("git", 13).namespace(), "Tool::git::v13");
    }

    #[test]
    fn a_boolean_option_types_as_bool_and_an_optional_next_option_as_string() {
        let path = Path::new(GRAMMARS)
            .join("corpus")
            .join("value-modes.grammar.toml");
        let schema = Grammar::load(&path)
            .expect("the fixture grammar loads")
            .schema();

        assert!(schema.contains(r#""dry_run": Bool"#), "{schema}");
        assert!(schema.contains(r#""debug": Bool"#), "{schema}");
        assert!(schema.contains(r#""tag"?: String"#), "{schema}");
        assert!(schema.contains(r#""bin"?: String"#), "{schema}");
    }
}
