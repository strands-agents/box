//! A rule's path, host, request path, and resource uri literals are judged at load against the spelling a decision
//! reads.

use std::path::PathBuf;

use policy::{
    ApprovedPath, FsOperation, GovernedBox, Operator, PathResolver, Policy, PolicyEngine,
    PolicyError, PolicyStagingError, PolicyWarning, Principal, Request,
};

struct Home {
    directory: tempfile::TempDir,
    canonical: PathBuf,
}

impl Home {
    fn new() -> Self {
        let directory = tempfile::tempdir().expect("an operator home");
        let canonical = directory.path().canonicalize().expect("a canonical home");
        std::fs::create_dir_all(canonical.join("project")).expect("a project directory");
        std::fs::write(canonical.join("project/secrets.env"), "s").expect("a secret");
        std::fs::write(canonical.join("project/notes.md"), "n").expect("a note");
        Self {
            directory,
            canonical,
        }
    }

    fn operator(&self) -> Operator {
        Operator::unanchored().anchored_at(&self.canonical)
    }

    fn approved(&self, relative: &str) -> ApprovedPath {
        PathResolver::over([self.canonical.clone()])
            .expect("an absolute root")
            .reporting_under(self.canonical.clone())
            .approve_host(&self.canonical.join(relative))
            .expect("a path under the home")
    }

    fn history(&self, name: &str) -> PathBuf {
        self.directory.path().join(format!("{name}.redb"))
    }

    fn open(&self, name: &str, text: &str) -> Result<PolicyEngine, PolicyStagingError> {
        PolicyEngine::open_staged(&self.operator(), vec![source(text)], &self.history(name))
    }
}

fn source(text: &str) -> Policy {
    Policy {
        origin: PathBuf::from("spelling.dw"),
        text: text.to_string(),
    }
}

fn refusal(result: Result<PolicyEngine, PolicyStagingError>) -> String {
    match result {
        Ok(_) => panic!("the inert literal must refuse the load"),
        Err(PolicyStagingError::Policy(PolicyError::Spelling(reason))) => reason,
        Err(other) => panic!("expected a spelling refusal, got {other}"),
    }
}

fn schema_refusal(result: Result<PolicyEngine, PolicyStagingError>) -> String {
    match result {
        Ok(_) => panic!("an attribute the schema does not declare must refuse the load"),
        Err(PolicyStagingError::Policy(PolicyError::Schema(reason))) => reason,
        Err(other) => panic!("expected a schema refusal, got {other}"),
    }
}

fn family_refusal(result: Result<PolicyEngine, PolicyStagingError>) -> String {
    match result {
        Ok(_) => panic!("a read of the input without one action family must refuse the load"),
        Err(PolicyStagingError::Policy(PolicyError::InputAcrossFamilies(reason))) => reason,
        Err(other) => panic!("expected an action-family refusal, got {other}"),
    }
}

fn reads(engine: &PolicyEngine, path: &ApprovedPath) -> bool {
    engine
        .decide(
            &GovernedBox::assigned("spelling"),
            &Principal::agent(),
            &Request::Fs {
                path,
                operation: FsOperation::ReadContent,
            },
        )
        .0
        .is_allow()
}

fn connects(engine: &PolicyEngine, host: &str) -> bool {
    engine
        .decide(
            &GovernedBox::assigned("spelling"),
            &Principal::agent(),
            &Request::Connect {
                host,
                ip: None,
                port: 443,
                enrichment: policy::EnrichmentFacts::none(),
            },
        )
        .0
        .is_allow()
}

fn connects_to(engine: &PolicyEngine, address: &str) -> bool {
    engine
        .decide(
            &GovernedBox::assigned("spelling"),
            &Principal::agent(),
            &Request::Connect {
                host: "metadata.example",
                ip: Some(address.parse().expect("an address")),
                port: 443,
                enrichment: policy::EnrichmentFacts::none(),
            },
        )
        .0
        .is_allow()
}

fn spawns(engine: &PolicyEngine, program: &str) -> bool {
    engine
        .decide(
            &GovernedBox::assigned("spelling"),
            &Principal::agent(),
            &Request::ShellSpawn {
                command: "curl https://example.com",
                program,
                program_path: "/usr/bin/curl",
                credential_reads: &[],
                args: &["https://example.com".to_string()],
                cwd: "/workspace",
            },
        )
        .0
        .is_allow()
}

const READ_ALL: &str =
    r#"permit(principal == Box::Agent::"self", action == Box::Action::"fs:read", resource);"#;

#[test]
fn an_absolute_path_under_the_home_is_refused_and_its_home_relative_form_forbids() {
    let home = Home::new();
    let absolute = format!(
        r#"{READ_ALL}
        @id("no_secrets")
        forbid(principal, action == Box::Action::"fs:read", resource)
        when {{ context.input.path == "{}" }};"#,
        home.canonical.join("project/secrets.env").display()
    );
    let reason = refusal(home.open("absolute", &absolute));
    assert!(reason.contains("rule @id(\"no_secrets\")"), "{reason}");
    assert!(
        reason.contains("write \"~/project/secrets.env\""),
        "{reason}"
    );

    let control = format!(
        r#"{READ_ALL}
        forbid(principal, action == Box::Action::"fs:read", resource)
        when {{ context.input.path == "~/project/secrets.env" }};"#
    );
    let engine = home.open("tilde", &control).expect("the ~ spelling loads");
    assert!(!reads(&engine, &home.approved("project/secrets.env")));
    assert!(reads(&engine, &home.approved("project/notes.md")));
}

const EVERY_FS_ACTION: &str = r#"action in [
            Box::Action::"fs:read", Box::Action::"fs:write",
            Box::Action::"fs:delete", Box::Action::"fs:move"
        ]"#;

#[test]
fn a_forbid_over_every_filesystem_action_is_judged_too() {
    let home = Home::new();
    let absolute = format!(
        r#"{READ_ALL}
        forbid(principal, {EVERY_FS_ACTION}, resource)
        when {{ context.input.path == "{}" }};"#,
        home.canonical.join("project/secrets.env").display()
    );
    let reason = refusal(home.open("broad-absolute", &absolute));
    assert!(
        reason.contains("write \"~/project/secrets.env\""),
        "{reason}"
    );

    let control = format!(
        r#"{READ_ALL}
        forbid(principal, {EVERY_FS_ACTION}, resource)
        when {{ context.input.path == "~/project/secrets.env" }};"#
    );
    let engine = home
        .open("broad-tilde", &control)
        .expect("the ~ spelling loads");
    assert!(!reads(&engine, &home.approved("project/secrets.env")));
    assert!(reads(&engine, &home.approved("project/notes.md")));
}

#[test]
fn a_path_rule_over_every_action_is_refused_at_open() {
    let home = Home::new();
    let macro_read = format!(
        r#"{READ_ALL}
        def cedar is_secret(?path) {{ ?path like "*/secrets.env" }};
        @id("macro")
        forbid(principal, action, resource)
        when {{ is_secret(context.input.path) }};"#
    );
    let reason = family_refusal(home.open("macro", &macro_read));
    assert!(
        reason.contains("rule @id(\"macro\") reads context.input.path and constrains no action"),
        "{reason}"
    );
    let broad = format!(
        r#"{READ_ALL}
        @id("broad")
        forbid(principal, action, resource)
        when {{ context has input && context.input has path
            && context.input.path == "~/project/secrets.env" }};"#
    );
    let reason = family_refusal(home.open("broad", &broad));
    assert!(
        reason.contains("rule @id(\"broad\") reads context.input.path and constrains no action"),
        "{reason}"
    );
}

#[test]
fn a_spelling_refusal_survives_staging_classification() {
    let home = Home::new();
    let per_tool = r#"permit(principal, action == alpha::Action::"read", resource);"#;
    let absolute = format!(
        r#"{per_tool}
        {READ_ALL}
        forbid(principal, action == Box::Action::"fs:read", resource)
        when {{ context.input.path == "{}" }};"#,
        home.canonical.join("project/secrets.env").display()
    );
    let reason = refusal(home.open("classified-absolute", &absolute));
    assert!(
        reason.contains("write \"~/project/secrets.env\""),
        "{reason}"
    );

    let control = format!(
        r#"{per_tool}
        {READ_ALL}
        forbid(principal, action == Box::Action::"fs:read", resource)
        when {{ context.input.path == "~/project/secrets.env" }};"#
    );
    let engine = home
        .open("classified-tilde", &control)
        .expect("the ~ spelling stages while the tool schema is pending");
    assert!(!reads(&engine, &home.approved("project/secrets.env")));
    assert!(reads(&engine, &home.approved("project/notes.md")));
}

#[test]
fn a_trailing_slash_is_refused_and_the_bare_directory_matches() {
    let home = Home::new();
    let reason = refusal(home.open(
        "trailing",
        r#"permit(principal, action == Box::Action::"fs:read", resource)
        when { context.input.path == "~/project/" };"#,
    ));
    assert!(reason.contains("write \"~/project\""), "{reason}");

    let engine = home
        .open(
            "directory",
            r#"permit(principal, action == Box::Action::"fs:read", resource)
            when { context.input.path == "~/project" };"#,
        )
        .expect("the bare directory loads");
    assert!(reads(&engine, &home.approved("project")));
    assert!(!reads(&engine, &home.approved("project/notes.md")));
}

#[test]
fn a_program_spelled_as_a_path_warns_because_it_matches_only_that_spelling() {
    let home = Home::new();
    let engine = home
        .open(
            "program-path",
            r#"@id("full_path")
            permit(principal, action == Box::Action::"shell:spawn", resource)
            when { context.input.program == "/usr/bin/curl" };"#,
        )
        .expect("a program path loads with a warning");
    let [warning] = engine.warnings() else {
        panic!("exactly one warning, got {:?}", engine.warnings());
    };
    assert!(
        matches!(warning, PolicyWarning::ProgramSpelledAsPath { rule, .. } if rule == "rule @id(\"full_path\")"),
        "{warning:?}"
    );
    assert!(
        spawns(&engine, "/usr/bin/curl"),
        "the spelled invocation matches"
    );
    assert!(
        !spawns(&engine, "curl"),
        "and the bare invocation slips past it"
    );

    let engine = home
        .open(
            "program",
            r#"permit(principal, action == Box::Action::"shell:spawn", resource)
            when { context.input.program == "curl" };"#,
        )
        .expect("the bare name loads");
    assert!(engine.warnings().is_empty());
    assert!(spawns(&engine, "curl"));
    assert!(!spawns(&engine, "wget"));
}

/// `program` is the first word after expansion, so a `forbid` on it alone misses a path spelling of
/// the same program; the rule the warning advises also compares `program_path`.
#[test]
fn a_spawn_forbid_on_program_alone_warns_and_the_program_path_form_forbids_every_spelling() {
    const SPAWN_ALL: &str = r#"permit(principal == Box::Agent::"self", action == Box::Action::"shell:spawn", resource);"#;
    let home = Home::new();
    let engine = home
        .open(
            "spawn-forbid-program",
            &format!(
                r#"{SPAWN_ALL}
                @id("no_curl")
                forbid(principal, action == Box::Action::"shell:spawn", resource)
                when {{ context.input.program == "curl" }};"#
            ),
        )
        .expect("a forbid on the program alone loads with a warning");
    assert_eq!(
        engine.warnings(),
        [PolicyWarning::SpawnForbidOnProgramAlone {
            rule: "rule @id(\"no_curl\")".to_string()
        }]
    );
    assert_eq!(engine.warnings()[0].code().as_str(), "P0105");
    assert!(!spawns(&engine, "curl"), "the bare name is forbidden");
    assert!(
        spawns(&engine, "/usr/bin/curl"),
        "and the path spelling of the same program slips past the rule"
    );

    let engine = home
        .open(
            "spawn-forbid-program-path",
            &format!(
                r#"{SPAWN_ALL}
                @id("no_curl")
                forbid(principal, action == Box::Action::"shell:spawn", resource)
                when {{ context.input.program == "curl" || context.input.program_path like "*/curl" }};"#
            ),
        )
        .expect("a forbid on the program and its resolved file loads");
    assert!(engine.warnings().is_empty(), "{:?}", engine.warnings());
    assert!(!spawns(&engine, "curl"));
    assert!(!spawns(&engine, "/usr/bin/curl"));
}

/// The rule the warning advises names the program by its bare name, by a typed path, and by its
/// resolved file, so it holds however the program is spelled, wherever it is installed, and when the
/// name is a link to a file with another name.
#[test]
fn a_spawn_forbid_on_the_name_or_the_resolved_file_denies_every_spelling_and_install() {
    let home = Home::new();
    let engine = home
        .open(
            "spawn-forbid-name-or-file",
            r#"permit(principal == Box::Agent::"self", action == Box::Action::"shell:spawn", resource);
            @id("no_git")
            forbid(principal, action == Box::Action::"shell:spawn", resource)
            when {
              context.input.program == "git" || context.input.program like "*/git" ||
              context.input.program_path like "*/git"
            };"#,
        )
        .expect("the advised rule loads");
    assert!(engine.warnings().is_empty(), "{:?}", engine.warnings());
    let spawns = |program: &str, program_path: &str| {
        engine
            .decide(
                &GovernedBox::assigned("spelling"),
                &Principal::agent(),
                &Request::ShellSpawn {
                    command: program,
                    program,
                    program_path,
                    credential_reads: &[],
                    args: &[],
                    cwd: "/workspace",
                },
            )
            .0
            .is_allow()
    };
    for (program, program_path) in [
        ("git", "/usr/bin/git"),
        ("/usr/bin/git", "/usr/bin/git"),
        ("git", "/opt/homebrew/Cellar/git/2.47.1/bin/git"),
        (
            "/opt/homebrew/bin/git",
            "/opt/homebrew/Cellar/git/2.47.1/bin/git",
        ),
        ("git", "/nix/store/abc-git-2.47.1/bin/git"),
        ("/usr/local/bin/git", "/usr/local/lib/git/git-cli.js"),
        ("g", "/usr/bin/git"),
    ] {
        assert!(
            !spawns(program, program_path),
            "{program} resolved to {program_path} must be forbidden"
        );
    }
    assert!(
        spawns("gh", "/usr/bin/gh"),
        "another program is left to the permit"
    );
}

/// `shell:exec` carries no `program_path`, so the comparison the warning advises reads it behind a
/// `has` guard, and the rule loads under a scope that names both actions and under `shell:spawn`.
#[test]
fn the_comparison_the_spawn_warning_advises_loads_over_both_shell_actions() {
    const BOTH: &str = r#"action in [Box::Action::"shell:exec", Box::Action::"shell:spawn"]"#;
    let home = Home::new();
    let engine = home
        .open(
            "spawn-forbid-both-actions",
            &format!(
                r#"@id("no_git")
                forbid(principal, {BOTH}, resource)
                when {{ context.input.program == "git" }};"#
            ),
        )
        .expect("a forbid on the program alone loads with a warning");
    assert_eq!(
        engine.warnings(),
        [PolicyWarning::SpawnForbidOnProgramAlone {
            rule: "rule @id(\"no_git\")".to_string()
        }]
    );
    assert!(
        engine.warnings()[0].to_string().contains(
            "context.input.program == \"git\" || context.input.program like \"*/git\" || \
             (context.input has program_path && context.input.program_path like \"*/git\")"
        ),
        "{}",
        engine.warnings()[0]
    );

    for (name, scope) in [
        ("both", BOTH),
        ("spawn", r#"action == Box::Action::"shell:spawn""#),
    ] {
        let engine = home
            .open(
                &format!("spawn-forbid-guarded-{name}"),
                &format!(
                    r#"@id("no_git")
                    forbid(principal, {scope}, resource)
                    when {{
                      context.input.program == "git" || context.input.program like "*/git" ||
                      (context.input has program_path && context.input.program_path like "*/git")
                    }};"#
                ),
            )
            .unwrap_or_else(|error| panic!("{name}: the guarded rule must load: {error}"));
        assert!(
            engine.warnings().is_empty(),
            "{name}: {:?}",
            engine.warnings()
        );
    }
}

/// The load lowers an `unless` body and a `!=` to a negated `when`. A `program` comparison the rule
/// negates only narrows what the rule exempts, so it earns no warning. A second negation restores
/// the comparison, and so does one beside it in a plain `when`.
#[test]
fn a_spawn_forbid_counts_a_program_comparison_by_the_parity_of_its_negations() {
    let home = Home::new();
    for (index, (clauses, warns)) in [
        (r#"when { context.input.program == "git" }"#, true),
        (r#"unless { context.input.program == "git" }"#, false),
        (r#"when { context.input.program != "git" }"#, false),
        (r#"when { !(context.input.program == "git") }"#, false),
        (r#"when { !(!(context.input.program == "git")) }"#, true),
        (r#"when { !(!(!(context.input.program == "git"))) }"#, false),
        (r#"unless { context.input.program != "git" }"#, true),
        (r#"unless { !(context.input.program == "git") }"#, true),
        (
            r#"when { context.input.program == "git" || context.input.program like "*/git" }"#,
            false,
        ),
        (
            r#"when { context.input.program == "git" && !(context.input.program like "*git") }"#,
            true,
        ),
        (
            r#"when { context.input.program like "g*" } unless { context.input.program == "gh" }"#,
            true,
        ),
    ]
    .iter()
    .enumerate()
    {
        let engine = home
            .open(
                &format!("spawn-forbid-negated-{index}"),
                &format!(
                    r#"@id("no_git")
                    forbid(principal, action == Box::Action::"shell:spawn", resource)
                    {clauses};"#
                ),
            )
            .unwrap_or_else(|error| panic!("{clauses} must load: {error}"));
        let warned = matches!(
            engine.warnings(),
            [PolicyWarning::SpawnForbidOnProgramAlone { .. }]
        );
        assert_eq!(warned, *warns, "{clauses}: {:?}", engine.warnings());
        assert!(
            engine.warnings().len() <= 1,
            "{clauses}: {:?}",
            engine.warnings()
        );
    }
}

/// A history clause does not change the judgement: the condition still names `program` alone.
#[test]
fn a_spawn_forbid_with_a_history_clause_warns_on_program_alone_too() {
    let home = Home::new();
    let engine = home
        .open(
            "spawn-forbid-history",
            r#"@id("cap_git_commits")
            forbid (principal, action == Box::Action::"shell:spawn", resource)
            when { context.input.program == "git" && context.input has arg1 && context.input.arg1 == "commit" }
            when temporal {
              exists (n: Long). (
                (count for (t: Timepoint). where (
                  formerly within 3600s (
                    Box::Action::"shell:spawn"::request{ input.program: "git", input.arg1: "commit" } && tp(t)
                  )
                )) == n
                && n > 5
              )
            };"#,
        )
        .expect("the cap loads with a warning");
    assert_eq!(
        engine.warnings(),
        [PolicyWarning::SpawnForbidOnProgramAlone {
            rule: "rule @id(\"cap_git_commits\")".to_string()
        }]
    );
}

#[test]
fn a_pattern_over_a_sibling_of_the_home_loads_without_a_finding() {
    let home = Home::new();
    let engine = home
        .open(
            "sibling",
            &format!(
                r#"forbid(principal, action == Box::Action::"fs:read", resource)
                when {{ context.input.path like "{}-other/*" }};"#,
                home.canonical.display()
            ),
        )
        .expect("a sibling of the home is a canonical spelling");
    assert!(engine.warnings().is_empty());
}

#[test]
fn a_pattern_naming_the_home_after_a_wildcard_warns_and_loads() {
    let home = Home::new();
    let engine = home
        .open(
            "wildcard",
            &format!(
                r#"@id("later_home")
                permit(principal, action == Box::Action::"fs:read", resource)
                when {{ context.input.path like "*{}/project/*" }};"#,
                home.canonical.display()
            ),
        )
        .expect("an uncertain pattern loads");
    let [warning] = engine.warnings() else {
        panic!("exactly one warning, got {:?}", engine.warnings());
    };
    assert!(
        matches!(warning, PolicyWarning::HomeAfterWildcard { rule, .. } if rule == "rule @id(\"later_home\")"),
        "{warning:?}"
    );
}

#[test]
fn an_absolute_path_outside_the_home_loads_without_a_finding() {
    let home = Home::new();
    let engine = home
        .open(
            "outside",
            r#"forbid(principal, action == Box::Action::"fs:read", resource)
            when { context.input.path == "/etc/hosts" };"#,
        )
        .expect("a path outside the home is a canonical spelling");
    assert!(engine.warnings().is_empty());
}

#[test]
fn an_unanchored_operator_judges_no_literal_against_a_home() {
    let home = Home::new();
    let absolute = format!(
        r#"permit(principal, action == Box::Action::"fs:read", resource)
        when {{ context.input.path == "{}" }};"#,
        home.canonical.join("project/notes.md").display()
    );
    PolicyEngine::open(vec![source(&absolute)], &home.history("unanchored"))
        .expect("without a home there is nothing to judge the literal against");
    assert!(
        PolicyEngine::validate(&Operator::unanchored(), &[source(&absolute)]).is_ok(),
        "validate agrees with open"
    );
    assert!(
        PolicyEngine::validate(&home.operator(), &[source(&absolute)]).is_err(),
        "and refuses once the operator is anchored"
    );
}

fn requests(engine: &PolicyEngine, path: &str) -> bool {
    engine
        .decide(
            &GovernedBox::assigned("spelling"),
            &Principal::agent(),
            &Request::Http {
                host: "api.example.test",
                port: 443,
                method: "GET",
                path,
                body_bytes: 0,
                intercepted: true,
                websocket: false,
                body: policy::BodyContent::Unread,
                enrichment: policy::EnrichmentFacts::none(),
            },
        )
        .0
        .is_allow()
}

const REQUEST_ALL: &str =
    r#"permit(principal == Box::Agent::"self", action == Box::Action::"http:request", resource);"#;

#[test]
fn a_filesystem_path_rule_stays_off_an_http_request_with_the_same_path() {
    let home = Home::new();
    let across = format!(
        r#"{READ_ALL}
        {REQUEST_ALL}
        forbid(principal, action in [Box::Action::"fs:read", Box::Action::"http:request"], resource)
        when {{ context.input.path like "*/secrets.env" }};"#
    );
    let reason = family_refusal(home.open("across", &across));
    assert!(
        reason.contains("write one rule for each family: [Box::Action::\"fs:read\"] and [Box::Action::\"http:request\"]"),
        "{reason}"
    );

    let filesystem = format!(
        r#"{READ_ALL}
        {REQUEST_ALL}
        forbid(principal, {EVERY_FS_ACTION}, resource)
        when {{ context.input.path like "*/secrets.env" }};"#
    );
    let engine = home
        .open("filesystem", &filesystem)
        .expect("the filesystem forbid loads");
    assert!(!reads(&engine, &home.approved("project/secrets.env")));
    assert!(reads(&engine, &home.approved("project/notes.md")));
    assert!(
        requests(&engine, "/v1/secrets.env"),
        "the filesystem rule leaves the request to the permit"
    );
    assert!(requests(&engine, "/v1/notes"));
}

/// A rule on a request path refuses an escape of each character that a path also holds as it is,
/// RFC 3986 `pchar` without `;`, and loads each other escape.
#[test]
fn a_request_path_rule_refuses_an_escape_only_of_a_character_a_path_holds_as_it_is() {
    let home = Home::new();
    let plain = "-._~!$&'()*+,=:@";
    let open = |name: &str, paths: &[String]| {
        home.open(
            name,
            &format!(
                r#"forbid(principal, action == Box::Action::"http:request", resource)
                when {{ {paths:?}.contains(context.input.path) }};"#
            ),
        )
    };
    for character in plain.chars().chain("aZ7".chars()) {
        let octet = u32::from(character);
        let reason = refusal(open("refused", &[format!("/a%{octet:02X}b")]));
        let write = format!("write \"/a{character}b\"");
        assert!(reason.contains(&write), "{reason}");
    }
    let others: Vec<String> = (0..=u8::MAX)
        .filter(|octet| !octet.is_ascii_alphanumeric() && !plain.as_bytes().contains(octet))
        .map(|octet| format!("/a%{octet:02X}b"))
        .collect();
    let engine = open("loads", &others).expect("each other escape loads");
    assert!(engine.warnings().is_empty());
}

/// Each shape that compares a request path, in a condition and in a history clause, names the
/// spelling to write.
#[test]
fn an_escaped_character_in_a_request_path_rule_is_refused_with_the_spelling_to_write() {
    let home = Home::new();
    for (index, (action, clause, write)) in [
        (
            "http:request",
            r#"when { context.input.path == "/%40team/v1%3a0/a%2Fb%20c" }"#,
            r#""/@team/v1:0/a%2Fb%20c""#,
        ),
        (
            "http:request",
            r#"when { context.input.path like "*/%40team/*/%2A\*%C3%A9" }"#,
            r#""*/@team/*/\*\*%C3%A9""#,
        ),
        (
            "websocket:connect",
            r#"unless { ["/live", "/%40live"].contains(context.input.path) }"#,
            r#""/@live""#,
        ),
        (
            "net:connect",
            r#"when temporal { formerly within 1h (
                Box::Action::"websocket:connect"::response{
                    input.host: "live.example.com", input.path: "/%40team" }) }"#,
            r#""/@team""#,
        ),
        (
            "net:connect",
            r#"when temporal { count_within(1h,
                Box::Action::"http:request"::request{ input.path: "/%40team" }) >= 5 }"#,
            r#""/@team""#,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let rule = |clause: &str| {
            format!(
                r#"@id("team") forbid(principal, action == Box::Action::"{action}", resource)
                {clause};"#
            )
        };
        let reason = refusal(home.open(&format!("escaped-{index}"), &rule(clause)));
        assert!(reason.contains(r#"rule @id("team")"#), "{clause}: {reason}");
        assert!(
            reason.contains(&format!("write {write}")),
            "{clause}: {reason}"
        );

        let plain = clause
            .replace("%40", "@")
            .replace("%3a", ":")
            .replace("%2A", r"\*");
        home.open(&format!("plain-{index}"), &rule(&plain))
            .unwrap_or_else(|error| panic!("{plain} must load: {error}"));
    }
}

/// A request method with a lower-case letter is refused where a rule compares it and where a
/// temporal clause names it in a request's own predicate, and the refusal says what to write. The
/// same rule in upper case loads.
#[test]
fn a_lower_case_request_method_is_refused_with_the_spelling_to_write() {
    let home = Home::new();
    for (index, (action, clause, write)) in [
        (
            "http:request",
            r#"when { context.input.method == "delete" }"#,
            r#""DELETE""#,
        ),
        (
            "websocket:connect",
            r#"when { context.input.method like "g*" }"#,
            r#""G*""#,
        ),
        (
            "http:request",
            r#"when { ["GET", "put"].contains(context.input.method) }"#,
            r#""PUT""#,
        ),
        (
            "net:connect",
            r#"when temporal { formerly within 1h (
                Box::Action::"http:request"::response{ input.method: "post" }) }"#,
            r#""POST""#,
        ),
        (
            "net:connect",
            r#"when temporal { count_within(1h,
                Box::Action::"websocket:connect"::request{ input.method: "Get" }) >= 5 }"#,
            r#""GET""#,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let rule = |clause: &str| {
            format!(
                r#"@id("by_method") forbid(principal, action == Box::Action::"{action}", resource)
                {clause};"#
            )
        };
        let reason = refusal(home.open(&format!("lower-{index}"), &rule(clause)));
        assert!(
            reason.contains(r#"rule @id("by_method")"#),
            "{clause}: {reason}"
        );
        assert!(
            reason.contains(&format!("a method is spelled in upper case; write {write}")),
            "{clause}: {reason}"
        );

        let upper = clause
            .replace("\"delete\"", "\"DELETE\"")
            .replace("\"g*\"", "\"G*\"")
            .replace("\"put\"", "\"PUT\"")
            .replace("\"post\"", "\"POST\"")
            .replace("\"Get\"", "\"GET\"");
        assert_ne!(upper, clause);
        home.open(&format!("upper-{index}"), &rule(&upper))
            .unwrap_or_else(|error| panic!("{upper} must load: {error}"));
    }
}

/// A rule on a request method in upper case loads in each shape an operator writes it in.
#[test]
fn a_request_method_rule_in_upper_case_loads() {
    let home = Home::new();
    for (index, clause) in [
        r#"when { context.input.method == "DELETE" }"#,
        r#"when { context.input.method != "GET" }"#,
        r#"unless { ["GET", "HEAD"].contains(context.input.method) }"#,
        r#"when { context.input.method like "P*" }"#,
        r#"when { context.input.host == "api.example.com" && context.input.method == "POST" }"#,
    ]
    .into_iter()
    .enumerate()
    {
        let rule = format!(
            r#"@id("by_method") forbid(principal, action == Box::Action::"http:request", resource)
            {clause};"#
        );
        home.open(&format!("sound-{index}"), &rule)
            .unwrap_or_else(|error| panic!("{clause} must load: {error}"));
    }
}

/// The `method` of an `mcp:call` is the JSON-RPC method, so a rule and a temporal clause that name
/// one in lower case load.
#[test]
fn an_mcp_call_rule_on_a_lower_case_method_loads() {
    let home = Home::new();
    for (index, clause) in [
        r#"when { context.input.method == "tools/call" }"#,
        r#"when { context.input.method like "tools/*" }"#,
        r#"when temporal { formerly within 1h (
            Box::Action::"mcp:call"::request{ input.method: "prompts/list" }) }"#,
    ]
    .into_iter()
    .enumerate()
    {
        let rule = format!(
            r#"@id("by_method") forbid(principal, action == Box::Action::"mcp:call", resource)
            {clause};"#
        );
        home.open(&format!("mcp-{index}"), &rule)
            .unwrap_or_else(|error| panic!("{clause} must load: {error}"));
    }
}

/// A request path literal or pattern that no canonical request path matches is refused, and the
/// refusal says what to write.
#[test]
fn a_request_path_rule_that_no_request_can_match_is_refused() {
    let home = Home::new();
    let conditions = [
        (
            r#"== "/docs/Q3 forecast.xlsx""#,
            r#"write "/docs/Q3%20forecast.xlsx""#,
        ),
        (r#"like "/wiki/Zürich/*""#, r#"write "/wiki/Z%C3%BCrich/*""#),
        (r#"like "*/a|b\*""#, r#"write "*/a%7Cb\*""#),
        (r#"like "*/caf%c3%a9/*""#, r#"write "*/caf%C3%A9/*""#),
        (r#"== "/projects/a%2fb""#, r#"write "/projects/a%2Fb""#),
        (r#"like "/%7Eadmin/*""#, r#"write "/~admin/*""#),
        (r#"like "/sale/100%/*""#, r#"write "/sale/100%25/*""#),
        (r#"== "/api/../admin""#, r#"write "/admin""#),
        (r#"== "/api/%2E%2e/admin/.""#, r#"write "/admin/""#),
        (r#"like "/api/./*""#, r#"no "." or ".." segment"#),
        (r#"like "*/..""#, r#"no "." or ".." segment"#),
        (r#"== "/export?format=csv""#, "no query or fragment"),
        (r#"like "*#top""#, "no query or fragment"),
        (r#"like "admin/*""#, r#"starts with "/""#),
        (
            r#"like "https://files.example.com/admin/*""#,
            r#"starts with "/""#,
        ),
        (r#"== """#, r#"starts with "/""#),
        (r#"like """#, r#"starts with "/""#),
        (r#"like "/caf%c3*""#, r#"write "/caf%C3*""#),
        (r#"== "/a//b/../c""#, "write the path they resolve to"),
    ];
    for (index, (comparison, advice)) in conditions.into_iter().enumerate() {
        let reason = refusal(home.open(
            &format!("inert-{index}"),
            &format!(
                r#"@id("files") forbid(principal, action == Box::Action::"http:request", resource)
                when {{ context.input.path {comparison} }};"#
            ),
        ));
        assert!(
            reason.contains(r#"rule @id("files")"#) && reason.contains(advice),
            "{comparison}: {reason}"
        );
    }

    let reason = refusal(home.open(
        "inert-history",
        r#"@id("files") forbid(principal, action == Box::Action::"net:connect", resource)
        when temporal { formerly within 1h (
            Box::Action::"http:request"::response{ input.path: "/docs/Q3 forecast.xlsx" }
        ) };"#,
    ));
    assert!(
        reason.contains(r#"write "/docs/Q3%20forecast.xlsx""#),
        "{reason}"
    );
}

/// A request path pattern loads when some canonical request path matches it, and so does the `*`
/// target of an `OPTIONS` request.
#[test]
fn a_request_path_rule_that_some_request_can_match_loads() {
    let home = Home::new();
    let conditions = [
        r#"== "*""#,
        r#"like "\**""#,
        r#"like "*""#,
        r#"like "*.png""#,
        r#"like "/..*""#,
        r#"like "*../notes""#,
        r#"like "/%*""#,
        r#"like "/caf%C*""#,
        r#"like "*0a""#,
        r#"== "/""#,
        r#"== "/a//b/""#,
        r#"== "/a%2Fb;c=1/%5C""#,
        r#"== "/my%20files/Z%C3%BCrich/@team:1""#,
    ];
    for (index, comparison) in conditions.into_iter().enumerate() {
        home.open(
            &format!("live-{index}"),
            &format!(
                r#"forbid(principal, action == Box::Action::"http:request", resource)
                when {{ context.input.path {comparison} }};"#
            ),
        )
        .unwrap_or_else(|error| panic!("{comparison} must load: {error}"));
    }
}

/// Another action's `path` names a file or a tool argument, where `%40` is three characters.
#[test]
fn an_escaped_character_in_a_path_that_is_no_request_path_loads() {
    let home = Home::new();
    for (index, rule) in [
        r#"forbid(principal, action == Box::Action::"fs:read", resource)
        when { context.input.path == "/srv/%40team" };"#,
        r#"forbid(principal, action == Box::Action::"fs:read", resource)
        when temporal { formerly within 1h (
            Box::Action::"fs:read"::response{ input.path: "/srv/%40team" }) };"#,
        r#"forbid(principal, action == Box::Action::"net:connect", resource)
        when temporal {
            formerly within 1h (exists (p: String). (
                Box::Action::"fs:read"::request{ input.path: p } && p == "~/notes"))
            && formerly within 1h (exists (p: String). (
                Box::Action::"http:request"::request{ input.path: p }))
        };"#,
    ]
    .iter()
    .enumerate()
    {
        home.open(&format!("file-{index}"), rule)
            .unwrap_or_else(|error| panic!("{rule} must load: {error}"));
    }
}

#[test]
fn a_cross_type_operation_comparison_loads_without_a_finding_and_never_matches() {
    // KNOWN GAP, pinned so it cannot change silently. Cedar permits `==` across entity
    // types, so an `fs:read` rule that compares `operation` with a `FsWriteOperation` value
    // is statically false: it loads, raises no finding, and never matches.
    let home = Home::new();
    let engine = home
        .open(
            "cross-type",
            r#"@id("cross_type")
            permit(principal, action == Box::Action::"fs:read", resource)
            when { context.input.operation == Box::FsWriteOperation::"write_content" };"#,
        )
        .expect("KNOWN GAP: a cross-type comparison loads");
    assert!(
        engine.warnings().is_empty(),
        "KNOWN GAP: no finding names the comparison; got {:?}",
        engine.warnings()
    );
    assert!(
        !reads(&engine, &home.approved("project/notes.md")),
        "the permit the author believes exists matches no read"
    );
}

#[test]
fn a_multi_word_program_literal_loads_without_a_finding_and_never_matches() {
    // KNOWN GAP, pinned so it cannot change silently. `program` carries one word, so a
    // literal with a space loads, raises no finding, and never matches.
    let home = Home::new();
    let engine = home
        .open(
            "multi-word",
            r#"@id("git_status")
            permit(principal, action == Box::Action::"shell:spawn", resource)
            when { context.input.program == "git status" };"#,
        )
        .expect("KNOWN GAP: a multi-word program literal loads");
    assert!(
        engine.warnings().is_empty(),
        "KNOWN GAP: no finding names the literal; got {:?}",
        engine.warnings()
    );
    let decision = engine
        .decide(
            &GovernedBox::assigned("spelling"),
            &Principal::agent(),
            &Request::ShellSpawn {
                command: "git status",
                program: "git",
                program_path: "/usr/bin/git",
                credential_reads: &[],
                args: &["status".to_string()],
                cwd: "/workspace",
            },
        )
        .0;
    assert!(
        !decision.is_allow(),
        "the permit the author believes exists matches no spawn: {decision:?}"
    );
}

const CONNECT_ALL: &str =
    r#"permit(principal == Box::Agent::"self", action == Box::Action::"net:connect", resource);"#;

#[test]
fn a_cased_host_literal_is_refused_and_its_lowercase_form_forbids_the_connect() {
    let home = Home::new();
    let cased = format!(
        r#"{CONNECT_ALL}
        @id("block_host")
        forbid(principal, action == Box::Action::"net:connect", resource)
        when {{ context.input.host == "API.Example.com" }};"#
    );
    let reason = refusal(home.open("cased-host", &cased));
    assert!(reason.contains("rule @id(\"block_host\")"), "{reason}");
    assert!(reason.contains("write \"api.example.com\""), "{reason}");

    let control = format!(
        r#"{CONNECT_ALL}
        forbid(principal, action == Box::Action::"net:connect", resource)
        when {{ context.input.host == "api.example.com" }};"#
    );
    let engine = home
        .open("lowercase-host", &control)
        .expect("the lowercase spelling loads");
    assert!(
        !connects(&engine, "api.example.com"),
        "the spelling the judge names must be the spelling that denies"
    );
    assert!(connects(&engine, "other.example.com"));
}

/// The gateway binds a host its parser accepts, so the judge refuses every other spelling and
/// refuses none of those.
#[test]
fn a_trailing_dot_and_an_internationalized_host_are_refused_and_punycode_loads() {
    let home = Home::new();
    let dotted = format!(
        r#"{CONNECT_ALL}
        forbid(principal, action == Box::Action::"net:connect", resource)
        when {{ context.input.host == "api.example.com." }};"#
    );
    let reason = refusal(home.open("dotted-host", &dotted));
    assert!(reason.contains("write \"api.example.com\""), "{reason}");

    let unicode = format!(
        r#"{CONNECT_ALL}
        forbid(principal, action == Box::Action::"net:connect", resource)
        when {{ context.input.host == "bücher.example" }};"#
    );
    let reason = refusal(home.open("idn-host", &unicode));
    assert!(reason.contains("punycode"), "{reason}");

    let ace = format!(
        r#"{CONNECT_ALL}
        forbid(principal, action == Box::Action::"net:connect", resource)
        when {{ context.input.host == "xn--bcher-kva.example" }};"#
    );
    let engine = home
        .open("punycode-host", &ace)
        .expect("the punycode spelling loads");
    assert!(!connects(&engine, "xn--bcher-kva.example"));
}

/// A destination address reads as `ip4` and `ip6`, so a rule that names the removed `ip` is
/// refused and the refusal names both replacements.
#[test]
fn a_rule_that_names_the_removed_address_attribute_is_refused_and_names_both_replacements() {
    let home = Home::new();
    let removed = format!(
        r#"{CONNECT_ALL}
        @id("block_metadata")
        forbid(principal, action == Box::Action::"net:connect", resource)
        when {{ context.input has ip && context.input.ip like "169.254.*" }};"#
    );
    let reason = schema_refusal(home.open("removed-ip", &removed));
    assert!(reason.contains("rule @id(\"block_metadata\")"), "{reason}");
    assert!(
        reason.contains("reads context.input.ip, which no action carries"),
        "{reason}"
    );
    assert!(reason.contains("context.input.ip4"), "{reason}");
    assert!(reason.contains("context.input.ip6"), "{reason}");
}

/// One `ip4` literal covers every IPv6 encoding that carries that address, and an `ip6` literal
/// of the IPv4 family is refused with the attribute that holds it.
#[test]
fn one_ipv4_literal_forbids_every_encoding_that_carries_it() {
    let home = Home::new();
    let wrong_family = format!(
        r#"{CONNECT_ALL}
        @id("block_metadata")
        forbid(principal, action == Box::Action::"net:connect", resource)
        when {{ context.input has ip6 && context.input.ip6 == "169.254.169.254" }};"#
    );
    let reason = refusal(home.open("wrong-family", &wrong_family));
    assert!(reason.contains("rule @id(\"block_metadata\")"), "{reason}");
    assert!(
        reason.contains("compare context.input.ip4 instead"),
        "{reason}"
    );

    let control = format!(
        r#"{CONNECT_ALL}
        forbid(principal, action == Box::Action::"net:connect", resource)
        when {{ context.input has ip4 && context.input.ip4 == "169.254.169.254" }};"#
    );
    let engine = home
        .open("dotted-address", &control)
        .expect("the dotted quad loads");
    for encoding in [
        "169.254.169.254",
        "64:ff9b::a9fe:a9fe",
        "::ffff:0:a9fe:a9fe",
        "::ffff:a9fe:a9fe",
        "2002:a9fe:a9fe::",
    ] {
        assert!(
            !connects_to(&engine, encoding),
            "one ip4 literal must deny {encoding}, which carries that address"
        );
    }
    assert!(connects_to(&engine, "203.0.113.7"));
}

/// A rule on the translator prefix itself could not be written before the split: the fold
/// replaced the wire form with the address it carried and discarded it.
#[test]
fn a_translator_prefix_rule_forbids_the_wire_form_and_leaves_the_address_it_carries() {
    let home = Home::new();
    let translator = format!(
        r#"{CONNECT_ALL}
        @id("no_nat64_translator")
        forbid(principal, action == Box::Action::"net:connect", resource)
        when {{ context.input has ip6 && context.input.ip6 like "64:ff9b::*" }};"#
    );
    let engine = home
        .open("translator-prefix", &translator)
        .expect("a wire-form pattern loads");

    for routed in ["64:ff9b::5db8:d822", "64:ff9b::a9fe:a9fe"] {
        assert!(
            !connects_to(&engine, routed),
            "{routed} routes through the translator"
        );
    }
    for direct in ["93.184.216.34", "2002:5db8:d822::", "64:ff9c::5db8:d822"] {
        assert!(
            connects_to(&engine, direct),
            "{direct} does not route through the translator"
        );
    }
}

#[test]
fn shell_working_directory_literals_use_the_operator_home_spelling() {
    let home = Home::new();
    for action in ["shell:exec", "shell:spawn"] {
        for (index, comparison) in [
            format!(
                r#"context.input.cwd == "{}/project""#,
                home.canonical.display()
            ),
            format!(
                r#""{}/project" == context.input.cwd"#,
                home.canonical.display()
            ),
            format!(
                r#"context.input.cwd like "{}/project/*""#,
                home.canonical.display()
            ),
            format!(
                r#"["{}/project"].contains(context.input.cwd)"#,
                home.canonical.display()
            ),
            format!(r#"context.input.cwd == "{}""#, home.canonical.display()),
        ]
        .iter()
        .enumerate()
        {
            let text = format!(
                r#"@id("protected_directory")
                forbid(principal, action == Box::Action::"{action}", resource)
                when {{ {comparison} }};"#
            );
            let name = format!("cwd-{action}-{index}");
            let reason = refusal(home.open(&name, &text));
            assert!(reason.contains("protected_directory"), "{reason}");
            assert!(reason.contains("context.input.cwd"), "{reason}");
            assert!(reason.contains("write \"~"), "{reason}");
            assert!(PolicyEngine::validate(&home.operator(), &[source(&text)]).is_err());
            assert!(
                !PolicyEngine::check(&home.operator(), &[source(&text)], true)
                    .errors()
                    .is_empty()
            );
        }
    }
}

#[test]
fn shell_working_directory_boundaries_remain_loadable() {
    let home = Home::new();
    for action in ["shell:exec", "shell:spawn"] {
        for (index, cwd) in [
            "~".to_string(),
            "~/project".to_string(),
            "/opt/project".to_string(),
            format!("{}-other/project", home.canonical.display()),
        ]
        .iter()
        .enumerate()
        {
            let text = format!(
                r#"permit(principal, action == Box::Action::"{action}", resource)
                when {{ context.input.cwd == "{cwd}" }};"#
            );
            let engine = home
                .open(&format!("cwd-valid-{action}-{index}"), &text)
                .expect("home-relative and outside-home directories load");
            assert!(engine.warnings().is_empty());
            let request = if action == "shell:exec" {
                Request::ShellExec {
                    command: "pwd",
                    program: "pwd",
                    args: &[],
                    cwd,
                }
            } else {
                Request::ShellSpawn {
                    command: "pwd",
                    program: "pwd",
                    program_path: "/usr/bin/pwd",
                    credential_reads: &[],
                    args: &[],
                    cwd,
                }
            };
            assert!(
                engine
                    .decide(
                        &GovernedBox::assigned("cwd-spelling"),
                        &Principal::agent(),
                        &request
                    )
                    .0
                    .is_allow()
            );
        }
        let text = format!(
            r#"permit(principal, action == Box::Action::"{action}", resource)
            when {{ context.input.cwd == "{}/project" }};"#,
            home.canonical.display()
        );
        PolicyEngine::open(
            vec![source(&text)],
            &home.history(&format!("cwd-unanchored-{action}")),
        )
        .expect("without an anchored home the absolute spelling remains valid");
        assert!(PolicyEngine::validate(&Operator::unanchored(), &[source(&text)]).is_ok());
    }
}

#[test]
fn shell_working_directory_patterns_receive_path_diagnostics() {
    let home = Home::new();
    for (index, comparison) in [
        r#"context.input.cwd == "~/project/""#,
        r#"context.input.cwd like "~/project/*/""#,
    ]
    .iter()
    .enumerate()
    {
        let text = format!(
            r#"forbid(principal, action in [Box::Action::"shell:exec", Box::Action::"shell:spawn"], resource)
            when {{ {comparison} }};"#
        );
        let reason = refusal(home.open(&format!("cwd-trailing-{index}"), &text));
        assert!(reason.contains("context.input.cwd"), "{reason}");
        assert!(reason.contains("without a trailing slash"), "{reason}");
    }
    let text = format!(
        r#"forbid(principal, action == Box::Action::"shell:spawn", resource)
        when {{ context.input.cwd like "*{}/project/*" }};"#,
        home.canonical.display()
    );
    let engine = home
        .open("cwd-wildcard", &text)
        .expect("an uncertain pattern warns");
    assert!(
        matches!(engine.warnings(), [PolicyWarning::HomeAfterWildcard { attribute, .. }] if attribute == "cwd")
    );
}

/// **A forbid spelled relative or with a dot segment can never match, so it is refused at open**,
/// and the anchored spelling of the same forbid denies the read it names.
#[test]
fn a_relative_or_dot_segment_forbid_is_refused_and_its_anchored_form_forbids() {
    let home = Home::new();
    for (name, guard) in [
        ("relative", r#"context.input.path == "secrets.env""#),
        ("relative-pattern", r#"context.input.path like "project/*""#),
        (
            "dot-segment",
            r#"context.input.path == "~/project/../project/secrets.env""#,
        ),
        ("doubled-slash", r#"context.input.path == "/etc//passwd""#),
    ] {
        let policy = format!(
            r#"{READ_ALL}
            @id("tripwire")
            forbid(principal, action == Box::Action::"fs:read", resource)
            when {{ {guard} }};"#
        );
        let reason = refusal(home.open(name, &policy));
        assert!(
            reason.contains("rule @id(\"tripwire\")"),
            "{name}: {reason}"
        );
    }

    let control = format!(
        r#"{READ_ALL}
        @id("tripwire")
        forbid(principal, action == Box::Action::"fs:read", resource)
        when {{ context.input.path == "~/project/secrets.env" }};"#
    );
    let engine = home
        .open("anchored", &control)
        .expect("the ~ spelling loads");
    assert!(!reads(&engine, &home.approved("project/secrets.env")));
    assert!(reads(&engine, &home.approved("project/notes.md")));
}

/// Every shape that wraps the attribute and the literal, or hands them to a set method, is the
/// comparison `==` is: an absolute home literal in it can never equal a reported path.
fn wrapped_comparisons(literal: &str) -> Vec<String> {
    vec![
        format!(r#"{{p: context.input.path}} == {{p: "{literal}"}}"#),
        format!(r#"[context.input.path] == ["{literal}"]"#),
        format!(r#"[context.input.path].contains("{literal}")"#),
        format!(r#"[context.input.path].containsAny(["{literal}"])"#),
        format!(r#"[context.input.path].containsAll(["{literal}"])"#),
        format!(r#"["{literal}"].containsAny([context.input.path])"#),
        format!(r#"["{literal}"].containsAll([context.input.path])"#),
        format!(r#"["{literal}", "~/other"].contains(context.input.path)"#),
    ]
}

#[test]
fn a_wrapped_or_set_method_comparison_of_an_absolute_home_path_is_refused() {
    let home = Home::new();
    let absolute = home.canonical.join("project/secrets.env");
    for (index, condition) in wrapped_comparisons(&absolute.display().to_string())
        .iter()
        .enumerate()
    {
        let text = format!(
            r#"{READ_ALL}
            @id("no_secrets")
            forbid(principal, action == Box::Action::"fs:read", resource)
            when {{ {condition} }};"#
        );
        let reason = refusal(home.open(&format!("wrapped-{index}"), &text));
        assert!(
            reason.contains("rule @id(\"no_secrets\")"),
            "{condition}: {reason}"
        );
        assert!(
            reason.contains("write \"~/project/secrets.env\""),
            "{condition}: {reason}"
        );
    }
}

#[test]
fn the_home_relative_spelling_of_a_wrapped_comparison_loads_and_forbids() {
    let home = Home::new();
    for (index, condition) in wrapped_comparisons("~/project/secrets.env")
        .iter()
        .enumerate()
    {
        let text = format!(
            r#"{READ_ALL}
            forbid(principal, action == Box::Action::"fs:read", resource)
            when {{ {condition} }};"#
        );
        let engine = home
            .open(&format!("wrapped-tilde-{index}"), &text)
            .unwrap_or_else(|error| panic!("{condition} must load: {error}"));
        assert!(
            !reads(&engine, &home.approved("project/secrets.env")),
            "{condition}"
        );
        assert!(
            reads(&engine, &home.approved("project/notes.md")),
            "{condition}"
        );
    }
}

fn unsupported_refusal(result: Result<PolicyEngine, PolicyStagingError>) -> String {
    match result {
        Ok(_) => panic!("a read the check cannot judge must refuse the load"),
        Err(PolicyStagingError::Policy(PolicyError::UnsupportedClause(reason))) => reason,
        Err(other) => panic!("expected an unsupported-clause refusal, got {other}"),
    }
}

/// The engine judges `!=` as the negation of `==`, so its literal is judged like `==`'s.
#[test]
fn a_not_equal_comparison_is_judged_as_the_negated_equality() {
    let home = Home::new();
    let absolute = home.canonical.join("project/secrets.env");
    let text = format!(
        r#"{READ_ALL}
        @id("only_secrets")
        forbid(principal, action == Box::Action::"fs:read", resource)
        when {{ context.input.path != "{}" }};"#,
        absolute.display()
    );
    let reason = refusal(home.open("not-equal-absolute", &text));
    assert!(
        reason.contains("write \"~/project/secrets.env\""),
        "{reason}"
    );

    let text = format!(
        r#"{READ_ALL}
        forbid(principal, action == Box::Action::"fs:read", resource)
        when {{ context.input.path != "~/project/secrets.env" }};"#
    );
    let engine = home
        .open("not-equal-tilde", &text)
        .unwrap_or_else(|error| panic!("the home-relative form must load: {error}"));
    assert!(reads(&engine, &home.approved("project/secrets.env")));
    assert!(!reads(&engine, &home.approved("project/notes.md")));
}

/// A read the check cannot judge refuses as an unsupported clause, not as an inert literal.
#[test]
fn a_read_the_check_cannot_judge_is_refused_as_an_unsupported_clause() {
    let home = Home::new();
    for (index, condition) in [
        "context.input.path == context.input.path",
        "context.input.path != context.input.path",
    ]
    .iter()
    .enumerate()
    {
        let text = format!(
            r#"{READ_ALL}
            @id("opaque")
            forbid(principal, action == Box::Action::"fs:read", resource)
            when {{ {condition} }};"#
        );
        let reason = unsupported_refusal(home.open(&format!("unjudged-{index}"), &text));
        assert!(
            reason.contains("rule @id(\"opaque\") reads context.input.path"),
            "{condition}: {reason}"
        );
    }
}

#[test]
fn an_alternate_spelling_of_the_home_is_refused_and_the_home_relative_form_forbids() {
    let home = Home::new();
    let canonical = home.canonical.display().to_string();
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut, clippy::useless_vec))]
    let mut rows = vec![
        (
            format!(r#"context.input.path like "/{canonical}/project/*""#),
            "remove the empty and . segments",
        ),
        (
            format!(r#"context.input.path == "/{canonical}/project/secrets.env""#),
            "write \"~/project/secrets.env\"",
        ),
        (
            format!(r#"context.input.path == "{canonical}/./project/secrets.env""#),
            "write \"~/project/secrets.env\"",
        ),
        (
            format!(r#"context.input.path like "{canonical}/./project/*""#),
            "remove the empty and . segments",
        ),
    ];
    // The firmlink names the home on macOS only.
    #[cfg(target_os = "macos")]
    rows.extend([
        (
            format!(
                r#"context.input.path == "/System/Volumes/Data{canonical}/project/secrets.env""#
            ),
            "write \"~/project/secrets.env\"",
        ),
        (
            format!(r#"context.input.path like "/System/Volumes/Data{canonical}/project/*""#),
            "write \"~/project/*\"",
        ),
        (
            format!(r#"context.input.path == "/System/Volumes/Data{canonical}""#),
            "write \"~\"",
        ),
    ]);
    for (index, (comparison, expected)) in rows.iter().enumerate() {
        let text = format!(
            r#"{READ_ALL}
            @id("guard")
            forbid(principal, action == Box::Action::"fs:read", resource)
            when {{ {comparison} }};"#
        );
        let reason = refusal(home.open(&format!("alias-{index}"), &text));
        assert!(reason.contains("rule @id(\"guard\")"), "{reason}");
        assert!(reason.contains(*expected), "{comparison}: {reason}");
    }

    let control = format!(
        r#"{READ_ALL}
        forbid(principal, action == Box::Action::"fs:read", resource)
        when {{ context.input.path like "~/project/secrets.*" }};"#
    );
    let engine = home
        .open("alias-tilde", &control)
        .expect("the ~ spelling loads");
    assert!(!reads(&engine, &home.approved("project/secrets.env")));
    assert!(reads(&engine, &home.approved("project/notes.md")));
}

#[test]
fn a_spelling_beside_the_home_loads_whatever_its_form() {
    let home = Home::new();
    let canonical = home.canonical.display().to_string();
    for (index, comparison) in [
        format!(r#"context.input.path like "{canonical}-other/*""#),
        format!(r#"context.input.path == "/System/Volumes/Data{canonical}-other/x""#),
        r#"context.input.path like "/System/Volumes/Data/opt/*""#.to_string(),
        r#"context.input.path == "/System/Volumes/Data""#.to_string(),
    ]
    .iter()
    .enumerate()
    {
        let text = format!(
            r#"{READ_ALL}
            forbid(principal, action == Box::Action::"fs:read", resource)
            when {{ {comparison} }};"#
        );
        home.open(&format!("beside-{index}"), &text)
            .unwrap_or_else(|error| panic!("{comparison} must load: {error}"));
    }
}

/// The macOS firmlink names the home too. A workspace the operator spelled through it keeps that
/// spelling as its root, so a path under it must still report as `~/…`, or the rule the load judge
/// asks for (`~/…`) never fires while the one it refuses (the firmlink spelling) was the only match.
#[cfg(target_os = "macos")]
#[test]
fn a_firmlink_spelled_root_reports_home_relative_through_to_the_decision() {
    let home = Home::new();
    let engine = home
        .open(
            "firmlink-root",
            r#"permit(principal, action == Box::Action::"fs:read", resource);
               forbid(principal, action == Box::Action::"fs:read", resource)
               when { context.input.path == "~/project/secrets.env" };"#,
        )
        .expect("a home-relative rule loads");
    let firmlink_root = PathBuf::from("/System/Volumes/Data")
        .join(home.canonical.strip_prefix("/").expect("an absolute home"))
        .join("project");
    let approved = PathResolver::over([firmlink_root.clone()])
        .expect("an absolute root")
        .reporting_under(home.canonical.clone())
        .approve_virtual(&firmlink_root.join("secrets.env"))
        .expect("a path under the firmlink root");
    assert_eq!(approved.reported(), "~/project/secrets.env");
    assert!(
        !reads(&engine, &approved),
        "the home-relative forbid must match a path reached through the firmlink"
    );
    let allowed = PathResolver::over([firmlink_root.clone()])
        .expect("an absolute root")
        .reporting_under(home.canonical.clone())
        .approve_virtual(&firmlink_root.join("notes.md"))
        .expect("another path under the root");
    assert!(
        reads(&engine, &allowed),
        "a different file is still allowed"
    );
}

/// Off macOS the data-volume prefix is an ordinary directory, so a root spelled through it is not
/// the home: its paths keep their full spelling and a `~/…` rule does not reach them.
#[cfg(not(target_os = "macos"))]
#[test]
fn a_data_volume_spelled_root_is_not_the_home_off_macos() {
    let home = Home::new();
    let engine = home
        .open(
            "firmlink-root-off-macos",
            r#"permit(principal, action == Box::Action::"fs:read", resource);
               forbid(principal, action == Box::Action::"fs:read", resource)
               when { context.input.path like "~/*" };"#,
        )
        .expect("a home-relative rule loads");
    let through = PathBuf::from("/System/Volumes/Data")
        .join(home.canonical.strip_prefix("/").expect("an absolute home"))
        .join("project");
    let approved = PathResolver::over([through.clone()])
        .expect("an absolute root")
        .reporting_under(home.canonical.clone())
        .approve_virtual(&through.join("notes.md"))
        .expect("a path under the root");
    assert_eq!(
        approved.reported(),
        through.join("notes.md").display().to_string(),
        "a separate directory reports by its own spelling"
    );
    assert!(
        reads(&engine, &approved),
        "the `~/*` forbid must not reach a file outside the home"
    );
}

/// Off macOS the data-volume prefix is an ordinary directory, so a literal spelled through it is
/// not the home and loads.
#[cfg(not(target_os = "macos"))]
#[test]
fn off_macos_a_data_volume_spelling_of_the_home_loads() {
    let home = Home::new();
    let canonical = home.canonical.display().to_string();
    for (index, comparison) in [
        format!(r#"context.input.path == "/System/Volumes/Data{canonical}/project/secrets.env""#),
        format!(r#"context.input.path like "/System/Volumes/Data{canonical}/project/*""#),
        format!(r#"context.input.path == "/System/Volumes/Data{canonical}""#),
    ]
    .iter()
    .enumerate()
    {
        let text = format!(
            r#"{READ_ALL}
            forbid(principal, action == Box::Action::"fs:read", resource)
            when {{ {comparison} }};"#
        );
        home.open(&format!("off-macos-{index}"), &text)
            .unwrap_or_else(|error| panic!("{comparison} must load: {error}"));
    }
}

#[test]
fn a_pattern_rooted_above_the_home_loads_with_a_warning_and_leaves_the_home_out() {
    let home = Home::new();
    let parent = home
        .canonical
        .parent()
        .expect("a home has a parent")
        .display()
        .to_string();
    let parent_pattern = format!("{}/*", parent.trim_end_matches('/'));
    for (index, pattern) in ["/*", parent_pattern.as_str(), "/*/project/*"]
        .iter()
        .enumerate()
    {
        for effect in ["forbid", "permit"] {
            let text = format!(
                r#"{READ_ALL}
                @id("deny_homes")
                {effect}(principal, action == Box::Action::"fs:read", resource)
                when {{ context.input.path like "{pattern}" }};"#
            );
            let engine = home
                .open(&format!("ancestor-{effect}-{index}"), &text)
                .unwrap_or_else(|error| panic!("{effect} {pattern} must load: {error}"));
            assert!(
                matches!(engine.warnings(), [PolicyWarning::PatternAboveHome { rule, pattern: written, .. }]
                    if rule == "rule @id(\"deny_homes\")" && written == pattern),
                "{effect} {pattern}: {:?}",
                engine.warnings()
            );
            assert_eq!(engine.warnings()[0].code().as_str(), "P0104");
            // The warning says the rule may leave the home out, and it does.
            if effect == "forbid" {
                assert!(
                    reads(&engine, &home.approved("project/secrets.env")),
                    "{pattern} does not reach the home"
                );
            }
        }
    }

    for (index, pattern) in ["~/*", "*/project/*", "*"].iter().enumerate() {
        let text = format!(
            r#"{READ_ALL}
            forbid(principal, action == Box::Action::"fs:read", resource)
            when {{ context.input.path like "{pattern}" }};"#
        );
        let engine = home
            .open(&format!("ancestor-ok-{index}"), &text)
            .unwrap_or_else(|error| panic!("{pattern} must load: {error}"));
        assert!(
            !engine
                .warnings()
                .iter()
                .any(|warning| matches!(warning, PolicyWarning::PatternAboveHome { .. })),
            "{pattern}: {:?}",
            engine.warnings()
        );
        assert!(
            !reads(&engine, &home.approved("project/secrets.env")),
            "{pattern} should forbid a read under the home"
        );
    }

    let beside = format!(
        r#"{READ_ALL}
        forbid(principal, action == Box::Action::"fs:read", resource)
        when {{ context.input.path like "{}-other/*" }};"#,
        home.canonical.display()
    );
    let engine = home
        .open("ancestor-beside", &beside)
        .expect("a sibling of the home loads");
    assert!(engine.warnings().is_empty(), "{:?}", engine.warnings());
}

/// Naming the home in the same rule is how a rule covers it, and then nothing is left to warn about.
#[test]
fn a_pattern_rooted_above_the_home_beside_a_home_comparison_loads_without_a_warning() {
    let home = Home::new();
    let text = format!(
        r#"{READ_ALL}
        forbid(principal, action == Box::Action::"fs:read", resource)
        when {{ context.input.path like "/*/project/*"
            || context.input.path == "~"
            || context.input.path like "~/project/*"
            || context.input.path like "~/*/project/*" }};"#
    );
    let engine = home
        .open("ancestor-covered", &text)
        .expect("a rule that names the home loads");
    assert!(engine.warnings().is_empty(), "{:?}", engine.warnings());
    assert!(!reads(&engine, &home.approved("project/secrets.env")));
}

/// A pattern no reported path can match is refused whatever else the rule compares, so the warning
/// for a pattern above the home never hides it.
#[test]
fn a_trailing_slash_pattern_above_the_home_is_refused_beside_a_home_comparison() {
    let home = Home::new();
    let parent = home
        .canonical
        .parent()
        .expect("a home has a parent")
        .display()
        .to_string();
    let parent_directories = format!("{}/*/", parent.trim_end_matches('/'));
    for (index, pattern) in ["/*/.ssh/", parent_directories.as_str()].iter().enumerate() {
        for (variant, alongside) in [
            "",
            r#" || context.input.path like "~/*""#,
            r#" || context.input.path == "~" || context.input.path like "~/*""#,
        ]
        .iter()
        .enumerate()
        {
            let reason = refusal(home.open(
                &format!("ancestor-slash-{index}-{variant}"),
                &format!(
                    r#"{READ_ALL}
                    forbid(principal, action == Box::Action::"fs:read", resource)
                    when {{ context.input.path like "{pattern}"{alongside} }};"#
                ),
            ));
            assert!(
                reason.contains("without a trailing slash"),
                "{pattern}{alongside}: {reason}"
            );
        }
    }
}

/// A comparison with only part of the home leaves the gap open, so the warning stays.
#[test]
fn a_pattern_rooted_above_the_home_beside_a_partial_home_comparison_still_warns() {
    let home = Home::new();
    for (index, alongside) in [
        r#"context.input.path like "~/project/*""#,
        r#"context.input.path == "~""#,
    ]
    .iter()
    .enumerate()
    {
        let engine = home
            .open(
                &format!("ancestor-partial-{index}"),
                &format!(
                    r#"{READ_ALL}
                    forbid(principal, action == Box::Action::"fs:read", resource)
                    when {{ context.input.path like "/*/.ssh/*" || {alongside} }};"#
                ),
            )
            .expect("the rule loads");
        assert!(
            matches!(engine.warnings(), [PolicyWarning::PatternAboveHome { .. }]),
            "{alongside}: {:?}",
            engine.warnings()
        );
    }
}

/// A permit that leaves the home out on purpose says so with an `unless` clause, which loads and
/// clears the warning; the same permit without it warns.
#[test]
fn a_permit_over_the_root_is_silenced_by_leaving_the_home_out_on_purpose() {
    let home = Home::new();
    let deliberate = home
        .open(
            "ancestor-deliberate",
            r#"permit(principal, action == Box::Action::"fs:read", resource)
            when { context.input.path like "/*" }
            unless { context.input.path == "~" || context.input.path like "~/*" };"#,
        )
        .expect("the permit with its exclusion loads");
    assert!(
        deliberate.warnings().is_empty(),
        "{:?}",
        deliberate.warnings()
    );
    assert!(!reads(&deliberate, &home.approved("project/notes.md")));

    let plain = home
        .open(
            "ancestor-plain",
            r#"permit(principal, action == Box::Action::"fs:read", resource)
            when { context.input.path like "/*" };"#,
        )
        .expect("the plain permit loads");
    assert!(matches!(
        plain.warnings(),
        [PolicyWarning::PatternAboveHome { .. }]
    ));
}

const CALL_ALL: &str =
    r#"permit(principal == Box::Agent::"self", action == Box::Action::"mcp:call", resource);"#;

fn reads_resource(engine: &PolicyEngine, uri: &str) -> bool {
    engine
        .decide(
            &GovernedBox::assigned("spelling"),
            &Principal::agent(),
            &Request::McpCall {
                server: "alpha",
                method: "resources/read",
                tool: None,
                prompt: None,
                uri: Some(uri),
                arguments: None,
            },
        )
        .0
        .is_allow()
}

/// A decision reads the canonical resource uri only, so every other spelling of it is a rule that
/// never fires.
#[test]
fn a_non_canonical_uri_literal_is_refused_and_its_canonical_form_forbids_the_read() {
    let home = Home::new();
    for (name, literal) in [
        ("no-authority", "file:/data/secret.txt"),
        ("cased-scheme", "FILE:///data/secret.txt"),
        ("localhost", "file://localhost/data/secret.txt"),
        ("dot-segment", "file:///data/./secret.txt"),
        ("unreserved-escape", "file:///data/%73ecret.txt"),
        ("fragment", "file:///data/secret.txt#top"),
    ] {
        let inert = format!(
            r#"{CALL_ALL}
            @id("no_secret")
            forbid(principal, action == Box::Action::"mcp:call", resource)
            when {{ context.input has uri && context.input.uri == "{literal}" }};"#
        );
        let reason = refusal(home.open(name, &inert));
        assert!(reason.contains("rule @id(\"no_secret\")"), "{reason}");
        assert!(
            reason.contains("write \"file:///data/secret.txt\""),
            "{literal}: {reason}"
        );
    }
    let default_port = format!(
        r#"{CALL_ALL}
        forbid(principal, action == Box::Action::"mcp:call", resource)
        when {{ context.input has uri && context.input.uri == "https://example.com:443/docs" }};"#
    );
    let reason = refusal(home.open("default-port", &default_port));
    assert!(
        reason.contains("write \"https://example.com/docs\""),
        "{reason}"
    );

    let control = format!(
        r#"{CALL_ALL}
        forbid(principal, action == Box::Action::"mcp:call", resource)
        when {{ context.input has uri && context.input.uri == "file:///data/secret.txt" }};"#
    );
    let engine = home
        .open("canonical-uri", &control)
        .expect("the canonical spelling loads");
    assert!(
        !reads_resource(&engine, "file:///data/secret.txt"),
        "the spelling the judge names must be the spelling that denies"
    );
    assert!(reads_resource(&engine, "file:///data/notes.txt"));
}

#[test]
fn a_uri_pattern_no_canonical_uri_starts_with_is_refused_and_its_canonical_form_forbids_the_read() {
    let home = Home::new();
    let inert = format!(
        r#"{CALL_ALL}
        @id("no_data")
        forbid(principal, action == Box::Action::"mcp:call", resource)
        when {{ context.input has uri && context.input.uri like "file:/data/*" }};"#
    );
    let reason = refusal(home.open("no-authority-pattern", &inert));
    assert!(reason.contains("rule @id(\"no_data\")"), "{reason}");
    assert!(reason.contains("write \"file:///data/*\""), "{reason}");

    let control = format!(
        r#"{CALL_ALL}
        forbid(principal, action == Box::Action::"mcp:call", resource)
        when {{ context.input has uri && context.input.uri like "file:///data/*" }};"#
    );
    let engine = home
        .open("canonical-pattern", &control)
        .expect("the canonical pattern loads");
    assert!(!reads_resource(&engine, "file:///data/secret.txt"));
    assert!(reads_resource(&engine, "file:///demo/notes.txt"));
}

/// The gateway reads no uri that holds a space, so a pattern that spells one matches no read and
/// the `%20` spelling is the one that denies.
#[test]
fn a_uri_pattern_that_holds_a_space_is_refused_and_its_escaped_form_forbids_the_read() {
    let home = Home::new();
    let inert = format!(
        r#"{CALL_ALL}
        @id("no_notes")
        forbid(principal, action == Box::Action::"mcp:call", resource)
        when {{ context.input has uri && context.input.uri like "file:///data/my notes/*" }};"#
    );
    let reason = refusal(home.open("spaced-pattern", &inert));
    assert!(reason.contains("rule @id(\"no_notes\")"), "{reason}");
    assert!(reason.contains("no resource read can match"), "{reason}");

    let control = format!(
        r#"{CALL_ALL}
        forbid(principal, action == Box::Action::"mcp:call", resource)
        when {{ context.input has uri && context.input.uri like "file:///data/my%20notes/*" }};"#
    );
    let engine = home
        .open("escaped-pattern", &control)
        .expect("the escaped pattern loads");
    assert!(!reads_resource(&engine, "file:///data/my%20notes/plan.txt"));
    assert!(reads_resource(&engine, "file:///data/other/plan.txt"));

    let any_host = format!(
        r#"{CALL_ALL}
        forbid(principal, action == Box::Action::"mcp:call", resource)
        when {{ context.input has uri && context.input.uri like "file://*/data/my notes/plan.txt" }};"#
    );
    let reason = refusal(home.open("spaced-after-wildcard", &any_host));
    assert!(reason.contains("no resource read can match"), "{reason}");

    let escaped_any_host = format!(
        r#"{CALL_ALL}
        forbid(principal, action == Box::Action::"mcp:call", resource)
        when {{ context.input has uri && context.input.uri like "file://*/data/my%20notes/plan.txt" }};"#
    );
    let engine = home
        .open("escaped-after-wildcard", &escaped_any_host)
        .expect("the escaped pattern loads");
    assert!(!reads_resource(&engine, "file:///data/my%20notes/plan.txt"));
    assert!(reads_resource(&engine, "file:///data/other/plan.txt"));
}
