//! `strands_box::check_policy` reads the policy a configuration selects, as `run` reads it.

use std::path::{Path, PathBuf};

const UNKNOWN_ACTION: &str = "// mine\n\n@id(\"run\") permit (principal, action == Box::Action::\"shell:exce\", resource);\n";

const TYPED: &str =
    "@id(\"tool\") permit (principal, action == alpha::Action::\"read\", resource);\n";

/// Write `box.toml` with `extra` lines under its required keys, and `policy.dw` beside it.
fn configuration(directory: &Path, extra: &str, policy: Option<&str>) -> PathBuf {
    let config = directory.join("box.toml");
    let box_dir = directory.join("box");
    std::fs::write(
        &config,
        format!(
            "name = \"check\"\nbox_dir = \"{}\"\n{extra}",
            box_dir.display()
        ),
    )
    .expect("write box.toml");
    if let Some(policy) = policy {
        std::fs::write(directory.join("policy.dw"), policy).expect("write policy.dw");
    }
    config
}

#[test]
fn a_check_names_the_line_rule_and_hint_of_an_unknown_action() {
    let directory = tempfile::tempdir().expect("a directory");
    let config = configuration(
        directory.path(),
        "policy = \"policy.dw\"\n",
        Some(UNKNOWN_ACTION),
    );
    let check = strands_box::check_policy(config).expect("the check runs");
    let finding = &check.errors()[0];
    let location = finding.location().expect("a location");
    assert_eq!((location.line(), location.column()), (3, 41));
    assert_eq!(
        finding.help(),
        Some("did you mean `Box::Action::\"shell:exec\"`?")
    );
    assert_eq!(finding.rules()[0].id(), Some("run"));
}

/// **A check reads a configuration that declares a secret source with no
/// `[experimental-features]` table**, as `run` reads it, and it starts no program; with
/// `secret-sources = false` beside the table it refuses the configuration, as `run` does.
#[test]
fn a_check_reads_a_declared_secret_source_with_no_experimental_switch() {
    let directory = tempfile::tempdir().expect("a directory");
    let marker = directory.path().join("ran");
    let config = configuration(
        directory.path(),
        &format!(
            "policy = \"policy.dw\"\n\
             [secret-source.vault]\nprotocol = \"box.secret-source.v1\"\n\
             command = [\"/usr/bin/touch\", \"{}\", \"{{ref}}\"]\n\
             [egress.api]\ndestinations = [\"api.example.com\"]\n\
             secret.ref = \"vault://team/key\"\nsecret.env = \"API_KEY\"\n",
            marker.display()
        ),
        Some(UNKNOWN_ACTION),
    );
    let check = strands_box::check_policy(config.clone()).expect("the configuration loads");
    assert!(
        check
            .errors()
            .iter()
            .any(|finding| finding.help() == Some("did you mean `Box::Action::\"shell:exec\"`?")),
        "the check still reads the policy"
    );
    assert!(!marker.exists(), "the check starts no program");

    let text = std::fs::read_to_string(&config).expect("read box.toml");
    std::fs::write(
        &config,
        format!("{text}[experimental-features]\nsecret-sources = false\n"),
    )
    .expect("write box.toml");
    let refusal = match strands_box::check_policy(config.clone()) {
        Ok(_) => panic!("`false` beside a table is refused"),
        Err(error) => error.to_string(),
    };
    assert!(
        refusal.contains("`secret-sources = false` in `[experimental-features]` does not stop"),
        "{refusal}"
    );
}

#[test]
fn a_check_writes_nothing() {
    let directory = tempfile::tempdir().expect("a directory");
    let config = configuration(
        directory.path(),
        "policy = \"policy.dw\"\n",
        Some(UNKNOWN_ACTION),
    );
    strands_box::check_policy(config).expect("the check runs");
    assert!(
        !directory.path().join("box").exists(),
        "no box_dir is created"
    );
}

#[test]
fn a_configuration_with_no_policy_has_no_findings() {
    let directory = tempfile::tempdir().expect("a directory");
    let config = configuration(directory.path(), "", None);
    let check = strands_box::check_policy(config).expect("the check runs");
    assert!(check.errors().is_empty() && check.warnings().is_empty());
}

#[test]
fn a_per_tool_rule_is_unchecked_only_when_an_mcp_server_is_declared() {
    let directory = tempfile::tempdir().expect("a directory");
    let config = configuration(
        directory.path(),
        "policy = \"policy.dw\"\n[mcp.alpha]\ntype = \"stdio\"\ncommand = [\"fake-alpha-mcp\"]\n",
        Some(TYPED),
    );
    let check = strands_box::check_policy(config).expect("the check runs");
    assert!(check.errors().is_empty(), "{:?}", check.errors());
    assert_eq!(check.unchecked()[0].id(), Some("tool"));

    let directory = tempfile::tempdir().expect("a directory");
    let config = configuration(
        directory.path(),
        "policy = \"policy.dw\"\n[mcp.alpha]\ntype = \"http\"\ndestinations = [\"example.com\"]\n",
        Some(TYPED),
    );
    let check = strands_box::check_policy(config).expect("the check runs");
    assert!(check.errors().is_empty(), "{:?}", check.errors());
    assert_eq!(check.unchecked()[0].id(), Some("tool"));

    let directory = tempfile::tempdir().expect("a directory");
    let config = configuration(directory.path(), "policy = \"policy.dw\"\n", Some(TYPED));
    let check = strands_box::check_policy(config).expect("the check runs");
    assert!(!check.errors().is_empty(), "no server: the rule is unknown");
}

#[test]
fn a_check_that_cannot_read_its_files_fails() {
    let directory = tempfile::tempdir().expect("a directory");
    assert!(strands_box::check_policy(directory.path().join("missing.toml")).is_err());
    let config = configuration(directory.path(), "policy = \"absent.dw\"\n", None);
    let failed = strands_box::check_policy(config).expect_err("no policy file");
    assert!(failed.to_string().contains("absent.dw"), "{failed}");
}

const FORBID_PUSH: &str =
    "@id(\"push\") forbid (principal, action == Tool::git::Action::\"push\", resource);\n";

const GIT_GRAMMAR: &str = "[experimental-features]\ntool-grammars = true\n\
    [tool.git]\ncommand = [\"/usr/bin/git\"]\n\
    [tool.git.grammar]\nformat = 1\nversion = 1\nname = \"git\"\nprogram = \"git\"\n\
    [tool.git.grammar.shell.push]\nusage = \"git push [<remote>]\"\n";

#[test]
fn a_check_reads_the_actions_of_each_tool_grammar() {
    for server in [
        "",
        "[mcp.alpha]\ntype = \"stdio\"\ncommand = [\"fake-alpha-mcp\"]\n",
    ] {
        let directory = tempfile::tempdir().expect("a directory");
        let config = configuration(
            directory.path(),
            &format!("policy = \"policy.dw\"\n{server}{GIT_GRAMMAR}"),
            Some(FORBID_PUSH),
        );
        let check = strands_box::check_policy(config).expect("the check runs");
        assert!(check.errors().is_empty(), "{server}: {:?}", check.errors());

        let directory = tempfile::tempdir().expect("a directory");
        let config = configuration(
            directory.path(),
            &format!("policy = \"policy.dw\"\n{server}"),
            Some(FORBID_PUSH),
        );
        let check = strands_box::check_policy(config).expect("the check runs");
        assert!(
            !check.errors().is_empty(),
            "{server}: with no grammar the action is unknown"
        );
    }
}

const PERMIT_WRITE: &str =
    "@id(\"write\") permit (principal, action == Box::Action::\"fs:write\", resource);\n";

#[test]
fn a_check_reads_the_locations_table_and_refuses_an_invalid_one() {
    let directory = tempfile::tempdir().expect("a directory");
    let config = configuration(
        directory.path(),
        "policy = \"policy.dw\"\n[locations]\nproject = [\"~/src/app\", \"/srv/data\"]\n",
        Some(PERMIT_WRITE),
    );
    let check = strands_box::check_policy(config).expect("the check runs");
    assert!(check.errors().is_empty(), "{:?}", check.errors());

    let directory = tempfile::tempdir().expect("a directory");
    let config = configuration(
        directory.path(),
        "policy = \"policy.dw\"\n[locations]\nproject = []\n",
        Some(PERMIT_WRITE),
    );
    let failed = strands_box::check_policy(config).expect_err("an empty location");
    assert!(
        failed.to_string().contains("`[locations] project`"),
        "{failed}"
    );
}

#[test]
fn a_check_matches_a_rule_against_the_declared_locations() {
    let read_project = "@id(\"project\") permit (principal, action == Box::Action::\"fs:write\", resource)\nwhen { context.input.locations.project };\n";
    let declared = "policy = \"policy.dw\"\n[locations]\nproject = [\"/srv/data\"]\n";

    let directory = tempfile::tempdir().expect("a directory");
    let config = configuration(directory.path(), declared, Some(read_project));
    let check = strands_box::check_policy(config).expect("the check runs");
    assert!(check.errors().is_empty(), "{:?}", check.errors());

    let directory = tempfile::tempdir().expect("a directory");
    let config = configuration(
        directory.path(),
        declared,
        Some(&read_project.replace("locations.project", "locations.projcet")),
    );
    let check = strands_box::check_policy(config).expect("the check runs");
    assert!(
        check
            .errors()
            .iter()
            .any(|finding| finding.message().contains("declare `projcet`")),
        "{:?}",
        check.errors()
    );

    let directory = tempfile::tempdir().expect("a directory");
    let config = configuration(
        directory.path(),
        "policy = \"policy.dw\"\n",
        Some(read_project),
    );
    let check = strands_box::check_policy(config).expect("the check runs");
    assert!(
        !check.errors().is_empty(),
        "a box with no [locations] refuses a strict read"
    );
}
