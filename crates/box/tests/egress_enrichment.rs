//! Enrichment through a real `strands-box run`: a helper program's answer reaches the authored
//! policy before the gateway resolves the name.

use std::path::{Path, PathBuf};
use std::process::Output;

#[path = "support/fixture.rs"]
mod fixture;

use fixture::Request;

/// A box that refuses a labelled host, a host its helper did not answer about, and one domain by
/// name.
const THREAT_POLICY: &str = r#"
permit(principal, action == Box::Action::"net:connect", resource);
@id("block_malware")
forbid(principal, action == Box::Action::"net:connect", resource)
when { context.input.enrichment.threat.labels.contains("malware") };
@id("require_answer")
forbid(principal, action == Box::Action::"net:connect", resource)
unless { context.input.enrichment.threat.answered };
@id("no_exfil")
forbid(principal, action == Box::Action::"net:connect", resource)
when { context.input.host like "*.exfil.invalid" };
"#;

/// The helper's files: its blocklist, and the file it appends each question's host to.
struct Helper {
    _directory: tempfile::TempDir,
    blocklist: PathBuf,
    calls: PathBuf,
}

impl Helper {
    /// A blocklist that labels `evil.invalid`.
    fn new() -> Self {
        let directory = tempfile::tempdir().expect("a helper directory");
        let blocklist = directory.path().join("blocklist.txt");
        std::fs::write(&blocklist, "evil.invalid malware\n").expect("the blocklist writes");
        let calls = directory.path().join("calls.txt");
        Self {
            _directory: directory,
            blocklist,
            calls,
        }
    }

    /// The `[enrichment.<name>]` table that runs this helper with `flags`, and `extra` keys.
    fn table(&self, name: &str, flags: &[&str], extra: &str) -> String {
        let mut command = vec![
            env!("CARGO_BIN_EXE_box-enrichment-blocklist").to_string(),
            self.blocklist.display().to_string(),
            "--calls".to_string(),
            self.calls.display().to_string(),
        ];
        command.extend(flags.iter().map(|flag| (*flag).to_string()));
        format!(
            "[enrichment.{name}]\nprotocol = \"box.enrichment.v1\"\ncommand = {command:?}\n\
             subject = \"host\"\nlabels = [\"malware\"]\nmin-confidence = \"high\"\n{extra}"
        )
    }

    /// Each host the helper was asked about, in order.
    fn asked(&self) -> Vec<String> {
        std::fs::read_to_string(&self.calls)
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }
}

fn seen(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// Run `box-egress-probe` to `host` in `box_`.
fn probe(box_: &fixture::Configured, host: &str) -> String {
    seen(&box_.run(&[
        env!("CARGO_BIN_EXE_box-egress-probe"),
        &format!("https://{host}/v1/upload"),
        "HOME",
    ]))
}

/// Each value of `strands.box.enrichment.<name>.<field>` on the run's decision records.
fn attribute_values(root: &Path, name: &str, field: &str) -> Vec<serde_json::Value> {
    values_of(root, &format!("strands.box.enrichment.{name}.{field}"))
}

/// Each rule the run's decision records name, so a test reads which rule refused a request from
/// the record, since the gateway's refusal carries only its status.
fn rules(root: &Path) -> Vec<String> {
    values_of(root, "strands.box.policy.rule")
        .into_iter()
        .filter_map(|value| value["stringValue"].as_str().map(str::to_string))
        .collect()
}

/// Each value of the attribute `key` on the run's decision records.
fn values_of(root: &Path, key: &str) -> Vec<serde_json::Value> {
    let text = std::fs::read_to_string(root.join("private/telemetry/records.jsonl"))
        .expect("the run drains its decision records");
    text.lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .flat_map(|request| {
            let logs = request["resourceLogs"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            logs.into_iter()
                .flat_map(|resource| {
                    resource["scopeLogs"]
                        .as_array()
                        .cloned()
                        .unwrap_or_default()
                })
                .flat_map(|scope| scope["logRecords"].as_array().cloned().unwrap_or_default())
                .flat_map(|record| record["attributes"].as_array().cloned().unwrap_or_default())
        })
        .filter(|attribute| attribute["key"] == key)
        .map(|attribute| attribute["value"].clone())
        .collect()
}

/// A workload that connects to a labelled `.invalid` name gets the policy's refusal at CONNECT,
/// which the gateway answers before any DNS query; a clean name passes policy and fails only at
/// resolution; and a name a rule refuses whatever the helper says is never sent to it.
#[test]
fn a_labelled_name_is_refused_by_policy_before_it_is_resolved() {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    let helper = Helper::new();
    let box_ = Request::with_config(
        "enrichment-refusal",
        THREAT_POLICY,
        &helper.table("threat", &[], ""),
    )
    .expect();

    let labelled = probe(&box_, "evil.invalid");
    assert!(
        labelled.contains("status=403") && rules(&box_.root()).contains(&"block_malware".into()),
        "the policy refuses the labelled name at CONNECT: {labelled}"
    );
    assert!(
        labelled.contains(&format!(
            "note[B0217]: [enrichment.threat] sends {} the DNS name of each host the workload \
             connects to, before policy decides the connection; the helper runs outside every \
             sandbox.",
            env!("CARGO_BIN_EXE_box-enrichment-blocklist")
        )),
        "the run discloses what leaves the box: {labelled}"
    );
    assert!(
        labelled.contains("note[B0217]: [enrichment.threat] helper: blocklist helper ready"),
        "the helper's stderr reaches Box's stderr: {labelled}"
    );

    let clean = probe(&box_, "clean.invalid");
    assert!(
        clean.contains("status=") && !clean.contains("status=403"),
        "a clean name passes policy and fails only at resolution: {clean}"
    );

    // An unasked entry reads unanswered, so `require_answer` refuses this name as well as
    // `no_exfil`, and the record names one of the two forbids.
    let skipped = probe(&box_, "c2vjcmv0.exfil.invalid");
    let refusing = rules(&box_.root());
    assert!(
        skipped.contains("status=403")
            && refusing
                .last()
                .is_some_and(|rule| ["no_exfil", "require_answer"].contains(&rule.as_str())),
        "a forbid refuses the name: {refusing:?} {skipped}"
    );
    assert_eq!(
        helper.asked(),
        ["evil.invalid", "clean.invalid"],
        "the name a rule refuses whatever the helper says is never sent"
    );
    assert!(
        attribute_values(&box_.root(), "threat", "how").contains(&serde_json::json!({
            "stringValue": "skipped"
        })),
        "the decision record says the question was skipped"
    );
}

/// A helper that gives no answer within the entry's timeout leaves the entry unanswered, which the
/// policy refuses, and the decision record says the question timed out.
#[test]
fn a_helper_that_does_not_answer_in_time_reads_unanswered() {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    let helper = Helper::new();
    let box_ = Request::with_config(
        "enrichment-timeout",
        THREAT_POLICY,
        &helper.table(
            "threat",
            &["--stall", "slow.invalid"],
            "timeout = \"1ms\"\n",
        ),
    )
    .expect();

    let output = probe(&box_, "slow.invalid");
    assert!(
        output.contains("status=403") && rules(&box_.root()).contains(&"require_answer".into()),
        "{output}"
    );
    assert_eq!(helper.asked(), ["slow.invalid"]);
    assert_eq!(
        attribute_values(&box_.root(), "threat", "how"),
        [serde_json::json!({ "stringValue": "timeout" })]
    );
}

/// A helper that never says it is ready is disclosed as not started, its entry reads unanswered,
/// and the run goes on.
#[test]
fn a_helper_that_does_not_start_reads_unanswered() {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    let helper = Helper::new();
    let box_ = Request::with_config(
        "enrichment-not-ready",
        THREAT_POLICY,
        &helper.table("threat", &["--not-ready"], "start-timeout = \"50ms\"\n"),
    )
    .expect();

    let output = probe(&box_, "clean.invalid");
    assert!(
        output.contains(
            "note[B0217]: [enrichment.threat] helper did not start: it was not ready \
             within 50ms"
        ),
        "{output}"
    );
    assert!(
        output.contains("status=403") && rules(&box_.root()).contains(&"require_answer".into()),
        "{output}"
    );
}

/// A table no rule reads starts no helper and gets no name: its entry reads unanswered on the
/// decision even for a host its blocklist labels, and stderr says it is unused.
#[test]
fn a_table_no_rule_reads_is_never_asked() {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    let read = Helper::new();
    let unread = Helper::new();
    let tables = format!(
        "{}{}",
        read.table("threat", &[], ""),
        unread.table("unused", &[], "")
    );
    let box_ = Request::with_config("enrichment-unused", THREAT_POLICY, &tables).expect();

    let output = probe(&box_, "evil.invalid");
    assert!(
        output.contains(
            "note[B0217]: [enrichment.unused] is unused: no rule reads it, so Box starts no \
             helper for it and sends it nothing."
        ),
        "{output}"
    );
    assert!(
        unread.asked().is_empty(),
        "the unread helper is never asked"
    );
    assert!(
        !output.contains("helper ready for unused"),
        "the unread helper never starts: {output}"
    );
    for (name, answered, why) in [
        (
            "threat",
            true,
            "the read table answers about the labelled host",
        ),
        ("unused", false, "the unread table is never asked about it"),
    ] {
        let values = attribute_values(&box_.root(), name, "answered");
        assert!(
            !values.is_empty()
                && values
                    .iter()
                    .all(|value| *value == serde_json::json!({ "boolValue": answered })),
            "{why}: {values:?}\n{output}"
        );
    }
}

/// A run whose agent may write the helper's program is refused before the box stores its record,
/// because the workload could choose what the next run starts outside every sandbox.
#[test]
fn a_grant_that_can_change_the_helper_is_refused() {
    let helper = Helper::new();
    let writable = tempfile::tempdir().expect("a writable directory");
    // A grant names the path the kernel checks, which on macOS is not the temporary path itself.
    let granted = writable
        .path()
        .canonicalize()
        .expect("the directory resolves");
    let started = tempfile::tempdir().expect("a directory for the start marker");
    let marker = started.path().join("started");
    let program = granted.join("helper");
    // The helper notes that it started, outside the agent's grants, before it runs the blocklist.
    std::fs::write(
        &program,
        format!(
            "#!/bin/sh\ntouch '{}'\nexec '{}' \"$@\"\n",
            marker.display(),
            env!("CARGO_BIN_EXE_box-enrichment-blocklist")
        ),
    )
    .expect("the helper writes");
    std::fs::set_permissions(
        &program,
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .expect("the helper is executable");
    let table = helper.table("threat", &[], "").replace(
        env!("CARGO_BIN_EXE_box-enrichment-blocklist"),
        &program.display().to_string(),
    );
    let (configured, output) = Request::with_config("enrichment-writable", THREAT_POLICY, &table)
        .agent_read(&[granted.as_path()])
        .agent_write(&[granted.as_path()])
        .attempt();
    let text = seen(&output);
    assert!(!output.status.success(), "{text}");
    assert!(
        text.contains(&format!(
            "this write grant can change [enrichment.threat] command {} or its path. Keep the \
             program of each enrichment helper outside every process's write grants",
            program
                .canonicalize()
                .expect("the program resolves")
                .display()
        )) && helper.asked().is_empty(),
        "the refusal names the helper's table and program, and no helper started: {text}"
    );
    assert!(!marker.exists(), "the helper never started: {text}");
    assert!(
        stored_records(&configured.root()).is_empty(),
        "the box stored no record before it refused: {text}"
    );
}

/// Each box record under `root`, at any depth.
fn stored_records(root: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    entries
        .flatten()
        .flat_map(|entry| {
            let path = entry.path();
            if path.is_dir() {
                stored_records(&path)
            } else if path.file_name().is_some_and(|name| name == "box.toml") {
                vec![path]
            } else {
                Vec::new()
            }
        })
        .collect()
}

/// `box policy generate-schema` writes each declared entry on the `net:connect` input, so the
/// written schema strict-validates a rule that reads it.
#[test]
fn the_generated_schema_declares_each_enrichment_entry() {
    let home = tempfile::tempdir().expect("an operator home");
    let workspace = home.path().join("workspace");
    std::fs::create_dir_all(&workspace).expect("the workspace is created");
    let helper = Helper::new();
    let config = workspace.join("box.toml");
    std::fs::write(
        &config,
        format!(
            "name = \"enrichment-schema\"\nbox_dir = \"/nonexistent/enrichment-schema\"\n{}",
            helper.table("threat", &[], "")
        ),
    )
    .expect("the config writes");

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_strands-box"))
        .args(["policy", "generate-schema", "--config"])
        .arg(&config)
        .args(["--output-dir", "schemas"])
        .env("HOME", home.path())
        .current_dir(&workspace)
        .output()
        .expect("the schema command runs");
    assert!(output.status.success(), "{}", seen(&output));

    let actions = std::fs::read_to_string(workspace.join("schemas/actions.cedarschema"))
        .expect("the action schema is written");
    let (schema, _) =
        cedar_policy::Schema::from_cedarschema_str(&actions).expect("the action schema parses");
    let rules: cedar_policy::PolicySet = THREAT_POLICY.parse().expect("the rules parse");
    let validated =
        cedar_policy::Validator::new(schema).validate(&rules, cedar_policy::ValidationMode::Strict);
    assert!(
        validated.validation_passed(),
        "{:?}\n{actions}",
        validated.validation_errors().collect::<Vec<_>>()
    );
}
