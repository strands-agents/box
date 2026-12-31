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
when { context.input.enrichment.threat.malware };
@id("require_answer")
forbid(principal, action == Box::Action::"net:connect", resource)
unless { context.input.enrichment.threat.answered };
@id("no_exfil")
forbid(principal, action == Box::Action::"net:connect", resource)
when { context.input.host like "*.exfil.invalid" };
"#;

/// A policy that permits every action, so each refusal below comes from beneath policy.
const PERMISSIVE_POLICY: &str = "permit(principal, action, resource);";

/// The helper's files, in the folder that a table names as `[enrichment] root`: its program, a
/// link to the blocklist helper; its blocklist; and the file it appends each question's host to.
struct Helper {
    _directory: Option<tempfile::TempDir>,
    root: PathBuf,
    program: PathBuf,
    blocklist: PathBuf,
    calls: PathBuf,
}

impl Helper {
    /// A blocklist that labels `evil.invalid`, in a root of its own.
    fn new() -> Self {
        let directory = tempfile::tempdir().expect("a helper directory");
        // Resolved, because a grant and a refusal name the path the kernel checks.
        let root = directory.path().canonicalize().expect("the root resolves");
        Self {
            _directory: Some(directory),
            ..Self::in_root(&root, "")
        }
    }

    /// A second helper in `other`'s root, whose files start with `prefix`.
    fn beside(other: &Self, prefix: &str) -> Self {
        Self::in_root(&other.root, prefix)
    }

    fn in_root(root: &Path, prefix: &str) -> Self {
        let program = root.join(format!("{prefix}box-enrichment-blocklist"));
        std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_box-enrichment-blocklist"), &program)
            .expect("the program links");
        let blocklist = root.join(format!("{prefix}blocklist.txt"));
        std::fs::write(&blocklist, "evil.invalid malware\n").expect("the blocklist writes");
        Self {
            _directory: None,
            root: root.to_path_buf(),
            program,
            blocklist,
            calls: root.join(format!("{prefix}calls.txt")),
        }
    }

    /// The `[enrichment]` table that names this helper's root.
    fn header(&self) -> String {
        format!(
            "[enrichment]\nroot = {:?}\n",
            self.root.display().to_string()
        )
    }

    /// The `[enrichment.<name>]` table that runs this helper with `flags`, and `extra` keys.
    fn entry(&self, name: &str, flags: &[&str], extra: &str) -> String {
        let mut command = vec![
            self.program.display().to_string(),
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

    /// [`Self::header`], then [`Self::entry`].
    fn table(&self, name: &str, flags: &[&str], extra: &str) -> String {
        format!("{}{}", self.header(), self.entry(name, flags, extra))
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

/// Each list of policies that determined a decision, from the run's decision records.
fn determining_ids(root: &Path) -> Vec<Vec<String>> {
    values_of(root, "strands.box.policy.determining.ids")
        .into_iter()
        .map(|value| {
            value["arrayValue"]["values"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|id| id["stringValue"].as_str().map(str::to_string))
                .collect()
        })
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
            helper.program.display()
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

    // An unasked entry reads unanswered, so `require_answer` holds as well as `no_exfil`, but
    // only `no_exfil` refuses the name whatever the helper says, and the record names it alone.
    let skipped = probe(&box_, "c2vjcmv0.exfil.invalid");
    let determining = determining_ids(&box_.root());
    assert!(
        skipped.contains("status=403")
            && determining
                .last()
                .is_some_and(|ids| ids == &["no_exfil".to_string()]),
        "the forbid that reads no entry alone refuses the name: {determining:?} {skipped}"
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

/// A box that permits one host by name and refuses each host its helper did not answer about.
const NAMED_HOST_POLICY: &str = r#"
@id("allow_named")
permit(principal, action == Box::Action::"net:connect", resource)
when { context.input.host == "named.invalid" };
@id("require_answer")
forbid(principal, action == Box::Action::"net:connect", resource)
unless { context.input.enrichment.threat.answered };
"#;

/// A host no rule permits is refused whatever the helper says, so Box never asks it, and the
/// record names the default refusal and says the entry was skipped, never the forbid that reads
/// the unasked entry.
#[test]
fn a_host_no_rule_permits_is_refused_by_default_and_never_asked() {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    let helper = Helper::new();
    let box_ = Request::with_config(
        "enrichment-unpermitted",
        NAMED_HOST_POLICY,
        &helper.table("threat", &[], ""),
    )
    .expect();

    let output = probe(&box_, "unnamed.invalid");
    let refusing = rules(&box_.root());
    let determining = determining_ids(&box_.root());
    assert!(
        output.contains("status=403")
            && refusing == ["<default-deny>"]
            && determining
                .iter()
                .flatten()
                .all(|id| id != "require_answer"),
        "no permit matched, and no rule that reads the entry is named: {refusing:?} \
         {determining:?} {output}"
    );
    assert!(helper.asked().is_empty(), "the helper is never asked");
    assert_eq!(
        attribute_values(&box_.root(), "threat", "how"),
        [serde_json::json!({ "stringValue": "skipped" })]
    );
    assert_eq!(
        values_of(&box_.root(), "strands.box.policy.reason"),
        [serde_json::json!({
            "stringValue": "no permit matched; Box did not ask [enrichment.threat], because no \
                            answer could change the decision"
        })],
        "the reason says why the helper was not asked"
    );
}

/// A box that permits one host by name and refuses a labelled host under one domain.
const WATCHED_DOMAIN_POLICY: &str = r#"
@id("allow_named")
permit(principal, action == Box::Action::"net:connect", resource)
when { context.input.host == "named.invalid" };
@id("block_watched")
forbid(principal, action == Box::Action::"net:connect", resource)
when { context.input.host like "*.watched.invalid" && context.input.enrichment.threat.malware };
"#;

/// A host its permit allows and no forbid can refuse is allowed without asking the helper, and the
/// record names the permit and says the entry was skipped.
#[test]
fn a_skipped_allow_keeps_its_permit() {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    let helper = Helper::new();
    let box_ = Request::with_config(
        "enrichment-skipped-allow",
        WATCHED_DOMAIN_POLICY,
        &helper.table("threat", &[], ""),
    )
    .expect();

    let output = probe(&box_, "named.invalid");
    let allowing = rules(&box_.root());
    assert!(
        !output.contains("status=403") && allowing == ["allow_named"],
        "the permit allows the host and the record names it: {allowing:?} {output}"
    );
    assert!(helper.asked().is_empty(), "the helper is never asked");
    assert_eq!(
        attribute_values(&box_.root(), "threat", "how"),
        [serde_json::json!({ "stringValue": "skipped" })]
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

/// A box that refuses a request whose body carries a secret, and a body its helper did not answer
/// about, while letting every connection through.
const BODY_POLICY: &str = r#"
permit(principal, action == Box::Action::"net:connect", resource);
permit(principal, action == Box::Action::"http:request", resource);
@id("pii_out")
forbid(principal, action == Box::Action::"http:request", resource)
when { context.input.enrichment.pii.secret };
@id("require_pii")
forbid(principal, action == Box::Action::"http:request", resource)
unless { context.input.enrichment.pii.answered };
"#;

/// A body the stand-in labels `secret`.
const SECRET: &str = "078-05-1120";

/// A loopback upstream that accepts each connection and closes it, so an admitted request fails
/// after policy, upstream.
fn closing_upstream() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let port = listener.local_addr().expect("upstream addr").port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            drop(stream);
        }
    });
    port
}

/// Each file under `root`, read whole, so a test can show a value appears in none of them.
fn every_file(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut files = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => pending.push(path),
                Ok(kind) if kind.is_file() => {
                    if let Ok(bytes) = std::fs::read(&path) {
                        files.push((path, bytes));
                    }
                }
                _ => {}
            }
        }
    }
    files
}

/// A body entry asks its helper about each whole body within its limit before policy decides the
/// request: a secret body is refused by the rule that reads the label, a body over the limit is
/// never sent and reads unanswered, a clean one passes, and the body reaches no record Box keeps.
#[test]
fn a_body_answer_decides_its_request_and_stays_out_of_every_record() {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    let helper = Helper::new();
    std::fs::write(&helper.blocklist, format!("{SECRET} secret\n")).expect("the blocklist writes");
    let mut table = helper.table("pii", &[], "max-body-bytes = 256\n");
    table = table
        .replace("subject = \"host\"", "subject = \"body\"")
        .replace("labels = [\"malware\"]", "labels = [\"secret\"]");
    let box_ = Request::with_config("enrichment-body", BODY_POLICY, &table).expect();
    let port = closing_upstream();
    let url = format!("https://localhost:{port}/v1/upload");
    let secret = serde_json::json!({ "ssn": SECRET });
    let clean = serde_json::json!({ "note": "nothing to see" });
    let large = serde_json::json!({ "pad": "x".repeat(512) });
    let requests = serde_json::json!([
        { "url": url, "body": secret },
        { "url": url, "body": large },
        { "url": url, "body": clean },
    ]);
    let output = box_.run(&[
        env!("CARGO_BIN_EXE_box-egress-probe"),
        "trace-requests",
        &requests.to_string(),
    ]);
    let seen = seen(&output);
    assert!(
        seen.contains(&format!(
            "note[B0217]: [enrichment.pii] sends {} the body of each HTTP request the workload \
             sends, of at most 256 bytes, before policy decides the request; the helper runs \
             outside every sandbox.",
            helper.program.display()
        )),
        "the run discloses what leaves the box: {seen}"
    );
    let statuses: Vec<_> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .map(|reply| reply["status"].as_u64().unwrap_or_default())
        .collect();
    let probe_error = seen.lines().find(|line| line.starts_with("probe-error"));
    assert_eq!(statuses.first(), Some(&403), "{seen}");
    let refused = rules(&box_.root());
    assert!(refused.contains(&"pii_out".into()), "{refused:?}");
    assert_eq!(statuses.get(1), Some(&403), "{seen}");
    assert!(refused.contains(&"require_pii".into()), "{refused:?}");
    assert!(
        statuses.get(2).is_some_and(|status| *status != 403)
            || probe_error.is_some_and(|line| !line.contains("403")),
        "a clean body passes policy: {seen}"
    );
    assert_eq!(
        helper.asked(),
        [
            format!("body {}", secret.to_string().len()),
            format!("body {}", clean.to_string().len()),
        ],
        "each body within the limit is asked about whole, and the large one is not sent"
    );
    let how = attribute_values(&box_.root(), "pii", "how");
    for expected in ["asked", "large"] {
        assert!(
            how.contains(&serde_json::json!({ "stringValue": expected })),
            "{expected}: {how:?}"
        );
    }
    // The body as the workload sent it, as Box sends it to the helper, and as a derived rendering
    // of its bytes would print the number.
    let forms = [
        SECRET.to_string(),
        base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            secret.to_string(),
        ),
        SECRET
            .bytes()
            .map(|byte| byte.to_string())
            .collect::<Vec<_>>()
            .join(", "),
    ];
    for (path, bytes) in every_file(&box_.root()) {
        for form in &forms {
            assert!(
                !bytes
                    .windows(form.len())
                    .any(|window| window == form.as_bytes()),
                "the body reaches no file Box keeps, as {form}: {}",
                path.display()
            );
        }
    }
}

/// A box that refuses a follow-up request once a response it received was labelled `secret`, and
/// another once a response no helper could judge read `answered: false`.
const RESPONSE_POLICY: &str = r#"
permit(principal, action == Box::Action::"net:connect", resource);
permit(principal, action == Box::Action::"http:request", resource);
@id("secret_seen")
forbid(principal, action == Box::Action::"http:request", resource)
when { context.input.path == "/after-secret" }
when temporal { formerly within 3600s (Box::Action::"http:request"::response{ output.enrichment.pii.secret: true }) };
@id("unanswered_seen")
forbid(principal, action == Box::Action::"http:request", resource)
when { context.input.path == "/after-unanswered" }
when temporal { formerly within 3600s (Box::Action::"http:request"::response{ output.enrichment.pii.answered: false }) };
"#;

/// A loopback plain-HTTP upstream: `/secret` answers with [`SECRET`], `/ranged` answers with
/// [`SECRET`] whole but with its first five bytes as a `206` when asked for a range, `/fragment`
/// always answers with a `206` fragment, and every other path answers with a clean body.
fn answering_upstream() -> u16 {
    use std::io::{BufRead, BufReader, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let port = listener.local_addr().expect("upstream addr").port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(&stream);
            let mut head = Vec::new();
            let mut line = String::new();
            while reader.read_line(&mut line).is_ok_and(|read| read > 2) {
                head.push(std::mem::take(&mut line));
            }
            let path = head
                .first()
                .and_then(|request| request.split_whitespace().nth(1))
                .unwrap_or("/")
                .to_string();
            let ranged = head
                .iter()
                .any(|field| field.to_ascii_lowercase().starts_with("range:"));
            let whole = format!("{{\"ssn\":\"{SECRET}\"}}");
            let whole_length = whole.len();
            let (status, body) = match (path.rsplit('/').next().unwrap_or(""), ranged) {
                ("secret", _) | ("ranged", false) => ("200 OK", whole),
                ("ranged", true) | ("fragment", _) => ("206 Partial Content", whole[..5].into()),
                _ => ("200 OK", "{\"note\":\"clean\"}".to_string()),
            };
            let range = if status.starts_with("206") {
                format!("Content-Range: bytes 0-4/{whole_length}\r\n")
            } else {
                String::new()
            };
            let _ = write!(
                &stream,
                "HTTP/1.1 {status}\r\n{range}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    port
}

/// A response entry asks its helper about each response before the workload receives it, and a
/// temporal rule reads its answer: a labelled response refuses a later request, a ranged read is
/// asked for and judged as its whole body, and a fragment the server sends anyway reads
/// `answered: false`, which the fail-closed rule refuses on; a clean response refuses nothing.
#[test]
fn a_response_answer_reaches_history_and_a_fragment_reads_unanswered() {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    let helper = Helper::new();
    std::fs::write(&helper.blocklist, format!("{SECRET} secret\n")).expect("the blocklist writes");
    let table = helper
        .table("pii", &[], "max-body-bytes = 256\n")
        .replace("subject = \"host\"", "subject = \"response\"")
        .replace("labels = [\"malware\"]", "labels = [\"secret\"]");
    let port = answering_upstream();
    let url = |path: &str| format!("http://127.0.0.1:{port}/{path}");
    let get = |path: &str| serde_json::json!({ "url": url(path) });
    let statuses = |box_: &fixture::Configured, requests: serde_json::Value| {
        let output = box_.run(&[
            env!("CARGO_BIN_EXE_box-egress-probe"),
            "trace-requests",
            &requests.to_string(),
        ]);
        let statuses: Vec<_> = String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .map(|reply| reply["status"].as_u64().unwrap_or_default())
            .collect();
        (statuses, seen(&output))
    };

    let clean = Request::with_config("enrich-response-clean", RESPONSE_POLICY, &table).expect();
    let (replies, output) = statuses(
        &clean,
        serde_json::json!([get("clean"), get("after-secret"), get("after-unanswered")]),
    );
    assert_eq!(
        replies,
        [200, 200, 200],
        "a clean response refuses nothing: {output}"
    );

    let ranged = Request::with_config("enrich-response-ranged", RESPONSE_POLICY, &table).expect();
    let mut read = get("ranged");
    read["headers"] = serde_json::json!({ "Range": "bytes=0-4" });
    let (replies, output) = statuses(
        &ranged,
        serde_json::json!([
            read,
            get("fragment"),
            get("after-secret"),
            get("after-unanswered")
        ]),
    );
    assert_eq!(
        replies.first(),
        Some(&200),
        "the ranged read leaves without its range field, so the whole body returns: {output}"
    );
    assert_eq!(replies.get(1), Some(&206), "{output}");
    assert_eq!(
        replies.get(2),
        Some(&403),
        "the whole body was labelled: {output}"
    );
    assert_eq!(
        replies.get(3),
        Some(&403),
        "the fragment read unanswered: {output}"
    );
    let refused = rules(&ranged.root());
    for rule in ["secret_seen", "unanswered_seen"] {
        assert!(refused.contains(&rule.into()), "{rule}: {refused:?}");
    }
}

/// A table no rule reads starts no helper and gets no name: its entry reads unanswered on the
/// decision even for a host its blocklist labels, and stderr says it is unused.
#[test]
fn a_table_no_rule_reads_is_never_asked() {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    let read = Helper::new();
    let unread = Helper::beside(&read, "unused-");
    let tables = format!(
        "{}{}",
        read.table("threat", &[], ""),
        unread.entry("unused", &[], "")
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

/// **A grant that reaches into `[enrichment] root`, or holds it, stops the run** before the box
/// stores its record or starts a helper, whatever policy says: the root holds each helper's program and
/// what it runs on, so no workload may read or change it. A grant that names a link in the root is
/// refused too, though the link resolves outside it.
#[test]
fn a_grant_over_the_helper_root_is_refused() {
    for case in ["into", "link", "alias", "around"] {
        let outer = tempfile::tempdir().expect("a directory around the root");
        // A grant names the path the kernel checks, which on macOS is not the temporary path itself.
        let outer = outer.path().canonicalize().expect("the directory resolves");
        let root = outer.join("helpers");
        std::fs::create_dir(&root).expect("the root is created");
        let helper = Helper::in_root(&root, "");
        std::fs::write(root.join("model.txt"), "weights").expect("the helper's file writes");
        // A file in the root, the program's link in the root, which resolves outside it, a link
        // beside the root that resolves into it, and the folder that holds the root.
        let granted = match case {
            "into" => root.join("model.txt"),
            "link" => helper.program.clone(),
            "alias" => {
                let alias = outer.join("alias");
                std::os::unix::fs::symlink(root.join("model.txt"), &alias)
                    .expect("a link beside the root");
                alias
            }
            _ => outer.clone(),
        };
        let (configured, output) = Request::with_config(
            &format!("enrich-root-{case}"),
            PERMISSIVE_POLICY,
            &helper.table("threat", &[], ""),
        )
        .agent_read(&[granted.as_path()])
        .attempt();
        let text = seen(&output);
        assert!(!output.status.success(), "{case}: {text}");
        assert!(
            text.contains("the grant would expose `[enrichment] root`")
                && helper.asked().is_empty(),
            "{case}: the refusal names the root, and no helper started: {text}"
        );
        assert!(
            stored_records(&configured.root()).is_empty(),
            "{case}: the box stored no record before it refused: {text}"
        );
    }
}

/// **`[enrichment] root` is beneath the floor for every operation, whatever policy says.** Under a
/// policy that permits everything, the Shell and Monty can neither read the root's files nor
/// create one there, while a write beside the root goes through. The sandbox's own refusal of the
/// root is `boundary::tests::each_boundary_refuses_the_helper_root_and_a_grant_over_it`.
#[test]
fn the_helper_root_is_beneath_the_floor_whatever_policy_says() {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    let request = Request::with_policy("enrich-root-floor", PERMISSIVE_POLICY);
    let root = request.operator_home().join("helpers");
    std::fs::create_dir_all(&root).expect("the root is created");
    let helper = Helper::in_root(&root, "");
    let model = root.join("model.txt");
    std::fs::write(&model, "weights").expect("the helper's file writes");
    let other = request.operator_home().join("other.txt");
    let box_ = request
        .config_body(&helper.table("threat", &[], ""))
        .expect();

    let model = model.display().to_string();
    let planted = root.join("planted").display().to_string();
    let output = box_.bash(&format!(
        "zsh -c 'cat {model}'; printf 'shell-read=%s\\n' \"$?\"\n\
         zsh -c 'printf x > {planted}'; printf 'shell-write=%s\\n' \"$?\"\n\
         python3 -c 'open(\"{model}\").read()' 2>/dev/null; printf 'monty-read=%s\\n' \"$?\"\n\
         python3 -c 'open(\"{planted}\", \"w\").write(\"x\")' 2>/dev/null; \
         printf 'monty-write=%s\\n' \"$?\"\n\
         zsh -c 'printf fine > {other}'; printf 'other=%s\\n' \"$?\"",
        other = other.display()
    ));
    let text = String::from_utf8_lossy(&output.stdout);
    for refused in ["shell-read", "shell-write", "monty-read", "monty-write"] {
        assert!(
            text.contains(&format!("{refused}=")) && !text.contains(&format!("{refused}=0")),
            "{refused} is refused: {text}{}",
            seen(&output)
        );
    }
    assert!(
        !text.contains("weights"),
        "no read reached the file: {text}"
    );
    assert!(
        text.contains("other=0"),
        "a write beside the root goes through: {text}"
    );
    assert!(
        !root.join("planted").exists(),
        "nothing was created in the root"
    );
    assert_eq!(
        std::fs::read_to_string(&other).expect("the other file"),
        "fine"
    );
}

/// A run whose agent may write the file that the helper's program, a link in the root, leads to
/// is refused before the box stores its record, because the workload could choose what the next
/// run starts outside every sandbox.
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
    let real = granted.join("helper");
    // The helper notes that it started, outside the agent's grants, before it runs the blocklist.
    std::fs::write(
        &real,
        format!(
            "#!/bin/sh\ntouch '{}'\nexec '{}' \"$@\"\n",
            marker.display(),
            env!("CARGO_BIN_EXE_box-enrichment-blocklist")
        ),
    )
    .expect("the helper writes");
    std::fs::set_permissions(&real, std::os::unix::fs::PermissionsExt::from_mode(0o755))
        .expect("the helper is executable");
    let program = helper.root.join("helper");
    std::os::unix::fs::symlink(&real, &program).expect("the program links out of the root");
    let table = helper.table("threat", &[], "").replace(
        &helper.program.display().to_string(),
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
            real.display()
        )) && helper.asked().is_empty(),
        "the refusal names the helper's table and program, and no helper started: {text}"
    );
    assert!(!marker.exists(), "the helper never started: {text}");
    assert!(
        stored_records(&configured.root()).is_empty(),
        "the box stored no record before it refused: {text}"
    );
}

/// A run whose agent may read a path the helper names in `reads` is refused before the box stores
/// its record, so the workload never reaches the helper's own files.
#[test]
fn a_grant_that_reaches_a_path_the_helper_reads_is_refused() {
    let helper = Helper::new();
    let store = tempfile::tempdir().expect("the helper's store");
    // A grant names the path the kernel checks, which on macOS is not the temporary path itself.
    let store = store.path().canonicalize().expect("the store resolves");
    // The entry lies in the root, and links to a store outside it, which no grant may reach.
    let link = helper.root.join("store");
    std::os::unix::fs::symlink(&store, &link).expect("the store links");
    let entry = link.display().to_string();
    let table = helper.table("threat", &[], &format!("reads = [{entry:?}]\n"));
    let (configured, output) = Request::with_config("enrichment-reads", THREAT_POLICY, &table)
        .agent_read(&[store.as_path()])
        .attempt();
    let text = seen(&output);
    assert!(!output.status.success(), "{text}");
    assert!(
        text.contains(&format!(
            "this grant reaches {entry}, which the enrichment helper `threat` keeps from each \
             workload (its `reads` entry {entry:?}). Keep each grant outside the paths that an \
             enrichment helper names in `reads`"
        )) && helper.asked().is_empty(),
        "the refusal names the helper's table and its `reads` entry: {text}"
    );
    assert!(
        stored_records(&configured.root()).is_empty(),
        "the box stored no record before it refused: {text}"
    );
}

/// A run whose agent may write a script or an interpreter that the helper's command runs is
/// refused before the box stores its record, as for a secret source.
#[test]
fn a_grant_that_can_change_a_file_the_helper_runs_is_refused() {
    for case in ["script", "interpreter"] {
        let helper = Helper::new();
        let writable = tempfile::tempdir().expect("a writable directory");
        let granted = writable
            .path()
            .canonicalize()
            .expect("the directory resolves");
        let started = tempfile::tempdir().expect("a directory for the start marker");
        let marker = started.path().join("started");
        let body = format!(
            "#!/bin/sh\ntouch '{}'\nexec '{}' \"$@\"\n",
            marker.display(),
            env!("CARGO_BIN_EXE_box-enrichment-blocklist")
        );
        let (program, place) = if case == "script" {
            let script = granted.join("helper.sh");
            std::fs::write(&script, &body).expect("the script writes");
            // The program lies in the root, as a link to the shell that runs the script.
            let shell = helper.root.join("sh");
            std::os::unix::fs::symlink("/bin/sh", &shell).expect("the shell links");
            (
                format!(
                    "{:?}, {:?}",
                    shell.display().to_string(),
                    script.display().to_string()
                ),
                script,
            )
        } else {
            let interpreter = granted.join("interpreter");
            std::fs::write(&interpreter, &body).expect("the interpreter writes");
            let program = helper.root.join("helper");
            std::fs::write(&program, format!("#!{}\n", interpreter.display()))
                .expect("the helper writes");
            std::fs::set_permissions(
                &program,
                std::os::unix::fs::PermissionsExt::from_mode(0o755),
            )
            .expect("the helper is executable");
            (format!("{:?}", program.display().to_string()), interpreter)
        };
        let table = helper.table("threat", &[], "").replace(
            &format!("{:?}", helper.program.display().to_string()),
            &program,
        );
        let name = match case {
            "script" => "enrich-runs-script",
            _ => "enrich-runs-interpreter",
        };
        let (configured, output) = Request::with_config(name, THREAT_POLICY, &table)
            .agent_read(&[granted.as_path()])
            .agent_write(&[granted.as_path()])
            .attempt();
        let text = seen(&output);
        assert!(!output.status.success(), "{case}: {text}");
        assert!(
            text.contains(&format!(
                "this write grant can change {}, and the `command` of [enrichment.threat] uses it \
                 outside every sandbox",
                place.display()
            )) && helper.asked().is_empty(),
            "{case}: the refusal names the file and the helper's table: {text}"
        );
        assert!(!marker.exists(), "{case}: the helper never started: {text}");
        assert!(
            stored_records(&configured.root()).is_empty(),
            "{case}: the box stored no record before it refused: {text}"
        );
    }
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
