//! `box feedback` as the operator runs it: list, show, edit, discard, and send to a local receiver.

use std::fs::File;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;

use serde_json::{Value, json};

struct Home {
    directory: tempfile::TempDir,
}

fn report(title: &str) -> Value {
    json!({"kind": "tool_differs", "unblocked": "workaround", "title": title,
        "goal": "fetch a page", "tried": "curl --retry 3", "box_said": "invalid option '--retry'"})
}

impl Home {
    /// A home whose queue holds one draft per title, oldest first.
    fn with(titles: &[&str]) -> Self {
        let home = Self {
            directory: tempfile::tempdir().unwrap(),
        };
        std::fs::create_dir_all(home.drafts()).unwrap();
        for (index, title) in titles.iter().enumerate() {
            let draft = json!({"schema_version": 1, "source": "agent", "created_at_ms": index + 1,
                "report": report(title)});
            std::fs::write(home.draft(index + 1), draft.to_string()).unwrap();
        }
        home
    }

    fn drafts(&self) -> PathBuf {
        self.directory.path().join(".strands/box/feedback/drafts")
    }

    fn draft(&self, number: usize) -> PathBuf {
        self.drafts().join(format!("{number:016}-1-0.json"))
    }

    fn read(&self, number: usize) -> Value {
        serde_json::from_slice(&std::fs::read(self.draft(number)).unwrap()).unwrap()
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_box"));
        command
            .arg("feedback")
            .args(args)
            .env_clear()
            .env("HOME", self.directory.path())
            .env("PATH", "/usr/bin:/bin")
            .current_dir(self.directory.path())
            .stdin(Stdio::null());
        command
    }

    fn run(&self, args: &[&str]) -> (bool, String, String) {
        output(self.command(args).output().unwrap())
    }

    /// Run `box feedback send <number>` on a terminal, answer its question, and return its output.
    fn send(&self, number: &str, endpoint: Option<&str>, answer: &str) -> (bool, String, String) {
        let pair = nix::pty::openpty(None, None).unwrap();
        let mut terminal = File::from(pair.master);
        terminal.write_all(answer.as_bytes()).unwrap();
        let mut command = self.command(&["send", number]);
        if let Some(endpoint) = endpoint {
            command.env("BOX_FEEDBACK_ENDPOINT", endpoint);
        }
        output(command.stdin(File::from(pair.slave)).output().unwrap())
    }
}

fn output(output: Output) -> (bool, String, String) {
    (
        output.status.success(),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

/// The JSON body `show` and `send` print: from the first line that is `{` to the last that is `}`.
fn printed_body(stdout: &str) -> &str {
    let start = stdout.find("{\n").unwrap();
    let end = stdout.rfind("\n}").unwrap() + 2;
    &stdout[start..end]
}

/// A receiver on this machine that answers one request with `status` and `answer`, and hands over the body it got.
fn receiver(status: u16, answer: &'static str) -> (String, mpsc::Receiver<String>) {
    receiver_with(status, answer, "")
}

/// [`receiver`], with `headers` (each ending in a line break) added to its answer.
fn receiver_with(
    status: u16,
    answer: &'static str,
    headers: &'static str,
) -> (String, mpsc::Receiver<String>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let endpoint = format!("http://{}/box/feedback", listener.local_addr().unwrap());
    let (sent, bodies) = mpsc::channel();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = Vec::new();
        let mut bytes = [0; 4096];
        let body = loop {
            let count = stream.read(&mut bytes).unwrap();
            request.extend_from_slice(&bytes[..count]);
            let text = String::from_utf8_lossy(&request).into_owned();
            let Some((head, body)) = text.split_once("\r\n\r\n") else {
                continue;
            };
            let length: usize = head
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length:")?
                        .trim()
                        .parse()
                        .ok()
                })
                .unwrap();
            if body.len() >= length {
                assert!(head.starts_with("POST /box/feedback "), "{head}");
                break body.to_owned();
            }
        };
        write!(
            stream,
            "HTTP/1.1 {status} X\r\n{headers}content-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{answer}",
            answer.len()
        )
        .unwrap();
        sent.send(body).unwrap();
    });
    (endpoint, bodies)
}

#[test]
fn an_empty_or_missing_queue_says_so_and_succeeds() {
    let home = Home {
        directory: tempfile::tempdir().unwrap(),
    };
    assert_eq!(
        home.run(&[]),
        (
            true,
            "No feedback drafts are waiting.\n".to_owned(),
            String::new()
        )
    );
}

#[test]
fn the_list_numbers_drafts_oldest_first_and_show_prints_what_would_be_sent() {
    let home = Home::with(&["first", "second"]);
    let (ok, list, _) = home.run(&["list"]);
    assert!(ok, "{list}");
    let rows: Vec<&str> = list.lines().collect();
    assert!(
        rows[1].starts_with("1  tool_differs") && rows[1].ends_with("first"),
        "{list}"
    );
    assert!(
        rows[2].starts_with("2  tool_differs") && rows[2].ends_with("second"),
        "{list}"
    );

    let (ok, shown, _) = home.run(&["show", "2"]);
    assert!(ok, "{shown}");
    let body: Value = serde_json::from_str(printed_body(&shown)).unwrap();
    assert_eq!(body["report"], report("second"));
    assert_eq!(body["schema_version"], 1);
    assert_eq!(body["source"], "agent");
    assert_eq!(body["fingerprint"].as_str().unwrap().len(), 16);
    // The report carries an ID of its own, made once, and never the one that telemetry sends.
    let id = body["feedback_id"].as_str().unwrap().to_owned();
    assert_eq!(id.len(), 36);
    assert!(body.get("installation_id").is_none());
    let box_home = home.directory.path().join(".strands/box");
    assert_eq!(
        std::fs::read_to_string(box_home.join("feedback/id"))
            .unwrap()
            .trim(),
        id
    );
    assert!(
        !box_home.join("installation.toml").exists(),
        "feedback makes no telemetry ID"
    );
    let (_, again, _) = home.run(&["show", "1"]);
    let again: Value = serde_json::from_str(printed_body(&again)).unwrap();
    assert_eq!(
        again["feedback_id"],
        id.as_str(),
        "the ID is the same on every report"
    );
    assert_eq!(body["box"]["os"], std::env::consts::OS);
    assert!(body.get("denial").is_none(), "{shown}");

    let (ok, _, error) = home.run(&["show", "3"]);
    assert!(!ok && error.contains("no draft 3"), "{error}");
}

#[test]
fn an_edit_is_kept_only_when_it_passes_the_limits() {
    let home = Home::with(&["npm fails"]);
    let edit = |editor: &str| {
        output(
            home.command(&["edit", "1"])
                .env("EDITOR", editor)
                .output()
                .unwrap(),
        )
    };

    let (ok, said, error) = edit("perl -pi -e s/npm/pnpm/");
    assert!(ok, "{error}");
    assert_eq!(said, "Saved draft 1.\n");
    assert_eq!(home.read(1)["report"]["title"], "pnpm fails");
    assert_eq!(home.read(1)["created_at_ms"], 1);

    let (ok, _, error) = edit(r#"perl -pi -e 's/^title = .*/title = ""/'"#);
    assert!(
        !ok && error.contains("`title` must not be empty") && error.contains("unchanged"),
        "{error}"
    );
    let (ok, _, error) = edit(r#"perl -pi -e '$_ .= qq(transcript = "all"\n) if eof'"#);
    assert!(
        !ok && error.contains("unknown field `transcript`"),
        "{error}"
    );
    assert_eq!(home.read(1)["report"]["title"], "pnpm fails");

    // `VISUAL` is asked first.
    let visual = output(
        home.command(&["edit", "1"])
            .env("VISUAL", "perl -pi -e s/pnpm/yarn/")
            .env("EDITOR", "false")
            .output()
            .unwrap(),
    );
    assert!(visual.0, "{}", visual.2);
    assert_eq!(home.read(1)["report"]["title"], "yarn fails");

    let (ok, _, error) = home.run(&["edit", "1"]);
    assert!(!ok && error.contains("set EDITOR"), "{error}");
}

#[test]
fn discard_deletes_only_the_named_draft() {
    let home = Home::with(&["first", "second"]);
    let (ok, said, _) = home.run(&["discard", "1"]);
    assert!(ok && said == "Discarded: first\n", "{said}");
    assert!(!home.draft(1).exists());
    assert!(home.draft(2).exists());
}

#[test]
fn send_refuses_without_a_terminal_an_address_or_a_safe_address() {
    let home = Home::with(&["first"]);
    let (ok, _, error) = output(
        home.command(&["send", "1"])
            .env("BOX_FEEDBACK_ENDPOINT", "https://example.com/box/feedback")
            .output()
            .unwrap(),
    );
    assert!(!ok && error.contains("there is no terminal"), "{error}");
    let (ok, _, error) = home.send("1", None, "y\n");
    assert!(
        !ok && error.contains("set BOX_FEEDBACK_ENDPOINT"),
        "{error}"
    );
    let (ok, _, error) = home.send("1", Some("http://example.com/box/feedback"), "y\n");
    assert!(!ok && error.contains("must be an https address"), "{error}");
    assert!(home.draft(1).exists());
}

#[test]
fn a_no_sends_nothing_and_keeps_the_draft() {
    let home = Home::with(&["first"]);
    // Nothing listens here, so a request would fail the command.
    let (ok, said, error) = home.send("1", Some("http://127.0.0.1:9/box/feedback"), "n\n");
    assert!(ok, "{error}");
    assert!(said.ends_with("Not sent. The draft is kept.\n"), "{said}");
    assert!(home.draft(1).exists());
}

#[test]
fn an_accepted_report_is_what_was_shown_and_moves_to_sent() {
    let home = Home::with(&["first"]);
    let (endpoint, bodies) = receiver(202, r#"{"id":"7c1e"}"#);
    let (ok, said, error) = home.send("1", Some(&endpoint), "y\n");
    assert!(ok, "{error}");
    assert!(said.contains("Sent (id 7c1e)."), "{said}");
    let received = bodies
        .recv_timeout(std::time::Duration::from_secs(20))
        .unwrap();
    assert_eq!(
        received,
        printed_body(&said),
        "the bytes sent are the bytes shown"
    );
    assert!(!home.draft(1).exists());
    let copy = home
        .drafts()
        .with_file_name("sent")
        .join(home.draft(1).file_name().unwrap());
    let copy: Value = serde_json::from_slice(&std::fs::read(copy).unwrap()).unwrap();
    assert_eq!(copy["id"], "7c1e");
    assert_eq!(
        copy["body"],
        serde_json::from_str::<Value>(&received).unwrap()
    );
}

#[test]
fn a_refused_report_stays_in_the_queue_and_names_the_reason() {
    let home = Home::with(&["first"]);
    let (endpoint, _bodies) = receiver(400, r#"{"error":"`report.title` exceeds 80 characters"}"#);
    let (ok, _, error) = home.send("1", Some(&endpoint), "y\n");
    assert!(!ok, "{error}");
    assert!(
        error.contains("400") && error.contains("`report.title` exceeds 80 characters"),
        "{error}"
    );
    assert!(error.contains("the draft is kept"), "{error}");
    assert!(home.draft(1).exists());
    assert!(!home.drafts().with_file_name("sent").exists());
}

#[test]
fn a_draft_that_breaks_a_rule_waits_for_an_edit_before_it_can_be_sent() {
    let home = Home::with(&["fine"]);
    let mut draft = home.read(1);
    draft["report"]["title"] = "x".repeat(81).into();
    draft["problem"] = "`title` exceeds 80 characters".into();
    std::fs::write(home.draft(1), draft.to_string()).unwrap();

    let (ok, list, error) = home.run(&[]);
    assert!(ok && list.contains("(needs an edit)"), "{list}{error}");
    let (ok, shown, _) = home.run(&["show", "1"]);
    assert!(
        ok && shown.contains("can't be sent as it is: `title` exceeds 80 characters"),
        "{shown}"
    );
    let (ok, _, error) = home.send("1", Some("http://127.0.0.1:9/box/feedback"), "y\n");
    assert!(
        !ok && error.contains("`title` exceeds 80 characters"),
        "{error}"
    );

    let fixed = output(
        home.command(&["edit", "1"])
            .env("EDITOR", r#"perl -pi -e 's/^title = .*/title = "short"/'"#)
            .output()
            .unwrap(),
    );
    assert!(fixed.0, "{}", fixed.2);
    let (_, list, _) = home.run(&[]);
    assert!(
        list.contains("short\n") && !list.contains("needs an edit"),
        "{list}"
    );
    assert!(home.read(1).get("problem").is_none());
}

#[test]
fn send_without_a_number_goes_through_every_draft_until_the_operator_stops() {
    let home = Home::with(&[
        "send me",
        "discard me",
        "keep me",
        "stop here",
        "never shown",
    ]);
    let (endpoint, bodies) = receiver(202, r#"{"id":"7c1e"}"#);
    let mut command = home.command(&["send"]);
    command.env("BOX_FEEDBACK_ENDPOINT", &endpoint);
    let pair = nix::pty::openpty(None, None).unwrap();
    File::from(pair.master.try_clone().unwrap())
        .write_all(b"y\nd\nn\nq\nn\n")
        .unwrap();
    let (ok, said, error) = output(command.stdin(File::from(pair.slave)).output().unwrap());
    assert!(ok, "{error}");
    assert!(said.contains("Draft 4 of 5"), "{said}");
    assert!(!said.contains("Draft 5 of 5"), "q stops the walk: {said}");
    assert!(said.ends_with("Sent 1, discarded 1, kept 3.\n"), "{said}");
    let received: Value = serde_json::from_str(
        &bodies
            .recv_timeout(std::time::Duration::from_secs(20))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(received["report"]["title"], "send me");
    assert!(!home.draft(1).exists() && !home.draft(2).exists());
    assert!(home.draft(3).exists() && home.draft(4).exists() && home.draft(5).exists());
}

/// One recorded `fs:read` denial in a run's `records.jsonl`, in the form Box Core writes.
fn denial_record(resource: &str) -> String {
    denial_record_of("fs:read", resource)
}

/// One recorded denial of `action` on `resource`.
fn denial_record_of(action: &str, resource: &str) -> String {
    let attr = |name: &str, value: &str| json!({"key": format!("strands.box.policy.{name}"), "value": {"stringValue": value}});
    let span = json!({
        "traceId": format!("{:032x}", 1), "spanId": format!("{:016x}", 1),
        "name": "policy fs:read", "kind": 1,
        "startTimeUnixNano": "1735689600000000000", "endTimeUnixNano": "1735689600000000000",
        "attributes": [attr("principal", "agent:self"), attr("action", action),
            attr("resource", resource), attr("verdict", "deny"), attr("cause", "forbidden"),
            attr("rule", "private_files"), attr("reason", "outside the project")]
    });
    let batch = json!({"resourceSpans": [{
        "resource": {"attributes": [{"key": "strands.box.source", "value": {"stringValue": "box"}}]},
        "scopeSpans": [{"scope": {"name": "strands-box.policy"}, "spans": [span]}]
    }]});
    format!("{batch}\n")
}

#[test]
fn a_refusal_carries_the_runs_denial_only_when_the_operator_asks_for_it() {
    let home = Home::with(&["refused"]);
    let run = home.directory.path().join(".strands/box/r/b-1");
    std::fs::create_dir_all(&run).unwrap();
    // Two denials before the agent wrote anything: the report is about the first.
    let records =
        denial_record("/private/file") + &denial_record_of("net:connect", "example.com:443");
    std::fs::write(run.join("records.jsonl"), &records).unwrap();
    let mut draft = home.read(1);
    draft["report"]["kind"] = "refusal".into();
    draft["report"]["box_said"] = "cat: policy denied this operation on '/private/file'".into();
    draft["created_at_ms"] = 1_735_689_601_000_u64.into();
    draft["run"] = json!({"box_id": "b-1"});
    std::fs::write(home.draft(1), draft.to_string()).unwrap();
    let body = |args: &[&str]| -> (Value, String) {
        let (ok, shown, error) = home.run(args);
        assert!(ok, "{error}");
        (serde_json::from_str(printed_body(&shown)).unwrap(), shown)
    };

    // The row names a file, so it stays out until the operator asks, and `show` says it exists.
    let (plain, shown) = body(&["show", "1"]);
    assert!(plain.get("denial").is_none(), "{shown}");
    assert!(
        shown.contains("fs:read on /private/file") && shown.contains("--with-denial"),
        "{shown}"
    );

    let (asked, _) = body(&["show", "1", "--with-denial"]);
    assert_eq!(
        asked["denial"],
        json!({"action": "fs:read", "resource": "/private/file", "rule": "private_files",
            "reason": "outside the project"})
    );

    // A denial recorded after the draft was written is not this report's denial.
    let mut earlier = home.read(1);
    earlier["created_at_ms"] = 1_735_689_599_000_u64.into();
    std::fs::write(home.draft(1), earlier.to_string()).unwrap();
    assert!(
        body(&["show", "1", "--with-denial"])
            .0
            .get("denial")
            .is_none()
    );

    // A report about the host gets the host's denial, and one that names neither gets none.
    let mut host = home.read(1);
    host["created_at_ms"] = draft["created_at_ms"].clone();
    host["report"]["box_said"] = "curl: connection to example.com refused by policy".into();
    std::fs::write(home.draft(1), host.to_string()).unwrap();
    let (asked, _) = body(&["show", "1", "--with-denial"]);
    assert_eq!(asked["denial"]["action"], "net:connect");
    assert_eq!(asked["denial"]["resource"], "example.com:443");
    host["report"]["box_said"] = "something else was refused".into();
    std::fs::write(home.draft(1), host.to_string()).unwrap();
    let (asked, shown) = body(&["show", "1", "--with-denial"]);
    assert!(
        asked.get("denial").is_none() && !shown.contains("--with-denial"),
        "{shown}"
    );

    // A report can name a later denial in what it tried: what Box said decides.
    let later =
        denial_record_of("net:connect", "example.com:443") + &denial_record("/example.html");
    std::fs::write(run.join("records.jsonl"), later).unwrap();
    let mut both = draft.clone();
    both["report"]["tried"] = r#"curl -sS https://example.com -o "$TMPDIR/example.html""#.into();
    both["report"]["box_said"] =
        "curl: policy denied this operation on 'example.com:443' [default-deny]".into();
    std::fs::write(home.draft(1), both.to_string()).unwrap();
    assert_eq!(
        body(&["show", "1", "--with-denial"]).0["denial"]["resource"],
        "example.com:443"
    );
    std::fs::write(run.join("records.jsonl"), records).unwrap();

    // Only a refusal carries one.
    let mut other = draft.clone();
    other["report"]["kind"] = "other".into();
    std::fs::write(home.draft(1), other.to_string()).unwrap();
    assert!(
        body(&["show", "1", "--with-denial"])
            .0
            .get("denial")
            .is_none()
    );
}

#[test]
fn a_report_writes_the_operators_home_folder_as_a_tilde() {
    let home = Home::with(&["refused"]);
    let real = home.directory.path().canonicalize().unwrap();
    let mut draft = home.read(1);
    draft["report"]["tried"] = format!("cat {}/notes/todo.txt", real.display()).into();
    std::fs::write(home.draft(1), draft.to_string()).unwrap();
    let (_, shown, _) = home.run(&["show", "1"]);
    let body: Value = serde_json::from_str(printed_body(&shown)).unwrap();
    assert_eq!(body["report"]["tried"], "cat ~/notes/todo.txt");
    assert!(!shown.contains(real.to_str().unwrap()), "{shown}");
}

#[test]
fn a_redirect_is_an_answer_and_the_report_goes_nowhere_else() {
    let home = Home::with(&["first"]);
    // A second receiver that must hear nothing: the operator approved the first address only.
    let elsewhere = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    elsewhere.set_nonblocking(true).unwrap();
    let location: &'static str = Box::leak(
        format!(
            "location: http://{}/box/feedback\r\n",
            elsewhere.local_addr().unwrap()
        )
        .into_boxed_str(),
    );
    let (endpoint, bodies) = receiver_with(307, "{}", location);
    let (ok, _, error) = home.send("1", Some(&endpoint), "y\n");
    assert!(
        !ok && error.contains("307") && error.contains("the draft is kept"),
        "{error}"
    );
    bodies
        .recv_timeout(std::time::Duration::from_secs(20))
        .unwrap();
    assert!(
        elsewhere.accept().is_err(),
        "the report followed the redirect"
    );
    assert!(home.draft(1).exists());
}

#[test]
fn a_draft_cannot_write_control_characters_to_the_operators_terminal() {
    let home = Home::with(&["fine"]);
    let mut draft = home.read(1);
    draft["report"]["kind"] = "\u{1b}[2Jrefusal".into();
    draft["report"]["title"] = "\u{1b}]0;pwn\u{7}a title".into();
    draft["report"]["goal"] = "line one\nline two\u{1b}[H".into();
    draft["problem"] = "unknown field `\u{1b}[2Jtoken`".into();
    std::fs::write(home.draft(1), draft.to_string()).unwrap();
    for args in [&["list"][..], &["show", "1"], &["discard", "1"]] {
        let (ok, said, error) = home.run(args);
        assert!(ok, "{error}");
        assert!(
            !said.contains('\u{1b}') && !said.contains('\u{7}'),
            "{args:?}: {said:?}"
        );
    }
}

#[test]
fn a_repeated_report_shows_its_count_and_sends_it() {
    let home = Home::with(&["once", "often"]);
    let mut draft = home.read(2);
    draft["seen"] = 3.into();
    std::fs::write(home.draft(2), draft.to_string()).unwrap();
    let (_, list, _) = home.run(&[]);
    let rows: Vec<&str> = list.lines().collect();
    assert!(rows[1].ends_with("once"), "{list}");
    assert!(rows[2].ends_with("often  (seen 3 times)"), "{list}");
    let body = |number: &str| -> Value {
        serde_json::from_str(printed_body(&home.run(&["show", number]).1)).unwrap()
    };
    assert_eq!(body("2")["seen"], 3);
    assert!(body("1").get("seen").is_none());
}

#[test]
fn a_report_over_the_size_the_service_takes_is_refused_before_the_question() {
    let home = Home::with(&["big"]);
    let mut draft = home.read(1);
    // Every field at its character limit, in characters of four bytes each.
    for (name, limit) in [
        ("goal", 300),
        ("tried", 600),
        ("box_said", 600),
        ("agent_guess", 300),
        ("would_help", 300),
    ] {
        draft["report"][name] = "\u{1f600}".repeat(limit).into();
    }
    std::fs::write(home.draft(1), draft.to_string()).unwrap();
    let (ok, said, error) = home.send("1", Some("http://127.0.0.1:9/box/feedback"), "y\n");
    assert!(!ok && error.contains("the limit is 8192"), "{error}");
    assert!(
        !said.contains("Report this issue"),
        "refused before the question: {said}"
    );
    assert!(home.draft(1).exists());
}

#[test]
fn a_denial_row_is_matched_by_its_file_name_and_never_carries_what_it_should_not() {
    let home = Home::with(&["refused"]);
    let real = home.directory.path().canonicalize().unwrap();
    let run = home.directory.path().join(".strands/box/r/b-1");
    std::fs::create_dir_all(&run).unwrap();
    let mut draft = home.read(1);
    draft["report"]["kind"] = "refusal".into();
    draft["created_at_ms"] = 1_735_689_601_000_u64.into();
    draft["run"] = json!({"box_id": "b-1"});
    let show = |records: String, said: &str| -> (Value, String) {
        std::fs::write(run.join("records.jsonl"), records).unwrap();
        let mut draft = draft.clone();
        draft["report"]["box_said"] = said.into();
        std::fs::write(home.draft(1), draft.to_string()).unwrap();
        let (ok, shown, error) = home.run(&["show", "1", "--with-denial"]);
        assert!(ok, "{error}");
        (serde_json::from_str(printed_body(&shown)).unwrap(), shown)
    };

    // The agent wrote only the file's name, and the row holds the whole path under the home
    // folder, which the report writes as `~`.
    let path = format!("{}/notes/secret-notes.txt", real.display());
    let (body, _) = show(denial_record(&path), "cat: secret-notes.txt was denied");
    assert_eq!(body["denial"]["resource"], "~/notes/secret-notes.txt");

    // A row with control characters, which JSON printing would leave as they are.
    let (body, shown) = show(
        denial_record("/x/\u{9b}31mRED\u{7f}/odd-name.txt"),
        "odd-name.txt denied",
    );
    assert_eq!(body["denial"]["resource"], "/x/31mRED/odd-name.txt");
    assert!(
        !shown.contains('\u{9b}') && !shown.contains('\u{7f}'),
        "{shown:?}"
    );

    // A row with a field the service would refuse is not sent, and `show` says why.
    let long = format!("/x/{}/long-name.txt", "d".repeat(600));
    let (body, shown) = show(denial_record(&long), "long-name.txt denied");
    assert!(body.get("denial").is_none(), "{shown}");
    assert!(
        shown.contains("over 600 characters, so it cannot be sent"),
        "{shown}"
    );
}

#[test]
fn an_edit_writes_the_home_folder_as_a_tilde() {
    let home = Home::with(&["first"]);
    let real = home.directory.path().canonicalize().unwrap();
    let editor = format!(
        r#"perl -pi -e 's{{^tried = .*}}{{tried = "cat {}/notes.txt"}}'"#,
        real.display()
    );
    let edited = output(
        home.command(&["edit", "1"])
            .env("EDITOR", editor)
            .output()
            .unwrap(),
    );
    assert!(edited.0, "{}", edited.2);
    assert_eq!(home.read(1)["report"]["tried"], "cat ~/notes.txt");
}

#[test]
fn a_report_to_this_machine_does_not_go_through_a_proxy() {
    let home = Home::with(&["first"]);
    let proxy = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    proxy.set_nonblocking(true).unwrap();
    let (endpoint, bodies) = receiver(202, r#"{"id":"7c1e"}"#);
    let pair = nix::pty::openpty(None, None).unwrap();
    File::from(pair.master.try_clone().unwrap())
        .write_all(b"y\n")
        .unwrap();
    let sent = output(
        home.command(&["send", "1"])
            .env(
                "BOX_FEEDBACK_ENDPOINT",
                endpoint.replace("127.0.0.1", "localhost"),
            )
            .env(
                "HTTP_PROXY",
                format!("http://{}", proxy.local_addr().unwrap()),
            )
            .env(
                "http_proxy",
                format!("http://{}", proxy.local_addr().unwrap()),
            )
            .stdin(File::from(pair.slave))
            .output()
            .unwrap(),
    );
    assert!(sent.0, "{}", sent.2);
    bodies
        .recv_timeout(std::time::Duration::from_secs(20))
        .unwrap();
    assert!(proxy.accept().is_err(), "the report went to the proxy");
}

#[test]
fn a_draft_older_than_a_week_is_removed_and_box_says_so() {
    let home = Home::with(&["old", "new"]);
    let week = std::time::Duration::from_secs(8 * 24 * 60 * 60);
    let file = File::options().write(true).open(home.draft(1)).unwrap();
    file.set_modified(std::time::SystemTime::now() - week)
        .unwrap();
    let (ok, list, error) = home.run(&[]);
    assert!(ok, "{error}");
    assert!(
        error.contains("box: removed 1 feedback draft(s) older than 7 days"),
        "{error}"
    );
    assert!(list.contains("new") && !list.contains("old\n"), "{list}");
    assert!(!home.draft(1).exists());
}
