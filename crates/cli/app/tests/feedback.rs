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

/// The version a report carries: three numbers, without a prerelease label, as the service requires.
const VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION_MAJOR"),
    ".",
    env!("CARGO_PKG_VERSION_MINOR"),
    ".",
    env!("CARGO_PKG_VERSION_PATCH"),
);

fn report(title: &str) -> Value {
    json!({"kind": "tool_differs", "unblocked": "workaround", "title": title,
        "goal": "fetch a page", "tried": "curl --retry 3", "box_output": "invalid option '--retry'"})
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
        let mut command = self.command(&["send", number]);
        if let Some(endpoint) = endpoint {
            command.env("BOX_FEEDBACK_ENDPOINT", endpoint);
        }
        on_terminal(command, answer)
    }
}

/// Run `command` with one terminal as its input and its output, type `answer`, and return what it
/// printed on the terminal and on stderr.
fn on_terminal(mut command: Command, answer: &str) -> (bool, String, String) {
    let pair = nix::pty::openpty(None, None).unwrap();
    let mut terminal = File::from(pair.master);
    terminal.write_all(answer.as_bytes()).unwrap();
    let slave = File::from(pair.slave);
    let child = command
        .stdin(slave.try_clone().unwrap())
        .stdout(slave)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The command held this side of the terminal, and the read below ends once no process does.
    drop(command);
    let printed = std::thread::spawn(move || {
        let mut printed = Vec::new();
        let mut bytes = [0; 4096];
        while let Ok(count @ 1..) = terminal.read(&mut bytes) {
            printed.extend_from_slice(&bytes[..count]);
        }
        printed
    });
    let done = child.wait_with_output().unwrap();
    // A terminal ends each line with a carriage return before the line break.
    let printed = String::from_utf8(printed.join().unwrap())
        .unwrap()
        .replace("\r\n", "\n");
    (
        done.status.success(),
        printed,
        String::from_utf8(done.stderr).unwrap(),
    )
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

/// [`receiver`], with `headers` (each ending in a line break) added to its answer. A `status` of 0
/// takes the request and closes the connection without an answer.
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
                let agent = format!("user-agent: box/{VERSION}\r\n");
                assert!(head.to_ascii_lowercase().contains(&agent), "{head}");
                break body.to_owned();
            }
        };
        if status > 0 {
            write!(
                stream,
                "HTTP/1.1 {status} X\r\n{headers}content-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{answer}",
                answer.len()
            )
            .unwrap();
        }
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
        home.run(&["list"]),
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
        rows[1].starts_with("  1  tool_differs") && rows[1].ends_with("first"),
        "{list}"
    );
    assert!(
        rows[2].starts_with("  2  tool_differs") && rows[2].ends_with("second"),
        "{list}"
    );

    let (ok, shown, _) = home.run(&["show", "2"]);
    assert!(ok, "{shown}");
    let body: Value = serde_json::from_str(printed_body(&shown)).unwrap();
    let attributes = &body["attributes"];
    for (name, field) in report("second").as_object().unwrap() {
        assert_eq!(&attributes[format!("strands.feedback.{name}")], field);
    }
    assert_eq!(body["schema_version"], 2);
    assert_eq!(body["event_name"], "strands.feedback.report");
    assert_eq!(body["time_unix_ms"], 2, "when the agent wrote draft 2");
    assert_eq!(attributes["strands.feedback.author"], "agent");
    assert_eq!(attributes["strands.feedback.role"], "workload");
    let fingerprint = attributes["strands.feedback.fingerprint"].as_str();
    assert_eq!(fingerprint.unwrap().len(), 16);
    // The report carries an ID of its own, made once, and never the one that telemetry sends.
    let id = body["resource"]["service.instance.id"]
        .as_str()
        .unwrap()
        .to_owned();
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
        again["resource"]["service.instance.id"],
        id.as_str(),
        "the ID is the same on every report"
    );
    assert_eq!(body["resource"]["service.name"], "strands-box");
    assert_eq!(body["resource"]["service.version"], VERSION);
    let os = body["resource"]["os.type"].as_str().unwrap();
    assert!(os == "linux" || os == "darwin", "{os}");
    let arch = body["resource"]["host.arch"].as_str().unwrap();
    assert!(arch == "arm64" || arch == "amd64", "{arch}");

    let (ok, _, error) = home.run(&["show", "3"]);
    assert!(!ok && error.contains("no draft 3"), "{error}");
}

#[test]
fn commands_that_start_together_on_a_new_installation_report_one_feedback_id() {
    // The first commands of an installation race to make the ID, so several rounds start a dozen.
    for round in 0..10 {
        let home = Home::with(&["first"]);
        let children: Vec<_> = (0..12)
            .map(|_| {
                home.command(&["show", "1"])
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap()
            })
            .collect();
        let mut ids: Vec<String> = children
            .into_iter()
            .map(|child| {
                let (ok, shown, error) = output(child.wait_with_output().unwrap());
                assert!(ok, "round {round}: {error}");
                let body: Value = serde_json::from_str(printed_body(&shown)).unwrap();
                body["resource"]["service.instance.id"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect();
        let saved = home.drafts().with_file_name("id");
        ids.push(std::fs::read_to_string(saved).unwrap().trim().to_owned());
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 1, "round {round}: {ids:?}");
    }
}

#[test]
fn the_list_groups_drafts_by_run_and_every_command_uses_its_numbers() {
    let home = Home::with(&["first", "second", "third"]);
    // The first and third drafts are from one run, and the second is from a later one.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let (hours, minute) = (now - 2 * 60 * 60 * 1000 - 60_000, now - 90_000);
    for (number, id, project, written) in [
        (1, "b-aaaa", "~/shop", hours),
        (2, "b-bbbb", "~/api", minute),
        (3, "b-aaaa", "~/shop", now),
    ] {
        let mut draft = home.read(number);
        draft["created_at_ms"] = written.into();
        draft["run"] = json!({"box_id": id, "profile": "claude", "project": project});
        std::fs::write(home.draft(number), draft.to_string()).unwrap();
    }
    let (ok, list, error) = home.run(&[]);
    assert!(ok, "box feedback alone lists the drafts: {error}");
    assert_eq!(home.run(&["list"]).1, list);
    let rows: Vec<&str> = list.lines().collect();
    assert_eq!(rows[0], "claude · ~/shop · b-aaaa · 2 hours ago", "{list}");
    assert!(
        rows[1].starts_with("  1  ") && rows[1].ends_with("first"),
        "{list}"
    );
    assert!(
        rows[2].starts_with("  2  ") && rows[2].ends_with("third"),
        "{list}"
    );
    assert_eq!(rows[3], "", "{list}");
    assert_eq!(rows[4], "claude · ~/api · b-bbbb · 1 minute ago", "{list}");
    assert!(
        rows[5].starts_with("  3  ") && rows[5].ends_with("second"),
        "{list}"
    );

    let (_, shown, _) = home.run(&["show", "2"]);
    assert!(
        shown.contains("\n  third\n"),
        "show 2 is row 2 of the list: {shown}"
    );
    let (_, asked, _) = home.send("2", Some("https://feedback.example/box"), "n\n");
    assert!(
        asked.contains(r#""strands.feedback.title": "third""#),
        "{asked}"
    );
    let mut each = home.command(&["send"]);
    each.env("BOX_FEEDBACK_ENDPOINT", "https://feedback.example/box");
    let (_, asked, _) = on_terminal(each, "n\nq\n");
    assert!(
        asked.contains(r#""third""#) && !asked.contains(r#""second""#),
        "send goes through the drafts in the list's order: {asked}"
    );
    let edited = home
        .command(&["edit", "2"])
        .env("EDITOR", r#"perl -pi -e 's/^title = .*/title = "edited"/'"#)
        .output()
        .unwrap();
    assert!(edited.status.success());
    assert_eq!(home.read(3)["report"]["title"], "edited");
    let (ok, said, _) = home.run(&["discard", "3", "--no-ask"]);
    assert!(ok && said.contains("Discarded: second"), "{said}");
    assert!(!home.draft(2).exists() && home.draft(3).exists());
}

#[test]
fn runs_that_reuse_a_box_id_in_different_projects_are_listed_apart() {
    let home = Home::with(&["first", "second", "third"]);
    // `box run --box-id` reuses a box, and the second run here was in another project.
    for (number, project) in [(1, "~/shop"), (2, "~/api"), (3, "~/shop")] {
        let mut draft = home.read(number);
        draft["run"] = json!({"box_id": "b-aaaa", "profile": "claude", "project": project});
        std::fs::write(home.draft(number), draft.to_string()).unwrap();
    }
    let (ok, list, error) = home.run(&["list"]);
    assert!(ok, "{error}");
    let rows: Vec<&str> = list.lines().collect();
    assert!(rows[0].starts_with("claude · ~/shop · b-aaaa · "), "{list}");
    assert!(
        rows[1].ends_with("first") && rows[2].ends_with("third"),
        "{list}"
    );
    assert_eq!(rows[3], "", "{list}");
    assert!(rows[4].starts_with("claude · ~/api · b-aaaa · "), "{list}");
    assert!(
        rows[5].starts_with("  3  ") && rows[5].ends_with("second"),
        "{list}"
    );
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
fn an_edit_is_not_saved_when_the_draft_was_discarded_or_changed_while_the_editor_was_open() {
    let home = Home::with(&["npm fails", "curl fails"]);
    let edit = |meanwhile: &str| {
        // The editor changes the page after `meanwhile` ran, as another terminal would.
        let editor = format!(r#"sh -c '{meanwhile}; perl -pi -e s/npm/pnpm/ "$1"' sh"#);
        output(
            home.command(&["edit", "1"])
                .env("EDITOR", editor)
                .output()
                .unwrap(),
        )
    };

    // A run counts a repeat on the draft, which rewrites it.
    let mut counted = home.read(1);
    counted["seen"] = 2.into();
    std::fs::write(home.draft(2).with_extension("new"), counted.to_string()).unwrap();
    let rewrite = format!(
        "mv {} {}",
        home.draft(2).with_extension("new").display(),
        home.draft(1).display()
    );
    let (ok, said, error) = edit(&rewrite);
    assert!(!ok, "{said}");
    assert!(
        error.contains("changed while the editor was open"),
        "{error}"
    );
    assert_eq!(home.read(1), counted, "the newer draft is kept as it is");

    let discard = format!(
        "{} feedback discard 1 --no-ask >/dev/null",
        env!("CARGO_BIN_EXE_box")
    );
    let (ok, said, error) = edit(&discard);
    assert!(!ok, "{said}");
    assert!(
        error.contains("removed while the editor was open"),
        "{error}"
    );
    assert!(!home.draft(1).exists(), "the discarded draft stays gone");
    let (_, list, _) = home.run(&["list"]);
    assert!(
        list.contains("curl fails") && !list.contains("npm"),
        "{list}"
    );
}

#[test]
fn discard_asks_first_and_deletes_only_the_named_draft() {
    let home = Home::with(&["first", "second", "third"]);
    // Nothing can answer, so nothing goes.
    let (ok, _, error) = home.run(&["discard", "1"]);
    assert!(!ok && error.contains("pass --no-ask"), "{error}");
    let (ok, said, _) = on_terminal(home.command(&["discard", "1"]), "n\n");
    assert!(!ok, "{said}");
    assert!(said.contains("Discard draft 1: first? [y/N]"), "{said}");
    assert!(home.draft(1).exists(), "a no keeps the draft");

    let (ok, said, error) = on_terminal(home.command(&["discard", "1"]), "y\n");
    assert!(ok, "{error}");
    assert!(said.ends_with("Discarded: first\n"), "{said}");
    assert!(!home.draft(1).exists());
    // The second draft is now the first in the list.
    let (ok, said, error) = home.run(&["discard", "1", "--no-ask"]);
    assert!(ok, "{error}");
    assert_eq!(said, "Discarded: second\n");
    assert!(!home.draft(2).exists());
    assert!(home.draft(3).exists());
}

#[test]
fn edit_and_discard_wait_while_another_command_holds_the_queue() {
    let home = Home::with(&["first"]);
    // A run holds the queue while it counts a repeat, and an edit from its check to its save.
    let held = strands_box_cli_feedback::lock(&home.drafts()).unwrap();
    let mut edit = home
        .command(&["edit", "1"])
        .env("EDITOR", "perl -pi -e s/first/edited/")
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_eq!(home.read(1)["report"]["title"], "first", "the edit waits");
    drop(held);
    assert!(edit.wait().unwrap().success());
    assert_eq!(home.read(1)["report"]["title"], "edited");

    let held = strands_box_cli_feedback::lock(&home.drafts()).unwrap();
    let mut discard = home
        .command(&["discard", "1", "--no-ask"])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert!(home.draft(1).exists(), "the discard waits for the queue");
    drop(held);
    assert!(discard.wait().unwrap().success());
    assert!(!home.draft(1).exists());
}

#[test]
fn a_title_with_a_line_break_stays_on_one_row() {
    let home = Home::with(&["fine"]);
    let mut draft = home.read(1);
    draft["report"]["title"] = "one\n2  refusal           no          two".into();
    std::fs::write(home.draft(1), draft.to_string()).unwrap();
    let (ok, said, error) = home.run(&["list"]);
    assert!(ok, "{error}");
    let rows: Vec<&str> = said.lines().filter(|line| line.contains("two")).collect();
    assert_eq!(rows.len(), 1, "{said}");
    assert!(rows[0].starts_with("  1  "), "{said}");
    let (ok, said, error) = home.run(&["discard", "1", "--no-ask"]);
    assert!(ok, "{error}");
    assert_eq!(said.lines().count(), 1, "{said}");
}

#[test]
fn a_kind_or_an_unblocked_with_a_line_break_stays_on_one_row() {
    let home = Home::with(&["fine"]);
    let (ok, said, error) = home.run(&["list"]);
    assert!(ok, "{error}");
    let lines = said.lines().count();
    let mut draft = home.read(1);
    draft["report"]["kind"] = "a\n  9  forged".into();
    draft["report"]["unblocked"] = "no\n  8  ab".into();
    std::fs::write(home.draft(1), draft.to_string()).unwrap();
    let (ok, said, error) = home.run(&["list"]);
    assert!(ok, "{error}");
    assert_eq!(said.lines().count(), lines, "{said}");
    assert!(
        !said
            .lines()
            .any(|line| line.starts_with("  9") || line.starts_with("  8")),
        "{said}"
    );
    let (ok, said, error) = home.run(&["show", "1"]);
    assert!(ok, "{error}");
    let first = said.lines().next().unwrap();
    assert!(
        first.starts_with("Draft 1 of 1: ") && first.ends_with(')'),
        "{said}"
    );
}

#[test]
fn an_answer_from_the_service_with_a_line_break_stays_on_one_line() {
    let home = Home::with(&["first"]);
    for answer in [
        r#"{"error":"too long\nforged"}"#,
        r#"{"message":"too long\nforged"}"#,
    ] {
        let (endpoint, _bodies) = receiver(400, answer);
        let (ok, _, error) = home.send("1", Some(&endpoint), "y\n");
        assert!(!ok, "{error}");
        assert!(
            !error.lines().any(|line| line.starts_with("forged")),
            "{error}"
        );
    }
    let (endpoint, _bodies) = receiver(202, r#"{"id":"srv-1\nSent (id forged)."}"#);
    let (ok, said, error) = home.send("1", Some(&endpoint), "y\n");
    assert!(ok, "{error}");
    assert!(
        !said
            .lines()
            .any(|line| line.starts_with("Sent (id forged)")),
        "{said}"
    );
}

#[test]
fn a_problem_with_a_line_break_stays_on_one_line() {
    let home = Home::with(&["fine"]);
    let mut draft = home.read(1);
    draft["problem"] = "unknown field `x\nforged`".into();
    std::fs::write(home.draft(1), draft.to_string()).unwrap();
    let (ok, said, error) = home.run(&["show", "1"]);
    assert!(ok, "{error}");
    assert!(
        !said.lines().any(|line| line.starts_with("forged")),
        "{said}"
    );
    let (ok, _, error) = home.send("1", Some("http://127.0.0.1:9/box/feedback"), "y\n");
    assert!(!ok, "{error}");
    assert!(
        !error.lines().any(|line| line.starts_with("forged")),
        "{error}"
    );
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
    // The answer is no, so a check that stops refusing an address still sends nothing to it.
    let (ok, _, error) = home.send("1", Some("http://example.com/box/feedback"), "n\n");
    assert!(!ok && error.contains("must be an https address"), "{error}");
    let (ok, _, error) = home.send(
        "1",
        Some("https://ann:secret@example.com/box/feedback"),
        "n\n",
    );
    assert!(!ok && error.contains("no user name or password"), "{error}");
    assert!(home.draft(1).exists());
}

#[test]
fn a_plain_address_is_a_loopback_address_and_never_a_name() {
    let home = Home::with(&["first"]);
    // The answer is no, so a check that stops refusing an address still sends nothing to it.
    let (ok, _, error) = home.send("1", Some("http://localhost/box/feedback"), "n\n");
    assert!(!ok && error.contains("must be an https address"), "{error}");
    let (ok, said, error) = home.send("1", Some("http://127.0.0.2:9/box/feedback"), "n\n");
    assert!(ok, "{error}");
    assert!(
        said.contains("Send this report to http://127.0.0.2:9/box/feedback? [y/N]"),
        "{said}"
    );
    assert!(home.draft(1).exists());
}

#[test]
fn send_refuses_when_its_output_is_not_a_terminal() {
    let home = Home::with(&["first"]);
    let (endpoint, _bodies) = receiver(202, r#"{"id":"7c1e"}"#);
    // The operator can answer, and what they would answer to goes to a pipe.
    let pair = nix::pty::openpty(None, None).unwrap();
    File::from(pair.master.try_clone().unwrap())
        .write_all(b"y\n")
        .unwrap();
    let (ok, said, error) = output(
        home.command(&["send", "1"])
            .env("BOX_FEEDBACK_ENDPOINT", endpoint)
            .stdin(File::from(pair.slave))
            .output()
            .unwrap(),
    );
    assert!(!ok && error.contains("there is no terminal"), "{error}");
    assert_eq!(said, "", "nothing is printed where nobody reads it");
    assert!(home.draft(1).exists());
}

#[test]
fn a_no_sends_nothing_and_keeps_the_draft() {
    let home = Home::with(&["first"]);
    // Nothing listens here, so a request would fail the command.
    let (ok, said, error) = home.send("1", Some("http://127.0.0.1:9/box/feedback"), "n\n");
    assert!(ok, "{error}");
    assert!(
        said.contains("Send this report to http://127.0.0.1:9/box/feedback? [y/N]"),
        "{said}"
    );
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
fn a_report_edited_before_it_is_sent_keeps_the_fingerprint_it_was_queued_with() {
    let home = Home::with(&["first"]);
    let mut draft = home.read(1);
    draft["fingerprint"] = "0123456789abcdef".into();
    std::fs::write(home.draft(1), draft.to_string()).unwrap();
    let edited = output(
        home.command(&["edit", "1"])
            .env("EDITOR", "perl -pi -e s/invalid/unknown/")
            .output()
            .unwrap(),
    );
    assert!(edited.0, "{}", edited.2);
    assert_eq!(
        home.read(1)["report"]["box_output"],
        "unknown option '--retry'"
    );

    let (endpoint, bodies) = receiver(202, r#"{"id":"7c1e"}"#);
    let (ok, _, error) = home.send("1", Some(&endpoint), "y\n");
    assert!(ok, "{error}");
    let received: Value = serde_json::from_str(
        &bodies
            .recv_timeout(std::time::Duration::from_secs(20))
            .unwrap(),
    )
    .unwrap();
    let copy = home
        .drafts()
        .with_file_name("sent")
        .join(home.draft(1).file_name().unwrap());
    let copy: Value = serde_json::from_slice(&std::fs::read(copy).unwrap()).unwrap();
    assert_eq!(
        copy["fingerprint"], "0123456789abcdef",
        "the next run finds the problem the agent reported"
    );
    // The service gets the fingerprint of the text the operator approved, never of the text they removed.
    let wire = received["attributes"]["strands.feedback.fingerprint"]
        .as_str()
        .unwrap();
    assert_eq!(wire.len(), 16);
    assert_ne!(wire, "0123456789abcdef");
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
fn a_report_the_service_took_without_answering_is_unconfirmed_and_never_called_not_sent() {
    let home = Home::with(&["first"]);
    // The words of an error can be on two lines.
    let plain = |error: String| error.split_whitespace().collect::<Vec<_>>().join(" ");
    let (endpoint, bodies) = receiver(0, "");
    let (ok, said, error) = home.send("1", Some(&endpoint), "y\n");
    let error = plain(error);
    assert!(!ok, "{said}");
    let received = bodies
        .recv_timeout(std::time::Duration::from_secs(20))
        .unwrap();
    assert_eq!(received, printed_body(&said), "the service has the report");
    assert!(
        error.contains("delivery is unconfirmed")
            && error.contains("sending it again may create a duplicate"),
        "{error}"
    );
    assert!(!error.contains("not sent"), "{error}");
    assert!(home.draft(1).exists(), "the draft is kept");

    // Nothing listens at this address, so the report went nowhere.
    let closed = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let endpoint = format!("http://{}/box/feedback", closed.local_addr().unwrap());
    drop(closed);
    let (ok, _, error) = home.send("1", Some(&endpoint), "y\n");
    let error = plain(error);
    assert!(!ok && error.contains("the report was not sent"), "{error}");
    assert!(!error.contains("duplicate"), "{error}");
    assert!(home.draft(1).exists());
}

// Linux drops a connection request to a listener whose queue is full; other systems may answer it.
#[cfg(target_os = "linux")]
#[test]
fn a_connection_that_never_opens_is_called_not_sent() {
    let home = Home::with(&["first"]);
    // A listener that takes no connection, with connections waiting until it holds no more.
    let full = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = full.local_addr().unwrap();
    let mut waiting = Vec::new();
    let short = std::time::Duration::from_millis(500);
    while let Ok(stream) = std::net::TcpStream::connect_timeout(&address, short) {
        waiting.push(stream);
        assert!(waiting.len() < 5000, "the listener kept taking connections");
    }
    let endpoint = format!("http://{address}/box/feedback");
    let (ok, _, error) = home.send("1", Some(&endpoint), "y\n");
    let error = error.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(!ok && error.contains("the report was not sent"), "{error}");
    assert!(!error.contains("duplicate"), "{error}");
    assert!(home.draft(1).exists());
}

#[test]
fn a_refusal_from_the_service_cannot_write_control_characters_to_the_operators_terminal() {
    let home = Home::with(&["first"]);
    let (endpoint, _bodies) = receiver(400, r#"{"error":"long\u001b]0;retitled\u0007"}"#);
    let (ok, _, error) = home.send("1", Some(&endpoint), "y\n");
    assert!(!ok, "{error}");
    assert!(error.contains("long]0;retitled"), "{error:?}");
    assert!(!error.contains(['\u{1b}', '\u{7}']), "{error:?}");
}

#[test]
fn a_draft_that_breaks_a_rule_waits_for_an_edit_before_it_can_be_sent() {
    let home = Home::with(&["fine"]);
    let mut draft = home.read(1);
    draft["report"]["title"] = "x".repeat(81).into();
    draft["problem"] = "`title` exceeds 80 characters".into();
    std::fs::write(home.draft(1), draft.to_string()).unwrap();

    let (ok, list, error) = home.run(&["list"]);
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
    let (_, list, _) = home.run(&["list"]);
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
    let (ok, said, error) = on_terminal(command, "y\nd\nn\nq\nn\n");
    assert!(ok, "{error}");
    assert!(
        said.contains(&format!("Send this report to {endpoint}? [y] send")),
        "{said}"
    );
    assert!(said.contains("Draft 4 of 5"), "{said}");
    assert!(!said.contains("Draft 5 of 5"), "q stops the walk: {said}");
    assert!(said.ends_with("Sent 1, discarded 1, kept 3.\n"), "{said}");
    let received: Value = serde_json::from_str(
        &bodies
            .recv_timeout(std::time::Duration::from_secs(20))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(received["attributes"]["strands.feedback.title"], "send me");
    assert!(!home.draft(1).exists() && !home.draft(2).exists());
    assert!(home.draft(3).exists() && home.draft(4).exists() && home.draft(5).exists());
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
    assert_eq!(
        body["attributes"]["strands.feedback.tried"],
        "cat ~/notes/todo.txt"
    );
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
    for args in [&["list"][..], &["show", "1"], &["discard", "1", "--no-ask"]] {
        let (ok, said, error) = home.run(args);
        assert!(ok, "{error}");
        assert!(
            !said.contains('\u{1b}') && !said.contains('\u{7}'),
            "{args:?}: {said:?}"
        );
    }
}

#[test]
fn a_report_that_can_be_sent_holds_no_control_character_in_its_body() {
    let home = Home::with(&["fine"]);
    let mut draft = home.read(1);
    // JSON printing leaves these two as they are.
    draft["report"]["title"] = "a\u{7f}b\u{9b}c".into();
    std::fs::write(home.draft(1), draft.to_string()).unwrap();
    let (ok, shown, error) = home.run(&["show", "1"]);
    assert!(ok, "{error}");
    assert!(
        !shown.contains('\u{7f}') && !shown.contains('\u{9b}'),
        "{shown:?}"
    );
    let body: Value = serde_json::from_str(printed_body(&shown)).unwrap();
    assert_eq!(body["attributes"]["strands.feedback.title"], "abc");
}

#[test]
fn a_report_that_is_shown_and_sent_holds_no_character_that_a_terminal_hides() {
    let home = Home::with(&["fine"]);
    // A zero-width space, an override of the reading order, and a letter from the Tags block.
    let hidden = ['\u{200b}', '\u{202e}', '\u{e0073}'];
    let mut draft = home.read(1);
    draft["report"]["title"] = "a\u{200b}b\u{202e}c\u{e0073}".into();
    std::fs::write(home.draft(1), draft.to_string()).unwrap();
    for args in [&["list"][..], &["show", "1"]] {
        let (ok, said, error) = home.run(args);
        assert!(ok, "{error}");
        assert!(!said.contains(hidden), "{args:?}: {said:?}");
    }
    let (endpoint, bodies) = receiver(202, r#"{"id":"7c1e"}"#);
    let (ok, said, error) = home.send("1", Some(&endpoint), "y\n");
    assert!(ok, "{error}");
    let received = bodies
        .recv_timeout(std::time::Duration::from_secs(20))
        .unwrap();
    assert!(!said.contains(hidden), "{said:?}");
    assert!(!received.contains(hidden), "{received:?}");
    let body: Value = serde_json::from_str(&received).unwrap();
    assert_eq!(body["attributes"]["strands.feedback.title"], "abc");
}

#[test]
fn an_edit_keeps_no_character_that_a_terminal_hides() {
    let home = Home::with(&["npm fails"]);
    // The editor writes the same three characters into the title, as UTF-8 bytes.
    let editor = r"perl -pi -e 's/npm/p\xe2\x80\x8bn\xe2\x80\xaep\xf3\xa0\x81\xb3m/'";
    let (ok, said, error) = output(
        home.command(&["edit", "1"])
            .env("EDITOR", editor)
            .output()
            .unwrap(),
    );
    assert!(ok, "{error}");
    assert_eq!(said, "Saved draft 1.\n");
    assert_eq!(home.read(1)["report"]["title"], "pnpm fails");
}

#[test]
fn a_report_that_was_sent_says_so_when_its_draft_cannot_be_moved() {
    let home = Home::with(&["first"]);
    // A file is where the folder of sent reports goes.
    std::fs::write(home.drafts().with_file_name("sent"), "").unwrap();
    let (endpoint, _bodies) = receiver(202, r#"{"id":"7c1e"}"#);
    let (ok, _, error) = home.send("1", Some(&endpoint), "y\n");
    assert!(!ok, "{error}");
    assert!(error.contains("the report was sent (id 7c1e)"), "{error}");
    assert!(home.draft(1).exists());
}

#[test]
fn a_repeated_report_shows_its_count_and_sends_it() {
    let home = Home::with(&["once", "often"]);
    for (number, seen) in [(1, 1), (2, 3)] {
        let mut draft = home.read(number);
        draft["seen"] = seen.into();
        std::fs::write(home.draft(number), draft.to_string()).unwrap();
    }
    let (_, list, _) = home.run(&["list"]);
    let rows: Vec<&str> = list.lines().collect();
    assert!(rows[1].ends_with("once"), "{list}");
    assert!(rows[2].ends_with("often  (seen 3 times)"), "{list}");
    let body = |number: &str| -> Value {
        serde_json::from_str(printed_body(&home.run(&["show", number]).1)).unwrap()
    };
    assert_eq!(body("2")["attributes"]["strands.feedback.seen"], 3);
    assert!(
        body("1")["attributes"]
            .get("strands.feedback.seen")
            .is_none()
    );
}

#[test]
fn a_report_over_the_size_the_service_takes_is_shown_and_refused_before_the_question() {
    let home = Home::with(&["big"]);
    let mut draft = home.read(1);
    // Every field at its character limit, in characters of four bytes each.
    for (name, limit) in [
        ("goal", 300),
        ("tried", 600),
        ("box_output", 600),
        ("likely_cause", 300),
        ("suggestion", 300),
    ] {
        draft["report"][name] = "\u{1f600}".repeat(limit).into();
    }
    std::fs::write(home.draft(1), draft.to_string()).unwrap();
    // The operator has to read the draft to shorten it, so `show` prints it with its size.
    let (ok, shown, error) = home.run(&["show", "1"]);
    assert!(ok, "{error}");
    assert!(
        shown.contains("\ntitle:\n  big\n") && shown.contains(&"\u{1f600}".repeat(600)),
        "{shown}"
    );
    let size = shown
        .split(" bytes and the limit is 8192")
        .next()
        .and_then(|before| before.rsplit(' ').next())
        .and_then(|size| size.parse::<usize>().ok());
    assert!(size.is_some_and(|size| size > 8192), "{shown}");
    assert!(!shown.contains("would send exactly this"), "{shown}");
    let (ok, said, error) = home.send("1", Some("http://127.0.0.1:9/box/feedback"), "y\n");
    assert!(!ok && error.contains("the limit is 8192"), "{error}");
    assert!(
        !said.contains("Send this report"),
        "refused before the question: {said}"
    );
    // `send` with no number refuses it the same way, and keeps it.
    let mut each = home.command(&["send"]);
    each.env("BOX_FEEDBACK_ENDPOINT", "http://127.0.0.1:9/box/feedback");
    let (ok, said, error) = on_terminal(each, "y\n");
    assert!(ok, "{error}");
    assert!(
        said.contains("the limit is 8192") && said.ends_with("Sent 0, discarded 0, kept 1.\n"),
        "{said}"
    );
    assert!(!said.contains("Send this report"), "{said}");
    assert!(home.draft(1).exists());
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
    // A URL's scheme is the same in either case.
    for spelling in ["http://127.0.0.1", "HTTP://127.0.0.1"] {
        let home = Home::with(&["first"]);
        let proxy = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        proxy.set_nonblocking(true).unwrap();
        let (endpoint, bodies) = receiver(202, r#"{"id":"7c1e"}"#);
        let mut command = home.command(&["send", "1"]);
        command
            .env(
                "BOX_FEEDBACK_ENDPOINT",
                endpoint.replace("http://127.0.0.1", spelling),
            )
            .env(
                "HTTP_PROXY",
                format!("http://{}", proxy.local_addr().unwrap()),
            )
            .env(
                "http_proxy",
                format!("http://{}", proxy.local_addr().unwrap()),
            );
        let sent = on_terminal(command, "y\n");
        assert!(sent.0, "{spelling}: {}", sent.2);
        bodies
            .recv_timeout(std::time::Duration::from_secs(20))
            .unwrap();
        assert!(
            proxy.accept().is_err(),
            "{spelling}: the report went to the proxy"
        );
    }
}

#[test]
fn a_draft_older_than_a_week_is_removed_and_box_says_so() {
    let home = Home::with(&["old", "new"]);
    let week = std::time::Duration::from_secs(8 * 24 * 60 * 60);
    let file = File::options().write(true).open(home.draft(1)).unwrap();
    file.set_modified(std::time::SystemTime::now() - week)
        .unwrap();
    let (ok, list, error) = home.run(&["list"]);
    assert!(ok, "{error}");
    assert!(
        error.contains("box: removed 1 feedback draft(s) older than 7 days"),
        "{error}"
    );
    assert!(list.contains("new") && !list.contains("old\n"), "{list}");
    assert!(!home.draft(1).exists());
}
