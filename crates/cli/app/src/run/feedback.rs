//! `box feedback`: the operator reviews the reports an agent drafted and sends the ones they approve.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};
use strands_box_cli_feedback::{
    Draft, TEXT_FIELDS, create, drafts, expire, fingerprint, home_as_tilde, ingest, is_hidden,
    last_call, lock, queued_fingerprint, replace, validate,
};

use super::{Launcher, answer_yes, confirm, create_real_directory};
use crate::Error;
use crate::files::io_error;

const ENDPOINT: &str = "BOX_FEEDBACK_ENDPOINT";
/// The largest body the service takes, in bytes.
const BODY_CAP: usize = 8192;
const EDIT_HELP: &str = "# Edit the report, save, and quit.\n";
/// `box run` says how many drafts wait each time their number reaches a multiple of this.
const NOTICE_EVERY: usize = 5;
/// The most folders of other boxes that one run takes reports from when it ends.
const LEFT_FOLDERS: usize = 8;
/// The most new drafts that one run queues, at its start and its end together.
const RUN_DRAFTS: usize = 64;

/// What `box feedback` was asked to do, with the draft's number in the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedbackAction {
    /// List the waiting drafts.
    List,
    /// Print one draft and what sending it would send.
    Show(usize),
    /// Open one draft in the operator's editor.
    Edit(usize),
    /// Delete one draft, without asking first when the flag is set.
    Discard(usize, bool),
    /// Ask, then send one draft; or, with no number, go through every draft in turn.
    Send(Option<usize>),
}

/// What `box feedback send` would send for one draft.
struct Body {
    value: Value,
    text: String,
}

/// Why a draft cannot be sent as it is, without the characters a report may not hold.
fn problem(draft: &Value) -> Option<String> {
    draft.get("problem")?.as_str()?;
    Some(plain(draft, "problem", 200))
}

/// Drop the characters a report may not hold from every text value of `table`. A draft and a
/// run's records are files, and JSON printing leaves some of those characters as they are.
fn without_controls(table: &mut Map<String, Value>) {
    for value in table.values_mut() {
        if let Some(text) = value.as_str() {
            let kept: String = text
                .chars()
                .filter(|character| !is_hidden(*character))
                .collect();
            *value = kept.into();
        }
    }
}

fn failed(message: impl Into<String>) -> Error {
    Error::Feedback(message.into())
}

fn say(output: &mut impl Write, text: &str) -> Result<(), Error> {
    output
        .write_all(text.as_bytes())
        .map_err(|source| Error::Io {
            action: "print to",
            path: PathBuf::from("standard output"),
            source,
        })
}

fn millis(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis() as u64)
}

fn text<'a>(table: &'a Value, name: &str) -> &'a str {
    table.get(name).and_then(Value::as_str).unwrap_or_default()
}

/// At most `limit` characters of a draft's field for the terminal, without the characters a report
/// may not hold: a draft is a file, and what it holds must not move the cursor or hide text.
fn plain(table: &Value, name: &str, limit: usize) -> String {
    text(table, name)
        .chars()
        .filter(|character| !is_hidden(*character))
        .take(limit)
        .collect()
}

/// A draft's title for one line of the terminal: [`plain`], with a line break shown as a space.
fn title(report: &Value) -> String {
    plain(report, "title", 80).replace('\n', " ")
}

/// The run that queued `draft`: its profile, project, and box ID, which `box run --box-id` can use
/// again in another project, or null when the draft records none.
fn run_of(draft: &Draft) -> &Value {
    &draft.value["run"]
}

/// The line above one run's drafts in the list: the run's profile, project, and box ID, and how
/// long before `now` the agent wrote the first of them.
fn heading(draft: &Value, now: SystemTime) -> String {
    let written = draft["created_at_ms"].as_u64().unwrap_or_default();
    let ago = |count: u64, unit: &str| match count {
        1 => format!("1 {unit} ago"),
        _ => format!("{count} {unit}s ago"),
    };
    let age = match millis(now).saturating_sub(written) / 1000 {
        seconds @ ..60 => ago(seconds, "second"),
        seconds @ ..3600 => ago(seconds / 60, "minute"),
        seconds @ ..86400 => ago(seconds / 3600, "hour"),
        seconds => ago(seconds / 86400, "day"),
    };
    ["profile", "project", "box_id"]
        .iter()
        .map(|name| plain(&draft["run"], name, 80).replace('\n', " "))
        .filter(|part| !part.is_empty())
        .chain([age])
        .collect::<Vec<_>>()
        .join(" · ")
}

/// The address `endpoint` spells, when reports may go to it: `https` anywhere, or plain `http` to a
/// loopback IP address, and no user name or password.
fn allowed_endpoint(endpoint: &str) -> Option<reqwest::Url> {
    let url = reqwest::Url::parse(endpoint).ok()?;
    let https = url.scheme() == "https"
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none();
    (https || strands_box_cli_telemetry::is_loopback_http(&url)).then_some(url)
}

impl Launcher {
    /// The folder in the Box home that holds the drafts waiting for the operator.
    fn feedback_queue(&self) -> PathBuf {
        self.host.box_home.join("feedback/drafts")
    }

    /// Hold the queue until the returned file is dropped, so that no other `box` checks it or
    /// writes to it between one command's check and its write.
    fn feedback_lock(&self) -> Result<std::fs::File, Error> {
        let queue = self.feedback_queue();
        lock(&queue).map_err(|source| io_error("lock", &queue, source))
    }

    /// The operator's home folder as `box` knows it and as the shell names it, longest first.
    fn feedback_homes(&self) -> Vec<String> {
        let mut homes = vec![self.host.home.display().to_string()];
        homes.extend(self.host.variable("HOME").filter(|home| *home != homes[0]));
        homes.sort_by_key(|home| std::cmp::Reverse(home.len()));
        homes
    }

    /// The random ID that this installation's reports carry, made on first use and never the ID
    /// that telemetry sends.
    fn feedback_id(&self) -> Result<String, Error> {
        use std::io::Read as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let folder = self.host.box_home.join("feedback");
        let path = folder.join("id");
        let is_id = |text: &str| {
            text.len() == 36
                && text.bytes().enumerate().all(|(at, byte)| match at {
                    8 | 13 | 18 | 23 => byte == b'-',
                    _ => byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase(),
                })
        };
        let saved = || {
            let saved = std::fs::read_to_string(&path).ok()?;
            is_id(saved.trim()).then(|| saved.trim().to_owned())
        };
        if let Some(saved) = saved() {
            return Ok(saved);
        }
        create_real_directory(
            &folder,
            super::box_home_base(&self.host.home, &self.host.box_home),
        )?;
        // Each `box` that finds no whole ID waits here, so one of them makes it and the rest read it.
        let held = std::fs::File::open(&folder)
            .and_then(|held| held.lock().map(|()| held))
            .map_err(|source| io_error("lock", &folder, source))?;
        if let Some(saved) = saved() {
            return Ok(saved);
        }
        let mut bytes = [0_u8; 16];
        let random = Path::new("/dev/urandom");
        std::fs::File::open(random)
            .and_then(|mut source| source.read_exact(&mut bytes))
            .map_err(|source| io_error("read", random, source))?;
        // The version and variant bits of a random UUID.
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let id = format!(
            "{}-{}-{}-{}-{}",
            &hex[..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..]
        );
        let _ = std::fs::remove_file(&path);
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .and_then(|mut file| file.write_all(format!("{id}\n").as_bytes()))
            .map_err(|source| io_error("write", &path, source))?;
        drop(held);
        Ok(id)
    }

    fn feedback_drafts(&self) -> Result<Vec<Draft>, Error> {
        let queue = self.feedback_queue();
        let expired = expire(&queue, SystemTime::now());
        if expired > 0 {
            eprintln!("box: removed {expired} feedback draft(s) older than 7 days");
        }
        let mut waiting = drafts(&queue).map_err(|source| io_error("read", &queue, source))?;
        // One run's drafts stay together, and the runs keep the order of their first drafts.
        let runs: Vec<Value> = waiting.iter().map(|draft| run_of(draft).clone()).collect();
        waiting.sort_by_key(|draft| runs.iter().position(|run| run == run_of(draft)));
        Ok(waiting)
    }

    /// The draft numbered `number` in the list, and how many drafts are waiting.
    fn feedback_draft(&self, number: usize) -> Result<(Draft, usize), Error> {
        let mut waiting = self.feedback_drafts()?;
        let count = waiting.len();
        if number == 0 || number > count {
            return Err(failed(match count {
                0 => "no feedback drafts are waiting".to_owned(),
                _ => format!("no draft {number}; box feedback lists the {count} waiting"),
            }));
        }
        Ok((waiting.swap_remove(number - 1), count))
    }

    fn feedback_body(&self, draft: &Value) -> Result<Body, Error> {
        if let Some(problem) = problem(draft) {
            return Err(failed(format!(
                "this draft can't be sent as it is: {problem}; fix it with box feedback edit"
            )));
        }
        let id = self.feedback_id()?;
        let homes = self.feedback_homes();
        let mut report = draft["report"].as_object().cloned().unwrap_or_default();
        home_as_tilde(&mut report, &homes);
        without_controls(&mut report);
        // OpenTelemetry's names for the operating system and the processor type.
        let os = match std::env::consts::OS {
            "macos" => "darwin",
            other => other,
        };
        let arch = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            "x86_64" => "amd64",
            other => other,
        };
        let mut attributes = Map::new();
        attributes.insert("strands.feedback.author".into(), "agent".into());
        attributes.insert("strands.feedback.role".into(), "workload".into());
        attributes.insert(
            "strands.feedback.fingerprint".into(),
            fingerprint(&report).into(),
        );
        if let Some(seen) = draft["seen"].as_u64().filter(|seen| *seen > 1) {
            attributes.insert("strands.feedback.seen".into(), seen.into());
        }
        for (name, field) in report {
            attributes.insert(format!("strands.feedback.{name}"), field);
        }
        let value = json!({
            "schema_version": 2,
            "event_name": "strands.feedback.report",
            "time_unix_ms": draft["created_at_ms"].as_u64().unwrap_or_default(),
            "resource": {"service.name": "strands-box", "service.version": crate::telemetry::VERSION,
                "service.instance.id": id, "os.type": os, "host.arch": arch},
            "attributes": attributes,
        });
        let text = serde_json::to_string_pretty(&value).expect("a JSON value prints");
        Ok(Body { value, text })
    }

    /// [`Self::feedback_body`], refused when it is over the size the service takes.
    fn feedback_sendable(&self, draft: &Value) -> Result<Body, Error> {
        let body = self.feedback_body(draft)?;
        if body.text.len() > BODY_CAP {
            return Err(failed(format!(
                "this report is {} bytes and the limit is {BODY_CAP}; shorten it with box feedback edit",
                body.text.len()
            )));
        }
        Ok(body)
    }

    /// Run `box feedback`: list the waiting drafts, or show, edit, discard, or send one.
    pub fn feedback(
        &self,
        action: FeedbackAction,
        interactive: bool,
        input: &mut impl BufRead,
        output: &mut impl Write,
    ) -> Result<(), Error> {
        match action {
            FeedbackAction::List => self.feedback_list(output),
            FeedbackAction::Show(number) => self.feedback_show(number, output),
            FeedbackAction::Edit(number) => self.feedback_edit(number, output),
            FeedbackAction::Discard(number, no_ask) => {
                let (draft, _) = self.feedback_draft(number)?;
                let title = title(&draft.value["report"]);
                // The numbers shift when another run queues a draft, so the question names this one.
                if !no_ask {
                    let question = format!("Discard draft {number}: {title}?");
                    confirm(&question, interactive, input, output)?;
                }
                let _held = self.feedback_lock()?;
                std::fs::remove_file(&draft.path)
                    .map_err(|source| io_error("remove", &draft.path, source))?;
                say(output, &format!("Discarded: {title}\n"))
            }
            FeedbackAction::Send(Some(number)) => {
                self.feedback_send(number, interactive, input, output)
            }
            FeedbackAction::Send(None) => self.feedback_send_each(interactive, input, output),
        }
    }

    fn feedback_list(&self, output: &mut impl Write) -> Result<(), Error> {
        let waiting = self.feedback_drafts()?;
        if waiting.is_empty() {
            return say(output, "No feedback drafts are waiting.\n");
        }
        let now = SystemTime::now();
        let mut lines = String::new();
        for (index, draft) in waiting.iter().enumerate() {
            if index == 0 || run_of(draft) != run_of(&waiting[index - 1]) {
                let gap = if index == 0 { "" } else { "\n" };
                lines.push_str(&format!("{gap}{}\n", heading(&draft.value, now)));
            }
            let report = &draft.value["report"];
            let title = title(report);
            let note = match (draft.value.get("problem"), draft.value["seen"].as_u64()) {
                (Some(_), _) => "  (needs an edit)".to_owned(),
                (None, Some(seen)) if seen > 1 => format!("  (seen {seen} times)"),
                _ => String::new(),
            };
            lines.push_str(&format!(
                "  {:<3}{:<18}{:<12}{title}{note}\n",
                index + 1,
                plain(report, "kind", 16),
                plain(report, "unblocked", 10),
            ));
        }
        lines.push_str("\nRead one with box feedback show <#>. Nothing is sent until you run box feedback send <#>.\n");
        say(output, &lines)
    }

    fn feedback_show(&self, number: usize, output: &mut impl Write) -> Result<(), Error> {
        let (draft, count) = self.feedback_draft(number)?;
        let mut report = draft.value["report"]
            .as_object()
            .cloned()
            .unwrap_or_default();
        home_as_tilde(&mut report, &self.feedback_homes());
        let report = &Value::Object(report);
        let mut shown = format!(
            "Draft {number} of {count}: {} (unblocked: {})\n",
            plain(report, "kind", 40),
            plain(report, "unblocked", 40)
        );
        for (name, _, _) in TEXT_FIELDS {
            if report.get(*name).is_some_and(Value::is_string) {
                let value = plain(report, name, 4096);
                shown.push_str(&format!("\n{name}:\n  {}\n", value.replace('\n', "\n  ")));
            }
        }
        if let Some(problem) = problem(&draft.value) {
            shown.push_str(&format!(
                "\nThis draft can't be sent as it is: {problem}. Fix it with box feedback edit {number}, or discard it.\n"
            ));
            return say(output, &shown);
        }
        let body = self.feedback_body(&draft.value)?;
        // The operator reads the draft to shorten it, so only `send` refuses one over the limit.
        if body.text.len() > BODY_CAP {
            shown.push_str(&format!(
                "\nThis report is {} bytes and the limit is {BODY_CAP}. Shorten it with box feedback edit {number}, or discard it.\n",
                body.text.len()
            ));
            return say(output, &shown);
        }
        shown.push_str(&format!(
            "\nbox feedback send {number} would send exactly this, after asking you:\n{}\n",
            body.text
        ));
        say(output, &shown)
    }

    fn feedback_edit(&self, number: usize, output: &mut impl Write) -> Result<(), Error> {
        let (draft, _) = self.feedback_draft(number)?;
        let editor = ["VISUAL", "EDITOR"]
            .iter()
            .find_map(|name| {
                self.host
                    .variable(name)
                    .filter(|editor| !editor.trim().is_empty())
            })
            .ok_or_else(|| failed("set EDITOR to the editor that box feedback edit opens"))?;
        // A draft with a problem can hold any JSON; the page shows the text an operator can fix.
        let mut shown = draft.value["report"]
            .as_object()
            .cloned()
            .unwrap_or_default();
        shown.retain(|_, value| value.is_string());
        let page = toml::to_string_pretty(&shown).map_err(|error| failed(error.to_string()))?;
        let file = tempfile::Builder::new()
            .prefix("box-feedback-")
            .suffix(".toml")
            .tempfile()
            .map_err(|source| io_error("create", &std::env::temp_dir(), source))?;
        std::fs::write(file.path(), format!("{EDIT_HELP}{page}"))
            .map_err(|source| io_error("write", file.path(), source))?;
        let status = std::process::Command::new("sh")
            .args(["-c", &format!("{editor} \"$1\""), "sh"])
            .arg(file.path())
            .status()
            .map_err(|error| failed(format!("could not start {editor}: {error}")))?;
        if !status.success() {
            return Err(failed(format!(
                "{editor} stopped with {status}; the draft is unchanged"
            )));
        }
        let edited = std::fs::read_to_string(file.path())
            .map_err(|source| io_error("read", file.path(), source))?;
        let edited: Map<String, Value> = toml::from_str(&edited).map_err(|error| {
            failed(format!(
                "the edit is not valid TOML, so the draft is unchanged: {error}"
            ))
        })?;
        let mut report = validate(&Value::Object(edited))
            .map_err(|error| failed(format!("{error}; the draft is unchanged")))?;
        home_as_tilde(&mut report, &self.feedback_homes());
        let mut value = draft.value.clone();
        value["report"] = Value::Object(report);
        if let Some(draft) = value.as_object_mut() {
            draft.remove("problem");
        }
        if value == draft.value {
            return say(output, "No change.\n");
        }
        // Another terminal, or a run as it ends, can remove or rewrite the draft while the editor
        // is open, and saving would bring back a discarded draft or drop a counted repeat. The
        // queue is held, so none of them comes between this check and the write.
        let _held = self.feedback_lock()?;
        let current = std::fs::read(&draft.path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
        if current.as_ref() != Some(&draft.value) {
            let what = if current.is_some() {
                "changed"
            } else {
                "was removed"
            };
            return Err(failed(format!(
                "draft {number} {what} while the editor was open, so the edit is not saved"
            )));
        }
        replace(&draft.path, &value).map_err(|source| io_error("write", &draft.path, source))?;
        say(output, &format!("Saved draft {number}.\n"))
    }

    /// The address reports go to, once there is a terminal to ask on and the address is allowed.
    fn feedback_endpoint(&self, interactive: bool) -> Result<reqwest::Url, Error> {
        if !interactive {
            return Err(failed(
                "box feedback send asks before it sends, and there is no terminal to ask on",
            ));
        }
        let endpoint = self.host.variable(ENDPOINT).ok_or_else(|| {
            failed(format!(
                "no feedback address is set; set {ENDPOINT} to the address that takes reports"
            ))
        })?;
        allowed_endpoint(&endpoint).ok_or_else(|| {
            failed(format!(
                "{ENDPOINT} must be an https address, or http to a loopback IP such as 127.0.0.1, with no user name or password"
            ))
        })
    }

    /// Send `body` for `draft`, and on success move the draft to the sent folder.
    fn feedback_post(
        &self,
        endpoint: &reqwest::Url,
        draft: &Draft,
        body: &Body,
        output: &mut impl Write,
    ) -> Result<(), Error> {
        let kept =
            |why: String| failed(format!("the report was not sent: {why}; the draft is kept"));
        // Plain http is allowed only to this machine, so it never goes through a proxy.
        let local = endpoint.scheme() == "http";
        let client = reqwest::blocking::Client::builder();
        let client = if local { client.no_proxy() } else { client };
        let response = client
            .user_agent(format!("box/{}", crate::telemetry::VERSION))
            .timeout(Duration::from_secs(10))
            // Shorter than the whole wait, so a connection that never opens ends as not sent.
            .connect_timeout(Duration::from_secs(5))
            // A report is posted once: a second attempt could store it twice.
            .retry(reqwest::retry::never())
            // The operator approved one address, so a redirect is an answer, never a second request.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .and_then(|client| {
                client
                    .post(endpoint.as_str())
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(body.text.clone())
                    .send()
            })
            .map_err(|error| {
                // Without a connection the report went nowhere. After one, the service may hold
                // the report even though its answer never came.
                if error.is_builder() || error.is_connect() {
                    kept(error.without_url().to_string())
                } else {
                    failed(format!(
                        "delivery is unconfirmed: {}; the draft is kept, and sending it again may create a duplicate",
                        error.without_url()
                    ))
                }
            })?;
        let status = response.status();
        let answer: Value = response.json().unwrap_or_default();
        if status != reqwest::StatusCode::ACCEPTED {
            let reason = plain(&answer, "error", 200);
            let reason = if reason.is_empty() {
                plain(&answer, "message", 200)
            } else {
                reason
            };
            return Err(kept(
                format!("the service answered {status} {reason}")
                    .trim_end()
                    .to_owned(),
            ));
        }
        let id = plain(&answer, "id", 80);
        let sent = self.host.box_home.join("feedback/sent");
        let copy = sent.join(draft.path.file_name().unwrap_or_default());
        // The copy keeps the fingerprint from when the draft was queued, so an edit before sending
        // does not let the same problem be drafted again.
        let record = json!({"id": id, "sent_at_ms": millis(SystemTime::now()),
            "fingerprint": queued_fingerprint(&draft.value), "body": body.value});
        // The service has the report by now, so a failure here must not read as a report not sent.
        self.feedback_lock()
        .and_then(|_held| {
            create_real_directory(
                &sent,
                super::box_home_base(&self.host.home, &self.host.box_home),
            )
            .and_then(|()| create(&copy, &record).map_err(|source| io_error("write", &copy, source)))
            .and_then(|()| std::fs::remove_file(&draft.path).map_err(|source| io_error("remove", &draft.path, source)))
        })
        .map_err(|error| {
            failed(format!(
                "the report was sent (id {id}), but its draft is still waiting: {error}; discard the draft so that it is not sent twice"
            ))
        })?;
        say(
            output,
            &format!("Sent (id {id}). A copy is in {}.\n", copy.display()),
        )
    }

    fn feedback_send(
        &self,
        number: usize,
        interactive: bool,
        input: &mut impl BufRead,
        output: &mut impl Write,
    ) -> Result<(), Error> {
        let endpoint = self.feedback_endpoint(interactive)?;
        let (draft, _) = self.feedback_draft(number)?;
        let body = self.feedback_sendable(&draft.value)?;
        say(output, &format!("{}\n", body.text))?;
        if !answer_yes(&format!("Send this report to {endpoint}?"), input, output)? {
            return say(output, "Not sent. The draft is kept.\n");
        }
        self.feedback_post(&endpoint, &draft, &body, output)
    }

    /// Show each waiting draft in turn, and send, keep, or discard it as the operator answers.
    fn feedback_send_each(
        &self,
        interactive: bool,
        input: &mut impl BufRead,
        output: &mut impl Write,
    ) -> Result<(), Error> {
        let endpoint = self.feedback_endpoint(interactive)?;
        let waiting = self.feedback_drafts()?;
        if waiting.is_empty() {
            return say(output, "No feedback drafts are waiting.\n");
        }
        let (mut sent, mut discarded) = (0, 0);
        for (index, draft) in waiting.iter().enumerate() {
            say(
                output,
                &format!("\nDraft {} of {}\n", index + 1, waiting.len()),
            )?;
            let body = match self.feedback_sendable(&draft.value) {
                Ok(body) => body,
                Err(problem) => {
                    say(output, &format!("{problem}\nKept.\n"))?;
                    continue;
                }
            };
            say(output, &format!("{}\n", body.text))?;
            say(
                output,
                &format!(
                    "Send this report to {endpoint}? [y] send, [n] keep, [d] discard, [q] stop: "
                ),
            )?;
            let _ = output.flush();
            let mut answer = String::new();
            let read = input
                .read_line(&mut answer)
                .map_err(|source| io_error("read", Path::new("stdin"), source))?;
            match answer.trim().to_ascii_lowercase().as_str() {
                "y" | "yes" => {
                    self.feedback_post(&endpoint, draft, &body, output)?;
                    sent += 1;
                }
                "d" | "discard" => {
                    let _held = self.feedback_lock()?;
                    std::fs::remove_file(&draft.path)
                        .map_err(|source| io_error("remove", &draft.path, source))?;
                    discarded += 1;
                    say(output, "Discarded.\n")?;
                }
                "q" | "quit" => break,
                _ if read == 0 => break,
                _ => say(output, "Kept.\n")?,
            }
        }
        let kept = waiting.len() - sent - discarded;
        say(
            output,
            &format!("\nSent {sent}, discarded {discarded}, kept {kept}.\n"),
        )
    }

    /// Make the folder that the agent drafts its reports in for the run of the box `box_id` whose
    /// `box.toml` is `config`. A box that runs again has the same folder, so what a killed run
    /// of it left there is queued first, under `project`: the project that the box was last in.
    /// Returns the folder, and how many drafts that queued, which count toward the run's
    /// [`RUN_DRAFTS`].
    pub fn feedback_start(
        &self,
        box_id: &str,
        profile: &str,
        project: &Path,
        config: &Path,
    ) -> Option<(PathBuf, usize)> {
        use std::os::unix::fs::DirBuilderExt as _;
        let inbox = self.feedback_inbox(config)?;
        let now = SystemTime::now();
        let queued = self
            .feedback_take(&inbox, box_id, profile, project, now, RUN_DRAFTS)
            .unwrap_or_else(|error| {
                eprintln!("box: could not queue the agent's feedback reports: {error}");
                0
            });
        // An agent's file tool makes the folder too, so a failure here is not the run's.
        let _ = std::fs::DirBuilder::new().mode(0o700).create(&inbox);
        Some((inbox, queued))
    }

    /// Queue at most `limit` new reports from the folder `inbox`, which the agent of the box
    /// `box_id` drafted in `project`, and remove the folder when nothing stays in it. Returns how
    /// many it queued.
    fn feedback_take(
        &self,
        inbox: &Path,
        box_id: &str,
        profile: &str,
        project: &Path,
        started: SystemTime,
        limit: usize,
    ) -> Result<usize, Error> {
        if !inbox.symlink_metadata().is_ok_and(|inbox| inbox.is_dir()) {
            return Ok(0);
        }
        let queue = self.feedback_queue();
        let homes = self.feedback_homes();
        let mut run = Map::new();
        run.insert("box_id".into(), box_id.into());
        run.insert("profile".into(), profile.into());
        run.insert("project".into(), project.display().to_string().into());
        home_as_tilde(&mut run, &homes);
        create_real_directory(
            &queue,
            super::box_home_base(&self.host.home, &self.host.box_home),
        )?;
        let run = Value::Object(run);
        let taken = ingest(inbox, &queue, Some(&run), &homes, started, limit)
            .map_err(|source| io_error("write", &queue, source));
        // Its run is over, so the folder goes, unless a file in it is still to be taken.
        let _ = std::fs::remove_dir(inbox);
        let taken = taken?;
        if taken.discarded > 0 {
            eprintln!(
                "box: discarded {} feedback file(s) from the agent: not a report",
                taken.discarded
            );
        }
        Ok(taken.queued)
    }

    /// Queue the reports the agent left during the run of `profile` in `project` that began at
    /// `started` and whose `box.toml` is `config`, and say at most one thing about the drafts.
    /// `start` is what [`Self::feedback_start`] returned: a run that fails before its box starts
    /// has no `box.toml` left to find its folder by.
    pub fn feedback_notice(
        &self,
        box_id: &str,
        profile: &str,
        project: &Path,
        config: &Path,
        started: SystemTime,
        start: Option<(PathBuf, usize)>,
    ) {
        let (own, queued) = start.unzip();
        let queue = self.feedback_queue();
        // Before the inbox is read, so a report sent more than 7 days ago can be drafted again.
        let expired = expire(&queue, SystemTime::now());
        if expired > 0 {
            eprintln!("box: removed {expired} feedback draft(s) older than 7 days");
        }
        let before: Vec<PathBuf> = drafts(&queue)
            .unwrap_or_default()
            .into_iter()
            .map(|draft| draft.path)
            .collect();
        let runs = self.runs_root();
        let recorded = std::fs::read(config.with_file_name(super::PROFILE_RECORD)).ok();
        let mut room = RUN_DRAFTS.saturating_sub(queued.unwrap_or(0));
        let mut left = 0;
        let inboxes = own
            .iter()
            .flat_map(|own| self.feedback_inboxes(own, box_id));
        for (inbox, id) in inboxes {
            // The agent names the folders. One is another box's only when `box` has that box's
            // own record and the box is this profile's.
            let run = runs.join(&id);
            let known = std::fs::read(run.join(super::PROFILE_RECORD)).ok();
            let other = id != box_id;
            if other && (known.is_none() || known != recorded || left == LEFT_FOLDERS) {
                continue;
            }
            // A box that runs still drafts in its folder, and a box that is held cannot start.
            let Ok(super::Hold::Free(_held)) = super::hold(&runs, &id) else {
                continue;
            };
            // Another box's reports are from the project that the box itself records.
            let project = if other {
                super::recorded_workspace(&run.join("box.toml"))
                    .ok()
                    .flatten()
            } else {
                Some(project.to_path_buf())
            };
            let Some(project) = project else {
                continue;
            };
            // Only a folder that is taken counts, so boxes that are running use up none.
            left += usize::from(other);
            match self.feedback_take(&inbox, &id, profile, &project, started, room) {
                Ok(taken) => room -= taken,
                Err(error) => {
                    eprintln!("box: could not queue the agent's feedback reports: {error}");
                    break;
                }
            }
        }
        let waiting = drafts(&queue).unwrap_or_default();
        // A report that another box left is not this run's agent being blocked.
        let blocked = waiting.iter().any(|draft| {
            !before.contains(&draft.path)
                && text(&draft.value["run"], "box_id") == box_id
                && text(&draft.value["report"], "unblocked") == "no"
        });
        if blocked {
            eprintln!(
                "box: Box blocked your agent, and it drafted a report; review it with: box feedback"
            );
        } else if waiting.len() / NOTICE_EVERY > before.len() / NOTICE_EVERY {
            eprintln!(
                "box: {} feedback drafts are waiting; review them with: box feedback",
                waiting.len()
            );
        } else {
            match last_call(&queue, SystemTime::now()) {
                0 => {}
                1 => eprintln!(
                    "box: 1 feedback draft is deleted within a day; review it with: box feedback"
                ),
                count => eprintln!(
                    "box: {count} feedback drafts are deleted within a day; review them with: box feedback"
                ),
            }
        }
    }

    /// The folders that can hold reports to take when the run of the box `box_id` ends, whose
    /// own folder is `own`, each with the box ID in its name: the run's own, then each that
    /// another box has in the same temporary folder, as a killed run leaves one.
    fn feedback_inboxes(&self, own: &Path, box_id: &str) -> Vec<(PathBuf, String)> {
        let left = own
            .parent()
            .and_then(|folder| std::fs::read_dir(folder).ok());
        let left = left.into_iter().flatten().flatten().filter_map(|entry| {
            let name = entry.file_name();
            let id = name.to_str()?.strip_prefix(crate::tool::FEEDBACK_FOLDER)?;
            (id != box_id && super::is_run_id(id)).then(|| (entry.path(), id.to_owned()))
        });
        std::iter::once((own.to_path_buf(), box_id.to_owned()))
            .chain(left)
            .collect()
    }

    /// The folder an agent drafts its reports in for the run whose `box.toml` is `config`: the
    /// run's own folder in the temporary folder that `box.toml` gives the agent, when that
    /// temporary folder is in the storage of the profile that the run's folder records.
    fn feedback_inbox(&self, config: &Path) -> Option<PathBuf> {
        let run = config.parent()?;
        let record = std::fs::read_to_string(run.join(super::PROFILE_RECORD)).ok()?;
        let profile = super::profile_of(&record)?;
        let config: toml::Value = toml::from_str(&std::fs::read_to_string(config).ok()?).ok()?;
        let temporary = Path::new(config.get("agent")?.get("env")?.get("TMPDIR")?.as_str()?);
        // The real path is judged and then used, so `..` or a link in the spelling changes nothing.
        let temporary = std::fs::canonicalize(temporary).ok()?;
        // Storage holds every profile's folder, and another profile's reports are not this run's.
        let storage = std::fs::canonicalize(self.storage_folder(profile)).ok()?;
        temporary
            .starts_with(storage)
            .then(|| crate::tool::feedback_folder(&temporary, run))
    }
}
