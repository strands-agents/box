//! `box feedback`: the operator reviews the reports an agent drafted and sends the ones they approve.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};
use strands_box_cli_feedback::{
    Draft, TEXT_FIELDS, create, drafts, expire, fingerprint, home_as_tilde, ingest, replace,
    validate,
};

use super::{Launcher, RUNS, answer_yes, create_real_directory};
use crate::Error;

const ENDPOINT: &str = "BOX_FEEDBACK_ENDPOINT";
/// The largest body the service takes, in bytes.
const BODY_CAP: usize = 8192;
/// The longest field of a denial row the service takes, in characters.
const DENIAL_CAP: usize = 600;
const EDIT_HELP: &str = "# Edit the report, save, and quit.\n";

/// What `box feedback` was asked to do, with the draft's number in the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedbackAction {
    /// List the waiting drafts.
    List,
    /// Print one draft and what sending it would send, with the run's denial row when asked.
    Show(usize, bool),
    /// Open one draft in the operator's editor.
    Edit(usize),
    /// Delete one draft.
    Discard(usize),
    /// Ask, then send one draft; or, with no number, go through every draft in turn.
    Send(Option<usize>, bool),
}

/// What `box feedback send` would send for one draft.
struct Body {
    value: Value,
    text: String,
    /// What the operator should know about the run's denial row, when there is one.
    note: Option<String>,
}

/// Why a draft cannot be sent as it is, without control characters: the rule can name a field that
/// the agent chose.
fn problem(draft: &Value) -> Option<String> {
    draft.get("problem")?.as_str()?;
    Some(plain(draft, "problem", 200))
}

/// Drop control characters from every text value of `table`, keeping line breaks. A draft and a
/// run's records are files, and JSON printing leaves some control characters as they are.
fn without_controls(table: &mut Map<String, Value>) {
    for value in table.values_mut() {
        if let Some(text) = value.as_str() {
            let kept: String = text
                .chars()
                .filter(|character| *character == '\n' || !character.is_control())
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

fn io(action: &'static str, path: &Path) -> impl FnOnce(std::io::Error) -> Error {
    move |source| Error::Io {
        action,
        path: path.to_path_buf(),
        source,
    }
}

fn millis(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis() as u64)
}

fn text<'a>(table: &'a Value, name: &str) -> &'a str {
    table.get(name).and_then(Value::as_str).unwrap_or_default()
}

/// At most `limit` characters of a draft's field for the terminal, without control characters: a
/// draft is a file, and what it holds must not move the cursor or retitle the window.
fn plain(table: &Value, name: &str, limit: usize) -> String {
    text(table, name)
        .chars()
        .filter(|character| *character == '\n' || !character.is_control())
        .take(limit)
        .collect()
}

/// Whether `report` names the file or host of a denial: the resource as recorded, a host without
/// its port, or the last part of a path, since the agent can write `~` where the record has the
/// home folder.
fn names_resource(report: &str, resource: &str) -> bool {
    let host = resource
        .rsplit_once(':')
        .filter(|(_, port)| !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()))
        .map(|(host, _)| host);
    let file = resource.rsplit('/').next().filter(|name| name.len() >= 4);
    [Some(resource), host, file]
        .into_iter()
        .flatten()
        .any(|name| !name.is_empty() && report.contains(name))
}

/// Whether reports may go to `endpoint`: `https` anywhere, `http` only on this machine.
fn allowed_endpoint(endpoint: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(endpoint) else {
        return false;
    };
    match url.scheme() {
        "https" => url.host_str().is_some(),
        "http" => matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "localhost")),
        _ => false,
    }
}

impl Launcher {
    /// The folder that holds the drafts waiting for the operator. It is in the Box home, which
    /// `box` lets no profile grant for writing, so no agent changes a queued report.
    fn feedback_queue(&self) -> PathBuf {
        self.host.box_home.join("feedback/drafts")
    }

    /// The operator's home folder as `box` knows it and as the shell names it, longest first. A
    /// report writes each as `~`.
    fn feedback_homes(&self) -> Vec<String> {
        let mut homes = vec![self.host.home.display().to_string()];
        homes.extend(self.host.variable("HOME").filter(|home| *home != homes[0]));
        homes.sort_by_key(|home| std::cmp::Reverse(home.len()));
        homes
    }

    /// The random ID that this installation's reports carry, made on first use. It is not the ID
    /// that telemetry sends, so the service can limit reports from one installation and cannot
    /// join a report to that installation's telemetry.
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
        if let Ok(saved) = std::fs::read_to_string(&path)
            && is_id(saved.trim())
        {
            return Ok(saved.trim().to_owned());
        }
        let mut bytes = [0_u8; 16];
        let random = Path::new("/dev/urandom");
        std::fs::File::open(random)
            .and_then(|mut source| source.read_exact(&mut bytes))
            .map_err(io("read", random))?;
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
        create_real_directory(
            &folder,
            super::box_home_base(&self.host.home, &self.host.box_home),
        )?;
        let _ = std::fs::remove_file(&path);
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .and_then(|mut file| file.write_all(format!("{id}\n").as_bytes()))
            .map_err(io("write", &path))?;
        Ok(id)
    }

    fn feedback_drafts(&self) -> Result<Vec<Draft>, Error> {
        let queue = self.feedback_queue();
        let expired = expire(&queue, SystemTime::now());
        if expired > 0 {
            eprintln!("box: removed {expired} feedback draft(s) older than 7 days");
        }
        drafts(&queue).map_err(io("read", &queue))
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

    /// For a refusal, the last enforced denial that the draft's run recorded before the draft was
    /// written and that the report is about. A run can hold several denials before the agent
    /// writes anything, so the time alone does not say which one a report means.
    fn feedback_denial(&self, draft: &Value) -> Option<Value> {
        if text(&draft["report"], "kind") != "refusal" {
            return None;
        }
        let id = draft["run"]["box_id"].as_str()?;
        if id.is_empty()
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return None;
        }
        let journal = self.host.box_home.join(RUNS).join(id).join("records.jsonl");
        let written = UNIX_EPOCH + Duration::from_millis(draft["created_at_ms"].as_u64()?);
        let said = text(&draft["report"], "box_said");
        let report = ["title", "goal", "tried", "box_said"]
            .map(|name| text(&draft["report"], name))
            .join("\n");
        // What Box said names the refused resource. The rest of the report can also name a later
        // denial, such as a file that the refused command would have written.
        let (mut in_said, mut last) = (None, None);
        crate::records::saved(&self.host.home, &journal)?.each(|decision| {
            if !decision.permitted
                && decision.time.is_some_and(|time| time <= written)
                && names_resource(&report, decision.resource)
            {
                let denial = json!({"action": decision.action, "resource": decision.resource,
                    "rule": decision.rule, "reason": decision.reason.unwrap_or_default()});
                if names_resource(said, decision.resource) {
                    in_said = Some(denial.clone());
                }
                last = Some(denial);
            }
        });
        in_said.or(last)
    }

    fn feedback_body(&self, draft: &Value, with_denial: bool) -> Result<Body, Error> {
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
        let mut value = json!({
            "schema_version": 1,
            "feedback_id": id,
            "source": "agent",
            "created_at_ms": draft["created_at_ms"].as_u64().unwrap_or_default(),
            "fingerprint": fingerprint(&report),
            "box": {"version": env!("CARGO_PKG_VERSION"), "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH},
            "report": report,
        });
        if let Some(seen) = draft["seen"].as_u64().filter(|seen| *seen > 1) {
            value["seen"] = seen.into();
        }
        // The row names a file or a host, so it goes only when the operator asks for it.
        let mut note = None;
        if let Some(mut denial) = self.feedback_denial(draft) {
            if let Some(row) = denial.as_object_mut() {
                home_as_tilde(row, &homes);
                without_controls(row);
            }
            let fits = |field: &Value| {
                field
                    .as_str()
                    .is_some_and(|text| text.chars().count() <= DENIAL_CAP)
            };
            let what = format!(
                "{} on {}",
                plain(&denial, "action", 40),
                plain(&denial, "resource", 200)
            );
            if !denial.as_object().is_some_and(|row| row.values().all(fits)) {
                note = Some(format!(
                    "This run's policy history has a row for this refusal ({what}), but one of its fields is over 600 characters, so it cannot be sent."
                ));
            } else if with_denial {
                value["denial"] = denial;
                note = Some(format!(
                    "The denial block is this run's policy-history row for this refusal ({what})."
                ));
            } else {
                note = Some(format!(
                    "This run's policy history has a row for this refusal ({what}). It is not in the report; add it with --with-denial."
                ));
            }
        }
        let text = serde_json::to_string_pretty(&value).expect("a JSON value prints");
        if text.len() > BODY_CAP {
            return Err(failed(format!(
                "this report is {} bytes and the limit is {BODY_CAP}; shorten it with box feedback edit",
                text.len()
            )));
        }
        Ok(Body { value, text, note })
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
            FeedbackAction::Show(number, with_denial) => {
                self.feedback_show(number, with_denial, output)
            }
            FeedbackAction::Edit(number) => self.feedback_edit(number, output),
            FeedbackAction::Discard(number) => {
                let (draft, _) = self.feedback_draft(number)?;
                std::fs::remove_file(&draft.path).map_err(io("remove", &draft.path))?;
                say(
                    output,
                    &format!(
                        "Discarded: {}\n",
                        plain(&draft.value["report"], "title", 80)
                    ),
                )
            }
            FeedbackAction::Send(Some(number), with_denial) => {
                self.feedback_send(number, with_denial, interactive, input, output)
            }
            FeedbackAction::Send(None, with_denial) => {
                self.feedback_send_each(with_denial, interactive, input, output)
            }
        }
    }

    fn feedback_list(&self, output: &mut impl Write) -> Result<(), Error> {
        let waiting = self.feedback_drafts()?;
        if waiting.is_empty() {
            return say(output, "No feedback drafts are waiting.\n");
        }
        let mut lines = format!("{:<3}{:<18}{:<12}TITLE\n", "#", "KIND", "UNBLOCKED");
        for (index, draft) in waiting.iter().enumerate() {
            let report = &draft.value["report"];
            let title = plain(report, "title", 80);
            let note = match (draft.value.get("problem"), draft.value["seen"].as_u64()) {
                (Some(_), _) => "  (needs an edit)".to_owned(),
                (None, Some(seen)) if seen > 1 => format!("  (seen {seen} times)"),
                _ => String::new(),
            };
            lines.push_str(&format!(
                "{:<3}{:<18}{:<12}{title}{note}\n",
                index + 1,
                plain(report, "kind", 16),
                plain(report, "unblocked", 10),
            ));
        }
        lines.push_str("\nRead one with box feedback show <#>. Nothing is sent until you run box feedback send <#>.\n");
        say(output, &lines)
    }

    fn feedback_show(
        &self,
        number: usize,
        with_denial: bool,
        output: &mut impl Write,
    ) -> Result<(), Error> {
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
        let body = self.feedback_body(&draft.value, with_denial)?;
        shown.push_str(&format!(
            "\nbox feedback send {number} would send exactly this, after asking you:\n{}\n",
            body.text
        ));
        if let Some(note) = &body.note {
            shown.push_str(&format!("\n{note}\n"));
        }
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
            .map_err(io("create", &std::env::temp_dir()))?;
        std::fs::write(file.path(), format!("{EDIT_HELP}{page}"))
            .map_err(io("write", file.path()))?;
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
        let edited = std::fs::read_to_string(file.path()).map_err(io("read", file.path()))?;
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
        replace(&draft.path, &value).map_err(io("write", &draft.path))?;
        say(output, &format!("Saved draft {number}.\n"))
    }

    /// The address reports go to, once there is a terminal to ask on and the address is allowed.
    fn feedback_endpoint(&self, interactive: bool) -> Result<String, Error> {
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
        if !allowed_endpoint(&endpoint) {
            return Err(failed(format!(
                "{ENDPOINT} must be an https address, or an http address on this machine"
            )));
        }
        Ok(endpoint)
    }

    /// Send `body` for `draft`, and on success move the draft to the sent folder.
    fn feedback_post(
        &self,
        endpoint: &str,
        draft: &Draft,
        body: &Body,
        output: &mut impl Write,
    ) -> Result<(), Error> {
        let kept =
            |why: String| failed(format!("the report was not sent: {why}; the draft is kept"));
        // Plain http is allowed only to this machine, so it never goes through a proxy.
        let local = endpoint.starts_with("http://");
        let client = reqwest::blocking::Client::builder();
        let client = if local { client.no_proxy() } else { client };
        let response = client
            .timeout(Duration::from_secs(10))
            // The operator approved one address, so a redirect is an answer, never a second request.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .and_then(|client| {
                client
                    .post(endpoint)
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(body.text.clone())
                    .send()
            })
            .map_err(|error| kept(error.without_url().to_string()))?;
        let status = response.status();
        let answer: Value = response.json().unwrap_or_default();
        if status != reqwest::StatusCode::ACCEPTED {
            let reason = text(&answer, "error");
            let reason = if reason.is_empty() {
                text(&answer, "message")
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
        create_real_directory(
            &sent,
            super::box_home_base(&self.host.home, &self.host.box_home),
        )?;
        let copy = sent.join(draft.path.file_name().unwrap_or_default());
        let record = json!({"id": id, "sent_at_ms": millis(SystemTime::now()), "body": body.value});
        create(&copy, &record).map_err(io("write", &copy))?;
        std::fs::remove_file(&draft.path).map_err(io("remove", &draft.path))?;
        say(
            output,
            &format!("Sent (id {id}). A copy is in {}.\n", copy.display()),
        )
    }

    fn feedback_send(
        &self,
        number: usize,
        with_denial: bool,
        interactive: bool,
        input: &mut impl BufRead,
        output: &mut impl Write,
    ) -> Result<(), Error> {
        let endpoint = self.feedback_endpoint(interactive)?;
        let (draft, _) = self.feedback_draft(number)?;
        let body = self.feedback_body(&draft.value, with_denial)?;
        say(output, &format!("{}\n", body.text))?;
        if let Some(note) = &body.note {
            say(output, &format!("{note}\n"))?;
        }
        say(output, &format!("It goes to {endpoint}.\n"))?;
        if !answer_yes("Report this issue to the Box team?", input, output)? {
            return say(output, "Not sent. The draft is kept.\n");
        }
        self.feedback_post(&endpoint, &draft, &body, output)
    }

    /// Show each waiting draft in turn, and send, keep, or discard it as the operator answers.
    fn feedback_send_each(
        &self,
        with_denial: bool,
        interactive: bool,
        input: &mut impl BufRead,
        output: &mut impl Write,
    ) -> Result<(), Error> {
        let endpoint = self.feedback_endpoint(interactive)?;
        let waiting = self.feedback_drafts()?;
        if waiting.is_empty() {
            return say(output, "No feedback drafts are waiting.\n");
        }
        say(output, &format!("Reports go to {endpoint}.\n"))?;
        let (mut sent, mut discarded) = (0, 0);
        for (index, draft) in waiting.iter().enumerate() {
            say(
                output,
                &format!("\nDraft {} of {}\n", index + 1, waiting.len()),
            )?;
            let body = match self.feedback_body(&draft.value, with_denial) {
                Ok(body) => body,
                Err(problem) => {
                    say(output, &format!("{problem}\nKept.\n"))?;
                    continue;
                }
            };
            say(output, &format!("{}\n", body.text))?;
            if let Some(note) = &body.note {
                say(output, &format!("{note}\n"))?;
            }
            say(
                output,
                "Report this issue to the Box team? [y] send, [n] keep, [d] discard, [q] stop: ",
            )?;
            let _ = output.flush();
            let mut answer = String::new();
            let read = input
                .read_line(&mut answer)
                .map_err(io("read", Path::new("stdin")))?;
            match answer.trim().to_ascii_lowercase().as_str() {
                "y" | "yes" => {
                    self.feedback_post(&endpoint, draft, &body, output)?;
                    sent += 1;
                }
                "d" | "discard" => {
                    std::fs::remove_file(&draft.path).map_err(io("remove", &draft.path))?;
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

    /// Queue the reports the agent left during the run whose `box.toml` is `config`, and say when
    /// drafts are waiting.
    pub fn feedback_notice(&self, box_id: &str, config: &Path) {
        let queue = self.feedback_queue();
        let base = super::box_home_base(&self.host.home, &self.host.box_home);
        // Before the inbox is read, so a report sent more than 7 days ago can be drafted again.
        let expired = expire(&queue, SystemTime::now());
        if expired > 0 {
            eprintln!("box: removed {expired} feedback draft(s) older than 7 days");
        }
        let taken = self
            .feedback_inbox(config)
            .filter(|inbox| inbox.symlink_metadata().is_ok_and(|inbox| inbox.is_dir()))
            .filter(|_| create_real_directory(&queue, base).is_ok())
            .and_then(|inbox| ingest(&inbox, &queue, Some(box_id), &self.feedback_homes()).ok())
            .unwrap_or_default();
        if taken.repeats > 0 {
            eprintln!(
                "box: {} feedback report(s) repeat one that is already waiting or sent, and were not queued again",
                taken.repeats
            );
        }
        if taken.discarded > 0 {
            eprintln!(
                "box: discarded {} feedback file(s) from the agent: not a report, or past the limit of 3 for one run",
                taken.discarded
            );
        }
        match drafts(&queue).map_or(0, |waiting| waiting.len()) {
            0 => {}
            1 => eprintln!("box: 1 feedback draft is waiting; review it with: box feedback"),
            count => eprintln!(
                "box: {count} feedback drafts are waiting; review them with: box feedback"
            ),
        }
    }

    /// The folder an agent drafts its reports in: `box-feedback` in the temporary folder that the
    /// run's `box.toml` at `config` gives the agent. Only a temporary folder in the profile's
    /// storage counts: a profile can point `TMPDIR` at the project, and `box` empties this folder.
    fn feedback_inbox(&self, config: &Path) -> Option<PathBuf> {
        let config: toml::Value = toml::from_str(&std::fs::read_to_string(config).ok()?).ok()?;
        let temporary = Path::new(config.get("agent")?.get("env")?.get("TMPDIR")?.as_str()?);
        // The real path is judged and then used, so `..` or a link in the spelling changes nothing.
        let temporary = std::fs::canonicalize(temporary).ok()?;
        let storage = std::fs::canonicalize(self.host.box_home.join("storage")).ok()?;
        temporary
            .starts_with(storage)
            .then(|| temporary.join("box-feedback"))
    }
}
