//! The rules for an agent's struggle report: its fields, limits, redaction, inbox, queue files, and fingerprint.

use nix::dir::Dir;
use nix::fcntl::{OFlag, openat};
use nix::sys::stat::Mode;
use nix::unistd::{UnlinkatFlags, unlinkat};
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};
use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::{self, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

/// How long a waiting draft and the copy of a sent report are kept.
pub const KEEP: std::time::Duration = std::time::Duration::from_secs(7 * 24 * 60 * 60);
/// The largest inbox file an ingest reads, in bytes.
const INBOX_FILE_CAP: u64 = 16 * 1024;

/// The kinds of struggle a report can name.
pub const KINDS: &[&str] = &[
    "refusal",
    "confusing_error",
    "missing_guidance",
    "tool_differs",
    "other",
];
/// Whether the agent got past the problem.
pub const UNBLOCKED: &[&str] = &["yes", "no", "workaround"];
/// A report's text fields: name, character limit, and whether it is required.
pub const TEXT_FIELDS: &[(&str, usize, bool)] = &[
    ("title", 80, true),
    ("goal", 300, true),
    ("tried", 600, true),
    ("box_output", 600, true),
    ("likely_cause", 300, false),
    ("suggestion", 300, false),
];
/// Credential prefixes and the shortest token length that counts as one.
const SECRET_PREFIXES: &[(&str, usize)] = &[
    ("AKIA", 20),
    ("ASIA", 20),
    ("ghp_", 20),
    ("gho_", 20),
    ("ghs_", 20),
    ("ghu_", 20),
    ("ghr_", 20),
    ("github_pat_", 20),
    ("sk-", 20),
    ("xoxb-", 20),
    ("xoxp-", 20),
];
fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

/// Replace tokens that start with a known credential prefix with `[redacted]`.
fn scrub(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut prev_is_token = false;
    while let Some(c) = rest.chars().next() {
        if !prev_is_token {
            let hit = SECRET_PREFIXES.iter().find(|(p, _)| rest.starts_with(p));
            if let Some((_, min)) = hit {
                let len: usize = rest
                    .chars()
                    .take_while(|c| is_token_char(*c))
                    .map(char::len_utf8)
                    .sum();
                if len >= *min {
                    out.push_str("[redacted]");
                    rest = &rest[len..];
                    prev_is_token = true;
                    continue;
                }
            }
        }
        out.push(c);
        prev_is_token = is_token_char(c);
        rest = &rest[c.len_utf8()..];
    }
    out
}

/// Whether a report may not hold `character`: a control character other than a line break, a
/// character with Unicode's `Default_Ignorable_Code_Point` property, a line or paragraph
/// separator, or an interlinear annotation mark.
pub fn is_hidden(character: char) -> bool {
    (character.is_control() && character != '\n')
        || matches!(
            character,
            '\u{ad}'
                | '\u{34f}'
                | '\u{61c}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff0}'..='\u{fffb}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

/// `text` without each terminal control sequence that starts with `ESC [`, such as a colour code.
fn without_sequences(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("\u{1b}[") {
        out.push_str(&rest[..at]);
        // The parameter and intermediate bytes, then the one byte that ends the sequence.
        rest = rest[at + 2..].trim_start_matches(|c| matches!(c, ' '..='?'));
        rest = rest
            .strip_prefix(|c| matches!(c, '@'..='~'))
            .unwrap_or(rest);
    }
    out.push_str(rest);
    out
}

/// Remove each terminal control sequence, turn each tab into a space, and drop the characters a
/// report may not hold, so the operator sees all of what they approve.
fn clean(text: &str) -> String {
    let kept: String = without_sequences(text)
        .chars()
        .map(|c| if c == '\t' { ' ' } else { c })
        .filter(|c| !is_hidden(*c))
        .collect();
    scrub(kept.trim())
}

/// Check an agent's report against the schema and return the cleaned report.
pub fn validate(args: &Value) -> Result<Map<String, Value>, String> {
    let input = args.as_object().ok_or("arguments must be an object")?;
    let known =
        |k: &str| k == "kind" || k == "unblocked" || TEXT_FIELDS.iter().any(|(n, _, _)| *n == k);
    if let Some(key) = input.keys().find(|k| !known(k)) {
        return Err(format!("unknown field `{key}`"));
    }
    let mut report = Map::new();
    for (name, allowed) in [("kind", KINDS), ("unblocked", UNBLOCKED)] {
        let value = input
            .get(name)
            .and_then(Value::as_str)
            .ok_or(format!("`{name}` is required"))?;
        if !allowed.contains(&value) {
            return Err(format!("`{name}` must be one of: {}", allowed.join(", ")));
        }
        report.insert(name.into(), value.into());
    }
    for (name, limit, required) in TEXT_FIELDS {
        let Some(value) = input.get(*name) else {
            if *required {
                return Err(format!("`{name}` is required"));
            }
            continue;
        };
        let text = clean(value.as_str().ok_or(format!("`{name}` must be a string"))?);
        if text.chars().count() > *limit {
            return Err(format!("`{name}` exceeds {limit} characters"));
        }
        if text.is_empty() {
            if *required {
                return Err(format!("`{name}` must not be empty"));
            }
            continue;
        }
        report.insert((*name).into(), text.into());
    }
    Ok(report)
}

/// Whether `character` can be part of a file or folder name, for telling a home folder from a
/// longer path that only starts with the same letters.
fn in_name(character: char) -> bool {
    character.is_alphanumeric() || character == '_' || character == '-'
}

/// `text` with each of `homes` written as `~` where it is a whole path prefix.
fn home_as_tilde_in(text: &str, homes: &[String]) -> String {
    let mut out = text.to_owned();
    for home in homes.iter().filter(|home| home.len() > 1) {
        let mut done = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(at) = rest.find(home.as_str()) {
            let after = &rest[at + home.len()..];
            let mut next = after.chars();
            let ends = match next.next() {
                None => true,
                Some('.') => !next.next().is_some_and(in_name),
                Some(character) => !in_name(character),
            };
            let before = done.chars().chain(rest[..at].chars()).next_back();
            let starts = !before.is_some_and(|character| in_name(character) || character == '.');
            done.push_str(&rest[..at]);
            done.push_str(if ends && starts { "~" } else { home });
            rest = after;
        }
        done.push_str(rest);
        out = done;
    }
    out
}

/// Write each of `homes` as `~` in every text field of `report`. Give the longest home first.
pub fn home_as_tilde(report: &mut Map<String, Value>, homes: &[String]) {
    for value in report.values_mut() {
        if let Some(text) = value.as_str() {
            *value = home_as_tilde_in(text, homes).into();
        }
    }
}

/// Whether `line` is the `exit code N` line that an agent's shell tool puts above a command's output.
fn is_exit_code(line: &str) -> bool {
    line.trim()
        .strip_prefix("exit code ")
        .is_some_and(|code| !code.is_empty() && code.bytes().all(|byte| byte.is_ascii_digit()))
}

/// A stable short name for a report's problem: 16 hex characters from its `kind` and what Box said.
pub fn fingerprint(report: &Map<String, Value>) -> String {
    let text = |name: &str| report.get(name).and_then(Value::as_str).unwrap_or_default();
    let said = text("box_output").to_lowercase();
    let lines: Vec<&str> = said.lines().collect();
    // The leading exit code lines are the agent's, unless they are all that the report holds.
    let first = lines
        .iter()
        .position(|line| !is_exit_code(line))
        .unwrap_or(0);
    let said = lines[first..]
        .iter()
        .flat_map(|line| line.split_whitespace())
        .collect::<Vec<_>>()
        .join(" ");
    let mut hash = Sha256::new();
    hash.update(text("kind"));
    hash.update([0]);
    hash.update(said);
    hash.finalize()
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The fingerprint `draft` had when `box` queued it, which an edit does not change.
pub fn queued_fingerprint(draft: &Value) -> String {
    match draft["fingerprint"].as_str() {
        Some(queued) => queued.to_owned(),
        // A draft with no recorded fingerprint has the fingerprint of the report it holds now.
        None => draft["report"]
            .as_object()
            .map(fingerprint)
            .unwrap_or_default(),
    }
}

/// One queued draft: its file and the JSON it holds.
#[derive(Debug, Clone, PartialEq)]
pub struct Draft {
    pub path: PathBuf,
    pub value: Value,
}

/// The drafts waiting in `queue`, oldest first; a missing folder holds none, and an unreadable file is skipped.
pub fn drafts(queue: &Path) -> io::Result<Vec<Draft>> {
    let entries = match std::fs::read_dir(queue) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .collect();
    paths.sort();
    Ok(paths
        .into_iter()
        .filter_map(|path| {
            let value: Value = serde_json::from_slice(&std::fs::read(&path).ok()?).ok()?;
            value.get("report")?.as_object()?;
            Some(Draft { path, value })
        })
        .collect())
}

/// Write `value` to a new private file at `path`, refusing to replace one that exists.
pub fn create(path: &Path, value: &Value) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(value.to_string().as_bytes())
}

/// Replace the file at `path` with `value`.
pub fn replace(path: &Path, value: &Value) -> io::Result<()> {
    let temporary = path.with_extension("tmp");
    let _ = std::fs::remove_file(&temporary);
    create(&temporary, value)?;
    std::fs::rename(&temporary, path)
}

/// Wait for the queue folder `drafts` and hold it until the returned file is dropped, so that one
/// `box` at a time checks the queue and writes what the check decided.
pub fn lock(drafts: &Path) -> io::Result<std::fs::File> {
    let held = std::fs::File::open(drafts)?;
    held.lock()?;
    Ok(held)
}

/// Remove each waiting draft and each copy of a sent report that `box` last wrote more than
/// [`KEEP`] before `now`, and return how many drafts went.
pub fn expire(drafts: &Path, now: std::time::SystemTime) -> usize {
    let old = |path: &Path| {
        std::fs::symlink_metadata(path).is_ok_and(|file| {
            file.is_file()
                && file
                    .modified()
                    .is_ok_and(|written| now.duration_since(written).is_ok_and(|age| age > KEEP))
        })
    };
    let mut removed = 0;
    for (folder, counted) in [
        (drafts.to_path_buf(), true),
        (drafts.with_file_name("sent"), false),
    ] {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        for path in entries.filter_map(|entry| Some(entry.ok()?.path())) {
            if path
                .extension()
                .is_some_and(|extension| extension == "json")
                && old(&path)
                && std::fs::remove_file(&path).is_ok()
                && counted
            {
                removed += 1;
            }
        }
    }
    removed
}

/// How long before a draft's [`KEEP`] ends `box run` says that the draft is about to go.
pub const LAST_CALL: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

/// Mark each waiting draft that expires within [`LAST_CALL`] of `now` and has no mark for the
/// time it now expires, and return how many it marked; the mark does not change when a draft expires.
pub fn last_call(drafts: &Path, now: std::time::SystemTime) -> usize {
    // A mark is a read and then a write, so it holds the queue as an ingest does: an edit or a
    // counted repeat that came between the two would otherwise be written over.
    let Ok(_held) = lock(drafts) else {
        return 0;
    };
    let mut marked = 0;
    for mut draft in self::drafts(drafts).unwrap_or_default() {
        let Ok(written) = std::fs::metadata(&draft.path).and_then(|file| file.modified()) else {
            continue;
        };
        let due = now
            .duration_since(written)
            .is_ok_and(|age| age + LAST_CALL > KEEP);
        // The mark holds the file's time, so a draft that a repeat or an edit renewed is due again.
        let time = written
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_millis() as u64);
        if !due || draft.value["last_call"].as_u64() == Some(time) {
            continue;
        }
        draft.value["last_call"] = time.into();
        // Writing the mark makes the file new, so the draft gets back the time it had.
        let kept = replace(&draft.path, &draft.value).and_then(|()| {
            OpenOptions::new()
                .write(true)
                .open(&draft.path)?
                .set_modified(written)
        });
        marked += usize::from(kept.is_ok());
    }
    marked
}

/// What one [`ingest`] did with the files in the inbox.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Ingested {
    /// Reports moved into the queue.
    pub queued: usize,
    /// Reports of a problem that is already waiting or was already sent, counted on the first one.
    pub repeats: usize,
    /// Files removed because they were not a report.
    pub discarded: usize,
    /// Files left where they are because they do not parse as JSON and are newer than `started`.
    pub unparsed: usize,
}

/// The fingerprint of each report already sent, read from the `sent` folder beside `drafts`.
fn sent_fingerprints(drafts: &Path) -> HashSet<String> {
    let Ok(entries) = std::fs::read_dir(drafts.with_file_name("sent")) else {
        return HashSet::new();
    };
    entries
        .filter_map(|entry| {
            let copy: Value =
                serde_json::from_slice(&std::fs::read(entry.ok()?.path()).ok()?).ok()?;
            Some(copy["fingerprint"].as_str()?.to_owned())
        })
        .collect()
}

/// The most entries of the inbox that one ingest looks at; the rest wait for the next run.
const INBOX_ENTRY_CAP: usize = 64;

/// One entry of the inbox: when it was written, its name, and its bytes when it is a small regular file.
type Entry = (u64, std::ffi::OsString, Option<Vec<u8>>);

/// Open `name` in the open folder `inbox` without following a link, and read it when it is a small regular file.
fn read_entry(inbox: std::os::fd::RawFd, name: &std::ffi::OsStr) -> (u64, Option<Vec<u8>>) {
    use std::io::Read as _;
    use std::os::fd::FromRawFd as _;
    let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC;
    let Ok(fd) = openat(Some(inbox), name, flags, Mode::empty()) else {
        return (0, None);
    };
    // SAFETY: openat returned a new descriptor that nothing else owns.
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    // The handle is checked, not the name, so the file that is read is the file that was judged.
    let Ok(metadata) = file.metadata() else {
        return (0, None);
    };
    let written = metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |since| since.as_millis() as u64);
    if !metadata.is_file() || metadata.len() > INBOX_FILE_CAP {
        return (written, None);
    }
    let mut bytes = Vec::new();
    let read = file.take(INBOX_FILE_CAP + 1).read_to_end(&mut bytes);
    (
        written,
        read.ok()
            .filter(|count| *count as u64 <= INBOX_FILE_CAP)
            .map(|_| bytes),
    )
}

/// The text fields of a report that broke a rule, cleaned, so that nothing else an agent wrote is kept.
fn known_text(raw: &Value) -> Map<String, Value> {
    ["kind", "unblocked"]
        .into_iter()
        .chain(TEXT_FIELDS.iter().map(|(name, _, _)| *name))
        .filter_map(|name| {
            let text = clean(raw.get(name)?.as_str()?);
            (!text.is_empty()).then(|| (name.to_owned(), text.into()))
        })
        .collect()
}

/// Move the reports an agent wrote into `inbox` to the existing queue folder `drafts`, which the
/// agent cannot reach, with `run` as each draft's record of the run it came from, and leave a file
/// that does not parse and is newer than `started`. It queues at most `limit` new reports, and
/// the rest stay in `inbox`.
pub fn ingest(
    inbox: &Path,
    drafts: &Path,
    run: Option<&Value>,
    homes: &[String],
    started: std::time::SystemTime,
    limit: usize,
) -> io::Result<Ingested> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::ffi::OsStrExt as _;
    let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let Ok(mut folder) = Dir::open(inbox, flags, Mode::empty()) else {
        return Ok(Ingested::default());
    };
    // Two runs can end together, and two runs of one profile share the inbox. One at a time reads
    // the inbox, looks for each report's problem in the queue, and writes, so neither queues a
    // problem that the other just queued.
    let _held = lock(drafts)?;
    let names: Vec<std::ffi::OsString> = folder
        .iter()
        .filter_map(Result::ok)
        .map(|entry| std::ffi::OsStr::from_bytes(entry.file_name().to_bytes()).to_owned())
        .filter(|name| name != "." && name != "..")
        .take(INBOX_ENTRY_CAP)
        .collect();
    let inbox = folder.as_raw_fd();
    let mut entries: Vec<Entry> = names
        .into_iter()
        .map(|name| {
            let (written, bytes) = read_entry(inbox, &name);
            (written, name, bytes)
        })
        .collect();
    entries.sort();
    // A file goes first, then an empty folder; a folder that holds something stays.
    let remove = |name: &std::ffi::OsStr| {
        unlinkat(Some(inbox), name, UnlinkatFlags::NoRemoveDir)
            .or_else(|_| unlinkat(Some(inbox), name, UnlinkatFlags::RemoveDir))
            .is_ok()
    };
    let sent = sent_fingerprints(drafts);
    let mut waiting: std::collections::HashMap<String, PathBuf> = self::drafts(drafts)?
        .into_iter()
        .map(|draft| (queued_fingerprint(&draft.value), draft.path))
        .collect();
    let mut done = Ingested::default();
    let started = started
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis() as u64);
    for (written, name, bytes) in entries {
        let parsed = bytes.map(|bytes| serde_json::from_slice::<Value>(&bytes));
        // A file that does not parse and is newer than `started` stays, and is counted. At the
        // start of a run its writer may not have finished. At the end the operator can fix it.
        if matches!(parsed, Some(Err(_))) && written > started {
            done.unparsed += 1;
            continue;
        }
        let Some(raw) = parsed.and_then(Result::ok).filter(Value::is_object) else {
            done.discarded += usize::from(remove(&name));
            continue;
        };
        // The home folder goes before the fingerprint, so errors that differ only in it share one.
        let report = validate(&raw).map(|mut report| {
            home_as_tilde(&mut report, homes);
            report
        });
        // A report that breaks a rule keeps only its known text.
        let report = report.map_err(|problem| {
            let mut kept = known_text(&raw);
            home_as_tilde(&mut kept, homes);
            (problem, kept)
        });
        let written_by_agent = match &report {
            Ok(report) => report,
            Err((_, kept)) if kept.is_empty() => {
                done.discarded += usize::from(remove(&name));
                continue;
            }
            Err((_, kept)) => kept,
        };
        // The fingerprint is of what the agent wrote, so a later edit does not make the problem a new one.
        let fingerprint = fingerprint(written_by_agent);
        if sent.contains(&fingerprint) {
            remove(&name);
            done.repeats += 1;
            continue;
        }
        if let Some(first) = waiting.get(&fingerprint) {
            if let Ok(bytes) = std::fs::read(first)
                && let Ok(mut draft) = serde_json::from_slice::<Value>(&bytes)
                && let Some(object) = draft.as_object_mut()
            {
                let seen = object.get("seen").and_then(Value::as_u64).unwrap_or(1) + 1;
                object.insert("seen".into(), seen.into());
                replace(first, &draft)?;
            }
            remove(&name);
            done.repeats += 1;
            continue;
        }
        // The agent decides how many reports it drafts, and the caller how many the operator gets.
        if done.queued >= limit {
            continue;
        }
        let mut draft = Map::new();
        draft.insert("schema_version".into(), 1.into());
        draft.insert("source".into(), "agent".into());
        draft.insert("created_at_ms".into(), written.into());
        // One process takes several folders, and no two waiting drafts share a fingerprint.
        let file = format!("{written:016}-{}-{fingerprint}.json", std::process::id());
        draft.insert("fingerprint".into(), fingerprint.clone().into());
        waiting.insert(fingerprint, drafts.join(&file));
        match report {
            Ok(report) => {
                draft.insert("report".into(), report.into());
            }
            Err((problem, kept)) => {
                // The rule can name a field that the agent chose, so it is cleaned like the rest.
                draft.insert("problem".into(), clean(&problem).into());
                draft.insert("report".into(), kept.into());
            }
        }
        if let Some(run) = run {
            draft.insert("run".into(), run.clone());
        }
        // The draft is written before the agent's file goes, so a failure here loses no report.
        create(&drafts.join(file), &Value::Object(draft))?;
        remove(&name);
        done.queued += 1;
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::SystemTime;

    fn report() -> Value {
        json!({"kind": "refusal", "unblocked": "no", "title": "npm global install fails",
            "goal": "run tsx", "tried": "npm i -g tsx", "box_output": "command not found"})
    }

    #[test]
    fn an_over_limit_field_is_rejected_by_name() {
        let mut input = report();
        input["title"] = "x".repeat(81).into();
        let error = validate(&input).unwrap_err();
        assert!(error.contains("`title` exceeds 80 characters"), "{error}");
    }

    #[test]
    fn a_field_at_its_limit_is_accepted() {
        let mut input = report();
        input["title"] = "x".repeat(80).into();
        assert!(validate(&input).is_ok());
    }

    #[test]
    fn unknown_missing_and_wrong_enum_fields_are_rejected() {
        let mut unknown = report();
        unknown["transcript"] = "all of it".into();
        assert!(
            validate(&unknown)
                .unwrap_err()
                .contains("unknown field `transcript`")
        );
        let mut missing = report();
        missing.as_object_mut().unwrap().remove("goal");
        assert!(
            validate(&missing)
                .unwrap_err()
                .contains("`goal` is required")
        );
        let mut wrong = report();
        wrong["kind"] = "praise".into();
        assert!(
            validate(&wrong)
                .unwrap_err()
                .contains("`kind` must be one of")
        );
    }

    #[test]
    fn a_tool_that_differs_from_the_real_program_has_its_own_kind() {
        let mut input = report();
        input["kind"] = "tool_differs".into();
        assert_eq!(validate(&input).unwrap()["kind"], "tool_differs");
    }

    #[test]
    fn credentials_and_control_characters_are_removed() {
        let mut input = report();
        input["tried"] =
            "export KEY=AKIAABCDEFGHIJKLMNOP \u{1b}[31mthen ghp_abcdefghijklmnopqrstuvwxyz".into();
        let cleaned = validate(&input).unwrap();
        assert_eq!(cleaned["tried"], "export KEY=[redacted] then [redacted]");
    }

    #[test]
    fn each_github_token_prefix_is_redacted() {
        for prefix in ["ghp_", "gho_", "ghs_", "ghu_", "ghr_", "github_pat_"] {
            assert_eq!(
                scrub(&format!(
                    "token {prefix}abcdefghijklmnopqrstuvwxyz0123456789 end"
                )),
                "token [redacted] end",
                "{prefix}"
            );
        }
    }

    #[test]
    fn a_token_right_after_a_colour_code_is_redacted() {
        let mut input = report();
        // This is how `grep --color` prints a match.
        input["box_output"] =
            "GITHUB_TOKEN=\u{1b}[01;31m\u{1b}[Kghp_abcdefghijklmnopqrstuvwxyz\u{1b}[m\u{1b}[K ok"
                .into();
        assert_eq!(
            validate(&input).unwrap()["box_output"],
            "GITHUB_TOKEN=[redacted] ok"
        );
    }

    #[test]
    fn a_terminal_sequence_is_removed_whole_and_an_unfinished_one_loses_only_its_start() {
        assert_eq!(clean("a\u{1b}[1;31mb\u{1b}[0m c"), "ab c");
        assert_eq!(clean("left \u{1b}["), "left");
    }

    #[test]
    fn a_word_that_only_contains_a_prefix_is_kept() {
        assert_eq!(scrub("task-list and risk-free"), "task-list and risk-free");
        // A long word that holds a prefix in its middle is a word, and a short one that starts
        // with a prefix is too short to be a credential.
        let long = "task-0123456789abcdefghijklmnop mask-0123456789abcdefghijklmnop";
        assert_eq!(scrub(long), long);
        assert_eq!(scrub("sk-short ghp_abc"), "sk-short ghp_abc");
        assert_eq!(scrub("sk-0123456789abcdefghij"), "[redacted]");
    }

    #[test]
    fn a_fingerprint_ignores_case_and_spacing_but_not_kind() {
        let one = validate(&report()).unwrap();
        let mut input = report();
        input["box_output"] = "Command   NOT\nfound".into();
        let same = validate(&input).unwrap();
        input["kind"] = "other".into();
        let other = validate(&input).unwrap();
        assert_eq!(fingerprint(&one).len(), 16);
        assert_eq!(fingerprint(&one), fingerprint(&same));
        assert_ne!(fingerprint(&one), fingerprint(&other));
    }

    #[test]
    fn a_fingerprint_ignores_the_exit_code_line_an_agent_puts_above_what_box_said() {
        let hash = |said: &str| {
            let mut input = report();
            input["box_output"] = said.into();
            fingerprint(&validate(&input).unwrap())
        };
        let plain = hash("curl: invalid option");
        assert_eq!(hash("Exit code 1\ncurl: invalid option"), plain);
        assert_eq!(
            hash("Exit code 1\nexit code 22\n\ncurl: invalid option"),
            plain
        );
        // Only a whole leading line goes, and a report that holds nothing else keeps it.
        assert_ne!(hash("Exit code 1 curl: invalid option"), plain);
        assert_ne!(hash("curl: invalid option\nExit code 1"), plain);
        assert_ne!(hash("Exit code 1"), hash("Exit code 2"));
        // The report keeps the line.
        let mut input = report();
        input["box_output"] = "Exit code 1\ncurl: invalid option".into();
        assert_eq!(
            validate(&input).unwrap()["box_output"],
            "Exit code 1\ncurl: invalid option"
        );
    }

    #[test]
    fn drafts_are_listed_oldest_first_and_a_missing_queue_is_empty() {
        let queue = std::env::temp_dir().join(format!("box-feedback-lib-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&queue);
        assert_eq!(drafts(&queue).unwrap(), Vec::new());
        std::fs::create_dir_all(&queue).unwrap();
        for name in ["0002-1-0.json", "0001-1-0.json"] {
            create(&queue.join(name), &json!({"report": {"title": name}})).unwrap();
        }
        std::fs::write(queue.join("0003-1-0.json"), "not json").unwrap();
        assert!(
            create(&queue.join("0001-1-0.json"), &json!({})).is_err(),
            "an existing draft is kept"
        );
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(queue.join("0001-1-0.json"))
                .unwrap()
                .permissions(),
        );
        assert_eq!(mode & 0o777, 0o600, "a draft is private to the operator");
        replace(
            &queue.join("0002-1-0.json"),
            &json!({"report": {"title": "edited"}}),
        )
        .unwrap();
        let titles: Vec<_> = drafts(&queue)
            .unwrap()
            .iter()
            .map(|d| d.value["report"]["title"].clone())
            .collect();
        assert_eq!(titles, [json!("0001-1-0.json"), json!("edited")]);
        std::fs::remove_dir_all(&queue).unwrap();
    }

    /// An empty folder with an `inbox` the test writes into, as the agent would.
    fn state(_name: &str) -> (tempfile::TempDir, PathBuf, PathBuf) {
        let root = tempfile::tempdir().unwrap();
        let (inbox, drafts) = (root.path().join("inbox"), root.path().join("drafts"));
        std::fs::create_dir_all(&inbox).unwrap();
        std::fs::create_dir_all(&drafts).unwrap();
        (root, inbox, drafts)
    }

    #[test]
    fn a_report_in_the_inbox_moves_to_the_queue_cleaned_and_stamped() {
        let (_root, inbox, queue) = state("moves");
        let mut input = report();
        input["tried"] = "export KEY=AKIAABCDEFGHIJKLMNOP".into();
        std::fs::write(inbox.join("one.json"), input.to_string()).unwrap();
        let run = json!({"box_id": "b-1", "profile": "claude", "project": "~/code/shop"});
        assert_eq!(
            ingest(
                &inbox,
                &queue,
                Some(&run),
                &[],
                SystemTime::now(),
                usize::MAX
            )
            .unwrap(),
            Ingested {
                queued: 1,
                repeats: 0,
                discarded: 0,
                unparsed: 0,
            }
        );
        assert_eq!(std::fs::read_dir(&inbox).unwrap().count(), 0);
        let queued = drafts(&queue).unwrap();
        assert_eq!(queued.len(), 1);
        let draft = &queued[0].value;
        assert_eq!(draft["report"]["tried"], "export KEY=[redacted]");
        assert_eq!(draft["run"], run, "the draft says which run it came from");
        assert_eq!(draft["source"], "agent");
        assert!(draft["created_at_ms"].as_u64().unwrap() > 0);
        assert!(draft.get("problem").is_none());
        assert_eq!(
            ingest(&inbox, &queue, None, &[], SystemTime::now(), usize::MAX).unwrap(),
            Ingested::default()
        );
    }

    #[test]
    fn a_report_that_breaks_a_rule_is_queued_with_its_problem() {
        let (_root, inbox, queue) = state("problem");
        let mut input = report();
        input["title"] = "x".repeat(81).into();
        std::fs::write(inbox.join("long.json"), input.to_string()).unwrap();
        assert_eq!(
            ingest(&inbox, &queue, None, &[], SystemTime::now(), usize::MAX)
                .unwrap()
                .queued,
            1
        );
        let draft = &drafts(&queue).unwrap()[0].value;
        assert_eq!(draft["problem"], "`title` exceeds 80 characters");
        assert_eq!(draft["report"]["title"], "x".repeat(81), "nothing is cut");
        assert!(draft.get("run").is_none());
    }

    #[test]
    fn what_is_not_a_report_is_removed_and_never_followed() {
        let (_root, inbox, queue) = state("removed");
        let secret = inbox.with_file_name("secret.json");
        std::fs::write(&secret, report().to_string()).unwrap();
        std::os::unix::fs::symlink(&secret, inbox.join("link.json")).unwrap();
        std::fs::write(inbox.join("text.json"), "not json").unwrap();
        std::fs::write(inbox.join("list.json"), "[1]").unwrap();
        std::fs::write(
            inbox.join("big.json"),
            format!("{{\"a\":\"{}\"}}", "x".repeat(17_000)),
        )
        .unwrap();
        std::fs::create_dir(inbox.join("folder")).unwrap();
        assert_eq!(
            ingest(&inbox, &queue, None, &[], SystemTime::now(), usize::MAX).unwrap(),
            Ingested {
                queued: 0,
                repeats: 0,
                discarded: 5,
                unparsed: 0,
            }
        );
        assert_eq!(std::fs::read_dir(&inbox).unwrap().count(), 0);
        assert!(secret.exists(), "the link is removed, not its target");
        assert!(drafts(&queue).unwrap().is_empty());
    }

    #[test]
    fn an_ingest_takes_every_distinct_report_and_removes_none_for_being_one_too_many() {
        let (_root, inbox, queue) = state("every");
        for n in 0..5 {
            let mut input = report();
            input["box_output"] = format!("error {}", n.min(3)).into();
            std::fs::write(inbox.join(format!("{n}.json")), input.to_string()).unwrap();
        }
        // Five files, four distinct messages: four drafts, and the fifth file is a repeat.
        assert_eq!(
            ingest(&inbox, &queue, None, &[], SystemTime::now(), usize::MAX).unwrap(),
            Ingested {
                queued: 4,
                repeats: 1,
                discarded: 0,
                unparsed: 0,
            }
        );
        assert_eq!(drafts(&queue).unwrap().len(), 4);
        assert_eq!(std::fs::read_dir(&inbox).unwrap().count(), 0);
    }

    #[test]
    fn an_ingest_queues_no_more_new_reports_than_its_limit_and_leaves_the_rest() {
        let (_root, inbox, queue) = state("limit");
        // Three problems, oldest first, and a repeat of the first.
        for (name, said, seconds) in [("a", "one", 1), ("b", "two", 2), ("c", "three", 3)] {
            let mut input = report();
            input["box_output"] = said.into();
            written_at(&inbox, &format!("{name}.json"), &input, seconds);
        }
        let mut again = report();
        again["box_output"] = "one".into();
        written_at(&inbox, "d.json", &again, 4);
        assert_eq!(
            ingest(&inbox, &queue, None, &[], SystemTime::now(), 2).unwrap(),
            Ingested {
                queued: 2,
                repeats: 1,
                discarded: 0,
                unparsed: 0,
            }
        );
        assert!(inbox.join("c.json").exists(), "the third problem waits");
        assert_eq!(std::fs::read_dir(&inbox).unwrap().count(), 1);
    }

    #[test]
    fn a_repeat_of_a_waiting_or_sent_report_is_counted_and_not_queued_again() {
        let (_root, inbox, queue) = state("repeat");
        let write = |name: &str, said: &str| {
            let mut input = report();
            input["box_output"] = said.into();
            input["title"] = name.into();
            std::fs::write(inbox.join(format!("{name}.json")), input.to_string()).unwrap();
        };
        write("first", "curl: invalid option");
        assert_eq!(
            ingest(
                &inbox,
                &queue,
                Some(&json!({"box_id": "b-1"})),
                &[],
                SystemTime::now(),
                usize::MAX
            )
            .unwrap()
            .queued,
            1
        );
        write("again", "CURL:  invalid option");
        write("thrice", "curl: invalid option");
        assert_eq!(
            ingest(
                &inbox,
                &queue,
                Some(&json!({"box_id": "b-2"})),
                &[],
                SystemTime::now(),
                usize::MAX
            )
            .unwrap(),
            Ingested {
                queued: 0,
                repeats: 2,
                discarded: 0,
                unparsed: 0,
            }
        );
        let queued = drafts(&queue).unwrap();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].value["seen"], 3);
        assert_eq!(
            queued[0].value["report"]["title"], "first",
            "the first report is the one kept"
        );

        // Once the operator has sent it, the same problem is not drafted again.
        let sent = queue.with_file_name("sent");
        std::fs::create_dir_all(&sent).unwrap();
        let body =
            json!({"fingerprint": fingerprint(queued[0].value["report"].as_object().unwrap())});
        std::fs::write(sent.join("one.json"), body.to_string()).unwrap();
        std::fs::remove_file(&queued[0].path).unwrap();
        write("after sending", "curl: invalid option");
        assert_eq!(
            ingest(&inbox, &queue, None, &[], SystemTime::now(), usize::MAX).unwrap(),
            Ingested {
                queued: 0,
                repeats: 1,
                discarded: 0,
                unparsed: 0,
            }
        );
        assert!(drafts(&queue).unwrap().is_empty());
    }

    #[test]
    fn an_ingest_waits_for_the_queue_so_two_runs_that_end_together_queue_a_problem_once() {
        let (_root, inbox, queue) = state("together");
        std::fs::write(inbox.join("a.json"), report().to_string()).unwrap();
        // Another run holds the queue: it found no draft of this problem and has yet to write one.
        let held = lock(&queue).unwrap();
        let ingesting = {
            let (inbox, queue) = (inbox.clone(), queue.clone());
            std::thread::spawn(move || {
                ingest(&inbox, &queue, None, &[], SystemTime::now(), usize::MAX)
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(
            drafts(&queue).unwrap().is_empty() && inbox.join("a.json").exists(),
            "the ingest waits for the queue"
        );
        let first = validate(&report()).unwrap();
        let draft = json!({"fingerprint": fingerprint(&first), "report": first});
        create(&queue.join("0000000000000001-1-0.json"), &draft).unwrap();
        drop(held);
        assert_eq!(
            ingesting.join().unwrap().unwrap(),
            Ingested {
                queued: 0,
                repeats: 1,
                discarded: 0,
                unparsed: 0,
            }
        );
        let queued = drafts(&queue).unwrap();
        assert_eq!(queued.len(), 1, "the problem is queued once");
        assert_eq!(queued[0].value["seen"], 2);
    }

    #[test]
    fn a_draft_the_operator_edited_still_counts_a_repeat_while_it_waits_and_after_it_is_sent() {
        let long = "x".repeat(700);
        // The second report breaks a rule, so the operator has to shorten it before it can go.
        for (said, shorter) in [
            ("denied on '/work/secret/x'", "denied on '<path>'"),
            (long.as_str(), "x"),
        ] {
            let (_root, inbox, queue) = state("edited");
            // Each write has its own time, so a repeat that is missed gets a draft file of its own.
            let write = |seconds: u64| {
                let mut input = report();
                input["box_output"] = said.into();
                written_at(&inbox, "report.json", &input, seconds);
            };
            write(1);
            assert_eq!(
                ingest(&inbox, &queue, None, &[], SystemTime::now(), usize::MAX)
                    .unwrap()
                    .queued,
                1
            );
            let draft = drafts(&queue).unwrap().remove(0);
            let mut edited = draft.value.clone();
            edited["report"] = validate(&{
                let mut input = report();
                input["box_output"] = shorter.into();
                input
            })
            .unwrap()
            .into();
            edited.as_object_mut().unwrap().remove("problem");
            replace(&draft.path, &edited).unwrap();

            write(2);
            assert_eq!(
                ingest(&inbox, &queue, None, &[], SystemTime::now(), usize::MAX).unwrap(),
                Ingested {
                    queued: 0,
                    repeats: 1,
                    discarded: 0,
                    unparsed: 0,
                },
                "a repeat of the edited draft that waits"
            );
            let waiting = drafts(&queue).unwrap();
            assert_eq!(waiting.len(), 1);
            assert_eq!(waiting[0].value["seen"], 2);
            assert_eq!(waiting[0].value["report"]["box_output"], shorter);

            let sent = queue.with_file_name("sent");
            std::fs::create_dir_all(&sent).unwrap();
            let copy = json!({"fingerprint": queued_fingerprint(&waiting[0].value)});
            std::fs::write(sent.join("one.json"), copy.to_string()).unwrap();
            std::fs::remove_file(&waiting[0].path).unwrap();
            write(3);
            assert_eq!(
                ingest(&inbox, &queue, None, &[], SystemTime::now(), usize::MAX).unwrap(),
                Ingested {
                    queued: 0,
                    repeats: 1,
                    discarded: 0,
                    unparsed: 0,
                },
                "a repeat of the edited report that was sent"
            );
            assert!(drafts(&queue).unwrap().is_empty());
        }
    }

    #[test]
    fn a_draft_queued_without_a_fingerprint_has_the_one_its_report_has_now() {
        let report = validate(&report()).unwrap();
        let expected = fingerprint(&report);
        assert_eq!(queued_fingerprint(&json!({"report": report})), expected);
        assert_eq!(
            queued_fingerprint(&json!({"report": {}, "fingerprint": "0123456789abcdef"})),
            "0123456789abcdef"
        );
    }

    #[test]
    fn an_inbox_that_is_a_link_is_left_alone_with_everything_it_points_at() {
        let (_root, inbox, queue) = state("linked");
        let victim = inbox.with_file_name("victim");
        std::fs::create_dir_all(victim.join("folder")).unwrap();
        std::fs::write(victim.join("notes.txt"), "keep me").unwrap();
        std::fs::write(victim.join("secret.json"), r#"{"token":"hunter2"}"#).unwrap();
        std::fs::remove_dir(&inbox).unwrap();
        std::os::unix::fs::symlink(&victim, &inbox).unwrap();
        assert_eq!(
            ingest(&inbox, &queue, None, &[], SystemTime::now(), usize::MAX).unwrap(),
            Ingested::default()
        );
        assert_eq!(
            std::fs::read_dir(&victim).unwrap().count(),
            3,
            "nothing was removed"
        );
        assert!(drafts(&queue).unwrap().is_empty(), "nothing was copied");
    }

    #[test]
    fn a_tab_in_a_report_becomes_one_space() {
        let mut input = report();
        input["box_output"] = "command\tnot found".into();
        let tabbed = validate(&input).unwrap();
        assert_eq!(tabbed["box_output"], "command not found");
        assert_eq!(
            fingerprint(&tabbed),
            fingerprint(&validate(&report()).unwrap())
        );
    }

    #[test]
    fn a_queued_report_holds_no_character_that_a_terminal_hides() {
        let (_root, inbox, queue) = state("hidden");
        // A zero-width space, an override of the reading order, a letter from the Tags block, a
        // grapheme joiner, and a Hangul filler.
        let hidden = "\u{200b}\u{202e}\u{e0073}\u{34f}\u{3164}";
        let mut input = report();
        input["title"] = format!("npm{hidden} fails").into();
        std::fs::write(inbox.join("valid.json"), input.to_string()).unwrap();
        input["box_output"] = format!("not{hidden} found").into();
        input["token"] = "hunter2".into();
        std::fs::write(inbox.join("broken.json"), input.to_string()).unwrap();
        assert_eq!(
            ingest(&inbox, &queue, None, &[], SystemTime::now(), usize::MAX)
                .unwrap()
                .queued,
            2
        );
        for draft in drafts(&queue).unwrap() {
            assert_eq!(draft.value["report"]["title"], "npm fails");
            if draft.value.get("problem").is_some() {
                assert_eq!(draft.value["report"]["box_output"], "not found");
            }
        }
    }

    #[test]
    fn a_report_that_breaks_a_rule_keeps_only_its_known_text_without_control_characters() {
        let (_root, inbox, queue) = state("raw");
        let mut input = report();
        input["kind"] = "\u{1b}[2Jrefusal".into();
        input["title"] = "\u{1b}]0;pwn\u{7}a title".into();
        input["token"] = "hunter2".into();
        input["goal"] = 7.into();
        std::fs::write(inbox.join("raw.json"), input.to_string()).unwrap();
        assert_eq!(
            ingest(&inbox, &queue, None, &[], SystemTime::now(), usize::MAX)
                .unwrap()
                .queued,
            1
        );
        let draft = &drafts(&queue).unwrap()[0].value;
        assert_eq!(draft["problem"], "unknown field `token`");
        assert_eq!(draft["report"]["kind"], "refusal");
        assert_eq!(draft["report"]["title"], "]0;pwna title");
        let report = draft["report"].as_object().unwrap();
        assert!(
            !report.contains_key("token") && !report.contains_key("goal"),
            "{report:?}"
        );
    }

    #[test]
    fn a_folder_with_content_stays_and_an_entry_older_than_the_clock_is_still_taken() {
        let (_root, inbox, queue) = state("odd");
        std::fs::create_dir_all(inbox.join("full/inner")).unwrap();
        std::fs::write(inbox.join("old.json"), report().to_string()).unwrap();
        let old = std::fs::File::options()
            .write(true)
            .open(inbox.join("old.json"))
            .unwrap();
        old.set_modified(UNIX_EPOCH - std::time::Duration::from_secs(86_400))
            .unwrap();
        assert_eq!(
            ingest(&inbox, &queue, None, &[], SystemTime::now(), usize::MAX).unwrap(),
            Ingested {
                queued: 1,
                repeats: 0,
                discarded: 0,
                unparsed: 0,
            }
        );
        assert!(inbox.join("full/inner").is_dir());
        assert_eq!(drafts(&queue).unwrap()[0].value["created_at_ms"], 0);
    }

    #[test]
    fn a_home_folder_is_written_as_a_tilde_before_the_fingerprint() {
        let (_root, inbox, queue) = state("home");
        let homes = ["/local/home/ann".to_owned(), "/home/ann".to_owned()];
        let mut input = report();
        input["tried"] = "cat /home/ann/notes/todo.txt and /home/annabel/x".into();
        input["box_output"] = "denied on '/local/home/ann/notes/todo.txt'".into();
        std::fs::write(inbox.join("a.json"), input.to_string()).unwrap();
        assert_eq!(
            ingest(&inbox, &queue, None, &homes, SystemTime::now(), usize::MAX)
                .unwrap()
                .queued,
            1
        );
        let draft = drafts(&queue).unwrap().remove(0).value;
        assert_eq!(
            draft["report"]["tried"],
            "cat ~/notes/todo.txt and /home/annabel/x"
        );
        assert_eq!(
            draft["report"]["box_output"],
            "denied on '~/notes/todo.txt'"
        );

        // Another user's report of the same problem has the same fingerprint, so it is a repeat.
        let mut other = report();
        other["box_output"] = "denied on '/Users/bob/notes/todo.txt'".into();
        std::fs::write(inbox.join("b.json"), other.to_string()).unwrap();
        let taken = ingest(
            &inbox,
            &queue,
            None,
            &["/Users/bob".to_owned()],
            SystemTime::now(),
            usize::MAX,
        )
        .unwrap();
        assert_eq!(
            taken,
            Ingested {
                queued: 0,
                repeats: 1,
                discarded: 0,
                unparsed: 0,
            }
        );
    }

    #[test]
    fn a_home_folder_is_a_whole_path_prefix_or_it_is_left_alone() {
        let homes = ["/home/ann".to_owned()];
        let tilde = |text: &str| home_as_tilde_in(text, &homes);
        assert_eq!(
            tilde("I listed /home/ann. Then /home/ann/x"),
            "I listed ~. Then ~/x"
        );
        assert_eq!(tilde("'/home/ann'"), "'~'");
        assert_eq!(
            tilde("/home/ann.bak and /home/ann-old"),
            "/home/ann.bak and /home/ann-old"
        );
        assert_eq!(tilde("/mnt/home/ann/x"), "/mnt/home/ann/x");
    }

    #[test]
    fn an_old_draft_and_an_old_sent_copy_expire_and_the_problem_can_be_drafted_again() {
        let (_root, inbox, queue) = state("expire");
        let sent = queue.with_file_name("sent");
        std::fs::create_dir_all(&sent).unwrap();
        let now = std::time::SystemTime::now();
        let age = |path: &Path, days: u64| {
            let file = std::fs::File::options().write(true).open(path).unwrap();
            file.set_modified(now - std::time::Duration::from_secs(days * 24 * 60 * 60))
                .unwrap();
        };
        let report = validate(&report()).unwrap();
        for (name, days) in [("old.json", 8), ("new.json", 6)] {
            create(&queue.join(name), &json!({"report": {"title": name}})).unwrap();
            age(&queue.join(name), days);
        }
        create(
            &sent.join("was-sent.json"),
            &json!({"fingerprint": fingerprint(&report)}),
        )
        .unwrap();

        // The copy of a sent report stops the same problem from being drafted again.
        std::fs::write(
            inbox.join("a.json"),
            Value::Object(report.clone()).to_string(),
        )
        .unwrap();
        assert_eq!(
            expire(&queue, now),
            1,
            "only the draft older than a week goes"
        );
        assert_eq!(
            ingest(&inbox, &queue, None, &[], SystemTime::now(), usize::MAX)
                .unwrap()
                .repeats,
            1
        );
        // Once that copy is older than a week it goes, and the problem is heard about again.
        age(&sent.join("was-sent.json"), 8);
        assert_eq!(
            expire(&queue, now),
            0,
            "a sent copy is not counted as a draft"
        );
        assert!(!sent.join("was-sent.json").exists());
        std::fs::write(inbox.join("b.json"), Value::Object(report).to_string()).unwrap();
        assert_eq!(
            ingest(&inbox, &queue, None, &[], SystemTime::now(), usize::MAX)
                .unwrap()
                .queued,
            1
        );
        assert!(queue.join("new.json").exists() && !queue.join("old.json").exists());
    }

    #[test]
    fn a_draft_gets_one_last_call_in_its_last_day_and_still_expires_on_time() {
        let (_root, _inbox, queue) = state("last-call");
        let now = std::time::SystemTime::now();
        let day = std::time::Duration::from_secs(24 * 60 * 60);
        for (name, age) in [("due.json", KEEP - day / 2), ("young.json", day)] {
            create(&queue.join(name), &json!({"report": {"title": name}})).unwrap();
            let file = std::fs::File::options()
                .write(true)
                .open(queue.join(name))
                .unwrap();
            file.set_modified(now - age).unwrap();
        }
        assert_eq!(last_call(&queue, now), 1, "only the draft in its last day");
        assert_eq!(last_call(&queue, now), 0, "a draft gets the call once");
        // A repeat or an edit writes the draft again, and its last day comes a second time.
        let due = queue.join("due.json");
        let draft: Value = serde_json::from_slice(&std::fs::read(&due).unwrap()).unwrap();
        replace(&due, &draft).unwrap();
        assert_eq!(last_call(&queue, now), 0, "a renewed draft is not due");
        let file = std::fs::File::options().write(true).open(&due).unwrap();
        file.set_modified(now - (KEEP - day / 4)).unwrap();
        assert_eq!(
            last_call(&queue, now),
            1,
            "a renewed draft gets a call again"
        );
        assert_eq!(
            expire(&queue, now + day),
            1,
            "the mark gave it no more time"
        );
        assert!(queue.join("young.json").exists() && !queue.join("due.json").exists());
    }

    #[test]
    fn a_last_call_waits_for_the_queue_and_marks_the_draft_that_an_edit_saved() {
        let (_root, _inbox, queue) = state("last-call-waits");
        let now = std::time::SystemTime::now();
        let due = queue.join("due.json");
        let old = now - (KEEP - LAST_CALL / 2);
        let aged = |draft: &Value| {
            replace(&due, draft).unwrap();
            let file = std::fs::File::options().write(true).open(&due).unwrap();
            file.set_modified(old).unwrap();
        };
        aged(&json!({"report": {"title": "as queued"}}));
        // An edit holds the queue from its check of the draft to its save.
        let held = lock(&queue).unwrap();
        let marking = {
            let queue = queue.clone();
            std::thread::spawn(move || last_call(&queue, now))
        };
        std::thread::sleep(std::time::Duration::from_millis(300));
        let read = || serde_json::from_slice::<Value>(&std::fs::read(&due).unwrap()).unwrap();
        assert!(read().get("last_call").is_none(), "the mark waits");
        aged(&json!({"report": {"title": "edited"}}));
        drop(held);
        assert_eq!(marking.join().unwrap(), 1);
        assert_eq!(read()["report"]["title"], "edited", "the edit is kept");
        assert!(read()["last_call"].is_u64());
    }

    #[test]
    fn one_ingest_looks_at_sixty_four_entries_and_leaves_the_rest() {
        let (_root, inbox, queue) = state("entries");
        for n in 0..70 {
            std::fs::write(inbox.join(format!("{n}.txt")), "not a report").unwrap();
        }
        assert_eq!(
            ingest(&inbox, &queue, None, &[], SystemTime::now(), usize::MAX)
                .unwrap()
                .discarded,
            INBOX_ENTRY_CAP
        );
        assert_eq!(
            std::fs::read_dir(&inbox).unwrap().count(),
            70 - INBOX_ENTRY_CAP
        );
    }

    #[test]
    fn a_report_that_breaks_a_rule_is_cleaned_all_through_and_queued_once() {
        let (_root, inbox, queue) = state("broken");
        let homes = ["/home/ann".to_owned()];
        let mut input = report();
        input["tried"] = "cat /home/ann/notes.txt".into();
        input["\u{1b}[2Jtoken"] = "x".into();
        std::fs::write(inbox.join("a.json"), input.to_string()).unwrap();
        assert_eq!(
            ingest(&inbox, &queue, None, &homes, SystemTime::now(), usize::MAX)
                .unwrap()
                .queued,
            1
        );
        let draft = drafts(&queue).unwrap().remove(0).value;
        // The rule names the field the agent chose, so it is cleaned too.
        assert_eq!(draft["problem"], "unknown field `token`");
        assert_eq!(draft["report"]["tried"], "cat ~/notes.txt");
        // The same broken report in a later run is a repeat, and is not queued a second time.
        std::fs::write(inbox.join("b.json"), input.to_string()).unwrap();
        assert_eq!(
            ingest(&inbox, &queue, None, &homes, SystemTime::now(), usize::MAX).unwrap(),
            Ingested {
                queued: 0,
                repeats: 1,
                discarded: 0,
                unparsed: 0,
            }
        );
        assert_eq!(drafts(&queue).unwrap().len(), 1);
    }

    #[test]
    fn a_file_newer_than_the_run_that_does_not_parse_is_left_for_the_next_run() {
        let (_root, inbox, queue) = state("writing");
        // Half of a report: another run of the profile is still writing it.
        std::fs::write(inbox.join("half.json"), r#"{"kind": "refusal", "ti"#).unwrap();
        let before = SystemTime::now() - std::time::Duration::from_secs(60);
        assert_eq!(
            ingest(&inbox, &queue, None, &[], before, usize::MAX).unwrap(),
            Ingested {
                unparsed: 1,
                ..Ingested::default()
            }
        );
        assert!(inbox.join("half.json").exists());
        // A run that starts after the file was written removes it.
        assert_eq!(
            ingest(&inbox, &queue, None, &[], SystemTime::now(), usize::MAX).unwrap(),
            Ingested {
                queued: 0,
                repeats: 0,
                discarded: 1,
                unparsed: 0,
            }
        );
        assert!(!inbox.join("half.json").exists());
    }

    /// Write `report` into `inbox` as `name`, as if `seconds` after the clock began.
    fn written_at(inbox: &Path, name: &str, report: &Value, seconds: u64) {
        let path = inbox.join(name);
        std::fs::write(&path, report.to_string()).unwrap();
        let file = std::fs::File::options().write(true).open(path).unwrap();
        file.set_modified(UNIX_EPOCH + std::time::Duration::from_secs(seconds))
            .unwrap();
    }

    #[test]
    fn reports_are_taken_oldest_first_by_the_time_they_were_written() {
        let (_root, inbox, queue) = state("order");
        // The names sort the other way round from the times.
        for (name, seconds) in [("a-late", 9), ("z-early", 5)] {
            let mut input = report();
            input["title"] = name.into();
            written_at(&inbox, &format!("{name}.json"), &input, seconds);
        }
        assert_eq!(
            ingest(&inbox, &queue, None, &[], SystemTime::now(), usize::MAX).unwrap(),
            Ingested {
                queued: 1,
                repeats: 1,
                discarded: 0,
                unparsed: 0,
            }
        );
        let draft = &drafts(&queue).unwrap()[0].value;
        assert_eq!(
            draft["report"]["title"], "z-early",
            "the first report written is the one kept"
        );
        assert_eq!(draft["created_at_ms"], 5000);
    }

    #[test]
    fn reports_written_in_the_same_moment_in_two_folders_are_both_queued_by_one_process() {
        let (root, inbox, queue) = state("moment");
        let other = root.path().join("other");
        std::fs::create_dir(&other).unwrap();
        written_at(&inbox, "a.json", &report(), 5);
        let mut second = report();
        second["box_output"] = "another message".into();
        written_at(&other, "a.json", &second, 5);
        for folder in [&inbox, &other] {
            assert_eq!(
                ingest(folder, &queue, None, &[], SystemTime::now(), usize::MAX)
                    .unwrap()
                    .queued,
                1
            );
        }
        assert_eq!(drafts(&queue).unwrap().len(), 2);
    }

    #[test]
    fn a_report_whose_draft_cannot_be_written_stays_in_the_inbox() {
        let (_root, inbox, queue) = state("kept");
        written_at(&inbox, "a.json", &report(), 5);
        // The name the draft would take is already there, so the write fails.
        let problem = fingerprint(&validate(&report()).unwrap());
        let taken = format!("{:016}-{}-{problem}.json", 5000, std::process::id());
        std::fs::create_dir(queue.join(taken)).unwrap();
        assert!(ingest(&inbox, &queue, None, &[], SystemTime::now(), usize::MAX).is_err());
        assert!(inbox.join("a.json").exists(), "the report is not lost");
    }

    #[test]
    fn a_report_that_breaks_a_rule_and_keeps_no_known_text_is_discarded() {
        let (_root, inbox, queue) = state("empty");
        std::fs::write(inbox.join("a.json"), r#"{"token": "hunter2"}"#).unwrap();
        std::fs::write(inbox.join("b.json"), r#"{"title": " ", "goal": 7}"#).unwrap();
        assert_eq!(
            ingest(&inbox, &queue, None, &[], SystemTime::now(), usize::MAX).unwrap(),
            Ingested {
                queued: 0,
                repeats: 0,
                discarded: 2,
                unparsed: 0,
            }
        );
        assert_eq!(std::fs::read_dir(&inbox).unwrap().count(), 0);
        assert!(drafts(&queue).unwrap().is_empty());
    }
}
