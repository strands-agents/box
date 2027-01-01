//! The helper program of one `[enrichment.<name>]` table, which Box starts once and asks in JSON
//! lines over its stdin and stdout.

#[cfg(test)]
use std::collections::BTreeSet;
use std::collections::HashMap;
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::process::CommandExt as _;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde::Deserialize;

use super::{Classification, Question, Source, Unanswered};
use crate::record::config::enrichment::{Confidence, EnrichmentEntry, PROTOCOL};
use crate::run::commands::ConfiguredCommand;

/// The `PATH` a helper starts with, whatever the operator's is.
const FIXED_PATH: &str = "/usr/bin:/bin";

/// The directory a helper starts in.
const WORKING_DIRECTORY: &str = "/";

/// Keeps a helper in Python from loading code out of the per-user package folder under `HOME`,
/// which a workload can hold a write grant over.
const NO_USER_PACKAGES: &str = "PYTHONNOUSERSITE";

/// How many times one run starts a helper, counting the first.
pub(crate) const MAXIMUM_STARTS: usize = 4;

/// The longest line Box reads from a helper's stdout.
const MAXIMUM_LINE: usize = 64 * 1024;

/// The longest stderr line Box copies to its own stderr, and how many it copies from one process.
const MAXIMUM_STDERR_LINE: usize = 1024;
const MAXIMUM_STDERR_LINES: usize = 64;

/// How many questions may wait to be written to one helper.
const WRITE_QUEUE: usize = 64;

/// How many bytes of question lines may wait to be written to one helper; a question past it reads
/// busy unless none waits, so one body at the largest `max-body-bytes` can always be asked about.
const MAXIMUM_QUEUED_BYTES: usize = 32 * 1024 * 1024;

/// The questions in a row that time out, while questions waited as many of their timeouts with no
/// answer line, after which Box takes the helper for down and starts it again, so a helper that
/// reads and never answers does not cost every later question its full timeout.
const MAXIMUM_TIMEOUTS: u32 = 5;

/// How long a helper has to exit after its stdin closes, before Box kills it.
const EXIT_GRACE: Duration = Duration::from_secs(2);

/// What a helper answered about one question.
enum Reply {
    Labels(Classification),
    Error,
}

/// The questions waiting for a helper's answer, by id, while its stdout is read.
#[derive(Default)]
struct Pending {
    waiting: Mutex<Waiting>,
    /// Whether the process stopped answering: it exited, or wrote a line Box cannot read.
    down: AtomicBool,
    /// The bytes of question lines queued and not yet written or dropped.
    queued: AtomicUsize,
}

/// The waiting questions, and how long some question waited since the helper last answered.
#[derive(Default)]
struct Waiting {
    questions: HashMap<u64, SyncSender<Reply>>,
    /// When the current stretch of waiting began, or the last answer line if that came later,
    /// while some question waits.
    since: Option<Instant>,
    /// How long questions waited before `since`, since the last answer line.
    unanswered: Duration,
    /// The questions in a row that timed out since the last answer line.
    timeouts: u32,
}

impl Waiting {
    fn insert(&mut self, id: u64, answered: SyncSender<Reply>) {
        if self.questions.is_empty() {
            self.since = Some(Instant::now());
        }
        self.questions.insert(id, answered);
    }

    /// Take a question out; when none is left, its waiting counts toward the helper's silence.
    fn remove(&mut self, id: u64) -> Option<SyncSender<Reply>> {
        let removed = self.questions.remove(&id);
        if self.questions.is_empty()
            && let Some(since) = self.since.take()
        {
            self.unanswered += since.elapsed();
        }
        removed
    }

    /// Note an answer line: silence starts again, and counts only while a question waits, so idle
    /// time is never counted against the helper.
    fn answered(&mut self) {
        self.timeouts = 0;
        self.unanswered = Duration::ZERO;
        self.since = (!self.questions.is_empty()).then(Instant::now);
    }

    /// How long some question waited with no answer line.
    fn silence(&self) -> Duration {
        self.unanswered + self.since.map_or(Duration::ZERO, |since| since.elapsed())
    }
}

/// One line for the writer: a question's, with its `id`, or the handshake.
struct Line {
    id: Option<u64>,
    text: String,
}

impl Pending {
    /// Take question `id` out for an answer line, which shows the helper is answering whatever
    /// the question.
    fn answer(&self, id: u64) -> Option<SyncSender<Reply>> {
        let mut waiting = self.waiting.lock().ok()?;
        let answered = waiting.remove(id);
        waiting.answered();
        answered
    }

    /// Take out question `id`, which timed out after `timeout`, and say whether the helper is
    /// silent: [`MAXIMUM_TIMEOUTS`] questions in a row timed out, and questions waited as many
    /// timeouts with no answer line.
    fn silent(&self, id: u64, timeout: Duration) -> bool {
        let Ok(mut waiting) = self.waiting.lock() else {
            return false;
        };
        waiting.remove(id);
        waiting.timeouts += 1;
        waiting.timeouts >= MAXIMUM_TIMEOUTS && waiting.silence() >= timeout * MAXIMUM_TIMEOUTS
    }

    /// Mark the helper down and wake each waiting question, which then reads it down.
    fn fail(&self) {
        self.down.store(true, Ordering::Release);
        if let Ok(mut waiting) = self.waiting.lock() {
            waiting.questions.clear();
        }
    }
}

/// One started helper process.
struct Running {
    child: Mutex<Child>,
    /// The questions to write, which a writer thread of its own writes so no decision waits on a
    /// helper that reads no stdin; taking it closes the helper's stdin.
    lines: Mutex<Option<SyncSender<Line>>>,
    pending: Arc<Pending>,
    next: AtomicU64,
}

impl Running {
    fn is_down(&self) -> bool {
        self.pending.down.load(Ordering::Acquire)
    }

    /// Close the helper's stdin, give it [`EXIT_GRACE`] to exit, then kill its process group, so
    /// a worker that a wrapper started does not outlive the stop.
    fn stop(&self) {
        if let Ok(mut lines) = self.lines.lock() {
            lines.take();
        }
        self.pending.fail();
        let Ok(mut child) = self.child.lock() else {
            return;
        };
        let deadline = Instant::now() + EXIT_GRACE;
        while Instant::now() < deadline && matches!(child.try_wait(), Ok(None)) {
            std::thread::sleep(Duration::from_millis(10));
        }
        // The group outlives its leader while a member runs, so its id still names it here.
        kill_group(&child);
        let _ = child.kill();
        let _ = child.wait();
    }
}

/// Kill each process of the group that `child` leads.
fn kill_group(child: &Child) {
    let Ok(group) = libc::pid_t::try_from(child.id()) else {
        return;
    };
    // SAFETY: `kill` dereferences no pointer; the negative id names the group `child` leads.
    unsafe {
        libc::kill(-group, libc::SIGKILL);
    }
}

/// The handshake line of one entry.
#[derive(serde::Serialize)]
struct Handshake<'a> {
    protocol: &'static str,
    entry: &'a str,
    subjects: Vec<&'static str>,
    labels: &'a [String],
}

/// The line a helper writes when it is ready.
#[derive(Deserialize)]
struct Ready {
    protocol: String,
    ready: bool,
}

/// One label of an answer line.
#[derive(Deserialize)]
struct AnswerLabel {
    label: String,
    confidence: String,
}

/// The `id` of an answer line, which Box reads before the rest so a malformed answer fails only
/// its own question.
#[derive(Deserialize)]
struct AnswerId {
    id: u64,
}

/// One answer line: labels with a ttl, or an error.
#[derive(Deserialize)]
struct Answer {
    #[serde(default)]
    labels: Option<Vec<AnswerLabel>>,
    #[serde(default)]
    ttl_seconds: Option<u64>,
    #[serde(default)]
    error: Option<serde_json::Value>,
}

/// The helper of one entry, started at most [`MAXIMUM_STARTS`] times in one run.
pub(crate) struct Helper {
    inner: Arc<Inner>,
}

/// What a helper and the thread that starts it again share.
struct Inner {
    name: String,
    program: Arc<ConfiguredCommand>,
    arguments: Vec<String>,
    pass_env: Vec<String>,
    handshake: String,
    start_timeout: Duration,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    running: Option<Arc<Running>>,
    starts: usize,
    /// Whether a thread is starting the helper again, so no other question starts one.
    restarting: bool,
    /// Whether the run ended, so a helper that a restart brings up stops at once.
    closed: bool,
}

impl Helper {
    /// The helper of the entry `name`, whose checked program is `program`.
    pub(crate) fn new(
        name: &str,
        entry: &EnrichmentEntry,
        program: Arc<ConfiguredCommand>,
    ) -> Self {
        let handshake = serde_json::to_string(&Handshake {
            protocol: PROTOCOL,
            entry: name,
            subjects: entry
                .subjects
                .iter()
                .map(|subject| subject.as_str())
                .collect(),
            labels: &entry.labels,
        })
        .unwrap_or_default();
        Self {
            inner: Arc::new(Inner {
                name: name.to_string(),
                program,
                arguments: entry.command.iter().skip(1).cloned().collect(),
                pass_env: entry.pass_env.clone(),
                handshake,
                start_timeout: entry.start_timeout,
                state: Mutex::new(State::default()),
            }),
        }
    }

    /// Start the helper now, so its first question waits for no start, and say why it did not.
    pub(crate) fn start(&self) -> Result<(), String> {
        let inner = &self.inner;
        {
            let mut state = inner.state.lock().map_err(|_| "its lock is poisoned")?;
            if state.running.is_some() || state.starts >= MAXIMUM_STARTS {
                return Ok(());
            }
            state.starts += 1;
        }
        let running = Arc::new(inner.spawn()?);
        let mut state = inner.state.lock().map_err(|_| "its lock is poisoned")?;
        state.running = Some(running);
        Ok(())
    }

    /// The running helper, or `None` when it is down. A helper that is down is started again on
    /// a thread of its own while starts remain, so no decision waits for a stop or a start.
    fn running(&self) -> Option<Arc<Running>> {
        let mut state = self.inner.state.lock().ok()?;
        match &state.running {
            Some(running) if !running.is_down() => return Some(Arc::clone(running)),
            _ => {}
        }
        if state.restarting || state.closed {
            return None;
        }
        let stopped = state.running.take();
        if state.starts >= MAXIMUM_STARTS {
            if let Some(stopped) = stopped {
                drop(state);
                let _ = ::diagnostics::diag!(
                    into::diagnostics::stderr(),
                    B0217,
                    "[enrichment.{}] helper stopped answering; Box started it {MAXIMUM_STARTS} \
                     times in this run, so each later question reads unanswered",
                    self.inner.name
                );
                // A process still alive takes up to `EXIT_GRACE` to stop, so a thread of its own
                // stops it and this question reads down at once.
                let stopping = std::thread::Builder::new()
                    .name(format!("enrichment-{}-stop", self.inner.name))
                    .spawn({
                        let stopped = Arc::clone(&stopped);
                        move || stopped.stop()
                    });
                if stopping.is_err() {
                    stopped.stop();
                }
            }
            return None;
        }
        if stopped.is_some() {
            self.inner.note("stopped answering");
        }
        state.starts += 1;
        state.restarting = true;
        drop(state);
        let inner = Arc::clone(&self.inner);
        let restart = move || {
            if let Some(stopped) = stopped {
                stopped.stop();
            }
            let started = inner.spawn().map(Arc::new);
            let Ok(mut state) = inner.state.lock() else {
                return;
            };
            state.restarting = false;
            match started {
                Ok(running) if state.closed => {
                    drop(state);
                    running.stop();
                }
                Ok(running) => state.running = Some(running),
                Err(reason) => {
                    drop(state);
                    inner.note(&format!("did not start again: {reason}"));
                }
            }
        };
        let spawned = std::thread::Builder::new()
            .name(format!("enrichment-{}-restart", self.inner.name))
            .spawn(restart);
        if spawned.is_err()
            && let Ok(mut state) = self.inner.state.lock()
        {
            state.restarting = false;
        }
        None
    }
}

impl Inner {
    /// The environment of the helper: the fixed `PATH`, [`NO_USER_PACKAGES`], the operator's
    /// `HOME`, and each variable of `pass-env` that is set.
    fn environment(&self) -> Vec<(OsString, OsString)> {
        let mut composed = vec![
            (OsString::from("PATH"), OsString::from(FIXED_PATH)),
            (OsString::from(NO_USER_PACKAGES), OsString::from("1")),
        ];
        composed.extend(
            std::iter::once("HOME")
                .chain(self.pass_env.iter().map(String::as_str))
                .filter_map(|name| std::env::var_os(name).map(|value| (name.into(), value))),
        );
        composed
    }

    /// Start the helper's process, send it the handshake, and wait for its ready line.
    fn spawn(&self) -> Result<Running, String> {
        self.program.verify().map_err(|error| error.to_string())?;
        let mut child = Command::new(self.program.path())
            .args(&self.arguments)
            .env_clear()
            .envs(self.environment())
            .current_dir(WORKING_DIRECTORY)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .map_err(|error| format!("it did not start ({})", error.kind()))?;
        let (Some(stdin), Some(stdout), Some(stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            kill_group(&child);
            let _ = child.kill();
            let _ = child.wait();
            return Err("its pipes did not open".to_string());
        };
        self.copy_stderr(stderr);
        let pending = Arc::new(Pending::default());
        let ready = read_answers(stdout, Arc::clone(&pending));
        let lines = write_lines(stdin, Arc::clone(&pending));
        let started = lines
            .try_send(Line {
                id: None,
                text: self.handshake.clone(),
            })
            .is_ok();
        let running = Running {
            child: Mutex::new(child),
            lines: Mutex::new(Some(lines)),
            pending,
            next: AtomicU64::new(0),
        };
        let said = started
            .then(|| ready.recv_timeout(self.start_timeout))
            .map(|line| match line {
                Ok(Some(line)) => serde_json::from_str::<Ready>(&line)
                    .ok()
                    .filter(|ready| ready.ready && ready.protocol == PROTOCOL)
                    .map(|_| ())
                    .ok_or_else(|| {
                        format!(
                            "its first line is not {{\"protocol\":\"{PROTOCOL}\",\"ready\":true}}"
                        )
                    }),
                Ok(None) | Err(RecvTimeoutError::Disconnected) => {
                    Err("it exited before it was ready".to_string())
                }
                Err(RecvTimeoutError::Timeout) => {
                    Err(format!("it was not ready within {:?}", self.start_timeout))
                }
            })
            .unwrap_or_else(|| Err("its stdin did not open".to_string()));
        match said {
            Ok(()) => Ok(running),
            Err(reason) => {
                running.pending.fail();
                running.stop();
                Err(reason)
            }
        }
    }

    /// Copy each line the helper writes to stderr to Box's stderr, bounded and escaped.
    fn copy_stderr(&self, stderr: impl Read + Send + 'static) {
        let name = self.name.clone();
        let _ = std::thread::Builder::new()
            .name(format!("enrichment-{name}-stderr"))
            .spawn(move || {
                let mut reader = BufReader::new(stderr);
                let mut copied = 0;
                loop {
                    let mut line = Vec::new();
                    match (&mut reader)
                        .take(MAXIMUM_STDERR_LINE as u64)
                        .read_until(b'\n', &mut line)
                    {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {}
                    }
                    if !line.ends_with(b"\n") && skip_line(&mut reader).is_err() {
                        return;
                    }
                    copied += 1;
                    if copied > MAXIMUM_STDERR_LINES {
                        continue;
                    }
                    let text = String::from_utf8_lossy(&line);
                    let text: String = text
                        .trim_end()
                        .chars()
                        .flat_map(char::escape_debug)
                        .collect();
                    let _ = ::diagnostics::diag!(
                        into::diagnostics::stderr(),
                        B0217,
                        "[enrichment.{name}] helper: {text}"
                    );
                    if copied == MAXIMUM_STDERR_LINES {
                        let _ = ::diagnostics::diag!(
                            into::diagnostics::stderr(),
                            B0217,
                            "[enrichment.{name}] helper: Box copies no more of its stderr"
                        );
                    }
                }
            });
    }

    fn note(&self, what: &str) {
        let _ = ::diagnostics::diag!(
            into::diagnostics::stderr(),
            B0217,
            "[enrichment.{}] helper {what}; while starts remain, Box starts it again in the \
             background, at most {} starts in one run, and each question asked meanwhile reads \
             unanswered",
            self.name,
            MAXIMUM_STARTS
        );
    }
}

impl Source for Helper {
    fn classify(
        &self,
        question: Question<'_>,
        timeout: Duration,
    ) -> Result<Classification, Unanswered> {
        let running = self.running().ok_or(Unanswered::Down)?;
        let id = running.next.fetch_add(1, Ordering::Relaxed);
        let line = match question {
            Question::Host(host) => serde_json::json!({ "id": id, "host": host }),
            Question::Body(body) => serde_json::json!({
                "id": id,
                "body_base64": base64::engine::general_purpose::STANDARD.encode(body),
            }),
        }
        .to_string();
        let (answered, waiting) = mpsc::sync_channel(1);
        running
            .pending
            .waiting
            .lock()
            .map_err(|_| Unanswered::Down)?
            .insert(id, answered);
        let forget = || {
            if let Ok(mut waiting) = running.pending.waiting.lock() {
                waiting.remove(id);
            }
        };
        // A stalled helper must not let workload bodies pile up in the trusted process.
        let length = line.len();
        let queued = running.pending.queued.fetch_add(length, Ordering::AcqRel);
        if queued > 0 && queued + length > MAXIMUM_QUEUED_BYTES {
            running.pending.queued.fetch_sub(length, Ordering::AcqRel);
            forget();
            return Err(Unanswered::Busy);
        }
        let sent = running
            .lines
            .lock()
            .map_err(|_| TrySendError::Disconnected(()))
            .and_then(|lines| match lines.as_ref() {
                Some(lines) => lines
                    .try_send(Line {
                        id: Some(id),
                        text: line,
                    })
                    .map_err(|error| match error {
                        TrySendError::Full(_) => TrySendError::Full(()),
                        TrySendError::Disconnected(_) => TrySendError::Disconnected(()),
                    }),
                None => Err(TrySendError::Disconnected(())),
            });
        if let Err(error) = sent {
            running.pending.queued.fetch_sub(length, Ordering::AcqRel);
            forget();
            return Err(match error {
                TrySendError::Full(_) => Unanswered::Busy,
                TrySendError::Disconnected(_) => Unanswered::Down,
            });
        }
        match waiting.recv_timeout(timeout) {
            Ok(Reply::Labels(classification)) => Ok(classification),
            Ok(Reply::Error) => Err(Unanswered::Error),
            Err(RecvTimeoutError::Timeout) => {
                if running.pending.silent(id, timeout) {
                    running.pending.fail();
                }
                Err(Unanswered::Timeout)
            }
            Err(RecvTimeoutError::Disconnected) => Err(Unanswered::Down),
        }
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        let running = self.inner.state.lock().ok().and_then(|mut state| {
            state.closed = true;
            state.running.take()
        });
        if let Some(running) = running {
            running.stop();
        }
    }
}

/// Discard the rest of an overlong line.
fn skip_line(reader: &mut impl BufRead) -> std::io::Result<()> {
    loop {
        let buffer = reader.fill_buf()?;
        if buffer.is_empty() {
            return Ok(());
        }
        if let Some(end) = buffer.iter().position(|byte| *byte == b'\n') {
            reader.consume(end + 1);
            return Ok(());
        }
        let length = buffer.len();
        reader.consume(length);
    }
}

/// Write each question line to the helper's stdin on a thread of its own, until the sender drops.
/// A question whose waiter gave up is dropped unwritten, so the helper never reads a body whose
/// request was already decided.
fn write_lines(mut stdin: ChildStdin, pending: Arc<Pending>) -> SyncSender<Line> {
    let (lines, queue) = mpsc::sync_channel::<Line>(WRITE_QUEUE);
    let _ = std::thread::Builder::new()
        .name("enrichment-writer".to_string())
        .spawn(move || {
            for line in queue {
                let wanted = line.id.is_none_or(|id| {
                    pending
                        .waiting
                        .lock()
                        .is_ok_and(|waiting| waiting.questions.contains_key(&id))
                });
                let written = !wanted
                    || stdin
                        .write_all(line.text.as_bytes())
                        .and_then(|()| stdin.write_all(b"\n"))
                        .and_then(|()| stdin.flush())
                        .is_ok();
                if line.id.is_some() {
                    pending.queued.fetch_sub(line.text.len(), Ordering::AcqRel);
                }
                if !written {
                    pending.fail();
                    return;
                }
            }
        });
    lines
}

/// Read the helper's stdout on a thread of its own: hand the first line to the returned receiver,
/// then match each answer line to its waiting question. A line Box cannot read, an overlong line,
/// and the end of stdout mark the helper down.
fn read_answers(
    stdout: impl Read + Send + 'static,
    pending: Arc<Pending>,
) -> Receiver<Option<String>> {
    let (ready, first) = mpsc::sync_channel(1);
    let _ = std::thread::Builder::new()
        .name("enrichment-reader".to_string())
        .spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut ready = Some(ready);
            loop {
                let Some(line) = read_line(&mut reader) else {
                    if let Some(ready) = ready.take() {
                        let _ = ready.send(None);
                    }
                    pending.fail();
                    return;
                };
                if let Some(ready) = ready.take() {
                    // No question waits before the handshake, so a slow start is no silence.
                    let _ = ready.send(Some(line));
                    continue;
                }
                let Ok(AnswerId { id }) = serde_json::from_str::<AnswerId>(&line) else {
                    pending.fail();
                    return;
                };
                let reply = serde_json::from_str::<Answer>(&line).map_or(Reply::Error, reply);
                let waiting = pending.answer(id);
                // An answer to a question that already timed out has no one waiting.
                if let Some(waiting) = waiting {
                    let _ = waiting.try_send(reply);
                }
            }
        });
    first
}

/// The reply an answer line gives: an error for an answer with an error, with no labels, or with a
/// label whose confidence is not `HIGH`, `MEDIUM`, or `LOW`, so a host Box cannot read an answer
/// about reads unanswered and no answer about it is kept.
fn reply(answer: Answer) -> Reply {
    let (Some(labels), None) = (answer.labels, answer.error) else {
        return Reply::Error;
    };
    labels
        .into_iter()
        .map(|label| {
            Confidence::of_answer(&label.confidence).map(|confidence| (label.label, confidence))
        })
        .collect::<Option<_>>()
        .map_or(Reply::Error, |labels| {
            Reply::Labels(Classification {
                labels,
                ttl: Duration::from_secs(answer.ttl_seconds.unwrap_or(0)),
            })
        })
}

/// One line of at most [`MAXIMUM_LINE`] bytes without its newline, or `None` at the end of stdout,
/// on a read error, and for an overlong or non-UTF-8 line.
fn read_line(reader: &mut impl BufRead) -> Option<String> {
    let mut line = Vec::new();
    let read = reader
        .take(MAXIMUM_LINE as u64 + 1)
        .read_until(b'\n', &mut line)
        .ok()?;
    if read == 0 || !line.ends_with(b"\n") {
        return None;
    }
    line.pop();
    String::from_utf8(line).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::config::enrichment::Confidence;

    /// A shell helper that notes each start and its environment in `dir`, sleeps `slow-start`
    /// seconds before it is ready on every start after the first when `dir/slow-start` exists,
    /// notes the host of each line it reads in `dir/hosts`, answers each host with no labels,
    /// answers `slow.example` two seconds late, answers `silent.example` never, answers
    /// `error.example` with an error, and exits when asked about `exit.example`.
    const SCRIPT: &str = r#"#!/bin/sh
dir=$1
echo start >> "$dir/starts"
env > "$dir/env"
pwd > "$dir/cwd"
echo $$ > "$dir/pid"
if [ -f "$dir/worker" ]; then sleep 300 > /dev/null 2>&1 & echo $! > "$dir/worker-pid"; fi
if [ -f "$dir/slow-start" ] && [ "$(wc -l < "$dir/starts")" -gt 1 ]; then sleep "$(cat "$dir/slow-start")"; fi
read -r hello
if [ -f "$dir/slow-hello" ] && [ "$(wc -l < "$dir/starts")" -eq 1 ]; then sleep "$(cat "$dir/slow-hello")"; fi
printf '%s\n' '{"protocol":"box.enrichment.v1","ready":true}'
while read -r line; do
  printf '%s\n' "$line" | sed 's/.*"host":"\([^"]*\)".*/\1/' >> "$dir/hosts"
  case "$line" in *exit.example*) exit 0;; esac
  id=$(printf '%s' "$line" | sed 's/.*"id":\([0-9]*\).*/\1/')
  case "$line" in
    *slow.example*) sleep 2; printf '{"id":%s,"labels":[]}\n' "$id";;
    *error.example*) printf '{"id":%s,"error":"no answer"}\n' "$id";;
    *garbage.example*) echo 'not json'; sleep 5;;
    *silent.example*) ;;
    *upper.example*) printf '{"id":%s,"labels":[{"label":"malware","confidence":"HIGH"}],"ttl_seconds":300}\n' "$id";;
    *lower.example*) printf '{"id":%s,"labels":[{"label":"malware","confidence":"high"}],"ttl_seconds":300}\n' "$id";;
    *noconf.example*) printf '{"id":%s,"labels":[{"label":"malware"}],"ttl_seconds":300}\n' "$id";;
    *notlist.example*) printf '{"id":%s,"labels":"malware","ttl_seconds":300}\n' "$id";;
    *) printf '{"id":%s,"labels":[]}\n' "$id";;
  esac
done
"#;

    struct Fixture {
        dir: tempfile::TempDir,
        helper: Helper,
    }

    impl Fixture {
        fn new(pass_env: &[&str]) -> Self {
            let dir = tempfile::Builder::new()
                .prefix("box-helper-")
                .tempdir_in("/var/tmp")
                .expect("a directory");
            let script = dir.path().join("helper.sh");
            std::fs::write(&script, SCRIPT).expect("the script");
            let mut entry = crate::test_support::enrichment_entry(&["malware"], Confidence::Low);
            // `/bin/sh` runs the script, because executing a file this process just wrote fails
            // with ETXTBSY while another test's fork still holds it open.
            entry.command = vec![
                "/bin/sh".to_string(),
                script.display().to_string(),
                dir.path().display().to_string(),
            ];
            entry.start_timeout = Duration::from_secs(10);
            entry.pass_env = pass_env.iter().map(|name| (*name).to_string()).collect();
            let program = ConfiguredCommand::load(
                "enrichment.threat".to_string(),
                &entry.command[0],
                std::ffi::OsStr::new(FIXED_PATH),
            )
            .expect("the program loads");
            let helper = Helper::new("threat", &entry, Arc::new(program));
            Self { dir, helper }
        }

        fn read(&self, name: &str) -> String {
            std::fs::read_to_string(self.dir.path().join(name)).unwrap_or_default()
        }

        fn starts(&self) -> usize {
            self.read("starts").lines().count()
        }

        fn ask(&self, host: &str) -> Result<Classification, Unanswered> {
            self.helper
                .classify(Question::Host(host), Duration::from_millis(500))
        }

        /// Ask about `host` until the helper answers, or panic after `within`.
        fn answered_within(&self, host: &str, within: Duration) {
            let deadline = Instant::now() + within;
            while Instant::now() < deadline {
                if self.ask(host).is_ok() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            panic!("the helper did not answer about {host} within {within:?}");
        }
    }

    /// The helper starts with the fixed `PATH`, `PYTHONNOUSERSITE=1`, the operator's `HOME`, each
    /// `pass-env` variable, no other variable of Box's environment, and `/` as its working
    /// directory.
    #[test]
    fn a_helper_starts_with_a_composed_environment_in_the_root_directory() {
        let fixture = Fixture::new(&["CARGO_PKG_NAME"]);
        fixture.helper.start().expect("the helper starts");
        fixture.answered_within("clean.example", Duration::from_secs(5));
        let env = fixture.read("env");
        let names: BTreeSet<&str> = env
            .lines()
            .filter_map(|line| line.split_once('=').map(|(name, _)| name))
            .filter(|name| !matches!(*name, "PWD" | "SHLVL" | "_" | "OLDPWD"))
            .collect();
        let mut wanted = BTreeSet::from(["PATH", NO_USER_PACKAGES, "CARGO_PKG_NAME"]);
        if std::env::var_os("HOME").is_some() {
            wanted.insert("HOME");
        }
        assert_eq!(names, wanted, "the helper's environment is composed: {env}");
        assert!(env.lines().any(|line| line == format!("PATH={FIXED_PATH}")));
        assert!(
            env.lines()
                .any(|line| line == format!("{NO_USER_PACKAGES}=1"))
        );
        assert_eq!(fixture.read("cwd").trim(), WORKING_DIRECTORY);
    }

    /// An answer Box cannot read past its `id`, such as a label with no confidence or one spelled
    /// another way, fails only its own question, which reads as an error and is kept by no cache,
    /// and the helper goes on answering.
    #[test]
    fn a_malformed_label_fails_only_its_question() {
        let fixture = Fixture::new(&[]);
        fixture.helper.start().expect("the helper starts");
        fixture.answered_within("clean.example", Duration::from_secs(5));
        let upper = fixture.ask("upper.example").expect("a readable answer");
        assert_eq!(upper.labels, [("malware".to_string(), Confidence::High)]);
        for host in ["lower.example", "noconf.example", "notlist.example"] {
            let answer = fixture.ask(host);
            assert!(
                matches!(answer, Err(Unanswered::Error)),
                "{host}: {:?}",
                answer.map(|classification| classification.labels)
            );
        }
        fixture.answered_within("clean.example", Duration::from_secs(5));
        assert_eq!(fixture.starts(), 1, "no malformed label ends the helper");
    }

    /// A helper that exits reads down for the question that ended it and for each question while
    /// it starts again in the background, then answers again; no question waits for the stop or
    /// the start.
    #[test]
    fn a_helper_that_exits_is_started_again_without_holding_a_question() {
        let fixture = Fixture::new(&[]);
        std::fs::write(fixture.dir.path().join("slow-start"), "1").expect("the marker");
        fixture.helper.start().expect("the helper starts");
        fixture.answered_within("clean.example", Duration::from_secs(5));

        assert!(matches!(fixture.ask("exit.example"), Err(Unanswered::Down)));
        let started = Instant::now();
        let answer = fixture.ask("clean.example");
        assert!(
            matches!(answer, Err(Unanswered::Down)),
            "{:?}",
            answer.err()
        );
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "a question waited {:?} for a helper starting again",
            started.elapsed()
        );
        fixture.answered_within("clean.example", Duration::from_secs(10));
        assert_eq!(fixture.starts(), 2);
    }

    /// A question the helper does not answer within its timeout reads timed out when the timeout
    /// passes, the late answer is dropped, and later questions are answered.
    #[test]
    fn a_question_waits_for_its_helper_at_most_the_timeout() {
        let fixture = Fixture::new(&[]);
        fixture.helper.start().expect("the helper starts");
        fixture.answered_within("clean.example", Duration::from_secs(5));
        let started = Instant::now();
        let answer = fixture
            .helper
            .classify(Question::Host("slow.example"), Duration::from_millis(300));
        let waited = started.elapsed();
        assert!(
            matches!(answer, Err(Unanswered::Timeout)),
            "{:?}",
            answer.err()
        );
        assert!(
            waited >= Duration::from_millis(300) && waited < Duration::from_millis(1500),
            "the question waited {waited:?}"
        );
        fixture.answered_within("clean.example", Duration::from_secs(10));
        assert_eq!(fixture.starts(), 1, "a late answer does not end the helper");
        assert!(matches!(
            fixture.ask("error.example"),
            Err(Unanswered::Error)
        ));
    }

    /// A helper that reads each question and answers none is taken for down after
    /// [`MAXIMUM_TIMEOUTS`] questions in a row time out, and is started again, so later questions
    /// do not each wait out the timeout; a late answer between timeouts keeps it running.
    #[test]
    fn a_helper_that_never_answers_is_started_again() {
        let fixture = Fixture::new(&[]);
        fixture.helper.start().expect("the helper starts");
        fixture.answered_within("clean.example", Duration::from_secs(5));
        let short = Duration::from_millis(100);
        for _ in 0..MAXIMUM_TIMEOUTS {
            let answer = fixture
                .helper
                .classify(Question::Host("silent.example"), short);
            assert!(
                matches!(answer, Err(Unanswered::Timeout)),
                "{:?}",
                answer.err()
            );
        }
        fixture.answered_within("clean.example", Duration::from_secs(10));
        assert_eq!(fixture.starts(), 2, "the silent helper was started again");
    }

    /// An answer between timeouts keeps a helper running: it ends the run of timeouts, so only
    /// [`MAXIMUM_TIMEOUTS`] in a row with no answer line take the helper for down.
    #[test]
    fn an_answer_between_timeouts_keeps_the_helper_running() {
        let fixture = Fixture::new(&[]);
        fixture.helper.start().expect("the helper starts");
        let short = Duration::from_millis(100);
        for _ in 0..2 {
            for _ in 1..MAXIMUM_TIMEOUTS {
                let answer = fixture
                    .helper
                    .classify(Question::Host("silent.example"), short);
                assert!(matches!(answer, Err(Unanswered::Timeout)));
            }
            fixture.answered_within("clean.example", Duration::from_secs(5));
        }
        // One more timeout after the answer starts a new run.
        let answer = fixture
            .helper
            .classify(Question::Host("silent.example"), short);
        assert!(matches!(answer, Err(Unanswered::Timeout)));
        fixture.answered_within("clean.example", Duration::from_secs(5));
        assert_eq!(fixture.starts(), 1, "an answer ends each run of timeouts");
    }

    /// No question waits before the handshake, so a helper that took long to start and then meets a
    /// burst of questions that time out together is not taken for down.
    #[test]
    fn a_slow_start_is_not_taken_for_silence() {
        let fixture = Fixture::new(&[]);
        std::fs::write(fixture.dir.path().join("slow-hello"), "1").expect("the delay");
        fixture.helper.start().expect("the helper starts");
        let short = Duration::from_millis(100);
        std::thread::scope(|scope| {
            for _ in 0..MAXIMUM_TIMEOUTS {
                scope.spawn(|| {
                    let answer = fixture
                        .helper
                        .classify(Question::Host("silent.example"), short);
                    assert!(
                        matches!(answer, Err(Unanswered::Timeout)),
                        "{:?}",
                        answer.err()
                    );
                });
            }
        });
        fixture.answered_within("clean.example", Duration::from_secs(5));
        assert_eq!(
            fixture.starts(),
            1,
            "a burst after a slow start keeps the helper"
        );
    }

    /// Silence counts only while a question waits, so a healthy helper that sat idle and then
    /// meets a burst of questions that time out together is not taken for down.
    #[test]
    fn idle_time_is_not_taken_for_silence() {
        let fixture = Fixture::new(&[]);
        fixture.helper.start().expect("the helper starts");
        fixture.answered_within("clean.example", Duration::from_secs(5));
        let short = Duration::from_millis(100);
        std::thread::sleep(short * (MAXIMUM_TIMEOUTS + 1));
        std::thread::scope(|scope| {
            for _ in 0..MAXIMUM_TIMEOUTS {
                scope.spawn(|| {
                    let answer = fixture
                        .helper
                        .classify(Question::Host("silent.example"), short);
                    assert!(
                        matches!(answer, Err(Unanswered::Timeout)),
                        "{:?}",
                        answer.err()
                    );
                });
            }
        });
        fixture.answered_within("clean.example", Duration::from_secs(5));
        assert_eq!(
            fixture.starts(),
            1,
            "a burst after idle time keeps the helper"
        );
    }

    /// An answer line clears the silence before it, so a burst of timeouts after an answer counts
    /// only its own waiting, not the timeouts the answer ended.
    #[test]
    fn an_answer_clears_the_silence_before_it() {
        let fixture = Fixture::new(&[]);
        fixture.helper.start().expect("the helper starts");
        let short = Duration::from_millis(100);
        for _ in 1..MAXIMUM_TIMEOUTS {
            let answer = fixture
                .helper
                .classify(Question::Host("silent.example"), short);
            assert!(matches!(answer, Err(Unanswered::Timeout)));
        }
        fixture.answered_within("clean.example", Duration::from_secs(5));
        std::thread::scope(|scope| {
            for _ in 0..MAXIMUM_TIMEOUTS {
                scope.spawn(|| {
                    let answer = fixture
                        .helper
                        .classify(Question::Host("silent.example"), short);
                    assert!(
                        matches!(answer, Err(Unanswered::Timeout)),
                        "{:?}",
                        answer.err()
                    );
                });
            }
        });
        fixture.answered_within("clean.example", Duration::from_secs(5));
        assert_eq!(
            fixture.starts(),
            1,
            "the answer cleared the earlier silence"
        );
    }

    /// Silence after an answer counts while a question that was waiting before it still waits, so
    /// a helper that stops answering is taken for down though its questions never all end.
    #[test]
    fn silence_counts_while_a_question_waits_across_an_answer() {
        let fixture = Fixture::new(&[]);
        fixture.helper.start().expect("the helper starts");
        fixture.answered_within("clean.example", Duration::from_secs(5));
        let short = Duration::from_millis(100);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let _ = fixture
                    .helper
                    .classify(Question::Host("silent.example"), Duration::from_secs(5));
            });
            std::thread::sleep(Duration::from_millis(100));
            assert!(
                fixture.ask("clean.example").is_ok(),
                "an answer while one waits"
            );
            for _ in 0..MAXIMUM_TIMEOUTS {
                let answer = fixture
                    .helper
                    .classify(Question::Host("silent.example"), short);
                assert!(
                    matches!(answer, Err(Unanswered::Timeout)),
                    "{:?}",
                    answer.err()
                );
            }
        });
        fixture.answered_within("clean.example", Duration::from_secs(10));
        assert_eq!(fixture.starts(), 2, "the silent helper was started again");
    }

    /// A body that waits behind a stalled helper and times out is dropped unwritten, so the
    /// helper never reads a body whose request was already decided.
    #[test]
    fn a_question_that_timed_out_is_never_written_to_the_helper() {
        let fixture = Fixture::new(&[]);
        fixture.helper.start().expect("the helper starts");
        fixture.answered_within("clean.example", Duration::from_secs(5));
        let short = Duration::from_millis(100);
        let _ = fixture
            .helper
            .classify(Question::Host("slow.example"), short);
        // A body larger than the pipe blocks the writer until the helper reads again.
        let large = vec![b'a'; 512 * 1024];
        // A body question names nothing but its body, so the helper's notes tell the bodies apart
        // by their base64: `YWFh` is `aaa`, and `ZGVjaWRlZA` is `decided`.
        for body in [&large[..], &b"decided"[..]] {
            let answer = fixture.helper.classify(Question::Body(body), short);
            assert!(
                matches!(answer, Err(Unanswered::Timeout)),
                "{:?}",
                answer.err()
            );
        }
        fixture.answered_within("after.example", Duration::from_secs(10));
        let hosts = fixture.read("hosts");
        assert!(hosts.contains("YWFhYWFh"), "the blocking body was written");
        assert!(!hosts.contains("ZGVjaWRlZA"), "{hosts}");
        assert!(
            !hosts.contains("\"method\"") && !hosts.contains("\"path\""),
            "a body question carries only its body"
        );
    }

    /// A stalled helper cannot make Box hold more than `MAXIMUM_QUEUED_BYTES` of bodies: a body
    /// past it reads busy rather than wait.
    #[test]
    fn a_body_past_the_queued_bytes_reads_busy() {
        let fixture = Fixture::new(&[]);
        fixture.helper.start().expect("the helper starts");
        fixture.answered_within("clean.example", Duration::from_secs(5));
        let _ = fixture
            .helper
            .classify(Question::Host("slow.example"), Duration::from_millis(50));
        let body = vec![b'a'; MAXIMUM_QUEUED_BYTES * 7 / 16];
        let ask = || {
            fixture
                .helper
                .classify(Question::Body(&body), Duration::from_millis(50))
        };
        assert!(matches!(ask(), Err(Unanswered::Timeout)));
        let answer = ask();
        assert!(
            matches!(answer, Err(Unanswered::Busy)),
            "{:?}",
            answer.err()
        );
    }

    /// One run starts a helper at most `MAXIMUM_STARTS` times; after that every question reads
    /// down and no process starts.
    #[test]
    fn a_helper_is_started_at_most_its_starts_in_one_run() {
        let fixture = Fixture::new(&[]);
        fixture.helper.start().expect("the helper starts");
        for start in 1..=MAXIMUM_STARTS {
            fixture.answered_within("clean.example", Duration::from_secs(10));
            assert_eq!(fixture.starts(), start);
            assert!(fixture.ask("exit.example").is_err());
        }
        for _ in 0..20 {
            assert!(matches!(
                fixture.ask("clean.example"),
                Err(Unanswered::Down)
            ));
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(fixture.starts(), MAXIMUM_STARTS);
    }

    /// A helper whose last start goes down while its process still runs is stopped in the
    /// background, so the question that finds it down does not wait for the stop.
    #[test]
    fn the_last_start_going_down_holds_no_question_for_its_stop() {
        let fixture = Fixture::new(&[]);
        fixture.helper.start().expect("the helper starts");
        for start in 1..=MAXIMUM_STARTS {
            fixture.answered_within("clean.example", Duration::from_secs(10));
            assert_eq!(fixture.starts(), start);
            assert!(fixture.ask("garbage.example").is_err());
        }
        let started = Instant::now();
        let answer = fixture.ask("clean.example");
        assert!(
            matches!(answer, Err(Unanswered::Down)),
            "{:?}",
            answer.err()
        );
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "a question waited {:?} for the last process to stop",
            started.elapsed()
        );
    }

    /// Dropping the helper stops each process still in its process group, such as a wrapper
    /// script's worker, though the helper itself exits when its stdin closes.
    #[test]
    fn a_stopped_helper_takes_its_workers_with_it() {
        let fixture = Fixture::new(&[]);
        std::fs::write(fixture.dir.path().join("worker"), "").expect("the marker");
        fixture.helper.start().expect("the helper starts");
        fixture.answered_within("clean.example", Duration::from_secs(5));
        let worker = fixture.read("worker-pid").trim().to_string();
        assert!(runs(&worker), "the worker {worker} runs before the stop");
        let Fixture { dir, helper } = fixture;
        drop(helper);
        let deadline = Instant::now() + Duration::from_secs(2);
        while runs(&worker) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!runs(&worker), "the helper's worker {worker} still runs");
        drop(dir);
    }

    /// Whether process `pid` runs: it exists and is not a zombie that no one reaped yet.
    fn runs(pid: &str) -> bool {
        std::process::Command::new("ps")
            .args(["-o", "stat=", "-p", pid])
            .stderr(Stdio::null())
            .output()
            .is_ok_and(|output| {
                let state = String::from_utf8_lossy(&output.stdout);
                !state.trim().is_empty() && !state.trim_start().starts_with('Z')
            })
    }

    /// Dropping the helper at the end of the run closes its stdin and the process exits.
    #[test]
    fn a_dropped_helper_stops_its_process() {
        let fixture = Fixture::new(&[]);
        fixture.helper.start().expect("the helper starts");
        fixture.answered_within("clean.example", Duration::from_secs(5));
        let pid = fixture.read("pid").trim().to_string();
        let Fixture { dir, helper } = fixture;
        drop(helper);
        let alive = std::process::Command::new("/bin/kill")
            .args(["-0", &pid])
            .stderr(Stdio::null())
            .status()
            .expect("kill runs")
            .success();
        assert!(!alive, "the helper process {pid} still runs");
        drop(dir);
    }
}
