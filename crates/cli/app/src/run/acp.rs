//! A run whose agent answers an editor over the Agent Client Protocol (ACP) on stdin and stdout.
//!
//! The editor acts outside the box for the agent that asks it to: it starts commands, and reads and writes
//! files. So `box` stands between the two, and passes only the messages of [`messages`].

use std::collections::VecDeque;
use std::io::{self, IsTerminal as _, Write as _};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use nix::libc;
use strands_box_cli_profile::acp::Acp;

use super::Launch;
use super::terminal::duplicate;
use crate::error::Error;
use crate::files::io_error;

mod messages;

use messages::{MESSAGE_LIMIT, Messages, Side};

const CHUNK: usize = 64 * 1024;

/// The bytes that wait for one side before `box` stops to read from the other.
const WAITING: usize = 1024 * 1024;

/// The bytes that wait for one side before `box` stops to read from that side too. A whole message fits,
/// because an agent can wait for `box` to take its output before it reads its input.
const OWN_WAITING: usize = MESSAGE_LIMIT + 2 * WAITING;

/// How often `box` looks whether the editor is still there, while nobody writes.
const LOOK: Duration = Duration::from_secs(1);

/// How long `box` waits for an editor that takes nothing of the agent's last messages.
const DRAIN: Duration = Duration::from_secs(1);

/// Whether a person reads what the agent writes, and no program obeys it.
pub(super) fn is_at_terminal() -> bool {
    io::stdin().is_terminal() && io::stdout().is_terminal()
}

/// Whether this run is for an editor. One that can be, and of which `[acp]` does not say so, is refused,
/// because the agent would then reach the editor with nothing in between.
///
/// `command` is the agent's command in the profile, and `arguments` follow it in this run alone.
pub(super) fn is_for_editor(
    acp: Option<&Acp>,
    command: &[String],
    arguments: &[String],
    profile: &Path,
) -> Result<bool, Error> {
    match acp {
        Some(Acp::Always) => return Ok(true),
        Some(Acp::Never) => return Ok(false),
        Some(Acp::With(argument)) => {
            let is_given = arguments.contains(argument);
            if command.contains(argument)
                || first_word(arguments) == Some(argument)
                || is_given && is_option(argument)
            {
                return Ok(true);
            }
            if is_given {
                // after another word it can also be a part of a prompt
                return Err(Error::AcpNotFirst {
                    argument: argument.clone(),
                });
            }
        }
        None => {}
    }
    // also with a table, which can hold the wrong argument
    let Some(word) = names_acp(command, arguments) else {
        return Ok(false);
    };
    let table = match word == "acp" || is_option(word) {
        true => format!("[acp]\nargument = {word:?}"),
        // a program speaks it in each run, and its path can be longer than a line of the error
        false => "[acp]".to_string(),
    };
    Err(Error::UndeclaredAcp {
        word: word.clone(),
        table,
        profile: profile.to_path_buf(),
    })
}

/// Programs that run what one of their next words names.
const RUNNERS: &[&str] = &[
    "node", "bun", "bunx", "deno", "npx", "npm", "pnpm", "pnpx", "yarn", "uv", "uvx", "python",
    "sh", "bash", "zsh",
];

/// Words of a runner that come before that name, as in `npm exec`.
const RUNS: &[&str] = &["dlx", "exec", "run", "tool", "x"];

/// The word that makes the agent speak ACP, as far as names tell. The folders of a path count only in what a
/// runner starts, because a project, an installation or a profile can also lie in one named `x-acp`.
fn names_acp<'a>(command: &'a [String], arguments: &'a [String]) -> Option<&'a String> {
    let program = command.first()?;
    let name = program.rsplit('/').next().unwrap_or(program);
    if holds_acp(name) {
        return Some(program);
    }
    let runner = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    if RUNNERS.contains(&runner) {
        let mut words = command[1..].iter().chain(arguments);
        let script = words.find(|word| !is_option(word) && !RUNS.contains(&word.as_str()));
        // with its folders, as in `agent-acp/dist/index.js`
        if script.is_some_and(|script| holds_acp(script)) {
            return script;
        }
    }
    let turns_on = |word: &&String| {
        let (name, value) = word.split_once('=').unwrap_or((word, ""));
        is_option(word) && (holds_acp(name) || value == "acp")
    };
    let mut words = command.iter().chain(arguments);
    words.find(turns_on).or_else(|| {
        let mut words = command.iter().chain(first_word(arguments));
        words.find(|word| *word == "acp")
    })
}

/// The first of `arguments` that is no option.
fn first_word(arguments: &[String]) -> Option<&String> {
    arguments.iter().find(|word| !is_option(word))
}

fn is_option(word: &str) -> bool {
    word.starts_with('-')
}

/// Whether a part of `word` is `acp`, as in `--acp=true` or `@scope/some-agent-acp`.
fn holds_acp(word: &str) -> bool {
    word.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|part| part.eq_ignore_ascii_case("acp"))
}

/// Run the agent with `box` between its stdin and stdout and the editor.
pub(super) fn run(
    launch: &Launch,
    events: Option<strands_box::RunEventSender>,
    execute: impl for<'a> FnOnce(strands_box::RunOptions<'a>) -> ExitCode,
) -> Result<ExitCode, Error> {
    let failed = |source| io_error("use", Path::new("stdin and stdout"), source);
    let (agent_reads, to_agent) = io::pipe().map_err(failed)?;
    let (from_agent, agent_writes) = io::pipe().map_err(failed)?;
    let (ended, end) = io::pipe().map_err(failed)?;
    let mut ends = Ends {
        from_editor: Some(duplicate(0).map_err(failed)?.into()),
        to_editor: duplicate(1).map_err(failed)?.into(),
        to_agent: Some(to_agent.into()),
        from_agent: from_agent.into(),
        ended: ended.into(),
    };
    ends.never_wait_for_the_agent().map_err(failed)?;
    let mut relay = None;
    let code = execute(strands_box::RunOptions {
        on_ready: Some(Box::new(|| {
            // Box Core gives the agent the descriptors 0 and 1 of this process
            nix::unistd::dup2(agent_reads.as_raw_fd(), 0)?;
            nix::unistd::dup2(agent_writes.as_raw_fd(), 1)?;
            let thread = std::thread::Builder::new().name("box-acp".into());
            relay = Some(thread.spawn(move || {
                let pumped = std::panic::AssertUnwindSafe(|| pump(&mut ends));
                let stopped = std::panic::catch_unwind(pumped).unwrap_or(Err("the relay failed"));
                // the agent sees that nobody reads or writes
                drop(ends);
                if stopped.is_err() && listens_for_the_end() {
                    // SAFETY: a signal to this process, whose handler ends the run.
                    unsafe { libc::kill(libc::getpid(), libc::SIGTERM) };
                }
                stopped
            })?);
            Ok(())
        })),
        events,
        ..launch.run_options()
    });
    drop(end);
    if let Some(Ok(Err(why))) = relay.map(std::thread::JoinHandle::join) {
        say(&format!("ended the connection with the editor: {why}"));
    }
    Ok(code)
}

/// Whether Box Core still ends the run for a SIGTERM. When it is at its own end, the signal has its default
/// action again, and would stop this process before that end.
fn listens_for_the_end() -> bool {
    // SAFETY: zeroed storage is a valid action, and a null new action only reads the current one.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        libc::sigaction(libc::SIGTERM, std::ptr::null(), &mut action) == 0
            && action.sa_sigaction != libc::SIG_DFL
    }
}

/// The descriptors of one connection. An end that is gone is `None`.
struct Ends {
    from_editor: Option<OwnedFd>,
    to_editor: OwnedFd,
    to_agent: Option<OwnedFd>,
    from_agent: OwnedFd,
    /// Closed on the other side when the run has ended.
    ended: OwnedFd,
}

impl Ends {
    /// Make both ends of the agent's pipes nonblocking. The last read finds the pipe empty, and on Linux the
    /// agent can open its own pipes again, and take or fill what `poll` saw a moment before.
    fn never_wait_for_the_agent(&self) -> io::Result<()> {
        let on: libc::c_int = 1;
        for end in self.to_agent.iter().chain([&self.from_agent]) {
            // SAFETY: FIONBIO reads one int through a live pointer.
            if unsafe { libc::ioctl(end.as_raw_fd(), libc::FIONBIO, &raw const on) } == -1 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

/// Pass messages until the run has ended, or say why the connection cannot go on before that.
fn pump(ends: &mut Ends) -> Result<(), &'static str> {
    const EDITOR_GONE: &str = "the editor closed it";

    let mut messages = Messages::default();
    // of each side, the start of a line that has no end yet
    let (mut from_editor, mut from_agent) = (Vec::new(), Vec::new());
    let mut drain: Option<Instant> = None;
    loop {
        for line in messages.reports.drain(..) {
            say(&line);
        }
        match drain {
            Some(_) if messages.editor.out.is_empty() => return Ok(()),
            Some(deadline) if Instant::now() >= deadline => {
                say("the editor did not take the last messages of the agent");
                return Ok(());
            }
            None if is_gone(&ends.to_editor) => return Err(EDITOR_GONE),
            _ => {}
        }
        let is_open = drain.is_none();
        let (for_editor, for_agent) = (messages.editor.out.len(), messages.agent.out.len());
        let takes_editor = is_open && for_agent <= WAITING && for_editor <= OWN_WAITING;
        let takes_agent = is_open && for_editor <= WAITING && for_agent <= OWN_WAITING;
        let mut ready = [
            interest(ends.from_editor.as_ref(), takes_editor, libc::POLLIN),
            interest(Some(&ends.from_agent), takes_agent, libc::POLLIN),
            interest(Some(&ends.to_editor), for_editor > 0, libc::POLLOUT),
            interest(ends.to_agent.as_ref(), for_agent > 0, libc::POLLOUT),
            interest(Some(&ends.ended), is_open, libc::POLLIN),
        ];
        let timeout = if is_open { LOOK } else { DRAIN / 20 };
        if !poll(&mut ready, timeout) {
            continue;
        }
        let [editor_wrote, agent_wrote, editor_reads, agent_reads, ended] =
            ready.map(|entry| entry.revents != 0);
        if editor_wrote
            && let Some(end) = &ends.from_editor
            && let Moved::End = read_lines(end, &mut from_editor, |line| {
                messages.take(Side::Editor, line);
            })?
        {
            messages.take(Side::Editor, &std::mem::take(&mut from_editor));
            ends.from_editor = None;
        }
        if agent_wrote || ended {
            // after the end what the pipe still holds, and no more: a program that outlives the agent can write on
            let reads = if ended { WAITING / CHUNK } else { 1 };
            for _ in 0..reads {
                let moved = read_lines(&ends.from_agent, &mut from_agent, |line| {
                    messages.take(Side::Agent, line);
                })?;
                if !matches!(moved, Moved::Bytes(_)) {
                    break;
                }
            }
        }
        if ended {
            messages.take(Side::Agent, &std::mem::take(&mut from_agent));
            drain = Some(Instant::now() + DRAIN);
        }
        if editor_reads {
            match write(&ends.to_editor, &mut messages.editor.out) {
                Moved::Nothing => {}
                Moved::Bytes(_) => drain = drain.map(|_| Instant::now() + DRAIN),
                Moved::End if drain.is_some() => return Ok(()),
                Moved::End => return Err(EDITOR_GONE),
            }
        }
        if agent_reads
            && let Some(end) = &ends.to_agent
            && let Moved::End = write(end, &mut messages.agent.out)
        {
            ends.to_agent = None;
        }
        // the agent sees the end of its input after the editor's last message
        if ends.from_editor.is_none() && messages.agent.out.is_empty() {
            ends.to_agent = None;
        }
        if ends.to_agent.is_none() {
            messages.agent.out.clear();
        }
    }
}

/// What one read or write did.
enum Moved {
    Bytes(usize),
    Nothing,
    End,
}

impl From<nix::Result<usize>> for Moved {
    fn from(result: nix::Result<usize>) -> Self {
        use nix::errno::Errno;

        match result {
            Ok(count @ 1..) => Self::Bytes(count),
            Err(Errno::EINTR | Errno::EAGAIN) => Self::Nothing,
            Ok(0) | Err(_) => Self::End,
        }
    }
}

/// Read once, and give each whole line to `take`. `rest` keeps the start of the next one.
fn read_lines(
    end: &OwnedFd,
    rest: &mut Vec<u8>,
    mut take: impl FnMut(&[u8]),
) -> Result<Moved, &'static str> {
    let mut chunk = [0; CHUNK];
    let moved = Moved::from(nix::unistd::read(end.as_raw_fd(), &mut chunk));
    if let Moved::Bytes(count) = moved {
        let mut parts = chunk[..count].split(|byte| *byte == b'\n');
        let last = parts.next_back().unwrap_or_default();
        for part in parts {
            rest.extend_from_slice(part);
            take(&std::mem::take(rest));
        }
        rest.extend_from_slice(last);
        if rest.len() > MESSAGE_LIMIT {
            return Err("a message is longer than 32 MiB");
        }
    }
    Ok(moved)
}

/// Whether nobody reads what `box` writes to `end`.
///
/// Only `POLLOUT` tells this on each system. With no event, macOS does not report a gone reader, and with
/// `POLLHUP` it also reports a socket whose reader only stopped to write.
fn is_gone(end: &OwnedFd) -> bool {
    let mut ready = [interest(Some(end), true, libc::POLLOUT)];
    poll(&mut ready, Duration::ZERO) && ready[0].revents & (libc::POLLHUP | libc::POLLERR) != 0
}

fn interest(end: Option<&OwnedFd>, wanted: bool, events: libc::c_short) -> libc::pollfd {
    let end = end.filter(|_| wanted);
    libc::pollfd {
        fd: end.map_or(-1, |end| end.as_raw_fd()),
        events,
        revents: 0,
    }
}

/// Wait at most `timeout` until one of `ends` is ready.
fn poll(ends: &mut [libc::pollfd], timeout: Duration) -> bool {
    // SAFETY: a slice of initialized entries, with its length.
    unsafe { libc::poll(ends.as_mut_ptr(), ends.len() as _, timeout.as_millis() as _) > 0 }
}

/// Write what the ready `end` takes of `bytes`.
///
/// The editor can share its descriptors with other programs, so their mode stays as it is, and a longer
/// write could wait. A pipe and a socket that are ready both have room for `PIPE_BUF` bytes.
fn write(end: &OwnedFd, bytes: &mut VecDeque<u8>) -> Moved {
    let (first, _) = bytes.as_slices();
    let moved = nix::unistd::write(end, &first[..first.len().min(libc::PIPE_BUF)]).into();
    if let Moved::Bytes(count) = moved {
        bytes.drain(..count);
    }
    moved
}

/// One line on stderr, which an editor keeps in its log of the agent.
fn say(line: &str) {
    let _ = writeln!(io::stderr(), "box: {line}");
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::{BufRead as _, BufReader, Read as _};
    use std::os::unix::net::UnixStream;

    use super::*;

    /// The ends that the editor and the agent hold, with the relay between them.
    struct Relayed {
        editor_writes: io::PipeWriter,
        editor_reads: BufReader<File>,
        agent_writes: io::PipeWriter,
        agent_reads: BufReader<io::PipeReader>,
        end: io::PipeWriter,
        relay: std::thread::JoinHandle<Result<(), &'static str>>,
    }

    fn relayed() -> Relayed {
        let (editor_reads, to_editor) = io::pipe().unwrap();
        relayed_to(to_editor.into(), editor_reads.into())
    }

    fn relayed_to(to_editor: OwnedFd, editor_reads: OwnedFd) -> Relayed {
        let (from_editor, editor_writes) = io::pipe().unwrap();
        let (from_agent, agent_writes) = io::pipe().unwrap();
        let (agent_reads, to_agent) = io::pipe().unwrap();
        let (ended, end) = io::pipe().unwrap();
        let ends = Ends {
            from_editor: Some(from_editor.into()),
            to_editor,
            to_agent: Some(to_agent.into()),
            from_agent: from_agent.into(),
            ended: ended.into(),
        };
        ends.never_wait_for_the_agent().unwrap();
        Relayed {
            editor_writes,
            editor_reads: BufReader::new(editor_reads.into()),
            agent_writes,
            agent_reads: BufReader::new(agent_reads),
            end,
            relay: std::thread::spawn(move || pump(&mut { ends })),
        }
    }

    fn update(text: &str) -> String {
        format!(
            r#"{{"jsonrpc":"2.0","method":"session/update","params":{{"update":{{"sessionUpdate":"plan","text":"{text}"}}}}}}"#
        ) + "\n"
    }

    /// Run `test`, and fail where it does not come to its end.
    fn ends(test: impl FnOnce() + Send + 'static) {
        use std::sync::mpsc::{RecvTimeoutError, channel};

        let (done, finished) = channel();
        let test = std::thread::spawn(move || {
            test();
            let _ = done.send(());
        });
        match finished.recv_timeout(Duration::from_secs(60)) {
            Err(RecvTimeoutError::Timeout) => panic!("one side waits for ever"),
            _ => test.join().unwrap(),
        }
    }

    /// **A long prompt and a long answer do not wait for each other**, with an agent that reads nothing
    /// before its own output is taken. What each side wrote last still arrives, also from an editor that
    /// closed its end without a line end.
    #[test]
    fn a_long_prompt_and_a_long_answer_do_not_wait_for_each_other() {
        ends(|| {
            let mut ends = relayed();
            let prompt = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"session/prompt","params":{{"text":"{}"}}}}"#,
                "p".repeat(5 << 20)
            ) + "\n";
            let answer = update(&"a".repeat(3 << 20));
            // returns when the relay holds the prompt
            ends.editor_writes
                .write_all(prompt.trim_end().as_bytes())
                .unwrap();
            drop(ends.editor_writes);
            std::thread::sleep(Duration::from_millis(200));
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    ends.agent_writes.write_all(answer.as_bytes()).unwrap();
                    let mut line = String::new();
                    ends.agent_reads.read_line(&mut line).unwrap();
                    assert_eq!(line.len(), prompt.len());
                    let last = update("last");
                    ends.agent_writes.write_all(last.as_bytes()).unwrap();
                    drop(ends.end);
                });
                for expected in [&answer, &update("last")] {
                    let mut line = String::new();
                    ends.editor_reads.read_line(&mut line).unwrap();
                    assert_eq!(&line, expected);
                }
            });
            assert_eq!(ends.relay.join().unwrap(), Ok(()));
        });
    }

    /// **The agent sees the end of its input when the editor closes it**, and an editor that is gone ends the
    /// connection, also when the agent writes nothing. So does a message without an end.
    #[test]
    fn each_side_learns_that_the_other_is_gone() {
        ends(|| {
            let (pipe, to_pipe) = io::pipe().unwrap();
            let (socket, to_socket) = UnixStream::pair().unwrap();
            // it still reads
            socket.shutdown(std::net::Shutdown::Write).unwrap();
            for (editor, to_editor) in [
                (OwnedFd::from(pipe), OwnedFd::from(to_pipe)),
                (socket.into(), to_socket.into()),
            ] {
                let mut ends = relayed_to(to_editor, editor);
                drop(ends.editor_writes);
                assert_eq!(ends.agent_reads.read_to_end(&mut Vec::new()).unwrap(), 0);
                ends.agent_writes.write_all(update("x").as_bytes()).unwrap();
                let mut line = String::new();
                ends.editor_reads.read_line(&mut line).unwrap();
                assert_eq!(line, update("x"));
                drop(ends.editor_reads);
                assert_eq!(ends.relay.join().unwrap(), Err("the editor closed it"));
            }

            let mut ends = relayed();
            let endless = vec![b'x'; MESSAGE_LIMIT + 2 * CHUNK];
            let _ = ends.agent_writes.write_all(&endless);
            let stopped = ends.relay.join().unwrap();
            assert_eq!(stopped, Err("a message is longer than 32 MiB"));
        });
    }

    /// **An editor that takes nothing does not keep the run**, over a socket too, and one that takes the
    /// messages slowly gets all of them, with a last one that has no line end.
    #[test]
    fn the_last_messages_wait_only_for_an_editor_that_takes_them() {
        ends(|| {
            let (editor, to_editor) = UnixStream::pair().unwrap();
            let mut ends = relayed_to(to_editor.into(), editor.into());
            ends.agent_writes
                .write_all(update(&"a".repeat(3 << 20)).as_bytes())
                .unwrap();
            drop(ends.end);
            assert_eq!(ends.relay.join().unwrap(), Ok(()));
            drop(ends.editor_reads);

            let mut ends = relayed();
            let long = update(&"a".repeat(600 << 10));
            let last = update("last");
            ends.agent_writes.write_all(long.as_bytes()).unwrap();
            ends.agent_writes
                .write_all(last.trim_end().as_bytes())
                .unwrap();
            drop(ends.end);
            let mut received = Vec::new();
            let mut chunk = [0; 100 << 10];
            while let Ok(count @ 1..) = ends.editor_reads.read(&mut chunk) {
                received.extend_from_slice(&chunk[..count]);
                std::thread::sleep(DRAIN / 5);
            }
            assert_eq!(received.len(), long.len() + last.len());
        });
    }

    /// **An agent that writes on waits**, for an editor that reads nothing and while it does not read its own
    /// answers, so it cannot fill the memory of `box`.
    #[test]
    fn an_agent_that_writes_on_waits() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

        let id = "i".repeat(200);
        let refused = format!(r#"{{"jsonrpc":"2.0","id":"{id}","method":"x"}}"#) + "\n";
        // twice what waits for a side, and more
        for (message, size) in [
            (update(&"a".repeat(CHUNK)), 8 * WAITING),
            (refused, 2 * OWN_WAITING),
        ] {
            ends(move || {
                let mut ends = relayed();
                let taken = Arc::new(AtomicUsize::new(0));
                let count = taken.clone();
                std::thread::spawn(move || {
                    for _ in 0..size / message.len() {
                        if ends.agent_writes.write_all(message.as_bytes()).is_err() {
                            return;
                        }
                        count.fetch_add(message.len(), SeqCst);
                    }
                });
                let mut before = usize::MAX;
                while before != taken.load(SeqCst) {
                    before = taken.load(SeqCst);
                    std::thread::sleep(Duration::from_millis(500));
                }
                assert!(before < size / 2, "{before} of {size}");
            });
        }
    }

    /// **A program that outlives the agent does not keep the run**: after the end, the relay takes one MiB of
    /// what is there, and no more.
    #[test]
    fn a_writer_without_end_does_not_keep_the_run() {
        use std::io::Seek as _;

        let mut endless = tempfile::tempfile().unwrap();
        endless.write_all(&vec![b'\n'; 4 * WAITING]).unwrap();
        endless.rewind().unwrap();
        let (_editor, to_editor) = io::pipe().unwrap();
        let mut ends = Ends {
            from_editor: None,
            to_editor: to_editor.into(),
            to_agent: None,
            from_agent: endless.try_clone().unwrap().into(),
            // its other end is gone
            ended: io::pipe().unwrap().0.into(),
        };
        assert_eq!(pump(&mut ends), Ok(()));
        assert_eq!(endless.stream_position().unwrap(), WAITING as u64);
    }

    fn decide(acp: Option<&Acp>, command: &[&str], arguments: &[&str]) -> Result<bool, String> {
        let words = |words: &[&str]| {
            words
                .iter()
                .map(|word| word.to_string())
                .collect::<Vec<_>>()
        };
        let profile = Path::new("/p/profile.toml");
        is_for_editor(acp, &words(command), &words(arguments), profile)
            .map_err(|error| error.to_string())
    }

    /// **A run for an editor gets the relay**, as the table says, and no other run does.
    #[test]
    fn the_table_says_which_run_is_for_an_editor() {
        let with = |argument: &str| Acp::With(argument.to_string());
        for (acp, command, arguments, is_for_editor) in [
            (with("acp"), &["agent"][..], &["--quiet", "acp"][..], true),
            (with("acp"), &["agent"], &["run", "notes/acp.md"], false),
            (Acp::Always, &["agent"], &["x"], true),
            (Acp::Never, &["agent-acp"], &["acp"], false),
        ] {
            let decided = decide(Some(&acp), command, arguments);
            assert_eq!(decided, Ok(is_for_editor), "{command:?} {arguments:?}");
        }
        let refused = decide(Some(&with("acp")), &["agent"], &["explain", "acp"]);
        assert!(refused.expect_err("a prompt?").contains("quotes"));
    }

    /// **A command that names ACP does not start without the table**, also with one that holds another
    /// argument. The table that `box` prints gives it the relay, also where a path is longer than a line.
    #[test]
    fn a_command_that_names_acp_needs_the_table() {
        const LONG: &str = "/home/user/a-long-folder-for-the-agents-of-an-editor/node_modules/@scope/agent-acp/dist/index.js";
        for (command, arguments, named) in [
            (&["agent"][..], &["--print-logs", "acp"][..], "acp"),
            (&["agent", "acp"], &[], "acp"),
            (&["agent"], &["x", "--acp=true"], "--acp=true"),
            (&["agent"], &["--mode=acp"], "--mode=acp"),
            (&["/x/agent-ACP"], &["x"], "/x/agent-ACP"),
            (&["npx", "-y"], &["@x/agent-acp@0.1"], "@x/agent-acp@0.1"),
            (&["npm", "exec", "@x/agent-acp"], &[], "@x/agent-acp"),
            (&["/usr/bin/node", LONG], &[], LONG),
            (&["sh", "-lc", "exec agent --acp"], &[], "exec agent --acp"),
        ] {
            for acp in [None, Some(&Acp::With("serve".to_string()))] {
                let refused = decide(acp, command, arguments).expect_err(named);
                assert!(refused.contains(&format!("{named:?}")), "{refused}");
                let printed = crate::Report::new(false, false).wrap(&refused, 12);
                let table = printed.split("\n\n").nth(1).expect("a table");
                let table: toml::Table = toml::from_str(table).expect(table);
                let argument = table["acp"].get("argument").and_then(toml::Value::as_str);
                let table = argument.map_or(Acp::Always, |word| Acp::With(word.to_string()));
                assert_eq!(decide(Some(&table), command, arguments), Ok(true));
            }
        }
    }

    /// **A script goes on as before**: a prompt of more words, or a path with a folder named `x-acp` that no
    /// runner starts, names no agent.
    #[test]
    fn a_word_about_acp_refuses_no_script() {
        for (command, arguments) in [
            (&["claude"][..], &["-p", "explain acp"][..]),
            (&["claude"], &["--add-dir=../acp"]),
            (&["claude", "--append", "/x/profiles/my-acp/box.md"], &[]),
            (&["/src/acp/bin/agent"], &["x"]),
            (
                &["node", "/x/pi/cli.js", "--extension", "/src/acp/box.ts"],
                &[],
            ),
        ] {
            assert_eq!(decide(None, command, arguments), Ok(false), "{command:?}");
        }
    }
}
