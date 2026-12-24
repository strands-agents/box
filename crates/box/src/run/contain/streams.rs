//! The agent's standard streams when the launcher redirected them to files.
//!
//! | Stream | The agent holds | A thread of the box copies |
//! |---|---|---|
//! | a regular file on stdin | the read end of a pipe | the file into the pipe, as the pipe has room |
//! | a regular file on stdout or stderr | the write end of a pipe | the pipe into the file |
//! | anything else but a directory | the launcher's own descriptor | nothing |

use std::fs::File;
use std::io::{self, PipeWriter, Read as _, Seek as _, SeekFrom, Take, Write as _};
use std::os::fd::{AsFd, AsRawFd as _, BorrowedFd, OwnedFd};
use std::process::Stdio;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::error::{BoxError, SuperviseError};

/// The most that one read takes.
const CHUNK: usize = 64 * 1024;
/// The longest line that reaches a file in one write.
const LINE: usize = 1024 * 1024;
/// How long the start of a line waits for the rest of it.
const LINE_WAIT: Duration = Duration::from_millis(500);

const STDIN: &str = "standard input";
const STDOUT: &str = "standard output";
const STDERR: &str = "standard error";

/// The streams to start the agent with, and the copies behind them.
pub(crate) struct Streams {
    pub(crate) stdin: Stdio,
    pub(crate) stdout: Stdio,
    pub(crate) stderr: Stdio,
    pub(crate) copies: Copies,
}

/// Refuse a directory on a standard stream: its descriptor reaches every path below and above it.
pub(crate) fn refuse_directories() -> Result<(), BoxError> {
    refuse_a_directory_among(
        io::stdin().as_fd(),
        io::stdout().as_fd(),
        ::diagnostics::stderr().as_fd(),
    )
}

fn refuse_a_directory_among(
    stdin: BorrowedFd<'_>,
    stdout: BorrowedFd<'_>,
    stderr: BorrowedFd<'_>,
) -> Result<(), BoxError> {
    for (stream, descriptor) in [(STDIN, stdin), (STDOUT, stdout), (STDERR, stderr)] {
        if status(descriptor).is_ok_and(|found| found.st_mode & libc::S_IFMT == libc::S_IFDIR) {
            return Err(SuperviseError::DirectoryStream { stream }.into());
        }
    }
    Ok(())
}

/// Make room for the copies' descriptors before the box starts its threads.
#[cfg(target_os = "linux")]
pub(crate) fn reserve_descriptors() {
    // Growing a descriptor table past 64 entries once threads share it stalled each run by 100 ms.
    let redirected = [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO]
        .into_iter()
        // SAFETY: the standard streams stay open for the whole process.
        .find(|stream| {
            status(unsafe { BorrowedFd::borrow_raw(*stream) }).is_ok_and(|found| is_regular(&found))
        });
    if let Some(stream) = redirected {
        // SAFETY: F_DUPFD_CLOEXEC returns a new descriptor, which is closed at once; a refusal under
        // a low descriptor limit only leaves the table as it was.
        unsafe {
            let high = libc::fcntl(stream, libc::F_DUPFD_CLOEXEC, 255);
            if high != -1 {
                libc::close(high);
            }
        }
    }
}

impl Streams {
    /// This process's own streams, with a pipe in place of each regular file.
    pub(crate) fn inherited() -> Result<Self, BoxError> {
        Self::standing_in_for(
            io::stdin().as_fd(),
            io::stdout().as_fd(),
            ::diagnostics::stderr().as_fd(),
        )
    }

    fn standing_in_for(
        stdin: BorrowedFd<'_>,
        stdout: BorrowedFd<'_>,
        stderr: BorrowedFd<'_>,
    ) -> Result<Self, BoxError> {
        refuse_a_directory_among(stdin, stdout, stderr)?;
        Self::with_pipes_for_files(stdin, stdout, stderr)
            .map_err(|source| SuperviseError::Spawn { source }.into())
    }

    fn with_pipes_for_files(
        stdin: BorrowedFd<'_>,
        stdout: BorrowedFd<'_>,
        stderr: BorrowedFd<'_>,
    ) -> io::Result<Self> {
        let mut copies = Copies::default();
        let input = match regular_file(stdin)? {
            // A file that is also an output would otherwise feed the agent what it just wrote.
            Some(file) if same_file(stdin, stdout)? || same_file(stdin, stderr)? => {
                let mut file = file;
                let left = file
                    .metadata()?
                    .len()
                    .saturating_sub(file.stream_position()?);
                copies.feed(file, left)?
            }
            Some(file) => copies.feed(file, u64::MAX)?,
            None => stdin.try_clone_to_owned()?.into(),
        };
        // One pipe for both keeps the order the agent wrote in, as `> log 2>&1` does without a box.
        let (output, error) = if share_one_file(stdout, stderr)? {
            let writer = copies.collect(STDOUT, stderr.try_clone_to_owned()?.into())?;
            (writer.try_clone()?.into(), writer.into())
        } else {
            let mut stand_in = |stream, descriptor| -> io::Result<Stdio> {
                Ok(match regular_file(descriptor)? {
                    Some(file) => copies.collect(stream, file)?.into(),
                    None => descriptor.try_clone_to_owned()?.into(),
                })
            };
            (stand_in(STDOUT, stdout)?, stand_in(STDERR, stderr)?)
        };
        Ok(Self {
            stdin: input,
            stdout: output,
            stderr: error,
            copies,
        })
    }
}

/// The running copies between the launcher's files and the agent's pipes.
#[derive(Default)]
pub(crate) struct Copies {
    /// Closing it tells every copy that the agent has ended.
    stop: Option<PipeWriter>,
    stopped: Option<OwnedFd>,
    running: Vec<(&'static str, JoinHandle<io::Result<()>>)>,
}

impl Copies {
    fn feed(&mut self, file: File, most: u64) -> io::Result<Stdio> {
        // Nothing can be read from a file that was opened only for writing.
        if open_flags(file.as_fd())? & libc::O_ACCMODE == libc::O_WRONLY {
            return Ok(Stdio::null());
        }
        let (reader, writer) = io::pipe()?;
        let unread = reader.try_clone()?.into();
        let writer = nonblocking(writer.into())?;
        self.start(STDIN, move |stopped| {
            feed(file.take(most), writer, unread, &stopped)
        })?;
        Ok(reader.into())
    }

    fn collect(&mut self, stream: &'static str, file: File) -> io::Result<PipeWriter> {
        report_the_file_size_limit()?;
        let (reader, writer) = io::pipe()?;
        let reader = nonblocking(reader.into())?;
        self.start(stream, move |stopped| collect(reader, file, &stopped))?;
        Ok(writer)
    }

    fn start(
        &mut self,
        stream: &'static str,
        copy: impl FnOnce(OwnedFd) -> io::Result<()> + Send + 'static,
    ) -> io::Result<()> {
        if self.stopped.is_none() {
            let (stopped, stop) = io::pipe()?;
            self.stop = Some(stop);
            self.stopped = Some(stopped.into());
        }
        let stopped = self.stopped.as_ref().expect("set above").try_clone()?;
        let thread = std::thread::Builder::new()
            .name("box-stream".into())
            .spawn(move || copy(stopped))?;
        self.running.push((stream, thread));
        Ok(())
    }

    /// End the copies of an agent that has ended, and return what each failed one reports.
    pub(crate) fn finish(&mut self) -> Vec<BoxError> {
        self.stop = None;
        let mut failures = Vec::new();
        for (stream, thread) in self.running.drain(..) {
            let copied = thread
                .join()
                .unwrap_or_else(|_| Err(io::Error::other("the copy panicked")));
            if let Err(source) = copied {
                failures.push(SuperviseError::StreamCopy { stream, source }.into());
            }
        }
        failures
    }
}

impl Drop for Copies {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

/// Copy `file` into the agent's stdin, then leave the file's offset where the agent stopped reading.
fn feed(mut file: Take<File>, writer: File, unread: OwnedFd, stopped: &OwnedFd) -> io::Result<()> {
    let mut read = 0;
    let mut written = 0;
    let fed = feed_until_stopped(&mut file, writer, stopped, &mut read, &mut written);
    wait(None, stopped, FOREVER)?;
    // The agent can write into its own pipe, so the pipe can hold more than the box put there.
    let ahead = (read - written) + pending(unread.as_fd())?.min(written);
    if ahead == 0 {
        return fed;
    }
    // The agent stopped before any failure, so the launcher's next command meets it instead.
    let back = -i64::try_from(ahead).expect("a pipe's length");
    file.into_inner().seek(SeekFrom::Current(back)).map(drop)
}

/// The writer is dropped on return, which is the agent's end of input.
fn feed_until_stopped(
    file: &mut Take<File>,
    mut writer: File,
    stopped: &OwnedFd,
    read: &mut u64,
    written: &mut u64,
) -> io::Result<()> {
    let mut chunk = vec![0; CHUNK];
    loop {
        if wait(Some((writer.as_fd(), libc::POLLOUT)), stopped, FOREVER)? == Woken::Stopped {
            return Ok(());
        }
        let count = match file.read(&mut chunk) {
            Ok(0) => return Ok(()),
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        *read += count as u64;
        let mut rest = &chunk[..count];
        while !rest.is_empty() {
            match writer.write(rest) {
                Ok(count) => {
                    *written += count as u64;
                    rest = &rest[count..];
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if wait(Some((writer.as_fd(), libc::POLLOUT)), stopped, FOREVER)?
                        == Woken::Stopped
                    {
                        return Ok(());
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }
}

/// Copy the agent's output into `file` until every writer has closed the pipe or the agent has ended.
fn collect(mut reader: File, mut file: File, stopped: &OwnedFd) -> io::Result<()> {
    let mut chunk = vec![0; CHUNK];
    // Runs that append to one file each write whole lines, so their lines do not mix.
    let mut held = Vec::new();
    let mut held_since = Instant::now();
    loop {
        let patience = if held.is_empty() {
            FOREVER
        } else {
            let left = LINE_WAIT.saturating_sub(held_since.elapsed());
            if left.is_zero() {
                // Checked before the wait, since a writer that never pauses keeps the pipe ready.
                file.write_all(&held)?;
                held.clear();
                continue;
            }
            // Rounded up, so the last millisecond does not spin.
            libc::c_int::try_from(left.as_millis()).unwrap_or(0) + 1
        };
        match wait(Some((reader.as_fd(), libc::POLLIN)), stopped, patience)? {
            Woken::Ready => {}
            Woken::Idle => continue,
            Woken::Stopped => {
                // Only what the pipe holds now: a process that outlived the agent can still write.
                let left = pending(reader.as_fd())?;
                let drained = reader.take(left).read_to_end(&mut held);
                file.write_all(&held)?;
                return match drained {
                    Err(error) if error.kind() != io::ErrorKind::WouldBlock => Err(error),
                    _ => Ok(()),
                };
            }
        }
        match reader.read(&mut chunk) {
            Ok(0) => return file.write_all(&held),
            Ok(count) => {
                if held.is_empty() {
                    held_since = Instant::now();
                }
                let line_end = chunk[..count].iter().rposition(|byte| *byte == b'\n');
                let mut whole = line_end.map_or(0, |end| held.len() + end + 1);
                held.extend_from_slice(&chunk[..count]);
                if held.len() >= LINE {
                    whole = held.len();
                }
                if whole > 0 {
                    file.write_all(&held[..whole])?;
                    held.drain(..whole);
                    held_since = Instant::now();
                }
            }
            // The agent can open its own pipe and take bytes from it first.
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) => {}
            Err(error) => return Err(error),
        }
    }
}

const FOREVER: libc::c_int = -1;

#[derive(PartialEq)]
enum Woken {
    /// The descriptor can make progress.
    Ready,
    /// Nothing happened in the time given.
    Idle,
    /// The agent has ended.
    Stopped,
}

/// Wait at most `patience` milliseconds until `ready` can make progress or the agent has ended.
fn wait(
    ready: Option<(BorrowedFd<'_>, libc::c_short)>,
    stopped: &OwnedFd,
    patience: libc::c_int,
) -> io::Result<Woken> {
    let entry = |fd, events| libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    // poll ignores a negative descriptor.
    let (descriptor, events) = ready.map_or((-1, 0), |(ready, events)| (ready.as_raw_fd(), events));
    let mut entries = [
        entry(stopped.as_raw_fd(), libc::POLLIN),
        entry(descriptor, events),
    ];
    loop {
        // SAFETY: `entries` is a live array of the length passed.
        match unsafe {
            libc::poll(
                entries.as_mut_ptr(),
                entries.len() as libc::nfds_t,
                patience,
            )
        } {
            -1 => {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
            0 => return Ok(Woken::Idle),
            _ if entries[0].revents != 0 => return Ok(Woken::Stopped),
            _ => return Ok(Woken::Ready),
        }
    }
}

/// The bytes that `pipe` holds.
fn pending(pipe: BorrowedFd<'_>) -> io::Result<u64> {
    let mut count: libc::c_int = 0;
    // SAFETY: FIONREAD writes one int through a live pointer.
    if unsafe { libc::ioctl(pipe.as_raw_fd(), libc::FIONREAD, &mut count) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(u64::try_from(count).unwrap_or(0))
}

/// The box's own end of a pipe, made nonblocking; the agent's end is another open description.
fn nonblocking(end: OwnedFd) -> io::Result<File> {
    let flags = open_flags(end.as_fd())?;
    // SAFETY: F_SETFL takes an int and only changes this pipe end's status flags.
    if unsafe { libc::fcntl(end.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(end.into())
}

/// Let a write past `RLIMIT_FSIZE` fail with `EFBIG` rather than end the box.
fn report_the_file_size_limit() -> io::Result<()> {
    // Unlike an ignored signal, a handler does not pass through `exec` to the agent.
    extern "C" fn handled(_: libc::c_int) {}
    // SAFETY: a zeroed `sigaction` is a valid value, the handler does nothing, and both calls use
    // live storage.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        if libc::sigaction(libc::SIGXFSZ, std::ptr::null(), &mut action) == -1 {
            return Err(io::Error::last_os_error());
        }
        if action.sa_sigaction != libc::SIG_DFL {
            return Ok(());
        }
        action.sa_sigaction = handled as extern "C" fn(libc::c_int) as libc::sighandler_t;
        action.sa_flags = libc::SA_RESTART;
        if libc::sigaction(libc::SIGXFSZ, &action, std::ptr::null_mut()) == -1 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Whether both streams go to one regular file and write to it the same way.
fn share_one_file(stdout: BorrowedFd<'_>, stderr: BorrowedFd<'_>) -> io::Result<bool> {
    let differ = open_flags(stdout)? ^ open_flags(stderr)?;
    Ok(same_file(stdout, stderr)? && differ & (libc::O_APPEND | libc::O_ACCMODE) == 0)
}

fn same_file(one: BorrowedFd<'_>, other: BorrowedFd<'_>) -> io::Result<bool> {
    let (one, other) = (status(one)?, status(other)?);
    Ok(is_regular(&one) && (one.st_dev, one.st_ino) == (other.st_dev, other.st_ino))
}

fn regular_file(descriptor: BorrowedFd<'_>) -> io::Result<Option<File>> {
    if !is_regular(&status(descriptor)?) {
        return Ok(None);
    }
    Ok(Some(descriptor.try_clone_to_owned()?.into()))
}

fn is_regular(found: &libc::stat) -> bool {
    found.st_mode & libc::S_IFMT == libc::S_IFREG
}

fn status(descriptor: BorrowedFd<'_>) -> io::Result<libc::stat> {
    let mut found = std::mem::MaybeUninit::uninit();
    // SAFETY: fstat writes the whole structure when it succeeds.
    if unsafe { libc::fstat(descriptor.as_raw_fd(), found.as_mut_ptr()) } == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstat succeeded.
    Ok(unsafe { found.assume_init() })
}

fn open_flags(descriptor: BorrowedFd<'_>) -> io::Result<libc::c_int> {
    // SAFETY: F_GETFL only reads the descriptor's status flags.
    let flags = unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_GETFL) };
    if flags == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(flags)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A process that outlives the agent can hold its output pipe open for good.
    #[test]
    fn a_writer_that_stays_open_does_not_hold_the_copy() {
        let mut file = tempfile::tempfile().unwrap();
        let mut copies = Copies::default();
        let mut writer = copies.collect(STDOUT, file.try_clone().unwrap()).unwrap();
        writer.write_all(b"before the end\n").unwrap();

        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || done.send(copies.finish().is_empty()));
        assert_eq!(finished.recv_timeout(Duration::from_secs(10)), Ok(true));

        let mut copied = String::new();
        file.rewind().unwrap();
        file.read_to_string(&mut copied).unwrap();
        assert_eq!(copied, "before the end\n");
        drop(writer);
    }

    #[test]
    fn what_the_pipe_holds_when_the_agent_ends_reaches_the_file() {
        let mut file = tempfile::tempfile().unwrap();
        let (reader, mut writer) = io::pipe().unwrap();
        let (stopped, stop) = io::pipe().unwrap();
        writer.write_all(b"last").unwrap();
        drop(stop);
        let reader = nonblocking(reader.into()).unwrap();
        collect(reader, file.try_clone().unwrap(), &stopped.into()).unwrap();

        let mut copied = String::new();
        file.rewind().unwrap();
        file.read_to_string(&mut copied).unwrap();
        assert_eq!(copied, "last");
    }

    /// A prompt or a progress line shows up in the file while the agent still runs.
    #[test]
    fn a_line_without_an_end_reaches_the_file_while_its_writer_waits() {
        let file = tempfile::tempfile().unwrap();
        let mut copies = Copies::default();
        let mut writer = copies.collect(STDOUT, file.try_clone().unwrap()).unwrap();
        writer.write_all(b"Continue? ").unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while file.metadata().unwrap().len() < 10 {
            assert!(Instant::now() < deadline, "the text never came");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// A row of progress dots grows for as long as the work takes.
    #[test]
    fn a_line_that_keeps_growing_reaches_the_file_before_it_ends() {
        let file = tempfile::tempfile().unwrap();
        let mut copies = Copies::default();
        let mut writer = copies.collect(STDOUT, file.try_clone().unwrap()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while file.metadata().unwrap().len() == 0 {
            assert!(Instant::now() < deadline, "the dots never came");
            writer.write_all(b".").unwrap();
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn a_stream_with_nothing_to_copy_gets_no_copy() {
        let null = File::options()
            .read(true)
            .write(true)
            .open("/dev/null")
            .unwrap();
        let (reader, writer) = io::pipe().unwrap();
        let streams =
            Streams::standing_in_for(reader.as_fd(), writer.as_fd(), null.as_fd()).unwrap();
        assert!(streams.copies.running.is_empty());

        let file = tempfile::NamedTempFile::new().unwrap();
        let unreadable = File::options().write(true).open(file.path()).unwrap();
        let streams =
            Streams::standing_in_for(unreadable.as_fd(), writer.as_fd(), null.as_fd()).unwrap();
        assert!(streams.copies.running.is_empty());
    }

    #[test]
    fn a_directory_never_stands_in_for_a_stream() {
        let (directory, null) = (File::open("/").unwrap(), File::open("/dev/null").unwrap());
        let (directory, null) = (directory.as_fd(), null.as_fd());
        for [stdin, stdout, stderr] in [
            [directory, null, null],
            [null, directory, null],
            [null, null, directory],
        ] {
            let refused = Streams::standing_in_for(stdin, stdout, stderr).err();
            assert_eq!(
                refused.map(|error| error.code()),
                Some(::diagnostics::Code::B0125.into())
            );
        }
    }

    /// `> log 2>> log` opens the file twice, and each open keeps its own way to write.
    #[test]
    fn only_streams_that_write_alike_share_a_pipe() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let open = |append| {
            File::options()
                .write(true)
                .append(append)
                .open(file.path())
                .unwrap()
        };
        let shares = |a: &File, b: &File| share_one_file(a.as_fd(), b.as_fd()).unwrap();
        assert!(shares(&open(true), &open(true)));
        assert!(!shares(&open(false), &open(true)));
        let both_ways = File::options().read(true).append(true).open(file.path());
        assert!(!shares(&open(true), &both_ways.unwrap()));
        let other = tempfile::NamedTempFile::new().unwrap();
        let other = File::options().append(true).open(other.path()).unwrap();
        assert!(!shares(&open(true), &other));
    }

    /// `>> log` from several runs at once keeps each line whole, as it does without a box.
    #[test]
    fn two_copies_into_one_file_do_not_mix_their_lines() {
        const LENGTH: usize = 150_000;
        let file = tempfile::NamedTempFile::new().unwrap();
        let writers: Vec<_> = b"ab"
            .iter()
            .copied()
            .map(|letter| {
                let log = File::options().append(true).open(file.path()).unwrap();
                std::thread::spawn(move || {
                    let mut copies = Copies::default();
                    let mut writer = copies.collect(STDOUT, log).unwrap();
                    let mut line = vec![letter; LENGTH];
                    line.push(b'\n');
                    for _ in 0..100 {
                        writer.write_all(&line).unwrap();
                    }
                    drop(writer);
                    assert!(copies.finish().is_empty());
                })
            })
            .collect();
        for writer in writers {
            writer.join().unwrap();
        }
        let log = std::fs::read(file.path()).unwrap();
        let mixed = log
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .filter(|line| line.len() != LENGTH || line.iter().any(|byte| byte != &line[0]))
            .count();
        assert_eq!(mixed, 0);
    }

    /// `cat < log >> log` ends, although each byte it writes is one more to read.
    #[test]
    fn input_that_is_also_the_output_ends_where_it_ended_at_the_start() {
        // More than the pipes and the copies hold, so output arrives while input is still read.
        const LENGTH: usize = 1024 * 1024;
        for redirect in ["", ">&2"] {
            let file = tempfile::NamedTempFile::new().unwrap();
            std::fs::write(file.path(), "line\n".repeat(LENGTH / 5)).unwrap();
            let length = file.as_file().metadata().unwrap().len();
            let input = File::open(file.path()).unwrap();
            let output = File::options().append(true).open(file.path()).unwrap();
            let null = File::options().write(true).open("/dev/null").unwrap();
            let (stdout, stderr) = if redirect.is_empty() {
                (&output, &null)
            } else {
                (&null, &output)
            };
            let mut streams =
                Streams::standing_in_for(input.as_fd(), stdout.as_fd(), stderr.as_fd()).unwrap();
            // `head` bounds the file if the input never ends.
            let mut copy = std::process::Command::new("/bin/sh")
                .args(["-c", &format!("head -c {} {redirect}", 4 * length)])
                .stdin(streams.stdin)
                .stdout(streams.stdout)
                .stderr(streams.stderr)
                .spawn()
                .unwrap();
            assert!(copy.wait().unwrap().success());
            assert!(streams.copies.finish().is_empty());
            assert_eq!(file.as_file().metadata().unwrap().len(), 2 * length);
        }
    }
}
