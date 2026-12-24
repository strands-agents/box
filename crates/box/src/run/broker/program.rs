//! One contained program's private state, and the two ends reachable while a Call runs.
//!
//! | Level | Lifetime | What it owns |
//! |---|---|---|
//! | Kernel | per box | policy, temporal history, the mount — shared, because a filesystem being shared *is* the semantics |
//! | **Program** | **per program** | **cwd, environment, functions, aliases, fds, background jobs — private** |
//! | Call | per submission | the deadline and the output caps, re-armed each time |

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use bytes::{Bytes, BytesMut};
use strands_shell::os::{STDERR, STDIN, STDOUT};
use tokio::sync::mpsc;

use super::protocol::{MAX_CALL_OUTPUT_BYTES, MAX_CHUNK_BYTES, Stream};
use super::reach::Reach;

/// The stdin channel depth, in frames. Bytes wait in the Program's [`StdinQueue`], which merges
/// them, so a frame count never limits a writer.
const INPUT_CHANNEL_DEPTH: usize = 2;

/// The output channel depth, per stream. Bounded, so a Program that outruns its client stalls
/// itself rather than growing a queue inside the daemon.
const OUTPUT_CHANNEL_DEPTH: usize = 64;

/// One program: the private state a Call mutates.
pub(crate) struct Program {
    shell: strands_shell::Shell,
    kernel: Arc<box_shell::ShellKernel>,
    cancel: Arc<AtomicBool>,
    /// The Shell's own bound on one Call, re-armed when each Call starts.
    timeout: Option<std::time::Duration>,
    /// The streams a Call's diagnostics that the Shell captured rather than wrote are sent to.
    stdout: mpsc::WeakSender<Bytes>,
    stderr: mpsc::WeakSender<Bytes>,
}

/// The half a concurrent task holds while a Call is in flight.
#[derive(Clone)]
pub(crate) struct ProgramControl {
    stdin: Arc<StdinQueue>,
    /// Runtime handle used to spawn the stdin pump when input arrives.
    runtime: tokio::runtime::Handle,
    /// Set when a `Signal` arrives, and read by the Call loop, which stops by **dropping** the Call
    /// future.
    cancel: Arc<AtomicBool>,
    /// The stdin bytes accepted so far, against `input_limit`.
    input_received: Arc<AtomicUsize>,
    /// The most stdin the Program receives.
    input_limit: usize,
    /// Set when stdin reached `input_limit`, so the rest is discarded and no end-of-file follows.
    input_capped: Arc<AtomicBool>,
    /// Set when input was refused, so no later Call runs on partial input.
    input_refused: Arc<AtomicBool>,
}

/// Why [`ProgramControl::feed_stdin`] refused input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InputRefusal {
    /// Nothing reads the stdin any more, or it was already closed; the bytes are dropped.
    Closed,
}

/// A Program's accepted stdin that its Shell has not taken yet, merged into one buffer.
#[derive(Default)]
struct StdinQueue {
    state: std::sync::Mutex<StdinState>,
    ready: tokio::sync::Notify,
}

#[derive(Default)]
struct StdinState {
    pending: BytesMut,
    closed: bool,
    reader_gone: bool,
    /// Held until either `close_stdin` closes an empty stream synchronously or the first
    /// non-empty `feed_stdin` moves it into `pump_stdin`.
    sender: Option<mpsc::Sender<Bytes>>,
}

impl StdinQueue {
    fn new(sender: mpsc::Sender<Bytes>) -> Self {
        Self {
            state: std::sync::Mutex::new(StdinState {
                pending: BytesMut::new(),
                closed: false,
                reader_gone: false,
                sender: Some(sender),
            }),
            ready: tokio::sync::Notify::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, StdinState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Move the queue's bytes into the Shell's stdin channel in frames of at most [`MAX_CHUNK_BYTES`],
/// and close the channel once the queue is closed and empty.
async fn pump_stdin(queue: Arc<StdinQueue>, sender: mpsc::Sender<Bytes>) {
    loop {
        loop {
            let (frame, closed) = {
                let mut state = queue.lock();
                let size = state.pending.len().min(MAX_CHUNK_BYTES);
                (state.pending.split_to(size).freeze(), state.closed)
            };
            if !frame.is_empty() {
                if sender.send(frame).await.is_err() {
                    queue.lock().reader_gone = true;
                    return;
                }
                continue;
            }
            if closed {
                return;
            }
            break;
        }
        tokio::select! {
            () = queue.ready.notified() => {}
            () = sender.closed() => {
                queue.lock().reader_gone = true;
                return;
            }
        }
    }
}

/// One piece of a Program's output, tagged with the stream that produced it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Chunk {
    pub(crate) stream: Stream,
    pub(crate) data: Bytes,
}

/// One Call's result. The status only — its bytes left through [`ProgramOutput`] as they were
/// produced.
pub(crate) struct CallOutcome {
    pub(crate) status: i32,
}

/// A Program's output as it is produced, against its lifetime budget.
pub(crate) struct ProgramOutput {
    stdout_rx: mpsc::Receiver<Bytes>,
    stderr_rx: mpsc::Receiver<Bytes>,
    emitted: usize,
}

impl Program {
    /// Wrap a freshly built Shell, installing the three standard channel descriptors.
    pub(crate) fn adopt(
        hosted: super::shell::HostedShell,
        timeout: Option<std::time::Duration>,
        input_limit: usize,
    ) -> io::Result<(Self, ProgramOutput, ProgramControl)> {
        let super::shell::HostedShell { mut shell, kernel } = hosted;
        let (stdin_tx, stdin_rx) = mpsc::channel(INPUT_CHANNEL_DEPTH);
        let (stdout_tx, stdout_rx) = mpsc::channel(OUTPUT_CHANNEL_DEPTH);
        let (stderr_tx, stderr_rx) = mpsc::channel(OUTPUT_CHANNEL_DEPTH);

        shell.proc.set_outside_reader(STDIN, stdin_rx);
        let (stdout, stderr) = (stdout_tx.downgrade(), stderr_tx.downgrade());
        shell.proc.set_channel_writer(STDOUT, stdout_tx);
        shell.proc.set_channel_writer(STDERR, stderr_tx);

        let cancel = Arc::new(AtomicBool::new(false));
        let control = ProgramControl::new(stdin_tx, input_limit, Arc::clone(&cancel));
        Ok((
            Self {
                shell,
                kernel,
                cancel,
                timeout,
                stdout,
                stderr,
            },
            ProgramOutput {
                stdout_rx,
                stderr_rx,
                emitted: 0,
            },
            control,
        ))
    }

    pub(crate) fn prepare_call(&mut self) {
        self.cancel.store(false, Ordering::SeqCst);
    }

    /// Run one Call and return its status. Its bytes reach [`ProgramOutput`] while this future is
    /// pending, so a caller must poll both concurrently.
    pub(crate) async fn call(&mut self, command: &str) -> CallOutcome {
        match super::shell::deadline(self.timeout) {
            Ok(deadline) => self.shell.proc.deadline = deadline,
            Err(error) => {
                Self::forward(&self.stderr, ::diagnostics::diag!(text B1203, "{error}")).await;
                return CallOutcome { status: 1 };
            }
        }
        let output = self.shell.run(command).await;
        self.kernel.settle().await;
        Self::forward(&self.stdout, output.stdout).await;
        Self::forward(&self.stderr, output.stderr).await;
        CallOutcome {
            status: output.status,
        }
    }

    /// Send text the Shell captured to the stream it belongs to.
    async fn forward(stream: &mpsc::WeakSender<Bytes>, text: String) {
        if text.is_empty() {
            return;
        }
        if let Some(sender) = stream.upgrade() {
            let _ = sender.send(Bytes::from(text)).await;
        }
    }

    pub(crate) fn use_shell(&mut self, hosted: super::shell::HostedShell) {
        let super::shell::HostedShell { mut shell, kernel } = hosted;
        std::mem::swap(&mut self.shell.proc, &mut shell.proc);
        self.shell = shell;
        self.kernel = kernel;
    }

    /// Move into `directory` through the decision a `cd` gets, unless the Program is already there.
    ///
    /// Like `cd`, a move sets `OLDPWD` and `PWD`. A refusal leaves the working directory unchanged.
    /// A folder that only the Shell's in-memory tree holds, such as its own `/tmp`, is refused both
    /// as spelled and as resolved, because a command run there reads and writes nothing on the host.
    pub(super) async fn enter(&mut self, directory: &str, reach: &Reach) -> io::Result<()> {
        let spelled = std::path::Path::new(directory);
        if self.shell.proc.cwd == spelled {
            return Ok(());
        }
        if !spelled.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the directory is not an absolute path",
            ));
        }
        if !reach.names_a_host_path(spelled) {
            return Err(no_host_folder());
        }
        let before = self.shell.proc.cwd.clone();
        let kernel = Arc::clone(self.shell.kernel());
        kernel.change_dir(&mut self.shell.proc, directory).await?;
        if !reach.names_a_host_path(&self.shell.proc.cwd) {
            self.shell.proc.cwd = before;
            return Err(no_host_folder());
        }
        let previous = before.to_string_lossy().into_owned();
        let current = self.shell.proc.cwd.to_string_lossy().into_owned();
        // Exported, as `cd` exports them. `PWD` already is from the Shell's start; `OLDPWD` would
        // otherwise stay hidden from the programs the call runs.
        self.shell.set_env("OLDPWD", previous);
        self.shell.set_env("PWD", current);
        Ok(())
    }
}

impl ProgramOutput {
    /// Wait for the next chunk either stream produces.
    pub(crate) async fn next_chunk(&mut self) -> Chunk {
        loop {
            let (stream, data) = tokio::select! {
                biased;
                Some(data) = self.stdout_rx.recv() => (Stream::Stdout, data),
                Some(data) = self.stderr_rx.recv() => (Stream::Stderr, data),
            };
            if data.is_empty() {
                continue;
            }
            return Chunk { stream, data };
        }
    }

    /// Take a chunk only if one is already buffered.
    pub(crate) fn drain_ready(&mut self) -> Option<Chunk> {
        loop {
            let (stream, data) = match self.stdout_rx.try_recv() {
                Ok(data) => (Stream::Stdout, data),
                Err(_) => match self.stderr_rx.try_recv() {
                    Ok(data) => (Stream::Stderr, data),
                    Err(_) => return None,
                },
            };
            if data.is_empty() {
                continue;
            }
            return Some(Chunk { stream, data });
        }
    }

    /// Split one produced chunk into pieces of at most [`MAX_CHUNK_BYTES`], against the Program's
    /// [`MAX_CALL_OUTPUT_BYTES`] lifetime budget.
    pub(crate) fn admit(&mut self, chunk: Chunk, sink: &mut Vec<Chunk>) -> DrainOutcome {
        for piece in chunk.data.chunks(MAX_CHUNK_BYTES) {
            if self.emitted.saturating_add(piece.len()) > MAX_CALL_OUTPUT_BYTES {
                return DrainOutcome::CapReached;
            }
            self.emitted += piece.len();
            sink.push(Chunk {
                stream: chunk.stream,
                data: Bytes::copy_from_slice(piece),
            });
        }
        DrainOutcome::Within
    }
}

/// A folder outside the operator's home, the agent's home, and the workspace.
fn no_host_folder() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "outside this box's home and every declared bind",
    )
}

/// Whether a drain stayed inside the Program's output budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DrainOutcome {
    Within,
    CapReached,
}

impl ProgramControl {
    fn new(stdin_tx: mpsc::Sender<Bytes>, input_limit: usize, cancel: Arc<AtomicBool>) -> Self {
        Self {
            stdin: Arc::new(StdinQueue::new(stdin_tx)),
            runtime: tokio::runtime::Handle::current(),
            cancel,
            input_received: Arc::new(AtomicUsize::new(0)),
            input_limit,
            input_capped: Arc::new(AtomicBool::new(false)),
            input_refused: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Feed bytes to the Program's standard input, up to its stdin limit; past the limit the rest
    /// is discarded. Returns the bytes accepted. The bytes the Shell has not taken stay in one
    /// buffer, so a Program holds at most its limit however many frames brought it.
    pub(crate) fn feed_stdin(&self, data: &[u8]) -> Result<usize, InputRefusal> {
        let mut spawn_sender = None;
        let taken_len = {
            let mut state = self.stdin.lock();
            if state.closed || state.reader_gone {
                return Err(InputRefusal::Closed);
            }
            if state.sender.as_ref().is_some_and(mpsc::Sender::is_closed) {
                state.reader_gone = true;
                state.sender = None;
                return Err(InputRefusal::Closed);
            }
            if self.input_refused.load(Ordering::SeqCst) || self.input_capped.load(Ordering::SeqCst)
            {
                return Ok(0);
            }
            let received = self.input_received.load(Ordering::SeqCst);
            let room = self.input_limit.saturating_sub(received);
            let taken = &data[..data.len().min(room)];
            if !taken.is_empty() {
                state.pending.extend_from_slice(taken);
                self.input_received
                    .store(received + taken.len(), Ordering::SeqCst);
                spawn_sender = state.sender.take();
            }
            if taken.len() < data.len() {
                self.input_capped.store(true, Ordering::SeqCst);
            }
            taken.len()
        };
        if let Some(sender) = spawn_sender {
            self.runtime
                .spawn(pump_stdin(Arc::clone(&self.stdin), sender));
        }
        if taken_len > 0 {
            self.stdin.ready.notify_one();
        }
        Ok(taken_len)
    }

    /// Treat stdin as having reached its limit: later input is discarded and end-of-file withheld.
    pub(crate) fn cap_input(&self) {
        self.input_capped.store(true, Ordering::SeqCst);
    }

    /// Whether stdin reached the Program's limit, so its end-of-file never comes.
    pub(crate) fn input_capped(&self) -> bool {
        self.input_capped.load(Ordering::SeqCst)
    }

    /// The most stdin the Program receives.
    pub(crate) fn input_limit(&self) -> usize {
        self.input_limit
    }

    /// Refuse all further input, stop the running Call, and refuse every later Call. Later input is
    /// dropped and stdin stays open, so the running Call never reads more of its input or its end.
    pub(crate) fn refuse_input(&self) {
        let _state = self.stdin.lock();
        self.input_refused.store(true, Ordering::SeqCst);
        self.signal();
    }

    /// Whether input to this Program was refused.
    pub(crate) fn input_refused(&self) -> bool {
        self.input_refused.load(Ordering::SeqCst)
    }

    /// Close the Program's standard input, so a reader sees end-of-file.
    pub(crate) fn close_stdin(&self) {
        let dropped_sender = {
            let mut state = self.stdin.lock();
            state.closed = true;
            // Drop the sender now when no pump owns it so the Shell sees EOF immediately.
            state.sender.take()
        };
        drop(dropped_sender);
        self.stdin.ready.notify_one();
    }

    /// Ask the running Call to end, leaving the Program open.
    pub(crate) fn signal(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }

    /// Whether a `Signal` has asked the running Call to stop.
    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Permits every effect, and records a content write's outcome only after a delay.
    struct SlowRecorder {
        recorded: Arc<std::sync::Mutex<Vec<String>>>,
    }

    struct SlowPermit {
        path: Option<String>,
        recorded: Arc<std::sync::Mutex<Vec<String>>>,
    }

    #[async_trait::async_trait]
    impl box_shell::EffectInterceptor for SlowRecorder {
        async fn intercept(
            &self,
            effect: &box_shell::EffectAttempt<'_>,
        ) -> io::Result<Box<dyn box_shell::EffectPermit>> {
            let path = match effect {
                box_shell::EffectAttempt::Filesystem {
                    path,
                    operation: box_shell::FsOperation::WriteContent { .. },
                } => Some((*path).to_string()),
                _ => None,
            };
            Ok(Box::new(SlowPermit {
                path,
                recorded: Arc::clone(&self.recorded),
            }))
        }
    }

    #[async_trait::async_trait]
    impl box_shell::EffectPermit for SlowPermit {
        fn record_opened(&mut self) -> io::Result<()> {
            Ok(())
        }

        async fn record_outcome(
            self: Box<Self>,
            _outcome: box_shell::EffectOutcome,
        ) -> io::Result<()> {
            if let Some(path) = self.path {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                self.recorded.lock().unwrap().push(path);
            }
            Ok(())
        }

        fn mark_indeterminate(self: Box<Self>) {}
    }

    /// A Call replies only after each write it closed has recorded its outcome, so the next Call's
    /// decisions see it.
    #[test]
    fn a_call_returns_after_its_closed_writes_record() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let recorded = Arc::new(std::sync::Mutex::new(Vec::new()));
            let filesystem = Arc::new(
                box_shell::Filesystem::serving(
                    super::super::shell::shell_filesystem().unwrap(),
                    &[],
                )
                .unwrap(),
            );
            let kernel = Arc::new(box_shell::ShellKernel::over(
                filesystem,
                Arc::new(SlowRecorder {
                    recorded: Arc::clone(&recorded),
                }),
            ));
            let shell = strands_shell::Shell::with_kernel(
                Arc::clone(&kernel) as Arc<dyn strands_shell::os::Kernel>
            );
            let hosted = super::super::shell::HostedShell { shell, kernel };
            let (mut program, _output, _control) = Program::adopt(hosted, None, 1024).unwrap();
            let outcome = program.call("printf x > /tmp/a").await;
            assert_eq!(outcome.status, 0);
            assert_eq!(*recorded.lock().unwrap(), vec!["/tmp/a".to_string()]);
        });
    }

    /// A large backlog reaches the Shell in frames no larger than one chunk.
    #[test]
    fn a_large_backlog_leaves_in_chunk_sized_frames() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let queue = Arc::new(StdinQueue::default());
            let size = MAX_CHUNK_BYTES * 5 + 7;
            {
                let mut state = queue.lock();
                state.pending.extend_from_slice(&vec![b'x'; size]);
                state.closed = true;
            }
            let (sender, mut receiver) = mpsc::channel(INPUT_CHANNEL_DEPTH);
            queue.ready.notify_one();
            let pump = tokio::spawn(pump_stdin(Arc::clone(&queue), sender));
            let mut bytes = 0;
            while let Some(frame) = receiver.recv().await {
                assert!(frame.len() <= MAX_CHUNK_BYTES, "{} bytes", frame.len());
                bytes += frame.len();
            }
            pump.await.unwrap();
            assert_eq!(bytes, size);
        });
    }

    /// Many small frames that nothing reads are held as one buffer of their bytes, not as frames.
    #[test]
    fn small_frames_merge_while_the_shell_does_not_read() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let queue = Arc::new(StdinQueue::default());
            let (sender, mut receiver) = mpsc::channel(INPUT_CHANNEL_DEPTH);
            let pump = tokio::spawn(pump_stdin(Arc::clone(&queue), sender));
            for _ in 0..600 {
                {
                    let mut state = queue.lock();
                    state.pending.extend_from_slice(b"x");
                }
                queue.ready.notify_one();
                tokio::task::yield_now().await;
            }
            let held = queue.lock().pending.len();
            assert!(
                held >= 600 - (INPUT_CHANNEL_DEPTH + 1),
                "the bytes wait in the buffer: {held}"
            );
            queue.lock().closed = true;
            queue.ready.notify_one();
            let mut frames = 0;
            let mut bytes = 0;
            while let Some(frame) = receiver.recv().await {
                frames += 1;
                bytes += frame.len();
            }
            pump.await.unwrap();
            assert_eq!(bytes, 600);
            assert!(frames <= INPUT_CHANNEL_DEPTH + 2, "{frames} frames");
        });
    }

    fn test_control(sender: mpsc::Sender<Bytes>, input_limit: usize) -> ProgramControl {
        ProgramControl::new(sender, input_limit, Arc::new(AtomicBool::new(false)))
    }

    /// Closing stdin before any bytes arrive drops the channel sender synchronously, so the Shell
    /// sees EOF immediately without racing a background pump task.
    #[test]
    fn close_stdin_on_empty_queue_disconnects_immediately() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (sender, mut receiver) = mpsc::channel(INPUT_CHANNEL_DEPTH);
            let control = test_control(sender, 1024);
            control.close_stdin();
            assert_eq!(
                receiver.try_recv(),
                Err(mpsc::error::TryRecvError::Disconnected),
                "EOF must be visible immediately without waiting for another task"
            );
            assert_eq!(control.feed_stdin(b"late"), Err(InputRefusal::Closed));
        });
    }

    /// Feeding bytes spawns the pump lazily, delivers them until close, and reports a dropped
    /// reader even when no bytes were fed before the drop.
    #[test]
    fn feed_stdin_pumps_lazily_and_detects_a_dropped_reader() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (sender, receiver) = mpsc::channel(INPUT_CHANNEL_DEPTH);
            let control = test_control(sender, 1024);
            drop(receiver);
            assert_eq!(control.feed_stdin(b"late"), Err(InputRefusal::Closed));

            let (sender, mut receiver) = mpsc::channel(INPUT_CHANNEL_DEPTH);
            let control = test_control(sender, 1024);
            assert_eq!(control.feed_stdin(b"hello "), Ok(6));
            assert_eq!(control.feed_stdin(b"world"), Ok(5));
            control.close_stdin();
            let mut received = Vec::new();
            while let Some(frame) = receiver.recv().await {
                received.extend_from_slice(&frame);
            }
            assert_eq!(received, b"hello world");
        });
    }
}
