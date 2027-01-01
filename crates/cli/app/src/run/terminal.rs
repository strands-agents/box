use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, IsTerminal, Read, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use nix::libc;
use nix::pty::{Winsize, openpty};
use nix::sys::termios::{self, SetArg, Termios};
use ratatui::layout::Rect;
use signal_hook::iterator::Signals;

use super::Launch;
use super::banner::{Banner, Decision, HistoryCommands, PolicyStatus};
use super::policy::PolicyControl;
use super::startup;
use crate::error::Error;
use input::Input;
use log::Log;

mod answers;
mod input;
mod log;
mod mouse;
mod native;
mod suspend;

const OUTPUT_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);
/// The policy decisions Box Core holds for the activity view before it drops one, which Box Core
/// reserves up front.
const DECISION_CAPACITY: usize = 8 * 1024;
/// The most policy decisions the activity view takes before it draws a frame.
const DECISIONS_PER_FRAME: usize = 8 * 1024;
/// How long the activity view and a pause wait for the agent to finish an escape sequence or a
/// synchronized update.
const SEQUENCE_WAIT: Duration = Duration::from_millis(250);
/// The agent output the open activity view holds before `box` stops reading the agent, which a
/// streaming Claude Code fills in about 100 minutes (docs/design/cli/profiles.md#start-box-core).
const HELD_LIMIT: usize = 16 * 1024 * 1024;
/// The input the agent has not read that `box` holds before it drops more, far above a usual paste.
const UNREAD_LIMIT: usize = 16 * 1024 * 1024;
/// How long the user reads that policy is off, on the way from the view back to the agent.
const POLICY_NOTICE: Duration = Duration::from_secs(2);
/// How long a one-row resize lasts, which makes a full-screen agent redraw after the view.
const REDRAW_NUDGE: Duration = Duration::from_millis(50);
/// The longest wait after a pause for what the agent wrote before it, and then for a drawing of its own.
const REDRAW_WAIT: Duration = Duration::from_millis(300);

pub(super) fn attached() -> bool {
    io::stdin().is_terminal()
        && io::stdout().is_terminal()
        && io::stderr().is_terminal()
        && std::env::var("TERM").map_or(true, |term| term != "dumb")
}

fn terminal_error(source: io::Error) -> Error {
    crate::files::io_error("use", Path::new("terminal"), source)
}

pub(super) fn run(
    launch: &Launch,
    events: Option<strands_box::RunEventSender>,
    execute: impl for<'a> FnOnce(strands_box::RunOptions<'a>) -> ExitCode,
) -> Result<ExitCode, Error> {
    let mut terminal = Terminal::new().map_err(terminal_error)?;
    terminal.view_key = launch.key_bindings.activity_view.clone();
    let mut reporting = nonblocking_output(io::stderr()).map_err(terminal_error)?;
    let pair = openpty(&terminal.size, &terminal.original)
        .map_err(|error| terminal_error(error.into()))?;
    let mut master = File::from(pair.master);
    let workload_terminal = File::from(pair.slave);
    for descriptor in [&master, &workload_terminal] {
        if unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
            return Err(terminal_error(io::Error::last_os_error()));
        }
    }
    unsafe {
        let flags = libc::fcntl(master.as_raw_fd(), libc::F_GETFL);
        if flags == -1
            || libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) == -1
        {
            return Err(terminal_error(io::Error::last_os_error()));
        }
    }
    let mut banner = Banner::new(
        &launch.profile_name,
        &launch.profile.display().to_string(),
        &launch
            .profile
            .with_file_name("policy.dw")
            .display()
            .to_string(),
    );
    banner.view_key = launch.key_bindings.activity_view.to_string();
    banner.history = Some(HistoryCommands {
        all: launch.history_command(false),
        denials: launch.history_command(true),
    });
    // Box Core has not started, and this launch holds the box's lock, so the records hold every
    // earlier run of this box and nothing of this one. The run waits for this read
    // (docs/design/cli/profiles.md#start-box-core).
    if let Some(saved) = crate::records::saved(&launch.home, &launch.journal) {
        banner.restore(saved);
    }
    let saved = [
        duplicate(1).map_err(terminal_error)?,
        duplicate(2).map_err(terminal_error)?,
    ];
    let (reader, writer) = nix::unistd::pipe().map_err(|error| terminal_error(error.into()))?;
    let reader = File::from(reader);
    let writer = File::from(writer);
    for fd in [&reader, &writer] {
        if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
            return Err(terminal_error(io::Error::last_os_error()));
        }
    }
    let mut fallback = reader.try_clone().map_err(terminal_error)?;
    let mut restore = None;
    let (sender, decisions) = strands_box::policy_decisions(DECISION_CAPACITY);
    let profile = launch.profile_name.clone();
    let mut ui = None;
    let code = execute(strands_box::RunOptions {
        terminal: Some(workload_terminal.try_clone().map_err(terminal_error)?),
        on_ready: Some(Box::new(|| {
            io::stdout().flush()?;
            let redirect = Redirect::new(saved, writer.as_raw_fd())?;
            drop(writer);
            terminal.start()?;
            let policy = PolicyControl::start(launch.policy.clone())?;
            let mut diagnostics = Log::open(launch, reader);
            ui = Some(
                std::thread::Builder::new()
                    .name("box-terminal".into())
                    .spawn(move || {
                        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            relay(
                                &mut terminal,
                                &mut master,
                                workload_terminal,
                                &mut diagnostics,
                                Some(&policy),
                                &profile,
                                |initial| {
                                    BannerWorker::new(
                                        banner,
                                        move || decisions.try_recv().ok().map(Decision::from),
                                        initial,
                                    )
                                },
                            )
                        }))
                        .unwrap_or_else(|_| Err(io::Error::other("terminal relay panicked")));
                        if result.is_err() {
                            drop(terminal);
                            unsafe {
                                libc::kill(libc::getpid(), libc::SIGTERM);
                            }
                            drop(master);
                            if let Ok(file) = &mut diagnostics.output {
                                let _ = io::copy(&mut diagnostics.input, file);
                            }
                            let _ = io::copy(&mut diagnostics.input, &mut io::sink());
                        }
                        result.map(|()| diagnostics)
                    })?,
            );
            restore = Some(redirect);
            launch.report();
            Ok(())
        })),
        policy_decisions: Some(sender),
        events,
        ..launch.run_options()
    });
    drop(restore);
    match ui {
        Some(thread) => {
            let diagnostics = thread
                .join()
                .map_err(|_| terminal_error(io::Error::other("terminal relay panicked")))?
                .map_err(terminal_error)?;
            let report = diagnostics
                .report(launch, !launch.unused(code))
                .replace('\n', "\r\n");
            let deadline = Instant::now() + OUTPUT_DRAIN_TIMEOUT;
            if write_until(&mut reporting, report.as_bytes(), deadline).is_err() {
                return Ok(ExitCode::FAILURE);
            }
        }
        None => {
            let _ = io::copy(&mut fallback, &mut io::stderr());
        }
    }
    Ok(code)
}

struct Redirect {
    saved: [File; 2],
}
impl Redirect {
    fn new(saved: [File; 2], writer: i32) -> io::Result<Self> {
        let redirect = Self { saved };
        for fd in 1..3 {
            if unsafe { libc::dup2(writer, fd) } == -1 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(redirect)
    }
}
impl Drop for Redirect {
    fn drop(&mut self) {
        for fd in 1..3 {
            unsafe {
                libc::dup2(self.saved[(fd - 1) as usize].as_raw_fd(), fd);
            }
        }
    }
}

fn duplicate(fd: i32) -> io::Result<File> {
    let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if copy == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(copy) })
    }
}

#[derive(Clone)]
struct BannerRequest {
    /// Whether the activity view is open; a closed view only records decisions.
    open: bool,
    columns: usize,
    activity: super::history::ActivityView,
    rows: u16,
    scroll: usize,
    pointer: Option<(usize, u16)>,
    color: bool,
    policy: PolicyStatus,
    copied: Option<(String, Instant)>,
}

struct BannerFrame {
    request: BannerRequest,
    bytes: Vec<u8>,
    controls: Option<(u16, super::banner::Heading)>,
    files: Vec<(Rect, String)>,
    scroll: usize,
    page: usize,
}

struct BannerWorker {
    requests: std::sync::mpsc::SyncSender<BannerRequest>,
    frames: std::sync::mpsc::Receiver<io::Result<BannerFrame>>,
}

impl BannerWorker {
    fn new(
        mut banner: Banner,
        mut decisions: impl FnMut() -> Option<Decision> + Send + 'static,
        initial: BannerRequest,
    ) -> io::Result<Self> {
        Self::spawn(initial, move |request| {
            for _ in 0..DECISIONS_PER_FRAME {
                let Some(decision) = decisions() else { break };
                banner.record(
                    decision.permitted,
                    &decision.action,
                    &decision.resource,
                    decision.reason.as_deref(),
                    &decision.rule,
                );
            }
            if !request.open {
                return Ok(BannerFrame {
                    scroll: request.scroll,
                    request,
                    bytes: Vec::new(),
                    controls: None,
                    files: Vec::new(),
                    page: 0,
                });
            }
            banner.activity = request.activity;
            banner.policy = request.policy;
            banner.copied = request.copied.clone();
            // Panel rows count from 0, and host rows from 1.
            let mut panel = banner.view(request.columns, request.rows, request.scroll);
            panel.hover(
                request
                    .pointer
                    .and_then(|(column, row)| row.checked_sub(1).map(|row| (column, row))),
            );
            let controls = panel
                .heading
                .take()
                .map(|(row, heading)| (row + 1, heading));
            let files = panel
                .files
                .drain(..)
                .map(|(mut area, path)| {
                    area.y += 1;
                    (area, path)
                })
                .collect();
            let mut bytes = Vec::new();
            panel.write(&mut bytes, 1, request.rows, request.color)?;
            Ok(BannerFrame {
                request,
                bytes,
                controls,
                files,
                scroll: panel.scroll,
                page: panel.page,
            })
        })
    }

    fn spawn(
        initial: BannerRequest,
        mut draw: impl FnMut(BannerRequest) -> io::Result<BannerFrame> + Send + 'static,
    ) -> io::Result<Self> {
        use std::sync::mpsc::{self, RecvTimeoutError};
        let (commands, requests) = mpsc::sync_channel(1);
        let (frames, receiver) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("box-banner".into())
            .spawn(move || {
                let result =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> io::Result<()> {
                        let mut request = initial;
                        let mut retry_available = true;
                        loop {
                            match requests.recv_timeout(Duration::from_millis(30)) {
                                Ok(next) => request = next,
                                Err(RecvTimeoutError::Disconnected) => return Ok(()),
                                Err(RecvTimeoutError::Timeout) => {}
                            }
                            let frame = match draw(request.clone()) {
                                Ok(frame) => {
                                    retry_available = true;
                                    frame
                                }
                                Err(_) if retry_available => {
                                    retry_available = false;
                                    std::thread::sleep(Duration::from_millis(100));
                                    continue;
                                }
                                Err(error) => return Err(error),
                            };
                            if let Err(mpsc::TrySendError::Disconnected(_)) =
                                frames.try_send(Ok(frame))
                            {
                                return Ok(());
                            }
                        }
                    }));
                let failure = match result {
                    Ok(Ok(())) => return,
                    Ok(Err(error)) => error,
                    Err(_) => io::Error::other("activity view worker panicked"),
                };
                let _ = frames.try_send(Err(failure));
            })?;
        Ok(Self {
            requests: commands,
            frames: receiver,
        })
    }
}

/// The open activity view: whether it opened over the agent's own alternate screen, and the agent
/// output it holds until it closes.
struct OpenView {
    over_alternate: bool,
    /// Whether the view interrupted a synchronized update, which the replay starts again.
    synchronized: bool,
    held: Vec<u8>,
}

fn relay(
    terminal: &mut Terminal,
    master: &mut File,
    workload_terminal: File,
    diagnostics: &mut Log,
    policy: Option<&PolicyControl>,
    profile: &str,
    start_banner: impl FnOnce(BannerRequest) -> io::Result<BannerWorker>,
) -> io::Result<()> {
    use super::history::ActivityView;
    use std::sync::mpsc::TryRecvError;
    #[derive(PartialEq)]
    enum DisplayPhase {
        Startup,
        Ready,
        Agent,
    }
    let mut retained_terminal = Some(workload_terminal);
    let mut phase = DisplayPhase::Startup;
    let mut visible = false;
    let mut native_startup = Some(native::StartupOutput::default());
    let started = Instant::now();
    let mut loading_frame = None;
    let mut input = Input::new();
    input.view_key = terminal.view_key.clone();
    let mut output = Vec::new();
    let mut written = 0;
    let mut finishing = false;
    let mut drain_deadline: Option<Instant> = None;
    let mut activity = ActivityView::default();
    let mut policy_status = PolicyStatus::default();
    let mut scroll = 0_usize;
    let request = |open: bool,
                   terminal: &Terminal,
                   activity,
                   scroll,
                   pointer,
                   policy,
                   copied: &Option<(String, Instant)>| BannerRequest {
        open,
        columns: usize::from(terminal.size.ws_col.saturating_sub(1)),
        activity,
        rows: terminal.size.ws_row,
        scroll,
        pointer,
        color: terminal.color,
        policy,
        copied: copied.clone(),
    };
    let mut worker = match start_banner(request(
        false,
        terminal,
        activity,
        scroll,
        None,
        policy_status,
        &None,
    )) {
        Ok(worker) => Some(worker),
        Err(error) => {
            diagnostics.message(&format!("box: activity view disabled: {error}\n"));
            None
        }
    };
    let mut view: Option<OpenView> = None;
    let mut opening: Option<Instant> = None;
    let mut suspending: Option<(Instant, suspend::Signals)> = None;
    // When the user read that policy is off, on the way from the view back to the agent.
    let mut told: Option<Instant> = None;
    let mut nudge: Option<Instant> = None;
    // When an agent that draws nothing for itself after a pause gets a change of its window.
    let mut redraw: Option<Instant> = None;
    // The agent since `fg`, still stopped until what it wrote before the pause is read. The rest of a write
    // that the pause cut comes after that, and counts as a drawing.
    let mut paused: Option<(Instant, suspend::Paused)> = None;
    let mut panel: Option<BannerFrame> = None;
    let mut pending_files = None;
    let mut pending_copy = None;
    let mut copy_request: Option<(String, bool)> = None;
    let mut copied = None;
    let mut drawn = None;
    let mut dirty = true;
    let mut pending_input = PendingInput::default();
    let mut forwarded_input = Vec::new();
    let mut bytes = [0_u8; 16 * 1024];
    let mut master_closed = false;
    let mut diagnostics_closed = false;
    const INPUT_LIMIT: usize = 64 * 1024;
    loop {
        let mut failed = false;
        if let Some(BannerWorker { frames, .. }) = &worker {
            loop {
                match frames.try_recv() {
                    Ok(Ok(next)) => {
                        if next.request.open {
                            scroll = next.scroll;
                            panel = Some(next);
                        }
                    }
                    Ok(Err(error)) => {
                        diagnostics.message(&format!("box: activity view disabled: {error}\n"));
                        failed = true;
                        break;
                    }
                    Err(TryRecvError::Disconnected) => {
                        diagnostics.message("box: activity view disabled: worker stopped\n");
                        failed = true;
                        break;
                    }
                    Err(TryRecvError::Empty) => break,
                }
            }
        }
        if failed {
            // A toggle that arrived with the last frame would turn policy off with no view.
            input.toggle_policy = false;
            if let Some(policy) = policy {
                policy.restore()?;
            }
            worker = None;
            opening = None;
            input.toggle_view = false;
            input.open = false;
        }
        dirty |= terminal.resizes.pending().next().is_some();
        // The terminal can be gone when a pause ends the run
        let requested_size = terminal_size(terminal.input.as_raw_fd()).unwrap_or(terminal.size);
        if requested_size != terminal.size {
            terminal.size = requested_size;
            if !master_closed
                && unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ as _, &terminal.size) }
                    == -1
            {
                return Err(io::Error::last_os_error());
            }
            input.pointer = None;
            input.files.clear();
            pending_files = None;
            dirty = true;
        }
        if nudge.is_some_and(|at| at <= Instant::now()) {
            nudge = None;
            if !master_closed {
                resize_child(master, terminal.size)?;
            }
        }
        if redraw.is_some_and(|at| at <= Instant::now()) {
            redraw = None;
            nudge_child(master, terminal.size, &mut nudge)?;
        }
        for _ in 0..std::mem::take(&mut input.navigation) {
            activity = activity.next();
            scroll = 0;
        }
        for action in input.actions.drain(..) {
            match action {
                input::Action::CopyPath(path) => copy_request = Some((path, true)),
                input::Action::Scroll(movement) => {
                    let page = panel.as_ref().map_or(1, |frame| frame.page.max(1)) as isize;
                    scroll = match movement {
                        input::Scroll::Rows(rows) => scroll.saturating_add_signed(rows),
                        input::Scroll::Pages(pages) => scroll.saturating_add_signed(pages * page),
                        input::Scroll::Newest => 0,
                        input::Scroll::Oldest => usize::MAX / 2,
                    };
                }
            }
        }
        if let Some(policy) = policy {
            for (status, error) in policy.changes.try_iter() {
                policy_status = status;
                diagnostics.policy_off = !status.enabled;
                if let Some(error) = error {
                    diagnostics.message(&format!("box: policy update failed: {error}\n"));
                }
            }
        }
        input.reload_available = policy_status.pending && policy_status.enabled;
        if std::mem::take(&mut input.suspend) {
            suspending = Some((Instant::now(), suspend::listen()?));
            opening = None;
            input.toggle_view = false;
            input.open = false;
        }
        if std::mem::take(&mut input.toggle_view) {
            opening = (input.open && view.is_none()).then(Instant::now);
            told = None;
        }
        if policy_status.enabled {
            told = None;
        }
        // Policy can go off after the view closed, and the view then opens again for the notice
        let telling = worker.is_some()
            && !input.open
            && suspending.is_none()
            && !policy_status.enabled
            && told.is_none_or(|at| at.elapsed() < POLICY_NOTICE);
        if telling && view.is_none() {
            opening.get_or_insert_with(Instant::now);
        }
        if opening.is_some_and(|at| may_open(&terminal.output_state, at)) && !finishing {
            opening = None;
            view = Some(open_view(terminal, &mut output));
            dirty = true;
        }
        if telling && view.is_some() {
            told.get_or_insert_with(|| {
                output.extend(policy_notice(terminal).bytes());
                Instant::now()
            });
        }
        if !input.open {
            input.controls = None;
            input.files.clear();
            input.pointer = None;
            pending_files = None;
            panel = None;
            drawn = None;
            if !telling && let Some(open) = view.take() {
                close_view(terminal, &mut output, master, open, &mut nudge)?;
            }
        }
        if !master_closed
            && output.is_empty()
            && let Some((_, signals)) =
                suspending.take_if(|(at, _)| may_open(&terminal.output_state, *at))
        {
            told = None;
            redraw = None;
            let agent = pause(terminal, &mut output, master, signals)?;
            paused = agent.map(|agent| (Instant::now(), agent));
            if paused.is_none() {
                // Nothing here touches the terminal any more
                pending_input.close();
                finishing = true;
            }
        }
        // A policy key acts only once the view shows its result. A key pressed while the view
        // waits to open stays pending, and one left when the open is cancelled is dropped.
        if view.is_none() && opening.is_none() {
            input.toggle_policy = false;
            input.reload_policy = false;
        }
        if let Some(policy) = policy.filter(|_| view.is_some()) {
            if std::mem::take(&mut input.toggle_policy) {
                policy.toggle()?;
            }
            if std::mem::take(&mut input.reload_policy) {
                policy.reload()?;
            }
        }
        if let Some(BannerWorker { requests, .. }) = &worker {
            let _ = requests.try_send(request(
                view.is_some() && input.open,
                terminal,
                activity,
                scroll,
                input.pointer,
                policy_status,
                &copied,
            ));
        }
        if phase == DisplayPhase::Startup && unsafe { libc::tcgetpgrp(master.as_raw_fd()) } > 0 {
            phase = DisplayPhase::Ready;
        }
        let can_write = output.is_empty();
        let content_ready = native_startup
            .as_ref()
            .is_none_or(native::StartupOutput::ready);
        let revealing = phase == DisplayPhase::Agent && !visible && can_write && content_ready;
        if !visible && can_write && !finishing {
            if revealing {
                output.extend_from_slice(startup::CLEAR);
                if let Some(startup) = native_startup.take() {
                    output.extend(terminal.output_state.process(&startup.bytes));
                }
                visible = true;
            } else if !master_closed {
                let frame =
                    (started.elapsed().as_millis() / startup::INTERVAL.as_millis()) as usize;
                if loading_frame != Some(frame) {
                    startup::draw(
                        &mut output,
                        &format!("Starting {profile} in the box"),
                        frame,
                        terminal.size.ws_col,
                    )?;
                    loading_frame = Some(frame);
                }
            }
        }
        if panel.as_ref().is_some_and(|frame| {
            frame.request.columns != usize::from(terminal.size.ws_col.saturating_sub(1))
                || frame.request.rows != terminal.size.ws_row
        }) {
            panel = None;
            input.controls = None;
            input.files.clear();
        }
        if let Some(frame) = panel.as_ref() {
            dirty |= drawn.as_ref() != Some(&frame.bytes);
        }
        if dirty
            && can_write
            && view.is_some()
            && let Some(frame) = &mut panel
        {
            output.extend_from_slice(&frame.bytes);
            input.controls = frame.controls.take();
            drawn = Some(frame.bytes.clone());
            pending_files = Some(frame.files.clone());
            dirty = false;
        }
        if phase == DisplayPhase::Agent
            && output.len() < INPUT_LIMIT
            && let Some((text, show_notice)) = copy_request.take()
        {
            copy_to_clipboard(&mut output, &text);
            pending_copy = show_notice.then_some(text);
        }
        let before = written;
        let complete = write_pending(&mut terminal.output, &output, &mut written)?;
        if written > before {
            drain_deadline = None;
        }
        if complete {
            output.clear();
            written = 0;
            if let Some(files) = pending_files.take() {
                input.files = files;
            }
            if let Some(path) = pending_copy.take() {
                copied = Some((path, Instant::now()));
            }
        }
        if master_closed && diagnostics_closed {
            if output.is_empty() {
                if finishing {
                    if terminal.active {
                        terminal.hand_back()?;
                    }
                    return Ok(());
                }
                if let Some(open) = view.take() {
                    close_view(terminal, &mut output, master, open, &mut nudge)?;
                    input.open = false;
                }
                let hidden = !visible && phase != DisplayPhase::Ready && !content_ready;
                if hidden {
                    output.extend_from_slice(startup::CLEAR);
                }
                if hidden && let Some(startup) = native_startup.take() {
                    output.extend(terminal.output_state.process(&startup.bytes));
                } else {
                    restore_screen(&mut output, terminal.output_state.alternate())?;
                    finishing = true;
                }
            }
            let deadline =
                drain_deadline.get_or_insert_with(|| Instant::now() + OUTPUT_DRAIN_TIMEOUT);
            if Instant::now() >= *deadline {
                diagnostics.message(
                    "box: terminal output stayed blocked; final screen was not fully written\n",
                );
                return Ok(());
            }
        }
        let held = view.as_ref().map_or(0, |open| open.held.len());
        let mut fds = [
            libc::pollfd {
                fd: if master_closed {
                    -1
                } else {
                    master.as_raw_fd()
                },
                // An agent that prints without a break would put a pause off for ever
                events: (if phase != DisplayPhase::Ready
                    && !suspending
                        .as_ref()
                        .is_some_and(|(at, _)| may_open(&terminal.output_state, *at))
                    && held < HELD_LIMIT
                    && output.len()
                        + native_startup
                            .as_ref()
                            .map_or(0, |startup| startup.bytes.len())
                        < INPUT_LIMIT
                {
                    libc::POLLIN
                } else {
                    0
                }) | libc::POLLHUP
                    | if pending_input.is_empty() {
                        0
                    } else {
                        libc::POLLOUT
                    },
                revents: 0,
            },
            libc::pollfd {
                // Keys after Ctrl+Z are not for the agent
                fd: if master_closed
                    || pending_input.closed
                    || suspending.is_some()
                    || phase != DisplayPhase::Agent
                {
                    -1
                } else {
                    terminal.input.as_raw_fd()
                },
                // Whatever the agent reads, because the keys of `box` are in here too
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: if diagnostics_closed {
                    -1
                } else {
                    diagnostics.input.as_raw_fd()
                },
                events: libc::POLLHUP
                    | if phase == DisplayPhase::Agent || output.len() < INPUT_LIMIT {
                        libc::POLLIN
                    } else {
                        0
                    },
                revents: 0,
            },
            libc::pollfd {
                fd: if output.is_empty() {
                    -1
                } else {
                    terminal.output.as_raw_fd()
                },
                events: libc::POLLOUT,
                revents: 0,
            },
        ];
        if unsafe { libc::poll(fds.as_mut_ptr(), 4, 30) } < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if fds.iter().any(|fd| fd.revents & libc::POLLNVAL != 0) {
            return Err(io::Error::other("terminal descriptor closed"));
        }
        // a job of the agent in a group of its own was never stopped, and can print without an end
        let may_continue =
            |at: &Instant| fds[0].revents & libc::POLLIN == 0 || at.elapsed() >= REDRAW_WAIT;
        if let Some((_, agent)) = paused.take_if(|(at, _)| may_continue(at)) {
            drop(agent);
            if terminal.output_state.alternate().is_some() {
                nudge_child(master, terminal.size, &mut nudge)?;
            } else {
                // A second drawing below the shell's lines would clear them
                redraw = Some(Instant::now() + REDRAW_WAIT);
            }
        }
        if phase == DisplayPhase::Ready && output.is_empty() && fds[2].revents == 0 {
            phase = DisplayPhase::Agent;
            diagnostics.started();
        }
        if !master_closed
            && (diagnostics_closed
                || fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0)
        {
            match master.read(&mut bytes) {
                Ok(0) => master_closed = true,
                Ok(n) => {
                    // a new screen has lines, and a spinner or the echo of a key has none
                    if bytes[..n].contains(&b'\n') {
                        redraw = None;
                    }
                    if phase == DisplayPhase::Startup {
                        phase = DisplayPhase::Ready;
                    }
                    let mut agent = &bytes[..n];
                    if let Some(startup) = &mut native_startup {
                        let start = output.len();
                        startup.push(agent, &mut output);
                        let modes = output.split_off(start);
                        output.extend(terminal.output_state.process(&modes));
                        agent = &[];
                    }
                    if view.is_none()
                        && let Some(at) = opening
                    {
                        // Pass the agent's bytes through up to the first place the view may open.
                        while let Some((byte, rest)) = agent.split_first()
                            && !may_open(&terminal.output_state, at)
                        {
                            output.extend(terminal.output_state.process(&[*byte]));
                            agent = rest;
                        }
                        if may_open(&terminal.output_state, at) && !finishing {
                            opening = None;
                            view = Some(open_view(terminal, &mut output));
                            dirty = true;
                        }
                    }
                    let host = terminal.output_state.process(agent);
                    match &mut view {
                        Some(open) => open.held.extend(host),
                        None => output.extend(host),
                    }
                }
                Err(e) if e.raw_os_error() == Some(libc::EIO) => master_closed = true,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if diagnostics_closed {
                        drop(retained_terminal.take());
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        if fds[2].revents != 0 {
            match diagnostics.input.read(&mut bytes) {
                Ok(0) => {
                    diagnostics_closed = true;
                    pending_input.close();
                }
                Ok(n) => {
                    diagnostics.push(&bytes[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        input.available = worker.is_some() && visible;
        // While the line about policy shows, `box` keeps the mouse, or a wheel would send arrow keys
        input.agent_mouse = terminal.output_state.sgr_mouse() && view.is_none();
        let start = input.between_units();
        if fds[1].revents != 0 {
            match nix::unistd::read(terminal.input.as_raw_fd(), &mut bytes) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "terminal input closed",
                    ));
                }
                Ok(n) => input.route(&bytes[..n], &mut forwarded_input),
                Err(nix::errno::Errno::EINTR | nix::errno::Errno::EAGAIN) => {}
                Err(e) => return Err(e.into()),
            }
        }
        terminal.answered |= input.answered;
        input.flush_escape(&mut forwarded_input);
        if pending_input.push(&forwarded_input, start) {
            diagnostics.message(
                "box: the agent left 16 MiB of input unread; box drops new input until it reads\n",
            );
        }
        forwarded_input.clear();
        if !master_closed {
            pending_input.write(master)?;
        }
    }
}

/// Whether the activity view may open or the run pause now: between the agent's escape sequences and
/// characters and after its synchronized update, or anywhere after a short wait for that.
fn may_open(state: &native::OutputState, requested: Instant) -> bool {
    state.boundary() && !state.synchronized() || requested.elapsed() >= SEQUENCE_WAIT
}

/// Open the activity view on the host's alternate screen, which keeps the agent's screen. An agent
/// already on the alternate screen is drawn over, and redrawn when the view closes.
fn open_view(terminal: &mut Terminal, output: &mut Vec<u8>) -> OpenView {
    let over_alternate = terminal.output_state.alternate().is_some();
    let synchronized = terminal.output_state.synchronized();
    terminal.output_state.cut(output);
    if synchronized {
        output.extend_from_slice(b"\x1b[?2026l");
    }
    // tmux does not save the character sets with the screen
    output.extend_from_slice(b"\x1b7");
    if !over_alternate {
        output.extend_from_slice(b"\x1b[?1049h");
        terminal.view_screen = true;
    }
    output.extend_from_slice(
        b"\x1b(B\x0f\x1b[?69l\x1b[?25l\x1b[?9l\x1b[?1000l\x1b[?1002l\x1b[?1005l\x1b[?1015l\x1b[?1016l\x1b[?1003h\x1b[?1006h",
    );
    OpenView {
        over_alternate,
        synchronized,
        held: Vec::new(),
    }
}

/// What the user reads alone on the screen while policy is off, in colors that the agent can't change unless
/// the user wants none.
fn policy_notice(terminal: &Terminal) -> String {
    let color = if terminal.color {
        "\x1b[1;38;2;228;232;235;48;2;190;48;35m"
    } else {
        ""
    };
    format!(
        "\x1b[?6l\x1b[0m\x1b[2J\x1b[H{color} POLICY OFF  To turn it on again, press {} and then Ctrl+\\ ",
        terminal.view_key
    )
}

/// Close the activity view: give the host back the agent's screen and modes, then the agent output
/// the view held.
fn close_view(
    terminal: &mut Terminal,
    output: &mut Vec<u8>,
    master: &File,
    open: OpenView,
    nudge: &mut Option<Instant>,
) -> io::Result<()> {
    output.extend_from_slice(b"\x1b[0m");
    if !open.over_alternate {
        output.extend_from_slice(b"\x1b[?1049l");
        terminal.view_screen = false;
    }
    output.extend_from_slice(b"\x1b8");
    terminal.output_state.restore_modes(output);
    if open.synchronized {
        output.extend_from_slice(b"\x1b[?2026h");
    }
    output.extend_from_slice(&open.held);
    if open.over_alternate {
        nudge_child(master, terminal.size, nudge)?;
    }
    Ok(())
}

/// Pause the run until the shell's `fg`, give the host back the agent's modes, and return the agent, which
/// is still stopped. Return `None` when the run ends instead, also by one of `signals` that came since the
/// key, and leave the terminal to the shell.
fn pause(
    terminal: &mut Terminal,
    output: &mut Vec<u8>,
    master: &File,
    signals: suspend::Signals,
) -> io::Result<Option<suspend::Paused>> {
    let mut leave = terminal.output_state.leave();
    if terminal.output_state.alternate().is_none() {
        // below the agent's last lines, which can lie under its cursor
        leave.extend_from_slice(b"\x1b[999B\r\n");
    }
    // A terminal that takes no bytes for a second does not end the run
    let _ = write_until(
        &mut terminal.output,
        &leave,
        Instant::now() + OUTPUT_DRAIN_TIMEOUT,
    );
    terminal.hand_back()?;
    // Last, because a program in a sandbox waits only some seconds for the agent to read what it prints
    let paused = suspend::Paused::stop(master);
    let resumed = suspend::wait_for_fg(signals, terminal.input.as_raw_fd())?;
    if resumed {
        terminal.original = termios::tcgetattr(&terminal.input)?;
        terminal.start()?;
        terminal.output_state.enter(output);
    } else {
        terminal.output = File::options().write(true).open("/dev/null")?;
        // The last lines go to a terminal of the shell, where `stty tostop` would stop the run again
        // SAFETY: a change of one signal's action.
        unsafe { libc::signal(libc::SIGTTOU, libc::SIG_IGN) };
    }
    Ok(resumed.then_some(paused))
}

/// Make a full-screen agent redraw, with a window one row shorter until `nudge`.
fn nudge_child(master: &File, size: Winsize, nudge: &mut Option<Instant>) -> io::Result<()> {
    let ws_row = size.ws_row.saturating_sub(1).max(1);
    resize_child(master, Winsize { ws_row, ..size })?;
    *nudge = Some(Instant::now() + REDRAW_NUDGE);
    Ok(())
}

fn resize_child(master: &File, size: Winsize) -> io::Result<()> {
    if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ as _, &size) } == -1 {
        match io::Error::last_os_error() {
            error if matches!(error.raw_os_error(), Some(libc::EIO | libc::EBADF)) => Ok(()),
            error => Err(error),
        }
    } else {
        Ok(())
    }
}

fn copy_to_clipboard(output: &mut Vec<u8>, text: &str) {
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode(text);
    output.extend_from_slice(format!("\x1b]52;c;{encoded}\x07").as_bytes());
}

fn write_pending(output: &mut impl Write, bytes: &[u8], written: &mut usize) -> io::Result<bool> {
    if *written < bytes.len() {
        match output.write(&bytes[*written..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "terminal output stopped",
                ));
            }
            Ok(count) => *written += count,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(*written == bytes.len())
}

fn write_until(output: &mut File, bytes: &[u8], deadline: Instant) -> io::Result<()> {
    let mut written = 0;
    while !write_pending(output, bytes, &mut written)? {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "terminal output stayed blocked",
            ));
        }
        let mut ready = libc::pollfd {
            fd: output.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        if unsafe { libc::poll(&mut ready, 1, remaining.as_millis() as i32 + 1) } < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
    Ok(())
}

pub(super) fn nonblocking_output(output: impl AsFd) -> io::Result<File> {
    File::options()
        .write(true)
        .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
        .open(nix::unistd::ttyname(output)?)
}

/// The input that the agent has not read.
#[derive(Default)]
struct PendingInput {
    bytes: VecDeque<u8>,
    /// Whether the agent leaves so much unread that `box` drops what comes.
    dropping: bool,
    /// Whether `box` has dropped any input in this run.
    dropped: bool,
    closed: bool,
}

impl PendingInput {
    fn close(&mut self) {
        *self = Self {
            closed: true,
            ..Self::default()
        };
    }

    fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Hold or drop `bytes` for the agent, as the last `start` decided, so that a paste or an answer of the
    /// terminal arrives whole or not at all, and return whether this is the first drop.
    fn push(&mut self, bytes: &[u8], start: bool) -> bool {
        if start {
            self.dropping = self.bytes.len() >= UNREAD_LIMIT;
        }
        if self.closed || bytes.is_empty() {
            return false;
        }
        if !self.dropping {
            self.bytes.extend(bytes);
            return false;
        }
        !std::mem::replace(&mut self.dropped, true)
    }

    fn write(&mut self, master: &mut impl Write) -> io::Result<()> {
        if self.is_empty() {
            return Ok(());
        }
        match master.write(self.bytes.as_slices().0) {
            Ok(0) => Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "terminal input write stopped",
            )),
            Ok(n) => {
                self.bytes.drain(..n);
                Ok(())
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(())
            }
            Err(e) if matches!(e.raw_os_error(), Some(libc::EIO | libc::EPIPE)) => {
                self.close();
                Ok(())
            }
            Err(e) => Err(e),
        }
    }
}

struct Terminal {
    input: File,
    output: File,
    resizes: Signals,
    original: Termios,
    size: Winsize,
    /// Whether the host shows the activity view's alternate screen, which `box` must leave.
    view_screen: bool,
    /// The key that opens and closes the view.
    view_key: crate::key_bindings::Key,
    active: bool,
    color: bool,
    /// Whether the terminal has answered in this run.
    answered: bool,
    output_state: native::OutputState,
}

impl Terminal {
    fn new() -> io::Result<Self> {
        Ok(Self {
            input: duplicate(0)?,
            output: nonblocking_output(io::stdout())?,
            resizes: Signals::new([libc::SIGWINCH])?,
            original: termios::tcgetattr(io::stdin())?,
            size: terminal_size(0)?,
            view_screen: false,
            view_key: crate::key_bindings::KeyBindings::default().activity_view,
            active: false,
            answered: false,
            output_state: native::OutputState::default(),
            color: std::env::var("TERM").is_ok_and(|term| term != "dumb")
                && std::env::var_os("NO_COLOR").is_none_or(|value| value.is_empty()),
        })
    }

    fn start(&mut self) -> io::Result<()> {
        let mut raw = self.original.clone();
        termios::cfmakeraw(&mut raw);
        termios::tcsetattr(&self.input, SetArg::TCSANOW, &raw)?;
        self.active = true;
        Ok(())
    }

    /// Give the terminal back to the shell, without the answers that it still owes the agent.
    fn hand_back(&mut self) -> io::Result<()> {
        // A terminal that does not answer keeps nobody waiting for long
        let _ = answers::read_owed(self);
        termios::tcsetattr(&self.input, SetArg::TCSANOW, &self.original)?;
        self.active = false;
        Ok(())
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        if self.view_screen {
            let _ = (&self.output).write_all(b"\x1b[?1049l");
        }
        let _ = restore_screen(&mut &self.output, self.output_state.alternate());
        let _ = self.hand_back();
    }
}

/// The bytes that put each mode that an agent can change back to a shell's.
const SHELL_SCREEN: &str = "\x1b]8;;\x1b\\\x0f\x1b7\x1b[?6l\x1b[?69l\x1b[r\x1b8\
    \x1b[?9l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1004l\x1b[?1005l\
    \x1b[?1006l\x1b[?1015l\x1b[?1016l\x1b[?2004l\x1b[?2031l\x1b[?2048l\x1b[>4m\x1b[=0u\
    \x1b[?1l\x1b>\x1b[4l\x1b[?7h\x1b(B\x1b[0m\x1b[0 q\x1b[?25h";

fn restore_screen(output: &mut impl Write, alternate: Option<u16>) -> io::Result<()> {
    output.write_all(b"\x18\x1b\\\x1b[?2026l")?;
    if let Some(mode) = alternate {
        write!(output, "\x1b[?{mode}l")?;
    }
    write!(output, "\x1b[!p{SHELL_SCREEN}")
}

pub(super) fn terminal_size(fd: i32) -> io::Result<Winsize> {
    let mut size = Winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ as _, &mut size) } == -1 {
        return Err(io::Error::last_os_error());
    }
    size.ws_row = size.ws_row.max(1);
    size.ws_col = size.ws_col.max(1);
    Ok(size)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex, mpsc};

    /// A frame of `bytes` for `request`.
    fn frame(request: BannerRequest, bytes: Vec<u8>) -> BannerFrame {
        BannerFrame {
            request,
            bytes,
            controls: None,
            files: Vec::new(),
            scroll: 0,
            page: 0,
        }
    }

    /// A worker that draws `text` at the top of the open view.
    fn drawing(text: &'static str) -> impl FnOnce(BannerRequest) -> io::Result<BannerWorker> {
        move |initial| {
            BannerWorker::spawn(initial, move |request| {
                let bytes = if request.open {
                    format!("\x1b[2J\x1b[1;1H{text}").into_bytes()
                } else {
                    Vec::new()
                };
                Ok(frame(request, bytes))
            })
        }
    }

    #[test]
    fn every_decision_from_a_burst_reaches_the_view_count() {
        let (sender, receiver) = mpsc::channel();
        let total = DECISIONS_PER_FRAME * 3 + 7;
        for index in 0..total {
            sender
                .send(Decision {
                    permitted: index % 5 == 0,
                    action: "net:connect".into(),
                    resource: format!("host-{index}:443"),
                    reason: Some("no permit matched".into()),
                    rule: "<default-deny>".into(),
                })
                .unwrap();
        }
        let denied = (0..total).filter(|index| index % 5 != 0).count();
        let request = BannerRequest {
            open: true,
            columns: 199,
            activity: super::super::history::ActivityView::default(),
            rows: 20,
            scroll: 0,
            pointer: None,
            color: false,
            policy: PolicyStatus::default(),
            copied: None,
        };
        let worker = BannerWorker::new(
            Banner::new("claude", "/p/profile.toml", "/p/policy.dw"),
            move || receiver.try_recv().ok(),
            request.clone(),
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let expected = format!("{denied} operations denied");
        loop {
            let frame = worker
                .frames
                .recv_timeout(Duration::from_secs(2))
                .unwrap()
                .unwrap();
            let mut text = String::new();
            let mut escape = false;
            for character in String::from_utf8_lossy(&frame.bytes).chars() {
                match (escape, character) {
                    (false, '\x1b') => escape = true,
                    (false, character) => text.push(character),
                    (true, '@'..='Z' | 'a'..='~') => {
                        escape = false;
                        text.push(' ');
                    }
                    (true, _) => {}
                }
            }
            let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
            if text.contains(&expected) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the view never showed {expected}: {text}"
            );
            let _ = worker.requests.try_send(request.clone());
        }
    }

    #[test]
    fn file_copy_targets_match_visible_rows_after_resizing_and_clipping() {
        let config = "/profiles/claude/profile.toml";
        let policy = "/profiles/claude/policy.dw";
        for width in [4, 60, 120] {
            for height in [1, 2, 3, 5, 8, 40] {
                let request = BannerRequest {
                    open: true,
                    columns: usize::from(width - 1),
                    activity: super::super::history::ActivityView::default(),
                    rows: height,
                    scroll: 0,
                    pointer: None,
                    color: false,
                    policy: PolicyStatus::default(),
                    copied: Some((config.into(), Instant::now())),
                };
                let worker = BannerWorker::new(
                    Banner::new("claude", config, policy),
                    || None,
                    request.clone(),
                )
                .unwrap();
                let frame = worker
                    .frames
                    .recv_timeout(Duration::from_secs(2))
                    .unwrap()
                    .unwrap();
                let mut screen = vt100::Parser::new(height, width, 0);
                screen.process(&frame.bytes);
                for (path, name) in [(policy, "policy.dw"), (config, "profile.toml")] {
                    let visible_row = screen
                        .screen()
                        .rows(0, width)
                        .position(|line| line.contains(name))
                        .map(|row| row as u16 + 1);
                    let target = frame.files.iter().find(|(_, file)| file == path);
                    assert_eq!(
                        target.map(|(area, _)| area.y),
                        visible_row,
                        "{width}x{height}, {name}"
                    );
                    if let Some((area, _)) = target {
                        if path == config && area.y > 1 {
                            assert!(
                                screen
                                    .screen()
                                    .rows(0, width)
                                    .nth(usize::from(area.y - 1))
                                    .unwrap()
                                    .contains("Copied path")
                            );
                        }
                        let mut input = Input::new();
                        input.open = true;
                        input.files = frame.files.clone();
                        let mut agent = Vec::new();
                        input.route(
                            format!("\x1b[<0;{};{}M", area.x + 1, area.y).as_bytes(),
                            &mut agent,
                        );
                        assert!(matches!(
                            input.actions.as_slice(),
                            [input::Action::CopyPath(copied)] if copied == path
                        ));
                        assert!(agent.is_empty());
                    }
                }
            }
        }
    }

    #[test]
    fn a_closed_view_records_decisions_without_drawing() {
        let queued = Arc::new(Mutex::new(std::collections::VecDeque::from([Decision {
            permitted: false,
            action: "net:connect".into(),
            resource: "closed.example:443".into(),
            reason: None,
            rule: "<default-deny>".into(),
        }])));
        let source = Arc::clone(&queued);
        let mut request = BannerRequest {
            open: false,
            columns: 119,
            activity: super::super::history::ActivityView::LatestDenials,
            rows: 20,
            scroll: 0,
            pointer: None,
            color: false,
            policy: PolicyStatus::default(),
            copied: None,
        };
        let worker = BannerWorker::new(
            Banner::new("claude", "/p/profile.toml", "/p/policy.dw"),
            move || source.lock().unwrap().pop_front(),
            request.clone(),
        )
        .unwrap();
        let closed = worker
            .frames
            .recv_timeout(Duration::from_secs(2))
            .unwrap()
            .unwrap();
        assert!(closed.bytes.is_empty());
        assert!(
            queued.lock().unwrap().is_empty(),
            "a closed view still takes decisions, so Box Core's channel never fills"
        );
        request.open = true;
        worker.requests.send(request).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let frame = worker
                .frames
                .recv_timeout(Duration::from_secs(2))
                .unwrap()
                .unwrap();
            if String::from_utf8_lossy(&frame.bytes).contains("closed.example:443") {
                break;
            }
            assert!(Instant::now() < deadline, "the denial never showed");
        }
    }

    fn nonblocking(file: &File) {
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        assert_ne!(flags, -1);
        assert_ne!(
            unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) },
            -1
        );
    }

    #[test]
    fn early_exit_and_slow_output_keep_the_final_screen() {
        for slow in [false, true] {
            let size = Winsize {
                ws_row: 40,
                ws_col: 120,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            let outer = openpty(&size, None).unwrap();
            let mut host = File::from(outer.master);
            let input = File::from(outer.slave);
            let mut terminal = Terminal {
                output: input.try_clone().unwrap(),
                original: termios::tcgetattr(&input).unwrap(),
                input,
                resizes: Signals::new([libc::SIGWINCH]).unwrap(),
                size,
                view_screen: false,
                view_key: crate::key_bindings::KeyBindings::default().activity_view,
                active: false,
                answered: false,
                color: false,
                output_state: native::OutputState::default(),
            };
            terminal.start().unwrap();
            nonblocking(&host);
            nonblocking(&terminal.output);
            let inner = openpty(&size, &terminal.original).unwrap();
            let mut master = File::from(inner.master);
            let mut child = File::from(inner.slave);
            let workload_terminal = child.try_clone().unwrap();
            nonblocking(&master);
            let (read, write) = nix::unistd::pipe().unwrap();
            let saved = tempfile::tempfile().unwrap();
            let mut diagnostics = Log::new(File::from(read), saved.try_clone());
            let producer = if slow {
                Some(std::thread::spawn(move || {
                    for row in 0..1500 {
                        writeln!(child, "ROW {row:04} {}\r", "x".repeat(100)).unwrap();
                    }
                    child.write_all(b"FINAL FAREWELL\r\n").unwrap();
                    drop(child);
                    drop(write);
                }))
            } else {
                child.write_all(b"\x1b[?1049h").unwrap();
                drop(child);
                drop(write);
                None
            };
            let scene = super::super::policy::tests::Scene::new();
            let policy = scene.start(|_| Ok(()));
            let worker = std::thread::spawn(move || {
                let result = relay(
                    &mut terminal,
                    &mut master,
                    workload_terminal,
                    &mut diagnostics,
                    Some(&policy),
                    "test",
                    |initial| {
                        BannerWorker::spawn(initial, |request| Ok(frame(request, Vec::new())))
                    },
                );
                (result, terminal)
            });
            let started = Instant::now();
            let mut last_output = started;
            let mut output = Vec::new();
            while !worker.is_finished() {
                let mut bytes = [0; 1024];
                match host.read(&mut bytes) {
                    Ok(count) => {
                        if count > 0 {
                            last_output = Instant::now();
                            output.extend_from_slice(&bytes[..count]);
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) => panic!("host read: {error}"),
                }
                assert!(
                    last_output.elapsed() < Duration::from_secs(10)
                        && started.elapsed() < Duration::from_secs(60),
                    "relay did not finish: slow={slow}, bytes={}",
                    output.len()
                );
                std::thread::sleep(Duration::from_millis(if slow { 25 } else { 2 }));
            }
            let (result, terminal) = worker.join().unwrap();
            if let Some(producer) = producer {
                producer.join().unwrap();
            }
            let error = host.read_to_end(&mut output).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
            result.unwrap();
            assert_eq!(saved.metadata().unwrap().len(), 0);
            assert!(!terminal.active);
            if !slow {
                assert!(output.windows(8).any(|bytes| bytes == b"\x1b[?1049h"));
            }
            let mut screen = vt100::Parser::new(size.ws_row, size.ws_col, 2000);
            screen.process(&output);
            assert!(!screen.screen().alternate_screen());
            screen.process(b"$ ");
            if slow {
                assert!(screen.screen().contents().contains("FINAL FAREWELL\n$ "));
            } else {
                assert_eq!(screen.screen().contents(), "$ ");
            }
        }
    }

    #[test]
    fn cleanup_keeps_the_native_footer_and_the_shell_cursor_after_it() {
        for bytes in [
            b"BEFORE\r\nFOOTER\r\n".as_slice(),
            b"BEFORE\r\nFOOTER\r\n\x1b[?1049hTRANSIENT",
        ] {
            let mut state = native::OutputState::default();
            let mut host = vt100::Parser::new(12, 60, 100);
            state.process(bytes);
            host.process(bytes);
            let mut cleanup = Vec::new();
            restore_screen(&mut cleanup, state.alternate()).unwrap();
            host.process(&cleanup);
            assert!(!host.screen().alternate_screen());
            host.process(b"$ ");
            assert_eq!(host.screen().contents(), "BEFORE\nFOOTER\n$ ");
        }
    }

    fn relay_terminal() -> (Terminal, File, File, File) {
        let size = Winsize {
            ws_row: 12,
            ws_col: 60,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let outer = openpty(&size, None).unwrap();
        let host = File::from(outer.master);
        let input = File::from(outer.slave);
        let mut raw = termios::tcgetattr(&input).unwrap();
        termios::cfmakeraw(&mut raw);
        termios::tcsetattr(&input, SetArg::TCSANOW, &raw).unwrap();
        nonblocking(&host);
        let inner = openpty(&size, &raw).unwrap();
        let master = File::from(inner.master);
        let child = File::from(inner.slave);
        nonblocking(&master);
        let mut terminal = Terminal {
            output: input.try_clone().unwrap(),
            output_state: native::OutputState::default(),
            input,
            resizes: Signals::new([libc::SIGWINCH]).unwrap(),
            original: raw,
            size,
            view_screen: false,
            view_key: crate::key_bindings::KeyBindings::default().activity_view,
            active: false,
            answered: false,
            color: false,
        };
        terminal.start().unwrap();
        nonblocking(&terminal.output);
        (terminal, host, master, child)
    }

    /// The relay between a host terminal the test drives and an agent end the test writes.
    struct Session {
        host: File,
        child: File,
        screen: vt100::Parser,
        output: Vec<u8>,
        relay: Option<std::thread::JoinHandle<io::Result<()>>>,
        _core: File,
        _host_lifetime: File,
        _scene: super::super::policy::tests::Scene,
        /// Each policy that `box` installs, which takes effect once the test has received it.
        installs: mpsc::Receiver<String>,
    }

    impl Session {
        fn start(
            worker: impl FnOnce(BannerRequest) -> io::Result<BannerWorker> + Send + 'static,
        ) -> Self {
            Self::with_key(
                crate::key_bindings::KeyBindings::default().activity_view,
                worker,
            )
        }

        /// Start a session whose view opens on `key`.
        fn with_key(
            key: crate::key_bindings::Key,
            worker: impl FnOnce(BannerRequest) -> io::Result<BannerWorker> + Send + 'static,
        ) -> Self {
            let (mut terminal, host, mut master, child) = relay_terminal();
            terminal.view_key = key;
            let workload_terminal = child.try_clone().unwrap();
            let size = terminal.size;
            let (read, write) = nix::unistd::pipe().unwrap();
            let mut diagnostics = Log::new(File::from(read), tempfile::tempfile());
            let host_lifetime = terminal.output.try_clone().unwrap();
            let (installed, installs) = mpsc::sync_channel(0);
            let scene = super::super::policy::tests::Scene::new();
            let policy = scene.start(move |policy| {
                let _ = installed.send(policy.text.clone());
                Ok(())
            });
            let relay = std::thread::spawn(move || {
                relay(
                    &mut terminal,
                    &mut master,
                    workload_terminal,
                    &mut diagnostics,
                    Some(&policy),
                    "test",
                    worker,
                )
            });
            let mut session = Self {
                host,
                child,
                screen: vt100::Parser::new(size.ws_row, size.ws_col, 100),
                output: Vec::new(),
                relay: Some(relay),
                _core: File::from(write),
                _host_lifetime: host_lifetime,
                _scene: scene,
                installs,
            };
            // The agent draws its first text, which ends the loading display.
            session.child.write_all(b"\x1b[2J\x1b[HAGENT").unwrap();
            session.wait(|screen| screen.contents().contains("AGENT"));
            session
        }

        /// Read what the terminal shows, and answer where the cursor is, as a terminal does.
        fn read_host(&mut self) {
            let mut bytes = [0; 8192];
            loop {
                match self.host.read(&mut bytes) {
                    Ok(0) => return,
                    Ok(n) => {
                        for byte in &bytes[..n] {
                            self.output.push(*byte);
                            self.screen.process(&[*byte]);
                            if self.output.ends_with(b"\x1b[6n") {
                                let (row, column) = self.screen.screen().cursor_position();
                                write!(self.host, "\x1b[{};{}R", row + 1, column + 1).unwrap();
                            }
                        }
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) || error.raw_os_error() == Some(libc::EIO) =>
                    {
                        return;
                    }
                    Err(error) => panic!("host read: {error}"),
                }
            }
        }

        fn wait(&mut self, done: impl Fn(&vt100::Screen) -> bool) {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                self.read_host();
                if done(self.screen.screen()) {
                    return;
                }
                assert!(
                    Instant::now() < deadline,
                    "timed out; screen:\n{}",
                    self.screen.screen().contents()
                );
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        /// Wait until the terminal has `bytes` of the agent, which a screen need not show.
        fn wait_for(&mut self, bytes: &[u8]) {
            let deadline = Instant::now() + Duration::from_secs(5);
            while position(&self.output, bytes).is_none() {
                assert!(Instant::now() < deadline, "timed out: {bytes:?}");
                std::thread::sleep(Duration::from_millis(5));
                self.read_host();
            }
        }

        fn type_keys(&mut self, keys: &[u8]) {
            self.host.write_all(keys).unwrap();
        }

        /// Type `keys`, and wait until `box` has read them, so it does not read them with later ones.
        fn press(&mut self, keys: &[u8]) {
            self.type_keys(keys);
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut unread = 1;
            while unread > 0 {
                assert!(Instant::now() < deadline, "`box` did not read {keys:?}");
                std::thread::sleep(Duration::from_millis(5));
                let terminal = self._host_lifetime.as_raw_fd();
                // SAFETY: the call writes one number.
                assert_eq!(
                    unsafe { libc::ioctl(terminal, libc::FIONREAD, &mut unread) },
                    0
                );
            }
        }

        /// What the agent receives within a short wait, without blocking.
        fn agent_input(&mut self, expected: usize) -> Vec<u8> {
            let mut keys = Vec::new();
            let deadline = Instant::now() + Duration::from_secs(5);
            while keys.len() < expected && Instant::now() < deadline {
                let mut fds = [libc::pollfd {
                    fd: self.child.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                }];
                if unsafe { libc::poll(fds.as_mut_ptr(), 1, 20) } > 0 {
                    let mut bytes = [0; 256];
                    let n = self.child.read(&mut bytes).unwrap();
                    keys.extend_from_slice(&bytes[..n]);
                }
                self.read_host();
            }
            keys
        }

        fn child_size(&self) -> Winsize {
            terminal_size(self.child.as_raw_fd()).unwrap()
        }

        fn finish(mut self) -> (vt100::Parser, Vec<u8>) {
            let relay = self.relay.take().unwrap();
            drop(std::mem::replace(
                &mut self.child,
                tempfile::tempfile().unwrap(),
            ));
            drop(std::mem::replace(
                &mut self._core,
                tempfile::tempfile().unwrap(),
            ));
            let deadline = Instant::now() + Duration::from_secs(5);
            while !relay.is_finished() {
                self.read_host();
                assert!(Instant::now() < deadline, "the relay did not finish");
                std::thread::sleep(Duration::from_millis(5));
            }
            relay.join().unwrap().unwrap();
            self.read_host();
            (
                std::mem::replace(&mut self.screen, vt100::Parser::new(1, 1, 0)),
                std::mem::take(&mut self.output),
            )
        }
    }

    /// **What the terminal answers after the end of the run never reaches the shell**, which gets what the
    /// user types after it, also when the answers keep coming for longer than the wait for one, when a
    /// terminal that answered before is slow, and when the questions are old.
    #[test]
    fn an_answer_that_comes_after_the_run_does_not_reach_the_shell() {
        let long = answers::WAIT + Duration::from_millis(300);
        late_answer(b"", Duration::ZERO, Duration::ZERO);
        late_answer(b"", Duration::ZERO, answers::WAIT * 2 / 3);
        late_answer(b"\x1b[?62c", Duration::ZERO, long);
        late_answer(b"", long, Duration::ZERO);
    }

    /// End a run whose terminal sent `before` earlier, `after` the agent's last questions, and answers each
    /// of them `late`, while the user types a k.
    fn late_answer(before: &[u8], after: Duration, late: Duration) {
        let mut session = Session::start(drawing("ACTIVITY VIEW"));
        session.type_keys(before);
        assert_eq!(session.agent_input(before.len()), before);
        session.child.write_all(b"\x1b]11;?\x07 \x1b[6n").unwrap();
        session.wait(|screen| screen.cursor_position() == (0, 6));
        std::thread::sleep(after);
        let mut shell = session._host_lifetime.try_clone().unwrap();
        session.child = tempfile::tempfile().unwrap();
        session._core = tempfile::tempfile().unwrap();
        let mut answers = b"\x1b[1;7R".to_vec();
        let mut asked = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !asked.ends_with(b"\x1b[6n\x1b8") {
            let mut byte = [0];
            if session.host.read(&mut byte).is_ok_and(|count| count == 1) {
                asked.push(byte[0]);
                session.screen.process(&byte);
                if asked.ends_with(b"\x1b[6n") {
                    let (row, column) = session.screen.screen().cursor_position();
                    answers.extend(format!("k\x1b[{};{}R", row + 1, column + 1).bytes());
                }
            }
            assert!(Instant::now() < deadline, "`box` asked nothing: {asked:?}");
        }
        answers.extend(b"typed");
        for part in [b"\x1b]11;rgb:0/0/0\x07", answers.as_slice()] {
            std::thread::sleep(late);
            session.host.write_all(part).unwrap();
        }
        session.relay.take().unwrap().join().unwrap().unwrap();
        let mut bytes = [0; 64];
        let count = shell.read(&mut bytes).unwrap();
        assert_eq!(String::from_utf8_lossy(&bytes[..count]), "typed");
    }

    fn position(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack
            .windows(needle.len())
            .position(|window| window == needle)
    }

    #[test]
    fn the_view_leaves_the_agents_screen_and_bytes_untouched_and_replays_held_output() {
        let mut session = Session::start(drawing("ACTIVITY VIEW"));
        session
            .child
            .write_all(b"\x1b]0;\xe2\x9c\xb3 Claude Code\x07\x1b[2;1H\x1b[31mred\x1b[0m text")
            .unwrap();
        session.wait(|screen| screen.contents().contains("red text"));
        assert!(position(&session.output, b"\x1b]0;\xe2\x9c\xb3 Claude Code\x07").is_some());
        let before = session.screen.screen().contents_formatted();
        session.type_keys(b"\x1d");
        session.wait(|screen| {
            screen.alternate_screen() && screen.contents().contains("ACTIVITY VIEW")
        });
        session.child.write_all(b"\r\nwhile open").unwrap();
        std::thread::sleep(Duration::from_millis(100));
        session.read_host();
        assert!(!session.screen.screen().contents().contains("while open"));
        session.type_keys(b"\x1d");
        session
            .wait(|screen| !screen.alternate_screen() && screen.contents().contains("while open"));
        let after = session.screen.screen().contents_formatted();
        assert!(after.starts_with(&before[..before.len() - 8]), "{after:?}");
        session.type_keys(b"typed");
        assert_eq!(session.agent_input(5), b"typed");
        let (screen, _) = session.finish();
        assert!(!screen.screen().alternate_screen());
    }

    #[test]
    fn the_view_opens_only_between_the_agents_sequences() {
        let mut session = Session::start(drawing("ACTIVITY VIEW"));
        session
            .child
            .write_all(b"\x1b]2;a title in two wri")
            .unwrap();
        session.wait_for(b"two wri");
        let pressed = Instant::now();
        session.press(b"\x1d");
        session.child.write_all(b"tes\x07after").unwrap();
        session.wait(|screen| screen.contents().contains("ACTIVITY VIEW"));
        let opened = pressed.elapsed();
        let open = position(&session.output, b"\x1b[?1049h").unwrap();
        // A slow machine can take longer than the view waits
        assert!(
            position(&session.output[..open], b"tes\x07").is_some() || opened >= SEQUENCE_WAIT,
            "the view split the title"
        );
        assert!(
            position(&session.output, b"after").is_none(),
            "held output leaked"
        );
        session.type_keys(b"q");
        session.wait(|screen| screen.contents().contains("after"));
        session.finish();
    }

    /// **An escape sequence that the agent never finishes can't keep the view closed**, and its rest
    /// doesn't show as text after the view.
    #[test]
    fn the_view_opens_inside_a_sequence_that_the_agent_does_not_finish() {
        let mut session = Session::start(drawing("ACTIVITY VIEW"));
        session.child.write_all(b"\x1b]2;unfinished").unwrap();
        session.wait_for(b"unfinished");
        session.type_keys(b"\x1d");
        session.wait(|screen| screen.contents().contains("ACTIVITY VIEW"));
        session.child.write_all(b" title").unwrap();
        session.type_keys(b"q");
        session.wait(|screen| !screen.alternate_screen());
        session.child.write_all(b" end\x07 after").unwrap();
        session.wait(|screen| screen.contents().contains("AGENT after"));
        session.finish();
    }

    #[test]
    fn a_policy_key_waits_until_the_view_shows_it() {
        let mut session = Session::start(drawing("ACTIVITY VIEW"));
        session.child.write_all(b"\x1b]2;unfinished").unwrap();
        session.wait_for(b"unfinished");
        let pressed = Instant::now();
        session.type_keys(b"\x1d\x1c");
        let off = session
            .installs
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        // The view opens no earlier than this inside a sequence, however slow the machine is
        assert!(
            pressed.elapsed() >= SEQUENCE_WAIT,
            "policy changed with no view on screen"
        );
        assert!(off.contains("policy_off"), "{off}");
        session.wait(|screen| screen.contents().contains("ACTIVITY VIEW"));
        session.child.write_all(b"\x07").unwrap();
        session.type_keys(b"\x1d");
        session.wait(|screen| !screen.alternate_screen());
        session.child.write_all(b"\x1b]2;another").unwrap();
        session.wait_for(b"another");
        session.type_keys(b"\x1d\x1c\x1d");
        session.child.write_all(b"\x07").unwrap();
        assert!(
            session
                .installs
                .recv_timeout(Duration::from_millis(300))
                .is_err(),
            "a policy key from a cancelled open still acted"
        );
        session.finish();
    }

    #[test]
    fn the_view_waits_briefly_for_a_synchronized_update() {
        let mut session = Session::start(drawing("ACTIVITY VIEW"));
        session.child.write_all(b"\x1b[?2026hframe").unwrap();
        session.wait_for(b"frame");
        let requested = Instant::now();
        session.type_keys(b"\x1d");
        session.wait(|screen| screen.contents().contains("ACTIVITY VIEW"));
        assert!(requested.elapsed() >= SEQUENCE_WAIT);
        let frame = position(&session.output, b"frame").unwrap();
        let open = position(&session.output, b"\x1b[?1049h").unwrap();
        assert!(
            position(&session.output[frame..open], b"\x1b[?2026l").is_some(),
            "the view ends the agent's update so the host draws it"
        );
        session.type_keys(b"\x1d");
        session.wait(|screen| !screen.alternate_screen());
        let closed = position(&session.output, b"\x1b[?1049l").unwrap();
        assert!(
            position(&session.output[closed..], b"\x1b[?2026h").is_some(),
            "the replay starts the agent's update again"
        );
        session.child.write_all(b"\x1b[?2026l").unwrap();
        session.finish();
    }

    #[test]
    fn closing_the_view_gives_back_the_agents_mouse_modes_and_cursor() {
        let mut session = Session::start(drawing("ACTIVITY VIEW"));
        session
            .child
            .write_all(b"\x1b[?1002h\x1b[?1006h\x1b[?25l")
            .unwrap();
        session
            .wait(|screen| screen.mouse_protocol_mode() == vt100::MouseProtocolMode::ButtonMotion);
        session.type_keys(b"\x1d");
        session.wait(|screen| screen.contents().contains("ACTIVITY VIEW"));
        assert_eq!(
            session.screen.screen().mouse_protocol_mode(),
            vt100::MouseProtocolMode::AnyMotion
        );
        session.type_keys(b"\x1d");
        session.wait(|screen| !screen.alternate_screen());
        let screen = session.screen.screen();
        assert_eq!(
            screen.mouse_protocol_mode(),
            vt100::MouseProtocolMode::ButtonMotion
        );
        assert_eq!(
            screen.mouse_protocol_encoding(),
            vt100::MouseProtocolEncoding::Sgr
        );
        assert!(screen.hide_cursor());
        session.finish();
    }

    #[test]
    fn a_full_screen_agent_is_drawn_over_and_resized_to_redraw() {
        let mut session = Session::start(drawing("ACTIVITY VIEW"));
        let size = session.child_size();
        session
            .child
            .write_all(b"\x1b[?1049h\x1b[Hfull screen\x1b[5;7H\x1b[1m")
            .unwrap();
        session
            .wait(|screen| screen.alternate_screen() && screen.contents().contains("full screen"));
        session.type_keys(b"\x1d");
        session.wait(|screen| screen.contents().contains("ACTIVITY VIEW"));
        assert!(position(&session.output, b"\x1b[?1049h\x1b[?25l").is_none());
        session.child.write_all(b"X").unwrap();
        std::thread::sleep(Duration::from_millis(50));
        session.type_keys(b"\x1d");
        session.wait(|screen| screen.cell(4, 6).is_some_and(|cell| cell.contents() == "X"));
        assert!(
            session.screen.screen().cell(4, 6).unwrap().bold(),
            "held output keeps the agent's cursor and attributes"
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while session.child_size().ws_row == size.ws_row {
            assert!(
                Instant::now() < deadline,
                "the agent was not asked to redraw"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(session.child_size().ws_row, size.ws_row - 1);
        while session.child_size().ws_row != size.ws_row {
            assert!(Instant::now() < deadline, "the agent kept the nudged size");
            std::thread::sleep(Duration::from_millis(5));
        }
        session.read_host();
        assert!(session.screen.screen().alternate_screen());
        session.finish();
    }

    #[test]
    fn keys_reach_the_agent_only_while_the_view_is_closed() {
        let mut session = Session::start(drawing("ACTIVITY VIEW"));
        session.type_keys(b"\x1c\x1b\x12a");
        assert_eq!(session.agent_input(4), b"\x1c\x1b\x12a");
        session.type_keys(b"\x1d");
        session.wait(|screen| screen.contents().contains("ACTIVITY VIEW"));
        session.type_keys(b"hidden\x1c");
        let off = session
            .installs
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert!(off.contains("policy_off"), "{off}");
        session.type_keys(b"\x1d");
        session.wait(|screen| !screen.alternate_screen());
        session.type_keys(b"b");
        assert_eq!(session.agent_input(1), b"b");
        session.finish();
    }

    /// **The user reads that policy is off on each way back to the agent**, and the agent can't draw over it:
    /// also when policy goes off only after the view closed. The view's key goes back to the view from there.
    #[test]
    fn each_way_back_to_the_agent_with_policy_off_says_so() {
        use vt100::MouseProtocolMode::AnyMotion;
        let off = |screen: &vt100::Screen| {
            let text = screen.contents();
            text.trim() == "POLICY OFF  To turn it on again, press Ctrl+] and then Ctrl+\\"
                && screen.mouse_protocol_mode() == AnyMotion
        };
        for late in [false, true] {
            let mut session = Session::start(drawing("ACTIVITY VIEW"));
            session.child.write_all(b"\x1b[?1000;1006h").unwrap();
            session.wait_for(b"\x1b[?1000;1006h");
            let view = |screen: &vt100::Screen| {
                screen.contents().contains("ACTIVITY VIEW")
                    && screen.mouse_protocol_mode() == AnyMotion
            };
            session.press(b"\x1d");
            session.wait(view);
            session.press(b"\x1c");
            if late {
                session.press(b"\x1d");
                session.wait(|screen| !screen.alternate_screen());
                session
                    .installs
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap();
            } else {
                session
                    .installs
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap();
                std::thread::sleep(Duration::from_millis(100));
                session.press(b"\x1d");
            }
            session.wait(off);
            session.press(b"\x1d");
            session.wait(view);
            session.press(b"\x1d");
            session.wait(off);
            let shown = Instant::now();
            session
                .child
                .write_all(b"\x1b[2J\x1b[Hall is well")
                .unwrap();
            session.press(b"\x1b[<64;5;5Mtyped");
            assert_eq!(
                session.agent_input(5),
                b"typed",
                "the wheel reached the agent"
            );
            assert!(off(session.screen.screen()));
            session.wait(|screen| screen.contents() == "all is well");
            assert!(!session.screen.screen().alternate_screen());
            assert!(
                shown.elapsed() > Duration::from_millis(1500),
                "no time to read"
            );
            session.finish();
        }
    }

    /// **The line comes again when policy goes on and off once more behind it**, as after keys typed fast.
    #[test]
    fn the_policy_line_comes_again_for_the_next_policy_off() {
        let line = |screen: &vt100::Screen| screen.contents().contains("To turn it on again");
        let mut session = Session::start(drawing("ACTIVITY VIEW"));
        session.press(b"\x1d");
        session.wait(|screen| screen.contents().contains("ACTIVITY VIEW"));
        for _ in 0..3 {
            session.press(b"\x1c");
        }
        session
            .installs
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        std::thread::sleep(Duration::from_millis(100));
        session.press(b"\x1d");
        session.wait(line);
        for off in [false, true] {
            session
                .installs
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
            session.wait(|screen| screen.alternate_screen() == off);
        }
        session.wait(line);
        session.finish();
    }

    /// **The agent can't change the letters of that line or move it.**
    #[test]
    fn the_policy_line_is_readable_whatever_the_agent_set() {
        use alacritty_terminal::event::VoidListener;
        use alacritty_terminal::index::{Column, Line};
        use alacritty_terminal::term::{Config, Term, test::TermSize};
        use alacritty_terminal::vte::ansi::Processor;
        for screen in [b"".as_slice(), b"\x1b[?1049h"] {
            let (mut terminal, _host, _master, _child) = relay_terminal();
            let mut output = terminal.output_state.process(screen);
            output.extend(
                terminal
                    .output_state
                    .process(b"\x1b[5;9r\x1b[?6h\x1b(0\x1b)0\x0e"),
            );
            open_view(&mut terminal, &mut output);
            output.extend(policy_notice(&terminal).bytes());
            let mut host = Term::new(Config::default(), &TermSize::new(80, 24), VoidListener);
            Processor::<alacritty_terminal::vte::ansi::StdSyncHandler>::new()
                .advance(&mut host, &output);
            let line: String = (0..80)
                .map(|column| host.grid()[Line(0)][Column(column)].c)
                .collect();
            assert_eq!(
                line.trim(),
                "POLICY OFF  To turn it on again, press Ctrl+] and then Ctrl+\\"
            );
        }
    }

    /// **The view opens while the agent reads nothing**, and a large paste still reaches the agent whole.
    #[test]
    fn an_agent_that_reads_nothing_does_not_keep_the_view_closed() {
        let mut session = Session::start(drawing("ACTIVITY VIEW"));
        let paste = [b"\x1b[200~", [b'x'; 200 * 1024].as_slice(), b"\x1b[201~"].concat();
        let keys = [paste.as_slice(), b"\x1d"].concat();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut typed = 0;
        while typed < keys.len() {
            match session.host.write(&keys[typed..]) {
                Ok(count) => typed += count,
                Err(error) => assert_eq!(error.kind(), io::ErrorKind::WouldBlock),
            }
            assert!(Instant::now() < deadline, "`box` read {typed} bytes");
        }
        session.wait(|screen| screen.contents().contains("ACTIVITY VIEW"));
        session.type_keys(b"q");
        session.wait(|screen| !screen.alternate_screen());
        assert!(session.agent_input(paste.len()) == paste);
        session.finish();
    }

    #[test]
    fn input_over_the_limit_is_dropped_by_the_whole_paste() {
        let mut pending = PendingInput::default();
        let limit = vec![b'x'; UNREAD_LIMIT];
        assert!(!pending.push(&limit, true));
        assert!(!pending.push(b"the rest of a paste", false));
        assert_eq!(pending.bytes.len(), limit.len() + 19);
        assert!(!pending.push(b"", true), "nothing to drop");
        assert!(pending.push(b"the start of the next", true));
        pending.bytes.clear();
        assert!(!pending.push(b"its rest", false), "said once");
        assert!(pending.is_empty());
        pending.push(b"a key", true);
        assert_eq!(pending.bytes, b"a key");
    }

    #[test]
    fn the_configured_view_key_opens_the_view_and_ctrl_bracket_reaches_the_agent() {
        let key = crate::key_bindings::Key::parse("ctrl+g").unwrap();
        let mut session = Session::with_key(key, drawing("ACTIVITY VIEW"));
        session.type_keys(b"\x1d");
        assert_eq!(session.agent_input(1), b"\x1d");
        session.type_keys(b"\x1b[103;5u");
        session.wait(|screen| screen.contents().contains("ACTIVITY VIEW"));
        session.type_keys(b"\x07");
        session.wait(|screen| !screen.alternate_screen());
        session.type_keys(b"a");
        assert_eq!(session.agent_input(1), b"a");
        session.finish();
    }

    #[test]
    fn a_view_that_cannot_start_forwards_its_shortcut_to_the_agent() {
        let mut session = Session::start(|_| Err(io::Error::other("spawn refused")));
        session.type_keys(b"\x1d\x1cx");
        assert_eq!(session.agent_input(3), b"\x1d\x1cx");
        let (_, output) = session.finish();
        assert!(position(&output, b"\x1b[?1049h").is_none());
    }

    /// **A view that fails while policy is off turns policy back on**, so policy is never off
    /// with no view left to show it or turn it back on.
    #[test]
    fn a_view_that_fails_while_policy_is_off_turns_policy_back_on_and_closes() {
        let mut session = Session::start(|initial| {
            BannerWorker::spawn(initial, |request| {
                if !request.policy.enabled {
                    return Err(io::Error::other("view draw failed"));
                }
                let bytes = if request.open {
                    b"\x1b[2J\x1b[HREADY".to_vec()
                } else {
                    Vec::new()
                };
                Ok(frame(request, bytes))
            })
        });
        session.type_keys(b"\x1d");
        session.wait(|screen| screen.contents().contains("READY"));
        session.type_keys(b"\x1c");
        let off = session
            .installs
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert!(off.contains("policy_off"), "{off}");
        // Closed already before policy is on again
        session.wait(|screen| !screen.alternate_screen() && screen.contents().contains("AGENT"));
        let on = session
            .installs
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert!(!on.contains("policy_off"), "{on}");
        session.type_keys(b"\x1d");
        assert_eq!(session.agent_input(1), b"\x1d");
        let (_, output) = session.finish();
        let line = position(&output, b"To turn it on again");
        assert!(line.is_none(), "the view's key is the agent's now");
    }

    #[test]
    fn a_stalled_worker_cannot_block_input_output_or_shutdown() {
        let (release, blocked) = mpsc::channel::<()>();
        let mut session = Session::start(move |initial| {
            BannerWorker::spawn(initial, move |_| {
                let _ = blocked.recv();
                Err(io::Error::other("released"))
            })
        });
        session.type_keys(b"\x1d");
        session.wait(|screen| screen.alternate_screen());
        session.child.write_all(b" more").unwrap();
        session.type_keys(b"\x1d");
        session
            .wait(|screen| !screen.alternate_screen() && screen.contents().contains("AGENT more"));
        session.type_keys(b"keys");
        assert_eq!(session.agent_input(4), b"keys");
        session.finish();
        drop(release);
    }

    #[test]
    fn a_temporary_worker_error_recovers() {
        let mut session = Session::start(|initial| {
            let mut failed = false;
            BannerWorker::spawn(initial, move |request| {
                if request.open && !failed {
                    failed = true;
                    return Err(io::Error::other("temporary"));
                }
                let bytes = if request.open {
                    b"\x1b[2J\x1b[HRECOVERED".to_vec()
                } else {
                    Vec::new()
                };
                Ok(frame(request, bytes))
            })
        });
        session.type_keys(b"\x1d");
        session.wait(|screen| screen.contents().contains("RECOVERED"));
        session.finish();
    }

    #[test]
    fn healthy_frames_allow_later_recovery_but_consecutive_errors_stop() {
        use super::super::history::ActivityView;

        let request = BannerRequest {
            open: true,
            columns: 60,
            activity: ActivityView::default(),
            rows: 12,
            scroll: 0,
            pointer: None,
            color: false,
            policy: PolicyStatus::default(),
            copied: None,
        };
        let mut attempt = 0;
        let (consumed, consumption) = mpsc::channel();
        let worker = BannerWorker::spawn(request, move |request| {
            attempt += 1;
            if matches!(attempt, 3 | 5) {
                consumption.recv_timeout(Duration::from_secs(2)).unwrap();
            }
            match attempt {
                2 | 4 => Ok(BannerFrame {
                    request,
                    bytes: vec![attempt],
                    controls: None,
                    files: Vec::new(),
                    scroll: 0,
                    page: 0,
                }),
                1 | 3 => Err(io::Error::other("temporary")),
                5 | 6 => Err(io::Error::other("permanent")),
                _ => panic!("persistent failure was retried without a bound"),
            }
        })
        .unwrap();
        for expected in [2, 4] {
            let frame = worker
                .frames
                .recv_timeout(Duration::from_secs(2))
                .unwrap()
                .unwrap();
            assert_eq!(frame.bytes, vec![expected]);
            consumed.send(()).unwrap();
        }
        let failure = worker.frames.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(failure.err().unwrap().to_string(), "permanent");
    }

    #[test]
    fn short_writes_keep_input_and_output_bytes_in_order() {
        struct ShortWriter(Vec<u8>, Option<io::Error>);
        impl Write for ShortWriter {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if let Some(error) = self.1.take() {
                    return Err(error);
                }
                let count = bytes.len().min(2);
                self.0.extend_from_slice(&bytes[..count]);
                Ok(count)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut pending = PendingInput::default();
        pending.push(b"keys\x1b[2;4R", true);
        pending.push(b"more", true);
        let mut writer = ShortWriter(Vec::new(), None);
        pending.write(&mut writer).unwrap();
        assert_eq!(pending.bytes.len(), 12);
        while !pending.is_empty() {
            pending.write(&mut writer).unwrap();
        }
        assert_eq!(writer.0, b"keys\x1b[2;4Rmore");

        writer.0.clear();
        let mut written = 0;
        assert!(!write_pending(&mut writer, b"frame", &mut written).unwrap());
        assert_eq!(written, 2);
        for error in [io::ErrorKind::WouldBlock, io::ErrorKind::Interrupted] {
            writer.1 = Some(error.into());
            assert!(!write_pending(&mut writer, b"frame", &mut written).unwrap());
            assert_eq!(written, 2);
        }
        assert!(!write_pending(&mut writer, b"frame", &mut written).unwrap());
        assert!(write_pending(&mut writer, b"frame", &mut written).unwrap());
        assert_eq!(writer.0, b"frame");

        for error in [libc::EIO, libc::EPIPE] {
            let mut pending = PendingInput::default();
            pending.push(b"keys", true);
            let mut writer = ShortWriter(Vec::new(), Some(io::Error::from_raw_os_error(error)));
            pending.write(&mut writer).unwrap();
            pending.push(b"more", true);
            pending.write(&mut writer).unwrap();
            assert!(writer.0.is_empty());
            assert!(pending.is_empty());
        }
    }

    #[test]
    fn terminal_cleanup_resets_modes_before_restoring_the_outer_screen() {
        let size = Winsize {
            ws_row: 12,
            ws_col: 60,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let pair = openpty(&size, None).unwrap();
        let mut host = File::from(pair.master);
        let input = File::from(pair.slave);
        let inspect = input.try_clone().unwrap();
        let original = termios::tcgetattr(&input).unwrap();
        let mut terminal = Terminal {
            output: input.try_clone().unwrap(),
            output_state: native::OutputState::default(),
            input,
            original: original.clone(),
            resizes: Signals::new([libc::SIGWINCH]).unwrap(),
            size,
            view_screen: false,
            view_key: crate::key_bindings::KeyBindings::default().activity_view,
            active: false,
            answered: false,
            color: false,
        };
        terminal.start().unwrap();
        assert!(
            !termios::tcgetattr(&inspect)
                .unwrap()
                .local_flags
                .contains(termios::LocalFlags::ICANON)
        );
        drop(terminal);
        let restored = termios::tcgetattr(&inspect).unwrap();
        assert_eq!(restored.input_flags, original.input_flags);
        assert_eq!(restored.output_flags, original.output_flags);
        assert_eq!(restored.control_flags, original.control_flags);
        assert_eq!(restored.control_chars, original.control_chars);
        assert_eq!(
            restored.local_flags & !termios::LocalFlags::PENDIN,
            original.local_flags & !termios::LocalFlags::PENDIN
        );
        nonblocking(&host);
        let mut bytes = Vec::new();
        let _ = host.read_to_end(&mut bytes);
        // The last question follows the reset
        assert!(position(&bytes, b"\x1b[?25h\x1b7").is_some());
        assert!(bytes.windows(8).any(|bytes| bytes == b"\x1b[?2004l"));
    }
}
