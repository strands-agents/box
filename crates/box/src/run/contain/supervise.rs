//! The contained child's OS lifetime: its process group and the terminal.

#[cfg(unix)]
use std::io::IsTerminal;
use std::process::{ExitCode, ExitStatus, Stdio};
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::process::Command;

use crate::error::{BoxError, SuperviseError, TrampolineError};
use crate::record::layout::BoxRoot;
use crate::run::contain::boundary::Boundary;
use crate::run::contain::terminal::ForegroundTerminal;
use crate::run::contain::trampoline::{self, Trampoline};

/// How long a signalled group may take to leave before it is killed.
const STOP_GRACE: Duration = Duration::from_secs(1);

/// The most bytes kept from each of a captured program's stdout and stderr.
const OUTPUT_LIMIT: usize = 64 * 1024 * 1024;

/// Prepare and start one contained workload after its required registration.
async fn spawn_registered(
    boundary: &Boundary,
    layout: &BoxRoot,
    configure_streams: impl FnOnce(&mut Command),
    own_terminal: bool,
    #[cfg(target_os = "linux")] relay_control: Option<&std::os::unix::net::UnixStream>,
    #[cfg(any(
        all(target_os = "macos", feature = "native-filesystem-policy"),
        all(target_os = "linux", feature = "native-filesystem-policy")
    ))]
    registration: Option<crate::run::native_enforcement::Registration>,
) -> Result<(ProcessGroup, Trampoline), BoxError> {
    #[cfg_attr(
        not(any(
            all(target_os = "macos", feature = "native-filesystem-policy"),
            all(target_os = "linux", feature = "native-filesystem-policy")
        )),
        allow(unused_mut)
    )]
    let (mut command, mut trampoline) = trampoline::command(
        trampoline::Launch {
            #[cfg(any(
                all(target_os = "macos", feature = "native-filesystem-policy"),
                all(target_os = "linux", feature = "native-filesystem-policy")
            ))]
            hold_for_registration: registration.is_some()
                && (cfg!(target_os = "macos") || boundary.native_filesystem_policy()),
            config_path: boundary.containment_config(),
            config_file: boundary.containment_config_file(),
            config_sha256: boundary.containment_digest(),
            target_environment: boundary.target_environment(),
            executable: boundary.executable(),
            arguments: boundary.arguments(),
            argument_zero: boundary.argument_zero(),
            working_directory: boundary.working_directory(),
            image_name: &|digest| {
                Ok(trampoline::ImageCache::new(
                    layout.trampoline_image(digest),
                    layout.open_trampoline_cache()?,
                ))
            },
            #[cfg(target_os = "linux")]
            relay_control,
        },
        boundary.installation(),
    )?;
    configure_streams(&mut command);
    #[cfg(any(
        all(target_os = "macos", feature = "native-filesystem-policy"),
        all(target_os = "linux", feature = "native-filesystem-policy")
    ))]
    let gate = trampoline.take_launch_gate();
    #[cfg(any(
        all(target_os = "macos", feature = "native-filesystem-policy"),
        all(target_os = "linux", feature = "native-filesystem-policy")
    ))]
    if (registration.is_some()
        && (cfg!(target_os = "macos") || boundary.native_filesystem_policy()))
        != gate.is_some()
    {
        return Err(SuperviseError::Control {
            reason: "native launch gate and registration disagree".into(),
        }
        .into());
    }
    #[cfg(all(target_os = "macos", feature = "native-filesystem-policy"))]
    if let Some(registration) = &registration {
        registration
            .prepare_bootstrap(
                trampoline
                    .bootstrap()
                    .map_err(|source| SuperviseError::Spawn { source })?,
            )
            .map_err(|source| SuperviseError::Spawn { source })?;
    }
    #[cfg_attr(
        not(any(
            all(target_os = "macos", feature = "native-filesystem-policy"),
            all(target_os = "linux", feature = "native-filesystem-policy")
        )),
        allow(unused_mut)
    )]
    let mut group = ProcessGroup::spawn_with_terminal(command, own_terminal).await?;
    #[cfg(all(target_os = "macos", feature = "native-filesystem-policy"))]
    if let (Some(gate), Some(registration)) = (gate, registration) {
        let pid = match group.leader_pid() {
            Ok(pid) => pid,
            Err(error) => {
                let _ = group.stop().await;
                return Err(error);
            }
        };
        let mediated = boundary.native_filesystem_policy();
        let result = tokio::task::spawn_blocking(move || {
            gate.release(|| registration.set_mode(pid, mediated))
        })
        .await;
        let error = match result {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(error.to_string()),
            Err(error) => Some(error.to_string()),
        };
        if let Some(reason) = error {
            let _ = group.stop().await;
            return Err(SuperviseError::Native { reason }.into());
        }
    }
    #[cfg(all(target_os = "linux", feature = "native-filesystem-policy"))]
    if let (Some(gate), Some(registration)) = (gate, registration) {
        let result = tokio::task::spawn_blocking(move || gate.release_native(registration)).await;
        let error = match result {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(error.to_string()),
            Err(error) => Some(error.to_string()),
        };
        if let Some(reason) = error {
            let _ = group.stop().await;
            return Err(SuperviseError::Native { reason }.into());
        }
    }
    Ok((group, trampoline))
}

/// The workload's child handle and the process group it leads, owned and ended as one.
pub(crate) struct ProcessGroup {
    child: tokio::process::Child,
    leader: u32,
    terminated: bool,
}

impl ProcessGroup {
    /// Spawn `command` as the leader of a new process group.
    #[cfg(test)]
    pub(crate) async fn spawn(command: Command) -> Result<Self, BoxError> {
        Self::spawn_with_terminal(command, false).await
    }

    async fn spawn_with_terminal(
        mut command: Command,
        own_terminal: bool,
    ) -> Result<Self, BoxError> {
        command.kill_on_drop(true);
        if own_terminal {
            #[cfg(target_os = "linux")]
            die_with_parent(&mut command);
            // SAFETY: stdio is set before this syscall-only hook; setsid precedes claiming fd 0 as the controlling terminal.
            unsafe {
                command.pre_exec(|| {
                    if libc::setsid() == -1 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        } else {
            isolate(&mut command);
        }
        let mut child = command
            .spawn()
            .map_err(|source| SuperviseError::Spawn { source })?;
        let Some(leader) = child.id() else {
            let _ = child.wait().await;
            return Err(SuperviseError::NoProcessId.into());
        };
        Ok(Self {
            child,
            leader,
            terminated: false,
        })
    }

    #[cfg(unix)]
    pub(crate) fn leader_pid(&self) -> Result<libc::pid_t, BoxError> {
        libc::pid_t::try_from(self.leader).map_err(|error| {
            SuperviseError::Control {
                reason: format!("invalid process id: {error}"),
            }
            .into()
        })
    }

    fn child_mut(&mut self) -> &mut tokio::process::Child {
        &mut self.child
    }

    #[cfg(unix)]
    fn signal_os(&self, signal: libc::c_int) -> std::io::Result<()> {
        let leader = libc::pid_t::try_from(self.leader).map_err(|error| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, error.to_string())
        })?;
        // SAFETY: kill does not dereference pointers. A negative pid addresses
        // the child-led process group.
        if unsafe { libc::kill(-leader, signal) } == -1 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    #[cfg(unix)]
    pub(crate) fn signal(&self, signal: libc::c_int) -> Result<(), BoxError> {
        if self.terminated {
            return Ok(());
        }
        match self.signal_os(signal) {
            Ok(()) => Ok(()),
            Err(error) if error.raw_os_error() == Some(libc::ESRCH) => Ok(()),
            Err(error) => Err(SuperviseError::Control {
                reason: error.to_string(),
            }
            .into()),
        }
    }

    /// Whether any member of the group is still present.
    #[cfg(unix)]
    fn has_members(&self) -> bool {
        match self.signal_os(0) {
            Ok(()) => true,
            // EPERM: the leader pid recycled to a foreign owner after the last member left.
            Err(error) => !matches!(error.raw_os_error(), Some(libc::ESRCH) | Some(libc::EPERM)),
        }
    }

    #[cfg(not(unix))]
    fn has_members(&self) -> bool {
        false
    }

    /// Wait for the leader alone.
    pub(crate) async fn wait(&mut self) -> Result<ExitStatus, BoxError> {
        self.child
            .wait()
            .await
            .map_err(|source| SuperviseError::Wait { source }.into())
    }

    /// Wait for the leader and collect its piped stdout and stderr, ending the group when either
    /// stream passes `limit` bytes.
    async fn wait_with_output(&mut self, limit: usize) -> std::io::Result<std::process::Output> {
        let stdout = self.child.stdout.take();
        let stderr = self.child.stderr.take();
        let stopped = async {
            let status = self.child.wait().await?;
            self.release().await.map_err(std::io::Error::other)?;
            Ok::<_, std::io::Error>(status)
        };
        let captured = tokio::try_join!(
            stopped,
            drain_within(stdout, limit, "stdout"),
            drain_within(stderr, limit, "stderr")
        );
        match captured {
            Ok((status, stdout, stderr)) => Ok(std::process::Output {
                status,
                stdout,
                stderr,
            }),
            Err(error) => {
                // A stream can fail while the program still runs.
                self.stop().await.map_err(std::io::Error::other)?;
                Err(error)
            }
        }
    }

    /// End the whole group and reap the leader: `SIGTERM`, a bounded wait, then `SIGKILL`.
    pub(crate) async fn stop(&mut self) -> Result<ExitStatus, BoxError> {
        Ok(self.stop_with_output(OUTPUT_LIMIT).await?.status)
    }

    /// [`stop`](Self::stop), collecting the leader's status and the first `limit` bytes of its piped
    /// stdout and of its stderr.
    async fn stop_with_output(&mut self, limit: usize) -> Result<std::process::Output, BoxError> {
        let stdout = self.child.stdout.take();
        let stderr = self.child.stderr.take();
        #[cfg(unix)]
        let _ = self.signal(libc::SIGTERM);
        #[cfg(not(unix))]
        let _ = self.child.start_kill();
        let status = match tokio::time::timeout(STOP_GRACE, self.child.wait()).await {
            Ok(status) => status,
            Err(_) => {
                let terminated = self.terminate();
                let _ = self.child.start_kill();
                let status = self.child.wait().await;
                terminated?;
                status
            }
        }
        .map_err(|source| SuperviseError::Wait { source })?;
        self.release().await?;
        // Every writer is gone, so the pipes close; the bound covers a writer that left the group.
        let (stdout, stderr) = tokio::time::timeout(STOP_GRACE, async {
            tokio::join!(drain(stdout, limit), drain(stderr, limit))
        })
        .await
        .unwrap_or_else(|_| (Ok(Vec::new()), Ok(Vec::new())));
        Ok(std::process::Output {
            status,
            stdout: stdout.map_err(|source| SuperviseError::Wait { source })?,
            stderr: stderr.map_err(|source| SuperviseError::Wait { source })?,
        })
    }

    /// End every member that outlived the leader: `SIGTERM`, a bounded wait, then `SIGKILL`.
    pub(crate) async fn release(&mut self) -> Result<(), BoxError> {
        if self.terminated {
            return Ok(());
        }
        if self.has_members() {
            #[cfg(unix)]
            self.signal(libc::SIGTERM)?;
            let deadline = tokio::time::Instant::now() + STOP_GRACE;
            while self.has_members() && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        self.terminate()
    }

    /// Move the child out for another owner that signals the group itself.
    fn into_child(self) -> tokio::process::Child {
        let this = std::mem::ManuallyDrop::new(self);
        // SAFETY: `this` is never dropped, so `child` is moved out exactly once, and the two other
        // fields are `Copy` with nothing to run.
        unsafe { std::ptr::read(&this.child) }
    }

    pub(crate) fn terminate(&mut self) -> Result<(), BoxError> {
        if self.terminated {
            return Ok(());
        }
        #[cfg(unix)]
        {
            match self.signal_os(libc::SIGKILL) {
                Ok(()) => {
                    self.terminated = true;
                    Ok(())
                }
                // ESRCH: the group is already gone. EPERM: the leader pid
                // recycled to a foreign owner between the reap and this send —
                // measured on `macos-latest` under load. Both mean "our child
                // is not there to signal," so both close cleanly.
                Err(error)
                    if matches!(error.raw_os_error(), Some(libc::ESRCH) | Some(libc::EPERM)) =>
                {
                    self.terminated = true;
                    Ok(())
                }
                Err(error) => Err(SuperviseError::Control {
                    reason: error.to_string(),
                }
                .into()),
            }
        }
        #[cfg(not(unix))]
        {
            self.terminated = true;
            Ok(())
        }
    }
}

/// The first `most` bytes a piped stream still holds, or nothing for an absent stream.
async fn drain(
    stream: Option<impl tokio::io::AsyncRead + Unpin>,
    most: usize,
) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    if let Some(stream) = stream {
        stream.take(most as u64).read_to_end(&mut bytes).await?;
    }
    Ok(bytes)
}

/// Everything a piped stream still holds, or a `FileTooLarge` error of `name` past `limit` bytes.
async fn drain_within(
    stream: Option<impl tokio::io::AsyncRead + Unpin>,
    limit: usize,
    name: &'static str,
) -> std::io::Result<Vec<u8>> {
    let bytes = drain(stream, limit + 1).await?;
    if bytes.len() > limit {
        return Err(std::io::Error::new(std::io::ErrorKind::FileTooLarge, name));
    }
    Ok(bytes)
}

impl Drop for ProcessGroup {
    fn drop(&mut self) {
        if self.terminated {
            return;
        }
        let _ = self.terminate();
        let _ = self.child.start_kill();
    }
}

#[cfg(unix)]
pub(crate) fn isolate(command: &mut Command) {
    command.process_group(0);
    #[cfg(target_os = "linux")]
    die_with_parent(command);
}

#[cfg(target_os = "linux")]
fn die_with_parent(command: &mut Command) {
    // Linux ties the signal to the spawning thread, which must outlive the supervised child.
    // SAFETY: getpid reads this process's identifier.
    let parent = unsafe { libc::getpid() };
    // SAFETY: the callback uses only process-control syscalls before exec.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::getppid() != parent {
                return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
            }
            Ok(())
        });
    }
}

#[cfg(not(unix))]
pub(crate) fn isolate(_command: &mut Command) {}

// ═══════════════════════════════════════════════════════════════════════════════
// Running the child to completion.

/// A running contained workload, and everything that must outlive it.
pub(crate) struct Contained {
    group: ProcessGroup,
    signals: Signals,

    /// The foreground terminal, when this run holds it. `None` for a piped run, where claiming it
    /// would take the foreground away from the caller's own process.
    terminal: Option<ForegroundTerminal>,
    trampoline: Trampoline,

    /// The copies between the launcher's redirected files and the workload's pipes.
    #[cfg(unix)]
    copies: crate::run::contain::streams::Copies,

    /// The assembled boundary, which keeps the containment config descriptor open through spawn.
    _boundary: Boundary,

    /// The Linux relays, held for exactly the workload's lifetime: the gateway's, then the
    /// collector's.
    #[cfg(target_os = "linux")]
    _relays: Vec<crate::run::netns_relay::NetnsRelay>,

    /// The agent's ingress relays, one per `[[agent.ingress]]` entry, held for exactly the
    /// workload's lifetime.
    _ingress: Vec<ingress::Ingress>,

    /// This box's trusted half. It outlives the workload it decides for: dropping it unbinds the
    /// broker socket, joins the gateway's thread, withdraws the live record, and releases the box
    /// lock. [`Contained::wait`] also watches its broker, because a boundary that stopped serving
    hosted: crate::run::hosted::HostedBox,
    #[cfg(unix)]
    diagnostics: Option<crate::run::diagnostics::Diagnostics>,
}

impl Contained {
    /// Spawn the workload in its own process group, holding the foreground
    /// terminal so job control and Ctrl-C behave as they would outside the box.
    ///
    /// `launched` runs once the workload's `exec` succeeded inside its containment. A containment
    /// or `exec` failure never calls it.
    pub(crate) async fn spawn(
        boundary: Boundary,
        layout: &BoxRoot,
        hosted: crate::run::hosted::HostedBox,
        terminal: Option<std::fs::File>,
        signals: Option<Signals>,
        launched: impl FnOnce() + Send + 'static,
    ) -> Result<Self, BoxError> {
        Self::spawn_with(boundary, layout, hosted, true, terminal, signals, launched).await
    }

    /// Spawn an isolated workload without applying containment.
    #[cfg(all(test, unix))]
    pub(crate) async fn testing_spawn_uncontained(
        boundary: Boundary,
        hosted: crate::run::hosted::HostedBox,
    ) -> Result<Self, BoxError> {
        let trampoline = Trampoline::testing_complete()?;
        let mut command = Command::new(boundary.executable());
        command
            .args(boundary.arguments())
            .env_clear()
            .current_dir(boundary.working_directory())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut signals = Signals::listen()?;
        // Tests share the host's process-wide signal handlers.
        signals.restore_default = false;
        let group = ProcessGroup::spawn(command).await?;

        Ok(Self {
            group,
            signals,
            terminal: None,
            trampoline,
            #[cfg(unix)]
            copies: crate::run::contain::streams::Copies::default(),
            _boundary: boundary,
            #[cfg(target_os = "linux")]
            _relays: Vec::new(),
            _ingress: Vec::new(),
            hosted,
            diagnostics: None,
        })
    }

    /// Spawn a workload in its sandbox, for a test.
    #[cfg(all(test, target_os = "macos"))]
    pub(crate) async fn testing_spawn_contained(
        boundary: Boundary,
        layout: &BoxRoot,
        hosted: crate::run::hosted::HostedBox,
    ) -> Result<Self, BoxError> {
        let mut signals = Signals::listen()?;
        // Tests share the host's process-wide signal handlers.
        signals.restore_default = false;
        let signals = Some(signals);
        Self::spawn_with(boundary, layout, hosted, false, None, signals, || {}).await
    }

    /// The one spawn body.
    #[allow(clippy::too_many_arguments)]
    async fn spawn_with(
        boundary: Boundary,
        layout: &BoxRoot,
        hosted: crate::run::hosted::HostedBox,
        claim_terminal: bool,
        terminal: Option<std::fs::File>,
        signals: Option<Signals>,
        launched: impl FnOnce() + Send + 'static,
    ) -> Result<Self, BoxError> {
        // The relay's control socket must exist before the trampoline is spawned,
        // because the trampoline sends its listening descriptor over it during
        #[cfg(target_os = "linux")]
        let (relay_box_side, relay_child_side) =
            crate::run::netns_relay::NetnsRelay::control_pair()?;

        // Bound before the spawn, so a port that is in use refuses the run before the agent starts.
        let mut ingress = Vec::with_capacity(boundary.ingress().len());
        for &(address, workload_port) in boundary.ingress() {
            #[cfg(target_os = "macos")]
            refuse_a_held_workload_port(workload_port)?;
            let listener = std::net::TcpListener::bind(address).map_err(|source| {
                crate::error::SuperviseError::Ingress {
                    reason: format!("binding the ingress {address}: {source}"),
                }
            })?;
            ingress.push((listener, address, workload_port));
        }
        // The callers the relays hold at once, split evenly across the listeners.
        let limit = if ingress.is_empty() {
            0
        } else {
            (ingress_connection_limit() / ingress.len()).max(1)
        };
        for (_, address, workload_port) in &ingress {
            ::diagnostics::diag!(
                B0701,
                "[ingress] {address} is relayed to the agent's port \
                 {workload_port}, at most {limit} callers at once"
            );
        }

        let own_terminal = terminal.is_some();
        let mut signals = match signals {
            Some(signals) => signals,
            None => Signals::listen()?,
        };
        if own_terminal {
            signals.restore_default = false;
        }
        #[cfg(unix)]
        // Core holds its messages only while they would reach a terminal; a caller that points
        // stderr at a pipe reads them live.
        let diagnostics = if ::diagnostics::stderr().is_terminal() {
            Some(
                crate::run::diagnostics::Diagnostics::capture()
                    .map_err(|source| SuperviseError::Diagnostics { source })?,
            )
        } else {
            None
        };
        #[cfg(unix)]
        let mut copies = crate::run::contain::streams::Copies::default();
        let (stdin, stdout, stderr) = match terminal {
            Some(file) => {
                let input = file
                    .try_clone()
                    .map_err(|source| SuperviseError::Spawn { source })?;
                let output = file
                    .try_clone()
                    .map_err(|source| SuperviseError::Spawn { source })?;
                (Stdio::from(input), Stdio::from(output), Stdio::from(file))
            }
            None => {
                #[cfg(unix)]
                let (stdin, stdout, stderr) = {
                    let streams = crate::run::contain::streams::Streams::inherited()?;
                    copies = streams.copies;
                    (streams.stdin, streams.stdout, streams.stderr)
                };
                #[cfg(not(unix))]
                let (stdin, stdout, stderr) =
                    (Stdio::inherit(), Stdio::inherit(), Stdio::inherit());
                // Core holds its own messages while stderr is a terminal, so the workload takes the
                // terminal itself.
                #[cfg(unix)]
                let stderr = match &diagnostics {
                    Some(diagnostics) => Stdio::from(
                        diagnostics
                            .stderr()
                            .map_err(|source| SuperviseError::Diagnostics { source })?,
                    ),
                    None => stderr,
                };
                (stdin, stdout, stderr)
            }
        };
        let (mut group, mut trampoline) = spawn_registered(
            &boundary,
            layout,
            |command| {
                command.stdin(stdin).stdout(stdout).stderr(stderr);
            },
            own_terminal,
            #[cfg(target_os = "linux")]
            Some(&relay_child_side),
            #[cfg(any(
                all(target_os = "macos", feature = "native-filesystem-policy"),
                all(target_os = "linux", feature = "native-filesystem-policy")
            ))]
            hosted.native_registration(),
        )
        .await?;
        let terminal = if claim_terminal && !own_terminal {
            match group.leader_pid().and_then(ForegroundTerminal::claim) {
                Ok(terminal) => Some(terminal),
                Err(error) => {
                    let _ = group.stop().await;
                    return Err(error);
                }
            }
        } else {
            None
        };

        // Start the relay only after the child is spawned. `NetnsRelay::start_each` blocks until
        // the descriptor arrives, and the descriptor comes *from* the trampoline.
        #[cfg(target_os = "linux")]
        let (relays, ingress) = {
            drop(relay_child_side);
            // **The same list the containment config was built from**, gateway first. The ingress
            // relay takes the control socket after the last egress listener has arrived on it.
            let started = crate::run::netns_relay::NetnsRelay::start_each(
                &relay_box_side,
                boundary.served_ports(),
            )
            .and_then(|relays| {
                if ingress.is_empty() {
                    return Ok((relays, Vec::new()));
                }
                let ports: Vec<u16> = ingress.iter().map(|(_, _, port)| *port).collect();
                let workloads = ingress::Workload::in_namespace_ports(relay_box_side, &ports)
                    .map_err(crate::error::RelayError::from)?;
                let started = ingress
                    .into_iter()
                    .zip(workloads)
                    .map(|((listener, _, _), workload)| {
                        ingress::Ingress::start(
                            ingress::IngressConfig::new(ingress::Source::tcp(listener), workload)
                                .connection_limit(limit),
                        )
                    })
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(crate::error::RelayError::from)?;
                Ok((relays, started))
            });
            match started {
                Ok(started) => started,
                Err(error) => {
                    // No route out means every model request would fail. Tear the
                    // child down rather than run a workload that cannot work.
                    let _ = group.stop().await;
                    if let Some(mut terminal) = terminal {
                        let _ = terminal.restore();
                    }
                    return Err(error);
                }
            }
        };

        // On macOS the agent listens on the host's loopback, so each relay connects to it directly.
        #[cfg(target_os = "macos")]
        let ingress = match ingress
            .into_iter()
            .map(|(listener, _, port)| {
                ingress::Ingress::start(
                    ingress::IngressConfig::new(
                        ingress::Source::tcp(listener),
                        ingress::Workload::loopback(port),
                    )
                    .connection_limit(limit),
                )
            })
            .collect::<Result<Vec<_>, _>>()
        {
            Ok(started) => started,
            Err(error) => {
                let _ = group.stop().await;
                if let Some(mut terminal) = terminal {
                    let _ = terminal.restore();
                }
                return Err(crate::error::SuperviseError::Ingress {
                    reason: format!("starting the ingress relay: {error}"),
                }
                .into());
            }
        };

        #[cfg(target_os = "macos")]
        let launched = hosted.with_mark_check(group.leader, launched);
        // The one reader of the setup status, started once per spawn.
        #[cfg(unix)]
        if let Err(error) = trampoline.watch_launch(launched) {
            let _ = group.stop().await;
            if let Some(mut terminal) = terminal {
                let _ = terminal.restore();
            }
            return Err(error.into());
        }
        #[cfg(not(unix))]
        drop(launched);

        Ok(Self {
            group,
            signals,
            terminal,
            trampoline,
            #[cfg(unix)]
            copies,
            _boundary: boundary,
            #[cfg(target_os = "linux")]
            _relays: relays,
            _ingress: ingress,
            hosted,
            #[cfg(unix)]
            diagnostics,
        })
    }

    /// Wait for the workload, forwarding `SIGINT` and stopping it on `SIGTERM`, `SIGHUP`, or
    /// `SIGQUIT`, and report its exit code.
    pub(crate) async fn wait(mut self) -> Result<ExitCode, BoxError> {
        // Release the box's copy of the status pipe first: until it is closed the
        // read below would block on the box itself.
        self.trampoline.close_setup_writer();

        // **The workload's exit races its boundary's failure.** With no daemon to unload a broken
        // box, this is what answers a broker that stopped serving: the run ends
        enum Completion {
            Workload(Result<ExitStatus, BoxError>),
            Hosted(BoxError),
        }
        let completion = tokio::select! {
            status = self.signals.wait_forwarding(&mut self.group) => {
                Completion::Workload(status)
            }
            failure = self.hosted.stopped() => Completion::Hosted(failure),
        };
        if matches!(completion, Completion::Hosted(_)) {
            let _ = self.group.stop().await;
        }
        let termination_result = self.group.release().await;
        // A piped run never claimed the terminal, so there is nothing to give back.
        let terminal_result = match self.terminal.as_mut() {
            Some(terminal) => terminal.restore(),
            None => Ok(()),
        };
        // Before a second signal can end the box, because on macOS nothing else ends these programs.
        #[cfg(target_os = "macos")]
        let outlived = self.hosted.end_programs();
        let _shutdown_signals = self.signals.arm_shutdown();
        // Every process of the workload is gone, and Core's shutdown messages come after its output.
        #[cfg(unix)]
        let mut lost = self.copies.finish();
        #[cfg(target_os = "macos")]
        let programs_result = outlived.map(crate::run::hosted::Outlived::report);
        let shutdown_result = self.hosted.shutdown();
        #[cfg(target_os = "macos")]
        let shutdown_result = crate::run::hosted::with_shutdown(programs_result, shutdown_result);
        let setup_result = self.trampoline.setup_failure();
        #[cfg(unix)]
        let diagnostics_result = match self.diagnostics.as_mut() {
            Some(diagnostics) => {
                drop(self.hosted);
                diagnostics
                    .finish()
                    .map_err(|source| SuperviseError::Diagnostics { source })
            }
            None => Ok(()),
        };

        // The drain moved to `command::run::execute`, which is the one point every exit reaches —
        // including the failures before a `HostedBox` exists. A run that ends in an error still
        // keeps its records, because this collector outlives the `?`-returns below.

        let outcome = (|| {
            let status = match completion {
                Completion::Workload(result) => result?,
                Completion::Hosted(failure) => return Err(failure),
            };
            termination_result?;
            terminal_result?;
            #[cfg(unix)]
            diagnostics_result?;
            let code = contained_exit_code(status, setup_result)?;
            // A workload that failed keeps its own status; one that succeeded did not deliver its
            // output, so the run fails as the write itself would have.
            #[cfg(unix)]
            if status.success()
                && let Some(error) = lost.pop()
            {
                return Err(error);
            }
            Ok(code)
        })();
        #[cfg(unix)]
        for error in lost {
            ::diagnostics::diag!({ error.code() }, "{error}");
        }
        crate::run::hosted::with_shutdown(outcome, shutdown_result)
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// A leaf box: one host binary contained on its own, reusing the parent box's TCB.

/// The status and captured streams of a leaf box that ran to completion.
pub(crate) struct CapturedLeaf {
    pub(crate) status: i32,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
}

/// A contained leaf box: one host binary run on its own, reusing the parent box's TCB.
///
/// Unlike [`Contained`] it owns no `HostedBox`, so there is no second `PolicyEngine`, no broker to
/// watch, and no foreground terminal. On Linux it carries its own netns relay to the parent gateway
/// while it runs. The box's host-spawn hook calls [`run`](Self::run) and relays the
/// captured output back through the Shell.
pub(crate) struct LeafBox;

/// A contained leaf child, spawned in its own process group with — on Linux — its netns relays to
/// the parent gateway held for the child's lifetime. The shared prologue of the buffered
/// [`LeafBox::run`] and the streaming [`LeafBox::spawn_streaming`].
struct LaunchedLeaf {
    group: ProcessGroup,
    trampoline: Trampoline,
    #[cfg(target_os = "linux")]
    relays: Vec<crate::run::netns_relay::NetnsRelay>,
}

impl LeafBox {
    /// Build the trampoline, spawn the contained child in its own process group, and — on Linux —
    /// start the netns relays held for the child's lifetime. `stdin`/`stdout`/`stderr` are the
    /// child's stdio: the buffered run pipes stdout/stderr, and pipes stdin or nulls it; the streaming spawn
    /// pipes stdin/stdout for the JSON-RPC session and nulls stderr.
    async fn launch_contained(
        boundary: &Boundary,
        layout: &BoxRoot,
        stdin: Stdio,
        stdout: Stdio,
        stderr: Stdio,
        #[cfg(any(
            all(target_os = "macos", feature = "native-filesystem-policy"),
            all(target_os = "linux", feature = "native-filesystem-policy")
        ))]
        registration: Option<crate::run::native_enforcement::Registration>,
    ) -> Result<LaunchedLeaf, BoxError> {
        // The relay's control socket must exist before the trampoline is spawned, because the
        // trampoline sends its listening descriptor over it during containment setup.
        #[cfg(target_os = "linux")]
        let (relay_box_side, relay_child_side) =
            crate::run::netns_relay::NetnsRelay::control_pair()?;

        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let (mut group, mut trampoline) = spawn_registered(
            boundary,
            layout,
            |command| {
                command.stdin(stdin).stdout(stdout).stderr(stderr);
            },
            false,
            #[cfg(target_os = "linux")]
            Some(&relay_child_side),
            #[cfg(any(
                all(target_os = "macos", feature = "native-filesystem-policy"),
                all(target_os = "linux", feature = "native-filesystem-policy")
            ))]
            registration,
        )
        .await?;

        // Start the relay only after the child is spawned: `start_each` blocks until the descriptor
        // arrives, and the descriptor comes from the trampoline. Held until the child exits.
        #[cfg(target_os = "linux")]
        let relays = {
            drop(relay_child_side);
            match crate::run::netns_relay::NetnsRelay::start_each(
                &relay_box_side,
                boundary.served_ports(),
            ) {
                Ok(relays) => relays,
                Err(error) => {
                    // A trampoline that refused its config never sends the descriptor, so its own
                    // refusal, not the missing route, is the failure to report.
                    trampoline.close_setup_writer();
                    let output = group.stop_with_output(OUTPUT_LIMIT).await;
                    if let Ok(Some(stage)) = trampoline.setup_failure() {
                        let stderr = output.map(|output| output.stderr).unwrap_or_default();
                        return Err(TrampolineError::SetupFailed {
                            stage,
                            detail: trampoline_message(&stderr),
                        }
                        .into());
                    }
                    return Err(error);
                }
            }
        };

        Ok(LaunchedLeaf {
            group,
            trampoline,
            #[cfg(target_os = "linux")]
            relays,
        })
    }

    /// Run a host binary in a leaf box, capture its output, and report status and streams.
    ///
    /// The binary runs contained through the trampoline, with the leaf's own environment and — on
    /// Linux — its own netns relay to the parent gateway. A containment setup failure is a
    /// [`TrampolineError::SetupFailed`], not a workload status. Buffered: the streams come back
    /// whole; a long-lived session uses [`spawn_streaming`](Self::spawn_streaming).
    pub(crate) async fn run(
        boundary: Boundary,
        layout: &BoxRoot,
        stdin: Option<std::os::fd::OwnedFd>,
        #[cfg(any(
            all(target_os = "macos", feature = "native-filesystem-policy"),
            all(target_os = "linux", feature = "native-filesystem-policy")
        ))]
        registration: Option<crate::run::native_enforcement::Registration>,
    ) -> Result<CapturedLeaf, BoxError> {
        // Captured, so the bytes come back to the Shell and leave through its own streams. stdin is
        // the read end of the pipe the Shell feeds, or null when the command has none.
        let child_stdin = stdin.map_or_else(Stdio::null, Stdio::from);
        let LaunchedLeaf {
            mut group,
            mut trampoline,
            #[cfg(target_os = "linux")]
                relays: _relays,
        } = Self::launch_contained(
            &boundary,
            layout,
            child_stdin,
            Stdio::piped(),
            Stdio::piped(),
            #[cfg(any(
                all(target_os = "macos", feature = "native-filesystem-policy"),
                all(target_os = "linux", feature = "native-filesystem-policy")
            ))]
            registration,
        )
        .await?;
        // The boundary keeps all launch inputs alive until the child exits.
        trampoline.close_setup_writer();
        let output = group.wait_with_output(OUTPUT_LIMIT).await;
        let termination_result = group.release().await;
        let setup_result = trampoline.setup_failure();

        let output = match output {
            Ok(output) => output,
            Err(error) => {
                let program = boundary.argument_zero().unwrap_or(boundary.executable());
                let ended = past_output_limit(error, program)?;
                termination_result?;
                return Ok(ended);
            }
        };
        termination_result?;
        // A setup failure outranks the status: a refused apply is the trampoline's, not the binary's.
        // Its message names what was refused, so the failure carries it out of the captured stream.
        if let Some(stage) = setup_result? {
            return Err(TrampolineError::SetupFailed {
                stage,
                detail: trampoline_message(&output.stderr),
            }
            .into());
        }
        let _ = &boundary;
        Ok(CapturedLeaf {
            status: captured_status(output.status),
            stdout: output.stdout,
            stderr: output.stderr,
        })
    }

    /// Return live streams after setup completes without a reported executable launch failure.
    pub(crate) async fn spawn_streaming(
        boundary: Boundary,
        layout: &BoxRoot,
        #[cfg(any(
            all(target_os = "macos", feature = "native-filesystem-policy"),
            all(target_os = "linux", feature = "native-filesystem-policy")
        ))]
        registration: Option<crate::run::native_enforcement::Registration>,
    ) -> Result<StreamingLeaf, BoxError> {
        // stderr is piped, not nulled: a containment setup failure must carry the trampoline's own
        // message as `detail`, the same reason the buffered `run` path reports. On success the
        // workload owns stderr for its whole life, so a drain task below discards it — an undrained
        // pipe would block the server once full. stdin and stdout are the JSON-RPC session's, kept
        // live for the server's lifetime.
        let LaunchedLeaf {
            mut group,
            trampoline,
            #[cfg(target_os = "linux")]
            relays,
        } = Self::launch_contained(
            &boundary,
            layout,
            Stdio::piped(),
            Stdio::piped(),
            Stdio::piped(),
            #[cfg(any(
                all(target_os = "macos", feature = "native-filesystem-policy"),
                all(target_os = "linux", feature = "native-filesystem-policy")
            ))]
            registration,
        )
        .await?;

        // The child owns its streams from spawn; take them before confirming setup.
        let stdin = group.child_mut().stdin.take();
        let stdout = group.child_mut().stdout.take();
        let mut stderr = group.child_mut().stderr.take();

        // The reader waits for completed preparation and channel closure, or a reported failure.
        let setup = tokio::task::spawn_blocking(move || {
            let mut trampoline = trampoline;
            trampoline.close_setup_writer();
            trampoline.setup_failure()
        })
        .await
        .map_err(|error| SuperviseError::Control {
            reason: format!("containment setup task failed: {error}"),
        })??;
        if let Some(stage) = setup {
            let _ = group.stop().await;
            // Setup failed before `exec`, so only the trampoline wrote to stderr and its last line
            // names what was refused — a bounded read, because the workload never ran. This is the
            // detail the buffered `run` path reports from its captured stderr.
            let detail = match stderr.as_mut() {
                Some(stderr) => {
                    let mut buffer = Vec::new();
                    let _ = stderr.read_to_end(&mut buffer).await;
                    trampoline_message(&buffer)
                }
                None => None,
            };
            return Err(TrampolineError::SetupFailed { stage, detail }.into());
        }

        // Drain stderr so a running server cannot block on a full pipe.
        if let Some(mut stderr) = stderr {
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut stderr, &mut tokio::io::sink()).await;
            });
        }

        Ok(StreamingLeaf {
            stdin,
            stdout,
            group,
            _boundary: boundary,
            #[cfg(target_os = "linux")]
            _relays: relays,
        })
    }
}

/// A contained MCP server running under its own leaf box, with live stdin/stdout for its JSON-RPC
/// session. The broker adopts it into a `RunningMcpServer` via [`into_parts`](Self::into_parts).
pub(crate) struct StreamingLeaf {
    stdin: Option<tokio::process::ChildStdin>,
    stdout: Option<tokio::process::ChildStdout>,
    group: ProcessGroup,

    /// The assembled boundary, which keeps the containment config descriptor open for the child's
    /// lifetime.
    _boundary: Boundary,

    /// The Linux relays to the parent gateway, held for exactly the server's lifetime.
    #[cfg(target_os = "linux")]
    _relays: Vec<crate::run::netns_relay::NetnsRelay>,
}

/// The live child, its streams, its leader pid, and what must outlive it — everything the broker
/// needs to drive a contained MCP server, with ownership taken from the [`StreamingLeaf`].
pub(crate) struct StreamingLeafParts {
    pub(crate) child: tokio::process::Child,
    pub(crate) stdin: tokio::process::ChildStdin,
    pub(crate) stdout: tokio::process::ChildStdout,
    pub(crate) leader: u32,
    pub(crate) retention: StreamingLeafRetention,
}

/// What a contained MCP server must keep alive while it runs, held by the broker beside the child:
/// the leaf's netns relays (Linux) and its boundary (the open containment-config descriptor). It
/// carries no signalling responsibility — the broker's handle owns the child and its group.
pub(crate) struct StreamingLeafRetention {
    _boundary: Boundary,
    #[cfg(target_os = "linux")]
    _relays: Vec<crate::run::netns_relay::NetnsRelay>,
}

impl StreamingLeaf {
    /// Take the child, its streams, and its leader out for the broker to own, which signals the
    /// group by pid from then on. `None` when the child exposed no live streams or has already gone.
    pub(crate) fn into_parts(mut self) -> Option<StreamingLeafParts> {
        let leader = self.group.child_mut().id()?;
        let stdin = self.stdin.take()?;
        let stdout = self.stdout.take()?;
        // Ownership of the child and its leader moves to the broker, which signals by pid.
        Some(StreamingLeafParts {
            child: self.group.into_child(),
            stdin,
            stdout,
            leader,
            retention: StreamingLeafRetention {
                _boundary: self._boundary,
                #[cfg(target_os = "linux")]
                _relays: self._relays,
            },
        })
    }
}

/// The trampoline's setup diagnostic, including continuation lines.
fn trampoline_message(stderr: &[u8]) -> Option<String> {
    const PREFIX: &str = "strands-box-contain-trampoline: ";
    // Containment's MissingReads caps its reason at 6000 bytes, leaving room for error framing.
    const MAXIMUM_CHARACTERS: usize = 8192;
    let text = String::from_utf8_lossy(stderr);
    let starts: Vec<usize> = text
        .match_indices(PREFIX)
        .filter(|(offset, _)| *offset == 0 || text.as_bytes()[offset - 1] == b'\n')
        .map(|(offset, _)| offset)
        .collect();
    // A supervisor that reads end-of-file after a failed setup can write last, so the setup
    // failure's own message wins over a later trampoline line.
    let setup_failure = |start: &&usize| {
        matches!(
            ::diagnostics::parse(text[**start..].lines().next().unwrap_or_default()),
            ::diagnostics::Line::Message(message)
                if message.code == Some(::diagnostics::Code::H0401)
        )
    };
    let start = starts
        .iter()
        .rev()
        .find(setup_failure)
        .or(starts.last())
        .copied();
    let message = match start {
        // The detail is the text after the trampoline's severity and code, with the indented lines
        // that belong to it.
        Some(start) => {
            let block = &text[start..];
            let line = block.lines().next().unwrap_or_default();
            match ::diagnostics::parse(line) {
                ::diagnostics::Line::Message(message) => {
                    // The message text is the end of its first line.
                    let first = &block[line.len() - message.text.len()..];
                    let end = first
                        .match_indices('\n')
                        .map(|(offset, _)| offset + 1)
                        .find(|next| {
                            first[*next..]
                                .chars()
                                .next()
                                .is_some_and(|c| c != ' ' && c != '\t')
                        })
                        .unwrap_or(first.len());
                    &first[..end]
                }
                _ => &block[PREFIX.len()..],
            }
            .trim()
        }
        None => text
            .lines()
            .rev()
            .find(|line| !line.trim().is_empty())?
            .trim(),
    };
    Some(message.chars().take(MAXIMUM_CHARACTERS).collect())
}

pub(super) fn contained_exit_code(
    status: ExitStatus,
    setup: Result<Option<crate::error::SetupStage>, TrampolineError>,
) -> Result<ExitCode, BoxError> {
    match setup {
        #[cfg(unix)]
        Err(TrampolineError::SetupIncomplete)
            if std::os::unix::process::ExitStatusExt::signal(&status).is_some() => {}
        result => {
            if let Some(stage) = result? {
                return Err(TrampolineError::SetupFailed {
                    stage,
                    detail: None,
                }
                .into());
            }
        }
    }
    Ok(exit_code(status))
}

/// The result of a program that Box ended at the output limit; any other error stays an error.
fn past_output_limit(
    error: std::io::Error,
    program: &std::path::Path,
) -> Result<CapturedLeaf, BoxError> {
    if error.kind() != std::io::ErrorKind::FileTooLarge {
        return Err(SuperviseError::Wait { source: error }.into());
    }
    let name = program.file_name().map_or(program, std::path::Path::new);
    let message = format!(
        "strands-shell: {}: {error} exceeded the {} MiB limit, so Box ended the program\n",
        name.display(),
        OUTPUT_LIMIT / (1024 * 1024),
    );
    Ok(CapturedLeaf {
        status: 128 + libc::SIGXFSZ,
        stdout: Vec::new(),
        stderr: message.into_bytes(),
    })
}

/// A process's exit code, or `128 + signal` when it died from one.
fn captured_status(status: ExitStatus) -> i32 {
    status.code().unwrap_or_else(|| {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt as _;
            status.signal().map_or(128, |signal| 128 + signal)
        }
        #[cfg(not(unix))]
        {
            128
        }
    })
}

/// The signals the box answers for its workload, listened for before the workload exists.
pub(crate) struct Signals {
    restore_default: bool,
    /// The signal that ended the workload; its default action stays after the shutdown.
    #[cfg(unix)]
    stopped_by: Option<libc::c_int>,
    #[cfg(unix)]
    interrupt: tokio::signal::unix::Signal,
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
    /// Absent when the box inherited an ignored `SIGHUP`, as under `nohup`.
    #[cfg(unix)]
    hangup: Option<tokio::signal::unix::Signal>,
    /// Absent when the box inherited an ignored `SIGQUIT`, as from a script's `&`.
    #[cfg(unix)]
    quit: Option<tokio::signal::unix::Signal>,
}

impl Signals {
    pub(crate) fn listen() -> Result<Self, BoxError> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let listen = |kind: SignalKind| {
                signal(kind).map_err(|source| BoxError::from(SuperviseError::Signal { source }))
            };
            let unless_ignored = |kind: SignalKind| {
                (!is_ignored(kind.as_raw_value()))
                    .then(|| listen(kind))
                    .transpose()
            };
            Ok(Self {
                restore_default: true,
                stopped_by: None,
                interrupt: listen(SignalKind::interrupt())?,
                terminate: listen(SignalKind::terminate())?,
                hangup: unless_ignored(SignalKind::hangup())?,
                quit: unless_ignored(SignalKind::quit())?,
            })
        }
        #[cfg(not(unix))]
        {
            Ok(Self {})
        }
    }

    /// Temporarily arm forced interruption for a run that owns its termination signals.
    fn arm_shutdown(&self) -> ShutdownSignals {
        let mut guard = ShutdownSignals::default();
        #[cfg(unix)]
        if self.restore_default {
            let signals = [
                Some(libc::SIGINT),
                Some(libc::SIGTERM),
                self.hangup.as_ref().map(|_| libc::SIGHUP),
                self.quit.as_ref().map(|_| libc::SIGQUIT),
            ];
            for signal in signals.into_iter().flatten() {
                // SAFETY: zeroed storage is a valid action with no flags.
                let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
                action.sa_sigaction = libc::SIG_DFL;
                // SAFETY: action owns initialized storage for the signal mask.
                unsafe { libc::sigemptyset(&mut action.sa_mask) };
                let mut previous = std::mem::MaybeUninit::uninit();
                // SAFETY: a valid signal and action atomically replace and save the old disposition.
                if unsafe { libc::sigaction(signal, &action, previous.as_mut_ptr()) } == 0
                    && self.stopped_by != Some(signal)
                {
                    // SAFETY: a successful sigaction initialized the complete previous action.
                    guard
                        .previous
                        .push((signal, unsafe { previous.assume_init() }));
                }
            }
        }
        guard
    }

    /// Wait for the leader, forwarding `SIGINT` to its group and stopping the group on `SIGTERM`,
    /// `SIGHUP`, or `SIGQUIT`.
    async fn wait_forwarding(&mut self, group: &mut ProcessGroup) -> Result<ExitStatus, BoxError> {
        #[cfg(unix)]
        {
            self.stopped_by = loop {
                tokio::select! {
                    status = group.wait() => return status,
                    received = self.interrupt.recv() => {
                        if received.is_none() {
                            break None;
                        }
                        group.signal(libc::SIGINT)?;
                    }
                    received = self.terminate.recv() => break received.map(|()| libc::SIGTERM),
                    received = delivery(&mut self.hangup) => break received.map(|()| libc::SIGHUP),
                    received = delivery(&mut self.quit) => break received.map(|()| libc::SIGQUIT),
                }
            };
            // `stop` ends the group, so the status is its `SIGTERM` or `SIGKILL` death for each signal.
            match self.stopped_by {
                Some(_) => group.stop().await,
                None => group.wait().await,
            }
        }
        #[cfg(not(unix))]
        {
            group.wait().await
        }
    }
}

/// The next delivery to `listener`, which never comes when there is none.
#[cfg(unix)]
async fn delivery(listener: &mut Option<tokio::signal::unix::Signal>) -> Option<()> {
    match listener {
        Some(listener) => listener.recv().await,
        None => std::future::pending().await,
    }
}

/// Whether this process inherited `signal` as ignored.
#[cfg(unix)]
fn is_ignored(signal: libc::c_int) -> bool {
    // SAFETY: a zeroed `sigaction` is a valid value, and a null new action only reads the current one.
    unsafe {
        let mut current: libc::sigaction = std::mem::zeroed();
        libc::sigaction(signal, std::ptr::null(), &mut current) == 0
            && current.sa_sigaction == libc::SIG_IGN
    }
}

/// The termination signal actions to restore when hosted cleanup finishes or unwinds.
#[derive(Default)]
struct ShutdownSignals {
    #[cfg(unix)]
    previous: Vec<(libc::c_int, libc::sigaction)>,
}

impl Drop for ShutdownSignals {
    fn drop(&mut self) {
        #[cfg(unix)]
        for (signal, action) in &self.previous {
            // SAFETY: each complete action was saved for this signal before cleanup began.
            unsafe { libc::sigaction(*signal, action, std::ptr::null_mut()) };
        }
    }
}

/// The workload's exit code, or `128 + signal` when it died from one.
fn exit_code(status: ExitStatus) -> ExitCode {
    let value = if let Some(code) = status.code().and_then(|code| u8::try_from(code).ok()) {
        code
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt as _;
            status
                .signal()
                .and_then(|signal| u8::try_from(128 + signal).ok())
                .unwrap_or(255)
        }
        #[cfg(not(unix))]
        {
            1
        }
    };
    ExitCode::from(value)
}

/// The callers the ingress relay holds at once: an eighth of this process's raised descriptor limit,
/// so each caller's relay and egress descriptors leave the rest of the box room.
fn ingress_connection_limit() -> usize {
    let Some(limit) = crate::run::descriptor_limit::raise() else {
        return INGRESS_CONNECTION_FLOOR;
    };
    connection_limit_for(limit)
}

fn connection_limit_for(descriptor_limit: u64) -> usize {
    usize::try_from(descriptor_limit / 8)
        .unwrap_or(INGRESS_CONNECTION_CEILING)
        .clamp(INGRESS_CONNECTION_FLOOR, INGRESS_CONNECTION_CEILING)
}

/// The fewest callers the ingress relay holds at once, however low the descriptor limit.
const INGRESS_CONNECTION_FLOOR: usize = 16;
/// The most callers the ingress relay holds at once, however high the descriptor limit.
const INGRESS_CONNECTION_CEILING: usize = 10_000;

/// Refuse the run when another process already listens on the agent's port: on macOS the port is on
/// the host's loopback, so the relay would carry callers to that process.
#[cfg(target_os = "macos")]
fn refuse_a_held_workload_port(port: u16) -> Result<(), BoxError> {
    let address = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
    if std::net::TcpStream::connect_timeout(&address, std::time::Duration::from_millis(200)).is_ok()
    {
        return Err(crate::error::SuperviseError::Ingress {
            reason: format!(
                "the agent's port {port} already has a listener at {address}; another process \
                 holds it, so the ingress relay would reach that process and not the agent"
            ),
        }
        .into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::SetupStage;
    use crate::test_support::{HELD_GROUP, SIGNALS, process_exists, processes_exit, wait_for_pids};
    use std::os::unix::process::ExitStatusExt as _;

    /// **The relay holds an eighth of the descriptor limit in callers**, within its floor and
    /// ceiling.
    #[test]
    fn the_ingress_connection_limit_is_an_eighth_of_the_descriptor_limit() {
        assert_eq!(connection_limit_for(1_024), 128);
        assert_eq!(connection_limit_for(10_240), 1_280);
        assert_eq!(connection_limit_for(64), INGRESS_CONNECTION_FLOOR);
        assert_eq!(connection_limit_for(1_048_576), INGRESS_CONNECTION_CEILING);
    }

    /// **A leaf setup failure carries the trampoline's message**, which names the binary and the
    /// library the view could not resolve, rather than the stage alone.
    #[test]
    fn a_leaf_setup_failure_carries_the_trampolines_message() {
        let stderr = b"strands-box: [tool.cargo] runs /usr/bin/app\n\
            strands-box-contain-trampoline: containment apply failed: '/usr/bin/app' needs the \
            shared library 'libnope.so.1', which is not in its DT_RUNPATH\n";
        let detail = trampoline_message(stderr).expect("the trampoline wrote a line");
        assert!(
            detail.starts_with("containment apply failed: '/usr/bin/app' needs the shared library"),
            "{detail}"
        );
        let error: BoxError = TrampolineError::SetupFailed {
            stage: SetupStage::Apply,
            detail: Some(detail),
        }
        .into();
        let text = error.to_string();
        assert!(
            text.contains("libnope.so.1") && text.contains("/usr/bin/app"),
            "the failure names the library and the binary: {text}"
        );
        assert!(trampoline_message(b"").is_none());
        let coded = b"strands-box: note[B0201]: [tool.cargo] runs /usr/bin/app\n\
            strands-box-contain-trampoline: error[H0401]: containment apply failed: '/usr/bin/app' \
            needs the shared library 'libnope.so.1'\n";
        assert_eq!(
            trampoline_message(coded).as_deref(),
            Some(
                "containment apply failed: '/usr/bin/app' needs the shared library 'libnope.so.1'"
            ),
            "the detail leaves out the trampoline's severity and code"
        );
    }

    /// **A setup failure keeps its reason when the query supervisor writes after it.**
    #[test]
    fn a_setup_failure_wins_over_a_later_supervisor_line() {
        use ::diagnostics::{Code, Kind, Source, text};
        let setup = text(
            Source::ContainTrampoline,
            Kind::Coded(Code::H0401),
            format_args!(
                "apply failed: 2 dependencies lack read access\nDependency: /vendor/codec"
            ),
        );
        let supervisor = text(
            Source::ContainTrampoline,
            Kind::Coded(Code::H0502),
            format_args!("filesystem query supervisor failed: unexpected end of file"),
        );
        for stderr in [
            format!("{setup}{supervisor}"),
            format!("{supervisor}{setup}"),
        ] {
            assert_eq!(
                trampoline_message(stderr.as_bytes()).as_deref(),
                Some("apply failed: 2 dependencies lack read access\n  Dependency: /vendor/codec"),
                "{stderr}"
            );
        }
        assert_eq!(
            trampoline_message(supervisor.as_bytes()).as_deref(),
            Some("filesystem query supervisor failed: unexpected end of file"),
            "with no setup failure the last trampoline line is the reason"
        );
    }

    #[test]
    fn a_startup_failure_preserves_grouped_reads_and_additive_guidance() {
        let stderr = b"earlier log\nstrands-box-contain-trampoline: containment apply failed: 2 dependencies lack read access\nDependency: /vendor/codec\nDependency: /vendor/storage\nKeep existing filesystem entries. Append these paths to read_file\nNo configuration files changed.\n";
        let detail = trampoline_message(stderr).unwrap();
        for required in [
            "/vendor/codec",
            "/vendor/storage",
            "Keep existing",
            "read_file",
            "No configuration files changed.",
        ] {
            assert!(detail.contains(required), "{detail}");
        }
        assert!(!detail.contains("earlier log"));
    }

    #[test]
    fn a_maximum_missing_read_reason_keeps_its_final_guidance() {
        // This fixture reaches MissingReads::require_complete's 6000-byte reason limit.
        let mut reason = "2 dependencies lack read access\nDependency: /vendor/界\nDependency: /vendor/storage\nRequested by: /project/".to_owned();
        let guidance = "\nKeep existing filesystem entries. Append these paths to read_file\nNo configuration files changed.";
        reason.push_str(&"x".repeat(6000 - reason.len() - guidance.len()));
        reason.push_str(guidance);
        let error = containment::ContainmentError::ApplyFailed {
            backend: "seatbelt".to_owned(),
            reason,
        };
        let expected = format!("containment apply failed: {error}");
        let stderr = format!("earlier log\nstrands-box-contain-trampoline: {expected}\n");
        let detail = trampoline_message(stderr.as_bytes()).unwrap();
        assert_eq!(detail, expected);
        assert!(detail.ends_with("No configuration files changed."));
    }

    #[test]
    fn a_normal_exit_reports_its_own_code() {
        assert_eq!(
            format!("{:?}", exit_code(ExitStatus::from_raw(7 << 8))),
            format!("{:?}", ExitCode::from(7))
        );
    }

    /// A signalled workload reports `128 + signal`, the shell convention, so a
    /// caller can tell a crash from a nonzero exit.
    #[test]
    fn a_signalled_exit_reports_128_plus_the_signal() {
        assert_eq!(
            format!("{:?}", exit_code(ExitStatus::from_raw(libc::SIGINT))),
            format!("{:?}", ExitCode::from(128 + libc::SIGINT as u8))
        );
    }

    #[test]
    fn incomplete_agent_setup_preserves_signal_exit_codes() {
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGKILL] {
            let status = ExitStatus::from_raw(signal);
            let result = contained_exit_code(status, Err(TrampolineError::SetupIncomplete));
            assert_eq!(
                format!("{:?}", result.unwrap()),
                format!("{:?}", exit_code(status))
            );
        }
        for code in [0, 1, 127] {
            assert!(
                contained_exit_code(
                    ExitStatus::from_raw(code << 8),
                    Err(TrampolineError::SetupIncomplete),
                )
                .is_err()
            );
        }
    }

    #[test]
    fn an_agent_signal_does_not_hide_reported_or_malformed_setup() {
        let status = ExitStatus::from_raw(libc::SIGTERM);
        assert!(contained_exit_code(status, Ok(Some(SetupStage::Apply))).is_err());
        assert!(
            contained_exit_code(
                status,
                Err(TrampolineError::StatusProtocol {
                    reason: "unknown marker".into(),
                })
            )
            .is_err()
        );
    }

    #[test]
    fn a_signalled_leaf_reports_128_plus_the_signal() {
        assert_eq!(captured_status(ExitStatus::from_raw(7 << 8)), 7);
        assert_eq!(
            captured_status(ExitStatus::from_raw(libc::SIGKILL)),
            128 + libc::SIGKILL
        );
    }

    /// Signalling a group that has already gone is not an error: the workload
    /// exiting before the box signals it is the normal case, not a fault.
    #[tokio::test]
    async fn signalling_a_departed_group_succeeds() {
        let group = departed_group().await;

        assert!(
            group.signal(libc::SIGINT).is_ok(),
            "ESRCH must not be an error"
        );
    }

    /// A pid that cannot be a process group is refused rather than signalled.
    #[tokio::test]
    async fn an_out_of_range_process_id_is_refused() {
        let mut group = departed_group().await;
        group.leader = u32::MAX;

        let error = group
            .signal(libc::SIGINT)
            .expect_err("a pid that overflows pid_t must be refused");
        assert!(error.to_string().contains("process control"), "{error}");
    }

    /// Terminating twice is idempotent, so `Drop` after an explicit terminate
    /// cannot report a spurious failure.
    #[tokio::test]
    async fn terminating_twice_is_idempotent() {
        let mut group = departed_group().await;

        assert!(group.terminate().is_ok());
        assert!(group.terminate().is_ok());
    }

    /// A group whose leader has already exited and been reaped.
    async fn departed_group() -> ProcessGroup {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "exit 0"]);
        let mut group = ProcessGroup::spawn(command).await.expect("spawn");
        group.wait().await.expect("the leader exits");
        group
    }

    /// A leader and one descendant that both ignore `SIGTERM`, with their pids in `path`.
    async fn group_ignoring_sigterm(path: &std::path::Path) -> (ProcessGroup, Vec<libc::pid_t>) {
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg(HELD_GROUP)
            .arg("group")
            .arg(path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let group = ProcessGroup::spawn(command).await.expect("spawn");
        let pids = wait_for_pids(path, 2)
            .await
            .expect("the group writes both pids");
        (group, pids)
    }

    /// **An inherited ignored `SIGHUP` or `SIGQUIT` stays ignored.** A box started under `nohup`, or by
    /// a script's `&`, must not stop its workload on the signal its parent told it to ignore, so no
    /// listener is installed.
    #[tokio::test]
    async fn an_inherited_ignored_signal_installs_no_listener() {
        let _signals = SIGNALS.lock().await;
        let ignored = [libc::SIGHUP, libc::SIGQUIT];
        // SAFETY: a zeroed `sigaction` is a valid value; the previous disposition is saved and
        // restored before the lock drops.
        let previous = ignored.map(|signal| unsafe {
            let mut previous: libc::sigaction = std::mem::zeroed();
            assert_eq!(libc::sigaction(signal, std::ptr::null(), &mut previous), 0);
            libc::signal(signal, libc::SIG_IGN);
            previous
        });

        let listening = Signals::listen();

        for (signal, previous) in ignored.into_iter().zip(&previous) {
            // SAFETY: restoring the disposition read above.
            unsafe { libc::sigaction(signal, previous, std::ptr::null_mut()) };
        }
        let signals = listening.expect("the box listens");
        assert!(
            signals.hangup.is_none(),
            "an ignored SIGHUP gets no listener"
        );
        assert!(
            signals.quit.is_none(),
            "an ignored SIGQUIT gets no listener"
        );
    }

    #[tokio::test]
    async fn teardown_respects_signal_ownership_and_ignored_hangup() {
        const CHILD: &str = "STRANDS_BOX_TEST_TEARDOWN_SIGNALS";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "run::contain::supervise::tests::teardown_respects_signal_ownership_and_ignored_hangup",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .expect("run the signal-disposition control in a subprocess");
            assert!(output.status.success(), "{output:?}");
            assert!(
                String::from_utf8_lossy(&output.stdout)
                    .contains("teardown signal controls completed"),
                "the subprocess must execute the control: {output:?}"
            );
            return;
        }
        let _signals = SIGNALS.lock().await;
        let read_action = |signal| {
            // SAFETY: initialized storage and a null action only read the signal disposition.
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            assert_eq!(
                unsafe { libc::sigaction(signal, std::ptr::null(), &mut action) },
                0
            );
            action
        };
        let assert_action = |actual: &libc::sigaction, expected: &libc::sigaction| {
            assert_eq!(actual.sa_sigaction, expected.sa_sigaction);
            assert_eq!(actual.sa_flags, expected.sa_flags);
            for signal in [
                libc::SIGINT,
                libc::SIGTERM,
                libc::SIGHUP,
                libc::SIGUSR1,
                libc::SIGUSR2,
            ] {
                // SAFETY: both masks came from successful sigaction calls.
                assert_eq!(
                    unsafe { libc::sigismember(&actual.sa_mask, signal) },
                    unsafe { libc::sigismember(&expected.sa_mask, signal) }
                );
            }
        };
        for (restore_default, has_hangup) in
            [(true, true), (true, false), (false, true), (false, false)]
        {
            let mut signals = Signals::listen().unwrap();
            signals.restore_default = restore_default;
            signals.hangup = has_hangup.then(|| {
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).unwrap()
            });
            let watched = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];
            let previous = watched.map(read_action);
            for signal in watched {
                // SAFETY: initialized action storage is filled before installing it for a valid signal.
                let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
                action.sa_sigaction = libc::SIG_IGN;
                action.sa_flags = libc::SA_RESTART;
                unsafe {
                    assert_eq!(libc::sigemptyset(&mut action.sa_mask), 0);
                    assert_eq!(libc::sigaddset(&mut action.sa_mask, libc::SIGUSR1), 0);
                    assert_eq!(libc::sigaddset(&mut action.sa_mask, libc::SIGUSR2), 0);
                    assert_eq!(libc::sigaction(signal, &action, std::ptr::null_mut()), 0);
                }
            }
            let expected = watched.map(read_action);
            let observed = {
                let _shutdown_signals = signals.arm_shutdown();
                watched.map(read_action)
            };
            let restored = watched.map(read_action);
            let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _shutdown_signals = signals.arm_shutdown();
                std::panic::resume_unwind(Box::new(()));
            }));
            let restored_after_unwind = watched.map(read_action);
            for (signal, action) in watched.into_iter().zip(&previous) {
                // SAFETY: restore the action saved for this signal in the isolated subprocess.
                assert_eq!(
                    unsafe { libc::sigaction(signal, action, std::ptr::null_mut()) },
                    0
                );
            }
            assert!(unwound.is_err());
            for (index, signal) in watched.into_iter().enumerate() {
                let armed = restore_default && (signal != libc::SIGHUP || has_hangup);
                assert_eq!(
                    observed[index].sa_sigaction,
                    if armed { libc::SIG_DFL } else { libc::SIG_IGN },
                    "signal={signal}, restore_default={restore_default}, has_hangup={has_hangup}"
                );
                if !armed {
                    assert_action(&observed[index], &expected[index]);
                }
                assert_action(&restored[index], &expected[index]);
                assert_action(&restored_after_unwind[index], &expected[index]);
            }
        }
        println!("teardown signal controls completed");
    }

    #[tokio::test]
    async fn a_supplied_terminal_becomes_the_workloads_controlling_terminal() {
        use std::os::fd::{AsRawFd, FromRawFd};

        let (mut master, mut slave) = (-1, -1);
        // SAFETY: openpty writes two descriptors; null options select the defaults.
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0
        );
        // SAFETY: openpty returned two owned descriptors.
        let (master, slave) = unsafe {
            (
                std::fs::File::from_raw_fd(master),
                std::fs::File::from_raw_fd(slave),
            )
        };
        for descriptor in [&master, &slave] {
            // SAFETY: fcntl changes flags on these owned, open descriptors.
            assert_ne!(
                unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) },
                -1
            );
        }
        let mut command = Command::new("/bin/sleep");
        command
            .env_clear()
            .arg("60")
            .stdin(slave.try_clone().unwrap())
            .stdout(slave.try_clone().unwrap())
            .stderr(slave);
        let mut group = ProcessGroup::spawn_with_terminal(command, true)
            .await
            .unwrap();
        let leader = group.leader_pid().unwrap();
        // SAFETY: the child is alive and the owned PTY master stays open.
        unsafe {
            assert_eq!(libc::getsid(leader), leader);
            assert_eq!(libc::tcgetpgrp(master.as_raw_fd()), leader);
        }
        let status = tokio::time::timeout(Duration::from_secs(5), group.stop())
            .await
            .expect("terminal workload stops")
            .unwrap();
        assert!(!status.success(), "{status}");
    }

    #[tokio::test]
    async fn only_a_run_that_owns_its_signals_keeps_the_default_action_of_the_one_that_ended_it() {
        let _signals = SIGNALS.lock().await;
        let mut signals = Signals::listen().unwrap();
        for (signal, owned) in [
            (libc::SIGTERM, false),
            (libc::SIGHUP, false),
            (libc::SIGQUIT, false),
            (libc::SIGTERM, true),
            (libc::SIGHUP, true),
            (libc::SIGQUIT, true),
        ] {
            // `nohup` takes one listener away, and a script's `&` the other.
            if signal == libc::SIGHUP && signals.hangup.is_none()
                || signal == libc::SIGQUIT && signals.quit.is_none()
            {
                continue;
            }
            signals.restore_default = owned;
            // SAFETY: initialized sigaction storage and a null action only read the disposition.
            let mut before: libc::sigaction = unsafe { std::mem::zeroed() };
            assert_eq!(
                unsafe { libc::sigaction(signal, std::ptr::null(), &mut before) },
                0
            );
            let mut command = Command::new("/bin/sleep");
            command.arg("60");
            let mut group = ProcessGroup::spawn(command).await.unwrap();
            // SAFETY: the listener above holds this signal's action, which only queues the signal.
            assert_eq!(unsafe { libc::raise(signal) }, 0);
            let result =
                tokio::time::timeout(Duration::from_secs(5), signals.wait_forwarding(&mut group))
                    .await;
            drop(signals.arm_shutdown());
            // SAFETY: read the resulting disposition, then restore the saved action before assertions.
            let mut after: libc::sigaction = unsafe { std::mem::zeroed() };
            unsafe {
                assert_eq!(libc::sigaction(signal, std::ptr::null(), &mut after), 0);
                assert_eq!(libc::sigaction(signal, &before, std::ptr::null_mut()), 0);
            }
            assert!(!result.expect("shutdown is bounded").unwrap().success());
            let kept = if owned {
                libc::SIG_DFL
            } else {
                before.sa_sigaction
            };
            assert_eq!(after.sa_sigaction, kept, "signal={signal}, owned={owned}");
        }
    }

    /// `stop` ends a group that ignores `SIGTERM`: the bounded wait runs out and `SIGKILL` follows,
    /// so the leader and its descendant are both gone when it returns.
    #[tokio::test]
    async fn stopping_a_group_that_ignores_sigterm_kills_every_member() {
        let directory = tempfile::tempdir().expect("a directory");
        let (mut group, pids) = group_ignoring_sigterm(&directory.path().join("pids")).await;

        let started = std::time::Instant::now();
        let status = tokio::time::timeout(Duration::from_secs(10), group.stop())
            .await
            .expect("stop is bounded")
            .expect("stop reaps the leader");

        assert!(!status.success(), "the leader was killed: {status:?}");
        assert!(
            processes_exit(&pids).await,
            "leader and descendant must be gone: {pids:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "the grace is bounded: {:?}",
            started.elapsed()
        );
    }

    /// Dropping the group, which is what a `?` return after spawn does, ends every member.
    #[tokio::test]
    async fn dropping_a_group_ends_every_member() {
        let directory = tempfile::tempdir().expect("a directory");
        let (group, pids) = group_ignoring_sigterm(&directory.path().join("pids")).await;

        drop(group);

        assert!(
            processes_exit(&pids).await,
            "leader and descendant must be gone: {pids:?}"
        );
    }

    #[tokio::test]
    async fn captured_exit_stops_descendants_that_hold_the_output_open() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("pids");
        let mut command = Command::new("/bin/sh");
        command
            .args([
                "-c",
                r#"trap '' TERM; sleep 3600 & printf '%s %s' "$$" "$!" > "$1"; printf 'done'; exit 7"#,
                "group",
            ])
            .arg(&path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut group = ProcessGroup::spawn(command).await.expect("spawn");
        let pids = wait_for_pids(&path, 2).await.expect("both pids");
        let result =
            tokio::time::timeout(Duration::from_secs(4), group.wait_with_output(OUTPUT_LIMIT))
                .await;
        drop(group);
        assert!(processes_exit(&pids).await, "all children stop: {pids:?}");
        let output = result
            .expect("capture finishes after the leader exits")
            .expect("output");
        assert_eq!(output.status.code(), Some(7));
        assert_eq!(output.stdout, b"done");
    }

    #[tokio::test]
    async fn captured_output_at_the_limit_returns_whole() {
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", "printf %04096d 0; printf %04096d 0 >&2"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut group = ProcessGroup::spawn(command).await.expect("spawn");
        let output = tokio::time::timeout(Duration::from_secs(10), group.wait_with_output(4096))
            .await
            .expect("capture is bounded")
            .expect("output at the limit is accepted");
        assert!(output.status.success(), "{:?}", output.status);
        assert_eq!((output.stdout.len(), output.stderr.len()), (4096, 4096));
    }

    /// The program never stops writing, and it and its descendant ignore `SIGTERM` and `SIGPIPE`.
    #[tokio::test]
    async fn captured_output_past_the_limit_ends_every_member() {
        for (stream, redirect) in [("stdout", ""), ("stderr", ">&2")] {
            let directory = tempfile::tempdir().expect("a directory");
            let path = directory.path().join("pids");
            let mut command = Command::new("/bin/sh");
            command
                .arg("-c")
                .arg(format!(
                    r#"trap '' TERM PIPE; sleep 3600 & printf '%s %s' "$$" "$!" > "$1"; while :; do echo more; done {redirect}"#
                ))
                .arg("group")
                .arg(&path)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut group = ProcessGroup::spawn(command).await.expect("spawn");
            let pids = wait_for_pids(&path, 2).await.expect("both pids");
            let error = tokio::time::timeout(Duration::from_secs(4), group.wait_with_output(4096))
                .await
                .expect("the program is ended promptly")
                .expect_err("output past the limit fails");
            assert!(!process_exists(pids[0]), "the program is reaped first");
            // Checked while `group` is held, so its drop is not what ended them.
            assert!(processes_exit(&pids).await, "all children stop: {pids:?}");
            assert_eq!(error.kind(), std::io::ErrorKind::FileTooLarge);
            assert_eq!(error.to_string(), stream);
            drop(group);
        }
    }

    #[tokio::test]
    async fn a_failed_stop_past_the_limit_is_not_the_limit_error() {
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", "while :; do echo more; done"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut group = ProcessGroup::spawn(command).await.expect("spawn");
        // Not a valid process id, so every group signal fails before `kill`.
        group.leader = u32::MAX;
        let error = tokio::time::timeout(Duration::from_secs(5), group.wait_with_output(4096))
            .await
            .expect("the wait is bounded")
            .expect_err("a failed stop is an error");
        assert_ne!(error.kind(), std::io::ErrorKind::FileTooLarge, "{error}");
    }

    #[test]
    fn only_an_error_of_the_output_limit_becomes_a_status() {
        use std::io::{Error, ErrorKind};
        let program = std::path::Path::new("/bin/tool");
        let ended = past_output_limit(Error::new(ErrorKind::FileTooLarge, "stderr"), program)
            .unwrap_or_else(|error| panic!("the limit is not an error: {error}"));
        assert_eq!(ended.status, 153);
        assert!(ended.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&ended.stderr),
            "strands-shell: tool: stderr exceeded the 64 MiB limit, so Box ended the program\n"
        );
        assert!(past_output_limit(Error::other("read failed"), program).is_err());
    }

    #[tokio::test]
    async fn stopping_a_program_cuts_its_output_without_an_error() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("pids");
        let mut command = Command::new("/bin/sh");
        command
            .args([
                "-c",
                r#"printf %08192d 0; printf %08192d 0 >&2; printf %s "$$" > "$1"; exec sleep 3600"#,
                "program",
            ])
            .arg(&path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut group = ProcessGroup::spawn(command).await.expect("spawn");
        wait_for_pids(&path, 1)
            .await
            .expect("the output is written");
        let output = tokio::time::timeout(Duration::from_secs(4), group.stop_with_output(4096))
            .await
            .expect("stop is bounded")
            .expect("output past the limit is not an error");
        assert_eq!((output.stdout.len(), output.stderr.len()), (4096, 4096));
    }

    #[tokio::test]
    async fn cancelling_a_captured_wait_ends_every_member() {
        let directory = tempfile::tempdir().expect("a directory");
        let (mut group, pids) = group_ignoring_sigterm(&directory.path().join("pids")).await;
        let (started, waiting) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            started.send(()).expect("waiting receiver");
            group.wait_with_output(OUTPUT_LIMIT).await
        });
        waiting.await.expect("capture starts");
        task.abort();
        assert!(task.await.expect_err("cancelled task").is_cancelled());
        assert!(processes_exit(&pids).await, "all children stop: {pids:?}");
    }

    #[tokio::test]
    async fn a_captured_wait_timeout_ends_every_member() {
        let directory = tempfile::tempdir().expect("a directory");
        let (mut group, pids) = group_ignoring_sigterm(&directory.path().join("pids")).await;
        let result = tokio::time::timeout(Duration::from_millis(20), async move {
            group.wait_with_output(OUTPUT_LIMIT).await
        })
        .await;
        assert!(result.is_err(), "the workload outlives the timeout");
        assert!(processes_exit(&pids).await, "all children stop: {pids:?}");
    }
}
