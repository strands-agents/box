//! The agent's own server: `box run` gives it a loopback port, and `box __own-server` starts it,
//! then its client, as one unit inside the agent's sandbox.
//!
//! | Part | Where it runs |
//! |---|---|
//! | [`give_the_agent_its_own_server`] | `box run`: picks the port and wraps the agent's command |
//! | [`launch`] | the agent's sandbox, as the agent's command: the server, then the client |
//! | [`Request::run_from_a_copy`] | the agent's sandbox on macOS: a command that starts the server itself, such as OpenCode's `acp`, asks for port 0, which no grant can name there |

use std::cell::Cell;
use std::ffi::{OsStr, OsString};
use std::io::{BufRead as _, ErrorKind, IsTerminal as _, Read as _, Write as _};
use std::net::{Ipv4Addr, Shutdown, TcpStream, UdpSocket};
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::path::Path;
use std::process::{
    Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitCode, ExitStatus, Stdio,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine as _;
use nix::libc;
use strands_box_cli_profile::own_server::OwnServer;
use strands_box_cli_profile::profile::Process;

use crate::error::Error;
use crate::files::io_error;

/// The hidden `box` verb that starts the agent's own server and then its client.
pub const VERB: &str = "__own-server";

/// How long the server has to name its URL.
const READY_LIMIT: Duration = Duration::from_secs(60);

/// How long the server has to stop once its client is gone, and again after `SIGTERM`.
const STOP_LIMIT: Duration = Duration::from_secs(3);

/// How long the agent and its server have to stop after a stop signal, whenever it arrives. Box Core
/// kills the launcher a second after the signal, and on macOS nothing else kills the server then.
const STOPPED_LIMIT: Duration = Duration::from_millis(900);

/// How long the client has to stop on a signal before its server gets the signal too.
const CLIENT_FIRST: Duration = Duration::from_millis(500);

/// How long the launcher's last connection may take to open. It is on the loopback, and a stop signal
/// waits for it.
const CONNECT_LIMIT: Duration = Duration::from_millis(50);

/// How long the server has to close the launcher's last connection.
const LAST_CONNECTION_LIMIT: Duration = Duration::from_millis(400);

/// How often the launcher looks for the box that started it.
const BOX_CHECK: Duration = Duration::from_secs(1);

/// The longest first line the server may print; a longer one names no URL.
const READY_LINE_LIMIT: u64 = 4096;

/// How much of the server's last standard error the launcher keeps, to print when the server fails.
const LAST_ERRORS: usize = 16 * 1024;

/// Shows the cursor and leaves the alternate screen, for an agent that was killed on it. The cursor
/// is saved first, because a terminal restores it even when it is on its first screen already.
const LEAVE_FULL_SCREEN: &str = "\x1b7\x1b[?25h\x1b[?1049l";

/// The password's length in random bytes, as OpenCode makes its own.
const PASSWORD_BYTES: usize = 32;

/// The exit code when the server named another address, or none.
const NOT_READY: u8 = 3;

/// The exit code when the server exited while its client ran.
const SERVER_GONE: u8 = 4;

/// The ports that `box run` gives an agent's own server: below the ports that macOS and Linux give
/// outgoing connections by default, so that on macOS no connection takes the port before Box Core
/// holds it.
const OWN_PORTS: std::ops::RangeInclusive<u16> = 20000..=32767;

// --- box run: the port and the wrapped command ---

/// Give the agent its own server for one run: the loopback `port`, which Box Core grants the agent
/// alone, and the agent's command wrapped in `box __own-server`, which may run the agent's program.
pub(crate) fn give_the_agent_its_own_server(
    agent: &mut Process,
    own: &OwnServer,
    executable: &Path,
    port: u16,
) -> Result<(), Error> {
    let executable = executable
        .to_str()
        .ok_or_else(|| Error::NotUtf8 {
            path: executable.to_path_buf(),
        })?
        .to_string();
    let mut command = vec![
        executable,
        VERB.to_string(),
        "--port".into(),
        port.to_string(),
        "--port-flag".into(),
        own.port_flag.clone(),
        "--ready-key".into(),
        own.ready_key.clone(),
        "--client-flag".into(),
        own.client_flag.clone(),
        "--password-variable".into(),
        own.password_variable.clone(),
        // Box Core adds the run's arguments after this command, so only the launcher sees them.
        "--direct-commands".into(),
        written(&own.direct_commands),
        "--starts-its-own".into(),
        written(&own.starts_its_own),
        "--server-arguments".into(),
        own.arguments.len().to_string(),
    ];
    command.extend(own.arguments.iter().cloned());
    // Box Core lets the agent run the first program of its command, which is `box` from here on. A
    // bare name is no path that `exec` can hold.
    if let Some(program) = agent.command.first()
        && program.contains('/')
        && !agent.filesystem.exec.contains(program)
    {
        agent.filesystem.exec.push(program.clone());
    }
    command.append(&mut agent.command);
    agent.command = command;
    agent.loopback_ports = vec![port];
    Ok(())
}

/// `commands` as one argument, which [`Request::parse`] splits again.
fn written(commands: &[Vec<String>]) -> String {
    let words: Vec<String> = commands.iter().map(|words| words.join(" ")).collect();
    words.join(",")
}

/// The port of an own server for the profile file `profile` in the folder `workspace`, and the run's
/// claim on it: the same port on each run, because an agent keeps state by its server's address, as
/// OpenCode keeps its tabs. When another run or a socket of this host uses it now, the next port of
/// the pair's own order.
pub(crate) fn port_for(profile: &Path, workspace: &Path) -> Result<(u16, UdpSocket), Error> {
    let picked = |source| io_error("pick a port on", Path::new("127.0.0.1"), source);
    for attempt in 0..100 {
        let port = candidate(profile, workspace, attempt);
        if let Some(claim) = claim(port).map_err(picked)?
            && unused_on_every_ipv4_address(port).map_err(picked)?
        {
            return Ok((port, claim));
        }
    }
    Err(picked(std::io::Error::from(std::io::ErrorKind::AddrInUse)))
}

/// The claim of one run on `port` while it is open, or `None` while another run has it: a UDP socket
/// of the same number, which no TCP bind conflicts with. Box Core holds the port only once the agent
/// starts, so without it two runs that start together pick one port, and the second fails.
fn claim(port: u16) -> std::io::Result<Option<UdpSocket>> {
    match UdpSocket::bind((Ipv4Addr::LOCALHOST, port)) {
        Ok(claim) => Ok(Some(claim)),
        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => Ok(None),
        Err(error) => Err(error),
    }
}

/// The port of [`OWN_PORTS`] that `profile` and `workspace` try after `attempt` others.
fn candidate(profile: &Path, workspace: &Path, attempt: u32) -> u16 {
    use sha2::{Digest as _, Sha256};
    use std::os::unix::ffi::OsStrExt as _;
    let mut hasher = Sha256::new();
    for path in [profile, workspace] {
        hasher.update(path.as_os_str().as_bytes());
        // No path holds a NUL, so no other pair of paths gives the same bytes.
        hasher.update([0]);
    }
    hasher.update(attempt.to_be_bytes());
    let digest = hasher.finalize();
    let draw = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    let span = u32::from(OWN_PORTS.end() - OWN_PORTS.start()) + 1;
    OWN_PORTS.start() + u16::try_from(draw % span).expect("within the span")
}

/// Whether a TCP bind of `0.0.0.0:<port>` works with no reuse option, which conflicts with each
/// socket that an IPv4 caller could reach on the port or that a connection was opened from: at any
/// address, dual-stack IPv6 included, and for as long as the kernel keeps a closed connection.
fn unused_on_every_ipv4_address(port: u16) -> std::io::Result<bool> {
    use std::os::fd::{FromRawFd as _, OwnedFd};
    // SAFETY: a new descriptor, owned at once and closed when this function returns.
    let socket = unsafe {
        let descriptor = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        if descriptor < 0 {
            return Err(std::io::Error::last_os_error());
        }
        OwnedFd::from_raw_fd(descriptor)
    };
    // SAFETY: `socket` is open for the call. A child must not keep the port bound.
    if unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the address, zeroed for `0.0.0.0`, is complete before `bind` reads its whole length,
    // and the socket is open for the call. The standard library's bind would set `SO_REUSEADDR`.
    let bound = unsafe {
        let mut address: libc::sockaddr_in = std::mem::zeroed();
        address.sin_family = libc::AF_INET as libc::sa_family_t;
        address.sin_port = port.to_be();
        libc::bind(
            socket.as_raw_fd(),
            (&raw const address).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if bound == 0 {
        return Ok(true);
    }
    let error = std::io::Error::last_os_error();
    match error.kind() {
        std::io::ErrorKind::AddrInUse => Ok(false),
        _ => Err(error),
    }
}

// --- in the agent's sandbox: the server, then the client ---

/// Run the agent's own server, then its client, from the arguments after `box __own-server`, and
/// exit as the client exits.
///
/// The client starts only after the server's first line names `127.0.0.1:<port>`. When the client
/// exits, the server's standard input closes, which ends it. When the server exits first, the
/// client ends at once, before it calls the port again.
pub fn launch(arguments: Vec<OsString>) -> ExitCode {
    // The kernel starts a stand-in with its path first; `box run` writes a flag there.
    if let Some((stand_in, given)) = arguments.split_first()
        && Path::new(stand_in).is_absolute()
    {
        eprintln!("box: {}", run_in_its_place(Path::new(stand_in), given));
        return ExitCode::from(1);
    }
    let request = match Request::parse(arguments) {
        Ok(request) => request,
        Err(reason) => {
            eprintln!("box: {VERB}: {reason}");
            return ExitCode::from(2);
        }
    };
    match request.run() {
        Ok(code) => code,
        Err(reason) => {
            eprintln!("box: {reason}");
            ExitCode::from(1)
        }
    }
}

/// What `box run` asked `box __own-server` to start.
#[derive(Debug, PartialEq)]
struct Request {
    port: u16,
    port_flag: OsString,
    ready_key: String,
    client_flag: OsString,
    password_variable: OsString,
    /// The agent's commands that call no server, each as its words.
    direct_commands: Vec<Vec<OsString>>,
    /// The agent's commands that start the server themselves.
    starts_its_own: Vec<Vec<OsString>>,
    server_arguments: Vec<OsString>,
    /// The agent's command: its program, which is also the server's, and its arguments.
    client: Vec<OsString>,
}

impl Request {
    /// The request in `arguments`, in the one order that [`give_the_agent_its_own_server`] writes.
    fn parse(arguments: Vec<OsString>) -> Result<Self, String> {
        let mut arguments = arguments.into_iter();
        let mut value = |name: &str| -> Result<OsString, String> {
            match (arguments.next(), arguments.next()) {
                (Some(flag), Some(value)) if flag == OsStr::new(name) => Ok(value),
                _ => Err(format!("expected `{name} <value>`")),
            }
        };
        let number = |name: &str, text: OsString| -> Result<usize, String> {
            text.to_str()
                .and_then(|text| text.parse().ok())
                .ok_or_else(|| format!("`{name}` takes a number"))
        };
        let port = number("--port", value("--port")?)?;
        let port_flag = value("--port-flag")?;
        let ready_key = value("--ready-key")?
            .into_string()
            .map_err(|_| "`--ready-key` is text".to_string())?;
        let client_flag = value("--client-flag")?;
        let password_variable = value("--password-variable")?;
        let mut commands = |name: &str| -> Result<Vec<Vec<OsString>>, String> {
            Ok(value(name)?
                .into_string()
                .map_err(|_| format!("`{name}` is text"))?
                .split(',')
                .map(|command| command.split_whitespace().map(OsString::from).collect())
                .filter(|words: &Vec<OsString>| !words.is_empty())
                .collect())
        };
        let direct_commands = commands("--direct-commands")?;
        let starts_its_own = commands("--starts-its-own")?;
        let count = number("--server-arguments", value("--server-arguments")?)?;
        let server_arguments: Vec<OsString> = arguments.by_ref().take(count).collect();
        let client: Vec<OsString> = arguments.collect();
        let port = u16::try_from(port)
            .ok()
            .filter(|port| *port != 0)
            .ok_or("`--port` is a port from 1 to 65535")?;
        if server_arguments.len() != count
            || client.first().is_none_or(|program| program.is_empty())
        {
            return Err("expected the server's arguments, then the agent's command".into());
        }
        Ok(Self {
            port,
            port_flag,
            ready_key,
            client_flag,
            password_variable,
            direct_commands,
            starts_its_own,
            server_arguments,
            client,
        })
    }

    /// Whether the agent's arguments, after the flags before its command such as `--print-logs`,
    /// start with one of `commands`.
    fn is_one_of(&self, commands: &[Vec<OsString>]) -> bool {
        let arguments = &self.client[1..];
        let flags = arguments
            .iter()
            .take_while(|word| word.as_encoded_bytes().starts_with(b"-") && *word != "--")
            .count();
        commands
            .iter()
            .any(|words| arguments[flags..].starts_with(words))
    }

    /// Start the server, wait for it to name its URL, start the client, and stay until it exits;
    /// a direct command runs with no server and no client flag.
    fn run(&self) -> Result<ExitCode, String> {
        let wake = Wake::new()?;
        let failed = |error: std::io::Error| format!("starting the agent: {error}");
        let program = &self.client[0];
        let starts_its_own = self.is_one_of(&self.starts_its_own);
        if starts_its_own && cfg!(target_os = "macos") {
            return self.run_from_a_copy(&wake).map_err(failed);
        }
        // On Linux the box has a loopback of its own, where any port works.
        if starts_its_own || self.is_one_of(&self.direct_commands) {
            let agent = Command::new(program)
                .args(&self.client[1..])
                .spawn()
                .map_err(failed)?;
            return stay(agent, None, &wake);
        }
        let password = password()?;
        let url = format!("http://127.0.0.1:{}", self.port);
        let (mut server, first_line) = self.start_the_server(&password, &wake)?;
        let ready = match wait_for_the_first_line(&mut server.child, &first_line, &wake) {
            Waited::Line(line) => names(&line, &self.ready_key, &url),
            Waited::Nothing => false,
            Waited::Stopped(signal) => {
                server.end(&wake);
                return Ok(signal_exit(signal));
            }
        };
        if !ready {
            eprintln!(
                "box: the agent's own server did not name {url} first, so box started no client"
            );
            server.end(&wake);
            server.errors.print();
            return Ok(ExitCode::from(NOT_READY));
        }
        let client = Command::new(program)
            .arg(&self.client_flag)
            .arg(&url)
            .args(&self.client[1..])
            .env(&self.password_variable, &password)
            .spawn();
        match client {
            Ok(client) => stay(client, Some(server), &wake),
            Err(error) => {
                server.end(&wake);
                Err(failed(error))
            }
        }
    }

    /// Run the agent's command from a copy of its program in a folder of this run, and leave a
    /// stand-in at the copy's path: the command starts its server by that path, and the stand-in
    /// gives the server the run's port.
    fn run_from_a_copy(&self, wake: &Wake) -> std::io::Result<ExitCode> {
        let program = Path::new(&self.client[0]);
        let folder = tempfile::tempdir()?;
        let copy = folder.path().join(program.file_name().unwrap_or_default());
        // A clone, which takes no space, when both are on one APFS volume.
        std::fs::copy(program, &copy)?;
        let stand_in = folder.path().join("stand-in");
        std::fs::write(&stand_in, self.stand_in(&std::env::current_exe()?)?)?;
        std::fs::set_permissions(&stand_in, std::fs::Permissions::from_mode(0o700))?;
        let mut agent = Command::new(&copy).args(&self.client[1..]).spawn()?;
        // `spawn` returns once the kernel has loaded the program, so the swap changes nothing that
        // runs. It must come before the agent starts its server: OpenCode takes about 0.2 s to.
        if let Err(error) = std::fs::rename(&stand_in, &copy) {
            let _ = agent.kill();
            return Err(error);
        }
        stay(agent, None, wake).map_err(std::io::Error::other)
    }

    /// The text of the stand-in: `executable`, which the kernel starts for it, then the command of
    /// the server on the run's port, as JSON.
    fn stand_in(&self, executable: &Path) -> std::io::Result<String> {
        let port = OsString::from(self.port.to_string());
        let server: Option<Vec<&str>> = std::iter::once(&self.client[0])
            .chain(&self.server_arguments)
            .chain([&self.port_flag, &port])
            .map(|word| word.to_str())
            .collect();
        let executable = executable
            .to_str()
            // The macOS kernel ends a script's first line at a `#` too.
            .filter(|path| !path.contains(|c: char| c.is_whitespace() || c == '#'));
        let (Some(executable), Some(server)) = (executable, server) else {
            return Err(std::io::Error::other(
                "this command needs a path to box with no space and no # in it",
            ));
        };
        Ok(format!(
            "#!{executable} {VERB}\n{}\n",
            serde_json::json!(server)
        ))
    }

    /// Start the server, and the threads that read what it prints; its first line comes on the
    /// channel.
    fn start_the_server(
        &self,
        password: &str,
        wake: &Wake,
    ) -> Result<(Server, mpsc::Receiver<String>), String> {
        let mut child = Command::new(&self.client[0])
            .args(&self.server_arguments)
            .arg(&self.port_flag)
            .arg(self.port.to_string())
            .env(&self.password_variable, password)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // A Ctrl-C in the terminal then ends the agent and not the server under it; OpenCode
            // detaches its server too (util/src/cross-spawn-spawner.ts).
            .process_group(0)
            .spawn()
            .map_err(|error| format!("starting the agent's own server: {error}"))?;
        let output = child.stdout.take().expect("the server's output is piped");
        let first_line = watch_the_output(output, wake.writer()?);
        let errors = child.stderr.take().expect("the server's errors are piped");
        let server = Server {
            port: self.port,
            lease: child.stdin.take(),
            errors: LastErrors::of(errors),
            child,
        };
        Ok((server, first_line))
    }
}

/// Become the agent's program in the place of `stand_in`, with the arguments `given`: the server's
/// own, which end in port 0, get the run's port, and any others pass as they are. Returns only the
/// reason that it could not.
fn run_in_its_place(stand_in: &Path, given: &[OsString]) -> String {
    let server: Option<Vec<OsString>> = std::fs::read_to_string(stand_in)
        .ok()
        .and_then(|text| serde_json::from_str(text.lines().nth(1)?).ok())
        .map(|words: Vec<String>| words.into_iter().map(OsString::from).collect());
    let Some([program, server @ .., port]) = server.as_deref() else {
        return format!("{} is no stand-in of box", stand_in.display());
    };
    let mut command = Command::new(program);
    match given.split_last() {
        Some((zero, before)) if zero == "0" && before == server => command.args(server).arg(port),
        _ => command.args(given),
    };
    format!("starting {}: {}", program.display(), command.exec())
}

/// The agent's own server while it runs.
struct Server {
    port: u16,
    child: Child,
    /// The server stops when this closes.
    lease: Option<ChildStdin>,
    errors: LastErrors,
}

impl Server {
    /// Wait until the server has closed each connection of the client that just exited.
    ///
    /// The side of a connection that closes first keeps its port for up to a minute. macOS delivers
    /// the client's last packets after its exit, so a server that stops at once closes first too, and
    /// the next run gets another port. This connection comes after those packets, and the launcher
    /// closes it first.
    fn see_the_client_gone(&self, wake: &Wake) {
        let address = (Ipv4Addr::LOCALHOST, self.port).into();
        let Ok(mut last) = TcpStream::connect_timeout(&address, CONNECT_LIMIT) else {
            return;
        };
        if last.shutdown(Shutdown::Write).is_err() || last.set_nonblocking(true).is_err() {
            return;
        }
        let until = Instant::now() + LAST_CONNECTION_LIMIT;
        while matches!(last.read(&mut [0]), Err(error) if error.kind() == ErrorKind::WouldBlock) {
            let left = wake.left(until.saturating_duration_since(Instant::now()));
            if left.is_zero() {
                return;
            }
            wake.wait_with(left, Some(last.as_fd()));
        }
    }

    /// Close the lease, and see the server stop.
    fn end(&mut self, wake: &Wake) {
        self.lease = None;
        stop(&mut self.child, wake);
    }
}

/// Stay until `agent` exits, then end its server and exit as the agent exits. A stop signal goes to
/// the agent, then to its server once the agent is gone or when it stays. A server that exits first
/// ends the agent, and so does the end of the box that started this process: on macOS a killed box
/// ends none of its agent's processes.
fn stay(mut agent: Child, mut server: Option<Server>, wake: &Wake) -> Result<ExitCode, String> {
    let mut stopping: Option<libc::c_int> = None;
    wake.agent_runs.set(true);
    loop {
        if let Some(signal) = wake.stop_signal() {
            // Box Core signals the agent's whole group too. On one signal OpenCode's client can wait
            // for its trace export past the second it has; on the second one it exits at once.
            send(&agent, signal);
            let limit = stopping.map_or(CLIENT_FIRST, |_| Duration::ZERO);
            if let Some(server) = &server
                && !exits_within(&mut agent, limit, wake)
            {
                send(&server.child, signal);
            }
            stopping = Some(signal);
        }
        // The server first: a client left without its server would call the port again.
        if let Some(server) = &mut server
            && !matches!(server.child.try_wait(), Ok(None))
        {
            let _ = agent.kill();
            // An agent that had exited by itself keeps its own status.
            let own = agent
                .wait()
                .ok()
                .filter(|status| status.signal() != Some(libc::SIGKILL));
            match (own, stopping) {
                (Some(status), _) if status.success() || stopping.is_some() => {
                    return Ok(exit_code(status));
                }
                (None, Some(signal)) => return Ok(signal_exit(signal)),
                _ => {}
            }
            if std::io::stderr().is_terminal() {
                eprint!("{LEAVE_FULL_SCREEN}");
            }
            eprintln!(
                "box: the agent's own server exited{}",
                if own.is_some() {
                    " too"
                } else {
                    ", so box ended the agent"
                }
            );
            server.errors.print();
            return Ok(own.map_or(ExitCode::from(SERVER_GONE), exit_code));
        }
        let ended = match agent.try_wait() {
            Ok(None) if wake.the_box_is_gone() => {
                send(&agent, libc::SIGTERM);
                stop(&mut agent, wake);
                Ok(signal_exit(libc::SIGTERM))
            }
            Ok(None) => {
                let wait = wake.left(BOX_CHECK);
                if let Some(signal) = stopping
                    && wait.is_zero()
                {
                    let _ = agent.kill();
                    let _ = agent.wait();
                    Ok(signal_exit(signal))
                } else {
                    wake.wait(wait);
                    continue;
                }
            }
            Ok(Some(status)) => Ok(exit_code(status)),
            Err(error) => {
                let _ = agent.kill();
                Err(format!("waiting for the agent: {error}"))
            }
        };
        wake.agent_ended();
        if let Some(server) = &mut server {
            server.see_the_client_gone(wake);
            if let Some(signal) = stopping {
                send(&server.child, signal);
            }
            server.end(wake);
        }
        return ended;
    }
}

/// A run's password, 32 random bytes in URL-safe base64, which never leaves this process tree.
fn password() -> Result<String, String> {
    let mut bytes = [0_u8; PASSWORD_BYTES];
    // getentropy(2), not /dev/urandom: this runs in the agent's sandbox, and the macOS agent
    // profile grants no read of /dev/urandom.
    // SAFETY: a writable buffer of PASSWORD_BYTES bytes, within getentropy's 256-byte limit.
    if unsafe { libc::getentropy(bytes.as_mut_ptr().cast(), bytes.len()) } != 0 {
        let error = std::io::Error::last_os_error();
        return Err(format!("drawing the server's password: {error}"));
    }
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

/// The self-pipe that wakes the launcher: a byte on each `SIGCHLD`, stop signal, and event of the
/// server's output, so it acts on a child's exit at once rather than on a timer.
struct Wake {
    reader: std::io::PipeReader,
    writer: std::io::PipeWriter,
    /// The last `SIGTERM` or `SIGHUP`, which stops the agent and its server.
    stop: Arc<AtomicUsize>,
    /// The last `SIGINT` or `SIGQUIT`, which the agent answers while it runs.
    interrupt: Arc<AtomicUsize>,
    agent_runs: Cell<bool>,
    /// When what is left gets `SIGKILL`: [`STOPPED_LIMIT`] after the first signal that ends the run.
    by: Cell<Option<Instant>>,
    /// The process that started the launcher, which is `box run`.
    the_box: u32,
}

impl Wake {
    fn new() -> Result<Self, String> {
        let failed = |error: std::io::Error| format!("watching the agent's processes: {error}");
        let (reader, writer) = std::io::pipe().map_err(failed)?;
        // SAFETY: an open pipe end that this process holds.
        let flags = unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_GETFL) };
        if flags == -1
            || unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) }
                == -1
        {
            return Err(failed(std::io::Error::last_os_error()));
        }
        let stop = Arc::new(AtomicUsize::new(0));
        let interrupt = Arc::new(AtomicUsize::new(0));
        for (signal, flag) in [
            (libc::SIGCHLD, None),
            (libc::SIGTERM, Some(&stop)),
            (libc::SIGHUP, Some(&stop)),
            (libc::SIGINT, Some(&interrupt)),
            (libc::SIGQUIT, Some(&interrupt)),
        ] {
            // `nohup box run` ignores it, and so does Box Core then.
            if signal == libc::SIGHUP && ignored(signal) {
                continue;
            }
            // Before the pipe: a signal's actions run in this order, and the byte must find the
            // flag set.
            if let Some(flag) = flag {
                signal_hook::flag::register_usize(signal, Arc::clone(flag), signal as usize)
                    .map_err(failed)?;
            }
            // Each signal's end of the pipe is non-blocking, so a full pipe never blocks a handler.
            let end = writer.try_clone().map_err(failed)?;
            signal_hook::low_level::pipe::register(signal, end).map_err(failed)?;
        }
        Ok(Self {
            reader,
            writer,
            stop,
            interrupt,
            agent_runs: Cell::new(false),
            by: Cell::new(None),
            the_box: std::os::unix::process::parent_id(),
        })
    }

    /// Another end of the pipe, for the thread that reads the server's output.
    fn writer(&self) -> Result<std::io::PipeWriter, String> {
        self.writer
            .try_clone()
            .map_err(|error| format!("watching the agent's own server: {error}"))
    }

    /// The stop signal that arrived since the last call, if one did.
    fn stop_signal(&self) -> Option<libc::c_int> {
        taken(&self.stop).inspect(|_| self.start_the_time())
    }

    /// The signal that ends a launcher whose agent does not run, if one arrived: a stop signal, or a
    /// Ctrl-C, which no agent answers.
    fn signal_without_agent(&self) -> Option<libc::c_int> {
        self.stop_signal()
            .or_else(|| taken(&self.interrupt).inspect(|_| self.start_the_time()))
    }

    /// Start the time of [`Self::by`], unless an earlier signal did.
    fn start_the_time(&self) {
        if self.by.get().is_none() {
            self.by.set(Some(Instant::now() + STOPPED_LIMIT));
        }
    }

    /// The agent has exited, so it answers no Ctrl-C from here on; it answered the earlier ones.
    fn agent_ended(&self) {
        taken(&self.interrupt);
        self.agent_runs.set(false);
    }

    /// When what is left gets `SIGKILL`, once a stop signal arrived, or a Ctrl-C while no agent runs.
    fn by(&self) -> Option<Instant> {
        let arrived = |flag: &AtomicUsize| flag.load(Ordering::SeqCst) != 0;
        if arrived(&self.stop) || !self.agent_runs.get() && arrived(&self.interrupt) {
            self.start_the_time();
        }
        self.by.get()
    }

    /// `limit`, or the time until [`Self::by`] when that is shorter.
    fn left(&self, limit: Duration) -> Duration {
        self.by().map_or(limit, |by| {
            limit.min(by.saturating_duration_since(Instant::now()))
        })
    }

    /// Whether the box that started the launcher is gone, so another process is its parent: on macOS
    /// launchd, process 1, also when the box was gone before the launcher first looked.
    fn the_box_is_gone(&self) -> bool {
        let parent = std::os::unix::process::parent_id();
        parent != self.the_box || (cfg!(target_os = "macos") && parent == 1)
    }

    /// Wait for the next byte, or until `limit` passes, then drain the pipe.
    fn wait(&self, limit: Duration) {
        self.wait_with(limit, None);
    }

    /// [`Self::wait`], also until `other` can be read.
    fn wait_with(&self, limit: Duration, other: Option<BorrowedFd<'_>>) {
        let mut ready = [
            self.reader.as_raw_fd(),
            // `poll` skips a negative descriptor
            other.map_or(-1, |other| other.as_raw_fd()),
        ]
        .map(|fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
        let timeout = i32::try_from(limit.as_millis().max(1)).unwrap_or(i32::MAX);
        // SAFETY: two pollfds, each for a descriptor this process holds open or for none. An
        // interrupted or timed-out poll returns early, and the caller looks at every child again.
        unsafe { libc::poll(ready.as_mut_ptr(), 2, timeout) };
        let mut sink = [0_u8; 64];
        while matches!((&self.reader).read(&mut sink), Ok(read) if read > 0) {}
    }
}

/// Whether this process was started with `signal` ignored.
fn ignored(signal: libc::c_int) -> bool {
    // SAFETY: `sigaction` with no new action only writes the current one, a plain C struct.
    unsafe {
        let mut current: libc::sigaction = std::mem::zeroed();
        libc::sigaction(signal, std::ptr::null(), &raw mut current) == 0
            && current.sa_sigaction == libc::SIG_IGN
    }
}

/// The signal in `flag`, which is empty after the call.
fn taken(flag: &AtomicUsize) -> Option<libc::c_int> {
    match flag.swap(0, Ordering::SeqCst) {
        0 => None,
        signal => libc::c_int::try_from(signal).ok(),
    }
}

/// What the wait for the server's first line ended with.
enum Waited {
    Line(String),
    /// The server exited, closed its output, or took longer than [`READY_LIMIT`].
    Nothing,
    Stopped(libc::c_int),
}

/// Read the server's standard output on a thread of its own: the first line goes to the channel,
/// then the rest is read and dropped, so the server never blocks on a full pipe.
fn watch_the_output(output: ChildStdout, wake: std::io::PipeWriter) -> mpsc::Receiver<String> {
    let (first, line) = mpsc::channel();
    std::thread::spawn(move || {
        let mut output = std::io::BufReader::new(output);
        let mut read = Vec::new();
        if (&mut output)
            .take(READY_LINE_LIMIT)
            .read_until(b'\n', &mut read)
            .is_ok()
            && read.ends_with(b"\n")
            && let Ok(text) = String::from_utf8(read)
        {
            let _ = first.send(text.trim_end().to_string());
        }
        // No line, or a line that is no URL: the launcher stops waiting for one now.
        drop(first);
        let _ = (&wake).write(&[1]);
        let _ = std::io::copy(&mut output, &mut std::io::sink());
        // The output ended, often because the server exited.
        let _ = (&wake).write(&[1]);
    });
    line
}

/// The end of what the server wrote to its standard error, which the launcher prints only when the
/// server fails: a server that shares the agent's screen would write over it, and OpenCode's own
/// client drops its server's errors too, unless its logs are on (cli/src/services/standalone.ts).
struct LastErrors {
    kept: Arc<Mutex<Vec<u8>>>,
    /// Closed once the server's standard error ends.
    ended: mpsc::Receiver<()>,
}

impl LastErrors {
    /// Read `errors` to its end on a thread of its own, so the server never blocks on a full pipe.
    fn of(mut errors: ChildStderr) -> Self {
        let kept = Arc::new(Mutex::new(Vec::new()));
        let (ending, ended) = mpsc::channel();
        let keep = Arc::clone(&kept);
        std::thread::spawn(move || {
            let _ending: mpsc::Sender<()> = ending;
            let mut read = [0_u8; 4096];
            while let Ok(count @ 1..) = errors.read(&mut read) {
                let mut kept = keep.lock().unwrap_or_else(PoisonError::into_inner);
                kept.extend_from_slice(&read[..count]);
                let excess = kept.len().saturating_sub(LAST_ERRORS);
                kept.drain(..excess);
            }
        });
        Self { kept, ended }
    }

    /// Print what the server, which has exited, wrote last.
    fn print(&self) {
        // A program that the server left behind can hold the pipe open, so this wait has an end.
        let _ = self.ended.recv_timeout(Duration::from_millis(500));
        let kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        if !kept.is_empty() {
            eprintln!("box: the server's last output:");
            let _ = std::io::stderr().write_all(&kept);
        }
    }
}

/// Wait for the server's first line, until the server exits, a stop signal or a Ctrl-C arrives, the
/// box that started this process is gone, or [`READY_LIMIT`] passes.
fn wait_for_the_first_line(
    server: &mut Child,
    first_line: &mpsc::Receiver<String>,
    wake: &Wake,
) -> Waited {
    let deadline = Instant::now() + READY_LIMIT;
    loop {
        // Before the line: a server that is ready must start no agent after the signal.
        if let Some(signal) = wake.signal_without_agent() {
            send(server, signal);
            return Waited::Stopped(signal);
        }
        match first_line.try_recv() {
            Ok(line) => return Waited::Line(line),
            Err(mpsc::TryRecvError::Disconnected) => return Waited::Nothing,
            Err(mpsc::TryRecvError::Empty) => {}
        }
        if wake.the_box_is_gone() {
            return Waited::Stopped(libc::SIGTERM);
        }
        if !matches!(server.try_wait(), Ok(None)) {
            return Waited::Nothing;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Waited::Nothing;
        }
        wake.wait(left.min(BOX_CHECK));
    }
}

/// Whether `line` is a JSON object whose `key` is `url`, or `url` and a path.
fn names(line: &str, key: &str, url: &str) -> bool {
    let named = serde_json::from_str::<serde_json::Value>(line)
        .ok()
        .and_then(|value| value.get(key)?.as_str().map(str::to_string));
    named.is_some_and(|named| {
        named == url
            || named
                .strip_prefix(url)
                .is_some_and(|path| path.starts_with('/'))
    })
}

/// End `child`, which was told to stop: it has [`STOP_LIMIT`] to stop on its own, then as long
/// again after `SIGTERM`, then `SIGKILL`.
fn stop(child: &mut Child, wake: &Wake) {
    for signal in [None, Some(libc::SIGTERM)] {
        if let Some(signal) = signal {
            send(child, signal);
        }
        if exits_within(child, STOP_LIMIT, wake) {
            return;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Whether `child` exits before `limit` passes, or before a signal's time is up. A signal that comes
/// when no agent runs goes to `child`, which is the server then.
fn exits_within(child: &mut Child, limit: Duration, wake: &Wake) -> bool {
    let until = Instant::now() + limit;
    loop {
        if !matches!(child.try_wait(), Ok(None)) {
            return true;
        }
        if !wake.agent_runs.get()
            && let Some(signal) = wake.signal_without_agent()
        {
            send(child, signal);
        }
        let left = wake.left(until.saturating_duration_since(Instant::now()));
        if left.is_zero() {
            return false;
        }
        wake.wait(left);
    }
}

/// Send `signal` to `child`, which this process has not reaped, so its ID names no other process.
fn send(child: &Child, signal: libc::c_int) {
    if let Ok(pid) = libc::pid_t::try_from(child.id()) {
        // SAFETY: `kill` takes any pid and signal; this pid is an unreaped child of this process.
        unsafe { libc::kill(pid, signal) };
    }
}

/// The exit code that reports `status`: its own code, or 128 and the signal that ended it.
fn exit_code(status: ExitStatus) -> ExitCode {
    match (status.code(), status.signal()) {
        (Some(code), _) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        (None, Some(signal)) => signal_exit(signal),
        (None, None) => ExitCode::from(1),
    }
}

/// The exit code of a run that `signal` stopped: 128 and the signal.
fn signal_exit(signal: libc::c_int) -> ExitCode {
    ExitCode::from(u8::try_from(128 + signal).unwrap_or(1))
}

#[cfg(test)]
mod tests;
