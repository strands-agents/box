//! The agent's own server on macOS, where the agent shares the host's loopback: `box run` gives the
//! agent one port there, and the agent's program, when it starts itself again as its server on port 0,
//! gets that port.
//!
//! | Part | Where it runs |
//! |---|---|
//! | [`give_the_agent_a_port`] | `box run`: puts `box __own-server` before the agent's command |
//! | [`launch`] | the agent's sandbox, as the agent's command: starts the agent's program by a path of its own |
//! | [`start_again`] | the agent's sandbox: the script at that path once the agent runs |

use std::ffi::{CString, OsString};
use std::net::{Ipv4Addr, UdpSocket};
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _, parent_id};
use std::path::Path;
use std::process::{Command, ExitCode, ExitStatus};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Duration;

use nix::libc;
use strands_box_cli_profile::own_server::OwnServer;
use strands_box_cli_profile::profile::Process;

use crate::error::Error;
use crate::files::io_error;

/// The hidden `box` verb that starts the agent's program so that its server gets the port.
pub const VERB: &str = "__own-server";

/// The hidden `box` verb of the script that the agent finds in the place of its program.
pub const AGAIN_VERB: &str = "__own-server-again";

/// How long an agent has to end once `box run` is gone, as Box Core gives it.
const END_LIMIT: Duration = Duration::from_secs(1);

/// The ports that `box run` gives an agent's own server: below the ports that macOS gives outgoing
/// connections by default, so that no connection takes the port before Box Core holds it.
const OWN_PORTS: std::ops::RangeInclusive<u16> = 20000..=32767;

// --- box run: the port and the wrapped command ---

/// Give the agent the loopback `port`, which Box Core grants the agent alone, and its command
/// `executable`, which is `box`, to run it with.
pub(crate) fn give_the_agent_a_port(
    agent: &mut Process,
    own: &OwnServer,
    executable: &Path,
    port: u16,
) -> Result<(), Error> {
    let executable = executable.to_str().ok_or_else(|| Error::NotUtf8 {
        path: executable.to_path_buf(),
    })?;
    // Box Core lets the agent run the first program of its command, which is `box` from here on.
    if let Some(program) = agent.command.first()
        && !agent.filesystem.exec.contains(program)
    {
        agent.filesystem.exec.push(program.clone());
    }
    let before = [executable, VERB, &port.to_string(), &own.port_flag].map(str::to_string);
    agent.command.splice(0..0, before);
    agent.loopback_ports = vec![port];
    Ok(())
}

/// The port of an own server for the profile file `profile` in the folder `workspace`, and the run's
/// claim on it: the pair's own port, or the next one of its order when another run or a socket of this
/// host uses that now.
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

// --- in the agent's sandbox ---

/// Run the agent, from the arguments after `box __own-server`: the port, the port flag, and the agent's
/// command. Exits as the agent exits.
pub fn launch(arguments: Vec<OsString>) -> ExitCode {
    run(&arguments).unwrap_or_else(|reason| {
        eprintln!("box: starting the agent: {reason}");
        ExitCode::from(1)
    })
}

/// The agent starts its server by the path that it was started by. So that path is a link to the
/// agent's program while the kernel loads it, and a script of `box` before the agent's first
/// instruction. A link to `box` would not do: an agent that may read the folder of `box` follows it.
fn run(arguments: &[OsString]) -> std::io::Result<ExitCode> {
    let the_box = parent_id();
    let [port, port_flag, program, rest @ ..] = arguments else {
        return Err(std::io::Error::other("no port, port flag, and command"));
    };
    let folder = tempfile::tempdir()?;
    let path = folder
        .path()
        .join(Path::new(program).file_name().unwrap_or(program));
    std::os::unix::fs::symlink(program, &path)?;
    let script = path.with_added_extension("again");
    std::fs::write(
        &script,
        again(&std::env::current_exe()?, [program, port_flag, port])?,
    )?;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700))?;
    let agent = spawn_stopped(&path, rest)?;
    leave_signals_to(agent);
    let replaced = std::fs::rename(&script, &path);
    let wake = if replaced.is_ok() {
        libc::SIGCONT
    } else {
        libc::SIGKILL
    };
    // SAFETY: a child of this process that it has not waited for, so the ID names no other process.
    unsafe { libc::kill(agent, wake) };
    std::thread::spawn(move || end_with(the_box, agent));
    let mut status = 0;
    // SAFETY: a pointer to a local.
    let waited = unsafe { libc::waitpid(agent, &raw mut status, 0) };
    replaced?;
    if waited != agent {
        return Err(std::io::Error::last_os_error());
    }
    let status = ExitStatus::from_raw(status);
    let code = status.code().or(status.signal().map(|signal| 128 + signal));
    Ok(ExitCode::from(
        code.and_then(|code| u8::try_from(code).ok()).unwrap_or(1),
    ))
}

/// The script that starts the agent's program again through `executable`, which is `box`. Its second
/// line is `named`: the program, its port flag, and the port.
fn again(executable: &Path, named: [&OsString; 3]) -> std::io::Result<String> {
    let executable = executable
        .to_str()
        // The macOS kernel splits a script's first line at a space and ends it at a `#`.
        .filter(|path| !path.contains(|c: char| c.is_whitespace() || c == '#'))
        .ok_or_else(|| std::io::Error::other("the path of `box` has a space or a # in it"))?;
    let named = named
        .iter()
        .map(|word| word.to_str())
        .collect::<Option<Vec<&str>>>()
        .ok_or_else(|| std::io::Error::other("the path of the agent's program is not UTF-8"))?;
    Ok(format!(
        "#!{executable} {AGAIN_VERB}\n{}\n",
        serde_json::json!(named)
    ))
}

/// End `agent` when `the_box` that started this process is gone: a killed box on macOS ends no
/// process of its agent, and only the end of a terminal of its own says so.
fn end_with(the_box: u32, agent: libc::pid_t) {
    // 1 is launchd, which takes over a process whose parent is gone.
    while the_box != 1 && parent_id() == the_box {
        std::thread::sleep(Duration::from_millis(500));
    }
    // SAFETY: the sandbox lets this process signal its children alone, so the ID names the agent or
    // no process that the signal reaches.
    unsafe { libc::kill(agent, libc::SIGTERM) };
    std::thread::sleep(END_LIMIT);
    // SAFETY: as above.
    unsafe { libc::kill(agent, libc::SIGKILL) };
}

/// The agent, for [`pass_on`].
static AGENT: AtomicI32 = AtomicI32::new(0);

extern "C" fn pass_on(signal: libc::c_int) {
    // SAFETY: `kill` is safe in a signal handler. The sandbox lets this process signal its children
    // alone, so the ID names the agent or no process that the signal reaches.
    unsafe { libc::kill(AGENT.load(Ordering::Relaxed), signal) };
}

extern "C" fn stay(_: libc::c_int) {}

/// End as `agent` ends, whatever it does on a signal. The terminal and Box Core send each one to the
/// whole group, but a hangup, which the kernel sends to the leader of the session alone.
fn leave_signals_to(agent: libc::pid_t) {
    AGENT.store(agent, Ordering::Relaxed);
    let pass_on = pass_on as extern "C" fn(libc::c_int);
    let stay = stay as extern "C" fn(libc::c_int);
    for (signal, answer) in [
        (libc::SIGHUP, pass_on),
        (libc::SIGINT, stay),
        (libc::SIGQUIT, stay),
        (libc::SIGTERM, stay),
    ] {
        // SAFETY: each handler only calls `kill`, or nothing. `signal` restarts an interrupted wait.
        unsafe {
            // `nohup box run` ignores it, and so do Box Core and the agent then.
            if libc::signal(signal, answer as libc::sighandler_t) == libc::SIG_IGN {
                libc::signal(signal, libc::SIG_IGN);
            }
        }
    }
}

/// Start `program` with `arguments`, loaded and stopped before its first instruction.
fn spawn_stopped(program: &Path, arguments: &[OsString]) -> std::io::Result<libc::pid_t> {
    unsafe extern "C" {
        static environ: *const *mut libc::c_char;
    }
    let words = std::iter::once(program.as_os_str())
        .chain(arguments.iter().map(OsString::as_os_str))
        .map(|word| CString::new(word.as_bytes()))
        .collect::<Result<Vec<CString>, _>>()?;
    let mut argv: Vec<*mut libc::c_char> =
        words.iter().map(|word| word.as_ptr().cast_mut()).collect();
    argv.push(std::ptr::null_mut());
    let flags = libc::POSIX_SPAWN_START_SUSPENDED | libc::POSIX_SPAWN_SETSIGDEF;
    let mut agent = 0;
    // SAFETY: each pointer is to memory that outlives the call, `argv` ends in a null pointer, and this
    // process has one thread so far, which reads the environment.
    let error = unsafe {
        let mut attributes: libc::posix_spawnattr_t = std::mem::zeroed();
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut set);
        // The standard library ignores it here, and a program expects its default.
        libc::sigaddset(&raw mut set, libc::SIGPIPE);
        libc::posix_spawnattr_init(&raw mut attributes);
        libc::posix_spawnattr_setsigdefault(&raw mut attributes, &raw const set);
        libc::posix_spawnattr_setflags(&raw mut attributes, flags as libc::c_short);
        let error = libc::posix_spawn(
            &raw mut agent,
            words[0].as_ptr(),
            std::ptr::null(),
            &raw const attributes,
            argv.as_ptr(),
            environ,
        );
        libc::posix_spawnattr_destroy(&raw mut attributes);
        error
    };
    match error {
        0 => Ok(agent),
        error => Err(std::io::Error::from_raw_os_error(error)),
    }
}

/// Become the agent's program, from the arguments after `box __own-server-again`: the script that
/// [`launch`] left, and the agent's arguments, with the run's port in the place of a port 0.
pub fn start_again(arguments: Vec<OsString>) -> ExitCode {
    let mut arguments = arguments.into_iter();
    let named = arguments
        .next()
        .and_then(|script| std::fs::read_to_string(script).ok())
        .and_then(|script| serde_json::from_str(script.lines().nth(1)?).ok());
    let Some::<[String; 3]>([program, port_flag, port]) = named else {
        eprintln!("box: starting the agent again: no script of `box {VERB}`");
        return ExitCode::from(1);
    };
    let error = Command::new(&program)
        .args(with_the_port(arguments.collect(), &port_flag, &port))
        .exec();
    eprintln!("box: starting {program}: {error}");
    ExitCode::from(1)
}

/// `arguments`, with `port` in the place of a 0 after `port_flag`.
fn with_the_port(mut arguments: Vec<OsString>, port_flag: &str, port: &str) -> Vec<OsString> {
    let zero = arguments
        .windows(2)
        .position(|pair| pair[0] == port_flag && pair[1] == "0");
    if let Some(at) = zero {
        arguments[at + 1] = port.into();
    }
    arguments
}

#[cfg(test)]
mod tests;
