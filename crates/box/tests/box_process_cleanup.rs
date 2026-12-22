//! Workload lifetime after the run ends, and on Linux after the trusted process is killed.

#![cfg(all(
    any(target_os = "linux", target_os = "macos"),
    feature = "test-support"
))]

#[path = "support/fixture.rs"]
mod fixture;

#[cfg(target_os = "linux")]
use std::collections::BTreeSet;
#[cfg(target_os = "macos")]
use std::io::Write as _;
use std::io::{Read as _, Seek as _};
#[cfg(target_os = "macos")]
use std::os::fd::AsRawFd as _;
#[cfg(target_os = "macos")]
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::process::{Child, ExitStatus, Stdio};
use std::time::{Duration, Instant};

struct RunningBox {
    child: Child,
    /// Where each program of the tree says that it runs.
    #[cfg(target_os = "macos")]
    directory: std::path::PathBuf,
    descendants: Vec<(u32, String)>,
}

impl Drop for RunningBox {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if matches!(self.child.try_wait(), Ok(None)) {
            self.descendants.extend(descendants(self.child.id()));
        }
        // Nothing on macOS ends the tree of a box that this kills before `observe` read it.
        #[cfg(target_os = "macos")]
        if self.descendants.is_empty() {
            self.descendants = recorded(&self.directory);
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        for (pid, started) in &self.descendants {
            if process(*pid).is_some_and(|(_, current)| current == *started) {
                // SAFETY: the recorded creation time still identifies this test's child.
                unsafe { libc::kill(*pid as libc::pid_t, libc::SIGKILL) };
            }
        }
    }
}

impl RunningBox {
    /// Record the whole tree: on Linux from the process table, with the box's own launchers, and on
    /// macOS the four programs that wrote their PIDs.
    fn observe(&mut self) {
        #[cfg(target_os = "linux")]
        let (found, whole) = (descendants(self.child.id()), 6);
        #[cfg(target_os = "macos")]
        let (found, whole) = (recorded(&self.directory), TREE.len());
        self.descendants = found;
        assert!(
            self.descendants.len() >= whole,
            "observe the complete process tree"
        );
    }

    fn finish(&mut self) -> ExitStatus {
        let mut status = None;
        assert!(
            eventually(|| {
                status = self.child.try_wait().expect("poll Box");
                status.is_some()
            }),
            "Box must exit within the cleanup deadline"
        );
        self.assert_stopped();
        status.unwrap()
    }

    /// [`finish`](Self::finish) a box that gets `signal` again and again, as from an operator who
    /// presses Ctrl-C more than once.
    #[cfg(target_os = "macos")]
    fn finish_under(&mut self, signal: libc::c_int) -> ExitStatus {
        assert!(
            eventually(|| {
                // SAFETY: the box is not reaped yet, so its PID is still its own.
                assert_eq!(unsafe { libc::kill(self.child.id() as i32, signal) }, 0);
                self.child.try_wait().expect("poll Box").is_some()
            }),
            "a repeated signal must end Box within the cleanup deadline"
        );
        self.finish()
    }

    fn assert_stopped(&self) {
        assert!(
            eventually(|| self.descendants.iter().all(|(pid, started)| {
                process(*pid).is_none_or(|(state, current)| {
                    current != *started || matches!(state, 'Z' | 'X')
                })
            })),
            "workload descendants survived: {:?}",
            self.descendants
        );
    }
}

/// The state of process `pid`, which is always `R` because macOS answers for no dead one, and when it
/// started.
#[cfg(target_os = "macos")]
fn process(pid: u32) -> Option<(char, String)> {
    // SAFETY: all zero is a valid value of this plain structure.
    let mut information: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: `information` is writable for `size` bytes, the size this flavor writes.
    let written = unsafe {
        libc::proc_pidinfo(
            pid as libc::pid_t,
            libc::PROC_PIDTBSDINFO,
            0,
            (&raw mut information).cast(),
            size,
        )
    };
    let started = format!(
        "{}.{}",
        information.pbi_start_tvsec, information.pbi_start_tvusec
    );
    (written == size).then_some(('R', started))
}

/// The programs of the tree that `directory` names, with their start times.
#[cfg(target_os = "macos")]
fn recorded(directory: &std::path::Path) -> Vec<(u32, String)> {
    TREE.iter()
        .filter_map(|name| {
            let pid = std::fs::read_to_string(directory.join(name)).ok()?;
            let pid = pid.parse().ok()?;
            Some((pid, process(pid)?.1))
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn process(pid: u32) -> Option<(char, String)> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let fields: Vec<_> = text.rsplit_once(") ")?.1.split_whitespace().collect();
    Some((fields.first()?.chars().next()?, fields.get(19)?.to_string()))
}

#[cfg(target_os = "linux")]
fn descendants(root: u32) -> Vec<(u32, String)> {
    let mut pending = vec![root];
    let mut seen = BTreeSet::from([root]);
    let mut found = Vec::new();
    while let Some(parent) = pending.pop() {
        let Ok(tasks) = std::fs::read_dir(format!("/proc/{parent}/task")) else {
            continue;
        };
        for task in tasks.flatten() {
            let children =
                std::fs::read_to_string(task.path().join("children")).unwrap_or_default();
            for pid in children
                .split_whitespace()
                .filter_map(|pid| pid.parse().ok())
            {
                if seen.insert(pid) {
                    pending.push(pid);
                    if let Some((_, started)) = process(pid) {
                        found.push((pid, started));
                    }
                }
            }
        }
    }
    found
}

fn eventually(mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if condition() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

/// The probe's tree: `child` stays in the leader's process group, and `detached` and its
/// `grandchild` leave it for a session of their own.
const TREE: [&str; 4] = ["leader", "child", "detached", "grandchild"];

fn tree_ready(directory: &std::path::Path) -> bool {
    TREE.iter().all(|name| directory.join(name).is_file())
}

fn configured(kind: &str) -> fixture::Configured {
    let probe = env!("CARGO_BIN_EXE_box-exit-probe");
    let declaration = match kind {
        "tool" => "[tool.probe]\ncommand = [\"box-exit-probe\"]\n\
                   [tool.probe.filesystem]\nread = [\"{box_home}\"]\nwrite = [\"{box_home}\"]\n"
            .to_string(),
        "server" => "[mcp.probe]\ntype = \"stdio\"\n\
                     command = [\"box-exit-probe\", \"serve-tree\", \"{box_home}\"]\n\
                     [mcp.probe.filesystem]\nread = [\"{box_home}\"]\nwrite = [\"{box_home}\"]\n"
            .to_string(),
        _ => String::new(),
    };
    let request = fixture::Request::with_config(
        "cleanup",
        "permit(principal, action, resource);",
        &declaration,
    );
    let programs = request.operator_home().join("programs");
    std::fs::create_dir(&programs).expect("create the fixture program directory");
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&programs, std::fs::Permissions::from_mode(0o700))
            .expect("make the fixture program directory private");
    }
    std::fs::copy(probe, programs.join("box-exit-probe"))
        .expect("copy the probe to one fixture-owned filesystem name");
    let path = format!("{}:/usr/bin:/bin", programs.display());
    request.env("PATH", &path).expect()
}

fn publish_release(directory: &std::path::Path, name: &str, value: &str) {
    // The probe parses any readable release file. Keep the incomplete value under another name.
    let staged = directory.join(format!("{name}.next"));
    std::fs::write(&staged, value).unwrap();
    std::fs::rename(&staged, directory.join(name)).unwrap();
}

/// What the box writes to its standard error, which a test that fails shows.
struct Messages(std::fs::File);

impl Messages {
    fn text(&mut self) -> String {
        let mut text = String::new();
        self.0.rewind().expect("the start of the messages");
        self.0.read_to_string(&mut text).expect("the messages");
        text
    }
}

impl Drop for Messages {
    fn drop(&mut self) {
        println!("{}", self.text());
    }
}

fn cleanup_case(kind: &str, trigger: &str) {
    #[cfg(target_os = "linux")]
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    let configured = configured(kind);
    let directory = configured.box_home();
    // Preparation can discover a server before the measured run.
    for entry in std::fs::read_dir(&directory).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            std::fs::remove_file(entry.path()).unwrap();
        }
    }
    let mut command = configured.command_for(env!("CARGO_BIN_EXE_box-exit-probe"));
    command
        .arg(match kind {
            "server" => "call-server",
            "tool" => "call-tool",
            _ => "hold-tree",
        })
        .arg(&directory);
    let output = tempfile::tempfile().unwrap();
    let mut messages = Messages(tempfile::tempfile().unwrap());
    let child = command
        .stdin(Stdio::null())
        .stdout(output.try_clone().unwrap())
        .stderr(messages.0.try_clone().unwrap())
        .spawn()
        .expect("start actual Box");
    let mut running = RunningBox {
        child,
        #[cfg(target_os = "macos")]
        directory: directory.clone(),
        descendants: Vec::new(),
    };
    assert!(
        eventually(
            || tree_ready(&directory) && (kind != "server" || directory.join("called").exists())
        ),
        "all processes and the server request must be ready"
    );
    running.observe();
    match trigger {
        "exit" | "failure" => {
            let code = if trigger == "failure" { "17" } else { "0" };
            publish_release(
                &directory,
                if kind == "agent" {
                    "release"
                } else {
                    "agent-release"
                },
                code,
            );
        }
        "cancel" => {
            // SAFETY: the handle still owns the live Box process.
            assert_eq!(
                unsafe { libc::kill(running.child.id() as i32, libc::SIGTERM) },
                0
            );
        }
        "kill" => running.child.kill().unwrap(),
        _ => unreachable!(),
    }
    let status = running.finish();
    let text = messages.text();
    // Linux ends the two with their process namespace, and has nothing to say.
    assert_eq!(
        text.contains("note[B1008]: 2 programs that this run started left the process group")
            && text.contains("\"box-exit-probe\" (2)"),
        cfg!(target_os = "macos"),
        "the box names the programs it had to end"
    );
    if trigger == "exit" {
        assert!(status.success(), "{kind} normal exit: {status}");
    } else if trigger == "failure" {
        assert_eq!(status.code(), Some(17));
    } else {
        assert!(!status.success());
    }
}

#[test]
fn normal_agent_exit_stops_detached_descendants() {
    cleanup_case("agent", "exit");
}

#[test]
fn failed_agent_stops_detached_descendants() {
    cleanup_case("agent", "failure");
}

#[test]
fn cancellation_stops_children_that_ignore_termination() {
    cleanup_case("agent", "cancel");
}

#[cfg(target_os = "macos")]
#[test]
fn a_repeated_interrupt_does_not_cut_the_cleanup_short() {
    UnreadBox::start("hold-tree")
        .running
        .finish_under(libc::SIGINT);
}

#[cfg(target_os = "macos")]
#[test]
fn a_repeated_hangup_does_not_cut_the_cleanup_short() {
    UnreadBox::start("hold-tree")
        .running
        .finish_under(libc::SIGHUP);
}

/// The script keeps the broker for two minutes on the thread that must see the stop.
#[cfg(target_os = "macos")]
#[test]
fn a_repeated_cancellation_ends_a_box_whose_broker_does_not_stop() {
    let mut started = UnreadBox::start("call-python");
    let begun = Instant::now();
    let status = started.running.finish_under(libc::SIGTERM);
    assert_eq!(status.signal(), Some(libc::SIGTERM), "{status}");
    assert!(
        begun.elapsed() >= Duration::from_secs(2),
        "the box waits two seconds for its broker, and the script outlasts them"
    );
}

/// The box has a note to write at its end, and the write never returns.
#[cfg(target_os = "macos")]
#[test]
fn a_repeated_cancellation_ends_a_box_whose_messages_nobody_reads() {
    let mut started = UnreadBox::start("hold-tree");
    let mut messages = started.messages.try_clone().unwrap();
    let mut writable = libc::pollfd {
        fd: started.messages.as_raw_fd(),
        events: libc::POLLOUT,
        revents: 0,
    };
    // More than a pipe holds, so this ends only with the test.
    std::thread::spawn(move || messages.write_all(&[b'.'; 1 << 20]));
    assert!(
        // SAFETY: `writable` is one initialized entry, and the call does not wait.
        eventually(|| unsafe { libc::poll(&mut writable, 1, 0) } == 0),
        "the pipe must be full"
    );
    let status = started.running.finish_under(libc::SIGTERM);
    assert_eq!(status.signal(), Some(libc::SIGTERM), "{status}");
}

/// A box whose standard error is a pipe that nobody reads.
#[cfg(target_os = "macos")]
struct UnreadBox {
    running: RunningBox,
    messages: std::io::PipeWriter,
    _unread: std::io::PipeReader,
    _configured: fixture::Configured,
}

#[cfg(target_os = "macos")]
impl UnreadBox {
    /// Start the probe in `mode`, with `SIGHUP` at its default action, which `nohup` takes away.
    fn start(mode: &str) -> Self {
        let configured = configured("agent");
        let directory = configured.box_home();
        let (unread, messages) = std::io::pipe().unwrap();
        let mut command = configured.command_for(env!("CARGO_BIN_EXE_box-exit-probe"));
        command
            .arg(mode)
            .arg(&directory)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(messages.try_clone().unwrap());
        // SAFETY: `signal` is safe between fork and exec, and touches no memory of this process.
        unsafe {
            command.pre_exec(|| {
                libc::signal(libc::SIGHUP, libc::SIG_DFL);
                Ok(())
            });
        }
        let mut running = RunningBox {
            child: command.spawn().expect("start actual Box"),
            directory: directory.clone(),
            descendants: Vec::new(),
        };
        assert!(
            eventually(|| tree_ready(&directory)
                && (mode != "call-python" || directory.join("called").exists())),
            "all processes must be ready"
        );
        running.observe();
        Self {
            running,
            messages,
            _unread: unread,
            _configured: configured,
        }
    }
}

#[test]
fn normal_exit_stops_separate_tool_descendants() {
    cleanup_case("tool", "exit");
}

#[test]
fn cancellation_stops_separate_tool_descendants() {
    cleanup_case("tool", "cancel");
}

// On macOS nothing ends a run's programs once the box itself is killed.
#[cfg(target_os = "linux")]
#[test]
fn forced_box_death_stops_separate_tool_descendants() {
    cleanup_case("tool", "kill");
}

#[test]
fn normal_exit_stops_local_server_descendants() {
    cleanup_case("server", "exit");
}

#[test]
fn cancellation_stops_local_server_descendants() {
    cleanup_case("server", "cancel");
}

#[cfg(target_os = "linux")]
#[test]
fn forced_box_death_stops_local_server_descendants() {
    cleanup_case("server", "kill");
}

// On macOS a tool's program that left the group stays until the run ends.
#[cfg(target_os = "linux")]
#[test]
fn command_timeout_stops_tool_descendants_and_box_keeps_serving() {
    captured_tool_case(None);
}

#[cfg(target_os = "linux")]
#[test]
fn successful_tool_exit_stops_descendants_that_hold_output_open() {
    captured_tool_case(Some(0));
}

#[cfg(target_os = "linux")]
#[test]
fn failed_tool_exit_stops_descendants_and_preserves_status() {
    captured_tool_case(Some(17));
}

#[cfg(target_os = "linux")]
fn captured_tool_case(release: Option<i32>) {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    let configured = configured("tool");
    let directory = configured.box_home();
    let child = configured
        .command_for(env!("CARGO_BIN_EXE_box-exit-probe"))
        .arg("timeout-tool")
        .arg(&directory)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut running = RunningBox {
        child,
        descendants: Vec::new(),
    };
    assert!(eventually(|| tree_ready(&directory)));
    running.observe();
    let agent_tree = running.descendants.clone();
    if let Some(code) = release {
        publish_release(&directory, "release", &code.to_string());
    }
    let deadline = Instant::now() + Duration::from_secs(40);
    while std::fs::read_to_string(directory.join("after"))
        .ok()
        .as_deref()
        != Some("STILL_SERVING")
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        std::fs::read_to_string(directory.join("after")).unwrap(),
        "STILL_SERVING"
    );
    let expected = release.unwrap_or(1).to_string();
    assert_eq!(
        std::fs::read_to_string(directory.join("status")).unwrap(),
        expected
    );
    // The agent and its launcher remain alive until the final release.
    assert!(
        eventually(|| {
            let active = descendants(running.child.id());
            agent_tree
                .iter()
                .filter(|entry| !active.contains(entry))
                .count()
                >= 6
        }),
        "the completed tool tree must stop"
    );
    let active = descendants(running.child.id());
    let stopped: Vec<_> = agent_tree
        .into_iter()
        .filter(|entry| !active.contains(entry))
        .collect();
    assert!(
        stopped.len() >= 6,
        "the timed-out tool tree must stop: {active:?}"
    );
    running.descendants = stopped;
    running.assert_stopped();
    running.descendants = active;
    publish_release(&directory, "agent-release", "0");
    assert!(running.finish().success());
}

#[cfg(target_os = "linux")]
#[test]
fn killing_box_stops_children_and_descendants_in_a_separate_session() {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    let configured =
        fixture::Request::with_policy("process-death", "permit(principal, action, resource);")
            .expect();
    let markers = configured.box_home();
    let probe = env!("CARGO_BIN_EXE_box-exit-probe");
    let child = configured
        .command_for(probe)
        .arg("hold-tree")
        .arg(&markers)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("start Box");
    let mut running = RunningBox {
        child,
        descendants: Vec::new(),
    };
    assert!(
        eventually(|| tree_ready(&markers)),
        "every workload process must start before Box is killed"
    );
    running.descendants = descendants(running.child.id());
    assert!(
        running.descendants.len() >= 6,
        "observe the launcher, reaper, workload, and three descendants: {:?}",
        running.descendants
    );
    running.child.kill().expect("kill the trusted process");
    running.child.wait().expect("reap the trusted process");
    assert!(
        eventually(|| running.descendants.iter().all(|(pid, started)| {
            process(*pid)
                .is_none_or(|(state, current)| current != *started || matches!(state, 'Z' | 'X'))
        })),
        "all workload processes must stop after Box dies: {:?}",
        running.descendants
    );
}
