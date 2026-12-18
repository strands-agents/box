//! `[limits]` `processes` and `memory`: one cgroup caps the box's workload, and the trusted process
//! stays outside it.

#![cfg(feature = "test-support")]

#[path = "support/fixture.rs"]
mod fixture;

#[cfg(target_os = "linux")]
use std::io::{BufRead as _, BufReader};
use std::process::Output;
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};

const PERMIT: &str = "permit(principal, action, resource);";

#[cfg(target_os = "linux")]
fn probe() -> &'static str {
    env!("CARGO_BIN_EXE_box-resource-probe")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// This test process's cgroup v2 path, or empty.
#[cfg(target_os = "linux")]
fn own_cgroup(pid: &str) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .unwrap_or_default()
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .unwrap_or_default()
        .to_string()
}

/// Whether this process already sits in a subtree systemd delegates to its user, with both
/// controllers enabled there.
#[cfg(target_os = "linux")]
fn delegated_here() -> bool {
    // SAFETY: getuid has no failure mode.
    let marker = format!("user@{}.service", unsafe { libc::getuid() });
    let own = own_cgroup("self");
    let Some(index) = own.find(&format!("/{marker}")) else {
        return false;
    };
    let base = format!("/sys/fs/cgroup{}", &own[..index + marker.len() + 1]);
    std::fs::read_to_string(format!("{base}/cgroup.subtree_control")).is_ok_and(|enabled| {
        ["pids", "memory"]
            .iter()
            .all(|controller| enabled.split_whitespace().any(|name| name == *controller))
    })
}

/// The prefix that starts a box inside a delegated cgroup: nothing when this process is already in
/// one, the documented `systemd-run --user --scope` when that works, else `None`.
#[cfg(target_os = "linux")]
fn delegated_launcher() -> Option<Vec<String>> {
    if delegated_here() {
        return Some(Vec::new());
    }
    let scope: Vec<String> = ["systemd-run", "--user", "--scope", "--quiet", "--"]
        .map(String::from)
        .into();
    let check = Command::new(&scope[0])
        .args(&scope[1..])
        .args(["/bin/sh", "-c", "cat /proc/self/cgroup"])
        .envs(user_bus())
        .output()
        .ok()?;
    // SAFETY: getuid has no failure mode.
    let marker = format!("/user@{}.service/", unsafe { libc::getuid() });
    if check.status.success() && String::from_utf8_lossy(&check.stdout).contains(&marker) {
        Some(scope)
    } else {
        None
    }
}

/// The user manager's runtime directory, which a non-login session such as SSM leaves unset.
#[cfg(target_os = "linux")]
fn user_bus() -> Vec<(String, String)> {
    if std::env::var_os("XDG_RUNTIME_DIR").is_some() {
        return Vec::new();
    }
    // SAFETY: getuid has no failure mode.
    let runtime = format!("/run/user/{}", unsafe { libc::getuid() });
    if std::path::Path::new(&runtime).is_dir() {
        vec![("XDG_RUNTIME_DIR".to_string(), runtime)]
    } else {
        Vec::new()
    }
}

/// `inner` started through `launcher`, with the same arguments and environment.
#[cfg(target_os = "linux")]
fn launched(launcher: &[String], inner: &Command) -> Command {
    let mut words = launcher
        .iter()
        .map(std::ffi::OsString::from)
        .chain(std::iter::once(inner.get_program().to_owned()))
        .chain(inner.get_args().map(ToOwned::to_owned));
    let mut command = Command::new(words.next().expect("a program"));
    command.args(words);
    for (name, value) in inner.get_envs() {
        if let Some(value) = value {
            command.env(name, value);
        }
    }
    command.envs(user_bus());
    command
}

/// A run of the resource probe with `arguments`, whose configuration gains `limits`.
///
/// The fixture box is created without limits, so its first run needs no delegated cgroup.
#[cfg(target_os = "linux")]
fn limited_run(configured: &fixture::Configured, limits: &str, arguments: &[&str]) -> Command {
    limited_run_of(configured, probe(), limits, |text| text, arguments)
}

/// A run of `program` whose configuration `edit` changes and then gains `limits`.
#[cfg(target_os = "linux")]
fn limited_run_of(
    configured: &fixture::Configured,
    program: &str,
    limits: &str,
    edit: impl FnOnce(String) -> String,
    arguments: &[&str],
) -> Command {
    let mut command = configured.command_for(program);
    let text = edit(std::fs::read_to_string(configured.config()).unwrap());
    std::fs::write(configured.config(), format!("{text}\n[limits]\n{limits}")).unwrap();
    command.args(arguments);
    command
}

#[cfg(target_os = "linux")]
fn unlimited(name: &str) -> fixture::Configured {
    fixture::Request::with_config(name, PERMIT, "").expect()
}

/// This test process's user id.
#[cfg(target_os = "linux")]
fn uid() -> u32 {
    // SAFETY: getuid has no failure mode.
    unsafe { libc::getuid() }
}

/// Whether this process sits in one of its user's login sessions, as logind starts for an SSH
/// login: the only cgroup a box moves itself out of. Told from the kernel's audit session id, which
/// a login sets and a service lacks, rather than from the rule Box itself applies to the path.
#[cfg(target_os = "linux")]
fn in_a_login_session() -> bool {
    let Some(id) = std::fs::read_to_string("/proc/self/sessionid")
        .ok()
        .and_then(|id| id.trim().parse::<u32>().ok())
        .filter(|id| *id != u32::MAX)
    else {
        return false;
    };
    own_cgroup("self") == format!("/user.slice/user-{}.slice/session-{id}.scope", uid())
}

/// Whether this process sits anywhere below its user's `user@<uid>.service`, where Box stays.
#[cfg(target_os = "linux")]
fn below_users_service() -> bool {
    own_cgroup("self").contains(&format!("/user@{}.service", uid()))
}

/// Whether the cgroup v2 file system is mounted read-write, which Box checks before where it runs.
#[cfg(target_os = "linux")]
fn writable_cgroup2() -> bool {
    std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists()
        && std::fs::read_to_string("/proc/self/mountinfo").is_ok_and(|mounts| {
            mounts.lines().any(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                fields.get(4) == Some(&"/sys/fs/cgroup")
                    && fields
                        .get(5)
                        .is_some_and(|options| options.split(',').any(|o| o == "rw"))
            })
        })
}

/// Whether the user's service manager listens on its bus, the one Box asks for a scope.
#[cfg(target_os = "linux")]
fn user_manager_listens() -> bool {
    std::os::unix::net::UnixStream::connect(format!("/run/user/{}/bus", uid())).is_ok()
}

/// Make `command` start where its user's bus can't be reached: in its own user and mount
/// namespaces, with the same user id, and an empty file system over `/run/user/<uid>`. Box finds
/// the bus only at that fixed path, so this is a host with no user manager as far as it can tell.
/// `None` when this host doesn't allow the namespaces.
#[cfg(target_os = "linux")]
fn without_user_bus(mut command: Command) -> Option<Command> {
    use std::ffi::CString;
    use std::os::unix::process::CommandExt as _;

    // SAFETY: getgid has no failure mode.
    let gid = unsafe { libc::getgid() };
    let runtime = format!("/run/user/{}", uid());
    let hide = std::path::Path::new(&runtime).is_dir();
    // Everything the child uses is made here, since it must not allocate between fork and exec.
    let uid_map = format!("{0} {0} 1", uid());
    let gid_map = format!("{gid} {gid} 1");
    let runtime = CString::new(runtime).unwrap();
    let hook = move || {
        let write = |path: &std::ffi::CStr, text: &[u8]| {
            // SAFETY: a file opened, written once, and closed, from a NUL-terminated path.
            unsafe {
                let file = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
                if file < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let written = libc::write(file, text.as_ptr().cast(), text.len());
                libc::close(file);
                if written < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        };
        // SAFETY: unshare and mount on this child alone, with NUL-terminated arguments.
        unsafe {
            if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            write(c"/proc/self/setgroups", b"deny")?;
            write(c"/proc/self/uid_map", uid_map.as_bytes())?;
            write(c"/proc/self/gid_map", gid_map.as_bytes())?;
            let none = std::ptr::null();
            if libc::mount(
                none,
                c"/".as_ptr(),
                none,
                libc::MS_REC | libc::MS_PRIVATE,
                none.cast(),
            ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            if hide
                && libc::mount(
                    c"tmpfs".as_ptr(),
                    runtime.as_ptr(),
                    c"tmpfs".as_ptr(),
                    0,
                    none.cast(),
                ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(())
    };
    // The same namespaces must work for a program that only reports, or this host can't do it.
    let mut check = Command::new(probe());
    check.arg("bus").arg(uid().to_string());
    // SAFETY: the hook only makes system calls on its own process.
    unsafe { check.pre_exec(hook.clone()) };
    let checked = check.output().ok()?;
    let report = String::from_utf8_lossy(&checked.stdout);
    if !checked.status.success() || report.contains("bus=connected") {
        return None;
    }
    // SAFETY: as above.
    unsafe { command.pre_exec(hook) };
    Some(command)
}

/// A fork bomb's next start fails at the cap, nothing is killed, and the trusted process stays
/// outside the cap, alive, and reports the limit.
#[cfg(target_os = "linux")]
#[test]
fn a_fork_bomb_stops_at_the_process_limit_and_the_trusted_process_keeps_working() {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    let Some(launcher) = delegated_launcher() else {
        println!(
            "skipping: this host has no delegated cgroup v2 subtree and `systemd-run --user \
             --scope` does not give one, so a process limit cannot be enforced here"
        );
        return;
    };
    let configured = unlimited("cap-fork");
    let inner = limited_run(
        &configured,
        "processes = 32\nmemory = \"1G\"\n",
        &["fork", "4096"],
    );
    let mut child = launched(&launcher, &inner)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start Box");
    let mut report = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut report)
        .expect("read the probe's report");

    // The workload now sits at its cap, holding every process it could start.
    let field = |key: &str| {
        report
            .split_whitespace()
            .find_map(|word| word.strip_prefix(key))
            .unwrap_or_else(|| panic!("the probe reports {key}: {report:?}"))
            .to_string()
    };
    let workload_cgroup = field("cgroup=");
    let forked: u64 = field("forked=").parse().unwrap();
    let errno: i32 = field("errno=").parse().unwrap();
    assert!(
        workload_cgroup
            .rsplit('/')
            .next()
            .is_some_and(|leaf| leaf.starts_with("strands-box-")),
        "the workload runs in the box's own cgroup: {report:?}"
    );
    assert_eq!(
        errno,
        libc::EAGAIN,
        "the start past the cap fails with EAGAIN, the pids controller's refusal: {report:?}"
    );
    assert!(
        (1..32).contains(&forked),
        "the probe starts some processes and stops below the cap of 32: {report:?}"
    );
    let run_process_cgroup = own_cgroup(&child.id().to_string());
    assert!(
        !run_process_cgroup.is_empty() && run_process_cgroup != workload_cgroup,
        "the trusted process stays outside the workload's cgroup: {run_process_cgroup:?}, \
         workload {workload_cgroup:?}"
    );
    let knob = |name: &str| {
        std::fs::read_to_string(format!("/sys/fs/cgroup{workload_cgroup}/{name}"))
            .unwrap_or_else(|error| panic!("read {name}: {error}"))
            .trim()
            .to_string()
    };
    for (name, value) in [
        ("pids.max", "32"),
        ("memory.max", "1073741824"),
        ("memory.swap.max", "0"),
        ("memory.oom.group", "1"),
    ] {
        assert_eq!(knob(name), value, "the box cgroup's {name}");
    }
    assert_eq!(
        knob("memory.high"),
        "max",
        "without `limits.memory_soft`, nothing slows the workload before the cap"
    );
    let leaf = knob("cgroup.procs");
    assert!(
        !leaf.lines().any(|pid| pid == child.id().to_string()),
        "the trusted process is not a member of the box cgroup: {leaf}"
    );

    drop(child.stdin.take());
    let output = child.wait_with_output().expect("Box ends");
    let text = stderr(&output);
    assert!(
        output.status.success(),
        "the trusted process keeps working and returns the workload's own status: {text}"
    );
    assert!(
        text.contains("note[B0216]") && text.contains("processes 32, memory 1G"),
        "startup discloses the process limit: {text}"
    );
    assert!(
        text.contains("warning[B1005]") && text.contains("process limit (32)"),
        "Box says the workload reached its process limit: {text}"
    );
    assert!(
        !std::path::Path::new(&format!("/sys/fs/cgroup{workload_cgroup}")).exists(),
        "the box removes its cgroup when the run ends"
    );
}

/// A tool the agent starts through the box's Shell runs in the same cgroup as the agent.
#[cfg(target_os = "linux")]
#[test]
fn a_tool_joins_the_agents_cgroup() {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    let Some(launcher) = delegated_launcher() else {
        println!(
            "skipping: this host has no delegated cgroup v2 subtree and `systemd-run --user \
             --scope` does not give one, so a box cgroup cannot be created here"
        );
        return;
    };
    let request = fixture::Request::with_config(
        "cap-tool",
        PERMIT,
        "[tool.probe]\ncommand = [\"box-resource-probe\"]\n",
    );
    let programs = request.operator_home().join("programs");
    std::fs::create_dir(&programs).unwrap();
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&programs, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::copy(probe(), programs.join("box-resource-probe")).unwrap();
    let configured = request
        .env("PATH", &format!("{}:/usr/bin:/bin", programs.display()))
        .expect();
    // The agent reads its own cgroup with a bash builtin, then asks the Shell to run the tool.
    let script = "read -r own < /proc/self/cgroup; echo \"agent=${own#0::}\"; \
                  zsh -c 'box-resource-probe cgroup'";
    let inner = limited_run_of(
        &configured,
        "/bin/bash",
        "processes = 256\n",
        |text| text,
        &["-c", script],
    );
    let output = launched(&launcher, &inner)
        .stdin(Stdio::null())
        .output()
        .expect("run Box");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let value = |key: &str| {
        stdout
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .unwrap_or_else(|| panic!("the run reports {key}: {stdout} {}", stderr(&output)))
            .to_string()
    };
    let agent = value("agent=");
    assert!(
        agent
            .rsplit('/')
            .next()
            .is_some_and(|leaf| leaf.starts_with("strands-box-")),
        "the agent runs in the box cgroup: {stdout}"
    );
    assert_eq!(
        value("cgroup="),
        agent,
        "the tool runs in the agent's cgroup"
    );
}

/// Box checks the process cap when it starts a tool: a start into a full cgroup is refused, one
/// into a cgroup with room for one more process is admitted, and the tool runs once it has room.
#[cfg(target_os = "linux")]
#[test]
fn a_tool_start_into_a_full_cgroup_is_refused() {
    if !fixture::namespace_launcher_is_usable() {
        println!("skipping: this host cannot create the box's namespaces");
        return;
    }
    let Some(launcher) = delegated_launcher() else {
        println!(
            "skipping: this host has no delegated cgroup v2 subtree and `systemd-run --user \
             --scope` does not give one, so a process limit cannot be enforced here"
        );
        return;
    };
    tool_starts_meet_the_cap(&launcher, "cap-tool-full", "processes = 64\n");
}

/// The same check holds when the box's process cap is one it carried over from its launcher.
#[cfg(target_os = "linux")]
#[test]
fn a_tool_start_into_a_cgroup_full_at_a_carried_limit_is_refused() {
    if !fixture::namespace_launcher_is_usable() {
        println!("skipping: this host cannot create the box's namespaces");
        return;
    }
    if delegated_launcher().is_none() {
        println!(
            "skipping: this host has no delegated cgroup v2 subtree and `systemd-run --user \
             --scope` does not give one, so no launcher scope can carry a limit here"
        );
        return;
    }
    let launcher: Vec<String> = [
        "systemd-run",
        "--user",
        "--scope",
        "--quiet",
        "-p",
        "TasksMax=64",
        "--",
    ]
    .map(String::from)
    .into();
    tool_starts_meet_the_cap(&launcher, "cap-tool-carried", "memory = \"1G\"\n");
}

/// Run an agent that makes three tool calls, and between them set the leaf's `pids.max`, around
/// what the cgroup holds at that moment, to 64 or less: full, room for one more process, then 64.
/// Box must refuse only the start into the full cgroup.
///
/// The test rewrites `pids.max` itself, so it relies on the check reading the cap at each start.
#[cfg(target_os = "linux")]
fn tool_starts_meet_the_cap(launcher: &[String], name: &str, limits: &str) {
    use std::io::Write as _;
    use std::sync::mpsc::RecvTimeoutError;
    use std::time::Duration;

    let request = fixture::Request::with_config(
        name,
        PERMIT,
        "[tool.probe]\ncommand = [\"box-resource-probe\"]\n",
    );
    let programs = request.operator_home().join("programs");
    std::fs::create_dir(&programs).unwrap();
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&programs, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::copy(probe(), programs.join("box-resource-probe")).unwrap();
    let configured = request
        .env("PATH", &format!("{}:/usr/bin:/bin", programs.display()))
        .expect();
    // Bash builtins only, so the agent starts no process but the Shell alias for each tool call.
    let script = "read -r own < /proc/self/cgroup; echo \"agent=${own#0::}\"; \
                  for stage in full one room; do read -r go; \
                  zsh -c 'box-resource-probe cgroup' < /dev/null; echo \"$stage=$?\"; done";
    let inner = limited_run_of(
        &configured,
        "/bin/bash",
        limits,
        |text| text,
        &["-c", script],
    );
    let mut child = launched(launcher, &inner)
        .env("TOKIO_WORKER_THREADS", "2")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start Box");
    let mut stdin = child.stdin.take().unwrap();
    let mut stderr_pipe = child.stderr.take().unwrap();
    let errors = std::thread::spawn(move || {
        let mut text = String::new();
        std::io::Read::read_to_string(&mut stderr_pipe, &mut text).ok();
        text
    });
    let (sender, lines) = std::sync::mpsc::channel();
    let stdout = child.stdout.take().unwrap();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            if sender.send(line.unwrap_or_default()).is_err() {
                break;
            }
        }
    });
    let mut next_line = |seen: &[String]| match lines.recv_timeout(Duration::from_secs(60)) {
        Ok(line) => line,
        Err(RecvTimeoutError::Timeout) => {
            child.kill().ok();
            panic!("the agent says nothing for 60 s after {seen:?}")
        }
        Err(RecvTimeoutError::Disconnected) => panic!("the agent ends after {seen:?}"),
    };
    let agent = next_line(&[])
        .strip_prefix("agent=")
        .map(str::to_string)
        .expect("the agent reports its cgroup");
    let leaf = format!("/sys/fs/cgroup{agent}");
    // Let the next tool call find `room` free slots once the agent has started its Shell alias.
    let mut stage = |room: Option<u64>, stage: &str| {
        let max = room.map_or_else(
            || "64".to_string(),
            |room| {
                let current: u64 = std::fs::read_to_string(format!("{leaf}/pids.current"))
                    .expect("read pids.current")
                    .trim()
                    .parse()
                    .unwrap();
                (current + 1 + room).to_string()
            },
        );
        std::fs::write(format!("{leaf}/pids.max"), &max).expect("set pids.max");
        writeln!(stdin, "go").unwrap();
        let mut seen = Vec::new();
        loop {
            let line = next_line(&seen);
            if let Some(status) = line.strip_prefix(&format!("{stage}=")) {
                return (status.to_string(), seen);
            }
            seen.push(line);
        }
    };

    // The tool fails here either way; what tells Box's refusal from a later kernel refusal is the
    // B1005 count asserted below.
    let (full, full_lines) = stage(Some(0), "full");
    assert!(
        full != "0" && !full_lines.iter().any(|line| line.starts_with("cgroup=")),
        "a tool start into a full cgroup does not run: status {full}, output {full_lines:?}"
    );
    let _ = stage(Some(1), "one");
    let (room, room_lines) = stage(None, "room");
    assert!(
        room == "0"
            && room_lines
                .iter()
                .any(|line| line.strip_prefix("cgroup=") == Some(agent.as_str())),
        "with room, the tool runs in the agent's cgroup: status {room}, output {room_lines:?}"
    );
    drop(stdin);
    child.wait().expect("Box ends");
    let text = errors.join().expect("read Box's stderr");
    assert!(
        text.contains("warning[B1005]")
            && text.contains("Box refused a tool or MCP server start there 1 time"),
        "Box refuses only the start into the full cgroup, and says so: {text}"
    );
}

/// Going over the memory cap ends the workload, and Box says which cap ended it.
#[cfg(target_os = "linux")]
#[test]
fn the_workload_ends_at_its_memory_limit_and_box_says_so() {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    let Some(launcher) = delegated_launcher() else {
        println!(
            "skipping: this host has no delegated cgroup v2 subtree and `systemd-run --user \
             --scope` does not give one, so a memory limit cannot be enforced here"
        );
        return;
    };
    let configured = unlimited("cap-memory");
    let inner = limited_run(&configured, "memory = \"64M\"\n", &["memory", "1024"]);
    let output = launched(&launcher, &inner)
        .stdin(Stdio::null())
        .output()
        .expect("run Box");
    let text = stderr(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("cgroup=") && stdout.contains("strands-box-"),
        "the workload ran in the box's own cgroup: {stdout}"
    );
    assert!(
        !stdout.contains("TOOK_ALL"),
        "the workload never holds more than its cap: {stdout}"
    );
    assert!(
        !output.status.success(),
        "a workload the kernel ended does not report success: {text}"
    );
    assert!(
        text.contains("error[B1004]")
            && text.contains("reached its memory limit (64M)")
            && text.contains("raise `limits.memory`"),
        "Box says the workload reached its memory limit: {text}"
    );
}

/// `limits.memory_soft` moves the soft limit: a workload past it but under the cap is slowed, not
/// ended, and Box names the soft limit it passed.
#[cfg(target_os = "linux")]
#[test]
fn a_workload_past_its_soft_memory_limit_is_slowed_and_box_says_so() {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    let Some(launcher) = delegated_launcher() else {
        println!(
            "skipping: this host has no delegated cgroup v2 subtree and `systemd-run --user \
             --scope` does not give one, so a memory limit cannot be enforced here"
        );
        return;
    };
    let configured = unlimited("cap-memory-soft");
    // 140 MiB passes a soft limit of 128 MiB by a little, so the slowdown stays short, and stays
    // well under the 256 MiB cap.
    let inner = limited_run(
        &configured,
        "memory = \"256M\"\nmemory_soft = \"50%\"\n",
        &["memory", "140"],
    );
    let output = launched(&launcher, &inner)
        .stdin(Stdio::null())
        .output()
        .expect("run Box");
    let text = stderr(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("TOOK_ALL=140"),
        "a workload under its cap finishes: {stdout} {text}"
    );
    assert!(
        text.contains("note[B0216]") && text.contains("memory 256M (soft 50%)"),
        "startup discloses the soft limit: {text}"
    );
    assert!(
        text.contains("warning[B1007]") && text.contains("soft memory limit (50% of 256M)"),
        "Box says the workload passed its soft memory limit: {text}"
    );
    assert!(!text.contains("B1004"), "nothing was killed: {text}");
}

/// Started in a login session outside the user's delegated subtree, as over SSH, a box with a limit asks the user's
/// systemd for a scope, at the bus its user id names rather than one its environment names, and
/// its workload runs capped below the user's service.
#[cfg(target_os = "linux")]
#[test]
fn a_box_outside_a_delegated_cgroup_asks_its_users_systemd_for_a_scope() {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    if !in_a_login_session() {
        println!("skipping: this test needs to start in a login session, as over SSH");
        return;
    }
    if !user_manager_listens() {
        println!(
            "skipping: no user service manager listens on its bus in this login session, so Box \
             has nothing to ask"
        );
        return;
    }
    let configured = unlimited("cap-placed");
    let mut run = limited_run(&configured, "processes = 32\n", &["cgroup"]);
    // A bus or runtime directory the environment names is not the one Box asks.
    run.env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/bus")
        .env("XDG_RUNTIME_DIR", "/nonexistent");
    let output = run.output().expect("run Box");
    let text = stderr(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "the box runs: {stdout} {text}");
    let leaf = format!("/user@{}.service/strands-box-", uid());
    assert!(
        stdout.contains(&leaf),
        "the workload runs in the box's cgroup below the user's service: {stdout}"
    );
    assert!(
        text.contains("note[B0216]") && text.contains("processes 32"),
        "startup discloses the cap: {text}"
    );
    assert!(
        text.contains("so the user's systemd moved the trusted process into `strands-box-"),
        "startup says the box was moved: {text}"
    );
    assert!(
        text.contains("the limits and other controls of the cgroup it left no longer apply to it"),
        "startup says the launcher's cgroup no longer bounds the trusted process: {text}"
    );
}

/// The workload can't connect to its user's bus, with a limit or without: no grant puts
/// `/run/user/<uid>` in its sandbox, and the environment Box composes names no bus, even when the
/// one Box was started with does.
#[cfg(target_os = "linux")]
#[test]
fn the_workload_cannot_reach_the_user_bus() {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    // With no bus listening, a failed connect proves nothing.
    if !user_manager_listens() {
        println!(
            "skipping: no user bus listens at /run/user/<uid>/bus here, so there is nothing for \
             the workload to reach; run this test from an SSH login"
        );
        return;
    }
    let uid = uid().to_string();
    // Started plain, so a box outside a delegated subtree talks to the user bus itself, just
    // before its workload starts.
    for (name, limited) in [("cap-bus-unlimited", false), ("cap-bus-limited", true)] {
        // Started by a service, a limited box refuses before its workload starts, so there is no
        // workload to probe.
        if limited && !below_users_service() && !in_a_login_session() {
            println!(
                "skipping: a limited box refuses to start outside a login session, so the capped \
                 bus probe did not run"
            );
            continue;
        }
        let configured = unlimited(name);
        let mut run = if limited {
            limited_run(&configured, "processes = 32\n", &["bus", &uid])
        } else {
            limited_run(&configured, "shell.timeout = 30\n", &["bus", &uid])
        };
        run.env(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path=/run/user/{uid}/bus"),
        )
        .env("XDG_RUNTIME_DIR", format!("/run/user/{uid}"));
        let output = run.stdin(Stdio::null()).output().expect("run Box");
        let text = stderr(&output);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("bus="),
            "{name}: the probe runs: {stdout} {text}"
        );
        assert!(
            stdout.contains("bus=refused:") && !stdout.contains("bus=connected"),
            "{name}: the workload can't connect to the user bus: {stdout}"
        );
        assert!(
            stdout.contains("named=none"),
            "{name}: the workload's environment names no bus: {stdout}"
        );
    }
}

/// A limit this host cannot enforce refuses the run before the workload starts. With no user bus
/// to reach, Box can't get a scope below the user's service, so it refuses rather than running without the cap.
#[cfg(target_os = "linux")]
#[test]
fn an_unenforceable_limit_refuses_to_start_and_names_the_fix() {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    if !in_a_login_session() {
        println!(
            "skipping: Box asks the user's systemd for a scope only from a login session; run \
             this test from an SSH login"
        );
        return;
    }
    let configured = unlimited("cap-refuse");
    let Some(mut run) = without_user_bus(limited_run(&configured, "processes = 32\n", &["cgroup"]))
    else {
        println!("skipping: this host does not allow the namespaces that hide the user bus");
        return;
    };
    let output = run.output().expect("run Box");
    let text = stderr(&output);
    assert!(!output.status.success(), "the box must not start: {text}");
    assert!(
        text.contains("error[B0123]")
            && text.contains("this host cannot enforce `limits.processes`"),
        "the refusal names the key it cannot enforce: {text}"
    );
    assert!(
        text.contains("did not move it into one")
            && text.contains("loginctl enable-linger")
            && text.contains("user bus"),
        "the refusal says the user's systemd could not place the box, and what it needs: {text}"
    );
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("cgroup="),
        "the workload never ran: {output:?}"
    );
}

/// Started by a service rather than a login, a box with a limit refuses instead of leaving the
/// service's cgroup, whose network, device and I/O controls would no longer bind it. It refuses
/// before it asks the user's systemd anything, names the opt-in fix, and starts nothing.
#[cfg(target_os = "linux")]
#[test]
fn a_box_a_service_starts_refuses_rather_than_leave_the_services_cgroup() {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    if below_users_service() || in_a_login_session() || !writable_cgroup2() {
        println!(
            "skipping: this test needs to start in a service's cgroup on a writable cgroup v2 \
             file system, outside a login session and the user's delegated subtree; run it from \
             a service, such as a CI runner"
        );
        return;
    }
    let launched_in = own_cgroup("self");
    let configured = unlimited("cap-service");
    let output = limited_run(&configured, "processes = 32\n", &["cgroup"])
        .output()
        .expect("run Box");
    let text = stderr(&output);
    assert!(!output.status.success(), "the box must not start: {text}");
    assert!(
        text.contains("error[B0123]")
            && text.contains(&format!("`{launched_in}`"))
            // `Unplaced` names the same fix, so this phrase alone tells the two refusals apart.
            && text.contains(&format!("is not a login session of user {}", uid()))
            && text.contains("systemd-run --user --scope --`"),
        "the refusal names the launcher's cgroup and the opt-in fix: {text}"
    );
    assert!(
        !text.contains("note[B0216]") && !text.contains("systemd moved"),
        "the box was not moved: {text}"
    );
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("cgroup="),
        "the workload never ran: {output:?}"
    );
}

/// A limit this host cannot enforce refuses the run before any secret-source program runs, since
/// the cgroup needs no secret and a vault program may prompt the operator.
#[cfg(target_os = "linux")]
#[test]
fn an_unenforceable_limit_refuses_before_a_secret_source_runs() {
    use std::os::unix::fs::PermissionsExt as _;

    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    if delegated_here() {
        println!(
            "skipping: this process already sits in a delegated cgroup, so every limit is \
             enforceable here; run this test from an SSH login or a service"
        );
        return;
    }
    // A route secret is read after telemetry's, so each is checked on its own.
    for (name, reader) in [
        (
            "cap-secret-route",
            "[egress.c]\ndestinations = [\"api.example.test\"]\n\
             secret.ref = \"op://Personal/GitHub/token\"\nsecret.env = \"GH_TOKEN\"\n",
        ),
        (
            "cap-secret-telemetry",
            "[telemetry.vendor]\nkind = \"otlp\"\ndestination = \"http://127.0.0.1:9\"\n\
             secret.ref = \"op://box/keys#TELEMETRY\"\n",
        ),
    ] {
        let vault = fixture::short_temporary_home();
        let program = vault.path().join("vault-stand-in");
        let ran = vault.path().join("ran");
        std::fs::write(
            &program,
            format!(
                "#!/bin/sh\necho \"$*\" >> '{}'\necho stand-in-secret\n",
                ran.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        // The source and its reader are added only to the limited run, so the fixture's first run
        // reads nothing.
        let configured = unlimited(name);
        let run = limited_run_of(
            &configured,
            probe(),
            "processes = 32\n",
            |text| {
                format!(
                    "{text}\n[experimental-features]\nsecret-sources = true\n\n\
                     [secret-source.op]\nprotocol = \"box.secret-source.v1\"\n\
                     command = [{:?}, \"read\", \"op://{{ref}}\"]\n\n{reader}",
                    program.display()
                )
            },
            &["cgroup"],
        );
        let Some(mut run) = without_user_bus(run) else {
            println!("skipping: this host does not allow the namespaces that hide the user bus");
            return;
        };
        let output = run.output().expect("run Box");
        let text = stderr(&output);
        assert!(
            !output.status.success() && text.contains("error[B0123]"),
            "{name}: the unenforceable cap refuses the run: {text}"
        );
        assert!(
            !ran.exists(),
            "{name}: no secret-source program runs for a box the cap refuses: {:?}, {text}",
            std::fs::read_to_string(&ran)
        );
    }
}

/// A launcher scope that caps memory or processes would no longer count the workload, whose cgroup
/// sits directly under the user's service, so a box with a limit refuses to start there.
#[cfg(target_os = "linux")]
#[test]
fn a_limit_on_the_launchers_own_cgroup_refuses_the_box() {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    if delegated_launcher().is_none() {
        println!(
            "skipping: this host has no delegated cgroup v2 subtree and `systemd-run --user \
             --scope` does not give one, so no launcher scope can carry a limit here"
        );
        return;
    }
    // The box's own cap is above the launcher's.
    for (name, property, knob, limits) in [
        (
            "cap-launcher-memory",
            "MemoryMax=2G",
            "memory.max",
            "memory = \"4G\"\n",
        ),
        (
            "cap-launcher-tasks",
            "TasksMax=500",
            "pids.max",
            "processes = 1000\n",
        ),
    ] {
        let launcher: Vec<String> = [
            "systemd-run",
            "--user",
            "--scope",
            "--quiet",
            "-p",
            property,
            "--",
        ]
        .map(String::from)
        .into();
        let configured = unlimited(name);
        let inner = limited_run(&configured, limits, &["cgroup"]);
        let output = launched(&launcher, &inner)
            .stdin(Stdio::null())
            .output()
            .expect("run Box");
        let text = stderr(&output);
        assert!(
            !output.status.success(),
            "{name}: the box must not start: {text}"
        );
        assert!(
            text.contains("error[B0124]")
                && text.contains("would take the workload out of a launcher's limit")
                && text.contains(&format!("sets `{knob}` to"))
                && text.contains("own cap there is larger")
                && text.contains(&format!(
                    "systemd-run --user --scope -p {}=",
                    property.split_once('=').map_or(property, |(name, _)| name)
                )),
            "{name}: the refusal names the launcher's limit: {text}"
        );
        assert!(
            !String::from_utf8_lossy(&output.stdout).contains("cgroup="),
            "{name}: the workload never ran: {output:?}"
        );
    }
}

/// A box that sets no cap for a resource its launcher limits carries the launcher's limit over to
/// its own cgroup, so the workload still stops there. systemd's default scope `TasksMax` makes
/// this the common case for a box that caps only memory or CPU.
#[cfg(target_os = "linux")]
#[test]
fn a_launcher_limit_the_box_sets_no_cap_for_still_bounds_the_workload() {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    if delegated_launcher().is_none() {
        println!(
            "skipping: this host has no delegated cgroup v2 subtree and `systemd-run --user \
             --scope` does not give one, so no launcher scope can carry a limit here"
        );
        return;
    }
    let launcher: Vec<String> = [
        "systemd-run",
        "--user",
        "--scope",
        "--quiet",
        "-p",
        "TasksMax=40",
        "--",
    ]
    .map(String::from)
    .into();
    let configured = unlimited("cap-launcher-carried");
    let inner = limited_run(&configured, "memory = \"1G\"\n", &["fork", "4096"]);
    // Box's own process stays in the scope, so keep its threads well inside the 40.
    let output = launched(&launcher, &inner)
        .env("TOKIO_WORKER_THREADS", "2")
        .stdin(Stdio::null())
        .output()
        .expect("run Box");
    let text = stderr(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "the box starts: {text}");
    assert!(
        text.contains("note[B0216]")
            && text.contains("sets `pids.max` to 40")
            && text.contains("carries that limit over"),
        "the startup note says the box keeps the launcher's limit: {text}"
    );
    let field = |key: &str| {
        stdout
            .split_whitespace()
            .find_map(|word| word.strip_prefix(key))
            .unwrap_or_else(|| panic!("the probe reports {key}: {stdout:?}"))
            .to_string()
    };
    assert!(
        field("cgroup=")
            .rsplit('/')
            .next()
            .is_some_and(|leaf| leaf.starts_with("strands-box-")),
        "the workload runs in the box's own cgroup: {stdout}"
    );
    let forked: u64 = field("forked=").parse().unwrap();
    assert!(
        (1..40).contains(&forked) && field("errno=") == libc::EAGAIN.to_string(),
        "the workload stops below the launcher's process limit of 40: {stdout}"
    );
}

/// A box whose own cap stays within the launcher's limit starts, and its startup note names that
/// limit, because the workload no longer shares the launcher's budget.
#[cfg(target_os = "linux")]
#[test]
fn a_cap_within_the_launchers_limit_starts_and_says_so() {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    if delegated_launcher().is_none() {
        println!(
            "skipping: this host has no delegated cgroup v2 subtree and `systemd-run --user \
             --scope` does not give one, so no launcher scope can carry a limit here"
        );
        return;
    }
    let launcher: Vec<String> = [
        "systemd-run",
        "--user",
        "--scope",
        "--quiet",
        "-p",
        "TasksMax=500",
        "--",
    ]
    .map(String::from)
    .into();
    let configured = unlimited("cap-launcher-within");
    let inner = limited_run(&configured, "processes = 32\n", &["cgroup"]);
    let output = launched(&launcher, &inner)
        .stdin(Stdio::null())
        .output()
        .expect("run Box");
    let text = stderr(&output);
    assert!(output.status.success(), "the box starts: {text}");
    assert!(
        text.contains("note[B0216]")
            && text.contains("sets `pids.max` to 500")
            && text.contains("counts against its own cap"),
        "the startup note names the launcher's limit: {text}"
    );
}

/// A CPU cap pauses a busy workload at its share of each period, and Box says so when it ends.
#[cfg(target_os = "linux")]
#[test]
fn a_busy_workload_is_paused_at_its_cpu_limit_and_box_says_so() {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    let Some(launcher) = delegated_launcher() else {
        println!(
            "skipping: this host has no delegated cgroup v2 subtree and `systemd-run --user \
             --scope` does not give one, so a CPU limit cannot be enforced here"
        );
        return;
    };
    let configured = unlimited("cap-cpu");
    let inner = limited_run(&configured, "cpu = 0.2\n", &["spin", "1500"]);
    let output = launched(&launcher, &inner)
        .stdin(Stdio::null())
        .output()
        .expect("run Box");
    let text = stderr(&output);
    assert!(output.status.success(), "the workload finishes: {text}");
    assert!(
        text.contains("note[B0216]") && text.contains("cpu 0.2"),
        "startup discloses the CPU limit: {text}"
    );
    assert!(
        text.contains("warning[B1006]") && text.contains("CPU limit (0.2 CPUs)"),
        "Box says the workload was paused at its CPU limit: {text}"
    );
}

/// A write grant on the cgroup file system, or a read grant that puts the user's service manager
/// sockets in the sandbox, would let the workload leave its cgroup, so a box with a limit refuses
/// either.
#[cfg(target_os = "linux")]
#[test]
fn a_grant_out_of_the_cgroup_is_refused_with_a_limit() {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    // An unenforceable cap refuses before the grants are judged, so this runs where the cap holds.
    let Some(launcher) = delegated_launcher() else {
        println!(
            "skipping: this host has no delegated cgroup v2 subtree and `systemd-run --user \
             --scope` does not give one, so the cap refuses before the grant is judged"
        );
        return;
    };
    // SAFETY: getuid has no failure mode.
    let runtime = format!("/run/user/{}", unsafe { libc::getuid() });
    for (name, read, write, reason) in [
        (
            "cap-grant-cgroup",
            "/sys/fs/cgroup",
            Some("/sys/fs/cgroup"),
            "it can write the cgroup file system",
        ),
        (
            "cap-grant-manager",
            runtime.as_str(),
            None,
            "where a service manager listens",
        ),
    ] {
        // The grant is added only to the limited run, which refuses before any launch.
        let configured = unlimited(name);
        let inner = limited_run_of(
            &configured,
            probe(),
            "processes = 32\n",
            |text| {
                let text = text.replacen("read = [", &format!("read = [{read:?}, "), 1);
                match write {
                    Some(write) => text.replacen("write = [", &format!("write = [{write:?}, "), 1),
                    None => text,
                }
            },
            &["cgroup"],
        );
        let output = launched(&launcher, &inner)
            .stdin(Stdio::null())
            .output()
            .expect("run Box");
        let text = stderr(&output);
        assert!(
            !output.status.success(),
            "{name}: the box must not start: {text}"
        );
        assert!(
            text.contains("error[B0102]")
                && text.contains(reason)
                && text.contains("could move itself out of the cgroup"),
            "{name}: the refusal names the grant and why: {text}"
        );
        assert!(
            !String::from_utf8_lossy(&output.stdout).contains("cgroup="),
            "{name}: the workload never ran: {output:?}"
        );
    }
}

/// Without a resource cap, the box creates no cgroup: the workload stays in the cgroup its
/// caller started it in.
#[cfg(target_os = "linux")]
#[test]
fn without_a_limit_the_box_creates_no_cgroup() {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    let configured = unlimited("cap-none");
    let output = limited_run(&configured, "shell.timeout = 30\n", &["cgroup"])
        .output()
        .expect("run Box");
    let text = stderr(&output);
    assert!(output.status.success(), "the box runs: {text}");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        format!("cgroup={}", own_cgroup("self")),
        "the workload shares its caller's cgroup"
    );
    assert!(!text.contains("B0216"), "nothing to disclose: {text}");
}

/// macOS has no per-tree cap, so either key refuses the box there.
#[cfg(target_os = "macos")]
#[test]
fn the_resource_keys_are_refused_on_macos() {
    for (limits, keys) in [
        ("processes = 32\n", "`limits.processes`"),
        ("memory = \"1G\"\n", "`limits.memory`"),
    ] {
        let (_configured, output) =
            fixture::Request::with_config("cap-mac", PERMIT, &format!("[limits]\n{limits}"))
                .attempt();
        let text = stderr(&output);
        assert!(!output.status.success(), "{limits}: {text}");
        assert!(
            text.contains("error[B0101]") && text.contains(keys) && text.contains("Linux only"),
            "{limits}: {text}"
        );
    }
}
