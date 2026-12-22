//! `box __own-server`, as Box Core runs it for an agent whose pack has `[own-server]`: the server,
//! then the client, as one unit. One fake program plays both, as OpenCode's one program does.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

/// The agent's program: `fake serve <mode> --port <port>` is its server, and
/// `fake --server <url> <mode>` is its client. Each writes its pid, whole at once because a test
/// waits for the file, then its password and arguments.
const FAKE: &str = r#"#!/bin/bash
dir=$FAKE_DIR
if [ "$1" = serve ]; then
  mode=$2 port=$4
  echo "$$" > "$dir/server.pid.new"
  mv "$dir/server.pid.new" "$dir/server.pid"
  printf '%s' "$FAKE_PASSWORD" > "$dir/server.password"
  printf '%s\n' "$*" > "$dir/server.args"
  echo "server says $mode" >&2
  case $mode in
    good) printf '{"url":"http://127.0.0.1:%s"}\n' "$port" ;;
    wrong) printf '{"url":"http://127.0.0.1:1"}\n' ;;
    silent) exec 1>&- ;;
    dies) printf '{"url":"http://127.0.0.1:%s"}\n' "$port"; sleep 0.3; : > "$dir/server.exiting"; exit 0 ;;
    slow) exec sleep 3600 ;;
    # A server that no signal but SIGKILL ends, before its URL or after it.
    stuck) trap '' TERM HUP INT; printf '{"url":"http://127.0.0.1:%s"}\n' "$port"
      while :; do sleep 0.05; done ;;
    # It reads no input, and cleans up on a signal.
    lingers) trap 'sleep 0.1; : > "$dir/server.cleaned"; exit 0' TERM INT
      printf '{"url":"http://127.0.0.1:%s"}\n' "$port"
      while :; do sleep 0.05; done ;;
    stuck-at-start) trap '' TERM HUP INT; : > "$dir/server.trapped"
      while :; do sleep 0.05; done ;;
    finishes) printf '{"url":"http://127.0.0.1:%s"}\n' "$port"
      while [ ! -e "$dir/finish" ]; do sleep 0.01; done
      exit 0 ;;
    # More errors than a pipe holds, each on a line, then no URL.
    loud) seq 1 20000 >&2; exit 1 ;;
    # A program that outlives the server and holds its standard error open.
    leaves) sleep 60 & exit 1 ;;
  esac
  trap 'kill -0 "$(cat "$dir/client.pid")" 2>/dev/null || : > "$dir/server.stopped-last"; exit 0' TERM
  cat <&0 > /dev/null &
  wait $!
  : > "$dir/server.lease-closed"
  exit 0
fi
url=$2 mode=$3
echo "$$" > "$dir/client.pid.new"
mv "$dir/client.pid.new" "$dir/client.pid"
printf '%s' "$FAKE_PASSWORD" > "$dir/client.password"
printf '%s\n' "$*" > "$dir/client.args"
case $mode in
  exit7) exit 7 ;;
  finishes|fails)
    while [ ! -e "$dir/finish" ]; do sleep 0.01; done
    [ "$mode" = finishes ]; exit $(( $? * 5 )) ;;
  # A server of its own, as `opencode serve` is: it reads no input and stops only on a signal.
  forever) exec sleep 3600 ;;
  cleans-up)
    trap 'sleep 0.2; exit 9' INT TERM
    : > "$dir/client.trapped"
    while :; do sleep 0.05; done ;;
  stays)
    trap '' TERM
    : > "$dir/client.trapped"
    while :; do sleep 0.05; done ;;
  reconnect)
    # OpenCode's client calls its server again 1 s after the server dies, with the password.
    while [ ! -e "$dir/server.exiting" ]; do sleep 0.01; done
    sleep 0.2
    while :; do
      ( exec 3<>"/dev/tcp/127.0.0.1/${url##*:}" && printf 'PASSWORD %s\n' "$FAKE_PASSWORD" >&3 ) 2>/dev/null
      sleep 0.05
    done ;;
esac
"#;

struct Agent {
    dir: tempfile::TempDir,
    port: u16,
}

impl Agent {
    fn new() -> Self {
        use std::io::Write as _;
        let dir = tempfile::tempdir().expect("a scratch folder");
        // Another process writes it: a file open for writing here is also open in each child that
        // another test is starting, and Linux then refuses to run it.
        let mut writer = Command::new("/bin/sh")
            .args(["-c", r#"cat > "$0" && chmod 755 "$0""#])
            .arg(dir.path().join("fake"))
            .stdin(Stdio::piped())
            .spawn()
            .expect("a shell");
        let mut program = writer.stdin.take().expect("its input");
        program.write_all(FAKE.as_bytes()).expect("the program");
        drop(program);
        assert!(writer.wait().expect("its status").success());
        let port = std::net::TcpListener::bind(("127.0.0.1", 0))
            .and_then(|free| free.local_addr())
            .expect("a free port")
            .port();
        Self { dir, port }
    }

    /// `box __own-server` for this agent, its server in `server` mode and its client in `client`
    /// mode, with a password already in its environment that the launcher must replace.
    fn launcher(&self, server: &str, client: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_box"));
        command
            .arg("__own-server")
            .args(["--port", &self.port.to_string()])
            .args(["--port-flag", "--port"])
            .args(["--ready-key", "url"])
            .args(["--client-flag", "--server"])
            .args(["--password-variable", "FAKE_PASSWORD"])
            .args(["--direct-commands", "direct,debug paths"])
            .args(["--starts-its-own", "editor"])
            .args(["--server-arguments", "2", "serve", server])
            .arg(self.dir.path().join("fake"))
            .arg(client)
            .env("FAKE_DIR", self.dir.path())
            .env("FAKE_PASSWORD", "set-before-the-launcher-not-secret")
            .stdin(Stdio::null());
        command
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.path(name)).unwrap_or_else(|_| format!("<no {name}>"))
    }
}

fn run(command: &mut Command) -> (Output, Duration) {
    let started = Instant::now();
    let output = command.output().expect("box __own-server runs");
    (output, started.elapsed())
}

/// Whether the process `pid` still runs.
fn alive(pid: &str) -> bool {
    let pid: i32 = pid.trim().parse().expect("a pid");
    nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None).is_ok()
}

/// How long a program may take to start: a Mac checks a new one first, for 10 s and more.
const START_LIMIT: Duration = Duration::from_secs(30);

/// Wait until `path` exists, for up to [`START_LIMIT`].
fn wait_for(path: &Path) {
    let until = Instant::now() + START_LIMIT;
    while !path.exists() {
        assert!(Instant::now() < until, "{} never appeared", path.display());
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// **A server that names another port starts no client**, and its lease closes, so it ends.
#[test]
fn a_server_that_names_another_port_starts_no_client() {
    for mode in ["wrong", "silent"] {
        let agent = Agent::new();
        let (output, took) = run(&mut agent.launcher(mode, "exit7"));
        assert_eq!(output.status.code(), Some(3), "{mode}: {output:?}");
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(
            said.contains("started no client") && said.contains(&format!("server says {mode}")),
            "{mode}: {output:?}"
        );
        assert!(
            !agent.path("client.pid").exists(),
            "{mode}: a client started"
        );
        assert!(
            agent.path("server.lease-closed").exists(),
            "{mode}: the server's lease stayed open"
        );
        assert!(took < START_LIMIT, "{mode}: took {took:?}");
    }
}

/// **A server that fails with more errors than a pipe holds ends the run**, which prints the last
/// of them and not the first.
#[test]
fn a_failed_servers_last_errors_are_printed() {
    let agent = Agent::new();
    let (output, took) = run(&mut agent.launcher("loud", "exit7"));
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.ends_with("\n20000\n"), "the last errors are missing");
    assert!(!said.contains("server says loud"), "each error is kept");
    assert!(took < START_LIMIT, "took {took:?}");
}

/// **A program that a failed server leaves behind does not hold the run**, though it holds the
/// server's standard error open.
#[test]
fn a_program_that_a_failed_server_leaves_does_not_hold_the_run() {
    let agent = Agent::new();
    let (output, took) = run(agent.launcher("leaves", "exit7").stdout(Stdio::null()));
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(took < START_LIMIT, "took {took:?}");
}

/// **The client starts after its server names `127.0.0.1:<port>`, both get one new password by
/// their environment, and the client's exit closes the server's lease** and is the run's exit.
#[test]
fn the_client_exit_closes_the_lease_and_is_the_runs_exit() {
    let agent = Agent::new();
    let (output, took) = run(&mut agent.launcher("good", "exit7"));
    assert_eq!(output.status.code(), Some(7), "{output:?}");
    assert!(took < START_LIMIT, "took {took:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "",
        "a server that works writes nothing on the agent's screen"
    );
    assert!(
        agent.path("server.lease-closed").exists(),
        "the server's lease stayed open"
    );
    let port = agent.port;
    assert_eq!(
        agent.read("server.args"),
        format!("serve good --port {port}\n")
    );
    assert_eq!(
        agent.read("client.args"),
        format!("--server http://127.0.0.1:{port} exit7\n")
    );
    let password = agent.read("server.password");
    assert_eq!(
        agent.read("client.password"),
        password,
        "one password for both"
    );
    assert!(
        password.len() == 43
            && password
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte)),
        "32 random bytes in URL-safe base64: {password:?}"
    );
    assert_ne!(password, "set-before-the-launcher-not-secret");
}

/// **A direct command runs as given**: no server starts, the client gets no `--server` and no
/// password, and its exit is the run's exit. So does a command that starts the server itself where
/// the box has a loopback of its own.
#[test]
fn a_direct_command_runs_as_given_with_no_server() {
    let commands: &[&str] = match cfg!(target_os = "macos") {
        true => &["direct"],
        false => &["direct", "editor"],
    };
    for command in commands {
        let agent = Agent::new();
        let (output, took) = run(agent.launcher("good", command).args(["x", "exit7"]));
        assert_eq!(output.status.code(), Some(7), "{output:?}");
        assert!(took < START_LIMIT, "took {took:?}");
        assert!(!agent.path("server.pid").exists(), "a server started");
        assert_eq!(agent.read("client.args"), format!("{command} x exit7\n"));
        assert_eq!(
            agent.read("client.password"),
            "set-before-the-launcher-not-secret",
            "the launcher made a password"
        );
    }
}

/// How [`a_program_that_starts_itself`] is started again, each with what it then receives; `PORT`
/// is the run's port.
#[cfg(target_os = "macos")]
const STARTS: &[(&[&str], &[&str])] = &[
    (
        &[ITSELF, "--exact", "--nocapture", "--skip", "0"],
        &[ITSELF, "--exact", "--nocapture", "--skip", "PORT"],
    ),
    (
        &[ITSELF, "--exact", "--nocapture", "--skip", "1"],
        &[ITSELF, "--exact", "--nocapture", "--skip", "1"],
    ),
    (
        &[ITSELF, "--nocapture", "--exact", "--skip", "0"],
        &[ITSELF, "--nocapture", "--exact", "--skip", "0"],
    ),
    (
        &[ITSELF, "--exact", "--nocapture", "--skip", "0", "--quiet"],
        &[ITSELF, "--exact", "--nocapture", "--skip", "0", "--quiet"],
    ),
];

#[cfg(target_os = "macos")]
const ITSELF: &str = "a_program_that_starts_itself";

/// The agent's program of the next test, which is this test program: as OpenCode's `acp`, it starts
/// its server by the path that it was started under. A script would not do, because its interpreter
/// opens that path later.
#[cfg(target_os = "macos")]
#[test]
fn a_program_that_starts_itself() {
    let Some(dir) = std::env::var_os("STARTS_ITSELF").map(PathBuf::from) else {
        return;
    };
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if arguments.contains(&"--skip".to_string()) {
        let line = format!(
            "{} {} {}\n",
            std::process::id(),
            std::env::var("ITS_OWN").unwrap(),
            arguments.join(" ")
        );
        std::fs::write(dir.join("started"), line).unwrap();
        return;
    }
    let itself = std::env::current_exe().unwrap();
    std::fs::write(dir.join("path"), itself.to_str().unwrap()).unwrap();
    let until = Instant::now() + Duration::from_secs(10);
    while !std::fs::read(&itself).unwrap().starts_with(b"#!") {
        assert!(Instant::now() < until, "nothing took the program's place");
    }
    for (index, (given, _)) in STARTS.iter().enumerate() {
        let mut again = Command::new(&itself);
        let again = again.args(*given).env("ITS_OWN", "password").spawn();
        let mut again = again.unwrap();
        assert!(again.wait().unwrap().success(), "{given:?}");
        let started = std::fs::read_to_string(dir.join("started")).unwrap();
        let (pid, received) = started.split_once(' ').unwrap();
        // A signal to the server then reaches the server.
        assert_eq!(pid, again.id().to_string(), "the server is another process");
        std::fs::write(dir.join(index.to_string()), received).unwrap();
    }
    std::process::exit(7);
}

/// **A command that starts the server itself gets the run's port for its port 0**, with the
/// environment it gave, and each other start of its program passes as given. Its exit is the run's
/// exit, and the copy of the program is gone.
#[cfg(target_os = "macos")]
#[test]
fn a_command_that_starts_its_own_server_gets_the_runs_port() {
    let agent = Agent::new();
    let copies = agent.path("tmp");
    std::fs::create_dir(&copies).expect("the agent's TMPDIR");
    let program = std::env::current_exe().expect("this test program");
    let port = agent.port.to_string();
    let (output, _) = run(Command::new(env!("CARGO_BIN_EXE_box"))
        .args(["__own-server", "--port", &port, "--port-flag", "--skip"])
        .args(["--ready-key", "url", "--client-flag", "--server"])
        .args(["--password-variable", "P", "--direct-commands", ""])
        .args(["--starts-its-own", ITSELF, "--server-arguments", "3"])
        .args([ITSELF, "--exact", "--nocapture"])
        .arg(&program)
        .args([ITSELF, "--exact"])
        .env("STARTS_ITSELF", agent.dir.path())
        .env("TMPDIR", &copies));
    assert_eq!(output.status.code(), Some(7), "{output:?}");
    for (index, (given, received)) in STARTS.iter().enumerate() {
        assert_eq!(
            agent.read(&index.to_string()),
            format!("password {}\n", received.join(" ").replace("PORT", &port)),
            "{given:?}"
        );
    }
    let path = agent.read("path");
    assert!(
        path.contains("/tmp/") && path.ends_with(program.file_name().unwrap().to_str().unwrap())
    );
    assert_eq!(std::fs::read_dir(&copies).expect("TMPDIR").count(), 0);
}

/// **The agent and its server end once the box that started them is gone**, a direct command too: on
/// macOS a killed box ends none of its agent's processes, so they would stay, and listen.
#[test]
fn everything_ends_once_the_box_that_started_it_is_gone() {
    for (arguments, started) in [
        (&["forever"][..], &["client.pid", "server.pid"][..]),
        (&["direct", "forever"], &["client.pid"]),
        // Killed while the server still starts.
        (&["exit7"], &["server.pid"]),
    ] {
        let agent = Agent::new();
        let server = if arguments == ["exit7"] {
            "slow"
        } else {
            "good"
        };
        let mut launcher = agent.launcher(server, arguments[0]);
        if arguments[0] == "direct" {
            launcher.arg("x");
        }
        launcher.args(&arguments[1..]);
        // The box: a parent that starts the launcher, then is killed.
        let mut the_box = started_by("\"$@\" & wait", &launcher);
        for name in started {
            wait_for(&agent.path(name));
        }
        the_box.kill().expect("the box is killed");
        the_box.wait().expect("the box is gone");
        for name in started {
            assert!(
                ends(&agent.read(name)),
                "{arguments:?}: {name} outlived its box"
            );
        }
    }
}

/// **A launcher whose box was gone before it first looked ends its server too**: on macOS such a
/// process has launchd as its parent from the start.
#[cfg(target_os = "macos")]
#[test]
fn everything_ends_when_the_box_was_gone_before_the_launcher_started() {
    let agent = Agent::new();
    let launcher = agent.launcher("slow", "exit7");
    let started = Instant::now();
    let the_box = started_by("(sleep 0.3; exec \"$@\") &", &launcher);
    // Ends with the launcher, the last process that holds the shell's output.
    the_box.wait_with_output().expect("the launcher ends");
    let took = started.elapsed();
    assert!(took < Duration::from_secs(30), "took {took:?}");
    assert!(
        !agent.path("server.pid").exists() || ends(&agent.read("server.pid")),
        "the server outlived its box"
    );
}

/// The shell that runs `script`, with `launcher`'s command as its arguments.
fn started_by(script: &str, launcher: &Command) -> Child {
    let mut shell = Command::new("/bin/sh");
    shell
        .args(["-c", script, "sh"])
        .arg(launcher.get_program())
        .args(launcher.get_args())
        .stdin(Stdio::null())
        .stdout(Stdio::piped());
    for (name, value) in launcher.get_envs() {
        if let Some(value) = value {
            shell.env(name, value);
        }
    }
    shell.spawn().expect("the shell starts")
}

/// Whether the process `pid` ends within ten seconds; one that stays is ended here.
fn ends(pid: &str) -> bool {
    let until = Instant::now() + Duration::from_secs(10);
    while alive(pid) {
        if Instant::now() > until {
            let _ = Command::new("kill").arg(pid.trim()).status();
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

/// The status of `launcher`, which exits within ten seconds; one that stays is ended here.
fn exits(launcher: &mut Child) -> std::process::ExitStatus {
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = launcher.try_wait().expect("its status") {
            return status;
        }
        if Instant::now() > until {
            let _ = launcher.kill();
            panic!("the launcher stayed");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn pid_of(child: &Child) -> nix::unistd::Pid {
    nix::unistd::Pid::from_raw(i32::try_from(child.id()).expect("a pid"))
}

/// **A Ctrl-C reaches the client and not its server**, so the client can still call the server while
/// it cleans up, and its exit is the run's exit.
#[test]
fn a_ctrl_c_leaves_the_server_to_the_client() {
    use std::os::unix::process::CommandExt as _;
    let agent = Agent::new();
    let launcher = agent
        .launcher("good", "cleans-up")
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .expect("box __own-server starts");
    wait_for(&agent.path("client.trapped"));
    let group = nix::unistd::Pid::from_raw(-i32::try_from(launcher.id()).expect("a pid"));
    nix::sys::signal::kill(group, nix::sys::signal::Signal::SIGINT).expect("a signal");
    let output = launcher.wait_with_output().expect("the launcher exits");
    assert_eq!(output.status.code(), Some(9), "{output:?}");
    assert!(
        agent.path("server.lease-closed").exists(),
        "the server ended before its lease closed"
    );
}

/// The launcher's last connection to `server`, which it opens once the client has exited.
fn last_connection(server: &std::net::TcpListener) -> std::net::TcpStream {
    server.set_nonblocking(true).expect("non-blocking");
    let until = Instant::now() + START_LIMIT;
    loop {
        if let Ok((last, _)) = server.accept() {
            last.set_nonblocking(false).expect("blocking");
            return last;
        }
        assert!(Instant::now() < until, "no connection after the client's");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// **The server stops only after it has closed the client's connections**: the side that closes first
/// keeps the port for up to a minute, and the next run would get another one.
#[test]
fn the_server_sees_the_client_gone_before_it_stops() {
    use std::io::Read as _;
    let mut agent = Agent::new();
    let server = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("the server's port");
    agent.port = server.local_addr().expect("its address").port();
    let launcher = agent
        .launcher("good", "exit7")
        .spawn()
        .expect("box __own-server starts");
    let mut last = last_connection(&server);
    let mut said = Vec::new();
    last.read_to_end(&mut said)
        .expect("the launcher closes it first");
    assert_eq!(said, b"", "the launcher sends nothing, no password either");
    std::thread::sleep(Duration::from_millis(100));
    assert!(
        !agent.path("server.lease-closed").exists(),
        "the server was told to stop with a connection open"
    );
    drop(last);
    let output = launcher.wait_with_output().expect("the launcher exits");
    assert_eq!(output.status.code(), Some(7), "{output:?}");
    assert!(agent.path("server.lease-closed").exists());
}

/// **A stop signal ends the client, then its server**, for the same reason; a client that stays does
/// not keep its server from a clean end within the second that Box Core gives them.
#[test]
fn a_stop_signal_ends_the_client_and_then_its_server() {
    use std::os::unix::process::CommandExt as _;
    for (client, code, server_last) in [("cleans-up", 9, true), ("stays", 128 + 15, false)] {
        let agent = Agent::new();
        let mut launcher = agent
            .launcher("good", client)
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .expect("box __own-server starts");
        wait_for(&agent.path("client.trapped"));
        let until = Instant::now() + Duration::from_secs(1);
        let group = nix::unistd::Pid::from_raw(-i32::try_from(launcher.id()).expect("a pid"));
        nix::sys::signal::kill(group, nix::sys::signal::Signal::SIGTERM).expect("a signal");
        while launcher.try_wait().expect("its status").is_none() {
            assert!(Instant::now() < until, "{client}: Box Core would kill it");
            std::thread::sleep(Duration::from_millis(5));
        }
        let output = launcher.wait_with_output().expect("the launcher exits");
        assert_eq!(output.status.code(), Some(code), "{client}: {output:?}");
        assert_eq!(
            agent.path("server.stopped-last").exists(),
            server_last,
            "{client}: whether the server got the signal after the client was gone"
        );
        for name in ["client.pid", "server.pid"] {
            assert!(!alive(&agent.read(name)), "{client}: {name} stayed");
        }
    }
}

/// **A server and a client that ignore the stop signal end within the second that Box Core gives
/// them**: it kills the launcher then, and on macOS nothing else would end the server, which would
/// keep the port that the next run needs.
#[test]
fn a_stop_signal_ends_a_server_that_ignores_it() {
    use std::os::unix::process::CommandExt as _;
    for client in ["stays", "cleans-up"] {
        let agent = Agent::new();
        let mut launcher = agent
            .launcher("stuck", client)
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .expect("box __own-server starts");
        wait_for(&agent.path("client.trapped"));
        let group = nix::unistd::Pid::from_raw(-i32::try_from(launcher.id()).expect("a pid"));
        let asked = Instant::now();
        nix::sys::signal::kill(group, nix::sys::signal::Signal::SIGTERM).expect("a signal");
        let status = exits(&mut launcher);
        // 0.9 s, and more on a busy machine; without the limit, over 5 s or never.
        assert!(asked.elapsed() < Duration::from_secs(3), "{client}: late");
        assert!(!alive(&agent.read("server.pid")), "{client}: it stayed");
        let code = if client == "stays" { 128 + 15 } else { 9 };
        assert_eq!(status.code(), Some(code), "{client}: {status:?}");
    }
}

/// **A signal while the launcher waits for the server alone counts too**: the client has exited, so
/// no other process answers a Ctrl-C, and the server, which ignores its closed input, gets it.
#[test]
fn a_signal_after_the_client_exited_ends_its_server() {
    use nix::sys::signal::Signal;
    for signal in [Signal::SIGTERM, Signal::SIGINT] {
        for server in ["stuck", "lingers"] {
            let agent = Agent::new();
            let mut launcher = agent
                .launcher(server, "exit7")
                .stderr(Stdio::null())
                .spawn()
                .expect("box __own-server starts");
            wait_for(&agent.path("client.pid"));
            assert!(ends(&agent.read("client.pid")), "the client stayed");
            let asked = Instant::now();
            nix::sys::signal::kill(pid_of(&launcher), signal).expect("a signal");
            let status = exits(&mut launcher);
            assert!(asked.elapsed() < Duration::from_secs(3), "{signal}: late");
            assert!(!alive(&agent.read("server.pid")), "{signal}: it stayed");
            assert_eq!(status.code(), Some(7), "{signal}: {status:?}");
            assert_eq!(
                agent.path("server.cleaned").exists(),
                server == "lingers",
                "{signal}: whether the server had time to clean up"
            );
        }
    }
}

/// **The time of a stop signal starts when the signal comes**, also while the launcher waits for the
/// server to close its last connection, or Box Core would kill the launcher before the server. On
/// Linux a signal ends such a wait by itself, so only macOS can show a late one.
#[test]
fn a_signal_during_the_last_connection_ends_the_server_within_the_second() {
    let late = |_| {
        let mut agent = Agent::new();
        let server = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("the server's port");
        agent.port = server.local_addr().expect("its address").port();
        let mut launcher = agent
            .launcher("stuck", "exit7")
            .stderr(Stdio::null())
            .spawn()
            .expect("box __own-server starts");
        let _open = last_connection(&server);
        let asked = Instant::now();
        nix::sys::signal::kill(pid_of(&launcher), nix::sys::signal::Signal::SIGTERM)
            .expect("a signal");
        exits(&mut launcher);
        assert!(!alive(&agent.read("server.pid")), "it stayed");
        asked.elapsed() > Duration::from_millis(1200)
    };
    // 0.9 s, where a time that starts after the connection makes 1.3 s. A busy machine can be late
    // once.
    assert!(!(0..3).all(late), "late each time");
}

/// **A closed terminal ends no run that was started to outlive it**, as `nohup` starts one.
#[test]
fn an_ignored_hangup_stays_ignored() {
    let agent = Agent::new();
    let mut launcher = started_by(
        r#"trap '' HUP; exec "$@""#,
        &agent.launcher("good", "finishes"),
    );
    wait_for(&agent.path("client.pid"));
    let pid = pid_of(&launcher);
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGHUP).expect("a signal");
    std::thread::sleep(Duration::from_millis(200));
    std::fs::write(agent.path("finish"), "").expect("the go-ahead");
    let status = exits(&mut launcher);
    assert_eq!(status.code(), Some(0), "{status:?}");
}

/// **A Ctrl-C while the server starts ends the run**: no agent runs yet to answer it.
#[test]
fn a_ctrl_c_while_the_server_starts_ends_the_run() {
    let agent = Agent::new();
    let launcher = agent
        .launcher("stuck-at-start", "exit7")
        .stderr(Stdio::piped())
        .spawn()
        .expect("box __own-server starts");
    wait_for(&agent.path("server.trapped"));
    let pid = pid_of(&launcher);
    let asked = Instant::now();
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGINT).expect("a signal");
    let output = launcher.wait_with_output().expect("the launcher exits");
    assert!(asked.elapsed() < Duration::from_secs(5), "{output:?}");
    assert_eq!(output.status.code(), Some(128 + 2), "{output:?}");
    assert!(!agent.path("client.pid").exists(), "a client started");
    assert!(!alive(&agent.read("server.pid")), "the server stayed");
}

/// **A client that ended by itself keeps its own exit status when its server is gone too**, and only
/// a failed one gets the server's last errors. The launcher is held here until both have exited.
#[test]
fn a_client_that_ended_keeps_its_status_when_the_server_is_gone_too() {
    use nix::sys::signal::{Signal, kill};
    for (client, code) in [("finishes", 0), ("fails", 5)] {
        let agent = Agent::new();
        let launcher = agent
            .launcher("finishes", client)
            .stderr(Stdio::piped())
            .spawn()
            .expect("box __own-server starts");
        wait_for(&agent.path("client.pid"));
        let pid = pid_of(&launcher);
        kill(pid, Signal::SIGSTOP).expect("a signal");
        std::fs::write(agent.path("finish"), "").expect("the go-ahead");
        let until = Instant::now() + Duration::from_secs(10);
        for name in ["client.pid", "server.pid"] {
            while !exited(&agent.read(name)) {
                assert!(Instant::now() < until, "{name} still runs");
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        kill(pid, Signal::SIGCONT).expect("a signal");
        let output = launcher.wait_with_output().expect("the launcher exits");
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        let said = String::from_utf8_lossy(&output.stderr);
        assert_eq!(said.contains("server says finishes"), code != 0, "{said}");
    }
}

/// Whether the process `pid` has exited and waits for its parent to look.
fn exited(pid: &str) -> bool {
    let shown = Command::new("ps")
        .args(["-o", "stat=", "-p", pid.trim()])
        .output()
        .expect("ps runs");
    String::from_utf8_lossy(&shown.stdout)
        .trim()
        .starts_with('Z')
}

/// **A stop signal to the launcher reaches its direct command**, and the run ends with it.
#[test]
fn a_stop_signal_to_the_launcher_reaches_its_direct_command() {
    let agent = Agent::new();
    let mut launcher = agent
        .launcher("good", "direct")
        .args(["x", "forever"])
        .spawn()
        .expect("box __own-server starts");
    wait_for(&agent.path("client.pid"));
    let command = agent.read("client.pid");
    let pid = pid_of(&launcher);
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM).expect("a signal");
    let status = exits(&mut launcher);
    assert!(!alive(&command), "the direct command outlived the signal");
    assert_eq!(status.code(), Some(128 + 15), "{status:?}");
}

/// **When the server exits first, the client ends at once**, so a program that takes the port
/// right after the server dies gets no call. OpenCode's client calls again 1 s after its server
/// dies, with the password; this fake calls 0.2 s after.
#[test]
fn a_server_that_exits_first_ends_its_client_before_it_calls_again() {
    let agent = Agent::new();
    let launcher: Child = agent
        .launcher("dies", "reconnect")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("box __own-server starts");
    wait_for(&agent.path("server.exiting"));
    let impostor = std::net::TcpListener::bind(("127.0.0.1", agent.port))
        .expect("the port is free once the server is gone");
    let exiting = Instant::now();
    impostor.set_nonblocking(true).expect("non-blocking");
    let mut calls = 0;
    while exiting.elapsed() < Duration::from_millis(1500) {
        if impostor.accept().is_ok() {
            calls += 1;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let output = launcher.wait_with_output().expect("box __own-server exits");
    assert_eq!(calls, 0, "the client called the port after its server died");
    assert_eq!(output.status.code(), Some(4), "{output:?}");
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(
        said.contains("server exited") && said.contains("server says dies"),
        "{output:?}"
    );
    assert!(!said.contains('\x1b'), "{output:?}");
    assert!(
        !alive(&agent.read("client.pid")),
        "the client outlived its server"
    );
}

/// **The reason is on the operator's screen after the client is ended**: a full-screen client had no
/// time to leave the alternate screen itself, and what another client printed stays above the reason.
#[test]
fn a_server_that_exits_first_says_so_on_the_operators_screen() {
    use std::io::Read as _;
    let agent = Agent::new();
    let pair = nix::pty::openpty(None, None).expect("a terminal");
    let flags = nix::fcntl::OFlag::O_NONBLOCK;
    nix::fcntl::fcntl(
        std::os::fd::AsRawFd::as_raw_fd(&pair.master),
        nix::fcntl::FcntlArg::F_SETFL(flags),
    )
    .expect("a read that does not wait");
    let mut launcher = agent.launcher("dies", "forever");
    launcher.stdout(Stdio::null()).stderr(pair.slave);
    let status = launcher.status().expect("box __own-server runs");
    assert_eq!(status.code(), Some(4));
    let mut said = Vec::new();
    // Ends with an error once nothing is left to read. `launcher` still holds the terminal's other
    // end: macOS drops the unread text when the last one closes.
    let _ = std::fs::File::from(pair.master).read_to_end(&mut said);
    drop(launcher);
    for client in ["\x1b[?1049hTHE CLIENT", "THE CLIENT\r\n"] {
        let mut screen = vt100::Parser::new(24, 80, 0);
        screen.process(b"BEFORE\r\n");
        screen.process(client.as_bytes());
        screen.process(&said);
        let shown = screen.screen().contents();
        assert!(!screen.screen().alternate_screen(), "{shown}");
        assert!(
            shown.starts_with("BEFORE\n") && shown.contains("server says dies"),
            "{shown}"
        );
        assert_eq!(
            shown.contains("THE CLIENT\n"),
            !client.contains("1049h"),
            "{shown}"
        );
    }
}

/// **A command that is not the one `box run` writes is refused**, and starts nothing.
#[test]
fn a_command_box_run_did_not_write_is_refused() {
    let agent = Agent::new();
    for arguments in [
        vec!["--port", "0"],
        vec!["--port", "50123", "--ready-key", "url"],
        vec![
            "--port",
            "50123",
            "--port-flag",
            "--port",
            "--ready-key",
            "url",
            "--client-flag",
            "--server",
            "--password-variable",
            "P",
            "--server-arguments",
            "3",
            "serve",
        ],
    ] {
        let (output, _) = run(Command::new(env!("CARGO_BIN_EXE_box"))
            .arg("__own-server")
            .args(&arguments)
            .env("FAKE_DIR", agent.dir.path()));
        assert_eq!(output.status.code(), Some(2), "{arguments:?}: {output:?}");
    }
    assert!(!agent.path("server.pid").exists());
}
