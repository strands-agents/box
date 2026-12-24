//! An agent that starts itself again as its own server, through the `box` program.
#![cfg(target_os = "macos")]

use std::io::Read as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};

/// `box __own-server` for `program` with `arguments`, on port 23456, with its files in `folder`.
fn agent(folder: &Path, program: &str, arguments: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_box"));
    command
        .args(["__own-server", "23456", "--port", program])
        .args(arguments)
        .env("TMPDIR", folder);
    command
}

fn stdout(output: &Output) -> &str {
    std::str::from_utf8(&output.stdout).expect("text")
}

/// **A program that starts itself on port 0 gets the run's port**, however soon it does, and also when
/// it resolves the path that it was started by, as Bun does where it may read the folder of `box`. Its
/// other starts pass as given.
#[test]
fn a_program_that_starts_itself_on_port_0_gets_the_runs_port() {
    let folder = tempfile::tempdir().expect("a folder");
    // also a program that has the name of `box`
    let named_box = folder.path().join("box");
    std::os::unix::fs::symlink("/bin/bash", &named_box).expect("a link");
    let again = |program: &str, itself: &str, arguments: &str| {
        let script = format!("{itself} -c 'echo \"$0 $*\"' {arguments}");
        let output = agent(folder.path(), program, &["-c", &script])
            .output()
            .expect("box runs");
        assert!(output.status.success(), "{output:?}");
        stdout(&output).to_string()
    };
    let (given, resolved) = (r#""$BASH""#, r#""$(readlink -f "$BASH")""#);
    let named_box = named_box.to_str().expect("text");
    let serve = |program, itself| {
        let said = again(program, itself, "serve --port 0");
        assert_eq!(said, "serve --port 23456\n", "{program} by {itself}");
    };
    for _ in 0..20 {
        serve("/bin/bash", given);
    }
    serve("/bin/bash", resolved);
    serve(named_box, given);
    assert_eq!(again("/bin/bash", given, "askpass 0"), "askpass 0\n");
}

/// **The run ends as the agent ends**: by its own exit or by a signal, also a hangup, which the kernel
/// sends to `box` alone, and nothing stays in the folder.
#[test]
fn the_run_ends_as_the_agent_ends() {
    let folder = tempfile::tempdir().expect("a folder");
    let run = |script: &str, signal: Option<i32>| {
        let mut child = agent(folder.path(), "/bin/bash", &["-c", script])
            .stdout(Stdio::piped())
            .spawn()
            .expect("box runs");
        if let Some(signal) = signal {
            let mut first = [0; 1];
            let output = child.stdout.as_mut().expect("piped");
            output.read_exact(&mut first).expect("the agent runs");
            // SAFETY: `kill` of a child that is not waited for.
            unsafe { nix::libc::kill(child.id() as i32, signal) };
        }
        let status = child.wait().expect("it ends");
        let left: Vec<_> = std::fs::read_dir(folder.path())
            .expect("the folder")
            .collect();
        assert!(left.is_empty(), "{left:?}");
        status.code()
    };
    assert_eq!(run("exit 7", None), Some(7));
    // The default for a closed pipe, which the standard library ignores in `box`.
    assert_eq!(run("kill -PIPE $$", None), Some(141));
    let waits = "trap 'exit 9' HUP; echo; while :; do sleep 0.05; done";
    assert_eq!(run(waits, Some(nix::libc::SIGHUP)), Some(9));
    // Box Core signals the whole group, so the agent has its own; `box` waits for its answer.
    let answers = "echo; sleep 0.3; exit 5";
    assert_eq!(run(answers, Some(nix::libc::SIGTERM)), Some(5));
}

/// **The agent ends when the run that started it is killed**, also with no terminal, whose end would
/// tell it.
#[test]
fn the_agent_ends_when_the_run_is_killed() {
    let folder = tempfile::tempdir().expect("a folder");
    let agent = agent(folder.path(), "/bin/bash", &["-c", "echo; exec sleep 60"]);
    // stands for `box run`, the parent
    let mut the_box = Command::new("/bin/sh")
        .args(["-c", "\"$0\" \"$@\" & wait"])
        .arg(agent.get_program())
        .args(agent.get_args())
        .env("TMPDIR", folder.path())
        .stdout(Stdio::piped())
        .spawn()
        .expect("sh runs");
    let mut output = the_box.stdout.take().expect("piped");
    output.read_exact(&mut [0; 1]).expect("the agent runs");
    let started = std::time::Instant::now();
    the_box.kill().expect("killed");
    the_box.wait().expect("it ends");
    // until neither the agent nor its launcher holds the pipe
    output.read_to_end(&mut Vec::new()).expect("the end");
    assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
}

/// **An agent that cannot start says why.**
#[test]
fn an_agent_that_cannot_start_says_why() {
    let folder = tempfile::tempdir().expect("a folder");
    let output = agent(folder.path(), "/no/such/agent", &[])
        .output()
        .expect("box runs");
    assert_eq!(output.status.code(), Some(1));
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("starting the agent: No such file"), "{said}");
}
