//! `hash`, `command -v`, and `type` find a declared tool's bare name, and running it is still decided.

mod support;

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use box_shell::{EffectAttempt, EffectInterceptor, EffectOutcome, EffectPermit, HostSpawner};

/// Records each decision: a `shell:exec` of a program, a `shell:spawn` of a host file, and any
/// other effect as it reads.
struct Recorder(Arc<Mutex<Vec<String>>>);

#[async_trait]
impl EffectInterceptor for Recorder {
    async fn intercept(&self, effect: &EffectAttempt<'_>) -> io::Result<Box<dyn EffectPermit>> {
        match effect {
            EffectAttempt::ShellRun { program, .. } => {
                self.0.lock().unwrap().push(format!("exec {program}"));
            }
            EffectAttempt::ShellSpawn { program_path, .. } => {
                self.0.lock().unwrap().push(format!("spawn {program_path}"));
            }
            other => self.0.lock().unwrap().push(format!("{other:?}")),
        }
        Ok(Box::new(Pass))
    }
}

struct Pass;

#[async_trait]
impl EffectPermit for Pass {
    fn record_opened(&mut self) -> io::Result<()> {
        Ok(())
    }

    async fn record_outcome(self: Box<Self>, _outcome: EffectOutcome) -> io::Result<()> {
        Ok(())
    }

    fn mark_indeterminate(self: Box<Self>) {}
}

/// Answers each spawn with `TOOL-RAN`.
fn spawner() -> HostSpawner {
    Arc::new(|_spawn: box_shell::HostSpawn| {
        Box::pin(async {
            Ok(box_shell::HostSpawnOutcome {
                status: 0,
                stdout: b"TOOL-RAN\n".to_vec(),
                stderr: Vec::new(),
            })
        })
    })
}

/// An executable file at `dir/rg`, canonical.
fn tool_file(dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let file = dir.canonicalize().expect("canonical dir").join("rg");
    std::fs::write(&file, "#!/bin/sh\n").expect("tool file");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    file
}

/// Run each of `commands` in one Shell that declares `rg` as `file`, and return each output with
/// the decisions it raised.
fn run(file: &Path, commands: &[&str]) -> Vec<(strands_shell::Output, Vec<String>)> {
    run_with_path(file, None, commands)
}

/// [`run`], with the host folder `path` served at `/tools` and that folder alone on `PATH`.
fn run_with_path(
    file: &Path,
    path: Option<&Path>,
    commands: &[&str],
) -> Vec<(strands_shell::Output, Vec<String>)> {
    let decisions = Arc::new(Mutex::new(Vec::new()));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let local = tokio::task::LocalSet::new();
    runtime.block_on(local.run_until(async {
        let mut builder = support::builder();
        if let Some(path) = path {
            builder = builder
                .bind_direct(path.to_str().expect("UTF-8 folder"), "/tools")
                .env("PATH", "/tools");
        }
        let mut shell = builder
            .effect_interceptor(Arc::new(Recorder(Arc::clone(&decisions))))
            .host_spawner(spawner())
            .programs(Arc::new(BTreeMap::from([(
                "rg".to_string(),
                file.to_path_buf(),
            )])))
            .build()
            .unwrap();
        let mut outs = Vec::new();
        for command in commands {
            decisions.lock().unwrap().clear();
            let out = shell.run(command).await;
            outs.push((out, decisions.lock().unwrap().clone()));
        }
        outs
    }))
}

/// Each lookup builtin finds a declared tool and raises no decision about it: `hash`, `type`, and
/// `which` are a `shell:exec` of the builtin alone, and `command` raises none.
#[test]
fn hash_command_v_type_and_which_find_a_declared_tool() {
    let dir = tempfile::tempdir().expect("dir");
    let file = tool_file(dir.path());
    let queries: [(&str, &str, &[&str]); 5] = [
        ("hash rg", "", &["exec hash"]),
        ("command -v rg", "rg\n", &[]),
        ("command -V rg", "rg is a shell builtin\n", &[]),
        ("type rg", "rg is a shell builtin\n", &["exec type"]),
        ("which rg", "rg\n", &["exec which"]),
    ];
    let commands: Vec<&str> = queries.iter().map(|(query, _, _)| *query).collect();
    for ((query, stdout, expected), (out, decisions)) in queries.iter().zip(run(&file, &commands)) {
        assert_eq!(out.status, 0, "{query}: {}", out.stderr);
        assert_eq!(out.stderr, "", "{query}");
        assert_eq!(
            (
                out.stdout.as_str(),
                decisions
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .as_slice()
            ),
            (*stdout, *expected),
            "{query}"
        );
    }
}

/// Claude Code's guard keeps the declared tool, so `rg` runs it after one spawn decision.
#[test]
fn a_hash_guard_keeps_the_declared_tool() {
    let dir = tempfile::tempdir().expect("dir");
    let file = tool_file(dir.path());
    let guard = "if ! hash rg 2>/dev/null && ! typeset -f rg >/dev/null 2>&1; then \
                 function rg { echo FUNCTION-RAN; }; fi\nrg --version";
    let (out, decisions) = run(&file, &[guard]).remove(0);
    assert_eq!(out.status, 0, "{}", out.stderr);
    assert_eq!(out.stdout, "TOOL-RAN\n");
    let tool: Vec<_> = decisions.iter().filter(|d| d.contains("rg")).collect();
    assert_eq!(
        tool,
        [&format!("spawn {}", file.display())],
        "{decisions:?}"
    );
}

/// Run `command` in a Shell that declares `rg` as `file` and writes fd 1 and fd 2 through channel
/// writers, as Box's Program does, and return its status with everything each stream received.
fn run_on_writers(file: &Path, command: &str) -> (i32, String, String) {
    use strands_shell::os::{STDERR, STDOUT};
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let local = tokio::task::LocalSet::new();
    runtime.block_on(local.run_until(async {
        let mut shell = support::builder()
            .effect_interceptor(Arc::new(Recorder(Arc::default())))
            .host_spawner(spawner())
            .programs(Arc::new(BTreeMap::from([(
                "rg".to_string(),
                file.to_path_buf(),
            )])))
            .build()
            .unwrap();
        let (stdout_tx, mut stdout_rx) = tokio::sync::mpsc::channel(64);
        let (stderr_tx, mut stderr_rx) = tokio::sync::mpsc::channel(64);
        shell.proc.set_channel_writer(STDOUT, stdout_tx);
        shell.proc.set_channel_writer(STDERR, stderr_tx);
        let out = shell.run(command).await;
        drop(shell);
        let mut stdout = out.stdout;
        while let Some(chunk) = stdout_rx.recv().await {
            stdout.push_str(std::str::from_utf8(&chunk).expect("UTF-8 stdout"));
        }
        let mut stderr = out.stderr;
        while let Some(chunk) = stderr_rx.recv().await {
            stderr.push_str(std::str::from_utf8(&chunk).expect("UTF-8 stderr"));
        }
        (out.status, stdout, stderr)
    }))
}

/// The `command -v` guard finds a declared tool and prints nothing, because its `>/dev/null` holds
/// both when the Shell captures output and when it writes through channel writers as Box does.
#[test]
fn a_silenced_command_v_guard_finds_a_declared_tool() {
    let dir = tempfile::tempdir().expect("dir");
    let file = tool_file(dir.path());
    let guard = "if command -v rg >/dev/null 2>&1; then echo HAVE; else echo MISSING; fi";
    let (out, _) = run(&file, &[guard]).remove(0);
    assert_eq!(out.status, 0, "{}", out.stderr);
    assert_eq!((out.stdout.as_str(), out.stderr.as_str()), ("HAVE\n", ""));
    let (status, stdout, stderr) = run_on_writers(&file, guard);
    assert_eq!(status, 0, "{stderr}");
    assert_eq!((stdout.as_str(), stderr.as_str()), ("HAVE\n", ""));
}

/// A declared name runs its file ahead of a file of that name on the Shell's `PATH`, and the Shell
/// neither looks for nor decides the `PATH` file.
#[test]
fn a_declared_tool_runs_ahead_of_the_shells_path() {
    let dir = tempfile::tempdir().expect("dir");
    let file = tool_file(dir.path());
    let on_path = tempfile::tempdir().expect("path dir");
    tool_file(on_path.path());
    let (out, decisions) = run_with_path(&file, Some(on_path.path()), &["rg --version"]).remove(0);
    assert_eq!(out.status, 0, "{}", out.stderr);
    assert_eq!(decisions, [format!("spawn {}", file.display())]);
}

/// A shell function named like the tool still wins the lookup, as it does in bash; the pinned Shell
/// asks the fallback only after functions, and this guards the order `docs/user/shell.md` states.
#[test]
fn a_function_still_shadows_a_declared_tool() {
    let dir = tempfile::tempdir().expect("dir");
    let file = tool_file(dir.path());
    let (out, _) = run(&file, &["rg() { :; }\ntype rg"]).remove(0);
    assert_eq!(out.status, 0, "{}", out.stderr);
    assert_eq!(out.stdout, "rg is a shell function\n");
}

/// A declared tool whose file is gone, or is no longer executable, is not found, as bash does not
/// find a program it cannot run.
#[test]
fn a_declared_tool_that_cannot_run_is_not_found() {
    use std::os::unix::fs::PermissionsExt as _;
    let gone = tempfile::tempdir().expect("dir");
    let gone_file = tool_file(gone.path());
    std::fs::remove_file(&gone_file).expect("remove");
    let unexecutable = tempfile::tempdir().expect("dir");
    let unexecutable_file = tool_file(unexecutable.path());
    std::fs::set_permissions(&unexecutable_file, std::fs::Permissions::from_mode(0o644))
        .expect("chmod");
    for file in [gone_file, unexecutable_file] {
        let (out, _) = run(&file, &["hash rg"]).remove(0);
        assert_eq!(out.status, 1, "{}: {}", file.display(), out.stdout);
        assert!(
            out.stderr.contains("hash: rg: not found"),
            "{}: {}",
            file.display(),
            out.stderr
        );
    }
}
