//! Linux commands start without the retired platform opt-ins.

#![cfg(target_os = "linux")]

#[path = "support/bounded_output.rs"]
mod bounded_output;
#[path = "support/descendants.rs"]
mod descendants;
#[path = "support/fixture.rs"]
mod fixture;

use std::ffi::{OsStr, OsString};
use std::net::TcpListener;
use std::os::unix::ffi::OsStringExt;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const LEGACY_OPT_IN: &str = "EXPERIMENTAL_LINUX_SUPPORT";
const X86_OPT_IN: &str = "EXPERIMENTAL_X86_SUPPORT";

fn command(legacy: Option<&OsStr>, x86: Option<&OsStr>, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_strands-box"));
    command
        .env_remove(LEGACY_OPT_IN)
        .env_remove(X86_OPT_IN)
        .args(args);
    if let Some(value) = legacy {
        command.env(LEGACY_OPT_IN, value);
    }
    if let Some(value) = x86 {
        command.env(X86_OPT_IN, value);
    }
    command.output().expect("execute the Box command")
}

fn values() -> Vec<Option<OsString>> {
    vec![
        None,
        Some(OsString::from("")),
        Some(OsString::from("TRUE")),
        Some(OsString::from("true")),
        Some(OsString::from("1")),
        Some(OsString::from("FALSE")),
        Some(OsString::from(" TRUE")),
        Some(OsString::from("TRUE ")),
        Some(OsString::from_vec(vec![0xff])),
    ]
}

#[test]
fn linux_run_validates_configuration_regardless_of_legacy_opt_in() {
    let directory = tempfile::tempdir().expect("create configuration parent");
    let config = directory.path().join("missing-linux-config.toml");
    for value in values() {
        let output = command(
            value.as_deref(),
            None,
            &[
                "run",
                "--config",
                config.to_str().expect("UTF-8 temporary path"),
            ],
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{stderr}");
        assert!(stderr.contains("missing-linux-config.toml"), "{stderr}");
        assert!(!stderr.contains(LEGACY_OPT_IN), "{stderr}");
        assert!(!stderr.contains(X86_OPT_IN), "{stderr}");
    }
}

#[test]
fn linux_schema_validates_configuration_regardless_of_legacy_opt_in() {
    let directory = tempfile::tempdir().expect("create output parent");
    let destination = directory.path().join("schema");
    let config = directory.path().join("missing-linux-schema.toml");
    for value in values() {
        let output = command(
            value.as_deref(),
            None,
            &[
                "policy",
                "generate-schema",
                "--config",
                config.to_str().expect("UTF-8 temporary path"),
                "--output-dir",
                destination.to_str().expect("UTF-8 temporary path"),
            ],
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{stderr}");
        assert!(stderr.contains("missing-linux-schema.toml"), "{stderr}");
        assert!(!stderr.contains(LEGACY_OPT_IN), "{stderr}");
        assert!(!stderr.contains(X86_OPT_IN), "{stderr}");
        assert!(!destination.exists());
    }
}

#[test]
fn linux_commands_validate_configuration_regardless_of_x86_opt_in() {
    let directory = tempfile::tempdir().expect("create configuration parent");
    let config = directory.path().join("missing-platform-config.toml");
    let destination = directory.path().join("schema");
    let config_text = config.to_str().expect("UTF-8 temporary path");
    let destination_text = destination.to_str().expect("UTF-8 temporary path");
    for value in values() {
        for args in [
            vec!["run", "--config", config_text],
            vec![
                "policy",
                "generate-schema",
                "--config",
                config_text,
                "--output-dir",
                destination_text,
            ],
        ] {
            let output = command(None, value.as_deref(), &args);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success(), "{stderr}");
            assert!(stderr.contains("missing-platform-config.toml"), "{stderr}");
            assert!(!stderr.contains(X86_OPT_IN), "{stderr}");
            assert!(!destination.exists());
        }
    }
}

#[test]
fn linux_workload_runs_without_startup_opt_ins() {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    let configured = fixture::Request::with_policy(
        "linux-default-startup",
        "permit(principal, action, resource);",
    )
    .expect();
    let mut command = configured.command_for("/bin/bash");
    command
        .env_remove(LEGACY_OPT_IN)
        .env_remove(X86_OPT_IN)
        .args(["-c", "printf 'linux-startup-ok\n'"]);
    let output = bounded_output::bounded_output(command);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"linux-startup-ok\n");
}

/// **A run that is paused and continued while it starts goes on with its start**, in a box that also
/// waits for ingress.
#[test]
fn a_start_goes_on_after_a_pause() {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    let free = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    let configured = fixture::Request::with_config(
        "linux-paused-start",
        "permit(principal, action, resource);",
        &format!(
            "[[agent.ingress]]\nlisten = \"127.0.0.1:{port}\"\nworkload_port = 8080\n\
             [experimental-features]\ningress = true\n"
        ),
    )
    .expect();
    let mut command = configured.command_for("/bin/bash");
    command.args(["-c", "printf 'linux-startup-ok\n'"]);
    let mut run = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    while run.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            run.kill().unwrap();
            panic!("the run did not end in 60 seconds");
        }
        for signal in [libc::SIGSTOP, libc::SIGCONT] {
            for process in [vec![run.id()], descendants::descendants(run.id())].concat() {
                // SAFETY: a signal to a process that this test started.
                unsafe { libc::kill(process as i32, signal) };
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    let output = run.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert_eq!(output.stdout, b"linux-startup-ok\n", "{stderr}");
}

#[test]
fn linux_help_and_version_remain_available_without_opt_in() {
    for args in [
        &["--help"][..],
        &["--version"][..],
        &["run", "--help"][..],
        &["policy", "generate-schema", "--help"][..],
    ] {
        let output = command(None, None, args);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!output.stdout.is_empty());
    }
}

#[cfg(not(feature = "native-filesystem-policy"))]
#[test]
fn native_policy_without_compiled_support_is_refused_before_state_or_schema_creation() {
    let directory = tempfile::tempdir().expect("create the native-selection fixture");
    let config = directory.path().join("box.toml");
    let state = directory.path().join("state");
    let schema = directory.path().join("schema");
    let config_text = config.to_str().expect("UTF-8 configuration path");
    let schema_text = schema.to_str().expect("UTF-8 schema path");
    for selection in ["", "native-filesystem-policy = false\n"] {
        std::fs::write(
            &config,
            format!(
                "name = \"native-build-refusal\"\nbox_dir = {state:?}\n\
                 [experimental-features]\nnative-filesystem-policy = true\n\
                 [agent]\ncommand = [\"/bin/true\"]\n{selection}"
            ),
        )
        .expect("write the enabled native policy configuration");
        for args in [
            vec!["run", "--config", config_text],
            vec![
                "policy",
                "generate-schema",
                "--config",
                config_text,
                "--output-dir",
                schema_text,
            ],
        ] {
            let output = command(None, None, &args);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                !output.status.success(),
                "native selection without compiled support must be refused"
            );
            assert!(
                stderr.contains("experimental feature `native-filesystem-policy` requires"),
                "{stderr}"
            );
            assert!(!state.exists(), "refusal must precede state creation");
            assert!(!schema.exists(), "refusal must precede schema creation");
        }
    }
    std::fs::write(
        &config,
        format!(
            "name = \"native-build-refusal\"\nbox_dir = {state:?}\n\
             [experimental-features]\nnative-filesystem-policy = false\n"
        ),
    )
    .expect("write the disabled native policy control");
    let output = command(
        None,
        None,
        &[
            "policy",
            "generate-schema",
            "--config",
            config_text,
            "--output-dir",
            schema_text,
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        schema.exists(),
        "the disabled-feature control must generate a schema"
    );
}

#[cfg(all(
    any(target_arch = "aarch64", target_arch = "x86_64"),
    target_pointer_width = "64",
    feature = "native-filesystem-policy"
))]
#[test]
fn native_policy_schema_accepts_supported_linux_architectures() {
    let directory = tempfile::tempdir().expect("create the native-selection fixture");
    let config = directory.path().join("box.toml");
    let state = directory.path().join("state");
    for (index, selection) in ["", "native-filesystem-policy = false\n"]
        .into_iter()
        .enumerate()
    {
        let schema = directory.path().join(format!("schema-{index}"));
        std::fs::write(
            &config,
            format!(
                "name = \"native-linux-selection\"\nbox_dir = {state:?}\n\
                 [experimental-features]\nnative-filesystem-policy = true\n\
                 [agent]\ncommand = [\"/bin/true\"]\n{selection}"
            ),
        )
        .expect("write the native policy configuration");
        let output = command(
            None,
            None,
            &[
                "policy",
                "generate-schema",
                "--config",
                config.to_str().expect("UTF-8 configuration path"),
                "--output-dir",
                schema.to_str().expect("UTF-8 schema path"),
            ],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(schema.exists(), "native selection must generate a schema");
        assert!(
            !state.exists(),
            "schema generation must not create Box state"
        );
    }
}
