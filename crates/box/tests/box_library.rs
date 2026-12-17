//! Process protections and repeat-run refusal through the public library entry point.

// Lines a test helper writes to stderr are test output, not Box Core messages.
#![allow(clippy::print_stderr)]

#[cfg(unix)]
#[path = "support/bounded_output.rs"]
mod bounded_output;
#[cfg(unix)]
#[path = "support/fixture.rs"]
mod fixture;

#[cfg(unix)]
fn main() {
    if reload_tests::dispatch()
        || decision_tests::dispatch()
        || terminal_tests::dispatch()
        || event_tests::dispatch()
    {
        return;
    }
    #[cfg(target_os = "macos")]
    if let Some(home) = std::env::var_os("BOX_TEST_INSTALLATION") {
        let home = std::path::PathBuf::from(home);
        let code = strands_box::run(
            home.join("box.toml"),
            Vec::new(),
            strands_box::RunOptions {
                on_ready: Some(Box::new(|| {
                    std::os::unix::fs::symlink("new", home.join("packages/next"))?;
                    std::fs::rename(home.join("packages/next"), home.join("packages/current"))
                })),
                ..Default::default()
            },
        );
        std::process::exit(if code == std::process::ExitCode::SUCCESS {
            0
        } else {
            1
        });
    }
    #[cfg(target_os = "linux")]
    if std::env::args().any(|argument| argument == "--linux-startup") {
        // SAFETY: this isolated probe holds no Box credentials or workload.
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) }, 0);
        let mut called = false;
        assert_eq!(
            strands_box::run(
                "/missing-linux-library.toml".into(),
                Vec::new(),
                strands_box::RunOptions {
                    on_ready: Some(Box::new(|| {
                        called = true;
                        Ok(())
                    })),
                    ..Default::default()
                },
            ),
            std::process::ExitCode::FAILURE
        );
        assert!(called, "startup reaches the callback without an opt-in");
        // SAFETY: PR_GET_DUMPABLE reads this isolated process's current setting.
        assert_eq!(
            unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0) },
            0,
            "startup applies process hardening without an opt-in"
        );
        assert_eq!(
            strands_box::generate_policy_schema(
                "/missing-linux-schema.toml".into(),
                "/missing-linux-schema-output".into(),
            ),
            std::process::ExitCode::FAILURE
        );
        return;
    }
    if let [_, mode, config, malformed, valid] = std::env::args().collect::<Vec<_>>().as_slice()
        && mode == "--box-id-retry"
    {
        let attempt = |box_id: &str| {
            strands_box::run(
                config.into(),
                Vec::new(),
                strands_box::RunOptions {
                    box_id: Some(box_id.to_string()),
                    ..Default::default()
                },
            )
        };
        assert_eq!(attempt(malformed), std::process::ExitCode::FAILURE);
        std::process::exit(if attempt(valid) == std::process::ExitCode::SUCCESS {
            0
        } else {
            1
        });
    }
    if let [_, mode, config, rest @ ..] = std::env::args().collect::<Vec<_>>().as_slice()
        && mode == "--box-id"
    {
        let code = strands_box::run(
            config.into(),
            Vec::new(),
            strands_box::RunOptions {
                box_id: rest.first().cloned(),
                ..Default::default()
            },
        );
        std::process::exit(if code == std::process::ExitCode::SUCCESS {
            0
        } else {
            1
        });
    }
    if std::env::args().any(|argument| argument == "--probe") {
        hardening_and_repeat_run();
        return;
    }
    if std::env::args().any(|argument| argument == "--callback-config") {
        let directory = tempfile::tempdir().unwrap();
        let config = directory.path().join("created-by-callback.toml");
        let code = strands_box::run(
            config.clone(),
            Vec::new(),
            strands_box::RunOptions {
                on_ready: Some(Box::new(|| std::fs::write(&config, "["))),
                ..Default::default()
            },
        );
        assert_eq!(code, std::process::ExitCode::FAILURE);
        assert!(config.exists());
        return;
    }
    if std::env::args().any(|argument| argument == "--callback-error") {
        let code = strands_box::run(
            "/missing-callback-config.toml".into(),
            Vec::new(),
            strands_box::RunOptions {
                on_ready: Some(Box::new(|| Err(std::io::Error::other("callback refused")))),
                ..Default::default()
            },
        );
        assert_eq!(code, std::process::ExitCode::FAILURE);
        return;
    }

    #[cfg(target_os = "macos")]
    symlinked_library_keeps_helpers_after_upgrade();

    let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
        .arg("--probe")
        .env_remove("EXPERIMENTAL_LINUX_SUPPORT")
        .env_remove("EXPERIMENTAL_X86_SUPPORT")
        .output()
        .expect("run the library probe");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(stderr.contains("missing.toml"), "{stderr}");
    assert!(
        stderr.lines().any(|line| {
            line == "strands-box: error[B0106]: refusing to run: this process already attempted to run a box"
        }),
        "{stderr}"
    );
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("--callback-error")
        .env_remove("EXPERIMENTAL_LINUX_SUPPORT")
        .env_remove("EXPERIMENTAL_X86_SUPPORT")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(
        stderr.contains("on_ready callback failed: callback refused"),
        "{stderr}"
    );
    assert!(!stderr.contains("missing-callback-config.toml"), "{stderr}");

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("--callback-config")
        .env_remove("EXPERIMENTAL_LINUX_SUPPORT")
        .env_remove("EXPERIMENTAL_X86_SUPPORT")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(stderr.contains("cannot parse config file"), "{stderr}");
    assert!(
        !stderr.contains("cannot read configuration source"),
        "{stderr}"
    );

    #[cfg(target_os = "linux")]
    for value in [None, Some("TRUE"), Some("true"), Some("1"), Some("FALSE")] {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .arg("--linux-startup")
            .env_remove("EXPERIMENTAL_LINUX_SUPPORT")
            .env_remove("EXPERIMENTAL_X86_SUPPORT");
        if let Some(value) = value {
            command.env("EXPERIMENTAL_LINUX_SUPPORT", value);
        }
        let output = command.output().expect("run the Linux startup probe");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        assert!(stderr.contains("missing-linux-library.toml"), "{stderr}");
        assert!(stderr.contains("missing-linux-schema.toml"), "{stderr}");
        assert!(!stderr.contains("EXPERIMENTAL_LINUX_SUPPORT"), "{stderr}");
    }
    #[cfg(target_os = "linux")]
    linux_library_ignores_retired_x86_opt_in();
    #[cfg(target_os = "macos")]
    a_supplied_box_id_names_the_box_and_its_telemetry();
    reload_tests::suite(false);
    reload_tests::suite(true);
    decision_tests::suite();
    terminal_tests::core_lines_reach_a_piped_stderr_while_a_library_terminal_runs();
    event_tests::suite();
}

/// **A caller-supplied box ID names a new box, its record, and its telemetry, and a configured box
/// refuses any other ID.**
#[cfg(target_os = "macos")]
fn a_supplied_box_id_names_the_box_and_its_telemetry() {
    let parent = tempfile::Builder::new()
        .prefix("bid")
        .tempdir_in("/tmp")
        .expect("short box parent");
    let parent = parent.path().canonicalize().expect("canonical box parent");
    let workspace = parent.join("workspace");
    std::fs::create_dir(&workspace).expect("workspace");
    let config_for = |folder: &str| {
        let config = parent.join(format!("{folder}.toml"));
        std::fs::write(
            &config,
            format!(
                "name = \"probe\"\nbox_dir = {:?}\n\n[agent]\ncommand = [\"/usr/bin/true\"]\n\
                 workspace = {:?}\nenv = {{ PATH = \"/usr/bin:/bin\" }}\n",
                parent.join(folder).display().to_string(),
                workspace.display().to_string(),
            ),
        )
        .expect("box configuration");
        config
    };
    let host = parent.join("bin");
    std::fs::create_dir(&host).expect("host directory");
    std::fs::copy(std::env::current_exe().unwrap(), host.join("host")).expect("host program");
    let built = std::path::Path::new(env!("CARGO_BIN_EXE_strands-box"))
        .parent()
        .expect("build directory");
    for helper in ["strands-box-sock-alias", "strands-box-contain-trampoline"] {
        std::fs::copy(built.join(helper), host.join(helper)).expect("helper beside the host");
    }
    let run = |config: &std::path::Path, box_id: Option<&str>| {
        let mut command = std::process::Command::new(host.join("host"));
        command
            .arg("--box-id")
            .arg(config)
            .args(box_id)
            .env_remove("EXPERIMENTAL_LINUX_SUPPORT")
            .env_remove("EXPERIMENTAL_X86_SUPPORT");
        let output = command.output().expect("run the box ID probe");
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };
    let stored = |folder: &str| {
        let record = std::fs::read_to_string(parent.join(folder).join("private/box.toml"))
            .expect("stored record");
        record
            .lines()
            .find_map(|line| line.strip_prefix("box_id = "))
            .map(|value| value.trim_matches('"').to_string())
            .expect("stored box_id")
    };

    let supplied = "claude-code-wit-3f9a1c0e7b2d4a6f";
    let config = config_for(supplied);
    let (ok, stderr) = run(&config, Some(supplied));
    assert!(ok, "{stderr}");
    assert!(
        stderr.contains(&format!("strands-box: note[B0301]: box {supplied} created")),
        "{stderr}"
    );
    assert_eq!(stored(supplied), supplied);
    let records = std::fs::read_to_string(
        parent
            .join(supplied)
            .join("private/telemetry/records.jsonl"),
    )
    .expect("default telemetry records");
    assert!(
        records.contains(&format!(
            "{{\"key\":\"strands.box.name\",\"value\":{{\"stringValue\":\"{supplied}\"}}}}"
        )),
        "{records}"
    );

    let (ok, stderr) = run(&config, Some(supplied));
    assert!(ok, "the same ID reopens its box: {stderr}");
    let (ok, stderr) = run(&config, Some("claude-code-wit-0000000000000000"));
    assert!(!ok, "another ID must be refused");
    assert!(stderr.contains("does not match this box"), "{stderr}");
    assert_eq!(stored(supplied), supplied);

    let retried = "claude-code-wit-aaaaaaaaaaaaaaaa";
    let retry_config = config_for(retried);
    let output = std::process::Command::new(host.join("host"))
        .arg("--box-id-retry")
        .arg(&retry_config)
        .arg("claude-code-wit-AAAAAAAAAAAAAAAA")
        .arg(retried)
        .env_remove("EXPERIMENTAL_LINUX_SUPPORT")
        .env_remove("EXPERIMENTAL_X86_SUPPORT")
        .output()
        .expect("run the box ID retry probe");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "a malformed ID must leave the run attempt for a corrected one: {stderr}"
    );
    assert!(stderr.contains("is invalid"), "{stderr}");
    assert!(!stderr.contains("already attempted"), "{stderr}");
    assert_eq!(stored(retried), retried);

    let generated_config = config_for("generated");
    let (ok, stderr) = run(&generated_config, None);
    assert!(ok, "{stderr}");
    let generated = stored("generated");
    assert!(
        generated.starts_with("box-") && generated.len() == "box-".len() + 16,
        "{generated}"
    );
}

#[cfg(target_os = "linux")]
fn linux_library_ignores_retired_x86_opt_in() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    for value in [
        None,
        Some(OsString::from("")),
        Some(OsString::from("TRUE")),
        Some(OsString::from("true")),
        Some(OsString::from("1")),
        Some(OsString::from("FALSE")),
        Some(OsString::from(" TRUE")),
        Some(OsString::from("TRUE ")),
        Some(OsString::from_vec(vec![0xff])),
    ] {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .arg("--linux-startup")
            .env_remove("EXPERIMENTAL_LINUX_SUPPORT")
            .env_remove("EXPERIMENTAL_X86_SUPPORT");
        if let Some(value) = value {
            command.env("EXPERIMENTAL_X86_SUPPORT", value);
        }
        let output = command.output().expect("run the platform startup probe");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        assert!(stderr.contains("missing-linux-library.toml"), "{stderr}");
        assert!(stderr.contains("missing-linux-schema.toml"), "{stderr}");
        assert!(!stderr.contains("EXPERIMENTAL_X86_SUPPORT"), "{stderr}");
        assert!(!stderr.contains("EXPERIMENTAL_LINUX_SUPPORT"), "{stderr}");
    }
}

#[cfg(target_os = "macos")]
fn symlinked_library_keeps_helpers_after_upgrade() {
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::Path;
    use std::process::Command;

    let directory = tempfile::Builder::new()
        .prefix("bi")
        .tempdir_in("/var/tmp")
        .unwrap();
    let home = directory.path().canonicalize().unwrap();
    let release = home.join("packages/old");
    fs::create_dir_all(&release).unwrap();
    fs::create_dir_all(home.join("packages/new")).unwrap();
    fs::create_dir(home.join("bin")).unwrap();
    fs::create_dir(home.join("project")).unwrap();
    fs::copy(std::env::current_exe().unwrap(), release.join("boxy")).unwrap();
    let built = Path::new(env!("CARGO_BIN_EXE_strands-box"))
        .parent()
        .unwrap();
    let helpers = ["strands-box-sock-alias", "strands-box-contain-trampoline"];
    for helper in helpers {
        fs::copy(built.join(helper), release.join(helper)).unwrap();
    }
    symlink("../packages/current/boxy", home.join("bin/boxy")).unwrap();
    fs::write(
        home.join("policy.dw"),
        r#"
permit(principal, action == Box::Action::"shell:exec", resource)
when { context.input.command == "printf helper-ok" };
"#,
    )
    .unwrap();
    fs::write(
        home.join("box.toml"),
        format!(
            r#"
name = "installation"
box_dir = "{home}/state"
policy = "{home}/policy.dw"
[agent]
command = ["/bin/bash", "--noprofile", "--norc", "-c", "bash -c 'printf helper-ok'"]
workspace = "{home}/project"
"#,
            home = home.display()
        ),
    )
    .unwrap();
    for missing in [None, Some(helpers[0]), Some(helpers[1])] {
        if home.join("state").exists() {
            fs::remove_dir_all(home.join("state")).unwrap();
        }
        let current = home.join("packages/current");
        if current.exists() {
            fs::remove_file(&current).unwrap();
        }
        symlink("old", &current).unwrap();
        if let Some(helper) = missing {
            fs::rename(
                release.join(helper),
                release.join(format!("{helper}.saved")),
            )
            .unwrap();
        }
        let mut command = Command::new(home.join("bin/boxy"));
        command
            .env("BOX_TEST_INSTALLATION", &home)
            .env("HOME", &home);
        let output = bounded_output::bounded_output(command);
        if let Some(helper) = missing {
            fs::rename(
                release.join(format!("{helper}.saved")),
                release.join(helper),
            )
            .unwrap();
            assert!(!output.status.success(), "missing {helper} must fail");
            assert!(String::from_utf8_lossy(&output.stderr).contains(helper));
        } else {
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(output.stdout, b"helper-ok");
        }
        assert_eq!(fs::read_link(&current).unwrap(), Path::new("new"));
    }
}

#[cfg(unix)]
fn hardening_and_repeat_run() {
    reload_tests::assert_not_running();
    let mut limits = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes to the initialized limits value.
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limits) },
        0
    );
    if limits.rlim_max > 0 {
        limits.rlim_cur = 1;
        // SAFETY: the new soft limit does not exceed the existing hard limit.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limits) }, 0);
    } else {
        eprintln!("core dumps already disabled; checking the final state only");
    }

    #[cfg(target_os = "linux")]
    {
        // SAFETY: this test process holds no Box credentials or workload.
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) }, 0);
        // SAFETY: PR_GET_DUMPABLE reads the current process setting.
        assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) }, 1);
    }

    let directory = tempfile::tempdir().expect("create test directory");
    let config = directory.path().join("missing.toml");
    let mut called = false;
    let exit_code = strands_box::run(
        config.clone(),
        Vec::new(),
        strands_box::RunOptions {
            on_ready: Some(Box::new(|| {
                called = true;
                reload_tests::assert_not_running();
                // SAFETY: getrlimit writes to initialized storage in this isolated probe.
                assert_eq!(
                    unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limits) },
                    0
                );
                assert_eq!((limits.rlim_cur, limits.rlim_max), (0, 0));
                for signal in [libc::SIGINT, libc::SIGTERM] {
                    // SAFETY: initialized sigaction storage and a null action only read the disposition.
                    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
                    assert_eq!(
                        unsafe { libc::sigaction(signal, std::ptr::null(), &mut action) },
                        0
                    );
                    assert_ne!(action.sa_sigaction, libc::SIG_DFL);
                    assert_ne!(action.sa_sigaction, libc::SIG_IGN);
                }
                Ok(())
            })),
            ..Default::default()
        },
    );
    assert!(
        called,
        "callback runs before the missing configuration is rejected"
    );
    assert_eq!(exit_code, std::process::ExitCode::FAILURE);
    reload_tests::assert_not_running();

    // SAFETY: getrlimit writes to the initialized limits value.
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limits) },
        0
    );
    assert_eq!(limits.rlim_cur, 0);
    assert_eq!(limits.rlim_max, 0);
    #[cfg(target_os = "linux")]
    {
        // SAFETY: PR_GET_DUMPABLE reads the current process setting.
        assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) }, 0);
    }

    assert_eq!(
        strands_box::run(config, Vec::new(), Default::default()),
        std::process::ExitCode::FAILURE
    );
}

#[cfg(not(unix))]
fn main() {
    eprintln!("skipping: process-protection test requires Unix");
}

#[cfg(unix)]
mod reload_tests {
    use super::{bounded_output, fixture};
    use std::path::Path;
    use std::process::{Command, ExitCode};
    use std::time::{Duration, Instant};

    const ALLOW: &str = "permit(principal, action, resource);";
    const RESTRICTED: &str = r#"
    permit(principal, action, resource);
    forbid(principal, action == Box::Action::"fs:read", resource)
    when { context.input.path == "~/workspace/target.txt" };
    "#;

    pub(super) fn dispatch() -> bool {
        let arguments: Vec<_> = std::env::args().collect();
        match arguments.get(1).map(String::as_str) {
            Some("--reload-workload") => workload(),
            Some("--reload-run") => running_box(
                Path::new(&arguments[2]),
                Path::new(&arguments[3]),
                arguments.get(4).is_some_and(|mode| mode == "log-only"),
            ),
            _ => return false,
        }
        true
    }

    /// Reload a running box through every outcome, enforcing or in log-only mode. In log-only mode
    /// each reload keeps the mode: the restricted policy's denial is let through and recorded
    /// unenforced, and every `policy_installed` record states `log_only`.
    pub(super) fn suite(log_only: bool) {
        if !fixture::namespace_launcher_is_usable() {
            eprintln!("skipping: live library reload requires a usable containment backend");
            return;
        }
        let executable = tempfile::Builder::new()
            .prefix("box-reload-probe-")
            .tempfile_in(fixture::box_binary().parent().unwrap())
            .unwrap()
            .into_temp_path();
        std::fs::copy(std::env::current_exe().unwrap(), &executable).unwrap();
        let request = fixture::Request::with_config(
            if log_only {
                "library-reload-log-only"
            } else {
                "library-reload"
            },
            RESTRICTED,
            "[mcp.alpha-mcp]\ntype = \"stdio\"\ncommand = [\"echo\"]\n",
        );
        let configured = if log_only {
            request.log_only()
        } else {
            request
        }
        .expect();
        configured.write_command(executable.to_str().unwrap());
        std::fs::write(configured.workspace().join("target.txt"), "reload-target\n").unwrap();
        let mut command = Command::new(&executable);
        command
            .arg("--reload-run")
            .arg(configured.config())
            .arg(configured.box_home())
            .arg(if log_only { "log-only" } else { "enforce" })
            .env("HOME", configured.operator_home())
            .env_remove("EXPERIMENTAL_LINUX_SUPPORT")
            .env_remove("EXPERIMENTAL_X86_SUPPORT");
        let output = bounded_output::bounded_output(command);
        assert!(
            output.status.success(),
            "library reload probe failed:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let records =
            std::fs::read_to_string(configured.root().join("private/telemetry/records.jsonl"))
                .unwrap();
        let mut reloads = Vec::new();
        let mut modes = Vec::new();
        let mut digests = Vec::new();
        let mut target_reads = Vec::new();
        for line in records.lines() {
            let batch: serde_json::Value = serde_json::from_str(line).unwrap();
            for resource in batch["resourceLogs"].as_array().into_iter().flatten() {
                for scope in resource["scopeLogs"].as_array().into_iter().flatten() {
                    if scope["scope"]["name"] == "strands-box.policy" {
                        for record in scope["logRecords"].as_array().into_iter().flatten() {
                            let attribute = |key: &str| {
                                record["attributes"]
                                    .as_array()
                                    .unwrap()
                                    .iter()
                                    .find(|attribute| attribute["key"] == key)
                                    .map(|attribute| attribute["value"].clone())
                            };
                            let resource = attribute("strands.box.policy.resource");
                            if resource
                                .as_ref()
                                .and_then(|value| value["stringValue"].as_str())
                                .is_some_and(|resource| resource.ends_with("target.txt"))
                            {
                                target_reads.push((
                                    attribute("strands.box.policy.verdict").unwrap()["stringValue"]
                                        .as_str()
                                        .unwrap()
                                        .to_string(),
                                    attribute("strands.box.policy.enforced")
                                        .and_then(|value| value["boolValue"].as_bool())
                                        .unwrap_or(true),
                                ));
                            }
                        }
                        continue;
                    }
                    if scope["scope"]["name"] != "strands-box.control" {
                        continue;
                    }
                    for record in scope["logRecords"].as_array().into_iter().flatten() {
                        let stated = |key: &str| {
                            record["attributes"]
                                .as_array()
                                .unwrap()
                                .iter()
                                .find(|attribute| attribute["key"] == key)
                                .map(|attribute| {
                                    attribute["value"]["stringValue"]
                                        .as_str()
                                        .unwrap()
                                        .to_string()
                                })
                        };
                        let read = |key: &str| stated(key).unwrap();
                        let subject = read("strands.box.control.subject");
                        let subject = subject.as_str();
                        if read("strands.box.control.operation") == "policy_installed" {
                            digests
                                .push((subject.to_string(), stated("strands.box.control.digest")));
                        }
                        if matches!(subject, "library-policy.dw" | "<no authored policy>") {
                            let operation = read("strands.box.control.operation");
                            let outcome = read("strands.box.control.outcome");
                            if operation == "policy_installed" {
                                modes.push(read("strands.box.control.enforcement"));
                            }
                            reloads.push(format!("{operation} {outcome} {subject}"));
                        }
                    }
                }
            }
        }
        assert_eq!(
            reloads,
            [
                "policy_installed ok library-policy.dw",
                "policy_installed ok library-policy.dw",
                "policy_refused refused library-policy.dw",
                "policy_refused refused library-policy.dw",
                "policy_refused refused library-policy.dw",
                "policy_refused refused library-policy.dw",
                "policy_installed ok library-policy.dw",
                "policy_installed ok <no authored policy>",
            ]
        );
        // Each install names the SHA-256 of the exact text it installed: the selected file's bytes
        // at start, then each reloaded text, and no digest once no authored policy remains.
        let sha256 = |bytes: &[u8]| {
            use sha2::{Digest as _, Sha256};
            let hex: String = Sha256::digest(bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            Some(format!("sha256:{hex}"))
        };
        let selected = std::fs::read(configured.config().with_file_name("policy.dw")).unwrap();
        let named = |subject: &str, text: &[u8]| (subject.to_string(), sha256(text));
        // A box start names the selected file, and the fixture's own setup run may add one more.
        let (started, reloaded): (Vec<_>, Vec<_>) = digests
            .into_iter()
            .partition(|(subject, _)| subject == "policy.dw");
        assert!(
            !started.is_empty()
                && started
                    .iter()
                    .all(|start| *start == named("policy.dw", &selected)),
            "each box start names the selected file's digest: {started:?}"
        );
        assert_eq!(
            reloaded,
            [
                named("library-policy.dw", RESTRICTED.as_bytes()),
                named("library-policy.dw", ALLOW.as_bytes()),
                named("library-policy.dw", RESTRICTED.as_bytes()),
                ("<no authored policy>".to_string(), None),
            ],
            "each policy_installed record names the digest of what it installed"
        );
        let mode = if log_only { "log_only" } else { "enforce" };
        assert!(
            !modes.is_empty() && modes.iter().all(|stated| stated == mode),
            "every policy_installed record states {mode}: {modes:?}"
        );
        // Steps 0 and 3 run under the restricted policy. Step 4's read, under no authored policy, is
        // denied by the run's own check, which `change_policy` reads from the workload.
        let denied: Vec<bool> = target_reads
            .iter()
            .filter(|(verdict, _)| verdict == "deny")
            .map(|(_, enforced)| *enforced)
            .collect();
        if log_only {
            assert_eq!(
                denied,
                [false, false],
                "each restricted read is let through: {target_reads:?}"
            );
        } else {
            assert_eq!(denied, [true, true], "{target_reads:?}");
        }
    }

    fn sources(text: &str) -> [strands_box::Policy; 1] {
        [strands_box::Policy {
            origin: "library-policy.dw".into(),
            text: text.to_string(),
        }]
    }

    pub(super) fn assert_not_running() {
        assert!(strands_box::reload(&[]).unwrap_err().is_not_running());
    }

    fn running_box(config: &Path, home: &Path, log_only: bool) {
        assert_not_running();
        let original = std::fs::read(config.with_file_name("policy.dw")).unwrap();
        let code = std::thread::scope(|scope| {
            strands_box::run(
                config.into(),
                vec!["--reload-workload".into()],
                strands_box::RunOptions {
                    on_ready: Some(Box::new(|| {
                        assert_not_running();
                        scope.spawn(move || change_policy(home, log_only));
                        Ok(())
                    })),
                    ..Default::default()
                },
            )
        });
        assert_eq!(code, ExitCode::SUCCESS);
        assert_not_running();
        assert_eq!(
            std::fs::read(config.with_file_name("policy.dw")).unwrap(),
            original,
            "reload must not rewrite the selected policy file"
        );
    }

    /// Reload through each step, and check each step's read against the mode: enforcing denies the
    /// restricted policy's read, log-only mode lets it through, and no authored policy denies in
    /// both.
    fn change_policy(home: &Path, log_only: bool) {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            match strands_box::reload(&sources(RESTRICTED)) {
                Ok(()) => break,
                Err(error) if error.is_not_running() => {
                    assert!(Instant::now() < deadline, "box did not open: {error}");
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("initial reload failed: {error}"),
            }
        }
        for step in 0..5 {
            match step {
                1 => strands_box::reload(&sources(ALLOW)).unwrap(),
                2 => {
                    for invalid in [
                        "this is not a policy",
                        r#"permit(principal, action == Box::Action::"not:declared", resource);"#,
                        r#"permit(principal, action, resource);
                           forbid(principal, action == alpah::Action::"read", resource);"#,
                        r#"permit(principal, action, resource);
                           forbid(principal, action == alpha_mcp::Action::"read", resource);"#,
                    ] {
                        let error = strands_box::reload(&sources(invalid)).unwrap_err();
                        assert!(!error.is_not_running(), "{error}");
                    }
                }
                3 => strands_box::reload(&sources(RESTRICTED)).unwrap(),
                4 => strands_box::reload(&[]).unwrap(),
                _ => {}
            }
            std::fs::write(home.join(format!("request-{step}")), "").unwrap();
            let read = wait_for_answer(&home.join(format!("response-{step}")));
            let expected = match step {
                0 | 3 => log_only,
                4 => false,
                _ => true,
            };
            assert_eq!(read == "allowed", expected, "step {step}: {read}");
        }
    }

    fn workload() {
        let home = std::env::var_os("HOME").unwrap();
        let home = Path::new(&home);
        assert_not_running();
        for step in 0..5 {
            wait_for(&home.join(format!("request-{step}")));
            let output = Command::new("bash")
                .args(["-c", "cat target.txt"])
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            let answer = if output.status.success() {
                assert_eq!(output.stdout, b"reload-target\n");
                "allowed".to_string()
            } else {
                assert!(
                    stderr.contains("policy denied") || stderr.contains("default-deny"),
                    "step {step} must fail at policy: {stderr}"
                );
                format!("denied: {stderr}")
            };
            std::fs::write(home.join(format!("response-{step}")), answer).unwrap();
        }
    }

    fn wait_for(path: &Path) {
        let deadline = Instant::now() + Duration::from_secs(15);
        while !path.exists() {
            assert!(Instant::now() < deadline, "timed out waiting for {path:?}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Wait for the workload's answer, which is never empty: `std::fs::write` creates the file
    /// before it writes the bytes, so the file can exist and still read empty.
    fn wait_for_answer(path: &Path) -> String {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            match std::fs::read_to_string(path) {
                Ok(answer) if !answer.is_empty() => return answer,
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => panic!("read {path:?}: {error}"),
            }
            assert!(Instant::now() < deadline, "timed out waiting for {path:?}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// **A caller's policy decision channel receives every decision the run records, with the same
/// values, while the run is still going.**
#[cfg(unix)]
mod decision_tests {
    use super::{bounded_output, fixture};
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::process::{Command, ExitCode};
    use std::time::{Duration, Instant, UNIX_EPOCH};

    const POLICY: &str = r#"
    permit(principal, action, resource);
    @id("no_target")
    forbid(principal, action == Box::Action::"fs:read", resource)
    when { context.input.path == "~/workspace/target.txt" };
    "#;

    type Row = (
        u128,
        String,
        String,
        String,
        String,
        String,
        String,
        Option<String>,
    );

    pub(super) fn dispatch() -> bool {
        let arguments: Vec<_> = std::env::args().collect();
        match arguments.get(1).map(String::as_str) {
            Some("--decisions-workload") => workload(),
            Some("--decisions-run") => {
                running_box(Path::new(&arguments[2]), Path::new(&arguments[3]));
            }
            _ => return false,
        }
        true
    }

    pub(super) fn suite() {
        if !fixture::namespace_launcher_is_usable() {
            eprintln!("skipping: live policy decisions require a usable containment backend");
            return;
        }
        let executable = tempfile::Builder::new()
            .prefix("box-decisions-probe-")
            .tempfile_in(fixture::box_binary().parent().unwrap())
            .unwrap()
            .into_temp_path();
        std::fs::copy(std::env::current_exe().unwrap(), &executable).unwrap();
        let configured = fixture::Request::with_config("library-decisions", POLICY, "").expect();
        configured.write_command(executable.to_str().unwrap());
        std::fs::write(configured.workspace().join("target.txt"), "refused\n").unwrap();
        std::fs::write(configured.workspace().join("other.txt"), "permitted\n").unwrap();
        let mut command = Command::new(&executable);
        command
            .arg("--decisions-run")
            .arg(configured.config())
            .arg(configured.box_home())
            .env("HOME", configured.operator_home())
            .env_remove("EXPERIMENTAL_LINUX_SUPPORT")
            .env_remove("EXPERIMENTAL_X86_SUPPORT");
        let output = bounded_output::bounded_output(command);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "decision probe failed:\n{stderr}");
        let received: Vec<Row> = stderr
            .lines()
            .filter_map(|line| line.strip_prefix("received-decision "))
            .map(|line| serde_json::from_str::<Vec<Option<String>>>(line).unwrap())
            .map(|row| {
                let text = |index: usize| row[index].clone().unwrap();
                (
                    text(0).parse().unwrap(),
                    text(1),
                    text(2),
                    text(3),
                    text(4),
                    text(5),
                    text(6),
                    row[7].clone(),
                )
            })
            .collect();
        let records =
            std::fs::read_to_string(configured.root().join("private/telemetry/records.jsonl"))
                .unwrap();
        let recorded = recorded_decisions(&records);
        assert!(
            recorded.iter().any(|row| row.1 == "deny"
                && row.2 == "fs:read"
                && row.3.ends_with("/workspace/target.txt")
                && row.4 == "no_target"
                && row.5 == "forbidden"),
            "the forbidden read must be recorded: {recorded:?}"
        );
        assert!(
            recorded
                .iter()
                .any(|row| row.1 == "permit" && row.3.ends_with("/workspace/other.txt")),
            "the permitted read must be recorded: {recorded:?}"
        );
        assert_eq!(sorted(received), sorted(recorded));
    }

    fn sorted(mut rows: Vec<Row>) -> Vec<Row> {
        rows.sort();
        rows
    }

    /// Each policy decision the records hold, as time, verdict, action, resource, rule, cause,
    /// category, and reason.
    fn recorded_decisions(records: &str) -> Vec<Row> {
        let mut rows = Vec::new();
        for line in records.lines() {
            let batch: serde_json::Value = serde_json::from_str(line).unwrap();
            for resource in batch["resourceLogs"].as_array().into_iter().flatten() {
                for scope in resource["scopeLogs"].as_array().into_iter().flatten() {
                    if scope["scope"]["name"] != "strands-box.policy" {
                        continue;
                    }
                    for record in scope["logRecords"].as_array().into_iter().flatten() {
                        let attributes: BTreeMap<&str, &str> = record["attributes"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .filter_map(|attribute| {
                                Some((
                                    attribute["key"].as_str()?,
                                    attribute["value"]["stringValue"].as_str()?,
                                ))
                            })
                            .collect();
                        let read = |key: &str| attributes[key].to_string();
                        let reason = attributes
                            .get("strands.box.policy.reason")
                            .map(|text| (*text).to_string());
                        rows.push((
                            record["timeUnixNano"].as_str().unwrap().parse().unwrap(),
                            read("strands.box.policy.verdict"),
                            read("strands.box.policy.action"),
                            read("strands.box.policy.resource"),
                            read("strands.box.policy.rule"),
                            read("strands.box.policy.cause"),
                            read("strands.box.policy.category"),
                            reason,
                        ));
                    }
                }
            }
        }
        rows
    }

    fn running_box(config: &Path, home: &Path) {
        let (sender, receiver) = strands_box::policy_decisions(4096);
        let mut received = Vec::new();
        let mut receiver = Some(receiver);
        let (code, receiver) = std::thread::scope(|scope| {
            let reader = std::cell::Cell::new(None);
            let code = strands_box::run(
                config.into(),
                vec!["--decisions-workload".into()],
                strands_box::RunOptions {
                    policy_decisions: Some(sender),
                    on_ready: Some(Box::new(|| {
                        let receiver = receiver.take().unwrap();
                        reader.set(Some(scope.spawn(move || watch(receiver, home))));
                        Ok(())
                    })),
                    ..Default::default()
                },
            );
            let (receiver, watched) = reader.take().unwrap().join().unwrap();
            received.extend(watched);
            (code, receiver)
        });
        assert_eq!(code, ExitCode::SUCCESS);
        loop {
            match receiver.recv_timeout(Duration::from_secs(5)) {
                Ok(decision) => received.push(decision),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    panic!("the channel stayed open after the run ended")
                }
            }
        }
        assert_eq!(receiver.dropped(), 0);
        for decision in received {
            let time = decision
                .time
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
                .to_string();
            let verdict = if decision.permitted { "permit" } else { "deny" };
            eprintln!(
                "received-decision {}",
                serde_json::json!([
                    time,
                    verdict,
                    decision.action,
                    decision.resource,
                    decision.rule,
                    decision.cause,
                    decision.category,
                    decision.reason
                ])
            );
        }
    }

    /// Receive decisions until the forbidden read arrives, then tell the waiting workload.
    fn watch(
        receiver: strands_box::PolicyDecisionReceiver,
        home: &Path,
    ) -> (
        strands_box::PolicyDecisionReceiver,
        Vec<strands_box::PolicyDecision>,
    ) {
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut received = Vec::new();
        while Instant::now() < deadline {
            let decision = match receiver.recv_timeout(Duration::from_millis(50)) {
                Ok(decision) => decision,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            };
            let refused = !decision.permitted && decision.resource.ends_with("/target.txt");
            received.push(decision);
            if refused {
                std::fs::write(home.join("refusal-received"), "").unwrap();
                break;
            }
        }
        (receiver, received)
    }

    /// Read the forbidden file, wait until the caller has received that refusal, then read the
    /// permitted one.
    fn workload() {
        let home = std::env::var_os("HOME").unwrap();
        let signal = Path::new(&home).join("refusal-received");
        for (file, allowed) in [("target.txt", false), ("other.txt", true)] {
            let output = Command::new("bash")
                .args(["-c", &format!("cat {file}")])
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.success(), allowed, "{file}: {stderr}");
            if !allowed {
                let deadline = Instant::now() + Duration::from_secs(15);
                while !signal.exists() {
                    assert!(
                        Instant::now() < deadline,
                        "the caller did not receive the refusal while the workload ran"
                    );
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
    }
}

/// **A library caller that gives the workload its own terminal and points stderr at a pipe reads
/// Core's lines live and whole**, so nothing waits for the run to end or stops at 32 KiB.
#[cfg(unix)]
mod terminal_tests {
    use super::fixture;
    use std::fs::File;
    use std::io::Read as _;
    use std::os::fd::FromRawFd as _;
    use std::os::unix::process::CommandExt as _;
    use std::path::Path;
    use std::process::{Command, ExitCode, Stdio};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    /// A URL longer than the 32 KiB Core holds while a terminal is its stderr.
    const PATH_LENGTH: usize = 40_000;
    const NEEDLE: &str = "monty fetch refused before transport (SSRF floor)";
    const DISCARDED: &str = "further runtime diagnostics were discarded";

    pub(super) fn dispatch() -> bool {
        let arguments: Vec<_> = std::env::args().collect();
        match arguments.get(1).map(String::as_str) {
            Some("--terminal-workload") => workload(),
            Some("--terminal-run") => running_box(Path::new(&arguments[2])),
            _ => return false,
        }
        true
    }

    pub(super) fn core_lines_reach_a_piped_stderr_while_a_library_terminal_runs() {
        if !fixture::namespace_launcher_is_usable() {
            eprintln!("skipping: a library terminal run requires a usable containment backend");
            return;
        }
        let executable = tempfile::Builder::new()
            .prefix("box-terminal-probe-")
            .tempfile_in(fixture::box_binary().parent().unwrap())
            .unwrap()
            .into_temp_path();
        std::fs::copy(std::env::current_exe().unwrap(), &executable).unwrap();
        let configured = fixture::Request::with_config(
            "library-terminal",
            "permit(principal, action, resource);",
            "",
        )
        .expect();
        configured.write_command(executable.to_str().unwrap());
        let release = configured.box_home().join("release");
        let mut child = Command::new(&executable)
            .arg("--terminal-run")
            .arg(configured.config())
            .env("HOME", configured.operator_home())
            .env_remove("EXPERIMENTAL_LINUX_SUPPORT")
            .env_remove("EXPERIMENTAL_X86_SUPPORT")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .unwrap();
        let mut stderr = child.stderr.take().unwrap();
        let (send, received) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut buffer = [0; 8192];
            while let Ok(length) = stderr.read(&mut buffer) {
                if length == 0 || send.send(buffer[..length].to_vec()).is_err() {
                    break;
                }
            }
        });
        let url = format!("http://localhost/{}", "a".repeat(PATH_LENGTH));
        let mut bytes = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(45);
        let live = loop {
            let text = String::from_utf8_lossy(&bytes);
            if text.contains(NEEDLE) && text.contains(&url) {
                break true;
            }
            if Instant::now() >= deadline || child.try_wait().unwrap().is_some() {
                break false;
            }
            if let Ok(chunk) = received.recv_timeout(Duration::from_millis(20)) {
                bytes.extend(chunk);
            }
        };
        // The workload still waits for its release here, so a line seen above arrived live.
        let running = child.try_wait().unwrap().is_none();
        std::fs::write(&release, "").unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = Command::new("/bin/kill")
                    .args(["-KILL", "--", &format!("-{}", child.id())])
                    .status();
                break child.wait().unwrap();
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        reader.join().unwrap();
        bytes.extend(received.try_iter().flatten());
        let text = String::from_utf8_lossy(&bytes);
        let shown = || text.replace(&"a".repeat(PATH_LENGTH), "<the long path>");
        assert!(
            live && running,
            "Core's line must reach the pipe whole before the workload exits:\n{}",
            shown()
        );
        assert!(
            status.success(),
            "the library run must succeed:\n{}",
            shown()
        );
        assert!(
            bytes.len() > 32 * 1024,
            "{} bytes:\n{}",
            bytes.len(),
            shown()
        );
        assert!(!text.contains(DISCARDED), "{}", shown());
    }

    /// The library caller: the workload's terminal is a pseudo-terminal this process holds, and
    /// stderr is the pipe of the test.
    fn running_box(config: &Path) {
        let (mut master, mut slave) = (-1, -1);
        // SAFETY: openpty initializes the two descriptors and reads no size or settings.
        let opened = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(opened, 0, "{}", std::io::Error::last_os_error());
        // SAFETY: each descriptor openpty returned is owned once.
        let (mut master, slave) = unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) };
        // The workload's terminal output is drained, so it never blocks on a full terminal.
        std::thread::spawn(move || {
            let mut buffer = [0; 8192];
            while matches!(master.read(&mut buffer), Ok(length) if length > 0) {}
        });
        let code = strands_box::run(
            config.into(),
            vec!["--terminal-workload".into()],
            strands_box::RunOptions {
                terminal: Some(slave),
                ..Default::default()
            },
        );
        std::process::exit(if code == ExitCode::SUCCESS { 0 } else { 1 });
    }

    /// The workload: one Monty fetch the address floor refuses with a URL longer than 32 KiB, then
    /// a wait for the test to release it.
    fn workload() {
        let script = format!(
            "try:\n    fetch('http://localhost/' + 'a' * {PATH_LENGTH})\nexcept OSError:\n    pass\n"
        );
        let output = Command::new("python3")
            .args(["-c", &script])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let home = std::env::var_os("HOME").unwrap();
        let release = Path::new(&home).join("release");
        let deadline = Instant::now() + Duration::from_secs(60);
        while !release.exists() {
            assert!(
                Instant::now() < deadline,
                "the test never released the workload"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// **A caller's run event channel receives the kind of the box's own failure, once, from every
/// exit point, and nothing when the run succeeds.**
#[cfg(unix)]
mod event_tests {
    use super::{bounded_output, fixture};
    use diagnostics::Code;
    use std::path::Path;
    use std::process::{Command, ExitCode};
    use std::sync::mpsc::TryRecvError;
    use strands_box::{RunEvent, RunOptions};

    pub(super) fn dispatch() -> bool {
        let arguments: Vec<_> = std::env::args().collect();
        match arguments.get(1).map(String::as_str) {
            Some("--events-workload") => {}
            Some("--events-early") => early(),
            Some("--events-callback") => callback(),
            Some("--events-run") => live(Path::new(&arguments[2]), &arguments[3]),
            _ => return false,
        }
        true
    }

    pub(super) fn suite() {
        for mode in ["--events-early", "--events-callback"] {
            let mut command = Command::new(std::env::current_exe().unwrap());
            command.arg(mode);
            let output = probe(command);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{mode} failed:\n{stderr}");
        }
        if !fixture::namespace_launcher_is_usable() {
            eprintln!("skipping: live run events require a usable containment backend");
            return;
        }
        let executable = tempfile::Builder::new()
            .prefix("box-events-probe-")
            .tempfile_in(fixture::box_binary().parent().unwrap())
            .unwrap()
            .into_temp_path();
        std::fs::copy(std::env::current_exe().unwrap(), &executable).unwrap();
        for (name, program, expected) in [
            (
                "library-events-missing",
                "box-events-agent-not-installed",
                "B0114",
            ),
            (
                "library-events-absolute",
                "/nonexistent-box-events/bin/claude",
                "B0114",
            ),
            ("library-events-unexp", "${{ inputs.claude.path }}", "B0101"),
            (
                "library-events-success",
                executable.to_str().unwrap(),
                "none",
            ),
        ] {
            let configured =
                fixture::Request::with_config(name, "permit(principal, action, resource);", "")
                    .expect();
            configured.write_command(program);
            let mut command = Command::new(&executable);
            command
                .arg("--events-run")
                .arg(configured.config())
                .arg(expected)
                .env("HOME", configured.operator_home());
            let output = probe(command);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{name} failed:\n{stderr}");
        }
    }

    fn probe(mut command: Command) -> std::process::Output {
        command
            .env_remove("EXPERIMENTAL_LINUX_SUPPORT")
            .env_remove("EXPERIMENTAL_X86_SUPPORT");
        bounded_output::bounded_output(command)
    }

    /// Run once with a fresh channel and return the events it queued, which must end in a
    /// disconnect once the run returns.
    fn attempt(config: &Path, options: RunOptions<'_>) -> (ExitCode, Vec<RunEvent>) {
        let (sender, receiver) = strands_box::run_events();
        let code = strands_box::run(
            config.into(),
            vec!["--events-workload".into()],
            RunOptions {
                events: Some(sender),
                ..options
            },
        );
        let mut events = Vec::new();
        loop {
            match receiver.try_recv() {
                Ok(event) => events.push(event),
                Err(TryRecvError::Disconnected) => break,
                Err(TryRecvError::Empty) => panic!("the channel stayed open after the run ended"),
            }
        }
        (code, events)
    }

    fn refused(code: Code) -> (ExitCode, Vec<RunEvent>) {
        (
            ExitCode::FAILURE,
            vec![RunEvent::Refused { code: code.into() }],
        )
    }

    fn early() {
        let missing = Path::new("/missing-events-config.toml");
        // A malformed ID is refused before the run uses the process's one attempt.
        assert_eq!(
            attempt(
                missing,
                RunOptions {
                    box_id: Some("not a box id".into()),
                    ..Default::default()
                }
            ),
            refused(Code::B0101)
        );
        assert_eq!(
            attempt(missing, RunOptions::default()),
            refused(Code::B0102)
        );
        assert_eq!(
            attempt(missing, RunOptions::default()),
            refused(Code::B0106)
        );
    }

    fn callback() {
        assert_eq!(
            attempt(
                Path::new("/missing-events-callback.toml"),
                RunOptions {
                    on_ready: Some(Box::new(|| Err(std::io::Error::other("refused")))),
                    ..Default::default()
                }
            ),
            refused(Code::B0112)
        );
    }

    fn live(config: &Path, expected: &str) {
        let (code, events) = attempt(config, RunOptions::default());
        if expected == "none" {
            assert_eq!((code, events), (ExitCode::SUCCESS, Vec::new()));
            return;
        }
        let wanted = *Code::ALL
            .iter()
            .find(|code| code.as_str() == expected)
            .unwrap();
        assert_eq!((code, events), refused(wanted));
    }
}
