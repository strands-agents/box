//! A native `forbid fs:read` rule covers a file that the host creates after the box starts.
#![cfg(all(
    box_native_kernel_tests,
    target_os = "linux",
    target_arch = "aarch64",
    feature = "native-filesystem-policy",
    feature = "test-support"
))]
use std::io::{BufRead, BufReader};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const ENOENT: &str = "ERR:2";
const EACCES: &str = "ERR:13";

/// Runs the workload while the host creates files after the box started, and returns its lines.
fn exercise(forbid: bool) -> Vec<String> {
    let parent =
        PathBuf::from(std::env::var_os("NATIVE_TEST_ROOT").expect("short native fixture root"));
    let root = tempfile::tempdir_in(parent).unwrap().keep();
    let workspace = root.join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let workload = root.join("native-late-file-workload");
    std::fs::copy(env!("NATIVE_LATE_FILE_WORKLOAD"), &workload).unwrap();
    let q = |path: &Path| toml::Value::String(path.display().to_string()).to_string();
    let args = [
        workload.display().to_string(),
        workspace.display().to_string(),
    ];
    std::fs::write(
        root.join("box.toml"),
        format!(
            "name = \"native-late-file\"\nbox_dir = {}\npolicy = \"policy.dw\"\n[experimental-features]\nnative-filesystem-policy = true\n[agent]\ncommand = {}\nworkspace = {}\n[agent.filesystem]\nread = [{}]\n",
            q(&root.join("state")),
            toml::Value::Array(args.into_iter().map(toml::Value::String).collect()),
            q(&workspace),
            q(&workspace)
        ),
    )
    .unwrap();
    std::fs::write(
        root.join("policy.dw"),
        if forbid {
            r#"permit(principal, action, resource);
forbid(principal, action == Box::Action::"fs:read", resource)
when { context.input.path like "~/workspace/.env*" };"#
        } else {
            "permit(principal, action, resource);\n"
        },
    )
    .unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_strands-box"));
    command
        .args(["run", "--config"])
        .arg(root.join("box.toml"))
        .env("HOME", &root)
        .env("EXPERIMENTAL_LINUX_SUPPORT", "TRUE")
        .env_remove("BOX_NATIVE_TEST_FAULT")
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command.spawn().unwrap();
    let group = format!("-{}", child.id());
    let (finished, waiting) = std::sync::mpsc::channel::<()>();
    let watchdog = std::thread::spawn(move || {
        if waiting
            .recv_timeout(std::time::Duration::from_secs(60))
            .is_err()
        {
            let _ = Command::new("/bin/kill")
                .args(["-KILL", "--", &group])
                .status();
        }
    });
    let mut lines = Vec::new();
    for line in BufReader::new(child.stdout.take().unwrap()).lines() {
        let line = line.unwrap();
        match line.as_str() {
            // The box is running. The host now creates files, as a `git pull` would.
            "READY" => {
                std::fs::write(workspace.join(".env"), "SECRET=1\n").unwrap();
                std::fs::write(workspace.join("allowed.txt"), "fine\n").unwrap();
                std::fs::write(workspace.join("go1"), "").unwrap();
            }
            // An editor save writes a temporary file and renames it onto the name.
            "STAGE1_DONE" => {
                std::fs::write(workspace.join("tmp-a"), "SECRET=local\n").unwrap();
                std::fs::rename(workspace.join("tmp-a"), workspace.join(".env.local")).unwrap();
                std::fs::write(workspace.join("tmp-b"), "SECRET=2\n").unwrap();
                std::fs::rename(workspace.join("tmp-b"), workspace.join(".env")).unwrap();
                std::fs::write(workspace.join("go2"), "").unwrap();
            }
            _ => {}
        }
        lines.push(line);
    }
    let status = child.wait().unwrap();
    finished.send(()).unwrap();
    watchdog.join().unwrap();
    assert!(status.success(), "box exited with {status}: {lines:#?}");
    assert_eq!(lines.last().map(String::as_str), Some("DONE"), "{lines:#?}");
    lines
}

#[test]
fn files_created_after_start_are_readable_without_a_forbid_rule() {
    let lines = exercise(false);
    for expected in [
        "early .env ".to_owned() + ENOENT,
        "created .env OK:SECRET=1".to_owned(),
        "created allowed.txt OK:fine".to_owned(),
        "renamed .env.local OK:SECRET=local".to_owned(),
        "replaced .env OK:SECRET=2".to_owned(),
    ] {
        assert!(
            lines.contains(&expected),
            "missing `{expected}` in {lines:#?}"
        );
    }
}

#[test]
fn a_forbid_rule_denies_files_created_after_start() {
    let lines = exercise(true);
    for expected in [
        "early .env ".to_owned() + ENOENT,
        "created allowed.txt OK:fine".to_owned(),
        "created .env ".to_owned() + EACCES,
        "renamed .env.local ".to_owned() + EACCES,
        "replaced .env ".to_owned() + EACCES,
    ] {
        assert!(
            lines.contains(&expected),
            "missing `{expected}` in {lines:#?}"
        );
    }
}
