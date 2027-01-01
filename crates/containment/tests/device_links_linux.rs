//! Linux end-to-end proof that the view's `/dev/fd`, `/dev/stdin`, `/dev/stdout`, and
//! `/dev/stderr` links work and reach no more than the workload's own descriptors.

#![cfg(all(
    target_os = "linux",
    any(target_arch = "aarch64", target_arch = "x86_64")
))]

use std::io::{Read, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use containment::{ContainmentConfig, Operation, Scope};
use sha2::{Digest as _, Sha256};

const BASH: &str = "/usr/bin/bash";
const CAT: &str = "/usr/bin/cat";

/// The bound on one contained script, so a link that blocks on its own pipe fails the test.
const DEADLINE: Duration = Duration::from_secs(30);

/// Bash process substitution hands the command a `/dev/fd/N` name, and tools such as
/// `git hash-object /dev/stdin` or `echo >/dev/stderr` open the streams by name. Without the
/// links each of these fails inside the box although it works on the host.
#[test]
fn a_script_reaches_its_own_descriptors_through_the_views_dev_links() {
    let Some(scripts) = a_script_directory() else {
        return;
    };
    let script = write_script(
        scripts.path(),
        "for name in /dev/fd /dev/stdin /dev/stdout /dev/stderr; do\n\
         \x20 [ -e \"$name\" ] && echo \"PRESENT $name\"\n\
         done\n\
         read -r line < <(echo SUBSTITUTED) && echo \"$line\"\n\
         echo STDIN_READ:$(/usr/bin/cat /dev/stdin)\n\
         echo STDERR_WRITTEN > /dev/stderr\n\
         echo STDOUT_WRITTEN > /dev/stdout\n",
    );
    let config = script_config(scripts.path(), &script);
    let output = launch(&config, &script, Input::Piped(b"PIPED"), Stdio::piped());

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let context = format!("stdout:\n{stdout}\nstderr:\n{stderr}");
    assert_eq!(output.status.code(), Some(0), "{context}");
    for name in ["/dev/fd", "/dev/stdin", "/dev/stdout", "/dev/stderr"] {
        assert!(
            stdout.contains(&format!("PRESENT {name}")),
            "{name} must exist in the view:\n{context}"
        );
    }
    assert!(
        stdout.contains("SUBSTITUTED"),
        "process substitution reads through /dev/fd:\n{context}"
    );
    assert!(
        stdout.contains("STDIN_READ:PIPED"),
        "/dev/stdin reads the script's own stdin:\n{context}"
    );
    assert!(
        stdout.contains("STDOUT_WRITTEN"),
        "/dev/stdout writes the script's own stdout:\n{context}"
    );
    assert!(
        stderr.contains("STDERR_WRITTEN"),
        "/dev/stderr writes the script's own stderr:\n{context}"
    );
}

/// A refusal of `/dev` mounts an empty, read-only directory over it, so the links have nowhere
/// to go. The view must leave them out and still start the workload, as it did before the links.
#[test]
fn a_refusal_of_dev_leaves_the_links_out_and_the_workload_still_starts() {
    let Some(scripts) = a_script_directory() else {
        return;
    };
    let script = write_script(
        scripts.path(),
        "echo STARTED\n\
         [ -e /dev/fd ] || echo NO_DEV_FD\n",
    );
    let config = script_config(scripts.path(), &script)
        .refuse("/dev", Scope::Root)
        .expect("refuse /dev");
    let output = launch(&config, &script, Input::Piped(b""), Stdio::piped());

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let context = format!("stdout:\n{stdout}\nstderr:\n{stderr}");
    assert_eq!(output.status.code(), Some(0), "{context}");
    assert!(
        stdout.contains("STARTED") && stdout.contains("NO_DEV_FD"),
        "the refused /dev holds no links, and the workload runs:\n{context}"
    );
}

/// Opening `/dev/fd/N` opens the file anew rather than duplicating the descriptor, so the link
/// could in principle ask for a mode the descriptor lacks. A file the view grants only for
/// reading must still refuse a write through it, while reading through the same name works.
#[test]
fn a_read_only_grant_cannot_be_reopened_for_writing_through_dev_fd() {
    let Some(scripts) = a_script_directory() else {
        return;
    };
    let data_directory = tempfile::tempdir().expect("data directory");
    let data = data_directory.path().join("data");
    std::fs::write(&data, b"ORIGINAL").expect("write the read-only file");
    let script = write_script(
        scripts.path(),
        &format!(
            "exec 3< '{}'\n\
             echo READ:$(/usr/bin/cat /dev/fd/3)\n\
             if echo CHANGED >> /dev/fd/3; then echo APPENDED; else echo APPEND_REFUSED; fi\n\
             if echo CHANGED > /dev/fd/3; then echo TRUNCATED; else echo TRUNCATE_REFUSED; fi\n",
            data.display()
        ),
    );
    let config = script_config(scripts.path(), &script)
        .allow(&data, Operation::Read, Scope::File)
        .expect("read the data file");
    let output = launch(&config, &script, Input::Piped(b""), Stdio::piped());

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let context = format!("stdout:\n{stdout}\nstderr:\n{stderr}");
    assert_eq!(output.status.code(), Some(0), "{context}");
    assert!(
        stdout.contains("READ:ORIGINAL"),
        "the link must resolve, or the refusals below prove nothing:\n{context}"
    );
    assert!(
        stdout.contains("APPEND_REFUSED") && stdout.contains("TRUNCATE_REFUSED"),
        "a read-only grant must refuse writes through /dev/fd:\n{context}"
    );
    assert_eq!(
        std::fs::read(&data).expect("read the data file back"),
        b"ORIGINAL",
        "the read-only file must be unchanged on the host"
    );
}

/// When the launcher sends stdout to a regular file, opening `/dev/stdout` for writing opens that
/// file anew and truncates it, as `/proc/self/fd/1` already allowed. This pins the residual that
/// the design page states, so a change to it is seen.
#[test]
fn writing_dev_stdout_truncates_a_regular_file_the_launcher_redirected_output_to() {
    let Some(scripts) = a_script_directory() else {
        return;
    };
    let script = write_script(
        scripts.path(),
        "echo FIRST\n\
         echo SECOND > /dev/stdout\n",
    );
    let config = script_config(scripts.path(), &script);
    let output_directory = tempfile::tempdir().expect("output directory");
    let captured = output_directory.path().join("stdout");
    let file = std::fs::File::create(&captured).expect("create the stdout file");
    let output = launch(&config, &script, Input::Piped(b""), Stdio::from(file));

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "stderr:\n{stderr}");
    assert_eq!(
        std::fs::read_to_string(&captured).expect("read the stdout file"),
        "SECOND\n",
        "opening /dev/stdout truncates the file, so the earlier line is gone"
    );
}

/// The launcher opens a regular input file for reading only, but opening `/dev/stdin` checks the
/// file and its mount, not that descriptor's mode, as `/proc/self/fd/0` already did. This pins the
/// residual that the design page states, so a change to it is seen.
#[test]
fn appending_to_dev_stdin_writes_a_regular_file_the_launcher_passed_as_input() {
    let Some(scripts) = a_script_directory() else {
        return;
    };
    let script = write_script(scripts.path(), "echo APPENDED >> /dev/stdin\n");
    let config = script_config(scripts.path(), &script);
    let input_directory = tempfile::tempdir().expect("input directory");
    let input = input_directory.path().join("stdin");
    std::fs::write(&input, b"INPUT\n").expect("write the input file");
    let file = std::fs::File::open(&input).expect("open the input file for reading");
    let output = launch(&config, &script, Input::File(file), Stdio::piped());

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "stderr:\n{stderr}");
    assert_eq!(
        std::fs::read_to_string(&input).expect("read the input file back"),
        "INPUT\nAPPENDED\n",
        "opening /dev/stdin for appending writes the input file"
    );
}

/// A fresh script directory, or `None` with a `skipping:` line when this host cannot run the tests.
fn a_script_directory() -> Option<tempfile::TempDir> {
    if !Path::new(BASH).exists() || !Path::new(CAT).exists() {
        println!("skipping: this host has no {BASH} or {CAT}");
        return None;
    }
    if !the_host_can_build_a_view() {
        println!("skipping: this host cannot build a namespace mount view");
        return None;
    }
    Some(tempfile::tempdir().expect("script directory"))
}

/// Write an executable bash script that runs `body` and then exits 0.
fn write_script(directory: &Path, body: &str) -> PathBuf {
    let script = directory.join("run");
    std::fs::write(&script, format!("#!{BASH}\n{body}exit 0\n")).expect("write the script");
    let mut permissions = std::fs::metadata(&script)
        .expect("script metadata")
        .permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o755);
    std::fs::set_permissions(&script, permissions).expect("make the script executable");
    script
}

/// The grants a script needs: its directory, itself, `bash`, and `cat`.
fn script_config(directory: &Path, script: &Path) -> ContainmentConfig {
    let mut config = ContainmentConfig::new()
        .allow(directory, Operation::Read, Scope::Root)
        .expect("read the script directory")
        .allow(script, Operation::Exec, Scope::File)
        .expect("execute the script");
    for program in [BASH, CAT] {
        config = config
            .allow(program, Operation::Read, Scope::File)
            .expect("read the program")
            .allow(program, Operation::Exec, Scope::File)
            .expect("execute the program");
    }
    config
}

/// Where the script's standard input comes from.
enum Input<'a> {
    /// A pipe that carries these bytes.
    Piped(&'a [u8]),
    /// A regular file.
    File(std::fs::File),
}

/// Run `script` through the real containment trampoline.
fn launch(config: &ContainmentConfig, script: &Path, input: Input<'_>, stdout: Stdio) -> Output {
    let config_json = config.to_json().expect("config json");
    let config_sha256 = Sha256::digest(config_json.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let config_file = tempfile::NamedTempFile::new().expect("config file");
    std::fs::write(config_file.path(), config_json).expect("write config");

    let mut child = Command::new(env!("CARGO_BIN_EXE_strands-box-contain-trampoline"))
        .current_dir(script.parent().expect("script directory"))
        .arg("--config")
        .arg(config_file.path())
        .arg("--config-sha256")
        .arg(config_sha256)
        .arg("--target-env-json")
        .arg("{}")
        .arg("--")
        .arg(script)
        .stdin(match &input {
            Input::Piped(_) => Stdio::piped(),
            Input::File(file) => Stdio::from(file.try_clone().expect("duplicate the input file")),
        })
        .stdout(stdout)
        .stderr(Stdio::piped())
        .spawn()
        .expect("launch the real containment trampoline");
    if let Input::Piped(bytes) = input {
        child
            .stdin
            .take()
            .expect("stdin pipe")
            .write_all(bytes)
            .expect("write the script's stdin");
    }
    let stdout = child.stdout.take().map(read_on_a_thread);
    let stderr = read_on_a_thread(child.stderr.take().expect("stderr pipe"));
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll the trampoline") {
            break status;
        }
        if started.elapsed() > DEADLINE {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the contained script did not finish within {DEADLINE:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    Output {
        status,
        stdout: stdout.map_or_else(Vec::new, |reader| reader.join().expect("stdout reader")),
        stderr: stderr.join().expect("stderr reader"),
    }
}

/// Read `pipe` to its end on its own thread, so a full pipe cannot stall the child.
fn read_on_a_thread(mut pipe: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = pipe.read_to_end(&mut bytes);
        bytes
    })
}

fn the_host_can_build_a_view() -> bool {
    // SAFETY: the child uses syscalls only and calls `_exit`.
    let child = unsafe { libc::fork() };
    if child < 0 {
        return true;
    }
    if child == 0 {
        // SAFETY: syscall-only child.
        unsafe {
            let namespaces = libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWPID;
            if libc::unshare(namespaces) != 0 {
                libc::_exit(10);
            }
            let inner = libc::fork();
            if inner < 0 {
                libc::_exit(12);
            }
            if inner == 0 {
                if libc::mount(
                    c"proc".as_ptr(),
                    c"/proc".as_ptr(),
                    c"proc".as_ptr(),
                    0,
                    std::ptr::null(),
                ) != 0
                {
                    libc::_exit(11);
                }
                libc::_exit(0);
            }
            let mut inner_status = 0;
            libc::waitpid(inner, &mut inner_status, 0);
            let mounted = libc::WIFEXITED(inner_status) && libc::WEXITSTATUS(inner_status) == 0;
            libc::_exit(if mounted { 0 } else { 11 });
        }
    }

    let mut status = 0;
    // SAFETY: wait for this process's child.
    unsafe { libc::waitpid(child, &mut status, 0) };
    libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
}
