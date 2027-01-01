//! Production-path proofs on macOS and Linux that a standard stream redirected to a file reaches
//! the agent as a pipe, and that the file sees what the redirect asked for and nothing else.

#![cfg(any(target_os = "linux", target_os = "macos"))]

#[path = "support/fixture.rs"]
mod fixture;

use std::fs::{File, OpenOptions};
use std::io::{Seek as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Command, Stdio};

use fixture::{Configured, Request};

/// The directory that names a process's own descriptors.
const DESCRIPTORS: &str = if cfg!(target_os = "linux") {
    "/proc/self/fd"
} else {
    "/dev/fd"
};

/// A box and a directory of files that none of its grants names.
fn a_box(name: &str) -> Option<(Configured, tempfile::TempDir)> {
    if !fixture::namespace_launcher_is_usable() {
        println!("skipping: this host cannot build a namespace mount view");
        return None;
    }
    let files = fixture::short_temporary_home();
    Some((Request::with_nothing(name).expect(), files))
}

fn script(box_: &Configured, text: &str) -> Command {
    let mut command = box_.command_for("/bin/bash");
    command.args(["-c", text]);
    command
}

fn appending(path: &Path) -> File {
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .expect("open for appending")
}

fn text(path: &Path) -> String {
    String::from_utf8_lossy(&std::fs::read(path).expect("read the file back")).into_owned()
}

#[test]
fn the_agent_cannot_open_the_files_behind_its_streams() {
    let Some((box_, files)) = a_box("stream-files") else {
        return;
    };
    let [input, log, errors] = ["input", "log", "errors"].map(|name| files.path().join(name));
    std::fs::write(&input, "first\nsecond\n").unwrap();
    std::fs::write(&log, "earlier\n").unwrap();
    std::fs::write(&errors, "earlier\n").unwrap();

    let status = script(
        &box_,
        &format!(
            "read -r line\n\
             {{ echo changed > {DESCRIPTORS}/0; : > {DESCRIPTORS}/1; : > {DESCRIPTORS}/2; }}\n\
             echo \"read $line\"; echo problem >&2; exit 7"
        ),
    )
    .stdin(File::open(&input).unwrap())
    .stdout(appending(&log))
    .stderr(appending(&errors))
    .status()
    .expect("spawn strands-box run");

    let errors = text(&errors);
    assert_eq!(status.code(), Some(7), "{errors}");
    assert_eq!(text(&input), "first\nsecond\n");
    assert_eq!(text(&log), "earlier\nread first\n");
    assert!(
        errors.starts_with("earlier\n") && errors.ends_with("problem\n"),
        "{errors}"
    );
}

#[test]
fn the_agent_holds_pipes_that_change_nothing_about_the_files() {
    let Some((box_, files)) = a_box("stream-pipes") else {
        return;
    };
    let [input, log, errors] = ["input", "log", "errors"].map(|name| files.path().join(name));
    for file in [&input, &log, &errors] {
        std::fs::write(file, "earlier\n").unwrap();
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let status = box_
        .command_for(env!("CARGO_BIN_EXE_box-inherited-handles-probe"))
        .arg("stdio-change")
        .stdin(File::options().read(true).write(true).open(&input).unwrap())
        .stdout(appending(&log))
        .stderr(appending(&errors))
        .status()
        .expect("spawn strands-box run");

    assert!(status.success(), "{status}: {}", text(&errors));
    assert_eq!(text(&input), "earlier\n");
    assert_eq!(text(&log), "earlier\nchanged\n");
    assert!(text(&errors).starts_with("earlier\n"));
    for file in [&input, &log, &errors] {
        let mode = file.metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{}", file.display());
    }
}

#[test]
fn a_large_file_crosses_the_box_whole() {
    let Some((box_, files)) = a_box("stream-large") else {
        return;
    };
    let [input, output] = ["input", "output"].map(|name| files.path().join(name));
    let bytes: Vec<u8> = (0..2_000_000_u32).flat_map(u32::to_le_bytes).collect();
    std::fs::write(&input, &bytes).unwrap();

    let status = box_
        .command_for("/bin/dd")
        // An odd size leaves the pipe with less room than the box's next write needs.
        .arg("bs=5000")
        .stdin(File::open(&input).unwrap())
        .stdout(File::create(&output).unwrap())
        .stderr(Stdio::null())
        .status()
        .expect("spawn strands-box run");

    assert!(status.success(), "{status}");
    assert!(
        std::fs::read(&output).unwrap() == bytes,
        "the copy differs from the input"
    );
}

#[test]
fn one_file_for_both_outputs_keeps_the_order_the_agent_wrote_in() {
    let Some((box_, files)) = a_box("stream-order") else {
        return;
    };
    let log = files.path().join("log");
    let both = File::create(&log).unwrap();
    let status = script(
        &box_,
        "for n in {1..200}; do echo \"out $n\"; echo \"err $n\" >&2; done",
    )
    .stdout(both.try_clone().unwrap())
    .stderr(both)
    .status()
    .expect("spawn strands-box run");

    assert!(status.success(), "{status}");
    let expected: String = (1..=200).map(|n| format!("out {n}\nerr {n}\n")).collect();
    assert!(text(&log).contains(&expected), "{}", text(&log));
}

/// `while read -r task; do strands-box run ...; done < tasks` depends on this.
#[test]
fn input_the_agent_did_not_read_is_left_for_the_launcher() {
    let Some((box_, files)) = a_box("stream-unread") else {
        return;
    };
    let input = files.path().join("input");
    // Longer than a page, so the pipe takes part of another write while the agent reads the line.
    let line = format!("{}\n", "a".repeat(5000));
    let mut content = line.clone().into_bytes();
    content.resize(1024 * 1024, b'x');
    std::fs::write(&input, &content).unwrap();
    let mut shared = File::open(&input).unwrap();

    let output = script(&box_, "read -r line; echo \"$line\"")
        .stdin(shared.try_clone().unwrap())
        .output()
        .expect("spawn strands-box run");

    assert!(output.stdout == line.as_bytes(), "{output:?}");
    assert_eq!(shared.stream_position().unwrap(), line.len() as u64);
}

#[test]
fn output_written_before_the_agent_is_killed_reaches_the_file() {
    let Some((box_, files)) = a_box("stream-killed") else {
        return;
    };
    let output = files.path().join("output");
    let status = script(
        &box_,
        "for n in {1..5000}; do echo \"line $n\"; done; kill -9 $$",
    )
    .stdout(File::create(&output).unwrap())
    .stderr(Stdio::null())
    .status()
    .expect("spawn strands-box run");

    assert_eq!(status.code(), Some(137));
    assert!(text(&output).ends_with("line 5000\n"));
}

#[test]
fn a_directory_as_a_standard_stream_is_refused_before_the_agent_starts() {
    let Some((box_, files)) = a_box("stream-directory") else {
        return;
    };
    // The fixture's first run created it.
    std::fs::remove_dir_all(box_.root()).unwrap();
    let directory = || File::open(files.path()).unwrap();
    for stream in ["input", "output", "error"] {
        let mut command = script(&box_, "echo STARTED");
        match stream {
            "input" => command.stdin(directory()),
            "output" => command.stdout(directory()),
            _ => command.stderr(directory()),
        };
        let output = command.output().expect("spawn strands-box run");
        let errors = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{stream}: {errors}");
        assert!(output.stdout.is_empty());
        assert!(!box_.root().exists());
        // The message for standard error has nowhere to go.
        assert!(
            stream == "error"
                || errors.contains(&format!(
                    "error[B0125]: the box's standard {stream} is a directory"
                )),
            "{errors}"
        );
    }
}

#[test]
fn output_that_cannot_be_written_fails_only_a_run_whose_agent_succeeded() {
    const LIMIT: libc::rlim_t = 4 * 1024 * 1024;

    let Some((box_, files)) = a_box("stream-full") else {
        return;
    };
    // The agent still dies of the signal that the box itself handles.
    for (last, code) in [
        ("exit 0", 1),
        ("kill -XFSZ $$; exit 0", 128 + libc::SIGXFSZ),
    ] {
        // Filled to the limit, so the run's first byte of output is the one that fails.
        let mut full = File::create(files.path().join("output")).unwrap();
        full.write_all(&vec![0; LIMIT as usize]).unwrap();
        let mut command = script(&box_, &format!("echo lost; {last}"));
        command.stdout(full);
        // SAFETY: the hook calls only `setrlimit` on a local before `exec`.
        unsafe {
            command.pre_exec(|| {
                let limit = libc::rlimit {
                    rlim_cur: LIMIT,
                    rlim_max: LIMIT,
                };
                if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let run = command
            .stderr(Stdio::piped())
            .spawn()
            .and_then(std::process::Child::wait_with_output)
            .expect("spawn strands-box run");

        let errors = String::from_utf8_lossy(&run.stderr);
        assert_eq!(run.status.code(), Some(code), "{errors}");
        assert!(
            errors.contains("error[B1008]: copying the redirected standard output failed"),
            "{errors}"
        );
    }
}
