//! A host file is read as the command reads it, to the length it had when it was opened.

mod support;

use std::sync::mpsc;
use std::time::Duration;

use support::host_case;

/// How long a case may run before it counts as stuck.
const STUCK: Duration = Duration::from_secs(120);

#[test]
fn wc_counts_a_host_file_larger_than_one_chunk() {
    // Many chunks past what the open reads, and few enough to count well inside the timeout.
    const SIZE: u64 = 64 * 1024 * 1024;
    // The Shell runs on its own thread, so a read that never yields fails this case instead of
    // hanging the suite.
    let (done, finished) = mpsc::channel();
    std::thread::spawn(move || {
        let folder = support::Folder::standard();
        std::fs::File::create(folder.ws.join("big"))
            .and_then(|file| file.set_len(SIZE))
            .expect("a sparse file");
        let _ = done.send(folder.run("wc -c big").out);
    });
    let out = finished
        .recv_timeout(STUCK)
        .expect("the Shell returns from the read");
    assert_eq!(out.status, 0, "{}", out.stderr);
    assert_eq!(out.stdout, format!("{SIZE} big\n"), "{}", out.stderr);
}

#[test]
fn a_read_stops_at_the_length_the_host_file_had_when_opened() {
    // Larger than what the open reads and the reader's read-ahead, so the read is still running
    // when `>>` writes.
    const SIZE: usize = 4 * 1024 * 1024;
    let folder = support::Folder::standard();
    let data: Vec<u8> = (0..SIZE).map(|i| (i % 251) as u8).collect();
    std::fs::write(folder.ws.join("big"), &data).expect("a file");
    let source = folder.ws.to_str().expect("UTF-8").to_string();
    // The timeout drops the call, which ends a read that would otherwise grow the file forever.
    let out = support::run(async {
        let mut shell = support::builder()
            .bind_direct(source, "/workspace")
            .build()
            .expect("shell builds");
        shell.proc.cwd = std::path::PathBuf::from("/workspace");
        tokio::time::timeout(Duration::from_secs(5), shell.run("cat big >> big")).await
    })
    .expect("the read ends at the length the file had when opened");
    assert_eq!(out.status, 0, "{}", out.stderr);
    let after = std::fs::read(folder.ws.join("big")).expect("read back");
    assert_eq!(after.len(), 2 * SIZE);
    assert!(
        after[SIZE..] == data[..],
        "the appended copy is the original"
    );
}

/// The bytes an open reads before the command reads any.
const AT_OPEN: usize = 1024 * 1024;

/// The most a reader holds beyond them: its channel, and one chunk on each side of it.
const AHEAD: usize = 18 * 16 * 1024;

#[test]
fn a_command_that_rewrites_the_file_it_reads_keeps_every_byte() {
    // Larger than one chunk and smaller than what the open reads.
    const SIZE: usize = 100_000;
    let folder = support::Folder::standard();
    std::fs::write(folder.ws.join("f"), vec![b'a'; SIZE]).expect("a file");
    let ran = folder.run("tr a b < f > f");
    assert_eq!(ran.out.status, 0, "{}", ran.out.stderr);
    let after = std::fs::read(folder.ws.join("f")).expect("read back");
    assert_eq!(after.len(), SIZE, "the whole file is rewritten");
    assert!(after.iter().all(|byte| *byte == b'b'), "every byte is new");
}

#[test]
fn a_file_cut_short_past_what_its_open_read_ends_the_read_with_status_0() {
    const SIZE: usize = 4 * AT_OPEN;
    let folder = support::Folder::standard();
    std::fs::write(folder.ws.join("f"), vec![b'a'; SIZE]).expect("a file");
    // `> f` empties the file after `< f` opened it, so the reader finds the end early.
    let ran = folder.run("tr a b < f > f");
    assert_eq!(ran.out.status, 0, "{}", ran.out.stderr);
    let after = std::fs::read(folder.ws.join("f")).expect("read back");
    assert!(
        (AT_OPEN..=AT_OPEN + AHEAD).contains(&after.len()),
        "{} bytes were kept",
        after.len()
    );
    assert!(after.iter().all(|byte| *byte == b'b'), "every byte is new");
}

#[test]
fn the_timeout_stops_a_read_of_a_host_file_that_is_still_arriving() {
    // Far more than a command can count before the timeout, on any build.
    const SIZE: u64 = 8 * 1024 * 1024 * 1024;
    let (done, finished) = mpsc::channel();
    std::thread::spawn(move || {
        let folder = support::Folder::standard();
        std::fs::File::create(folder.ws.join("big"))
            .and_then(|file| file.set_len(SIZE))
            .expect("a sparse file too large to read before the timeout");
        let source = folder.ws.to_str().expect("UTF-8").to_string();
        let out = support::run(async {
            let mut shell = support::builder()
                .bind_direct(source, "/workspace")
                .build()
                .expect("shell builds");
            shell.proc.cwd = std::path::PathBuf::from("/workspace");
            shell.proc.deadline = Some(tokio::time::Instant::now() + Duration::from_millis(200));
            shell.run("wc -c big").await
        });
        let _ = done.send(out);
    });
    let out = finished
        .recv_timeout(STUCK)
        .expect("the Shell returns from the read");
    assert_eq!(out.status, 1, "{:?} {}", out.stdout, out.stderr);
    assert!(
        out.stderr.contains("execution timeout exceeded"),
        "{}",
        out.stderr
    );
    assert!(
        !out.stdout.contains(&SIZE.to_string()),
        "the count stopped short: {:?}",
        out.stdout
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_host_file_that_reports_a_length_of_0_is_read_to_its_end() {
    // procfs reports a length of 0 for a file that holds content.
    let source = format!("/proc/{}", std::process::id());
    let out = support::run(async {
        let mut shell = support::builder()
            .bind_direct(source, "/workspace")
            .build()
            .expect("shell builds");
        shell.proc.cwd = std::path::PathBuf::from("/workspace");
        shell.run("cat status").await
    });
    assert_eq!(out.status, 0, "{}", out.stderr);
    let line = format!("Pid:\t{}\n", std::process::id());
    assert!(out.stdout.contains(&line), "{:?}", out.stdout);
}

#[test]
fn a_named_pipe_in_a_host_folder_is_read_to_its_end() {
    use std::io::Write as _;
    use std::os::unix::ffi::OsStrExt as _;

    // More than the open reads, so the rest arrives while the command reads.
    const SIZE: usize = 2 * AT_OPEN;
    let folder = support::Folder::standard();
    let pipe = folder.ws.join("pipe");
    let name = std::ffi::CString::new(pipe.as_os_str().as_bytes()).expect("a C string");
    // SAFETY: `name` is a valid C string for the length of the call.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0, "mkfifo");
    std::thread::spawn(move || {
        let mut writer = std::fs::OpenOptions::new()
            .write(true)
            .open(&pipe)
            .expect("the read opens the other end");
        let _ = writer.write_all(&vec![b'x'; SIZE]);
    });
    let ran = folder.run("wc -c pipe");
    assert_eq!(ran.out.status, 0, "{}", ran.out.stderr);
    assert_eq!(
        ran.out.stdout,
        format!("{SIZE} pipe\n"),
        "{}",
        ran.out.stderr
    );
}

host_case!(
    a_read_of_a_host_directory_still_fails_at_its_open,
    "cat dir",
    |_folder, ran| {
        assert_ne!(ran.out.status, 0, "{:?}", ran.out.stdout);
        assert!(
            ran.out.stderr.to_lowercase().contains("directory"),
            "{}",
            ran.out.stderr
        );
    }
);
