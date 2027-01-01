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

/// The message for an open that would empty or write over a file a reader still has bytes to
/// come from.
const STILL_READ: &str =
    "this file is still being read; write to another file, then rename it over this one";

/// Run `script` on a file `f` of `a` bytes too large for its open to read whole, with a second
/// name `g` for it, and answer with the run and the file's bytes after it.
fn on_a_larger_file(script: &str) -> (strands_shell::Output, Vec<u8>, usize) {
    const SIZE: usize = 4 * AT_OPEN;
    let folder = support::Folder::standard();
    std::fs::write(folder.ws.join("f"), vec![b'a'; SIZE]).expect("a file");
    std::fs::hard_link(folder.ws.join("f"), folder.ws.join("g")).expect("a second name");
    let out = folder.run(script).out;
    let after = std::fs::read(folder.ws.join("f")).expect("read back");
    (out, after, SIZE)
}

/// The run was refused with [`STILL_READ`], naming `name`, and the file is as it was.
fn assert_refused_and_whole(script: &str, name: &str) {
    let (out, after, size) = on_a_larger_file(script);
    assert_eq!(out.status, 1, "{script}: {:?} {}", out.stdout, out.stderr);
    assert_eq!(
        out.stderr,
        format!("strands-shell: {name}: {STILL_READ}\n"),
        "{script}"
    );
    assert_eq!(after.len(), size, "{script}: the file keeps its length");
    assert!(
        after.iter().all(|byte| *byte == b'a'),
        "{script}: the file keeps its bytes"
    );
}

#[test]
fn a_redirect_that_would_empty_a_larger_file_its_command_still_reads_is_refused() {
    assert_refused_and_whole("tr a b < f > f", "f");
}

#[test]
fn a_copy_of_a_larger_file_onto_itself_is_refused() {
    assert_refused_and_whole("cp f f", "cp");
}

#[test]
fn a_larger_file_still_read_under_another_name_is_not_emptied() {
    assert_refused_and_whole("tr a b < f > g", "g");
}

#[test]
fn a_write_without_truncation_to_a_larger_file_still_read_is_refused() {
    // `1<> f` opens for reading and writing, and the write starts at the start of the file. A
    // command that writes more than it has read would pass the read and then read its own output.
    assert_refused_and_whole("tr a b < f 1<> f", "f");
}

#[test]
fn an_append_to_a_larger_file_still_read_adds_one_copy() {
    // The read stops at the length the file had at its open, so the append never reaches it.
    let (out, after, size) = on_a_larger_file("cat < f >> f");
    assert_eq!(out.status, 0, "{}", out.stderr);
    assert_eq!(after.len(), 2 * size);
    assert!(after.iter().all(|byte| *byte == b'a'));
}

#[test]
fn a_new_file_is_written_while_another_is_still_read() {
    let folder = support::Folder::standard();
    std::fs::write(folder.ws.join("f"), vec![b'a'; 4 * AT_OPEN]).expect("a file");
    let out = folder.run("cat < f > new").out;
    assert_eq!(out.status, 0, "{}", out.stderr);
    let new = std::fs::read(folder.ws.join("new")).expect("the new file");
    assert_eq!(new.len(), 4 * AT_OPEN);
    assert!(new.iter().all(|byte| *byte == b'a'));
}

#[test]
fn a_file_emptied_before_its_command_reads_it_is_not_refused() {
    // The redirect opens `f` for writing before `cat` opens it for reading, as in other shells.
    for script in ["cat f > f", "tr a b > f < f"] {
        let (out, after, _) = on_a_larger_file(script);
        assert_eq!(out.status, 0, "{script}: {}", out.stderr);
        assert_eq!(after, b"", "{script}");
    }
}

#[test]
fn a_file_read_in_one_call_is_not_emptied_by_another_call_on_the_same_filesystem() {
    let folder = support::Folder::standard();
    std::fs::write(folder.ws.join("f"), vec![b'a'; 4 * AT_OPEN]).expect("a file");
    let source = folder.ws.to_str().expect("UTF-8").to_string();
    let out = support::run(async {
        let vfs = strands_shell::vfs_config::build_vfs(&Default::default()).expect("vfs");
        let filesystem = std::sync::Arc::new(
            box_shell::Filesystem::serving(vfs, &[(&source, "/workspace")]).expect("a filesystem"),
        );
        let shell = || {
            let kernel = box_shell::ShellKernel::over(
                std::sync::Arc::clone(&filesystem),
                std::sync::Arc::new(support::PermitAll),
            );
            let mut shell = strands_shell::Shell::with_kernel(std::sync::Arc::new(kernel));
            shell.proc.cwd = std::path::PathBuf::from("/workspace");
            shell
        };
        let (mut reads, mut writes) = (shell(), shell());
        // The background reader takes no bytes, so it still has most of the file to come.
        let held = reads.run("cat f | sleep 1 & sleep 0.2").await;
        assert_eq!(held.status, 0, "{}", held.stderr);
        writes.run("echo x > f").await
    });
    assert_eq!(
        (out.status, out.stderr),
        (1, format!("strands-shell: f: {STILL_READ}\n"))
    );
    let after = std::fs::read(folder.ws.join("f")).expect("read back");
    assert_eq!(after.len(), 4 * AT_OPEN, "the file keeps its length");
}

#[test]
fn a_larger_file_can_be_rewritten_once_its_reader_closed() {
    let (out, after, _) = on_a_larger_file("head -c 3 f; echo x > f");
    assert_eq!(out.status, 0, "{}", out.stderr);
    assert_eq!(out.stdout, "aaa");
    assert_eq!(after, b"x\n");
}

/// Run `script` on a larger file `f` that another program cuts to `left` bytes when the script
/// touches `t`, and answer with the run and what the kernel reports once it settles.
fn on_a_file_cut_short(script: &str, left: u64) -> (strands_shell::Output, Vec<String>) {
    let folder = support::Folder::standard();
    let file = folder.ws.join("f");
    std::fs::write(&file, vec![b'a'; 4 * AT_OPEN]).expect("a file");
    let cut = file.clone();
    let hook = support::Hook(move |effect: &box_shell::EffectAttempt<'_>| {
        if let box_shell::EffectAttempt::Filesystem { path, .. } = effect
            && *path == "/workspace/t"
        {
            std::fs::OpenOptions::new()
                .write(true)
                .open(&cut)
                .and_then(|file| file.set_len(left))
                .expect("the file is cut short");
        }
    });
    let source = folder.ws.to_str().expect("UTF-8").to_string();
    let ran = support::run(async {
        let (mut shell, kernel) = support::builder()
            .bind_direct(source, "/workspace")
            .effect_interceptor(std::sync::Arc::new(hook))
            .build_with_kernel()
            .expect("shell builds");
        shell.proc.cwd = std::path::PathBuf::from("/workspace");
        let out = shell.run(script).await;
        (out, kernel.settle().await)
    });
    if script.contains("touch t") {
        let after = std::fs::metadata(&file).expect("the file").len();
        assert_eq!(
            after, left,
            "{script}: the file was cut while the script ran"
        );
    }
    ran
}

#[test]
fn a_read_of_a_file_that_became_shorter_is_reported_when_the_call_settles() {
    const LEFT: u64 = 3 * AT_OPEN as u64 / 2;
    let (out, ended_early) = on_a_file_cut_short("{ touch t; wc -c; } < f", LEFT);
    assert_eq!(out.stdout, format!("{LEFT}\n"), "{}", out.stderr);
    assert_eq!(
        ended_early,
        ["/workspace/f: the file is shorter than it was when it was opened"]
    );
}

#[test]
fn a_command_that_stopped_reading_a_file_that_became_shorter_reports_nothing() {
    const LEFT: u64 = 3 * AT_OPEN as u64 / 2;
    let (out, ended_early) = on_a_file_cut_short("{ touch t; head -c 10; } < f", LEFT);
    assert_eq!((out.status, out.stdout.as_str()), (0, "aaaaaaaaaa"));
    assert_eq!(ended_early, [""; 0]);
    // Cut to less than the reader can have waiting, so the read has ended before `head` closes.
    let (out, ended_early) =
        on_a_file_cut_short("{ touch t; head -c 10; } < f", AT_OPEN as u64 + 10);
    assert_eq!((out.status, out.stdout.as_str()), (0, "aaaaaaaaaa"));
    assert_eq!(ended_early, [""; 0]);
}

#[test]
fn a_file_read_whole_reports_nothing_when_the_call_settles() {
    let (out, ended_early) = on_a_file_cut_short("wc -c < f", 0);
    assert_eq!(out.stdout, format!("{}\n", 4 * AT_OPEN), "{}", out.stderr);
    assert_eq!(ended_early, [""; 0]);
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
    let (done, finished) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = done.send(folder.run("wc -c pipe").out);
    });
    let out = finished
        .recv_timeout(STUCK)
        .expect("the Shell returns from the read");
    assert_eq!(out.status, 0, "{}", out.stderr);
    assert_eq!(out.stdout, format!("{SIZE} pipe\n"), "{}", out.stderr);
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
