//! A host file is read as the command reads it, to the length it had when it was opened.

mod support;

use std::sync::mpsc;
use std::time::Duration;

use support::host_case;

/// How long a case may run before it counts as stuck.
const STUCK: Duration = Duration::from_secs(120);

#[test]
fn wc_counts_a_host_file_larger_than_one_chunk() {
    const SIZE: u64 = 1024 * 1024 * 1024;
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
    assert!(
        out.stdout.contains(&SIZE.to_string()),
        "{:?} {}",
        out.stdout,
        out.stderr
    );
}

#[test]
fn a_read_stops_at_the_length_the_host_file_had_when_opened() {
    // Larger than the reader's read-ahead, so the read is still running when `>>` writes.
    const SIZE: usize = 1024 * 1024;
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
