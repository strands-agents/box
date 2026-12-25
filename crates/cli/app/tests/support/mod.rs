//! What the tests that run the `box` program share.
#![allow(dead_code)] // Each suite uses a different part of this.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};

/// `bytes` as one line, so a message that `box` wraps still matches.
pub fn words(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A home that holds profiles, their storage, and saved boxes.
pub struct Home {
    _root: tempfile::TempDir,
    pub path: PathBuf,
}

impl Home {
    pub fn new() -> Self {
        let root = tempfile::tempdir().expect("a home");
        let path = root.path().to_path_buf();
        Self { _root: root, path }
    }

    pub fn box_home(&self) -> PathBuf {
        self.path.join(".strands/box")
    }

    pub fn runs(&self) -> PathBuf {
        self.box_home().join("r")
    }

    pub fn profile(&self, name: &str) -> PathBuf {
        let folder = self.box_home().join("profiles").join(name);
        std::fs::create_dir_all(&folder).expect("a profile folder");
        std::fs::write(folder.join("profile.toml"), "packs = []\n").expect("a profile");
        folder
    }

    pub fn storage(&self, name: &str) -> PathBuf {
        let folder = self.box_home().join("storage").join(name);
        let settings = folder.join("default/config/settings.json");
        std::fs::create_dir_all(settings.parent().unwrap()).expect("a storage folder");
        std::fs::write(&settings, "{}\n").expect("settings");
        folder
    }

    /// The saved box `id`, which records `profile` when it names one.
    pub fn saved<'a>(&self, id: &str, profile: impl Into<Option<&'a str>>) {
        let run = self.runs().join(id);
        std::fs::create_dir_all(run.join("box")).expect("a run");
        if let Some(profile) = profile.into() {
            std::fs::write(run.join("profile-name"), format!("{profile}\n")).expect("a record");
        }
    }

    pub fn exists(&self, id: &str) -> bool {
        self.runs().join(id).exists()
    }

    /// Hold the saved box `id` as `box run` does while its box runs.
    pub fn running(&self, id: &str) -> std::fs::File {
        let file = std::fs::File::open(self.runs().join(id)).expect("a run folder");
        file.try_lock().expect("the run lock");
        file
    }

    pub fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_box"));
        command
            .args(args)
            .env_clear()
            .env("HOME", &self.path)
            .env("TERM", "dumb")
            .current_dir(&self.path)
            .stdin(Stdio::null());
        command
    }

    /// Run `box profile` with `args`, check its exit status and that it says `message`, and return
    /// all it says.
    #[track_caller]
    pub fn check(&self, args: &[&str], status: i32, message: &str) -> String {
        check(self.command(&["profile"]).args(args), status, message)
    }
}

/// Run `command`, check its exit status and that it says `message`, and return all it says.
#[track_caller]
pub fn check(command: &mut Command, status: i32, message: &str) -> String {
    let output = command.output().expect("box runs");
    let said = words(&output.stderr);
    assert_eq!(output.status.code(), Some(status), "{command:?}: {said}");
    assert!(said.contains(message), "{command:?}: {said}");
    said
}

pub fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[track_caller]
pub fn success(output: &Output) {
    assert!(
        output.status.success(),
        "status: {}\nstdout: {}\nstderr: {}",
        output.status,
        text(&output.stdout),
        text(&output.stderr)
    );
}

/// The rows of a table with tabs between its columns, below `header`.
#[track_caller]
pub fn table_rows(output: &Output, header: &str) -> Vec<Vec<String>> {
    let stdout = text(&output.stdout);
    let mut lines = stdout.lines();
    assert_eq!(lines.next(), Some(header), "{stdout}");
    let columns = header.split('\t').count();
    lines
        .map(|line| {
            let fields: Vec<String> = line.split('\t').map(str::to_owned).collect();
            assert_eq!(fields.len(), columns, "each entry is one row: {line}");
            fields
        })
        .collect()
}

/// Each path at and below `root`, with its bytes when it is a file, and its modification time.
pub fn snapshot(root: &Path) -> Vec<(PathBuf, Option<Vec<u8>>, std::time::SystemTime)> {
    let metadata = std::fs::symlink_metadata(root).unwrap();
    let bytes = metadata.is_file().then(|| std::fs::read(root).unwrap());
    let mut entries = vec![(root.to_path_buf(), bytes, metadata.modified().unwrap())];
    if metadata.is_dir() {
        for entry in std::fs::read_dir(root).unwrap() {
            entries.extend(snapshot(&entry.unwrap().path()));
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    entries
}

pub fn fifo(path: &Path) {
    use std::os::unix::ffi::OsStrExt as _;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: path is a valid C string, and the test owns its parent directory.
    assert_eq!(unsafe { nix::libc::mkfifo(path.as_ptr(), 0o600) }, 0);
}

pub fn wait_bounded(child: &mut Child) -> ExitStatus {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if std::time::Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("box did not exit within five seconds");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}
