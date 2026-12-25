//! How the record of a box is committed, and what an open finds after a crash.
//!
//! The marker `configured` holds the box ID and the digest of the record, and a record counts only
//! while the marker names its bytes.
//!
//! | A first use that stops after | leaves for the next open |
//! |---|---|
//! | 1. `private/` made at mode 01700 | an interrupted first use |
//! | 2. `box.toml` made, written and synced | the same, and the retry writes that file again |
//! | 3. `private/` at mode 0700 | the same |
//! | 4. the marker installed and synced | the committed box |
//!
//! | A refresh that stops after | leaves for the next open |
//! |---|---|
//! | 1. `box.toml.pending` installed and synced | the old record |
//! | 2. the marker replaced and synced | the new record, which the open installs |
//! | 3. the pending file renamed over `box.toml` | the new record |
//!
//! A file that is staged for the marker or for the pending record changes no answer.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{Read as _, Seek as _, Write as _};
use std::path::Path;
use std::sync::Arc;

use super::private_dir::{FILE_MODE, Persistence, PrivateDir, is_same_file, sync};
use super::{BoxRoot, FOLDER_MODE, PRIVATE_DIRECTORY, Stage};
use crate::error::{BoxError, ConfigError, LayoutError};
use crate::record::config::Record;

/// The record `configure` writes and every other verb reads.
pub(super) const RECORD_FILE: &str = "box.toml";
pub(super) const PRIVATE_COMMIT_FILE: &str = "configured";
pub(super) const PENDING_RECORD_FILE: &str = "box.toml.pending";

/// The mode that marks a recoverable first-record write.
pub(super) const FIRST_USE_PRIVATE_MODE: u32 = 0o1700;

const RECORD_MOVED: &str = "its identity changed before the record commit finished";

/// A first use with no committed record: `private/`, and the record file that it can hold.
#[derive(Debug, Clone)]
pub(super) struct FirstUse {
    pub(super) private: PrivateDir,
    pub(super) record: Option<Arc<File>>,
}

/// A record's persisted identity: its box id, and the text the commit marker holds.
struct RecordIdentity {
    box_id: String,
    text: String,
}

/// Where the record of the box directory `root` stands, and the box ID that a committed one holds.
pub(super) fn inspect(root: &PrivateDir) -> Result<(Stage, String), BoxError> {
    let names = names_in(root)?;
    if names.is_empty() {
        return Ok((Stage::Fresh, String::new()));
    }
    let no_valid_record = || {
        let reason = "it is not empty and contains no valid private record".to_string();
        BoxError::from(LayoutError::NotThisBox {
            path: root.path().to_path_buf(),
            reason,
        })
    };
    if !names.iter().any(|name| name == PRIVATE_DIRECTORY) {
        return Err(no_valid_record());
    }
    let path = root.path().join(PRIVATE_DIRECTORY);
    let private = root
        .open_folder(PRIVATE_DIRECTORY)
        .map_err(LayoutError::creating(&path))?;
    let mode = private.mode().map_err(LayoutError::reading(&path))?;
    let is_usable = match mode {
        FOLDER_MODE => true,
        FIRST_USE_PRIVATE_MODE => names.len() == 1,
        _ => false,
    };
    let is_own = private
        .is_owned_by_user()
        .and_then(|own| Ok(own && root.shares_mount(&private)?))
        .map_err(LayoutError::reading(&path))?;
    if !is_usable || !is_own {
        return Err(no_valid_record());
    }
    if let Some(box_id) = committed_record(root, &private)? {
        // The marker is installed only after `private/` has left the mode of a first use.
        if mode == FIRST_USE_PRIVATE_MODE {
            return Err(no_valid_record());
        }
        let by_this_run = false;
        return Ok((
            Stage::Committed {
                private,
                by_this_run,
            },
            box_id,
        ));
    }
    match interrupted_first_use(&private)? {
        Some(first_use) => Ok((Stage::FirstUse(first_use), String::new())),
        None => Err(no_valid_record()),
    }
}

/// The ID in the record that the marker names, installed first when a crash left it pending.
///
/// `None` without a marker or a record beside it, and a refusal when the marker names other bytes.
fn committed_record(root: &PrivateDir, private: &PrivateDir) -> Result<Option<String>, BoxError> {
    let names = names_in(private)?;
    let is_here = |name: &str| names.iter().any(|found| found == name);
    if !is_here(PRIVATE_COMMIT_FILE) {
        return Ok(None);
    }
    let Some(marker) = open_private_file(private, PRIVATE_COMMIT_FILE)? else {
        return Ok(None);
    };
    let stored = marker_text(private, &marker)?;
    let mut other = None;
    for name in [RECORD_FILE, PENDING_RECORD_FILE] {
        if !is_here(name) {
            continue;
        }
        let Some(record) = open_private_file(private, name)? else {
            continue;
        };
        if !has_file(private, name, &record)? || !has_file(private, PRIVATE_COMMIT_FILE, &marker)? {
            continue;
        }
        match record_identity(&record, &private.path().join(name))? {
            Ok(identity) if identity.text == stored => {
                let is_installed =
                    name == RECORD_FILE || install_pending(private, &record, &marker)?;
                return Ok(is_installed.then_some(identity.box_id));
            }
            identity => other = other.or(Some(identity)),
        }
    }
    match other {
        None => Ok(None),
        Some(Err(unreadable)) => Err(unreadable.into()),
        Some(Ok(found)) => Err(LayoutError::NotThisBox {
            path: root.path().to_path_buf(),
            reason: format!(
                "its record identity is {}, but the committed record has identity {}. Delete the \
                 box directory to start again.",
                stored.trim_end(),
                found.text.trim_end()
            ),
        }
        .into()),
    }
}

/// Finish the refresh whose marker already names `pending`, and say whether both are in place.
fn install_pending(private: &PrivateDir, pending: &File, marker: &File) -> Result<bool, BoxError> {
    let record_path = private.path().join(RECORD_FILE);
    private
        .rename(PENDING_RECORD_FILE, RECORD_FILE)
        .and_then(|()| private.sync())
        .map_err(LayoutError::creating(&record_path))?;
    Ok(has_file(private, RECORD_FILE, pending)? && is_marked(private, pending, marker)?)
}

/// What an interrupted first use left in `private`, or `None` when something else is there.
fn interrupted_first_use(private: &PrivateDir) -> Result<Option<FirstUse>, BoxError> {
    let mut names = names_in(private)?;
    names.retain(|name| !is_commit_staging_file(name));
    if names
        .iter()
        .any(|name| name != RECORD_FILE && name != PRIVATE_COMMIT_FILE)
    {
        return Ok(None);
    }
    let mut record = None;
    for name in [PRIVATE_COMMIT_FILE, RECORD_FILE] {
        if !names.iter().any(|found| found == name) {
            continue;
        }
        let Some(file) = open_private_file(private, name)? else {
            return Ok(None);
        };
        if name == RECORD_FILE {
            record = Some(Arc::new(file));
        }
    }
    Ok(Some(FirstUse {
        private: private.clone(),
        record,
    }))
}

/// Whether `name` is `.configured.<process>.<sequence>.tmp`, a marker that was not installed.
fn is_commit_staging_file(name: &OsStr) -> bool {
    let is_number = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    name.to_str()
        .and_then(|name| name.strip_prefix(".configured.")?.strip_suffix(".tmp"))
        .and_then(|numbers| numbers.split_once('.'))
        .is_some_and(|(process, sequence)| is_number(process) && is_number(sequence))
}

/// The two writes of a record.
impl BoxRoot {
    /// Commit the first record before the remaining Box layout.
    pub(crate) fn initialize_first_use(&mut self, record: &Record) -> Result<(), BoxError> {
        let text = record.to_toml()?;
        let first_use = match &self.stage {
            Stage::FirstUse(first_use) => first_use.clone(),
            _ => self.create_first_use_private()?,
        };
        let record_file = first_use.write_record(self, &text)?;
        first_use.finish_with(self, &record_file, || {})?;
        self.stage = Stage::Committed {
            private: first_use.private,
            by_this_run: true,
        };
        self.initialize()
    }

    pub(super) fn create_first_use_private(&mut self) -> Result<FirstUse, BoxError> {
        self.verify_identity()?;
        if !names_in(&self.root)?.is_empty() {
            return Err(LayoutError::unsafe_directory(
                self.root(),
                "its first-use contents changed after Box validated it",
            ));
        }
        let path = self.root().join(PRIVATE_DIRECTORY);
        let private = self
            .root
            .make_folder(PRIVATE_DIRECTORY, FIRST_USE_PRIVATE_MODE)
            .and_then(|private| private.set_mode(FIRST_USE_PRIVATE_MODE).map(|()| private))
            .map_err(LayoutError::creating(&path))?;
        let first_use = FirstUse {
            private,
            record: None,
        };
        self.stage = Stage::FirstUse(first_use.clone());
        Ok(first_use)
    }

    /// Replace the private record and bind its installed identity to the commit marker.
    pub(crate) fn write_committed_record(&self, contents: &str) -> Result<(), BoxError> {
        self.write_committed_record_with(contents, || {})
    }

    pub(super) fn write_committed_record_with(
        &self,
        contents: &str,
        before_install: impl FnOnce(),
    ) -> Result<(), BoxError> {
        const PENDING: &str = PENDING_RECORD_FILE;
        self.verify_identity()?;
        let private = self.open_private()?;
        let pending = private
            .replace(
                PENDING,
                contents.as_bytes(),
                FILE_MODE,
                Persistence::Durable,
            )
            .map_err(LayoutError::creating(&private.path().join(PENDING)))?;
        let moved = "the pending record identity changed before commit";
        require_file(private, PENDING, &pending, moved)?;
        private
            .sync()
            .map_err(LayoutError::creating(private.path()))?;
        let marker = write_marker(private, &pending)?;
        let moved = "the pending record identity changed before install";
        require_file(private, PENDING, &pending, moved)?;
        require_marked(private, &pending, &marker)?;
        before_install();
        // Not synced: a crash that loses this rename leaves the pending record and the marker
        // that names it, and the next open installs it (`committed_record`).
        private
            .rename(PENDING, RECORD_FILE)
            .map_err(LayoutError::creating(&self.record()))?;
        require_file(private, RECORD_FILE, &pending, RECORD_MOVED)?;
        require_marked(private, &pending, &marker)
    }

    /// Read the stored record.
    pub(crate) fn read_record(&self) -> Result<Record, BoxError> {
        self.checked_around(|| {
            let path = self.record();
            let Some(mut file) = open_private_file(self.open_private()?, RECORD_FILE)? else {
                return Err(LayoutError::unsafe_directory(
                    &path,
                    "it is not one private record inode",
                ));
            };
            let mut text = String::new();
            file.read_to_string(&mut text)
                .map_err(|source| ConfigError::Read {
                    path: path.clone(),
                    source,
                })?;
            Ok(Record::parse(&text, &path)?)
        })
    }
}

impl FirstUse {
    /// Write the first record in place, over what an interrupted first use left.
    pub(super) fn write_record(
        &self,
        root: &BoxRoot,
        contents: &str,
    ) -> Result<Arc<File>, BoxError> {
        self.verify_unchanged(root)?;
        let path = root.record();
        let refuse = |reason| Err(LayoutError::unsafe_directory(&path, reason));
        let record = match &self.record {
            Some(record) => Arc::clone(record),
            None => {
                let flags = libc::O_RDWR | libc::O_CREAT | libc::O_EXCL;
                let created = self.private.open_file(RECORD_FILE, flags);
                Arc::new(created.map_err(LayoutError::creating(&path))?)
            }
        };
        if !self
            .private
            .holds(&record)
            .map_err(LayoutError::reading(&path))?
        {
            return refuse("it is not one private record inode");
        }
        let mut writer = record.as_ref();
        writer
            .set_len(0)
            .and_then(|()| writer.rewind())
            .and_then(|()| writer.write_all(contents.as_bytes()))
            .and_then(|()| sync(writer))
            .map_err(LayoutError::creating(&path))?;
        root.verify_identity()?;
        let moved = "its identity changed during the first write";
        require_file(&self.private, RECORD_FILE, &record, moved)?;
        if record_identity(&record, &path)??.box_id != root.box_id() {
            return refuse("its identity does not match the opened box");
        }
        Ok(record)
    }

    /// Refuse when the box directory no longer holds exactly what this first use began with.
    fn verify_unchanged(&self, root: &BoxRoot) -> Result<(), BoxError> {
        let refuse = |path, reason| Err(LayoutError::unsafe_directory(path, reason));
        let changed = "its first-use contents changed before the record write";
        root.verify_identity()?;
        if names_in(&root.root)? != [PRIVATE_DIRECTORY] {
            return refuse(root.root(), changed);
        }
        let private = self.private.path();
        let Some(current) = interrupted_first_use(&self.private)? else {
            return refuse(private, changed);
        };
        let is_same = match (&self.record, &current.record) {
            (Some(opened), Some(current)) => {
                is_same_file(opened, current).map_err(LayoutError::reading(private))?
            }
            (opened, current) => opened.is_none() && current.is_none(),
        };
        if !is_same {
            return refuse(
                private,
                "its record identity changed before the first write",
            );
        }
        Ok(())
    }

    /// Commit the record that [`write_record`](Self::write_record) wrote.
    pub(super) fn finish_with(
        &self,
        root: &BoxRoot,
        record: &File,
        after_mode_change: impl FnOnce(),
    ) -> Result<(), BoxError> {
        root.verify_identity()?;
        require_file(&self.private, RECORD_FILE, record, RECORD_MOVED)?;
        self.private
            .set_mode(FOLDER_MODE)
            .map_err(LayoutError::creating(self.private.path()))?;
        after_mode_change();
        let marker = write_marker(&self.private, record)?;
        root.verify_identity()?;
        require_file(&self.private, RECORD_FILE, record, RECORD_MOVED)?;
        require_marked(&self.private, record, &marker)
    }
}

/// Install the marker that names the bytes of `record`, and sync its name.
fn write_marker(private: &PrivateDir, record: &File) -> Result<File, BoxError> {
    let text = record_identity(record, &private.path().join(RECORD_FILE))??.text;
    let path = private.path().join(PRIVATE_COMMIT_FILE);
    let marker = private
        .replace(
            PRIVATE_COMMIT_FILE,
            text.as_bytes(),
            FILE_MODE,
            Persistence::Durable,
        )
        .map_err(LayoutError::creating(&path))?;
    if !private
        .holds(&marker)
        .map_err(LayoutError::reading(&path))?
    {
        return Err(LayoutError::unsafe_directory(
            &path,
            "it is not one private commit inode",
        ));
    }
    private.sync().map_err(LayoutError::creating(&path))?;
    Ok(marker)
}

/// Refuse with `reason` when `name` no longer leads to `file`.
fn require_file(
    private: &PrivateDir,
    name: &str,
    file: &File,
    reason: &str,
) -> Result<(), BoxError> {
    if has_file(private, name, file)? {
        return Ok(());
    }
    Err(LayoutError::unsafe_directory(
        &private.path().join(name),
        reason,
    ))
}

fn require_marked(private: &PrivateDir, record: &File, marker: &File) -> Result<(), BoxError> {
    if is_marked(private, record, marker)? {
        return Ok(());
    }
    let path = private.path().join(PRIVATE_COMMIT_FILE);
    Err(LayoutError::unsafe_directory(
        &path,
        "the record commit identity changed",
    ))
}

/// Whether `marker` is the installed marker and names the bytes of `record`.
fn is_marked(private: &PrivateDir, record: &File, marker: &File) -> Result<bool, BoxError> {
    if !has_file(private, PRIVATE_COMMIT_FILE, marker)? {
        return Ok(false);
    }
    let stored = marker_text(private, marker)?;
    let identity = record_identity(record, &private.path().join(RECORD_FILE))?;
    Ok(identity.is_ok_and(|identity| identity.text == stored))
}

/// Whether `name` in `private` leads to `file`, which is still one private file of this user.
fn has_file(private: &PrivateDir, name: &str, file: &File) -> Result<bool, BoxError> {
    let path = private.path().join(name);
    private
        .has_file(name, file)
        .map_err(LayoutError::creating(&path))
}

/// The file `name` in `private`, or `None` when it is not one private file of this user.
fn open_private_file(private: &PrivateDir, name: &str) -> Result<Option<File>, BoxError> {
    let path = private.path().join(name);
    let file = private
        .open_file(name, libc::O_RDWR)
        .map_err(LayoutError::creating(&path))?;
    let is_own = private.holds(&file).map_err(LayoutError::reading(&path))?;
    Ok(is_own.then_some(file))
}

fn names_in(folder: &PrivateDir) -> Result<Vec<OsString>, BoxError> {
    folder.names().map_err(LayoutError::reading(folder.path()))
}

fn marker_text(private: &PrivateDir, marker: &File) -> Result<String, BoxError> {
    let path = private.path().join(PRIVATE_COMMIT_FILE);
    String::from_utf8(read_from_start(marker, &path)?)
        .map_err(|_| LayoutError::unsafe_directory(&path, "the record commit is not UTF-8"))
}

/// The identity of the bytes behind `record`, or why they are not a record.
fn record_identity(
    record: &File,
    path: &Path,
) -> Result<Result<RecordIdentity, ConfigError>, BoxError> {
    use sha2::{Digest as _, Sha256};

    let bytes = read_from_start(record, path)?;
    let digest = Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let parsed = String::from_utf8(bytes)
        .map_err(|error| ConfigError::Read {
            path: path.to_path_buf(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, error),
        })
        .and_then(|text| Record::parse(&text, path));
    Ok(parsed.map(|record| RecordIdentity {
        text: format!("{} sha256:{digest}\n", record.box_id),
        box_id: record.box_id,
    }))
}

fn read_from_start(mut file: &File, path: &Path) -> Result<Vec<u8>, BoxError> {
    let mut bytes = Vec::new();
    file.rewind()
        .and_then(|()| file.read_to_end(&mut bytes))
        .map_err(LayoutError::reading(path))?;
    Ok(bytes)
}
