//! The record of what `box` last copied for each `sync = true` row, and the update that brings a
//! copy in storage up to date with the host.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use nix::libc;

use crate::error::Error;
use crate::files::{
    io_error, make_directory_at, metadata_at, open_at, open_directory, rename_at, unlink_at,
};
use crate::host::tilde;
use crate::lang::Storage;
use crate::storage_edit::shown;
use crate::storage_files::{self, HostFile, Refusals, Source, State, StorageFile, host_tree};

/// The name of the record in the storage root, where no grant reaches.
pub const RECORD: &str = "copies.json";

const VERSION: u32 = 1;

/// One file as `box` last copied it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Entry {
    sha256: String,
    size: u64,
}

/// What `box` last copied, by row target and then by path in the copy. A row with no files still
/// has an entry once `box` has synced it.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Record {
    version: u32,
    rows: BTreeMap<String, BTreeMap<String, Entry>>,
    /// Each kept value of a `sync` row with `keep`, by file in storage and then by key path:
    /// what the host held when `box` last took it, `None` when the host lacked it. A key path with
    /// no entry has no record.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    values: BTreeMap<String, Values>,
}

/// What the host held at each kept key path, as [`crate::storage_edit::shown`] writes the path.
pub type Values = BTreeMap<String, Option<Entry>>;

impl Record {
    pub fn row(&self, relative: &str) -> Option<&BTreeMap<String, Entry>> {
        self.rows.get(relative)
    }

    pub(crate) fn set(&mut self, relative: &str, files: BTreeMap<String, Entry>) {
        self.version = VERSION;
        self.rows.insert(relative.to_string(), files);
    }

    pub fn values(&self, relative: &str) -> Option<&Values> {
        self.values.get(relative)
    }

    /// Record `values` for the file `relative`, over what an earlier run recorded at each path.
    /// Paths of another workspace keep their entries.
    pub(crate) fn set_values(&mut self, relative: &str, values: Values) {
        self.version = VERSION;
        self.values
            .entry(relative.to_string())
            .or_default()
            .extend(values);
    }

    /// Record `values` as all that a first copy of the file `relative` holds.
    pub(crate) fn first_values(&mut self, relative: &str, values: Values) {
        self.version = VERSION;
        self.values.insert(relative.to_string(), values);
    }

    /// Empty the record of `relative`, whose copy storage no longer holds. A row with no record
    /// still has none.
    fn empty(&mut self, relative: &str) {
        if let Some(files) = self.rows.get_mut(relative) {
            files.clear();
        }
        if let Some(values) = self.values.get_mut(relative) {
            values.clear();
        }
    }
}

/// Hold the lock on the storage root `root`, waiting up to `wait` for another run of the profile.
pub fn lock(root: &Path, wait: Duration) -> Result<std::fs::File, Error> {
    let lock =
        std::fs::File::from(open_directory(root).map_err(|error| io_error("open", root, error))?);
    let start = Instant::now();
    loop {
        match lock.try_lock() {
            Ok(()) => return Ok(lock),
            Err(std::fs::TryLockError::WouldBlock) if start.elapsed() < wait => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(Error::Copy {
                    path: root.to_path_buf(),
                    reason: "another run of this profile is updating its copies; retry when it \
                             finishes"
                        .into(),
                });
            }
            Err(std::fs::TryLockError::Error(error)) => return Err(io_error("lock", root, error)),
        }
    }
}

/// Read the record in `root`. A record that is missing, unreadable, a link, a linked file, or not
/// this version reads as empty, so a copied file keeps what the box left in it, and a kept value
/// takes the host's.
pub fn load(root: &Path) -> Result<Record, Error> {
    let directory = match open_directory(root) {
        Ok(directory) => directory,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Record::default()),
        Err(error) => return Err(io_error("open", root, error)),
    };
    let Ok(file) = open_at(&directory, RECORD, libc::O_RDONLY | libc::O_NONBLOCK, 0) else {
        return Ok(Record::default());
    };
    let mut file = std::fs::File::from(file);
    let Ok(metadata) = file.metadata() else {
        return Ok(Record::default());
    };
    if !metadata.is_file() || std::os::unix::fs::MetadataExt::nlink(&metadata) != 1 {
        return Ok(Record::default());
    }
    let mut text = String::new();
    if file.read_to_string(&mut text).is_err() {
        return Ok(Record::default());
    }
    Ok(serde_json::from_str::<Record>(&text)
        .ok()
        .filter(|record| record.version == VERSION)
        .unwrap_or_default())
}

/// Replace the record in `root` with `record`.
pub(crate) fn save(root: &Path, record: &Record) -> Result<(), Error> {
    let path = root.join(RECORD);
    let text = serde_json::to_string_pretty(record).map_err(|error| Error::Copy {
        path: path.clone(),
        reason: format!("box cannot write its record of copies: {error}"),
    })?;
    let directory = open_directory(root).map_err(|error| io_error("open", root, error))?;
    let staged = format!(".{RECORD}.box-{}", std::process::id());
    let written = open_at(
        &directory,
        &staged,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        0o600,
    )
    .map(std::fs::File::from)
    .and_then(|mut output| output.write_all(text.as_bytes()))
    .and_then(|()| rename_at(&directory, &staged, RECORD));
    if let Err(error) = written {
        let _ = unlink_at(&directory, &staged);
        return Err(io_error("write", &path, error));
    }
    Ok(())
}

/// What one `sync = true` row does on this run, each list naming paths in storage.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Update {
    /// Files copied from the host, where the box had not changed its copy.
    pub(crate) copied: Vec<String>,
    /// Files where a host edit replaced an edit the box made.
    pub(crate) replaced: Vec<String>,
    /// Files the box changed and the host did not, kept as the box left them.
    pub(crate) kept: Vec<String>,
    /// Files of a row with no record that differ from the host, kept as the box left them.
    pub(crate) adopted: Vec<String>,
    /// Files `box` copied before that the host no longer has, kept as the box left them.
    pub(crate) gone: Vec<String>,
    /// Files `box` copied before that the row's `exclude` now names, kept as the box left them.
    pub(crate) excluded: Vec<String>,
    /// Kept values that the host no longer has, removed from the copy.
    pub(crate) removed: Vec<String>,
    /// Kept values that the box changed and the host no longer has, removed from the copy.
    pub(crate) removed_edits: Vec<String>,
    /// Files or kept values `box` copied before that the host still has and this copy leaves out,
    /// kept as the box left them.
    pub(crate) left_out: Vec<String>,
    /// Whether the copy leaves out the source of the row, rather than an entry in it.
    pub(crate) source_left_out: bool,
    /// Files `box` could not update, with the reason.
    pub(crate) blocked: Vec<(String, String)>,
    /// Each link or entry on the host that the copy leaves out, as `(host path, reason)`.
    pub skipped: Vec<(PathBuf, String)>,
    /// The record of the row after this run, or `None` when the row still has none, because the run
    /// did not compare its copy with the host.
    pub(crate) record: Option<BTreeMap<String, Entry>>,
}

impl Update {
    /// The lines a run prints for this row.
    pub(crate) fn notices(&self, file: &StorageFile, home: &Path) -> Vec<String> {
        let source = tilde(home, &file.source);
        let mut lines = Vec::new();
        if !self.copied.is_empty() {
            lines.push(format!("updated {} from {source}", self.copied.join(", ")));
        }
        if !self.replaced.is_empty() {
            lines.push(format!(
                "replaced the box's edit of {} with the host's version from {source}",
                self.replaced.join(", ")
            ));
        }
        if !self.adopted.is_empty() {
            lines.push(format!(
                "kept the box's copy of {}, which differs from {source}; a later edit on the host \
                 replaces it",
                self.adopted.join(", ")
            ));
        }
        if !self.gone.is_empty() {
            lines.push(format!(
                "kept {}, which {source} no longer has",
                self.gone.join(", ")
            ));
        }
        if !self.excluded.is_empty() {
            lines.push(format!(
                "kept {} from an earlier copy, which the row's `exclude` now names; delete it in \
                 storage to take it out of the box",
                self.excluded.join(", ")
            ));
        }
        if !self.removed.is_empty() {
            lines.push(format!(
                "removed {}, which {source} no longer has",
                self.removed.join(", ")
            ));
        }
        if !self.removed_edits.is_empty() {
            lines.push(format!(
                "removed the box's edit of {}, which {source} no longer has",
                self.removed_edits.join(", ")
            ));
        }
        if !self.left_out.is_empty() {
            lines.push(format!(
                "kept {}, which box no longer copies from {source}; delete it in storage to take it out \
                 of the box",
                self.left_out.join(", ")
            ));
        }
        lines.extend(
            self.blocked
                .iter()
                .map(|(path, why)| format!("did not update {path}: {why}")),
        );
        lines
    }

    /// Leave out the source of `file` for `reason`. A source that leads to nothing, as `absent`
    /// says, gives no line unless `left_out` names an earlier copy.
    fn leave_out_source(&mut self, file: &StorageFile, reason: String, absent: bool) {
        self.source_left_out = true;
        if !absent || !self.left_out.is_empty() {
            self.skipped.push((file.source.clone(), reason));
        }
    }

    /// Each entry of `skipped` that the load of `storage` did not name.
    pub fn newly_skipped<'a>(
        &'a self,
        storage: &'a Storage,
    ) -> impl Iterator<Item = &'a (PathBuf, String)> {
        self.skipped
            .iter()
            .filter(|entry| !storage.skipped.contains(entry))
    }

    /// What `box profile show` says the row does.
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if !self.copied.is_empty() {
            parts.push(format!(
                "will update {} from the host",
                self.copied.join(", ")
            ));
        }
        if !self.replaced.is_empty() {
            parts.push(format!(
                "the host's edit will replace the box's edit of {}",
                self.replaced.join(", ")
            ));
        }
        if !self.kept.is_empty() {
            parts.push(format!("keeps the box's edit of {}", self.kept.join(", ")));
        }
        if !self.adopted.is_empty() {
            parts.push(format!(
                "keeps the box's copy of {}, which differs from the host",
                self.adopted.join(", ")
            ));
        }
        if !self.gone.is_empty() {
            parts.push(format!(
                "keeps {}, which the host no longer has",
                self.gone.join(", ")
            ));
        }
        if !self.excluded.is_empty() {
            parts.push(format!(
                "keeps {} from an earlier copy, which the row's `exclude` now names",
                self.excluded.join(", ")
            ));
        }
        if !self.removed.is_empty() {
            parts.push(format!(
                "will remove {}, which the host no longer has",
                self.removed.join(", ")
            ));
        }
        if !self.removed_edits.is_empty() {
            parts.push(format!(
                "will remove the box's edit of {}, which the host no longer has",
                self.removed_edits.join(", ")
            ));
        }
        if !self.left_out.is_empty() {
            parts.push(format!(
                "keeps {}, which box no longer copies from the host; delete it in storage to take it out \
                 of the box",
                self.left_out.join(", ")
            ));
        }
        parts.extend(
            self.blocked
                .iter()
                .map(|(path, why)| format!("cannot update {path}: {why}")),
        );
        if parts.is_empty() && self.source_left_out {
            "left out of the copy".to_string()
        } else if parts.is_empty() {
            "in sync with the host".to_string()
        } else {
            parts.join("; ")
        }
    }
}

/// One part of a copy in storage, as the box left it: a file, a kept value, or an MCP server.
#[derive(Debug, PartialEq)]
pub(crate) enum Copy {
    Missing,
    /// A link, a folder, a file with another hard link, a file below a link, a file `box` cannot
    /// read, or a file of a size that matches neither the host nor the record.
    Other,
    Same(Entry),
}

/// What a run does with one part of a copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    /// The copy holds what the host holds.
    Same,
    /// The box changed its copy and the host did not, so the box's edit stays.
    Kept,
    /// With no record, the copy differs from the host; it stays, and the record takes the host.
    Adopted,
    /// The host changed and the copy holds what `box` last copied, so the host's part comes in.
    Copied,
    /// The host and the box both changed the part, so the host's part replaces the box's edit.
    Replaced,
}

/// The step for one part, from the host's part now (`None` when the host lacks it), what `box`
/// last copied (`None` with no record, `Some(None)` when the host lacked it then), and the copy.
pub(crate) fn step(host: Option<&Entry>, last: Option<Option<&Entry>>, copy: &Copy) -> Step {
    let held = |entry: Option<&Entry>| match (entry, copy) {
        (None, Copy::Missing) => true,
        (Some(entry), Copy::Same(held)) => entry == held,
        _ => false,
    };
    if held(host) {
        return Step::Same;
    }
    match last {
        None if *copy == Copy::Missing => Step::Copied,
        None => Step::Adopted,
        Some(last) if last == host => Step::Kept,
        Some(last) if held(last) => Step::Copied,
        Some(_) => Step::Replaced,
    }
}

/// The folders above the file a run reaches, each opened from the storage root down without
/// following a link. The host tree lists files depth first, so each folder opens once.
struct Folders<'a> {
    root: &'a Path,
    open: HashMap<Vec<String>, OwnedFd>,
}

enum Reach<'a> {
    Open(&'a OwnedFd),
    Missing,
    Blocked,
}

impl<'a> Folders<'a> {
    fn new(root: &'a Path) -> Self {
        Self {
            root,
            open: HashMap::new(),
        }
    }

    /// Open `folders`, creating a missing one when `create` holds. Any failure below the storage
    /// root blocks it.
    fn reach(&mut self, folders: &[String], create: bool) -> Result<Reach<'_>, Error> {
        self.open.retain(|open, _| folders.starts_with(open));
        if !self.open.contains_key(&[][..]) {
            let root =
                open_directory(self.root).map_err(|error| io_error("open", self.root, error))?;
            self.open.insert(Vec::new(), root);
        }
        let known = (0..=folders.len())
            .rev()
            .find(|length| self.open.contains_key(&folders[..*length]))
            .unwrap_or(0);
        let flags = libc::O_RDONLY | libc::O_DIRECTORY;
        for length in known..folders.len() {
            let parent = &self.open[&folders[..length]];
            let part = &folders[length];
            let next = match open_at(parent, part, flags, 0) {
                Ok(next) => next,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    if !create {
                        return Ok(Reach::Missing);
                    }
                    if make_directory_at(parent, part, 0o700).is_err() {
                        return Ok(Reach::Blocked);
                    }
                    match open_at(parent, part, flags, 0) {
                        Ok(next) => next,
                        Err(_) => return Ok(Reach::Blocked),
                    }
                }
                Err(_) => return Ok(Reach::Blocked),
            };
            self.open.insert(folders[..=length].to_vec(), next);
        }
        Ok(Reach::Open(&self.open[folders]))
    }
}

/// The SHA-256 and size of `bytes`.
pub(crate) fn entry(bytes: &[u8]) -> Entry {
    Entry {
        sha256: ring::digest::digest(&ring::digest::SHA256, bytes)
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
        size: bytes.len() as u64,
    }
}

/// The SHA-256 and size of `value` as JSON with the keys of each table in order, so neither key
/// order nor layout counts as a change.
pub(crate) fn value_entry(value: &serde_json::Value) -> Entry {
    fn sorted(value: &serde_json::Value) -> serde_json::Value {
        match value {
            serde_json::Value::Object(map) => {
                let mut keys: Vec<_> = map.iter().collect();
                keys.sort_by(|left, right| left.0.cmp(right.0));
                serde_json::Value::Object(
                    keys.into_iter()
                        .map(|(key, value)| (key.clone(), sorted(value)))
                        .collect(),
                )
            }
            serde_json::Value::Array(items) => {
                serde_json::Value::Array(items.iter().map(sorted).collect())
            }
            other => other.clone(),
        }
    }
    entry(sorted(value).to_string().as_bytes())
}

/// The record of a first copy, from what [`crate::storage_files::copy`] wrote.
pub(crate) fn first_record(made: Vec<(PathBuf, Entry)>) -> BTreeMap<String, Entry> {
    made.into_iter()
        .filter_map(|(relative, entry)| Some((relative.to_str()?.to_string(), entry)))
        .collect()
}

/// The names of `path`, or `None` when one is not UTF-8.
fn names(path: &Path) -> Option<Vec<String>> {
    path.components()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(name.to_str().map(str::to_string)),
            _ => None,
        })
        .collect()
}

/// Read the copy at `path`, hashing it only when its size is one of `sizes`.
fn read_copy(folders: &mut Folders<'_>, path: &[String], sizes: &[u64]) -> Result<Copy, Error> {
    let Some((name, parents)) = path.split_last() else {
        return Ok(Copy::Other);
    };
    let directory = match folders.reach(parents, false)? {
        Reach::Open(directory) => directory,
        Reach::Missing => return Ok(Copy::Missing),
        Reach::Blocked => return Ok(Copy::Other),
    };
    let metadata = match metadata_at(directory, name) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Copy::Missing),
        Err(_) => return Ok(Copy::Other),
    };
    if metadata.st_mode & libc::S_IFMT != libc::S_IFREG || metadata.st_nlink != 1 {
        return Ok(Copy::Other);
    }
    let Ok(file) = open_at(directory, name, libc::O_RDONLY | libc::O_NONBLOCK, 0) else {
        return Ok(Copy::Other);
    };
    let file = std::fs::File::from(file);
    let size = match file.metadata() {
        Ok(opened) if opened.is_file() => opened.len(),
        _ => return Ok(Copy::Other),
    };
    if !sizes.contains(&size) {
        return Ok(Copy::Other);
    }
    let mut bytes = Vec::new();
    match file.take(size + 1).read_to_end(&mut bytes) {
        Ok(read) if read as u64 == size => Ok(Copy::Same(entry(&bytes))),
        _ => Ok(Copy::Other),
    }
}

/// Replace the copy at `path` with `bytes`. A link at the copy is replaced, not followed.
fn write_copy(
    folders: &mut Folders<'_>,
    path: &[String],
    bytes: &[u8],
    mode: u32,
) -> Result<(), String> {
    let Some((name, parents)) = path.split_last() else {
        return Err("it is not a path in storage".into());
    };
    let directory = match folders.reach(parents, true) {
        Ok(Reach::Open(directory)) => directory,
        _ => {
            return Err(
                "a folder on the way in storage is a link or not a folder; box writes through no \
                 link"
                    .into(),
            );
        }
    };
    if let Ok(metadata) = metadata_at(directory, name)
        && metadata.st_mode & libc::S_IFMT == libc::S_IFDIR
    {
        return Err("the copy in storage is a folder".into());
    }
    let staged = format!(".{name}.box-{}", std::process::id());
    let written = open_at(
        directory,
        &staged,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        mode | 0o600,
    )
    .map(std::fs::File::from)
    .and_then(|mut output| output.write_all(bytes))
    .and_then(|()| rename_at(directory, &staged, name));
    if let Err(error) = written {
        let _ = unlink_at(directory, &staged);
        return Err(format!("box cannot write it: {error}"));
    }
    Ok(())
}

/// What is at the top of the row's copy.
#[derive(PartialEq)]
enum Top {
    Folder,
    File,
    Other,
}

fn top(folders: &mut Folders<'_>, path: &[String]) -> Result<Top, Error> {
    let Some((name, parents)) = path.split_last() else {
        return Ok(Top::Other);
    };
    let Reach::Open(directory) = folders.reach(parents, false)? else {
        return Ok(Top::Other);
    };
    Ok(match metadata_at(directory, name) {
        Ok(metadata) if metadata.st_mode & libc::S_IFMT == libc::S_IFDIR => Top::Folder,
        Ok(metadata) if metadata.st_mode & libc::S_IFMT == libc::S_IFREG => Top::File,
        _ => Top::Other,
    })
}

/// The path of `host` in storage, and its key in the record, or `None` when a name is not UTF-8.
fn place(file: &StorageFile, host: &HostFile<'_>) -> Option<(Vec<String>, String)> {
    let key = host.relative.to_str()?.to_string();
    let path = names(Path::new(&file.relative))?
        .into_iter()
        .chain(names(host.relative)?)
        .collect();
    Some((path, key))
}

/// Bring the copy of `file` in storage `root` up to date with the host, as the record of the row
/// `last` says what `box` copied before, and write only when `write` holds.
pub fn update(
    file: &StorageFile,
    last: Option<&BTreeMap<String, Entry>>,
    refusals: &Refusals,
    root: &Path,
    write: bool,
) -> Result<Update, Error> {
    let shown = |key: &str| {
        if key.is_empty() {
            file.relative.clone()
        } else {
            format!("{}/{key}", file.relative)
        }
    };
    let mut update = Update::default();
    let mut folders = Folders::new(root);
    let tree = match host_tree(file, refusals) {
        Ok(Source::Found(tree)) => tree,
        Ok(Source::Absent) => {
            for key in last.into_iter().flat_map(BTreeMap::keys) {
                if in_storage(&mut folders, file, key)? {
                    update.gone.push(shown(key));
                }
            }
            update.record = Some(BTreeMap::new());
            return Ok(update);
        }
        Ok(Source::LeftOut { reason, absent }) => {
            for key in last.into_iter().flat_map(BTreeMap::keys) {
                if in_storage(&mut folders, file, key)? {
                    update.left_out.push(shown(key));
                }
            }
            update.leave_out_source(file, reason, absent);
            update.record = last.cloned();
            return Ok(update);
        }
        Err(reason) => {
            update.blocked.push((file.relative.clone(), reason));
            update.record = last.cloned();
            return Ok(update);
        }
    };
    let target = names(Path::new(&file.relative)).unwrap_or_default();
    let block = |update: &mut Update, why: &str| {
        update
            .blocked
            .push((file.relative.clone(), why.to_string()));
        update.record = last.cloned();
    };
    match (tree.is_folder(), top(&mut folders, &target)?) {
        (true, Top::File) => {
            block(
                &mut update,
                "the host has a folder and storage has a file; delete the copy in storage to take \
                 a fresh one",
            );
            return Ok(update);
        }
        (false, Top::Folder) => {
            block(
                &mut update,
                "the host has a file and storage has a folder; delete the copy in storage to take \
                 a fresh one",
            );
            return Ok(update);
        }
        (true, Top::Other) => {
            block(
                &mut update,
                "the copy in storage is a link or not a folder; box writes through no link",
            );
            return Ok(update);
        }
        _ => {}
    }
    update.skipped = tree
        .skipped
        .iter()
        .map(|(path, why)| (file.source.join(path), why.clone()))
        .collect();
    let mut seen = Vec::new();
    let mut record = BTreeMap::new();
    for host in tree.files() {
        let Some((path, key)) = place(file, &host) else {
            update.skipped.push((
                file.source.join(host.relative),
                "its name is not UTF-8".into(),
            ));
            continue;
        };
        seen.push(key.clone());
        let recorded = last.and_then(|row| row.get(&key));
        let bytes = match host.read() {
            Ok(bytes) => bytes,
            Err(error) => {
                let why = match error {
                    Error::Copy { reason, .. } => reason,
                    other => other.to_string(),
                };
                update.blocked.push((shown(&key), why));
                if let Some(recorded) = recorded {
                    record.insert(key, recorded.clone());
                }
                continue;
            }
        };
        let now = entry(&bytes);
        let sizes: Vec<u64> = std::iter::once(now.size)
            .chain(recorded.map(|entry| entry.size))
            .collect();
        let copy = read_copy(&mut folders, &path, &sizes)?;
        let step = step(Some(&now), last.map(|_| recorded), &copy);
        match step {
            Step::Same => {}
            Step::Kept => update.kept.push(shown(&key)),
            Step::Adopted => update.adopted.push(shown(&key)),
            Step::Copied => update.copied.push(shown(&key)),
            Step::Replaced => update.replaced.push(shown(&key)),
        }
        let take = matches!(step, Step::Copied | Step::Replaced);
        if take
            && write
            && let Err(why) = write_copy(&mut folders, &path, &bytes, host.mode)
        {
            for list in [&mut update.copied, &mut update.replaced] {
                list.retain(|name| *name != shown(&key));
            }
            update.blocked.push((shown(&key), why));
            if let Some(recorded) = recorded {
                record.insert(key, recorded.clone());
            }
            continue;
        }
        record.insert(key, now);
    }
    // A key the walk did not see because `exclude` names a part of it, or because the copy leaves
    // out an entry that the host still has, is not gone. The copy in storage stays: `box` deletes
    // nothing the box may hold. Each run and `box profile show` name it until the operator deletes
    // it. The record keeps a key that the copy leaves out even then, because this run did not read
    // the file, so a file that the box deleted stays deleted when a later run reads it.
    let unseen = last
        .into_iter()
        .flatten()
        .filter(|(key, _)| !seen.contains(key));
    for (key, recorded) in unseen {
        let stored = in_storage(&mut folders, file, key)?;
        let (list, keep) = if excluded_by(file, key) {
            (&mut update.excluded, stored)
        } else if tree.leaves_out(Path::new(key)) {
            (&mut update.left_out, true)
        } else {
            (&mut update.gone, false)
        };
        if stored {
            list.push(shown(key));
        }
        if keep {
            record.insert(key.clone(), recorded.clone());
        }
    }
    update.record = Some(record);
    Ok(update)
}

/// Bring each kept value of the copy of `file`, a `sync` row with `keep`, up to date with the
/// host, as `last` says what the host held when `box` last took each one, and write only when
/// `write` holds. The record is `None` when the run learned nothing about the host.
pub fn update_values(
    file: &StorageFile,
    last: Option<&Values>,
    refusals: &Refusals,
    write: bool,
) -> Result<(Update, Option<Values>), Error> {
    let mut update = Update::default();
    let Some(edit) = &file.edit else {
        return Ok((update, None));
    };
    let host = match storage_files::host_text(file, refusals) {
        Ok(Source::Found(host)) => match edit.kept(&host) {
            Ok(_) => Some(host),
            Err(failure) => {
                let refused = storage_files::edit_failure(file, edit, "the host file", failure);
                update
                    .blocked
                    .push((file.relative.clone(), refused.to_string()));
                None
            }
        },
        Ok(Source::Absent) => None,
        Ok(Source::LeftOut { reason, absent }) => {
            let (stored, unread) = stored_values(file, true)?;
            let recorded = |name: &str| last.and_then(|last| last.get(name)?.as_ref()).is_some();
            update.left_out = stored
                .iter()
                .filter(|(name, held)| held.is_some() && recorded(name))
                .map(|(name, _)| format!("{name} in {}", file.relative))
                .collect();
            update
                .blocked
                .extend(unread.map(|why| (file.relative.clone(), why)));
            update.leave_out_source(file, reason, absent);
            None
        }
        Err(reason) => {
            update.blocked.push((file.relative.clone(), reason));
            None
        }
    };
    // Without the host file, the kept values stay as they are, and `set` still applies.
    let Some(host) = host else {
        if write {
            storage_files::rewrite(file)?;
        }
        return Ok((update, None));
    };
    let in_storage = format!("{} in storage", file.relative);
    let copy = storage_files::Copy {
        target: &file.target,
        relative: &file.relative,
        at: &file.at,
        create: false,
        limit: None,
    };
    let mut followed = None;
    let left = storage_files::edit_in_storage(&copy, true, |text| {
        let mut done = edit
            .follow(text.unwrap_or_default(), &host, last)
            .map_err(|failure| storage_files::edit_failure(file, edit, &in_storage, failure))?;
        let text = done.text.take().filter(|_| write);
        followed = Some(done);
        Ok(text)
    })?;
    if let Some(why) = left {
        update.blocked.push((file.relative.clone(), why));
        return Ok((update, None));
    }
    let Some(followed) = followed else {
        return Ok((update, None));
    };
    let named = |path: &[String]| format!("{} in {}", shown(path), file.relative);
    for (path, step) in &followed.steps {
        let gone = followed.record.get(&shown(path)) == Some(&None);
        match step {
            Step::Same => {}
            Step::Kept => update.kept.push(named(path)),
            Step::Adopted => update.adopted.push(named(path)),
            Step::Copied if gone => update.removed.push(named(path)),
            Step::Replaced if gone => update.removed_edits.push(named(path)),
            Step::Copied => update.copied.push(named(path)),
            Step::Replaced => update.replaced.push(named(path)),
        }
    }
    update.blocked.extend(followed.blocked.iter().map(|path| {
        (
            named(path),
            "a value above it in the copy is not a table".to_string(),
        )
    }));
    Ok((update, Some(followed.record)))
}

/// What the copy of `file`, a `sync` row with `keep`, holds at each kept path, read without
/// following a link. A copy that is a link, not a file, or a file with another hard link stops the
/// run, or with `leave` holds nothing and gives the reason.
fn stored_values(file: &StorageFile, leave: bool) -> Result<(Values, Option<String>), Error> {
    let mut values = Values::new();
    let Some(edit) = &file.edit else {
        return Ok((values, None));
    };
    let copy = storage_files::Copy {
        target: &file.target,
        relative: &file.relative,
        at: &file.at,
        create: false,
        limit: None,
    };
    let in_storage = format!("{} in storage", file.relative);
    let unread = storage_files::edit_in_storage(&copy, leave, |text| {
        values = edit
            .values(text.unwrap_or_default())
            .map_err(|failure| storage_files::edit_failure(file, edit, &in_storage, failure))?;
        Ok(None)
    })?;
    Ok((values, unread))
}

/// Whether the copy of `file` in storage holds anything at `key`, a `/`-separated path in the copy.
fn in_storage(folders: &mut Folders<'_>, file: &StorageFile, key: &str) -> Result<bool, Error> {
    let path: Vec<String> = names(Path::new(&file.relative))
        .into_iter()
        .chain(names(Path::new(key)))
        .flatten()
        .collect();
    Ok(read_copy(folders, &path, &[])? != Copy::Missing)
}

/// Whether the row's `exclude` names a part of `key`, a `/`-separated path in the copy. A name
/// matches without regard to case, as the walk matches it.
fn excluded_by(file: &StorageFile, key: &str) -> bool {
    key.split('/').any(|part| {
        let part = part.to_lowercase();
        file.exclude.iter().any(|name| name.to_lowercase() == part)
    })
}

/// How long a run waits for another run of the profile to finish updating its copies.
pub const SYNC_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

/// The links and entries the copies leave out, as `(link, reason)`, and each line about a copy
/// that a run brought up to date with the host.
#[derive(Debug, Default)]
pub struct Copied {
    pub not_copied: Vec<(String, String)>,
    pub synced: Vec<String>,
}

/// Each turned-off row of `storage` with a file that `record` names still in storage, as
/// `(source, how to copy it again or take it out)`.
pub fn left_copies(storage: &Storage, record: &Record, home: &Path) -> Vec<(String, String)> {
    storage
        .turned_off
        .iter()
        .filter(|row| {
            // Only a file that the record names counts: the agent may have written its own
            // files to the same place.
            record.row(&row.relative).is_some_and(|files| {
                files.keys().any(|key| {
                    let path = if key.is_empty() {
                        row.target.clone()
                    } else {
                        row.target.join(key)
                    };
                    std::fs::symlink_metadata(path).is_ok()
                })
            })
        })
        .map(|row| {
            let turn_on = row
                .turn_on
                .as_ref()
                .map(|option| format!("set `{option}` under `[options]` to copy it again, or "))
                .unwrap_or_default();
            (
                tilde(home, &row.source),
                format!(
                    "this profile no longer copies it, and the copy an earlier run made stays \
                     in the box: {turn_on}delete {} to take it out",
                    tilde(home, &row.target)
                ),
            )
        })
        .collect()
}

/// Copy each `[[storage.files]]` row whose target storage lacks, building each copy in the run
/// directory `run`, bring each `sync = true` copy up to date with the host, and apply each `set`
/// row to a copy already in storage.
pub fn copy_files(
    storage: &Storage,
    run: &Path,
    home: &Path,
    base: &Path,
) -> Result<Copied, Error> {
    copy_files_waiting(storage, run, home, base, SYNC_LOCK_WAIT)
}

/// [`copy_files`], waiting up to `wait` for another run of the profile.
pub(crate) fn copy_files_waiting(
    storage: &Storage,
    run: &Path,
    home: &Path,
    base: &Path,
    wait: std::time::Duration,
) -> Result<Copied, Error> {
    let mut copied = Copied {
        not_copied: storage
            .skipped
            .iter()
            .map(|(path, reason)| (tilde(home, path), reason.clone()))
            .collect(),
        ..Copied::default()
    };
    let not_copied = &mut copied.not_copied;
    let syncs = storage.files.iter().any(|file| file.sync) || !storage.turned_off.is_empty();
    let _lock = if syncs {
        Some(lock(&storage.root, wait)?)
    } else {
        None
    };
    let mut record = if syncs {
        load(&storage.root)?
    } else {
        Record::default()
    };
    let before = record.clone();
    not_copied.extend(left_copies(storage, &record, home));
    for file in &storage.files {
        clear_tool_link(file, &storage.root)?;
    }
    for (index, file) in storage.files.iter().enumerate() {
        if file.sync && file.edit.is_some() && std::fs::symlink_metadata(&file.target).is_ok() {
            let (update, values) =
                update_values(file, record.values(&file.relative), &storage.refusals, true)?;
            not_copied.extend(
                update
                    .newly_skipped(storage)
                    .map(|(path, why)| (tilde(home, path), why.clone())),
            );
            copied.synced.extend(update.notices(file, home));
            if let Some(values) = values {
                record.set_values(&file.relative, values);
            }
            continue;
        }
        if file.sync && std::fs::symlink_metadata(&file.target).is_ok() {
            let update = update(
                file,
                record.row(&file.relative),
                &storage.refusals,
                &storage.root,
                true,
            )?;
            not_copied.extend(
                update
                    .newly_skipped(storage)
                    .map(|(path, why)| (tilde(home, path), why.clone())),
            );
            copied.synced.extend(update.notices(file, home));
            if let Some(files) = update.record {
                record.set(&file.relative, files);
            }
            continue;
        }
        let state = match copy_state(file, storage)? {
            State::WillCopy(plan) => {
                let staging = run.join(format!("copy-{index}"));
                let copy = |plan: &_| storage_files::copy(file, plan, &staging, base);
                match first_copy(file, plan, storage, copy)? {
                    FirstCopy::Made(plan, made) => {
                        not_copied.extend(plan.skipped.iter().map(|(path, why)| {
                            (tilde(home, &file.source.join(path)), why.clone())
                        }));
                        if file.sync && file.edit.is_some() {
                            let (values, _) = stored_values(file, false)?;
                            record.first_values(&file.relative, values);
                        } else if file.sync {
                            record.set(&file.relative, first_record(made));
                        }
                        continue;
                    }
                    FirstCopy::Now(state) => state,
                }
            }
            state => state,
        };
        match state {
            State::WillCopy(_) | State::NothingKept => {}
            State::InStorage => storage_files::rewrite(file)?,
            State::Fill { text, .. } => {
                if let Some(why) = storage_files::fill(file, &text)? {
                    not_copied.push((tilde(home, &file.source), why));
                }
            }
            State::Absent => {
                // Storage holds no copy, so a file that the box makes there is not an earlier copy.
                if file.sync && storage_files::leaves_out_source(file, &storage.refusals) {
                    record.empty(&file.relative);
                }
                storage_files::create(file, &run.join(format!("copy-{index}")), base)?;
            }
        }
    }
    if record != before {
        save(&storage.root, &record)?;
    }
    Ok(copied)
}

/// How many times a run tries the first copy of a row whose host files change while `box` copies
/// them.
pub const COPY_TRIES: u32 = 3;

/// What the first copy of a row did.
enum FirstCopy {
    /// The copy reached storage, as the last plan states.
    Made(storage_files::Plan, Vec<(PathBuf, Entry)>),
    /// A new plan after a change copies nothing: the source went, or the target is there. The
    /// state is never [`State::WillCopy`].
    Now(State),
}

/// Copy `file` as `plan` states with `copy`. When a host file changes during the copy, plan it
/// again and try again, up to [`COPY_TRIES`] times in all. When it changes on every try, the run
/// stops, so that the agent never starts without the copy and makes the target itself.
fn first_copy(
    file: &StorageFile,
    mut plan: storage_files::Plan,
    storage: &Storage,
    mut copy: impl FnMut(&storage_files::Plan) -> Result<Vec<(PathBuf, Entry)>, Error>,
) -> Result<FirstCopy, Error> {
    let mut tries = 1;
    loop {
        match copy(&plan) {
            Ok(made) => return Ok(FirstCopy::Made(plan, made)),
            Err(Error::Changed { path }) if tries >= COPY_TRIES => {
                return Err(Error::Unsettled {
                    path: file.source.clone(),
                    file: path,
                    tries,
                });
            }
            Err(Error::Changed { .. }) => {
                std::thread::sleep(Duration::from_millis(100 * u64::from(tries)));
                tries += 1;
                match copy_state(file, storage)? {
                    State::WillCopy(next) => plan = next,
                    state => return Ok(FirstCopy::Now(state)),
                }
            }
            Err(error) => return Err(error),
        }
    }
}

/// Clear what an earlier link row left at a tool copy row's target, or at a folder above it in the
/// tool's storage directory, so the row copies. The link is removed, never followed: a link in a
/// tool's storage is never box's copy. A folder
/// that holds links to entries of the source, which a `link-children` row made, stops the run and
/// names the folder, because the tool may have put its own entries beside them.
fn clear_tool_link(file: &StorageFile, root: &Path) -> Result<(), Error> {
    if !file.relative.starts_with("tool/") {
        return Ok(());
    }
    // The tool's storage directory, `<root>/tool/<tool>/<dir>`, then each folder below it down to
    // the target. The first link on that path is what an earlier link row left: remove it.
    let directory: PathBuf = root.join(file.relative.split('/').take(3).collect::<PathBuf>());
    let below = file
        .target
        .strip_prefix(&directory)
        .unwrap_or(Path::new(""));
    let mut path = directory.clone();
    for part in below.components() {
        path.push(part);
        if is_link(&path) {
            return remove_link(&path);
        }
        if std::fs::symlink_metadata(&path).is_err() {
            return Ok(());
        }
    }
    if !is_real_path(&file.target, root) {
        return Ok(());
    }
    let entries =
        std::fs::read_dir(&file.target).map_err(|source| io_error("list", &file.target, source))?;
    for entry in entries {
        let entry = entry.map_err(|source| io_error("list", &file.target, source))?;
        if std::fs::read_link(entry.path()).is_ok_and(|to| to.starts_with(&file.source)) {
            return Err(Error::Copy {
                path: file.target.clone(),
                reason: format!(
                    "`{}` copies here, and this folder still holds the links of an earlier \
                     `link-children` row; delete the folder, and the next run copies it",
                    file.at
                ),
            });
        }
    }
    Ok(())
}

/// What a run does with the copy for `file`.
pub fn copy_state(file: &storage_files::StorageFile, storage: &Storage) -> Result<State, Error> {
    storage_files::state(file, &storage.refusals).map_err(|reason| Error::Copy {
        path: file.source.clone(),
        reason,
    })
}

pub fn is_link(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink())
}

/// Whether `path` and each folder between it and `base` is a real folder, not a link.
pub fn is_real_path(path: &Path, base: &Path) -> bool {
    path.ancestors()
        .take_while(|ancestor| ancestor.starts_with(base))
        .all(|ancestor| std::fs::symlink_metadata(ancestor).is_ok_and(|metadata| metadata.is_dir()))
}

pub fn remove_link(path: &Path) -> Result<(), Error> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io_error("remove", path, error)),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::path::PathBuf;

    use super::*;

    struct Fixture {
        _directory: tempfile::TempDir,
        home: PathBuf,
        root: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let directory = tempfile::tempdir().expect("a temporary directory");
            let home = directory.path().canonicalize().expect("canonical");
            let root = home.join(".strands/box/storage/p/default");
            std::fs::create_dir_all(root.join("config")).expect("storage");
            Self {
                _directory: directory,
                home,
                root,
            }
        }

        fn write(&self, relative: &str, text: &str) -> PathBuf {
            let path = self.home.join(relative);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("a folder");
            std::fs::write(&path, text).expect("a file");
            path
        }

        fn read(&self, relative: &str) -> String {
            std::fs::read_to_string(self.root.join(relative)).expect("a copy")
        }

        fn row(&self, source: &str, target: &str, sync: bool) -> StorageFile {
            StorageFile {
                source: self.home.join(source),
                target: self.root.join(target),
                relative: target.into(),
                optional: true,
                at: "storage.files[0]".into(),
                edit: None,
                sync,
                exclude: Vec::new(),
            }
        }

        fn run(&self, file: &StorageFile) -> Copied {
            let run = self.home.join(".strands/box/r/r");
            std::fs::create_dir_all(&run).expect("a run folder");
            copy_files(&self.storage(file), &run, &self.home, &self.home).expect("the copies")
        }

        fn storage(&self, file: &StorageFile) -> Storage {
            Storage {
                root: self.root.clone(),
                directories: vec![self.root.join("config")],
                tool_states: Vec::new(),
                launcher_caches: Vec::new(),
                files: vec![file.clone()],
                skipped: Vec::new(),
                turned_off: Vec::new(),
                links: Vec::new(),
                hooks: Vec::new(),
                hook_scripts: Vec::new(),
                refusals: Refusals {
                    home: self.home.clone(),
                    roots: vec![
                        (self.home.join("work/app"), "the workspace".into()),
                        (self.home.join(".strands/box"), "the box home".into()),
                    ],
                    shipped: None,
                    protected: Vec::new(),
                },
            }
        }
    }

    #[test]
    fn a_file_follows_the_host_unless_only_the_box_changed_it() {
        let fixture = Fixture::new();
        fixture.write(".claude/CLAUDE.md", "host 1");
        let file = fixture.row(".claude/CLAUDE.md", "config/CLAUDE.md", true);
        assert!(fixture.run(&file).synced.is_empty(), "a first copy");
        assert_eq!(fixture.read("config/CLAUDE.md"), "host 1");
        assert!(fixture.run(&file).synced.is_empty(), "nothing changed");

        std::fs::write(&file.target, "box edit").expect("a box edit");
        assert!(fixture.run(&file).synced.is_empty());
        assert_eq!(
            fixture.read("config/CLAUDE.md"),
            "box edit",
            "the box's edit stays"
        );

        fixture.write(".claude/CLAUDE.md", "host 2");
        assert_eq!(
            fixture.run(&file).synced,
            [
                "replaced the box's edit of config/CLAUDE.md with the host's version from \
              ~/.claude/CLAUDE.md"
            ]
        );
        assert_eq!(fixture.read("config/CLAUDE.md"), "host 2", "the host wins");

        fixture.write(".claude/CLAUDE.md", "host 3");
        assert_eq!(
            fixture.run(&file).synced,
            ["updated config/CLAUDE.md from ~/.claude/CLAUDE.md"]
        );
        assert_eq!(fixture.read("config/CLAUDE.md"), "host 3");
        assert!(fixture.run(&file).synced.is_empty());
    }

    /// A copy that an earlier `box` made, with no record of its kept values: the host's value comes
    /// in over one that differs, a missing one comes in, a key outside `keep` stays, and later host
    /// changes, a removal too, replace what the copy holds.
    #[test]
    fn kept_values_follow_the_host_and_a_copy_without_a_record_takes_the_host() {
        let fixture = Fixture::new();
        fixture.write("s.json", r#"{"a": 1, "b": 2, "c": 3}"#);
        let mut file = fixture.row("s.json", "config/s.json", true);
        file.edit = Some(crate::storage_edit::Edit {
            kind: crate::mcp::Format::Json,
            keep: Some(vec![vec!["a".into()], vec!["b".into()]]),
            set: Vec::new(),
            fill: false,
        });
        std::fs::write(&file.target, r#"{"a": 10, "z": 0}"#).expect("an earlier copy");
        let value = || -> serde_json::Value {
            serde_json::from_str(&fixture.read("config/s.json")).expect("JSON")
        };
        assert_eq!(
            fixture.run(&file).synced,
            [
                "updated b in config/s.json from ~/s.json",
                "replaced the box's edit of a in config/s.json with the host's version from \
                 ~/s.json",
            ]
        );
        assert_eq!(value(), serde_json::json!({"a": 1, "z": 0, "b": 2}));
        assert!(fixture.run(&file).synced.is_empty(), "named once");

        fixture.write("s.json", r#"{"a": 11, "c": 3}"#);
        assert_eq!(
            fixture.run(&file).synced,
            [
                "updated a in config/s.json from ~/s.json",
                "removed b in config/s.json, which ~/s.json no longer has",
            ]
        );
        assert_eq!(value(), serde_json::json!({"a": 11, "z": 0}));

        std::fs::write(&file.target, r#"{"a": 12, "z": 0}"#).expect("a box edit");
        fixture.write("s.json", r#"{"c": 3}"#);
        let refusals = Refusals {
            home: fixture.home.clone(),
            ..Refusals::default()
        };
        let record = load(&fixture.root).expect("a record");
        let (preview, _) = update_values(&file, record.values(&file.relative), &refusals, false)
            .expect("an update");
        assert_eq!(
            preview.summary(),
            "will remove the box's edit of a in config/s.json, which the host no longer has"
        );
        assert_eq!(
            fixture.run(&file).synced,
            ["removed the box's edit of a in config/s.json, which ~/s.json no longer has"]
        );
    }

    /// A host file that no longer parses, or holds no JSON object, is the host's problem: the run
    /// names it, leaves the copy and the record as they are, and goes on.
    #[test]
    fn a_host_file_that_does_not_parse_leaves_the_kept_values_and_blames_the_host() {
        for (host, reason) in [
            (r#"{"a": "#, "is not JSON"),
            ("null", "is not a JSON object"),
            ("[]", "is not a JSON object"),
        ] {
            let fixture = Fixture::new();
            fixture.write("s.json", r#"{"a": 1}"#);
            let mut file = fixture.row("s.json", "config/s.json", true);
            file.edit = Some(crate::storage_edit::Edit {
                kind: crate::mcp::Format::Json,
                keep: Some(vec![vec!["a".into()]]),
                set: Vec::new(),
                fill: false,
            });
            fixture.run(&file);
            std::fs::write(&file.target, r#"{"a": 5}"#).expect("a box edit");
            fixture.write("s.json", host);
            let synced = fixture.run(&file).synced;
            assert_eq!(synced.len(), 1, "{host}: {synced:?}");
            assert!(
                synced[0].starts_with(&format!(
                    "did not update config/s.json: `storage.files[0]`: the host file {reason}"
                )),
                "{host}: {synced:?}"
            );
            assert_eq!(fixture.read("config/s.json"), r#"{"a": 5}"#, "{host}");
            fixture.write("s.json", r#"{"a": 1}"#);
            fixture.run(&file);
            assert_eq!(
                fixture.read("config/s.json"),
                r#"{"a": 5}"#,
                "{host}: the record still holds the host's 1, so the box's edit stays"
            );
        }
    }

    /// A first copy, or a copy in storage, that holds no JSON object stops the run, as one that
    /// does not parse does.
    #[test]
    fn a_json_file_that_holds_no_object_stops_a_first_copy_and_a_copy_in_storage() {
        let fixture = Fixture::new();
        let source = fixture.write("s.json", "null");
        let mut file = fixture.row("s.json", "config/s.json", true);
        file.edit = Some(crate::storage_edit::Edit {
            kind: crate::mcp::Format::Json,
            keep: Some(vec![vec!["a".into()]]),
            set: Vec::new(),
            fill: false,
        });
        let run = fixture.home.join(".strands/box/r/r");
        std::fs::create_dir_all(&run).expect("a run folder");
        let stopped = || {
            copy_files(&fixture.storage(&file), &run, &fixture.home, &fixture.home)
                .expect_err("the run stops")
                .to_string()
        };
        assert_eq!(
            stopped(),
            format!(
                "cannot copy {} into storage: `storage.files[0]`: the source is not a JSON object",
                source.display()
            )
        );
        fixture.write("s.json", r#"{"a": 1}"#);
        fixture.run(&file);
        std::fs::write(&file.target, "null").expect("a box edit");
        assert_eq!(
            stopped(),
            "`storage.files[0]`: config/s.json in storage is not a JSON object"
        );
    }

    /// A first copy starts the record of its kept values again, so a path that an earlier copy
    /// recorded, here one that only another workspace keeps, comes in when the new copy lacks it.
    #[test]
    fn a_first_copy_starts_the_record_of_its_kept_values_again() {
        let fixture = Fixture::new();
        fixture.write("s.json", r#"{"a": 1, "b": 2}"#);
        let keeping = |keep: &[&str]| {
            let mut file = fixture.row("s.json", "config/s.json", true);
            file.edit = Some(crate::storage_edit::Edit {
                kind: crate::mcp::Format::Json,
                keep: Some(keep.iter().map(|key| vec![key.to_string()]).collect()),
                set: Vec::new(),
                fill: false,
            });
            file
        };
        let (both, one) = (keeping(&["a", "b"]), keeping(&["a"]));
        fixture.run(&both);
        std::fs::remove_file(&both.target).expect("the box deletes its copy");
        fixture.run(&one);
        assert_eq!(fixture.read("config/s.json"), "{\n  \"a\": 1\n}\n");
        assert_eq!(
            fixture.run(&both).synced,
            ["updated b in config/s.json from ~/s.json"]
        );
    }

    fn planned(fixture: &Fixture, file: &StorageFile) -> storage_files::Plan {
        match copy_state(file, &fixture.storage(file)).expect("a state") {
            State::WillCopy(plan) => plan,
            other => panic!("a copy, not {other:?}"),
        }
    }

    #[test]
    fn a_first_copy_that_the_host_changes_is_planned_and_made_again() {
        let fixture = Fixture::new();
        let database = fixture.write(".kiro/memories/memories.db", "db 1");
        let file = fixture.row(".kiro/memories", "config/memories", false);
        let storage = fixture.storage(&file);
        let staging = fixture.home.join(".strands/box/r/r/copy-0");
        std::fs::create_dir_all(staging.parent().expect("a parent")).expect("a run folder");
        let mut tries = 0;
        let outcome = first_copy(&file, planned(&fixture, &file), &storage, |plan| {
            tries += 1;
            if tries == 1 {
                std::fs::write(&database, "db 1, and a page").expect("a write");
            }
            storage_files::copy(&file, plan, &staging, &fixture.home)
        })
        .expect("a copy");
        assert!(matches!(outcome, FirstCopy::Made(..)));
        assert_eq!(tries, 2);
        assert_eq!(
            fixture.read("config/memories/memories.db"),
            "db 1, and a page"
        );
    }

    #[test]
    fn a_first_copy_that_changes_on_every_try_stops_the_run_with_no_copy() {
        let fixture = Fixture::new();
        let database = fixture.write(".kiro/memories/memories.db", "db");
        let file = fixture.row(".kiro/memories", "config/memories", false);
        let storage = fixture.storage(&file);
        let staging = fixture.home.join(".strands/box/r/r/copy-0");
        std::fs::create_dir_all(staging.parent().expect("a parent")).expect("a run folder");
        let mut tries = 0;
        let outcome = first_copy(&file, planned(&fixture, &file), &storage, |plan| {
            tries += 1;
            std::fs::write(&database, "db, and a page".repeat(tries)).expect("a write");
            storage_files::copy(&file, plan, &staging, &fixture.home)
        });
        let Err(error) = outcome else {
            panic!("the run stops");
        };
        assert!(
            matches!(&error, Error::Unsettled { path, file: changed, tries: 3 }
                if *path == file.source && *changed == database),
            "{error}"
        );
        assert!(
            error
                .to_string()
                .contains("stop the program that writes it"),
            "{error}"
        );
        assert_eq!(tries, COPY_TRIES as usize);
        assert!(!file.target.exists(), "nothing reaches storage");
        assert!(!staging.exists(), "the staging folder is removed");
        assert!(
            matches!(copy_state(&file, &storage), Ok(State::WillCopy(_))),
            "the next run copies it"
        );
    }

    #[test]
    fn a_first_copy_whose_source_goes_between_tries_hands_back_the_new_state() {
        let fixture = Fixture::new();
        let database = fixture.write(".kiro/memories/memories.db", "db");
        let file = fixture.row(".kiro/memories", "config/memories", false);
        let storage = fixture.storage(&file);
        let staging = fixture.home.join(".strands/box/r/r/copy-0");
        std::fs::create_dir_all(staging.parent().expect("a parent")).expect("a run folder");
        let outcome = first_copy(&file, planned(&fixture, &file), &storage, |plan| {
            std::fs::remove_dir_all(database.parent().expect("a folder")).expect("remove");
            storage_files::copy(&file, plan, &staging, &fixture.home)
        })
        .expect("no error");
        assert!(matches!(outcome, FirstCopy::Now(State::Absent)));
    }

    #[test]
    fn a_row_without_sync_keeps_the_first_copy() {
        let fixture = Fixture::new();
        fixture.write(".claude/CLAUDE.md", "host 1");
        let file = fixture.row(".claude/CLAUDE.md", "config/CLAUDE.md", false);
        fixture.run(&file);
        fixture.write(".claude/CLAUDE.md", "host 2");
        assert!(fixture.run(&file).synced.is_empty());
        assert_eq!(fixture.read("config/CLAUDE.md"), "host 1");
        assert!(
            !fixture.root.join(RECORD).exists(),
            "no record without a sync row"
        );
    }

    #[test]
    fn a_folder_follows_the_host_file_by_file_and_keeps_what_only_the_box_has() {
        let fixture = Fixture::new();
        fixture.write(".claude/skills/a.md", "a 1");
        fixture.write(".claude/skills/b/c.md", "c 1");
        let file = fixture.row(".claude/skills", "config/skills", true);
        fixture.run(&file);

        std::fs::write(fixture.root.join("config/skills/a.md"), "a, box").expect("an edit");
        std::fs::write(fixture.root.join("config/skills/own.md"), "own").expect("a box file");
        fixture.write(".claude/skills/b/c.md", "c 2");
        fixture.write(".claude/skills/d/e.md", "e 1");
        assert_eq!(
            fixture.run(&file).synced,
            ["updated config/skills/b/c.md, config/skills/d/e.md from ~/.claude/skills"]
        );
        assert_eq!(fixture.read("config/skills/a.md"), "a, box");
        assert_eq!(fixture.read("config/skills/own.md"), "own");
        assert_eq!(fixture.read("config/skills/b/c.md"), "c 2");
        assert_eq!(fixture.read("config/skills/d/e.md"), "e 1");

        std::fs::remove_file(fixture.home.join(".claude/skills/a.md")).expect("a host delete");
        assert_eq!(
            fixture.run(&file).synced,
            ["kept config/skills/a.md, which ~/.claude/skills no longer has"]
        );
        assert_eq!(fixture.read("config/skills/a.md"), "a, box");
        assert!(fixture.run(&file).synced.is_empty(), "said once");

        fixture.write(".claude/skills/a.md", "a 2");
        assert_eq!(
            fixture.run(&file).synced,
            [
                "replaced the box's edit of config/skills/a.md with the host's version from \
              ~/.claude/skills"
            ]
        );
        assert_eq!(fixture.read("config/skills/a.md"), "a 2");
    }

    #[test]
    fn a_synced_folder_never_brings_in_what_exclude_names() {
        let fixture = Fixture::new();
        fixture.write(".kiro/powers/installed/a/POWER.md", "a 1");
        fixture.write(".kiro/powers/installed/a/mcp.json", "{\"key\": 1}");
        let file = StorageFile {
            exclude: vec!["mcp.json".into()],
            ..fixture.row(".kiro/powers/installed", "config/powers", true)
        };
        let left_out = |copied: &Copied| -> Vec<String> {
            copied
                .not_copied
                .iter()
                .map(|(path, why)| format!("{path}: {why}"))
                .collect()
        };
        let first = fixture.run(&file);
        assert_eq!(
            left_out(&first),
            ["~/.kiro/powers/installed/a/mcp.json: the row's `exclude` names it"]
        );
        assert_eq!(fixture.read("config/powers/a/POWER.md"), "a 1");
        assert!(!fixture.root.join("config/powers/a/mcp.json").exists());

        fixture.write(".kiro/powers/installed/a/mcp.json", "{\"key\": 2}");
        fixture.write(".kiro/powers/installed/b/mcp.json", "{}");
        fixture.write(".kiro/powers/installed/b/POWER.md", "b 1");
        let second = fixture.run(&file);
        assert_eq!(
            second.synced,
            ["updated config/powers/b/POWER.md from ~/.kiro/powers/installed"]
        );
        assert_eq!(
            left_out(&second),
            [
                "~/.kiro/powers/installed/a/mcp.json: the row's `exclude` names it",
                "~/.kiro/powers/installed/b/mcp.json: the row's `exclude` names it",
            ]
        );
        for path in ["config/powers/a/mcp.json", "config/powers/b/mcp.json"] {
            assert!(!fixture.root.join(path).exists(), "{path}");
        }
        let record = load(&fixture.root).expect("a record");
        let row = record.row("config/powers").expect("the row's record");
        assert_eq!(
            row.keys().map(String::as_str).collect::<Vec<_>>(),
            ["a/POWER.md", "b/POWER.md"]
        );
    }

    #[test]
    fn exclude_added_after_a_first_copy_reports_the_copy_it_now_names_and_not_as_gone() {
        let fixture = Fixture::new();
        fixture.write(".kiro/powers/installed/a/POWER.md", "a 1");
        fixture.write(".kiro/powers/installed/a/mcp.json", "{\"key\": 1}");
        let row = fixture.row(".kiro/powers/installed", "config/powers", true);
        fixture.run(&row);
        assert_eq!(fixture.read("config/powers/a/mcp.json"), "{\"key\": 1}");
        let file = StorageFile {
            exclude: vec!["MCP.json".into()],
            ..row
        };
        assert_eq!(
            fixture.run(&file).synced,
            [
                "kept config/powers/a/mcp.json from an earlier copy, which the row's `exclude` now \
                 names; delete it in storage to take it out of the box"
            ]
        );
        assert_eq!(fixture.read("config/powers/a/mcp.json"), "{\"key\": 1}");
        // Each run names the copy again, until the operator deletes it in storage.
        assert_eq!(
            fixture.run(&file).synced,
            [
                "kept config/powers/a/mcp.json from an earlier copy, which the row's `exclude` now \
                 names; delete it in storage to take it out of the box"
            ]
        );
        std::fs::remove_file(fixture.root.join("config/powers/a/mcp.json")).expect("a delete");
        assert!(fixture.run(&file).synced.is_empty());
        let record = load(&fixture.root).expect("a record");
        let recorded = record.row("config/powers").expect("the row's record");
        assert_eq!(
            recorded.keys().map(String::as_str).collect::<Vec<_>>(),
            ["a/POWER.md"]
        );
    }

    #[test]
    fn a_link_the_box_puts_in_storage_is_replaced_or_refused_and_never_followed() {
        let fixture = Fixture::new();
        let outside = fixture.write("outside/secret.md", "secret");
        fixture.write(".claude/CLAUDE.md", "host 1");
        let file = fixture.row(".claude/CLAUDE.md", "config/CLAUDE.md", true);
        fixture.run(&file);
        std::fs::remove_file(&file.target).expect("remove");
        symlink(&outside, &file.target).expect("a planted link");
        fixture.write(".claude/CLAUDE.md", "host 2");
        assert_eq!(
            fixture.run(&file).synced,
            [
                "replaced the box's edit of config/CLAUDE.md with the host's version from \
              ~/.claude/CLAUDE.md"
            ]
        );
        assert!(
            !std::fs::symlink_metadata(&file.target)
                .expect("a copy")
                .file_type()
                .is_symlink()
        );
        assert_eq!(fixture.read("config/CLAUDE.md"), "host 2");
        assert_eq!(std::fs::read_to_string(&outside).expect("read"), "secret");

        fixture.write(".claude/skills/b/c.md", "c 1");
        let folder = fixture.row(".claude/skills", "config/skills", true);
        fixture.run(&folder);
        std::fs::remove_dir_all(fixture.root.join("config/skills/b")).expect("remove");
        symlink(
            fixture.home.join("outside"),
            fixture.root.join("config/skills/b"),
        )
        .expect("a planted folder link");
        fixture.write(".claude/skills/b/secret.md", "c 2");
        let copied = fixture.run(&folder);
        assert!(
            !copied.synced.is_empty()
                && copied
                    .synced
                    .iter()
                    .all(|line| line.starts_with("did not update")),
            "{:?}",
            copied.synced
        );
        assert_eq!(std::fs::read_to_string(&outside).expect("read"), "secret");

        std::fs::remove_dir_all(fixture.root.join("config/skills")).expect("remove");
        symlink(
            fixture.home.join("outside"),
            fixture.root.join("config/skills"),
        )
        .expect("a planted top link");
        assert_eq!(
            fixture.run(&folder).synced,
            [
                "did not update config/skills: the copy in storage is a link or not a folder; box \
              writes through no link"
            ]
        );
        assert_eq!(std::fs::read_to_string(&outside).expect("read"), "secret");
    }

    #[test]
    fn a_turned_off_row_is_checked_against_the_record_when_no_other_row_syncs() {
        let fixture = Fixture::new();
        fixture.write(".claude/agents/a.md", "host");
        fixture.write(".claude/agents/b.md", "host");
        fixture.write(".claude/CLAUDE.md", "host");
        // A run copies the row, and then the row is off and no row syncs.
        let left = |source: &str, target: &str| {
            let file = fixture.row(source, target, true);
            fixture.run(&file);
            let mut storage = fixture.storage(&file);
            storage.files.clear();
            storage.turned_off = vec![crate::lang::TurnedOff {
                source: file.source.clone(),
                target: file.target.clone(),
                relative: file.relative.clone(),
                turn_on: None,
            }];
            storage
        };
        let named = |storage: &Storage| {
            let run = fixture.home.join(".strands/box/r/r");
            copy_files(storage, &run, &fixture.home, &fixture.home)
                .expect("the copies")
                .not_copied
        };
        let line = |source: &str, target: &str| {
            vec![(
                format!("~/{source}"),
                format!(
                    "this profile no longer copies it, and the copy an earlier run made stays \
                     in the box: delete ~/.strands/box/storage/p/default/{target} to take it out"
                ),
            )]
        };
        let folder = left(".claude/agents", "config/agents");
        assert_eq!(named(&folder), line(".claude/agents", "config/agents"));
        std::fs::remove_file(fixture.root.join("config/agents/a.md")).expect("delete one");
        assert_eq!(
            named(&folder),
            line(".claude/agents", "config/agents"),
            "one copied file is still there"
        );
        std::fs::remove_file(fixture.root.join("config/agents/b.md")).expect("delete the other");
        assert!(named(&folder).is_empty(), "no copied file is left");
        let file = left(".claude/CLAUDE.md", "config/CLAUDE.md");
        assert_eq!(
            named(&file),
            line(".claude/CLAUDE.md", "config/CLAUDE.md"),
            "a row that copies one file"
        );
    }

    #[test]
    fn a_copy_made_before_the_record_is_kept_until_the_host_changes() {
        let fixture = Fixture::new();
        fixture.write(".claude/CLAUDE.md", "host 1");
        fixture.write(".claude/rules/same.md", "same");
        fixture.run(&fixture.row(".claude/CLAUDE.md", "config/CLAUDE.md", false));
        fixture.run(&fixture.row(".claude/rules", "config/rules", false));
        std::fs::write(fixture.root.join("config/CLAUDE.md"), "box edit").expect("an edit");

        let file = fixture.row(".claude/CLAUDE.md", "config/CLAUDE.md", true);
        assert_eq!(
            fixture.run(&file).synced,
            [
                "kept the box's copy of config/CLAUDE.md, which differs from ~/.claude/CLAUDE.md; a \
              later edit on the host replaces it"
            ]
        );
        assert_eq!(fixture.read("config/CLAUDE.md"), "box edit");
        assert!(fixture.run(&file).synced.is_empty(), "said once");
        assert!(
            fixture
                .run(&fixture.row(".claude/rules", "config/rules", true))
                .synced
                .is_empty(),
            "a copy that matches the host is recorded without a line"
        );

        fixture.write(".claude/CLAUDE.md", "host 2");
        fixture.run(&file);
        assert_eq!(fixture.read("config/CLAUDE.md"), "host 2");
    }

    #[test]
    fn an_unreadable_or_linked_record_reads_as_none() {
        let fixture = Fixture::new();
        fixture.write(".claude/CLAUDE.md", "host 1");
        let file = fixture.row(".claude/CLAUDE.md", "config/CLAUDE.md", true);
        fixture.run(&file);
        assert_ne!(load(&fixture.root).expect("a record"), Record::default());
        std::fs::write(&file.target, "box edit").expect("an edit");

        std::fs::write(fixture.root.join(RECORD), "not json").expect("a broken record");
        assert_eq!(load(&fixture.root).expect("a record"), Record::default());
        fixture.write(".claude/CLAUDE.md", "host 2");
        fixture.run(&file);
        assert_eq!(
            fixture.read("config/CLAUDE.md"),
            "box edit",
            "with no record, the box's copy is kept"
        );

        let elsewhere = fixture.write("outside/copies.json", "{}");
        std::fs::remove_file(fixture.root.join(RECORD)).expect("remove");
        symlink(&elsewhere, fixture.root.join(RECORD)).expect("a linked record");
        assert_eq!(load(&fixture.root).expect("a record"), Record::default());
        fixture.run(&file);
        assert_eq!(std::fs::read_to_string(&elsewhere).expect("read"), "{}");
        assert!(
            !std::fs::symlink_metadata(fixture.root.join(RECORD))
                .expect("a record")
                .file_type()
                .is_symlink(),
            "box replaces a linked record and writes nothing through it"
        );
    }

    #[test]
    fn show_says_what_a_run_would_do_and_changes_nothing() {
        let fixture = Fixture::new();
        fixture.write(".claude/CLAUDE.md", "host 1");
        let file = fixture.row(".claude/CLAUDE.md", "config/CLAUDE.md", true);
        fixture.run(&file);
        let refusals = Refusals {
            home: fixture.home.clone(),
            ..Refusals::default()
        };
        let record = load(&fixture.root).expect("a record");
        let preview = |record: &Record| {
            update(
                &file,
                record.row(&file.relative),
                &refusals,
                &fixture.root,
                false,
            )
            .expect("an update")
            .summary()
        };
        assert_eq!(preview(&record), "in sync with the host");
        fixture.write(".claude/CLAUDE.md", "host 2");
        assert_eq!(
            preview(&record),
            "will update config/CLAUDE.md from the host"
        );
        std::fs::write(&file.target, "box edit").expect("an edit");
        assert_eq!(
            preview(&record),
            "the host's edit will replace the box's edit of config/CLAUDE.md"
        );
        assert_eq!(fixture.read("config/CLAUDE.md"), "box edit");
        assert_eq!(load(&fixture.root).expect("a record"), record);
    }

    #[test]
    fn a_copy_the_box_cannot_read_or_reach_is_reported_and_stops_no_run() {
        let fixture = Fixture::new();
        fixture.write(".claude/CLAUDE.md", "host 1");
        let file = fixture.row(".claude/CLAUDE.md", "config/CLAUDE.md", true);
        fixture.run(&file);
        std::fs::set_permissions(&file.target, std::fs::Permissions::from_mode(0o000))
            .expect("an unreadable copy");
        assert!(
            fixture.run(&file).synced.is_empty(),
            "an unreadable copy is a box edit"
        );
        fixture.write(".claude/CLAUDE.md", "host 2");
        assert_eq!(
            fixture.run(&file).synced,
            [
                "replaced the box's edit of config/CLAUDE.md with the host's version from \
              ~/.claude/CLAUDE.md"
            ]
        );
        assert_eq!(fixture.read("config/CLAUDE.md"), "host 2");

        fixture.write(".claude/skills/b/c.md", "c 1");
        let folder = fixture.row(".claude/skills", "config/skills", true);
        fixture.run(&folder);
        let closed = fixture.root.join("config/skills/b");
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000))
            .expect("a closed folder");
        fixture.write(".claude/skills/b/c.md", "c 2");
        let lines = fixture.run(&folder).synced;
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700))
            .expect("an open folder");
        assert_eq!(
            lines,
            [
                "did not update config/skills/b/c.md: a folder on the way in storage is a link or \
              not a folder; box writes through no link"
            ]
        );
    }

    #[test]
    fn a_hard_linked_copy_or_record_is_never_written_through() {
        let fixture = Fixture::new();
        let outside = fixture.write("outside/notes.md", "host 1");
        fixture.write(".claude/CLAUDE.md", "host 1");
        let file = fixture.row(".claude/CLAUDE.md", "config/CLAUDE.md", true);
        fixture.run(&file);
        std::fs::remove_file(&file.target).expect("remove");
        std::fs::hard_link(&outside, &file.target).expect("a hard link");
        let refusals = Refusals {
            home: fixture.home.clone(),
            ..Refusals::default()
        };
        let record = load(&fixture.root).expect("a record");
        assert_eq!(
            update(
                &file,
                record.row(&file.relative),
                &refusals,
                &fixture.root,
                false
            )
            .expect("an update")
            .kept,
            ["config/CLAUDE.md"],
            "a hard-linked copy is a box edit, even with the host's text"
        );
        fixture.write(".claude/CLAUDE.md", "host 2");
        fixture.run(&file);
        assert_eq!(fixture.read("config/CLAUDE.md"), "host 2");
        assert_eq!(std::fs::read_to_string(&outside).expect("read"), "host 1");

        let record = fixture.root.join(RECORD);
        let elsewhere = fixture.home.join("outside/record.json");
        std::fs::rename(&record, &elsewhere).expect("move the record");
        std::fs::hard_link(&elsewhere, &record).expect("a hard-linked record");
        assert_eq!(load(&fixture.root).expect("a record"), Record::default());
    }

    #[test]
    fn a_host_file_that_comes_back_replaces_the_boxs_file() {
        let fixture = Fixture::new();
        fixture.write(".claude/CLAUDE.md", "host 1");
        let file = fixture.row(".claude/CLAUDE.md", "config/CLAUDE.md", true);
        fixture.run(&file);
        std::fs::remove_file(fixture.home.join(".claude/CLAUDE.md")).expect("a host delete");
        fixture.run(&file);
        std::fs::write(&file.target, "box edit").expect("an edit");
        fixture.write(".claude/CLAUDE.md", "host 2");
        assert_eq!(
            fixture.run(&file).synced,
            [
                "replaced the box's edit of config/CLAUDE.md with the host's version from \
              ~/.claude/CLAUDE.md"
            ]
        );
        assert_eq!(fixture.read("config/CLAUDE.md"), "host 2");

        fixture.write(".claude/skills/a.md", "a");
        let folder = fixture.row(".claude/skills", "config/skills", true);
        fixture.run(&folder);
        std::fs::write(fixture.root.join("config/skills/new.md"), "box").expect("a box file");
        fixture.write(".claude/skills/new.md", "host");
        fixture.run(&folder);
        assert_eq!(fixture.read("config/skills/new.md"), "host");
    }

    #[test]
    fn a_host_folder_and_a_copied_file_do_not_mix() {
        let fixture = Fixture::new();
        fixture.write(".claude/skills", "a file");
        let folder = fixture.row(".claude/skills", "config/skills", true);
        fixture.run(&folder);
        std::fs::remove_file(fixture.home.join(".claude/skills")).expect("remove");
        fixture.write(".claude/skills/a.md", "a");
        assert_eq!(
            fixture.run(&folder).synced,
            [
                "did not update config/skills: the host has a folder and storage has a file; delete \
              the copy in storage to take a fresh one"
            ]
        );
        assert_eq!(fixture.read("config/skills"), "a file");
    }

    #[test]
    fn a_copy_of_another_size_is_not_read() {
        let fixture = Fixture::new();
        fixture.write(".strands/box/storage/p/default/config/big.md", "0123456789");
        let path = vec!["config".to_string(), "big.md".to_string()];
        assert_eq!(
            read_copy(&mut Folders::new(&fixture.root), &path, &[3]).expect("a read"),
            Copy::Other
        );
        assert_eq!(
            read_copy(&mut Folders::new(&fixture.root), &path, &[10]).expect("a read"),
            Copy::Same(entry(b"0123456789"))
        );
    }

    #[test]
    fn a_host_file_replaced_after_the_plan_is_refused() {
        let fixture = Fixture::new();
        fixture.write(".claude/CLAUDE.md", "host 1");
        let file = fixture.row(".claude/CLAUDE.md", "config/CLAUDE.md", true);
        let refusals = Refusals {
            home: fixture.home.clone(),
            ..Refusals::default()
        };
        let tree = host_tree(&file, &refusals).expect("a tree").found();
        let source = fixture.home.join(".claude/CLAUDE.md");
        let swapped = fixture.write(".claude/swapped.md", "swapped");
        std::fs::rename(&swapped, &source).expect("a swapped file");
        let error = tree
            .files()
            .next()
            .expect("a file")
            .read()
            .expect_err("a refusal");
        assert!(
            error
                .to_string()
                .contains("the file changed while box copied it"),
            "{error}"
        );
        std::fs::remove_file(&source).expect("remove");
        symlink(fixture.write("outside/secret.md", "secret"), &source).expect("a swapped link");
        let error = tree
            .files()
            .next()
            .expect("a file")
            .read()
            .expect_err("a refusal");
        assert!(
            error
                .to_string()
                .contains("the file changed while box copied it"),
            "{error}"
        );
    }

    #[test]
    fn a_second_run_waits_for_the_lock_and_then_refuses() {
        let fixture = Fixture::new();
        let held = lock(&fixture.root, Duration::ZERO).expect("the lock");
        let error = lock(&fixture.root, Duration::from_millis(200)).expect_err("a busy lock");
        assert!(
            error
                .to_string()
                .contains("another run of this profile is updating its copies"),
            "{error}"
        );
        fixture.write(".claude/CLAUDE.md", "host 1");
        let file = fixture.row(".claude/CLAUDE.md", "config/CLAUDE.md", true);
        let run = fixture.home.join(".strands/box/r/r");
        std::fs::create_dir_all(&run).expect("a run folder");
        let error = copy_files_waiting(
            &fixture.storage(&file),
            &run,
            &fixture.home,
            &fixture.home,
            Duration::ZERO,
        )
        .expect_err("a run with a sync row takes the lock");
        assert!(
            error
                .to_string()
                .contains("another run of this profile is updating its copies"),
            "{error}"
        );
        held.unlock().expect("the lock, released");
        lock(&fixture.root, Duration::ZERO).expect("the lock, once free");
    }

    #[test]
    fn a_host_problem_on_a_copy_in_storage_is_reported_and_stops_no_run() {
        let fixture = Fixture::new();
        fixture.write(".claude/skills/a/open.md", "open 1");
        let private = fixture.write(".claude/skills/a/private.md", "private");
        let folder = fixture.row(".claude/skills", "config/skills", true);
        fixture.run(&folder);
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o000))
            .expect("an unreadable host file");
        fixture.write(".claude/skills/a/open.md", "open 2");
        let lines = fixture.run(&folder).synced;
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600))
            .expect("a readable host file");
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert_eq!(
            lines[0],
            "updated config/skills/a/open.md from ~/.claude/skills"
        );
        assert!(
            lines[1].starts_with("did not update config/skills/a/private.md: "),
            "{lines:?}"
        );
        assert_eq!(fixture.read("config/skills/a/private.md"), "private");

        let skills = fixture.home.join(".claude/skills");
        std::fs::create_dir_all(fixture.home.join("work/app")).expect("a workspace");
        std::fs::rename(&skills, fixture.home.join("work/app/skills")).expect("move the skills");
        symlink(fixture.home.join("work/app/skills"), &skills).expect("a link into the workspace");
        let lines = fixture.run(&folder).synced;
        assert!(
            lines.len() == 1
                && lines[0].starts_with("did not update config/skills: ")
                && lines[0].contains("the workspace"),
            "{lines:?}"
        );
        assert_eq!(fixture.read("config/skills/a/open.md"), "open 2");

        fixture.write(".claude/CLAUDE.md", "host 1");
        let required = StorageFile {
            optional: false,
            ..fixture.row(".claude/CLAUDE.md", "config/CLAUDE.md", true)
        };
        fixture.run(&required);
        std::fs::remove_file(fixture.home.join(".claude/CLAUDE.md")).expect("a host delete");
        let lines = fixture.run(&required).synced;
        assert!(
            lines.len() == 1 && lines[0].starts_with("did not update config/CLAUDE.md: "),
            "{lines:?}"
        );
        assert_eq!(fixture.read("config/CLAUDE.md"), "host 1");
    }

    #[test]
    fn a_linked_skill_whose_project_folder_becomes_a_link_stays_left_out() {
        let fixture = Fixture::new();
        fixture.write(".claude/skills/own/SKILL.md", "own 1");
        fixture.write("work/app/skills/deploy/SKILL.md", "deploy");
        fixture.write("notes/private.md", "private");
        let deploy = fixture.home.join("work/app/skills/deploy");
        symlink(&deploy, fixture.home.join(".claude/skills/deploy")).expect("a link");
        let file = fixture.row(".claude/skills", "config/skills", true);
        fixture.run(&file);
        assert!(!fixture.root.join("config/skills/deploy").exists());

        std::fs::remove_dir_all(&deploy).expect("remove");
        symlink(fixture.home.join("notes"), &deploy).expect("a link out of the project");
        fixture.write(".claude/skills/own/SKILL.md", "own 2");
        let copied = fixture.run(&file);

        assert!(!fixture.root.join("config/skills/deploy").exists());
        assert_eq!(
            fixture.read("config/skills/own/SKILL.md"),
            "own 2",
            "the other skills still follow the host"
        );
        assert_eq!(
            copied.not_copied,
            [(
                "~/.claude/skills/deploy".to_string(),
                "the link passes through the workspace, ~/work/app; box copies nothing through there; \
                 to bring it in, link straight to a place outside it"
                    .to_string()
            )]
        );

        let linked = fixture.home.join(".claude/skills/deploy");
        std::fs::remove_file(&linked).expect("remove");
        symlink(fixture.home.join("notes"), &linked).expect("a link straight to the folder");
        assert!(fixture.run(&file).not_copied.is_empty());
        assert_eq!(fixture.read("config/skills/deploy/private.md"), "private");
    }

    /// What `box profile show` says of `file`, and the keys that the record of the row holds.
    fn shown_and_recorded(fixture: &Fixture, file: &StorageFile) -> (String, Vec<String>) {
        let record = load(&fixture.root).expect("a record");
        let row = record.row(&file.relative);
        let refusals = fixture.storage(file).refusals;
        let update = update(file, row, &refusals, &fixture.root, false).expect("an update");
        let keys = row.into_iter().flat_map(BTreeMap::keys).cloned().collect();
        (update.summary(), keys)
    }

    #[test]
    fn an_earlier_copy_of_a_link_that_is_left_out_is_named_on_each_run_until_it_is_deleted() {
        let fixture = Fixture::new();
        fixture.write(".claude/skills/own/SKILL.md", "own");
        fixture.write("shared/deploy/SKILL.md", "deploy 1");
        fixture.write("shared/deploy-old/SKILL.md", "old");
        fixture.write("work/app/README.md", "project");
        let shared = fixture.home.join("shared/deploy");
        let step = fixture.home.join("work/app/deploy");
        symlink(&shared, &step).expect("a link out of the project");
        let skills = fixture.home.join(".claude/skills");
        let point_at = |to: &Path| {
            let _ = std::fs::remove_file(skills.join("deploy"));
            symlink(to, skills.join("deploy")).expect("a link");
        };
        point_at(&shared);
        symlink(
            fixture.home.join("shared/deploy-old"),
            skills.join("deploy-old"),
        )
        .expect("a link");
        let file = fixture.row(".claude/skills", "config/skills", true);
        fixture.run(&file);
        assert_eq!(fixture.read("config/skills/deploy/SKILL.md"), "deploy 1");

        point_at(&step);
        std::fs::remove_file(skills.join("deploy-old")).expect("a host delete");
        let kept = "kept config/skills/deploy/SKILL.md, which box no longer \
                    copies from ~/.claude/skills; delete it in storage to take it out of the box";
        let shows = "keeps config/skills/deploy/SKILL.md, which box no longer \
                     copies from the host; delete it in storage to take it out of the box";
        let gone = "config/skills/deploy-old/SKILL.md, which";
        assert_eq!(
            shown_and_recorded(&fixture, &file).0,
            format!("keeps {gone} the host no longer has; {shows}")
        );
        assert_eq!(
            fixture.run(&file).synced,
            [
                format!("kept {gone} ~/.claude/skills no longer has"),
                kept.to_string()
            ],
            "a name that starts with the name of the link is its own entry"
        );
        for _ in 0..2 {
            let (summary, keys) = shown_and_recorded(&fixture, &file);
            assert_eq!(summary, shows);
            assert_eq!(keys, ["deploy/SKILL.md", "own/SKILL.md"]);
            let copied = fixture.run(&file);
            assert_eq!(copied.synced, [kept]);
            assert_eq!(copied.not_copied.len(), 1, "{:?}", copied.not_copied);
            assert_eq!(fixture.read("config/skills/deploy/SKILL.md"), "deploy 1");
        }

        let reason = "the link passes through the workspace, ~/work/app; box copies nothing \
                      through there; to bring it in, link straight to a place outside it";
        let left_out = [("~/.claude/skills/deploy".to_string(), reason.to_string())];
        let aside = fixture.home.join("shared/aside");
        std::fs::rename(&shared, &aside).expect("the link leads to nothing");
        let copied = fixture.run(&file);
        assert_eq!(
            (copied.synced, copied.not_copied),
            (vec![kept.into()], left_out.to_vec())
        );
        std::fs::rename(&aside, &shared).expect("the link leads somewhere again");
        let copied = fixture.run(&file);
        assert_eq!(
            (copied.synced, copied.not_copied),
            (vec![kept.into()], left_out.to_vec())
        );

        std::fs::remove_dir_all(fixture.root.join("config/skills/deploy")).expect("a delete");
        assert!(fixture.run(&file).synced.is_empty());
        let (summary, keys) = shown_and_recorded(&fixture, &file);
        assert_eq!(summary, "in sync with the host");
        assert_eq!(keys, ["deploy/SKILL.md", "own/SKILL.md"]);
        std::fs::create_dir_all(fixture.root.join("config/skills/deploy")).expect("a folder");
        std::fs::write(fixture.root.join("config/skills/deploy/SKILL.md"), "box").expect("a file");
        assert_eq!(
            fixture.run(&file).synced,
            [kept],
            "the line also holds for a file that the box made there"
        );
        std::fs::remove_dir_all(fixture.root.join("config/skills/deploy")).expect("a delete");

        point_at(&shared);
        assert!(fixture.run(&file).synced.is_empty());
        assert_eq!(
            shown_and_recorded(&fixture, &file).0,
            "keeps the box's edit of config/skills/deploy/SKILL.md"
        );
        fixture.write("shared/deploy/SKILL.md", "deploy 2");
        assert_eq!(
            fixture.run(&file).synced,
            [
                "replaced the box's edit of config/skills/deploy/SKILL.md with the host's version \
                 from ~/.claude/skills"
            ]
        );
        assert_eq!(fixture.read("config/skills/deploy/SKILL.md"), "deploy 2");

        point_at(&step);
        std::fs::remove_dir_all(fixture.root.join("config/skills/deploy")).expect("a delete");
        fixture.run(&file);
        std::fs::remove_file(skills.join("deploy")).expect("a host delete");
        assert!(
            fixture.run(&file).synced.is_empty(),
            "storage holds no copy of the entry that the host lacks"
        );
        assert_eq!(shown_and_recorded(&fixture, &file).1, ["own/SKILL.md"]);
        std::fs::remove_dir_all(fixture.root.join("config/skills/own")).expect("a delete");
        std::fs::remove_dir_all(&skills).expect("a host delete");
        assert!(
            fixture.run(&file).synced.is_empty(),
            "storage holds no copy of the source that the host lacks"
        );
    }

    #[test]
    fn an_earlier_copy_of_a_file_that_is_left_out_is_named_on_each_run_until_it_is_deleted() {
        let fixture = Fixture::new();
        let shared = fixture.write("shared/CLAUDE.md", "host 1");
        fixture.write("work/app/README.md", "project");
        let step = fixture.home.join("work/app/CLAUDE.md");
        symlink(&shared, &step).expect("a link out of the project");
        let source = fixture.home.join(".claude/CLAUDE.md");
        std::fs::create_dir_all(source.parent().expect("a folder")).expect("a folder");
        let point_at = |to: &Path| {
            let _ = std::fs::remove_file(&source);
            symlink(to, &source).expect("a link");
        };
        point_at(&shared);
        let file = fixture.row(".claude/CLAUDE.md", "config/CLAUDE.md", true);
        fixture.run(&file);
        assert_eq!(fixture.read("config/CLAUDE.md"), "host 1");

        point_at(&step);
        fixture.write("shared/CLAUDE.md", "host 2");
        let reason = "~/.claude/CLAUDE.md passes through the workspace, ~/work/app; box copies \
                      nothing through there; to bring it in, link straight to a place outside it";
        let aside = fixture.home.join("shared/aside.md");
        for run in 0..3 {
            if run == 1 {
                std::fs::rename(&shared, &aside).expect("the link leads to nothing");
            }
            let (summary, keys) = shown_and_recorded(&fixture, &file);
            assert_eq!(
                summary,
                "keeps config/CLAUDE.md, which box no longer copies from the \
                 host; delete it in storage to take it out of the box"
            );
            assert_eq!(keys, [""]);
            let copied = fixture.run(&file);
            assert_eq!(
                copied.not_copied,
                [("~/.claude/CLAUDE.md".to_string(), reason.to_string())]
            );
            assert_eq!(
                copied.synced,
                ["kept config/CLAUDE.md, which box no longer copies from \
                     ~/.claude/CLAUDE.md; delete it in storage to take it out of the box"]
            );
            assert_eq!(fixture.read("config/CLAUDE.md"), "host 1");
            if run == 1 {
                std::fs::rename(&aside, &shared).expect("the link leads somewhere again");
            }
        }

        std::fs::remove_file(&file.target).expect("a delete");
        assert!(fixture.run(&file).synced.is_empty());
        assert!(!file.target.exists(), "nothing comes in through the link");
        std::fs::write(&file.target, "box").expect("a file of the box");
        assert!(
            fixture.run(&file).synced.is_empty(),
            "a file that the box made is no earlier copy"
        );
        assert_eq!(
            shown_and_recorded(&fixture, &file).0,
            "left out of the copy"
        );
        std::fs::rename(&shared, &aside).expect("the link leads to nothing");
        let copied = fixture.run(&file);
        assert!(
            copied.synced.is_empty() && copied.not_copied.is_empty(),
            "an absent file with no earlier copy gives no line: {copied:?}"
        );
        assert_eq!(
            shown_and_recorded(&fixture, &file).0,
            "left out of the copy"
        );
        std::fs::rename(&aside, &shared).expect("the link leads somewhere again");

        std::fs::remove_file(&file.target).expect("a delete");
        point_at(&shared);
        fixture.run(&file);
        assert_eq!(fixture.read("config/CLAUDE.md"), "host 2");
    }

    #[test]
    fn a_file_the_box_deleted_stays_deleted_after_a_run_that_does_not_read_it() {
        // The source ends in the project, it passes through the project, and a link in it does.
        for (link, folder, ends_there) in [
            (".claude/skills", "shared/a", true),
            (".claude/skills", "shared/a", false),
            (".claude/skills/a", "shared", false),
        ] {
            let fixture = Fixture::new();
            for name in ["x", "y"] {
                fixture.write(&format!("{folder}/{name}.md"), name);
            }
            let shared = fixture.home.join("shared");
            let step = fixture.home.join("work/app/step");
            std::fs::create_dir_all(step.parent().expect("a folder")).expect("a workspace");
            if ends_there {
                std::fs::create_dir(&step).expect("a folder in the project");
            } else {
                symlink(&shared, &step).expect("a link out of the project");
            }
            let link = fixture.home.join(link);
            std::fs::create_dir_all(link.parent().expect("a folder")).expect("a folder");
            let point_at = |to: &Path| {
                let _ = std::fs::remove_file(&link);
                symlink(to, &link).expect("a link");
            };
            let case = format!("{} ends there: {ends_there}", link.display());

            point_at(&shared);
            let file = fixture.row(".claude/skills", "config/skills", true);
            fixture.run(&file);
            let deleted = fixture.root.join("config/skills/a/y.md");
            std::fs::remove_file(&deleted).expect("a delete in the box");
            point_at(&step);
            let unread = fixture.run(&file);
            assert!(
                !unread.synced.is_empty() && !unread.synced.concat().contains("y.md"),
                "{case}: {unread:?}"
            );

            point_at(&shared);
            assert!(fixture.run(&file).synced.is_empty(), "{case}");
            assert!(!deleted.exists(), "{case}");
            fixture.write(&format!("{folder}/y.md"), "y 2");
            fixture.run(&file);
            assert_eq!(fixture.read("config/skills/a/y.md"), "y 2", "{case}");
        }
    }

    #[test]
    fn a_row_with_no_record_still_has_none_after_a_run_that_does_not_read_its_source() {
        for ends_in_the_project in [false, true] {
            let fixture = Fixture::new();
            let shared = fixture.write("shared/CLAUDE.md", "host");
            let step = fixture.home.join("work/app/CLAUDE.md");
            if ends_in_the_project {
                fixture.write("work/app/CLAUDE.md", "project");
            } else {
                std::fs::create_dir_all(step.parent().expect("a folder")).expect("a workspace");
                symlink(&shared, &step).expect("a link out of the project");
            }
            let source = fixture.home.join("CLAUDE.md");
            let point_at = |to: &Path| {
                let _ = std::fs::remove_file(&source);
                symlink(to, &source).expect("a link");
            };
            point_at(&shared);
            fixture.run(&fixture.row("CLAUDE.md", "config/CLAUDE.md", false));
            let file = fixture.row("CLAUDE.md", "config/CLAUDE.md", true);
            std::fs::write(&file.target, "box").expect("a box edit");

            point_at(&step);
            fixture.run(&file);
            point_at(&shared);
            assert_eq!(
                fixture.run(&file).synced,
                [
                    "kept the box's copy of config/CLAUDE.md, which differs from ~/CLAUDE.md; a \
                     later edit on the host replaces it"
                ],
                "{ends_in_the_project}"
            );
            assert_eq!(fixture.read("config/CLAUDE.md"), "box");
        }
    }

    #[test]
    fn a_file_the_box_made_gives_way_to_a_source_that_was_left_out_and_not_to_one_that_was_absent()
    {
        for left_out in [true, false] {
            let fixture = Fixture::new();
            let shared = fixture.write("shared/CLAUDE.md", "host");
            let step = fixture.home.join("work/app/CLAUDE.md");
            std::fs::create_dir_all(step.parent().expect("a folder")).expect("a workspace");
            symlink(&shared, &step).expect("a link out of the project");
            let source = fixture.home.join("CLAUDE.md");
            symlink(&shared, &source).expect("a link");
            let file = fixture.row("CLAUDE.md", "config/CLAUDE.md", true);
            fixture.run(&file);

            std::fs::remove_file(&file.target).expect("a delete in the box");
            std::fs::remove_file(&source).expect("remove");
            if left_out {
                symlink(&step, &source).expect("a link through the project");
            }
            fixture.run(&file);
            std::fs::write(&file.target, "box").expect("a file of the box");
            let _ = std::fs::remove_file(&source);
            symlink(&shared, &source).expect("a link");
            fixture.run(&file);
            let expected = if left_out { "host" } else { "box" };
            assert_eq!(fixture.read("config/CLAUDE.md"), expected, "{left_out}");
        }
    }

    #[test]
    fn an_earlier_copy_is_gone_only_when_the_host_lacks_the_entry() {
        let fixture = Fixture::new();
        for name in ["dangling", "hidden", "locked", "socket"] {
            fixture.write(&format!(".claude/skills/{name}/SKILL.md"), name);
        }
        let file = fixture.row(".claude/skills", "config/skills", true);
        fixture.run(&file);

        let skills = fixture.home.join(".claude/skills");
        for name in ["dangling", "hidden", "socket"] {
            std::fs::remove_dir_all(skills.join(name)).expect("remove");
        }
        symlink(fixture.home.join("nowhere"), skills.join("dangling")).expect("a link");
        let _socket =
            std::os::unix::net::UnixListener::bind(skills.join("socket")).expect("a socket");
        let locked = skills.join("locked");
        fixture.write("closed/hidden/SKILL.md", "hidden");
        let closed = fixture.home.join("closed");
        symlink(closed.join("hidden"), skills.join("hidden")).expect("a link");
        for folder in [&locked, &closed] {
            std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o000))
                .expect("a folder that box cannot open");
        }
        let copied = fixture.run(&file);
        let again = fixture.run(&file);
        for folder in [&locked, &closed] {
            std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o700))
                .expect("a readable folder");
        }

        let kept = "kept config/skills/hidden/SKILL.md, config/skills/locked/SKILL.md, \
                    config/skills/socket/SKILL.md, which box no longer copies from ~/.claude/skills; delete it in \
                    storage to take it out of the box";
        assert_eq!(
            copied.synced,
            [
                "kept config/skills/dangling/SKILL.md, which ~/.claude/skills no longer has",
                kept
            ]
        );
        assert_eq!(again.synced, [kept]);
        assert!(
            copied
                .not_copied
                .iter()
                .all(|(_, reason)| !reason.contains("passes through")),
            "{:?}",
            copied.not_copied
        );
    }

    /// `s.json` in the home folder, a link to `shared/s.json` that holds `host`, with a `sync` row
    /// that keeps `a`, `b`, and `c`, and a way to point the link straight at the file or through the
    /// project.
    fn linked_values(
        fixture: &Fixture,
        host: &str,
        set: Vec<crate::storage_edit::Setting>,
    ) -> (StorageFile, impl Fn(bool)) {
        let shared = fixture.write("shared/s.json", host);
        let step = fixture.home.join("work/app/s.json");
        std::fs::create_dir_all(step.parent().expect("a folder")).expect("a workspace");
        symlink(&shared, &step).expect("a link out of the project");
        let source = fixture.home.join("s.json");
        let through_project = move |through: bool| {
            let _ = std::fs::remove_file(&source);
            symlink(if through { &step } else { &shared }, &source).expect("a link");
        };
        let keep = ["a", "b", "c"].map(|key| vec![key.to_string()]);
        let file = StorageFile {
            edit: Some(crate::storage_edit::Edit {
                kind: crate::mcp::Format::Json,
                keep: Some(keep.to_vec()),
                set,
                fill: false,
            }),
            ..fixture.row("s.json", "config/s.json", true)
        };
        (file, through_project)
    }

    /// A source that is left out is not a host that removed its values: the copy and the record
    /// stay as they are, each run gives the reason, and the host's changes come in once `box` reads
    /// the source again.
    #[test]
    fn kept_values_whose_source_is_left_out_stay_and_are_named_with_the_reason() {
        let fixture = Fixture::new();
        let checks = crate::storage_edit::Setting {
            key: vec!["checks".into()],
            value: "off".into(),
        };
        let (file, through_project) = linked_values(&fixture, r#"{"a": 1, "b": 2}"#, vec![checks]);
        let shared = fixture.home.join("shared/s.json");
        let aside = fixture.home.join("shared/aside.json");
        let stored = || -> serde_json::Value {
            serde_json::from_str(&fixture.read("config/s.json")).expect("JSON")
        };
        through_project(false);
        fixture.run(&file);
        let recorded = load(&fixture.root).expect("a record");

        std::fs::write(
            &file.target,
            r#"{"a": 5, "b": 2, "c": 7, "own": 1, "checks": "on"}"#,
        )
        .expect("a box edit");
        fixture.write("shared/s.json", r#"{"b": 3}"#);
        through_project(true);
        for leads_to_nothing in [false, true, false] {
            if leads_to_nothing {
                std::fs::rename(&shared, &aside).expect("the link leads to nothing");
            }
            let refusals = fixture.storage(&file).refusals;
            let (update, values) =
                update_values(&file, recorded.values(&file.relative), &refusals, false)
                    .expect("an update");
            assert_eq!(values, None, "{leads_to_nothing}");
            assert_eq!(
                update.summary(),
                "keeps a in config/s.json, b in config/s.json, which box no longer copies from \
                 the host; delete it in storage to take it out of the box",
                "{leads_to_nothing}"
            );
            let copied = fixture.run(&file);
            assert_eq!(
                copied.not_copied,
                [(
                    "~/s.json".to_string(),
                    "~/s.json passes through the workspace, ~/work/app; box copies nothing through \
                     there; to bring it in, link straight to a place outside it"
                        .to_string()
                )],
                "{leads_to_nothing}"
            );
            assert_eq!(
                copied.synced,
                [
                    "kept a in config/s.json, b in config/s.json, which box no longer copies from \
                     ~/s.json; delete it in storage to take it out of the box"
                ],
                "{leads_to_nothing}: `c` is the box's own"
            );
            assert_eq!(
                stored(),
                serde_json::json!({"a": 5, "b": 2, "c": 7, "own": 1, "checks": "off"}),
                "{leads_to_nothing}: only the `set` value changes"
            );
            assert_eq!(load(&fixture.root).expect("a record"), recorded);
            if leads_to_nothing {
                std::fs::rename(&aside, &shared).expect("the link leads somewhere again");
            }
        }

        through_project(false);
        assert_eq!(
            fixture.run(&file).synced,
            [
                "updated b in config/s.json from ~/s.json",
                "removed the box's edit of a in config/s.json, which ~/s.json no longer has",
            ]
        );
        assert_eq!(
            stored(),
            serde_json::json!({"b": 3, "c": 7, "own": 1, "checks": "off"})
        );
    }

    #[test]
    fn a_value_the_box_made_while_the_source_is_left_out_is_no_earlier_copy() {
        let fixture = Fixture::new();
        let (file, through_project) = linked_values(&fixture, r#"{"a": 1}"#, Vec::new());
        through_project(false);
        fixture.run(&file);

        std::fs::remove_file(&file.target).expect("a delete in the box");
        through_project(true);
        fixture.run(&file);
        assert!(!file.target.exists(), "nothing comes in through the link");
        std::fs::write(&file.target, r#"{"a": 5}"#).expect("a file of the box");
        assert!(fixture.run(&file).synced.is_empty());

        through_project(false);
        assert_eq!(
            fixture.run(&file).synced,
            ["replaced the box's edit of a in config/s.json with the host's version from ~/s.json"]
        );
    }

    #[test]
    fn a_linked_copy_of_kept_values_whose_source_is_left_out_stops_no_run() {
        let fixture = Fixture::new();
        let (file, through_project) = linked_values(&fixture, r#"{"a": 1}"#, Vec::new());
        through_project(false);
        fixture.run(&file);
        let other = fixture.root.join("config/other.json");
        std::fs::rename(&file.target, &other).expect("a move in the box");
        symlink(&other, &file.target).expect("a link in the box");

        through_project(true);
        let copied = fixture.run(&file);
        assert_eq!(copied.not_copied.len(), 1, "{copied:?}");
        assert_eq!(
            copied.synced,
            [
                "did not update config/s.json: config/s.json in storage is a link; box rewrites no \
                 link"
            ]
        );
    }

    #[test]
    fn a_source_through_the_project_still_gives_its_copy_the_set_values() {
        let fixture = Fixture::new();
        fixture.write("notes/settings.json", r#"{"theme": "dark"}"#);
        fixture.write("work/app/README.md", "project");
        let step = fixture.home.join("work/app/settings.json");
        symlink(fixture.home.join("notes/settings.json"), &step).expect("a link");
        std::fs::create_dir_all(fixture.home.join(".claude")).expect("a folder");
        symlink(&step, fixture.home.join(".claude/settings.json")).expect("a link");
        let file = StorageFile {
            edit: Some(crate::storage_edit::Edit {
                kind: crate::mcp::Format::Json,
                keep: None,
                set: vec![crate::storage_edit::Setting {
                    key: vec!["checks".into()],
                    value: "off".into(),
                }],
                fill: false,
            }),
            ..fixture.row(".claude/settings.json", "config/settings.json", false)
        };
        let stored = || -> serde_json::Value {
            serde_json::from_str(&fixture.read("config/settings.json")).expect("JSON")
        };
        fixture.run(&file);
        assert_eq!(stored(), serde_json::json!({"checks": "off"}), "a new copy");

        std::fs::write(&file.target, r#"{"checks": "on", "own": 1}"#).expect("a box edit");
        fixture.run(&file);
        assert_eq!(
            stored(),
            serde_json::json!({"checks": "off", "own": 1}),
            "a copy in storage"
        );
    }

    #[test]
    fn a_run_holds_only_the_folders_above_the_file_it_reaches() {
        let fixture = Fixture::new();
        let mut folders = Folders::new(&fixture.root);
        for index in 0..300 {
            let path = vec![
                "config".to_string(),
                "skills".to_string(),
                format!("skill-{index}"),
            ];
            assert!(matches!(
                folders.reach(&path, true).expect("a reach"),
                Reach::Open(_)
            ));
            assert!(
                folders.open.len() <= path.len() + 1,
                "{} folders open",
                folders.open.len()
            );
        }
        assert!(fixture.root.join("config/skills/skill-299").is_dir());
    }
}
