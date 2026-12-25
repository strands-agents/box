//! The record of a box: how it is committed, and what an open finds after a crash.

use super::*;

/// The record `configure` writes and every other verb reads.
pub(crate) const RECORD_FILE: &str = "box.toml";

pub(super) const PRIVATE_COMMIT_FILE: &str = "configured";
pub(super) const PENDING_RECORD_FILE: &str = "box.toml.pending";

/// The mode that marks a recoverable first-record write.
pub(super) const FIRST_USE_PRIVATE_MODE: u32 = 0o1700;

#[derive(Debug, Clone)]
pub(super) struct FirstUsePrivate {
    pub(super) handle: Arc<std::fs::File>,
    record: Option<Arc<std::fs::File>>,
}

struct RecoverablePrivateState {
    record: Option<Arc<std::fs::File>>,
}

/// What the commit marker says about the record beside it.
enum CommittedRecord {
    Absent,
    Committed { box_id: String },
    Mismatch { stored: String, found: String },
    Unreadable(ConfigError),
}

/// A record's persisted identity: its box id, and the text the commit marker holds.
struct RecordIdentity {
    box_id: String,
    text: String,
}

pub(super) enum OpenedState {
    Fresh,
    Interrupted(FirstUsePrivate),
    Configured {
        box_id: String,
        private: Arc<std::fs::File>,
    },
}

pub(super) fn inspect_opened_state(
    root: &std::fs::File,
    reported_root: &Path,
) -> Result<OpenedState, BoxError> {
    let entries = directory_entries(root, reported_root)?;
    if first_use_contents(root, reported_root, false)? {
        return Ok(OpenedState::Fresh);
    }
    if !entries
        .iter()
        .any(|entry| entry == std::ffi::OsStr::new(PRIVATE_DIRECTORY))
    {
        return Err(no_valid_private_record(reported_root));
    }
    let reported_private = reported_root.join(PRIVATE_DIRECTORY);
    let handle = Arc::new(open_child_directory(
        root,
        PRIVATE_DIRECTORY,
        &reported_private,
    )?);
    let metadata = handle
        .metadata()
        .map_err(|source| LayoutError::ReadDirectory {
            path: reported_private.clone(),
            source,
        })?;
    if !private_directory_metadata_is_safe(&metadata)
        || !same_mount(root, &handle, reported_root, &reported_private)?
    {
        return Err(no_valid_private_record(reported_root));
    }

    let mode = private_directory_mode(&metadata);
    if mode != 0o700 && mode != FIRST_USE_PRIVATE_MODE {
        return Err(no_valid_private_record(reported_root));
    }
    if mode == FIRST_USE_PRIVATE_MODE && !first_use_contents(root, reported_root, true)? {
        return Err(no_valid_private_record(reported_root));
    }
    match committed_record(&handle, &reported_private)? {
        CommittedRecord::Committed { box_id } if mode == 0o700 => Ok(OpenedState::Configured {
            box_id,
            private: handle,
        }),
        CommittedRecord::Committed { .. } => Err(no_valid_private_record(reported_root)),
        CommittedRecord::Mismatch { stored, found } => {
            Err(record_identity_mismatch(reported_root, &stored, &found))
        }
        CommittedRecord::Unreadable(error) => Err(error.into()),
        CommittedRecord::Absent => {
            let Some(recoverable) = recoverable_private_state(&handle, &reported_private)? else {
                return Err(no_valid_private_record(reported_root));
            };
            Ok(OpenedState::Interrupted(FirstUsePrivate {
                handle,
                record: recoverable.record,
            }))
        }
    }
}

fn recoverable_private_state(
    private: &std::fs::File,
    reported_private: &Path,
) -> Result<Option<RecoverablePrivateState>, BoxError> {
    let entries: Vec<_> = directory_entries(private, reported_private)?
        .into_iter()
        .filter(|name| !is_commit_staging_file(name))
        .collect();
    if entries.is_empty() {
        return Ok(Some(RecoverablePrivateState { record: None }));
    }
    if entries.iter().any(|name| {
        name != std::ffi::OsStr::new(RECORD_FILE)
            && name != std::ffi::OsStr::new(PRIVATE_COMMIT_FILE)
    }) {
        return Ok(None);
    }
    let has_commit = entries
        .iter()
        .any(|name| name == std::ffi::OsStr::new(PRIVATE_COMMIT_FILE));
    if has_commit {
        let path = reported_private.join(PRIVATE_COMMIT_FILE);
        let commit = open_child_file(private, PRIVATE_COMMIT_FILE, &path)?;
        let metadata = commit
            .metadata()
            .map_err(|source| LayoutError::ReadDirectory {
                path: path.clone(),
                source,
            })?;
        if !record_metadata_is_safe(&metadata)
            || !same_mount(private, &commit, reported_private, &path)?
        {
            return Ok(None);
        }
    }
    if !entries
        .iter()
        .any(|name| name == std::ffi::OsStr::new(RECORD_FILE))
    {
        return Ok(Some(RecoverablePrivateState { record: None }));
    }
    let file = Arc::new(open_child_file(
        private,
        RECORD_FILE,
        &reported_private.join(RECORD_FILE),
    )?);
    let metadata = file
        .metadata()
        .map_err(|source| LayoutError::ReadDirectory {
            path: reported_private.join(RECORD_FILE),
            source,
        })?;
    if !record_metadata_is_safe(&metadata)
        || !same_mount(
            private,
            &file,
            reported_private,
            &reported_private.join(RECORD_FILE),
        )?
    {
        return Ok(None);
    }
    Ok(Some(RecoverablePrivateState { record: Some(file) }))
}

fn is_commit_staging_file(name: &std::ffi::OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    let Some(sequence) = name
        .strip_prefix(".configured.")
        .and_then(|name| name.strip_suffix(".tmp"))
    else {
        return false;
    };
    let mut parts = sequence.split('.');
    matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some(process), Some(sequence), None)
            if !process.is_empty()
                && process.bytes().all(|byte| byte.is_ascii_digit())
                && !sequence.is_empty()
                && sequence.bytes().all(|byte| byte.is_ascii_digit())
    )
}

fn committed_record(
    private: &std::fs::File,
    reported_private: &Path,
) -> Result<CommittedRecord, BoxError> {
    let entries = directory_entries(private, reported_private)?;
    if !entries
        .iter()
        .any(|name| name == std::ffi::OsStr::new(PRIVATE_COMMIT_FILE))
    {
        return Ok(CommittedRecord::Absent);
    }
    let commit_path = reported_private.join(PRIVATE_COMMIT_FILE);
    let commit = open_child_file(private, PRIVATE_COMMIT_FILE, &commit_path)?;
    let commit_metadata = commit
        .metadata()
        .map_err(|source| LayoutError::ReadDirectory {
            path: commit_path.clone(),
            source,
        })?;
    if !record_metadata_is_safe(&commit_metadata)
        || !same_mount(private, &commit, reported_private, &commit_path)?
    {
        return Ok(CommittedRecord::Absent);
    }
    let stored = commit_text(&commit, &commit_path)?;
    let mut found = None;
    if entries
        .iter()
        .any(|name| name == std::ffi::OsStr::new(RECORD_FILE))
    {
        let record_path = reported_private.join(RECORD_FILE);
        let record = Arc::new(open_child_file(private, RECORD_FILE, &record_path)?);
        if opened_private_file_is_safe(private, &record, reported_private, &record_path)?
            && child_path_matches(private, RECORD_FILE, &record_path, &record)?
            && child_path_matches(private, PRIVATE_COMMIT_FILE, &commit_path, &commit)?
        {
            match record_identity(&record, &record_path)? {
                Ok(identity) if identity.text == stored => {
                    return Ok(CommittedRecord::Committed {
                        box_id: identity.box_id,
                    });
                }
                identity => found = Some(identity),
            }
        }
    }
    let mismatch = |found: Option<Result<RecordIdentity, ConfigError>>| match found {
        Some(Ok(identity)) => CommittedRecord::Mismatch {
            stored: stored.clone(),
            found: identity.text,
        },
        Some(Err(error)) => CommittedRecord::Unreadable(error),
        None => CommittedRecord::Absent,
    };
    if !entries
        .iter()
        .any(|name| name == std::ffi::OsStr::new(PENDING_RECORD_FILE))
    {
        return Ok(mismatch(found));
    }

    let pending_path = reported_private.join(PENDING_RECORD_FILE);
    let pending = Arc::new(open_child_file(
        private,
        PENDING_RECORD_FILE,
        &pending_path,
    )?);
    if !opened_private_file_is_safe(private, &pending, reported_private, &pending_path)?
        || !child_path_matches(private, PRIVATE_COMMIT_FILE, &commit_path, &commit)?
        || !child_path_matches(private, PENDING_RECORD_FILE, &pending_path, &pending)?
    {
        return Ok(mismatch(found));
    }
    let identity = match record_identity(&pending, &pending_path)? {
        Ok(identity) if identity.text == stored => identity,
        identity => return Ok(mismatch(found.or(Some(identity)))),
    };
    let record_path = reported_private.join(RECORD_FILE);
    rename_child_file(private, PENDING_RECORD_FILE, RECORD_FILE, &record_path)?;
    if !child_path_matches(private, RECORD_FILE, &record_path, &pending)?
        || !child_path_matches(private, PRIVATE_COMMIT_FILE, &commit_path, &commit)?
        || !opened_commit_matches(&commit, &pending, &commit_path)?
    {
        return Ok(CommittedRecord::Absent);
    }
    Ok(CommittedRecord::Committed {
        box_id: identity.box_id,
    })
}

/// The two writes of a record.
impl BoxRoot {
    /// Commit the first record before the remaining Box layout.
    pub(crate) fn initialize_first_use(&mut self, record: &Record) -> Result<(), BoxError> {
        let text = record.to_toml()?;
        let private = match self.first_use_private.clone() {
            Some(private) => private,
            None => self.create_first_use_private()?,
        };
        self.private_handle = Some(Arc::clone(&private.handle));
        private.verify_before_record(self)?;
        let record_file = private.write_record(self, &text)?;
        private.verify_binding(self)?;
        private.finish(self, &record_file)?;
        self.first_use_private = None;
        self.configured = true;
        self.initialize()
    }

    pub(super) fn create_first_use_private(&self) -> Result<FirstUsePrivate, BoxError> {
        self.verify_identity()?;
        let root = self.root_handle.as_ref();
        if !first_use_contents(root, &self.root, false)? {
            return Err(LayoutError::UnsafeDirectory {
                path: self.root.clone(),
                reason: "its first-use contents changed after Box validated it".to_string(),
            }
            .into());
        }
        let handle = Arc::new(create_child_directory(
            root,
            PRIVATE_DIRECTORY,
            &self.private_directory(),
            FIRST_USE_PRIVATE_MODE,
        )?);
        let private = FirstUsePrivate {
            handle,
            record: None,
        };
        Ok(private)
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
        self.verify_identity()?;
        let private = self
            .private_handle
            .as_ref()
            .ok_or_else(|| LayoutError::UnsafeDirectory {
                path: self.private_directory(),
                reason: "the private directory is not open".to_string(),
            })?;
        let pending_path = self.private_directory().join(PENDING_RECORD_FILE);
        let pending = Arc::new(write_relative_opened_file(
            private,
            Path::new(PENDING_RECORD_FILE),
            &pending_path,
            contents.as_bytes(),
            0o600,
            Persistence::Durable,
        )?);
        let binding = FirstUsePrivate {
            handle: Arc::clone(private),
            record: None,
        };
        binding.verify_named_file_binding(
            PENDING_RECORD_FILE,
            &pending_path,
            &pending,
            "the pending record identity changed before commit",
        )?;
        sync(private).map_err(|source| LayoutError::Create {
            path: self.private_directory(),
            source,
        })?;
        let commit = binding.write_commit(self, &pending)?;
        binding.verify_named_file_binding(
            PENDING_RECORD_FILE,
            &pending_path,
            &pending,
            "the pending record identity changed before install",
        )?;
        binding.verify_commit_binding(self, &pending, &commit)?;
        before_install();
        // Not synced: a crash that loses this rename leaves the pending record and the marker
        // that names it, and the next open installs it (`committed_record`).
        rename_child_file_unsynced(private, PENDING_RECORD_FILE, RECORD_FILE, &self.record())?;
        binding.verify_record_binding(self, &pending)?;
        binding.verify_commit_binding(self, &pending, &commit)
    }

    /// Read the stored record.
    pub(crate) fn read_record(&self) -> Result<crate::record::config::Record, BoxError> {
        self.verify_identity()?;
        let path = self.record();
        let record = match &self.private_handle {
            Some(private) => {
                let record = open_child_file(private, RECORD_FILE, &path)?;
                let metadata = record
                    .metadata()
                    .map_err(|source| LayoutError::ReadDirectory {
                        path: path.clone(),
                        source,
                    })?;
                if !record_metadata_is_safe(&metadata)
                    || !same_mount(private, &record, &self.private_directory(), &path)?
                {
                    return Err(LayoutError::UnsafeDirectory {
                        path,
                        reason: "it is not one private record inode".to_string(),
                    }
                    .into());
                }
                read_record_file(&record, &path)?
            }
            None => {
                let text = self.read_text(&path)?;
                crate::record::config::Record::parse(&text, &path)?
            }
        };
        self.verify_identity()?;
        Ok(record)
    }
}

impl FirstUsePrivate {
    fn verify_before_record(&self, root: &BoxRoot) -> Result<(), BoxError> {
        self.verify_binding(root)?;
        if !first_use_contents(&root.root_handle, &root.root, true)? {
            return Err(LayoutError::UnsafeDirectory {
                path: root.root.clone(),
                reason: "its first-use contents changed before the record write".to_string(),
            }
            .into());
        }
        let Some(recoverable) = recoverable_private_state(&self.handle, &root.private_directory())?
        else {
            return Err(LayoutError::UnsafeDirectory {
                path: root.private_directory(),
                reason: "its first-use contents changed before the record write".to_string(),
            }
            .into());
        };
        let record = recoverable.record;
        if !same_optional_file_identity(self.record.as_deref(), record.as_deref())? {
            return Err(LayoutError::UnsafeDirectory {
                path: root.private_directory(),
                reason: "its record identity changed before the first write".to_string(),
            }
            .into());
        }
        Ok(())
    }

    pub(super) fn write_record(
        &self,
        root: &BoxRoot,
        contents: &str,
    ) -> Result<Arc<std::fs::File>, BoxError> {
        self.verify_before_record(root)?;
        let record = match &self.record {
            Some(record) => Arc::clone(record),
            None => Arc::new(create_child_file(
                &self.handle,
                RECORD_FILE,
                &root.record(),
                0o600,
            )?),
        };
        let metadata = record
            .metadata()
            .map_err(|source| LayoutError::ReadDirectory {
                path: root.record(),
                source,
            })?;
        if !record_metadata_is_safe(&metadata)
            || !same_mount(
                &self.handle,
                &record,
                &root.private_directory(),
                &root.record(),
            )?
        {
            return Err(LayoutError::UnsafeDirectory {
                path: root.record(),
                reason: "it is not one private record inode".to_string(),
            }
            .into());
        }
        record.set_len(0).map_err(|source| LayoutError::Create {
            path: root.record(),
            source,
        })?;
        let mut writer = record.as_ref();
        writer
            .seek(std::io::SeekFrom::Start(0))
            .and_then(|_| writer.write_all(contents.as_bytes()))
            .and_then(|()| sync(writer))
            .map_err(|source| LayoutError::Create {
                path: root.record(),
                source,
            })?;
        self.verify_binding(root)?;
        let current = open_child_file(&self.handle, RECORD_FILE, &root.record())?;
        if !same_file_identity(
            &record
                .metadata()
                .map_err(|source| LayoutError::ReadDirectory {
                    path: root.record(),
                    source,
                })?,
            &current
                .metadata()
                .map_err(|source| LayoutError::ReadDirectory {
                    path: root.record(),
                    source,
                })?,
        ) {
            return Err(LayoutError::UnsafeDirectory {
                path: root.record(),
                reason: "its identity changed during the first write".to_string(),
            }
            .into());
        }
        let box_id = read_record_file(&record, &root.record())?.box_id;
        if box_id != root.box_id() {
            return Err(LayoutError::UnsafeDirectory {
                path: root.record(),
                reason: "its identity does not match the opened box".to_string(),
            }
            .into());
        }
        Ok(record)
    }

    fn verify_binding(&self, root: &BoxRoot) -> Result<(), BoxError> {
        root.verify_identity()?;
        let Some(private) = &root.private_handle else {
            return Err(LayoutError::UnsafeDirectory {
                path: root.private_directory(),
                reason: "the private directory is not open".to_string(),
            }
            .into());
        };
        if !same_file_identity(
            &self
                .handle
                .metadata()
                .map_err(|source| LayoutError::ReadDirectory {
                    path: root.private_directory(),
                    source,
                })?,
            &private
                .metadata()
                .map_err(|source| LayoutError::ReadDirectory {
                    path: root.private_directory(),
                    source,
                })?,
        ) {
            return Err(LayoutError::UnsafeDirectory {
                path: root.private_directory(),
                reason: "the private directory handle changed".to_string(),
            }
            .into());
        }
        Ok(())
    }

    fn finish(&self, root: &BoxRoot, record: &std::fs::File) -> Result<(), BoxError> {
        self.finish_with(root, record, || {})
    }

    pub(super) fn finish_with(
        &self,
        root: &BoxRoot,
        record: &std::fs::File,
        after_mode_change: impl FnOnce(),
    ) -> Result<(), BoxError> {
        self.verify_binding(root)?;
        self.verify_record_binding(root, record)?;
        self.handle
            .set_permissions(std::fs::Permissions::from_mode(0o700))
            .map_err(|source| LayoutError::Create {
                path: root.private_directory(),
                source,
            })?;
        after_mode_change();
        let commit = self.write_commit(root, record)?;
        self.verify_binding(root)?;
        self.verify_record_binding(root, record)?;
        self.verify_commit_binding(root, record, &commit)
    }

    fn write_commit(
        &self,
        root: &BoxRoot,
        record: &std::fs::File,
    ) -> Result<std::fs::File, BoxError> {
        let path = root.private_directory().join(PRIVATE_COMMIT_FILE);
        let text = record_identity(record, &root.record())??.text;
        let commit = write_relative_opened_file(
            &self.handle,
            Path::new(PRIVATE_COMMIT_FILE),
            &path,
            text.as_bytes(),
            0o600,
            Persistence::Durable,
        )?;
        let metadata = commit
            .metadata()
            .map_err(|source| LayoutError::ReadDirectory {
                path: path.clone(),
                source,
            })?;
        if !record_metadata_is_safe(&metadata)
            || !same_mount(&self.handle, &commit, &root.private_directory(), &path)?
        {
            return Err(LayoutError::UnsafeDirectory {
                path,
                reason: "it is not one private commit inode".to_string(),
            }
            .into());
        }
        sync(&self.handle).map_err(|source| LayoutError::Create { path, source })?;
        Ok(commit)
    }

    fn verify_commit_binding(
        &self,
        root: &BoxRoot,
        record: &std::fs::File,
        commit: &std::fs::File,
    ) -> Result<(), BoxError> {
        let path = root.private_directory().join(PRIVATE_COMMIT_FILE);
        let current = open_child_file(&self.handle, PRIVATE_COMMIT_FILE, &path)?;
        let expected_metadata = commit
            .metadata()
            .map_err(|source| LayoutError::ReadDirectory {
                path: path.clone(),
                source,
            })?;
        let current_metadata = current
            .metadata()
            .map_err(|source| LayoutError::ReadDirectory {
                path: path.clone(),
                source,
            })?;
        if !record_metadata_is_safe(&expected_metadata)
            || !record_metadata_is_safe(&current_metadata)
            || !same_file_identity(&expected_metadata, &current_metadata)
            || !commit_matches(&self.handle, record, &root.private_directory())?
            || !child_path_matches(&self.handle, PRIVATE_COMMIT_FILE, &path, commit)?
        {
            return Err(LayoutError::UnsafeDirectory {
                path,
                reason: "the record commit identity changed".to_string(),
            }
            .into());
        }
        Ok(())
    }

    fn verify_record_binding(
        &self,
        root: &BoxRoot,
        record: &std::fs::File,
    ) -> Result<(), BoxError> {
        self.verify_named_file_binding(
            RECORD_FILE,
            &root.record(),
            record,
            "its identity changed before the record commit finished",
        )
    }

    fn verify_named_file_binding(
        &self,
        name: &str,
        path: &Path,
        expected: &std::fs::File,
        reason: &str,
    ) -> Result<(), BoxError> {
        let current = open_child_file(&self.handle, name, path)?;
        let expected_metadata =
            expected
                .metadata()
                .map_err(|source| LayoutError::ReadDirectory {
                    path: path.to_path_buf(),
                    source,
                })?;
        let current_metadata = current
            .metadata()
            .map_err(|source| LayoutError::ReadDirectory {
                path: path.to_path_buf(),
                source,
            })?;
        if !record_metadata_is_safe(&expected_metadata)
            || !record_metadata_is_safe(&current_metadata)
            || !same_file_identity(&expected_metadata, &current_metadata)
        {
            return Err(LayoutError::UnsafeDirectory {
                path: path.to_path_buf(),
                reason: reason.to_string(),
            }
            .into());
        }
        Ok(())
    }
}

fn commit_matches(
    private: &std::fs::File,
    record: &std::fs::File,
    reported_private: &Path,
) -> Result<bool, BoxError> {
    let path = reported_private.join(PRIVATE_COMMIT_FILE);
    let commit = open_child_file(private, PRIVATE_COMMIT_FILE, &path)?;
    opened_commit_matches(&commit, record, &path)
}

fn opened_commit_matches(
    commit: &std::fs::File,
    record: &std::fs::File,
    path: &Path,
) -> Result<bool, BoxError> {
    let stored = commit_text(commit, path)?;
    Ok(matches!(
        record_identity(record, Path::new(RECORD_FILE))?,
        Ok(identity) if identity.text == stored
    ))
}

fn commit_text(commit: &std::fs::File, path: &Path) -> Result<String, BoxError> {
    let bytes = read_opened_file_bytes(commit, path)?;
    String::from_utf8(bytes).map_err(|_| {
        LayoutError::UnsafeDirectory {
            path: path.to_path_buf(),
            reason: "the record commit is not UTF-8".to_string(),
        }
        .into()
    })
}

fn first_use_contents(
    root: &std::fs::File,
    reported_root: &Path,
    private_created: bool,
) -> Result<bool, BoxError> {
    let entries = directory_entries(root, reported_root)?;
    let only_private = entries
        .iter()
        .all(|entry| private_created && entry == PRIVATE_DIRECTORY);
    Ok(only_private && private_created == entries.iter().any(|entry| entry == PRIVATE_DIRECTORY))
}

fn no_valid_private_record(root: &Path) -> BoxError {
    LayoutError::NotThisBox {
        path: root.to_path_buf(),
        reason: "it is not empty and contains no valid private record".to_string(),
    }
    .into()
}

fn record_identity_mismatch(root: &Path, stored: &str, found: &str) -> BoxError {
    LayoutError::NotThisBox {
        path: root.to_path_buf(),
        reason: format!(
            "its record identity is {}, but the committed record has identity {}. Delete the box \
             directory to start again.",
            stored.trim_end(),
            found.trim_end()
        ),
    }
    .into()
}

/// The identity of the bytes behind `record`, or why they are not a record.
fn record_identity(
    record: &std::fs::File,
    path: &Path,
) -> Result<Result<RecordIdentity, ConfigError>, BoxError> {
    use sha2::{Digest as _, Sha256};

    let bytes = read_opened_file_bytes(record, path)?;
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

fn read_record_file(file: &std::fs::File, path: &Path) -> Result<Record, BoxError> {
    let mut reader = file
        .try_clone()
        .map_err(|source| LayoutError::ReadDirectory {
            path: path.to_path_buf(),
            source,
        })?;
    let mut text = String::new();
    reader
        .seek(std::io::SeekFrom::Start(0))
        .and_then(|_| reader.read_to_string(&mut text).map(|_| ()))
        .map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
    Ok(Record::parse(&text, path)?)
}

fn read_opened_file_bytes(file: &std::fs::File, path: &Path) -> Result<Vec<u8>, BoxError> {
    let mut reader = file
        .try_clone()
        .map_err(|source| LayoutError::ReadDirectory {
            path: path.to_path_buf(),
            source,
        })?;
    let mut bytes = Vec::new();
    reader
        .seek(std::io::SeekFrom::Start(0))
        .and_then(|_| reader.read_to_end(&mut bytes))
        .map_err(|source| LayoutError::ReadDirectory {
            path: path.to_path_buf(),
            source,
        })?;
    Ok(bytes)
}

fn opened_private_file_is_safe(
    private: &std::fs::File,
    file: &std::fs::File,
    reported_private: &Path,
    path: &Path,
) -> Result<bool, BoxError> {
    let metadata = file
        .metadata()
        .map_err(|source| LayoutError::ReadDirectory {
            path: path.to_path_buf(),
            source,
        })?;
    Ok(record_metadata_is_safe(&metadata) && same_mount(private, file, reported_private, path)?)
}

fn child_path_matches(
    private: &std::fs::File,
    name: &str,
    path: &Path,
    expected: &std::fs::File,
) -> Result<bool, BoxError> {
    let current = open_child_file(private, name, path)?;
    let expected_metadata = expected
        .metadata()
        .map_err(|source| LayoutError::ReadDirectory {
            path: path.to_path_buf(),
            source,
        })?;
    let current_metadata = current
        .metadata()
        .map_err(|source| LayoutError::ReadDirectory {
            path: path.to_path_buf(),
            source,
        })?;
    Ok(record_metadata_is_safe(&expected_metadata)
        && record_metadata_is_safe(&current_metadata)
        && same_file_identity(&expected_metadata, &current_metadata))
}

fn same_optional_file_identity(
    left: Option<&std::fs::File>,
    right: Option<&std::fs::File>,
) -> Result<bool, BoxError> {
    match (left, right) {
        (None, None) => Ok(true),
        (Some(left), Some(right)) => Ok(same_file_identity(
            &left
                .metadata()
                .map_err(|source| LayoutError::ReadDirectory {
                    path: PathBuf::from(RECORD_FILE),
                    source,
                })?,
            &right
                .metadata()
                .map_err(|source| LayoutError::ReadDirectory {
                    path: PathBuf::from(RECORD_FILE),
                    source,
                })?,
        )),
        _ => Ok(false),
    }
}
