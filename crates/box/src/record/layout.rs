//! Where one box's files live, organized by what the workload can reach.
//!
//! | Child | Workload access | Holds |
//! |---|---|---|
//! | `bin/` | execute | the Shell aliases, one exec literal each |
//! | `run/` | connect | the broker socket: `box.sock`, for every interpreter |
//! | `trust/` | read | the proxy's public CA certificate |
//! | `private/` | **none** | the record, the policy, the caches, the lock and the live record |
//!
//! Every path a box needs is under its one directory, and so is the lock that proves who owns it.
//! A caller names a [`Folder`], a [`StateFile`] or a method, and gets a path only for a grant or a
//! message: each act goes through the open directory, inside [`BoxRoot::checked_around`]. The two
//! writes of the record check the box between their steps instead.
//!
//! | Module | Holds |
//! |---|---|
//! | [`private_dir`] | an open folder, and every system call on it |
//! | [`commit`] | the record: its two writes, and what an open finds after a crash |
//! | [`image`] | a private copy of an open file |
//! | [`socket`] | a socket bound in an open folder |

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::{File, Permissions};
use std::io::{self, Read as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use crate::error::{BoxError, ConfigError, DaemonError, HistoryFound, Internal, LayoutError};
use crate::paths::{canonical, operator_home_directory};
use crate::run::broker::protocol::BROKER_SOCKET;
use commit::{FirstUse, RECORD_FILE};
use private_dir::{FILE_MODE, Persistence, PrivateDir, is_private_file};
use socket::bind_unix_listener_at;

mod commit;
mod image;
#[cfg(target_os = "linux")]
mod mount;
mod private_dir;
mod socket;

pub(crate) use private_dir::RootLock;
#[cfg(test)]
pub(crate) use private_dir::watched::syncs_on_this_thread;

#[cfg(target_os = "linux")]
pub(crate) fn prepare_mount_inspection() -> io::Result<()> {
    mount::prepare()
}

/// The platform's usable `sun_path`, measured on macOS rather than taken from the docs.
///
/// A caller supplies `box_dir`, so this refusal is the only thing that bounds a socket's path.
pub(crate) const BROKER_SOCKET_PATH_LIMIT: usize = 103;

/// The mode of the box directory and of each folder in it.
const FOLDER_MODE: u32 = 0o700;

/// Everything no profile placeholder names.
pub(crate) const PRIVATE_DIRECTORY: &str = "private";

const TRUST_CERTIFICATE_FILE: &str = "cert.pem";

/// The one file the default target appends to.
const TELEMETRY_FILE: &str = "records.jsonl";

/// The Dogwood database.
const DOGWOOD_DATABASE_FILE: &str = "dogwood.redb";

/// The lock that serializes `configure` against itself and against `start`.
const LOCK_FILE: &str = ".lock";

/// The box's own copy of the alias image, which every alias name in `bin/` links to.
pub(crate) const ALIAS_IMAGE_FILE: &str = ".alias-image";

/// One of a box's folders, by what it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Folder {
    /// The workload's `PATH`, executed; macOS never reads its aliases, and Linux leaves them readable.
    Bin,
    /// Where the trusted process binds its socket.
    Run,
    /// The proxy's public CA certificate, read and never written.
    Trust,
    /// Everything no profile placeholder names.
    Private,
    /// The containment config of the program that starts next.
    Containment,
    /// The verified trampoline image, named by its content digest.
    Trampoline,
    /// Where a local MCP server is started.
    Mcp,
    /// This box's own telemetry.
    Telemetry,
}

impl Folder {
    /// The folder that holds this one, unless the box directory does, and the name in it.
    const fn place(self) -> (Option<Self>, &'static str) {
        match self {
            Self::Bin => (None, "bin"),
            Self::Run => (None, "run"),
            Self::Trust => (None, "trust"),
            Self::Private => (None, PRIVATE_DIRECTORY),
            Self::Containment => (Some(Self::Private), "containment"),
            Self::Trampoline => (Some(Self::Private), "trampoline"),
            Self::Mcp => (Some(Self::Private), "mcp"),
            Self::Telemetry => (Some(Self::Private), "telemetry"),
        }
    }
}

/// A file that Box writes whole: where it is, its mode, and whether a later start reads it.
pub(crate) struct StateFile {
    folder: Folder,
    name: &'static str,
    mode: u32,
    persistence: Persistence,
}

impl StateFile {
    /// The policy text, copied by `configure` rather than referenced.
    pub(crate) const POLICY: Self = Self {
        folder: Folder::Private,
        name: "policy.dw",
        mode: 0o400,
        persistence: Persistence::Durable,
    };

    /// Which installed image the placed aliases were copied from.
    pub(crate) const ALIAS_STAMP: Self = Self {
        folder: Folder::Private,
        name: "alias-image.stamp",
        mode: FILE_MODE,
        persistence: Persistence::Durable,
    };

    /// The process that runs this box, and the port that its workload may reach.
    pub(crate) const LIVE: Self = Self {
        folder: Folder::Private,
        name: "live.json",
        mode: FILE_MODE,
        persistence: Persistence::ThisRun,
    };

    /// What the trampoline reads and verifies by its digest.
    pub(crate) const CONTAINMENT: Self = Self {
        folder: Folder::Containment,
        name: "active.json",
        mode: FILE_MODE,
        persistence: Persistence::Durable,
    };
}

/// One box's directory, held open, and the name of everything in it.
#[derive(Debug, Clone)]
pub(crate) struct BoxRoot {
    /// The directory that the caller selected, in the caller's spelling.
    root: PrivateDir,

    /// Where the box's record stands, with the open `private/` that holds it.
    stage: Stage,

    /// The operator home used for portable policy reporting.
    operator_home: PathBuf,

    /// The box ID, which is empty until a record or the caller settles it.
    name: String,
}

/// Where the record of a box stands.
#[derive(Debug, Clone)]
enum Stage {
    /// The directory was empty when it was opened.
    Fresh,
    /// `private/` is there, and no record is committed.
    FirstUse(FirstUse),
    /// The record is committed, by an earlier run or `by_this_run`.
    Committed {
        private: PrivateDir,
        by_this_run: bool,
    },
}

/// Opening a box, and its identity.
impl BoxRoot {
    /// Open and exclusively lock a caller-created box directory.
    pub(crate) fn lock_directory(path: &Path) -> Result<(Self, RootLock), BoxError> {
        let creating = LayoutError::creating(path);
        let refuse = |reason| Err(LayoutError::unsafe_directory(path, reason));
        let root = PrivateDir::open(path).map_err(|source| match source.raw_os_error() {
            Some(libc::ELOOP | libc::ENOTDIR) => LayoutError::NotADirectory {
                path: path.to_path_buf(),
            }
            .into(),
            _ => creating(source),
        })?;
        if !root.is_owned_by_user().map_err(&creating)? {
            return refuse("it is not owned by the current user");
        }
        if root.mode().map_err(&creating)? & 0o777 != FOLDER_MODE {
            return refuse("its mode is not 0700");
        }
        if !root.is_at_its_path().map_err(&creating)? {
            return refuse("its identity changed while Box opened it");
        }
        let lock = root.lock().map_err(|source| match source.kind() {
            io::ErrorKind::WouldBlock => DaemonError::Busy,
            _ => DaemonError::Lock {
                path: path.to_path_buf(),
                source,
            },
        })?;
        // Under the lock, because it can install the record that a crash left pending.
        let (stage, name) = commit::inspect(&root)?;
        let opened = Self {
            root,
            stage,
            operator_home: canonical(&operator_home_directory()?),
            name,
        };
        if opened.broker_socket().as_os_str().len() > BROKER_SOCKET_PATH_LIMIT {
            return refuse("its broker socket path exceeds the platform limit");
        }
        opened.verify_identity()?;
        Ok((opened, lock))
    }

    /// Read the existing identity, or take `supplied` or a generated one for first use.
    ///
    /// Refuses a `supplied` identity that is malformed or that differs from the stored one.
    pub(crate) fn settle_identity(&mut self, supplied: Option<&str>) -> Result<(), BoxError> {
        if let Some(identity) = supplied
            && !crate::record::config::valid_box_identity(identity)
        {
            return Err(ConfigError::SuppliedIdentity {
                found: identity.to_string(),
            }
            .into());
        }
        self.verify_identity()?;
        if self.name.is_empty() {
            self.name = match supplied {
                Some(identity) => identity.to_string(),
                None => new_box_identity()?,
            };
        }
        match supplied {
            Some(identity) if identity != self.name => Err(ConfigError::IdentityMismatch {
                stored: self.name.clone(),
                supplied: identity.to_string(),
            }
            .into()),
            _ => Ok(()),
        }
    }

    /// Create the Box-owned layout after the caller-owned directory passes contract validation.
    pub(crate) fn initialize(&mut self) -> Result<(), BoxError> {
        self.checked_around(|| {
            for folder in [
                Folder::Bin,
                Folder::Run,
                Folder::Trust,
                Folder::Private,
                Folder::Containment,
                Folder::Trampoline,
                Folder::Mcp,
            ] {
                self.make_folder(folder)?;
            }
            Ok(())
        })
    }

    /// Whether a record is committed.
    pub(crate) fn is_configured(&self) -> bool {
        matches!(self.stage, Stage::Committed { .. })
    }

    /// The box ID, or nothing before it is settled.
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn box_id(&self) -> &str {
        assert!(!self.name.is_empty(), "the box identity must be settled");
        &self.name
    }

    /// The operator home this box was created under, derived from the root rather than read.
    pub(crate) fn operator_home(&self) -> Option<&Path> {
        Some(&self.operator_home)
    }
}

/// Paths, for a grant or a message.
impl BoxRoot {
    /// The box root itself.
    pub(crate) fn root(&self) -> &Path {
        self.root.path()
    }

    fn path_of(&self, folder: Folder) -> PathBuf {
        match folder.place() {
            (None, name) => self.root().join(name),
            (Some(above), name) => self.path_of(above).join(name),
        }
    }

    pub(crate) fn state_path(&self, file: &StateFile) -> PathBuf {
        self.path_of(file.folder).join(file.name)
    }

    /// The workload's `PATH`: execute-only, holding the Shell aliases.
    pub(crate) fn bin_directory(&self) -> PathBuf {
        self.path_of(Folder::Bin)
    }

    /// This box's own alias image, the one inode every alias name in `bin/` links to.
    pub(crate) fn alias_image(&self) -> PathBuf {
        self.bin_directory().join(ALIAS_IMAGE_FILE)
    }

    /// The broker's socket, which the workload connects to and never binds.
    pub(crate) fn broker_socket(&self) -> PathBuf {
        self.path_of(Folder::Run).join(BROKER_SOCKET)
    }

    /// Where the proxy writes its ephemeral CA's public certificate.
    pub(crate) fn trust_directory(&self) -> PathBuf {
        self.path_of(Folder::Trust)
    }

    /// The default file destination: one file per box, appended across runs.
    pub(crate) fn telemetry_file(&self) -> PathBuf {
        self.path_of(Folder::Telemetry).join(TELEMETRY_FILE)
    }

    /// The record `configure` writes: version, name, and the egress bindings.
    pub(crate) fn record(&self) -> PathBuf {
        self.path_of(Folder::Private).join(RECORD_FILE)
    }

    /// The durable Dogwood database.
    pub(crate) fn dogwood_database(&self) -> PathBuf {
        self.path_of(Folder::Private).join(DOGWOOD_DATABASE_FILE)
    }

    /// The lock that one run holds through teardown.
    pub(crate) fn lock(&self) -> PathBuf {
        self.path_of(Folder::Private).join(LOCK_FILE)
    }

    pub(crate) fn mcp_working_directory(&self) -> PathBuf {
        self.path_of(Folder::Mcp)
    }

    /// The cached trampoline image for `digest`.
    pub(crate) fn trampoline_image(&self, digest: &str) -> PathBuf {
        self.path_of(Folder::Trampoline)
            .join(format!("{digest}.bin"))
    }
}

/// Files and folders, by name.
impl BoxRoot {
    /// Write `text` as the whole of `file`, and keep the installed file open.
    pub(crate) fn write(&self, file: &StateFile, text: &str) -> Result<File, BoxError> {
        self.at(file.folder, |folder| {
            folder.replace(file.name, text.as_bytes(), file.mode, file.persistence)
        })?
        .map_err(LayoutError::creating(&self.state_path(file)))
    }

    pub(crate) fn read(&self, file: &StateFile) -> Result<String, BoxError> {
        let text = self.at(file.folder, |folder| folder.read_text(file.name))?;
        text.map_err(|source| {
            ConfigError::Read {
                path: self.state_path(file),
                source,
            }
            .into()
        })
    }

    /// Read the stored policy text, or `None` when the box was configured without
    /// one.
    pub(crate) fn read_policy(&self) -> Result<Option<String>, BoxError> {
        let policy = StateFile::POLICY;
        let text = self.at(policy.folder, |folder| folder.read_text(policy.name))?;
        if_present(text).map_err(|source| {
            ConfigError::PolicyRead {
                path: self.state_path(&policy),
                source,
            }
            .into()
        })
    }

    /// Remove `file`, which can be absent.
    pub(crate) fn remove(&self, file: &StateFile) -> Result<(), BoxError> {
        self.remove_entry(file.folder, file.name)
    }

    fn remove_entry(&self, folder: Folder, name: &str) -> Result<(), BoxError> {
        let removed = self.at(folder, |folder| folder.remove(name))?;
        if_present(removed).map_err(|source| LayoutError::Remove {
            path: self.path_of(folder).join(name),
            source,
        })?;
        Ok(())
    }

    /// Make `folder` when it is absent, and set its mode.
    pub(crate) fn make(&self, folder: Folder) -> Result<(), BoxError> {
        self.checked_around(|| self.make_folder(folder))
    }

    /// Remove every file in `folder` that can be removed.
    pub(crate) fn clear(&self, folder: Folder) -> Result<(), BoxError> {
        self.remove_all_but(folder, &BTreeSet::new())
    }

    /// Remove every file in `folder` that can be removed and that `kept` does not name.
    pub(crate) fn remove_all_but(
        &self,
        folder: Folder,
        kept: &BTreeSet<OsString>,
    ) -> Result<(), BoxError> {
        self.at(folder, |folder| {
            for name in folder.names()? {
                if !kept.contains(&name) {
                    let _ = folder.remove(&name);
                }
            }
            Ok(())
        })?
        .map_err(LayoutError::reading(&self.path_of(folder)))
    }

    /// The bytes of every file in the trust directory, or a refusal when one cannot be read.
    pub(crate) fn read_trust(&self) -> Result<Vec<(PathBuf, Vec<u8>)>, BoxError> {
        let path = self.trust_directory();
        let reading = LayoutError::reading(&path);
        self.checked_around(|| {
            let trust = self.open_folder(Folder::Trust).map_err(&reading)?;
            let names = trust.names().map_err(&reading)?;
            let read = |name: OsString| {
                let mut bytes = Vec::new();
                let path = path.join(&name);
                trust
                    .open_file(&name, libc::O_RDONLY)
                    .and_then(|mut file| file.read_to_end(&mut bytes))
                    .map_err(LayoutError::reading(&path))?;
                Ok((path, bytes))
            };
            names.into_iter().map(read).collect()
        })
    }
}

/// Files that stay open.
impl BoxRoot {
    /// Open this box's ownership lock.
    pub(crate) fn open_lock_file(&self) -> Result<File, BoxError> {
        self.open_own_file(Folder::Private, LOCK_FILE, libc::O_RDWR, "state")
    }

    /// Open the default telemetry file, to append.
    pub(crate) fn open_telemetry_file(&self) -> Result<File, BoxError> {
        let flags = libc::O_WRONLY | libc::O_APPEND;
        self.open_own_file(Folder::Telemetry, TELEMETRY_FILE, flags, "telemetry")
    }

    /// Create the public trust certificate, in place of an earlier one.
    pub(crate) fn open_trust_certificate(&self) -> Result<File, BoxError> {
        self.remove_entry(Folder::Trust, TRUST_CERTIFICATE_FILE)?;
        let flags = libc::O_RDWR | libc::O_EXCL;
        self.open_own_file(Folder::Trust, TRUST_CERTIFICATE_FILE, flags, "certificate")
    }

    /// Open the durable history file.
    ///
    /// Creating it syncs the private directory: the engine syncs the file's contents but not its
    /// name, and a crash that kept the committed record but lost the name would leave a box that
    /// no later start accepts.
    pub(crate) fn open_dogwood_database(&self) -> Result<File, BoxError> {
        let is_new = self.history_length()?.is_none();
        let history = self.open_own_file(
            Folder::Private,
            DOGWOOD_DATABASE_FILE,
            libc::O_RDWR,
            "state",
        )?;
        if is_new {
            let private = self.open_private()?;
            let creating = LayoutError::creating(private.path());
            private.sync().map_err(creating)?;
        }
        Ok(history)
    }

    /// Refuse a box whose record, as committed before this run, and durable history disagree about
    /// whether it has run.
    pub(crate) fn verify_history_matches_record(&self) -> Result<(), BoxError> {
        let committed = matches!(
            self.stage,
            Stage::Committed {
                by_this_run: false,
                ..
            }
        );
        let found = match self.history_length()? {
            None => HistoryFound::Absent,
            Some(0) => HistoryFound::Empty,
            Some(bytes) => HistoryFound::Present { bytes },
        };
        if committed == matches!(found, HistoryFound::Present { .. }) {
            return Ok(());
        }
        Err(Internal::HistoryDisagreesWithRecord {
            committed,
            history: self.dogwood_database(),
            found,
        }
        .into())
    }

    fn history_length(&self) -> Result<Option<u64>, BoxError> {
        let length = self.at(Folder::Private, |private| {
            let history = private.open_file(DOGWOOD_DATABASE_FILE, libc::O_RDONLY)?;
            Ok(history.metadata()?.len())
        })?;
        if_present(length).map_err(LayoutError::reading(&self.dogwood_database()))
    }

    /// Open the directory that holds validated trampoline images.
    pub(crate) fn open_trampoline_cache(&self) -> Result<File, BoxError> {
        let path = self.path_of(Folder::Trampoline);
        let private = self.open_private()?;
        let opened = self.at(Folder::Trampoline, |cache| {
            let is_own = cache.is_owned_by_user()?
                && cache.mode()? == FOLDER_MODE
                && private.shares_mount(cache)?;
            Ok((cache.to_file()?, is_own))
        })?;
        match opened.map_err(LayoutError::creating(&path))? {
            (cache, true) => Ok(cache),
            _ => Err(LayoutError::unsafe_directory(
                &path,
                "it is not one private cache directory",
            )),
        }
    }

    /// Open the local MCP working directory.
    pub(crate) fn open_mcp_working_directory(&self) -> Result<File, BoxError> {
        self.at(Folder::Mcp, PrivateDir::to_file)?
            .map_err(LayoutError::reading(&self.mcp_working_directory()))
    }

    /// Open the file `name`, or create it unless it is there, and refuse one that is not private to
    /// this user; `flags` with `O_EXCL` refuse one that is there.
    fn open_own_file(
        &self,
        folder: Folder,
        name: &str,
        flags: libc::c_int,
        what: &str,
    ) -> Result<File, BoxError> {
        let path = self.path_of(folder).join(name);
        let opened = self.at(folder, |folder| {
            let file = folder.open_file(name, flags | libc::O_CREAT)?;
            file.set_permissions(Permissions::from_mode(FILE_MODE))?;
            let is_own = is_private_file(&file)?;
            Ok((file, is_own))
        })?;
        match opened.map_err(LayoutError::creating(&path))? {
            (file, true) => Ok(file),
            _ => Err(LayoutError::unsafe_directory(
                &path,
                format!("it is not one private {what} inode"),
            )),
        }
    }
}

/// The aliases in `bin/`, and the broker's socket in `run/`.
impl BoxRoot {
    /// Place this box's own copy of the installed alias image `source`, renamed into place so the
    /// name never names a partial file.
    pub(crate) fn install_alias_image(&self, source: &File) -> Result<(), BoxError> {
        self.at(Folder::Bin, |bin| {
            image::place(bin, ALIAS_IMAGE_FILE, source, 0o500)
        })?
        .map_err(LayoutError::creating(&self.alias_image()))
    }

    /// Make the alias `name` a hard link to this box's alias image.
    pub(crate) fn link_alias(&self, name: &str) -> Result<(), BoxError> {
        self.at(Folder::Bin, |bin| bin.link(ALIAS_IMAGE_FILE, name))?
            .map_err(LayoutError::creating(&self.bin_directory().join(name)))
    }

    /// The `(device, inode)` of one name in `bin/`, or `None` when nothing is there.
    pub(crate) fn alias_identity(&self, name: &str) -> Result<Option<(u64, u64)>, BoxError> {
        self.identity(Folder::Bin, name)
    }

    pub(crate) fn has_broker_socket(&self) -> Result<bool, BoxError> {
        Ok(self.identity(Folder::Run, BROKER_SOCKET)?.is_some())
    }

    pub(crate) fn remove_broker_socket(&self) -> Result<(), BoxError> {
        self.remove_entry(Folder::Run, BROKER_SOCKET)
    }

    /// Bind the broker socket in the open `run/`.
    pub(crate) fn bind_broker_listener(&self) -> io::Result<UnixListener> {
        let path = self.path_of(Folder::Run);
        self.checked_around(|| {
            let run = self.open_folder(Folder::Run);
            let run = run.map_err(LayoutError::reading(&path))?;
            Ok(bind_unix_listener_at(&run, OsStr::new(BROKER_SOCKET)))
        })
        .unwrap_or_else(|refusal| Err(io::Error::other(refusal.to_string())))
    }

    fn identity(&self, folder: Folder, name: &str) -> Result<Option<(u64, u64)>, BoxError> {
        let identity = self.at(folder, |folder| {
            let metadata = folder.open_file(name, libc::O_RDONLY)?.metadata()?;
            Ok((metadata.dev(), metadata.ino()))
        })?;
        if_present(identity).map_err(LayoutError::reading(&self.path_of(folder).join(name)))
    }
}

/// The way from a name to an open folder.
impl BoxRoot {
    /// Act in `folder`, opened below the held directory, with the box's identity checked around it.
    ///
    /// The outer error is a refusal of the box, and the inner one the failure of the act.
    fn at<T>(
        &self,
        folder: Folder,
        act: impl FnOnce(&PrivateDir) -> io::Result<T>,
    ) -> Result<io::Result<T>, BoxError> {
        self.checked_around(|| Ok(self.open_folder(folder).and_then(|folder| act(&folder))))
    }

    /// Check the box's identity before `act` and after it; a changed identity wins over its outcome.
    fn checked_around<T>(&self, act: impl FnOnce() -> Result<T, BoxError>) -> Result<T, BoxError> {
        self.verify_identity()?;
        let outcome = act();
        self.verify_identity()?;
        outcome
    }

    /// Refuse when the caller's path no longer leads to the open directory, or `private/` in it is
    /// no longer the open one.
    fn verify_identity(&self) -> Result<(), BoxError> {
        let changed = "its identity changed after Box validated it";
        let refuse = |path, reason| Err(LayoutError::unsafe_directory(path, reason));
        let is_in_place = self.root.is_at_its_path();
        if !is_in_place.map_err(LayoutError::reading(self.root()))? {
            return refuse(self.root(), changed);
        }
        let Some(private) = self.private() else {
            return Ok(());
        };
        let path = private.path();
        let current = self.root.open_folder(PRIVATE_DIRECTORY);
        let current = current.map_err(LayoutError::creating(path))?;
        let reading = LayoutError::reading(path);
        let is_known_mode = matches!(
            private.mode().map_err(&reading)?,
            FOLDER_MODE | commit::FIRST_USE_PRIVATE_MODE
        );
        if !is_known_mode
            || !private.is_owned_by_user().map_err(&reading)?
            || !private.is_same_folder(&current).map_err(&reading)?
        {
            return refuse(path, changed);
        }
        if !self.root.shares_mount(&current).map_err(&reading)? {
            return refuse(path, "it crosses a mount boundary");
        }
        Ok(())
    }

    /// The open `private/`, once it exists.
    fn private(&self) -> Option<&PrivateDir> {
        match &self.stage {
            Stage::Fresh => None,
            Stage::FirstUse(first_use) => Some(&first_use.private),
            Stage::Committed { private, .. } => Some(private),
        }
    }

    fn open_private(&self) -> Result<&PrivateDir, BoxError> {
        self.private().ok_or_else(|| {
            let path = self.path_of(Folder::Private);
            LayoutError::unsafe_directory(&path, "the private directory is not open")
        })
    }

    fn open_folder(&self, folder: Folder) -> io::Result<PrivateDir> {
        match (folder, self.private()) {
            (Folder::Private, Some(private)) => Ok(private.clone()),
            _ => self.open_above(folder)?.open_folder(folder.place().1),
        }
    }

    fn open_above(&self, folder: Folder) -> io::Result<PrivateDir> {
        match folder.place().0 {
            None => Ok(self.root.clone()),
            Some(above) => self.open_folder(above),
        }
    }

    fn make_folder(&self, folder: Folder) -> Result<(), BoxError> {
        if folder == Folder::Private && self.private().is_some() {
            // Held open already: when its name is free again, a new one would be another box's.
            return Ok(());
        }
        let path = self.path_of(folder);
        let creating = LayoutError::creating(&path);
        let name = folder.place().1;
        let above = self.open_above(folder).map_err(&creating)?;
        let made = match above.make_folder(name, FOLDER_MODE) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => above.open_folder(name),
            made => made,
        }
        .map_err(&creating)?;
        if !made
            .is_owned_by_user()
            .map_err(LayoutError::reading(&path))?
        {
            return Err(LayoutError::unsafe_directory(
                &path,
                "it is not a private directory owned by the current user",
            ));
        }
        made.set_mode(FOLDER_MODE).map_err(creating)
    }
}

/// `None` in place of the error for a file that is not there.
fn if_present<T>(outcome: io::Result<T>) -> io::Result<Option<T>> {
    match outcome {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        outcome => outcome.map(Some),
    }
}

fn new_box_identity() -> Result<String, BoxError> {
    let source = Path::new("/dev/urandom");
    let mut bytes = [0_u8; 8];
    File::open(source)
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(LayoutError::creating(source))?;
    Ok(format!("box-{:016x}", u64::from_be_bytes(bytes)))
}

/// Create a caller-selected box directory that does not exist yet, at mode 0700, when its parent
/// does. An existing directory is left for [`BoxRoot::lock_directory`] to judge.
pub(crate) fn create_box_directory_if_absent(path: &Path) -> Result<(), BoxError> {
    if std::fs::symlink_metadata(path).is_ok() {
        return Ok(());
    }
    let creating = LayoutError::creating(path);
    if !path.parent().is_some_and(Path::is_dir) {
        return Err(creating(io::Error::new(
            io::ErrorKind::NotFound,
            "the box directory's parent does not exist; create it, because Box creates no \
             directory above the one `box_dir` names",
        )));
    }
    match std::fs::DirBuilder::new().mode(FOLDER_MODE).create(path) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        // The umask can take bits from the mode of a create.
        made => made
            .and_then(|()| PrivateDir::open(path)?.set_mode(FOLDER_MODE))
            .map_err(creating),
    }
}

/// Boxes for tests, here and in other modules.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    impl BoxRoot {
        /// Open a box as a run does, and let its lock go.
        pub(crate) fn open_directory(path: &Path) -> Result<Self, BoxError> {
            Ok(Self::lock_directory(path)?.0)
        }

        /// Create a box at `root` with every folder and no record.
        pub(crate) fn create_at(root: PathBuf, name: &str) -> Result<Self, BoxError> {
            create_box_directory_if_absent(&root)?;
            // Not opened as a run does, which refuses a path as long as some of these are.
            let mut layout = Self {
                root: PrivateDir::open(&root).map_err(LayoutError::creating(&root))?,
                stage: Stage::Fresh,
                operator_home: canonical(&operator_home_directory()?),
                name: name.to_string(),
            };
            layout.initialize()?;
            let private = layout.open_folder(Folder::Private);
            layout.stage = Stage::FirstUse(FirstUse {
                private: private.map_err(LayoutError::creating(&root))?,
                record: None,
            });
            Ok(layout)
        }
    }

    /// Create a box beside `operator_home`, as a caller-supplied `box_dir` would be.
    pub(crate) fn box_root(operator_home: &Path, name: &str) -> BoxRoot {
        crate::test_support::with_operator_home(operator_home, || {
            let parent = operator_home.join("boxes");
            std::fs::create_dir_all(&parent).expect("create the box directory's parent");
            let parent = parent.canonicalize().expect("canonicalize the parent");
            BoxRoot::create_at(parent.join(name), name).expect("create the box root")
        })
    }
}

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::io::{Seek as _, Write as _};
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    use super::commit::{PENDING_RECORD_FILE, PRIVATE_COMMIT_FILE};
    use super::image::ALIAS_IMAGE_PENDING_FILE;
    use super::private_dir::{watched::step_in_after, with_directory_enumeration_lock};
    use super::*;
    use crate::record::config::Record;
    use crate::run::broker::protocol::SHELL_ALIAS_NAMES;
    use as_written::*;

    /// The inner calls of the swap and race tests, by the names those tests were written with, so
    /// that a change of the code under them never changes them.
    mod as_written {
        use std::ffi::CStr;

        use super::*;

        pub(super) const POLICY_FILE: &str = StateFile::POLICY.name;
        pub(super) const RUN_DIRECTORY: &str = Folder::Run.place().1;
        pub(super) const TRAMPOLINE_DIRECTORY: &str = Folder::Trampoline.place().1;

        impl BoxRoot {
            pub(super) fn open_directory_inner_with(
                path: &Path,
                _exclusive: bool,
                before_open: impl FnOnce(),
            ) -> Result<(Self, RootLock), BoxError> {
                before_open();
                Self::lock_directory(path)
            }

            pub(super) fn policy(&self) -> PathBuf {
                self.state_path(&StateFile::POLICY)
            }

            pub(super) fn live_record(&self) -> PathBuf {
                self.state_path(&StateFile::LIVE)
            }

            pub(super) fn private_directory(&self) -> PathBuf {
                self.path_of(Folder::Private)
            }

            pub(super) fn write_private_file(
                &self,
                path: &Path,
                contents: &str,
                mode: u32,
            ) -> Result<File, BoxError> {
                assert_eq!((path, mode), (&*self.policy(), StateFile::POLICY.mode));
                self.write(&StateFile::POLICY, contents)
            }
        }

        pub(super) fn open_directory_without_following(path: &Path) -> io::Result<PrivateDir> {
            PrivateDir::open(path)
        }

        pub(super) fn directory_entries(
            folder: &PrivateDir,
            _reported: &Path,
        ) -> io::Result<Vec<OsString>> {
            folder.names()
        }

        pub(super) fn create_child_file(
            parent: &File,
            name: &str,
            _reported: &Path,
            mode: u32,
        ) -> io::Result<File> {
            let flags = libc::O_RDWR | libc::O_CREAT | libc::O_EXCL;
            PrivateDir::over(parent.try_clone()?, PathBuf::new()).open_at_mode(name, flags, mode)
        }

        pub(super) fn copy_image(
            source: &File,
            parent: &File,
            name: &CStr,
            mode: u32,
        ) -> io::Result<()> {
            let parent = PrivateDir::over(parent.try_clone()?, PathBuf::new());
            image::copy(source, &parent, name.to_str().expect("a UTF-8 name"), mode)
        }

        #[cfg(target_os = "linux")]
        pub(super) fn same_mount(
            left: &File,
            right: &File,
            _left_path: &Path,
            _right_path: &Path,
        ) -> io::Result<bool> {
            private_dir::same_mount(left, right)
        }

        #[cfg(target_os = "linux")]
        pub(super) fn mount_id(file: &File, _reported: &Path) -> io::Result<u64> {
            mount::identity(file)
        }
    }

    fn valid_record(layout: &BoxRoot) -> String {
        valid_record_at(
            layout.root(),
            layout
                .operator_home()
                .expect("the test layout has an operator home"),
            "box-0123456789abcdef",
        )
    }

    fn valid_record_at(root: &Path, _workspace: &Path, box_id: &str) -> String {
        format!(
            "version = {}\n\
             box_id = {:?}\n\
             box_dir = {:?}\n\
             name = \"codex\"\n",
            crate::record::config::RECORD_VERSION,
            box_id,
            root.display().to_string()
        )
    }

    /// Create a box root beside a fixture operator home, as a caller-supplied `box_dir` is.
    ///
    /// The parent is canonicalized before the root is joined onto it, so every derived path
    /// inherits the canonical spelling without the root having to exist yet. On macOS a temporary
    /// directory is reached through a symlink into `/private`, and a grant that disagrees with
    /// what the kernel checks has broken this suite before.
    fn layout(name: &str) -> (BoxRoot, tempfile::TempDir) {
        let operator_home = tempfile::tempdir().unwrap();
        let layout =
            with_operator_home(operator_home.path(), || boxes_parent(operator_home.path()))
                .join(name);
        let layout =
            with_operator_home(operator_home.path(), || BoxRoot::create_at(layout, name)).unwrap();
        (layout, operator_home)
    }

    /// A canonical parent for one caller-selected box directory, created beside `operator_home`.
    fn boxes_parent(operator_home: &Path) -> PathBuf {
        let parent = operator_home.join("boxes");
        std::fs::create_dir_all(&parent).expect("the box directory's parent");
        parent.canonicalize().expect("canonicalize the parent")
    }

    /// Run `body` with `HOME` pointed at `home`.
    fn with_operator_home<T>(home: &Path, body: impl FnOnce() -> T) -> T {
        crate::test_support::with_operator_home(home, body)
    }

    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;
        path.metadata().unwrap().permissions().mode() & 0o777
    }

    fn children(path: &Path) -> Vec<String> {
        let mut entries: Vec<_> = std::fs::read_dir(path)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        entries.sort();
        entries
    }

    fn record_for(layout: &BoxRoot) -> Record {
        let mut record =
            Record::parse(&valid_record(layout), &layout.record()).expect("valid record");
        record.box_id = layout.box_id().to_string();
        record
    }

    fn write_partial_record(private: &Path, contents: &str) {
        use std::os::unix::fs::PermissionsExt as _;

        let path = private.join(RECORD_FILE);
        std::fs::write(&path, contents).expect("interrupted record");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .expect("record mode");
    }

    #[test]
    fn an_interrupted_first_record_write_leaves_the_directory_recoverable() {
        use std::os::unix::fs::PermissionsExt as _;

        for partial in [false, true] {
            let operator_home = tempfile::tempdir().expect("operator home");
            let parent = tempfile::tempdir().expect("box parent");
            let root = parent.path().join("box");
            std::fs::create_dir(&root).expect("caller-owned box directory");
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
                .expect("private root mode");
            let private = root.join(PRIVATE_DIRECTORY);
            std::fs::create_dir(&private).expect("interrupted private directory");
            std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o1700))
                .expect("private state mode");
            if partial {
                write_partial_record(&private, "version =");
            }

            let mut opened = with_operator_home(operator_home.path(), || {
                BoxRoot::open_directory(&root).expect("interrupted first use recovers")
            });
            assert_eq!(
                children(&root),
                ["private"],
                "opening an interrupted first use must not mutate it"
            );
            assert_eq!(
                children(&private),
                if partial {
                    vec![RECORD_FILE.to_string()]
                } else {
                    Vec::new()
                },
                "opening must retain the exact interrupted record state"
            );
            opened
                .settle_identity(None)
                .expect("the recovered directory receives an identity");
            let record = record_for(&opened);
            opened
                .initialize_first_use(&record)
                .expect("the retry commits a record and initializes the layout");
            assert_eq!(
                private.metadata().unwrap().permissions().mode() & 0o7777,
                0o700
            );
            assert_eq!(
                Record::parse(
                    &std::fs::read_to_string(private.join(RECORD_FILE)).expect("completed record"),
                    &private.join(RECORD_FILE)
                )
                .expect("record parses")
                .box_id,
                opened.box_id()
            );

            let reopened = with_operator_home(operator_home.path(), || {
                BoxRoot::open_directory(&root).expect("the completed retry reopens")
            });
            assert_eq!(reopened.box_id(), opened.box_id());
        }
    }

    #[test]
    fn an_interrupted_record_does_not_commit_its_identity() {
        use std::os::unix::fs::PermissionsExt as _;

        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let root = parent.path().join("box");
        std::fs::create_dir(&root).expect("caller-owned box directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("private root mode");
        let private = root.join(PRIVATE_DIRECTORY);
        std::fs::create_dir(&private).expect("interrupted private directory");
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o1700))
            .expect("interrupted private mode");
        let expected = "box-1111111111111111";
        write_partial_record(
            &private,
            &valid_record_at(&root, operator_home.path(), expected),
        );

        let mut opened = with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&root).expect("completed first record opens")
        });
        assert!(!opened.is_configured());
        opened
            .settle_identity(None)
            .expect("the retry receives an uncommitted identity");
        assert_ne!(opened.box_id(), expected);
        let retried = opened.box_id().to_string();
        let record = record_for(&opened);
        opened
            .initialize_first_use(&record)
            .expect("first-use completion succeeds");

        assert!(opened.is_configured());
        assert_eq!(children(&root), ["bin", "private", "run", "trust"]);
        let reopened = with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&root).expect("completed box reopens")
        });
        assert_eq!(reopened.box_id(), retried);
    }

    #[test]
    fn a_crash_after_mode_change_does_not_commit_the_record() {
        use std::os::unix::fs::PermissionsExt as _;

        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let root = parent.path().join("box");
        let private = root.join(PRIVATE_DIRECTORY);
        std::fs::create_dir(&root).expect("caller-owned box directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("private root mode");
        std::fs::create_dir(&private).expect("private directory");
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700))
            .expect("configured-looking mode");
        let uncommitted = "box-2222222222222222";
        write_partial_record(
            &private,
            &valid_record_at(&root, operator_home.path(), uncommitted),
        );

        let mut opened = with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&root).expect("the uncommitted state reopens")
        });
        assert!(!opened.is_configured());
        opened
            .settle_identity(None)
            .expect("the retry receives a new identity");
        assert_ne!(opened.box_id(), uncommitted);
    }

    #[test]
    fn a_crash_during_commit_staging_leaves_first_use_recoverable() {
        use std::os::unix::fs::PermissionsExt as _;

        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let root = parent.path().join("box");
        let private = root.join(PRIVATE_DIRECTORY);
        std::fs::create_dir(&root).expect("caller-owned box directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("private root mode");
        std::fs::create_dir(&private).expect("private directory");
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700))
            .expect("configured-looking mode");
        write_partial_record(
            &private,
            &valid_record_at(&root, operator_home.path(), "box-2222222222222222"),
        );
        std::fs::write(private.join(".configured.123.0.tmp"), "partial")
            .expect("partial commit staging");

        let mut opened = with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&root).expect("the staged commit reopens")
        });
        assert!(!opened.is_configured());
        opened
            .settle_identity(None)
            .expect("the retry receives a new identity");
        let record = record_for(&opened);
        opened
            .initialize_first_use(&record)
            .expect("the retry commits the record");

        let reopened = with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&root).expect("the completed retry reopens")
        });
        assert_eq!(reopened.box_id(), opened.box_id());
    }

    #[test]
    fn a_record_replaced_during_commit_is_refused_when_reopened() {
        use std::os::unix::fs::PermissionsExt as _;

        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let root = parent.path().join("box");
        std::fs::create_dir(&root).expect("caller-owned box directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("private root mode");

        let mut opened = with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&root).expect("empty first use opens")
        });
        opened.settle_identity(None).expect("box identity");
        let record = record_for(&opened);
        let private = opened
            .create_first_use_private()
            .expect("first-use private directory");
        let written = private
            .write_record(&opened, &record.to_toml().expect("record text"))
            .expect("record write");
        let record_path = opened.record();
        let replacement = valid_record_at(&root, operator_home.path(), "box-ffffffffffffffff");
        private
            .finish_with(&opened, &written, || {
                std::fs::remove_file(&record_path).expect("unlink opened record");
                write_partial_record(&opened.private_directory(), &replacement);
            })
            .expect_err("the replacement record must not be sealed");

        assert_eq!(
            opened
                .private_directory()
                .metadata()
                .expect("private metadata")
                .permissions()
                .mode()
                & 0o7777,
            0o700
        );
        let mut retained = written.as_ref();
        retained
            .seek(std::io::SeekFrom::Start(0))
            .expect("retained record seeks");
        let mut retained_text = String::new();
        retained
            .read_to_string(&mut retained_text)
            .expect("retained record reads");
        assert_eq!(retained_text, record.to_toml().expect("record text"));
        assert_eq!(
            std::fs::read_to_string(&record_path).expect("replacement remains"),
            replacement
        );
        let box_id = opened.box_id().to_string();
        drop(opened);
        let error = with_operator_home(operator_home.path(), || BoxRoot::open_directory(&root))
            .expect_err("a record swapped under the marker must be refused");
        let message = error.to_string();
        assert!(
            message.contains(&format!(
                "its record identity is {box_id} sha256:{}, but the committed record has \
                 identity box-ffffffffffffffff sha256:{}.",
                sha256_hex(retained_text.as_bytes()),
                sha256_hex(replacement.as_bytes())
            )),
            "the refusal must name the sealed identity and the replacement: {message}"
        );
        assert_eq!(
            std::fs::read_to_string(&record_path).expect("the replacement remains"),
            replacement,
            "the refusal must not re-initialize the replacement"
        );
    }

    /// A box directory after its first use, with the operator home and parent that hold it.
    fn first_used_box() -> (tempfile::TempDir, tempfile::TempDir, BoxRoot) {
        use std::os::unix::fs::PermissionsExt as _;

        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let root = parent.path().join("box");
        std::fs::create_dir(&root).expect("caller-owned box directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("private root mode");
        let mut opened = with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&root).expect("empty box opens")
        });
        opened.settle_identity(None).expect("box identity");
        let record = record_for(&opened);
        opened
            .initialize_first_use(&record)
            .expect("first use completes");
        (operator_home, parent, opened)
    }

    #[test]
    fn every_disk_sync_in_the_layout_goes_through_the_counted_helper() {
        let direct = concat!(".sync", "_all(");
        let sources = [
            include_str!("layout.rs"),
            include_str!("layout/commit.rs"),
            include_str!("layout/image.rs"),
            include_str!("layout/private_dir.rs"),
            include_str!("layout/socket.rs"),
        ];
        assert_eq!(
            sources.concat().matches(direct).count(),
            1,
            "only `sync` may call it, so the sync-count tests see every sync"
        );
    }

    /// A power cut must not keep the marker and lose the record that it names.
    #[test]
    fn a_first_use_syncs_the_record_and_its_marker() {
        let home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let root = parent.path().join("box");
        create_box_directory_if_absent(&root).expect("an empty box directory");
        let mut opened = with_operator_home(home.path(), || BoxRoot::open_directory(&root))
            .expect("the empty box opens");
        opened.settle_identity(None).expect("box identity");
        let record = record_for(&opened);

        let before = syncs_on_this_thread();
        opened
            .initialize_first_use(&record)
            .expect("first use completes");
        assert_eq!(
            syncs_on_this_thread() - before,
            3,
            "the record, the marker, and the marker's name"
        );
    }

    #[test]
    fn creating_the_history_file_makes_its_name_durable() {
        let (_home, _parent, opened) = first_used_box();

        let before = syncs_on_this_thread();
        drop(
            opened
                .open_dogwood_database()
                .expect("the history file is created"),
        );
        assert_eq!(
            syncs_on_this_thread() - before,
            1,
            "the private directory is synced once the new history file is named in it"
        );
        assert!(opened.dogwood_database().is_file());

        let before = syncs_on_this_thread();
        drop(
            opened
                .open_dogwood_database()
                .expect("the history file reopens"),
        );
        assert_eq!(
            syncs_on_this_thread() - before,
            0,
            "an existing name is already durable"
        );
    }

    #[test]
    fn a_this_run_file_is_installed_without_a_disk_sync() {
        let (_home, _parent, opened) = first_used_box();
        let path = opened.state_path(&StateFile::LIVE);

        let before = syncs_on_this_thread();
        opened
            .write(&StateFile::LIVE, "this run")
            .expect("the file is written");
        assert_eq!(syncs_on_this_thread() - before, 0, "nothing is synced");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "this run");
        assert_eq!(mode(&path), 0o600);

        let before = syncs_on_this_thread();
        opened
            .write(&StateFile::ALIAS_STAMP, "durable")
            .expect("the other file is written");
        assert_eq!(
            syncs_on_this_thread() - before,
            1,
            "a file that a later start reads is synced, so the count sees this path"
        );
    }

    #[test]
    fn an_alias_image_is_synced_once_after_its_mode_is_set() {
        let (_home, parent, opened) = first_used_box();
        let source_path = parent.path().join("installed-image");
        std::fs::write(&source_path, vec![7_u8; 200 * 1024]).expect("installed image");
        let source = std::fs::File::open(&source_path).expect("installed image opens");
        let image = opened.alias_image();

        let before = syncs_on_this_thread();
        opened
            .install_alias_image(&source)
            .expect("the image is placed");
        assert_eq!(syncs_on_this_thread() - before, 1, "one sync per image");
        assert_eq!(std::fs::read(&image).unwrap(), vec![7_u8; 200 * 1024]);
        assert_eq!(mode(&image), 0o500);
    }

    #[test]
    fn a_refreshed_record_leaves_its_install_rename_to_recovery() {
        let (_home, _parent, opened) = first_used_box();
        let mut updated = record_for(&opened);
        updated.name = "refreshed".to_string();
        let updated_text = updated.to_toml().expect("updated record");

        let before = syncs_on_this_thread();
        opened
            .write_committed_record(&updated_text)
            .expect("the record is replaced");
        assert_eq!(
            syncs_on_this_thread() - before,
            4,
            "the pending record, its name, the marker, and its name; not the install rename, \
             which `a_crash_after_refresh_commit_completes_the_record_install_on_open` recovers"
        );
        assert_eq!(
            opened.read_record().expect("the record reads").name,
            "refreshed"
        );
        assert!(
            !opened
                .private_directory()
                .join(PENDING_RECORD_FILE)
                .exists()
        );
    }

    #[test]
    fn a_crash_before_the_refresh_marker_leaves_the_previous_record_in_force() {
        use std::os::unix::fs::PermissionsExt as _;

        let (home, _parent, opened) = first_used_box();
        let previous = record_for(&opened);
        let mut refreshed = previous.clone();
        refreshed.name = "refreshed".to_string();
        let private = opened.private_directory();
        let marker = std::fs::read_to_string(private.join(PRIVATE_COMMIT_FILE)).expect("marker");
        let pending = private.join(PENDING_RECORD_FILE);
        std::fs::write(&pending, refreshed.to_toml().expect("refreshed record"))
            .expect("the staged pending record");
        std::fs::set_permissions(&pending, std::fs::Permissions::from_mode(0o600))
            .expect("pending mode");
        let root = opened.root().to_path_buf();
        drop(opened);

        let reopened = with_operator_home(home.path(), || BoxRoot::open_directory(&root))
            .expect("the box opens on its previous record");
        assert_eq!(reopened.read_record().expect("the record reads"), previous);
        assert_eq!(
            std::fs::read_to_string(private.join(PRIVATE_COMMIT_FILE)).expect("marker"),
            marker,
            "the marker still names the previous record"
        );
    }

    #[test]
    fn a_crash_after_refresh_commit_completes_the_record_install_on_open() {
        use std::os::unix::fs::PermissionsExt as _;

        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let root = parent.path().join("box");
        std::fs::create_dir(&root).expect("caller-owned box directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("private root mode");

        let mut opened = with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&root).expect("empty box opens")
        });
        opened.settle_identity(None).expect("box identity");
        let initial = record_for(&opened);
        opened
            .initialize_first_use(&initial)
            .expect("first use completes");
        let mut updated = initial;
        updated.agent = Some(crate::record::config::process::ProcessSpec {
            file_watching: false,
            mach: Default::default(),
            native_filesystem_policy: None,
            command: vec!["/bin/sh".to_string()],
            workspace: None,
            env: std::collections::BTreeMap::from([("REFRESHED".to_string(), "yes".to_string())]),
            filesystem: Default::default(),
            network: None,
            grammar: None,
            ingress: Vec::new(),
        });
        let updated_text = updated.to_toml().expect("updated record");

        let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            opened
                .write_committed_record_with(&updated_text, || panic!("simulated crash"))
                .expect("the simulated crash interrupts the write");
        }));
        assert!(interrupted.is_err());
        assert!(
            opened
                .private_directory()
                .join(PENDING_RECORD_FILE)
                .is_file()
        );
        drop(opened);

        let reopened = with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&root).expect("the committed refresh recovers")
        });
        assert!(reopened.is_configured());
        assert_eq!(
            reopened
                .read_record()
                .expect("the recovered record reads")
                .agent
                .expect("the refreshed agent")
                .env
                .get("REFRESHED")
                .map(String::as_str),
            Some("yes")
        );
        assert!(
            !reopened
                .private_directory()
                .join(PENDING_RECORD_FILE)
                .exists()
        );
    }

    /// The three acts that write a record or the folders beside it.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Write {
        FirstUse,
        Refresh,
        Folders,
    }

    impl Write {
        const ALL: [Self; 3] = [Self::FirstUse, Self::Refresh, Self::Folders];

        /// An open box in which this write comes next, below `parent`; a stored one is named `old`.
        fn next_in(self, home: &Path, parent: &Path) -> BoxRoot {
            let root = parent.join("box");
            create_box_directory_if_absent(&root).expect("an empty box directory");
            let mut opened = Self::open(home, &root);
            if self != Self::FirstUse {
                let old = Self::record(&opened, "old");
                opened.initialize_first_use(&old).expect("first use");
            }
            opened
        }

        fn open(home: &Path, root: &Path) -> BoxRoot {
            with_operator_home(home, || {
                let mut opened = BoxRoot::open_directory(root).expect("the box opens");
                opened
                    .settle_identity(Some("box-0123456789abcdef"))
                    .expect("its identity");
                opened
            })
        }

        fn record(opened: &BoxRoot, name: &str) -> Record {
            let mut record = record_for(opened);
            record.name = name.to_string();
            record
        }

        /// Do it, with the record named `new`.
        fn run(self, opened: &mut BoxRoot) -> Result<(), BoxError> {
            let new = Self::record(opened, "new");
            match self {
                Self::FirstUse => opened.initialize_first_use(&new),
                Self::Refresh => opened.write_committed_record(&new.to_toml()?),
                Self::Folders => opened.initialize(),
            }
        }
    }

    /// **A process can stop before any change that a write of the record makes**, and the next open
    /// finds the record from before it or the record from after it, whole.
    #[test]
    fn a_write_of_the_record_can_stop_before_each_change_of_the_disk() {
        let home = tempfile::tempdir().expect("operator home");
        // The changes up to the rename that installs the marker, as `commit` lists them.
        for (write, uncommitted) in [(Write::FirstUse, 6), (Write::Refresh, 4)] {
            for changes in 0.. {
                let parent = tempfile::tempdir().expect("box parent");
                let mut opened = write.next_in(home.path(), parent.path());
                let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let stop = || panic!("the process stops here");
                    step_in_after(changes, stop, || write.run(&mut opened).expect("the write"));
                }));
                drop(opened);

                let mut opened = Write::open(home.path(), &parent.path().join("box"));
                let found = opened
                    .is_configured()
                    .then(|| opened.read_record().expect("a whole record").name);
                let expected = match write {
                    _ if changes >= uncommitted => Some("new"),
                    Write::FirstUse => None,
                    _ => Some("old"),
                };
                assert_eq!(found.as_deref(), expected, "{write:?} after {changes}");
                // The next run goes on from there.
                if opened.is_configured() {
                    opened.initialize().expect("the folders");
                } else {
                    write.run(&mut opened).expect("the retry");
                }
                if stopped.is_ok() {
                    break;
                }
            }
        }
    }

    /// **When the box directory or its `private/` is moved away before any change of a write**, what
    /// is in its place gets nothing from Box, and nothing appears where nothing is.
    #[test]
    fn a_swap_before_each_change_of_the_disk_gives_the_replacement_nothing() {
        let home = tempfile::tempdir().expect("operator home");
        for write in Write::ALL {
            for (place, is_replaced) in [
                ("box", true),
                ("box", false),
                ("box/private", true),
                ("box/private", false),
            ] {
                for changes in 0.. {
                    let parent = tempfile::tempdir().expect("box parent");
                    let mut opened = write.next_in(home.path(), parent.path());
                    let (place, moved) = (parent.path().join(place), parent.path().join("moved"));
                    let swapped = place.clone();
                    let swap = move || {
                        // Before the first change of a first use there is no `private/`.
                        let _ = std::fs::rename(&swapped, &moved);
                        if is_replaced {
                            create_box_directory_if_absent(&swapped).expect("the replacement");
                        }
                    };
                    let mut outcome = Ok(());
                    let is_swapped =
                        step_in_after(changes, swap, || outcome = write.run(&mut opened));
                    if !is_swapped {
                        break;
                    }

                    let what = format!("{write:?}, {} after {changes}", place.display());
                    if !parent.path().join("moved").exists() {
                        continue;
                    }
                    if is_replaced {
                        assert_eq!(children(&place), Vec::<String>::new(), "{what}");
                    } else {
                        assert!(!place.exists(), "{what}");
                    }
                    // A refresh can end before the next act sees the swap.
                    assert!(outcome.is_err() || write == Write::Refresh, "{what}");
                }
            }
        }
    }

    /// **A name is one entry of the open folder**, so no act leaves the folder by the name it gets.
    #[test]
    fn no_name_leads_out_of_an_open_folder() {
        let parent = tempfile::tempdir().expect("the folder above");
        let beside = parent.path().join("beside");
        std::fs::write(&beside, "kept").expect("a file beside the folder");
        std::fs::create_dir(parent.path().join("folder")).expect("the folder");
        let folder = PrivateDir::open(&parent.path().join("folder")).expect("the open folder");
        std::fs::write(folder.path().join("own"), "own").expect("a file in it");

        for name in [
            "",
            ".",
            "..",
            "../beside",
            "../new",
            "./own",
            "own/",
            "/etc/hosts",
            "own\0",
        ] {
            let create = libc::O_RDWR | libc::O_CREAT;
            for refused in [
                folder.open_file(name, create).map(drop),
                folder.make_folder(name, FOLDER_MODE).map(drop),
                folder
                    .replace(name, b"new", FILE_MODE, Persistence::ThisRun)
                    .map(drop),
                folder.rename(name, "to"),
                folder.rename("own", name),
                folder.link(name, "to"),
                folder.link("own", name),
                folder.remove(name),
            ] {
                let error = refused.expect_err(name);
                assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{name:?}");
            }
        }
        assert_eq!(children(parent.path()), ["beside", "folder"]);
        assert_eq!(std::fs::read_to_string(&beside).expect("the file"), "kept");
        assert_eq!(children(folder.path()), ["own"]);
    }

    #[test]
    fn unrecognized_private_content_is_not_removed_as_interrupted_state() {
        use std::os::unix::fs::PermissionsExt as _;

        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let root = parent.path().join("box");
        std::fs::create_dir(&root).expect("caller-owned box directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("private root mode");
        let private = root.join(PRIVATE_DIRECTORY);
        std::fs::create_dir(&private).expect("private directory");
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o1700))
            .expect("interrupted private mode");
        std::fs::write(private.join("operator-data"), "keep").expect("unrecognized content");

        let error = with_operator_home(operator_home.path(), || BoxRoot::open_directory(&root))
            .expect_err("unrecognized content must be refused");
        assert!(
            error
                .to_string()
                .contains("contains no valid private record"),
            "{error}"
        );
        assert_eq!(
            std::fs::read_to_string(private.join("operator-data")).expect("content remains"),
            "keep"
        );
    }

    #[test]
    fn a_hard_linked_authority_source_is_not_rewritten_as_a_partial_record() {
        use std::os::unix::fs::PermissionsExt as _;

        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let root = parent.path().join("box");
        let authority = parent.path().join("box.toml");
        std::fs::write(&authority, "authority").expect("authority source");
        std::fs::set_permissions(&authority, std::fs::Permissions::from_mode(0o600))
            .expect("authority mode");
        std::fs::create_dir(&root).expect("caller-owned box directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("private root mode");
        let private = root.join(PRIVATE_DIRECTORY);
        std::fs::create_dir(&private).expect("private directory");
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o1700))
            .expect("interrupted private mode");
        std::fs::hard_link(&authority, private.join(RECORD_FILE)).expect("hard-linked authority");

        with_operator_home(operator_home.path(), || BoxRoot::open_directory(&root))
            .expect_err("the hard-linked authority must be refused");
        assert_eq!(
            std::fs::read_to_string(authority).expect("authority remains"),
            "authority"
        );
    }

    #[test]
    fn an_established_record_symlink_is_refused_without_following_it() {
        use std::os::unix::fs::PermissionsExt as _;

        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let root = parent.path().join("box");
        let authority = parent.path().join("record.toml");
        std::fs::write(
            &authority,
            valid_record_at(&root, operator_home.path(), "box-2222222222222222"),
        )
        .expect("record source");
        std::fs::create_dir(&root).expect("caller-owned box directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("private root mode");
        let private = root.join(PRIVATE_DIRECTORY);
        std::fs::create_dir(&private).expect("private directory");
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700))
            .expect("configured private mode");
        std::os::unix::fs::symlink(&authority, private.join(RECORD_FILE)).expect("record symlink");

        with_operator_home(operator_home.path(), || BoxRoot::open_directory(&root))
            .expect_err("the record symlink must be refused");
        assert!(authority.exists());
    }

    #[test]
    fn an_established_record_hard_link_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;

        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let root = parent.path().join("box");
        let authority = parent.path().join("record.toml");
        std::fs::write(
            &authority,
            valid_record_at(&root, operator_home.path(), "box-3333333333333333"),
        )
        .expect("record source");
        std::fs::set_permissions(&authority, std::fs::Permissions::from_mode(0o600))
            .expect("record mode");
        std::fs::create_dir(&root).expect("caller-owned box directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("private root mode");
        let private = root.join(PRIVATE_DIRECTORY);
        std::fs::create_dir(&private).expect("private directory");
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700))
            .expect("configured private mode");
        std::fs::hard_link(&authority, private.join(RECORD_FILE)).expect("record hard link");

        with_operator_home(operator_home.path(), || BoxRoot::open_directory(&root))
            .expect_err("the record hard link must be refused");
        assert!(authority.exists());
    }

    #[test]
    fn an_established_commit_marker_hard_link_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;

        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let root = parent.path().join("box");
        std::fs::create_dir(&root).expect("caller-owned box directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("private root mode");

        let mut initial = with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&root).expect("empty box opens")
        });
        initial.settle_identity(None).expect("box identity");
        let record = record_for(&initial);
        initial
            .initialize_first_use(&record)
            .expect("first use completes");
        let marker = initial.private_directory().join(PRIVATE_COMMIT_FILE);
        std::fs::hard_link(&marker, parent.path().join("marker-alias"))
            .expect("commit marker hard link");
        drop(initial);

        with_operator_home(operator_home.path(), || BoxRoot::open_directory(&root))
            .expect_err("the commit marker hard link must be refused");
    }

    #[test]
    fn a_commit_marker_hard_link_added_during_refresh_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;

        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let root = parent.path().join("box");
        std::fs::create_dir(&root).expect("caller-owned box directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("private root mode");

        let mut opened = with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&root).expect("empty box opens")
        });
        opened.settle_identity(None).expect("box identity");
        let record = record_for(&opened);
        opened
            .initialize_first_use(&record)
            .expect("first use completes");
        let marker = opened.private_directory().join(PRIVATE_COMMIT_FILE);
        let alias = parent.path().join("marker-alias");

        let error = opened
            .write_committed_record_with(&record.to_toml().expect("record text"), || {
                std::fs::hard_link(&marker, &alias).expect("commit marker hard link");
            })
            .expect_err("the added marker name must be refused");
        assert!(
            error.to_string().contains("commit identity changed"),
            "{error}"
        );
        assert!(alias.exists());
    }

    #[test]
    fn a_configured_record_swap_after_inspection_is_refused_without_following_it() {
        use std::os::unix::fs::PermissionsExt as _;

        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let root = parent.path().join("box");
        std::fs::create_dir(&root).expect("caller-owned box directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("private root mode");

        let mut initial = with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&root).expect("empty box opens")
        });
        initial.settle_identity(None).expect("box identity");
        let expected = initial.box_id().to_string();
        let record = record_for(&initial);
        initial
            .initialize_first_use(&record)
            .expect("first use completes");
        drop(initial);

        let mut opened = with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&root).expect("configured box opens")
        });
        let private = root.join(PRIVATE_DIRECTORY);
        let replacement = parent.path().join("replacement.toml");
        std::fs::write(
            &replacement,
            valid_record_at(&root, operator_home.path(), "box-4444444444444444"),
        )
        .expect("replacement record");
        std::fs::set_permissions(&replacement, std::fs::Permissions::from_mode(0o600))
            .expect("replacement mode");
        std::fs::rename(private.join(RECORD_FILE), private.join("original.toml"))
            .expect("move opened record");
        std::os::unix::fs::symlink(&replacement, private.join(RECORD_FILE))
            .expect("replacement symlink");

        opened
            .settle_identity(None)
            .expect("the inspected identity remains settled");
        assert_eq!(opened.box_id(), expected);
        opened
            .read_record()
            .expect_err("the replacement symlink must be refused");
    }

    #[test]
    fn a_record_inserted_after_interrupted_state_was_opened_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;

        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let root = parent.path().join("box");
        std::fs::create_dir(&root).expect("caller-owned box directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("private root mode");
        let private = root.join(PRIVATE_DIRECTORY);
        std::fs::create_dir(&private).expect("private directory");
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o1700))
            .expect("interrupted private mode");

        let mut opened = with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&root).expect("interrupted first use opens")
        });
        opened.settle_identity(None).expect("box identity");
        let record = record_for(&opened);
        write_partial_record(&private, "inserted");

        opened
            .initialize_first_use(&record)
            .expect_err("the inserted record must be refused");
        assert_eq!(
            std::fs::read_to_string(private.join(RECORD_FILE)).expect("inserted record remains"),
            "inserted"
        );
    }

    #[test]
    fn a_partial_record_swap_before_rewrite_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;

        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let root = parent.path().join("box");
        std::fs::create_dir(&root).expect("caller-owned box directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("private root mode");
        let private = root.join(PRIVATE_DIRECTORY);
        let moved = private.join("moved-record");
        std::fs::create_dir(&private).expect("private directory");
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o1700))
            .expect("interrupted private mode");
        write_partial_record(&private, "original");

        let mut opened = with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&root).expect("interrupted first use opens")
        });
        opened.settle_identity(None).expect("box identity");
        let record = record_for(&opened);
        std::fs::rename(private.join(RECORD_FILE), &moved).expect("move opened record");
        write_partial_record(&private, "replacement");

        opened
            .initialize_first_use(&record)
            .expect_err("the replacement record must be refused");
        assert_eq!(std::fs::read_to_string(moved).unwrap(), "original");
        assert_eq!(
            std::fs::read_to_string(private.join(RECORD_FILE)).unwrap(),
            "replacement"
        );
    }

    #[test]
    fn a_root_swap_before_first_record_commit_receives_no_box_state() {
        use std::os::unix::fs::PermissionsExt as _;

        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let root = parent.path().join("box");
        let moved = parent.path().join("moved");
        std::fs::create_dir(&root).expect("caller-owned box directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("private root mode");
        let private = root.join(PRIVATE_DIRECTORY);
        std::fs::create_dir(&private).expect("interrupted private directory");
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o1700))
            .expect("private state mode");

        let mut opened = with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&root).expect("interrupted first use opens")
        });
        opened.settle_identity(None).expect("box identity");
        let record = record_for(&opened);
        std::fs::rename(&root, &moved).expect("move opened root");
        std::fs::create_dir(&root).expect("replacement root");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("replacement mode");

        opened
            .initialize_first_use(&record)
            .expect_err("the replacement root must be refused");
        assert_eq!(children(&root), Vec::<String>::new());
        assert!(!moved.join(PRIVATE_DIRECTORY).join(RECORD_FILE).exists());
    }

    #[test]
    fn a_private_swap_before_first_record_commit_receives_no_box_state() {
        use std::os::unix::fs::PermissionsExt as _;

        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let root = parent.path().join("box");
        std::fs::create_dir(&root).expect("caller-owned box directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("private root mode");
        let private = root.join(PRIVATE_DIRECTORY);
        let moved = root.join("moved-private");
        std::fs::create_dir(&private).expect("interrupted private directory");
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o1700))
            .expect("private state mode");

        let mut opened = with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&root).expect("interrupted first use opens")
        });
        opened.settle_identity(None).expect("box identity");
        let record = record_for(&opened);
        std::fs::rename(&private, &moved).expect("move opened private directory");
        std::fs::create_dir(&private).expect("replacement private directory");
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700))
            .expect("replacement private mode");

        opened
            .initialize_first_use(&record)
            .expect_err("the replacement private directory must be refused");
        assert_eq!(children(&private), Vec::<String>::new());
        assert!(!moved.join(RECORD_FILE).exists());
    }

    #[test]
    fn a_configured_private_swap_before_state_write_receives_no_box_state() {
        use std::os::unix::fs::PermissionsExt as _;

        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let root = parent.path().join("box");
        std::fs::create_dir(&root).expect("caller-owned box directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("private root mode");

        let mut initial = with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&root).expect("empty box opens")
        });
        initial.settle_identity(None).expect("box identity");
        let record = record_for(&initial);
        initial
            .initialize_first_use(&record)
            .expect("first use completes");
        drop(initial);

        let opened = with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&root).expect("configured box opens")
        });
        let private = root.join(PRIVATE_DIRECTORY);
        let moved = root.join("moved-private");
        std::fs::rename(&private, &moved).expect("move opened private directory");
        std::fs::create_dir(&private).expect("replacement private directory");
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700))
            .expect("replacement private mode");

        opened
            .write_private_file(&opened.policy(), "permit;", 0o400)
            .expect_err("the replacement private directory must be refused");
        assert_eq!(children(&private), Vec::<String>::new());
        assert!(!moved.join(POLICY_FILE).exists());
        assert!(moved.join(RECORD_FILE).is_file());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn an_open_trampoline_cache_stays_on_the_validated_private_identity() {
        use std::os::unix::fs::PermissionsExt as _;

        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let root = parent.path().join("box");
        std::fs::create_dir(&root).expect("caller-owned box directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("private root mode");

        let mut initial = with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&root).expect("empty box opens")
        });
        initial.settle_identity(None).expect("box identity");
        let record = record_for(&initial);
        initial
            .initialize_first_use(&record)
            .expect("first use completes");
        drop(initial);

        let opened = with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&root).expect("configured box opens")
        });
        let cache = opened
            .open_trampoline_cache()
            .expect("the trampoline cache opens");
        let private = root.join(PRIVATE_DIRECTORY);
        let moved = root.join("moved-private");
        std::fs::rename(&private, &moved).expect("move opened private directory");
        std::fs::create_dir(&private).expect("replacement private directory");
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700))
            .expect("replacement private mode");

        let mut image =
            create_child_file(&cache, "abc.bin", &opened.trampoline_image("abc"), 0o700)
                .expect("the cache write uses the retained identity");
        image
            .write_all(b"validated image")
            .expect("the image bytes are written");

        assert_eq!(children(&private), Vec::<String>::new());
        assert_eq!(
            std::fs::read_to_string(moved.join(TRAMPOLINE_DIRECTORY).join("abc.bin"))
                .expect("the opened private identity received the image"),
            "validated image"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn different_mount_ids_are_not_one_private_state_mount() {
        let root = tempfile::tempdir().expect("root");
        let root = std::fs::File::open(root.path()).expect("root descriptor");
        let proc = std::fs::File::open("/proc").expect("proc descriptor");

        assert!(
            !same_mount(&root, &proc, Path::new("root"), Path::new("/proc"))
                .expect("mount identities read")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mount_identity_reads_the_descriptor_without_reopening_procfs() {
        let directory = tempfile::tempdir().expect("directory");
        let opened = std::fs::File::open(directory.path()).expect("directory descriptor");
        let expected = mount_id(&opened, directory.path()).expect("mount identity");
        mount_identity_under_syscall_refusals(
            &[
                (libc::SYS_statx, libc::ENOSYS),
                (libc::SYS_openat, libc::EACCES),
                (libc::SYS_openat2, libc::EACCES),
                (libc::SYS_name_to_handle_at, libc::EOPNOTSUPP),
            ],
            true,
            || {
                std::fs::File::open("/proc/self/fdinfo").is_err()
                    && mount_id(&opened, directory.path()).is_ok_and(|actual| actual == expected)
            },
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mount_identity_reads_the_descriptor_when_statx_omits_the_mount_id() {
        let directory = tempfile::tempdir().expect("directory");
        let opened = std::fs::File::open(directory.path()).expect("directory descriptor");
        let expected = mount_id(&opened, directory.path()).expect("mount identity");
        mount_identity_under_syscall_refusals(
            &[
                (libc::SYS_statx, 0),
                (libc::SYS_openat, libc::EACCES),
                (libc::SYS_openat2, libc::EACCES),
                (libc::SYS_name_to_handle_at, libc::EOPNOTSUPP),
            ],
            true,
            || {
                std::fs::File::open("/proc/self/fdinfo").is_err()
                    && mount_id(&opened, directory.path()).is_ok_and(|actual| actual == expected)
            },
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mount_identity_uses_fdinfo_when_file_handles_are_unsupported() {
        let opened = std::fs::File::open("/proc").expect("proc descriptor");
        let expected = mount_id(&opened, Path::new("/proc")).expect("mount identity");
        mount_identity_under_syscall_refusals(
            &[
                (libc::SYS_statx, libc::ENOSYS),
                (libc::SYS_name_to_handle_at, libc::EOPNOTSUPP),
                (libc::SYS_openat, libc::EACCES),
            ],
            true,
            || mount_id(&opened, Path::new("/proc")).is_ok_and(|actual| actual == expected),
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mount_identity_refuses_when_every_route_is_unavailable() {
        let directory = tempfile::tempdir().expect("directory");
        let opened = std::fs::File::open(directory.path()).expect("directory descriptor");
        for error in [libc::EOPNOTSUPP, libc::EOVERFLOW] {
            mount_identity_under_syscall_refusals(
                &[
                    (libc::SYS_statx, libc::ENOSYS),
                    (libc::SYS_name_to_handle_at, error),
                    (libc::SYS_openat, libc::EACCES),
                ],
                false,
                || {
                    crate::run::hardening::Hardening::apply().is_err()
                        && mount_id(&opened, directory.path()).is_err()
                },
            );
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn mount_identity_under_syscall_refusals(
        refusals: &[(libc::c_long, libc::c_int)],
        harden: bool,
        check: impl FnOnce() -> bool,
    ) {
        fn install(refusals: impl Iterator<Item = (libc::c_long, libc::c_int)>) -> bool {
            let mut filter = vec![libc::sock_filter {
                code: 0x20,
                jt: 0,
                jf: 0,
                k: 0,
            }];
            for (number, error) in refusals {
                filter.extend([
                    libc::sock_filter {
                        code: 0x15,
                        jt: 0,
                        jf: 1,
                        k: number as u32,
                    },
                    libc::sock_filter {
                        code: 0x06,
                        jt: 0,
                        jf: 0,
                        k: libc::SECCOMP_RET_ERRNO | error as u32,
                    },
                ]);
            }
            filter.push(libc::sock_filter {
                code: 0x06,
                jt: 0,
                jf: 0,
                k: libc::SECCOMP_RET_ALLOW,
            });
            let program = libc::sock_fprog {
                len: filter.len() as u16,
                filter: filter.as_mut_ptr(),
            };
            // SAFETY: the initialized filter changes only the listed syscalls in this child.
            unsafe { libc::prctl(libc::PR_SET_SECCOMP, 2, &program) == 0 }
        }
        // SAFETY: the child installs its own filter and exits without unwinding.
        let child = unsafe { libc::fork() };
        assert_ne!(child, -1, "fork failed");
        if child == 0 {
            // SAFETY: these scalar operations affect only this forked child.
            let ready = unsafe {
                libc::alarm(10);
                libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
            };
            let statx_disabled = ready
                && install(
                    refusals
                        .iter()
                        .copied()
                        .filter(|&(number, _)| number == libc::SYS_statx),
                );
            let hardened =
                statx_disabled && (!harden || crate::run::hardening::Hardening::apply().is_ok());
            // SAFETY: PR_GET_DUMPABLE reads this process's scalar flag.
            let memory_protected =
                !harden || unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) } == 0;
            let installed = hardened
                && install(
                    refusals
                        .iter()
                        .copied()
                        .filter(|&(number, _)| number != libc::SYS_statx),
                );
            let passed = installed && memory_protected && check();
            // SAFETY: the forked child does not return into the test harness.
            unsafe { libc::_exit(i32::from(!passed)) };
        }
        let mut status = 0;
        // SAFETY: waitpid observes the child created by this test.
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        assert!(libc::WIFEXITED(status));
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "mount identity violated its syscall fallback contract"
        );
    }

    /// The root holds exactly one child per reachability class.
    #[test]
    fn the_box_root_holds_exactly_one_child_per_reachability_class() {
        let (layout, operator_home) = layout("codex");

        assert_eq!(
            layout.root(),
            boxes_parent(operator_home.path()).join("codex"),
            "the root is the directory the caller named, and nothing Box sited for it"
        );
        assert_eq!(mode(layout.root()), 0o700);
        assert_eq!(
            children(layout.root()),
            ["bin", "private", "run", "trust"],
            "one child per reachability class: execute, none, connect, read"
        );
        for child in ["bin", "run", "trust", "private"] {
            assert_eq!(
                mode(&layout.root().join(child)),
                0o700,
                "{child} must be private to this user"
            );
        }
    }

    /// A stored box has these names and modes, so a build that changes one loses the box.
    #[test]
    fn every_file_of_a_stored_box_keeps_its_place_and_mode() {
        let (layout, _fixture) = layout("codex");

        for (file, place, mode) in [
            (StateFile::POLICY, "private/policy.dw", 0o400),
            (StateFile::ALIAS_STAMP, "private/alias-image.stamp", 0o600),
            (StateFile::LIVE, "private/live.json", 0o600),
            (
                StateFile::CONTAINMENT,
                "private/containment/active.json",
                0o600,
            ),
        ] {
            layout.write(&file, "text").expect("the file is written");
            assert_eq!(layout.state_path(&file), layout.root().join(place));
            assert_eq!(self::mode(&layout.root().join(place)), mode, "{place}");
        }
        for (path, place) in [
            (layout.record(), "private/box.toml"),
            (layout.dogwood_database(), "private/dogwood.redb"),
            (layout.lock(), "private/.lock"),
            (layout.telemetry_file(), "private/telemetry/records.jsonl"),
            (layout.mcp_working_directory(), "private/mcp"),
            (layout.trampoline_image("abc"), "private/trampoline/abc.bin"),
            (layout.alias_image(), "bin/.alias-image"),
            (layout.broker_socket(), "run/box.sock"),
            (layout.trust_directory(), "trust"),
        ] {
            assert_eq!(path, layout.root().join(place));
        }
    }

    /// **A volume that clones nothing gets a byte copy with the same bytes and the asked mode.**
    #[test]
    fn the_byte_copy_fallback_places_an_identical_private_image() {
        let (layout, _fixture) = layout("codex");
        let source_path = layout.root().join("source-image");
        std::fs::write(&source_path, b"the installed image").expect("a source image");
        let bin = std::fs::File::open(layout.bin_directory()).expect("bin/ opens");
        let source = std::fs::File::open(&source_path).expect("the source opens");

        copy_image(&source, &bin, c"copied", 0o500).expect("the copy is placed");

        let copied = layout.bin_directory().join("copied");
        assert_eq!(
            std::fs::read(&copied).expect("the copy reads"),
            b"the installed image"
        );
        let metadata = std::fs::symlink_metadata(&copied).expect("the copy exists");
        assert_eq!(metadata.mode() & 0o777, 0o500);
        assert_ne!(
            metadata.ino(),
            std::fs::symlink_metadata(&source_path)
                .expect("the source exists")
                .ino(),
            "a copy is its own inode"
        );

        // The placement path renames the pending file over the final name and leaves no pending
        // file behind, whichever of clone or copy produced it.
        layout
            .install_alias_image(&source)
            .expect("the image is placed");
        assert_eq!(
            std::fs::read(layout.alias_image()).expect("the image reads"),
            b"the installed image"
        );
        assert!(
            !layout
                .bin_directory()
                .join(ALIAS_IMAGE_PENDING_FILE)
                .exists()
        );
    }

    #[test]
    fn the_byte_copy_fallback_preserves_the_source_offset_and_opened_identity() {
        let (layout, _fixture) = layout("codex");
        let source_path = layout.root().join("source-image");
        std::fs::write(&source_path, b"complete opened image").expect("a source image");
        let source = std::fs::File::open(&source_path).expect("the source opens");
        let mut shared = source.try_clone().expect("the descriptor clones");
        shared
            .seek(std::io::SeekFrom::Start(5))
            .expect("the shared offset advances");
        std::fs::rename(&source_path, source_path.with_extension("retained"))
            .expect("the original image moves aside");
        std::fs::write(&source_path, b"replacement image").expect("a replacement image");
        let bin = std::fs::File::open(layout.bin_directory()).expect("bin/ opens");

        copy_image(&source, &bin, c"copied", 0o500).expect("the retained image copies");

        assert_eq!(
            std::fs::read(layout.bin_directory().join("copied")).expect("the copy reads"),
            b"complete opened image"
        );
        assert_eq!(shared.stream_position().expect("the offset reads"), 5);
    }

    /// The workload's `PATH` directory starts empty.
    #[test]
    fn the_executable_directory_starts_empty() {
        let (layout, _fixture) = layout("codex");

        assert_eq!(
            std::fs::read_dir(layout.bin_directory()).unwrap().count(),
            0,
            "bin/ must hold no executable until one is deliberately materialized"
        );
    }

    /// One alias serves every server on one program.
    #[test]
    fn one_alias_serves_every_server_on_one_program() {
        let (layout, _fixture) = layout("codex");
        let server = |name: &str, command: &[&str]| crate::record::config::mcp::McpServer {
            argument_wildcards: false,
            name: name.to_string(),
            command: command.iter().map(ToString::to_string).collect(),
        };
        let servers = [
            server("playwright", &["npx", "-y", "@playwright/mcp"]),
            server("fetch", &["uvx", "mcp-server-fetch"]),
            server(
                "github",
                &["npx", "-y", "@modelcontextprotocol/server-github"],
            ),
        ];
        let bin = layout.bin_directory();
        assert_eq!(
            layout.mcp_aliases(&servers),
            [bin.join("npx"), bin.join("uvx")]
        );
    }

    /// Every alias derives the SAME socket from its own path.
    #[test]
    fn every_alias_derives_the_one_socket_the_shim_binds() {
        let (layout, _fixture) = layout("codex");
        let aliases = layout.shell_aliases();

        assert_eq!(
            aliases.len(),
            SHELL_ALIAS_NAMES.len(),
            "one alias per conventional shell name"
        );
        for name in SHELL_ALIAS_NAMES {
            let expected = layout.bin_directory().join(name);
            assert!(
                aliases.contains(&expected),
                "{name} must be materialized at {}",
                expected.display()
            );
        }

        for alias in &aliases {
            // What the alias itself computes: parent of `bin/<name>` is `bin`, its
            // parent is the box root, then `run/box.sock`.
            let derived = alias
                .parent()
                .and_then(Path::parent)
                .expect("the alias has a grandparent")
                .join(RUN_DIRECTORY)
                .join(BROKER_SOCKET);
            assert_eq!(
                derived,
                layout.broker_socket(),
                "{} must derive exactly the socket the shim binds",
                alias.display()
            );
        }

        // The shim's own image name can never be an alias: one image picks its role
        // by filename, so an alias wearing it would reach serve mode.
        assert!(
            !SHELL_ALIAS_NAMES.contains(&"strands-box-sock-alias"),
            "the shim image's name must never be materialized as an alias"
        );
    }

    /// How many bytes `socket` costs below `enclosing`.
    fn contributed_bytes(socket: &Path, enclosing: &Path) -> usize {
        socket
            .strip_prefix(enclosing)
            .expect("the socket is under the enclosing directory")
            .as_os_str()
            .len()
    }

    /// **What the box adds below `box_dir` is fixed**, so a caller can compute its own budget against
    /// [`BROKER_SOCKET_PATH_LIMIT`]: `run/box.sock` plus the separator joining it, 13 bytes in all.
    ///
    /// This used to measure the longest box NAME against the operator home, which is no longer the
    /// shape: the name sites no path, and a caller supplies `box_dir`. Measuring the overhead is what
    /// is still true, and `a_box_directory_whose_socket_exceeds_the_platform_limit_is_refused` is what
    /// pins the bound itself.
    #[test]
    fn the_broker_socket_costs_a_fixed_overhead_below_the_box_directory() {
        let parent = tempfile::tempdir().expect("a box parent");
        let root = parent.path().canonicalize().unwrap().join("b");
        // `create_at` reads `HOME`, and the build fleet leaves it unset, so this must hold the
        // suite's `HOME` lock rather than read whatever a parallel test left behind.
        let home = tempfile::tempdir().expect("an operator home");
        let layout = with_operator_home(home.path(), || BoxRoot::create_at(root.clone(), "codex"))
            .expect("the box root");

        // `strip_prefix` drops the joining separator, so this is the cost without it.
        let below = contributed_bytes(&layout.broker_socket(), &root);
        assert_eq!(
            below,
            "run/box.sock".len(),
            "the socket sits at <box_dir>/run/box.sock, so the cost below it is that string"
        );
        assert_eq!(
            layout.broker_socket().as_os_str().len() - root.as_os_str().len(),
            "/run/box.sock".len(),
            "and the whole cost a caller must budget for includes the separator"
        );
        assert!(
            below < BROKER_SOCKET_PATH_LIMIT,
            "the overhead alone must leave a caller some budget"
        );
    }

    /// **A `box_dir` whose broker socket would exceed the platform limit is refused at open**, and
    /// the refusal says so.
    ///
    /// This is the only guard on socket-path length now that no Box-sited root spends the budget, and
    /// it had no test: the assertion above it passed while measuring a layout the product never
    /// produces. A socket that does not fit is a box whose aliases cannot connect at all.
    ///
    /// The padding is computed rather than hardcoded, because the temporary directory's own length
    /// differs by platform.
    #[test]
    fn a_box_directory_whose_socket_exceeds_the_platform_limit_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;

        let parent = tempfile::tempdir().expect("a box parent");
        let base = parent.path().canonicalize().expect("the parent resolves");
        let overhead = "/run/box.sock".len();
        // One byte over the limit, counting the separator this component adds.
        let needed = BROKER_SOCKET_PATH_LIMIT + 1 - overhead - base.as_os_str().len() - 1;

        let over = base.join("a".repeat(needed));
        std::fs::create_dir(&over).expect("the over-limit box directory");
        std::fs::set_permissions(&over, std::fs::Permissions::from_mode(0o700)).expect("mode");
        assert_eq!(
            over.join("run").join("box.sock").as_os_str().len(),
            BROKER_SOCKET_PATH_LIMIT + 1,
            "the fixture must sit exactly one byte over, or it proves nothing about the bound"
        );

        // `open_directory` reads `HOME` before it measures the socket, so without the lock this
        // reports `NoOperatorHome` on a host that leaves `HOME` unset and asserts nothing about the
        // bound. It passed once by racing a test that held the lock.
        let home = tempfile::tempdir().expect("an operator home");
        let error = match with_operator_home(home.path(), || BoxRoot::open_directory(&over)) {
            Err(error) => error,
            Ok(_) => panic!("a box whose socket does not fit must be refused"),
        };
        assert!(
            error.to_string().contains("exceeds the platform limit"),
            "the refusal must name the limit: {error}"
        );

        // The paired positive, one byte shorter: without it this passes on a check that refuses
        // every directory.
        let under = base.join("a".repeat(needed - 1));
        std::fs::create_dir(&under).expect("the at-limit box directory");
        std::fs::set_permissions(&under, std::fs::Permissions::from_mode(0o700)).expect("mode");
        assert_eq!(
            under.join("run").join("box.sock").as_os_str().len(),
            BROKER_SOCKET_PATH_LIMIT
        );
        with_operator_home(home.path(), || BoxRoot::open_directory(&under))
            .expect("a socket exactly at the limit is accepted");
    }

    /// A box's live record is private, so the workload cannot read its own port.
    #[test]
    fn the_live_record_is_private_to_the_box() {
        let (layout, _fixture) = layout("codex");

        assert_eq!(
            layout.live_record().parent().unwrap(),
            layout.private_directory()
        );
    }

    /// The Dogwood database has one workload-inaccessible location.
    #[test]
    fn dogwood_database_has_one_private_location() {
        let (layout, _fixture) = layout("codex");

        assert_eq!(
            layout.dogwood_database(),
            layout.private_directory().join("dogwood.redb")
        );
    }

    /// **A file that Box keeps open is refused under a second name**, which the workload can hold.
    #[test]
    fn a_second_name_of_a_file_that_stays_open_is_refused() {
        type Open = fn(&BoxRoot) -> Result<File, BoxError>;
        let files: [(&str, Open); 3] = [
            ("private/.lock", BoxRoot::open_lock_file),
            ("private/dogwood.redb", BoxRoot::open_dogwood_database),
            (
                "private/telemetry/records.jsonl",
                BoxRoot::open_telemetry_file,
            ),
        ];
        let (layout, _fixture) = layout("codex");
        layout
            .make(Folder::Telemetry)
            .expect("the telemetry folder");
        for (name, open) in files {
            open(&layout).expect("the file is made");
            open(&layout).expect("the file opens again");
            std::fs::hard_link(
                layout.root().join(name),
                layout.bin_directory().join("second"),
            )
            .expect("a second name");

            let error = open(&layout).expect_err("the file has two names");

            assert!(
                error.to_string().contains("it is not one private"),
                "{error}"
            );
            std::fs::remove_file(layout.bin_directory().join("second")).expect("its removal");
        }
    }

    #[test]
    fn a_private_file_is_written_atomically_at_its_mode() {
        let (layout, _fixture) = layout("codex");

        layout
            .write_private_file(
                &layout.policy(),
                "permit(principal, action, resource);",
                0o400,
            )
            .unwrap();

        assert_eq!(mode(&layout.policy()), 0o400);
        assert_eq!(
            std::fs::read_to_string(layout.policy()).unwrap(),
            "permit(principal, action, resource);"
        );
        // No staging file survives a successful write.
        assert!(
            !children(&layout.private_directory())
                .iter()
                .any(|entry| entry.ends_with(".tmp")),
            "the staging file must be renamed, not left behind"
        );
    }

    /// Rewriting replaces the bytes, which is what `configure` does on a second run.
    #[test]
    fn a_private_file_can_be_rewritten_in_place() {
        let (layout, _fixture) = layout("codex");

        layout
            .write_private_file(&layout.policy(), "first", 0o400)
            .unwrap();
        layout
            .write_private_file(&layout.policy(), "second", 0o400)
            .unwrap();

        assert_eq!(std::fs::read_to_string(layout.policy()).unwrap(), "second");
        assert_eq!(mode(&layout.policy()), 0o400);
    }

    /// A box directory that does not exist cannot be opened, and the failure creates nothing.
    #[test]
    fn opening_an_uncreated_box_directory_fails_and_creates_nothing() {
        let parent = tempfile::tempdir().unwrap();
        let absent = parent.path().join("never-configured");

        // Wrapped, because `open_directory` reads `HOME` to record the operator home. This case
        // happens to fail on the absent path first, but the suite mutates `HOME` under one lock and a
        // test that reads it outside that lock is racing every other test.
        let home = tempfile::tempdir().expect("an operator home");
        with_operator_home(home.path(), || {
            BoxRoot::open_directory(&absent)
                .expect_err("open must refuse a directory that is absent")
        });
        assert!(!absent.exists(), "a failed open must create nothing");
    }

    /// **Box creates no directory above the one `box_dir` names.** A caller who names a path two
    /// levels deep gets a refusal naming the missing parent, rather than a tree Box invented.
    #[test]
    fn a_box_directory_whose_parent_is_absent_is_refused_and_creates_nothing() {
        let parent = tempfile::tempdir().unwrap();
        let absent_parent = parent.path().join("absent");
        let root = absent_parent.join("box");

        let error = create_box_directory_if_absent(&root)
            .expect_err("a box directory below an absent parent must be refused");
        assert!(
            error.to_string().contains("parent does not exist"),
            "the refusal must name what is missing: {error}"
        );
        assert!(!absent_parent.exists(), "no ancestor may be created");

        // The paired positive: with the parent there, the leaf is created at mode 0700.
        std::fs::create_dir(&absent_parent).expect("the parent");
        create_box_directory_if_absent(&root).expect("a leaf below an existing parent is created");
        assert_eq!(mode(&root), 0o700);
    }

    #[test]
    fn a_replaced_box_directory_is_refused_before_initialization() {
        use std::os::unix::fs::PermissionsExt as _;

        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let root = parent.path().join("box");
        let moved = parent.path().join("moved");
        std::fs::create_dir(&root).expect("caller-owned box directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("private mode");

        let mut opened = crate::test_support::with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&root).expect("directory validates")
        });
        std::fs::rename(&root, &moved).expect("move validated identity");
        std::fs::create_dir(&root).expect("replacement directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("private replacement");

        let error = opened
            .initialize()
            .expect_err("the replacement must not receive Box state");
        assert!(error.to_string().contains("identity changed"), "{error}");
        assert_eq!(
            std::fs::read_dir(&root).expect("replacement reads").count(),
            0,
            "the replacement directory must remain empty"
        );
        assert_eq!(
            std::fs::read_dir(&moved)
                .expect("validated identity reads")
                .count(),
            0,
            "Box must create nothing after the pathname changes"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_state_write_refuses_after_a_path_swap() {
        use std::os::unix::fs::PermissionsExt as _;

        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let root = parent.path().join("box");
        let moved = parent.path().join("moved");
        std::fs::create_dir(&root).expect("caller-owned box directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("private mode");

        let mut opened = crate::test_support::with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&root).expect("directory validates")
        });
        opened.initialize().expect("Box state initializes");

        std::fs::rename(&root, &moved).expect("move validated identity");
        std::fs::create_dir(&root).expect("replacement directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("private replacement");
        let error = opened
            .write_private_file(&opened.policy(), "permit;", 0o400)
            .expect_err("the changed configured identity must be refused");
        assert!(error.to_string().contains("identity changed"), "{error}");
        assert!(
            !moved.join("private/policy.dw").exists(),
            "the refused write must not change the opened directory"
        );
        assert_eq!(
            std::fs::read_dir(&root).expect("replacement reads").count(),
            0,
            "the replacement path must receive no Box state"
        );

        std::fs::remove_dir(&root).expect("remove replacement");
        std::fs::rename(&moved, &root).expect("restore validated identity");
        opened
            .verify_identity()
            .expect("the opened identity is current again");
    }

    #[test]
    fn validation_checks_the_directory_opened_after_a_path_swap() {
        use std::os::unix::fs::PermissionsExt as _;

        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let root = parent.path().join("box");
        let original = parent.path().join("original");
        let replacement = parent.path().join("replacement");
        std::fs::create_dir(&root).expect("private directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("private mode");
        std::fs::create_dir(&replacement).expect("replacement directory");
        std::fs::set_permissions(&replacement, std::fs::Permissions::from_mode(0o755))
            .expect("unsafe replacement mode");

        let error = crate::test_support::with_operator_home(operator_home.path(), || {
            match BoxRoot::open_directory_inner_with(&root, false, || {
                std::fs::rename(&root, &original).expect("move private directory");
                std::fs::rename(&replacement, &root).expect("install unsafe replacement");
            }) {
                Ok(_) => panic!("the opened replacement must be validated"),
                Err(error) => error,
            }
        });

        assert!(
            error.to_string().contains("mode is not 0700"),
            "validation must use the opened descriptor metadata: {error}"
        );
        assert_eq!(
            std::fs::read_dir(&root).expect("replacement reads").count(),
            0,
            "a refused replacement receives no Box state"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn directory_enumeration_uses_the_opened_identity_without_reopening_it() {
        use std::os::unix::fs::PermissionsExt as _;

        const ENTRY_COUNT: usize = 4_096;
        const READER_COUNT: usize = 8;

        let parent = tempfile::tempdir().expect("directory parent");
        let directory = parent.path().join("directory");
        std::fs::create_dir(&directory).expect("directory");
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))
            .expect("readable directory mode");
        let expected: std::collections::BTreeSet<_> = (0..ENTRY_COUNT)
            .map(|entry| std::ffi::OsString::from(format!("entry-{entry}")))
            .collect();
        for entry in 0..ENTRY_COUNT {
            std::fs::write(directory.join(format!("entry-{entry}")), "").expect("directory entry");
        }
        let opened = open_directory_without_following(&directory).expect("opened directory");

        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o100))
            .expect("remove pathname read permission");
        let entries: std::collections::BTreeSet<_> = directory_entries(&opened, &directory)
            .expect("enumerate the opened identity")
            .into_iter()
            .collect();
        assert_eq!(
            entries, expected,
            "enumeration must return each expected name"
        );

        let opened = Arc::new(opened);
        let start = Arc::new(std::sync::Barrier::new(READER_COUNT));
        let readers: Vec<_> = (0..READER_COUNT)
            .map(|_| {
                let opened = Arc::clone(&opened);
                let directory = directory.clone();
                let start = Arc::clone(&start);
                std::thread::spawn(move || {
                    start.wait();
                    directory_entries(&opened, &directory)
                        .expect("concurrent enumeration")
                        .into_iter()
                        .collect::<std::collections::BTreeSet<_>>()
                })
            })
            .collect();
        for reader in readers {
            assert_eq!(
                reader.join().expect("directory reader"),
                expected,
                "each concurrent enumeration must return every expected name"
            );
        }

        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))
            .expect("restore directory mode");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn directory_enumeration_lock_serializes_the_shared_offset_region() {
        const READER_COUNT: usize = 8;

        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let peak = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let pause_first = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let start = Arc::new(std::sync::Barrier::new(READER_COUNT));
        let readers: Vec<_> = (0..READER_COUNT)
            .map(|_| {
                let active = Arc::clone(&active);
                let peak = Arc::clone(&peak);
                let pause_first = Arc::clone(&pause_first);
                let start = Arc::clone(&start);
                std::thread::spawn(move || {
                    start.wait();
                    with_directory_enumeration_lock(|| {
                        let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(current, Ordering::SeqCst);
                        if pause_first.swap(false, Ordering::SeqCst) {
                            std::thread::sleep(std::time::Duration::from_millis(100));
                        }
                        active.fetch_sub(1, Ordering::SeqCst);
                    });
                })
            })
            .collect();
        for reader in readers {
            reader.join().expect("directory reader");
        }

        assert_eq!(
            peak.load(Ordering::SeqCst),
            1,
            "only one reader can use the shared directory offset"
        );
    }

    #[test]
    fn an_ancestor_symlink_spelling_is_visible_and_cannot_be_retargeted() {
        use std::os::unix::fs::PermissionsExt as _;

        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let first = parent.path().join("first");
        let second = parent.path().join("second");
        let alias = parent.path().join("alias");
        for directory in [&first, &second] {
            std::fs::create_dir(directory).expect("parent directory");
            let root = directory.join("box");
            std::fs::create_dir(&root).expect("box directory");
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
                .expect("private mode");
        }
        std::os::unix::fs::symlink(&first, &alias).expect("ancestor symlink");
        let configured = alias.join("box");

        let mut opened = crate::test_support::with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&configured).expect("directory validates")
        });
        opened.initialize().expect("Box state initializes");

        assert_eq!(opened.root(), configured);
        assert_eq!(
            opened.broker_socket(),
            configured.join(RUN_DIRECTORY).join(BROKER_SOCKET)
        );

        std::fs::remove_file(&alias).expect("remove old ancestor");
        std::os::unix::fs::symlink(&second, &alias).expect("retarget ancestor");
        let error = opened
            .verify_identity()
            .expect_err("a retargeted configured spelling must be refused");
        assert!(error.to_string().contains("identity changed"), "{error}");
    }

    /// A configured box opens without being re-created.
    #[test]
    fn opening_a_configured_box_finds_the_same_paths() {
        let operator_home = tempfile::tempdir().unwrap();
        let root = boxes_parent(operator_home.path()).join("codex");

        let created = with_operator_home(operator_home.path(), || {
            let created = BoxRoot::create_at(root.clone(), "codex").unwrap();
            created
                .write_committed_record(&valid_record(&created))
                .unwrap();
            created
        });
        let opened = with_operator_home(operator_home.path(), || BoxRoot::open_directory(&root))
            .expect("a configured directory reopens");

        assert_eq!(opened.root(), created.root());
    }

    /// `configure` twice keeps the root and adds nothing to it.
    #[test]
    fn reconfiguring_adds_no_child() {
        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let (root, _) = configured_box(operator_home.path(), parent.path());

        let mut opened = with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&root).expect("a configured box reopens")
        });
        opened.initialize().expect("a second start");

        assert_eq!(children(&root), ["bin", "private", "run", "trust"]);
    }

    /// Two directories are two boxes, and the directory is what separates them now that no name
    /// sites a root.
    #[test]
    fn distinct_directories_are_distinct_boxes() {
        let operator_home = tempfile::tempdir().unwrap();
        let parent = boxes_parent(operator_home.path());
        let (codex, claude) = with_operator_home(operator_home.path(), || {
            (
                BoxRoot::create_at(parent.join("codex"), "codex").unwrap(),
                BoxRoot::create_at(parent.join("claude"), "claude").unwrap(),
            )
        });

        assert_ne!(codex.root(), claude.root());
        assert_ne!(codex.broker_socket(), claude.broker_socket());
    }

    /// **A folder of a stored box that became a link is refused, and nothing happens behind it.**
    #[test]
    fn a_linked_folder_of_a_stored_box_is_refused_and_not_followed() {
        for name in ["bin", "run", "trust", "private"] {
            let operator_home = tempfile::tempdir().expect("operator home");
            let parent = tempfile::tempdir().expect("box parent");
            let (root, _) = configured_box(operator_home.path(), parent.path());
            let elsewhere = parent.path().join("elsewhere");
            std::fs::create_dir(&elsewhere).expect("the other folder");
            std::fs::set_permissions(&elsewhere, Permissions::from_mode(0o755)).expect("its mode");
            std::fs::rename(root.join(name), parent.path().join("moved")).expect("move the folder");
            std::os::unix::fs::symlink(&elsewhere, root.join(name)).expect("link in its place");

            let error = with_operator_home(operator_home.path(), || {
                BoxRoot::open_directory(&root).and_then(|mut opened| opened.initialize())
            })
            .expect_err("the link must be refused");

            let named = root.join(name).display().to_string();
            assert!(error.to_string().contains(&named), "{error}");
            assert_eq!(children(&elsewhere), Vec::<String>::new(), "{name}");
            assert_eq!(mode(&elsewhere), 0o755, "{name}");
        }
    }

    #[test]
    fn broker_binding_uses_the_opened_directory_after_a_path_swap() {
        use std::os::unix::fs::PermissionsExt as _;

        let parent = tempfile::tempdir().expect("broker parent");
        let run = parent.path().join("run");
        let moved = parent.path().join("moved-run");
        std::fs::create_dir(&run).expect("run directory");
        let opened = std::fs::File::open(&run).expect("run descriptor");
        std::fs::rename(&run, &moved).expect("move run directory");
        std::fs::create_dir(&run).expect("replacement run directory");

        let listener = bind_unix_listener_at(&opened, std::ffi::OsStr::new(BROKER_SOCKET))
            .expect("listener binds");
        let socket = moved.join(BROKER_SOCKET);
        let client = std::os::unix::net::UnixStream::connect(&socket)
            .expect("client connects to moved root");
        let (_server, _) = listener.accept().expect("listener accepts");
        drop(client);

        assert!(
            !run.join(BROKER_SOCKET).exists(),
            "the replacement path must receive no socket"
        );
        assert_eq!(
            std::fs::metadata(socket)
                .expect("socket metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    /// **A committed record with no history, or an empty one, is refused, and the check leaves the
    /// file as it finds it.**
    #[test]
    fn a_committed_record_without_a_history_is_refused_and_the_file_is_left_as_found() {
        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let root = parent.path().join("box");
        std::fs::create_dir(&root).expect("caller-owned box directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("private root mode");
        let mut opened = with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&root).expect("an empty box directory opens")
        });
        opened
            .verify_history_matches_record()
            .expect("a box with neither a record nor a history is consistent");
        opened.settle_identity(None).expect("a first-use identity");
        let record = record_for(&opened);
        opened
            .initialize_first_use(&record)
            .expect("the record commits");
        assert!(opened.is_configured());
        opened
            .verify_history_matches_record()
            .expect("the run that commits the record has no history yet");
        let history = opened.dogwood_database();

        let reopened = with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&root).expect("a configured box reopens")
        });
        assert!(reopened.is_configured());
        let refusal = reopened
            .verify_history_matches_record()
            .expect_err("a committed record without a history is refused")
            .to_string();
        assert_eq!(
            refusal,
            format!(
                "policy staging failed: the box record is committed, but the history {} is \
                 absent. Wipe the box directory to start again.",
                history.display()
            )
        );
        assert!(!history.exists(), "the check must not create the history");

        std::fs::write(&history, []).expect("an empty history");
        let refusal = reopened
            .verify_history_matches_record()
            .expect_err("a committed record with an empty history is refused")
            .to_string();
        assert_eq!(
            refusal,
            format!(
                "policy staging failed: the box record is committed, but the history {} is \
                 empty. Wipe the box directory to start again.",
                history.display()
            )
        );
        assert_eq!(
            std::fs::metadata(&history)
                .expect("the history remains")
                .len(),
            0,
            "the check must not grow the history"
        );

        std::fs::write(&history, b"history").expect("a history with bytes");
        reopened
            .verify_history_matches_record()
            .expect("a committed record with a history is consistent");
        assert_eq!(
            std::fs::read(&history).expect("the history remains"),
            b"history"
        );
    }

    /// **A history with bytes under a record that is not committed is refused, and the check leaves
    /// the file as it finds it.**
    #[test]
    fn a_history_without_a_committed_record_is_refused_and_the_file_is_left_as_found() {
        let (layout, _operator_home) = layout("codex");
        assert!(!layout.is_configured());
        let history = layout.dogwood_database();

        std::fs::write(&history, []).expect("an empty history");
        layout
            .verify_history_matches_record()
            .expect("an empty history under no record is a box that has not run");

        std::fs::write(&history, b"history").expect("a history with bytes");
        let refusal = layout
            .verify_history_matches_record()
            .expect_err("a history under no committed record is refused")
            .to_string();
        assert_eq!(
            refusal,
            format!(
                "policy staging failed: the box record is not committed, but the history {} \
                 holds 7 bytes. Wipe the box directory to start again.",
                history.display()
            )
        );
        assert_eq!(
            std::fs::read(&history).expect("the history remains"),
            b"history"
        );
    }

    /// A box whose first use completed, closed, so a later open reads only what is on disk.
    fn configured_box(operator_home: &Path, parent: &Path) -> (PathBuf, String) {
        use std::os::unix::fs::PermissionsExt as _;

        let root = parent.join("box");
        std::fs::create_dir(&root).expect("caller-owned box directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("private root mode");
        let mut opened = with_operator_home(operator_home, || {
            BoxRoot::open_directory(&root).expect("empty box opens")
        });
        opened.settle_identity(None).expect("box identity");
        let record = record_for(&opened);
        opened
            .initialize_first_use(&record)
            .expect("first use completes");
        let box_id = opened.box_id().to_string();
        drop(opened);
        (root, box_id)
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        use sha2::{Digest as _, Sha256};
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    }

    /// Copy `source` to `destination` with every mode kept, so the copy differs only in identity.
    fn copy_tree(source: &Path, destination: &Path) {
        let metadata = std::fs::symlink_metadata(source).expect("source metadata");
        if metadata.is_dir() {
            std::fs::create_dir(destination).expect("copied directory");
            for entry in std::fs::read_dir(source).expect("source entries") {
                let entry = entry.expect("source entry");
                copy_tree(&entry.path(), &destination.join(entry.file_name()));
            }
            std::fs::set_permissions(destination, metadata.permissions()).expect("directory mode");
        } else if metadata.is_file() {
            std::fs::copy(source, destination).expect("copied file");
        } else if metadata.file_type().is_symlink() {
            let target = std::fs::read_link(source).expect("link target");
            std::os::unix::fs::symlink(target, destination).expect("copied link");
        }
    }

    #[test]
    fn a_configured_box_whose_marker_holds_its_id_and_digest_reopens() {
        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let (root, box_id) = configured_box(operator_home.path(), parent.path());
        let private = root.join(PRIVATE_DIRECTORY);

        let record = std::fs::read(private.join(RECORD_FILE)).expect("the committed record");
        assert_eq!(
            std::fs::read_to_string(private.join(PRIVATE_COMMIT_FILE)).expect("the marker"),
            format!("{box_id} sha256:{}\n", sha256_hex(&record)),
            "the marker must hold the box id and the digest of the committed record"
        );

        let reopened = with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&root).expect("a configured box reopens")
        });
        assert!(reopened.is_configured());
        assert_eq!(reopened.box_id(), box_id);
    }

    #[test]
    fn a_record_whose_content_changed_in_place_refuses_and_names_both_identities() {
        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let (root, box_id) = configured_box(operator_home.path(), parent.path());
        let private = root.join(PRIVATE_DIRECTORY);
        let record_path = private.join(RECORD_FILE);
        let inode_before = record_path.metadata().expect("record metadata").ino();
        let stored = std::fs::read_to_string(private.join(PRIVATE_COMMIT_FILE)).expect("marker");

        let replacement = valid_record_at(&root, operator_home.path(), "box-ffffffffffffffff");
        OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&record_path)
            .and_then(|mut file| file.write_all(replacement.as_bytes()))
            .expect("rewrite the record in place");
        assert_eq!(
            record_path.metadata().expect("record metadata").ino(),
            inode_before,
            "the rewrite must keep the record's inode"
        );

        let error = with_operator_home(operator_home.path(), || BoxRoot::open_directory(&root))
            .expect_err("a record with other content must be refused");
        let message = error.to_string();
        assert!(message.starts_with("unsafe box directory "), "{message}");
        assert!(
            message.contains(&format!(
                ": its record identity is {}, but the committed record has identity \
                 box-ffffffffffffffff sha256:{}. Delete the box directory to start again.",
                stored.trim_end(),
                sha256_hex(replacement.as_bytes())
            )),
            "{message}"
        );
        assert!(message.contains(&box_id), "{message}");
    }

    #[test]
    fn a_marker_in_the_device_and_inode_form_refuses_with_the_identity_text() {
        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let (root, box_id) = configured_box(operator_home.path(), parent.path());
        let private = root.join(PRIVATE_DIRECTORY);
        let record = std::fs::read(private.join(RECORD_FILE)).expect("the committed record");
        let metadata = private
            .join(RECORD_FILE)
            .metadata()
            .expect("record metadata");
        let legacy = format!("{}:{}\n", metadata.dev(), metadata.ino());
        std::fs::write(private.join(PRIVATE_COMMIT_FILE), &legacy).expect("legacy marker");

        let error = with_operator_home(operator_home.path(), || BoxRoot::open_directory(&root))
            .expect_err("a marker in the device and inode form must be refused");
        let message = error.to_string();
        assert!(message.starts_with("unsafe box directory "), "{message}");
        assert!(
            message.contains(&format!(
                ": its record identity is {}, but the committed record has identity {box_id} \
                 sha256:{}. Delete the box directory to start again.",
                legacy.trim_end(),
                sha256_hex(&record)
            )),
            "{message}"
        );
    }

    #[test]
    fn the_record_identity_holds_no_device_or_inode() {
        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let (root, box_id) = configured_box(operator_home.path(), parent.path());
        let private = root.join(PRIVATE_DIRECTORY);
        let metadata = private
            .join(RECORD_FILE)
            .metadata()
            .expect("record metadata");
        let text = std::fs::read_to_string(private.join(PRIVATE_COMMIT_FILE)).expect("marker");

        let line = text
            .strip_suffix('\n')
            .expect("one line ending in a newline");
        let (id, digest) = line
            .split_once(' ')
            .expect("two fields separated by one space");
        assert_eq!(id, box_id, "the first field must be the box id");
        assert_eq!(id.len(), "box-".len() + 16);
        assert!(id.starts_with("box-") && id[4..].bytes().all(|byte| byte.is_ascii_hexdigit()));
        let digest = digest
            .strip_prefix("sha256:")
            .expect("the second field names its algorithm");
        assert_eq!(digest.len(), 64, "the digest must be a SHA-256 in hex");
        assert!(digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_eq!(line.matches(':').count(), 1);
        assert_ne!(text, format!("{}:{}\n", metadata.dev(), metadata.ino()));
    }

    fn configured_box_as(operator_home: &Path, parent: &Path, supplied: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;

        let root = parent.join("box");
        std::fs::create_dir(&root).expect("caller-owned box directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("private root mode");
        let mut opened = with_operator_home(operator_home, || {
            BoxRoot::open_directory(&root).expect("empty box opens")
        });
        opened
            .settle_identity(Some(supplied))
            .expect("a supplied identity settles");
        let mut record = record_for(&opened);
        record.version = crate::record::config::SUPPLIED_IDENTITY_RECORD_VERSION;
        opened
            .initialize_first_use(&record)
            .expect("first use completes");
        root
    }

    #[test]
    fn a_supplied_identity_names_a_new_box_and_survives_reopen() {
        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let supplied = "claude-code-wit-3f9a1c0e7b2d4a6f";
        let root = configured_box_as(operator_home.path(), parent.path(), supplied);

        for again in [None, Some(supplied)] {
            let mut reopened = with_operator_home(operator_home.path(), || {
                BoxRoot::open_directory(&root).expect("a configured box opens")
            });
            reopened
                .settle_identity(again)
                .expect("the stored identity settles");
            assert!(reopened.is_configured());
            assert_eq!(reopened.box_id(), supplied);
        }
    }

    #[test]
    fn a_supplied_identity_that_differs_from_the_stored_one_is_refused() {
        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let (generated_root, generated) = configured_box(operator_home.path(), parent.path());
        let supplied_parent = tempfile::tempdir().expect("second box parent");
        let supplied_root = configured_box_as(
            operator_home.path(),
            supplied_parent.path(),
            "probe-3f9a1c0e7b2d4a6f",
        );

        for (root, stored, other) in [
            (
                &generated_root,
                generated.as_str(),
                "probe-3f9a1c0e7b2d4a6f",
            ),
            (
                &supplied_root,
                "probe-3f9a1c0e7b2d4a6f",
                "probe-0000000000000000",
            ),
        ] {
            let mut reopened = with_operator_home(operator_home.path(), || {
                BoxRoot::open_directory(root).expect("a configured box opens")
            });
            let error = reopened
                .settle_identity(Some(other))
                .expect_err("a different identity must be refused");
            let message = error.to_string();
            assert!(
                message.contains(&format!("box ID {other:?} does not match"))
                    && message.contains(&format!("whose ID is {stored:?}")),
                "{message}"
            );
        }
    }

    #[test]
    fn a_malformed_supplied_identity_is_refused_before_the_box_has_one() {
        use std::os::unix::fs::PermissionsExt as _;

        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let root = parent.path().join("box");
        std::fs::create_dir(&root).expect("caller-owned box directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("private root mode");
        for malformed in [
            "",
            "probe",
            "probe-3f9a1c0e",
            "probe-3F9A1C0E7B2D4A6F",
            "-probe-3f9a1c0e7b2d4a6f",
            ".probe-3f9a1c0e7b2d4a6f",
            "pro/be-3f9a1c0e7b2d4a6f",
            "claude-code-with-3f9a1c0e7b2d4a6f",
        ] {
            let mut opened = with_operator_home(operator_home.path(), || {
                BoxRoot::open_directory(&root).expect("empty box opens")
            });
            let error = opened
                .settle_identity(Some(malformed))
                .expect_err("a malformed identity must be refused");
            assert!(
                error
                    .to_string()
                    .contains(&format!("box ID {malformed:?} is invalid")),
                "{error}"
            );
            assert!(!root.join(PRIVATE_DIRECTORY).join(RECORD_FILE).exists());
        }
    }

    #[test]
    fn no_supplied_identity_generates_one_as_before() {
        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let (_root, generated) = configured_box(operator_home.path(), parent.path());
        assert!(
            generated
                .strip_prefix("box-")
                .is_some_and(|digits| digits.len() == 16
                    && digits
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())),
            "{generated}"
        );
    }

    #[test]
    fn a_copied_box_directory_with_the_same_bytes_opens_as_the_same_box() {
        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let (root, box_id) = configured_box(operator_home.path(), parent.path());
        let copy = parent.path().join("copy");
        copy_tree(&root, &copy);
        let original = root.join(PRIVATE_DIRECTORY).join(RECORD_FILE);
        let copied = copy.join(PRIVATE_DIRECTORY).join(RECORD_FILE);
        assert_ne!(
            original.metadata().expect("original record").ino(),
            copied.metadata().expect("copied record").ino(),
            "the copy must hold a different record inode"
        );
        assert_eq!(
            std::fs::read(&original).expect("original bytes"),
            std::fs::read(&copied).expect("copied bytes")
        );

        let opened = with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&copy).expect("a copy with the same bytes opens")
        });
        assert!(opened.is_configured());
        assert_eq!(opened.box_id(), box_id);
    }

    #[test]
    fn a_committed_record_that_no_longer_parses_refuses_with_its_own_parse_error() {
        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let (root, box_id) = configured_box(operator_home.path(), parent.path());
        let record_path = root.join(PRIVATE_DIRECTORY).join(RECORD_FILE);
        let stale = valid_record_at(&root, operator_home.path(), &box_id).replacen(
            &format!("version = {}", crate::record::config::RECORD_VERSION),
            "version = 999",
            1,
        );
        OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&record_path)
            .and_then(|mut file| file.write_all(stale.as_bytes()))
            .expect("rewrite the record in place");

        let error = with_operator_home(operator_home.path(), || BoxRoot::open_directory(&root))
            .expect_err("a record this build cannot read must be refused");
        let message = error.to_string();
        assert!(
            message.contains("box record is version 999, but this build understands"),
            "the refusal must be the record's own: {message}"
        );
        assert!(!message.contains("no valid private record"), "{message}");
    }

    #[test]
    fn a_pending_record_that_does_not_match_the_marker_is_not_installed() {
        use std::os::unix::fs::PermissionsExt as _;

        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let (root, _) = configured_box(operator_home.path(), parent.path());
        let private = root.join(PRIVATE_DIRECTORY);
        let record_path = private.join(RECORD_FILE);
        let pending_path = private.join(PENDING_RECORD_FILE);
        let stored = std::fs::read_to_string(private.join(PRIVATE_COMMIT_FILE)).expect("marker");

        let replaced = valid_record_at(&root, operator_home.path(), "box-eeeeeeeeeeeeeeee");
        OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&record_path)
            .and_then(|mut file| file.write_all(replaced.as_bytes()))
            .expect("rewrite the record in place");
        let stray = valid_record_at(&root, operator_home.path(), "box-dddddddddddddddd");
        std::fs::write(&pending_path, &stray).expect("stray pending record");
        std::fs::set_permissions(&pending_path, std::fs::Permissions::from_mode(0o600))
            .expect("pending mode");

        let error = with_operator_home(operator_home.path(), || BoxRoot::open_directory(&root))
            .expect_err("neither the record nor the pending record matches the marker");
        let message = error.to_string();
        assert!(
            message.contains(&format!(
                "its record identity is {}, but the committed record has identity \
                 box-eeeeeeeeeeeeeeee sha256:{}.",
                stored.trim_end(),
                sha256_hex(replaced.as_bytes())
            )),
            "{message}"
        );
        assert_eq!(
            std::fs::read_to_string(&record_path).expect("the record remains"),
            replaced,
            "the stray pending record must not be installed over the record"
        );
        assert_eq!(
            std::fs::read_to_string(&pending_path).expect("the pending record remains"),
            stray
        );
    }

    /// Reduce a configured box's private directory to its record and its marker alone.
    fn keep_only_record_and_marker(private: &Path) {
        for entry in std::fs::read_dir(private).expect("private entries") {
            let entry = entry.expect("private entry");
            let name = entry.file_name();
            if name == RECORD_FILE || name == PRIVATE_COMMIT_FILE {
                continue;
            }
            if entry.file_type().expect("entry type").is_dir() {
                std::fs::remove_dir_all(entry.path()).expect("remove a generated directory");
            } else {
                std::fs::remove_file(entry.path()).expect("remove a generated file");
            }
        }
        assert_eq!(children(private), [RECORD_FILE, PRIVATE_COMMIT_FILE]);
    }

    fn rewrite_in_place(path: &Path, contents: &str) {
        OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(path)
            .and_then(|mut file| file.write_all(contents.as_bytes()))
            .expect("rewrite the record in place");
    }

    #[test]
    fn a_marker_beside_an_edited_record_refuses_without_sibling_directories() {
        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let (root, _) = configured_box(operator_home.path(), parent.path());
        let private = root.join(PRIVATE_DIRECTORY);
        keep_only_record_and_marker(&private);
        let record_path = private.join(RECORD_FILE);
        let marker_path = private.join(PRIVATE_COMMIT_FILE);
        let stored = std::fs::read_to_string(&marker_path).expect("marker");
        let replacement = valid_record_at(&root, operator_home.path(), "box-ffffffffffffffff");
        rewrite_in_place(&record_path, &replacement);

        let error = with_operator_home(operator_home.path(), || BoxRoot::open_directory(&root))
            .expect_err("a marker beside a record it does not describe must be refused");
        let message = error.to_string();
        assert!(
            message.contains(&format!(
                "its record identity is {}, but the committed record has identity \
                 box-ffffffffffffffff sha256:{}.",
                stored.trim_end(),
                sha256_hex(replacement.as_bytes())
            )),
            "the refusal must name both identities: {message}"
        );
        assert_eq!(
            std::fs::read_to_string(&marker_path).expect("the marker remains"),
            stored,
            "the open must not rewrite the marker"
        );
        assert_eq!(
            std::fs::read_to_string(&record_path).expect("the record remains"),
            replacement,
            "the open must not rewrite the record"
        );
        assert_eq!(
            children(&private),
            [RECORD_FILE, PRIVATE_COMMIT_FILE],
            "the open must not re-initialize the private directory"
        );
    }

    #[test]
    fn a_marker_beside_an_unreadable_record_refuses_without_sibling_directories() {
        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let (root, box_id) = configured_box(operator_home.path(), parent.path());
        let private = root.join(PRIVATE_DIRECTORY);
        keep_only_record_and_marker(&private);
        let record_path = private.join(RECORD_FILE);
        let marker_path = private.join(PRIVATE_COMMIT_FILE);
        let stored = std::fs::read_to_string(&marker_path).expect("marker");
        let stale = valid_record_at(&root, operator_home.path(), &box_id).replacen(
            &format!("version = {}", crate::record::config::RECORD_VERSION),
            "version = 999",
            1,
        );
        rewrite_in_place(&record_path, &stale);

        let error = with_operator_home(operator_home.path(), || BoxRoot::open_directory(&root))
            .expect_err("a marker beside a record this build cannot read must be refused");
        let message = error.to_string();
        assert!(
            message.contains("box record is version 999, but this build understands"),
            "the refusal must be the record's own: {message}"
        );
        assert!(!message.contains("no valid private record"), "{message}");
        assert_eq!(
            std::fs::read_to_string(&marker_path).expect("the marker remains"),
            stored
        );
        assert_eq!(
            std::fs::read_to_string(&record_path).expect("the record remains"),
            stale
        );
        assert_eq!(children(&private), [RECORD_FILE, PRIVATE_COMMIT_FILE]);
    }

    #[test]
    fn a_record_without_a_marker_still_recovers_as_an_interrupted_first_use() {
        let operator_home = tempfile::tempdir().expect("operator home");
        let parent = tempfile::tempdir().expect("box parent");
        let (root, _) = configured_box(operator_home.path(), parent.path());
        let private = root.join(PRIVATE_DIRECTORY);
        keep_only_record_and_marker(&private);
        std::fs::remove_file(private.join(PRIVATE_COMMIT_FILE)).expect("remove the marker");
        let record_path = private.join(RECORD_FILE);
        let before = std::fs::read_to_string(&record_path).expect("record");

        let opened = with_operator_home(operator_home.path(), || {
            BoxRoot::open_directory(&root).expect("a record without a marker is recoverable")
        });
        assert!(
            !opened.is_configured(),
            "a record without a marker must not open as configured"
        );
        assert_eq!(children(&private), [RECORD_FILE]);
        assert_eq!(
            std::fs::read_to_string(&record_path).expect("the record remains"),
            before
        );
    }

    #[test]
    fn a_marker_under_the_first_use_mode_refuses_and_is_not_re_initialized() {
        use std::os::unix::fs::PermissionsExt as _;

        for edited in [true, false] {
            let operator_home = tempfile::tempdir().expect("operator home");
            let parent = tempfile::tempdir().expect("box parent");
            let (root, _) = configured_box(operator_home.path(), parent.path());
            let private = root.join(PRIVATE_DIRECTORY);
            keep_only_record_and_marker(&private);
            for name in ["bin", "run", "trust"] {
                std::fs::remove_dir_all(root.join(name)).expect("remove a layout directory");
            }
            assert_eq!(children(&root), [PRIVATE_DIRECTORY]);
            std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o1700))
                .expect("first-use private mode");
            let record_path = private.join(RECORD_FILE);
            let marker_path = private.join(PRIVATE_COMMIT_FILE);
            let stored = std::fs::read_to_string(&marker_path).expect("marker");
            let record = if edited {
                let replacement =
                    valid_record_at(&root, operator_home.path(), "box-ffffffffffffffff");
                rewrite_in_place(&record_path, &replacement);
                replacement
            } else {
                std::fs::read_to_string(&record_path).expect("record")
            };

            let error = with_operator_home(operator_home.path(), || BoxRoot::open_directory(&root))
                .expect_err("a marker under the first-use mode must be refused");
            let message = error.to_string();
            if edited {
                assert!(
                    message.contains(&format!(
                        "its record identity is {}, but the committed record has identity \
                         box-ffffffffffffffff sha256:{}.",
                        stored.trim_end(),
                        sha256_hex(record.as_bytes())
                    )),
                    "the refusal must name both identities: {message}"
                );
            } else {
                assert!(
                    message.contains("contains no valid private record"),
                    "a marker that matches its record is not a first-use state: {message}"
                );
            }
            assert_eq!(
                private
                    .metadata()
                    .expect("private metadata")
                    .permissions()
                    .mode()
                    & 0o7777,
                0o1700,
                "the open must not change the private directory mode"
            );
            assert_eq!(
                std::fs::read_to_string(&marker_path).expect("the marker remains"),
                stored
            );
            assert_eq!(
                std::fs::read_to_string(&record_path).expect("the record remains"),
                record
            );
            assert_eq!(children(&private), [RECORD_FILE, PRIVATE_COMMIT_FILE]);
            assert_eq!(children(&root), [PRIVATE_DIRECTORY]);
        }
    }
}
