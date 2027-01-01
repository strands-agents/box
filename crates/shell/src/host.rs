//! The host folders the Shell serves, the effects that act on the identity a path resolved to
//! (docs/design/decisions.md#a-resolved-token-binds-the-object-it-names), and the host's `uname`.

use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use strands_shell::os::{
    DirEntry, Fd, FdKind, FileStat, FileTimes, OpenFlags, Process, SystemInfo, TimeChange,
};

use crate::kernel::Follow;
use crate::writes::Writer;

/// The channel depth of one host writer, in chunks.
const HOST_WRITER_DEPTH: usize = 16;

/// The channel depth of one host reader, in chunks.
const HOST_READER_DEPTH: usize = 16;

/// The bytes one host reader reads into each chunk.
// The channel counts chunks, so this size and `HOST_READER_DEPTH` set how many bytes one reader
// holds ahead of its command. The Shell takes a chunk's bytes from the front without moving
// the rest, so a larger chunk costs memory and not time.
const HOST_READ_CHUNK: usize = 16 * 1024;

/// The bytes of a host file its open reads before the command reads any.
// A command that reads a file and writes it back, such as `tr a b < f > f`, keeps the bytes read
// here, and a read that fails within them fails the open.
const HOST_READ_AT_OPEN: usize = 1024 * 1024;

/// One reader task that still sends a host file, and the file it reads.
struct Reading {
    device: u64,
    inode: u64,
    sender: tokio::sync::mpsc::WeakSender<bytes::Bytes>,
}

/// The most reads that ended early one Call reports.
const LATE_READS_KEPT: usize = 16;

/// The host files that reader tasks on one Program's filesystem still send, and the reads that
/// ended early, shared by every Call's kernel.
#[derive(Default)]
pub(crate) struct Readers {
    reading: StdMutex<Vec<Reading>>,
    late: StdMutex<Vec<String>>,
}

impl Readers {
    /// Remember that a task sends the file through `sender` until its reader closes.
    fn track(&self, device: u64, inode: u64, sender: tokio::sync::mpsc::WeakSender<bytes::Bytes>) {
        let mut reading = self.live();
        reading.push(Reading {
            device,
            inode,
            sender,
        });
    }

    /// Whether a reader still waits for bytes of the file.
    fn hold(&self, device: u64, inode: u64) -> bool {
        self.live()
            .iter()
            .any(|reading| reading.device == device && reading.inode == inode)
    }

    /// Remember a read that ended before the file's end, for the Call that ends next.
    fn ended_early(&self, read: String) {
        let mut late = self
            .late
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if late.len() < LATE_READS_KEPT {
            late.push(read);
        }
    }

    /// Each read that ended early since the last look, as the file's name and what happened.
    pub(crate) fn take_ended_early(&self) -> Vec<String> {
        std::mem::take(
            &mut *self
                .late
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// The tasks whose reader is still open; one that finished or whose reader closed is forgotten.
    fn live(&self) -> std::sync::MutexGuard<'_, Vec<Reading>> {
        let mut reading = self
            .reading
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reading.retain(|task| {
            task.sender
                .upgrade()
                .is_some_and(|sender| !sender.is_closed())
        });
        reading
    }
}

/// One host folder the Shell names at `visible`.
#[derive(Debug, Clone)]
pub(crate) struct Mount {
    visible: String,
    source: PathBuf,
}

/// Every host folder the Shell serves.
#[derive(Debug, Clone, Default)]
pub(crate) struct Mounts(Vec<Mount>);

/// The object a resolved host path named when it was resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum HostIdentity {
    Present {
        path: PathBuf,
        parent: PathBuf,
        root: PathBuf,
        device: u64,
        inode: u64,
        parent_device: u64,
        parent_inode: u64,
    },
    Missing {
        path: PathBuf,
        parent: PathBuf,
        root: PathBuf,
        parent_device: u64,
        parent_inode: u64,
    },
    Unavailable {
        path: PathBuf,
    },
}

/// The refusal for an object that is not the one admission judged.
pub(super) fn stale_resolution() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "filesystem identity changed during effect admission",
    )
}

impl Mounts {
    /// Serve each `(source, visible)` pair, in order.
    pub(crate) fn new(binds: &[(&str, &str)]) -> Self {
        Self(
            binds
                .iter()
                .map(|(source, visible)| Mount {
                    visible: strands_shell::vfs::normalize(visible),
                    source: PathBuf::from(source),
                })
                .collect(),
        )
    }

    /// Each `(source, visible)` pair this table serves.
    pub(crate) fn binds(&self) -> impl Iterator<Item = (&Path, &str)> {
        self.0
            .iter()
            .map(|mount| (mount.source.as_path(), mount.visible.as_str()))
    }

    /// Whether `abs` is itself a mount point.
    pub(super) fn is_mount_point(&self, abs: &str) -> bool {
        self.0.iter().any(|mount| mount.visible == abs)
    }

    /// Whether `abs` is at or below a mount point.
    pub(super) fn serves(&self, abs: &str) -> bool {
        self.below(abs).is_some()
    }

    /// The mount `abs` lies at or below, and the components below its mount point.
    fn below<'a>(&self, abs: &'a str) -> Option<(&Mount, Vec<&'a str>)> {
        self.0
            .iter()
            .filter_map(|mount| {
                let rest = if mount.visible == "/" {
                    Some(abs)
                } else if abs == mount.visible {
                    Some("")
                } else {
                    abs.strip_prefix(mount.visible.as_str())
                        .and_then(|rest| rest.strip_prefix('/'))
                };
                rest.map(|rest| (mount, rest))
            })
            .max_by_key(|(mount, _)| mount.visible.len())
            .map(|(mount, rest)| (mount, rest.split('/').filter(|c| !c.is_empty()).collect()))
    }

    /// The host path and canonical mount root `abs` names, with every symlink followed, or `None`
    /// when it names nothing this table serves.
    pub(super) fn resolve_host(&self, abs: &str) -> Option<(PathBuf, PathBuf)> {
        let (mount, rest) = self.below(abs)?;
        let base = std::fs::canonicalize(&mount.source).unwrap_or_else(|_| mount.source.clone());
        if rest.is_empty() {
            return Some((mount.source.clone(), base));
        }
        let mut host = mount.source.clone();
        host.extend(&rest);
        if let Ok(canonical) = std::fs::canonicalize(&host) {
            return canonical.starts_with(&base).then_some((canonical, base));
        }
        if host.symlink_metadata().is_ok() {
            return None;
        }
        if let Some(parent) = host.parent()
            && let Ok(canonical_parent) = std::fs::canonicalize(parent)
            && !canonical_parent.starts_with(&base)
        {
            return None;
        }
        Some((host, base))
    }

    /// [`Self::resolve_host`] per `follow`; a mount point always follows.
    pub(super) fn resolve_host_for(&self, abs: &str, follow: Follow) -> Option<(PathBuf, PathBuf)> {
        if follow == Follow::Yes || self.is_mount_point(abs) {
            return self.resolve_host(abs);
        }
        let (parent, leaf) = split_leaf(abs);
        if leaf.is_empty() {
            return self.resolve_host(abs);
        }
        let (host_parent, base) = self.resolve_host(parent)?;
        Some((host_parent.join(leaf), base))
    }

    /// The host path `abs` spells below its mount, with no host symlink followed.
    fn spelled_host(&self, abs: &str) -> Option<PathBuf> {
        let (mount, rest) = self.below(abs)?;
        let mut spelled =
            std::fs::canonicalize(&mount.source).unwrap_or_else(|_| mount.source.clone());
        spelled.extend(rest);
        Some(spelled)
    }

    /// The spelling of `abs` with each host symlink below its mount followed, per `follow`.
    ///
    /// `None` keeps the caller's spelling: a mount point, a missing parent, or an identity outside
    /// the mount.
    pub(super) fn canonical_spelling(&self, abs: &str, follow: Follow) -> Option<String> {
        if self.is_mount_point(abs) {
            return None;
        }
        let (mount, rest) = self.below(abs)?;
        let base = std::fs::canonicalize(&mount.source).ok()?;
        let (leaf, parent_rest) = rest.split_last()?;
        let mut host_parent = mount.source.clone();
        host_parent.extend(parent_rest);
        let mut canonical = std::fs::canonicalize(&host_parent).ok()?.join(leaf);
        if follow == Follow::Yes
            && let Ok(target) = std::fs::canonicalize(&canonical)
        {
            canonical = target;
        }
        let tail = canonical.strip_prefix(&base).ok()?.to_str()?;
        if tail.is_empty() {
            return Some(mount.visible.clone());
        }
        Some(format!("{}/{tail}", mount.visible.trim_end_matches('/')))
    }

    /// Pin the object `abs` names, per `follow`.
    pub(super) fn identity(&self, abs: &str, follow: Follow) -> Option<HostIdentity> {
        let (path, base) = self.resolve_host_for(abs, follow)?;
        let parent = path.parent()?.canonicalize().ok()?;
        let mount_point = self.is_mount_point(abs);
        if !mount_point
            && let Some(spelled) = self.spelled_host(abs)
            && path.file_name().map(|leaf| parent.join(leaf)) != Some(spelled)
        {
            return Some(HostIdentity::Unavailable { path });
        }
        let root = if parent.starts_with(&base) {
            base
        } else if mount_point {
            parent.clone()
        } else {
            return Some(HostIdentity::Unavailable { path });
        };
        pinned_identity(path, parent, root, follow)
    }
}

/// The parent of `abs` and its last component.
pub(super) fn split_leaf(abs: &str) -> (&str, &str) {
    match abs.rfind('/') {
        Some(0) => ("/", &abs[1..]),
        Some(index) => (&abs[..index], &abs[index + 1..]),
        None => ("", abs),
    }
}

fn c_name(name: &std::ffi::OsStr) -> io::Result<CString> {
    CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "host path contains a NUL byte"))
}

/// Pin `path` by the parent reached from `root` one component at a time, with no symlink followed.
fn pinned_identity(
    path: PathBuf,
    parent: PathBuf,
    root: PathBuf,
    follow: Follow,
) -> Option<HostIdentity> {
    let directory = open_beneath(&root, &parent).ok()?;
    let parent_metadata = directory.metadata().ok()?;
    let leaf = c_name(path.file_name()?).ok()?;
    let flags = if follow == Follow::Yes {
        0
    } else {
        libc::AT_SYMLINK_NOFOLLOW
    };
    let mut leaf_stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: directory and leaf are owned, valid handles; leaf_stat is written before it is read.
    let statted = unsafe {
        libc::fstatat(
            directory.as_raw_fd(),
            leaf.as_ptr(),
            leaf_stat.as_mut_ptr(),
            flags,
        )
    };
    if statted == 0 {
        // SAFETY: fstatat returned 0, so leaf_stat is initialized.
        let leaf_stat = unsafe { leaf_stat.assume_init() };
        return Some(HostIdentity::Present {
            path,
            parent,
            root,
            #[allow(clippy::unnecessary_cast)]
            device: leaf_stat.st_dev as u64,
            #[allow(clippy::unnecessary_cast)]
            inode: leaf_stat.st_ino as u64,
            parent_device: parent_metadata.dev(),
            parent_inode: parent_metadata.ino(),
        });
    }
    if io::Error::last_os_error().kind() == io::ErrorKind::NotFound {
        return Some(HostIdentity::Missing {
            path,
            parent,
            root,
            parent_device: parent_metadata.dev(),
            parent_inode: parent_metadata.ino(),
        });
    }
    Some(HostIdentity::Unavailable { path })
}

/// Open `directory` from `root` one component at a time, refusing a symlink at every component.
fn open_beneath(root: &Path, directory: &Path) -> io::Result<File> {
    let relative = directory
        .strip_prefix(root)
        .map_err(|_| stale_resolution())?;
    let mut current = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(root)?;
    for component in relative.components() {
        let Component::Normal(name) = component else {
            return Err(stale_resolution());
        };
        let name = c_name(name)?;
        // SAFETY: current and name are owned, valid handles. The returned descriptor is checked.
        let descriptor = unsafe {
            libc::openat(
                current.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            )
        };
        if descriptor < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned this owned descriptor and File closes it once.
        current = unsafe { File::from_raw_fd(descriptor) };
    }
    Ok(current)
}

/// The pinned parent of `host_path` and its leaf name, or the stale refusal.
fn opened_parent(host_path: &Path, expected: &HostIdentity) -> io::Result<(File, CString)> {
    let (identity_path, parent, root, parent_device, parent_inode) = match expected {
        HostIdentity::Present {
            path,
            parent,
            root,
            parent_device,
            parent_inode,
            ..
        }
        | HostIdentity::Missing {
            path,
            parent,
            root,
            parent_device,
            parent_inode,
        } => (path, parent, root, *parent_device, *parent_inode),
        HostIdentity::Unavailable { .. } => return Err(stale_resolution()),
    };
    if identity_path != host_path {
        return Err(stale_resolution());
    }
    let directory = open_beneath(root, parent)?;
    let metadata = directory.metadata()?;
    if metadata.dev() != parent_device || metadata.ino() != parent_inode {
        return Err(stale_resolution());
    }
    let leaf = c_name(host_path.file_name().ok_or_else(stale_resolution)?)?;
    Ok((directory, leaf))
}

fn last_result(result: libc::c_int) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Open the pinned file.
fn open_file(
    host_path: &Path,
    flags: &OpenFlags,
    expected: Option<&HostIdentity>,
) -> io::Result<File> {
    let expected = expected.ok_or_else(stale_resolution)?;
    let (parent, leaf) = opened_parent(host_path, expected)?;
    let mut open_flags = if flags.write && (flags.read || flags.append) {
        libc::O_RDWR
    } else if flags.write {
        libc::O_WRONLY
    } else {
        libc::O_RDONLY
    };
    open_flags |= libc::O_CLOEXEC | libc::O_NOFOLLOW;
    if flags.create {
        open_flags |= libc::O_CREAT;
    }
    // The kernel finds the end at each write, so it never lands on what another writer added.
    if flags.append {
        open_flags |= libc::O_APPEND;
    }
    match expected {
        HostIdentity::Present { .. } => {}
        HostIdentity::Missing { .. } => {
            if !flags.create {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "host path does not exist",
                ));
            }
            open_flags |= libc::O_EXCL;
        }
        HostIdentity::Unavailable { .. } => return Err(stale_resolution()),
    }
    // SAFETY: parent and leaf are owned, valid handles. The returned descriptor is checked.
    let descriptor = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            leaf.as_ptr(),
            open_flags,
            0o666 as libc::c_uint,
        )
    };
    if descriptor < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned this owned descriptor and File closes it once.
    let file = unsafe { File::from_raw_fd(descriptor) };
    let metadata = file.metadata()?;
    if let HostIdentity::Present { device, inode, .. } = expected
        && (metadata.dev() != *device || metadata.ino() != *inode)
    {
        return Err(stale_resolution());
    }
    // An append opens both ends of a pipe, which takes the bytes and loses them at the close.
    if flags.append && metadata.file_type().is_fifo() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a pipe has no end to append to",
        ));
    }
    if flags.truncate {
        file.set_len(0)?;
    }
    Ok(file)
}

/// Open the pinned file as a descriptor of `proc`.
///
/// A read that fails past the first [`HOST_READ_AT_OPEN`] bytes, or finds the file shorter than
/// it was at the open, reaches the command as the end of the file, so an open that would empty or
/// write over a file `readers` still holds is refused. A write reaches the host before the writer's `write`
/// returns, so a command's status follows its bytes.
pub(super) async fn open(
    proc: &mut Process,
    host_path: &Path,
    flags: &OpenFlags,
    expected: Option<&HostIdentity>,
    readers: &Arc<Readers>,
    name: &str,
) -> io::Result<(Fd, Option<Writer>)> {
    // A write that is not an append starts at the start of the file. It empties the file at the
    // open, or can write over bytes the reader has not taken yet, which the reader then takes
    // for the file's own. So it is refused while a reader of this filesystem still has bytes of the
    // file to come. `truncate` is asked on its own because `open_file` empties the file for it
    // whatever the other flags are.
    if (flags.truncate || (flags.write && !flags.append))
        && let Some(HostIdentity::Present { device, inode, .. }) = expected
        && readers.hold(*device, *inode)
    {
        return Err(io::Error::new(
            io::ErrorKind::ResourceBusy,
            "this file is still being read; write to another file, then rename it over this one",
        ));
    }
    let file = open_file(host_path, flags, expected)?;
    if flags.read && !flags.write {
        // The first `HOST_READ_AT_OPEN` bytes are read here, so a read that fails within them,
        // such as of a directory, fails the open. Beyond them a reader holds at most
        // `HOST_READER_DEPTH` chunks in memory, whatever the file's size.
        //
        // A regular file is read to the length it had at the open, so `cat f >> f` ends. A
        // length of 0 bounds nothing, because procfs reports 0 for files that hold content, and
        // neither does the length of a pipe, which some systems report as the bytes waiting in it.
        let metadata = file.metadata()?;
        let length = read_length(metadata.is_file(), metadata.len());
        let mut reader = file.take(length);
        let mut start = Vec::new();
        reader
            .by_ref()
            .take(HOST_READ_AT_OPEN as u64)
            .read_to_end(&mut start)?;
        let (tx, rx) = strands_shell::os::pipe(HOST_READER_DEPTH);
        if start.len() == HOST_READ_AT_OPEN && reader.limit() > 0 {
            readers.track(metadata.dev(), metadata.ino(), tx.downgrade());
            let late = Late {
                readers: Arc::clone(readers),
                name: name.to_string(),
                bounded: length != u64::MAX,
            };
            tokio::task::spawn_local(send_rest(reader, tx, late));
        }
        let fd = proc.alloc_fd(FdKind::ChannelReader {
            rx,
            buf: bytes::Bytes::from(start),
        })?;
        return Ok((fd, None));
    }
    if !flags.write {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid open flags",
        ));
    }
    let (tx, rx) = strands_shell::os::pipe(HOST_WRITER_DEPTH);
    let sender = tx.downgrade();
    let failed = Arc::new(AtomicBool::new(false));
    let fd = proc.alloc_fd(FdKind::ChannelWriter {
        tx,
        error_flag: Some(Arc::clone(&failed)),
    })?;
    let drain = Box::pin(drain(rx, file, failed));
    let truncated = flags.truncate;
    Ok((
        fd,
        Some(Writer {
            drain,
            sender,
            truncated,
        }),
    ))
}

/// Send the rest of `file` in chunks, and answer whether it reached the file's end, not a reader
/// that closed, or fail with the read error that stopped it.
async fn fill(
    mut file: impl io::Read,
    mut chunk: Vec<u8>,
    tx: &tokio::sync::mpsc::Sender<bytes::Bytes>,
) -> io::Result<bool> {
    loop {
        let bytes = read_chunk(&mut file, &mut chunk)?;
        if bytes.is_empty() {
            return Ok(true);
        }
        if tx.send(bytes).await.is_err() {
            return Ok(false);
        }
    }
}

/// How far a read of a host file goes: a regular file's length at the open, and otherwise its end.
fn read_length(is_file: bool, length: u64) -> u64 {
    if is_file && length > 0 {
        length
    } else {
        u64::MAX
    }
}

/// Where a reader task reports a read that ended early.
struct Late {
    readers: Arc<Readers>,
    name: String,
    /// Whether the read stops at the length the file had at the open.
    bounded: bool,
}

/// Send the rest of `reader`, and report a failed read, or a file that ended before the length it
/// had at the open, once the reader has taken every chunk before that point.
///
/// After a failed read the stream stays open until the reader closes, so the command waits for
/// the Shell's timeout, and neither it nor a command after it takes the first part for the file.
async fn send_rest<R: io::Read>(
    mut reader: io::Take<R>,
    tx: tokio::sync::mpsc::Sender<bytes::Bytes>,
    late: Late,
) {
    let (what, failed) = match fill(&mut reader, vec![0; HOST_READ_CHUNK], &tx).await {
        Ok(true) if late.bounded && reader.limit() > 0 => (
            "the file is shorter than it was when it was opened".to_string(),
            false,
        ),
        Ok(_) => return,
        Err(error) => (
            format!("a read failed before the end of the file: {error}"),
            true,
        ),
    };
    // A reader that closes with chunks still waiting, as `head -c 10` does, did not need the rest.
    if tx.reserve_many(tx.max_capacity()).await.is_ok() {
        late.readers.ended_early(format!("{}: {what}", late.name));
        if failed {
            tx.closed().await;
        }
    }
}

/// Read the next chunk of `file` through `chunk`, empty at the file's end.
fn read_chunk(file: &mut impl io::Read, chunk: &mut [u8]) -> io::Result<bytes::Bytes> {
    loop {
        match file.read(chunk) {
            Ok(read) => return Ok(bytes::Bytes::copy_from_slice(&chunk[..read])),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

/// Write each chunk to `file` as it arrives, before the writer sees it accepted, and end with the
/// bytes written, or the error that stopped the write partway.
async fn drain(
    mut rx: tokio::sync::mpsc::Receiver<bytes::Bytes>,
    mut file: File,
    failed: Arc<AtomicBool>,
) -> io::Result<u64> {
    let mut written = 0_u64;
    while let Some(chunk) = rx.recv().await {
        if let Err(error) = file.write_all(&chunk) {
            failed.store(true, Ordering::Relaxed);
            return Err(error);
        }
        written += chunk.len() as u64;
    }
    Ok(written)
}

/// List a host directory.
pub(super) fn list_dir(host_path: &Path) -> io::Result<Vec<DirEntry>> {
    let mut entries = Vec::new();
    for entry in std::fs::read_dir(host_path)? {
        let entry = entry?;
        let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
        entries.push(DirEntry {
            name: entry.file_name().to_string_lossy().into_owned(),
            is_dir,
        });
    }
    Ok(entries)
}

/// The metadata of a host path, per `follow`.
pub(super) fn stat(path: &Path, follow: Follow) -> FileStat {
    let metadata = match follow {
        Follow::Yes => std::fs::metadata(path),
        Follow::No => std::fs::symlink_metadata(path),
    };
    let Ok(meta) = metadata else {
        return FileStat::default();
    };
    FileStat {
        exists: true,
        is_file: meta.is_file(),
        is_dir: meta.is_dir(),
        is_symlink: meta.is_symlink(),
        len: meta.len(),
        mode: meta.mode(),
        modified: meta.modified().ok(),
        accessed: meta.accessed().ok(),
        ..FileStat::default()
    }
}

/// Whether a host path exists, or allows `mode`.
pub(super) fn access(host_path: &Path, mode: i32) -> bool {
    let Ok(meta) = std::fs::metadata(host_path) else {
        return false;
    };
    !(mode & strands_shell::os::ACCESS_W != 0 && meta.permissions().readonly())
}

/// Whether a host path is a regular file with an execute bit.
pub(super) fn is_executable(host_path: &Path) -> bool {
    std::fs::metadata(host_path).is_ok_and(|meta| meta.is_file() && meta.mode() & 0o111 != 0)
}

/// Remove the pinned name, as a directory when `directory`.
pub(super) fn unlink(
    host_path: &Path,
    expected: Option<&HostIdentity>,
    directory: bool,
) -> io::Result<()> {
    let expected = expected.ok_or_else(stale_resolution)?;
    let (parent, leaf) = opened_parent(host_path, expected)?;
    let flags = if directory { libc::AT_REMOVEDIR } else { 0 };
    // SAFETY: parent and leaf are owned, valid handles.
    last_result(unsafe { libc::unlinkat(parent.as_raw_fd(), leaf.as_ptr(), flags) })
}

/// Create a directory at the pinned name.
pub(super) fn create_directory(
    host_path: &Path,
    expected: Option<&HostIdentity>,
) -> io::Result<()> {
    let expected = expected.ok_or_else(stale_resolution)?;
    let (parent, leaf) = opened_parent(host_path, expected)?;
    // SAFETY: parent and leaf are owned, valid handles.
    last_result(unsafe { libc::mkdirat(parent.as_raw_fd(), leaf.as_ptr(), 0o777) })
}

/// Rename one pinned name onto another.
pub(super) fn rename(
    from: &Path,
    from_expected: Option<&HostIdentity>,
    to: &Path,
    to_expected: Option<&HostIdentity>,
) -> io::Result<()> {
    let from_expected = from_expected.ok_or_else(stale_resolution)?;
    let to_expected = to_expected.ok_or_else(stale_resolution)?;
    let (from_parent, from_leaf) = opened_parent(from, from_expected)?;
    let (to_parent, to_leaf) = opened_parent(to, to_expected)?;
    // SAFETY: both parent and leaf pairs are owned, valid handles.
    last_result(unsafe {
        libc::renameat(
            from_parent.as_raw_fd(),
            from_leaf.as_ptr(),
            to_parent.as_raw_fd(),
            to_leaf.as_ptr(),
        )
    })
}

/// Refuse a symlink target that is absolute or that leaves the mount.
pub(super) fn verify_symlink_target(target: &str, host_link: &Path, base: &Path) -> io::Result<()> {
    let escaped = || {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "symlink target escapes the bind mount",
        )
    };
    if target.starts_with('/') {
        return Err(escaped());
    }
    let link_dir = host_link.parent().unwrap_or(base);
    let mut resolved = link_dir.canonicalize().map_err(|_| escaped())?;
    if !resolved.starts_with(base) {
        return Err(escaped());
    }
    let mut exists = true;
    for component in Path::new(target).components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
                if !resolved.starts_with(base) {
                    return Err(escaped());
                }
                exists = match std::fs::symlink_metadata(&resolved) {
                    Ok(_) => true,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => false,
                    Err(_) => return Err(escaped()),
                };
            }
            Component::Normal(name) => {
                resolved.push(name);
                if exists {
                    match std::fs::symlink_metadata(&resolved) {
                        Ok(metadata) if metadata.file_type().is_symlink() => {
                            resolved = resolved.canonicalize().map_err(|_| escaped())?;
                        }
                        Ok(_) => {}
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {
                            exists = false;
                        }
                        Err(_) => return Err(escaped()),
                    }
                }
                if !resolved.starts_with(base) {
                    return Err(escaped());
                }
            }
            _ => return Err(escaped()),
        }
    }
    Ok(())
}

/// Create a symlink holding `target` at the pinned name.
pub(super) fn symlink(
    target: &str,
    link: &Path,
    expected: Option<&HostIdentity>,
) -> io::Result<()> {
    let expected = expected.ok_or_else(stale_resolution)?;
    let (parent, leaf) = opened_parent(link, expected)?;
    let target = CString::new(target.as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "symlink target contains a NUL byte",
        )
    })?;
    // SAFETY: target, parent, and leaf are owned, valid handles.
    last_result(unsafe { libc::symlinkat(target.as_ptr(), parent.as_raw_fd(), leaf.as_ptr()) })
}

/// Replace the permission bits of the pinned object.
pub(super) fn set_permissions(
    host_path: &Path,
    mode: u32,
    expected: Option<&HostIdentity>,
) -> io::Result<()> {
    let expected = expected.ok_or_else(stale_resolution)?;
    let (expected_device, expected_inode) = match expected {
        HostIdentity::Present { device, inode, .. } => (*device, *inode),
        HostIdentity::Missing { .. } | HostIdentity::Unavailable { .. } => {
            return Err(stale_resolution());
        }
    };
    let (parent, leaf) = opened_parent(host_path, expected)?;
    #[cfg(target_os = "linux")]
    {
        let open_flags = libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_PATH;
        // SAFETY: parent and leaf are owned, valid handles. The returned descriptor is checked.
        let descriptor = unsafe { libc::openat(parent.as_raw_fd(), leaf.as_ptr(), open_flags, 0) };
        if descriptor < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned this owned descriptor and File closes it once.
        let file = unsafe { File::from_raw_fd(descriptor) };
        let metadata = file.metadata()?;
        if metadata.dev() != expected_device || metadata.ino() != expected_inode {
            return Err(stale_resolution());
        }
        let descriptor_path = CString::new(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .expect("a descriptor path has no NUL byte");
        // SAFETY: the proc path names the exact open descriptor whose identity was verified.
        last_result(unsafe { libc::chmod(descriptor_path.as_ptr(), mode as libc::mode_t) })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut leaf_stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: parent and leaf are owned, valid handles; leaf_stat is written before it is read.
        let statted = unsafe {
            libc::fstatat(
                parent.as_raw_fd(),
                leaf.as_ptr(),
                leaf_stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if statted < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fstatat returned 0, so leaf_stat is initialized.
        let leaf_stat = unsafe { leaf_stat.assume_init() };
        #[allow(clippy::unnecessary_cast)]
        if leaf_stat.st_dev as u64 != expected_device || leaf_stat.st_ino as u64 != expected_inode {
            return Err(stale_resolution());
        }
        // SAFETY: parent and leaf are owned, valid handles.
        last_result(unsafe {
            libc::fchmodat(
                parent.as_raw_fd(),
                leaf.as_ptr(),
                mode as libc::mode_t,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        })
    }
}

/// Set the access and modification times of the pinned object.
pub(super) fn set_times(
    host_path: &Path,
    times: FileTimes,
    expected: Option<&HostIdentity>,
) -> io::Result<()> {
    let expected = expected.ok_or_else(stale_resolution)?;
    let (expected_device, expected_inode) = match expected {
        HostIdentity::Present { device, inode, .. } => (*device, *inode),
        HostIdentity::Missing { .. } | HostIdentity::Unavailable { .. } => {
            return Err(stale_resolution());
        }
    };
    let specification = [timespec(times.accessed)?, timespec(times.modified)?];
    let (parent, leaf) = opened_parent(host_path, expected)?;
    #[cfg(target_os = "linux")]
    {
        // As for `chmod`: `O_PATH` pins the leaf with no access check, and `/proc/self/fd` then
        // names that exact descriptor, so a leaf swapped for a symlink cannot redirect the change.
        let open_flags = libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_PATH;
        // SAFETY: parent and leaf are owned, valid handles. The returned descriptor is checked.
        let descriptor = unsafe { libc::openat(parent.as_raw_fd(), leaf.as_ptr(), open_flags, 0) };
        if descriptor < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned this owned descriptor and File closes it once.
        let file = unsafe { File::from_raw_fd(descriptor) };
        let metadata = file.metadata()?;
        if metadata.dev() != expected_device || metadata.ino() != expected_inode {
            return Err(stale_resolution());
        }
        let descriptor_path = CString::new(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .expect("a descriptor path has no NUL byte");
        // SAFETY: the proc path names the exact open descriptor whose identity was verified, and
        // specification holds the two timespec values utimensat reads.
        last_result(unsafe {
            libc::utimensat(
                libc::AT_FDCWD,
                descriptor_path.as_ptr(),
                specification.as_ptr(),
                0,
            )
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        // There is no `O_PATH` here, so open the leaf itself: the identity checked is then the
        // object whose times change, and a leaf swapped after the check cannot be reached. Read
        // access is tried first, as a directory opens only for reading.
        let open_flags = libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY;
        let open = |access: libc::c_int| {
            // SAFETY: parent and leaf are owned, valid handles. The returned descriptor is checked.
            unsafe { libc::openat(parent.as_raw_fd(), leaf.as_ptr(), open_flags | access, 0) }
        };
        let mut descriptor = open(libc::O_RDONLY);
        if descriptor < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EACCES) {
            descriptor = open(libc::O_WRONLY);
        }
        if descriptor < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned this owned descriptor and File closes it once.
        let file = unsafe { File::from_raw_fd(descriptor) };
        let metadata = file.metadata()?;
        if metadata.dev() != expected_device || metadata.ino() != expected_inode {
            return Err(stale_resolution());
        }
        // SAFETY: the descriptor is open and its identity was verified, and specification holds
        // the two timespec values futimens reads.
        last_result(unsafe { libc::futimens(file.as_raw_fd(), specification.as_ptr()) })
    }
}

/// The `utimensat` value for one time change.
fn timespec(change: TimeChange) -> io::Result<libc::timespec> {
    let out_of_range = || io::Error::new(io::ErrorKind::InvalidInput, "time is out of range");
    let (seconds, nanoseconds): (libc::time_t, libc::c_long) = match change {
        TimeChange::Keep => (0, libc::UTIME_OMIT),
        TimeChange::Now => (0, libc::UTIME_NOW),
        TimeChange::To(time) => match time.duration_since(std::time::UNIX_EPOCH) {
            Ok(after) => (
                libc::time_t::try_from(after.as_secs()).map_err(|_| out_of_range())?,
                libc::c_long::from(after.subsec_nanos() as i32),
            ),
            Err(before) => {
                let before = before.duration();
                let seconds =
                    libc::time_t::try_from(before.as_secs()).map_err(|_| out_of_range())?;
                match before.subsec_nanos() {
                    0 => (-seconds, 0),
                    nanoseconds => (
                        -seconds - 1,
                        libc::c_long::from(1_000_000_000 - nanoseconds as i32),
                    ),
                }
            }
        },
    };
    // SAFETY: timespec is plain data, and every field is set below.
    let mut specification: libc::timespec = unsafe { std::mem::zeroed() };
    specification.tv_sec = seconds;
    specification.tv_nsec = nanoseconds;
    Ok(specification)
}

/// The host's `uname(2)` fields, or the Shell's virtual system when the call fails.
pub(super) fn uname() -> SystemInfo {
    let mut name = std::mem::MaybeUninit::<libc::utsname>::uninit();
    // SAFETY: name is written before it is read.
    if unsafe { libc::uname(name.as_mut_ptr()) } != 0 {
        return SystemInfo::default();
    }
    // SAFETY: uname returned 0, so name is initialized.
    let name = unsafe { name.assume_init() };
    let field = |chars: &[libc::c_char]| {
        // SAFETY: uname NUL-terminates each field within its array.
        unsafe { std::ffi::CStr::from_ptr(chars.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    };
    let kernel_name = field(&name.sysname);
    SystemInfo {
        // `uname(2)` has no operating-system field. GNU's `uname -o` prints `GNU/Linux`. macOS's
        // prints nothing, so the kernel name stands in.
        operating_system: if cfg!(target_os = "linux") {
            "GNU/Linux".into()
        } else {
            kernel_name.clone()
        },
        kernel_name,
        node_name: field(&name.nodename),
        kernel_release: field(&name.release),
        kernel_version: field(&name.version),
        machine: field(&name.machine),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_change_converts_to_the_timespec_utimensat_reads() {
        use std::time::{Duration, UNIX_EPOCH};
        let spec = |change| {
            let value = timespec(change).expect("in range");
            (value.tv_sec, value.tv_nsec)
        };
        assert_eq!(spec(TimeChange::Keep).1, libc::UTIME_OMIT);
        assert_eq!(spec(TimeChange::Now).1, libc::UTIME_NOW);
        let after = UNIX_EPOCH + Duration::new(1, 500_000_000);
        assert_eq!(spec(TimeChange::To(after)), (1, 500_000_000));
        let before = UNIX_EPOCH - Duration::new(1, 500_000_000);
        assert_eq!(spec(TimeChange::To(before)), (-2, 500_000_000));
        let whole = UNIX_EPOCH - Duration::from_secs(1);
        assert_eq!(spec(TimeChange::To(whole)), (-1, 0));
    }

    #[test]
    fn the_host_uname_is_what_the_uname_program_prints() {
        let printed = |flag| {
            let output = std::process::Command::new("uname")
                .arg(flag)
                .output()
                .expect("run uname");
            String::from_utf8_lossy(&output.stdout)
                .trim_end()
                .to_string()
        };
        let system = uname();
        assert_eq!(system.kernel_name, printed("-s"));
        assert_eq!(system.node_name, printed("-n"));
        assert_eq!(system.kernel_release, printed("-r"));
        assert_eq!(system.kernel_version, printed("-v"));
        assert_eq!(system.machine, printed("-m"));
        // macOS's `uname -o` prints nothing to compare with.
        #[cfg(target_os = "linux")]
        assert_eq!(system.operating_system, printed("-o"));
    }

    struct Fixture {
        _base: tempfile::TempDir,
        workspace: PathBuf,
        canonical: PathBuf,
        mounts: Mounts,
    }

    fn fixture() -> Fixture {
        let base = tempfile::tempdir().expect("a base directory");
        let workspace = base.path().join("ws");
        let outside = base.path().join("outside");
        std::fs::create_dir_all(workspace.join("sub")).expect("workspace");
        std::fs::create_dir_all(&outside).expect("outside");
        std::fs::write(workspace.join("real.txt"), "IN_MOUNT").expect("file");
        std::os::unix::fs::symlink(base.path().join("absent"), workspace.join("dangle"))
            .expect("dangle");
        std::os::unix::fs::symlink(&outside, workspace.join("escape")).expect("escape");
        let source = workspace.to_str().expect("UTF-8").to_string();
        let mounts = Mounts::new(&[(&source, "/mnt/deep/ws")]);
        let canonical = std::fs::canonicalize(&workspace).expect("canonical");
        Fixture {
            _base: base,
            workspace,
            canonical,
            mounts,
        }
    }

    fn host(fixture: &Fixture, path: &str) -> Option<PathBuf> {
        fixture.mounts.resolve_host(path).map(|(host, _)| host)
    }

    /// How far a descriptor this process holds on `path` has read, or `None` when none does.
    fn read_offset_of(path: &Path) -> Option<u64> {
        let target = std::fs::metadata(path).ok()?;
        (0..4096).find_map(|fd: libc::c_int| {
            // SAFETY: fstat writes only into `held`, and fails for a descriptor that is not open.
            let mut held: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(fd, &mut held) } != 0
                || held.st_dev as u64 != target.dev()
                || held.st_ino as u64 != target.ino()
            {
                return None;
            }
            // SAFETY: lseek with SEEK_CUR only reports the descriptor's offset.
            let offset = unsafe { libc::lseek(fd, 0, libc::SEEK_CUR) };
            u64::try_from(offset).ok()
        })
    }

    #[test]
    fn a_host_read_reads_ahead_only_as_far_as_its_channel_holds() {
        let fixture = fixture();
        std::fs::File::create(fixture.workspace.join("big"))
            .and_then(|file| file.set_len(64 * 1024 * 1024))
            .expect("a sparse file far larger than the read-ahead");
        let path = host(&fixture, "/mnt/deep/ws/big").expect("a host path");
        let identity = fixture
            .mounts
            .identity("/mnt/deep/ws/big", Follow::Yes)
            .expect("a pinned identity");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let mut proc = Process::new(PathBuf::from("/"), Default::default());
            let readers = Arc::new(Readers::default());
            let _fd = open(
                &mut proc,
                &path,
                &OpenFlags::read(),
                Some(&identity),
                &readers,
                "big",
            )
            .await
            .expect("the open succeeds");
            for _ in 0..100 {
                tokio::task::yield_now().await;
            }
            let read = read_offset_of(&path).expect("the reader holds the file open");
            let bound = (HOST_READ_AT_OPEN + (HOST_READER_DEPTH + 2) * HOST_READ_CHUNK) as u64;
            assert!(
                read > HOST_READ_AT_OPEN as u64,
                "read {read} bytes, so nothing past the open"
            );
            assert!(read <= bound, "read {read} bytes ahead, more than {bound}");
        });
    }

    /// A source that answers each read with its next step, and reads as ended after the last.
    struct Steps(std::collections::VecDeque<io::Result<usize>>);

    impl io::Read for Steps {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let read = self.0.pop_front().unwrap_or(Ok(0))?;
            buffer[..read].fill(b'x');
            Ok(read)
        }
    }

    /// The bytes a reader receives from `fill` over `steps`.
    fn filled(steps: Vec<io::Result<usize>>) -> usize {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let (tx, mut rx) = strands_shell::os::pipe(HOST_READER_DEPTH);
            let _ = fill(Steps(steps.into()), vec![0; HOST_READ_CHUNK], &tx).await;
            drop(tx);
            let mut received = 0;
            while let Some(bytes) = rx.recv().await {
                received += bytes.len();
            }
            received
        })
    }

    #[test]
    fn a_read_that_fails_past_the_open_ends_the_stream_after_the_bytes_before_it() {
        const BEFORE: usize = HOST_READ_CHUNK + HOST_READ_CHUNK / 2;
        let received = filled(vec![
            Ok(HOST_READ_CHUNK),
            Ok(HOST_READ_CHUNK / 2),
            Err(io::Error::other("the device stopped answering")),
            Ok(HOST_READ_CHUNK),
        ]);
        assert_eq!(received, BEFORE, "the reader sees the end of the file");
    }

    #[test]
    fn an_interrupted_read_past_the_open_is_tried_again() {
        let received = filled(vec![
            Ok(HOST_READ_CHUNK),
            Err(io::Error::from(io::ErrorKind::Interrupted)),
            Ok(HOST_READ_CHUNK),
        ]);
        assert_eq!(received, 2 * HOST_READ_CHUNK);
    }

    #[test]
    fn a_file_no_longer_than_the_open_reads_is_closed_at_the_open() {
        let fixture = fixture();
        std::fs::write(
            fixture.workspace.join("even"),
            vec![b'x'; HOST_READ_AT_OPEN],
        )
        .expect("a file of exactly the bytes the open reads");
        let path = host(&fixture, "/mnt/deep/ws/even").expect("a host path");
        let identity = fixture
            .mounts
            .identity("/mnt/deep/ws/even", Follow::Yes)
            .expect("a pinned identity");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let mut proc = Process::new(PathBuf::from("/"), Default::default());
            let readers = Arc::new(Readers::default());
            let _fd = open(
                &mut proc,
                &path,
                &OpenFlags::read(),
                Some(&identity),
                &readers,
                "even",
            )
            .await
            .expect("the open succeeds");
            assert_eq!(
                read_offset_of(&path),
                None,
                "nothing is left to send, so no task holds the file"
            );
            let metadata = std::fs::metadata(&path).expect("metadata");
            assert!(!readers.hold(metadata.dev(), metadata.ino()));
        });
    }

    #[test]
    fn an_open_that_truncates_a_file_still_being_read_is_refused_whatever_its_other_flags() {
        let fixture = fixture();
        std::fs::write(fixture.workspace.join("held"), b"kept").expect("a file");
        let path = host(&fixture, "/mnt/deep/ws/held").expect("a host path");
        let identity = fixture
            .mounts
            .identity("/mnt/deep/ws/held", Follow::Yes)
            .expect("a pinned identity");
        let HostIdentity::Present { device, inode, .. } = &identity else {
            panic!("the file exists");
        };
        let readers = Arc::new(Readers::default());
        let (tx, _rx) = strands_shell::os::pipe(HOST_READER_DEPTH);
        readers.track(*device, *inode, tx.downgrade());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let mut proc = Process::new(PathBuf::from("/"), Default::default());
            for (write, append) in [(true, true), (false, false)] {
                let flags = OpenFlags {
                    read: !write,
                    write,
                    create: false,
                    append,
                    truncate: true,
                };
                let refused = open(&mut proc, &path, &flags, Some(&identity), &readers, "held")
                    .await
                    .err()
                    .map(|error| error.kind());
                assert_eq!(refused, Some(io::ErrorKind::ResourceBusy), "{flags:?}");
            }
        });
        assert_eq!(std::fs::read(&path).expect("read back"), b"kept");
    }

    #[test]
    fn a_file_is_held_only_while_a_reader_still_waits_for_its_bytes() {
        let readers = Readers::default();
        assert!(!readers.hold(1, 2), "nothing is read yet");

        let (tx, rx) = strands_shell::os::pipe(HOST_READER_DEPTH);
        readers.track(1, 2, tx.downgrade());
        assert!(readers.hold(1, 2));
        assert!(!readers.hold(1, 3), "another file on the device is free");
        assert!(
            !readers.hold(4, 2),
            "the same number on another device is free"
        );
        drop(rx);
        assert!(!readers.hold(1, 2), "the reader closed");

        let (tx, _rx) = strands_shell::os::pipe(HOST_READER_DEPTH);
        readers.track(1, 2, tx.downgrade());
        assert!(readers.hold(1, 2));
        drop(tx);
        assert!(!readers.hold(1, 2), "the task sent everything");
    }

    /// What `send_rest` reports for a source of `steps` capped at `length`, when the reader takes
    /// every chunk, or closes first.
    fn reported(steps: Vec<io::Result<usize>>, length: Option<u64>, reads: bool) -> Vec<String> {
        sent(steps, length, reads).0
    }

    /// What `send_rest` reports, as [`reported`] does, and whether its reader saw the stream end.
    fn sent(
        steps: Vec<io::Result<usize>>,
        length: Option<u64>,
        reads: bool,
    ) -> (Vec<String>, bool) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let readers = Arc::new(Readers::default());
            let late = Late {
                readers: Arc::clone(&readers),
                name: "/ws/f".to_string(),
                bounded: length.is_some(),
            };
            let (tx, mut rx) = strands_shell::os::pipe(HOST_READER_DEPTH);
            let source = io::Read::take(Steps(steps.into()), length.unwrap_or(u64::MAX));
            let ended = if reads {
                let reader = async {
                    // The reader gives up once the stream stays open with nothing more in it.
                    let mut idle = 0;
                    let ended = loop {
                        match rx.try_recv() {
                            Ok(_) => idle = 0,
                            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                                break true;
                            }
                            Err(_) if idle == 20 => break false,
                            Err(_) => {
                                idle += 1;
                                tokio::task::yield_now().await;
                            }
                        }
                    };
                    drop(rx);
                    ended
                };
                tokio::join!(send_rest(source, tx, late), reader).1
            } else {
                // The reader closes with the chunks before the early end still waiting.
                tokio::join!(send_rest(source, tx, late), async {
                    tokio::task::yield_now().await;
                    drop(rx);
                });
                false
            };
            (readers.take_ended_early(), ended)
        })
    }

    #[test]
    fn a_failed_read_leaves_the_stream_open_and_a_shorter_file_ends_it() {
        const LENGTH: u64 = 4 * HOST_READ_CHUNK as u64;
        let failing = vec![
            Ok(HOST_READ_CHUNK),
            Err(io::Error::other("the device stopped answering")),
        ];
        let (reported, ended) = sent(failing, Some(LENGTH), true);
        assert_eq!(reported.len(), 1, "{reported:?}");
        assert!(!ended, "the reader must not take a failed read for the end");

        let (reported, ended) = sent(vec![Ok(HOST_READ_CHUNK)], Some(LENGTH), true);
        assert_eq!(reported.len(), 1, "{reported:?}");
        assert!(ended, "a file that became shorter ends where it ends");
    }

    /// What `script` does with its input sent by `send_rest` over `steps`, and what was reported.
    fn run_on_input(
        steps: Vec<io::Result<usize>>,
        script: &str,
    ) -> (strands_shell::Output, Vec<String>) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("runtime");
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let readers = Arc::new(Readers::default());
            let late = Late {
                readers: Arc::clone(&readers),
                name: "/ws/f".to_string(),
                bounded: true,
            };
            let (tx, rx) = strands_shell::os::pipe(HOST_READER_DEPTH);
            let source = io::Read::take(Steps(steps.into()), 4 * HOST_READ_CHUNK as u64);
            let mut shell = strands_shell::Shell::builder().build().expect("a Shell");
            shell.proc.set_channel_reader(0, rx);
            shell.proc.deadline =
                Some(tokio::time::Instant::now() + std::time::Duration::from_millis(300));
            tokio::task::spawn_local(send_rest(source, tx, late));
            let out = shell.run(script).await;
            (out, readers.take_ended_early())
        })
    }

    #[test]
    fn a_command_waits_after_a_failed_read_so_the_next_command_does_not_run() {
        let failing = vec![
            Ok(HOST_READ_CHUNK),
            Err(io::Error::other("the device stopped answering")),
        ];
        let (out, reported) = run_on_input(failing, "wc -c && echo ran");
        assert_eq!(out.status, 1, "{:?} {}", out.stdout, out.stderr);
        assert_eq!(out.stdout, "", "neither command finished");
        assert!(
            out.stderr.contains("execution timeout exceeded"),
            "{}",
            out.stderr
        );
        assert_eq!(
            reported,
            ["/ws/f: a read failed before the end of the file: the device stopped answering"]
        );

        let (out, reported) = run_on_input(vec![Ok(HOST_READ_CHUNK)], "wc -c && echo ran");
        assert_eq!(out.status, 0, "{}", out.stderr);
        assert_eq!(out.stdout.trim_start(), format!("{HOST_READ_CHUNK}\nran\n"));
        assert_eq!(
            reported,
            ["/ws/f: the file is shorter than it was when it was opened"]
        );
    }

    #[test]
    fn only_the_first_reads_that_ended_early_are_kept() {
        let readers = Readers::default();
        for read in 0..LATE_READS_KEPT + 4 {
            readers.ended_early(read.to_string());
        }
        let kept: Vec<String> = (0..LATE_READS_KEPT).map(|read| read.to_string()).collect();
        assert_eq!(readers.take_ended_early(), kept);
        assert!(readers.take_ended_early().is_empty(), "each is told once");
    }

    #[test]
    fn a_read_that_ends_early_is_reported_once_its_reader_took_what_came_before() {
        const LENGTH: u64 = 4 * HOST_READ_CHUNK as u64;
        let failing = || {
            vec![
                Ok(HOST_READ_CHUNK),
                Err(io::Error::other("the device stopped answering")),
            ]
        };
        assert_eq!(
            reported(failing(), Some(LENGTH), true),
            ["/ws/f: a read failed before the end of the file: the device stopped answering"]
        );
        assert_eq!(
            reported(vec![Ok(HOST_READ_CHUNK)], Some(LENGTH), true),
            ["/ws/f: the file is shorter than it was when it was opened"]
        );
        let none: [&str; 0] = [];
        assert_eq!(
            reported(failing(), Some(LENGTH), false),
            none,
            "the reader closed before the failure mattered"
        );
        assert_eq!(
            reported(vec![Ok(HOST_READ_CHUNK)], Some(LENGTH), false),
            none,
            "the reader closed before the early end mattered"
        );
        assert_eq!(
            reported(
                (0..4).map(|_| Ok(HOST_READ_CHUNK)).collect(),
                Some(LENGTH),
                true
            ),
            none,
            "the file ended at its length"
        );
        assert_eq!(
            reported(vec![Ok(HOST_READ_CHUNK)], None, true),
            none,
            "a source with no length ends where it ends"
        );
    }

    #[test]
    fn only_a_regular_file_with_a_length_is_read_to_that_length() {
        assert_eq!(read_length(true, 5), 5);
        assert_eq!(read_length(true, 0), u64::MAX, "procfs reports 0");
        assert_eq!(read_length(false, 5), u64::MAX, "a pipe may report a size");
        assert_eq!(read_length(false, 0), u64::MAX);
    }

    #[test]
    fn a_path_under_a_mount_maps_to_the_host_path_below_it() {
        let fixture = fixture();
        assert_eq!(
            host(&fixture, "/mnt/deep/ws"),
            Some(fixture.workspace.clone())
        );
        assert_eq!(
            host(&fixture, "/mnt/deep/ws/real.txt"),
            Some(fixture.canonical.join("real.txt"))
        );
        assert_eq!(
            host(&fixture, "/mnt/deep/ws/a/b/c"),
            Some(fixture.workspace.join("a/b/c"))
        );
    }

    #[test]
    fn a_pin_whose_host_identity_is_not_the_spelling_is_unavailable() {
        let fixture = fixture();
        std::fs::write(fixture.workspace.join("sub/f"), "IN_SUB").expect("file");
        std::os::unix::fs::symlink("sub", fixture.workspace.join("hop")).expect("hop");
        let identity = |path| fixture.mounts.identity(path, Follow::Yes);
        assert!(matches!(
            identity("/mnt/deep/ws/sub/f"),
            Some(HostIdentity::Present { .. })
        ));
        assert!(matches!(
            identity("/mnt/deep/ws/sub/new"),
            Some(HostIdentity::Missing { .. })
        ));
        assert!(matches!(
            identity("/mnt/deep/ws/hop/f"),
            Some(HostIdentity::Unavailable { .. })
        ));
        assert!(matches!(
            identity("/mnt/deep/ws/hop/new"),
            Some(HostIdentity::Unavailable { .. })
        ));
    }

    #[test]
    fn a_symlinked_ancestor_is_neither_pinned_nor_opened() {
        let fixture = fixture();
        let outside = fixture.canonical.parent().expect("base").join("outside");
        std::fs::create_dir_all(outside.join("b")).expect("outside dir");
        std::fs::write(outside.join("b/f"), "OUTSIDE").expect("outside file");
        std::os::unix::fs::symlink(&outside, fixture.workspace.join("a")).expect("ancestor link");
        let root = fixture.canonical.clone();
        let parent = root.join("a/b");

        let pinned = pinned_identity(parent.join("f"), parent.clone(), root.clone(), Follow::Yes);
        assert_eq!(pinned, None);

        let target = std::fs::metadata(outside.join("b")).expect("outside metadata");
        let forged = HostIdentity::Missing {
            path: parent.join("g"),
            parent: parent.clone(),
            root,
            parent_device: target.dev(),
            parent_inode: target.ino(),
        };
        assert!(opened_parent(&parent.join("g"), &forged).is_err());
        assert!(!outside.join("b/g").exists());
    }

    #[test]
    fn a_spelling_under_a_mount_is_translated_to_its_host_identity() {
        let fixture = fixture();
        std::os::unix::fs::symlink("sub", fixture.workspace.join("hop")).expect("hop");
        std::os::unix::fs::symlink("real.txt", fixture.workspace.join("flink")).expect("flink");
        let spelling = |path, follow| fixture.mounts.canonical_spelling(path, follow);
        assert_eq!(
            spelling("/mnt/deep/ws/hop/new", Follow::Yes).as_deref(),
            Some("/mnt/deep/ws/sub/new")
        );
        assert_eq!(
            spelling("/mnt/deep/ws/flink", Follow::Yes).as_deref(),
            Some("/mnt/deep/ws/real.txt")
        );
        assert_eq!(
            spelling("/mnt/deep/ws/flink", Follow::No).as_deref(),
            Some("/mnt/deep/ws/flink")
        );
        assert_eq!(spelling("/mnt/deep/ws/escape/x", Follow::Yes), None);
        assert_eq!(spelling("/mnt/deep/ws", Follow::Yes), None);
    }

    #[test]
    fn a_host_symlink_that_leaves_or_dangles_is_refused() {
        let fixture = fixture();
        assert_eq!(host(&fixture, "/mnt/deep/ws/dangle"), None);
        assert_eq!(host(&fixture, "/mnt/deep/ws/escape"), None);
        assert_eq!(host(&fixture, "/mnt/deep/ws/escape/f"), None);
    }

    #[test]
    fn a_path_with_no_mount_ancestor_has_no_host_path() {
        let fixture = fixture();
        assert_eq!(host(&fixture, "/"), None);
        assert_eq!(host(&fixture, "/mnt/deep"), None);
        assert_eq!(host(&fixture, "/mnt/deep/x/y"), None);
        assert_eq!(host(&fixture, "/mnt/deep/wsx/real.txt"), None);
    }
}
