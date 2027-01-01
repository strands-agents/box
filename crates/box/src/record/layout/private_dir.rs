//! An open folder that only Box writes: each act names one entry of the open folder itself.
//!
//! No act looks the folder's path up again and none follows a link. So when the folder was moved or
//! replaced after its open, the act stays on the folder that was opened.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::{File, Metadata, OpenOptions, Permissions};
use std::io::{self, Seek as _, Write as _};
use std::os::fd::{AsRawFd, FromRawFd as _, IntoRawFd as _, RawFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// The mode of a file that Box keeps private to this user.
pub(super) const FILE_MODE: u32 = 0o600;

/// Held while a folder is listed, because all clones of its handle share one read position.
static DIRECTORY_ENUMERATION_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Whether a private file must reach the disk before it is installed under its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Persistence {
    /// Synced before the rename, because a later start reads it.
    Durable,
    /// Not synced: no later start reads it, and the next start replaces or removes it.
    ThisRun,
}

/// An open folder, with the path that messages give for it.
#[derive(Debug, Clone)]
pub(super) struct PrivateDir {
    handle: Arc<File>,
    path: PathBuf,
}

/// The exclusive lock that serializes first use of a caller-owned directory.
pub(crate) struct RootLock(PrivateDir);

impl Drop for RootLock {
    fn drop(&mut self) {
        // SAFETY: flock only takes a descriptor this folder owns.
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

impl AsRawFd for PrivateDir {
    fn as_raw_fd(&self) -> RawFd {
        self.handle.as_raw_fd()
    }
}

/// The folder itself.
impl PrivateDir {
    /// Open the folder at `path`, refusing a link in its last component.
    pub(super) fn open(path: &Path) -> io::Result<Self> {
        let handle = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        Ok(Self::over(handle, path.to_path_buf()))
    }

    pub(super) fn over(handle: File, path: PathBuf) -> Self {
        Self {
            handle: Arc::new(handle),
            path,
        }
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn to_file(&self) -> io::Result<File> {
        self.handle.try_clone()
    }

    /// Whether the path leads to this open folder, and not through a link.
    pub(super) fn is_at_its_path(&self) -> io::Result<bool> {
        let current = std::fs::symlink_metadata(&self.path)?;
        Ok(!current.is_symlink() && is_same_object(&self.handle.metadata()?, &current))
    }

    pub(super) fn is_same_folder(&self, other: &Self) -> io::Result<bool> {
        is_same_file(&self.handle, &other.handle)
    }

    pub(super) fn is_owned_by_user(&self) -> io::Result<bool> {
        Ok(is_owned_by_user(&self.handle.metadata()?))
    }

    /// The permission bits, with the sticky bit and the set-ID bits.
    pub(super) fn mode(&self) -> io::Result<u32> {
        Ok(self.handle.metadata()?.mode() & 0o7777)
    }

    pub(super) fn set_mode(&self, mode: u32) -> io::Result<()> {
        before_a_change();
        self.handle.set_permissions(Permissions::from_mode(mode))
    }

    /// Lock the folder, or fail with `WouldBlock` while another open of it holds the lock.
    pub(super) fn lock(&self) -> io::Result<RootLock> {
        // SAFETY: flock only takes a descriptor this folder owns.
        checked(unsafe { libc::flock(self.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) })?;
        Ok(RootLock(self.clone()))
    }

    /// Sync the names in the folder to the disk.
    pub(super) fn sync(&self) -> io::Result<()> {
        sync(&self.handle)
    }

    /// The names in the folder, without `.` and `..`.
    pub(super) fn names(&self) -> io::Result<Vec<OsString>> {
        with_directory_enumeration_lock(|| {
            let descriptor = self.handle.try_clone()?.into_raw_fd();
            // SAFETY: fdopendir takes over the fresh descriptor when it succeeds.
            let stream = unsafe { libc::fdopendir(descriptor) };
            if stream.is_null() {
                let error = io::Error::last_os_error();
                // SAFETY: fdopendir failed, so the descriptor is still owned here.
                unsafe { libc::close(descriptor) };
                return Err(error);
            }
            let mut names = Vec::new();
            let outcome = loop {
                // SAFETY: errno_slot is this thread's own storage, and the stream is open. readdir
                // tells an error from the end by errno alone.
                let (entry, error) = unsafe {
                    *errno_slot() = 0;
                    (libc::readdir(stream), *errno_slot())
                };
                if entry.is_null() {
                    break match error {
                        0 => Ok(names),
                        code => Err(io::Error::from_raw_os_error(code)),
                    };
                }
                // SAFETY: readdir returned a live entry with a NUL-terminated name.
                let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
                if name != b"." && name != b".." {
                    names.push(OsStr::from_bytes(name).to_os_string());
                }
            };
            // SAFETY: the stream is open and closed once, after the shared read position is put back.
            unsafe {
                libc::rewinddir(stream);
                libc::closedir(stream);
            }
            outcome
        })
    }
}

/// One entry of the folder.
impl PrivateDir {
    pub(super) fn open_folder(&self, name: &str) -> io::Result<Self> {
        let handle = self.open_file(name, libc::O_RDONLY | libc::O_DIRECTORY)?;
        Ok(Self::over(handle, self.path.join(name)))
    }

    /// Make the folder `name`, which is not there yet.
    pub(super) fn make_folder(&self, name: &str, mode: u32) -> io::Result<Self> {
        let entry = entry_name(name)?;
        before_a_change();
        // SAFETY: the name is one entry of this open folder.
        checked(unsafe { libc::mkdirat(self.as_raw_fd(), entry.as_ptr(), mode as libc::mode_t) })?;
        self.open_folder(name)
    }

    /// Open the file `name` itself, or create it at [`FILE_MODE`] when `flags` say so.
    pub(super) fn open_file(
        &self,
        name: impl AsRef<OsStr>,
        flags: libc::c_int,
    ) -> io::Result<File> {
        self.open_at_mode(name, flags, FILE_MODE)
    }

    pub(super) fn open_at_mode(
        &self,
        name: impl AsRef<OsStr>,
        flags: libc::c_int,
        mode: u32,
    ) -> io::Result<File> {
        let name = entry_name(name)?;
        let flags = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        if flags & libc::O_CREAT != 0 {
            before_a_change();
        }
        // SAFETY: the name is one entry of this open folder, and the result is checked.
        let descriptor =
            unsafe { libc::openat(self.as_raw_fd(), name.as_ptr(), flags, mode as libc::c_uint) };
        if descriptor == -1 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned one fresh descriptor.
        Ok(unsafe { File::from_raw_fd(descriptor) })
    }

    pub(super) fn read_text(&self, name: &str) -> io::Result<String> {
        io::read_to_string(self.open_file(name, libc::O_RDONLY)?)
    }

    /// Write `contents` beside `name`, then rename it there, so `name` never leads to a part of it.
    pub(super) fn replace(
        &self,
        name: &str,
        contents: &[u8],
        mode: u32,
        persistence: Persistence,
    ) -> io::Result<File> {
        static STAGING_SEQUENCE: AtomicU64 = AtomicU64::new(0);
        entry_name(name)?;
        let (staged, mut file) = loop {
            let sequence = STAGING_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let staged = format!(".{name}.{}.{sequence}.tmp", std::process::id());
            let flags = libc::O_RDWR | libc::O_CREAT | libc::O_EXCL;
            match self.open_at_mode(&staged, flags, mode) {
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                opened => break (staged, opened?),
            }
        };
        file.write_all(contents)?;
        if persistence == Persistence::Durable {
            sync(&file)?;
        }
        // The umask can take bits from the mode of a create.
        file.set_permissions(Permissions::from_mode(mode))?;
        file.rewind()?;
        self.rename(&staged, name)?;
        Ok(file)
    }

    pub(super) fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        let (from, to) = (entry_name(from)?, entry_name(to)?);
        let folder = self.as_raw_fd();
        before_a_change();
        // SAFETY: both names are entries of this open folder.
        checked(unsafe { libc::renameat(folder, from.as_ptr(), folder, to.as_ptr()) })
    }

    /// Make `name` a hard link to the file `target`, in place of the file that it names now.
    pub(super) fn link(&self, target: &str, name: &str) -> io::Result<()> {
        let _ = self.remove(name);
        let (target, name) = (entry_name(target)?, entry_name(name)?);
        let folder = self.as_raw_fd();
        before_a_change();
        // SAFETY: both names are entries of this open folder.
        checked(unsafe { libc::linkat(folder, target.as_ptr(), folder, name.as_ptr(), 0) })
    }

    pub(super) fn remove(&self, name: impl AsRef<OsStr>) -> io::Result<()> {
        let name = entry_name(name)?;
        before_a_change();
        // SAFETY: the name is one entry of this open folder.
        checked(unsafe { libc::unlinkat(self.as_raw_fd(), name.as_ptr(), 0) })
    }

    /// Make the new file `name` a clone of `source` that shares its blocks.
    #[cfg(target_os = "macos")]
    pub(super) fn clone_file(&self, source: &File, name: &str) -> io::Result<()> {
        let name = entry_name(name)?;
        let source = source.as_raw_fd();
        before_a_change();
        // SAFETY: both descriptors are open, and the name is one entry of this open folder.
        checked(unsafe { libc::fclonefileat(source, self.as_raw_fd(), name.as_ptr(), 0) })
    }

    #[cfg(not(target_os = "macos"))]
    pub(super) fn clone_file(&self, _source: &File, _name: &str) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this platform clones no file",
        ))
    }
}

/// Whether an open file is Box's own.
impl PrivateDir {
    /// Whether `file` is one private file of this user, on the mount of this folder.
    pub(super) fn holds(&self, file: &File) -> io::Result<bool> {
        Ok(is_private_file(file)? && same_mount(&self.handle, file)?)
    }

    pub(super) fn shares_mount(&self, folder: &Self) -> io::Result<bool> {
        same_mount(&self.handle, &folder.handle)
    }

    /// Whether `name` leads to `file` now, and `file` is still one private file of this user.
    pub(super) fn has_file(&self, name: &str, file: &File) -> io::Result<bool> {
        let current = self.open_file(name, libc::O_RDWR)?;
        Ok(is_private_file(file)? && is_private_file(&current)? && is_same_file(file, &current)?)
    }
}

/// Whether `file` is a regular file of this user at [`FILE_MODE`], with no second name.
pub(super) fn is_private_file(file: &File) -> io::Result<bool> {
    let metadata = file.metadata()?;
    Ok(metadata.is_file()
        && is_owned_by_user(&metadata)
        && metadata.mode() & 0o777 == FILE_MODE
        && metadata.nlink() == 1)
}

fn is_owned_by_user(metadata: &Metadata) -> bool {
    // SAFETY: geteuid only reads the identity of this process.
    metadata.uid() == unsafe { libc::geteuid() }
}

pub(super) fn is_same_file(left: &File, right: &File) -> io::Result<bool> {
    Ok(is_same_object(&left.metadata()?, &right.metadata()?))
}

fn is_same_object(left: &Metadata, right: &Metadata) -> bool {
    left.dev() == right.dev() && left.ino() == right.ino()
}

#[cfg(target_os = "linux")]
pub(super) fn same_mount(left: &File, right: &File) -> io::Result<bool> {
    Ok(super::mount::identity(left)? == super::mount::identity(right)?)
}

#[cfg(not(target_os = "linux"))]
pub(super) fn same_mount(left: &File, right: &File) -> io::Result<bool> {
    Ok(left.metadata()?.dev() == right.metadata()?.dev())
}

/// Sync `file`, a file or a folder, to the disk.
pub(super) fn sync(file: &File) -> io::Result<()> {
    #[cfg(test)]
    watched::SYNCS.with(|syncs| syncs.set(syncs.get() + 1));
    file.sync_all()
}

/// Called before each change of a folder's names or of its mode, where a test can step in.
fn before_a_change() {
    #[cfg(test)]
    watched::step_in();
}

pub(super) fn with_directory_enumeration_lock<T>(operation: impl FnOnce() -> T) -> T {
    let _enumeration_lock = DIRECTORY_ENUMERATION_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    operation()
}

/// `name` for a system call, when it is the name of one entry and no way to another folder.
fn entry_name(name: impl AsRef<OsStr>) -> io::Result<CString> {
    let name = name.as_ref().as_bytes();
    if matches!(name, b"" | b"." | b"..") || name.contains(&b'/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the name is not one entry of a folder",
        ));
    }
    CString::new(name).map_err(io::Error::from)
}

pub(super) fn checked(result: libc::c_int) -> io::Result<()> {
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// This thread's `errno`.
#[cfg(target_os = "linux")]
pub(super) unsafe fn errno_slot() -> *mut libc::c_int {
    // SAFETY: the C library gives each thread its own storage.
    unsafe { libc::__errno_location() }
}

/// This thread's `errno`.
#[cfg(target_os = "macos")]
pub(super) unsafe fn errno_slot() -> *mut libc::c_int {
    // SAFETY: the C library gives each thread its own storage.
    unsafe { libc::__error() }
}

/// What a test sees of the disk work of its own thread, and how it steps in.
#[cfg(test)]
pub(crate) mod watched {
    use std::cell::{Cell, RefCell};

    type Step = Box<dyn FnOnce()>;

    thread_local! {
        pub(super) static SYNCS: Cell<usize> = const { Cell::new(0) };
        /// How many changes pass before the step, and the step.
        static NEXT_STEP: RefCell<Option<(usize, Step)>> = const { RefCell::new(None) };
    }

    /// The disk syncs this thread has asked for so far.
    pub(crate) fn syncs_on_this_thread() -> usize {
        SYNCS.get()
    }

    /// Run `act`, with `step` after its first `changes` changes, and say whether it came to that.
    pub(crate) fn step_in_after(
        changes: usize,
        step: impl FnOnce() + 'static,
        act: impl FnOnce(),
    ) -> bool {
        NEXT_STEP.set(Some((changes, Box::new(step))));
        act();
        NEXT_STEP.take().is_none()
    }

    pub(super) fn step_in() {
        let due = NEXT_STEP.with_borrow_mut(|next| match next {
            Some((0, _)) => next.take(),
            Some((changes, _)) => {
                *changes -= 1;
                None
            }
            None => None,
        });
        if let Some((_, step)) = due {
            step();
        }
    }
}
