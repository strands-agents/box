//! PROTOTYPE: a FUSE filesystem that serves an agent's `[agent.filesystem]` grants at their paths.
//!
//! The root and the directories above each served root are synthetic: they list only the names
//! leading to a served root, and nothing can be made in them. Below a root, as in native
//! filesystem policy, an effect the grant's mode bounds is a Box policy decision, and any other
//! effect is refused before policy sees it ([`Exports`]).
//!
//! The [`InodeTable`] resolves each inode the guest names to a descriptor whose identity matches
//! its lookup, keeping at most `BOXFS_DIR_FDS` directory descriptors (default 1024) open. A request
//! names an inode, not a path, so the path policy decides on is the kernel's current name for that
//! descriptor (`/proc/self/fd`). The effect then acts on that descriptor, never on the path.
//!
//! | Request | Decision | Acts on |
//! |---|---|---|
//! | `LOOKUP`, `GETATTR` | `ReadMetadata` | `openat(parent, name, O_PATH|O_NOFOLLOW)`, `fstat` |
//! | `OPEN`, `CREATE` | `ReadContent` and/or `WriteContent` | a reopen of the held descriptor |
//! | `READ`, `WRITE` | none; the open's permit covers them | the open file |
//! | `OPENDIR` | `Enumerate` | a snapshot of the entries |
//! | `MKDIR`, `UNLINK`, `RMDIR`, `SETATTR` | `CreateDir`, `RemoveFile`, `RemoveDir`, the set's | `*at(parent, name)` |
//! | `RENAME`, `SYMLINK` | the Shell's pair operations | `renameat2`, `symlinkat` |
//! | `LINK`, `MKNOD`, xattrs, `READDIRPLUS` | refused or not offered | — |
//!
//! A regular file with more than one link is never served: its other name could launder a path
//! policy forbids.
//!
//! Several workers serve one mount at once, so the table can change between any two of a
//! request's steps. Each request works on descriptors it holds, and every step that reopens an
//! inode checks its identity, so a concurrent rename, forget or eviction costs that request an
//! `ESTALE`, never an effect on a different inode.

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use box_shell::{
    EffectAttempt, EffectInterceptor, EffectOutcome, EffectPermit, EffectResult, FsOperation,
    FsPairOperation,
};
use fuse_backend_rs::abi::fuse_abi::{CreateIn, stat64, statvfs64};
use fuse_backend_rs::api::filesystem::{
    Context, DirEntry, Entry, FileSystem, FsOptions, OpenOptions, SetattrValid, ZeroCopyReader,
    ZeroCopyWriter,
};

use super::exports::Exports;
use crate::run::broker::shell::{ShellSpec, reported_path};
use crate::run::telemetry::{DecisionRecorder, EffectiveDecision};
use inode_table::{InodeTable, SyntheticChild};

/// The gate this server's policy decisions are recorded under.
const GATE: &str = "boxfs-policy";
/// The FUSE root inode, a synthetic directory.
const ROOT: u64 = 1;
/// How long the guest may cache a synthetic directory, which never changes during a session.
const SYNTHETIC_TTL: Duration = Duration::from_secs(3600);
/// `__FMODE_EXEC`, which the kernel sets on an open for `execve`.
const FMODE_EXEC: i32 = 0x20;
/// How many directory descriptors stay open when `BOXFS_DIR_FDS` does not say.
const DEFAULT_DIR_FDS: usize = 1024;

mod inode_table;

/// One open file or directory.
enum Opened {
    File {
        file: Mutex<File>,
        read: bool,
        write: bool,
    },
    Dir {
        entries: Vec<(Vec<u8>, u64, u32)>,
    },
}

/// The guest's open files and directories, by handle.
#[derive(Default)]
struct Handles {
    open: Mutex<(HashMap<u64, Arc<Opened>>, u64)>,
}

impl Handles {
    fn insert(&self, opened: Opened) -> u64 {
        let mut open = self.open.lock().expect("never poisoned");
        open.1 += 1;
        let handle = open.1;
        open.0.insert(handle, Arc::new(opened));
        handle
    }

    fn get(&self, handle: u64) -> io::Result<Arc<Opened>> {
        let open = self.open.lock().expect("never poisoned");
        open.0
            .get(&handle)
            .cloned()
            .ok_or_else(|| errno(libc::EBADF))
    }

    fn remove(&self, handle: u64) {
        self.open.lock().expect("never poisoned").0.remove(&handle);
    }

    fn clear(&self) {
        self.open.lock().expect("never poisoned").0.clear();
    }
}

pub(super) struct PolicyFs {
    exports: Arc<Exports>,
    inodes: InodeTable,
    handles: Handles,
    interceptor: Arc<dyn EffectInterceptor>,
    recorder: Arc<DecisionRecorder>,
    home: Option<String>,
    runtime: tokio::runtime::Runtime,
    /// How long the guest may cache a decided entry or its attributes (`BOXFS_TTL_MS`, default 0).
    ttl: Duration,
    /// Nanoseconds spent deciding and settling, for `BOXFS_TRACE`.
    pub(super) policy_nanos: Arc<std::sync::atomic::AtomicU64>,
    /// The part of `policy_nanos` spent recording outcomes.
    pub(super) settle_nanos: Arc<std::sync::atomic::AtomicU64>,
    /// This thread's CPU time inside `admit`.
    pub(super) admit_cpu_nanos: Arc<std::sync::atomic::AtomicU64>,
}

impl PolicyFs {
    /// Serve `exports`, deciding through `spec`'s policy engine and reach floor.
    pub(super) fn open(
        exports: Arc<Exports>,
        spec: &ShellSpec,
        runtime: tokio::runtime::Runtime,
    ) -> io::Result<Self> {
        let dir_limit = std::env::var("BOXFS_DIR_FDS")
            .ok()
            .and_then(|n| n.parse().ok())
            .filter(|&n: &usize| n > 0)
            .unwrap_or(DEFAULT_DIR_FDS);
        Ok(Self {
            inodes: InodeTable::new(&exports.roots, dir_limit)?,
            exports,
            handles: Handles::default(),
            interceptor: spec.interceptor(&spec.recorder, GATE),
            recorder: Arc::clone(&spec.recorder),
            home: spec.reach.reported_home().map(str::to_string),
            runtime,
            ttl: Duration::from_millis(
                std::env::var("BOXFS_TTL_MS")
                    .ok()
                    .and_then(|ms| ms.parse().ok())
                    .unwrap_or(0),
            ),
            policy_nanos: Arc::default(),
            settle_nanos: Arc::default(),
            admit_cpu_nanos: Arc::default(),
        })
    }

    fn handle(&self, handle: u64) -> io::Result<Arc<Opened>> {
        self.handles.get(handle)
    }

    /// The current path of a held descriptor, refused once it has left the served root.
    fn path(&self, fd: &OwnedFd) -> io::Result<String> {
        let st = fstat(fd.as_raw_fd())?;
        if st.st_nlink == 0 {
            return Err(errno(libc::ESTALE));
        }
        let path = path_of(fd.as_raw_fd())?;
        if self.exports.root_of(&path).is_none() {
            return Err(errno(libc::ESTALE));
        }
        Ok(path)
    }

    fn child(&self, parent: &OwnedFd, name: &CStr) -> io::Result<String> {
        let name = component(name)?;
        Ok(format!("{}/{name}", self.path(parent)?))
    }

    /// Whether the grants bound this effect, so policy may decide it.
    fn granted(&self, effect: &EffectAttempt<'_>) -> bool {
        let write = FsOperation::WriteContent {
            create: true,
            truncate: false,
        };
        match effect {
            EffectAttempt::Filesystem { path, operation } => {
                self.exports.rights(path).covers(operation)
            }
            EffectAttempt::FilesystemPair {
                from,
                to,
                operation: FsPairOperation::Rename { .. },
            } => self.exports.rights(from).covers(&write) && self.exports.rights(to).covers(&write),
            // A symlink's `from` is its target text; the effect is a new name at `to`.
            EffectAttempt::FilesystemPair {
                to,
                operation: FsPairOperation::Symlink,
                ..
            } => self.exports.rights(to).covers(&write),
            _ => false,
        }
    }

    /// Admit one effect within the grants by a policy decision; its permit records how it ended.
    fn admit(&self, effect: &EffectAttempt<'_>) -> io::Result<Box<dyn EffectPermit>> {
        if !self.granted(effect) {
            return Err(errno(libc::EACCES));
        }
        let started = std::time::Instant::now();
        let cpu = Self::thread_cpu_nanos();
        let admitted = self
            .runtime
            .block_on(self.interceptor.intercept(effect))
            .map_err(os_error);
        self.charge(started);
        self.admit_cpu_nanos.fetch_add(
            Self::thread_cpu_nanos() - cpu,
            std::sync::atomic::Ordering::Relaxed,
        );
        admitted
    }

    fn thread_cpu_nanos() -> u64 {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: reading this thread's CPU clock into a local.
        unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
        ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
    }

    fn charge(&self, started: std::time::Instant) {
        self.policy_nanos.fetch_add(
            started.elapsed().as_nanos() as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    fn settle<T>(
        &self,
        permit: Box<dyn EffectPermit>,
        result: &io::Result<T>,
        success: EffectResult,
    ) {
        let outcome = match result {
            Ok(_) => success,
            Err(error) => EffectResult::Failed(error.kind()),
        };
        let started = std::time::Instant::now();
        let _ = self
            .runtime
            .block_on(permit.record_outcome(EffectOutcome::Kernel(outcome)));
        self.charge(started);
        self.settle_nanos.fetch_add(
            started.elapsed().as_nanos() as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// Decide one single-path effect, run it, and record how it ended.
    fn decided<T>(
        &self,
        path: &str,
        operation: FsOperation,
        success: EffectResult,
        act: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        let permit = self.admit(&EffectAttempt::Filesystem { path, operation })?;
        let result = act().map_err(os_error);
        self.settle(permit, &result, success);
        result
    }

    fn entry(&self, fd: OwnedFd, parent: u64, name: &CStr) -> io::Result<Entry> {
        let st = served(fstat(fd.as_raw_fd())?)?;
        let inode = self.inodes.enter(fd, &st, parent, name);
        Ok(Entry {
            inode,
            generation: 0,
            attr: st,
            attr_flags: 0,
            attr_timeout: self.ttl,
            entry_timeout: self.ttl,
        })
    }

    /// Decide the content access an open asks for; each permit is settled by the caller.
    fn admit_open(
        &self,
        path: &str,
        flags: i32,
        create: bool,
    ) -> io::Result<Vec<Box<dyn EffectPermit>>> {
        let access = flags & libc::O_ACCMODE;
        let mut operations = Vec::new();
        if access == libc::O_RDONLY || access == libc::O_RDWR {
            operations.push(FsOperation::ReadContent);
        }
        if access == libc::O_WRONLY || access == libc::O_RDWR || create {
            operations.push(FsOperation::WriteContent {
                create,
                truncate: flags & libc::O_TRUNC != 0,
            });
        }
        let mut permits = Vec::new();
        for operation in operations {
            match self.admit(&EffectAttempt::Filesystem { path, operation }) {
                Ok(permit) => permits.push(permit),
                Err(error) => {
                    let failed: io::Result<()> = Err(errno(libc::EACCES));
                    for permit in permits {
                        self.settle(permit, &failed, EffectResult::Completed);
                    }
                    return Err(error);
                }
            }
        }
        Ok(permits)
    }

    fn settle_all<T>(&self, permits: Vec<Box<dyn EffectPermit>>, result: &io::Result<T>) {
        for permit in permits {
            self.settle(permit, result, EffectResult::DescriptorIssued);
        }
    }

    /// A symlink target the Shell would also accept: relative, and never above its served root.
    fn verify_symlink_target(&self, target: &str, link_dir: &str) -> io::Result<()> {
        if target.starts_with('/') {
            return Err(errno(libc::EPERM));
        }
        let root = self
            .exports
            .root_of(link_dir)
            .ok_or_else(|| errno(libc::EPERM))?;
        let relative = link_dir
            .strip_prefix(&root.real)
            .ok_or_else(|| errno(libc::EPERM))?;
        let mut depth = relative.split('/').filter(|part| !part.is_empty()).count();
        for part in target.split('/') {
            match part {
                "" | "." => {}
                ".." => depth = depth.checked_sub(1).ok_or_else(|| errno(libc::EPERM))?,
                _ => depth += 1,
            }
        }
        Ok(())
    }
}

impl PolicyFs {
    /// The entry for `name` in synthetic directory `parent`, or `None` when `parent` is real.
    fn synthetic_child(&self, parent: u64, name: &CStr) -> io::Result<Option<io::Result<Entry>>> {
        let Some(child) = self.inodes.synthetic_child(parent, name) else {
            return Ok(None);
        };
        let (child, fd) = match child? {
            SyntheticChild::Dir(child) => {
                return Ok(Some(Ok(Entry {
                    inode: child,
                    generation: 0,
                    attr: synthetic_stat(child),
                    attr_flags: 0,
                    attr_timeout: SYNTHETIC_TTL,
                    entry_timeout: SYNTHETIC_TTL,
                })));
            }
            SyntheticChild::Root(child, fd) => (child, fd),
        };
        // A served root: its metadata is the first effect on it, gated like any other.
        let path = self.path(&fd)?;
        Ok(Some(self.decided(
            &path,
            FsOperation::ReadMetadata {
                follow_symlinks: false,
            },
            EffectResult::Completed,
            || {
                Ok(Entry {
                    inode: child,
                    generation: 0,
                    attr: served(fstat(fd.as_raw_fd())?)?,
                    attr_flags: 0,
                    attr_timeout: self.ttl,
                    entry_timeout: self.ttl,
                })
            },
        )))
    }
}

/// The attributes of a synthetic directory: read-only, owned by this server's user.
fn synthetic_stat(inode: u64) -> stat64 {
    // SAFETY: an all-zero `stat64` is a valid value; the fields that matter are set below.
    let mut st: stat64 = unsafe { std::mem::zeroed() };
    st.st_ino = inode;
    st.st_mode = libc::S_IFDIR | 0o555;
    st.st_nlink = 2;
    // SAFETY: `getuid` and `getgid` cannot fail.
    st.st_uid = unsafe { libc::getuid() };
    st.st_gid = unsafe { libc::getgid() };
    st.st_blksize = 4096;
    st
}

impl FileSystem for PolicyFs {
    type Inode = u64;
    type Handle = u64;

    fn init(&self, _capable: FsOptions) -> io::Result<FsOptions> {
        // No READDIRPLUS: it would hand the guest inodes no LOOKUP decided. No writeback cache:
        // it would let the kernel read through a write-only open.
        Ok(FsOptions::ASYNC_READ
            | FsOptions::ATOMIC_O_TRUNC
            | FsOptions::BIG_WRITES
            | FsOptions::MAX_PAGES)
    }

    fn destroy(&self) {
        self.handles.clear();
        self.inodes.reset();
    }

    fn lookup(&self, _ctx: &Context, parent_inode: u64, name: &CStr) -> io::Result<Entry> {
        if let Some(found) = self.synthetic_child(parent_inode, name)? {
            return found;
        }
        let parent = self.inodes.resolve(parent_inode)?;
        let path = self.child(&parent, name)?;
        self.decided(
            &path,
            FsOperation::ReadMetadata {
                follow_symlinks: false,
            },
            EffectResult::Completed,
            || {
                let fd = openat(
                    parent.as_raw_fd(),
                    name,
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    0,
                )?;
                self.entry(fd, parent_inode, name)
            },
        )
    }

    fn forget(&self, _ctx: &Context, inode: u64, count: u64) {
        self.inodes.forget(&[(inode, count)]);
    }

    fn batch_forget(&self, _ctx: &Context, requests: Vec<(u64, u64)>) {
        self.inodes.forget(&requests);
    }

    fn getattr(
        &self,
        _ctx: &Context,
        inode: u64,
        _handle: Option<u64>,
    ) -> io::Result<(stat64, Duration)> {
        if self.inodes.is_synthetic(inode) {
            return Ok((synthetic_stat(inode), SYNTHETIC_TTL));
        }
        let fd = self.inodes.resolve(inode)?;
        let path = self.path(&fd)?;
        self.decided(
            &path,
            FsOperation::ReadMetadata {
                follow_symlinks: false,
            },
            EffectResult::Completed,
            || Ok((fstat(fd.as_raw_fd())?, self.ttl)),
        )
    }

    fn setattr(
        &self,
        _ctx: &Context,
        inode: u64,
        attr: stat64,
        handle: Option<u64>,
        valid: SetattrValid,
    ) -> io::Result<(stat64, Duration)> {
        if valid.intersects(SetattrValid::UID | SetattrValid::GID) {
            return Err(errno(libc::EPERM));
        }
        let fd = self.inodes.resolve(inode)?;
        let path = self.path(&fd)?;
        let proc_path = proc_fd(fd.as_raw_fd());
        if valid.contains(SetattrValid::MODE) {
            let mode = attr.st_mode & 0o7777;
            if mode & (libc::S_ISUID | libc::S_ISGID) != 0 {
                return Err(errno(libc::EPERM));
            }
            self.decided(
                &path,
                FsOperation::SetPermissions { mode },
                EffectResult::Completed,
                || {
                    // SAFETY: `chmod` through the magic link names exactly the held inode.
                    cvt(unsafe { libc::chmod(proc_path.as_ptr(), mode) }).map(drop)
                },
            )?;
        }
        if valid.contains(SetattrValid::SIZE) {
            let size = attr.st_size;
            self.decided(
                &path,
                FsOperation::WriteContent {
                    create: false,
                    truncate: true,
                },
                EffectResult::Completed,
                || {
                    let opened = match handle {
                        Some(handle) => Some(self.handle(handle)?),
                        None => None,
                    };
                    match opened.as_deref() {
                        Some(Opened::File {
                            file, write: true, ..
                        }) => {
                            let file = file.lock().expect("never poisoned");
                            // SAFETY: truncating an open, writable file.
                            cvt(unsafe { libc::ftruncate(file.as_raw_fd(), size) }).map(drop)
                        }
                        _ => {
                            // SAFETY: reopening the held inode to truncate it.
                            let raw = cvt(unsafe {
                                libc::open(proc_path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC)
                            })?;
                            // SAFETY: a fresh descriptor this block owns.
                            let file = unsafe { OwnedFd::from_raw_fd(raw) };
                            // SAFETY: truncating the reopened file.
                            cvt(unsafe { libc::ftruncate(file.as_raw_fd(), size) }).map(drop)
                        }
                    }
                },
            )?;
        }
        if valid.intersects(
            SetattrValid::ATIME
                | SetattrValid::MTIME
                | SetattrValid::ATIME_NOW
                | SetattrValid::MTIME_NOW,
        ) {
            let time = |set: bool, now: bool, sec: i64, nsec: i64| libc::timespec {
                tv_sec: sec,
                tv_nsec: if now {
                    libc::UTIME_NOW
                } else if set {
                    nsec
                } else {
                    libc::UTIME_OMIT
                },
            };
            let times = [
                time(
                    valid.contains(SetattrValid::ATIME),
                    valid.contains(SetattrValid::ATIME_NOW),
                    attr.st_atime,
                    attr.st_atime_nsec,
                ),
                time(
                    valid.contains(SetattrValid::MTIME),
                    valid.contains(SetattrValid::MTIME_NOW),
                    attr.st_mtime,
                    attr.st_mtime_nsec,
                ),
            ];
            self.decided(
                &path,
                FsOperation::SetTimes,
                EffectResult::Completed,
                || {
                    // SAFETY: `utimensat` through the magic link names exactly the held inode.
                    cvt(unsafe {
                        libc::utimensat(libc::AT_FDCWD, proc_path.as_ptr(), times.as_ptr(), 0)
                    })
                    .map(drop)
                },
            )?;
        }
        Ok((fstat(fd.as_raw_fd())?, Duration::ZERO))
    }

    fn readlink(&self, _ctx: &Context, inode: u64) -> io::Result<Vec<u8>> {
        let fd = self.inodes.resolve(inode)?;
        let path = self.path(&fd)?;
        self.decided(
            &path,
            FsOperation::ReadLink,
            EffectResult::Completed,
            || {
                let mut buffer = vec![0u8; libc::PATH_MAX as usize];
                // SAFETY: `readlinkat` writes at most `buffer.len()` bytes.
                let n = unsafe {
                    libc::readlinkat(
                        fd.as_raw_fd(),
                        c"".as_ptr(),
                        buffer.as_mut_ptr().cast(),
                        buffer.len(),
                    )
                };
                if n < 0 {
                    return Err(io::Error::last_os_error());
                }
                buffer.truncate(n as usize);
                Ok(buffer)
            },
        )
    }

    fn symlink(
        &self,
        _ctx: &Context,
        linkname: &CStr,
        parent_inode: u64,
        name: &CStr,
    ) -> io::Result<Entry> {
        let parent = self.inodes.resolve(parent_inode)?;
        let link_dir = self.path(&parent)?;
        let path = self.child(&parent, name)?;
        let target = linkname.to_str().map_err(|_| errno(libc::EACCES))?;
        self.verify_symlink_target(target, &link_dir)?;
        let permit = self.admit(&EffectAttempt::FilesystemPair {
            from: target,
            to: &path,
            operation: FsPairOperation::Symlink,
        })?;
        let result = (|| {
            // SAFETY: creating a link named by a validated component under the held parent.
            cvt(unsafe { libc::symlinkat(linkname.as_ptr(), parent.as_raw_fd(), name.as_ptr()) })?;
            let fd = openat(
                parent.as_raw_fd(),
                name,
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0,
            )?;
            if fstat(fd.as_raw_fd())?.st_mode & libc::S_IFMT != libc::S_IFLNK {
                return Err(errno(libc::EIO));
            }
            self.entry(fd, parent_inode, name)
        })()
        .map_err(os_error);
        self.settle(permit, &result, EffectResult::Completed);
        result
    }

    fn mknod(
        &self,
        _ctx: &Context,
        _inode: u64,
        _name: &CStr,
        _mode: u32,
        _rdev: u32,
        _umask: u32,
    ) -> io::Result<Entry> {
        Err(errno(libc::EPERM))
    }

    fn mkdir(
        &self,
        _ctx: &Context,
        parent_inode: u64,
        name: &CStr,
        mode: u32,
        umask: u32,
    ) -> io::Result<Entry> {
        let parent = self.inodes.resolve(parent_inode)?;
        let path = self.child(&parent, name)?;
        self.decided(
            &path,
            FsOperation::CreateDir,
            EffectResult::Completed,
            || {
                // SAFETY: creating a directory named by a validated component under the held parent.
                cvt(unsafe {
                    libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), mode & !umask & 0o777)
                })?;
                let fd = openat(
                    parent.as_raw_fd(),
                    name,
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
                    0,
                )?;
                self.entry(fd, parent_inode, name)
            },
        )
    }

    fn unlink(&self, _ctx: &Context, parent: u64, name: &CStr) -> io::Result<()> {
        let parent = self.inodes.resolve(parent)?;
        let path = self.child(&parent, name)?;
        self.decided(
            &path,
            FsOperation::RemoveFile,
            EffectResult::Completed,
            || {
                // SAFETY: removing a validated component under the held parent.
                cvt(unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) }).map(drop)
            },
        )
    }

    fn rmdir(&self, _ctx: &Context, parent: u64, name: &CStr) -> io::Result<()> {
        let parent = self.inodes.resolve(parent)?;
        let path = self.child(&parent, name)?;
        self.decided(
            &path,
            FsOperation::RemoveDir,
            EffectResult::Completed,
            || {
                // SAFETY: removing a validated component under the held parent.
                cvt(unsafe {
                    libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR)
                })
                .map(drop)
            },
        )
    }

    fn rename(
        &self,
        _ctx: &Context,
        olddir: u64,
        oldname: &CStr,
        newdir_inode: u64,
        newname: &CStr,
        flags: u32,
    ) -> io::Result<()> {
        if flags & !libc::RENAME_NOREPLACE != 0 {
            return Err(errno(libc::EINVAL));
        }
        let olddir = self.inodes.resolve(olddir)?;
        let newdir = self.inodes.resolve(newdir_inode)?;
        let from = self.child(&olddir, oldname)?;
        let to = self.child(&newdir, newname)?;
        let destination = fstatat(newdir.as_raw_fd(), newname).ok();
        let permit = self.admit(&EffectAttempt::FilesystemPair {
            from: &from,
            to: &to,
            operation: FsPairOperation::Rename {
                destination_exists: destination.is_some(),
                destination_is_dir: destination
                    .is_some_and(|st| st.st_mode & libc::S_IFMT == libc::S_IFDIR),
            },
        })?;
        // SAFETY: renaming validated components under held parents.
        let result = cvt(unsafe {
            libc::renameat2(
                olddir.as_raw_fd(),
                oldname.as_ptr(),
                newdir.as_raw_fd(),
                newname.as_ptr(),
                flags,
            )
        })
        .map(drop)
        .map_err(os_error);
        // The inode now at the new name is the one that moved, even if another request changed
        // the old name between the decision and the rename.
        if result.is_ok()
            && let Ok(moved) = fstatat(newdir.as_raw_fd(), newname).map(|st| key(&st))
        {
            self.inodes.moved(moved, newdir_inode, newname);
        }
        self.settle(permit, &result, EffectResult::Completed);
        result
    }

    fn link(
        &self,
        _ctx: &Context,
        _inode: u64,
        newparent: u64,
        newname: &CStr,
    ) -> io::Result<Entry> {
        // A second name for an inode would let a permitted path read what a forbidden one names.
        let newparent = self.inodes.resolve(newparent)?;
        if let Ok(path) = self.child(&newparent, newname) {
            self.recorder.record(EffectiveDecision::enforcement_deny(
                r#"Box::Action::"fs:other""#,
                reported_path(&path, self.home.as_deref().map(Path::new)),
                "boxfs-floor",
                "hard links are not supported",
            ));
        }
        Err(errno(libc::EPERM))
    }

    fn open(
        &self,
        _ctx: &Context,
        inode: u64,
        flags: u32,
        _fuse_flags: u32,
    ) -> io::Result<(Option<u64>, OpenOptions, Option<u32>)> {
        let fd = self.inodes.resolve(inode)?;
        served(fstat(fd.as_raw_fd())?).and_then(|st| match st.st_mode & libc::S_IFMT {
            libc::S_IFREG => Ok(()),
            libc::S_IFDIR => Err(errno(libc::EISDIR)),
            _ => Err(errno(libc::ELOOP)),
        })?;
        let path = self.path(&fd)?;
        let flags = flags as i32 & !FMODE_EXEC;
        let permits = self.admit_open(&path, flags, false)?;
        let access = flags & libc::O_ACCMODE;
        let result = reopen(&fd, access | (flags & reopened_flags())).map(|file| {
            self.handles.insert(Opened::File {
                file: Mutex::new(file),
                read: access != libc::O_WRONLY,
                write: access != libc::O_RDONLY,
            })
        });
        self.settle_all(permits, &result);
        Ok((Some(result?), OpenOptions::empty(), None))
    }

    fn create(
        &self,
        _ctx: &Context,
        parent_inode: u64,
        name: &CStr,
        args: CreateIn,
    ) -> io::Result<(Entry, Option<u64>, OpenOptions, Option<u32>)> {
        let parent = self.inodes.resolve(parent_inode)?;
        let path = self.child(&parent, name)?;
        let flags = args.flags as i32;
        let exists = fstatat(parent.as_raw_fd(), name).is_ok();
        let permits = self.admit_open(&path, flags, !exists)?;
        let access = flags & libc::O_ACCMODE;
        // Only a decided create may create: if the name was removed since it was seen, a
        // concurrent request's doing, the open fails rather than creating undecided.
        let create = if exists { 0 } else { libc::O_CREAT };
        let result = (|| {
            if exists && flags & libc::O_EXCL != 0 {
                return Err(errno(libc::EEXIST));
            }
            let raw = openat(
                parent.as_raw_fd(),
                name,
                create
                    | libc::O_NOFOLLOW
                    | libc::O_CLOEXEC
                    | access
                    | (flags & (libc::O_EXCL | reopened_flags())),
                args.mode & !args.umask & 0o777,
            )?;
            let file = File::from(raw);
            served(fstat(file.as_raw_fd())?)?;
            // The node's identity is the opened inode itself, never a second lookup of the name.
            let node = reopen_path(file.as_raw_fd())?;
            let entry = self.entry(node, parent_inode, name)?;
            let handle = self.handles.insert(Opened::File {
                file: Mutex::new(file),
                read: access != libc::O_WRONLY,
                write: access != libc::O_RDONLY,
            });
            Ok((entry, handle))
        })()
        .map_err(os_error);
        self.settle_all(permits, &result);
        let (entry, handle) = result?;
        Ok((entry, Some(handle), OpenOptions::empty(), None))
    }

    #[allow(clippy::too_many_arguments)]
    fn read(
        &self,
        _ctx: &Context,
        _inode: u64,
        handle: u64,
        w: &mut dyn ZeroCopyWriter,
        size: u32,
        offset: u64,
        _lock_owner: Option<u64>,
        _flags: u32,
    ) -> io::Result<usize> {
        let opened = self.handle(handle)?;
        let Opened::File {
            file, read: true, ..
        } = &*opened
        else {
            return Err(errno(libc::EBADF));
        };
        let mut file = file.lock().expect("never poisoned");
        w.write_from(&mut *file, size as usize, offset)
    }

    #[allow(clippy::too_many_arguments)]
    fn write(
        &self,
        _ctx: &Context,
        _inode: u64,
        handle: u64,
        r: &mut dyn ZeroCopyReader,
        size: u32,
        offset: u64,
        _lock_owner: Option<u64>,
        _delayed_write: bool,
        _flags: u32,
        _fuse_flags: u32,
    ) -> io::Result<usize> {
        let opened = self.handle(handle)?;
        let Opened::File {
            file, write: true, ..
        } = &*opened
        else {
            return Err(errno(libc::EBADF));
        };
        let mut file = file.lock().expect("never poisoned");
        r.read_to(&mut *file, size as usize, offset)
    }

    fn flush(&self, _ctx: &Context, _inode: u64, handle: u64, _lock_owner: u64) -> io::Result<()> {
        self.handle(handle).map(drop)
    }

    fn fsync(&self, _ctx: &Context, _inode: u64, datasync: bool, handle: u64) -> io::Result<()> {
        let opened = self.handle(handle)?;
        let Opened::File { file, .. } = &*opened else {
            return Err(errno(libc::EBADF));
        };
        let file = file.lock().expect("never poisoned");
        if datasync {
            file.sync_data()
        } else {
            file.sync_all()
        }
    }

    fn fallocate(
        &self,
        _ctx: &Context,
        _inode: u64,
        handle: u64,
        mode: u32,
        offset: u64,
        length: u64,
    ) -> io::Result<()> {
        let opened = self.handle(handle)?;
        let Opened::File {
            file, write: true, ..
        } = &*opened
        else {
            return Err(errno(libc::EBADF));
        };
        let file = file.lock().expect("never poisoned");
        // SAFETY: allocating within a writable open file.
        cvt(unsafe {
            libc::fallocate64(file.as_raw_fd(), mode as i32, offset as i64, length as i64)
        })
        .map(drop)
    }

    #[allow(clippy::too_many_arguments)]
    fn release(
        &self,
        _ctx: &Context,
        _inode: u64,
        _flags: u32,
        handle: u64,
        _flush: bool,
        _flock_release: bool,
        _lock_owner: Option<u64>,
    ) -> io::Result<()> {
        self.handles.remove(handle);
        Ok(())
    }

    fn statfs(&self, _ctx: &Context, _inode: u64) -> io::Result<statvfs64> {
        let root = self.inodes.any_root().ok_or_else(|| errno(libc::ENOENT))?;
        let mut st = std::mem::MaybeUninit::<statvfs64>::zeroed();
        // SAFETY: `fstatvfs64` fills the zeroed struct.
        cvt(unsafe { libc::fstatvfs64(root.as_raw_fd(), st.as_mut_ptr()) })?;
        // SAFETY: initialized by the successful call.
        Ok(unsafe { st.assume_init() })
    }

    fn opendir(
        &self,
        _ctx: &Context,
        inode: u64,
        _flags: u32,
    ) -> io::Result<(Option<u64>, OpenOptions)> {
        if let Some(entries) = self.inodes.synthetic_entries(inode) {
            return Ok((
                Some(self.handles.insert(Opened::Dir { entries })),
                OpenOptions::empty(),
            ));
        }
        let fd = self.inodes.resolve(inode)?;
        let path = self.path(&fd)?;
        let entries = self.decided(
            &path,
            FsOperation::Enumerate,
            EffectResult::Completed,
            || {
                let mut entries = vec![
                    (b".".to_vec(), 0, libc::DT_DIR as u32),
                    (b"..".to_vec(), 0, libc::DT_DIR as u32),
                ];
                for entry in
                    std::fs::read_dir(Path::new(&format!("/proc/self/fd/{}", fd.as_raw_fd())))?
                {
                    let entry = entry?;
                    use std::os::unix::fs::{DirEntryExt, FileTypeExt};
                    let kind = entry.file_type()?;
                    let type_ = if kind.is_dir() {
                        libc::DT_DIR
                    } else if kind.is_file() {
                        libc::DT_REG
                    } else if kind.is_symlink() {
                        libc::DT_LNK
                    } else if kind.is_fifo() {
                        libc::DT_FIFO
                    } else if kind.is_socket() {
                        libc::DT_SOCK
                    } else {
                        libc::DT_UNKNOWN
                    };
                    entries.push((
                        entry.file_name().into_encoded_bytes(),
                        entry.ino(),
                        type_ as u32,
                    ));
                }
                Ok(entries)
            },
        )?;
        Ok((
            Some(self.handles.insert(Opened::Dir { entries })),
            OpenOptions::empty(),
        ))
    }

    fn readdir(
        &self,
        _ctx: &Context,
        _inode: u64,
        handle: u64,
        _size: u32,
        offset: u64,
        add_entry: &mut dyn FnMut(DirEntry) -> io::Result<usize>,
    ) -> io::Result<()> {
        let opened = self.handle(handle)?;
        let Opened::Dir { entries } = &*opened else {
            return Err(errno(libc::EBADF));
        };
        for (index, (name, ino, type_)) in entries.iter().enumerate().skip(offset as usize) {
            let added = add_entry(DirEntry {
                ino: *ino,
                offset: index as u64 + 1,
                type_: *type_,
                name,
            })?;
            if added == 0 {
                break;
            }
        }
        Ok(())
    }

    fn fsyncdir(
        &self,
        _ctx: &Context,
        _inode: u64,
        _datasync: bool,
        handle: u64,
    ) -> io::Result<()> {
        self.handle(handle).map(drop)
    }

    fn releasedir(&self, _ctx: &Context, _inode: u64, _flags: u32, handle: u64) -> io::Result<()> {
        self.handles.remove(handle);
        Ok(())
    }
}

/// One path component the guest named, refused when it could leave its parent.
fn component(name: &CStr) -> io::Result<&str> {
    let bytes = name.to_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(errno(libc::EINVAL));
    }
    std::str::from_utf8(bytes).map_err(|_| errno(libc::EACCES))
}

/// Refuse an inode this server never serves: a device, a FIFO, a socket, or a linked file.
fn served(st: stat64) -> io::Result<stat64> {
    match st.st_mode & libc::S_IFMT {
        libc::S_IFDIR | libc::S_IFLNK => Ok(st),
        libc::S_IFREG if st.st_nlink <= 1 => Ok(st),
        _ => Err(errno(libc::EACCES)),
    }
}

fn reopened_flags() -> i32 {
    libc::O_APPEND | libc::O_TRUNC | libc::O_SYNC | libc::O_DSYNC
}

fn key(st: &stat64) -> (u64, u64) {
    (st.st_dev, st.st_ino)
}

fn proc_fd(fd: RawFd) -> CString {
    CString::new(format!("/proc/self/fd/{fd}")).expect("no interior NUL")
}

fn path_of(fd: RawFd) -> io::Result<String> {
    std::fs::read_link(format!("/proc/self/fd/{fd}"))?
        .into_os_string()
        .into_string()
        .map_err(|_| errno(libc::EACCES))
}

fn reopen(fd: &OwnedFd, flags: i32) -> io::Result<File> {
    let path = proc_fd(fd.as_raw_fd());
    // SAFETY: reopening the held inode through its magic link.
    let raw = cvt(unsafe { libc::open(path.as_ptr(), flags | libc::O_CLOEXEC) })?;
    // SAFETY: a fresh descriptor.
    Ok(File::from(unsafe { OwnedFd::from_raw_fd(raw) }))
}

fn reopen_path(fd: RawFd) -> io::Result<OwnedFd> {
    let path = proc_fd(fd);
    // SAFETY: an identity-only descriptor for the same inode.
    let raw = cvt(unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) })?;
    // SAFETY: a fresh descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

fn openat(dir: RawFd, name: &CStr, flags: i32, mode: u32) -> io::Result<OwnedFd> {
    component(name)?;
    // SAFETY: a single validated component under a held directory.
    let raw = cvt(unsafe { libc::openat(dir, name.as_ptr(), flags, mode) })?;
    // SAFETY: a fresh descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

fn fstat(fd: RawFd) -> io::Result<stat64> {
    let mut st = std::mem::MaybeUninit::<stat64>::zeroed();
    // SAFETY: `fstatat64` with an empty path stats the descriptor itself.
    cvt(unsafe {
        libc::fstatat64(
            fd,
            c"".as_ptr(),
            st.as_mut_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
        )
    })?;
    // SAFETY: initialized by the successful call.
    Ok(unsafe { st.assume_init() })
}

fn fstatat(dir: RawFd, name: &CStr) -> io::Result<stat64> {
    component(name)?;
    let mut st = std::mem::MaybeUninit::<stat64>::zeroed();
    // SAFETY: a single validated component under a held directory.
    cvt(unsafe {
        libc::fstatat64(
            dir,
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    })?;
    // SAFETY: initialized by the successful call.
    Ok(unsafe { st.assume_init() })
}

fn cstring(bytes: &[u8]) -> io::Result<CString> {
    CString::new(bytes).map_err(|_| errno(libc::EINVAL))
}

fn cvt(result: i32) -> io::Result<i32> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

fn errno(code: i32) -> io::Error {
    io::Error::from_raw_os_error(code)
}

/// An error the FUSE reply can carry: a raw errno, never the protocol layer's EIO fallback.
fn os_error(error: io::Error) -> io::Error {
    if error.raw_os_error() == Some(libc::EMFILE) {
        static WARNED: std::sync::Once = std::sync::Once::new();
        WARNED.call_once(|| {
            eprintln!(
                "strands-box: [boxfs] out of file descriptors: the server holds one per inode the \
                 agent's kernel knows, so the agent now sees EMFILE; raise RLIMIT_NOFILE's hard limit"
            );
        });
    }
    if error.raw_os_error().is_some() {
        return error;
    }
    errno(match error.kind() {
        io::ErrorKind::PermissionDenied => libc::EACCES,
        io::ErrorKind::NotFound => libc::ENOENT,
        io::ErrorKind::AlreadyExists => libc::EEXIST,
        io::ErrorKind::InvalidInput => libc::EINVAL,
        _ => libc::EIO,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::config::process::Filesystem;
    use crate::run::broker::reach::Reach;
    use policy::{GovernedBox, Policy};

    /// A served directory, and a `PolicyFs` over it whose policy permits everything.
    fn served_dir() -> (tempfile::TempDir, String, PolicyFs, u64) {
        let dir = tempfile::tempdir().expect("tempdir");
        let real = std::fs::canonicalize(dir.path()).expect("canonical");
        let spec = ShellSpec {
            max_input: 1 << 16,
            max_stdin: 1 << 16,
            max_output: 1 << 16,
            monty: false,
            command_timeout: None,
            request_timeout: None,
            reach: Arc::new(Reach::over(&real, None, None).expect("reachable")),
            policy: Arc::new(crate::test_support::open_policy(vec![Policy {
                origin: "boxfs-test.dw".into(),
                text: "permit(principal, action, resource);".to_string(),
            }])),
            governed: GovernedBox::assigned("codex"),
            spawn_credentials: Default::default(),
            mcp: Arc::new(Vec::new()),
            mcp_registry: crate::run::broker::mcp::DiscoveryRegistry::testing(&[]),
            mcp_working_directory: real.clone(),
            mcp_working_directory_handle: None,
            mcp_leaf_launcher: None,
            egress: None,
            phantoms: Vec::new(),
            recorder: DecisionRecorder::discarding(),
            host_spawner: None,
            host_programs: Default::default(),
        };
        let filesystem = Filesystem {
            read: vec![real.clone()],
            write: vec![real.clone()],
            ..Filesystem::default()
        };
        let exports = Arc::new(Exports::of_agent(
            Some(&filesystem),
            Path::new("/nonexistent-home"),
        ));
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        let fs = PolicyFs::open(exports, &spec, runtime).expect("serves");
        let real = real.display().to_string();
        // The served root, looked up through the synthetic directories above it.
        let ctx = Context::new();
        let mut root = ROOT;
        for part in real.split('/').filter(|part| !part.is_empty()) {
            root = fs
                .lookup(&ctx, root, &name(part))
                .expect("on the mount path")
                .inode;
        }
        (dir, real, fs, root)
    }

    fn name(s: &str) -> CString {
        CString::new(s).unwrap()
    }

    #[test]
    fn destroy_closes_every_handle_and_forgets_every_inode_but_the_roots() {
        let (_dir, real, fs, root) = served_dir();
        std::fs::create_dir(format!("{real}/d")).unwrap();
        let ctx = Context::new();
        let d = fs.lookup(&ctx, root, &name("d")).unwrap().inode;
        let (Some(handle), _) = fs.opendir(&ctx, d, 0).unwrap() else {
            panic!("a handle");
        };
        fs.destroy();
        let listed = fs.readdir(&ctx, d, handle, 4096, 0, &mut |_| Ok(1));
        assert_eq!(listed.unwrap_err().raw_os_error(), Some(libc::EBADF));
        assert_eq!(
            fs.getattr(&ctx, d, None).unwrap_err().raw_os_error(),
            Some(libc::ESTALE)
        );
        assert!(fs.getattr(&ctx, root, None).is_ok());
        assert_eq!(fs.inodes.audit(), (0, 0));
    }

    #[test]
    fn concurrent_lookups_renames_and_forgets_leave_the_table_consistent() {
        let (_dir, real, fs, root) = served_dir();
        for sub in ["a", "b"] {
            std::fs::create_dir(format!("{real}/{sub}")).unwrap();
            for i in 0..8 {
                std::fs::write(format!("{real}/{sub}/f{i}"), "x").unwrap();
            }
        }
        let fs = Arc::new(fs);
        let threads: Vec<_> = (0..8)
            .map(|t| {
                let fs = Arc::clone(&fs);
                std::thread::spawn(move || {
                    let ctx = Context::new();
                    let mut unexpected = Vec::new();
                    for i in 0..30 {
                        let (from, to) = if (t + i) % 2 == 0 {
                            ("a", "b")
                        } else {
                            ("b", "a")
                        };
                        let file = name(&format!("f{}", (t * 7 + i) % 8));
                        let Ok(dir) = fs.lookup(&ctx, root, &name(from)) else {
                            continue;
                        };
                        let Ok(other) = fs.lookup(&ctx, root, &name(to)) else {
                            fs.forget(&ctx, dir.inode, 1);
                            continue;
                        };
                        match fs.lookup(&ctx, dir.inode, &file) {
                            Ok(entry) => {
                                if let Err(error) = fs.getattr(&ctx, entry.inode, None) {
                                    unexpected.extend(
                                        error.raw_os_error().filter(|&e| e != libc::ESTALE),
                                    );
                                }
                                if i % 3 == 0 {
                                    let moved = fs.rename(
                                        &ctx,
                                        dir.inode,
                                        &file,
                                        other.inode,
                                        &file,
                                        libc::RENAME_NOREPLACE,
                                    );
                                    if let Err(error) = moved {
                                        unexpected.extend(error.raw_os_error().filter(|&e| {
                                            ![libc::ENOENT, libc::ESTALE, libc::EEXIST].contains(&e)
                                        }));
                                    }
                                }
                                fs.forget(&ctx, entry.inode, 1);
                            }
                            Err(error) => unexpected.extend(
                                error
                                    .raw_os_error()
                                    .filter(|&e| e != libc::ENOENT && e != libc::ESTALE),
                            ),
                        }
                        fs.forget(&ctx, dir.inode, 1);
                        fs.forget(&ctx, other.inode, 1);
                    }
                    unexpected
                })
            })
            .collect();
        for thread in threads {
            assert_eq!(thread.join().unwrap(), Vec::<i32>::new());
        }
        // Every lookup was forgotten, so only the served root is left, and the table agrees with
        // itself.
        assert_eq!(fs.inodes.audit().0, 0, "no node outlives its lookups");
        // Every file still exists exactly once.
        let count = |sub: &str| std::fs::read_dir(format!("{real}/{sub}")).unwrap().count();
        assert_eq!(count("a") + count("b"), 16);
    }
}
