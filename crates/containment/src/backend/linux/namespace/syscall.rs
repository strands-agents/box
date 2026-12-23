//! The static seccomp filter the namespace launcher installs before `exec`.

use std::collections::BTreeMap;

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};

use crate::ContainmentConfig;
use crate::error::ContainmentError;
#[cfg(test)]
use crate::model::Network;

use super::MECHANISM;

/// How this backend treats one syscall.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Disposition {
    /// Refused for every invocation, whatever its arguments.
    Deny,
    /// Refused for some arguments only. The rule carries the condition, so a
    /// permitted invocation falls through to the mismatch action.
    ArgumentScoped,
}

/// One syscall this backend takes an explicit position on.
#[derive(Debug, Clone, Copy)]
pub(crate) struct MediatedSyscall {
    /// The syscall's name, for diagnostics and for the completeness test's message.
    pub(crate) name: &'static str,
    /// Its number on the target architecture, from `libc`'s own table.
    pub(crate) number: libc::c_long,
    pub(crate) disposition: Disposition,
    /// Why this syscall is mediated.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) reason: &'static str,
}

/// One syscall permitted for the workload.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PermittedSyscall {
    pub(crate) name: &'static str,
    pub(crate) number: libc::c_long,
}

/// `fchmodat2`, which `libc` numbers on x86-64 and not on ARM64.
const FCHMODAT2: libc::c_long = 452;

pub(crate) const WORKLOAD_PERMITTED: &[PermittedSyscall] = &[
    PermittedSyscall {
        name: "getcwd",
        number: libc::SYS_getcwd,
    },
    PermittedSyscall {
        name: "eventfd2",
        number: libc::SYS_eventfd2,
    },
    PermittedSyscall {
        name: "epoll_create1",
        number: libc::SYS_epoll_create1,
    },
    // uSockets arms its event loop with a timerfd, and a permit table answers an unlisted call
    // with `EPERM`. `us_create_timer` reads that refusal as an allocation failure, returns null,
    // and Bun panics before the workload runs. The three spellings are the whole interface to a
    // descriptor the caller already owns, which reaches no path and no other process.
    PermittedSyscall {
        name: "timerfd_create",
        number: libc::SYS_timerfd_create,
    },
    PermittedSyscall {
        name: "timerfd_settime",
        number: libc::SYS_timerfd_settime,
    },
    PermittedSyscall {
        name: "timerfd_gettime",
        number: libc::SYS_timerfd_gettime,
    },
    PermittedSyscall {
        name: "epoll_ctl",
        number: libc::SYS_epoll_ctl,
    },
    PermittedSyscall {
        name: "epoll_pwait",
        number: libc::SYS_epoll_pwait,
    },
    #[cfg(target_arch = "x86_64")]
    PermittedSyscall {
        name: "epoll_wait",
        number: libc::SYS_epoll_wait,
    },
    PermittedSyscall {
        name: "dup",
        number: libc::SYS_dup,
    },
    PermittedSyscall {
        name: "dup3",
        number: libc::SYS_dup3,
    },
    #[cfg(target_arch = "x86_64")]
    PermittedSyscall {
        name: "dup2",
        number: libc::SYS_dup2,
    },
    PermittedSyscall {
        name: "fcntl",
        number: libc::SYS_fcntl,
    },
    PermittedSyscall {
        name: "flock",
        number: libc::SYS_flock,
    },
    PermittedSyscall {
        name: "pipe2",
        number: libc::SYS_pipe2,
    },
    #[cfg(target_arch = "x86_64")]
    PermittedSyscall {
        name: "pipe",
        number: libc::SYS_pipe,
    },
    PermittedSyscall {
        name: "inotify_init1",
        number: libc::SYS_inotify_init1,
    },
    PermittedSyscall {
        name: "inotify_add_watch",
        number: libc::SYS_inotify_add_watch,
    },
    PermittedSyscall {
        name: "inotify_rm_watch",
        number: libc::SYS_inotify_rm_watch,
    },
    PermittedSyscall {
        name: "ioctl",
        number: libc::SYS_ioctl,
    },
    PermittedSyscall {
        name: "mkdirat",
        number: libc::SYS_mkdirat,
    },
    #[cfg(target_arch = "x86_64")]
    PermittedSyscall {
        name: "mkdir",
        number: libc::SYS_mkdir,
    },
    PermittedSyscall {
        name: "unlinkat",
        number: libc::SYS_unlinkat,
    },
    #[cfg(target_arch = "x86_64")]
    PermittedSyscall {
        name: "unlink",
        number: libc::SYS_unlink,
    },
    #[cfg(target_arch = "x86_64")]
    PermittedSyscall {
        name: "rmdir",
        number: libc::SYS_rmdir,
    },
    PermittedSyscall {
        name: "linkat",
        number: libc::SYS_linkat,
    },
    PermittedSyscall {
        name: "symlinkat",
        number: libc::SYS_symlinkat,
    },
    #[cfg(target_arch = "x86_64")]
    PermittedSyscall {
        name: "symlink",
        number: libc::SYS_symlink,
    },
    PermittedSyscall {
        name: "renameat",
        number: libc::SYS_renameat,
    },
    #[cfg(target_arch = "x86_64")]
    PermittedSyscall {
        name: "rename",
        number: libc::SYS_rename,
    },
    PermittedSyscall {
        name: "ftruncate",
        number: libc::SYS_ftruncate,
    },
    PermittedSyscall {
        name: "faccessat",
        number: libc::SYS_faccessat,
    },
    PermittedSyscall {
        name: "faccessat2",
        number: libc::SYS_faccessat2,
    },
    #[cfg(target_arch = "x86_64")]
    PermittedSyscall {
        name: "access",
        number: libc::SYS_access,
    },
    PermittedSyscall {
        name: "chdir",
        number: libc::SYS_chdir,
    },
    // `fchdir` enters a folder the workload already holds open, so it reaches nothing `chdir`
    // cannot. Go's `testing.T.Chdir` returns to the saved folder with it when a test ends, and
    // a refusal there panics the test.
    PermittedSyscall {
        name: "fchdir",
        number: libc::SYS_fchdir,
    },
    PermittedSyscall {
        name: "fchmod",
        number: libc::SYS_fchmod,
    },
    #[cfg(target_arch = "x86_64")]
    PermittedSyscall {
        name: "chmod",
        number: libc::SYS_chmod,
    },
    PermittedSyscall {
        name: "fchmodat",
        number: libc::SYS_fchmodat,
    },
    // Kernel 6.6 added `fchmodat2`, and a permit table answers an unlisted call with `EPERM` rather
    // than `ENOSYS`. A glibc that tries the newer call first would read that refusal as a real
    // failure instead of falling back, so the newer spelling is permitted beside the older two.
    PermittedSyscall {
        name: "fchmodat2",
        number: FCHMODAT2,
    },
    // `umask` has no failing return in its C wrapper, so a refusal reads as a mask of every bit.
    // pip reads the mask before it installs a wheel that carries an executable entry, and a linker
    // asks for it to decide which execute bits its own output may carry.
    PermittedSyscall {
        name: "umask",
        number: libc::SYS_umask,
    },
    PermittedSyscall {
        name: "openat",
        number: libc::SYS_openat,
    },
    #[cfg(target_arch = "x86_64")]
    PermittedSyscall {
        name: "open",
        number: libc::SYS_open,
    },
    PermittedSyscall {
        name: "close",
        number: libc::SYS_close,
    },
    PermittedSyscall {
        name: "getdents64",
        number: libc::SYS_getdents64,
    },
    PermittedSyscall {
        name: "lseek",
        number: libc::SYS_lseek,
    },
    PermittedSyscall {
        name: "read",
        number: libc::SYS_read,
    },
    PermittedSyscall {
        name: "write",
        number: libc::SYS_write,
    },
    PermittedSyscall {
        name: "writev",
        number: libc::SYS_writev,
    },
    PermittedSyscall {
        name: "pread64",
        number: libc::SYS_pread64,
    },
    PermittedSyscall {
        name: "pwrite64",
        number: libc::SYS_pwrite64,
    },
    // libuv copies a file with `copy_file_range`, then `sendfile`, and reads `EPERM` from either
    // as a real failure, so Node's `fs.copyFile` and every scaffolder built on it stop. An `EINVAL`
    // from `sendfile` would also let libuv fall back to read and write, but the permit keeps the
    // kernel copy, which is faster for a large file across filesystems. Both calls move bytes
    // between two descriptors the workload already holds, and the kernel requires the same read
    // and write modes on them that `read` and `write` do.
    PermittedSyscall {
        name: "copy_file_range",
        number: libc::SYS_copy_file_range,
    },
    PermittedSyscall {
        name: "sendfile",
        number: libc::SYS_sendfile,
    },
    PermittedSyscall {
        name: "ppoll",
        number: libc::SYS_ppoll,
    },
    #[cfg(target_arch = "x86_64")]
    PermittedSyscall {
        name: "poll",
        number: libc::SYS_poll,
    },
    // The libcurl that cargo vendors waits on its sockets with `select()`, which glibc issues as
    // `pselect6` (glibc 2.32 and older issue `select` on x86_64), so an `EPERM` here fails every
    // cargo download with "Unrecoverable error in select/poll". Like `ppoll`, it only waits on
    // descriptors the process already holds.
    PermittedSyscall {
        name: "pselect6",
        number: libc::SYS_pselect6,
    },
    #[cfg(target_arch = "x86_64")]
    PermittedSyscall {
        name: "select",
        number: libc::SYS_select,
    },
    PermittedSyscall {
        name: "readlinkat",
        number: libc::SYS_readlinkat,
    },
    #[cfg(target_arch = "x86_64")]
    PermittedSyscall {
        name: "readlink",
        number: libc::SYS_readlink,
    },
    PermittedSyscall {
        name: "newfstatat",
        number: libc::SYS_newfstatat,
    },
    #[cfg(target_arch = "x86_64")]
    PermittedSyscall {
        name: "stat",
        number: libc::SYS_stat,
    },
    #[cfg(target_arch = "x86_64")]
    PermittedSyscall {
        name: "lstat",
        number: libc::SYS_lstat,
    },
    PermittedSyscall {
        name: "fstat",
        number: libc::SYS_fstat,
    },
    PermittedSyscall {
        name: "statfs",
        number: libc::SYS_statfs,
    },
    PermittedSyscall {
        name: "fsync",
        number: libc::SYS_fsync,
    },
    PermittedSyscall {
        name: "fdatasync",
        number: libc::SYS_fdatasync,
    },
    PermittedSyscall {
        name: "utimensat",
        number: libc::SYS_utimensat,
    },
    PermittedSyscall {
        name: "exit",
        number: libc::SYS_exit,
    },
    PermittedSyscall {
        name: "exit_group",
        number: libc::SYS_exit_group,
    },
    PermittedSyscall {
        name: "set_tid_address",
        number: libc::SYS_set_tid_address,
    },
    PermittedSyscall {
        name: "futex",
        number: libc::SYS_futex,
    },
    PermittedSyscall {
        name: "set_robust_list",
        number: libc::SYS_set_robust_list,
    },
    PermittedSyscall {
        name: "getrusage",
        number: libc::SYS_getrusage,
    },
    PermittedSyscall {
        name: "clock_gettime",
        number: libc::SYS_clock_gettime,
    },
    PermittedSyscall {
        name: "clock_nanosleep",
        number: libc::SYS_clock_nanosleep,
    },
    // musl sleeps on `CLOCK_REALTIME` with `nanosleep`, not `clock_nanosleep`, and Rust's
    // standard library panics on any sleep error but `EINTR`, so a musl program needs it to wait at
    // all. It only waits, so it reaches no path and no other process.
    PermittedSyscall {
        name: "nanosleep",
        number: libc::SYS_nanosleep,
    },
    PermittedSyscall {
        name: "sched_setscheduler",
        number: libc::SYS_sched_setscheduler,
    },
    PermittedSyscall {
        name: "sched_getaffinity",
        number: libc::SYS_sched_getaffinity,
    },
    PermittedSyscall {
        name: "sched_yield",
        number: libc::SYS_sched_yield,
    },
    PermittedSyscall {
        name: "restart_syscall",
        number: libc::SYS_restart_syscall,
    },
    PermittedSyscall {
        name: "sigaltstack",
        number: libc::SYS_sigaltstack,
    },
    PermittedSyscall {
        name: "rt_sigaction",
        number: libc::SYS_rt_sigaction,
    },
    PermittedSyscall {
        name: "rt_sigprocmask",
        number: libc::SYS_rt_sigprocmask,
    },
    PermittedSyscall {
        name: "rt_sigreturn",
        number: libc::SYS_rt_sigreturn,
    },
    // Without this a workload cannot signal even itself: `raise` and `abort` are `tgkill`, and
    // JavaScriptCore suspends its own threads for a GC pass the same way, so Bun reports
    // "embedder failed to suspend thread" and stalls. The PID namespace is what bounds its
    // reach -- a thread the workload cannot see is a thread it cannot signal.
    PermittedSyscall {
        name: "tgkill",
        number: libc::SYS_tgkill,
    },
    // A harness stops a program it started with `kill`, such as Node's `child.kill()` or
    // Playwright closing its browser. A positive pid, `-1`, or a negated group id is looked up in
    // the PID namespace, so it reaches no process outside it. `kill(0, ..)` is refused; see the
    // mediated entry. The kernel drops a signal to the reaper, namespace PID 1, unless it handles
    // it, and its `SIGTERM` and `SIGINT` handlers forward to the workload.
    PermittedSyscall {
        name: "kill",
        number: libc::SYS_kill,
    },
    PermittedSyscall {
        name: "setsid",
        number: libc::SYS_setsid,
    },
    PermittedSyscall {
        name: "setpgid",
        number: libc::SYS_setpgid,
    },
    PermittedSyscall {
        name: "getpgid",
        number: libc::SYS_getpgid,
    },
    #[cfg(target_arch = "x86_64")]
    PermittedSyscall {
        name: "getpgrp",
        number: libc::SYS_getpgrp,
    },
    PermittedSyscall {
        name: "uname",
        number: libc::SYS_uname,
    },
    PermittedSyscall {
        name: "prctl",
        number: libc::SYS_prctl,
    },
    // Chromium drops its capabilities in each helper it starts, and stops on the refusal. The
    // launcher has already cleared every set, the bounding set included, and set `no_new_privs`, so
    // a call can only drop what is already gone.
    PermittedSyscall {
        name: "capset",
        number: libc::SYS_capset,
    },
    PermittedSyscall {
        name: "getpid",
        number: libc::SYS_getpid,
    },
    PermittedSyscall {
        name: "getppid",
        number: libc::SYS_getppid,
    },
    PermittedSyscall {
        name: "getuid",
        number: libc::SYS_getuid,
    },
    PermittedSyscall {
        name: "geteuid",
        number: libc::SYS_geteuid,
    },
    PermittedSyscall {
        name: "getgid",
        number: libc::SYS_getgid,
    },
    PermittedSyscall {
        name: "getegid",
        number: libc::SYS_getegid,
    },
    // These read only the caller's real, effective, and saved ids in its user namespace.
    PermittedSyscall {
        name: "getresuid",
        number: libc::SYS_getresuid,
    },
    PermittedSyscall {
        name: "getresgid",
        number: libc::SYS_getresgid,
    },
    PermittedSyscall {
        name: "getgroups",
        number: libc::SYS_getgroups,
    },
    PermittedSyscall {
        name: "gettid",
        number: libc::SYS_gettid,
    },
    PermittedSyscall {
        name: "sysinfo",
        number: libc::SYS_sysinfo,
    },
    PermittedSyscall {
        name: "socket",
        number: libc::SYS_socket,
    },
    PermittedSyscall {
        name: "socketpair",
        number: libc::SYS_socketpair,
    },
    PermittedSyscall {
        name: "connect",
        number: libc::SYS_connect,
    },
    PermittedSyscall {
        name: "bind",
        number: libc::SYS_bind,
    },
    PermittedSyscall {
        name: "listen",
        number: libc::SYS_listen,
    },
    PermittedSyscall {
        name: "accept",
        number: libc::SYS_accept,
    },
    PermittedSyscall {
        name: "accept4",
        number: libc::SYS_accept4,
    },
    PermittedSyscall {
        name: "getsockname",
        number: libc::SYS_getsockname,
    },
    PermittedSyscall {
        name: "getpeername",
        number: libc::SYS_getpeername,
    },
    PermittedSyscall {
        name: "sendto",
        number: libc::SYS_sendto,
    },
    PermittedSyscall {
        name: "recvfrom",
        number: libc::SYS_recvfrom,
    },
    // Chromium's processes pass descriptors to each other over Unix sockets (`SCM_RIGHTS`), and
    // the browser stops when the first `sendmsg` is refused. A message reaches only a socket the
    // workload could already connect to, and carries only descriptors the sender holds. A peer
    // outside the box that the workload reaches can hand it a descriptor too. On an `AF_INET`
    // socket it sends what `sendto` sends, through the same network namespace.
    PermittedSyscall {
        name: "sendmsg",
        number: libc::SYS_sendmsg,
    },
    PermittedSyscall {
        name: "recvmsg",
        number: libc::SYS_recvmsg,
    },
    PermittedSyscall {
        name: "setsockopt",
        number: libc::SYS_setsockopt,
    },
    PermittedSyscall {
        name: "getsockopt",
        number: libc::SYS_getsockopt,
    },
    PermittedSyscall {
        name: "shutdown",
        number: libc::SYS_shutdown,
    },
    PermittedSyscall {
        name: "brk",
        number: libc::SYS_brk,
    },
    PermittedSyscall {
        name: "munmap",
        number: libc::SYS_munmap,
    },
    PermittedSyscall {
        name: "clone",
        number: libc::SYS_clone,
    },
    #[cfg(target_arch = "x86_64")]
    PermittedSyscall {
        name: "fork",
        number: libc::SYS_fork,
    },
    #[cfg(target_arch = "x86_64")]
    PermittedSyscall {
        name: "vfork",
        number: libc::SYS_vfork,
    },
    PermittedSyscall {
        name: "execve",
        number: libc::SYS_execve,
    },
    PermittedSyscall {
        name: "mmap",
        number: libc::SYS_mmap,
    },
    PermittedSyscall {
        name: "mprotect",
        number: libc::SYS_mprotect,
    },
    PermittedSyscall {
        name: "madvise",
        number: libc::SYS_madvise,
    },
    PermittedSyscall {
        name: "wait4",
        number: libc::SYS_wait4,
    },
    // Go's os/exec waits for a child with `waitid` before it reaps it with `wait4`, so an `EPERM`
    // here fails every child a Go program starts (`gh` cannot run `git`). Like `wait4`, it reaches
    // only the caller's own children, and the pidfd it can name comes from the permitted `pidfd_open`.
    PermittedSyscall {
        name: "waitid",
        number: libc::SYS_waitid,
    },
    PermittedSyscall {
        name: "prlimit64",
        number: libc::SYS_prlimit64,
    },
    PermittedSyscall {
        name: "getrandom",
        number: libc::SYS_getrandom,
    },
    PermittedSyscall {
        name: "statx",
        number: libc::SYS_statx,
    },
    // The names of a file's extended attributes, and not their values: `getxattr` and `setxattr`
    // stay refused. Python's `shutil.copy2` lists them and treats only `ENOTSUP`, `ENODATA` and
    // `EINVAL` as "none", so the refusal's `EPERM` failed every copy that keeps metadata.
    PermittedSyscall {
        name: "listxattr",
        number: libc::SYS_listxattr,
    },
    PermittedSyscall {
        name: "llistxattr",
        number: libc::SYS_llistxattr,
    },
    PermittedSyscall {
        name: "flistxattr",
        number: libc::SYS_flistxattr,
    },
    PermittedSyscall {
        name: "rseq",
        number: libc::SYS_rseq,
    },
    PermittedSyscall {
        name: "pidfd_open",
        number: libc::SYS_pidfd_open,
    },
    PermittedSyscall {
        name: "close_range",
        number: libc::SYS_close_range,
    },
    PermittedSyscall {
        name: "epoll_pwait2",
        number: libc::SYS_epoll_pwait2,
    },
    PermittedSyscall {
        name: "clone3",
        number: libc::SYS_clone3,
    },
    PermittedSyscall {
        name: "unshare",
        number: libc::SYS_unshare,
    },
    PermittedSyscall {
        name: "setns",
        number: libc::SYS_setns,
    },
    PermittedSyscall {
        name: "umount2",
        number: libc::SYS_umount2,
    },
    PermittedSyscall {
        name: "pivot_root",
        number: libc::SYS_pivot_root,
    },
    PermittedSyscall {
        name: "chroot",
        number: libc::SYS_chroot,
    },
];

/// The permitted calls that replace a mount namespace's root or detach a mount from it.
const ROOT_REPLACING: &[libc::c_long] = &[libc::SYS_pivot_root, libc::SYS_umount2];

/// Every syscall the namespace launcher mediates.
pub(crate) const MEDIATED: &[MediatedSyscall] = &[
    // --- W^X: an executable image the mount view cannot govern --------------- The mount view's
    // authority is PRESENCE, and a `noexec` writable bind closes exec of a file the workload wrote.
    MediatedSyscall {
        name: "memfd_create",
        number: libc::SYS_memfd_create,
        disposition: Disposition::Deny,
        reason: "an anonymous in-memory image has no path, so neither the mount view \
                 nor a noexec bind can govern executing it",
    },
    // `execveat` is argument-scoped, not denied outright: the flag is what makes it an fd-exec.
    MediatedSyscall {
        name: "execveat",
        number: libc::SYS_execveat,
        disposition: Disposition::ArgumentScoped,
        reason: "execveat with AT_EMPTY_PATH execs an inherited descriptor rather than \
                 a path, so the mount view never sees the bytes that run",
    },
    // `pkey_mprotect` is `mprotect` with a protection key. It stays refused together with
    // `pkey_alloc`, so protection keys are admitted or refused as one decision; a JIT runtime with
    // no key uses the permitted `mprotect` instead.
    MediatedSyscall {
        name: "pkey_mprotect",
        number: libc::SYS_pkey_mprotect,
        disposition: Disposition::ArgumentScoped,
        reason: "pkey_mprotect pairs with pkey_alloc, which is unpermitted, so protection keys \
                 stay refused as one unit and a runtime uses mprotect instead",
    },
    // The new mount API reaches the same effect as `mount(2)` without calling it.
    MediatedSyscall {
        name: "fsopen",
        number: 430,
        disposition: Disposition::Deny,
        reason: "opens a filesystem context, the first step of a mount that never \
                 calls mount(2)",
    },
    MediatedSyscall {
        name: "fsconfig",
        number: 431,
        disposition: Disposition::Deny,
        reason: "configures and creates a superblock for that context",
    },
    MediatedSyscall {
        name: "fsmount",
        number: 432,
        disposition: Disposition::Deny,
        reason: "turns a configured superblock into an attachable mount",
    },
    MediatedSyscall {
        name: "move_mount",
        number: 429,
        disposition: Disposition::Deny,
        reason: "attaches a mount into the namespace, completing the bypass",
    },
    MediatedSyscall {
        name: "open_tree",
        number: 428,
        disposition: Disposition::Deny,
        reason: "clones a mount tree, which move_mount can then attach elsewhere",
    },
    MediatedSyscall {
        name: "fspick",
        number: 433,
        disposition: Disposition::Deny,
        reason: "picks an existing superblock for reconfiguration",
    },
    MediatedSyscall {
        name: "mount_setattr",
        number: 442,
        disposition: Disposition::Deny,
        reason: "changes mount attributes, so a read-only bind could be made \
                 writable; absent on 5.10 but named so a newer kernel is covered",
    },
    // The permit filter refuses unlisted mount calls, including `open_tree_attr`.
    // Privilege and identity surfaces the namespaces do not close.
    MediatedSyscall {
        name: "fchmod",
        number: libc::SYS_fchmod,
        disposition: Disposition::ArgumentScoped,
        reason: "workload-requested set-user-ID and set-group-ID bits must not be stored on host files",
    },
    #[cfg(target_arch = "x86_64")]
    MediatedSyscall {
        name: "chmod",
        number: libc::SYS_chmod,
        disposition: Disposition::ArgumentScoped,
        reason: "workload-requested set-user-ID and set-group-ID bits must not be stored on host files",
    },
    MediatedSyscall {
        name: "fchmodat",
        number: libc::SYS_fchmodat,
        disposition: Disposition::ArgumentScoped,
        reason: "workload-requested set-user-ID and set-group-ID bits must not be stored on host files",
    },
    MediatedSyscall {
        name: "fchmodat2",
        number: FCHMODAT2,
        disposition: Disposition::ArgumentScoped,
        reason: "workload-requested set-user-ID and set-group-ID bits must not be stored on host files",
    },
    MediatedSyscall {
        name: "openat",
        number: libc::SYS_openat,
        disposition: Disposition::ArgumentScoped,
        reason: "workload-requested set-user-ID and set-group-ID bits must not be stored on host files",
    },
    #[cfg(target_arch = "x86_64")]
    MediatedSyscall {
        name: "open",
        number: libc::SYS_open,
        disposition: Disposition::ArgumentScoped,
        reason: "workload-requested set-user-ID and set-group-ID bits must not be stored on host files",
    },
    // This checks explicit directory modes, so ordinary subdirectories can still
    // inherit the parent's group and set-group-ID bit.
    MediatedSyscall {
        name: "mkdirat",
        number: libc::SYS_mkdirat,
        disposition: Disposition::ArgumentScoped,
        reason: "workload-requested set-user-ID and set-group-ID bits must not be stored on host files",
    },
    #[cfg(target_arch = "x86_64")]
    MediatedSyscall {
        name: "mkdir",
        number: libc::SYS_mkdir,
        disposition: Disposition::ArgumentScoped,
        reason: "workload-requested set-user-ID and set-group-ID bits must not be stored on host files",
    },
    MediatedSyscall {
        name: "ioctl",
        number: libc::SYS_ioctl,
        disposition: Disposition::ArgumentScoped,
        reason: "terminal requests can change shared input, display, or console state",
    },
    MediatedSyscall {
        name: "setuid",
        number: libc::SYS_setuid,
        disposition: Disposition::Deny,
        reason: "the workload's identity is fixed; changing it inside the user \
                 namespace confuses every uid-shaped audit record",
    },
    MediatedSyscall {
        name: "setgid",
        number: libc::SYS_setgid,
        disposition: Disposition::Deny,
        reason: "the group counterpart of setuid",
    },
    MediatedSyscall {
        name: "setpgid",
        number: libc::SYS_setpgid,
        disposition: Disposition::ArgumentScoped,
        reason: "moving the workload or its children between process groups would \
                 complicate signal cleanup",
    },
    MediatedSyscall {
        name: "kill",
        number: libc::SYS_kill,
        disposition: Disposition::ArgumentScoped,
        reason: "pid 0 signals the caller's process group without a namespace lookup, and that \
                 group holds the trampoline that supervises the box from outside the namespace",
    },
    MediatedSyscall {
        name: "pidfd_getfd",
        number: 438,
        disposition: Disposition::Deny,
        reason: "steals a descriptor from another process, which would defeat the \
                 inherited-descriptor close",
    },
    MediatedSyscall {
        name: "open_by_handle_at",
        number: libc::SYS_open_by_handle_at,
        disposition: Disposition::Deny,
        reason: "opens a file by handle rather than by path, so the mount view's \
                 pathname boundary does not apply",
    },
    MediatedSyscall {
        name: "kexec_load",
        number: libc::SYS_kexec_load,
        disposition: Disposition::Deny,
        reason: "replaces the running kernel, which is outside every boundary here",
    },
    MediatedSyscall {
        name: "seccomp",
        number: libc::SYS_seccomp,
        disposition: Disposition::Deny,
        reason: "installing a further filter cannot loosen this one, but a notify \
                 listener would let the workload mediate its own descendants",
    },
    MediatedSyscall {
        name: "mount",
        number: libc::SYS_mount,
        disposition: Disposition::Deny,
        reason: "a mount would add a path the grants never authorized",
    },
    // --- Reaching another process's memory or execution ---------------------
    MediatedSyscall {
        name: "ptrace",
        number: libc::SYS_ptrace,
        disposition: Disposition::Deny,
        reason: "tracing a sibling reads and writes its memory, including secrets",
    },
    MediatedSyscall {
        name: "process_vm_readv",
        number: libc::SYS_process_vm_readv,
        disposition: Disposition::Deny,
        reason: "reads another process's address space without ptrace",
    },
    MediatedSyscall {
        name: "process_vm_writev",
        number: libc::SYS_process_vm_writev,
        disposition: Disposition::Deny,
        reason: "writes another process's address space without ptrace",
    },
    MediatedSyscall {
        name: "perf_event_open",
        number: libc::SYS_perf_event_open,
        disposition: Disposition::Deny,
        reason: "a side channel onto other processes, and a large kernel surface",
    },
    MediatedSyscall {
        name: "userfaultfd",
        number: libc::SYS_userfaultfd,
        disposition: Disposition::Deny,
        reason: "userspace fault handling is a standard exploitation primitive",
    },
    // --- Kernel-programming and key surfaces --------------------------------
    MediatedSyscall {
        name: "bpf",
        number: libc::SYS_bpf,
        disposition: Disposition::Deny,
        reason: "loading a program into the kernel is not the workload's to do",
    },
    MediatedSyscall {
        name: "init_module",
        number: libc::SYS_init_module,
        disposition: Disposition::Deny,
        reason: "a module runs in the kernel, outside every boundary here",
    },
    MediatedSyscall {
        name: "finit_module",
        number: libc::SYS_finit_module,
        disposition: Disposition::Deny,
        reason: "the descriptor-based spelling of init_module",
    },
    MediatedSyscall {
        name: "delete_module",
        number: libc::SYS_delete_module,
        disposition: Disposition::Deny,
        reason: "removing a module changes the kernel the boundary relies on",
    },
    MediatedSyscall {
        name: "add_key",
        number: libc::SYS_add_key,
        disposition: Disposition::Deny,
        reason: "the keyring is shared state the box does not mediate",
    },
    MediatedSyscall {
        name: "request_key",
        number: libc::SYS_request_key,
        disposition: Disposition::Deny,
        reason: "reads keyring material the box does not mediate",
    },
    MediatedSyscall {
        name: "keyctl",
        number: libc::SYS_keyctl,
        disposition: Disposition::Deny,
        reason: "manipulates keyring state the box does not mediate",
    },
    // --- An I/O route that bypasses the syscalls above ----------------------- io_uring submits
    // file and socket operations through a shared ring, so an operation performed that way is not
    // the syscall a filter matched on.
    MediatedSyscall {
        name: "io_uring_setup",
        number: libc::SYS_io_uring_setup,
        disposition: Disposition::Deny,
        reason: "a ring issues socket operations without the syscalls filtered here",
    },
    // --- The network route, argument-scoped ---------------------------------
    MediatedSyscall {
        name: "socket",
        number: libc::SYS_socket,
        disposition: Disposition::ArgumentScoped,
        reason: "only AF_UNIX and AF_INET may be created",
    },
    MediatedSyscall {
        name: "socketpair",
        number: libc::SYS_socketpair,
        disposition: Disposition::ArgumentScoped,
        reason: "only AF_UNIX connected socket pairs may be created",
    },
];

/// The two filters for one containment request.
#[derive(Debug)]
pub(crate) struct SyscallFilters {
    pub(crate) permit: BpfProgram,
    pub(crate) restrictions: BpfProgram,
    pub(crate) filesystem_queries: BpfProgram,
}

/// The static system-call policy for one containment request.
#[derive(Debug)]
pub(crate) struct SyscallPolicy {
    /// Whether the process keeps receiving mounts after it starts.
    receives_mounts: bool,
    #[cfg(feature = "native-filesystem-policy")]
    native_filesystem: bool,
}

impl SyscallPolicy {
    /// Derive the policy for a process that receives no mounts; a launch uses `for_request`.
    #[cfg(test)]
    pub(crate) fn for_config(_network: &Network) -> Self {
        Self {
            receives_mounts: false,
            #[cfg(feature = "native-filesystem-policy")]
            native_filesystem: false,
        }
    }

    /// Derive the policy from one request, including its incoming mount selections.
    pub(crate) fn for_request(config: &ContainmentConfig) -> Self {
        Self {
            receives_mounts: !config.receiving_mounts().is_empty(),
            #[cfg(feature = "native-filesystem-policy")]
            native_filesystem: false,
        }
    }

    #[cfg(feature = "native-filesystem-policy")]
    pub(crate) fn with_native_filesystem(mut self, enabled: bool) -> Self {
        self.native_filesystem = enabled;
        self
    }

    /// Compile both filters before containment starts.
    pub(crate) fn compile(&self) -> Result<SyscallFilters, ContainmentError> {
        let mut permit_rules = build_permit_rules(WORKLOAD_PERMITTED, true)?;
        if self.receives_mounts {
            // Mounts keep arriving after startup, so the view Box built must stay attached in
            // every mount namespace this process creates.
            for number in ROOT_REPLACING {
                permit_rules.remove(number);
            }
        }
        #[cfg(feature = "native-filesystem-policy")]
        let permit_rules = {
            let mut rules = permit_rules;
            if self.native_filesystem {
                // The notification filter must mediate this path-based call before it can run.
                rules.insert(libc::SYS_truncate, Vec::new());
            }
            rules
        };
        let permit = compile_filter(
            permit_rules,
            SeccompAction::Errno(libc::EPERM as u32),
            SeccompAction::Allow,
        )?;

        let mut rules: BTreeMap<libc::c_long, Vec<SeccompRule>> = BTreeMap::new();
        for entry in MEDIATED {
            match entry.disposition {
                Disposition::Deny => {
                    rules.insert(entry.number, Vec::new());
                }
                Disposition::ArgumentScoped => {
                    insert_scoped(&mut rules, entry.number, self.argument_scoped_rules(entry)?);
                }
            }
        }

        let restrictions = compile_filter(
            rules,
            SeccompAction::Allow,
            SeccompAction::Errno(libc::EPERM as u32),
        )?;

        let notification_rules = BTreeMap::from([(libc::SYS_statfs, Vec::new())]);
        #[cfg(feature = "native-filesystem-policy")]
        let notification_rules = {
            let mut rules = notification_rules;
            if self.native_filesystem {
                for number in super::native_filesystem::OPERATIONS {
                    rules.insert(*number, Vec::new());
                }
            }
            rules
        };
        let mut filesystem_queries = compile_filter(
            notification_rules,
            SeccompAction::Allow,
            SeccompAction::Trace(0),
        )?;
        // seccompiler 0.5 has no notification action; retain its architecture guard and rule compiler.
        for instruction in &mut filesystem_queries {
            if instruction.code == (libc::BPF_RET | libc::BPF_K) as u16
                && instruction.k == libc::SECCOMP_RET_TRACE
            {
                instruction.k = libc::SECCOMP_RET_USER_NOTIF;
            }
        }
        Ok(SyscallFilters {
            permit,
            restrictions,
            filesystem_queries,
        })
    }

    /// The rules for a syscall whose disposition depends on its arguments.
    fn argument_scoped_rules(
        &self,
        entry: &MediatedSyscall,
    ) -> Result<Vec<SeccompRule>, ContainmentError> {
        if entry.number == libc::SYS_fchmod {
            return special_file_mode_rules(1, None);
        }
        #[cfg(target_arch = "x86_64")]
        if entry.number == libc::SYS_chmod || entry.number == libc::SYS_mkdir {
            return special_file_mode_rules(1, None);
        }
        if entry.number == libc::SYS_fchmodat || entry.number == FCHMODAT2 {
            return special_file_mode_rules(2, None);
        }
        if entry.number == libc::SYS_mkdirat {
            return special_file_mode_rules(2, None);
        }
        if entry.number == libc::SYS_openat {
            return special_file_mode_rules(3, Some(2));
        }
        #[cfg(target_arch = "x86_64")]
        if entry.number == libc::SYS_open {
            return special_file_mode_rules(2, Some(1));
        }
        if entry.number == libc::SYS_ioctl {
            return terminal_control_rules();
        }
        if entry.number == libc::SYS_socket {
            return self.socket_rules();
        }
        if entry.number == libc::SYS_socketpair {
            return unix_socketpair_rules();
        }
        if entry.number == libc::SYS_execveat {
            return execveat_rules();
        }
        if entry.number == libc::SYS_pkey_mprotect {
            return add_execute_rules();
        }
        if entry.number == libc::SYS_setpgid {
            return setpgid_rules();
        }
        if entry.number == libc::SYS_kill {
            return own_process_group_signal_rules();
        }
        Err(ContainmentError::ApplyFailed {
            backend: MECHANISM.to_string(),
            reason: format!(
                "no argument-scoped rule is defined for the mediated syscall '{}'; \
                 a table entry without a rule would enforce nothing",
                entry.name
            ),
        })
    }

    /// Refuse `socket()` for every family except `AF_UNIX` and `AF_INET`.
    fn socket_rules(&self) -> Result<Vec<SeccompRule>, ContainmentError> {
        Ok(vec![
            SeccompRule::new(vec![
                SeccompCondition::new(
                    0,
                    SeccompCmpArgLen::Dword,
                    SeccompCmpOp::Ne,
                    libc::AF_UNIX as u64,
                )
                .map_err(filter_error)?,
                SeccompCondition::new(
                    0,
                    SeccompCmpArgLen::Dword,
                    SeccompCmpOp::Ne,
                    libc::AF_INET as u64,
                )
                .map_err(filter_error)?,
            ])
            .map_err(filter_error)?,
        ])
    }
}

fn special_file_mode_rules(
    mode_argument: u8,
    flags_argument: Option<u8>,
) -> Result<Vec<SeccompRule>, ContainmentError> {
    let mut rules = Vec::new();
    for bit in [u64::from(libc::S_ISUID), u64::from(libc::S_ISGID)] {
        let mode = SeccompCondition::new(
            mode_argument,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::MaskedEq(bit),
            bit,
        )
        .map_err(filter_error)?;
        if let Some(argument) = flags_argument {
            for flag in [libc::O_CREAT, libc::O_TMPFILE] {
                let flag = flag as u64;
                let flags = SeccompCondition::new(
                    argument,
                    SeccompCmpArgLen::Dword,
                    SeccompCmpOp::MaskedEq(flag),
                    flag,
                )
                .map_err(filter_error)?;
                rules.push(SeccompRule::new(vec![mode.clone(), flags]).map_err(filter_error)?);
            }
        } else {
            rules.push(SeccompRule::new(vec![mode]).map_err(filter_error)?);
        }
    }
    Ok(rules)
}

fn terminal_control_rules() -> Result<Vec<SeccompRule>, ContainmentError> {
    // Linux console request numbers from include/uapi/linux/{kd,vt}.h.
    const KDSETMODE: u32 = 0x4b3a;
    const KDSKBMODE: u32 = 0x4b45;
    const KDSKBMETA: u32 = 0x4b63;
    const KDSKBLED: u32 = 0x4b65;
    const KDSETLED: u32 = 0x4b32;
    const KDSKBDIACR: u32 = 0x4b4b;
    const KDSKBDIACRUC: u32 = 0x4bfb;
    const KDFONTOP: u32 = 0x4b72;
    const PIO_CMAP: u32 = 0x4b71;
    const PIO_SCRNMAP: u32 = 0x4b41;
    const PIO_UNISCRNMAP: u32 = 0x4b6a;
    const PIO_UNIMAPCLR: u32 = 0x4b68;
    const PIO_UNIMAP: u32 = 0x4b67;
    const VT_SETMODE: u32 = 0x5602;
    const VT_ACTIVATE: u32 = 0x5606;
    const VT_SETACTIVATE: u32 = 0x560f;
    const VT_RELDISP: u32 = 0x5605;
    const VT_DISALLOCATE: u32 = 0x5608;
    const VT_RESIZE: u32 = 0x5609;
    const VT_RESIZEX: u32 = 0x560a;

    [
        libc::TIOCSTI as u32,
        libc::TIOCLINUX as u32,
        libc::TIOCSETD as u32,
        KDSETMODE,
        KDSKBMODE,
        KDSKBMETA,
        KDSKBLED,
        KDSETLED,
        KDSKBDIACR,
        KDSKBDIACRUC,
        KDFONTOP,
        PIO_CMAP,
        PIO_SCRNMAP,
        PIO_UNISCRNMAP,
        PIO_UNIMAPCLR,
        PIO_UNIMAP,
        VT_SETMODE,
        VT_ACTIVATE,
        VT_SETACTIVATE,
        VT_RELDISP,
        VT_DISALLOCATE,
        VT_RESIZE,
        VT_RESIZEX,
    ]
    .into_iter()
    .map(|request| {
        SeccompRule::new(vec![
            // Linux interprets the ioctl request as an unsigned 32-bit integer.
            SeccompCondition::new(
                1,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::Eq,
                u64::from(request),
            )
            .map_err(filter_error)?,
        ])
        .map_err(filter_error)
    })
    .collect()
}

fn unix_socketpair_rules() -> Result<Vec<SeccompRule>, ContainmentError> {
    Ok(vec![
        SeccompRule::new(vec![
            SeccompCondition::new(
                0,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::Ne,
                libc::AF_UNIX as u64,
            )
            .map_err(filter_error)?,
        ])
        .map_err(filter_error)?,
    ])
}

fn build_permit_rules(
    entries: &[PermittedSyscall],
    include_installer: bool,
) -> Result<BTreeMap<libc::c_long, Vec<SeccompRule>>, ContainmentError> {
    let mut rules = BTreeMap::new();
    for entry in entries {
        if rules.insert(entry.number, Vec::new()).is_some() {
            return Err(filter_error(format!(
                "duplicate permitted syscall '{}' ({})",
                entry.name, entry.number
            )));
        }
    }
    insert_permitted_scoped(
        &mut rules,
        "setresuid",
        libc::SYS_setresuid,
        setresuid_rules()?,
    )?;
    insert_permitted_scoped(
        &mut rules,
        "setresgid",
        libc::SYS_setresgid,
        setresgid_rules()?,
    )?;
    insert_permitted_scoped(
        &mut rules,
        "renameat2",
        libc::SYS_renameat2,
        renameat2_rules()?,
    )?;
    #[cfg(target_arch = "x86_64")]
    insert_permitted_scoped(
        &mut rules,
        "arch_prctl",
        libc::SYS_arch_prctl,
        x86_thread_setup_rules()?,
    )?;
    if include_installer && rules.insert(libc::SYS_seccomp, Vec::new()).is_some() {
        return Err(filter_error(
            "installer-only seccomp duplicates a workload permit",
        ));
    }
    Ok(rules)
}

fn insert_permitted_scoped(
    rules: &mut BTreeMap<libc::c_long, Vec<SeccompRule>>,
    name: &str,
    number: libc::c_long,
    scoped: Vec<SeccompRule>,
) -> Result<(), ContainmentError> {
    if scoped.is_empty() {
        return Err(filter_error(format!(
            "permitted syscall '{name}' has no argument rule"
        )));
    }
    if rules.insert(number, scoped).is_some() {
        return Err(filter_error(format!(
            "duplicate permitted syscall '{name}' ({number})"
        )));
    }
    Ok(())
}

#[cfg(target_arch = "x86_64")]
fn x86_thread_setup_rules() -> Result<Vec<SeccompRule>, ContainmentError> {
    // Linux x86's asm/prctl.h defines this operation for setting the calling thread's FS base.
    const ARCH_SET_FS: u64 = 0x1002;
    Ok(vec![
        SeccompRule::new(vec![
            // The kernel reads the operation as an int, so match its low 32 bits.
            SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, ARCH_SET_FS)
                .map_err(filter_error)?,
        ])
        .map_err(filter_error)?,
    ])
}

/// `renameat2` with no flags is the permitted `renameat`, and `RENAME_NOREPLACE` only adds "fail if
/// the new name exists". The `tempfile` crate creates a name with `RENAME_NOREPLACE` and falls back
/// to a hard link only on `ENOSYS` or `EINVAL`, so the permit table's `EPERM` failed every
/// `tempfile` persist, such as uv's cache lock. `RENAME_EXCHANGE` and `RENAME_WHITEOUT` stay refused.
fn renameat2_rules() -> Result<Vec<SeccompRule>, ContainmentError> {
    [0, u64::from(libc::RENAME_NOREPLACE)]
        .into_iter()
        .map(|flags| {
            SeccompRule::new(vec![
                // The kernel reads the flags as an unsigned int, so match their low 32 bits.
                SeccompCondition::new(4, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, flags)
                    .map_err(filter_error)?,
            ])
            .map_err(filter_error)
        })
        .collect()
}

fn setresuid_rules() -> Result<Vec<SeccompRule>, ContainmentError> {
    unchanged_identity_rules()
}

fn setresgid_rules() -> Result<Vec<SeccompRule>, ContainmentError> {
    unchanged_identity_rules()
}

fn setpgid_rules() -> Result<Vec<SeccompRule>, ContainmentError> {
    (0..2)
        .map(|index| {
            SeccompRule::new(vec![
                SeccompCondition::new(index, SeccompCmpArgLen::Dword, SeccompCmpOp::Ne, 0)
                    .map_err(filter_error)?,
            ])
            .map_err(filter_error)
        })
        .collect()
}

/// Refuse `kill` with pid `0`, which signals the caller's process group, the trampoline included.
fn own_process_group_signal_rules() -> Result<Vec<SeccompRule>, ContainmentError> {
    Ok(vec![
        SeccompRule::new(vec![
            SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, 0)
                .map_err(filter_error)?,
        ])
        .map_err(filter_error)?,
    ])
}

/// One rule for each way to name the workload's own id, `0` in its user namespace, or `-1` for
/// "leave it", in each of the real, effective, and saved positions.
fn unchanged_identity_rules() -> Result<Vec<SeccompRule>, ContainmentError> {
    const LEAVE: u64 = u32::MAX as u64;
    (0..8u8)
        .map(|combination| {
            let conditions = (0..3u8)
                .map(|index| {
                    let value = if combination & (1 << index) == 0 {
                        0
                    } else {
                        LEAVE
                    };
                    SeccompCondition::new(index, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, value)
                        .map_err(filter_error)
                })
                .collect::<Result<Vec<_>, _>>()?;
            SeccompRule::new(conditions).map_err(filter_error)
        })
        .collect()
}

fn compile_filter(
    rules: BTreeMap<libc::c_long, Vec<SeccompRule>>,
    mismatch_action: SeccompAction,
    match_action: SeccompAction,
) -> Result<BpfProgram, ContainmentError> {
    let filter = SeccompFilter::new(
        rules,
        mismatch_action,
        match_action,
        TargetArch::try_from(std::env::consts::ARCH).map_err(filter_error)?,
    )
    .map_err(filter_error)?;
    filter.try_into().map_err(filter_error)
}

/// Deny `execveat` only when it execs a descriptor instead of a path.
fn execveat_rules() -> Result<Vec<SeccompRule>, ContainmentError> {
    let mask = libc::AT_EMPTY_PATH as u64;
    Ok(vec![
        SeccompRule::new(vec![
            SeccompCondition::new(
                4,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::MaskedEq(mask),
                mask,
            )
            .map_err(filter_error)?,
        ])
        .map_err(filter_error)?,
    ])
}

/// Deny `pkey_mprotect` when the new protection adds `PROT_EXEC`.
fn add_execute_rules() -> Result<Vec<SeccompRule>, ContainmentError> {
    let mask = libc::PROT_EXEC as u64;
    Ok(vec![
        SeccompRule::new(vec![
            SeccompCondition::new(
                2,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::MaskedEq(mask),
                mask,
            )
            .map_err(filter_error)?,
        ])
        .map_err(filter_error)?,
    ])
}

/// Insert an argument-scoped rule set, refusing to insert an empty one.
fn insert_scoped(
    rules: &mut BTreeMap<libc::c_long, Vec<SeccompRule>>,
    number: libc::c_long,
    scoped: Vec<SeccompRule>,
) {
    if scoped.is_empty() {
        return;
    }
    rules.insert(number, scoped);
}

/// Map a seccompiler error to this backend's apply failure.
fn filter_error(e: impl std::fmt::Display) -> ContainmentError {
    ContainmentError::ApplyFailed {
        backend: MECHANISM.to_string(),
        reason: format!("compiling the namespace seccomp filter: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn localhost() -> Network {
        Network::Localhost {
            connect: vec![8080],
            listen: Vec::new(),
        }
    }

    #[test]
    fn every_mediated_syscall_has_a_rule() {
        let filters = SyscallPolicy::for_config(&localhost())
            .compile()
            .expect("the shipped table must compile");
        for entry in MEDIATED {
            let number = u32::try_from(entry.number).expect("syscall numbers are small");
            assert!(
                filters
                    .restrictions
                    .iter()
                    .any(|instruction| instruction.k == number),
                "mediated syscall '{}' ({}) has no rule in the compiled filter, so it \
                 is unmediated despite being declared -- reason it is listed: {}",
                entry.name,
                entry.number,
                entry.reason,
            );
        }
    }

    #[test]
    fn permit_filter_has_the_expected_workload_and_installer_entries() {
        let x86_entries = usize::from(cfg!(target_arch = "x86_64"));
        assert_eq!(WORKLOAD_PERMITTED.len(), 128 + 19 * x86_entries);
        let rules =
            build_permit_rules(WORKLOAD_PERMITTED, true).expect("the permit table must be unique");
        assert_eq!(rules.len(), 132 + 20 * x86_entries);
        assert!(rules.contains_key(&libc::SYS_seccomp));
        // `0` or `-1` in each of three positions.
        assert_eq!(rules[&libc::SYS_setresuid].len(), 8);
        assert_eq!(rules[&libc::SYS_setresgid].len(), 8);
        // No flags, or RENAME_NOREPLACE; RENAME_EXCHANGE and RENAME_WHITEOUT match neither.
        assert_eq!(rules[&libc::SYS_renameat2].len(), 2);
        assert!(
            !WORKLOAD_PERMITTED
                .iter()
                .any(|entry| entry.number == libc::SYS_seccomp)
        );
        assert!(
            !WORKLOAD_PERMITTED
                .iter()
                .any(|entry| entry.number == libc::SYS_pkey_mprotect)
        );
    }

    #[test]
    fn file_mode_calls_are_restricted_but_the_creation_mask_is_not() {
        for required in ["fchmod", "fchmodat", "fchmodat2", "umask"] {
            assert!(
                WORKLOAD_PERMITTED
                    .iter()
                    .any(|entry| entry.name == required),
                "'{required}' must be permitted: a permit table answers an unlisted call with \
                 EPERM, and a caller that tries the newest spelling first would read that as a \
                 real failure instead of falling back"
            );
            let restriction = MEDIATED.iter().find(|entry| entry.name == required);
            if required == "umask" {
                assert!(restriction.is_none());
            } else {
                assert!(matches!(
                    restriction.unwrap().disposition,
                    Disposition::ArgumentScoped
                ));
            }
        }
    }

    #[test]
    fn duplicate_permit_numbers_are_refused() {
        let duplicate = [
            PermittedSyscall {
                name: "first",
                number: libc::SYS_read,
            },
            PermittedSyscall {
                name: "second",
                number: libc::SYS_read,
            },
        ];
        build_permit_rules(&duplicate, false).expect_err("a duplicate must fail");
    }

    #[test]
    fn installer_syscall_cannot_also_be_a_workload_permit() {
        let entries = [PermittedSyscall {
            name: "seccomp",
            number: libc::SYS_seccomp,
        }];
        let error = build_permit_rules(&entries, true).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("installer-only seccomp duplicates")
        );
        assert!(build_permit_rules(&entries, false).is_ok());
    }

    #[test]
    fn identity_rules_cannot_override_unrestricted_workload_permits() {
        for (name, number) in [
            ("setresuid", libc::SYS_setresuid),
            ("setresgid", libc::SYS_setresgid),
        ] {
            let entries = [PermittedSyscall { name, number }];
            let error = build_permit_rules(&entries, false).unwrap_err();
            assert!(error.to_string().contains("duplicate permitted syscall"));
            assert!(error.to_string().contains(name));
        }
    }

    #[test]
    fn an_empty_permitted_argument_rule_is_refused_without_insertion() {
        let mut rules = BTreeMap::new();
        let error =
            insert_permitted_scoped(&mut rules, "setresuid", libc::SYS_setresuid, Vec::new())
                .unwrap_err();
        assert!(error.to_string().contains("has no argument rule"));
        assert!(rules.is_empty());
    }

    #[test]
    fn an_empty_scoped_rule_does_not_replace_an_existing_restriction() {
        let mut rules = BTreeMap::new();
        insert_scoped(&mut rules, libc::SYS_setpgid, setpgid_rules().unwrap());
        let before = format!("{rules:?}");
        insert_scoped(&mut rules, libc::SYS_setpgid, Vec::new());
        assert_eq!(format!("{rules:?}"), before);
        insert_scoped(&mut rules, libc::SYS_getpid, Vec::new());
        assert!(!rules.contains_key(&libc::SYS_getpid));
    }

    #[test]
    fn every_mediated_syscall_states_its_reason() {
        for entry in MEDIATED {
            assert!(
                !entry.name.is_empty(),
                "a mediated syscall must be named for diagnostics"
            );
            assert!(
                entry.reason.len() > 20,
                "mediated syscall '{}' has no substantive reason",
                entry.name
            );
        }
    }

    #[test]
    fn the_mediated_table_has_no_duplicate_syscalls() {
        let mut seen = std::collections::BTreeSet::new();
        for entry in MEDIATED {
            assert!(
                seen.insert(entry.number),
                "syscall '{}' ({}) is listed twice; the second entry would silently \
                 replace the first",
                entry.name,
                entry.number
            );
        }
    }

    #[test]
    fn the_syscalls_c_headers_omit_are_still_numbered_here() {
        assert_eq!(libc::SYS_io_uring_setup, 425, "ARM64 io_uring_setup");
        assert_eq!(libc::SYS_openat2, 437, "ARM64 openat2");
        assert_eq!(FCHMODAT2, 452, "the generic table numbers fchmodat2 at 452");
        assert!(
            MEDIATED
                .iter()
                .any(|entry| entry.number == libc::SYS_io_uring_setup),
            "io_uring_setup must be mediated: it is the route that issues socket \
             operations without calling socket(2)"
        );
    }

    #[test]
    fn every_network_mode_permits_only_unix_and_inet() {
        for network in [Network::Blocked, localhost(), Network::AllowAll] {
            let policy = SyscallPolicy::for_config(&network);
            let rules = policy.socket_rules().expect("socket rules compile");
            assert_eq!(rules.len(), 1);
            let filters = policy.compile().expect("filters compile");
            for family in [libc::AF_UNIX, libc::AF_INET] {
                let value = u32::try_from(family).expect("families are small");
                assert!(
                    filters
                        .restrictions
                        .iter()
                        .any(|instruction| instruction.k == value)
                );
            }
        }
    }

    #[test]
    fn socketpair_permits_only_unix() {
        let rules = unix_socketpair_rules().expect("socketpair rules compile");
        assert_eq!(rules.len(), 1);
        let filters = SyscallPolicy::for_config(&Network::Blocked)
            .compile()
            .expect("filters compile");
        let socketpair_number = u32::try_from(libc::SYS_socketpair).expect("small");
        let unix_family = u32::try_from(libc::AF_UNIX).expect("small");
        assert!(
            filters
                .restrictions
                .iter()
                .any(|instruction| instruction.k == socketpair_number)
        );
        assert!(
            filters
                .restrictions
                .iter()
                .any(|instruction| instruction.k == unix_family)
        );
    }

    #[test]
    fn accepted_namespace_and_root_calls_are_permitted() {
        for required in [
            "clone",
            "clone3",
            "unshare",
            "setns",
            "umount2",
            "pivot_root",
            "chroot",
        ] {
            assert!(
                WORKLOAD_PERMITTED
                    .iter()
                    .any(|entry| entry.name == required)
            );
            assert!(!MEDIATED.iter().any(|entry| entry.name == required));
        }
    }

    #[test]
    fn accepted_signal_identity_and_access_queries_are_permitted() {
        for required in [
            "rt_sigreturn",
            "geteuid",
            "getgid",
            "getegid",
            "getresuid",
            "getresgid",
            "getgroups",
            "faccessat2",
        ] {
            assert!(
                WORKLOAD_PERMITTED
                    .iter()
                    .any(|entry| entry.name == required)
            );
            assert!(!MEDIATED.iter().any(|entry| entry.name == required));
        }
    }

    #[test]
    fn accepted_time_calls_are_permitted() {
        for required in ["clock_gettime", "clock_nanosleep"] {
            assert!(
                WORKLOAD_PERMITTED
                    .iter()
                    .any(|entry| entry.name == required)
            );
            assert!(!MEDIATED.iter().any(|entry| entry.name == required));
        }
    }

    #[test]
    fn resource_usage_of_self_is_permitted_and_unmediated() {
        assert!(
            WORKLOAD_PERMITTED
                .iter()
                .any(|entry| entry.name == "getrusage" && entry.number == libc::SYS_getrusage)
        );
        assert!(!MEDIATED.iter().any(|entry| entry.name == "getrusage"));
        let filters = SyscallPolicy::for_config(&Network::Blocked)
            .compile()
            .expect("filters compile");
        let number = u32::try_from(libc::SYS_getrusage).expect("syscall numbers are small");
        assert!(
            filters
                .permit
                .iter()
                .any(|instruction| instruction.k == number),
            "getrusage is absent from the compiled permit filter, so a Bun or Node \
             process asking for its own CPU time gets EPERM and exits at start"
        );
        assert!(
            !filters
                .restrictions
                .iter()
                .any(|instruction| instruction.k == number)
        );
    }

    /// A musl program sleeps with `nanosleep`, and Rust's `thread::sleep` panics on its
    /// `EPERM`, so the compiled permit filter must hold it as well as `clock_nanosleep`.
    #[test]
    fn a_musl_sleep_through_nanosleep_is_permitted_and_unmediated() {
        assert!(!MEDIATED.iter().any(|entry| entry.name == "nanosleep"));
        let filters = SyscallPolicy::for_config(&Network::Blocked)
            .compile()
            .expect("filters compile");
        let number = u32::try_from(libc::SYS_nanosleep).expect("syscall numbers are small");
        assert!(
            filters
                .permit
                .iter()
                .any(|instruction| instruction.k == number),
            "nanosleep is absent from the compiled permit filter, so a musl program panics on \
             its first thread::sleep"
        );
        assert!(
            !filters
                .restrictions
                .iter()
                .any(|instruction| instruction.k == number)
        );
    }

    #[test]
    fn child_waits_are_permitted_and_unmediated() {
        let filters = SyscallPolicy::for_config(&Network::Blocked)
            .compile()
            .expect("filters compile");
        for (name, number) in [("wait4", libc::SYS_wait4), ("waitid", libc::SYS_waitid)] {
            assert!(
                WORKLOAD_PERMITTED
                    .iter()
                    .any(|entry| entry.name == name && entry.number == number),
                "'{name}' is absent from the permit table, so a Go program gets EPERM when it \
                 waits for a child and gh cannot run git"
            );
            assert!(!MEDIATED.iter().any(|entry| entry.name == name));
            let number = u32::try_from(number).expect("syscall numbers are small");
            assert!(
                filters
                    .permit
                    .iter()
                    .any(|instruction| instruction.k == number)
            );
            assert!(
                !filters
                    .restrictions
                    .iter()
                    .any(|instruction| instruction.k == number)
            );
        }
    }

    #[test]
    fn select_waits_are_permitted_and_unmediated() {
        let required = [
            ("pselect6", libc::SYS_pselect6),
            #[cfg(target_arch = "x86_64")]
            ("select", libc::SYS_select),
        ];
        let filters = SyscallPolicy::for_config(&Network::Blocked)
            .compile()
            .expect("filters compile");
        for (name, number) in required {
            assert!(
                WORKLOAD_PERMITTED
                    .iter()
                    .any(|entry| entry.name == name && entry.number == number),
                "'{name}' is absent from the permit table, so cargo's vendored libcurl gets \
                 EPERM from select() and every download fails with 'Unrecoverable error in \
                 select/poll'"
            );
            assert!(!MEDIATED.iter().any(|entry| entry.name == name));
            let number = u32::try_from(number).expect("syscall numbers are small");
            assert!(
                filters
                    .permit
                    .iter()
                    .any(|instruction| instruction.k == number)
            );
            assert!(
                !filters
                    .restrictions
                    .iter()
                    .any(|instruction| instruction.k == number)
            );
        }
    }

    #[test]
    fn event_loop_timers_are_permitted_and_unmediated() {
        for required in ["timerfd_create", "timerfd_settime", "timerfd_gettime"] {
            assert!(
                WORKLOAD_PERMITTED
                    .iter()
                    .any(|entry| entry.name == required),
                "'{required}' is absent from the permit table, so uSockets gets EPERM from \
                 timerfd_create, us_create_timer returns null, and Bun panics before the \
                 agent runs -- the same startup refusal getrusage already fixed once"
            );
            assert!(!MEDIATED.iter().any(|entry| entry.name == required));
        }
        let filters = SyscallPolicy::for_config(&Network::Blocked)
            .compile()
            .expect("filters compile");
        for number in [
            libc::SYS_timerfd_create,
            libc::SYS_timerfd_settime,
            libc::SYS_timerfd_gettime,
        ] {
            let number = u32::try_from(number).expect("syscall numbers are small");
            assert!(
                filters
                    .permit
                    .iter()
                    .any(|instruction| instruction.k == number)
            );
            assert!(
                !filters
                    .restrictions
                    .iter()
                    .any(|instruction| instruction.k == number)
            );
        }
    }

    #[test]
    fn descriptor_duplication_is_permitted_and_unmediated() {
        assert!(
            WORKLOAD_PERMITTED
                .iter()
                .any(|entry| entry.name == "dup" && entry.number == libc::SYS_dup)
        );
        assert!(!MEDIATED.iter().any(|entry| entry.name == "dup"));
        let filters = SyscallPolicy::for_config(&Network::Blocked)
            .compile()
            .expect("filters compile");
        let number = u32::try_from(libc::SYS_dup).expect("syscall numbers are small");
        assert!(
            filters
                .permit
                .iter()
                .any(|instruction| instruction.k == number),
            "dup is absent from the compiled permit filter, so CPython's is_valid_fd() gets EPERM \
             on every standard stream and sys.stdin, sys.stdout, and sys.stderr are None"
        );
    }

    #[test]
    fn file_mode_mask_is_permitted_and_unmediated() {
        assert!(
            WORKLOAD_PERMITTED
                .iter()
                .any(|entry| entry.name == "umask" && entry.number == libc::SYS_umask)
        );
        assert!(!MEDIATED.iter().any(|entry| entry.name == "umask"));
        let filters = SyscallPolicy::for_config(&Network::Blocked)
            .compile()
            .expect("filters compile");
        let number = u32::try_from(libc::SYS_umask).expect("syscall numbers are small");
        assert!(
            filters
                .permit
                .iter()
                .any(|instruction| instruction.k == number),
            "umask is absent from the compiled permit filter, so pip's current_umask() fails and \
             no wheel with an executable entry installs"
        );
    }

    #[test]
    fn accepted_file_mutation_calls_are_permitted() {
        for required in ["pwrite64", "fdatasync", "symlinkat", "linkat"] {
            assert!(
                WORKLOAD_PERMITTED
                    .iter()
                    .any(|entry| entry.name == required)
            );
            assert!(!MEDIATED.iter().any(|entry| entry.name == required));
        }
    }

    #[test]
    fn accepted_file_lock_call_is_permitted() {
        assert!(WORKLOAD_PERMITTED.iter().any(|entry| entry.name == "flock"));
        assert!(!MEDIATED.iter().any(|entry| entry.name == "flock"));
    }

    #[test]
    fn accepted_process_group_call_is_argument_scoped() {
        assert!(
            WORKLOAD_PERMITTED
                .iter()
                .any(|entry| entry.name == "setpgid")
        );
        let mediated = MEDIATED
            .iter()
            .find(|entry| entry.name == "setpgid")
            .expect("setpgid must be mediated");
        assert_eq!(mediated.disposition, Disposition::ArgumentScoped);
        assert_eq!(setpgid_rules().expect("setpgid rules compile").len(), 2);
    }

    #[test]
    fn retained_mount_entry_points_are_refused() {
        for required in [
            "mount",
            "fsopen",
            "fsconfig",
            "fsmount",
            "move_mount",
            "open_tree",
            "fspick",
            "mount_setattr",
        ] {
            assert!(MEDIATED.iter().any(|entry| entry.name == required));
            assert!(
                !WORKLOAD_PERMITTED
                    .iter()
                    .any(|entry| entry.name == required)
            );
        }
    }

    #[test]
    fn accepted_namespace_calls_are_not_restricted() {
        for required in [
            "unshare",
            "clone",
            "clone3",
            "setns",
            "umount2",
            "pivot_root",
            "chroot",
        ] {
            assert!(!MEDIATED.iter().any(|entry| entry.name == required));
        }
    }

    #[test]
    fn an_argument_scoped_entry_without_a_rule_is_refused() {
        let policy = SyscallPolicy::for_config(&localhost());
        let bogus = MediatedSyscall {
            name: "fictional",
            number: libc::SYS_getpid,
            disposition: Disposition::ArgumentScoped,
            reason: "a synthetic entry standing in for a future mistake",
        };

        let error = policy
            .argument_scoped_rules(&bogus)
            .expect_err("an argument-scoped entry with no rule must be refused");

        assert!(
            matches!(error, ContainmentError::ApplyFailed { .. }),
            "got {error:?}"
        );
    }
}
