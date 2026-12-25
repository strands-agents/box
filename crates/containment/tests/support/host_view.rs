//! Whether this host can build the mount view that the Linux launcher needs.

/// Whether this host can build the launcher's mount view, with a `skipping:` line when it cannot.
///
/// A host can permit user namespaces and still refuse the nested `proc` mount.
///
/// It forks twice, as the launcher does. `unshare(CLONE_NEWPID)` puts this process's children in the
/// new namespace, not the process itself, and `proc` mounts only from inside that namespace.
pub(crate) fn the_host_can_build_a_view() -> bool {
    static USABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let usable = *USABLE.get_or_init(|| {
        // SAFETY: the child makes syscalls and `_exit`s only: no allocation, formatting or panic.
        let child = unsafe { libc::fork() };
        if child < 0 {
            // Unmeasured rather than refused: the test runs and reports its own failure.
            return true;
        }
        if child == 0 {
            // SAFETY: syscall-only child.
            unsafe {
                let namespaces = libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWPID;
                if libc::unshare(namespaces) != 0 {
                    libc::_exit(10);
                }
                let inner = libc::fork();
                if inner < 0 {
                    libc::_exit(12);
                }
                if inner == 0 {
                    let fstype = c"proc".as_ptr();
                    let target = c"/proc".as_ptr();
                    let mounted = libc::mount(fstype, target, fstype, 0, std::ptr::null()) == 0;
                    libc::_exit(if mounted { 0 } else { 11 });
                }
                let mut status = 0;
                libc::waitpid(inner, &mut status, 0);
                let mounted = libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0;
                libc::_exit(if mounted { 0 } else { 11 });
            }
        }
        let mut status = 0;
        // SAFETY: this waits for this process's own child.
        unsafe { libc::waitpid(child, &mut status, 0) };
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
    });
    if !usable {
        println!("skipping: this host cannot build a namespace mount view");
    }
    usable
}
