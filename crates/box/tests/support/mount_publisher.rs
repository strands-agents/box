// The publisher of a mount test: a private namespace whose mounts a real box receives.

fn mount(source: Option<&Path>, target: &Path, flags: libc::c_ulong) {
    let source = source.map(|path| CString::new(path.as_os_str().as_bytes()).unwrap());
    let target = CString::new(target.as_os_str().as_bytes()).unwrap();
    // SAFETY: both strings remain live; all mounts are inside the isolated publisher namespace.
    let result = unsafe {
        libc::mount(
            source
                .as_ref()
                .map_or(std::ptr::null(), |value| value.as_ptr()),
            target.as_ptr(),
            std::ptr::null(),
            flags,
            std::ptr::null(),
        )
    };
    assert_eq!(result, 0, "mount: {}", std::io::Error::last_os_error());
}

/// Run `action` in a private mount namespace, over a folder that is removed after it.
fn isolated(action: impl FnOnce(&Path)) {
    if !namespace_launcher_is_usable() {
        return;
    }
    // The parent removes fixture files only after the child mount namespace has exited.
    let directory = tempfile::Builder::new()
        .prefix("sb-mount")
        .tempdir_in("/var/tmp")
        .unwrap();
    // SAFETY: the child owns all namespace changes and exits without returning to the harness.
    let child = unsafe { libc::fork() };
    assert!(child >= 0);
    if child == 0 {
        // SAFETY: bound the fixture and preserve its real numeric identity in the publisher namespace.
        unsafe { libc::alarm(180) };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
            assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWUSER) }, 0);
            std::fs::write("/proc/self/setgroups", "deny").unwrap();
            std::fs::write("/proc/self/uid_map", format!("{uid} {uid} 1")).unwrap();
            std::fs::write("/proc/self/gid_map", format!("{gid} {gid} 1")).unwrap();
            assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNS) }, 0);
            mount(None, Path::new("/"), libc::MS_REC | libc::MS_PRIVATE);
            action(directory.path());
        }));
        // SAFETY: do not reenter the multithreaded test harness after fork.
        unsafe { libc::_exit(i32::from(result.is_err())) };
    }
    let mut status = 0;
    // SAFETY: wait only for this test's isolated child.
    assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
    directory
        .close()
        .expect("remove the fixture after namespace exit");
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "incoming-mount fixture status {status}"
    );
}

/// Clear publisher authority before the real Box executable starts.
fn drop_publisher_capabilities() -> std::io::Result<()> {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    #[derive(Clone, Copy)]
    #[repr(C)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let header = Header {
        version: 0x2008_0522,
        pid: 0,
    };
    let data = [Data {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    // SAFETY: prctl and capset operate only on the pre-exec child with correctly sized C structures.
    unsafe {
        for capability in 0..=40 {
            if libc::prctl(libc::PR_CAPBSET_DROP, capability, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        if libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        ) != 0
            || libc::syscall(libc::SYS_capset, &header, data.as_ptr()) != 0
            || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}
