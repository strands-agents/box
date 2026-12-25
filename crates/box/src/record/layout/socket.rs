//! Bind the broker's socket inside an open directory.

use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::io::{AsRawFd as _, FromRawFd as _, IntoRawFd as _};

use super::private_dir::errno_slot;

pub(super) fn bind_unix_listener_at(
    directory: &impl std::os::fd::AsRawFd,
    name: &std::ffi::OsStr,
) -> std::io::Result<std::os::unix::net::UnixListener> {
    let name = name.as_bytes();
    // SAFETY: a zeroed sockaddr_un is valid after its family and path are set below.
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if name.len() + 1 > address.sun_path.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "the broker socket name is too long",
        ));
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (destination, source) in address.sun_path.iter_mut().zip(name.iter().copied()) {
        *destination = source as libc::c_char;
    }
    let address_length = std::mem::offset_of!(libc::sockaddr_un, sun_path) + name.len() + 1;
    #[cfg(target_os = "macos")]
    {
        address.sun_len = u8::try_from(address_length).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "the broker socket address is too long",
            )
        })?;
    }

    // SAFETY: socket returns one fresh descriptor or -1.
    let descriptor = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if descriptor == -1 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: socket returned one fresh descriptor.
    let socket = unsafe { std::fs::File::from_raw_fd(descriptor) };
    // SAFETY: fcntl reads and updates flags on the socket descriptor.
    let descriptor_flags = unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_GETFD) };
    if descriptor_flags == -1
        || unsafe {
            libc::fcntl(
                socket.as_raw_fd(),
                libc::F_SETFD,
                descriptor_flags | libc::FD_CLOEXEC,
            )
        } == -1
    {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fork duplicates this process; the child calls only system calls before _exit.
    let child = unsafe { libc::fork() };
    if child == -1 {
        return Err(std::io::Error::last_os_error());
    }
    if child == 0 {
        // SAFETY: these descriptors and pointers were prepared before fork.
        unsafe {
            let mut failure = 0;
            if libc::fchdir(directory.as_raw_fd()) == -1 {
                failure = *errno_slot();
            }
            if failure == 0
                && libc::bind(
                    socket.as_raw_fd(),
                    std::ptr::from_ref(&address).cast::<libc::sockaddr>(),
                    address_length as libc::socklen_t,
                ) == -1
            {
                failure = *errno_slot();
            }
            if failure == 0
                && libc::fchmodat(directory.as_raw_fd(), address.sun_path.as_ptr(), 0o600, 0) == -1
            {
                failure = *errno_slot();
            }
            if failure == 0 && libc::listen(socket.as_raw_fd(), 128) == -1 {
                failure = *errno_slot();
            }
            libc::_exit(failure.clamp(0, u8::MAX.into()));
        }
    }

    let mut status = 0;
    loop {
        // SAFETY: child is the pid returned by fork and status points to live storage.
        if unsafe { libc::waitpid(child, &mut status, 0) } != -1 {
            break;
        }
        let source = std::io::Error::last_os_error();
        if source.kind() != std::io::ErrorKind::Interrupted {
            return Err(source);
        }
    }
    if !libc::WIFEXITED(status) {
        return Err(std::io::Error::other(
            "the broker socket binding child failed",
        ));
    }
    let failure = libc::WEXITSTATUS(status);
    if failure != 0 {
        return Err(std::io::Error::from_raw_os_error(failure));
    }
    let descriptor = socket.into_raw_fd();
    // SAFETY: ownership moves from File to UnixListener.
    Ok(unsafe { std::os::unix::net::UnixListener::from_raw_fd(descriptor) })
}
