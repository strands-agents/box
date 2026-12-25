//! Bind the broker's socket inside an open folder.
//!
//! `bind` takes a path and no folder, and the working directory belongs to the whole process. So a
//! child process enters the open folder, binds the name alone, and exits.

use std::ffi::OsStr;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::UnixListener;

use super::private_dir::{FILE_MODE, checked, errno_slot};

/// Bind the new socket `name` in `folder`, private to this user, and listen on it.
pub(super) fn bind_unix_listener_at(
    folder: &impl AsRawFd,
    name: &OsStr,
) -> io::Result<UnixListener> {
    let (address, length) = address_of(name)?;
    let folder = folder.as_raw_fd();
    let listener = new_socket()?;
    let socket = listener.as_raw_fd();
    // SAFETY: the child makes only system calls, on values made before the fork, and then exits.
    let child = unsafe { libc::fork() };
    checked(child)?;
    if child == 0 {
        // SAFETY: as above; both descriptors and the address outlive the child.
        unsafe {
            let address: *const libc::sockaddr_un = &address;
            let is_bound = libc::fchdir(folder) == 0
                && libc::bind(socket, address.cast(), length) == 0
                && libc::fchmodat(
                    folder,
                    (*address).sun_path.as_ptr(),
                    FILE_MODE as libc::mode_t,
                    0,
                ) == 0
                && libc::listen(socket, 128) == 0;
            libc::_exit(if is_bound { 0 } else { *errno_slot() });
        }
    }
    match exit_status(child)? {
        0 => Ok(UnixListener::from(listener)),
        error => Err(io::Error::from_raw_os_error(error)),
    }
}

/// The address of the socket `name` in the working directory.
fn address_of(name: &OsStr) -> io::Result<(libc::sockaddr_un, libc::socklen_t)> {
    let name = name.as_bytes();
    // SAFETY: all zeros are a valid sockaddr_un, with an empty path.
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if name.len() >= address.sun_path.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the broker socket name is too long",
        ));
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (place, byte) in address.sun_path.iter_mut().zip(name) {
        *place = *byte as libc::c_char;
    }
    let length = std::mem::offset_of!(libc::sockaddr_un, sun_path) + name.len() + 1;
    #[cfg(target_os = "macos")]
    {
        address.sun_len = length as u8;
    }
    Ok((address, length as libc::socklen_t))
}

fn new_socket() -> io::Result<OwnedFd> {
    // SAFETY: socket takes no pointer, and the result is checked.
    let descriptor = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    checked(descriptor)?;
    // SAFETY: socket returned one fresh descriptor.
    let socket = unsafe { OwnedFd::from_raw_fd(descriptor) };
    // SAFETY: fcntl sets the only descriptor flag of a socket this process owns.
    checked(unsafe { libc::fcntl(descriptor, libc::F_SETFD, libc::FD_CLOEXEC) })?;
    Ok(socket)
}

/// Wait for `child`, and give the status that it exited with.
fn exit_status(child: libc::pid_t) -> io::Result<libc::c_int> {
    let mut status = 0;
    // SAFETY: `child` is a child of this process, and `status` is live.
    while let Err(error) = checked(unsafe { libc::waitpid(child, &mut status, 0) }) {
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
    if !libc::WIFEXITED(status) {
        return Err(io::Error::other("the broker socket binding child failed"));
    }
    Ok(libc::WEXITSTATUS(status))
}
