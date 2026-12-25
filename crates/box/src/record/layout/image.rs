//! Place a private copy of an open file: a clone where the volume clones, else its bytes.

use std::io::Write as _;
use std::os::unix::fs::{FileExt as _, PermissionsExt as _};
use std::os::unix::io::AsRawFd as _;

use super::{c_name, open_child_name, open_child_name_with_mode, sync};

/// Where a replacement image is written before it is renamed over [`ALIAS_IMAGE_FILE`].
pub(super) const ALIAS_IMAGE_PENDING_FILE: &str = ".alias-image.pending";

/// Write `source` under `name` in `parent` as a new inode, then rename it over `name`'s final form.
pub(super) fn place_private_image(
    parent: &std::fs::File,
    name: &std::ffi::OsStr,
    source: &std::fs::File,
    mode: u32,
) -> std::io::Result<()> {
    let pending = c_name(std::ffi::OsStr::new(ALIAS_IMAGE_PENDING_FILE))?;
    let final_name = c_name(name)?;
    // SAFETY: pending is one valid component and unlinkat uses the retained parent.
    let _ = unsafe { libc::unlinkat(parent.as_raw_fd(), pending.as_ptr(), 0) };
    if let Err(clone_error) = clone_image(source, parent, pending.as_c_str()) {
        // SAFETY: pending is one valid component and unlinkat uses the retained parent.
        let _ = unsafe { libc::unlinkat(parent.as_raw_fd(), pending.as_ptr(), 0) };
        copy_image(source, parent, pending.as_c_str(), mode).map_err(|copy_error| {
            std::io::Error::new(
                copy_error.kind(),
                format!("clone failed ({clone_error}), then copy failed: {copy_error}"),
            )
        })?;
    }
    let placed = open_child_name(
        parent,
        pending.as_c_str(),
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    )?;
    placed.set_permissions(std::fs::Permissions::from_mode(mode))?;
    // The one sync of the image: after its bytes and mode are final, before its name is installed.
    sync(&placed)?;
    // SAFETY: both names are valid components below the one retained parent.
    if unsafe {
        libc::renameat(
            parent.as_raw_fd(),
            pending.as_ptr(),
            parent.as_raw_fd(),
            final_name.as_ptr(),
        )
    } == -1
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Clone `source` to `name` in `parent` as a new inode sharing the source's blocks.
#[cfg(target_os = "macos")]
fn clone_image(
    source: &std::fs::File,
    parent: &std::fs::File,
    name: &std::ffi::CStr,
) -> std::io::Result<()> {
    // SAFETY: both descriptors are open and name is one valid component below parent.
    if unsafe { libc::fclonefileat(source.as_raw_fd(), parent.as_raw_fd(), name.as_ptr(), 0) } == -1
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn clone_image(
    _source: &std::fs::File,
    _parent: &std::fs::File,
    _name: &std::ffi::CStr,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "this platform clones no file",
    ))
}

/// Copy `source` byte for byte to a new file `name` in `parent`.
pub(super) fn copy_image(
    source: &std::fs::File,
    parent: &std::fs::File,
    name: &std::ffi::CStr,
    mode: u32,
) -> std::io::Result<()> {
    let expected = source.metadata()?.len();
    let mut destination = open_child_name_with_mode(
        parent,
        name,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        mode as libc::mode_t,
    )?;
    let mut copied = 0;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = source.read_at(&mut buffer, copied)?;
        if read == 0 {
            break;
        }
        destination.write_all(&buffer[..read])?;
        copied += read as u64;
    }
    if copied != expected {
        return Err(std::io::Error::other(format!(
            "copied {copied} of {expected} bytes"
        )));
    }
    // `place_private_image` syncs the copy once its mode is set.
    destination.flush()
}
