//! Place a private copy of an open file: a clone where the volume clones, else its bytes.

use std::fs::{File, Permissions};
use std::io::{self, Write as _};
use std::os::unix::fs::{FileExt as _, PermissionsExt as _};

use super::private_dir::{PrivateDir, sync};

/// Where a replacement image is written before it is renamed over the last one.
pub(super) const ALIAS_IMAGE_PENDING_FILE: &str = ".alias-image.pending";

/// Make `name` in `folder` a new file with the contents of `source`, and never a part of them.
pub(super) fn place(folder: &PrivateDir, name: &str, source: &File, mode: u32) -> io::Result<()> {
    let _ = folder.remove(ALIAS_IMAGE_PENDING_FILE);
    if let Err(clone_error) = folder.clone_file(source, ALIAS_IMAGE_PENDING_FILE) {
        let _ = folder.remove(ALIAS_IMAGE_PENDING_FILE);
        copy(source, folder, ALIAS_IMAGE_PENDING_FILE, mode).map_err(|copy_error| {
            io::Error::new(
                copy_error.kind(),
                format!("clone failed ({clone_error}), then copy failed: {copy_error}"),
            )
        })?;
    }
    let placed = folder.open_file(ALIAS_IMAGE_PENDING_FILE, libc::O_RDONLY)?;
    placed.set_permissions(Permissions::from_mode(mode))?;
    // The one sync of the image: after its bytes and mode are final, before its name is installed.
    sync(&placed)?;
    folder.rename(ALIAS_IMAGE_PENDING_FILE, name)
}

/// Copy `source` byte for byte to the new file `name`, and leave the read position of `source`.
pub(super) fn copy(source: &File, folder: &PrivateDir, name: &str, mode: u32) -> io::Result<()> {
    let expected = source.metadata()?.len();
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL;
    let mut destination = folder.open_at_mode(name, flags, mode)?;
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
        return Err(io::Error::other(format!(
            "copied {copied} of {expected} bytes"
        )));
    }
    Ok(())
}
