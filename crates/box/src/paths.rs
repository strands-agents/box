//! What a path leads to on the disk, whoever wrote it.

use std::path::{Path, PathBuf};

use crate::error::{BoxError, LayoutError};

/// Open `path` for reading, refusing a symbolic link in its last component.
pub(crate) fn open_without_following(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

/// The operator's home directory, which sites the box root and grants nothing.
pub(crate) fn operator_home_directory() -> Result<PathBuf, BoxError> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|home| !home.as_os_str().is_empty())
        .ok_or(LayoutError::NoOperatorHome.into())
}

/// Canonicalize the deepest ancestor that exists and re-attach the rest.
pub(crate) fn resolved_to_its_deepest_existing_ancestor(path: &Path) -> PathBuf {
    let mut absent: Vec<std::ffi::OsString> = Vec::new();
    let mut existing = path.to_path_buf();
    loop {
        if let Ok(resolved) = existing.canonicalize() {
            let mut resolved = resolved;
            for component in absent.iter().rev() {
                resolved.push(component);
            }
            return resolved;
        }
        match (
            existing.file_name().map(std::ffi::OsStr::to_os_string),
            existing.parent(),
        ) {
            (Some(name), Some(parent)) if parent != existing => {
                absent.push(name);
                existing = parent.to_path_buf();
            }
            _ => return path.to_path_buf(),
        }
    }
}

/// The most symbolic links that one path resolution may pass through.
const MAXIMUM_LINKS: usize = 40;

/// What the absolute `path` resolves to, and each symbolic link on the way, spelled as the
/// resolved folder that holds it and its own name; a name that is not there stays as written.
pub(crate) fn resolved_through_links(path: &Path) -> std::io::Result<(PathBuf, Vec<PathBuf>)> {
    let (mut links, mut left) = (Vec::new(), Vec::new());
    let resolved = resolve_noting(path, &mut links, &mut left)?;
    Ok((resolved, links))
}

/// Where the absolute `path` leads, whether it is there or not, and each entry on the way that makes
/// it lead elsewhere once replaced: each symbolic link, and each folder that a `..` leaves.
pub(crate) fn end_and_way(path: &Path) -> (PathBuf, Vec<PathBuf>) {
    let (mut links, mut left) = (Vec::new(), Vec::new());
    // A path that does not resolve, such as a link loop, keeps the entries up to there.
    let end = resolve_noting(path, &mut links, &mut left).unwrap_or_else(|_| path.to_path_buf());
    links.extend(left);
    (resolved_to_its_deepest_existing_ancestor(&end), links)
}

/// Resolve the absolute `path`, adding each symbolic link on the way to `links` and each folder
/// that a `..` leaves to `left`.
fn resolve_noting(
    path: &Path,
    links: &mut Vec<PathBuf>,
    left: &mut Vec<PathBuf>,
) -> std::io::Result<PathBuf> {
    use std::path::Component;
    let mut resolved = PathBuf::from("/");
    // The names still to resolve, with the next one last.
    let mut pending: Vec<std::ffi::OsString> = Vec::new();
    let push = |pending: &mut Vec<std::ffi::OsString>, target: &Path| {
        for component in target.components().rev() {
            match component {
                Component::Normal(name) => pending.push(name.to_os_string()),
                Component::ParentDir => pending.push("..".into()),
                Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
            }
        }
    };
    push(&mut pending, path);
    while let Some(name) = pending.pop() {
        if name == ".." {
            left.push(resolved.clone());
            resolved.pop();
            continue;
        }
        let candidate = resolved.join(&name);
        let is_link = match std::fs::symlink_metadata(&candidate) {
            Ok(metadata) => metadata.file_type().is_symlink(),
            // A name that is not there is no link, and no name after it is one.
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                false
            }
            Err(error) => return Err(error),
        };
        if !is_link {
            resolved = candidate;
            continue;
        }
        if links.len() == MAXIMUM_LINKS {
            return Err(std::io::Error::other(
                "the path passes through too many symbolic links",
            ));
        }
        let target = std::fs::read_link(&candidate)?;
        links.push(candidate);
        if target.is_absolute() {
            resolved = PathBuf::from("/");
        }
        push(&mut pending, &target);
    }
    Ok(resolved)
}

/// Whether `inner` is `outer` or beneath it, by spelling or by on-disk identity.
pub(crate) fn lies_within(inner: &Path, outer: &Path) -> bool {
    respelled_under(inner, outer).is_some()
}

/// `inner` in `outer`'s spelling, when `inner` is `outer` or beneath it on disk.
pub(crate) fn respelled_under(inner: &Path, outer: &Path) -> Option<PathBuf> {
    if inner.starts_with(outer) {
        return Some(inner.to_path_buf());
    }
    let outer_identity = disk_identity(outer)?;
    let ancestor = inner
        .ancestors()
        .find(|ancestor| disk_identity(ancestor) == Some(outer_identity))?;
    let rest = inner.strip_prefix(ancestor).ok()?;
    Some(if rest.as_os_str().is_empty() {
        outer.to_path_buf()
    } else {
        outer.join(rest)
    })
}

/// `path` in one letter case on macOS, whose disks ignore letter case by default, so a missing path
/// matches each spelling that can create it. An accented letter written as two characters differs.
pub(crate) fn folded(path: &Path) -> PathBuf {
    if cfg!(target_os = "macos") {
        // both ways, because `ſ` and `ﬁ` change only in the second
        path.to_string_lossy().to_lowercase().to_uppercase().into()
    } else {
        path.to_path_buf()
    }
}

/// Whether `inner`, or an existing ancestor of it, has one of `identities`.
pub(crate) fn has_ancestor_among(inner: &Path, identities: &[(u64, u64)]) -> bool {
    !identities.is_empty()
        && inner
            .ancestors()
            .filter_map(disk_identity)
            .any(|ancestor| identities.contains(&ancestor))
}

/// The device and inode `path` resolves to, or `None` when it does not exist.
pub(crate) fn disk_identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata(path)
        .ok()
        .map(|metadata| (metadata.dev(), metadata.ino()))
}

/// The canonical spelling of `path`, or the authored one when it does not resolve.
pub(crate) fn canonical(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **Identity reaches through a second spelling**: a path under a link to `outer` lies within
    /// it, an absent leaf is judged by its existing ancestor, and an unrelated or absent `outer`
    /// encloses nothing.
    #[test]
    fn lies_within_judges_identity_through_a_second_spelling() {
        let guard = tempfile::tempdir().expect("a scratch directory");
        let root = guard.path().canonicalize().expect("the scratch resolves");
        let outer = root.join("state");
        std::fs::create_dir_all(outer.join("private")).expect("the outer directory");
        std::fs::create_dir(root.join("other")).expect("an unrelated directory");
        let alias = root.join("alias");
        std::os::unix::fs::symlink(&outer, &alias).expect("alias -> state");

        assert!(lies_within(&alias.join("private/absent"), &outer));
        assert_eq!(
            respelled_under(&alias.join("private/absent"), &outer),
            Some(outer.join("private/absent"))
        );
        assert_eq!(
            respelled_under(&alias, &outer).map(PathBuf::into_os_string),
            Some(outer.clone().into_os_string()),
            "no trailing separator"
        );
        assert!(lies_within(&outer.join("private"), &alias));
        assert!(!lies_within(&root.join("other/absent"), &alias));
        assert!(!lies_within(&alias.join("private"), &root.join("absent")));
    }
}
