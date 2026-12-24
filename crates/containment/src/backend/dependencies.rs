//! Admission and startup diagnostics for automatically discovered native dependencies.

use crate::model::PathGrant;
use crate::{ContainmentConfig, ContainmentError, Operation, Scope};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

fn failure(backend: &str, reason: String) -> ContainmentError {
    ContainmentError::ApplyFailed {
        backend: backend.to_owned(),
        reason,
    }
}

#[derive(Default)]
pub(super) struct MissingReads {
    paths: BTreeMap<PathBuf, BTreeSet<PathBuf>>,
}

impl MissingReads {
    pub(super) fn add(&mut self, dependency: &Path, image: &Path) {
        self.paths
            .entry(dependency.to_owned())
            .or_default()
            .insert(image.to_owned());
    }

    #[cfg(target_os = "linux")]
    pub(super) fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    pub(super) fn require_complete(
        &self,
        config: &ContainmentConfig,
        backend: &str,
    ) -> Result<(), ContainmentError> {
        // Box's supervise::trampoline_message allows 8192 characters, including error framing.
        const MAXIMUM_REASON_BYTES: usize = 6000;
        const TRUNCATED_REASON_BYTES: usize = 5500;

        if self.paths.is_empty() {
            return Ok(());
        }
        let mut reason = format!(
            "{} dependencies lack read access; no filesystem grant reaches them.\nA writable dependency chain cannot add these reads.\n",
            self.paths.len()
        );
        for (path, images) in self.paths.iter().take(32) {
            reason.push_str(&format!(
                "\nDependency: {path:?}\nRequested by: {images:?}\n"
            ));
        }
        let others = config.workload_writes();
        if !others.is_empty() {
            // The grants that hold a named path, or every grant when a link or a second name leads there.
            let named = |write: &&crate::config::WorkloadWrite| {
                self.paths
                    .iter()
                    .flat_map(|(path, images)| std::iter::once(path).chain(images))
                    .any(|path| match write.scope {
                        Scope::Root => path.starts_with(&write.path),
                        _ => *path == write.path,
                    })
            };
            let mut reaching: Vec<_> = others.iter().filter(named).collect();
            if reaching.is_empty() {
                reaching = others.iter().collect();
            }
            reason.push_str("\nA chain is writable when any process in this box can write it. Write grants of other processes:\n");
            for write in reaching.iter().take(8) {
                reason.push_str(&format!("  {}: {:?}\n", write.holder, write.path));
            }
            if reaching.len() > 8 {
                reason.push_str("  Only the first 8 are shown.\n");
            }
        }
        reason.push_str("\nKeep existing filesystem entries. Append these paths to read_file in the affected process's filesystem table:\n");
        for path in self.paths.keys().take(32) {
            if let Some(text) = path.to_str() {
                reason.push_str(&format!(
                    "  {},\n",
                    serde_json::to_string(text)
                        .expect("a string serializes")
                        .replace('\u{007f}', "\\u007f")
                ));
            } else {
                reason.push_str("  # A path above is not UTF-8 and cannot be expressed in TOML.\n");
            }
        }
        reason.push_str("Each added entry permits reading the file's contents. Review it before granting access.\nDiscovery stopped at unreadable dependencies; more may appear after retry.\nNo configuration files changed.");
        if self.paths.len() > 32 {
            reason.push_str("\nOnly the first 32 missing files are shown.");
        }
        // Keep the setup-status pipe's diagnostic bounded, including hostile path lengths.
        if reason.len() > MAXIMUM_REASON_BYTES {
            let mut end = TRUNCATED_REASON_BYTES;
            while !reason.is_char_boundary(end) {
                end -= 1;
            }
            reason.truncate(end);
            reason
                .push_str("\nDiagnostic truncated; do not copy incomplete configuration guidance.");
        }
        Err(failure(backend, reason))
    }
}

pub(super) fn require_not_refused(
    config: &ContainmentConfig,
    path: &PathGrant,
    backend: &str,
) -> Result<(), ContainmentError> {
    for denied in config.refusals() {
        if path
            .traversal_paths()
            .iter()
            .any(|node| match denied.scope {
                Scope::Root => {
                    node.starts_with(&denied.resolved) || node.starts_with(&denied.original)
                }
                Scope::File | Scope::Dir => node == &denied.resolved || node == &denied.original,
            })
        {
            return Err(failure(
                backend,
                format!(
                    "dependency {:?} is explicitly denied by {:?}; remove the dependency or change the workload. A Read entry cannot override this denial.",
                    path.resolved, denied.original
                ),
            ));
        }
    }
    Ok(())
}

/// Whether any process of the workload may write `image` or a link on a path to it.
pub(super) fn workload_writable(
    config: &ContainmentConfig,
    image: &Path,
    backend: &str,
) -> Result<bool, ContainmentError> {
    Ok(
        workload_writable_with_alias_check(config, image, backend, None, |_| true)?
            || another_process_writes(config, image, backend)?,
    )
}

/// Whether a write grant of another process of the workload reaches `image`.
fn another_process_writes(
    config: &ContainmentConfig,
    image: &Path,
    backend: &str,
) -> Result<bool, ContainmentError> {
    let writes = config.workload_writes();
    if writes.is_empty() {
        return Ok(false);
    }
    let path = crate::model::PathGrant::new(image, Operation::Read, Scope::File)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let identity = std::fs::metadata(&path.resolved).map_err(|error| {
            failure(
                backend,
                format!("checking dependency identity {:?}: {error}", path.resolved),
            )
        })?;
        for write in writes {
            match write.scope {
                // A name in another process's tree can be a second link to this file, which a
                // tree on another filesystem cannot hold. A tree that is gone holds no name.
                Scope::Root
                    if identity.nlink() > 1
                        && std::fs::metadata(&write.path).map_or_else(
                            |error| error.kind() != std::io::ErrorKind::NotFound,
                            |tree| tree.dev() == identity.dev(),
                        ) =>
                {
                    return Ok(true);
                }
                // A grant whose file is gone writes nothing.
                Scope::File
                    if std::fs::metadata(&write.path).is_ok_and(|writable| {
                        identity.dev() == writable.dev() && identity.ino() == writable.ino()
                    }) =>
                {
                    return Ok(true);
                }
                _ => {}
            }
        }
    }
    any_link_path(config, image, &path, backend, |node| {
        writes.iter().any(|write| match write.scope {
            Scope::Root => node.starts_with(&write.path),
            Scope::File => node == write.path,
            Scope::Dir => false,
        })
    })
}

pub(super) fn workload_writable_with_alias_check(
    config: &ContainmentConfig,
    image: &Path,
    backend: &str,
    opened_identity: Option<&std::fs::Metadata>,
    mut hard_link_alias_may_be_writable: impl FnMut(&PathGrant) -> bool,
) -> Result<bool, ContainmentError> {
    if !config
        .authorizations()
        .iter()
        .any(|grant| grant.operation == Operation::Write)
    {
        return Ok(false);
    }
    let path = crate::model::PathGrant::new(image, Operation::Read, Scope::File)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let metadata = |name: &Path| {
            std::fs::metadata(name).map_err(|error| {
                failure(
                    backend,
                    format!("checking dependency identity {name:?}: {error}"),
                )
            })
        };
        let identity = match opened_identity {
            Some(identity) => identity.clone(),
            None => metadata(&path.resolved)?,
        };
        for grant in config.authorizations() {
            if grant.operation != Operation::Write {
                continue;
            }
            match grant.scope {
                // A directory scan cannot exclude an alias added during discovery.
                Scope::Root if identity.nlink() > 1 && hard_link_alias_may_be_writable(grant) => {
                    return Ok(true);
                }
                Scope::File => {
                    let writable = metadata(&grant.resolved)?;
                    if identity.dev() == writable.dev() && identity.ino() == writable.ino() {
                        return Ok(true);
                    }
                }
                _ => {}
            }
        }
    }
    any_link_path(config, image, &path, backend, |node| {
        config.authorizations().iter().any(|grant| {
            grant.operation == Operation::Write
                && match grant.scope {
                    Scope::Root => {
                        node.starts_with(&grant.resolved) || node.starts_with(&grant.original)
                    }
                    Scope::File => node == grant.resolved || node == grant.original,
                    Scope::Dir => false,
                }
        })
    })
}

/// Whether `written` holds for any path that names `image`, through each link on the way to it.
fn any_link_path(
    config: &ContainmentConfig,
    image: &Path,
    path: &PathGrant,
    backend: &str,
    written: impl Fn(&Path) -> bool,
) -> Result<bool, ContainmentError> {
    let mut nodes = path.traversal_paths();
    for grant in config
        .authorizations()
        .iter()
        .filter(|grant| grant.operation == Operation::Exec && grant.resolved == path.resolved)
    {
        nodes.extend(grant.traversal_paths());
    }
    let mut visited = BTreeSet::new();
    while let Some(node) = nodes.pop() {
        if !visited.insert(node.clone()) {
            continue;
        }
        if visited.len() > 256 {
            return Err(failure(
                backend,
                format!(
                    "dependency '{}' has too many link paths to verify",
                    image.display()
                ),
            ));
        }
        if written(&node) {
            return Ok(true);
        }
        for ancestor in node.ancestors() {
            if let Ok(target) = std::fs::read_link(ancestor) {
                let target = if target.is_absolute() {
                    target
                } else {
                    ancestor.parent().unwrap_or(Path::new("/")).join(target)
                };
                let target = target.join(node.strip_prefix(ancestor).unwrap_or(Path::new("")));
                nodes.push(folded(&target));
                nodes.push(target);
            }
        }
    }
    Ok(false)
}

/// Whether the link at `found` resolves to a file outside the directory that holds it.
pub(super) fn link_leaves_its_directory(found: &Path, resolved: &Path) -> bool {
    found
        .parent()
        .and_then(|directory| directory.canonicalize().ok())
        .is_none_or(|directory| !resolved.starts_with(directory))
}

pub(super) fn folded(path: &Path) -> PathBuf {
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                result.pop();
            }
            other => result.push(other.as_os_str()),
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guidance_escapes_control_characters_and_never_changes_configuration() {
        let mut missing = MissingReads::default();
        missing.add(
            Path::new("/vendor/quote\"\n\u{007f}"),
            Path::new("/project/app\nFORGED"),
        );
        let text = missing
            .require_complete(&ContainmentConfig::new(), "test")
            .unwrap_err()
            .to_string();
        assert!(
            text.contains("\\u007f"),
            "TOML forbids a literal DEL: {text}"
        );
        assert!(
            !text.contains("app\nFORGED"),
            "a path must not inject a diagnostic line: {text}"
        );
        assert!(
            text.contains("Keep existing filesystem entries")
                && text.contains("No configuration files changed.")
        );
    }

    #[test]
    fn missing_read_diagnostics_bound_the_complete_reason() {
        let reason = |count: usize, padding: &str| {
            let mut missing = MissingReads::default();
            for index in 0..count {
                let image = if index == 0 {
                    format!("/project/app{padding}")
                } else {
                    "/project/app".to_owned()
                };
                missing.add(Path::new(&format!("/vendor/{index:02}")), Path::new(&image));
            }
            let ContainmentError::ApplyFailed { reason, .. } = missing
                .require_complete(&ContainmentConfig::new(), "test")
                .unwrap_err()
            else {
                panic!("missing reads must fail application");
            };
            reason
        };
        for count in [2, 33] {
            let padding = "x".repeat(6000 - reason(count, "").len());
            let complete = reason(count, &padding);
            assert_eq!(complete.len(), 6000);
            assert!(complete.contains("No configuration files changed."));
            assert_eq!(complete.contains("Only the first 32"), count > 32);

            let oversized = reason(count, &format!("{padding}x"));
            assert!(oversized.len() <= 6000, "{} bytes", oversized.len());
            assert!(
                oversized.ends_with(
                    "Diagnostic truncated; do not copy incomplete configuration guidance."
                )
            );
        }
        let unicode = reason(2, &"界".repeat(3000));
        assert!(unicode.len() <= 6000);
        assert!(
            unicode
                .ends_with("Diagnostic truncated; do not copy incomplete configuration guidance.")
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_non_utf8_path_has_no_lossy_configuration_suggestion() {
        use std::os::unix::ffi::OsStrExt as _;
        let mut missing = MissingReads::default();
        missing.add(
            Path::new(std::ffi::OsStr::from_bytes(b"/vendor/\xff")),
            Path::new("/project/app"),
        );
        let text = missing
            .require_complete(&ContainmentConfig::new(), "test")
            .unwrap_err()
            .to_string();
        assert!(text.contains("cannot be expressed in TOML"), "{text}");
        assert!(!text.contains('�'));
    }
    #[cfg(unix)]
    #[test]
    fn write_access_follows_file_identity_across_hard_links() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let image = root.join("installed-program");
        std::fs::write(&image, b"program bytes").unwrap();
        let project = root.join("project");
        std::fs::create_dir(&project).unwrap();
        let alias = project.join("alias");
        std::fs::hard_link(&image, &alias).unwrap();
        for (path, scope) in [(&project, Scope::Root), (&alias, Scope::File)] {
            let config = ContainmentConfig::new()
                .allow(path, Operation::Write, scope)
                .unwrap();
            assert!(workload_writable(&config, &image, "test").unwrap());
        }
        let unrelated = root.join("unrelated");
        std::fs::write(&unrelated, b"other bytes").unwrap();
        let config = ContainmentConfig::new()
            .allow(&unrelated, Operation::Write, Scope::File)
            .unwrap();
        assert!(!workload_writable(&config, &image, "test").unwrap());
        assert!(!workload_writable(&ContainmentConfig::new(), &image, "test").unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn a_retained_dependency_identity_keeps_its_writable_alias_after_path_replacement() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let image = root.join("library");
        let alias = root.join("writable-alias");
        std::fs::write(&image, b"original library").unwrap();
        std::fs::hard_link(&image, &alias).unwrap();
        let opened = std::fs::File::open(&image).unwrap();
        let config = ContainmentConfig::new()
            .allow(&alias, Operation::Write, Scope::File)
            .unwrap();
        std::fs::rename(&image, root.join("saved-library")).unwrap();
        std::fs::write(&image, b"replacement library").unwrap();
        assert!(
            workload_writable_with_alias_check(
                &config,
                &image,
                "test",
                Some(&opened.metadata().unwrap()),
                |_| false,
            )
            .unwrap()
        );
    }

    #[cfg(unix)]
    #[test]
    fn excluding_an_uncertain_alias_keeps_derived_read_restrictions() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let image = root.join("library");
        std::fs::write(&image, b"library").unwrap();
        std::fs::hard_link(&image, root.join("library-alias")).unwrap();
        let workspace = root.join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        let config = ContainmentConfig::new()
            .allow(&workspace, Operation::Write, Scope::Root)
            .unwrap();
        assert!(workload_writable(&config, &image, "test").unwrap());
        assert!(
            !workload_writable_with_alias_check(&config, &image, "test", None, |_| false).unwrap()
        );
    }
}
