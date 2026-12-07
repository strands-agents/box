//! PROTOTYPE: which `[agent.filesystem]` grants an agent VM's mount serves, and what each bounds.
//!
//! As in native filesystem policy, a grant bounds what can be reached and policy decides each
//! effect inside it; an effect outside every grant is refused before policy sees it.
//!
//! | Grant | Served | Policy may decide |
//! |---|---|---|
//! | `write`, `write_file` | yes | reads and writes |
//! | `read`, `read_file`, `exec` | yes | reads |
//! | `list`, `metadata` | yes | names, attributes |
//! | `deny`, `deny_write` | no | removes access below it |
//! | any of these under [`IMAGE_SUPPLIED`] | no | the agent VM's own image supplies it |

use std::path::{Path, PathBuf};

use box_shell::FsOperation;

use crate::record::config::process::Filesystem;

/// Program and system trees an agent VM's image supplies itself; a grant under one is not served.
const IMAGE_SUPPLIED: &[&str] = &[
    "/usr", "/lib", "/lib32", "/lib64", "/bin", "/sbin", "/etc", "/opt", "/boot", "/dev", "/proc",
    "/sys", "/run", "/nix",
];

/// Whether `path` is satisfied by the agent VM's own image rather than served.
fn image_supplied(path: &str) -> bool {
    IMAGE_SUPPLIED
        .iter()
        .any(|prefix| path == *prefix || path.starts_with(&format!("{prefix}/")))
}

/// One tree or file the mount serves, at the same absolute path in both VMs.
#[derive(Debug, Clone)]
pub(super) struct Root {
    /// Where the agent VM mounts it: the grant as authored, with `~` expanded.
    pub(super) mount: String,
    /// The same path as this VM's kernel names it.
    pub(super) real: String,
    pub(super) dir: bool,
}

/// Which effects the grants covering one path leave for policy to decide.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Rights {
    read: bool,
    write: bool,
    list: bool,
    metadata: bool,
    deny: bool,
    deny_write: bool,
}

impl Rights {
    /// Whether a grant bounds `operation` here, so policy decides it rather than it being refused.
    pub(super) fn covers(&self, operation: &FsOperation) -> bool {
        if self.deny {
            return false;
        }
        let write = self.write && !self.deny_write;
        match operation {
            FsOperation::ReadMetadata { .. } | FsOperation::Locate | FsOperation::ChangeDir => {
                self.metadata || self.list || self.read || write
            }
            FsOperation::Enumerate => self.list || self.read,
            FsOperation::ReadContent | FsOperation::ReadLink | FsOperation::Exec => self.read,
            FsOperation::WriteContent { .. }
            | FsOperation::RemoveFile
            | FsOperation::RemoveDir
            | FsOperation::CreateDir
            | FsOperation::SetPermissions { .. }
            | FsOperation::SetTimes => write,
            // An operation this table does not name is outside every grant.
            #[allow(unreachable_patterns)]
            _ => false,
        }
    }

    /// The mode the agent VM mounts a root with: `rw` or `ro`.
    fn mode(&self) -> &'static str {
        if self.write && !self.deny_write {
            "rw"
        } else {
            "ro"
        }
    }
}

#[derive(Debug, Clone)]
struct Rule {
    path: String,
    /// A `*_file` entry names exactly one file; every other entry covers a tree.
    exact: bool,
    rights: Rights,
}

/// The served roots and the rules that say what each path below them may do.
#[derive(Debug, Clone, Default)]
pub(crate) struct Exports {
    pub(super) roots: Vec<Root>,
    rules: Vec<Rule>,
    /// Grants not served, and why, for the startup log.
    pub(super) skipped: Vec<(String, &'static str)>,
}

impl Exports {
    /// Derive the exports from the agent's `[agent.filesystem]` grants.
    pub(crate) fn of_agent(filesystem: Option<&Filesystem>, home: &Path) -> Self {
        let mut exports = Self::default();
        let empty = Filesystem::default();
        let filesystem = filesystem.unwrap_or(&empty);
        let lists: [(&[PathBuf], bool, Rights); 9] = [
            (
                &filesystem.write,
                false,
                Rights {
                    write: true,
                    ..Rights::default()
                },
            ),
            (
                &filesystem.write_file,
                true,
                Rights {
                    write: true,
                    ..Rights::default()
                },
            ),
            (
                &filesystem.read,
                false,
                Rights {
                    read: true,
                    ..Rights::default()
                },
            ),
            (
                &filesystem.read_file,
                true,
                Rights {
                    read: true,
                    ..Rights::default()
                },
            ),
            (
                &filesystem.exec,
                false,
                Rights {
                    read: true,
                    ..Rights::default()
                },
            ),
            (
                &filesystem.list,
                false,
                Rights {
                    list: true,
                    ..Rights::default()
                },
            ),
            (
                &filesystem.metadata,
                false,
                Rights {
                    metadata: true,
                    ..Rights::default()
                },
            ),
            (
                &filesystem.deny,
                false,
                Rights {
                    deny: true,
                    ..Rights::default()
                },
            ),
            (
                &filesystem.deny_write,
                false,
                Rights {
                    deny_write: true,
                    ..Rights::default()
                },
            ),
        ];
        let mut candidates = Vec::new();
        for (entries, exact, rights) in lists {
            for entry in entries {
                let Some(mount) = expand(entry, home) else {
                    exports
                        .skipped
                        .push((entry.display().to_string(), "not absolute"));
                    continue;
                };
                let real = real_path(&mount);
                exports.rules.push(Rule {
                    path: real.clone().unwrap_or_else(|| mount.clone()),
                    exact,
                    rights,
                });
                if rights.deny || rights.deny_write {
                    continue;
                }
                candidates.push((mount, real));
            }
        }

        let mut roots: Vec<Root> = Vec::new();
        for (mount, real) in candidates {
            if image_supplied(&mount) {
                exports
                    .skipped
                    .push((mount, "the agent VM's image supplies it"));
                continue;
            }
            let Some(real) = real else {
                exports.skipped.push((mount, "missing in this VM"));
                continue;
            };
            let dir = Path::new(&real).is_dir();
            if roots.iter().any(|root| root.real == real) {
                continue;
            }
            roots.push(Root { mount, real, dir });
        }
        // A root inside another root is already served through it.
        let nested: Vec<bool> = roots
            .iter()
            .map(|root| {
                roots.iter().any(|other| {
                    other.dir && other.real != root.real && under(&root.real, &other.real)
                })
            })
            .collect();
        exports.roots = roots
            .into_iter()
            .zip(nested)
            .filter_map(|(root, nested)| (!nested).then_some(root))
            .collect();
        exports
    }

    /// Every grant that covers `path`, combined; a deny entry anywhere above it removes access.
    pub(super) fn rights(&self, path: &str) -> Rights {
        let mut rights = Rights::default();
        for rule in &self.rules {
            let covers = if rule.exact {
                path == rule.path
            } else {
                path == rule.path || under(path, &rule.path)
            };
            if covers {
                rights.read |= rule.rights.read;
                rights.write |= rule.rights.write;
                rights.list |= rule.rights.list;
                rights.metadata |= rule.rights.metadata;
                rights.deny |= rule.rights.deny;
                rights.deny_write |= rule.rights.deny_write;
            }
        }
        rights
    }

    /// The served root `path` is at or under, by this VM's name for it.
    pub(super) fn root_of(&self, path: &str) -> Option<&Root> {
        self.roots
            .iter()
            .find(|root| path == root.real || (root.dir && under(path, &root.real)))
    }

    /// One line per root for the agent VM: `MOUNT<TAB>dir|file<TAB>rw|ro`.
    pub(super) fn manifest(&self) -> String {
        self.roots
            .iter()
            .map(|root| {
                format!(
                    "{}\t{}\t{}\n",
                    root.mount,
                    if root.dir { "dir" } else { "file" },
                    self.rights(&root.real).mode()
                )
            })
            .collect()
    }
}

fn expand(entry: &Path, home: &Path) -> Option<String> {
    let text = entry.to_str()?;
    let path = crate::record::config::filesystem::under_home(text, home)?;
    Some(path.display().to_string())
}

fn real_path(path: &str) -> Option<String> {
    std::fs::canonicalize(path)
        .ok()
        .and_then(|path| path.into_os_string().into_string().ok())
}

fn under(path: &str, root: &str) -> bool {
    root == "/" || path.starts_with(&format!("{root}/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grants_are_the_served_roots_and_bound_what_policy_decides() {
        let base = tempfile::tempdir().expect("tempdir");
        let base = std::fs::canonicalize(base.path()).expect("canonical");
        let work = base.join("work");
        let scratch = base.join("scratch");
        let config = base.join("config");
        for dir in [&work, &scratch, &config, &work.join("out")] {
            std::fs::create_dir_all(dir).expect("mkdir");
        }
        let filesystem = Filesystem {
            read: vec![
                scratch.clone(),
                config.clone(),
                "/usr/lib".into(),
                work.join("out"),
            ],
            write: vec![scratch.clone(), work.join("out")],
            deny_write: vec![config.join("locked")],
            ..Filesystem::default()
        };
        let exports = Exports::of_agent(Some(&filesystem), Path::new("/nonexistent-home"));
        let mounts: Vec<_> = exports
            .roots
            .iter()
            .map(|root| root.mount.clone())
            .collect();
        // An ungranted workspace is not served; only its granted `out` is.
        assert_eq!(
            mounts,
            [
                scratch.display().to_string(),
                work.join("out").display().to_string(),
                config.display().to_string()
            ]
        );
        assert!(exports.skipped.iter().any(|(path, _)| path == "/usr/lib"));
        let write = FsOperation::WriteContent {
            create: true,
            truncate: false,
        };
        let covers = |p: PathBuf, operation: &FsOperation| {
            exports.rights(&p.display().to_string()).covers(operation)
        };
        assert!(covers(scratch.join("f"), &write));
        assert!(!covers(config.join("f"), &write));
        assert!(covers(config.join("f"), &FsOperation::ReadContent));
        assert!(!covers(config.join("locked/f"), &write));
        assert!(!covers(work.join("f"), &FsOperation::ReadContent));
        assert!(covers(work.join("out/f"), &write));
        assert!(!covers(base.join("elsewhere"), &FsOperation::ReadContent));
        assert_eq!(
            exports
                .manifest()
                .lines()
                .map(|l| l.rsplit('\t').next().unwrap())
                .collect::<Vec<_>>(),
            ["rw", "rw", "ro"]
        );
    }
}
