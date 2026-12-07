//! PROTOTYPE: which paths an agent VM's mount serves, and what each grant lets it do unasked.
//!
//! | Source | Served | Unasked |
//! |---|---|---|
//! | `[agent.filesystem]` `write`, `write_file` | yes | read, write |
//! | `read`, `read_file`, `exec` | yes | read |
//! | `list`, `metadata` | yes | names, attributes |
//! | `deny`, `deny_write` | no | removes access below it |
//! | `workspace` | yes | nothing: policy decides each effect |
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

/// What one path may do without a policy decision, and whether policy decides the rest.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Rights {
    read: bool,
    write: bool,
    list: bool,
    metadata: bool,
    /// Under the workspace: an effect no grant covers is a policy decision, not a refusal.
    policy: bool,
    deny: bool,
    deny_write: bool,
}

/// How the server handles one effect on one path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Gate {
    /// A grant covers it: act without asking, as containment does natively.
    Granted,
    /// Ask policy.
    Decide,
    /// No grant covers it and policy does not govern the path.
    Refused,
}

impl Rights {
    fn covers(&self, operation: &FsOperation) -> bool {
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
            // An operation this table does not name is never granted unasked.
            #[allow(unreachable_patterns)]
            _ => false,
        }
    }

    pub(super) fn gate(&self, operation: &FsOperation) -> Gate {
        if self.deny {
            Gate::Refused
        } else if self.covers(operation) {
            Gate::Granted
        } else if self.policy {
            Gate::Decide
        } else {
            Gate::Refused
        }
    }

    /// The mode the agent VM mounts a root with: `rw`, `ro`, or `policy`.
    fn mode(&self) -> &'static str {
        if self.policy {
            "policy"
        } else if self.write && !self.deny_write {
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
    /// Derive the exports from the agent's `[agent.filesystem]` grants and its workspace.
    pub(crate) fn of_agent(filesystem: Option<&Filesystem>, workspace: &Path, home: &Path) -> Self {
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
        let workspace_mount = workspace.display().to_string();
        let workspace_real = real_path(&workspace_mount);
        exports.rules.push(Rule {
            path: workspace_real
                .clone()
                .unwrap_or_else(|| workspace_mount.clone()),
            exact: false,
            rights: Rights {
                policy: true,
                ..Rights::default()
            },
        });
        candidates.push((workspace_mount, workspace_real));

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
                rights.policy |= rule.rights.policy;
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

    /// One line per root for the agent VM: `MOUNT<TAB>dir|file<TAB>rw|ro|policy`.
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

    fn exports(workspace: &Path, filesystem: Filesystem) -> Exports {
        Exports::of_agent(Some(&filesystem), workspace, Path::new("/nonexistent-home"))
    }

    #[test]
    fn grants_map_to_served_roots_and_unasked_rights() {
        let base = tempfile::tempdir().expect("tempdir");
        let base = std::fs::canonicalize(base.path()).expect("canonical");
        let work = base.join("work");
        let scratch = base.join("scratch");
        let config = base.join("config");
        for dir in [&work, &scratch, &config, &work.join("out")] {
            std::fs::create_dir_all(dir).expect("mkdir");
        }
        let exports = exports(
            &work,
            Filesystem {
                read: vec![
                    scratch.clone(),
                    config.clone(),
                    "/usr/lib".into(),
                    work.join("out"),
                ],
                write: vec![scratch.clone(), work.join("out")],
                deny_write: vec![config.join("locked")],
                ..Filesystem::default()
            },
        );
        let mounts: Vec<_> = exports
            .roots
            .iter()
            .map(|root| root.mount.clone())
            .collect();
        assert_eq!(
            mounts,
            [
                scratch.display().to_string(),
                config.display().to_string(),
                work.display().to_string()
            ]
        );
        assert!(exports.skipped.iter().any(|(path, _)| path == "/usr/lib"));
        let write = FsOperation::WriteContent {
            create: true,
            truncate: false,
        };
        let path = |p: &Path| p.display().to_string();
        assert_eq!(
            exports.rights(&path(&scratch.join("f"))).gate(&write),
            Gate::Granted
        );
        assert_eq!(
            exports.rights(&path(&config.join("f"))).gate(&write),
            Gate::Refused
        );
        assert_eq!(
            exports
                .rights(&path(&config.join("f")))
                .gate(&FsOperation::ReadContent),
            Gate::Granted
        );
        assert_eq!(
            exports
                .rights(&path(&work.join("f")))
                .gate(&FsOperation::ReadContent),
            Gate::Decide
        );
        assert_eq!(
            exports.rights(&path(&work.join("out/f"))).gate(&write),
            Gate::Granted
        );
        assert_eq!(
            exports
                .rights(&path(&base.join("elsewhere")))
                .gate(&FsOperation::ReadContent),
            Gate::Refused
        );
        assert_eq!(
            exports
                .manifest()
                .lines()
                .map(|l| l.rsplit('\t').next().unwrap())
                .collect::<Vec<_>>(),
            ["rw", "ro", "policy"]
        );
    }
}
