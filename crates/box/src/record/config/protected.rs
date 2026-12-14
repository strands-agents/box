//! The `[protected]` table: host paths that no process and no interpreter of this box may change.

use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;

/// Host paths a later run trusts, which this box may read but never change, beneath any policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Protected {
    /// Each protected file or directory, absolute, canonical, and present when the run starts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) paths: Vec<PathBuf>,

    /// Each directory strictly inside a protected path that this box may still change.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) except: Vec<PathBuf>,
}

/// The table that protects nothing, for a check that names no configuration.
pub(crate) static UNPROTECTED: Protected = Protected::NONE;

impl Protected {
    /// The table that protects nothing.
    pub(crate) const NONE: Self = Self {
        paths: Vec::new(),
        except: Vec::new(),
    };

    /// Whether the table protects nothing.
    pub(crate) fn is_empty(&self) -> bool {
        self.paths.is_empty() && self.except.is_empty()
    }

    /// Refuse a table whose entries are not plain absolute paths, or an exception outside every path.
    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        for (key, entries) in [("paths", &self.paths), ("except", &self.except)] {
            for entry in entries {
                plain_absolute(key, entry)?;
            }
        }
        for except in &self.except {
            if !self
                .paths
                .iter()
                .any(|path| except != path && except.starts_with(path))
            {
                return Err(refused(format!(
                    "`except` entry {} lies strictly inside no `paths` entry, so it excepts nothing",
                    except.display()
                )));
            }
            if let Some(outer) = self
                .except
                .iter()
                .find(|outer| *outer != except && except.starts_with(outer))
            {
                return Err(refused(format!(
                    "`except` entry {} lies inside `except` entry {}, which already excepts it",
                    except.display(),
                    outer.display()
                )));
            }
            if let Some(path) = self.paths.iter().find(|path| path.starts_with(except)) {
                return Err(refused(format!(
                    "`paths` entry {} lies at or inside `except` entry {}, so it protects nothing",
                    path.display(),
                    except.display()
                )));
            }
        }
        Ok(())
    }

    /// Refuse a `paths` entry that is not there, and an entry whose existing part is not its
    /// canonical spelling on this host.
    ///
    /// A protected path must be there because the check matches an absent one by spelling alone, and
    /// a case-insensitive volume would let the workload create it under another case. An `except`
    /// entry is judged by the folders above it only: the workload may replace the excepted folder
    /// itself, and a link there excepts nothing at run time, so it must not stop a later start.
    pub(crate) fn check_host(&self) -> Result<(), ConfigError> {
        for path in &self.paths {
            let resolved = crate::record::layout::resolved_to_its_deepest_existing_ancestor(path);
            let leaf_link = std::fs::symlink_metadata(path)
                .is_ok_and(|metadata| metadata.file_type().is_symlink());
            if &resolved != path || leaf_link {
                return Err(not_canonical("paths", path, &resolved));
            }
        }
        for except in &self.except {
            let (Some(parent), Some(leaf)) = (except.parent(), except.file_name()) else {
                continue;
            };
            let resolved = crate::record::layout::resolved_to_its_deepest_existing_ancestor(parent);
            if resolved != parent {
                return Err(not_canonical("except", except, &resolved.join(leaf)));
            }
        }
        for path in &self.paths {
            if std::fs::symlink_metadata(path).is_err() {
                return Err(refused(format!(
                    "`paths` entry {} is not there; create it before the run, because a protected \
                     path is matched by its identity and a path that is not there has none",
                    path.display()
                )));
            }
        }
        Ok(())
    }

    /// Whether changing the canonical `path` stays inside an exception, by spelling.
    ///
    /// Spelling, not identity, because an exception the workload may change can be replaced by a
    /// link to a protected directory, whose identity would then match.
    pub(crate) fn excepts(&self, path: &Path) -> bool {
        self.except.iter().any(|except| path.starts_with(except))
    }
}

/// Refuse an entry that is relative, the root, or spelled with `.`, `..`, `//`, or a trailing `/`.
fn plain_absolute(key: &str, entry: &Path) -> Result<(), ConfigError> {
    // The text, because `components` drops a `.` and a repeated `/` without a trace.
    let text = entry.to_string_lossy();
    let plain = entry.is_absolute()
        && entry.parent().is_some()
        && !text.ends_with('/')
        && !text.contains("//")
        && !text.split('/').any(|part| part == "." || part == "..")
        && entry
            .components()
            .all(|component| matches!(component, Component::RootDir | Component::Normal(_)));
    if plain {
        return Ok(());
    }
    Err(refused(format!(
        "`{key}` entry {} must be an absolute path other than `/`, with no `.`, `..`, `//`, or \
         trailing `/`",
        entry.display()
    )))
}

fn not_canonical(key: &str, entry: &Path, canonical: &Path) -> ConfigError {
    refused(format!(
        "`{key}` entry {} is not its canonical spelling on this host; name {} instead, because \
         the check compares canonical paths",
        entry.display(),
        canonical.display()
    ))
}

fn refused(reason: String) -> ConfigError {
    ConfigError::Contract {
        reason: format!("[protected] {reason}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(paths: &[&str], except: &[&str]) -> Protected {
        Protected {
            paths: paths.iter().map(PathBuf::from).collect(),
            except: except.iter().map(PathBuf::from).collect(),
        }
    }

    /// **An entry is a plain absolute path, and an exception lies strictly inside a protected path**,
    /// holds none, and lies inside no other exception, so each exception's parent is a folder the
    /// workload cannot replace.
    #[test]
    fn a_protected_table_names_plain_absolute_paths_and_inner_exceptions() {
        table(
            &["/home/o/.strands/box"],
            &["/home/o/.strands/box/storage/a"],
        )
        .validate()
        .expect("a plain table");
        table(&[], &[]).validate().expect("an empty table");
        for (paths, except) in [
            (&["relative/path"][..], &[][..]),
            (&["/"], &[]),
            (&["/home/o/./box"], &[]),
            (&["/home/o/../box"], &[]),
            (&["/home/o/box/"], &[]),
            (&["/home//o/box"], &[]),
            (&["/home/o/box"], &["/home/o/box"]),
            (&["/home/o/box"], &["/home/o/other"]),
            (&[], &["/home/o/box/storage"]),
            (&["/a", "/a/e/b"], &["/a/e"]),
            (&["/a", "/a/b"], &["/a/b"]),
            (&["/a"], &["/a/e", "/a/e/f"]),
        ] {
            let refusal = table(paths, except).validate().expect_err("refused");
            assert!(
                refusal.to_string().contains("[protected]"),
                "{paths:?} {except:?}: {refusal}"
            );
        }
    }

    /// **An entry must be its canonical spelling**, so a link in it cannot make the check compare
    /// a path no request is ever approved under.
    #[test]
    fn a_protected_entry_through_a_link_is_refused() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let root = scratch.path().canonicalize().expect("the scratch resolves");
        std::fs::create_dir(root.join("state")).expect("a directory");
        std::os::unix::fs::symlink(root.join("state"), root.join("alias")).expect("a link");
        std::os::unix::fs::symlink(root.join("absent"), root.join("dangling")).expect("a link");

        let canonical = root.join("state");
        Protected {
            paths: vec![canonical.clone()],
            except: vec![root.join("state/absent/deeper")],
        }
        .check_host()
        .expect("a canonical entry and an absent exception");
        let refusal = Protected {
            paths: vec![root.join("state/absent")],
            except: Vec::new(),
        }
        .check_host()
        .expect_err("an absent protected path");
        assert!(refusal.to_string().contains("not there"), "{refusal}");
        for entry in [
            root.join("alias"),
            root.join("alias/inside"),
            root.join("dangling"),
        ] {
            let refusal = Protected {
                paths: vec![entry.clone()],
                except: Vec::new(),
            }
            .check_host()
            .expect_err("a linked spelling");
            assert!(
                refusal.to_string().contains("canonical"),
                "{}: {refusal}",
                entry.display()
            );
        }
    }

    /// **An exception the workload replaced with a link does not stop a later start**, and the
    /// refusal never names the protected target. An exception below a link is still refused.
    #[test]
    fn an_exception_replaced_by_a_link_still_starts() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let root = scratch.path().canonicalize().expect("the scratch resolves");
        std::fs::create_dir_all(root.join("box/profiles")).expect("a protected folder");
        std::fs::create_dir_all(root.join("box/storage")).expect("the storage folder");
        std::os::unix::fs::symlink(root.join("box/profiles"), root.join("box/storage/a"))
            .expect("a link where the exception was");
        Protected {
            paths: vec![root.join("box")],
            except: vec![root.join("box/storage/a")],
        }
        .check_host()
        .expect("a linked exception excepts nothing and does not stop the start");

        std::os::unix::fs::symlink(root.join("box"), root.join("alias")).expect("an alias");
        let refusal = Protected {
            paths: vec![root.join("box")],
            except: vec![root.join("alias/storage/a")],
        }
        .check_host()
        .expect_err("an exception below a link");
        let text = refusal.to_string();
        assert!(text.contains("canonical"), "{text}");
        assert!(
            text.contains(&root.join("box/storage/a").display().to_string()),
            "the hint keeps the exception's own name: {text}"
        );
    }

    /// **An exception is judged by spelling**, so a link planted in its place excepts nothing it
    /// points to.
    #[test]
    fn an_exception_is_judged_by_spelling() {
        let protected = table(&["/h/box"], &["/h/box/storage/a"]);
        assert!(protected.excepts(Path::new("/h/box/storage/a")));
        assert!(protected.excepts(Path::new("/h/box/storage/a/inner")));
        assert!(!protected.excepts(Path::new("/h/box/storage/ab")));
        assert!(!protected.excepts(Path::new("/h/box/profiles")));
    }
}
