//! The AWS `credential_process` helpers of one run, read once when it starts.
//!
//! | Step | Owner |
//! |---|---|
//! | Leave each folder that a process of the box can write out of the helpers' `PATH` | [`HelperPath::judge`] |
//! | Read the helper behind each `aws://` secret | [`AwsHelpers::read`] |

use std::path::{Path, PathBuf};

use containment::{Operation, Scope};

use crate::error::{BoxError, ConfigError};
use crate::record::config::AuthoritySource;
use crate::record::config::Record;
use crate::record::config::filesystem::DirectGrant;
use crate::record::layout::{end_and_way, lies_within};

use super::contain::boundary::judge_lists;
use super::contain::executable::{host_search_path, shebang_interpreter_chain};

/// The helper behind each table that names an `aws://` secret; a table whose AWS profile names no
/// helper has no entry.
#[derive(Debug, Clone, Default)]
pub(crate) struct AwsHelpers {
    helpers: Vec<AwsHelper>,
    /// Each folder where a helper of this run or of the next one finds a program by name.
    folders: Vec<PathBuf>,
}

/// One table and the helper that gives it credentials, which runs outside every sandbox.
#[derive(Debug, Clone)]
pub(crate) struct AwsHelper {
    pub(crate) table: String,
    pub(crate) profile: String,
    /// Each file that the helper's line names, and each interpreter in a `#!` line of one.
    pub(crate) files: Vec<PathBuf>,
}

impl AwsHelpers {
    /// Read the AWS profile behind each `aws://` secret of `record`; from then on, `credentials`
    /// starts no other helper in this process.
    pub(crate) fn read(
        record: &Record,
        protected_sources: &[AuthoritySource],
    ) -> Result<Self, BoxError> {
        let references = record.aws_references();
        if references.is_empty() {
            return Ok(Self::default());
        }
        let path = HelperPath::judge(record, protected_sources)?;
        let interpreters = std::env::join_paths(&path.folders).unwrap_or_default();
        let mut helpers = Vec::new();
        for (table, reference) in references {
            let refused = |source: credentials::CredentialError| ConfigError::Process {
                table: table.clone(),
                reason: source.to_string(),
            };
            let reference = credentials::Locator::parse_uri(&reference).map_err(refused)?;
            let helper = credentials::aws_helper_files(&reference, &path.folders, &path.left_out);
            let Some((profile, mut files)) = helper.map_err(refused)? else {
                continue;
            };
            let run = files
                .iter()
                .flat_map(|file| shebang_interpreter_chain(file, &interpreters));
            files.extend(run.collect::<Vec<_>>());
            helpers.push(AwsHelper {
                table,
                profile,
                files,
            });
        }
        let folders = [path.folders, path.missing].concat();
        Ok(Self { helpers, folders })
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &AwsHelper> {
        self.helpers.iter()
    }

    /// Each folder that no process of the box can write, and that must stay so.
    pub(crate) fn folders(&self) -> &[PathBuf] {
        if self.helpers.is_empty() {
            &[]
        } else {
            &self.folders
        }
    }
}

/// The operator's `PATH`, as a helper gets it.
#[derive(Default)]
struct HelperPath {
    folders: Vec<PathBuf>,
    /// Each folder that does not exist, which a helper gets only when a later run finds it.
    missing: Vec<PathBuf>,
    /// Each folder that a process of the box can write, which no helper gets, and why.
    left_out: Vec<(PathBuf, String)>,
}

impl HelperPath {
    /// Sort the folders of `PATH` by the write grants of each process of `record`.
    fn judge(record: &Record, protected_sources: &[AuthoritySource]) -> Result<Self, BoxError> {
        let tables = record.process_tables();
        let mut writes = Vec::new();
        for table in &tables.tables {
            let reach = judge_lists(&table.spec, &table.name, &tables, protected_sources)?;
            let grants = reach.grants.into_iter();
            writes.extend(
                grants
                    .filter(|grant| grant.operation == Operation::Write)
                    .map(|grant| (&table.name, grant)),
            );
        }
        let mut path = Self::default();
        let search_path = host_search_path();
        for folder in std::env::split_paths(&search_path).filter(|folder| folder.is_absolute()) {
            if let Some((table, grant)) = writes.iter().find(|(_, grant)| meets(grant, &folder)) {
                let reason = format!(
                    "the `{}` entry {:?} of {table} meets it",
                    grant.kind.key(),
                    grant.authored
                );
                path.left_out.push((folder, reason));
            } else if folder.is_dir() {
                path.folders.push(folder);
            } else {
                path.missing.push(folder);
            }
        }
        Ok(path)
    }
}

/// Whether the write grant `grant` lies in `folder`, holds it, or holds an entry on the way to it.
fn meets(grant: &DirectGrant, folder: &Path) -> bool {
    let (end, way) = end_and_way(folder);
    let holds = |entry: &Path| grant.scope != Scope::File && lies_within(entry, &grant.resolved);
    lies_within(&grant.resolved, &end)
        || holds(&end)
        || way.iter().filter_map(|entry| entry.parent()).any(holds)
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::record::config::filesystem::{FilesystemContext, SearchPath, direct_grants};
    use crate::record::config::process::Filesystem;

    /// A write grant meets a folder that it holds, one that holds it, and one that a link or a `..` on
    /// the way reaches through it, and no other.
    #[test]
    fn a_write_grant_meets_each_folder_that_it_can_change() {
        use std::os::unix::fs::symlink;
        let folder = tempfile::tempdir().expect("a folder");
        let root = folder.path().canonicalize().expect("a real path");
        for name in ["project/bin", "tools/bin/inner", "other"] {
            std::fs::create_dir_all(root.join(name)).expect("a folder of PATH");
        }
        symlink(root.join("other"), root.join("project/out")).expect("a link out of the grant");
        symlink(root.join("project/bin"), root.join("in")).expect("a link into the grant");
        std::fs::write(root.join("tools/bin/program"), "").expect("a program");
        let context = FilesystemContext {
            table: "[agent]",
            operator_home: &root,
            policy: None,
            authority_directories: Vec::new(),
            upstream_trust: Vec::new(),
            search_path: SearchPath::default(),
            source_paths: &[],
        };
        for (list, entry, path, meets_it) in [
            ("write", "project", "project/bin", true),
            ("write", "project", "in", true),
            ("write", "project", "project/out", true),
            ("write", "project", "project/bin/../../other", true),
            ("write", "project", "other", false),
            ("write", "project", "tools/bin", false),
            ("write", "tools/bin/inner", "tools/bin", true),
            ("write_file", "tools/bin/program", "tools/bin", true),
            ("write_file", "tools/bin/program", "tools", true),
            ("write_file", "tools/bin/program", "other", false),
        ] {
            let entries = vec![root.join(entry)];
            let lists = match list {
                "write" => Filesystem {
                    read: entries.clone(),
                    write: entries,
                    ..Filesystem::default()
                },
                _ => Filesystem {
                    read_file: entries.clone(),
                    write_file: entries,
                    ..Filesystem::default()
                },
            };
            let reach = direct_grants(&lists, &context).expect("the lists");
            let mut writes = reach
                .grants
                .iter()
                .filter(|it| it.operation == Operation::Write);
            let found = writes.any(|grant| meets(grant, &root.join(path)));
            assert_eq!(found, meets_it, "{list} {entry} and {path}");
        }
    }
}
