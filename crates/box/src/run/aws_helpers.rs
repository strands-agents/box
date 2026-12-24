//! The AWS `credential_process` helpers of one run, read once when it starts.
//!
//! | Step | Owner |
//! |---|---|
//! | Leave each folder that a process of the box can write out of the helpers' `PATH` | [`HelperPath::judge`] |
//! | Read the helper behind each `aws://` secret | [`AwsHelpers::read`] |

use std::path::PathBuf;

use containment::Operation;

use crate::error::{BoxError, ConfigError};
use crate::record::config::AuthoritySource;
use crate::record::config::Record;
use crate::record::config::filesystem::DirectGrant;

use super::contain::boundary::{judge_lists, places_of};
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
    /// Sort the folders of `PATH` by the write grants of each process of `record`, and the system's
    /// folders when that leaves none to use.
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
            path.sort(folder, &writes);
        }
        if path.folders.is_empty() {
            for folder in ["/usr/bin", "/bin"] {
                path.sort(folder.into(), &writes);
            }
        }
        Ok(path)
    }

    /// Put `folder` where it belongs, by the write grants `writes`, each with its table.
    fn sort(&mut self, folder: PathBuf, writes: &[(&String, DirectGrant)]) {
        let places = places_of([folder.clone()]);
        if let Some((table, grant)) = writes
            .iter()
            .find(|(_, grant)| places.change(grant, &[]).is_some())
        {
            let reason = format!(
                "the `{}` entry {:?} of {table} meets it",
                grant.kind.key(),
                grant.authored
            );
            self.left_out.push((folder, reason));
        } else if folder.is_dir() {
            self.folders.push(folder);
        } else {
            self.missing.push(folder);
        }
    }
}
