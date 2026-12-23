//! The AWS `credential_process` helpers of one run, read once when it starts.

use std::path::PathBuf;

use crate::error::{BoxError, ConfigError};
use crate::record::config::Record;

/// The helper behind each table that names an `aws://` secret; a table whose AWS profile names no
/// helper has no entry.
#[derive(Debug, Clone, Default)]
pub(crate) struct AwsHelpers(Vec<AwsHelper>);

/// One table and the helper that gives it credentials, which runs outside every sandbox.
#[derive(Debug, Clone)]
pub(crate) struct AwsHelper {
    pub(crate) table: String,
    pub(crate) profile: String,
    /// Each file that the helper's line names.
    pub(crate) files: Vec<PathBuf>,
}

impl AwsHelpers {
    /// Read the AWS profile behind each `aws://` secret of `record`; from then on, `credentials`
    /// starts no other helper in this process.
    pub(crate) fn read(record: &Record) -> Result<Self, BoxError> {
        let mut helpers = Vec::new();
        for (table, reference) in record.aws_references() {
            let refused = |source: credentials::CredentialError| ConfigError::Process {
                table: table.clone(),
                reason: source.to_string(),
            };
            let reference = credentials::Locator::parse_uri(&reference).map_err(refused)?;
            let helper = credentials::aws_helper_files(&reference).map_err(refused)?;
            helpers.extend(helper.map(|(profile, files)| AwsHelper {
                table,
                profile,
                files,
            }));
        }
        Ok(Self(helpers))
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &AwsHelper> {
        self.0.iter()
    }
}
