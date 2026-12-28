//! Durable Dogwood databases for integration tests.

// Each test file uses a part of this module.
#![allow(dead_code)]

pub(crate) mod engine;
#[cfg(feature = "shell-adapter")]
pub(crate) mod shell;

use std::cell::RefCell;

use policy::{Operator, Policy, PolicyEngine, PolicyStagingError, SchemaStage, ToolGrammars};
use tempfile::TempDir;

thread_local! {
    /// Directories that must outlive the policies which use their databases.
    static DATABASES: RefCell<Vec<TempDir>> = const { RefCell::new(Vec::new()) };
}

/// Open one policy against a fresh durable database.
pub(crate) fn open_policy(sources: Vec<Policy>) -> Result<PolicyEngine, PolicyStagingError> {
    open_policy_with_mcp_schemas(sources, &[])
}

/// Open one policy with the schema of each `(server, schema)` pair against a fresh durable database.
pub(crate) fn open_policy_with_mcp_schemas(
    sources: Vec<Policy>,
    schemas: &[(&str, String)],
) -> Result<PolicyEngine, PolicyStagingError> {
    let directory = tempfile::tempdir().expect("Dogwood database directory");
    let policy = engine::open_discovered(sources, schemas, &directory.path().join("dogwood.redb"))?;
    DATABASES.with_borrow_mut(|databases| databases.push(directory));
    Ok(policy)
}
