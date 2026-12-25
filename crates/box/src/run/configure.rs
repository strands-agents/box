//! Store one validated configuration snapshot and materialize its aliases.

use crate::error::BoxError;
use crate::record::config::ConfigureRequest;
use crate::record::layout::{BoxRoot, StateFile};
use crate::run::broker;
use crate::run::lock::Lock;

/// Write a validated authority's policy and alias image beside its committed record.
pub(crate) fn write(
    root: &BoxRoot,
    request: &ConfigureRequest,
    owner: &Lock,
) -> Result<(), BoxError> {
    match &request.policy {
        Some(source) => {
            root.write(&StateFile::POLICY, &source.text)?;
        }
        // Removed rather than left: a configuration that drops the policy must not leave the
        // previous one enforced through a stale file here.
        None => root.remove(&StateFile::POLICY)?,
    }
    // Box-lifetime, so it happens here and not at every `start`: an alias is an exec literal in a
    // profile and an entry on a process's `PATH`. Every declared server gets one.
    broker::aliases::materialize(root, &request.record.mcp, owner)?;
    Ok(())
}
