//! The one way that a test opens the policy engine: as Box does, through an open history file.

// Each test crate uses a part of this module.
#![allow(dead_code)]

use std::fs::File;
use std::path::Path;

use super::{Operator, Policy, PolicyEngine, PolicyStagingError, SchemaStage, ToolGrammars};

/// The history file at `path`, created when it is absent.
pub(crate) fn history_file(path: &Path) -> File {
    File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .expect("the history file opens")
}

/// Open the history at `path` with `sources` and `grammars`, before any MCP server answers.
pub(crate) fn open_with_grammars(
    operator: &Operator,
    sources: Vec<Policy>,
    grammars: ToolGrammars,
    path: &Path,
) -> Result<PolicyEngine, PolicyStagingError> {
    PolicyEngine::open_staged_file_with_grammars(
        operator,
        sources,
        grammars,
        history_file(path),
        path.to_path_buf(),
    )
}

/// Open the history at `path` with `sources`, for no operator and with no grammar.
pub(crate) fn open(sources: Vec<Policy>, path: &Path) -> Result<PolicyEngine, PolicyStagingError> {
    open_with_grammars(
        &Operator::unanchored(),
        sources,
        ToolGrammars::default(),
        path,
    )
}

/// [`open`], then stage the schema of each `(server, schema)` pair and finish discovery.
pub(crate) fn open_discovered(
    sources: Vec<Policy>,
    schemas: &[(&str, String)],
    path: &Path,
) -> Result<PolicyEngine, PolicyStagingError> {
    let engine = open(sources, path)?;
    for (server, schema) in schemas {
        let stage = engine.stage_mcp_schema(server, schema.clone())?;
        assert!(
            matches!(stage, SchemaStage::Accepted { .. }),
            "the schema of {server} stages: {stage:?}"
        );
    }
    let degraded = engine.finish_mcp_discovery()?;
    assert!(degraded.is_empty(), "no server degrades: {degraded:?}");
    Ok(engine)
}
