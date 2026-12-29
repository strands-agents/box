//! `strands-box-policy` — the slice's single local Policy Decision Point (PDP).

#![warn(missing_docs, unreachable_pub)]

/// The voice of this crate's stderr messages, which `diagnostics::diag!` reads.
const DIAGNOSTIC_SOURCE: diagnostics::Source = diagnostics::Source::Policy;

mod adapters;
mod address;
mod cap;
mod catalog;
mod check;
mod decision;
mod dogwood;
mod enrichment;
mod error;
#[cfg_attr(
    not(feature = "shell-adapter"),
    expect(
        dead_code,
        reason = "only the shell adapter reads a command line with a tool grammar"
    )
)]
mod grammar;
mod history_flush;
mod http_path;
mod mcp_input;
mod mcp_schema;
mod observe;
mod outcome;
mod path;
mod policy;
mod request;
#[cfg(test)]
mod rerun;
mod schema;
mod spelling;

#[cfg(test)]
#[path = "../tests/support/event_schema.rs"]
mod test_event_schema;
#[cfg(test)]
#[path = "../tests/support/history.rs"]
mod test_history;

#[cfg(feature = "egress-adapter")]
pub use adapters::egress::{EgressPolicyInterceptor, ReplyReader};
#[cfg(feature = "script-adapter")]
pub use adapters::script::{
    RenameDestination, ScriptPermit, ScriptPolicyInterceptor, ScriptRefusal,
};
#[cfg(feature = "shell-adapter")]
pub use adapters::shell::ShellPolicyInterceptor;
pub use catalog::{
    CatalogRefusal, CatalogStage, CompleteCatalog, DiscoveryFailure, ListPage, MAXIMUM_LIST_BYTES,
    MAXIMUM_LIST_PAGES, McpServerKind, RemoteListOutcome, ServerDiscovery, ToolCatalogs,
};
pub use check::{Finding, Location, PolicyCheck, RuleRef};
pub use decision::{Decision, DenyReason, PolicyAttribution, RuleId};
pub use dogwood::event_schema_source;
pub use enrichment::{
    BodyContent, BodyRequest, EnrichmentAnswer, EnrichmentFacts, EnrichmentHow,
    EnrichmentNameError, EnrichmentNames, EnrichmentSubject, RequestEnricher,
};
pub use error::{PolicyDiagnostic, PolicyError, PolicyStagingError};
pub use grammar::{BindingRefusal, GrammarBindings, ToolGrammar, ToolGrammarError, ToolGrammars};
pub use history_flush::{HistoryFlushSnapshot, HistoryFlusher};
pub use mcp_schema::{
    McpSchemaError, OmittedTool, compose_action_schema, generate_mcp_schema,
    generate_mcp_schema_with_omissions, validate_mcp_schema_composition,
};
pub use observe::DecisionObserver;
pub use outcome::{Delivery, FsResult, McpReply, Outcome, PendingToolResponse};
pub use path::{ApprovedPath, PathRefusal, PathResolver, reported_under};
pub use policy::{
    ENGINE_ID, EffectivePolicy, Policy, PolicyEngine, SELF_DEFENDED_FILES, SchemaStage,
};
pub use request::{FsAccess, FsOperation, Principal, Request, RequestId};
pub use schema::GovernedBox;
pub use spelling::{Operator, PolicyWarning};
