//! The Dogwood decision engine — history-dependent authorization.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dogwood_language::{
    Decision as DogwoodDecision, Event, EventBuilder, LoweredPolicySet, PolicySchema,
    ServiceSchema, Validator, Value,
};
#[cfg(test)]
use dogwood_local_engine::Clock as DurableClock;
use dogwood_local_engine::{
    DurableConfig, DurableError, DurableLog, DurableTemporalEngine, Outcome as DurableOutcome,
    PolicyToken, Verb, Write,
};

use crate::check::{Finding, Refused, RuleRef, annotated_id, annotations};
use crate::error::{PolicyError, PolicyStagingError};
use crate::outcome::Delivery;
use crate::request::{ActionRequest, Principal, Request, RequestId};
use crate::schema::{
    AGENT_TYPE, ActionIdentity, ActionSchema, FIXED_ACTION_TYPE, GovernedBox, Locations,
    NO_LOCATIONS, RESOURCE_TYPE, UNUSED_RESOURCE_ID, action, attr, base_schema,
    composed_action_schema, held_locations, mcp_tool_action,
};
use crate::spelling::{Operator, PolicyWarning};
use crate::{Decision, DenyReason, Outcome, PolicyAttribution, RuleId};

/// The policy engine and pinned language version.
pub(crate) const ENGINE_ID: &str = "dogwood-0.1.0";

/// The action type path for fixed-action outcome events.
const FIXED_ACTION_NAMESPACE: &[&str] = &["Box", "Action"];

/// The event kind that carries a verdict, from the default event schema.
const KIND_REQUEST: &str = "request";
/// The event kind that records an effect that happened or may have happened, and
/// carries no verdict.
const KIND_RESPONSE: &str = "response";
/// The event kind that records a failed effect; history-only, inputs only.
const KIND_ERROR: &str = "error";

impl ActionIdentity {
    fn event_builder(&self, kind: &str) -> EventBuilder {
        match self {
            Self::Fixed { id } => Event::builder_for(FIXED_ACTION_NAMESPACE, id, kind),
            Self::McpTool { namespace, tool } => {
                Event::builder_for(&[namespace, "Action"], tool, kind)
            }
            Self::GrammarAction { namespace, action } => {
                let mut path: Vec<&str> = namespace.split("::").collect();
                path.push("Action");
                Event::builder_for(&path, action, kind)
            }
        }
    }
}

/// The field group every input value is written under, matching the schema's
/// `context: { input: … }` shape.
const GROUP_INPUT: &str = "input";
/// The field group an output value is written under, matching `context.output`.
const GROUP_OUTPUT: &str = "output";

/// Events between durable monitor snapshots.
const SNAPSHOT_INTERVAL: u64 = 10_000;

/// One loaded Dogwood policy authority over a single temporal history.
pub(crate) struct DogwoodEngine {
    engine: Mutex<DurableTemporalEngine>,
    request_scope: Arc<()>,
    rule_ids: HashMap<PolicyToken, RuleId>,
    request_schema: RequestSchema,
    /// Outcome events the history refused, recorded before the next decision.
    pending_outcomes: Mutex<Vec<EventBuilder>>,
    #[cfg(test)]
    fixed_clock: Option<Arc<AtomicI64>>,
}

/// The validated request gate and tool input/output types for one schema selection.
#[derive(Debug)]
pub(crate) struct RequestSchema {
    pub(super) http_paths: crate::http_path::HttpPathRules,
    cedar: cedar_policy::Schema,
    tool_actions: std::collections::HashSet<cedar_policy::EntityUid>,
    tool_inputs: Arc<crate::mcp_input::ToolInputs>,
    /// The locations a filesystem event reports.
    locations: Locations,
}

impl From<ActionSchema> for RequestSchema {
    fn from(schema: ActionSchema) -> Self {
        Self {
            http_paths: schema.http_paths,
            cedar: schema.cedar,
            tool_actions: schema.tool_actions,
            tool_inputs: Arc::new(schema.tool_inputs),
            locations: schema.locations,
        }
    }
}

impl RequestSchema {
    pub(crate) fn declares_tool_action(&self, action: &cedar_policy::EntityUid) -> bool {
        self.tool_actions.contains(action)
    }

    /// Retains the selected output schema and conformed input until the reply arrives.
    pub(crate) fn pending_tool_response(
        &self,
        request_id: RequestId,
        identity: ActionIdentity,
        input: Value,
    ) -> crate::PendingToolResponse {
        crate::PendingToolResponse {
            request_id,
            identity,
            input,
            output_schema: Arc::clone(&self.tool_inputs),
        }
    }
}

#[cfg(test)]
const NANOS_PER_SECOND: i64 = 1_000_000_000;

/// A test clock advanced explicitly by [`DogwoodEngine::advance_clock`].
#[cfg(test)]
struct FixedClock {
    now: Arc<AtomicI64>,
}

#[cfg(test)]
impl DurableClock for FixedClock {
    fn now_nanos(&self) -> i64 {
        self.now.load(Ordering::SeqCst)
    }
}

/// Preserve the engine's clock-refusal category until periodic flush decides whether to retry.
#[derive(Debug)]
enum SubmissionError {
    ClockSkew(String),
    Other(String),
}

impl SubmissionError {
    fn from_durable(error: DurableError) -> Self {
        match error {
            DurableError::Rejected(message) if is_clock_skew_refusal(&message) => {
                Self::ClockSkew(message)
            }
            error => Self::Other(error.to_string()),
        }
    }
}

impl std::fmt::Display for SubmissionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ClockSkew(message) | Self::Other(message) => f.write_str(message),
        }
    }
}

/// Dogwood 1.1.2 has no separate clock-error variant: both clock skew and exhausted timestamps
/// are `Rejected`. Recognize only its complete clock-skew diagnostic, including numeric bounds.
/// Other rejections and storage errors must remain observable failures.
fn is_clock_skew_refusal(message: &str) -> bool {
    let Some(rest) = message.strip_prefix("durable timestamp ") else {
        return false;
    };
    let Some((last, rest)) = rest.split_once(" is ") else {
        return false;
    };
    let Some((skew, rest)) = rest.split_once(" ns ahead of the current clock ") else {
        return false;
    };
    let Some((now, rest)) = rest.split_once(", exceeding the maximum allowed future skew of ")
    else {
        return false;
    };
    let Some(allowed) = rest
        .strip_suffix(" ns; refusing the operation rather than issuing future-dated timestamps")
    else {
        return false;
    };
    let (Ok(last), Ok(skew), Ok(now), Ok(allowed)) = (
        last.parse::<i64>(),
        skew.parse::<i128>(),
        now.parse::<i64>(),
        allowed.parse::<i128>(),
    ) else {
        return false;
    };
    allowed >= 0 && skew == i128::from(last) - i128::from(now) && skew > allowed
}

/// Records every kept outcome event before the history closes.
impl Drop for DogwoodEngine {
    fn drop(&mut self) {
        let mut pending = match self.pending_outcomes.get_mut() {
            Ok(pending) => std::mem::take(pending),
            Err(_) => {
                diagnostics::diag!(
                    P0301,
                    "pending outcome lock poisoned; kept outcomes are lost"
                );
                return;
            }
        };
        if let Err(error) = self.submit_pending(&mut pending) {
            diagnostics::diag!(
                P0301,
                "{} kept outcome(s) not recorded at shutdown: {error}",
                pending.len()
            );
        }
    }
}

/// The box's own event-kind contract (`schema/events.dwschema`): the
/// `request`/`response`/`error` convention shared with upstream `dogwood-language`
/// and AgentCore, the default macro library, and no providers.
///
/// The box owns its contract in `schema/events.dwschema` rather than inheriting
/// `ServiceSchema::defaults()`, which insulates it from upstream default-convention
/// drift.
///
/// It declares no pin. A pin scopes temporal history by a context value, and this
/// box's scope is structural: one box, one engine, one history. A rule never names
/// a pin value, so a shared multi-box engine may add one without changing any
/// authored policy. The runtime supplies `Box::Resource::"unused"` for every event.
const EVENTS_DWSCHEMA: &str = include_str!("../schema/events.dwschema");

/// Open durable history at `path`.
fn open_history(path: &Path, config: DurableConfig) -> Result<DurableTemporalEngine, DurableError> {
    let log = DurableLog::open(path).map_err(|error| DurableError::Log(error.to_string()))?;
    recover_history(log, path.to_path_buf(), config, SNAPSHOT_INTERVAL)
}

/// Recover durable history, and checkpoint when the replayed records reach `interval`.
fn recover_history(
    log: DurableLog,
    label: PathBuf,
    config: DurableConfig,
    interval: u64,
) -> Result<DurableTemporalEngine, DurableError> {
    check_history_generation(&log)?;
    let summarized = log
        .get_snapshot()
        .map_err(|error| DurableError::Log(error.to_string()))?
        .map_or(0, |snapshot| snapshot.up_to_offset);
    let replayed = log.next_offset().saturating_sub(summarized);
    let mut engine = DurableTemporalEngine::open_with_log_config(log, label, config)?;
    if replayed >= interval {
        let _ = engine.checkpoint();
    }
    Ok(engine)
}

/// Box-owned compatibility generation for saved policy and event history.
/// Bump only when recovery or policy/state identity changes make existing history
/// incompatible. A compatible Dogwood package upgrade does not change this value.
const HISTORY_GENERATION_KEY: &str = "box.dogwood.history-generation";
const HISTORY_GENERATION: &[u8] = b"1";
const SERVICE_SCHEMA_KEY: &str = "dogwood_server_service_schema";

/// Accept current history or mark a store that has no saved policy or activity.
fn check_history_generation(log: &DurableLog) -> Result<(), DurableError> {
    let log_error = |error: dogwood_local_engine::LogError| DurableError::Log(error.to_string());
    match log.get_meta(HISTORY_GENERATION_KEY).map_err(log_error)? {
        Some(generation) if generation == HISTORY_GENERATION => Ok(()),
        Some(_) => Err(DurableError::Log(
            "unsupported Box history format; stop Box and start with a new Box directory; earlier activity will not carry over".to_owned(),
        )),
        None => {
            if log.next_offset() != 0
                || log.base_offset() != 0
                || log.get_snapshot().map_err(log_error)?.is_some()
                || log.get_meta(SERVICE_SCHEMA_KEY).map_err(log_error)?.is_some()
            {
                return Err(DurableError::Log(
                    "existing history has no supported Box history format; stop Box and start with a new Box directory; earlier activity will not carry over".to_owned(),
                ));
            }
            log.commit(&[Write::Meta {
                key: HISTORY_GENERATION_KEY,
                value: HISTORY_GENERATION,
            }])
            .map_err(log_error)?;
            Ok(())
        }
    }
}

/// A path that names the open file itself, so no directory entry is resolved again.
fn opened_file_path(file: &File) -> PathBuf {
    PathBuf::from(format!("/dev/fd/{}", file.as_raw_fd()))
}

fn durable_config() -> DurableConfig {
    DurableConfig::new(SNAPSHOT_INTERVAL)
}

fn rule_ids(engine: &DurableTemporalEngine) -> HashMap<PolicyToken, RuleId> {
    engine
        .list()
        .into_iter()
        .enumerate()
        .map(|(index, entry)| (entry.token, RuleId::from_engine(format!("policy_{index}"))))
        .collect()
}

/// The embedded Dogwood event schema source.
pub fn event_schema_source() -> &'static str {
    EVENTS_DWSCHEMA
}

pub(crate) fn service_schema() -> Result<ServiceSchema, PolicyError> {
    ServiceSchema::builder()
        .event_schema_str(EVENTS_DWSCHEMA)
        .build()
        .map_err(|error| PolicyError::Schema(format!("dogwood event schema: {error}")))
}

impl DogwoodEngine {
    /// Open durable history and install authored sources against the shipped schema.
    #[cfg(test)]
    pub(crate) fn open(source: &str, history: &Path) -> Result<Self, PolicyError> {
        Self::open_with_mcp_schemas(source, &[], history, &Operator::unanchored())
            .map(|(engine, _)| engine)
    }

    /// Open durable history and install sources against canonical plus MCP schemas.
    #[cfg(test)]
    pub(crate) fn open_with_mcp_schemas(
        source: &str,
        mcp_schemas: &[String],
        history: &Path,
        operator: &Operator,
    ) -> Result<(Self, Vec<PolicyWarning>), PolicyError> {
        Self::open_with_schemas(source, &[], mcp_schemas, history, operator)
    }

    /// Open durable history and install sources against canonical, tool grammar, and MCP schemas.
    pub(crate) fn open_with_schemas(
        source: &str,
        grammar_schemas: &[String],
        mcp_schemas: &[String],
        history: &Path,
        operator: &Operator,
    ) -> Result<(Self, Vec<PolicyWarning>), PolicyError> {
        let effective_schema =
            composed_action_schema(operator.locations(), grammar_schemas, mcp_schemas)?;
        let (canonical_policies, effective_schema, warnings) =
            check_against(source, effective_schema, operator, true, &[])
                .map_err(Refused::into_error)?;
        let fragments: Vec<String> = grammar_schemas.iter().chain(mcp_schemas).cloned().collect();
        let mut engine = open_history(history, durable_config()).map_err(durable_history_error)?;
        reconcile_policy_set(
            &mut engine,
            &canonical_policies,
            &fragments,
            &effective_schema,
        )?;

        Ok((
            Self {
                rule_ids: rule_ids(&engine),
                engine: Mutex::new(engine),
                request_scope: Arc::new(()),
                request_schema: effective_schema.into(),
                pending_outcomes: Mutex::new(Vec::new()),
                #[cfg(test)]
                fixed_clock: None,
            },
            warnings,
        ))
    }

    /// Open durable history without changing its installed authority, serving the base schema for
    /// the operator's locations until a bundle commits.
    pub(crate) fn open_for_staging(
        history: &Path,
        operator: &Operator,
    ) -> Result<Self, PolicyStagingError> {
        let effective_schema = composed_action_schema(operator.locations(), &[], &[])?;
        let engine = open_history(history, durable_config())
            .map_err(|error| PolicyStagingError::Durable(error.to_string()))?;
        Self::from_staging_engine(engine, effective_schema.into())
    }

    pub(crate) fn open_for_staging_file(
        history: File,
        label: PathBuf,
        operator: &Operator,
    ) -> Result<Self, PolicyStagingError> {
        let effective_schema = composed_action_schema(operator.locations(), &[], &[])?;
        let log = DurableLog::open(opened_file_path(&history))
            .map_err(|error| PolicyStagingError::Durable(error.to_string()))?;
        drop(history);
        let engine = recover_history(log, label, durable_config(), SNAPSHOT_INTERVAL)
            .map_err(|error| PolicyStagingError::Durable(error.to_string()))?;
        Self::from_staging_engine(engine, effective_schema.into())
    }

    #[cfg(test)]
    pub(crate) fn open_for_staging_with_faults(
        history: &Path,
        faults: Arc<dogwood_local_engine::fault_injection::FaultInjector>,
    ) -> Result<Self, PolicyStagingError> {
        let effective_schema = composed_action_schema(&NO_LOCATIONS, &[], &[])?;
        let config = durable_config().with_fault_injector(faults);
        let engine = open_history(history, config)
            .map_err(|error| PolicyStagingError::Durable(error.to_string()))?;
        Self::from_staging_engine(engine, effective_schema.into())
    }

    fn from_staging_engine(
        engine: DurableTemporalEngine,
        request_schema: RequestSchema,
    ) -> Result<Self, PolicyStagingError> {
        if engine.has_policy() && engine.event_schema().as_deref() != Some(EVENTS_DWSCHEMA) {
            return Err(PolicyStagingError::Durable(
                "dogwood history uses a different event schema".to_string(),
            ));
        }

        Ok(Self {
            rule_ids: rule_ids(&engine),
            engine: Mutex::new(engine),
            request_scope: Arc::new(()),
            request_schema,
            pending_outcomes: Mutex::new(Vec::new()),
            #[cfg(test)]
            fixed_clock: None,
        })
    }

    pub(crate) fn declares_tool_action(&self, action: &cedar_policy::EntityUid) -> bool {
        self.request_schema.declares_tool_action(action)
    }

    pub(crate) fn request_schema(&self) -> &RequestSchema {
        &self.request_schema
    }

    /// Retain the request's schema until its reply arrives, even if another source is selected.
    #[cfg(test)]
    pub(crate) fn pending_tool_response(
        &self,
        request_id: RequestId,
        identity: ActionIdentity,
        input: Value,
    ) -> crate::PendingToolResponse {
        self.request_schema
            .pending_tool_response(request_id, identity, input)
    }

    /// Record the `::response` of one per-tool `tools/call`, with its request's `input` and `output.reply`.
    pub(crate) fn observe_tool_response(
        &self,
        response: crate::PendingToolResponse,
        reply: crate::McpReply,
        structured: Option<&serde_json::Value>,
    ) -> Result<(), PolicyError> {
        let crate::PendingToolResponse {
            request_id,
            identity,
            input,
            output_schema,
        } = response;
        self.verify_request_id(&request_id)?;
        let mut output = vec![(attr::REPLY, Value::String(reply.eid().to_string()))];
        // Only a result carries the tool's declared output; an error result's content is not it.
        if reply == crate::McpReply::Result
            && let Some(structured) = structured
            && let Some(projected) = identity
                .cedar_uid()
                .ok()
                .and_then(|action| output_schema.project_output(&action, structured))
        {
            output.push((attr::STRUCTURED, json_value(&projected)));
        }
        self.record_outcome(with_request_id(
            with_output_fields(
                with_input(identity.event_builder(KIND_RESPONSE), input),
                output,
            ),
            &request_id,
        ))
    }

    /// A tool call's arguments with each union member placed in its declared `typeChoice` record.
    fn conformed_arguments(
        request_schema: &RequestSchema,
        request: ActionRequest<'_>,
        identity: &ActionIdentity,
    ) -> Result<Option<serde_json::Value>, PolicyError> {
        let ActionRequest::Request(Request::McpCall {
            arguments: Some(arguments),
            ..
        }) = request
        else {
            return Ok(None);
        };
        request_schema
            .tool_inputs
            .conform(&identity.cedar_uid()?, arguments)
    }

    /// Parse, lower, and strict-validate sources against canonical plus MCP schemas.
    pub(crate) fn validate_with_mcp_schemas(
        source: &str,
        mcp_schemas: &[String],
        operator: &Operator,
    ) -> Result<Vec<PolicyWarning>, PolicyError> {
        validate_and_expand(source, mcp_schemas, operator).map(|(_, _, warnings)| warnings)
    }

    /// Install a validated staged bundle and its request schema.
    pub(crate) fn commit_staged(
        &mut self,
        canonical_policies: &[String],
        effective_schema: ActionSchema,
    ) -> Result<(), DurableError> {
        let installed = effective_schema.source.clone();
        self.commit_staged_under(canonical_policies, &installed, effective_schema)
    }

    /// Install a staged bundle under `installed_schema` and serve requests from `request_schema`.
    pub(crate) fn commit_staged_under(
        &mut self,
        canonical_policies: &[String],
        installed_schema: &str,
        request_schema: ActionSchema,
    ) -> Result<(), DurableError> {
        let mut engine = self
            .engine
            .lock()
            .map_err(|_| DurableError::Log("dogwood durable engine lock poisoned".to_string()))?;
        reconcile_staged_policy_set(&mut engine, canonical_policies, installed_schema)?;
        self.rule_ids = rule_ids(&engine);
        drop(engine);
        self.request_schema = request_schema.into();
        Ok(())
    }

    /// The canonical statement of each stored rule.
    pub(crate) fn stored_statements(&self) -> Vec<String> {
        self.engine
            .lock()
            .map(|engine| {
                engine
                    .list()
                    .into_iter()
                    .map(|entry| entry.statement)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Each MCP server namespace the stored action schema declares beyond `base`, with its fragment.
    pub(crate) fn stored_mcp_schemas(&self, base: &str) -> Vec<(String, String)> {
        self.engine
            .lock()
            .ok()
            .and_then(|engine| engine.action_schema())
            .map(|schema| crate::mcp_schema::mcp_schemas_in(&schema, base))
            .unwrap_or_default()
    }

    /// Open with a fault injector on the durable log, for tests that pause the store.
    #[cfg(test)]
    pub(crate) fn open_with_faults(
        source: &str,
        history: &Path,
        faults: Arc<dogwood_local_engine::fault_injection::FaultInjector>,
    ) -> Result<Self, PolicyError> {
        let (canonical_policies, effective_schema, _) =
            validate_and_expand(source, &[], &Operator::unanchored())?;
        let config = durable_config().with_fault_injector(faults);
        let mut engine = open_history(history, config).map_err(durable_history_error)?;
        reconcile_policy_set(&mut engine, &canonical_policies, &[], &effective_schema)?;

        Ok(Self {
            rule_ids: rule_ids(&engine),
            engine: Mutex::new(engine),
            request_scope: Arc::new(()),
            request_schema: effective_schema.into(),
            pending_outcomes: Mutex::new(Vec::new()),
            fixed_clock: None,
        })
    }

    /// Open with a driven clock, for tests that need to cross a window boundary.
    #[cfg(test)]
    pub(crate) fn open_with_test_clock(
        source: &str,
        history: &Path,
        start_secs: i64,
    ) -> Result<Self, PolicyError> {
        Self::open_with_test_clock_and_mcp(source, &[], history, start_secs)
    }

    /// [`Self::open_with_test_clock`] with MCP tool schemas composed in.
    #[cfg(test)]
    pub(crate) fn open_with_test_clock_and_mcp(
        source: &str,
        mcp_schemas: &[String],
        history: &Path,
        start_secs: i64,
    ) -> Result<Self, PolicyError> {
        Self::open_with_test_clock_under(
            source,
            mcp_schemas,
            &Operator::unanchored(),
            history,
            start_secs,
        )
    }

    /// [`Self::open_with_test_clock_and_mcp`] for `operator`.
    #[cfg(test)]
    pub(crate) fn open_with_test_clock_under(
        source: &str,
        mcp_schemas: &[String],
        operator: &Operator,
        history: &Path,
        start_secs: i64,
    ) -> Result<Self, PolicyError> {
        let (canonical_policies, effective_schema, _) =
            validate_and_expand(source, mcp_schemas, operator)?;
        let now = Arc::new(AtomicI64::new(start_secs.saturating_mul(NANOS_PER_SECOND)));
        let config = durable_config().with_clock(Box::new(FixedClock {
            now: Arc::clone(&now),
        }));
        let mut engine = open_history(history, config).map_err(durable_history_error)?;
        reconcile_policy_set(
            &mut engine,
            &canonical_policies,
            mcp_schemas,
            &effective_schema,
        )?;

        Ok(Self {
            rule_ids: rule_ids(&engine),
            engine: Mutex::new(engine),
            request_scope: Arc::new(()),
            request_schema: effective_schema.into(),
            pending_outcomes: Mutex::new(Vec::new()),
            fixed_clock: Some(now),
        })
    }

    /// Advance the driven clock by `seconds`.
    #[cfg(test)]
    pub(crate) fn advance_clock(&self, seconds: i64) {
        self.fixed_clock
            .as_ref()
            .expect("advance_clock requires a test clock")
            .fetch_add(seconds.saturating_mul(NANOS_PER_SECOND), Ordering::SeqCst);
    }

    #[cfg(test)]
    pub(crate) fn poison_scope_for_test(&self) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = self.engine.lock().expect("scope is not yet poisoned");
            panic!("simulated Dogwood scope panic");
        }));
    }

    /// Decide one request at the current point in history.
    pub(crate) fn decide(
        &self,
        governed: &GovernedBox,
        principal: &Principal,
        request: ActionRequest<'_>,
    ) -> (Decision, Option<RequestId>) {
        let (decision, request_id, _) = self.decide_recording(governed, principal, request);
        (decision, request_id)
    }

    /// Decide one request, and return the `input` its `::request` recorded when that is a tool call's arguments.
    pub(crate) fn decide_recording(
        &self,
        governed: &GovernedBox,
        principal: &Principal,
        request: ActionRequest<'_>,
    ) -> (Decision, Option<RequestId>, Option<Value>) {
        self.decide_recording_with_schema(governed, principal, request, &self.request_schema)
    }

    /// Records and decides through a selected request gate without changing the installed policy.
    pub(crate) fn decide_recording_with_schema(
        &self,
        governed: &GovernedBox,
        principal: &Principal,
        request: ActionRequest<'_>,
        request_schema: &RequestSchema,
    ) -> (Decision, Option<RequestId>, Option<Value>) {
        let recorded = match self.pending_outcomes.lock() {
            Ok(mut pending) => self.submit_pending(&mut pending),
            Err(_) => Err("pending outcome lock poisoned".to_string()),
        };
        if let Err(error) = recorded {
            diagnostics::diag!(
                P0202,
                "an earlier outcome is not recorded yet: {error}; denying"
            );
            return (Decision::internal_fault(), None, None);
        }
        let identity = request.identity();
        let conformed_arguments =
            match Self::conformed_arguments(request_schema, request, &identity) {
                Ok(arguments) => arguments,
                Err(error) => {
                    diagnostics::diag!(P0202, "{error}; denying");
                    return (Decision::internal_fault(), None, None);
                }
            };
        let conformed = conformed_arguments
            .as_ref()
            .and_then(|arguments| with_arguments(request, arguments));
        let request = conformed.as_ref().map_or(request, ActionRequest::Request);
        // Validate the (principal, action, context) tuple against the shipped schema
        // BEFORE deciding.
        //
        // This is load-bearing, and its absence was a real fail-open caught by
        // `tests/engine_differential.rs`: the schema declares `fs:*` and `shell:exec`
        // for the one `Agent` principal, so an out-of-vocabulary request attempting an
        // `fs:*` action is
        // not a request the vocabulary permits. Without this gate a catch-all
        // `permit(principal, action, resource)` matched it and ALLOWED — 32 verdicts
        // where the stateless engine denied. Dogwood's own lowering validates the
        // *policy* against the schema but not the *request*, so the check belongs here.
        //
        // The schema is the single source of truth for both engines, which is why this
        // builds each request through a schema-bound gate rather than restating the
        // principal/action pairings.
        let gate = match request {
            ActionRequest::Request(request) => crate::schema::to_cedar_request(
                principal,
                request,
                &identity,
                &request_schema.cedar,
                &request_schema.locations,
            )
            .map(|_| ()),
            ActionRequest::Grammar(request) => crate::schema::to_cedar_input_request(
                principal,
                &identity,
                request.input(),
                &request_schema.cedar,
            )
            .map(|_| ()),
        };
        if let Err(error) = gate {
            diagnostics::diag!(P0202, "{error}; denying");
            return (Decision::internal_fault(), None, None);
        }
        let fs_locations = match request {
            ActionRequest::Request(Request::Fs { path, .. }) => {
                Some(location_value(&request_schema.locations, &path.reported()))
            }
            _ => None,
        };
        // A tool call's `input` is built once, so its `::request` and `::response` carry one value.
        let tool_input = match request {
            ActionRequest::Request(Request::McpCall {
                arguments: Some(arguments),
                ..
            }) => Some(json_value(arguments)),
            _ => None,
        };
        let event = |offset| {
            with_request_id(
                match (request, &tool_input) {
                    (ActionRequest::Request(_), Some(input)) => {
                        with_input(identity.event_builder(KIND_REQUEST), input.clone())
                    }
                    (ActionRequest::Request(request), None) => request_event(
                        governed,
                        principal,
                        request,
                        &identity,
                        fs_locations.clone(),
                    ),
                    (ActionRequest::Grammar(request), _) => with_input(
                        identity.event_builder(KIND_REQUEST),
                        entity_json_value(request.input()),
                    ),
                },
                &RequestId::new(&self.request_scope, offset),
            )
        };
        match self.submit(event) {
            Ok((Some(decision), offset)) => (
                decision,
                Some(RequestId::new(&self.request_scope, offset)),
                tool_input,
            ),
            // A decision-kind event that produced no response is not a permit,
            // but the confirmed append still identifies the recorded request.
            Ok((None, offset)) => (
                Decision::internal_fault(),
                Some(RequestId::new(&self.request_scope, offset)),
                tool_input,
            ),
            Err(error) => {
                diagnostics::diag!(P0202, "{error}; denying");
                (Decision::internal_fault(), None, None)
            }
        }
    }

    /// Submit one completed effect as history.
    pub(crate) fn observe_outcome(
        &self,
        governed: &GovernedBox,
        principal: &Principal,
        request_id: &RequestId,
        outcome: &Outcome<'_>,
    ) -> Result<(), PolicyError> {
        self.verify_request_id(request_id)?;
        let locations = match outcome {
            Outcome::Fs { path, .. } => Some(location_value(
                &self.request_schema.locations,
                &path.to_string_lossy(),
            )),
            _ => None,
        };
        self.record_outcome(with_request_id(
            outcome_event(governed, principal, outcome, locations),
            request_id,
        ))
    }

    /// Submit the `::response` of one completed action whose `input` is the JSON record `input`.
    #[cfg_attr(
        not(any(test, feature = "shell-adapter")),
        expect(
            dead_code,
            reason = "only the shell adapter records a grammar response"
        )
    )]
    pub(crate) fn observe_response(
        &self,
        identity: &ActionIdentity,
        input: &serde_json::Value,
        request_id: &RequestId,
        status: i32,
    ) -> Result<(), PolicyError> {
        self.verify_request_id(request_id)?;
        let builder = with_input(
            identity.event_builder(KIND_RESPONSE),
            entity_json_value(input),
        );
        self.record_outcome(with_request_id(
            with_output_fields(builder, vec![(attr::STATUS, Value::Int(i64::from(status)))]),
            request_id,
        ))
    }

    /// Submit one outcome event after every kept one, and keep it when the history refuses it.
    fn record_outcome(&self, event: EventBuilder) -> Result<(), PolicyError> {
        let mut pending = self
            .pending_outcomes
            .lock()
            .map_err(|_| PolicyError::Evaluation("pending outcome lock poisoned".to_string()))?;
        pending.push(event);
        self.submit_pending(&mut pending)
            .map_err(PolicyError::OutcomeKept)
    }

    /// Submit the refused outcome events in order, and stop at the first the history still refuses.
    fn submit_pending(&self, pending: &mut Vec<EventBuilder>) -> Result<(), String> {
        self.submit_pending_classified(pending)
            .map_err(|error| error.to_string())
    }

    fn submit_pending_classified(
        &self,
        pending: &mut Vec<EventBuilder>,
    ) -> Result<(), SubmissionError> {
        while let Some(event) = pending.first() {
            let event = event.clone();
            self.submit_classified(|_| event)?;
            pending.remove(0);
        }
        Ok(())
    }

    fn verify_request_id(&self, request_id: &RequestId) -> Result<(), PolicyError> {
        if request_id.belongs_to(&self.request_scope) {
            Ok(())
        } else {
            Err(PolicyError::Evaluation(
                "request identifier belongs to a different opened policy history".to_string(),
            ))
        }
    }

    pub(crate) fn set_periodic_history(
        &self,
        max_events: u32,
        max_interval: Duration,
    ) -> Result<(), PolicyError> {
        self.engine
            .lock()
            .map_err(|_| {
                PolicyError::Evaluation("dogwood durable engine lock poisoned".to_string())
            })?
            .set_durability(dogwood_local_engine::Durability::Periodic {
                max_events,
                max_interval,
            })
            .map_err(|error| PolicyError::Evaluation(error.to_string()))
    }

    pub(crate) fn flush_history(&self) -> Result<(), PolicyError> {
        self.flush_history_mode(false)
    }

    pub(crate) fn flush_history_for_timer(&self) -> Result<(), PolicyError> {
        self.flush_history_mode(true)
    }

    fn flush_history_mode(&self, retry_clock: bool) -> Result<(), PolicyError> {
        let mut pending = self
            .pending_outcomes
            .lock()
            .map_err(|_| PolicyError::Evaluation("pending outcome lock poisoned".to_string()))?;
        let submitted = self.submit_pending_classified(&mut pending);
        // A refused outcome must not prevent earlier accepted events from becoming durable.
        // Resubmit before flushing so a successful final call also persists newly accepted outcomes.
        self.engine
            .lock()
            .map_err(|_| {
                PolicyError::Evaluation("dogwood durable engine lock poisoned".to_string())
            })?
            .flush()
            .map_err(|error| PolicyError::Evaluation(error.to_string()))?;
        match submitted {
            Ok(()) => Ok(()),
            Err(SubmissionError::ClockSkew(_)) if retry_clock => Ok(()),
            Err(error) => Err(PolicyError::OutcomeKept(error.to_string())),
        }
    }

    /// Feed one event through the durable engine under the scope lock.
    fn submit(
        &self,
        build: impl FnOnce(u64) -> EventBuilder,
    ) -> Result<(Option<Decision>, u64), String> {
        self.submit_classified(build)
            .map_err(|error| error.to_string())
    }

    fn submit_classified(
        &self,
        build: impl FnOnce(u64) -> EventBuilder,
    ) -> Result<(Option<Decision>, u64), SubmissionError> {
        let mut engine = self.engine.lock().map_err(|_| {
            SubmissionError::Other("dogwood durable engine lock poisoned".to_string())
        })?;
        #[cfg(all(target_os = "linux", box_native_test_faults))]
        if std::thread::current().name() == Some("linux-native-policy")
            && std::env::var("BOX_NATIVE_TEST_FAULT").as_deref() == Ok("policy-lock")
        {
            #[allow(
                clippy::print_stderr,
                reason = "a test-harness protocol line, not a message"
            )]
            {
                eprintln!("NATIVE_TEST_FAULT=policy-lock");
            }
            loop {
                std::thread::park();
            }
        }
        let offset = engine.log_offset();
        offset.checked_add(1).ok_or_else(|| {
            SubmissionError::Other("dogwood history offset exhausted".to_string())
        })?;
        let submitted = engine
            .submit(build(offset))
            .map_err(SubmissionError::from_durable)?;

        let DurableOutcome::Decision(response) = submitted.outcome else {
            return Ok((None, offset));
        };

        let attribution = response
            .diagnostics()
            .reason()
            .map(|reference| {
                let rule = self
                    .rule_ids
                    .get(&reference.token)
                    .cloned()
                    .ok_or_else(|| "dogwood determining policy is not installed".to_string())?;
                Ok(PolicyAttribution {
                    token: reference.token.to_string(),
                    rule,
                    annotation_id: reference.annotation_id().map(str::to_owned),
                    description: reference.description().map(str::to_owned),
                })
            })
            .collect::<Result<Vec<_>, String>>();
        let attribution = match attribution {
            Ok(attribution) => attribution,
            Err(error) => {
                diagnostics::diag!(P0202, "{error}; denying");
                return Ok((Some(Decision::internal_fault()), offset));
            }
        };

        let mut errors = response.diagnostics().errors().peekable();
        if errors.peek().is_some() {
            let joined = errors.collect::<Vec<_>>().join("; ");
            diagnostics::diag!(P0201, "dogwood evaluation failed: {joined}; denying");
            return Ok((
                Some(Decision::Deny {
                    reason: DenyReason::InternalFault,
                    rule: RuleId::default_deny(),
                    attribution,
                    resource: String::new(),
                }),
                offset,
            ));
        }

        let rule = attribution
            .first()
            .map(|attribution| attribution.rule.clone())
            .unwrap_or_else(RuleId::default_deny);

        Ok((
            Some(match response.decision() {
                DogwoodDecision::Allow => Decision::Allow {
                    rule,
                    attribution,
                    resource: String::new(),
                    would_deny: None,
                },
                DogwoodDecision::Deny => {
                    let reason = if attribution.is_empty() {
                        DenyReason::NoMatch
                    } else {
                        DenyReason::Forbidden
                    };
                    Decision::Deny {
                        reason,
                        rule,
                        attribution,
                        resource: String::new(),
                    }
                }
            }),
            offset,
        ))
    }

    #[cfg(test)]
    fn log_offset(&self) -> u64 {
        self.engine
            .lock()
            .expect("durable engine lock")
            .log_offset()
    }
}

/// One macro-expanded rule, and the per-tool actions its head names.
#[derive(Debug, Clone)]
pub(crate) struct ExpandedPolicy {
    pub(crate) source: String,
    /// The `(namespace, tool)` pairs the head names, read from the parsed scope.
    pub(crate) head_tools: BTreeSet<(String, String)>,
    /// Whether the head names actions and every one is a per-tool MCP action.
    pub(crate) decides_only_tools: bool,
}

/// Parse and macro-expand a source bundle without an action schema.
pub(crate) fn parse_policy_source(source: &str) -> Result<Vec<String>, PolicyError> {
    expand_policy_source(source)
        .map(|expanded| expanded.into_iter().map(|policy| policy.source).collect())
        .map_err(Refused::into_error)
}

/// Parse and macro-expand a source bundle, keeping each rule's decoded head actions and the
/// findings of a refusal.
pub(crate) fn expand_policy_source(source: &str) -> Result<Vec<ExpandedPolicy>, Refused> {
    let service = service_schema()?;
    let parsed = dogwood_language::ParsedPolicySet::parse(source, &service)
        .map_err(|error| parse_refused(source, &error, true))?;
    // Lowering keeps only the last value of a repeated annotation, and the refusals below name
    // a rule by its first `@id`, so this pass runs first.
    refuse_repeated_annotations(&parsed, &[])?;
    refuse_providers(&parsed, &[])?;
    refuse_unknown_annotations(&parsed, &[])?;
    refuse_unrecorded_mcp_errors(&parsed, &[])?;
    refuse_unrecorded_connect_errors(&parsed, &[])?;
    refuse_unknown_mcp_replies(&parsed, &[])?;
    refuse_inert_request_paths(&parsed, &[])?;
    Ok(parsed
        .policies()
        .map(|policy| ExpandedPolicy {
            source: policy.expanded_source(),
            head_tools: head_tools(&policy.scope()),
            decides_only_tools: decides_only_tools(&policy.scope()),
        })
        .collect())
}

/// The per-tool actions a parsed head names.
fn head_tools(scope: &dogwood_language::PolicyScope) -> BTreeSet<(String, String)> {
    let actions: &[cedar_policy::EntityUid] = match scope.action() {
        dogwood_language::ActionConstraint::Any => &[],
        dogwood_language::ActionConstraint::Eq(action) => std::slice::from_ref(action),
        dogwood_language::ActionConstraint::In(actions) => actions.as_slice(),
    };
    actions.iter().filter_map(mcp_tool_action).collect()
}

/// Whether a parsed head names actions and every one is a per-tool MCP action.
fn decides_only_tools(scope: &dogwood_language::PolicyScope) -> bool {
    match scope.action() {
        dogwood_language::ActionConstraint::Any => false,
        dogwood_language::ActionConstraint::Eq(action) => mcp_tool_action(action).is_some(),
        dogwood_language::ActionConstraint::In(actions) => {
            !actions.is_empty()
                && actions
                    .iter()
                    .all(|action| mcp_tool_action(action).is_some())
        }
    }
}

/// Parse and macro-expand a source bundle, and run each check on a read of `context.input` that
/// needs no MCP action schema.
pub(crate) fn validate_staged_source(source: &str) -> Result<(), PolicyError> {
    let expanded = parse_policy_source(source)?;
    refuse_input_reads_before_discovery(&expanded, &NO_LOCATIONS).map_err(Refused::into_error)
}

/// The conditions of one macro-expanded rule, as the engine's own parsed tree rather than its
/// rendered text, with each `temporal { … }` expression replaced by `true`. Empty when the rule
/// cannot lower without an MCP action schema, which is the case for a rule that names a typed
/// action outside a history clause. An `unless` condition arrives as a negated `when`, which is
/// how Cedar states it.
pub(crate) fn rule_conditions(expanded: &str, locations: &Locations) -> Vec<serde_json::Value> {
    let Ok(policy_schema) = base_schema(locations)
        .map_err(drop)
        .and_then(|source| PolicySchema::from_cedarschema_str(&source).map_err(drop))
    else {
        return Vec::new();
    };
    let Ok(service) = service_schema() else {
        return Vec::new();
    };
    let Ok(parsed) =
        dogwood_language::ParsedPolicySet::parse(&without_temporal(expanded), &service)
    else {
        return Vec::new();
    };
    let Ok(lowered) = lower(&parsed, &policy_schema) else {
        return Vec::new();
    };
    lowered
        .as_cedar()
        .policies()
        .filter_map(|policy| policy.to_json().ok())
        .filter_map(|json| json.get("conditions")?.as_array().cloned())
        .flatten()
        .filter_map(|condition| condition.get("body").cloned())
        .collect()
}

/// Refuse a macro-expanded rule that names the removed `ip` attribute, reads `context.input`
/// without one action family, or lists actions of more than one action type, before an MCP action
/// schema stages.
///
/// Each rule is judged on its own. A rule that does not parse or lower yet, such as one that waits
/// for a tool schema, must not hide another rule's refusal. A rule whose own condition does not
/// lower still has its action list judged, because the list needs only the head, and a rule whose
/// head cannot be read is refused.
pub(crate) fn refuse_input_reads_before_discovery(
    expanded: &[String],
    locations: &Locations,
) -> Result<(), Refused> {
    let policy_schema = PolicySchema::from_cedarschema_str(&base_schema(locations)?)
        .map_err(|error| PolicyError::Schema(format!("dogwood action schema: {error}")))?;
    let service = service_schema()?;
    let lower_alone = |text: &str| {
        dogwood_language::ParsedPolicySet::parse(text, &service)
            .ok()
            .and_then(|parsed| lower(&parsed, &policy_schema).ok())
    };
    let together = LoweredTogether::of(expanded, &service, &policy_schema);
    for (ordinal, rule) in expanded.iter().enumerate() {
        if let Some((together, policies)) = together
            .as_ref()
            .and_then(|together| Some((together, together.policies.get(&ordinal)?)))
        {
            let rule_of = |cedar_policy_id: &str| {
                rule_ref(&together.lowered, cedar_policy_id, &together.positions)
            };
            refuse_before_discovery(policies, &rule_of)?;
            continue;
        }
        let positions = [ordinal];
        let Some(lowered) = lower_alone(&without_temporal(rule)) else {
            // A rule whose head cannot be read is refused, not skipped: its action list could
            // hide a mixed list that would otherwise load and be dropped.
            let head = rule_head(rule)
                .and_then(|head| lower_alone(&head))
                .ok_or_else(|| {
                    PolicyError::Schema(format!(
                        "rule {} cannot be inspected at load: its action list could not be read",
                        ordinal + 1
                    ))
                })?;
            let rule_of = |id: &str| rule_ref(&head, id, &positions);
            crate::spelling::refuse_mixed_action_namespaces(head.as_cedar(), &rule_of)?;
            continue;
        };
        let rule_of = |cedar_policy_id: &str| rule_ref(&lowered, cedar_policy_id, &positions);
        refuse_before_discovery(lowered.as_cedar(), &rule_of)?;
    }
    Ok(())
}

/// Run every refusal one lowered rule faces before discovery, so a shared and a lone lowering
/// cannot drift apart.
fn refuse_before_discovery(
    policies: &cedar_policy::PolicySet,
    rule_of: &dyn Fn(&str) -> Option<RuleRef>,
) -> Result<(), Refused> {
    crate::spelling::refuse_removed_address_attribute(policies, rule_of)?;
    crate::spelling::refuse_input_across_families(policies, rule_of)?;
    crate::spelling::refuse_mixed_action_namespaces(policies, rule_of)
}

/// The single-rule statements of a bundle that name only Box actions, lowered against one
/// derivation of the action schema instead of one each.
struct LoweredTogether {
    lowered: LoweredPolicySet,
    /// The authored position of each rule in `lowered`, by its index there.
    positions: Vec<usize>,
    /// Each rule's own Cedar policies by authored position, in the order its lowering gives them.
    policies: BTreeMap<usize, cedar_policy::PolicySet>,
}

impl LoweredTogether {
    /// Lower the qualifying rules together, or `None` so the caller lowers each rule alone.
    fn of(
        expanded: &[String],
        service: &ServiceSchema,
        policy_schema: &PolicySchema,
    ) -> Option<Self> {
        let parsed: Vec<(usize, dogwood_language::ParsedPolicySet)> = expanded
            .iter()
            .enumerate()
            .filter_map(|(ordinal, rule)| {
                let parsed =
                    dogwood_language::ParsedPolicySet::parse(&without_temporal(rule), service)
                        .ok()?;
                let mut policies = parsed.policies();
                let only = policies.next()?;
                if policies.next().is_some() || !names_only_box_actions(&only.scope()) {
                    return None;
                }
                drop(policies);
                Some((ordinal, parsed))
            })
            .collect();
        if parsed.is_empty() {
            return None;
        }
        let entries = parsed
            .iter()
            .map(|(ordinal, parsed)| Some((parsed, format!("rule{ordinal}").parse().ok()?)))
            .collect::<Option<Vec<_>>>()?;
        let lowered = lower_many(&entries, policy_schema).ok()?;
        let positions: Vec<usize> = parsed.iter().map(|(ordinal, _)| *ordinal).collect();
        let mut policies: BTreeMap<usize, cedar_policy::PolicySet> = BTreeMap::new();
        for policy in lowered.as_cedar().policies() {
            let rule = lowered.rule_ref(policy.id().as_ref())?;
            policies
                .entry(*positions.get(rule.rule_index)?)
                .or_default()
                .add(policy.clone())
                .ok()?;
        }
        Some(Self {
            lowered,
            positions,
            policies,
        })
    }
}

/// Whether a rule's action scope names only `Box::Action` actions, so it lowers before any tool
/// schema stages.
fn names_only_box_actions(scope: &dogwood_language::PolicyScope) -> bool {
    let is_box =
        |action: &cedar_policy::EntityUid| action.type_name().to_string() == FIXED_ACTION_TYPE;
    match scope.action() {
        dogwood_language::ActionConstraint::Any => true,
        dogwood_language::ActionConstraint::Eq(action) => is_box(action),
        dogwood_language::ActionConstraint::In(actions) => actions.iter().all(is_box),
    }
}

/// Lower `parsed` against `policy_schema`, which Dogwood parses again on each call.
fn lower(
    parsed: &dogwood_language::ParsedPolicySet,
    policy_schema: &PolicySchema,
) -> Result<LoweredPolicySet, dogwood_language::Error> {
    #[cfg(test)]
    crate::schema::schema_parses::count_lowering();
    parsed.lower(policy_schema)
}

/// Lower each of `entries` against one derivation of `policy_schema`.
fn lower_many(
    entries: &[(
        &dogwood_language::ParsedPolicySet,
        dogwood_language::Distincter,
    )],
    policy_schema: &PolicySchema,
) -> Result<LoweredPolicySet, dogwood_language::Error> {
    #[cfg(test)]
    crate::schema::schema_parses::count_lowering();
    dogwood_language::lower_many(entries, policy_schema)
}

/// A rule cut after its head, `forbid(principal, action, resource)`, with its annotations kept and
/// every `when`, `unless` and `temporal` body dropped. `None` when the text holds no head.
fn rule_head(rendered: &str) -> Option<String> {
    let bytes = rendered.as_bytes();
    let mut index = 0;
    let mut open = None;
    while index < bytes.len() {
        if bytes[index] == b'"' {
            index = string_end(bytes, index);
            continue;
        }
        let word_start = index == 0
            || !(bytes[index - 1].is_ascii_alphanumeric()
                || bytes[index - 1] == b'_'
                || bytes[index - 1] == b'@');
        if word_start {
            for effect in ["forbid", "permit"] {
                if rendered[index..].starts_with(effect) {
                    let after = index + effect.len();
                    let paren = after
                        + rendered[after..]
                            .bytes()
                            .take_while(u8::is_ascii_whitespace)
                            .count();
                    if bytes.get(paren) == Some(&b'(') {
                        open = Some(paren);
                    }
                }
            }
            if open.is_some() {
                break;
            }
        }
        index += 1;
    }
    let open = open?;
    let mut depth = 0usize;
    let mut index = open;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => {
                index = string_end(bytes, index);
                continue;
            }
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(format!("{};", &rendered[..=index]));
                }
            }
            _ => {}
        }
        index += 1;
    }
    None
}

/// A rendered rule with each `temporal { … }` expression replaced by `true`.
fn without_temporal(rendered: &str) -> String {
    without_temporal_as(rendered, "true")
}

/// `rendered` with each `temporal { ... }` block replaced by the Cedar literal `literal`.
fn without_temporal_as(rendered: &str, literal: &str) -> String {
    const KEYWORD: &str = "temporal";
    let bytes = rendered.as_bytes();
    let mut out = String::with_capacity(rendered.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'"' {
            let end = string_end(bytes, index);
            out.push_str(&rendered[index..end]);
            index = end;
            continue;
        }
        let starts_word = index == 0
            || !(bytes[index - 1].is_ascii_alphanumeric()
                || bytes[index - 1] == b'_'
                || bytes[index - 1] == b'.');
        if starts_word && rendered[index..].starts_with(KEYWORD) {
            let after = index + KEYWORD.len();
            let open = after
                + rendered[after..]
                    .bytes()
                    .take_while(u8::is_ascii_whitespace)
                    .count();
            if bytes.get(open) == Some(&b'{')
                && let Some(close) = block_end(bytes, open)
            {
                out.push_str(literal);
                index = close;
                continue;
            }
        }
        let character = rendered[index..].chars().next().unwrap_or_default();
        out.push(character);
        index += character.len_utf8().max(1);
    }
    out
}

/// The byte after the string literal that opens at `start`.
fn string_end(bytes: &[u8], start: usize) -> usize {
    let mut index = start + 1;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index += 2,
            b'"' => return index + 1,
            _ => index += 1,
        }
    }
    bytes.len()
}

/// The byte after the `}` that closes the block that opens at `open`.
fn block_end(bytes: &[u8], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut index = open;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => {
                index = string_end(bytes, index);
                continue;
            }
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(index + 1);
                }
            }
            _ => {}
        }
        index += 1;
    }
    None
}

/// Strict-validate canonical policy statements against an ordered schema set.
///
/// `positions` holds the authored index of each statement, and an empty slice means the statements
/// are the authored rules in order.
pub(crate) fn validate_canonical_policy_set(
    canonical_policies: &[String],
    grammar_schemas: &[String],
    mcp_schemas: &[String],
    operator: &Operator,
    positions: &[usize],
) -> Result<(ActionSchema, Vec<PolicyWarning>), PolicyError> {
    check_canonical_policy_set(
        canonical_policies,
        grammar_schemas,
        mcp_schemas,
        operator,
        positions,
    )
    .map_err(Refused::into_error)
}

/// Strict-validate canonical policy statements, keeping the findings of a refusal.
pub(crate) fn check_canonical_policy_set(
    canonical_policies: &[String],
    grammar_schemas: &[String],
    mcp_schemas: &[String],
    operator: &Operator,
    positions: &[usize],
) -> Result<(ActionSchema, Vec<PolicyWarning>), Refused> {
    let source = canonical_policies.join("\n");
    check_and_expand(
        &source,
        grammar_schemas,
        mcp_schemas,
        operator,
        false,
        positions,
    )
    .map(|(_, schema, warnings)| (schema, warnings))
}

/// Strict-validate authored `source` against the canonical, tool grammar, and MCP schemas.
pub(crate) fn validate_with_schemas(
    source: &str,
    grammar_schemas: &[String],
    mcp_schemas: &[String],
    operator: &Operator,
) -> Result<Vec<PolicyWarning>, PolicyError> {
    check_and_expand(source, grammar_schemas, mcp_schemas, operator, true, &[])
        .map(|(_, _, warnings)| warnings)
        .map_err(Refused::into_error)
}

/// Parse and validate a bundle before the durable engine installs it.
fn validate_and_expand(
    source: &str,
    mcp_schemas: &[String],
    operator: &Operator,
) -> Result<(Vec<String>, crate::schema::ActionSchema, Vec<PolicyWarning>), PolicyError> {
    check_and_expand(source, &[], mcp_schemas, operator, true, &[]).map_err(Refused::into_error)
}

/// Parse and validate a bundle, keeping the findings of a refusal, located when `source` is authored.
pub(crate) fn check_and_expand(
    source: &str,
    grammar_schemas: &[String],
    mcp_schemas: &[String],
    operator: &Operator,
    authored: bool,
    positions: &[usize],
) -> Result<(Vec<String>, crate::schema::ActionSchema, Vec<PolicyWarning>), Refused> {
    // Parse the Cedar-side schema here, not on the first decision. The request gate
    // caches it behind a `OnceLock`, so leaving it lazy charged the workload's *first*
    // filesystem call ~1.5ms of schema parsing. Startup is where blocking work
    // belongs; a parse fault also becomes a load error rather than a first-request
    // deny.
    let effective_schema =
        composed_action_schema(operator.locations(), grammar_schemas, mcp_schemas)?;
    check_against(source, effective_schema, operator, authored, positions)
}

/// Parse and validate a bundle against `effective_schema`, keeping the findings of a refusal.
pub(crate) fn check_against(
    source: &str,
    effective_schema: ActionSchema,
    operator: &Operator,
    authored: bool,
    positions: &[usize],
) -> Result<(Vec<String>, crate::schema::ActionSchema, Vec<PolicyWarning>), Refused> {
    let policy_schema = PolicySchema::from_cedarschema_str(&effective_schema.source)
        .map_err(|error| PolicyError::Schema(format!("dogwood action schema: {error}")))?;

    let service = service_schema()?;
    let parsed = dogwood_language::ParsedPolicySet::parse(source, &service)
        .map_err(|error| parse_refused(source, &error, authored))?;
    // Lowering keeps only the last value of a repeated annotation, and the refusals below name
    // a rule by its first `@id`, so this pass runs first.
    refuse_repeated_annotations(&parsed, positions)?;
    refuse_providers(&parsed, positions)?;
    refuse_unknown_annotations(&parsed, positions)?;
    refuse_unrecorded_mcp_errors(&parsed, positions)?;
    refuse_unrecorded_connect_errors(&parsed, positions)?;
    refuse_unknown_mcp_replies(&parsed, positions)?;
    refuse_inert_request_paths(&parsed, positions)?;
    let canonical_policies = parsed
        .policies()
        .map(|policy| policy.expanded_source())
        .collect::<Vec<_>>();
    let lowered: LoweredPolicySet = lower(&parsed, &policy_schema)
        .map_err(|error| PolicyError::Schema(format!("dogwood lower: {error}")))?;
    refuse_shared_rule_ids(&lowered, positions)?;
    refuse_reserved_action_rules(&lowered, positions)?;
    refuse_group_predicates(&parsed, &lowered, positions)?;
    let rule_of = |cedar_policy_id: &str| rule_ref(&lowered, cedar_policy_id, positions);
    crate::spelling::refuse_removed_address_attribute(lowered.as_cedar(), &rule_of)?;
    crate::spelling::refuse_input_across_families(lowered.as_cedar(), &rule_of)?;
    crate::spelling::refuse_mixed_action_namespaces(lowered.as_cedar(), &rule_of)?;
    let cap_warnings = crate::cap::judge(&parsed, &lowered, positions)?;

    // Strict schema validation, and it is load-bearing: `lower` alone accepts a
    // typo'd action (`Box::Action::"fs:raed"`) and an undeclared context attribute, which
    // would then match nothing at decision time — a silent no-match that reads as
    // "the rule did not apply" instead of "the rule is wrong". Aborting here is what
    // keeps an authoring mistake from becoming a permanent hole.
    let validation = Validator::new().validate(&lowered);
    if !validation.validation_passed() {
        let (messages, findings): (Vec<String>, Vec<Finding>) = validation
            .validation_errors()
            .map(|error| validation_finding(&lowered, error, positions))
            .map(|(message, finding)| (message, place(finding, source, authored)))
            .unzip();
        let joined = messages
            .iter()
            .zip(&findings)
            .map(|(message, finding)| finding.described(message))
            .collect::<Vec<_>>()
            .join("; ");
        // An unrecognized action keeps its own variant. It is the single most likely
        // authoring mistake (a typo in a verb) and the one whose silent-no-match
        // failure mode this crate names explicitly, so a caller can report it as
        // "you named an action that does not exist" rather than a generic schema
        // fault.
        let error = if messages
            .iter()
            .any(|message| message.contains("unrecognized action"))
        {
            PolicyError::UnknownAction(joined)
        } else {
            PolicyError::Schema(joined)
        };
        return Err(Refused::new(error, findings));
    }

    let warnings =
        crate::spelling::judge_naming(lowered.as_cedar(), operator, &|cedar_policy_id| {
            rule_ref(&lowered, cedar_policy_id, positions)
        })?
        .into_iter()
        .chain(cap_warnings)
        .collect();

    let mut effective_schema = effective_schema;
    effective_schema.http_paths = crate::http_path::HttpPathRules::from_lowered(&lowered)?;
    Ok((canonical_policies, effective_schema, warnings))
}

/// `finding` located in `source` when the source is authored, and with no position otherwise.
fn place(finding: Finding, source: &str, authored: bool) -> Finding {
    if authored {
        finding.located_in(source)
    } else {
        finding.without_span()
    }
}

/// The refusal of a source that does not parse, with the position of each parse error.
fn parse_refused(source: &str, error: &dogwood_language::Error, authored: bool) -> Refused {
    let findings: Vec<Finding> = match error {
        dogwood_language::Error::Parse(errors) => errors
            .iter()
            .map(|error| {
                let span = error.location().span();
                Finding::new(error.to_string()).with_span(span.offset()..span.offset() + span.len())
            })
            .collect(),
        dogwood_language::Error::Macro(error) => {
            let span = error.location().span();
            vec![
                Finding::new(error.to_string())
                    .with_span(span.offset()..span.offset() + span.len()),
            ]
        }
        other => vec![Finding::new(other.to_string())],
    };
    let findings: Vec<Finding> = findings
        .into_iter()
        .map(|finding| place(finding, source, authored))
        .collect();
    let text = match findings.first() {
        Some(first) => Finding::new("")
            .with_location_of(first)
            .described(&format!("dogwood parse: {error}")),
        None => format!("dogwood parse: {error}"),
    };
    Refused::new(PolicyError::Parse(text), findings)
}

/// Refuse a bundle that uses an information provider.
fn refuse_providers(
    parsed: &dogwood_language::ParsedPolicySet,
    positions: &[usize],
) -> Result<(), Refused> {
    // An information provider runs a sandboxed script on the decision path. We
    // ship none, and an erroring provider is documented upstream as undefined
    // behaviour, so a policy that uses one is refused at load rather than trusted
    // to fail closed.
    let rules: Vec<RuleRef> = parsed
        .policies()
        .filter(|policy| policy.uses_providers())
        .map(|policy| {
            RuleRef::new(
                authored_index(positions, policy.index()),
                annotated_id(&policy.expanded_source()),
            )
        })
        .collect();
    if rules.is_empty() {
        return Ok(());
    }
    let text = "dogwood: information providers are not enabled in this build";
    Err(Refused::new(
        PolicyError::Parse(text.to_string()),
        vec![Finding::new(text).with_rules(rules)],
    ))
}

/// What the refusal of a repeated annotation tells its author to do.
const ONE_OF_EACH: &str = "a rule carries `@id` and `@description` at most once each, so keep one";

/// Refuse a bundle in which a rule carries `@id` or `@description` more than once.
fn refuse_repeated_annotations(
    parsed: &dogwood_language::ParsedPolicySet,
    positions: &[usize],
) -> Result<(), Refused> {
    let mut reasons = Vec::new();
    let mut findings = Vec::new();
    for policy in parsed.policies() {
        let index = authored_index(positions, policy.index());
        let source = policy.expanded_source();
        let annotations = annotations(&source);
        let values = |key: &str| -> Vec<String> {
            annotations
                .iter()
                .filter(|(name, _)| name == key)
                .map(|(_, value)| format!("{:?}", value.as_deref().unwrap_or_default()))
                .collect()
        };
        let ids = values("id");
        let id_repeated = ids.len() > 1;
        // A repeated `@id` has no one value to name the rule by.
        let id = if id_repeated {
            None
        } else {
            annotated_id(&source)
        };
        let position = index.saturating_add(1);
        let rule = if id_repeated {
            format!("rule {position}")
        } else {
            format!(
                "{} (rule {position})",
                parsed_rule_name(&source, id.as_deref())
            )
        };
        let repeated: Vec<String> = [("id", ids), ("description", values("description"))]
            .into_iter()
            .filter(|(_, values)| values.len() > 1)
            .map(|(key, values)| format!("`@{key}` {} times ({})", values.len(), values.join(", ")))
            .collect();
        if repeated.is_empty() {
            continue;
        }
        let reason = format!("{rule} carries {}", repeated.join(" and "));
        findings.push(
            Finding::new(reason.clone())
                .with_help(Some(ONE_OF_EACH.to_string()))
                .with_rules(vec![RuleRef::new(index, id)]),
        );
        reasons.push(reason);
    }
    if findings.is_empty() {
        return Ok(());
    }
    Err(Refused::new(
        PolicyError::RepeatedAnnotation(format!("{}; {ONE_OF_EACH}", reasons.join("; "))),
        findings,
    ))
}

/// What the refusal of an unknown annotation tells its author to do with any other note.
const KNOWN_ANNOTATIONS: &str =
    "Box reads only `@id` and `@description`; keep any other note as a `//` comment";

/// Refuse a bundle in which a rule carries an annotation other than `@id` or `@description`.
fn refuse_unknown_annotations(
    parsed: &dogwood_language::ParsedPolicySet,
    positions: &[usize],
) -> Result<(), Refused> {
    let mut reasons = Vec::new();
    let mut findings = Vec::new();
    for policy in parsed.policies() {
        let index = authored_index(positions, policy.index());
        let source = policy.expanded_source();
        let id = annotated_id(&source);
        let rule = format!(
            "{} (rule {})",
            parsed_rule_name(&source, id.as_deref()),
            index.saturating_add(1)
        );
        let annotations = annotations(&source);
        let names = annotations.iter().map(|(name, _)| name.as_str());
        let mut unknown: Vec<String> = Vec::new();
        for name in names.filter(|name| !matches!(*name, "id" | "description")) {
            // `@id` names the rule and `@description` holds its text, so only `id` in another
            // case is taken for `@id`.
            let known = if name.eq_ignore_ascii_case("id") {
                "id"
            } else {
                "description"
            };
            unknown.push(format!("`@{name}` (did you mean `@{known}`?)"));
            findings.push(
                Finding::new(format!("{rule} carries the unknown annotation `@{name}`"))
                    .with_help(Some(format!(
                        "did you mean `@{known}`? {KNOWN_ANNOTATIONS}"
                    )))
                    .with_rules(vec![RuleRef::new(index, id.clone())]),
            );
        }
        if !unknown.is_empty() {
            let plural = if unknown.len() > 1 { "s" } else { "" };
            reasons.push(format!(
                "{rule} carries the unknown annotation{plural} {}",
                unknown.join(" and ")
            ));
        }
    }
    if findings.is_empty() {
        return Ok(());
    }
    Err(Refused::new(
        PolicyError::UnknownAnnotation(format!("{}; {KNOWN_ANNOTATIONS}", reasons.join("; "))),
        findings,
    ))
}

/// Refuse a temporal predicate on an MCP action's `::error`, which Box never records.
fn refuse_unrecorded_mcp_errors(
    parsed: &dogwood_language::ParsedPolicySet,
    positions: &[usize],
) -> Result<(), Refused> {
    refuse_unrecorded_errors(
        parsed,
        positions,
        is_mcp_event,
        "Box records every MCP outcome as `::response`, so the predicate cannot match; name \
         `::response` instead",
    )
}

/// Refuse a temporal predicate on `net:connect::error`, which Box never records.
fn refuse_unrecorded_connect_errors(
    parsed: &dogwood_language::ParsedPolicySet,
    positions: &[usize],
) -> Result<(), Refused> {
    refuse_unrecorded_errors(
        parsed,
        positions,
        is_connect_event,
        "Box records every connect outcome as `::response`, so the predicate cannot match; name \
         `::response{ output.connected: false }` for a connect that failed",
    )
}

/// Refuse a temporal predicate on the `::error` of an action `unrecorded` selects, with `advice`.
fn refuse_unrecorded_errors(
    parsed: &dogwood_language::ParsedPolicySet,
    positions: &[usize],
    unrecorded: fn(&[String], &str) -> bool,
    advice: &str,
) -> Result<(), Refused> {
    let mut findings = Vec::new();
    for policy in parsed.policies() {
        let mut predicates = Vec::new();
        for condition in policy.temporal_conditions() {
            predicate_events(condition, &mut predicates);
        }
        let mut named: Vec<String> = predicates
            .into_iter()
            .filter(|event| event.kind == KIND_ERROR && unrecorded(&event.namespace, &event.action))
            .map(|event| {
                format!(
                    "{}::{:?}::{}",
                    event.namespace.join("::"),
                    event.action,
                    event.kind
                )
            })
            .collect();
        named.dedup();
        if named.is_empty() {
            continue;
        }
        let index = authored_index(positions, policy.index());
        let source = policy.expanded_source();
        let id = annotated_id(&source);
        let name = parsed_rule_name(&source, id.as_deref());
        findings.push(
            Finding::new(format!(
                "{name} (rule {}): a temporal predicate names {}",
                index.saturating_add(1),
                named.join(", ")
            ))
            .with_rules(vec![RuleRef::new(index, id)]),
        );
    }
    if findings.is_empty() {
        return Ok(());
    }
    let named = findings.iter().map(Finding::message).collect::<Vec<_>>();
    Err(Refused::new(
        PolicyError::UnsupportedClause(format!("{}; {advice}", named.join("; "))),
        findings,
    ))
}

/// A parsed rule's name as `spelling::rule_name` spells it, read from its canonical source.
fn parsed_rule_name(source: &str, id: Option<&str>) -> String {
    if let Some(id) = id {
        return format!("rule @id(\"{id}\")");
    }
    let body = source
        .lines()
        .skip_while(|line| line.trim_start().starts_with('@'))
        .collect::<Vec<_>>()
        .join("\n");
    let effect = if body.trim_start().starts_with("forbid") {
        "forbid"
    } else {
        "permit"
    };
    format!("the {effect} rule with no @id")
}

/// Refuse a temporal predicate whose `output.reply` names a value Box never records.
fn refuse_unknown_mcp_replies(
    parsed: &dogwood_language::ParsedPolicySet,
    positions: &[usize],
) -> Result<(), Refused> {
    let mut findings = Vec::new();
    for policy in parsed.policies() {
        let mut unknown = Vec::new();
        for condition in policy.temporal_conditions() {
            reply_literals(condition, &mut unknown);
        }
        unknown.dedup();
        if unknown.is_empty() {
            continue;
        }
        let index = authored_index(positions, policy.index());
        let source = policy.expanded_source();
        let id = annotated_id(&source);
        findings.push(
            Finding::new(format!(
                "{} (rule {}): `output.reply` is {}, which Box never records",
                parsed_rule_name(&source, id.as_deref()),
                index.saturating_add(1),
                unknown
                    .iter()
                    .map(|value| format!("{value:?}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
            .with_rules(vec![RuleRef::new(index, id)]),
        );
    }
    if findings.is_empty() {
        return Ok(());
    }
    let named = findings.iter().map(Finding::message).collect::<Vec<_>>();
    Err(Refused::new(
        PolicyError::UnsupportedClause(format!(
            "{}; the predicate cannot match; use one of {}",
            named.join("; "),
            crate::McpReply::VALUES
                .iter()
                .map(|value| format!("{value:?}"))
                .collect::<Vec<_>>()
                .join(", ")
        )),
        findings,
    ))
}

/// Collect every `output.reply` literal a temporal condition's predicates compare against that is
/// not a value Box records.
fn reply_literals(condition: &dogwood_language::temporal_ast::Condition, out: &mut Vec<String>) {
    use dogwood_language::temporal_ast::{AggExprKind, ConditionKind, Term};
    fn reply_terms(term: &Term, out: &mut Vec<String>) {
        match term {
            Term::Agg(aggregate) => match &aggregate.kind {
                AggExprKind::Sum { body, .. } | AggExprKind::Count { body, .. } => {
                    reply_literals(body, out);
                }
                AggExprKind::Call(_) => {}
            },
            Term::Array(items) => items.iter().for_each(|item| reply_terms(item, out)),
            _ => {}
        }
    }
    match &condition.kind {
        ConditionKind::And { left, right }
        | ConditionKind::Or { left, right }
        | ConditionKind::Since { left, right, .. } => {
            reply_literals(left, out);
            reply_literals(right, out);
        }
        ConditionKind::Not { inner: body }
        | ConditionKind::Formerly { body, .. }
        | ConditionKind::Previous { body, .. }
        | ConditionKind::Exists { body, .. }
        | ConditionKind::Refine { base: body, .. } => reply_literals(body, out),
        ConditionKind::Predicate(predicate) => {
            for argument in &predicate.args {
                if argument.field_path() == ["output", "reply"]
                    && let Term::String(value) = &argument.value
                    && !crate::McpReply::VALUES.contains(&value.as_str())
                {
                    out.push(value.clone());
                }
                reply_terms(&argument.value, out);
            }
        }
        ConditionKind::Comparison { left, right, .. } => {
            reply_terms(left, out);
            reply_terms(right, out);
        }
        ConditionKind::Tp { .. } | ConditionKind::Call(_) | ConditionKind::SigilRef { .. } => {}
    }
}

/// Refuse a macro-expanded rule that reads a location `base` does not declare, judged without the
/// MCP schemas the rule waits for.
pub(crate) fn refuse_undeclared_locations(
    expanded: &str,
    base: &ActionSchema,
    index: usize,
) -> Result<(), Refused> {
    let service = service_schema()?;
    let Ok(parsed) = dogwood_language::ParsedPolicySet::parse(expanded, &service) else {
        return Ok(());
    };
    let decides_files = parsed
        .policies()
        .any(|policy| may_decide_a_file_action(&policy.scope()));
    let mut problems = Vec::new();
    let cedar_part = without_temporal(expanded);
    if decides_files
        && cedar_part
            .parse::<cedar_policy::PolicySet>()
            .ok()
            .is_some_and(|policies| {
                policies.policies().any(|policy| {
                    policy
                        .to_json()
                        .is_ok_and(|json| reads_locations_record(&json))
                })
            })
    {
        let policy_schema = PolicySchema::from_cedarschema_str(&base.source)
            .map_err(|error| PolicyError::Schema(format!("dogwood action schema: {error}")))?;
        // A block replaced by one constant can short-circuit the read Cedar would check, so judge
        // the rule with the blocks as `true` and again as `false`.
        for cedar_part in [cedar_part.clone(), without_temporal_as(expanded, "false")] {
            let Ok(cedar_parsed) = dogwood_language::ParsedPolicySet::parse(&cedar_part, &service)
            else {
                continue;
            };
            let Ok(lowered) = cedar_parsed.lower(&policy_schema) else {
                continue;
            };
            let validation = Validator::new().validate(&lowered);
            for error in validation.validation_errors() {
                let message = error.to_string();
                // A pending MCP schema can declare an action or a type in its own namespace, but
                // never in `Box`, so only a `Box::` name refuses here.
                if mcp_could_supply(&message) {
                    continue;
                }
                problems.push(match undeclared_location_name(&message) {
                    Some(name) => (true, undeclared_location(&name)),
                    None => (false, message),
                });
            }
        }
    }
    for policy in parsed.policies() {
        for condition in policy.temporal_conditions() {
            let mut names = Vec::new();
            temporal_location_names(condition, decides_files, &mut names);
            problems.extend(
                names
                    .into_iter()
                    .filter(|(_, name)| !base.locations.contains_key(name))
                    .map(|(read, name)| (true, undeclared_history_location(read, &name))),
            );
        }
    }
    let mut seen = std::collections::HashSet::new();
    problems.retain(|problem| seen.insert(problem.clone()));
    if problems.is_empty() {
        return Ok(());
    }
    let id = annotated_id(expanded);
    let prefix = if problems.iter().all(|(location, _)| *location) {
        "reads a location that box.toml does not declare"
    } else {
        "fails validation against the Box action schema"
    };
    let message = format!(
        "{} (rule {}) {prefix}: {}",
        parsed_rule_name(expanded, id.as_deref()),
        index.saturating_add(1),
        problems
            .into_iter()
            .map(|(_, problem)| problem)
            .collect::<Vec<_>>()
            .join("; ")
    );
    Err(Refused::new(
        PolicyError::Schema(message.clone()),
        vec![Finding::new(message).with_rules(vec![RuleRef::new(index, id)])],
    ))
}

/// Whether a Cedar policy's JSON form reads `context.input.locations`.
fn reads_locations_record(value: &serde_json::Value) -> bool {
    let is_chain =
        |value: &serde_json::Value, attr: &str, inner: &dyn Fn(&serde_json::Value) -> bool| {
            value.get(".").is_some_and(|access| {
                access.get("attr").and_then(serde_json::Value::as_str) == Some(attr)
                    && access.get("left").is_some_and(inner)
            })
        };
    let is_context = |value: &serde_json::Value| {
        value.get("Var").and_then(serde_json::Value::as_str) == Some("context")
    };
    let is_input = |value: &serde_json::Value| is_chain(value, "input", &is_context);
    if is_chain(value, attr::LOCATIONS, &is_input) {
        return true;
    }
    match value {
        serde_json::Value::Object(map) => map.values().any(reads_locations_record),
        serde_json::Value::Array(items) => items.iter().any(reads_locations_record),
        _ => false,
    }
}

/// Whether a rule's action scope can include a `Box::Action::"fs:*"` action.
fn may_decide_a_file_action(scope: &dogwood_language::PolicyScope) -> bool {
    let is_file_action = |action: &cedar_policy::EntityUid| {
        action.type_name().to_string() == "Box::Action"
            && action.id().unescaped().starts_with("fs:")
    };
    match scope.action() {
        dogwood_language::ActionConstraint::Any => true,
        dogwood_language::ActionConstraint::Eq(action) => is_file_action(action),
        dogwood_language::ActionConstraint::In(actions) => actions.iter().any(is_file_action),
    }
}

/// Collect the name of each `input.locations.<name>` field a filesystem predicate reads, and of
/// each `context.input.locations.<name>` term when the rule decides a file action.
fn temporal_location_names(
    condition: &dogwood_language::temporal_ast::Condition,
    decides_files: bool,
    out: &mut Vec<(&'static str, String)>,
) {
    use dogwood_language::temporal_ast::{AggExprKind, ConditionKind, Term};
    fn location_name(path: &[String]) -> Option<String> {
        match path {
            [input, locations, name, ..] if input == "input" && locations == attr::LOCATIONS => {
                Some(name.clone())
            }
            _ => None,
        }
    }
    fn term_names(term: &Term, decides_files: bool, out: &mut Vec<(&'static str, String)>) {
        match term {
            Term::ContextField(path) if decides_files => {
                out.extend(location_name(path).map(|name| ("context.input", name)));
            }
            Term::Agg(aggregate) => match &aggregate.kind {
                AggExprKind::Sum { body, .. } | AggExprKind::Count { body, .. } => {
                    temporal_location_names(body, decides_files, out);
                }
                AggExprKind::Call(_) => {}
            },
            Term::Array(items) => items
                .iter()
                .for_each(|item| term_names(item, decides_files, out)),
            _ => {}
        }
    }
    match &condition.kind {
        ConditionKind::And { left, right }
        | ConditionKind::Or { left, right }
        | ConditionKind::Since { left, right, .. } => {
            temporal_location_names(left, decides_files, out);
            temporal_location_names(right, decides_files, out);
        }
        ConditionKind::Not { inner: body }
        | ConditionKind::Formerly { body, .. }
        | ConditionKind::Previous { body, .. }
        | ConditionKind::Exists { body, .. }
        | ConditionKind::Refine { base: body, .. } => {
            temporal_location_names(body, decides_files, out)
        }
        ConditionKind::Predicate(predicate) => {
            let filesystem = matches!(predicate.namespace.as_slice(), [box_namespace, kind]
                if box_namespace == "Box" && kind == "Action")
                && predicate.action.starts_with("fs:");
            for argument in &predicate.args {
                if filesystem {
                    out.extend(location_name(&argument.field_path()).map(|name| ("input", name)));
                }
                term_names(&argument.value, decides_files, out);
            }
        }
        ConditionKind::Comparison { left, right, .. } => {
            term_names(left, decides_files, out);
            term_names(right, decides_files, out);
        }
        ConditionKind::Tp { .. } | ConditionKind::Call(_) | ConditionKind::SigilRef { .. } => {}
    }
}

/// Refuse a temporal predicate whose `input.path` or `input.method` is a literal that no request
/// path or method equals.
fn refuse_inert_request_paths(
    parsed: &dogwood_language::ParsedPolicySet,
    positions: &[usize],
) -> Result<(), Refused> {
    use dogwood_language::temporal_ast::Term;
    for policy in parsed.policies() {
        let mut predicates = Vec::new();
        for condition in policy.temporal_conditions() {
            predicate_events(condition, &mut predicates);
        }
        let inert = predicates
            .into_iter()
            .filter(|predicate| is_request_event(&predicate.namespace, &predicate.action))
            .flat_map(|predicate| &predicate.args)
            .find_map(|argument| match &argument.value {
                Term::String(literal) if argument.field_path() == ["input", "path"] => Some((
                    "path",
                    literal,
                    crate::spelling::request_path_fault(literal)?,
                )),
                Term::String(literal) if argument.field_path() == ["input", "method"] => Some((
                    "method",
                    literal,
                    crate::spelling::request_method_fault(literal)?,
                )),
                _ => None,
            });
        let Some((field, literal, fault)) = inert else {
            continue;
        };
        let index = authored_index(positions, policy.index());
        let source = policy.expanded_source();
        let id = annotated_id(&source);
        let text = format!(
            "{} (rule {}): a temporal clause compares `input.{field}` with {literal:?}, {fault}",
            parsed_rule_name(&source, id.as_deref()),
            index.saturating_add(1),
        );
        return Err(Refused::new(
            PolicyError::Spelling(text.clone()),
            vec![Finding::new(text).with_rules(vec![RuleRef::new(index, id)])],
        ));
    }
    Ok(())
}

/// Whether a predicate's action is `mcp:call` or a per-tool MCP action.
fn is_mcp_event(namespace: &[String], action: &str) -> bool {
    match namespace {
        [box_namespace, kind] if box_namespace == "Box" && kind == "Action" => {
            action == crate::schema::action::MCP_CALL
        }
        [_, kind] => kind == "Action",
        _ => false,
    }
}

/// Whether a predicate's action is `net:connect`.
fn is_connect_event(namespace: &[String], action: &str) -> bool {
    namespace == FIXED_ACTION_NAMESPACE && action == crate::schema::action::NET_CONNECT
}

/// Whether a predicate's action is a request, whose `input.path` is a URL path.
fn is_request_event(namespace: &[String], action: &str) -> bool {
    namespace == FIXED_ACTION_NAMESPACE
        && [false, true]
            .map(crate::schema::http_action_id)
            .contains(&action)
}

/// Collect every predicate in a temporal condition.
fn predicate_events<'a>(
    condition: &'a dogwood_language::temporal_ast::Condition,
    out: &mut Vec<&'a dogwood_language::temporal_ast::Predicate>,
) {
    use dogwood_language::temporal_ast::{AggExprKind, ConditionKind, Term};
    fn term_events<'a>(
        term: &'a Term,
        out: &mut Vec<&'a dogwood_language::temporal_ast::Predicate>,
    ) {
        match term {
            Term::Agg(aggregate) => match &aggregate.kind {
                AggExprKind::Sum { body, .. } | AggExprKind::Count { body, .. } => {
                    predicate_events(body, out);
                }
                AggExprKind::Call(_) => {}
            },
            Term::Array(items) => items.iter().for_each(|item| term_events(item, out)),
            _ => {}
        }
    }
    match &condition.kind {
        ConditionKind::And { left, right }
        | ConditionKind::Or { left, right }
        | ConditionKind::Since { left, right, .. } => {
            predicate_events(left, out);
            predicate_events(right, out);
        }
        ConditionKind::Not { inner: body }
        | ConditionKind::Formerly { body, .. }
        | ConditionKind::Previous { body, .. }
        | ConditionKind::Exists { body, .. }
        | ConditionKind::Refine { base: body, .. } => predicate_events(body, out),
        ConditionKind::Predicate(predicate) => {
            out.push(predicate);
            for argument in &predicate.args {
                term_events(&argument.value, out);
            }
        }
        ConditionKind::Comparison { left, right, .. } => {
            term_events(left, out);
            term_events(right, out);
        }
        ConditionKind::Tp { .. } | ConditionKind::Call(_) | ConditionKind::SigilRef { .. } => {}
    }
}

/// The validator's message for one error, and its finding with its rule, span, and help.
fn validation_finding(
    lowered: &LoweredPolicySet,
    error: &dogwood_language::ValidationError,
    positions: &[usize],
) -> (String, Finding) {
    let (message, span, help) = match error {
        dogwood_language::ValidationError::Cedar {
            message,
            span,
            help,
            ..
        }
        | dogwood_language::ValidationError::Extension {
            message,
            span,
            help,
            ..
        } => (
            message.clone(),
            Some(span.offset()..span.offset() + span.len()),
            help.clone(),
        ),
        other => (other.to_string(), None, None),
    };
    let (message, help) = match undeclared_location_name(&message) {
        Some(name) => {
            let wording = undeclared_location(&name);
            let message = match cedar_policy_id(&message) {
                Some((id, _)) => format!("for policy `{id}`, {wording}"),
                None => wording,
            };
            (message, None)
        }
        None => (message, help),
    };
    let named = cedar_policy_id(&message);
    let rule = named.and_then(|(id, _)| rule_ref(lowered, id, positions));
    let own = named.map_or(message.as_str(), |(_, rest)| rest);
    let whole_rule = own.starts_with("unable to find an applicable action");
    let mut finding = Finding::new(own)
        .with_help(help)
        .with_rules(rule.into_iter().collect());
    if let Some(span) = span.filter(|_| !whole_rule) {
        finding = finding.with_span(span);
    }
    (message, finding)
}

/// The location a validator message says is not an attribute of `context.input.locations`.
fn undeclared_location_name(message: &str) -> Option<String> {
    let (_, rest) = message.split_once("attribute `input.locations.")?;
    let (name, after) = rest.split_once('`')?;
    (after.starts_with(" in context for Box::Action::\"fs:")
        && after.contains(" not found")
        && !name.contains('.'))
    .then(|| name.to_string())
}

/// The refusal of a rule that reads `context.input.locations.<name>` for an undeclared `name`.
fn undeclared_location(name: &str) -> String {
    format!(
        "`context.input.locations.{name}` names a location that box.toml's [locations] does not \
         declare; declare `{name}` there, or guard the read with \
         `context.input.locations has {name}`"
    )
}

/// Whether a Cedar validation `message` names an action or entity type outside `Box`, which a
/// pending MCP schema could still declare.
fn mcp_could_supply(message: &str) -> bool {
    ["unrecognized action `", "unrecognized entity type `"]
        .iter()
        .any(|marker| {
            message
                .split_once(marker)
                .is_some_and(|(_, name)| !name.starts_with("Box::"))
        })
}

/// The refusal of a history clause that reads `<read>.locations.<name>` for an undeclared `name`,
/// which `has` cannot guard.
fn undeclared_history_location(read: &str, name: &str) -> String {
    format!(
        "history clause field `{read}.locations.{name}` names a location that box.toml's \
         [locations] does not declare; declare `{name}` there"
    )
}

/// The Cedar policy id that a validator message names, such as `policy_0`, and the rest of it.
fn cedar_policy_id(message: &str) -> Option<(&str, &str)> {
    let rest = message.strip_prefix("for policy `")?;
    let (id, after) = rest.split_once('`')?;
    Some((id, after.strip_prefix(", ").unwrap_or(after)))
}

/// The rule that a lowered Cedar policy id stands for, with its `@id`.
pub(crate) fn rule_ref(
    lowered: &LoweredPolicySet,
    cedar_policy_id: &str,
    positions: &[usize],
) -> Option<RuleRef> {
    let rule = lowered.rule_ref(cedar_policy_id)?;
    let id = cedar_policy_id
        .parse::<cedar_policy::PolicyId>()
        .ok()
        .and_then(|policy_id| lowered.as_cedar().annotation(&policy_id, "id"))
        .map(str::to_string);
    Some(RuleRef::new(authored_index(positions, rule.rule_index), id))
}

/// The authored index of the statement at `index`, as `positions` maps it.
pub(crate) fn authored_index(positions: &[usize], index: usize) -> usize {
    positions.get(index).copied().unwrap_or(index)
}

/// Refuse a bundle in which two rules carry one non-blank `@id`.
fn refuse_shared_rule_ids(lowered: &LoweredPolicySet, positions: &[usize]) -> Result<(), Refused> {
    let cedar = lowered.as_cedar();
    let mut rules_by_id: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for rule in lowered.rules() {
        let policy_id = rule
            .cedar_policy_id
            .parse::<cedar_policy::PolicyId>()
            .map_err(|error| PolicyError::Schema(format!("dogwood rule id: {error}")))?;
        match cedar.annotation(&policy_id, "id") {
            Some(id) if !id.trim().is_empty() => rules_by_id
                .entry(id)
                .or_default()
                .push(authored_index(positions, rule.rule_index)),
            _ => {}
        }
    }
    let findings: Vec<Finding> = rules_by_id
        .into_iter()
        .filter(|(_, rules)| rules.len() > 1)
        .map(|(id, rules)| {
            let positions = rules
                .iter()
                .map(|index| index.saturating_add(1).to_string())
                .collect::<Vec<_>>()
                .join(", ");
            Finding::new(format!("@id(\"{id}\") is on rules {positions}")).with_rules(
                rules
                    .iter()
                    .map(|index| RuleRef::new(*index, Some(id.to_string())))
                    .collect(),
            )
        })
        .collect();
    if findings.is_empty() {
        return Ok(());
    }
    let shared = findings.iter().map(Finding::message).collect::<Vec<_>>();
    Err(Refused::new(
        PolicyError::SharedRuleId(format!(
            "{}; a denial and a telemetry record name a rule by its @id, so give each rule its own @id",
            shared.join("; ")
        )),
        findings,
    ))
}

/// Refuse a bundle in which a rule's scope is only the reserved `fs:other`.
fn refuse_reserved_action_rules(
    lowered: &LoweredPolicySet,
    positions: &[usize],
) -> Result<(), Refused> {
    let cedar = lowered.as_cedar();
    let mut findings = Vec::new();
    for rule in lowered.rules() {
        let policy_id = rule
            .cedar_policy_id
            .parse::<cedar_policy::PolicyId>()
            .map_err(|error| PolicyError::Schema(format!("dogwood rule id: {error}")))?;
        if let Some(policy) = cedar.policy(&policy_id)
            && crate::spelling::names_only_reserved_action(policy)
        {
            let index = authored_index(positions, rule.rule_index);
            findings.push(
                Finding::new(format!(
                    "{} (rule {}) names only the reserved action \"{}\"",
                    crate::spelling::rule_name(policy),
                    index.saturating_add(1),
                    action::FS_OTHER
                ))
                .with_rules(vec![RuleRef::new(
                    index,
                    policy.annotation("id").map(str::to_string),
                )]),
            );
        }
    }
    if findings.is_empty() {
        return Ok(());
    }
    let inert = findings.iter().map(Finding::message).collect::<Vec<_>>();
    Err(Refused::new(
        PolicyError::ReservedAction(format!(
            "{}; no operation raises it, so the rule cannot match; name fs:read, fs:write, \
             fs:delete, or fs:move, alone or beside fs:other",
            inert.join("; ")
        )),
        findings,
    ))
}

/// Refuse a temporal predicate that names an action group
/// (docs/design/decisions.md#a-temporal-rule-names-one-action).
fn refuse_group_predicates(
    parsed: &dogwood_language::ParsedPolicySet,
    lowered: &LoweredPolicySet,
    positions: &[usize],
) -> Result<(), Refused> {
    let groups: BTreeMap<(String, String), String> = lowered
        .cedar_schema()
        .action_groups()
        .map(|uid| {
            (
                (
                    uid.type_name().to_string(),
                    uid.id().unescaped().to_string(),
                ),
                uid.to_string(),
            )
        })
        .collect();
    if groups.is_empty() {
        return Ok(());
    }
    let cedar = lowered.as_cedar();
    let mut findings = Vec::new();
    for policy in parsed.policies() {
        let mut named = Vec::new();
        for condition in policy.temporal_conditions() {
            predicate_actions(condition, &mut named);
        }
        let mut seen = std::collections::BTreeSet::new();
        for key in named {
            let Some(group) = groups.get(&key) else {
                continue;
            };
            if !seen.insert(group) {
                continue;
            }
            let cedar_policy = lowered
                .rules()
                .find(|rule| rule.rule_index == policy.index())
                .and_then(|rule| rule.cedar_policy_id.parse::<cedar_policy::PolicyId>().ok())
                .and_then(|policy_id| cedar.policy(&policy_id));
            let index = authored_index(positions, policy.index());
            let name =
                cedar_policy.map_or_else(|| "the rule".to_string(), crate::spelling::rule_name);
            findings.push(
                Finding::new(format!(
                    "{name} (rule {}): a temporal predicate names the action group {group}",
                    index.saturating_add(1)
                ))
                .with_rules(vec![RuleRef::new(
                    index,
                    cedar_policy
                        .and_then(|policy| policy.annotation("id"))
                        .map(str::to_string),
                )]),
            );
        }
    }
    if findings.is_empty() {
        return Ok(());
    }
    let named = findings.iter().map(Finding::message).collect::<Vec<_>>();
    Err(Refused::new(
        PolicyError::UnsupportedClause(format!(
            "{}; the history records each member action and never the group, so the predicate \
             cannot match; write one predicate for each member action",
            named.join("; ")
        )),
        findings,
    ))
}

/// Collect the `(action type, action id)` of each predicate in a temporal condition.
fn predicate_actions(
    condition: &dogwood_language::temporal_ast::Condition,
    out: &mut Vec<(String, String)>,
) {
    use dogwood_language::temporal_ast::ConditionKind;
    match &condition.kind {
        ConditionKind::And { left, right }
        | ConditionKind::Or { left, right }
        | ConditionKind::Since { left, right, .. } => {
            predicate_actions(left, out);
            predicate_actions(right, out);
        }
        ConditionKind::Not { inner: body }
        | ConditionKind::Formerly { body, .. }
        | ConditionKind::Previous { body, .. }
        | ConditionKind::Exists { body, .. }
        | ConditionKind::Refine { base: body, .. } => predicate_actions(body, out),
        ConditionKind::Predicate(predicate) => {
            out.push((predicate.namespace.join("::"), predicate.action.clone()));
            for argument in &predicate.args {
                term_actions(&argument.value, out);
            }
        }
        ConditionKind::Comparison { left, right, .. } => {
            term_actions(left, out);
            term_actions(right, out);
        }
        ConditionKind::Tp { .. } | ConditionKind::Call(_) | ConditionKind::SigilRef { .. } => {}
    }
}

/// Collect the predicate actions inside an aggregate term.
fn term_actions(term: &dogwood_language::temporal_ast::Term, out: &mut Vec<(String, String)>) {
    use dogwood_language::temporal_ast::{AggExprKind, Term};
    match term {
        Term::Agg(aggregate) => match &aggregate.kind {
            AggExprKind::Sum { body, .. } | AggExprKind::Count { body, .. } => {
                predicate_actions(body, out);
            }
            AggExprKind::Call(_) => {}
        },
        Term::Array(items) => {
            for item in items {
                term_actions(item, out);
            }
        }
        _ => {}
    }
}

fn reconcile_staged_policy_set(
    engine: &mut DurableTemporalEngine,
    canonical_policies: &[String],
    effective_schema: &str,
) -> Result<(), DurableError> {
    let source = canonical_policies.join("\n");
    if !engine.has_policy() {
        engine
            .install(&source, effective_schema, Some(EVENTS_DWSCHEMA), None)
            .map(|_| ())?;
        return Ok(());
    }

    if engine.event_schema().as_deref() != Some(EVENTS_DWSCHEMA) {
        return Err(DurableError::Log(
            "dogwood history uses a different event schema".to_string(),
        ));
    }

    let (additions, mut changes) = policy_set_change_parts(engine, canonical_policies);
    if engine.action_schema().as_deref() != Some(effective_schema) {
        changes.push(Verb::SetActionSchema {
            action_schema: effective_schema.to_string(),
        });
    }
    changes.extend(additions);
    engine.batch(changes).map(|_| ())
}

/// The policy source a fresh store installs before the authored set is reconciled onto it.
const EMPTY_POLICY_SOURCE: &str = "";

fn reconcile_policy_set(
    engine: &mut DurableTemporalEngine,
    canonical_policies: &[String],
    mcp_schemas: &[String],
    effective_schema: &ActionSchema,
) -> Result<(), PolicyError> {
    let base = base_schema(&effective_schema.locations)?;
    let effective_schema = effective_schema.source.as_str();
    let installed = !engine.has_policy();
    if installed {
        engine
            .install(EMPTY_POLICY_SOURCE, &base, Some(EVENTS_DWSCHEMA), None)
            .map_err(durable_history_error)?;
    }

    if engine.event_schema().as_deref() != Some(EVENTS_DWSCHEMA) {
        return Err(PolicyError::Schema(
            "dogwood history uses a different event schema".to_string(),
        ));
    }

    let mut changes = Vec::new();
    if engine.action_schema().as_deref() != Some(effective_schema) {
        if !installed {
            changes.push(Verb::SetActionSchema {
                action_schema: base.into_owned(),
            });
        }
        changes.extend(
            mcp_schemas
                .iter()
                .cloned()
                .map(|fragment| Verb::AppendActionSchema { fragment }),
        );
    }
    changes.extend(policy_set_changes(engine, canonical_policies));
    if !changes.is_empty() {
        engine.batch(changes).map_err(durable_history_error)?;
    }

    Ok(())
}

fn policy_set_changes(engine: &DurableTemporalEngine, canonical_policies: &[String]) -> Vec<Verb> {
    let (mut additions, deletions) = policy_set_change_parts(engine, canonical_policies);
    additions.extend(deletions);
    additions
}

fn policy_set_change_parts(
    engine: &DurableTemporalEngine,
    canonical_policies: &[String],
) -> (Vec<Verb>, Vec<Verb>) {
    let existing = engine.list();
    let mut retained = vec![false; existing.len()];
    let mut additions = Vec::new();

    for policy in canonical_policies {
        match existing
            .iter()
            .enumerate()
            .find(|(index, entry)| !retained[*index] && entry.statement == *policy)
        {
            Some((index, _)) => retained[index] = true,
            None => additions.push(Verb::Add {
                policy: policy.clone(),
            }),
        }
    }

    let deletions = existing
        .into_iter()
        .enumerate()
        .filter(|(index, _)| !retained[*index])
        .map(|(_, entry)| Verb::Delete { id: entry.token })
        .collect();

    (additions, deletions)
}

fn durable_history_error(error: DurableError) -> PolicyError {
    PolicyError::Evaluation(error.to_string())
}

/// The same tool call carrying `arguments` in place of its own.
fn with_arguments<'a>(
    request: ActionRequest<'a>,
    arguments: &'a serde_json::Value,
) -> Option<Request<'a>> {
    let ActionRequest::Request(Request::McpCall {
        server,
        method,
        tool,
        prompt,
        uri,
        arguments: Some(_),
    }) = request
    else {
        return None;
    };
    Some(Request::McpCall {
        server,
        method,
        tool: *tool,
        prompt: *prompt,
        uri: *uri,
        arguments: Some(arguments),
    })
}

/// Attach the correlation field declared by the event schema, outside Cedar request context.
fn with_request_id(builder: EventBuilder, request_id: &RequestId) -> EventBuilder {
    builder.logged_field("requestId", Value::String(request_id.as_str().to_string()))
}

/// Build the decision-kind event for one request.
fn request_event(
    governed: &GovernedBox,
    principal: &Principal,
    request: &Request<'_>,
    identity: &ActionIdentity,
    locations: Option<Value>,
) -> EventBuilder {
    let builder = identity.event_builder(KIND_REQUEST);
    // A per-tool `tools/call` carries its raw JSON arguments. Type them into the `input`
    // group so a temporal rule can read `context.input.<arg>`; the typing mirrors the Cedar context
    // built in `schema::context_for`. Every other request uses the fixed-vocabulary fields.
    if let Request::McpCall {
        arguments: Some(arguments),
        ..
    } = request
    {
        return with_input(builder, json_value(arguments));
    }
    with_fields(
        builder,
        governed,
        principal,
        request_fields(request, locations),
    )
}

/// Set the principal/resource and write `input` to both bags, for a request whose context is a raw
/// JSON record rather than the fixed vocabulary.
fn with_input(mut builder: EventBuilder, input: Value) -> EventBuilder {
    builder = builder
        .principal_for(AGENT_TYPE, crate::request::DEFAULT_PRINCIPAL_ID)
        .resource_for(RESOURCE_TYPE, UNUSED_RESOURCE_ID);
    builder
        .logged_field(GROUP_INPUT, input.clone())
        .request_context_field(GROUP_INPUT, input)
}

/// A `serde_json::Value` as a dogwood `Value`, matching Cedar's JSON typing. An integer maps to
/// `Int`; a non-integer number keeps its text as a `Decimal`, since dogwood has no float.
fn json_value(value: &serde_json::Value) -> Value {
    match value {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(value) => Value::Bool(*value),
        serde_json::Value::Number(value) => value
            .as_i64()
            .map_or_else(|| Value::Decimal(value.to_string()), Value::Int),
        serde_json::Value::String(value) => Value::String(value.clone()),
        serde_json::Value::Array(values) => Value::Array(values.iter().map(json_value).collect()),
        serde_json::Value::Object(values) => Value::Object(
            values
                .iter()
                .map(|(name, value)| (name.clone(), json_value(value)))
                .collect(),
        ),
    }
}

/// A Cedar JSON record that Box builds, as a dogwood `Value` with each `__entity` escape an entity.
fn entity_json_value(value: &serde_json::Value) -> Value {
    match value {
        serde_json::Value::Object(values) => {
            if let Some(serde_json::Value::Object(entity)) = values.get("__entity")
                && values.len() == 1
                && let (Some(serde_json::Value::String(ty)), Some(serde_json::Value::String(id))) =
                    (entity.get("type"), entity.get("id"))
            {
                return Value::Entity {
                    ty: ty.clone(),
                    id: id.clone(),
                };
            }
            Value::Object(
                values
                    .iter()
                    .map(|(name, value)| (name.clone(), entity_json_value(value)))
                    .collect(),
            )
        }
        serde_json::Value::Array(values) => {
            Value::Array(values.iter().map(entity_json_value).collect())
        }
        other => json_value(other),
    }
}

/// Build the history-kind event for one observed effect, of the kind `outcome_kind` gives it.
fn outcome_event(
    governed: &GovernedBox,
    principal: &Principal,
    outcome: &Outcome<'_>,
    locations: Option<Value>,
) -> EventBuilder {
    let action = outcome_action_id(outcome);
    let builder = Event::builder_for(FIXED_ACTION_NAMESPACE, action, outcome_kind(outcome));
    let builder = with_fields(
        builder,
        governed,
        principal,
        outcome_fields(outcome, locations),
    );
    with_output_fields(builder, output_fields(outcome))
}

/// `response` when the effect happened or may have happened; `error` when it did
/// not. Counting the uncertain as a `response` keeps a rate limit sound on exactly
/// the error paths an attacker aims for; a rule counting certain completions
/// excludes the guess on `output.result` instead.
///
/// A non-zero exit status is still a `response`: the command ran, and its status is
/// the workload's outcome, not a mediation failure. A connect that failed is a `response`
/// for the same reason, so a connect cap counts it, and `output.connected` separates it
/// from an open socket.
fn outcome_kind(outcome: &Outcome<'_>) -> &'static str {
    match outcome {
        Outcome::Connect { .. } | Outcome::Unresolved { .. } => KIND_RESPONSE,
        Outcome::Http { delivery, .. } => {
            if matches!(delivery, Delivery::Failed) {
                KIND_ERROR
            } else {
                KIND_RESPONSE
            }
        }
        Outcome::ShellRun { .. } | Outcome::ShellSpawn { .. } => KIND_RESPONSE,
        Outcome::Fs { result, .. } => {
            if result.response_result().is_some() {
                KIND_RESPONSE
            } else {
                KIND_ERROR
            }
        }
        // Terminal and indeterminate MCP outcomes are responses, with no claim of tool success.
        Outcome::Mcp { .. } => KIND_RESPONSE,
    }
}

/// Attach every output field to both bags, under the `output` group.
fn with_output_fields(
    mut builder: EventBuilder,
    fields: Vec<(&'static str, Value)>,
) -> EventBuilder {
    for (name, value) in fields {
        builder = builder
            .field(GROUP_OUTPUT, name, value.clone())
            .request_context(GROUP_OUTPUT, name, value);
    }
    builder
}

/// Attach the fixed policy identities and every input field to both bags.
fn with_fields(
    mut builder: EventBuilder,
    _governed: &GovernedBox,
    _principal: &Principal,
    fields: Vec<(&'static str, Value)>,
) -> EventBuilder {
    builder = builder
        .principal_for(AGENT_TYPE, crate::request::DEFAULT_PRINCIPAL_ID)
        .resource_for(RESOURCE_TYPE, UNUSED_RESOURCE_ID);
    for (name, value) in fields {
        builder = builder
            .field(GROUP_INPUT, name, value.clone())
            .request_context(GROUP_INPUT, name, value);
    }
    builder
}

/// The action id whose `response` or `error` an outcome records — the same verb as
/// the request it completes, so a rule correlates the two by action.
fn outcome_action_id(outcome: &Outcome<'_>) -> &'static str {
    match outcome {
        Outcome::Connect { .. } | Outcome::Unresolved { .. } => action::NET_CONNECT,
        Outcome::Http { websocket, .. } => crate::schema::http_action_id(*websocket),
        Outcome::ShellRun { .. } => action::SHELL_EXEC,
        Outcome::ShellSpawn { .. } => action::SHELL_SPAWN,
        // The response names the SAME coarse action as the request, so a rule joining
        // `mcp:call::request` to `mcp:call::response` cannot name two actions.
        Outcome::Mcp { .. } => action::MCP_CALL,
        // The same granular action as the request, via the one shared mapping, so a
        // `::request`/`::response` pair a rule joins on cannot name two actions.
        Outcome::Fs { operation, .. } => crate::schema::fs_action_id(*operation),
    }
}

/// The operation entity value for one kernel verb, mirroring the Cedar mapping's
/// `fs_operation_expr` so the two bags carry one representation.
fn fs_operation_value(operation: crate::request::FsOperation) -> Value {
    let (entity_type, verb) = crate::schema::fs_operation_entity(operation);
    Value::Entity {
        ty: entity_type.to_string(),
        id: verb.to_string(),
    }
}

/// The `locations` record of a filesystem event, mirroring the Cedar mapping's `locations_expr`.
fn location_value(locations: &Locations, reported: &str) -> Value {
    Value::Object(
        held_locations(locations, reported)
            .into_iter()
            .map(|(name, held)| (name.to_string(), Value::Bool(held)))
            .collect(),
    )
}

/// The `input` fields of a request event. Same names and types the Cedar mapping
/// writes, since both are checked against one schema.
fn request_fields(request: &Request<'_>, locations: Option<Value>) -> Vec<(&'static str, Value)> {
    match request {
        Request::Fs {
            path, operation, ..
        } => {
            let mut fields = vec![
                (attr::PATH, Value::String(path.reported().into_owned())),
                (attr::OPERATION, fs_operation_value(*operation)),
            ];
            fields.extend(locations.map(|locations| (attr::LOCATIONS, locations)));
            fields
        }
        Request::Connect { host, ip, port } => {
            let mut fields = vec![
                (attr::HOST, Value::String((*host).to_string())),
                (attr::PORT, Value::Int(i64::from(*port))),
            ];
            if let Some(ip) = ip {
                fields.extend(address_fields(*ip));
            }
            fields
        }
        Request::Http {
            host,
            port,
            method,
            path,
            body_bytes,
            intercepted,
            websocket,
        } => http_fields(
            host,
            *port,
            method,
            path,
            (!websocket).then(|| clamp(*body_bytes)),
            *intercepted,
        ),
        Request::McpCall {
            server,
            method,
            tool,
            prompt,
            uri,
            ..
        } => {
            // The coarse `mcp:call` fields (`arguments: None`). A per-tool `tools/call`
            // (`arguments: Some`) is handled in `request_event` via the raw JSON input group.
            let mut fields = vec![
                (attr::SERVER, Value::String((*server).to_string())),
                (attr::METHOD, Value::String((*method).to_string())),
            ];
            for (name, value) in [(attr::TOOL, tool), (attr::PROMPT, prompt), (attr::URI, uri)] {
                if let Some(value) = value {
                    fields.push((name, Value::String((*value).to_string())));
                }
            }
            fields
        }
        Request::ShellExec {
            command,
            program,
            args,
            cwd,
        } => {
            let mut fields = vec![
                (attr::COMMAND, Value::String((*command).to_string())),
                (attr::PROGRAM, Value::String((*program).to_string())),
                (attr::CWD, Value::String((*cwd).to_string())),
            ];
            fields.extend(argument_fields(args));
            fields
        }
        Request::ShellSpawn {
            command,
            program,
            program_path,
            credential_reads,
            args,
            cwd,
        } => {
            let mut fields = vec![
                (attr::COMMAND, Value::String((*command).to_string())),
                (attr::PROGRAM, Value::String((*program).to_string())),
                (
                    attr::PROGRAM_PATH,
                    Value::String((*program_path).to_string()),
                ),
                (attr::CWD, Value::String((*cwd).to_string())),
            ];
            fields.extend(credential_read_fields(credential_reads));
            fields.extend(argument_fields(args));
            fields
        }
    }
}

/// The address fields of one pinned destination, mirroring [`crate::schema`]'s Cedar mapping.
///
/// Both legs of a `net:connect` go through it, so a rule on `ip4` or `ip6` reads the same set on
/// the request, the response, and the error.
fn address_fields(ip: std::net::IpAddr) -> Vec<(&'static str, Value)> {
    crate::address::attributes(ip)
        .into_iter()
        .map(|(name, spelling)| (name, Value::String(spelling)))
        .collect()
}

/// The argument fields, mirroring [`crate::schema`]'s Cedar mapping exactly.
///
/// The two mappings are checked against one schema, so a field present in one and absent
/// from the other is a load error rather than a silent divergence — but the *optionality*
/// is not checked that way. `arg1` present here and absent there would leave a temporal
/// predicate matching where the stateless condition did not, so both sides push a
/// position only when the argument exists.
fn argument_fields(args: &[String]) -> Vec<(&'static str, Value)> {
    let mut fields = vec![(attr::ARG_COUNT, Value::Int(crate::request::arg_count(args)))];
    for (name, value) in [(attr::ARG1, args.first()), (attr::ARG2, args.get(1))] {
        if let Some(value) = value {
            fields.push((name, Value::String(value.clone())));
        }
    }
    fields
}

fn credential_read_fields(paths: &[String]) -> Vec<(&'static str, Value)> {
    if paths.is_empty() {
        Vec::new()
    } else {
        vec![(
            attr::CREDENTIAL_READS,
            Value::Array(paths.iter().cloned().map(Value::String).collect()),
        )]
    }
}

/// The `input` fields of a response or error event.
fn outcome_fields(outcome: &Outcome<'_>, locations: Option<Value>) -> Vec<(&'static str, Value)> {
    match outcome {
        // Whether the socket opened is carried by `output.connected`.
        Outcome::Connect {
            host,
            port,
            address,
            ..
        } => {
            let mut fields = vec![
                (attr::HOST, Value::String((*host).to_string())),
                (attr::PORT, Value::Int(i64::from(*port))),
            ];
            fields.extend(address_fields(address.ip()));
            fields
        }
        // No address resolved, as the host request carries none.
        Outcome::Unresolved { host, port } => vec![
            (attr::HOST, Value::String((*host).to_string())),
            (attr::PORT, Value::Int(i64::from(*port))),
        ],
        Outcome::Http {
            host,
            port,
            method,
            path,
            delivery,
            intercepted,
            websocket,
            ..
        } => http_fields(
            host,
            *port,
            method,
            path,
            // The DELIVERED count, carried on the schema's `body_bytes`. A budget rule
            // sums this, so it must be what left the box, not what was offered.
            (!websocket).then(|| clamp(delivery.accepted_bytes())),
            *intercepted,
        ),
        Outcome::ShellRun {
            command,
            program,
            args,
            cwd,
            ..
        } => {
            let mut fields = vec![
                (attr::COMMAND, Value::String((*command).to_string())),
                (attr::PROGRAM, Value::String((*program).to_string())),
                (attr::CWD, Value::String((*cwd).to_string())),
            ];
            fields.extend(argument_fields(args));
            fields
        }
        Outcome::ShellSpawn {
            command,
            program,
            program_path,
            credential_reads,
            args,
            cwd,
            ..
        } => {
            let mut fields = vec![
                (attr::COMMAND, Value::String((*command).to_string())),
                (attr::PROGRAM, Value::String((*program).to_string())),
                (
                    attr::PROGRAM_PATH,
                    Value::String((*program_path).to_string()),
                ),
                (attr::CWD, Value::String((*cwd).to_string())),
            ];
            fields.extend(credential_read_fields(credential_reads));
            fields.extend(argument_fields(args));
            fields
        }
        Outcome::Fs {
            path, operation, ..
        } => {
            let mut fields = vec![
                (
                    attr::PATH,
                    Value::String(path.to_string_lossy().into_owned()),
                ),
                (attr::OPERATION, fs_operation_value(*operation)),
            ];
            fields.extend(locations.map(|locations| (attr::LOCATIONS, locations)));
            fields
        }
        // The same `McpCallInput` fields the request carried (`server`/`method`, and the per-item
        // identity — `tool`/`prompt`/`uri` — when the method names one), so a temporal rule joins the
        // request and response legs on any of them, exactly as the request leg emits them.
        Outcome::Mcp {
            server,
            method,
            tool,
            prompt,
            uri,
            ..
        } => {
            let mut fields = vec![
                (attr::SERVER, Value::String((*server).to_string())),
                (attr::METHOD, Value::String((*method).to_string())),
            ];
            for (name, value) in [(attr::TOOL, tool), (attr::PROMPT, prompt), (attr::URI, uri)] {
                if let Some(value) = value {
                    fields.push((name, Value::String((*value).to_string())));
                }
            }
            fields
        }
    }
}

/// The `output` fields of a response event: `result` on every filesystem response,
/// `status` on an HTTP response whose reply arrived, `status` on every shell response, and
/// `connected` on every connect response.
fn output_fields(outcome: &Outcome<'_>) -> Vec<(&'static str, Value)> {
    match outcome {
        Outcome::Fs { result, .. } => match result.response_result() {
            Some(id) => vec![(
                attr::RESULT,
                Value::Entity {
                    ty: crate::schema::FS_RESPONSE_RESULT_TYPE.to_string(),
                    id: id.to_string(),
                },
            )],
            None => Vec::new(),
        },
        Outcome::Http {
            status: Some(status),
            ..
        } => vec![(attr::STATUS, Value::Int(i64::from(*status)))],
        Outcome::ShellRun { status, .. } | Outcome::ShellSpawn { status, .. } => {
            vec![(attr::STATUS, Value::Int(i64::from(*status)))]
        }
        Outcome::Connect { connected, .. } => vec![(attr::CONNECTED, Value::Bool(*connected))],
        // A host that did not resolve opened no socket.
        Outcome::Unresolved { .. } => vec![(attr::CONNECTED, Value::Bool(false))],
        _ => Vec::new(),
    }
}

fn http_fields(
    host: &str,
    port: u16,
    method: &str,
    path: &str,
    body_bytes: Option<i64>,
    intercepted: bool,
) -> Vec<(&'static str, Value)> {
    let mut fields = vec![
        (attr::HOST, Value::String(host.to_string())),
        (attr::PORT, Value::Int(i64::from(port))),
        (attr::METHOD, Value::String(method.to_string())),
        (attr::PATH, Value::String(path.to_string())),
    ];
    fields.extend(body_bytes.map(|bytes| (attr::BODY_BYTES, Value::Int(bytes))));
    fields.push((attr::INTERCEPTED, Value::Bool(intercepted)));
    fields
}

/// Narrow a byte count to Cedar's `Long`, saturating rather than wrapping.
fn clamp(bytes: usize) -> i64 {
    i64::try_from(bytes).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::ops::Deref;
    use std::time::Duration;

    use dogwood_local_engine::fault_injection::{FaultInjector, FaultPoint};
    use dogwood_local_engine::{DurableLog, Record};

    use super::*;
    use crate::schema::{SCHEMA_SRC, action_schema};

    const BUDGET: &str = r#"
permit(principal == Box::Agent::"self", action == Box::Action::"http:request", resource)
when temporal {
    exists (total: Long). (
        (sum b for (b: Long), (t: Timepoint). where (
            formerly within 60s (
                Box::Action::"http:request"::response{ input.host: _, input.body_bytes: b } && tp(t)
            )
        )) == total
        && total < 100
    )
};
"#;

    /// Integration metadata for the engine under test.
    fn governed() -> GovernedBox {
        GovernedBox::assigned("test-box")
    }

    struct EngineFixture {
        authority: DogwoodEngine,
        _history: tempfile::TempDir,
    }

    impl Deref for EngineFixture {
        type Target = DogwoodEngine;

        fn deref(&self) -> &Self::Target {
            &self.authority
        }
    }

    fn engine() -> EngineFixture {
        let history = tempfile::tempdir().expect("history directory");
        let authority = DogwoodEngine::open(BUDGET, &history.path().join("dogwood.redb"))
            .expect("policy loads");
        EngineFixture {
            authority,
            _history: history,
        }
    }

    #[test]
    fn an_action_input_that_its_schema_does_not_type_is_refused_as_a_fault() {
        let grammar = crate::grammar::Grammar::load(std::path::Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/grammars/valid/git.grammar.toml"
        )))
        .expect("the git grammar loads");
        let history = tempfile::tempdir().expect("history directory");
        let (engine, _) = DogwoodEngine::open_with_schemas(
            "permit (principal, action, resource);",
            &[grammar.schema()],
            &[],
            &history.path().join("dogwood.redb"),
            &Operator::unanchored(),
        )
        .expect("policy loads");
        let args = ["push".to_string(), "origin".to_string()];
        let invocation = crate::grammar::GrammarInvocation::new(
            &grammar,
            "git",
            &crate::grammar::ProgramFile::fixed("/usr/bin/git", 1),
            None,
            "/work",
            &args,
            &[],
        );
        let typed = invocation.request();
        let mut input = typed.input().clone();
        input["force"] = serde_json::json!("yes");
        let mistyped = invocation.request().with_input(input);

        let typed = engine
            .decide(
                &governed(),
                &Principal::agent(),
                ActionRequest::Grammar(&typed),
            )
            .0;
        let mistyped = engine
            .decide(
                &governed(),
                &Principal::agent(),
                ActionRequest::Grammar(&mistyped),
            )
            .0;

        assert!(typed.is_allow(), "the typed input is allowed: {typed:?}");
        assert!(
            matches!(
                mistyped,
                Decision::Deny {
                    reason: DenyReason::InternalFault,
                    ..
                }
            ),
            "a `force` that is a string, not a bool, is refused: {mistyped:?}"
        );
    }

    /// `fragment` with each inline action input moved to an `<action>Input` common type.
    fn with_input_types(fragment: &str) -> String {
        let mut legacy = String::new();
        for line in fragment.lines() {
            let parts = line
                .strip_prefix("  action \"")
                .and_then(|rest| rest.split_once('"'))
                .zip(line.split_once("input: { "))
                .and_then(|((action, _), (head, rest))| {
                    rest.split_once(" }, output?")
                        .map(|(record, tail)| (action, head, record, tail))
                });
            match parts {
                Some((action, head, record, tail)) => {
                    legacy.push_str(&format!("  type {action}Input = {{ {record} }};\n"));
                    legacy.push_str(&format!("{head}input: {action}Input, output?{tail}\n"));
                }
                None => legacy.push_str(&format!("{line}\n")),
            }
        }
        legacy
    }

    #[test]
    fn grammar_history_survives_the_move_of_action_inputs_inline() {
        let grammar = crate::grammar::Grammar::load(std::path::Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/grammars/valid/git.grammar.toml"
        )))
        .expect("the git grammar loads");
        let inline = grammar.schema();
        let legacy = with_input_types(&inline);
        assert!(legacy.contains("type pushInput = {"), "{legacy}");
        assert!(legacy.contains("input: pushInput, output?"), "{legacy}");
        let source = r#"permit (principal, action, resource);
            forbid (principal, action == Tool::git::Action::"push", resource)
            when temporal {
                formerly within 1h Tool::git::Action::"status"::request{ input.cwd: "/work" }
            };"#;
        let decide = |engine: &DogwoodEngine, args: &[&str]| {
            let args: Vec<String> = args.iter().map(ToString::to_string).collect();
            let invocation = crate::grammar::GrammarInvocation::new(
                &grammar,
                "git",
                &crate::grammar::ProgramFile::fixed("/usr/bin/git", 1),
                None,
                "/work",
                &args,
                &[],
            );
            engine
                .decide(
                    &governed(),
                    &Principal::agent(),
                    ActionRequest::Grammar(&invocation.request()),
                )
                .0
                .is_allow()
        };
        let open = |fragment: &str, path: &Path| {
            DogwoodEngine::open_with_schemas(
                source,
                &[fragment.to_string()],
                &[],
                path,
                &Operator::unanchored(),
            )
            .expect("policy loads")
            .0
        };
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        let fresh = tempfile::tempdir().expect("history directory");

        let before = {
            let engine = open(&legacy, &path);
            decide(&engine, &["status"])
        };
        let carried = !decide(&open(&inline, &path), &["push", "origin"]);
        let control = decide(
            &open(&inline, &fresh.path().join("dogwood.redb")),
            &["push", "origin"],
        );

        assert!(before, "status is allowed under the legacy schema");
        assert!(
            carried,
            "the status request recorded before the move still forbids push"
        );
        assert!(
            control,
            "push is allowed in a history with no status request"
        );
    }

    #[test]
    fn fresh_history_keeps_its_generation_and_activity_after_restart() {
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        let engine = DogwoodEngine::open(BUDGET, &path).expect("fresh history opens");
        let request_id = permitted_http_request(&engine);
        engine
            .observe_outcome(
                &governed(),
                &Principal::agent(),
                &request_id,
                &delivered(150),
            )
            .expect("activity records");
        drop(engine);
        for _ in 0..2 {
            let log = DurableLog::open(&path).expect("history log opens");
            assert_eq!(
                log.get_meta(HISTORY_GENERATION_KEY).unwrap(),
                Some(HISTORY_GENERATION.to_vec())
            );
            drop(log);
            let engine = DogwoodEngine::open(BUDGET, &path).expect("current history reopens");
            assert!(
                !engine
                    .decide(
                        &governed(),
                        &Principal::agent(),
                        ActionRequest::Request(&http())
                    )
                    .0
                    .is_allow()
            );
        }
    }

    #[test]
    fn old_history_is_refused_without_changing_records_through_path_or_file() {
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        std::fs::write(
            &path,
            include_bytes!("../tests/fixtures/history_1_0_0.redb"),
        )
        .unwrap();
        let saved = || {
            let log = DurableLog::open(&path).unwrap();
            let mut records = Vec::new();
            log.scan_from(0, |offset, bytes| records.push((offset, bytes.to_vec())))
                .unwrap();
            (
                records,
                log.get_snapshot().unwrap(),
                log.base_offset(),
                log.next_offset(),
            )
        };
        let before = saved();
        assert!(!before.0.is_empty(), "fixture contains actual old records");
        for through_file in [false, true] {
            let result = if through_file {
                let file = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&path)
                    .unwrap();
                DogwoodEngine::open_for_staging_file(file, path.clone(), &Operator::unanchored())
            } else {
                DogwoodEngine::open_for_staging(&path, &Operator::unanchored())
            };
            let error = match result {
                Ok(_) => panic!("old history returned an authority"),
                Err(error) => error,
            };
            assert!(
                error
                    .to_string()
                    .contains("existing history has no supported Box history format"),
                "{error}"
            );
            assert_eq!(saved(), before, "refusal changed old history");
            let log = DurableLog::open(&path).unwrap();
            assert_eq!(log.get_meta(HISTORY_GENERATION_KEY).unwrap(), None);
        }
    }

    #[test]
    fn unmarked_state_is_never_treated_as_a_fresh_history() {
        for case in ["record", "pruned", "snapshot", "schema"] {
            let history = tempfile::tempdir().expect("history directory");
            let path = history.path().join("dogwood.redb");
            let log = DurableLog::open(&path).unwrap();
            match case {
                "record" => {
                    log.append(b"old record").unwrap();
                }
                "pruned" => {
                    log.append(b"old record").unwrap();
                    log.prune_below(1, 10).unwrap();
                }
                "snapshot" => {
                    log.commit(&[Write::Snapshot(&dogwood_local_engine::Snapshot {
                        up_to_offset: 0,
                        payload: b"old snapshot".to_vec(),
                    })])
                    .unwrap();
                }
                "schema" => {
                    log.commit(&[Write::Meta {
                        key: SERVICE_SCHEMA_KEY,
                        value: b"old schema",
                    }])
                    .unwrap();
                }
                _ => unreachable!(),
            }
            let error = check_history_generation(&log).expect_err("existing state is refused");
            assert!(
                error.to_string().contains("start with a new Box directory"),
                "{case}: {error}"
            );
            assert_eq!(
                log.get_meta(HISTORY_GENERATION_KEY).unwrap(),
                None,
                "{case}"
            );
        }
    }

    #[test]
    fn unsupported_history_generations_are_refused_without_overwriting_them() {
        for generation in [b"".as_slice(), b"0", b"2", b"1.1.2", b"1\0", b"\xff"] {
            let history = tempfile::tempdir().expect("history directory");
            let path = history.path().join("dogwood.redb");
            let log = DurableLog::open(&path).unwrap();
            log.commit(&[Write::Meta {
                key: HISTORY_GENERATION_KEY,
                value: generation,
            }])
            .unwrap();
            drop(log);
            let error = match DogwoodEngine::open_for_staging(&path, &Operator::unanchored()) {
                Ok(_) => panic!("unsupported history returned an authority"),
                Err(error) => error,
            };
            assert!(
                error.to_string().contains("unsupported Box history format"),
                "{error}"
            );
            let log = DurableLog::open(&path).unwrap();
            assert_eq!(
                log.get_meta(HISTORY_GENERATION_KEY).unwrap().as_deref(),
                Some(generation)
            );
        }
    }

    #[test]
    fn staged_open_reports_an_incompatible_history_schema_as_durable() {
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        let log = DurableLog::open(&path).expect("empty history opens");
        check_history_generation(&log).expect("current history generation recorded");
        drop(log);
        {
            let mut durable =
                DurableTemporalEngine::open(&path, SNAPSHOT_INTERVAL).expect("history opens");
            durable
                .install(
                    r#"permit(principal, action == Box::Action::"shell:exec", resource);"#,
                    SCHEMA_SRC,
                    None,
                    None,
                )
                .expect("history installs with the default event schema");
        }

        let error = match DogwoodEngine::open_for_staging(&path, &Operator::unanchored()) {
            Ok(_) => panic!("staged open must reject the incompatible history schema"),
            Err(error) => error,
        };
        assert!(
            matches!(
                error,
                PolicyStagingError::Durable(ref reason)
                    if reason.contains("different event schema")
            ),
            "incompatible durable configuration must remain a durable error: {error:?}"
        );
    }

    fn engine_with_clock(start_secs: i64) -> EngineFixture {
        let history = tempfile::tempdir().expect("history directory");
        let authority = DogwoodEngine::open_with_test_clock(
            BUDGET,
            &history.path().join("dogwood.redb"),
            start_secs,
        )
        .expect("policy loads");
        EngineFixture {
            authority,
            _history: history,
        }
    }

    #[test]
    fn request_identifiers_follow_log_offsets_when_the_clock_stalls_or_moves_backward() {
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        let engine =
            DogwoodEngine::open_with_test_clock(BUDGET, &path, 1_000).expect("policy loads");
        let mut identifiers = Vec::new();
        for seconds in [0, 0, -100, 1] {
            engine.advance_clock(seconds);
            let offset = engine.log_offset();
            let request_id = permitted_http_request(&engine);
            assert_eq!(request_id.as_str(), offset.to_string());
            identifiers.push(request_id);
        }
        for (left, request_id) in identifiers.iter().enumerate() {
            assert!(
                !identifiers[..left].contains(request_id),
                "each request is unique despite clock rollback"
            );
        }
        for request_id in identifiers.iter().rev() {
            engine
                .observe_outcome(&governed(), &Principal::agent(), request_id, &delivered(1))
                .expect("reverse-order completion records");
        }
        drop(engine);
        let log = DurableLog::open(&path).expect("history opens");
        let mut stored = Vec::new();
        log.scan_from(0, |offset, bytes| {
            if let Record::Event(event) = Record::decode(bytes).expect("record decodes") {
                stored.push((offset, event));
            }
        })
        .expect("history scans");
        assert_eq!(stored.len(), 8);
        let expected = identifiers.iter().chain(identifiers.iter().rev());
        for ((_, event), request_id) in stored.iter().zip(expected) {
            assert_eq!(
                event.field_path(&["requestId".to_string()]),
                Some(&Value::String(request_id.as_str().to_string()))
            );
        }
        for (offset, event) in stored
            .iter()
            .filter(|(_, event)| event.kind() == KIND_REQUEST)
        {
            assert_eq!(
                event.field_path(&["requestId".to_string()]),
                Some(&Value::String(offset.to_string()))
            );
        }
    }

    #[test]
    fn every_determining_policy_keeps_its_token_and_raw_annotations() {
        for effect in ["permit", "forbid"] {
            let history = tempfile::tempdir().expect("history directory");
            let source = format!(
                r#"
                @id("first") @description(" first\n\tline ")
                {effect}(principal, action, resource);
                @id("second") @description("second")
                {effect}(principal, action, resource);
                @id("") @description("")
                {effect}(principal, action, resource);
                {effect}(principal, action, resource);
                "#
            );
            let authority = DogwoodEngine::open(&source, &history.path().join("dogwood.redb"))
                .expect("policy loads");
            let tokens: Vec<_> = authority
                .engine
                .lock()
                .expect("engine")
                .list()
                .into_iter()
                .map(|entry| entry.token.to_string())
                .collect();
            let offset = authority.log_offset();
            let decision = authority
                .decide(
                    &governed(),
                    &Principal::agent(),
                    ActionRequest::Request(&http()),
                )
                .0;
            assert_eq!(authority.log_offset(), offset + 1);
            assert_eq!(decision.is_allow(), effect == "permit");
            let rule = match &decision {
                Decision::Allow { rule, .. } => rule,
                Decision::Deny { reason, rule, .. } => {
                    assert_eq!(*reason, DenyReason::Forbidden);
                    rule
                }
            };
            assert_eq!(rule, &decision.attribution()[0].rule);
            let mut attribution = decision.attribution().to_vec();
            attribution.sort_by(|left, right| left.rule.as_str().cmp(right.rule.as_str()));
            let expected: Vec<_> = [
                (Some("first"), Some(" first\n\tline ")),
                (Some("second"), Some("second")),
                (Some(""), Some("")),
                (None, None),
            ]
            .into_iter()
            .enumerate()
            .map(|(index, (id, description))| PolicyAttribution {
                token: tokens[index].clone(),
                rule: RuleId::from_engine(format!("policy_{index}")),
                annotation_id: id.map(str::to_owned),
                description: description.map(str::to_owned),
            })
            .collect();
            assert_eq!(attribution, expected);
        }
    }

    #[test]
    fn an_evaluation_fault_keeps_attribution_and_appends_once() {
        for effect in ["permit", "forbid", ""] {
            let history = tempfile::tempdir().expect("history directory");
            let determining = if effect.is_empty() {
                String::new()
            } else {
                format!(
                    r#"@id("context") @description("diagnostic")
                    {effect}(principal, action, resource);"#
                )
            };
            let source = format!(
                r#"{determining}
                forbid(principal, action, resource)
                when {{ 9223372036854775807 + 1 > 0 }};"#
            );
            let authority = DogwoodEngine::open(&source, &history.path().join("dogwood.redb"))
                .expect("policy loads");
            let offset = authority.log_offset();
            let decision = authority
                .decide(
                    &governed(),
                    &Principal::agent(),
                    ActionRequest::Request(&http()),
                )
                .0;
            assert_eq!(authority.log_offset(), offset + 1);
            assert!(matches!(
                decision,
                Decision::Deny {
                    reason: DenyReason::InternalFault,
                    ..
                }
            ));
            assert_eq!(
                format!("{decision:?}"),
                r#"Deny { reason: InternalFault, rule: RuleId("<default-deny>"), resource: "" }"#
            );
            assert_eq!(
                decision.attribution().len(),
                usize::from(!effect.is_empty())
            );
            if let Some(attribution) = decision.attribution().first() {
                assert_eq!(attribution.annotation_id.as_deref(), Some("context"));
                assert_eq!(attribution.description.as_deref(), Some("diagnostic"));
                assert_eq!(attribution.rule.as_str(), "policy_0");
            }
            authority.poison_scope_for_test();
            assert_eq!(
                authority
                    .decide(
                        &governed(),
                        &Principal::agent(),
                        ActionRequest::Request(&http())
                    )
                    .0,
                Decision::internal_fault(),
            );
        }
    }

    #[test]
    fn determining_rule_ids_survive_staging_and_recovery() {
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        let permit = r#"@id("permit-http")
            permit(principal, action == Box::Action::"http:request", resource);"#;
        let forbid = r#"@id("forbid-http")
            forbid(principal, action == Box::Action::"http:request", resource);"#;
        let mut authority =
            DogwoodEngine::open_for_staging(&path, &Operator::unanchored()).expect("staging opens");

        for (source, allow) in [
            (format!("{permit}\n{forbid}"), false),
            (forbid.to_string(), false),
            (permit.to_string(), true),
        ] {
            let (policies, schema, _) =
                validate_and_expand(&source, &[], &Operator::unanchored()).expect("valid policy");
            authority
                .commit_staged(&policies, schema)
                .expect("policy installs");
            let lowered = LoweredPolicySet::from_str(
                &source,
                &service_schema().expect("service schema"),
                &PolicySchema::from_cedarschema_str(SCHEMA_SRC).expect("action schema"),
            )
            .expect("policy lowers");
            let rule = RuleId::from_engine(lowered.rules().last().expect("rule").cedar_policy_id);
            let token = authority
                .rule_ids
                .iter()
                .find(|(_, id)| **id == rule)
                .expect("determining token")
                .0
                .to_string();
            let attribution = vec![PolicyAttribution {
                token,
                rule: rule.clone(),
                annotation_id: Some(if allow { "permit-http" } else { "forbid-http" }.to_string()),
                description: None,
            }];
            let expected = if allow {
                Decision::Allow {
                    rule,
                    attribution,
                    resource: String::new(),
                    would_deny: None,
                }
            } else {
                Decision::Deny {
                    reason: DenyReason::Forbidden,
                    rule,
                    attribution,
                    resource: String::new(),
                }
            };
            assert_eq!(
                authority
                    .decide(
                        &governed(),
                        &Principal::agent(),
                        ActionRequest::Request(&http())
                    )
                    .0,
                expected
            );
            drop(authority);
            authority = DogwoodEngine::open_for_staging(&path, &Operator::unanchored())
                .expect("history recovers");
            assert_eq!(
                authority
                    .decide(
                        &governed(),
                        &Principal::agent(),
                        ActionRequest::Request(&http())
                    )
                    .0,
                expected
            );
        }
    }

    /// Seconds since the epoch on the system wall clock.
    fn wall_clock_secs() -> i64 {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time")
            .as_secs();
        i64::try_from(now).expect("epoch fits")
    }

    /// Consume the whole `BUDGET` in a history stamped at `at_secs`.
    fn exhaust_budget_at(path: &Path, at_secs: i64) {
        let authority = DogwoodEngine::open_with_test_clock(BUDGET, path, at_secs)
            .expect("policy installs before clock rollback");
        let request_id = permitted_http_request(&authority);
        authority
            .observe_outcome(
                &governed(),
                &Principal::agent(),
                &request_id,
                &delivered(101),
            )
            .expect("budget consumption records");
    }

    /// The number of production open paths that [`open_by_path`] covers.
    const OPEN_PATHS: usize = 4;

    /// Open `path` on the system wall clock through open path `mode`.
    fn open_by_path(mode: usize, path: &Path) -> Result<DogwoodEngine, String> {
        match mode {
            0 => DogwoodEngine::open(BUDGET, path).map_err(|error| error.to_string()),
            1 => DogwoodEngine::open_for_staging(path, &Operator::unanchored())
                .map_err(|error| error.to_string()),
            2 => {
                let file = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(path)
                    .expect("history file");
                DogwoodEngine::open_for_staging_file(
                    file,
                    path.to_path_buf(),
                    &Operator::unanchored(),
                )
                .map_err(|error| error.to_string())
            }
            _ => DogwoodEngine::open_for_staging_with_faults(path, Arc::new(FaultInjector::new()))
                .map_err(|error| error.to_string()),
        }
    }

    #[test]
    fn wall_clock_rollback_within_the_skew_bound_preserves_history_across_every_open_path() {
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        exhaust_budget_at(&path, wall_clock_secs() + 60);

        for mode in 0..OPEN_PATHS {
            let authority = open_by_path(mode, &path)
                .unwrap_or_else(|error| panic!("open mode {mode} must open: {error}"));
            assert_eq!(
                authority
                    .decide(
                        &governed(),
                        &Principal::agent(),
                        ActionRequest::Request(&http())
                    )
                    .0,
                Decision::Deny {
                    reason: DenyReason::NoMatch,
                    rule: RuleId::default_deny(),
                    attribution: Vec::new(),
                    resource: String::new(),
                },
                "open mode {mode} must retain the consumed budget after clock rollback"
            );
        }
    }

    #[test]
    fn history_stamped_beyond_the_skew_bound_is_refused_by_every_open_path() {
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        exhaust_budget_at(&path, wall_clock_secs() + 3_600);

        for mode in 0..OPEN_PATHS {
            let Err(error) = open_by_path(mode, &path) else {
                panic!("open mode {mode} must refuse a high-water mark an hour ahead of the clock");
            };
            assert!(
                error.contains("maximum allowed future skew"),
                "open mode {mode} must refuse for clock skew: {error}"
            );
        }
    }

    #[test]
    fn a_clock_behind_history_beyond_the_skew_bound_denies_until_it_returns_within_it() {
        let history = tempfile::tempdir().expect("history directory");
        let engine = DogwoodEngine::open_with_test_clock(
            BUDGET,
            &history.path().join("dogwood.redb"),
            1_000_000,
        )
        .expect("policy loads");
        let decide = || {
            engine
                .decide(
                    &governed(),
                    &Principal::agent(),
                    ActionRequest::Request(&http()),
                )
                .0
        };
        permitted_http_request(&engine);

        engine.advance_clock(-200);
        assert!(
            decide().is_allow(),
            "a clock 200 s behind history is within the bound and is decided"
        );
        engine.advance_clock(-200);
        assert_eq!(
            decide(),
            Decision::internal_fault(),
            "a clock 400 s behind history is beyond the bound and denies"
        );
        engine.advance_clock(200);
        assert!(
            decide().is_allow(),
            "a refused request does not persist once the clock is within the bound again"
        );
    }

    #[test]
    fn a_skew_refused_outcome_is_recorded_before_the_next_decision_and_survives_a_restart() {
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        let engine =
            DogwoodEngine::open_with_test_clock(BUDGET, &path, 1_000_000).expect("policy loads");
        let decide = |engine: &DogwoodEngine| {
            engine
                .decide(
                    &governed(),
                    &Principal::agent(),
                    ActionRequest::Request(&http()),
                )
                .0
        };
        let budget_spent = Decision::Deny {
            reason: DenyReason::NoMatch,
            rule: RuleId::default_deny(),
            attribution: Vec::new(),
            resource: String::new(),
        };
        let request_id = permitted_http_request(&engine);

        engine.advance_clock(-400);
        let recorded = engine.observe_outcome(
            &governed(),
            &Principal::agent(),
            &request_id,
            &delivered(101),
        );
        assert!(
            recorded.is_err(),
            "an outcome 400 s behind history is refused: {recorded:?}"
        );
        assert_eq!(
            decide(&engine),
            Decision::internal_fault(),
            "every decision denies while the outcome is still refused"
        );

        engine.advance_clock(410);
        assert_eq!(
            decide(&engine),
            budget_spent,
            "the kept outcome is recorded first, so the spent budget denies"
        );

        drop(engine);
        let reopened =
            DogwoodEngine::open_with_test_clock(BUDGET, &path, 1_000_020).expect("history reopens");
        assert_eq!(
            decide(&reopened),
            budget_spent,
            "the recorded outcome still counts after a restart"
        );
    }

    #[test]
    fn a_tool_leg_queues_behind_a_kept_coarse_outcome_and_both_count() {
        let history = tempfile::tempdir().expect("history directory");
        let fragment = crate::mcp_schema::generate_mcp_schema(
            "desk",
            r#"{"result":{"tools":[{"name":"reset","inputSchema":{"type":"object",
                "properties":{"user_name":{"type":"string"}},"required":["user_name"]}}]}}"#,
        )
        .expect("the desk schema generates");
        let engine = DogwoodEngine::open_with_test_clock_and_mcp(
            r#"
permit(principal, action == Box::Action::"mcp:call", resource);
permit(principal, action == desk::Action::"reset", resource);
forbid(principal, action == desk::Action::"reset", resource)
when temporal { formerly within 1h ( desk::Action::"reset"::response{ input.user_name: _ } ) };
"#,
            &[fragment],
            &history.path().join("dogwood.redb"),
            1_000_000,
        )
        .expect("policy loads");
        let arguments = serde_json::json!({ "user_name": "u" });
        fn call(arguments: Option<&serde_json::Value>) -> Request<'_> {
            Request::McpCall {
                server: "desk",
                method: "tools/call",
                tool: Some("reset"),
                prompt: None,
                uri: None,
                arguments,
            }
        }
        let refine = |engine: &DogwoodEngine| {
            engine.decide_recording(
                &governed(),
                &Principal::agent(),
                ActionRequest::Request(&call(Some(&arguments))),
            )
        };
        let (decision, coarse) = engine.decide(
            &governed(),
            &Principal::agent(),
            ActionRequest::Request(&call(None)),
        );
        assert!(decision.is_allow());
        let (decision, request_id, input) = refine(&engine);
        assert!(decision.is_allow(), "the first reset is in budget");
        let pending = engine.pending_tool_response(
            request_id.expect("a tool request id"),
            crate::schema::ActionIdentity::mcp_tool("desk", "reset"),
            input.expect("the recorded input"),
        );

        engine.advance_clock(-400);
        let coarse = engine.observe_outcome(
            &governed(),
            &Principal::agent(),
            &coarse.expect("a coarse request id"),
            &Outcome::Mcp {
                server: "desk",
                method: "tools/call",
                tool: Some("reset"),
                prompt: None,
                uri: None,
            },
        );
        assert!(
            matches!(coarse, Err(PolicyError::OutcomeKept(_))),
            "a refused coarse outcome is kept, not lost: {coarse:?}"
        );
        let tool = engine.observe_tool_response(pending, crate::McpReply::Result, None);
        assert!(
            matches!(tool, Err(PolicyError::OutcomeKept(_))),
            "the tool leg queues behind it: {tool:?}"
        );

        engine.advance_clock(410);
        let (decision, ..) = refine(&engine);
        assert!(
            !decision.is_allow(),
            "once the clock recovers, the kept tool leg counts toward the budget"
        );
    }

    #[test]
    fn only_the_complete_clock_skew_rejection_is_retryable() {
        let clock = "durable timestamp 1000000000000002 is 400000000002 ns ahead of the current clock 999600000000000, exceeding the maximum allowed future skew of 300000000000 ns; refusing the operation rather than issuing future-dated timestamps";
        assert!(matches!(
            SubmissionError::from_durable(DurableError::Rejected(clock.into())),
            SubmissionError::ClockSkew(_)
        ));
        for error in [
            DurableError::Log(clock.into()),
            DurableError::Log("injected storage write failed".into()),
            DurableError::Rejected("durable timestamp space is exhausted at i64::MAX; refusing the operation rather than reusing a timestamp".into()),
            DurableError::Rejected("policy rejected".into()),
            DurableError::Rejected(format!("prefix {clock}")),
            DurableError::Rejected(format!("{clock} suffix")),
            DurableError::Rejected(clock.replace("400000000002", "400000000001")),
            DurableError::Rejected(clock.replace("300000000000", "-1")),
            DurableError::Rejected(clock.replace("999600000000000", "not-a-number")),
            DurableError::BadEvent(clock.into()),
            DurableError::NoPolicy,
        ] {
            let original_message = error.to_string();
            let classified = SubmissionError::from_durable(error);
            assert_eq!(classified.to_string(), original_message);
            assert!(matches!(classified, SubmissionError::Other(_)));
        }
    }

    fn history_with_a_kept_outcome() -> (tempfile::TempDir, Arc<DogwoodEngine>) {
        let history = tempfile::tempdir().expect("history directory");
        let engine = Arc::new(
            DogwoodEngine::open_with_test_clock(
                BUDGET,
                &history.path().join("dogwood.redb"),
                1_000_000,
            )
            .expect("policy loads"),
        );
        engine
            .set_periodic_history(u32::MAX, Duration::from_secs(3600))
            .expect("automatic flush thresholds remain out of reach");
        let request_id = permitted_http_request(&engine);
        engine.flush_history().expect("the request is persisted");
        engine.advance_clock(-400);
        let outcome = engine.observe_outcome(
            &governed(),
            &Principal::agent(),
            &request_id,
            &delivered(101),
        );
        assert!(
            matches!(outcome, Err(PolicyError::OutcomeKept(_))),
            "{outcome:?}"
        );
        (history, engine)
    }

    #[test]
    fn explicit_flush_persists_accepted_events_while_an_outcome_waits_for_clock() {
        let history = tempfile::tempdir().expect("history directory");
        let engine = DogwoodEngine::open_with_test_clock(
            BUDGET,
            &history.path().join("dogwood.redb"),
            1_000_000,
        )
        .expect("policy opens");
        engine
            .set_periodic_history(u32::MAX, Duration::from_secs(3600))
            .expect("disable automatic flush thresholds");
        let request_id = permitted_http_request(&engine);
        let accepted = engine.engine.lock().expect("engine lock").log_offset();
        engine.advance_clock(-400);
        assert!(matches!(
            engine.observe_outcome(&governed(), &Principal::agent(), &request_id, &delivered(1)),
            Err(PolicyError::OutcomeKept(_))
        ));
        let copied_offset = |name: &str| {
            let _lock = engine
                .engine
                .lock()
                .expect("copy excludes concurrent writes");
            let copy = history.path().join(name);
            std::fs::copy(history.path().join("dogwood.redb"), &copy).expect("copy live history");
            DurableLog::open(copy)
                .expect("copied log opens")
                .next_offset()
        };
        assert!(
            copied_offset("before.redb") < accepted,
            "control: new events are unsynced"
        );
        let result = engine.flush_history();
        assert!(
            matches!(result, Err(PolicyError::OutcomeKept(_))),
            "{result:?}"
        );
        assert_eq!(
            copied_offset("after.redb"),
            accepted,
            "accepted events must persist even while the clock refuses the outcome"
        );
        assert_eq!(
            engine.pending_outcomes.lock().expect("pending lock").len(),
            1
        );
        engine.advance_clock(410);
    }

    #[test]
    fn explicit_history_flush_reports_an_outcome_that_is_still_refused() {
        let (_history, engine) = history_with_a_kept_outcome();
        let flush = engine.flush_history();
        assert!(
            matches!(flush, Err(PolicyError::OutcomeKept(_))),
            "a successful flush must not leave a refused outcome unreported: {flush:?}"
        );
        assert_eq!(
            engine
                .pending_outcomes
                .lock()
                .expect("pending outcomes")
                .len(),
            1
        );
        engine.advance_clock(410);
    }

    #[test]
    fn explicit_history_flush_persists_a_kept_outcome_before_engine_drop() {
        let (history, engine) = history_with_a_kept_outcome();
        let recovered_allows = |name: &str| {
            let copied = history.path().join(name);
            std::fs::copy(history.path().join("dogwood.redb"), &copied)
                .expect("copy the persisted history");
            let recovered = DogwoodEngine::open_with_test_clock(BUDGET, &copied, 1_000_020)
                .expect("copied history recovers");
            recovered
                .decide(
                    &governed(),
                    &Principal::agent(),
                    ActionRequest::Request(&http()),
                )
                .0
                .is_allow()
        };
        assert!(
            recovered_allows("before.redb"),
            "the control excludes the kept outcome"
        );
        engine.advance_clock(410);
        engine
            .flush_history()
            .expect("the recovered clock permits the kept outcome");
        assert!(
            !recovered_allows("after.redb"),
            "explicit flush must persist the completed outcome before engine Drop"
        );
        assert!(
            engine
                .pending_outcomes
                .lock()
                .expect("pending outcomes")
                .is_empty()
        );
        assert_eq!(
            Arc::strong_count(&engine),
            1,
            "the original engine remains alive"
        );
    }

    #[test]
    fn a_kept_outcome_is_recorded_when_the_engine_shuts_down() {
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        let engine =
            DogwoodEngine::open_with_test_clock(BUDGET, &path, 1_000_000).expect("policy loads");
        let request_id = permitted_http_request(&engine);
        engine.advance_clock(-400);
        assert!(
            engine
                .observe_outcome(
                    &governed(),
                    &Principal::agent(),
                    &request_id,
                    &delivered(101),
                )
                .is_err(),
            "an outcome 400 s behind history is refused"
        );

        engine.advance_clock(410);
        drop(engine);
        let reopened =
            DogwoodEngine::open_with_test_clock(BUDGET, &path, 1_000_020).expect("history reopens");
        assert_eq!(
            reopened
                .decide(
                    &governed(),
                    &Principal::agent(),
                    ActionRequest::Request(&http()),
                )
                .0,
            Decision::Deny {
                reason: DenyReason::NoMatch,
                rule: RuleId::default_deny(),
                attribution: Vec::new(),
                resource: String::new(),
            },
            "the outcome kept at shutdown counts after a restart with no request in between"
        );
    }

    #[test]
    fn recovery_checkpoints_a_backlog_that_reaches_the_interval() {
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        for _ in 0..3 {
            let engine = DogwoodEngine::open(BUDGET, &path).expect("policy loads");
            let request_id = permitted_http_request(&engine);
            engine
                .observe_outcome(
                    &governed(),
                    &Principal::agent(),
                    &request_id,
                    &delivered(10),
                )
                .expect("history records");
        }
        let snapshot = || {
            DurableLog::open(&path)
                .expect("log opens")
                .get_snapshot()
                .expect("snapshot slot")
        };
        let recover = |interval| {
            let log = DurableLog::open(&path).expect("log opens");
            drop(recover_history(log, path.clone(), durable_config(), interval).expect("recovers"));
        };

        recover(u64::MAX);
        assert_eq!(
            snapshot(),
            None,
            "a backlog below the interval must not checkpoint"
        );

        recover(6);
        assert!(
            snapshot().is_some(),
            "a backlog at the interval must checkpoint on recovery"
        );
    }

    /// Two `count_within` calls in one rule, so expansion mints two gensyms.
    const TWO_MACRO_CALLS: &str = r#"
permit(principal == Box::Agent::"self", action == Box::Action::"http:request", resource)
when temporal {
    (exists (a: Long). ((count_within(60s, Box::Action::"http:request"::response{ input.host: _ })) == a && a < 10))
    && (exists (b: Long). ((count_within(120s, Box::Action::"http:request"::response{ input.host: _ })) == b && b < 20))
};
"#;

    /// The `Timepoint` binder names an expanded policy carries, in order.
    fn timepoint_binders(expanded: &str) -> Vec<String> {
        expanded
            .split('(')
            .filter_map(|segment| segment.split_once(": Timepoint)"))
            .map(|(name, _)| name.to_string())
            .collect()
    }

    #[test]
    #[ignore = "Dogwood 1.1.2 temporal gensyms are not stable: #59"]
    fn expansion_is_stable_under_whitespace_and_keeps_each_call_distinct() {
        let expanded = |source: &str| {
            parse_policy_source(source)
                .expect("the policy expands")
                .join("\n")
        };
        let spaced_source = TWO_MACRO_CALLS.replace("(count_within(120s", "(   count_within(120s");
        assert_ne!(
            spaced_source, TWO_MACRO_CALLS,
            "the edit must change the source"
        );

        let compact = expanded(TWO_MACRO_CALLS);
        assert_eq!(
            compact,
            expanded(&spaced_source),
            "whitespace before a macro call must not change expanded source"
        );

        let binders = timepoint_binders(&compact);
        assert_eq!(
            binders.len(),
            2,
            "two calls must mint two binders: {compact}"
        );
        assert_ne!(
            binders[0], binders[1],
            "separate calls must keep distinct binders: {compact}"
        );
    }

    #[test]
    fn a_generated_binder_never_takes_an_authored_name() {
        for ordinal in 0..TWO_MACRO_CALLS.len() + 64 {
            let authored = format!("t_{ordinal}");
            let source = TWO_MACRO_CALLS
                .replace("(a: Long)", &format!("({authored}: Long)"))
                .replace("== a &&", &format!("== {authored} &&"))
                .replace("a < 10", &format!("{authored} < 10"));
            let expanded = parse_policy_source(&source)
                .expect("the policy expands")
                .join("\n");

            assert!(
                !timepoint_binders(&expanded).contains(&authored),
                "a generated binder must not take the authored `{authored}`: {expanded}"
            );
        }
    }

    #[test]
    fn a_descriptor_open_writes_the_opened_history_after_a_path_swap() {
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        let opened = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .expect("history descriptor");

        // A valid history, so a reopen by path succeeds and the assertions decide.
        let decoy = history.path().join("decoy.redb");
        drop(DogwoodEngine::open(BUDGET, &decoy).expect("decoy history"));
        let decoy_bytes = std::fs::read(&decoy).expect("decoy reads");
        let moved = path.with_extension("moved");
        std::fs::rename(&path, &moved).expect("move the opened history");
        std::fs::rename(&decoy, &path).expect("swap a valid history into the path");

        let authority =
            DogwoodEngine::open_for_staging_file(opened, path.clone(), &Operator::unanchored())
                .expect("descriptor open");
        drop(authority);

        assert!(
            !std::fs::read(&moved)
                .expect("opened history reads")
                .is_empty(),
            "the write must land on the opened file"
        );
        assert_eq!(
            std::fs::read(&path).expect("path reads"),
            decoy_bytes,
            "the file swapped into the path must stay untouched"
        );
    }

    fn delivered(bytes: usize) -> Outcome<'static> {
        Outcome::Http {
            host: "api.example.com",
            port: 443,
            method: "POST",
            path: "/v1",
            delivery: crate::Delivery::Completed { bytes },
            status: Some(200),
            intercepted: true,
            websocket: false,
        }
    }

    fn http() -> Request<'static> {
        Request::Http {
            host: "api.example.com",
            port: 443,
            method: "POST",
            path: "/v1",
            body_bytes: 10,
            intercepted: true,
            websocket: false,
        }
    }

    fn permitted_http_request(engine: &DogwoodEngine) -> RequestId {
        let (decision, request_id) = engine.decide(
            &governed(),
            &Principal::agent(),
            ActionRequest::Request(&http()),
        );
        assert!(decision.is_allow(), "the fixture request must be permitted");
        request_id.expect("a submitted request has an identifier")
    }

    #[test]
    fn a_poisoned_lock_denies_every_later_decision() {
        // The engine is a large body of vendored code behind a `Mutex`. A panic inside
        // it poisons the lock, and the only safe reading of a poisoned lock is that the
        // engine's state is untrustworthy — so every later decision must DENY.
        //
        // Recovering the guard with `into_inner()` and continuing would be a fail-open:
        // the temporal history could be torn mid-update, silently under-reporting the
        // very events a `forbid` depends on. Denying permanently is a liveness cost
        // (the box stops making outbound progress) taken deliberately over that.
        let engine = engine();
        let request_id = permitted_http_request(&engine);

        // Poison the lock by panicking while holding it.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = engine.authority.engine.lock().expect("not yet poisoned");
            panic!("simulated engine panic");
        }));
        assert!(result.is_err(), "the panic happened");
        assert!(
            engine.authority.engine.is_poisoned(),
            "the lock is poisoned"
        );

        // Every subsequent verdict is a denial, not a permit.
        for _ in 0..3 {
            let verdict = engine
                .decide(
                    &governed(),
                    &Principal::agent(),
                    ActionRequest::Request(&http()),
                )
                .0;
            assert!(
                matches!(
                    verdict,
                    Decision::Deny {
                        reason: DenyReason::InternalFault,
                        ..
                    }
                ),
                "a poisoned lock must deny as an internal fault, got {verdict:?}"
            );
        }

        // And a history submission surfaces the failure rather than reporting success,
        // so a caller cannot mistake a lost event for a recorded one.
        assert!(
            engine
                .observe_outcome(
                    &governed(),
                    &Principal::agent(),
                    &request_id,
                    &Outcome::Http {
                        host: "api.example.com",
                        port: 443,
                        method: "POST",
                        path: "/v1",
                        delivery: crate::Delivery::Completed { bytes: 10 },
                        status: Some(200),
                        intercepted: true,
                        websocket: false,
                    }
                )
                .is_err(),
            "recording into a poisoned engine must fail loudly"
        );
    }

    #[test]
    fn a_denied_request_cannot_age_out_a_budget() {
        // The defect this pins: with an event *counter* as the clock, `within 60s` meant
        // "the last 60 events", so a workload that spun cheap DENIED requests aged its own
        // budget out and egressed unboundedly — 57 denials reopened a 100-byte/60s budget
        // while delivering nothing. A window must advance with time, not with traffic.
        let engine = engine_with_clock(1_000);
        let egress = Principal::agent();

        // Exhaust the budget with real deliveries.
        for _ in 0..2 {
            let request_id = permitted_http_request(&engine);
            engine
                .observe_outcome(&governed(), &egress, &request_id, &delivered(60))
                .expect("records");
        }
        assert!(
            !engine
                .decide(&governed(), &egress, ActionRequest::Request(&http()))
                .0
                .is_allow(),
            "budget closed"
        );

        // Now make noise: many denied requests, no clock movement, nothing delivered.
        for _ in 0..500 {
            assert!(
                !engine
                    .decide(&governed(), &egress, ActionRequest::Request(&http()))
                    .0
                    .is_allow(),
                "a denied request must not reopen the budget"
            );
        }
    }

    #[test]
    fn a_budget_reopens_only_after_the_window_really_elapses() {
        // The other half: the window must actually expire. If it never did, a single burst
        // would deny forever and the box would stop making progress.
        let engine = engine_with_clock(1_000);
        let egress = Principal::agent();

        for _ in 0..2 {
            let request_id = permitted_http_request(&engine);
            engine
                .observe_outcome(&governed(), &egress, &request_id, &delivered(60))
                .expect("records");
        }
        assert!(
            !engine
                .decide(&governed(), &egress, ActionRequest::Request(&http()))
                .0
                .is_allow(),
            "budget closed"
        );

        // Still inside the 60s window.
        engine.advance_clock(59);
        assert!(
            !engine
                .decide(&governed(), &egress, ActionRequest::Request(&http()))
                .0
                .is_allow(),
            "the window has not elapsed yet"
        );

        // Past it: the old deliveries fall out of the sum.
        engine.advance_clock(2);
        assert!(
            engine
                .decide(&governed(), &egress, ActionRequest::Request(&http()))
                .0
                .is_allow(),
            "the budget must reopen once the window truly elapses"
        );
    }
    #[test]
    fn a_temporal_predicate_matches_the_action_namespace_it_is_written_with() {
        // Regression guard for a silent fail-open. A temporal predicate matches on
        // action AND kind AND namespace; the parser splits the policy's
        // `Box::Action::"http:request"` into namespace ["Box", "Action"]. An empty namespace here
        // compiles, loads, validates — and then matches nothing, so every temporal rule
        // silently permits. This asserts the budget actually trips, which it cannot do
        // unless the namespace agrees.
        let engine = engine();
        let outcome = Outcome::Http {
            host: "api.example.com",
            port: 443,
            method: "POST",
            path: "/v1",
            delivery: crate::Delivery::Completed { bytes: 150 },
            status: Some(200),
            intercepted: true,
            websocket: false,
        };
        let request_id = permitted_http_request(&engine);
        engine
            .observe_outcome(&governed(), &Principal::agent(), &request_id, &outcome)
            .expect("records");
        assert!(
            !engine
                .decide(
                    &governed(),
                    &Principal::agent(),
                    ActionRequest::Request(&http())
                )
                .0
                .is_allow(),
            "a recorded 150-byte delivery must exhaust a 100-byte budget; if this \
             allows, the predicate is not matching the recorded event at all"
        );
    }

    fn counting_window(seconds: u64) -> String {
        format!(
            r#"
permit(principal == Box::Agent::"self", action == Box::Action::"shell:exec", resource)
when temporal {{
    exists (total: Long). (
        (count for (t: Timepoint). where (
            formerly within {seconds}s (
                Box::Action::"shell:exec"::request{{ input.program: _ }} && tp(t)
            )
        )) == total
        && total < 1000000000
    )
}};
"#
        )
    }

    fn exec() -> Request<'static> {
        Request::ShellExec {
            command: "printf ok",
            program: "printf",
            args: &[],
            cwd: "/",
        }
    }

    struct Growth {
        bytes_at_half: u64,
        bytes_at_end: u64,
        reopen_at_half: Duration,
        reopen_at_end: Duration,
        append_first_half: Duration,
        append_second_half: Duration,
    }

    fn ratio(treatment: Duration, control: Duration) -> f64 {
        treatment.as_secs_f64() / control.as_secs_f64().max(f64::EPSILON)
    }

    /// Append `events` one second apart under `policy`, reopening the store halfway and at the end.
    fn grow_history(policy: &str, events: usize) -> Growth {
        const START: i64 = 1_000_000;
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        let agent = Principal::agent();
        let append = |engine: &DogwoodEngine, count: usize| {
            let started = std::time::Instant::now();
            for _ in 0..count {
                engine.advance_clock(1);
                assert!(
                    engine
                        .decide(&governed(), &agent, ActionRequest::Request(&exec()))
                        .0
                        .is_allow()
                );
            }
            started.elapsed()
        };
        let reopen = |at: i64| {
            let mut timings = Vec::with_capacity(3);
            let mut engine = None;
            for _ in 0..3 {
                drop(engine.take());
                let started = std::time::Instant::now();
                engine = Some(
                    DogwoodEngine::open_with_test_clock(policy, &path, at)
                        .expect("history recovers"),
                );
                timings.push(started.elapsed());
            }
            timings.sort_unstable();
            (engine.expect("an engine"), timings[1])
        };
        let half = events / 2;
        let engine = DogwoodEngine::open_with_test_clock(policy, &path, START).expect("opens");
        let append_first_half = append(&engine, half);
        drop(engine);
        let bytes_at_half = std::fs::metadata(&path).expect("history file").len();
        let (engine, reopen_at_half) = reopen(START + half as i64);
        let append_second_half = append(&engine, events - half);
        drop(engine);
        let bytes_at_end = std::fs::metadata(&path).expect("history file").len();
        let (engine, reopen_at_end) = reopen(START + events as i64);
        drop(engine);
        Growth {
            bytes_at_half,
            bytes_at_end,
            reopen_at_half,
            reopen_at_end,
            append_first_half,
            append_second_half,
        }
    }

    #[test]
    #[ignore = "forty thousand durable appends, minutes long: run by hand with --ignored"]
    fn history_size_and_recovery_time_follow_the_deepest_window_and_not_the_event_count() {
        const EVENTS: usize = 20_000;
        const LARGEST_STEADY_GROWTH: f64 = 1.25;
        const LARGEST_REOPEN_GROWTH: f64 = 1.5;
        let minute = grow_history(&counting_window(60), EVENTS);
        let day = grow_history(&counting_window(24 * 3600), EVENTS);
        for (name, growth) in [("60 s window", &minute), ("24 h window", &day)] {
            // Past the harness capture, so a hand run shows the measurement.
            #[allow(
                clippy::disallowed_methods,
                reason = "a test measurement, not a box message"
            )]
            let _ = writeln!(
                std::io::stderr().lock(),
                "NFR-06 {name}: {} bytes after {} events, {} bytes after {EVENTS}; reopen {:?} then \
                 {:?}; appends took {:?} then {:?}",
                growth.bytes_at_half,
                EVENTS / 2,
                growth.bytes_at_end,
                growth.reopen_at_half,
                growth.reopen_at_end,
                growth.append_first_half,
                growth.append_second_half
            );
        }
        let size_growth = minute.bytes_at_end as f64 / minute.bytes_at_half.max(1) as f64;
        let reopen_growth = ratio(minute.reopen_at_end, minute.reopen_at_half);
        assert!(
            size_growth <= LARGEST_STEADY_GROWTH,
            "under a 60 s window the history grew from {} to {} bytes between {} and {EVENTS} \
             events (ratio {size_growth:.2}, limit {LARGEST_STEADY_GROWTH}): history is not pruned \
             to the window",
            minute.bytes_at_half,
            minute.bytes_at_end,
            EVENTS / 2
        );
        assert!(
            reopen_growth <= LARGEST_REOPEN_GROWTH,
            "under a 60 s window reopening took {:?} after {EVENTS} events against {:?} after {} \
             (ratio {reopen_growth:.2}, limit {LARGEST_REOPEN_GROWTH}): recovery time follows the \
             event count",
            minute.reopen_at_end,
            minute.reopen_at_half,
            EVENTS / 2
        );
        let day_growth = day.bytes_at_end as i64 - day.bytes_at_half as i64;
        let minute_growth = minute.bytes_at_end as i64 - minute.bytes_at_half as i64;
        assert!(
            day_growth > minute_growth,
            "between {} and {EVENTS} events the 24 h window grew by {day_growth} bytes and the 60 s \
             window by {minute_growth}: the window is not what decides what history keeps",
            EVENTS / 2
        );
    }

    #[test]
    fn recorded_history_survives_reopening_the_store() {
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        let egress = Principal::agent();

        let offset_before_reopen = {
            let engine = DogwoodEngine::open(BUDGET, &path).expect("policy loads");
            let request_id = permitted_http_request(&engine);
            engine
                .observe_outcome(&governed(), &egress, &request_id, &delivered(150))
                .expect("history records");
            engine.log_offset()
        };

        let recovered = DogwoodEngine::open(BUDGET, &path).expect("history recovers");
        assert_eq!(
            recovered.log_offset(),
            offset_before_reopen,
            "reopening an unchanged policy must not append another install record"
        );
        assert!(
            !recovered
                .decide(&governed(), &egress, ActionRequest::Request(&http()))
                .0
                .is_allow(),
            "the recovered delivery must keep the budget closed"
        );
    }

    #[test]
    fn policy_reconciliation_does_not_checkpoint() {
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        let (policies, schema, _) =
            validate_and_expand(BUDGET, &[], &Operator::unanchored()).expect("policy validates");
        let changed = format!(
            r#"permit(principal == Box::Agent::"self", action == Box::Action::"fs:read", resource);

{BUDGET}
"#
        );
        let (changed_policies, changed_schema, _) =
            validate_and_expand(&changed, &[], &Operator::unanchored())
                .expect("changed policy validates");
        let faults = Arc::new(FaultInjector::new());
        let config = DurableConfig::new(SNAPSHOT_INTERVAL).with_fault_injector(Arc::clone(&faults));
        let mut engine =
            DurableTemporalEngine::open_with_config(&path, config).expect("history opens");

        faults.arm(FaultPoint::CheckpointBeforePrune);
        let worker = std::thread::spawn(move || {
            let result = reconcile_policy_set(&mut engine, &policies, &[], &schema)
                .and_then(|()| {
                    reconcile_policy_set(&mut engine, &changed_policies, &[], &changed_schema)
                })
                .and_then(|()| {
                    reconcile_policy_set(&mut engine, &changed_policies, &[], &changed_schema)
                });
            (result, engine)
        });
        let checkpointed_before_release = faults.wait_until_reached(Duration::from_millis(250));
        faults.release();
        let (result, _engine) = worker.join().expect("reconciliation exits");
        let checkpointed = checkpointed_before_release || faults.wait_until_reached(Duration::ZERO);

        result.expect("policies reconcile");
        assert!(!checkpointed, "policy reconciliation must not checkpoint");
    }

    #[test]
    fn boot_installs_canonical_schema_then_appends_mcp_fragments() {
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        let first = crate::mcp_schema::generate_mcp_schema(
            "issues-mcp",
            r#"{
                "result": {
                    "tools": [{
                        "name": "Search",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"query": {"type": "string"}},
                            "required": ["query"]
                        }
                    }]
                }
            }"#,
        )
        .expect("first MCP fragment");
        let second = crate::mcp_schema::generate_mcp_schema(
            "aws-mcp",
            r#"{
                "result": {
                    "tools": [{
                        "name": "Lookup",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"account": {"type": "string"}},
                            "required": ["account"]
                        }
                    }]
                }
            }"#,
        )
        .expect("second MCP fragment");
        let fragments = vec![first, second];
        let expected = action_schema(&fragments).expect("effective schema");

        let (authority, _) = DogwoodEngine::open_with_mcp_schemas(
            BUDGET,
            &fragments,
            &path,
            &Operator::unanchored(),
        )
        .expect("schema fragments install");
        let offset = authority.log_offset();
        assert_eq!(
            authority
                .engine
                .lock()
                .expect("engine is available")
                .action_schema()
                .as_deref(),
            Some(expected.source.as_str()),
            "the stored schema must be canonical followed by every MCP fragment"
        );
        drop(authority);

        let log = DurableLog::open(&path).expect("reopen durable log");
        let mut schema_changes = Vec::new();
        log.scan_from(0, |_, bytes| {
            match Record::decode(bytes).expect("record decodes") {
                Record::SetActionSchema { action_schema, .. } => {
                    schema_changes.push(("set", action_schema));
                }
                Record::AppendActionSchema { fragment, .. } => {
                    schema_changes.push(("append", fragment));
                }
                _ => {}
            }
        })
        .expect("scan schema changes");
        assert_eq!(
            schema_changes,
            vec![
                ("set", SCHEMA_SRC.to_string()),
                ("append", fragments[0].clone()),
                ("append", fragments[1].clone()),
            ],
            "the durable install must set the canonical schema before appending each fragment"
        );
        drop(log);

        let (reopened, _) = DogwoodEngine::open_with_mcp_schemas(
            BUDGET,
            &fragments,
            &path,
            &Operator::unanchored(),
        )
        .expect("the unchanged schema reopens");
        assert_eq!(
            reopened.log_offset(),
            offset,
            "an unchanged effective schema must not append the fragments again"
        );
    }

    /// The same budget as `BUDGET`, written with the shipped `sum_within` macro.
    const MACRO_BUDGET: &str = r#"
permit(principal == Box::Agent::"self", action == Box::Action::"http:request", resource)
when temporal {
    exists (total: Long). (
        (sum_within(b, 60s, Box::Action::"http:request"::response{ input.host: _, input.body_bytes: b })) == total
        && total < 100
    )
};
"#;

    #[test]
    #[ignore = "Dogwood 1.1.2 temporal gensyms are not stable: #59"]
    fn a_whitespace_only_edit_keeps_an_exhausted_macro_budget_closed() {
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        let egress = Principal::agent();

        {
            let engine = DogwoodEngine::open(MACRO_BUDGET, &path).expect("policy loads");
            let request_id = permitted_http_request(&engine);
            engine
                .observe_outcome(&governed(), &egress, &request_id, &delivered(150))
                .expect("history records");
            assert!(
                !engine
                    .decide(&governed(), &egress, ActionRequest::Request(&http()))
                    .0
                    .is_allow(),
                "a 150-byte delivery must exhaust a 100-byte budget"
            );
        }

        let reformatted = MACRO_BUDGET.replace("(sum_within(b,", "(   sum_within(b,");
        assert_ne!(reformatted, MACRO_BUDGET, "the edit must change the source");
        let recovered = DogwoodEngine::open(&reformatted, &path).expect("reformatted bundle loads");
        assert!(
            !recovered
                .decide(&governed(), &egress, ActionRequest::Request(&http()))
                .0
                .is_allow(),
            "a whitespace-only edit must not reopen an exhausted budget"
        );
    }

    #[test]
    fn unchanged_statements_keep_their_history_when_the_bundle_changes() {
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        let egress = Principal::agent();

        {
            let engine = DogwoodEngine::open(BUDGET, &path).expect("policy loads");
            let request_id = permitted_http_request(&engine);
            engine
                .observe_outcome(&governed(), &egress, &request_id, &delivered(150))
                .expect("history records");
        }

        let changed = format!(
            r#"permit(principal == Box::Agent::"self", action == Box::Action::"fs:read", resource);

{BUDGET}
"#
        );
        let recovered = DogwoodEngine::open(&changed, &path).expect("changed bundle loads");
        assert!(
            !recovered
                .decide(&governed(), &egress, ActionRequest::Request(&http()))
                .0
                .is_allow(),
            "inserting an unrelated statement must not reset an unchanged budget"
        );
    }

    fn located(locations: &[(&str, &str)]) -> Operator {
        Operator::unanchored()
            .anchored_at("/nonexistent-box-home/dev")
            .with_locations(
                locations
                    .iter()
                    .map(|(name, directory)| ((*name).to_string(), vec![PathBuf::from(directory)])),
            )
            .expect("the locations resolve")
    }

    fn located_write(engine: &DogwoodEngine, path: &str) -> bool {
        let approved = crate::path::ApprovedPath::interpreter_resolved(path);
        let (decision, request_id) = engine.decide(
            &governed(),
            &Principal::agent(),
            ActionRequest::Request(&Request::Fs {
                path: &approved,
                operation: crate::request::FsOperation::WriteContent,
            }),
        );
        if !decision.is_allow() {
            return false;
        }
        engine
            .observe_outcome(
                &governed(),
                &Principal::agent(),
                &request_id.expect("an allow carries a request id"),
                &Outcome::Fs {
                    path: Path::new(path),
                    operation: crate::request::FsOperation::WriteContent,
                    result: crate::FsResult::Completed,
                },
            )
            .expect("the outcome records");
        true
    }

    #[test]
    fn a_box_with_locations_stores_its_generated_base_schema() {
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        let operator = located(&[("project", "/work")]);
        let base = base_schema(operator.locations()).expect("the base schema generates");

        let (engine, _) = DogwoodEngine::open_with_mcp_schemas(BUDGET, &[], &path, &operator)
            .expect("the policy loads");
        assert_eq!(
            engine
                .engine
                .lock()
                .expect("engine is available")
                .action_schema()
                .as_deref(),
            Some(base.as_ref())
        );
        assert_ne!(base.as_ref(), SCHEMA_SRC);
    }

    /// A budget per location set over many windows, so a sawtooth that only the first window
    /// passes fails here.
    #[test]
    fn a_location_budget_holds_in_each_window_and_counts_every_path_in_the_location() {
        let source = r#"
permit (principal, action == Box::Action::"fs:write", resource)
when temporal {
    exists (total: Long). (
        (count for (t: Timepoint). where (
            formerly within 60s (
                Box::Action::"fs:write"::response{ input.locations.project: true } && tp(t)
            )
        )) == total
        && total < 2
    )
};
"#;
        let history = tempfile::tempdir().expect("history directory");
        let engine = DogwoodEngine::open_with_test_clock_under(
            source,
            &[],
            &located(&[("project", "/work"), ("docs", "/work/docs")]),
            &history.path().join("dogwood.redb"),
            1_000_000,
        )
        .expect("policy loads");

        for window in 0..6 {
            assert!(located_write(&engine, &format!("/work/src/{window}-a")));
            assert!(located_write(&engine, &format!("/work/docs/{window}-b")));
            for directory in ["/work/src", "/work/docs"] {
                assert!(
                    !located_write(&engine, &format!("{directory}/{window}-c")),
                    "window {window}: writes in {{project}} and {{project, docs}} spend one budget"
                );
            }
            engine.advance_clock(61);
        }
    }

    /// The previous release's Box schema, which has no `locations` record.
    const PREVIOUS_RELEASE: &str = include_str!("../tests/fixtures/actions-v0.2.2.cedarschema");

    const WRITE_BUDGET: &str = r#"
permit (principal, action == Box::Action::"fs:write", resource)
when temporal {
    exists (total: Long). (
        (count for (t: Timepoint). where (
            formerly within 1h (
                Box::Action::"fs:write"::response{ input.path: _ } && tp(t)
            )
        )) == total
        && total < 3
    )
};
"#;

    /// Submit a request and a completed response for one write, spelled as the previous release
    /// records them, and return the request's verdict.
    fn previous_release_write(engine: &mut DurableTemporalEngine, path: &str) -> Option<bool> {
        let fields = || {
            vec![
                (attr::PATH, Value::String(path.to_string())),
                (
                    attr::OPERATION,
                    fs_operation_value(crate::request::FsOperation::WriteContent),
                ),
            ]
        };
        let request = with_fields(
            Event::builder_for(FIXED_ACTION_NAMESPACE, action::FS_WRITE, KIND_REQUEST),
            &governed(),
            &Principal::agent(),
            fields(),
        );
        let verdict = match engine.submit(request).expect("the request submits").outcome {
            DurableOutcome::Decision(response) => {
                assert_eq!(
                    response.diagnostics().errors().count(),
                    0,
                    "the decision evaluates"
                );
                Some(response.decision() == DogwoodDecision::Allow)
            }
            _ => None,
        };
        let response = with_output_fields(
            with_fields(
                Event::builder_for(FIXED_ACTION_NAMESPACE, action::FS_WRITE, KIND_RESPONSE),
                &governed(),
                &Principal::agent(),
                fields(),
            ),
            vec![(
                attr::RESULT,
                Value::Entity {
                    ty: crate::schema::FS_RESPONSE_RESULT_TYPE.to_string(),
                    id: "completed".to_string(),
                },
            )],
        );
        engine.submit(response).expect("the response submits");
        verdict
    }

    /// A box the previous release created opens under the always-present `locations` record with
    /// its budget's history intact, and the previous release opens it again after.
    #[test]
    fn a_history_from_the_previous_release_opens_with_the_locations_record_and_back() {
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        let (canonical, _, _) = validate_and_expand(WRITE_BUDGET, &[], &Operator::unanchored())
            .expect("the budget validates");
        assert!(!PREVIOUS_RELEASE.contains("locations"));

        let mut previous = open_history(&path, durable_config()).expect("history opens");
        previous
            .install(
                &canonical.join("\n"),
                PREVIOUS_RELEASE,
                Some(EVENTS_DWSCHEMA),
                None,
            )
            .expect("the previous release installs");
        assert_eq!(previous_release_write(&mut previous, "/work/a"), Some(true));
        drop(previous);

        let current = DogwoodEngine::open(WRITE_BUDGET, &path).expect("this build opens it");
        assert!(located_write(&current, "/work/b"));
        assert!(located_write(&current, "/work/c"));
        assert!(
            !located_write(&current, "/work/d"),
            "the previous release's write and this build's two count together"
        );
        drop(current);

        let mut rolled_back = open_history(&path, durable_config()).expect("history opens");
        rolled_back
            .batch(vec![Verb::SetActionSchema {
                action_schema: PREVIOUS_RELEASE.to_string(),
            }])
            .expect("the previous release restores its schema");
        assert_eq!(
            previous_release_write(&mut rolled_back, "/work/e"),
            Some(false),
            "the previous release counts the events this build recorded with `locations`"
        );
    }

    /// An event the previous release recorded has no `locations`, so a budget on a location skips it.
    #[test]
    fn a_location_budget_does_not_count_an_event_the_previous_release_recorded() {
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        let (canonical, _, _) = validate_and_expand(WRITE_BUDGET, &[], &Operator::unanchored())
            .expect("the budget validates");
        let mut previous = open_history(&path, durable_config()).expect("history opens");
        previous
            .install(
                &canonical.join("\n"),
                PREVIOUS_RELEASE,
                Some(EVENTS_DWSCHEMA),
                None,
            )
            .expect("the previous release installs");
        assert_eq!(previous_release_write(&mut previous, "/work/a"), Some(true));
        drop(previous);

        let source = r#"
permit (principal, action == Box::Action::"fs:write", resource)
when temporal {
    exists (total: Long). (
        (count for (t: Timepoint). where (
            formerly within 1h (
                Box::Action::"fs:write"::response{ input.locations.project: true } && tp(t)
            )
        )) == total
        && total < 2
    )
};
"#;
        let operator = located(&[("project", "/work")]);
        let (current, _) = DogwoodEngine::open_with_mcp_schemas(source, &[], &path, &operator)
            .expect("this build opens it");
        assert!(located_write(&current, "/work/b"));
        assert!(
            located_write(&current, "/work/c"),
            "the previous release's write is outside the budget on `project`"
        );
        assert!(!located_write(&current, "/work/d"));
    }
}

#[cfg(test)]
mod authored_positions {
    use super::*;

    #[test]
    fn a_subset_refusal_numbers_each_rule_by_its_authored_position() {
        let subset = [
            r#"@id("x") permit (principal, action == Box::Action::"fs:read", resource);"#
                .to_string(),
            r#"@id("x") permit (principal, action == Box::Action::"fs:write", resource);"#
                .to_string(),
        ];
        let Err(refused) =
            check_canonical_policy_set(&subset, &[], &[], &Operator::unanchored(), &[3, 7])
        else {
            panic!("one @id on two rules must refuse");
        };
        assert!(
            refused
                .error
                .to_string()
                .contains("@id(\"x\") is on rules 4, 8"),
            "{}",
            refused.error
        );
        let positions: Vec<usize> = refused.findings[0]
            .rules()
            .iter()
            .map(RuleRef::position)
            .collect();
        assert_eq!(positions, [4, 8]);
    }
}

#[cfg(test)]
mod rule_heads {
    use super::*;

    #[test]
    fn a_rule_whose_head_cannot_be_read_is_refused_not_skipped() {
        let error = refuse_input_reads_before_discovery(&["not a rule".to_string()], &NO_LOCATIONS)
            .expect_err("a rule with no readable head must be refused");
        let message = error.into_error().to_string();
        assert!(
            message.contains("rule 1 cannot be inspected at load"),
            "{message}"
        );
    }

    #[test]
    fn a_rule_whose_condition_alone_does_not_lower_keeps_its_head() {
        let rule = r#"@id("r") forbid(principal, action in [Box::Action::"fs:read", svc::Action::"x"], resource) when { context.input.x.unsupported() };"#;
        let error = refuse_input_reads_before_discovery(&[rule.to_string()], &NO_LOCATIONS)
            .expect_err("the mixed list is refused from the head");
        assert!(matches!(
            error.into_error(),
            PolicyError::MixedActionNamespaces(_)
        ));
    }
}

#[cfg(test)]
mod shared_lowering {
    use super::*;
    use crate::schema::schema_parses;

    const ACROSS: &str = r#"@id("across") forbid(principal, action in [Box::Action::"fs:read", Box::Action::"net:connect"], resource) when { context.input has host };"#;
    const REMOVED_IP: &str = r#"@id("metadata") forbid(principal, action == Box::Action::"net:connect", resource) when { context.input has ip && context.input.ip like "169.254.*" };"#;

    fn refusal(rules: &[&str]) -> Refused {
        let expanded: Vec<String> = rules.iter().map(|rule| (*rule).to_string()).collect();
        refuse_input_reads_before_discovery(&expanded, &NO_LOCATIONS)
            .expect_err("the bundle is refused")
    }

    fn position(refused: &Refused) -> usize {
        refused.findings[0].rules()[0].position()
    }

    #[test]
    fn the_first_refusal_in_authored_order_wins_when_rules_lower_together() {
        let refused = refusal(&[ACROSS, REMOVED_IP]);
        assert_eq!(position(&refused), 1);
        assert!(
            matches!(refused.error, PolicyError::InputAcrossFamilies(_)),
            "{}",
            refused.error
        );

        let refused = refusal(&[REMOVED_IP, ACROSS]);
        assert_eq!(position(&refused), 1);
        assert!(
            refused
                .error
                .to_string()
                .contains("rule @id(\"metadata\") reads context.input.ip"),
            "{}",
            refused.error
        );
    }

    #[test]
    fn a_rule_left_out_of_the_shared_lowering_keeps_the_positions_of_the_rest() {
        let waits_for_a_tool = r#"forbid(principal, action == svc::Action::"deploy", resource);"#;
        let refused = refusal(&[waits_for_a_tool, ACROSS]);
        assert_eq!(position(&refused), 2);
        assert!(matches!(refused.error, PolicyError::InputAcrossFamilies(_)));
    }

    #[test]
    fn a_rule_left_out_of_the_shared_lowering_keeps_its_own_refusal() {
        let mixed = r#"@id("mixed") forbid(principal, action in [Box::Action::"fs:read", svc::Action::"deploy"], resource);"#;
        let clean =
            r#"@id("clean") permit(principal, action == Box::Action::"fs:read", resource);"#;
        let refused = refusal(&[mixed, clean]);
        assert_eq!(position(&refused), 1);
        assert!(
            matches!(refused.error, PolicyError::MixedActionNamespaces(_)),
            "{}",
            refused.error
        );
    }

    #[test]
    fn authored_order_wins_across_the_shared_and_lone_lowerings() {
        let mixed = r#"@id("mixed") forbid(principal, action in [Box::Action::"fs:read", svc::Action::"deploy"], resource);"#;
        let refused = refusal(&[mixed, ACROSS]);
        assert_eq!(position(&refused), 1);
        assert!(
            matches!(refused.error, PolicyError::MixedActionNamespaces(_)),
            "{}",
            refused.error
        );
        let refused = refusal(&[ACROSS, mixed]);
        assert_eq!(position(&refused), 1);
        assert!(
            matches!(refused.error, PolicyError::InputAcrossFamilies(_)),
            "{}",
            refused.error
        );
    }

    #[test]
    fn a_rule_that_does_not_lower_still_lets_a_later_refusal_through() {
        let does_not_lower = r#"@id("r") forbid(principal, action == Box::Action::"fs:read", resource) when { context.input.x.unsupported() };"#;
        let refused = refusal(&[does_not_lower, REMOVED_IP]);
        assert_eq!(position(&refused), 2);
        assert!(
            refused
                .error
                .to_string()
                .contains("rule @id(\"metadata\") reads context.input.ip"),
            "{}",
            refused.error
        );
    }

    /// Reading one rule's conditions lowers it once and builds no Cedar schema.
    #[test]
    fn reading_rule_conditions_builds_no_cedar_schema() {
        schema_parses::take();
        let conditions = rule_conditions(
            r#"forbid(principal, action == Box::Action::"fs:read", resource) when { context.input.path == "/x" };"#,
            &NO_LOCATIONS,
        );
        assert!(!conditions.is_empty());
        assert_eq!(schema_parses::take(), (0, 1));
    }

    /// One staged open of a bundle that names only Box actions parses the composed schema twice
    /// and lowers twice, whatever its rule count.
    #[test]
    fn one_open_parses_the_action_schema_a_fixed_number_of_times() {
        for rules in [1, 8] {
            let source = (0..rules)
                .map(|index| {
                    format!(
                        r#"@id("r{index}") permit(principal, action == Box::Action::"fs:read", resource);"#
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            let history = tempfile::tempdir().expect("history directory");
            schema_parses::take();
            crate::PolicyEngine::open_staged(
                &Operator::unanchored(),
                vec![crate::Policy {
                    origin: "policy.dw".into(),
                    text: source,
                }],
                &history.path().join("dogwood.redb"),
            )
            .expect("the bundle opens");
            assert_eq!(schema_parses::take(), (2, 2), "{rules} rules");
        }
    }
}
