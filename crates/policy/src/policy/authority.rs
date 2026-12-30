//! Coordinates policy proposal state and live-authority transitions.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use cedar_policy::EntityUid;
use dogwood_local_engine::DurableError;

use super::{Policy, SchemaStage, authored};
use crate::check::{Finding, Refused, RuleRef, annotated_id};
use crate::dogwood::{
    DogwoodEngine, RequestSchema, check_canonical_policy_set, expand_policy_source,
    refuse_input_reads_before_discovery, rule_conditions, validate_canonical_policy_set,
};
use crate::enrichment::{history_entries, read_entries, refuse_changed_reads};
use crate::request::ActionRequest;
use crate::schema::{
    ActionIdentity, GovernedBox, SchemaBase, composed_action_schema, mcp_action_namespace,
    mcp_tool_action,
};
use crate::spelling::{Operator, PolicyWarning};
#[cfg(feature = "egress-adapter")]
use crate::{BodyRequest, EnrichmentFacts, EnrichmentHow, EnrichmentSubject, RequestEnricher};
use crate::{
    Decision, EnrichmentNames, Outcome, PendingToolResponse, PolicyError, PolicyStagingError,
    Principal, Request, RequestId,
};

#[derive(Debug, Clone)]
struct CandidatePolicy {
    ordinal: usize,
    expanded_source: String,
    /// The per-tool actions the head names, decoded at parse time.
    head_tools: BTreeSet<(String, String)>,
    /// Whether every action the head names is a per-tool action.
    decides_only_tools: bool,
}

#[derive(Debug, Clone)]
struct SourceRequestSchema {
    server: String,
    fragment: Weak<str>,
    schema: Result<Arc<RequestSchema>, Arc<PolicyError>>,
}

#[derive(Debug, Clone)]
struct ProposalState {
    operator: Operator,
    candidates: Vec<CandidatePolicy>,
    base: SchemaBase,
    schemas: BTreeMap<String, String>,
    ready: BTreeSet<usize>,
    pending: BTreeMap<usize, String>,
    /// The MCP fragments the previous run installed, by namespace, recovered from the history.
    previous_schemas: BTreeMap<String, String>,
    /// The pending rules installed under `previous_schemas`, so that they keep their history.
    retained: BTreeSet<usize>,
    request_schemas: Vec<SourceRequestSchema>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Readiness {
    /// Serving the committed schema-independent subset while typed schemas are still staging
    /// (docs/design/decisions.md#discovery-serves-the-schema-independent-subset). Tool calls
    /// whose typed action is still pending are held (`pending_tools`). A subset that cannot even
    /// validate makes `open_staged` return an error, so there is no deny-all state to reach at
    /// runtime.
    Discovering,
    Ready,
}

struct LiveAuthority {
    engine: DogwoodEngine,
    readiness: Readiness,
    /// The `(namespace, tool)` typed actions whose schema has not staged yet. While `Discovering`,
    /// a `tools/call` naming one of these is held with a transient `PolicyPending`. Empty
    /// when `Ready`.
    pending_tools: BTreeSet<(String, String)>,
    /// The `(namespace, tool)` typed actions that a rule still pending when discovery finished
    /// decides. A `tools/call` naming one is denied fail-closed in any state, so a hardcoded call
    /// cannot ride the coarse `mcp:call` permit with its argument constraint unenforced. Empty
    /// until `finish_mcp_discovery` degrades, and empty again once a complete bundle installs.
    degraded_tools: BTreeSet<(String, String)>,
    /// Whether an authored policy is installed; with none, log-only mode lets nothing through.
    installed_policy: bool,
}

enum StagedAuthority<'a> {
    Accepted(MutexGuard<'a, LiveAuthority>),
    Rejected { reason: String },
}

pub(super) struct Authority {
    proposal: Mutex<Option<ProposalState>>,
    live: Mutex<LiveAuthority>,
    warnings: Vec<PolicyWarning>,
    /// Whether a policy denial is recorded and let through instead of enforced.
    log_only: bool,
    /// The declared enrichment entries that some authored rule reads.
    read_enrichment: BTreeSet<String>,
    /// Whether a temporal predicate reads an entry from history, so that Box asks about every
    /// host and body: a skipped question would leave its answer out of the history a later
    /// decision reads.
    reads_enrichment_history: bool,
    /// The entries a temporal predicate reads from the output of an earlier response, which Box
    /// asks about each response.
    response_enrichment: BTreeSet<String>,
    /// The declared enrichment entries, whose labels each decided and recorded answer carries.
    enrichment: EnrichmentNames,
}

impl Authority {
    /// Opens a ready authority with a complete policy and schema set.
    pub(super) fn open_complete(
        sources: Vec<Policy>,
        mcp_schemas: &[String],
        history: &Path,
    ) -> Result<Self, PolicyError> {
        Self::open_complete_with_grammars(sources, &[], mcp_schemas, history)
    }

    /// Opens a ready authority with a complete policy set, tool grammar schemas, and MCP schemas.
    pub(super) fn open_complete_with_grammars(
        sources: Vec<Policy>,
        grammar_schemas: &[String],
        mcp_schemas: &[String],
        history: &Path,
    ) -> Result<Self, PolicyError> {
        let (engine, warnings) = DogwoodEngine::open_with_schemas(
            &authored(&sources),
            &SchemaBase::of_grammars(grammar_schemas.to_vec()),
            mcp_schemas,
            history,
            &Operator::unanchored(),
        )?;
        Ok(Self {
            proposal: Mutex::new(None),
            live: Mutex::new(LiveAuthority {
                engine,
                readiness: Readiness::Ready,
                pending_tools: BTreeSet::new(),
                degraded_tools: BTreeSet::new(),
                installed_policy: !sources.is_empty(),
            }),
            warnings,
            log_only: false,
            read_enrichment: BTreeSet::new(),
            reads_enrichment_history: false,
            response_enrichment: BTreeSet::new(),
            enrichment: EnrichmentNames::default(),
        })
    }

    /// Opens an authority that can remain blocked until runtime schemas make its policy set valid.
    pub(super) fn open_staged(
        operator: &Operator,
        sources: Vec<Policy>,
        history: &Path,
    ) -> Result<Self, PolicyStagingError> {
        Self::open_staged_with_engine(
            operator,
            sources,
            SchemaBase::default(),
            DogwoodEngine::open_for_staging(history)?,
        )
    }

    /// Opens a staging authority. Each schema set holds `base` below the MCP schemas.
    pub(super) fn open_staged_file(
        operator: &Operator,
        sources: Vec<Policy>,
        base: SchemaBase,
        history: File,
        label: std::path::PathBuf,
    ) -> Result<Self, PolicyStagingError> {
        Self::open_staged_with_engine(
            operator,
            sources,
            base,
            DogwoodEngine::open_for_staging_file(history, label)?,
        )
    }

    fn open_staged_with_engine(
        operator: &Operator,
        sources: Vec<Policy>,
        base: SchemaBase,
        mut engine: DogwoodEngine,
    ) -> Result<Self, PolicyStagingError> {
        let candidates = candidates(&authored(&sources)).map_err(Refused::into_error)?;
        let mut proposal = ProposalState {
            operator: operator.clone(),
            candidates,
            base,
            schemas: BTreeMap::new(),
            ready: BTreeSet::new(),
            pending: BTreeMap::new(),
            previous_schemas: BTreeMap::new(),
            retained: BTreeSet::new(),
            request_schemas: Vec::new(),
        };
        let complete = proposal.complete_policy_set();
        refuse_input_reads_before_discovery(&complete, &proposal.base)
            .map_err(Refused::into_error)?;
        let read_enrichment =
            read_entries(&complete, &proposal.base).map_err(Refused::into_error)?;
        // A response entry is read only from history, so only a temporal read of a request's entry
        // turns the request screen off.
        let history = history_entries(&complete, &proposal.base)?;
        let reads_enrichment_history = history.request;
        let response_enrichment = history.response;
        if !read_enrichment.is_empty() && !reads_enrichment_history {
            engine.screen_requests();
        }
        let enrichment = proposal.base.enrichment.clone();
        let (readiness, pending_tools, warnings) =
            match validate_canonical_policy_set(&complete, &proposal.base, &[], operator, &[]) {
                Ok((effective_schema, warnings)) => {
                    engine
                        .commit_staged(&complete, effective_schema)
                        .map_err(|error| PolicyStagingError::Durable(error.to_string()))?;
                    proposal.mark_all_ready();
                    (Readiness::Ready, BTreeSet::new(), warnings)
                }
                Err(inert) if is_inert(&inert) => {
                    return Err(inert.into());
                }
                Err(_) => {
                    proposal.classify(&[])?;
                    // Serve the schema-independent subset while typed schemas stage
                    // (`Discovering`), instead of denying every request. A per-tool rule that has
                    // not validated is not refused here; `finish_mcp_discovery` degrades the
                    // servers it waits for instead.
                    let subset = proposal.ready_policy_set();
                    let (effective_schema, warnings) = validate_canonical_policy_set(
                        &subset,
                        &proposal.base,
                        &[],
                        operator,
                        &proposal.ready_positions(),
                    )?;
                    // The base is this build's Box actions and tool grammars, so an upgrade never
                    // lends this run a stale built-in declaration.
                    proposal.previous_schemas = composed_action_schema(&proposal.base, &[])
                        .map(|base| engine.stored_mcp_schemas(&base.source))
                        .unwrap_or_default()
                        .into_iter()
                        .collect();
                    let retaining = proposal.retaining_install(&engine.stored_statements(), &[]);
                    commit_discovering(&mut engine, retaining, &subset, effective_schema)
                        .map_err(|error| PolicyStagingError::Durable(error.to_string()))?;
                    (
                        Readiness::Discovering,
                        pending_typed_tools(&proposal),
                        warnings,
                    )
                }
            };

        Ok(Self {
            proposal: Mutex::new(Some(proposal)),
            live: Mutex::new(LiveAuthority {
                engine,
                readiness,
                pending_tools,
                degraded_tools: BTreeSet::new(),
                installed_policy: !sources.is_empty(),
            }),
            warnings,
            log_only: false,
            read_enrichment,
            reads_enrichment_history,
            response_enrichment,
            enrichment,
        })
    }

    pub(super) fn warnings(&self) -> &[PolicyWarning] {
        &self.warnings
    }

    pub(super) fn read_enrichment(&self) -> &BTreeSet<String> {
        &self.read_enrichment
    }

    pub(super) fn response_enrichment(&self) -> &BTreeSet<String> {
        &self.response_enrichment
    }

    /// Decides the `net:connect` or `http:request` `request` with what the box's entries answer
    /// about its subject, and returns the facts the decision read. It reads `known` when the caller
    /// holds an answer about this subject, and otherwise skips the question when the installed
    /// rules decide the request alike whatever an entry answers, else asks `enricher` without the
    /// decision lock. Under that lock it checks an answer the screen skipped again, so a reload
    /// between the skip and the decision makes it ask and decide again.
    #[cfg(feature = "egress-adapter")]
    pub(super) fn decide_enriched(
        &self,
        governed: &GovernedBox,
        principal: &Principal,
        request: &Request<'_>,
        enricher: &dyn RequestEnricher,
        known: Option<EnrichmentFacts>,
    ) -> (Decision, Option<RequestId>, EnrichmentFacts) {
        let subject = request.enrichment_subject();
        let Some(subject) = subject.filter(|_| !self.enrichment.is_empty()) else {
            let (decision, request_id) =
                self.decide(governed, principal, ActionRequest::Request(request));
            return (decision, request_id, EnrichmentFacts::NONE);
        };
        // Only facts the screen could have skipped are checked again: an answer the enricher gave,
        // such as a body to a host its table skips, is already the answer to decide on.
        let (facts, screened) = match known {
            Some(known) => (known, true),
            None => match self.skips(principal, request, subject) {
                Some(skipped) => (enricher.skipped(skipped), true),
                None => (asked(enricher, request), false),
            },
        };
        let facts = facts.declared(&self.enrichment);
        if let Some(enriched) = request.with_enrichment(&facts)
            && let Some((decision, request_id)) =
                self.decide_screened(governed, principal, &enriched, screened)
        {
            return (decision, request_id, facts);
        }
        let facts = asked(enricher, request).declared(&self.enrichment);
        let enriched = request.with_enrichment(&facts);
        let (decision, request_id) = self.decide(
            governed,
            principal,
            ActionRequest::Request(enriched.as_ref().unwrap_or(request)),
        );
        (decision, request_id, facts)
    }

    /// Every declared entry of `subject` unanswered when the installed rules decide `request` alike
    /// whatever a read entry answers, and `None` when an answer can change the decision.
    #[cfg(feature = "egress-adapter")]
    fn skips(
        &self,
        principal: &Principal,
        request: &Request<'_>,
        subject: EnrichmentSubject,
    ) -> Option<EnrichmentFacts> {
        if self.read_enrichment.is_empty() || self.reads_enrichment_history {
            return None;
        }
        let live = self.live.lock().ok()?;
        live.engine
            .alike_whatever_answered(principal, request, &self.enrichment, &self.read_enrichment)
            .then(|| EnrichmentFacts::unanswered(&self.enrichment, subject, EnrichmentHow::Skipped))
    }

    /// Re-install an authored policy set over the live engine, keeping this box's decision
    /// history and the MCP schemas this run already discovered.
    ///
    /// Validation runs before the live lock is taken, so text that does not validate costs no
    /// decision latency and leaves the previous authority serving every request. The authored
    /// set is replaced wholesale and refused wholesale: `open_staged` may install the
    /// schema-independent subset and open `Discovering`, because at startup the typed schemas
    /// have not arrived yet and a box that denied everything until they did would be useless.
    /// Reject the entire replacement if any rule fails validation, and keep the current policy.
    pub(super) fn reload(&self, sources: &[Policy]) -> Result<(), PolicyStagingError> {
        // Same order as `stage_mcp_schema`: proposal first, then live. A reload that took them
        // the other way round would deadlock against a schema staging mid-discovery.
        let mut proposal_guard = self
            .proposal
            .lock()
            .map_err(|_| PolicyStagingError::Durable("policy staging lock poisoned".to_string()))?;
        let Some(current) = proposal_guard.as_ref() else {
            return Err(PolicyStagingError::Durable(
                "the authority was not opened for runtime staging".to_string(),
            ));
        };
        let mut proposed = current.clone();
        // The operator and the discovered schemas carry over; only the authored rules change.
        proposed.candidates = candidates(&authored(sources)).map_err(Refused::into_error)?;
        proposed.ready = BTreeSet::new();
        proposed.pending = BTreeMap::new();

        let schemas = proposed.schema_sources();
        let complete = proposed.complete_policy_set();
        let read = read_entries(&complete, &proposed.base).map_err(Refused::into_error)?;
        refuse_changed_reads(&self.read_enrichment, &read)?;
        let history = history_entries(&complete, &proposed.base)?;
        if history.request != self.reads_enrichment_history
            || history.response != self.response_enrichment
        {
            return Err(PolicyError::Schema(
                "a reload cannot change which [enrichment.<name>] answers a temporal rule reads \
                 from history, because that decides which hosts, bodies, and responses Box asks \
                 about; restart the box to apply it"
                    .to_string(),
            )
            .into());
        }
        let (effective_schema, _) = validate_canonical_policy_set(
            &complete,
            &proposed.base,
            &schemas,
            &proposed.operator,
            &[],
        )?;

        let mut live = self.live.lock().map_err(|_| {
            PolicyStagingError::Durable("policy authority lock poisoned".to_string())
        })?;
        live.engine
            .commit_staged(&complete, effective_schema)
            .map_err(|error| PolicyStagingError::Durable(error.to_string()))?;
        proposed.mark_all_ready();
        proposed.request_schemas.clear();
        live.readiness = Readiness::Ready;
        live.pending_tools = BTreeSet::new();
        live.degraded_tools.clear();
        live.installed_policy = !sources.is_empty();
        drop(live);
        *proposal_guard = Some(proposed);
        Ok(())
    }

    /// Validates one schema proposal and commits only a valid complete policy set.
    pub(super) fn stage_mcp_schema(
        &self,
        server: &str,
        fragment: String,
    ) -> Result<SchemaStage, PolicyStagingError> {
        let mut proposal = self
            .proposal
            .lock()
            .map_err(|_| PolicyStagingError::Durable("policy staging lock poisoned".to_string()))?;
        match self.stage_mcp_schema_locked(&mut proposal, server, &fragment)? {
            StagedAuthority::Accepted(live) => Ok(SchemaStage::Accepted {
                authority_ready: live.readiness == Readiness::Ready,
            }),
            StagedAuthority::Rejected { reason } => Ok(SchemaStage::Rejected { reason }),
        }
    }

    /// Returns the selected schema's authority while its live lock remains held.
    fn stage_mcp_schema_locked<'a>(
        &'a self,
        proposal: &mut Option<ProposalState>,
        server: &str,
        fragment: &str,
    ) -> Result<StagedAuthority<'a>, PolicyStagingError> {
        let Some(current) = proposal.as_ref() else {
            return Ok(StagedAuthority::Rejected {
                reason: "the authority was not opened for runtime staging".to_string(),
            });
        };
        let mut proposed = current.clone();
        proposed
            .schemas
            .insert(server.to_string(), fragment.to_string());
        let named_schemas = proposed.named_schemas();
        if let Err(error) = crate::mcp_schema::validate_mcp_schema_composition(&named_schemas) {
            return Ok(StagedAuthority::Rejected {
                reason: error.to_string(),
            });
        }
        let schemas = proposed.schema_sources();
        let complete = proposed.complete_policy_set();

        match validate_canonical_policy_set(
            &complete,
            &proposed.base,
            &schemas,
            &proposed.operator,
            &[],
        ) {
            Ok((effective_schema, _)) => {
                let mut live = self.live.lock().map_err(|_| {
                    PolicyStagingError::Durable("policy authority lock poisoned".to_string())
                })?;
                match live.engine.commit_staged(&complete, effective_schema) {
                    Ok(()) => {
                        proposed.mark_all_ready();
                        proposed.request_schemas.clear();
                        *proposal = Some(proposed);
                        live.readiness = Readiness::Ready;
                        live.pending_tools = BTreeSet::new();
                        live.degraded_tools.clear();
                        Ok(StagedAuthority::Accepted(live))
                    }
                    Err(DurableError::Rejected(reason)) => Ok(StagedAuthority::Rejected { reason }),
                    Err(error) => Err(PolicyStagingError::Durable(error.to_string())),
                }
            }
            Err(complete_error) => {
                let live = self.live.lock().map_err(|_| {
                    PolicyStagingError::Durable("policy authority lock poisoned".to_string())
                })?;
                if live.readiness == Readiness::Ready {
                    return Ok(StagedAuthority::Rejected {
                        reason: complete_error.to_string(),
                    });
                }
                drop(live);

                if let Err(error) = proposed.validate_ready(&schemas) {
                    return Ok(StagedAuthority::Rejected {
                        reason: error.to_string(),
                    });
                }
                if let Err(error) = proposed.classify(&schemas) {
                    return Ok(StagedAuthority::Rejected {
                        reason: error.to_string(),
                    });
                }
                // Re-commit the grown subset (this server's now-ready typed rules included)
                // so they enforce live, and refresh the held-tool set. Readiness stays `Discovering`
                // until the complete bundle validates.
                let subset = proposed.ready_policy_set();
                let (subset_schema, _) = validate_canonical_policy_set(
                    &subset,
                    &proposed.base,
                    &schemas,
                    &proposed.operator,
                    &proposed.ready_positions(),
                )?;
                // Read the stored rules under a short lock and validate without it. The proposal
                // lock is held throughout, so no other commit can change the stored set between.
                let stored = self
                    .live
                    .lock()
                    .map_err(|_| {
                        PolicyStagingError::Durable("policy authority lock poisoned".to_string())
                    })?
                    .engine
                    .stored_statements();
                let retaining = proposed.retaining_install(&stored, &schemas);
                let mut live = self.live.lock().map_err(|_| {
                    PolicyStagingError::Durable("policy authority lock poisoned".to_string())
                })?;
                commit_discovering(&mut live.engine, retaining, &subset, subset_schema)
                    .map_err(|error| PolicyStagingError::Durable(error.to_string()))?;
                live.pending_tools = pending_typed_tools(&proposed);
                live.readiness = Readiness::Discovering;
                proposed.request_schemas.clear();
                *proposal = Some(proposed);
                Ok(StagedAuthority::Accepted(live))
            }
        }
    }

    /// Completes discovery, degrading any server whose per-tool rule never staged
    /// (docs/design/decisions.md#a-server-whose-discovery-a-policy-denies-degrades-alone).
    ///
    /// Every door has drained, so a candidate still pending has not validated against the schemas
    /// that arrived. Rather than fatally refuse the whole box, the still-pending typed tools
    /// become `degraded_tools` — denied fail-closed in `decide` — the committed subset becomes the
    /// final `Ready` authority, and the servers each pending rule waits for are returned so the
    /// caller can warn. Only a genuine durable fault is an `Err`.
    ///
    /// The tools held and the servers named answer different questions, so they come from different
    /// scans. A rule decides no call to a tool it only reads from history, and yet it still waits
    /// for that tool to be declared. `servers_a_pending_rule_waits_for` states which servers reach
    /// the warning.
    pub(super) fn finish_mcp_discovery(&self) -> Result<Vec<String>, PolicyStagingError> {
        let mut proposal = self
            .proposal
            .lock()
            .map_err(|_| PolicyStagingError::Durable("policy staging lock poisoned".to_string()))?;
        let mut live = self.live.lock().map_err(|_| {
            PolicyStagingError::Durable("policy authority lock poisoned".to_string())
        })?;
        if live.readiness == Readiness::Ready {
            return Ok(Vec::new());
        }
        // A retained rule waited for a schema that never arrived, so it leaves with the
        // previous run's placeholder schema and the ready subset becomes the final authority.
        if let Some(proposal) = proposal.as_mut()
            && !proposal.retained.is_empty()
        {
            let ready = proposal.ready_policy_set();
            let (ready_schema, _) = validate_canonical_policy_set(
                &ready,
                &proposal.base,
                &proposal.schema_sources(),
                &proposal.operator,
                &proposal.ready_positions(),
            )?;
            live.engine
                .commit_staged(&ready, ready_schema)
                .map_err(|error| PolicyStagingError::Durable(error.to_string()))?;
            proposal.retained.clear();
        }
        // The still-pending typed rules have not validated, so the tools they decide are not
        // enforceable. Hold them fail-closed and finish `Ready`.
        let degraded = proposal
            .as_ref()
            .map(pending_typed_tools)
            .unwrap_or_default();
        if let Some(proposal) = proposal.as_mut() {
            proposal.request_schemas.clear();
        }
        live.degraded_tools = degraded;
        live.pending_tools = BTreeSet::new();
        live.readiness = Readiness::Ready;
        let servers = proposal
            .as_ref()
            .map(|proposal| servers_a_pending_rule_waits_for(proposal, &live.engine))
            .unwrap_or_default();
        Ok(servers.into_iter().collect())
    }

    /// Let every later recorded policy denial through instead of enforcing it.
    pub(super) fn set_log_only(&mut self) {
        self.log_only = true;
    }

    #[cfg(feature = "egress-adapter")]
    pub(super) fn check_ambiguous_http_path(
        &self,
        principal: &Principal,
        request: egress_gateway::HttpPathContext<'_>,
    ) -> std::io::Result<()> {
        let live = self
            .live
            .lock()
            .map_err(|_| std::io::Error::other("policy authority lock poisoned"))?;
        // `decide` repeats the check, and records there what a trial lets through
        if self.lets_denials_through(&live) {
            return Ok(());
        }
        live.engine
            .request_schema()
            .http_paths
            .check(principal, request)
    }

    /// Decides one request; in log-only mode, a recorded policy denial is let through.
    pub(super) fn decide(
        &self,
        governed: &GovernedBox,
        principal: &Principal,
        request: ActionRequest<'_>,
    ) -> (Decision, Option<RequestId>) {
        self.decide_as_authored(governed, principal, request)
    }

    /// Whether log-only mode applies to `live`: it is on, and an authored policy is installed, so
    /// an absent policy still denies by default.
    fn lets_denials_through(&self, live: &LiveAuthority) -> bool {
        self.log_only && live.installed_policy
    }

    /// Decides through a ready live authority and denies every other state, under one hold of the
    /// live lock, so a reload cannot change whether log-only mode applies mid-decision.
    fn decide_as_authored(
        &self,
        governed: &GovernedBox,
        principal: &Principal,
        request: ActionRequest<'_>,
    ) -> (Decision, Option<RequestId>) {
        match self.live.lock() {
            Ok(live) => self.decide_in(&live, governed, principal, request, false),
            Err(_) => (Decision::internal_fault(), None),
        }
    }

    /// Decides the `net:connect` or `http:request` `request` under one hold of the live lock, or
    /// returns `None`, recording nothing, when its `screened` facts carry an answer the screen
    /// skipped that the installed rules no longer decide alike whatever an entry answers, so a
    /// reload between the screen and the decision cannot lend the old rules' skip to the new rules.
    #[cfg(feature = "egress-adapter")]
    fn decide_screened(
        &self,
        governed: &GovernedBox,
        principal: &Principal,
        request: &Request<'_>,
        screened: bool,
    ) -> Option<(Decision, Option<RequestId>)> {
        let Ok(live) = self.live.lock() else {
            return Some((Decision::internal_fault(), None));
        };
        let skipped = screened
            && request.enrichment().is_some_and(|facts| {
                facts
                    .iter()
                    .any(|(_, answer)| answer.how() == EnrichmentHow::Skipped)
            });
        if skipped
            && (self.reads_enrichment_history
                || !live.engine.alike_whatever_answered(
                    principal,
                    request,
                    &self.enrichment,
                    &self.read_enrichment,
                ))
        {
            return None;
        }
        Some(self.decide_in(
            &live,
            governed,
            principal,
            ActionRequest::Request(request),
            skipped,
        ))
    }

    /// Decides through the ready live authority `live` and denies every other state, naming only
    /// the rules that decide it whatever an entry answers when `skipped`, because it carries an
    /// answer the screen skipped.
    fn decide_in(
        &self,
        live: &LiveAuthority,
        governed: &GovernedBox,
        principal: &Principal,
        request: ActionRequest<'_>,
        skipped: bool,
    ) -> (Decision, Option<RequestId>) {
        // Each entry's answer carries one `Bool` per label it declares, whoever built the facts.
        let declared = match &request {
            ActionRequest::Request(inner) => inner
                .enrichment()
                .filter(|facts| !facts.is_empty())
                .map(|facts| facts.clone().declared(&self.enrichment)),
            _ => None,
        };
        let rebuilt = match (&request, &declared) {
            (ActionRequest::Request(inner), Some(facts)) => inner.with_enrichment(facts),
            _ => None,
        };
        let request = match &rebuilt {
            Some(rebuilt) => ActionRequest::Request(rebuilt),
            None => request,
        };
        let identity = &request.identity();
        // Fail-closed for a degraded tool: a rule that decides it has not validated, so
        // its argument constraint is not enforceable. Deny outright — in any state — rather
        // than let a hardcoded call ride the coarse `mcp:call` permit unconstrained.
        if let ActionIdentity::McpTool { namespace, tool } = identity
            && live
                .degraded_tools
                .contains(&(namespace.clone(), tool.clone()))
        {
            return (Decision::no_match(), None);
        }
        match live.readiness {
            Readiness::Discovering => {
                // Guard: hold a `tools/call` whose per-tool typed action has not staged
                // yet — its arg constraint is not enforceable, so deny transiently rather than
                // let it ride the coarse permit unconstrained. Everything else (the model, other
                // tools, `tools/list`) is decided against the committed schema-independent subset.
                if let ActionIdentity::McpTool { namespace, tool } = identity
                    && live
                        .pending_tools
                        .contains(&(namespace.clone(), tool.clone()))
                {
                    return (Decision::policy_pending(), None);
                }
            }
            Readiness::Ready => {}
        }
        // A reload may have replaced the policy since the pre-credential check. Repeat only
        // the read-only path check under this same lock as the single durable authorization.
        let ambiguous = if let ActionRequest::Request(Request::Http {
            host,
            port,
            method,
            path,
            body_bytes,
            intercepted,
            websocket,
            ..
        }) = request
            && egress_gateway::HttpPathContext::ambiguous_spelling(path).is_some()
        {
            live.engine
                .request_schema()
                .http_paths
                .check(
                    principal,
                    egress_gateway::HttpPathContext {
                        host,
                        port: *port,
                        method,
                        body_bytes: *body_bytes,
                        intercepted: *intercepted,
                        websocket: *websocket,
                    },
                )
                .is_err()
        } else {
            false
        };
        let log_only = self.lets_denials_through(live);
        if ambiguous && !log_only {
            return (Decision::no_match(), None);
        }
        let (mut decision, request_id) = live.engine.decide(governed, principal, request);
        #[cfg(feature = "egress-adapter")]
        if skipped && let ActionRequest::Request(inner) = request {
            decision = live.engine.attributed_unread(principal, inner, decision);
        }
        #[cfg(not(feature = "egress-adapter"))]
        let _ = skipped;
        if ambiguous && decision.is_allow() {
            decision = Decision::no_match();
        }
        (
            decision.unenforced_when(log_only, request_id.is_some()),
            request_id,
        )
    }

    pub(super) fn set_periodic_history(
        &self,
        max_events: u32,
        max_interval: std::time::Duration,
    ) -> Result<(), PolicyError> {
        self.live
            .lock()
            .map_err(|_| PolicyError::Evaluation("policy authority lock poisoned".to_string()))?
            .engine
            .set_periodic_history(max_events, max_interval)
    }

    pub(super) fn flush_history(&self) -> Result<(), PolicyError> {
        self.live
            .lock()
            .map_err(|_| PolicyError::Evaluation("policy authority lock poisoned".to_string()))?
            .engine
            .flush_history()
    }

    pub(super) fn flush_history_for_timer(&self) -> Result<(), PolicyError> {
        self.live
            .lock()
            .map_err(|_| PolicyError::Evaluation("policy authority lock poisoned".to_string()))?
            .engine
            .flush_history_for_timer()
    }

    /// Records one outcome. The live authority always serves decisions (`Discovering` or `Ready`),
    /// so no readiness state refuses a record.
    pub(super) fn record(
        &self,
        governed: &GovernedBox,
        principal: &Principal,
        request_id: &RequestId,
        outcome: &Outcome<'_>,
    ) -> Result<(), PolicyError> {
        let live = self
            .live
            .lock()
            .map_err(|_| PolicyError::Evaluation("policy authority lock poisoned".to_string()))?;
        live.engine
            .observe_outcome(governed, principal, request_id, outcome)
    }

    /// Records one outcome with the enrichment facts a `net:connect` or `http:request` decision
    /// read.
    #[cfg(feature = "egress-adapter")]
    pub(super) fn record_enriched(
        &self,
        governed: &GovernedBox,
        principal: &Principal,
        request_id: &RequestId,
        outcome: &Outcome<'_>,
        enrichment: &EnrichmentFacts,
        response: &EnrichmentFacts,
    ) -> Result<(), PolicyError> {
        let live = self
            .live
            .lock()
            .map_err(|_| PolicyError::Evaluation("policy authority lock poisoned".to_string()))?;
        live.engine.observe_enriched_outcome(
            governed,
            principal,
            request_id,
            outcome,
            &enrichment.clone().declared(&self.enrichment),
            &response.clone().declared(&self.enrichment),
        )
    }

    /// Records the `::response` of one completed action whose `input` is a JSON record.
    #[cfg_attr(
        not(any(test, feature = "shell-adapter")),
        expect(
            dead_code,
            reason = "only the shell adapter records a grammar response"
        )
    )]
    pub(super) fn record_response(
        &self,
        identity: &ActionIdentity,
        input: &serde_json::Value,
        request_id: &RequestId,
        status: i32,
    ) -> Result<(), PolicyError> {
        let live = self
            .live
            .lock()
            .map_err(|_| PolicyError::Evaluation("policy authority lock poisoned".to_string()))?;
        live.engine
            .observe_response(identity, input, request_id, status)
    }

    /// Decides one `tools/call` under a single live-lock read: a degraded tool is denied, a
    /// pending tool is held, and a tool that no per-tool rule matches rides the coarse allow.
    pub(super) fn refine_tool_call(
        &self,
        governed: &GovernedBox,
        principal: &Principal,
        request: &Request<'_>,
        identity: &ActionIdentity,
    ) -> (Decision, Option<PendingToolResponse>) {
        let Ok(live) = self.live.lock() else {
            return (Decision::internal_fault(), None);
        };
        self.refine_tool_call_locked(
            &live,
            live.engine.request_schema(),
            governed,
            principal,
            request,
            identity,
        )
    }

    /// Selects a validated request view without changing the installed policy or schema.
    pub(super) fn refine_tool_call_with_schema(
        &self,
        governed: &GovernedBox,
        principal: &Principal,
        request: &Request<'_>,
        identity: &ActionIdentity,
        server: &str,
        fragment: &Arc<str>,
    ) -> (Decision, Option<PendingToolResponse>) {
        let Ok(mut proposal) = self.proposal.lock() else {
            return (Decision::internal_fault(), None);
        };
        let Some(proposal) = proposal.as_mut() else {
            return (Decision::internal_fault(), None);
        };
        let request_schema = match proposal.request_schema(server, fragment) {
            Ok(schema) => schema,
            Err(error) => {
                diagnostics::diag!(P0202, "{error}; denying");
                return (Decision::internal_fault(), None);
            }
        };
        let Ok(live) = self.live.lock() else {
            return (Decision::internal_fault(), None);
        };
        self.refine_tool_call_locked(
            &live,
            &request_schema,
            governed,
            principal,
            request,
            identity,
        )
    }

    fn refine_tool_call_locked(
        &self,
        live: &LiveAuthority,
        request_schema: &RequestSchema,
        governed: &GovernedBox,
        principal: &Principal,
        request: &Request<'_>,
        identity: &ActionIdentity,
    ) -> (Decision, Option<PendingToolResponse>) {
        if let ActionIdentity::McpTool { namespace, tool } = identity {
            let key = (namespace.clone(), tool.clone());
            if live.degraded_tools.contains(&key) {
                return (Decision::no_match(), None);
            }
            if live.readiness == Readiness::Discovering && live.pending_tools.contains(&key) {
                return (Decision::policy_pending(), None);
            }
        }
        let Ok(action) = identity.cedar_uid() else {
            return (Decision::internal_fault(), None);
        };
        let (decision, pending) = if request_schema.declares_tool_action(&action) {
            let (decision, request_id, input) = live.engine.decide_recording_with_schema(
                governed,
                principal,
                ActionRequest::Request(request),
                request_schema,
            );
            let pending = request_id.zip(input).map(|(request_id, input)| {
                request_schema.pending_tool_response(request_id, identity.clone(), input)
            });
            (decision, pending)
        } else {
            (Decision::no_match(), None)
        };
        let decision = match decision {
            // No per-tool rule matched: ride the coarse `mcp:call` allow rather than default-denying.
            Decision::Deny {
                reason: crate::DenyReason::NoMatch,
                ..
            } => Decision::Allow {
                rule: crate::RuleId::default_deny(),
                attribution: Vec::new(),
                resource: String::new(),
                would_deny: None,
            },
            // An explicit `forbid`, an internal fault, or an allow — enforce as decided, unless
            // log-only mode lets a recorded `forbid` through.
            other => other.unenforced_when(self.lets_denials_through(live), pending.is_some()),
        };
        // Only a call that goes on to the server owes a response.
        let pending = pending.filter(|_| decision.is_allow());
        (decision, pending)
    }

    /// Records the `::response` that one allowed per-tool `tools/call` owes.
    pub(super) fn record_tool_response(
        &self,
        response: PendingToolResponse,
        reply: crate::McpReply,
        structured: Option<&serde_json::Value>,
    ) -> Result<(), PolicyError> {
        let live = self
            .live
            .lock()
            .map_err(|_| PolicyError::Evaluation("policy authority lock poisoned".to_string()))?;
        live.engine
            .observe_tool_response(response, reply, structured)
    }

    #[cfg(test)]
    /// Opens a ready authority with a fixed test clock.
    pub(super) fn open_with_test_clock(
        sources: Vec<Policy>,
        history: &Path,
        now_secs: i64,
    ) -> Result<Self, PolicyError> {
        Ok(Self {
            proposal: Mutex::new(None),
            live: Mutex::new(LiveAuthority {
                engine: DogwoodEngine::open_with_test_clock(
                    &authored(&sources),
                    history,
                    now_secs,
                )?,
                readiness: Readiness::Ready,
                pending_tools: BTreeSet::new(),
                degraded_tools: BTreeSet::new(),
                installed_policy: !sources.is_empty(),
            }),
            warnings: Vec::new(),
            log_only: false,
            read_enrichment: BTreeSet::new(),
            reads_enrichment_history: false,
            response_enrichment: BTreeSet::new(),
            enrichment: EnrichmentNames::default(),
        })
    }

    #[cfg(test)]
    pub(super) fn advance_clock(&self, seconds: i64) {
        self.live
            .lock()
            .expect("test authority lock")
            .engine
            .advance_clock(seconds);
    }

    #[cfg(test)]
    pub(super) fn open_with_faults(
        sources: Vec<Policy>,
        history: &Path,
        faults: std::sync::Arc<dogwood_local_engine::fault_injection::FaultInjector>,
    ) -> Result<Self, PolicyError> {
        Ok(Self {
            proposal: Mutex::new(None),
            live: Mutex::new(LiveAuthority {
                engine: DogwoodEngine::open_with_faults(&authored(&sources), history, faults)?,
                readiness: Readiness::Ready,
                pending_tools: BTreeSet::new(),
                degraded_tools: BTreeSet::new(),
                installed_policy: !sources.is_empty(),
            }),
            warnings: Vec::new(),
            log_only: false,
            read_enrichment: BTreeSet::new(),
            reads_enrichment_history: false,
            response_enrichment: BTreeSet::new(),
            enrichment: EnrichmentNames::default(),
        })
    }

    #[cfg(test)]
    /// Poisons the durable engine's scope lock, the engine's terminal store state.
    pub(super) fn poison_scope_for_test(&self) {
        self.live
            .lock()
            .expect("live authority lock")
            .engine
            .poison_scope_for_test();
    }

    #[cfg(test)]
    /// Poisons the live-authority lock for fail-closed tests.
    pub(super) fn poison_live_for_test(&self) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = self
                .live
                .lock()
                .expect("live authority is not yet poisoned");
            panic!("simulated live-authority panic");
        }));
    }
}

impl ProposalState {
    fn request_schema(
        &mut self,
        server: &str,
        fragment: &Arc<str>,
    ) -> Result<Arc<RequestSchema>, Arc<PolicyError>> {
        self.request_schemas
            .retain(|entry| entry.fragment.strong_count() != 0);
        if let Some(schema) = self.request_schemas.iter().find_map(|entry| {
            entry.fragment.upgrade().and_then(|source| {
                (entry.server == server && Arc::ptr_eq(&source, fragment))
                    .then(|| entry.schema.clone())
            })
        }) {
            return schema;
        }
        let schema = self
            .validate_request_schema(server, fragment)
            .map(Arc::new)
            .map_err(Arc::new);
        self.request_schemas.push(SourceRequestSchema {
            server: server.to_string(),
            fragment: Arc::downgrade(fragment),
            schema: schema.clone(),
        });
        schema
    }

    fn validate_request_schema(
        &self,
        server: &str,
        fragment: &str,
    ) -> Result<RequestSchema, PolicyError> {
        if !self.schemas.contains_key(server) {
            return Err(PolicyError::Schema(
                "the server has no accepted schema".to_string(),
            ));
        }
        let named_schemas: Vec<(&str, &str)> = self
            .schemas
            .iter()
            .map(|(name, source)| {
                (
                    name.as_str(),
                    if name == server {
                        fragment
                    } else {
                        source.as_str()
                    },
                )
            })
            .collect();
        crate::mcp_schema::validate_mcp_schema_composition(&named_schemas)
            .map_err(|error| PolicyError::Schema(error.to_string()))?;
        let schemas: Vec<String> = named_schemas
            .iter()
            .map(|(_, source)| source.to_string())
            .collect();
        validate_canonical_policy_set(
            &self.ready_policy_set(),
            &self.base,
            &schemas,
            &self.operator,
            &self.ready_positions(),
        )?;
        // Requests need only this source's gate; other fragments participate in policy validation above.
        composed_action_schema(&self.base, &[fragment.to_string()]).map(RequestSchema::from)
    }

    fn complete_policy_set(&self) -> Vec<String> {
        self.candidates
            .iter()
            .map(|candidate| candidate.expanded_source.clone())
            .collect()
    }

    fn ready_policy_set(&self) -> Vec<String> {
        self.candidates
            .iter()
            .filter(|candidate| self.ready.contains(&candidate.ordinal))
            .map(|candidate| candidate.expanded_source.clone())
            .collect()
    }

    /// The authored index of each statement in `ready_policy_set`.
    fn ready_positions(&self) -> Vec<usize> {
        self.ready.iter().copied().collect()
    }

    /// The authored index of each statement in `candidate_policy_set(ordinal)`.
    fn candidate_positions(&self, ordinal: usize) -> Vec<usize> {
        let mut positions = self.ready_positions();
        if !self.ready.contains(&ordinal) {
            positions.push(ordinal);
            positions.sort_unstable();
        }
        positions
    }

    fn candidate_policy_set(&self, ordinal: usize) -> Vec<String> {
        self.candidates
            .iter()
            .filter(|candidate| {
                self.ready.contains(&candidate.ordinal) || candidate.ordinal == ordinal
            })
            .map(|candidate| candidate.expanded_source.clone())
            .collect()
    }

    fn validate_ready(&self, schemas: &[String]) -> Result<(), PolicyError> {
        validate_canonical_policy_set(
            &self.ready_policy_set(),
            &self.base,
            schemas,
            &self.operator,
            &self.ready_positions(),
        )
        .map(|_| ())
    }

    fn classify(&mut self, schemas: &[String]) -> Result<(), PolicyError> {
        self.classify_naming(schemas)
            .map_err(|(_, refused)| refused.into_error())
    }

    /// Classify each candidate, and name the candidate whose refusal stopped it.
    fn classify_naming(&mut self, schemas: &[String]) -> Result<(), (usize, Refused)> {
        loop {
            let mut changed = false;
            for ordinal in 0..self.candidates.len() {
                if self.ready.contains(&ordinal) {
                    continue;
                }
                let candidate = self.candidate_policy_set(ordinal);
                match check_canonical_policy_set(
                    &candidate,
                    &self.base,
                    schemas,
                    &self.operator,
                    &self.candidate_positions(ordinal),
                ) {
                    Ok(_) => {
                        self.ready.insert(ordinal);
                        self.pending.remove(&ordinal);
                        changed = true;
                    }
                    Err(refused) if is_inert(&refused.error) => {
                        return Err((ordinal, refused));
                    }
                    Err(refused) => {
                        if !self.names_a_typed_action(ordinal)
                            || self.names_an_undeclared_qualified_action(ordinal)
                        {
                            return Err((ordinal, refused));
                        }
                        self.pending.insert(ordinal, refused.error.to_string());
                    }
                }
            }
            if !changed {
                return Ok(());
            }
        }
    }

    /// Whether a candidate names a per-tool action. A rule over the fixed vocabulary alone cannot
    /// become valid when a tool schema stages, so its load error is a refusal and not a pending state.
    /// A history reference counts, because a rule that only reads one still waits for that schema.
    fn names_a_typed_action(&self, ordinal: usize) -> bool {
        let mut typed = BTreeSet::new();
        if let Some(candidate) = self.candidates.get(ordinal) {
            collect_typed_actions(
                &candidate.expanded_source,
                HistoryReferences::Named,
                &mut typed,
            );
        }
        !typed.is_empty()
    }

    /// Whether a candidate names a qualified action, such as `Tool::git::Action::"push"`, that no
    /// tool grammar schema declares. No MCP schema can declare one, so the rule cannot wait for it.
    fn names_an_undeclared_qualified_action(&self, ordinal: usize) -> bool {
        let Some(candidate) = self.candidates.get(ordinal) else {
            return false;
        };
        let named = qualified_actions(&candidate.expanded_source);
        if named.is_empty() {
            return false;
        }
        let Ok(schema) = composed_action_schema(&self.base, &[]) else {
            return true;
        };
        named
            .iter()
            .any(|action| !schema.cedar.actions().any(|declared| declared == action))
    }

    /// The rule that candidate `ordinal` stands for, with the `@id` its expanded source carries.
    fn rule(&self, ordinal: usize) -> RuleRef {
        let id = self
            .candidates
            .get(ordinal)
            .and_then(|candidate| annotated_id(&candidate.expanded_source));
        RuleRef::new(ordinal, id)
    }

    /// The policy set and schema that keep each stored pending rule the previous run's schemas validate.
    fn retaining_install(
        &mut self,
        stored: &[String],
        staged_schemas: &[String],
    ) -> Option<(Vec<String>, crate::schema::ActionSchema)> {
        self.retained.clear();
        let staged: BTreeSet<String> = self
            .schemas
            .keys()
            .map(|server| mcp_action_namespace(server))
            .collect();
        let mut schemas = staged_schemas.to_vec();
        schemas.extend(
            self.previous_schemas
                .iter()
                .filter(|(namespace, _)| !staged.contains(*namespace))
                .map(|(_, fragment)| fragment.clone()),
        );
        if schemas.len() == staged_schemas.len() {
            return None;
        }
        let eligible: Vec<usize> = self
            .pending
            .keys()
            .copied()
            .filter(|ordinal| {
                self.candidates.get(*ordinal).is_some_and(|candidate| {
                    candidate.decides_only_tools && stored.contains(&candidate.expanded_source)
                })
            })
            .collect();
        for ordinal in eligible {
            self.retained.insert(ordinal);
            if self.check_installed(&schemas).is_err() {
                self.retained.remove(&ordinal);
            }
        }
        if self.retained.is_empty() {
            return None;
        }
        match self.check_installed(&schemas) {
            Ok(schema) => Some((self.installed_policy_set(), schema)),
            Err(()) => {
                self.retained.clear();
                None
            }
        }
    }

    /// The ready rules and the retained rules, in authored order.
    fn installed_policy_set(&self) -> Vec<String> {
        self.candidates
            .iter()
            .filter(|candidate| {
                self.ready.contains(&candidate.ordinal)
                    || self.retained.contains(&candidate.ordinal)
            })
            .map(|candidate| candidate.expanded_source.clone())
            .collect()
    }

    fn check_installed(&self, schemas: &[String]) -> Result<crate::schema::ActionSchema, ()> {
        let positions: Vec<usize> = self.ready.union(&self.retained).copied().collect();
        check_canonical_policy_set(
            &self.installed_policy_set(),
            &self.base,
            schemas,
            &self.operator,
            &positions,
        )
        .map(|(schema, _)| schema)
        .map_err(drop)
    }

    fn mark_all_ready(&mut self) {
        self.retained.clear();
        self.ready = self
            .candidates
            .iter()
            .map(|candidate| candidate.ordinal)
            .collect();
        self.pending.clear();
    }

    fn named_schemas(&self) -> Vec<(&str, &str)> {
        self.schemas
            .iter()
            .map(|(server, source)| (server.as_str(), source.as_str()))
            .collect()
    }

    fn schema_sources(&self) -> Vec<String> {
        self.schemas.values().cloned().collect()
    }
}

/// Install the ready `subset` while discovery is pending, or `retaining`, which also keeps rules.
fn commit_discovering(
    engine: &mut DogwoodEngine,
    retaining: Option<(Vec<String>, crate::schema::ActionSchema)>,
    subset: &[String],
    served_schema: crate::schema::ActionSchema,
) -> Result<(), DurableError> {
    match retaining {
        Some((policies, installed)) => {
            let mut served_schema = served_schema;
            served_schema.http_paths = installed.http_paths;
            engine.commit_staged_under(&policies, &installed.source, served_schema)
        }
        None => engine.commit_staged(subset, served_schema),
    }
}

/// Parse and macro-expand an authored bundle into one candidate per rule.
fn candidates(source: &str) -> Result<Vec<CandidatePolicy>, Refused> {
    Ok(expand_policy_source(source)?
        .into_iter()
        .enumerate()
        .map(|(ordinal, policy)| CandidatePolicy {
            ordinal,
            expanded_source: policy.source,
            head_tools: policy.head_tools,
            decides_only_tools: policy.decides_only_tools,
        })
        .collect())
}

/// The typed `(namespace, tool)` pairs whose calls a proposal holds back, from each pending rule's
/// decoded head, from a scan of its rendered text, and from the tool its conditions pin to
/// literals. A tool that a pending rule only reads from history is left out: that rule decides no
/// call to it, so holding it would refuse a healthy server's tool over another rule's mistake
/// (docs/design/decisions.md#a-server-whose-discovery-a-policy-denies-degrades-alone).
fn pending_typed_tools(proposal: &ProposalState) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    for &ordinal in proposal.pending.keys() {
        if let Some(candidate) = proposal.candidates.get(ordinal) {
            out.extend(candidate.head_tools.iter().cloned());
            collect_typed_actions(
                &candidate.expanded_source,
                HistoryReferences::Skipped,
                &mut out,
            );
            out.extend(pinned_tool_action(candidate));
        }
    }
    out
}

/// The one `(namespace, tool)` a rule's conditions pin to literals, through `context.input.server`
/// and `context.input.tool`. Such a rule decides exactly that call, so the hold covers it. `None`
/// for a rule whose head already names a typed tool, because the head states that rule's whole
/// reach and a pin beside it can only contradict it. `None` too unless one server and one tool
/// survive, because any other count leaves the set of calls the rule decides wider than the pins
/// state.
fn pinned_tool_action(candidate: &CandidatePolicy) -> Option<(String, String)> {
    if !candidate.head_tools.is_empty() {
        return None;
    }
    let mut servers = BTreeSet::new();
    let mut tools = BTreeSet::new();
    for condition in rule_conditions(&candidate.expanded_source) {
        for atom in conjuncts(&condition) {
            if let Some(name) = pinned_literal(atom, "server") {
                servers.insert(name.to_string());
            }
            if let Some(name) = pinned_literal(atom, "tool") {
                tools.insert(name.to_string());
            }
        }
    }
    Some((
        mcp_action_namespace(single(&servers)?),
        single(&tools)?.to_string(),
    ))
}

/// Each node a condition joins with `&&`, so that every one of them has to hold and a pin read out
/// of one is a pin the rule requires. A node under any other operator stays whole, and
/// `pinned_literal` then declines it.
fn conjuncts(condition: &serde_json::Value) -> Vec<&serde_json::Value> {
    match condition.get("&&") {
        Some(both) => {
            let mut out = Vec::new();
            for side in ["left", "right"] {
                if let Some(operand) = both.get(side) {
                    out.extend(conjuncts(operand));
                }
            }
            out
        }
        None => vec![condition],
    }
}

/// The string literal an atom compares `context.input.<attribute>` to with `==`, in either operand
/// order. `None` for every other node, so a negation, a disjunction, an `if`, a `like`, a set
/// membership, and a comparison of comparisons each state no pin. An `unless` condition reaches
/// here as a negation, so it states none either.
fn pinned_literal<'a>(atom: &'a serde_json::Value, attribute: &str) -> Option<&'a str> {
    let equality = atom.get("==")?;
    let (left, right) = (equality.get("left")?, equality.get("right")?);
    if reads_input(left, attribute) {
        literal(right)
    } else if reads_input(right, attribute) {
        literal(left)
    } else {
        None
    }
}

/// Whether a node is exactly the read `context.input.<attribute>`.
fn reads_input(node: &serde_json::Value, attribute: &str) -> bool {
    let outer = node.get(".");
    let names = |access: Option<&serde_json::Value>, attr: &str| {
        access.is_some_and(|access| access.get("attr").and_then(|a| a.as_str()) == Some(attr))
    };
    names(outer, attribute)
        && outer
            .and_then(|access| access.get("left"))
            .map(|input| {
                names(input.get("."), "input")
                    && input
                        .get(".")
                        .and_then(|access| access.get("left"))
                        .and_then(|root| root.get("Var"))
                        .and_then(|var| var.as_str())
                        == Some("context")
            })
            .unwrap_or(false)
}

/// The string a literal node carries, already decoded by the parse.
fn literal(node: &serde_json::Value) -> Option<&str> {
    node.get("Value")?.as_str()
}

/// The only name in `names`, or `None` when it holds none or several.
fn single(names: &BTreeSet<String>) -> Option<&str> {
    match names.iter().next() {
        Some(name) if names.len() == 1 => Some(name.as_str()),
        _ => None,
    }
}

/// Every `(namespace, tool)` one candidate names, in its head, in a condition, or through a
/// `when temporal` history reference.
fn named_typed_tools(candidate: &CandidatePolicy) -> BTreeSet<(String, String)> {
    let mut out: BTreeSet<(String, String)> = candidate.head_tools.iter().cloned().collect();
    collect_typed_actions(
        &candidate.expanded_source,
        HistoryReferences::Named,
        &mut out,
    );
    out
}

/// The servers each pending rule still waits for, which is what the operator must fix. A rule waits
/// for every tool it names to be declared, so an undeclared tool names its own server. A rule that
/// stays pending for another reason — an argument name or a type its server declares differently —
/// leaves every tool declared, and then every server it names is what it waits on. Falling back
/// that way is what keeps the warning from going silent, because `names_a_typed_action` parks a
/// rule only when it names at least one typed tool, so no pending rule contributes nothing.
fn servers_a_pending_rule_waits_for(
    proposal: &ProposalState,
    engine: &DogwoodEngine,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for &ordinal in proposal.pending.keys() {
        let Some(candidate) = proposal.candidates.get(ordinal) else {
            continue;
        };
        let named = named_typed_tools(candidate);
        let undeclared: BTreeSet<String> = named
            .iter()
            .filter(|(namespace, tool)| !declares(engine, namespace, tool))
            .map(|(namespace, _)| namespace.clone())
            .collect();
        if undeclared.is_empty() {
            out.extend(named.into_iter().map(|(namespace, _)| namespace));
        } else {
            out.extend(undeclared);
        }
    }
    out
}

/// Whether the committed schema declares `<namespace>::Action::"<tool>"`. A name the engine cannot
/// parse counts as undeclared, so the server reaches the warning rather than going quiet.
fn declares(engine: &DogwoodEngine, namespace: &str, tool: &str) -> bool {
    let identity = ActionIdentity::McpTool {
        namespace: namespace.to_string(),
        tool: tool.to_string(),
    };
    EntityUid::from_str(&identity.observer_action())
        .map(|action| engine.declares_tool_action(&action))
        .unwrap_or(false)
}

/// Whether a scan keeps the tool names that only a `when temporal` history reference spells.
#[derive(Clone, Copy, PartialEq, Eq)]
enum HistoryReferences {
    /// Keep them: such a rule still needs that tool's schema before it can load.
    Named,
    /// Drop them: such a rule reads that tool's history and decides no call to it.
    Skipped,
}

/// Extracts every `<ns>::Action::"<tool>"` typed action from a macro-expanded policy source,
/// excluding the fixed `Box::Action` vocabulary and every qualified namespace, such as a tool
/// grammar's `Tool::<name>`, which no MCP schema declares. It keeps one that only a condition
/// names, and treats a `when temporal` history reference as `references` says. The scan finds the
/// candidate text, and `decoded_tool_action` is the one decoder that says which tool it names.
fn collect_typed_actions(
    source: &str,
    references: HistoryReferences,
    out: &mut BTreeSet<(String, String)>,
) {
    const MARKER: &str = "::Action::\"";
    let mut rest = source;
    while let Some(pos) = rest.find(MARKER) {
        let namespace: String = rest[..pos]
            .chars()
            .rev()
            .take_while(|character| character.is_ascii_alphanumeric() || *character == '_')
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        let qualified = rest[..pos - namespace.len()].ends_with("::");
        let after = &rest[pos + MARKER.len()..];
        match closing_quote(after) {
            Some(end) => {
                let literal = &after[..end];
                rest = &after[end + 1..];
                // A name that `::` follows is an event a `when temporal` predicate reads
                // (`::request{`, `::response{`, `::error{`), and not an action the rule decides.
                let history = rest.starts_with("::");
                let keep = !history || references == HistoryReferences::Named;
                if keep && !qualified {
                    out.extend(decoded_tool_action(&namespace, literal));
                }
            }
            None => break,
        }
    }
}

/// Every action under a qualified namespace, such as `Tool::git::Action::"push"`, in `source`.
fn qualified_actions(source: &str) -> Vec<EntityUid> {
    const MARKER: &str = "::Action::\"";
    let mut out = Vec::new();
    let mut rest = source;
    while let Some(pos) = rest.find(MARKER) {
        let start = rest[..pos]
            .rfind(|character: char| {
                !(character.is_ascii_alphanumeric() || character == '_' || character == ':')
            })
            .map_or(0, |index| index + 1);
        let namespace = &rest[start..pos];
        let after = &rest[pos + MARKER.len()..];
        let Some(end) = closing_quote(after) else {
            break;
        };
        if namespace.contains("::")
            && let Ok(action) =
                EntityUid::from_str(&format!("{namespace}::Action::\"{}\"", &after[..end]))
        {
            out.push(action);
        }
        rest = &after[end + 1..];
    }
    out
}

/// The offset of the quote that ends a Cedar string literal, where `\` escapes the character
/// after it.
fn closing_quote(literal: &str) -> Option<usize> {
    let mut characters = literal.char_indices();
    while let Some((offset, character)) = characters.next() {
        match character {
            '\\' => {
                characters.next();
            }
            '"' => return Some(offset),
            _ => {}
        }
    }
    None
}

/// The `(namespace, tool)` that a rendered `<ns>::Action::"<literal>"` names, through the decoder
/// a parsed head uses, or `None` for the fixed `Box::Action` vocabulary.
fn decoded_tool_action(namespace: &str, literal: &str) -> Option<(String, String)> {
    if namespace.is_empty() {
        return None;
    }
    let action = EntityUid::from_str(&format!("{namespace}::Action::\"{literal}\"")).ok()?;
    mcp_tool_action(&action)
}

/// What `open_staged` refuses in `sources`, or its warnings and the rules it holds pending.
pub(super) fn check_staged(
    operator: &Operator,
    sources: &[Policy],
    base: SchemaBase,
) -> Result<(Vec<PolicyWarning>, Vec<RuleRef>), Vec<Finding>> {
    let candidates = candidates(&authored(sources)).map_err(|refused| refused.findings)?;
    let mut proposal = ProposalState {
        operator: operator.clone(),
        candidates,
        base,
        schemas: BTreeMap::new(),
        ready: BTreeSet::new(),
        pending: BTreeMap::new(),
        previous_schemas: BTreeMap::new(),
        retained: BTreeSet::new(),
        request_schemas: Vec::new(),
    };
    let unlocated = |findings: Vec<Finding>| -> Vec<Finding> {
        findings.into_iter().map(Finding::without_span).collect()
    };
    refuse_input_reads_before_discovery(&proposal.complete_policy_set(), &proposal.base)
        .map_err(|refused| unlocated(refused.findings))?;
    read_entries(&proposal.complete_policy_set(), &proposal.base)
        .map_err(|refused| unlocated(refused.findings))?;
    match check_canonical_policy_set(
        &proposal.complete_policy_set(),
        &proposal.base,
        &[],
        operator,
        &[],
    ) {
        Ok((_, warnings)) => return Ok((warnings, Vec::new())),
        Err(refused) if is_inert(&refused.error) => return Err(unlocated(refused.findings)),
        Err(_) => {}
    }
    if let Err((ordinal, refused)) = proposal.classify_naming(&[]) {
        return Err(unlocated(refused.findings)
            .into_iter()
            .map(|finding| {
                if finding.rules().is_empty() {
                    finding.with_rules(vec![proposal.rule(ordinal)])
                } else {
                    finding
                }
            })
            .collect());
    }
    let (_, warnings) = check_canonical_policy_set(
        &proposal.ready_policy_set(),
        &proposal.base,
        &[],
        operator,
        &proposal.ready_positions(),
    )
    .map_err(|refused| unlocated(refused.findings))?;
    let unchecked = proposal
        .pending
        .keys()
        .map(|ordinal| proposal.rule(*ordinal))
        .collect();
    Ok((warnings, unchecked))
}

/// Whether a refusal names a rule that no discovered schema can make valid.
fn is_inert(error: &PolicyError) -> bool {
    matches!(
        error,
        PolicyError::Spelling(_)
            | PolicyError::InputAcrossFamilies(_)
            | PolicyError::MixedActionNamespaces(_)
            | PolicyError::SharedRuleId(_)
            | PolicyError::ReservedAction(_)
            | PolicyError::InertTemporalPermit(_)
            | PolicyError::UnsupportedClause(_)
    )
}

/// What `enricher` says about the subject of the `net:connect` or `http:request` `request`.
#[cfg(feature = "egress-adapter")]
fn asked(enricher: &dyn RequestEnricher, request: &Request<'_>) -> EnrichmentFacts {
    match *request {
        Request::Connect { host, .. } => enricher.enrich(host),
        Request::Http {
            host,
            method,
            path,
            body,
            websocket: false,
            ..
        } => enricher.enrich_body(&BodyRequest {
            host,
            method,
            path,
            content: body,
        }),
        _ => EnrichmentFacts::NONE,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    use dogwood_local_engine::fault_injection::{FaultInjector, FaultPoint};
    use dogwood_local_engine::{
        DurableLog, DurableTemporalEngine, PolicySet, Snapshot, SnapshotPayload, Write,
    };

    use super::*;
    use crate::{Delivery, DenyReason, Request};

    fn source(text: &str) -> Vec<Policy> {
        vec![Policy {
            origin: PathBuf::from("candidate.dw"),
            text: text.to_string(),
        }]
    }

    /// A policy that opens `Discovering`: it constrains `alpha`'s `read` tool (a typed rule that
    /// still needs alpha's schema) while permitting alpha's `mcp:call`, so `tools/list` is allowed
    /// and the contradiction check passes. The `read` tool stays pending until it stages.
    fn staged_source() -> Vec<Policy> {
        source(
            r#"permit(principal, action == alpha::Action::"read", resource);
permit(principal, action == Box::Action::"mcp:call", resource) when { context.input.server == "alpha" };"#,
        )
    }

    fn generated(server: &str, tool: &str, field: &str) -> String {
        crate::generate_mcp_schema(
            server,
            &format!(
                r#"{{
                    "result": {{
                        "tools": [{{
                            "name": "{tool}",
                            "inputSchema": {{
                                "type": "object",
                                "properties": {{"{field}": {{"type": "string"}}}},
                                "required": ["{field}"]
                            }}
                        }}]
                    }}
                }}"#
            ),
        )
        .expect("the MCP schema generates")
    }

    fn governed() -> GovernedBox {
        GovernedBox::assigned("test-box")
    }

    fn shell_request() -> Request<'static> {
        Request::ShellExec {
            command: "printf ready",
            program: "printf",
            args: &[],
            cwd: "/work",
        }
    }

    fn decide(authority: &Authority, request: &Request<'_>) -> Decision {
        authority
            .decide(
                &governed(),
                &Principal::agent(),
                ActionRequest::Request(request),
            )
            .0
    }

    fn submitted_http_request(authority: &Authority) -> RequestId {
        authority
            .decide(
                &governed(),
                &Principal::agent(),
                ActionRequest::Request(&Request::Http {
                    host: "api.example.com",
                    port: 443,
                    method: "POST",
                    path: "/v1",
                    body_bytes: 1,
                    intercepted: true,
                    websocket: false,
                    body: crate::BodyContent::Unread,
                    enrichment: &crate::EnrichmentFacts::NONE,
                }),
            )
            .1
            .expect("the fixture request is submitted")
    }

    fn http_outcome() -> Outcome<'static> {
        Outcome::Http {
            host: "api.example.com",
            port: 443,
            method: "POST",
            path: "/v1",
            delivery: Delivery::Completed { bytes: 1 },
            status: Some(200),
            intercepted: true,
            websocket: false,
        }
    }

    fn poison<T>(mutex: &Mutex<T>) {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = mutex.lock().expect("the mutex is not yet poisoned");
            panic!("simulated state transition panic");
        }));
        assert!(result.is_err(), "the poison panic must occur");
    }

    fn refine_with_schema(
        authority: &Authority,
        fragment: &Arc<str>,
        arguments: &serde_json::Value,
    ) -> Decision {
        let request = Request::McpCall {
            server: "alpha",
            method: "tools/call",
            tool: Some("read"),
            prompt: None,
            uri: None,
            arguments: Some(arguments),
        };
        authority
            .refine_tool_call_with_schema(
                &governed(),
                &Principal::agent(),
                &request,
                &crate::schema::ActionIdentity::mcp_tool("alpha", "read"),
                "alpha",
                fragment,
            )
            .0
    }

    fn accept_schema(authority: &Authority, server: &str, fragment: &str) {
        assert!(matches!(
            authority
                .stage_mcp_schema(server, fragment.to_string())
                .expect("schema stages"),
            SchemaStage::Accepted { .. }
        ));
    }

    #[test]
    fn a_tool_call_selects_its_own_source_schema() {
        let history = tempfile::tempdir().expect("history directory");
        let authority = Authority::open_staged(
            &Operator::unanchored(),
            staged_source(),
            &history.path().join("history.redb"),
        )
        .expect("the staged authority opens");
        let first: Arc<str> = generated("alpha", "read", "value").into();
        let second: Arc<str> = generated("alpha", "read", "label").into();
        accept_schema(&authority, "alpha", &first);
        accept_schema(&authority, "alpha", &second);
        let first_arguments = serde_json::json!({"value": "first"});
        let second_arguments = serde_json::json!({"label": "second"});

        assert!(refine_with_schema(&authority, &first, &first_arguments).is_allow());
        assert!(refine_with_schema(&authority, &second, &second_arguments).is_allow());
        assert!(matches!(
            refine_with_schema(&authority, &first, &second_arguments),
            Decision::Deny {
                reason: DenyReason::InternalFault,
                ..
            }
        ));
        assert!(refine_with_schema(&authority, &first, &first_arguments).is_allow());
    }

    #[test]
    fn a_refused_source_schema_denies_the_call_and_keeps_the_live_schema() {
        let history = tempfile::tempdir().expect("history directory");
        let authority = Authority::open_staged(
            &Operator::unanchored(),
            staged_source(),
            &history.path().join("history.redb"),
        )
        .expect("the staged authority opens");
        let accepted: Arc<str> = generated("alpha", "read", "value").into();
        let wrong_server: Arc<str> = generated("beta", "read", "value").into();
        accept_schema(&authority, "alpha", &accepted);
        let arguments = serde_json::json!({"value": "ready"});

        assert!(refine_with_schema(&authority, &accepted, &arguments).is_allow());
        assert!(matches!(
            refine_with_schema(&authority, &wrong_server, &arguments),
            Decision::Deny {
                reason: DenyReason::InternalFault,
                ..
            }
        ));
        assert_eq!(
            authority
                .proposal
                .lock()
                .expect("proposal lock")
                .as_ref()
                .expect("staged authority")
                .schemas
                .get("alpha"),
            Some(&accepted.to_string())
        );
        assert!(refine_with_schema(&authority, &accepted, &arguments).is_allow());
    }

    #[test]
    fn cached_source_views_are_revalidated_after_policy_reload() {
        let history = tempfile::tempdir().expect("history directory");
        let authority = Authority::open_staged(
            &Operator::unanchored(),
            staged_source(),
            &history.path().join("history.redb"),
        )
        .expect("the staged authority opens");
        let label: Arc<str> = generated("alpha", "read", "label").into();
        let value: Arc<str> = generated("alpha", "read", "value").into();
        accept_schema(&authority, "alpha", &label);
        accept_schema(&authority, "alpha", &value);
        assert!(
            refine_with_schema(&authority, &label, &serde_json::json!({"label": "blocked"}))
                .is_allow()
        );
        assert!(
            refine_with_schema(&authority, &value, &serde_json::json!({"value": "blocked"}))
                .is_allow()
        );

        let mut policies = staged_source();
        policies.extend(source(
            r#"forbid(principal, action == alpha::Action::"read", resource)
when { context.input.value == "blocked" };"#,
        ));
        authority
            .reload(&policies)
            .expect("the typed forbid reloads");
        assert!(
            matches!(
                refine_with_schema(&authority, &label, &serde_json::json!({"label": "blocked"})),
                Decision::Deny {
                    reason: DenyReason::InternalFault,
                    ..
                }
            ),
            "the cached source must validate against the new rule"
        );
        assert!(
            matches!(
                refine_with_schema(&authority, &value, &serde_json::json!({"value": "blocked"})),
                Decision::Deny {
                    reason: DenyReason::Forbidden,
                    ..
                }
            ),
            "the reloaded forbid must use the selected source's arguments"
        );
        assert!(
            refine_with_schema(&authority, &value, &serde_json::json!({"value": "allowed"}))
                .is_allow()
        );
    }

    fn source_with_pending_beta() -> Vec<Policy> {
        source(
            r#"
permit(principal, action == Box::Action::"mcp:call", resource)
when { context.input.server == "alpha" || context.input.server == "beta" };
permit(principal, action == alpha::Action::"read", resource);
permit(principal, action == beta::Action::"read", resource);
forbid(principal, action == beta::Action::"read", resource)
when temporal { formerly within 1h ( alpha::Action::"read"::request{ input.value: "past" } ) };
"#,
        )
    }

    fn refine_beta(authority: &Authority) -> Decision {
        let arguments = serde_json::json!({"value": "ready"});
        let request = Request::McpCall {
            server: "beta",
            method: "tools/call",
            tool: Some("read"),
            prompt: None,
            uri: None,
            arguments: Some(&arguments),
        };
        authority
            .refine_tool_call(
                &governed(),
                &Principal::agent(),
                &request,
                &ActionIdentity::mcp_tool("beta", "read"),
            )
            .0
    }

    #[test]
    fn cached_source_views_follow_the_ready_subset_when_another_server_stages() {
        let history = tempfile::tempdir().expect("history directory");
        let authority = Authority::open_staged(
            &Operator::unanchored(),
            source_with_pending_beta(),
            &history.path().join("history.redb"),
        )
        .expect("the staged authority opens");
        let label: Arc<str> = generated("alpha", "read", "label").into();
        let value: Arc<str> = generated("alpha", "read", "value").into();
        accept_schema(&authority, "alpha", &label);
        accept_schema(&authority, "alpha", &value);
        assert!(
            refine_with_schema(&authority, &label, &serde_json::json!({"label": "ready"}))
                .is_allow(),
            "a source must validate against the served subset while beta is pending"
        );
        assert!(matches!(
            refine_beta(&authority),
            Decision::Deny {
                reason: DenyReason::PolicyPending,
                ..
            }
        ));

        accept_schema(&authority, "beta", &generated("beta", "read", "value"));
        assert!(
            matches!(
                refine_with_schema(&authority, &label, &serde_json::json!({"label": "ready"})),
                Decision::Deny {
                    reason: DenyReason::InternalFault,
                    ..
                }
            ),
            "the newly installed temporal rule must invalidate the older source view"
        );
        assert!(
            refine_with_schema(&authority, &value, &serde_json::json!({"value": "past"}))
                .is_allow()
        );
        assert!(
            matches!(
                refine_beta(&authority),
                Decision::Deny {
                    reason: DenyReason::Forbidden,
                    ..
                }
            ),
            "the selected source request must reach the shared temporal history"
        );
    }

    #[test]
    fn cached_source_calls_keep_retained_history_while_another_server_rediscovers() {
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("history.redb");
        let value: Arc<str> = generated("alpha", "read", "value").into();
        let beta = generated("beta", "read", "value");
        let first =
            Authority::open_staged(&Operator::unanchored(), source_with_pending_beta(), &path)
                .expect("first authority opens");
        accept_schema(&first, "alpha", &value);
        accept_schema(&first, "beta", &beta);
        assert!(
            refine_with_schema(&first, &value, &serde_json::json!({"value": "past"})).is_allow()
        );
        assert!(
            matches!(
                refine_beta(&first),
                Decision::Deny {
                    reason: DenyReason::Forbidden,
                    ..
                }
            ),
            "the first run must seed the temporal forbid"
        );
        drop(first);

        let reopened =
            Authority::open_staged(&Operator::unanchored(), source_with_pending_beta(), &path)
                .expect("history reopens");
        accept_schema(&reopened, "alpha", &value);
        assert!(
            !reopened
                .proposal
                .lock()
                .expect("proposal lock")
                .as_ref()
                .expect("staged")
                .retained
                .is_empty(),
            "beta's unresolved rule must remain installed from history"
        );
        assert!(matches!(
            refine_beta(&reopened),
            Decision::Deny {
                reason: DenyReason::PolicyPending,
                ..
            }
        ));
        for _ in 0..2 {
            assert!(
                refine_with_schema(&reopened, &value, &serde_json::json!({"value": "ready"}))
                    .is_allow(),
                "the ready source must serve both a cache miss and hit while beta is pending"
            );
        }
        accept_schema(&reopened, "beta", &beta);
        assert!(
            matches!(
                refine_beta(&reopened),
                Decision::Deny {
                    reason: DenyReason::Forbidden,
                    ..
                }
            ),
            "cached source calls must not reset the retained rule's previous-run history"
        );
    }

    #[cfg(feature = "egress-adapter")]
    #[test]
    fn a_retained_tool_rule_that_reads_a_recorded_path_counts_while_its_server_rediscovers() {
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("history.redb");
        let open = || {
            let rules = source(
                r#"
permit(principal, action == Box::Action::"http:request", resource);
permit(principal, action == beta::Action::"read", resource);
forbid(principal, action == beta::Action::"read", resource)
when temporal { formerly within 1h ( Box::Action::"http:request"::request{ input.path: "/catalog" } ) };
"#,
            );
            Authority::open_staged(&Operator::unanchored(), rules, &path).expect("history opens")
        };
        let first = open();
        accept_schema(&first, "beta", &generated("beta", "read", "value"));
        drop(first);

        let request = egress_gateway::HttpPathContext {
            host: "textures.example",
            port: 443,
            method: "GET",
            body_bytes: 0,
            intercepted: true,
            websocket: false,
        };
        open()
            .check_ambiguous_http_path(&Principal::agent(), request)
            .expect_err("the retained rule can read this request's path from history");
    }

    #[test]
    fn source_views_keep_degraded_tools_held_after_discovery_finishes() {
        let history = tempfile::tempdir().expect("history directory");
        let authority = Authority::open_staged(
            &Operator::unanchored(),
            source_with_pending_beta(),
            &history.path().join("history.redb"),
        )
        .expect("the staged authority opens");
        let value: Arc<str> = generated("alpha", "read", "value").into();
        accept_schema(&authority, "alpha", &value);
        assert!(
            refine_with_schema(&authority, &value, &serde_json::json!({"value": "ready"}))
                .is_allow()
        );
        assert!(matches!(
            refine_beta(&authority),
            Decision::Deny {
                reason: DenyReason::PolicyPending,
                ..
            }
        ));
        assert_eq!(
            authority
                .finish_mcp_discovery()
                .expect("discovery finishes"),
            vec!["beta"]
        );
        assert!(
            authority
                .proposal
                .lock()
                .expect("proposal lock")
                .as_ref()
                .expect("staged")
                .request_schemas
                .is_empty(),
            "discovery completion must retire earlier request views"
        );
        assert!(
            refine_with_schema(&authority, &value, &serde_json::json!({"value": "ready"}))
                .is_allow()
        );
        assert!(
            matches!(
                refine_beta(&authority),
                Decision::Deny {
                    reason: DenyReason::NoMatch,
                    ..
                }
            ),
            "a missing source cannot ride the coarse grant after discovery finishes"
        );
    }

    #[test]
    fn source_view_cache_releases_catalogs_that_no_longer_have_an_owner() {
        let history = tempfile::tempdir().expect("history directory");
        let authority = Authority::open_staged(
            &Operator::unanchored(),
            staged_source(),
            &history.path().join("history.redb"),
        )
        .expect("the staged authority opens");
        let first: Arc<str> = generated("alpha", "read", "value").into();
        let second: Arc<str> = generated("alpha", "read", "label").into();
        accept_schema(&authority, "alpha", &first);
        accept_schema(&authority, "alpha", &second);
        assert!(
            refine_with_schema(&authority, &first, &serde_json::json!({"value": "ready"}))
                .is_allow()
        );
        assert!(
            refine_with_schema(&authority, &second, &serde_json::json!({"label": "ready"}))
                .is_allow()
        );
        assert_eq!(
            authority
                .proposal
                .lock()
                .expect("proposal lock")
                .as_ref()
                .expect("staged")
                .request_schemas
                .len(),
            2
        );
        let expired = Arc::downgrade(&first);
        drop(first);
        assert!(
            expired.upgrade().is_none(),
            "the cache must not own an accepted catalog fragment"
        );
        assert!(
            refine_with_schema(&authority, &second, &serde_json::json!({"label": "ready"}))
                .is_allow()
        );
        assert_eq!(
            authority
                .proposal
                .lock()
                .expect("proposal lock")
                .as_ref()
                .expect("staged")
                .request_schemas
                .len(),
            1,
            "the next source call removes expired views"
        );
    }

    #[test]
    fn fixed_authority_rejects_runtime_schema_proposals() {
        let history = tempfile::tempdir().expect("history directory");
        let authority = Authority::open_complete(
            source(r#"permit(principal, action == Box::Action::"shell:exec", resource);"#),
            &[],
            &history.path().join("dogwood.redb"),
        )
        .expect("the fixed authority opens");

        assert_eq!(
            authority
                .stage_mcp_schema("alpha", generated("alpha", "read", "path"))
                .expect("the fixed-authority refusal is not terminal"),
            SchemaStage::Rejected {
                reason: "the authority was not opened for runtime staging".to_string(),
            }
        );
    }

    #[test]
    fn proposal_lock_poison_is_terminal() {
        let history = tempfile::tempdir().expect("history directory");
        let authority = Authority::open_staged(
            &Operator::unanchored(),
            staged_source(),
            &history.path().join("dogwood.redb"),
        )
        .expect("the staged authority opens");
        poison(&authority.proposal);

        let error = authority
            .stage_mcp_schema("alpha", generated("alpha", "read", "path"))
            .expect_err("a poisoned proposal lock is terminal");
        assert!(matches!(
            error,
            PolicyStagingError::Durable(ref reason) if reason.contains("staging lock poisoned")
        ));
    }

    #[test]
    fn live_authority_lock_poison_is_terminal_for_staging() {
        let history = tempfile::tempdir().expect("history directory");
        let authority = Authority::open_staged(
            &Operator::unanchored(),
            staged_source(),
            &history.path().join("dogwood.redb"),
        )
        .expect("the staged authority opens");
        poison(&authority.live);

        let error = authority
            .stage_mcp_schema("alpha", generated("alpha", "read", "path"))
            .expect_err("a poisoned live-authority lock is terminal");
        assert!(matches!(
            error,
            PolicyStagingError::Durable(ref reason) if reason.contains("authority lock poisoned")
        ));
    }

    #[test]
    fn scope_lock_poison_is_terminal_for_staging() {
        let history = tempfile::tempdir().expect("history directory");
        let authority = Authority::open_staged(
            &Operator::unanchored(),
            staged_source(),
            &history.path().join("dogwood.redb"),
        )
        .expect("the staged authority opens");
        authority
            .live
            .lock()
            .expect("live authority lock")
            .engine
            .poison_scope_for_test();

        let error = authority
            .stage_mcp_schema("alpha", generated("alpha", "read", "path"))
            .expect_err("a poisoned Dogwood scope is terminal");
        assert!(matches!(
            error,
            PolicyStagingError::Durable(ref reason)
                if reason.contains("dogwood durable engine lock poisoned")
        ));
    }

    #[test]
    fn durable_commit_error_is_terminal() {
        let history = tempfile::tempdir().expect("history directory");
        let authority = Authority::open_staged(
            &Operator::unanchored(),
            staged_source(),
            &history.path().join("dogwood.redb"),
        )
        .expect("the staged authority opens");
        authority
            .live
            .lock()
            .expect("live authority lock")
            .engine
            .poison_scope_for_test();

        assert!(matches!(
            authority.stage_mcp_schema("alpha", generated("alpha", "read", "path")),
            Err(PolicyStagingError::Durable(_))
        ));
    }

    #[test]
    fn a_grammar_action_decides_the_same_while_mcp_discovery_holds_or_degrades_a_tool() {
        let grammar = crate::grammar::Grammar::load(std::path::Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/grammars/valid/git.grammar.toml"
        )))
        .expect("the git grammar loads");
        let history = tempfile::tempdir().expect("history directory");
        let authority = Authority::open_complete_with_grammars(
            source(
                r#"permit (principal, action == Tool::git::Action::"push", resource);
                forbid (principal, action == Tool::git::Action::"push", resource)
                when { context.input.force };"#,
            ),
            &[grammar.schema()],
            &[],
            &history.path().join("dogwood.redb"),
        )
        .expect("authority opens");
        let decide = |words: &[&str]| {
            let args: Vec<String> = words.iter().map(ToString::to_string).collect();
            let request = crate::grammar::GrammarInvocation::new(
                &grammar,
                "git",
                &crate::grammar::ProgramFile::fixed("/usr/bin/git", 1),
                None,
                "/work",
                &args,
                &[],
            )
            .request();
            authority
                .decide(
                    &governed(),
                    &Principal::agent(),
                    ActionRequest::Grammar(&request),
                )
                .0
        };
        let push = ["push", "origin", "main"];
        let forced = ["push", "--force", "origin", "main"];
        let before = (decide(&push), decide(&forced));

        {
            let mut live = authority.live.lock().expect("the live authority lock");
            live.readiness = Readiness::Discovering;
            let held = ("Tool::git".to_string(), "push".to_string());
            live.pending_tools.insert(held.clone());
            live.degraded_tools.insert(held);
        }
        let during = (decide(&push), decide(&forced));

        assert!(before.0.is_allow(), "{:?}", before.0);
        assert!(
            matches!(
                before.1,
                Decision::Deny {
                    reason: DenyReason::Forbidden,
                    ..
                }
            ),
            "{:?}",
            before.1
        );
        assert_eq!(during, before);
    }

    #[test]
    fn live_authority_lock_poison_denies_decisions() {
        let history = tempfile::tempdir().expect("history directory");
        let authority = Authority::open_complete(
            source(r#"permit(principal, action == Box::Action::"shell:exec", resource);"#),
            &[],
            &history.path().join("dogwood.redb"),
        )
        .expect("the fixed authority opens");
        poison(&authority.live);

        assert!(matches!(
            decide(&authority, &shell_request()),
            Decision::Deny {
                reason: DenyReason::InternalFault,
                ..
            }
        ));
    }

    #[test]
    fn live_authority_lock_poison_refuses_records() {
        let history = tempfile::tempdir().expect("history directory");
        let authority = Authority::open_complete(
            source(r#"permit(principal, action == Box::Action::"http:request", resource);"#),
            &[],
            &history.path().join("dogwood.redb"),
        )
        .expect("the fixed authority opens");
        let request_id = submitted_http_request(&authority);
        poison(&authority.live);

        let error = authority
            .record(
                &governed(),
                &Principal::agent(),
                &request_id,
                &http_outcome(),
            )
            .expect_err("a poisoned live-authority lock must refuse records");
        assert!(error.to_string().contains("authority lock poisoned"));
    }

    #[test]
    fn scope_lock_poison_refuses_records() {
        let history = tempfile::tempdir().expect("history directory");
        let authority = Authority::open_complete(
            source(r#"permit(principal, action == Box::Action::"http:request", resource);"#),
            &[],
            &history.path().join("dogwood.redb"),
        )
        .expect("the fixed authority opens");
        let request_id = submitted_http_request(&authority);
        authority
            .live
            .lock()
            .expect("live authority lock")
            .engine
            .poison_scope_for_test();

        let error = authority
            .record(
                &governed(),
                &Principal::agent(),
                &request_id,
                &http_outcome(),
            )
            .expect_err("a poisoned Dogwood scope must refuse records");
        assert!(
            error
                .to_string()
                .contains("dogwood durable engine lock poisoned")
        );
    }

    #[test]
    fn fixed_open_refuses_unrecoverable_history() {
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        std::fs::write(&path, b"not a redb database").expect("the corrupt history writes");

        assert!(
            Authority::open_complete(
                source(r#"permit(principal, action == Box::Action::"shell:exec", resource);"#),
                &[],
                &path,
            )
            .is_err(),
            "fixed open must refuse corrupt durable history"
        );
    }

    #[test]
    fn complete_validation_overrides_stale_candidate_diagnostics() {
        let history = tempfile::tempdir().expect("history directory");
        let authority = Authority::open_staged(
            &Operator::unanchored(),
            source(r#"permit(principal, action == Box::Action::"shell:exec", resource);"#),
            &history.path().join("dogwood.redb"),
        )
        .expect("the canonical authority opens");

        {
            let mut proposal = authority.proposal.lock().expect("proposal lock");
            let state = proposal.as_mut().expect("runtime proposal state");
            state.ready.clear();
            state.pending.insert(0, "stale diagnostic".to_string());
            authority
                .live
                .lock()
                .expect("live authority lock")
                .readiness = Readiness::Discovering;
        }

        assert_eq!(
            authority
                .stage_mcp_schema("alpha", generated("alpha", "read", "path"))
                .expect("the complete bundle stages"),
            SchemaStage::Accepted {
                authority_ready: true,
            },
            "candidate diagnostics must not suppress complete-bundle validation"
        );
    }

    #[test]
    fn durable_rejection_refuses_only_the_schema_proposal() {
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        // The pre-populated store holds the whole schema-independent subset (the `shell:exec`
        // permit and the coarse `alpha` permit), so `open_staged`'s subset commit reinstalls only
        // unchanged policies — it mints no ordinal and succeeds into `Discovering` even on the
        // exhausted store. Only the staged typed rule below needs a fresh ordinal, so the rejection
        // bites at `stage_mcp_schema`, which is what this test pins.
        let canonical = source(
            r#"permit(principal, action == Box::Action::"shell:exec", resource);
permit(principal, action == Box::Action::"mcp:call", resource) when { context.input.server == "alpha" };"#,
        );
        {
            let authority =
                Authority::open_complete(canonical.clone(), &[], &path).expect("authority opens");
            assert!(decide(&authority, &shell_request()).is_allow());
        }
        {
            let mut durable =
                DurableTemporalEngine::open(&path, 10_000).expect("durable policy opens");
            durable.checkpoint().expect("history checkpoints");
        }
        {
            let log = DurableLog::open(&path).expect("durable log opens");
            let snapshot = log
                .get_snapshot()
                .expect("history snapshot reads")
                .expect("history snapshot exists");
            let mut payload =
                SnapshotPayload::decode(&snapshot.payload).expect("history snapshot decodes");
            let entries = payload.bundle.policies.entries().cloned().collect();
            payload.bundle.policies = PolicySet::from_recorded(entries, u64::MAX);
            let exhausted = Snapshot {
                up_to_offset: snapshot.up_to_offset,
                payload: payload.encode().expect("exhausted snapshot encodes"),
            };
            log.commit(&[Write::Snapshot(&exhausted)])
                .expect("exhausted cursor stores");
        }
        let before = {
            let snapshot = DurableLog::open(&path)
                .expect("durable log opens")
                .get_snapshot()
                .expect("history snapshot reads");
            let durable =
                DurableTemporalEngine::open(&path, 10_000).expect("exhausted store opens");
            (
                durable.list(),
                durable.policy_source(),
                durable.action_schema(),
                durable.event_schema(),
                durable.log_offset(),
                snapshot,
            )
        };

        let mut staged_sources = canonical;
        staged_sources.push(Policy {
            origin: PathBuf::from("alpha.dw"),
            // Only the typed rule is new; the coarse alpha permit already lives in `canonical`, so
            // the subset the box commits at open is unchanged and mints no ordinal. This one typed
            // rule is the sole new policy, so the exhausted ordinal space rejects it at stage time.
            text: r#"permit(principal, action == alpha::Action::"read", resource);"#.to_string(),
        });
        let authority = Authority::open_staged(&Operator::unanchored(), staged_sources, &path)
            .expect("staged policy opens");
        let result = authority
            .stage_mcp_schema("alpha", generated("alpha", "read", "path"))
            .expect("durable rejection is proposal-specific");
        assert!(
            matches!(
                result,
                SchemaStage::Rejected { ref reason }
                    if reason.contains("policy ordinal space exhausted")
            ),
            "the durable rejection must become a rejected schema proposal: {result:?}"
        );
        // The rejected proposal left alpha's schema unstaged, so its `read` tool is still held:
        // the authority did not silently advance to enforcing an unstaged rule.
        let arguments = serde_json::json!({ "path": "x" });
        let held = Request::McpCall {
            server: "alpha",
            method: "tools/call",
            tool: Some("read"),
            prompt: None,
            uri: None,
            arguments: Some(&arguments),
        };
        assert!(matches!(
            decide(&authority, &held),
            Decision::Deny {
                reason: DenyReason::PolicyPending,
                ..
            }
        ));
        drop(authority);

        let after = {
            let snapshot = DurableLog::open(&path)
                .expect("durable log opens")
                .get_snapshot()
                .expect("history snapshot reads");
            let durable = DurableTemporalEngine::open(&path, 10_000).expect("rejected store opens");
            (
                durable.list(),
                durable.policy_source(),
                durable.action_schema(),
                durable.event_schema(),
                durable.log_offset(),
                snapshot,
            )
        };
        assert_eq!(
            after, before,
            "durable rejection must preserve policy, schemas, log position, and history"
        );
    }

    // ---- `Discovering`, the pending-tool guard, and the `tools/list` contradiction ----

    /// A policy that opens `Discovering`: a coarse `alpha` permit (so `tools/list` is allowed and
    /// nothing contradicts) plus a typed `alpha::read` rule that stays pending until its schema
    /// stages, plus a `shell:exec` permit that lets a non-typed request prove the subset is served.
    fn discovering_source() -> Vec<Policy> {
        source(
            r#"permit(principal, action == Box::Action::"shell:exec", resource);
permit(principal, action == Box::Action::"mcp:call", resource) when { context.input.server == "alpha" };
permit(principal, action == alpha::Action::"read", resource);"#,
        )
    }

    fn alpha_tool_call(arguments: &serde_json::Value) -> Request<'_> {
        Request::McpCall {
            server: "alpha",
            method: "tools/call",
            tool: Some("read"),
            prompt: None,
            uri: None,
            arguments: Some(arguments),
        }
    }

    fn alpha_tools_list() -> Request<'static> {
        Request::McpCall {
            server: "alpha",
            method: "tools/list",
            tool: None,
            prompt: None,
            uri: None,
            arguments: None,
        }
    }

    /// A rule over the fixed vocabulary that fails validation is refused at staging. No tool
    /// schema can repair it, so setting it aside as pending would drop it when discovery ends.
    #[test]
    fn an_invalid_fixed_vocabulary_rule_is_refused_and_not_set_aside() {
        let history = tempfile::tempdir().expect("history directory");
        let mut policies = discovering_source();
        policies.push(Policy {
            origin: PathBuf::from("misspelled.dw"),
            text: r#"forbid(principal, action == Box::Action::"http:request", resource)
when temporal {
  exists (n: Long). (
    (count for (t: Timepoint). where (
      formerly within 60s (
        Box::Action::"http:request"::response{ input.status: 500 } && tp(t)
      )
    )) == n
    && n >= 3
  )
};"#
            .to_string(),
        });
        let refused = Authority::open_staged(
            &Operator::unanchored(),
            policies,
            &history.path().join("dogwood.redb"),
        );
        match refused {
            Ok(_) => panic!("a misspelled field on a fixed action must refuse the load"),
            Err(PolicyStagingError::Policy(error)) => {
                let reason = error.to_string();
                assert!(reason.contains("input.status"), "{reason}");
                assert!(reason.contains("output.status"), "{reason}");
            }
            Err(other) => panic!("expected a policy load error, got {other}"),
        }
    }

    /// Opening with a typed rule whose schema has not staged serves the schema-independent
    /// subset (`Discovering`), holds the pending tool transiently, and does not deny everything.
    #[test]
    fn a_typed_rule_opens_discovering_and_holds_only_its_pending_tool() {
        let history = tempfile::tempdir().expect("history directory");
        let authority = Authority::open_staged(
            &Operator::unanchored(),
            discovering_source(),
            &history.path().join("dogwood.redb"),
        )
        .expect("a typed rule with tools/list permitted opens Discovering");
        // The pending typed tool is held with a transient PolicyPending (the pending-tool guard).
        let arguments = serde_json::json!({ "path": "x" });
        assert!(matches!(
            decide(&authority, &alpha_tool_call(&arguments)),
            Decision::Deny {
                reason: DenyReason::PolicyPending,
                ..
            }
        ));
        // A non-typed request is served from the subset — proof this is Discovering, not deny-all.
        assert!(decide(&authority, &shell_request()).is_allow());
        // A coarse (non-typed) mcp:call such as tools/list is likewise served, not held.
        assert!(decide(&authority, &alpha_tools_list()).is_allow());
    }

    /// The pending tool is held until its schema stages, then the typed rule enforces it.
    #[test]
    fn discovering_holds_a_pending_tool_then_allows_it_after_stage() {
        let history = tempfile::tempdir().expect("history directory");
        let authority = Authority::open_staged(
            &Operator::unanchored(),
            discovering_source(),
            &history.path().join("dogwood.redb"),
        )
        .expect("opens Discovering");
        let in_bounds = serde_json::json!({ "path": "x" });
        assert!(
            matches!(
                decide(&authority, &alpha_tool_call(&in_bounds)),
                Decision::Deny {
                    reason: DenyReason::PolicyPending,
                    ..
                }
            ),
            "the tool is held while its schema is pending"
        );
        assert_eq!(
            authority
                .stage_mcp_schema("alpha", generated("alpha", "read", "path"))
                .expect("alpha's schema stages"),
            SchemaStage::Accepted {
                authority_ready: true,
            }
        );
        assert!(
            decide(&authority, &alpha_tool_call(&in_bounds)).is_allow(),
            "once staged, the typed rule enforces and the call is allowed"
        );
    }

    /// A `tools/list` forbid for a server that also has a typed rule LOADS (no refusal). The
    /// box opens `Discovering`; at `finish_mcp_discovery` that server is degraded — named in the
    /// return, and its tool call denied fail-closed.
    #[test]
    fn degrades_a_server_whose_explicit_toolslist_forbid_leaves_a_typed_rule() {
        let history = tempfile::tempdir().expect("history directory");
        let authority = Authority::open_staged(&Operator::unanchored(),
            source(
                r#"permit(principal, action == Box::Action::"mcp:call", resource) when { context.input.server == "alpha" };
forbid(principal, action == Box::Action::"mcp:call", resource) when { context.input.server == "alpha" && context.input.method == "tools/list" };
permit(principal, action == alpha::Action::"read", resource);"#,
            ),
            &history.path().join("dogwood.redb"),
        )
        .expect(
            "a tools/list-denied server with a typed rule loads, with no refusal \
             (docs/design/decisions.md#a-server-whose-discovery-a-policy-denies-degrades-alone)",
        );
        let degraded = authority
            .finish_mcp_discovery()
            .expect("finish degrades the server rather than fataling");
        assert_eq!(
            degraded,
            vec!["alpha".to_string()],
            "the degraded server is named in the finish result"
        );
        assert!(
            !decide(&authority, &alpha_tool_call(&serde_json::json!({}))).is_allow(),
            "a degraded server's tool call is denied fail-closed, not riding the coarse permit"
        );
    }

    /// Robust degradation: the handshake-only recipe (no `tools/list` permit at all, so it is
    /// default-denied) plus a typed rule also degrades — a syntactic forbid-scan would miss it.
    #[test]
    fn degrades_a_default_denied_toolslist_with_a_typed_rule() {
        let history = tempfile::tempdir().expect("history directory");
        let authority = Authority::open_staged(&Operator::unanchored(),
            source(
                r#"permit(principal, action == Box::Action::"mcp:call", resource) when { context.input.server == "alpha" && context.input.method == "initialize" };
permit(principal, action == alpha::Action::"read", resource);"#,
            ),
            &history.path().join("dogwood.redb"),
        )
        .expect("a default-denied tools/list with a typed rule loads");
        let degraded = authority
            .finish_mcp_discovery()
            .expect("finish degrades rather than fataling");
        assert_eq!(degraded, vec!["alpha".to_string()]);
        assert!(
            !decide(&authority, &alpha_tool_call(&serde_json::json!({}))).is_allow(),
            "the degraded tool call is denied fail-closed"
        );
    }

    /// Normalization: a hyphenated server name round-trips through `cedar_identifier`
    /// (`issues-mcp` -> `issues_mcp`), so a `tools/call` to it is matched and denied fail-closed.
    #[test]
    fn degrades_a_hyphenated_server_and_denies_its_tool() {
        let history = tempfile::tempdir().expect("history directory");
        let authority = Authority::open_staged(&Operator::unanchored(),
            source(
                r#"permit(principal, action == Box::Action::"mcp:call", resource) when { context.input.server == "issues-mcp" };
forbid(principal, action == Box::Action::"mcp:call", resource) when { context.input.server == "issues-mcp" && context.input.method == "tools/list" };
permit(principal, action == issues_mcp::Action::"search", resource);"#,
            ),
            &history.path().join("dogwood.redb"),
        )
        .expect("a hyphenated tools/list-denied server with a typed rule loads");
        let degraded = authority
            .finish_mcp_discovery()
            .expect("finish degrades rather than fataling");
        assert_eq!(
            degraded,
            vec!["issues_mcp".to_string()],
            "the degraded set names the normalized server namespace"
        );
        let call = Request::McpCall {
            server: "issues-mcp",
            method: "tools/call",
            tool: Some("search"),
            prompt: None,
            uri: None,
            arguments: Some(&serde_json::Value::Null),
        };
        assert!(
            !authority
                .decide(
                    &governed(),
                    &Principal::agent(),
                    ActionRequest::Request(&call)
                )
                .0
                .is_allow(),
            "a hyphenated degraded server's tool call is denied fail-closed"
        );
    }

    /// No false positive: a `tools/list` forbid ALONE (no typed rule) loads and enforces the
    /// denial — nothing to contradict.
    #[test]
    fn a_toolslist_forbid_without_a_typed_rule_loads_and_denies() {
        let history = tempfile::tempdir().expect("history directory");
        let authority = Authority::open_staged(&Operator::unanchored(),
            source(
                r#"permit(principal, action == Box::Action::"mcp:call", resource) when { context.input.server == "alpha" };
forbid(principal, action == Box::Action::"mcp:call", resource) when { context.input.server == "alpha" && context.input.method == "tools/list" };"#,
            ),
            &history.path().join("dogwood.redb"),
        )
        .expect("a tools/list forbid without a typed rule loads");
        assert!(
            !decide(&authority, &alpha_tools_list()).is_allow(),
            "tools/list is denied by the forbid, and the box serves the decision"
        );
    }

    /// Fail-closed: if the schema-independent subset commit itself is rejected (an exhausted
    /// durable store), `open_staged` fails closed rather than opening a box that serves nothing.
    #[test]
    fn open_staged_fails_closed_when_the_subset_commit_is_rejected() {
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        // A store holding one shell:exec permit, then exhausted.
        {
            let authority = Authority::open_complete(
                source(r#"permit(principal, action == Box::Action::"shell:exec", resource);"#),
                &[],
                &path,
            )
            .expect("authority opens");
            assert!(decide(&authority, &shell_request()).is_allow());
        }
        {
            let mut durable =
                DurableTemporalEngine::open(&path, 10_000).expect("durable policy opens");
            durable.checkpoint().expect("history checkpoints");
        }
        {
            let log = DurableLog::open(&path).expect("durable log opens");
            let snapshot = log
                .get_snapshot()
                .expect("history snapshot reads")
                .expect("history snapshot exists");
            let mut payload =
                SnapshotPayload::decode(&snapshot.payload).expect("history snapshot decodes");
            let entries = payload.bundle.policies.entries().cloned().collect();
            payload.bundle.policies = PolicySet::from_recorded(entries, u64::MAX);
            let exhausted = Snapshot {
                up_to_offset: snapshot.up_to_offset,
                payload: payload.encode().expect("exhausted snapshot encodes"),
            };
            log.commit(&[Write::Snapshot(&exhausted)])
                .expect("exhausted cursor stores");
        }
        // The staged subset adds a NEW coarse alpha permit, so the subset commit must mint an
        // ordinal — which the exhausted store rejects. Open fails closed rather than half-serving.
        let sources = source(
            r#"permit(principal, action == Box::Action::"shell:exec", resource);
permit(principal, action == Box::Action::"mcp:call", resource) when { context.input.server == "alpha" };
permit(principal, action == alpha::Action::"read", resource);"#,
        );
        let error = Authority::open_staged(&Operator::unanchored(), sources, &path)
            .err()
            .expect("an exhausted subset commit fails open closed");
        assert!(
            matches!(
                error,
                PolicyStagingError::Durable(ref reason) if reason.contains("ordinal space exhausted")
            ),
            "open must fail closed on an exhausted subset commit: {error:?}"
        );
    }

    /// The formerly-refused contradiction now LOADS at both `validate_staged` and
    /// `open_staged` — the degradation is a run-time outcome, not a load refusal. A clean
    /// `Discovering` policy also loads at both.
    #[test]
    fn validate_and_open_both_accept_a_toolslist_denied_typed_rule() {
        let history = tempfile::tempdir().expect("history directory");
        let contradiction = source(
            r#"permit(principal, action == Box::Action::"mcp:call", resource) when { context.input.server == "alpha" };
forbid(principal, action == Box::Action::"mcp:call", resource) when { context.input.server == "alpha" && context.input.method == "tools/list" };
permit(principal, action == alpha::Action::"read", resource);"#,
        );
        assert!(
            crate::PolicyEngine::validate_staged(&contradiction).is_ok(),
            "validate no longer refuses the contradiction \
             (docs/design/decisions.md#a-server-whose-discovery-a-policy-denies-degrades-alone)"
        );
        assert!(
            Authority::open_staged(
                &Operator::unanchored(),
                contradiction,
                &history.path().join("c.redb")
            )
            .is_ok(),
            "open no longer refuses the contradiction \
             (docs/design/decisions.md#a-server-whose-discovery-a-policy-denies-degrades-alone)"
        );

        let clean = discovering_source();
        assert!(crate::PolicyEngine::validate_staged(&clean).is_ok());
        assert!(
            Authority::open_staged(
                &Operator::unanchored(),
                clean,
                &history.path().join("d.redb")
            )
            .is_ok()
        );
    }

    struct ReleaseFaultOnDrop(Arc<FaultInjector>);

    impl Drop for ReleaseFaultOnDrop {
        fn drop(&mut self) {
            self.0.release();
        }
    }

    #[test]
    fn record_waits_for_the_authority_transaction() {
        let history = tempfile::tempdir().expect("history directory");
        let authority = Authority::open_staged(
            &Operator::unanchored(),
            staged_source(),
            &history.path().join("initial.redb"),
        )
        .expect("the blocked authority opens");
        // The recording thread completes a request submitted before the staged transaction.
        // Seed the replacement test store with a policy so that request has a real token.
        drop(
            DogwoodEngine::open(
                r#"permit(principal, action == Box::Action::"http:request", resource);"#,
                &history.path().join("faulted.redb"),
            )
            .expect("the pre-transaction policy installs"),
        );
        let faults = Arc::new(FaultInjector::new());
        let _release = ReleaseFaultOnDrop(Arc::clone(&faults));
        let engine = DogwoodEngine::open_for_staging_with_faults(
            &history.path().join("faulted.redb"),
            Arc::clone(&faults),
        )
        .expect("the faulted durable engine opens");
        authority.live.lock().expect("live authority lock").engine = engine;
        let request_id = submitted_http_request(&authority);
        let authority = Arc::new(authority);

        faults.arm(FaultPoint::CommitBeforeCommit);
        let staging_authority = Arc::clone(&authority);
        let staging = std::thread::spawn(move || {
            staging_authority.stage_mcp_schema("alpha", generated("alpha", "read", "value"))
        });
        assert!(
            faults.wait_until_reached(Duration::from_secs(30)),
            "the authority transaction must reach its commit point"
        );

        let (started, start) = std::sync::mpsc::channel();
        let (recorded, outcome) = std::sync::mpsc::channel();
        let recording_authority = Arc::clone(&authority);
        let recording = std::thread::spawn(move || {
            let _ = started.send(());
            let result = recording_authority.record(
                &governed(),
                &Principal::agent(),
                &request_id,
                &http_outcome(),
            );
            let _ = recorded.send(result);
        });
        start
            .recv_timeout(Duration::from_secs(30))
            .expect("the recording thread starts");
        assert!(matches!(
            outcome.recv_timeout(Duration::from_millis(100)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ));

        faults.release();
        assert_eq!(
            staging
                .join()
                .expect("the staging thread exits")
                .expect("the schema stages"),
            SchemaStage::Accepted {
                authority_ready: true,
            }
        );
        outcome
            .recv_timeout(Duration::from_secs(30))
            .expect("record resumes after the transaction")
            .expect("the outcome records");
        recording.join().expect("the recording thread exits");
    }

    #[test]
    fn decision_waits_for_the_request_schema_after_the_durable_commit() {
        let history = tempfile::tempdir().expect("history directory");
        let authority = Authority::open_staged(
            &Operator::unanchored(),
            staged_source(),
            &history.path().join("initial.redb"),
        )
        .expect("the blocked authority opens");
        let faults = Arc::new(FaultInjector::new());
        let _release = ReleaseFaultOnDrop(Arc::clone(&faults));
        let engine = DogwoodEngine::open_for_staging_with_faults(
            &history.path().join("faulted.redb"),
            Arc::clone(&faults),
        )
        .expect("the faulted durable engine opens");
        authority.live.lock().expect("live authority lock").engine = engine;
        let authority = Arc::new(authority);

        faults.arm(FaultPoint::CommitAfterCommit);
        let staging_authority = Arc::clone(&authority);
        let staging = std::thread::spawn(move || {
            staging_authority.stage_mcp_schema("alpha", generated("alpha", "read", "value"))
        });
        assert!(
            faults.wait_until_reached(Duration::from_secs(30)),
            "the staged authority must reach the post-commit point"
        );

        let (started, start) = std::sync::mpsc::channel();
        let (decided, decision) = std::sync::mpsc::channel();
        let deciding_authority = Arc::clone(&authority);
        let deciding = std::thread::spawn(move || {
            let _ = started.send(());
            let arguments = serde_json::json!({"value": "ready"});
            let request = Request::McpCall {
                server: "alpha",
                method: "tools/call",
                tool: Some("read"),
                prompt: None,
                uri: None,
                arguments: Some(&arguments),
            };
            let verdict = decide(&deciding_authority, &request);
            let _ = decided.send(verdict);
        });
        start
            .recv_timeout(Duration::from_secs(30))
            .expect("the decision thread starts");
        assert!(matches!(
            decision.recv_timeout(Duration::from_millis(100)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ));

        faults.release();
        assert_eq!(
            staging
                .join()
                .expect("the staging thread exits")
                .expect("the schema stages"),
            SchemaStage::Accepted {
                authority_ready: true,
            }
        );
        assert!(
            decision
                .recv_timeout(Duration::from_secs(30))
                .expect("the decision resumes")
                .is_allow(),
            "the resumed generated action must pass the cumulative request gate"
        );
        deciding.join().expect("the decision thread exits");
    }
}
