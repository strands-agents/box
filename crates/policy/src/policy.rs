//! The concrete policy authority.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;

mod authority;

use crate::check::{Finding, PolicyCheck};
use crate::dogwood::{DogwoodEngine, check_and_expand, validate_staged_source};
use crate::request::ActionRequest;
use crate::schema::{GovernedBox, SchemaBase};
use crate::{
    Decision, EnrichmentNames, GrammarBindings, Operator, Outcome, PolicyError, PolicyStagingError,
    PolicyWarning, Principal, Request, RequestId, ToolGrammars,
};
use authority::Authority;

/// The policy engine and pinned version.
pub const ENGINE_ID: &str = crate::dogwood::ENGINE_ID;

/// The former fixed authority filenames.
pub const SELF_DEFENDED_FILES: [&str; 2] = ["box.toml", "policy.dw"];

/// One authored Dogwood policy document and its diagnostic origin.
#[derive(Debug, Clone)]
pub struct Policy {
    /// Human-facing source origin, normally a file path.
    pub origin: PathBuf,
    /// Authored policy text.
    pub text: String,
}

/// Diagnostic identity of the loaded policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectivePolicy {
    /// Policy engine and pinned version.
    pub engine: &'static str,
    /// The origins of the sources that contribute permits.
    pub policy_id: String,
}

/// The result of one MCP schema proposal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaStage {
    /// The schema joined the cumulative staged schema set.
    Accepted {
        /// Whether the complete policy bundle is installed.
        authority_ready: bool,
    },
    /// The proposal did not change staging or durable authority.
    Rejected {
        /// The validation or durable refusal.
        reason: String,
    },
}

/// One durable policy authority.
pub struct PolicyEngine {
    authority: Authority,
    history_flusher_active: std::sync::atomic::AtomicBool,
    grammars: ToolGrammars,
    issuer: u64,
    bindings: GrammarBindings,
    effective: EffectivePolicy,
    observer: Option<Arc<dyn crate::observe::DecisionObserver>>,
}

/// A number that no other engine in this process holds.
fn next_issuer() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

impl std::fmt::Debug for PolicyEngine {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PolicyEngine")
            .field("effective", &self.effective)
            .finish_non_exhaustive()
    }
}

impl PolicyEngine {
    /// Select event-count and submission-time persistence thresholds.
    pub fn set_periodic_history(
        &self,
        max_events: u32,
        max_interval: std::time::Duration,
    ) -> Result<(), PolicyError> {
        self.authority
            .set_periodic_history(max_events, max_interval)
    }

    /// Persist all history submitted before this call obtains the authority lock.
    pub fn flush_history(&self) -> Result<(), PolicyError> {
        self.authority.flush_history()
    }

    pub(crate) fn flush_history_for_timer(&self) -> Result<(), PolicyError> {
        self.authority.flush_history_for_timer()
    }

    /// Start one owned idle-flush worker; stop event producers before shutting down its guard.
    pub fn start_history_flusher(
        self: &Arc<Self>,
        interval: std::time::Duration,
    ) -> Result<crate::HistoryFlusher, PolicyError> {
        use std::sync::atomic::Ordering;
        if interval.is_zero() {
            return Err(PolicyError::Evaluation(
                "history flush interval must be positive".to_string(),
            ));
        }
        self.history_flusher_active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| {
                PolicyError::Evaluation(
                    "a history flush worker already owns this engine".to_string(),
                )
            })?;
        match crate::history_flush::HistoryFlusher::start(Arc::clone(self), interval) {
            Ok(worker) => Ok(worker),
            Err(error) => {
                self.release_history_flusher();
                Err(error)
            }
        }
    }

    pub(crate) fn release_history_flusher(&self) {
        self.history_flusher_active
            .store(false, std::sync::atomic::Ordering::Release);
    }

    /// Open durable history, then parse and install owned policy sources for an unanchored operator.
    pub fn open(sources: Vec<Policy>, history: &Path) -> Result<Self, PolicyError> {
        Self::open_with_mcp_schemas(sources, &[], history)
    }

    /// Open durable history with generated MCP action-schema fragments.
    pub fn open_with_mcp_schemas(
        sources: Vec<Policy>,
        mcp_schemas: &[String],
        history: &Path,
    ) -> Result<Self, PolicyError> {
        let effective = EffectivePolicy {
            engine: ENGINE_ID,
            policy_id: effective_policy_id(&sources),
        };

        Ok(Self::assemble(
            Authority::open_complete(sources, mcp_schemas, history)?,
            ToolGrammars::default(),
            effective,
        ))
    }

    /// Open durable history and stage policies against runtime MCP schemas.
    pub fn open_staged(
        operator: &Operator,
        sources: Vec<Policy>,
        history: &Path,
    ) -> Result<Self, PolicyStagingError> {
        let effective = EffectivePolicy {
            engine: ENGINE_ID,
            policy_id: effective_policy_id(&sources),
        };
        Ok(Self::assemble(
            Authority::open_staged(operator, sources, history)?,
            ToolGrammars::default(),
            effective,
        ))
    }

    /// Open durable history through an already-open file and stage runtime MCP schemas.
    pub fn open_staged_file(
        operator: &Operator,
        sources: Vec<Policy>,
        history: File,
        label: PathBuf,
    ) -> Result<Self, PolicyStagingError> {
        Self::open_staged_file_with_grammars(
            operator,
            sources,
            ToolGrammars::default(),
            &EnrichmentNames::default(),
            history,
            label,
        )
    }

    /// Open durable history through an already-open file with the schema of each tool grammar in
    /// `grammars` and the `net:connect` input of each entry in `enrichment`, and stage runtime MCP
    /// schemas over them. The engine owns `grammars`, and
    /// [`grammar_bindings`](Self::grammar_bindings) gives out bindings for exactly those.
    pub fn open_staged_file_with_grammars(
        operator: &Operator,
        sources: Vec<Policy>,
        grammars: ToolGrammars,
        enrichment: &EnrichmentNames,
        history: File,
        label: PathBuf,
    ) -> Result<Self, PolicyStagingError> {
        let effective = EffectivePolicy {
            engine: ENGINE_ID,
            policy_id: effective_policy_id(&sources),
        };
        let authority = Authority::open_staged_file(
            operator,
            sources,
            SchemaBase::of_box(&grammars, enrichment),
            history,
            label,
        )?;
        Ok(Self::assemble(authority, grammars, effective))
    }

    fn assemble(authority: Authority, grammars: ToolGrammars, effective: EffectivePolicy) -> Self {
        let issuer = next_issuer();
        Self {
            authority,
            bindings: GrammarBindings::installed(&grammars, issuer),
            grammars,
            issuer,
            effective,
            observer: None,
            history_flusher_active: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// The bindings of the tool grammars this engine installs, with no program declared yet.
    #[must_use]
    pub fn grammar_bindings(&self) -> GrammarBindings {
        GrammarBindings::installed(&self.grammars, self.issuer)
    }

    /// Decide each spawn that `bindings` covers as its grammar action, for the whole life of the
    /// engine. Refuses bindings that another engine issued.
    pub fn bound_by(mut self, bindings: GrammarBindings) -> Result<Self, crate::BindingRefusal> {
        if bindings.issuer() != self.issuer {
            return Err(crate::BindingRefusal::AnotherEngine);
        }
        self.bindings = bindings;
        Ok(self)
    }

    /// How this engine's bound grammars cover a spawn spelled `spelling` of the file at
    /// `program_path`, or `None` when `shell:spawn` decides it.
    #[cfg(feature = "shell-adapter")]
    pub(crate) fn grammar_coverage(
        &self,
        program_path: &str,
        spelling: &str,
        starter: crate::grammar::Starter,
    ) -> Option<crate::grammar::GrammarCoverage<'_>> {
        if self.bindings.is_empty() && !self.bindings.requires_binding(spelling, starter) {
            return None;
        }
        self.bindings.coverage_for(
            crate::grammar::ProgramFile::read(program_path),
            spelling,
            starter,
        )
    }

    /// Open durable history with the schema fragment of each tool grammar in `grammars`.
    #[cfg(test)]
    pub(crate) fn open_with_grammars<'a>(
        sources: Vec<Policy>,
        grammars: impl IntoIterator<Item = &'a crate::grammar::Grammar>,
        history: &Path,
    ) -> Result<Self, PolicyError> {
        let grammar_schemas: Vec<String> = grammars
            .into_iter()
            .map(crate::grammar::Grammar::schema)
            .collect();
        Self::open_complete_with_grammar_schemas(
            sources,
            &grammar_schemas,
            ToolGrammars::default(),
            history,
        )
    }

    /// Open durable history with `grammars` installed, so the engine issues bindings for them.
    #[cfg(all(test, feature = "shell-adapter"))]
    pub(crate) fn open_with_tool_grammars(
        sources: Vec<Policy>,
        grammars: ToolGrammars,
        history: &Path,
    ) -> Result<Self, PolicyError> {
        let schemas = grammars.schemas();
        Self::open_complete_with_grammar_schemas(sources, &schemas, grammars, history)
    }

    #[cfg(test)]
    fn open_complete_with_grammar_schemas(
        sources: Vec<Policy>,
        grammar_schemas: &[String],
        grammars: ToolGrammars,
        history: &Path,
    ) -> Result<Self, PolicyError> {
        let effective = EffectivePolicy {
            engine: ENGINE_ID,
            policy_id: effective_policy_id(&sources),
        };
        let authority =
            Authority::open_complete_with_grammars(sources, grammar_schemas, &[], history)?;
        Ok(Self::assemble(authority, grammars, effective))
    }

    /// Open with a fault injector on the durable log, for tests that pause the store.
    #[cfg(test)]
    pub(crate) fn open_with_faults(
        sources: Vec<Policy>,
        history: &Path,
        faults: Arc<dogwood_local_engine::fault_injection::FaultInjector>,
    ) -> Result<Self, PolicyError> {
        let effective = EffectivePolicy {
            engine: ENGINE_ID,
            policy_id: effective_policy_id(&sources),
        };
        Ok(Self::assemble(
            Authority::open_with_faults(sources, history, faults)?,
            ToolGrammars::default(),
            effective,
        ))
    }

    /// Puts the store into its terminal fault state, for fail-closed tests.
    #[cfg(test)]
    pub(crate) fn poison_store_for_test(&self) {
        self.authority.poison_scope_for_test();
    }

    /// Report every verdict to `observer`.
    ///
    /// A consuming setter, so the authority is either observed for its whole life or not at all.
    /// Installing one later would leave a window in which decisions were taken and recorded
    /// nowhere — and a box whose audit lane starts one request late is a box an operator cannot
    /// reason about.
    ///
    /// One observer, not a list. A second sink would be a second answer to "what did this box
    /// decide", and the composition that wants two fan-outs owns that fan-out itself.
    #[must_use]
    pub fn observed_by(mut self, observer: Arc<dyn crate::observe::DecisionObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    /// This engine in log-only mode, for its whole life: a recorded policy denial returns `Allow` with
    /// [`Decision::would_deny`] set.
    #[must_use]
    pub fn log_only(mut self) -> Self {
        self.authority.set_log_only();
        self
    }

    /// Strict-validate a candidate source set **without** producing an authority.
    ///
    /// Answers "would `open` accept this text", and nothing else. There is no value to hold, so
    /// no history to accumulate and no `decide` to reach.
    ///
    /// This exists so a caller that must refuse bad text *before* writing it does not have to
    /// open a second `PolicyEngine` to find out. One instance per box is a premise
    /// (docs/design/decisions.md#one-policy-engine-per-box): two instances mean two temporal
    /// histories, so a rule spanning `fs:*` and `net:*` loads cleanly and enforces nothing.
    /// `strands-box` guards it by scanning its own source for `PolicyEngine::open` and requiring
    /// exactly one call. A validation-only call is harmless in behaviour and indistinguishable to
    /// that guard, which is the right way round: the guard should not have to reason about intent.
    /// So the capability moves here, where it cannot return an authority at all.
    pub fn validate(operator: &Operator, sources: &[Policy]) -> Result<(), PolicyError> {
        Self::validate_with_mcp_schemas(operator, sources, &[])
    }

    /// Strict-validate candidate sources against the schema of each tool grammar in `grammars` and
    /// the `net:connect` input of each entry in `enrichment`.
    pub fn validate_with_grammars(
        operator: &Operator,
        sources: &[Policy],
        grammars: &ToolGrammars,
        enrichment: &EnrichmentNames,
    ) -> Result<(), PolicyError> {
        crate::dogwood::validate_with_schemas(
            &authored(sources),
            &SchemaBase::of_box(grammars, enrichment),
            &[],
            operator,
        )
        .map(|_| ())
    }

    /// Strict-validate candidate sources with generated MCP action-schema fragments.
    pub fn validate_with_mcp_schemas(
        operator: &Operator,
        sources: &[Policy],
        mcp_schemas: &[String],
    ) -> Result<(), PolicyError> {
        DogwoodEngine::validate_with_mcp_schemas(&authored(sources), mcp_schemas, operator)
            .map(|_| ())
    }

    /// Return every finding in `sources`, as `open` (`complete`) or `open_staged` would load them.
    pub fn check(operator: &Operator, sources: &[Policy], complete: bool) -> PolicyCheck {
        Self::check_with_grammars(
            operator,
            sources,
            complete,
            &ToolGrammars::default(),
            &EnrichmentNames::default(),
        )
    }

    /// Return every finding in `sources`, as the opener with `grammars` and `enrichment` would load
    /// them.
    pub fn check_with_grammars(
        operator: &Operator,
        sources: &[Policy],
        complete: bool,
        grammars: &ToolGrammars,
        enrichment: &EnrichmentNames,
    ) -> PolicyCheck {
        let text = authored(sources);
        let base = SchemaBase::of_box(grammars, enrichment);
        let warning = |warning: PolicyWarning| Finding::new(warning.to_string());
        let placed = |findings: Vec<Finding>| {
            findings
                .into_iter()
                .map(|finding| {
                    if sources.len() == 1 {
                        finding
                    } else {
                        finding.without_span()
                    }
                })
                .collect::<Vec<_>>()
        };
        if complete {
            let checked = check_and_expand(&text, &base, &[], operator, true, &[]).and_then(
                |(expanded, _, warnings)| {
                    crate::enrichment::read_entries(&expanded, &base).map(|_| warnings)
                },
            );
            return match checked {
                Ok(warnings) => PolicyCheck::new(
                    Vec::new(),
                    warnings.into_iter().map(warning).collect(),
                    Vec::new(),
                ),
                Err(refused) => PolicyCheck::new(placed(refused.findings), Vec::new(), Vec::new()),
            };
        }
        match authority::check_staged(operator, sources, base) {
            Ok((warnings, unchecked)) => PolicyCheck::new(
                Vec::new(),
                warnings.into_iter().map(warning).collect(),
                unchecked,
            ),
            Err(findings) => PolicyCheck::new(placed(findings), Vec::new(), Vec::new()),
        }
    }

    /// Validate syntax, macro expansion, provider use, and that a rule reading `context.input`
    /// names one action family, without an action schema.
    ///
    /// A `tools/list`-denied-plus-typed-rule policy is NOT refused here:
    /// it loads, and `finish_mcp_discovery` degrades that one server at run rather than blocking
    /// the whole box.
    pub fn validate_staged(sources: &[Policy]) -> Result<(), PolicyError> {
        Self::validate_staged_with_grammars(
            sources,
            &ToolGrammars::default(),
            &EnrichmentNames::default(),
        )
    }

    /// [`Self::validate_staged`] against the schema of each tool grammar in `grammars` and the
    /// `net:connect` input of each entry in `enrichment`, refusing the enrichment reads that the
    /// opener with them refuses.
    pub fn validate_staged_with_grammars(
        sources: &[Policy],
        grammars: &ToolGrammars,
        enrichment: &EnrichmentNames,
    ) -> Result<(), PolicyError> {
        validate_staged_source(
            &authored(sources),
            &SchemaBase::of_box(grammars, enrichment),
        )
    }

    /// Propose one generated MCP action-schema fragment.
    pub fn stage_mcp_schema(
        &self,
        server: &str,
        fragment: String,
    ) -> Result<SchemaStage, PolicyStagingError> {
        self.authority.stage_mcp_schema(server, fragment)
    }

    /// Finish discovery, returning the server namespaces degraded because their per-tool rule could
    /// not stage (its `tools/list` was denied). An empty vec is a clean completion; a genuine
    /// durable fault is an `Err`.
    pub fn finish_mcp_discovery(&self) -> Result<Vec<String>, PolicyStagingError> {
        self.authority.finish_mcp_discovery()
    }

    /// Re-install an authored policy set over this live authority.
    ///
    /// The box's decision history is kept, so temporal budgets and rate counters accumulated
    /// before the reload still apply after it. A rule whose canonical text is unchanged keeps
    /// its token; a rule whose text changed is a new rule and starts a new budget.
    ///
    /// Takes `&self`, so a reload is reachable through the `Arc<PolicyEngine>` the box already
    /// shares, and serialises against in-flight decisions on the authority's own lock.
    ///
    /// The caller owns the question of *who* may ask for this. Nothing here authenticates a
    /// request: the contained agent must never reach a reload, and the only thing that keeps
    /// it out is where the trigger lives.
    ///
    /// A reload whose rules read other enrichment entries than [`Self::read_enrichment`] is refused.
    pub fn reload(&self, sources: &[Policy]) -> Result<(), PolicyStagingError> {
        self.authority.reload(sources)
    }

    #[cfg(feature = "egress-adapter")]
    pub(crate) fn check_ambiguous_http_path(
        &self,
        principal: &Principal,
        request: egress_gateway::HttpPathContext<'_>,
    ) -> std::io::Result<()> {
        self.authority.check_ambiguous_http_path(principal, request)
    }

    /// Decide whether `principal` may perform `request`, returning its identifier after confirmed submission.
    ///
    /// An installed [`DecisionObserver`](crate::DecisionObserver) sees every verdict this
    /// returns, including a default-deny. It sees the verdict *after* it is reached and can
    /// never change it.
    #[must_use]
    pub fn decide(
        &self,
        governed: &GovernedBox,
        principal: &Principal,
        request: &Request<'_>,
    ) -> (Decision, Option<RequestId>) {
        self.decide_request(governed, principal, ActionRequest::Request(request))
    }

    /// Admit an effect with its confirmed request token or return the refusal.
    #[cfg(any(
        feature = "egress-adapter",
        feature = "script-adapter",
        feature = "shell-adapter"
    ))]
    pub(crate) fn admit(
        &self,
        governed: &GovernedBox,
        principal: &Principal,
        request: &Request<'_>,
    ) -> Result<RequestId, Decision> {
        let (decision, request_id) = self.decide(governed, principal, request);
        match decision {
            Decision::Allow { .. } => request_id.ok_or_else(Decision::internal_fault),
            denied => Err(denied),
        }
    }

    /// Decide one request through the one authority, then name and report the verdict.
    fn decide_request(
        &self,
        governed: &GovernedBox,
        principal: &Principal,
        request: ActionRequest<'_>,
    ) -> (Decision, Option<RequestId>) {
        let (decision, request_id) = self.authority.decide(governed, principal, request);
        (
            self.conclude(&request.identity(), request.resource(), decision),
            request_id,
        )
    }

    /// Enter `request` into history as an attempt that Box refused before any rule decided it, and
    /// report no verdict for it.
    #[cfg(feature = "shell-adapter")]
    pub(crate) fn observe_refused(
        &self,
        governed: &GovernedBox,
        principal: &Principal,
        request: &Request<'_>,
    ) {
        let _ = self
            .authority
            .decide(governed, principal, ActionRequest::Request(request));
    }

    /// Decide one parsed command line as its grammar action, in the box's one history
    /// (docs/design/decisions.md#a-grammar-action-names-no-enforcement-point,
    /// docs/design/decisions.md#an-unmodeled-command-is-denied-by-default).
    #[cfg_attr(
        not(any(test, feature = "shell-adapter")),
        expect(dead_code, reason = "only the shell adapter decides a grammar action")
    )]
    pub(crate) fn decide_grammar_action(
        &self,
        governed: &GovernedBox,
        principal: &Principal,
        invocation: &crate::grammar::GrammarInvocation<'_>,
    ) -> (Decision, Option<crate::grammar::PendingGrammarResponse>) {
        let request = invocation.request();
        let (decision, request_id) =
            self.decide_request(governed, principal, ActionRequest::Grammar(&request));
        let pending = request.allowed_by(&decision, request_id);
        (decision, pending)
    }

    /// Record the `::response` that an allowed grammar action owes, with the program's exit status.
    #[cfg_attr(
        not(any(test, feature = "shell-adapter")),
        expect(
            dead_code,
            reason = "only the shell adapter records a grammar response"
        )
    )]
    pub(crate) fn record_grammar_response(
        &self,
        response: crate::grammar::PendingGrammarResponse,
        status: i32,
    ) -> Result<(), PolicyError> {
        response.complete(|identity, input, request_id| {
            self.authority
                .record_response(identity, input, request_id, status)
        })
    }

    /// Name the resource on the verdict, then report it once.
    fn conclude(
        &self,
        identity: &crate::schema::ActionIdentity,
        resource: String,
        decision: Decision,
    ) -> Decision {
        let decision = decision.naming(resource);
        if let Some(observer) = &self.observer {
            observer.observed(
                identity.observer_action().as_ref(),
                decision.resource(),
                &decision,
            );
        }
        decision
    }

    /// Record one completed effect with its confirmed request identifier from this opened authority.
    pub fn record(
        &self,
        governed: &GovernedBox,
        principal: &Principal,
        request_id: &RequestId,
        outcome: &Outcome<'_>,
    ) -> Result<(), PolicyError> {
        self.authority
            .record(governed, principal, request_id, outcome)
    }

    /// Record one `net:connect` or `http:request` outcome with the enrichment facts its decision
    /// read.
    #[cfg(feature = "egress-adapter")]
    pub(crate) fn record_enriched(
        &self,
        governed: &GovernedBox,
        principal: &Principal,
        request_id: &RequestId,
        outcome: &Outcome<'_>,
        enrichment: &crate::EnrichmentFacts,
        response: &crate::EnrichmentFacts,
    ) -> Result<(), PolicyError> {
        self.authority.record_enriched(
            governed, principal, request_id, outcome, enrichment, response,
        )
    }

    /// Return the loaded engine and source identity.
    #[must_use]
    pub fn effective(&self) -> &EffectivePolicy {
        &self.effective
    }

    /// The load-time findings that did not refuse the policy.
    #[must_use]
    pub fn warnings(&self) -> &[PolicyWarning] {
        self.authority.warnings()
    }

    /// The declared enrichment entries that some rule of the opened policy reads, computed once at
    /// open and kept by every reload.
    #[must_use]
    pub fn read_enrichment(&self) -> &std::collections::BTreeSet<String> {
        self.authority.read_enrichment()
    }

    /// The declared enrichment entries that a temporal rule of the opened policy reads from the
    /// output of an earlier response, so Box asks their helpers about each response.
    #[must_use]
    pub fn response_enrichment(&self) -> &std::collections::BTreeSet<String> {
        self.authority.response_enrichment()
    }

    /// Admit the `net:connect` or `http:request` `request` with what the box's entries answer about
    /// its subject, asking `enricher` only when an answer can change the decision, and return the
    /// facts the decision read, which its outcome records. `known` is an answer about this subject
    /// the caller already holds.
    #[cfg(feature = "egress-adapter")]
    pub(crate) fn admit_enriched(
        &self,
        governed: &GovernedBox,
        principal: &Principal,
        request: &Request<'_>,
        enricher: &dyn crate::RequestEnricher,
        known: Option<crate::EnrichmentFacts>,
    ) -> (Result<RequestId, Decision>, crate::EnrichmentFacts) {
        let (decision, request_id, facts) = self
            .authority
            .decide_enriched(governed, principal, request, enricher, known);
        let action = ActionRequest::Request(request);
        let admitted = match self.conclude(&action.identity(), action.resource(), decision) {
            Decision::Allow { .. } => request_id.ok_or_else(Decision::internal_fault),
            denied => Err(denied),
        };
        (admitted, facts)
    }

    /// The longest response body from `host` that `enricher` reads before the workload receives
    /// it, or `None` when no temporal rule reads a response entry or none asks about `host`.
    #[cfg(feature = "egress-adapter")]
    pub(crate) fn response_limit(
        &self,
        enricher: &dyn crate::RequestEnricher,
        host: &str,
    ) -> Option<usize> {
        if self.response_enrichment().is_empty() {
            return None;
        }
        enricher.response_limit(host)
    }

    /// What the response entries that a temporal rule reads say about one response body from
    /// `host`, which the request's outcome records; asked only of a response that
    /// [`Self::response_limit`] gave a limit.
    #[cfg(feature = "egress-adapter")]
    pub(crate) fn label_response(
        &self,
        enricher: &dyn crate::RequestEnricher,
        host: &str,
        content: crate::BodyContent<'_>,
    ) -> crate::EnrichmentFacts {
        enricher.enrich_response(host, content)
    }

    /// The per-tool refinement for one `tools/call`, and the `::response` an allowed call owes.
    ///
    /// Returns `Allow` when the composed schema declares no per-tool action for the tool (it rides
    /// the coarse grant) or when no rule forbids it, and, in log-only mode, for a recorded `forbid`
    /// with `would_deny` set. Returns `Deny` on an explicit `forbid` when enforcing, an evaluation
    /// fault, a degraded tool, or a tool whose schema is still pending. `arguments` is the raw
    /// `params.arguments`, typed against the composed schema by the engine's request gate
    /// (`context_for`'s `from_json`). The pending response is present only when the call goes ahead
    /// and its per-tool request was recorded.
    pub fn refine_tool_call(
        &self,
        governed: &GovernedBox,
        principal: &Principal,
        server: &str,
        tool: &str,
        arguments: &serde_json::Value,
    ) -> (Decision, Option<crate::PendingToolResponse>) {
        self.refine_tool_call_in_schema(governed, principal, server, tool, arguments, None)
    }

    /// Refines a tool call under its source's schema in one authority transaction.
    #[cfg(feature = "egress-adapter")]
    pub(crate) fn refine_tool_call_with_schema(
        &self,
        governed: &GovernedBox,
        principal: &Principal,
        server: &str,
        tool: &str,
        arguments: &serde_json::Value,
        fragment: &std::sync::Arc<str>,
    ) -> (Decision, Option<crate::PendingToolResponse>) {
        self.refine_tool_call_in_schema(
            governed,
            principal,
            server,
            tool,
            arguments,
            Some(fragment),
        )
    }

    fn refine_tool_call_in_schema(
        &self,
        governed: &GovernedBox,
        principal: &Principal,
        server: &str,
        tool: &str,
        arguments: &serde_json::Value,
        fragment: Option<&std::sync::Arc<str>>,
    ) -> (Decision, Option<crate::PendingToolResponse>) {
        let identity = crate::schema::ActionIdentity::mcp_tool(server, tool);
        let request = Request::McpCall {
            server,
            method: "tools/call",
            tool: Some(tool),
            prompt: None,
            uri: None,
            arguments: Some(arguments),
        };
        let (decision, pending) = match fragment {
            Some(fragment) => self.authority.refine_tool_call_with_schema(
                governed, principal, &request, &identity, server, fragment,
            ),
            None => self
                .authority
                .refine_tool_call(governed, principal, &request, &identity),
        };
        (
            self.conclude(&identity, request.resource(), decision),
            pending,
        )
    }

    /// Record the `::response` of one per-tool `tools/call`, beside its `mcp:call::response`.
    ///
    /// `reply` is how the call ended. A cancelled call, a call whose connection ended, and an
    /// unread reply still record a response, so a budget counts them, and a precondition that
    /// needs the server's answer requires `output.reply` to be `result`.
    pub fn record_tool_response(
        &self,
        response: crate::PendingToolResponse,
        reply: crate::McpReply,
    ) -> Result<(), PolicyError> {
        self.authority.record_tool_response(response, reply, None)
    }

    /// Record the `::response` of one per-tool `tools/call`, with `output.reply` and
    /// `output.structured`, from the server's JSON-RPC reply.
    pub fn record_tool_reply(
        &self,
        response: crate::PendingToolResponse,
        reply: &serde_json::Value,
    ) -> Result<(), PolicyError> {
        self.authority.record_tool_response(
            response,
            crate::McpReply::of_reply(reply),
            reply.pointer("/result/structuredContent"),
        )
    }
}

/// The text the engine loads, shared by [`PolicyEngine::open`] and [`PolicyEngine::validate`].
fn authored(sources: &[Policy]) -> String {
    sources
        .iter()
        .map(|source| source.text.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

fn effective_policy_id(sources: &[Policy]) -> String {
    let origins = sources
        .iter()
        .map(|source| source.origin.display().to_string())
        .collect::<Vec<_>>();
    if origins.is_empty() {
        "<deny-by-default>".to_string()
    } else {
        origins.join(",")
    }
}

#[cfg(test)]
mod tests {
    use std::ops::Deref;

    use super::*;
    use crate::path::ApprovedPath;

    #[cfg(feature = "shell-adapter")]
    #[test]
    fn a_server_requires_its_grammar_before_the_engine_has_any_bindings() {
        let directory = tempfile::tempdir().expect("a history directory");
        let engine = PolicyEngine::open_with_tool_grammars(
            Vec::new(),
            ToolGrammars::corpus(&["git"]),
            &directory.path().join("history.redb"),
        )
        .expect("the policy opens without program bindings");
        let program = directory.path().join("git");
        std::fs::write(&program, "a newly created program").expect("the program is created");
        let path = program.to_str().expect("a UTF-8 program path");
        let coverage = engine.grammar_coverage(path, "git", crate::grammar::Starter::Server);
        let Some(crate::grammar::GrammarCoverage::Refused(refusal)) = coverage else {
            panic!("an empty binding table must not bypass the server's required grammar");
        };
        assert_eq!(
            refusal,
            crate::grammar::CoverageRefusal::UnboundServer { name: "git".into() }
        );
        assert!(
            engine
                .grammar_coverage(path, "git", crate::grammar::Starter::Agent)
                .is_none()
        );
        assert!(
            engine
                .grammar_coverage(path, "notes", crate::grammar::Starter::Server)
                .is_none()
        );
    }

    struct PolicyFixture {
        authority: PolicyEngine,
        _history: tempfile::TempDir,
    }

    impl Deref for PolicyFixture {
        type Target = PolicyEngine;

        fn deref(&self) -> &Self::Target {
            &self.authority
        }
    }

    fn try_open(sources: Vec<Policy>) -> Result<PolicyFixture, PolicyError> {
        let history = tempfile::tempdir().expect("history directory");
        let authority = PolicyEngine::open(sources, &history.path().join("dogwood.redb"))?;
        Ok(PolicyFixture {
            authority,
            _history: history,
        })
    }

    fn policy(source: &str) -> PolicyFixture {
        try_open(vec![Policy {
            origin: PathBuf::from("principal-test.cedar"),
            text: source.to_string(),
        }])
        .expect("policy opens")
    }

    /// One source set, as both a validation and an open, so the two cannot drift apart.
    fn source(text: &str) -> Vec<Policy> {
        vec![Policy {
            origin: PathBuf::from("candidate.dw"),
            text: text.to_string(),
        }]
    }

    fn mcp_fragment(server: &str, tool: &str) -> String {
        crate::generate_mcp_schema(
            server,
            &format!(
                r#"{{
                    "result": {{
                        "tools": [{{
                            "name": "{tool}",
                            "inputSchema": {{
                                "type": "object",
                                "properties": {{"path": {{"type": "string"}}}},
                                "required": ["path"]
                            }}
                        }}]
                    }}
                }}"#
            ),
        )
        .expect("the MCP schema generates")
    }

    fn policy_at(source: &str, history: &Path, now_secs: i64) -> PolicyEngine {
        let sources = self::source(source);
        PolicyEngine::assemble(
            Authority::open_with_test_clock(sources.clone(), history, now_secs)
                .expect("policy opens"),
            ToolGrammars::default(),
            EffectivePolicy {
                engine: ENGINE_ID,
                policy_id: effective_policy_id(&sources),
            },
        )
    }

    #[test]
    fn a_denied_attempt_is_durable_until_its_wall_clock_window_expires() {
        let source = r#"
forbid(principal == Box::Agent::"self", action == Box::Action::"fs:read", resource)
when { context.input.path == "/tmp/first-attempt" };
permit(principal == Box::Agent::"self", action == Box::Action::"fs:read", resource);
permit(principal == Box::Agent::"self", action == Box::Action::"fs:write", resource)
unless temporal {
    formerly within 1h (
        Box::Action::"fs:read"::request{
            input.path: "/tmp/first-attempt",
            input.operation: Box::FsReadOperation::"read_content"
        }
    )
};
"#;
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        let governed = GovernedBox::assigned("test-box");
        let principal = Principal::agent();
        let attempted_path = ApprovedPath::interpreter_resolved("/tmp/first-attempt");
        let attempted_read = Request::Fs {
            path: &attempted_path,
            operation: crate::request::FsOperation::ReadContent,
        };
        let dependent_path = ApprovedPath::interpreter_resolved("/tmp/dependent-write");
        let dependent_write = Request::Fs {
            path: &dependent_path,
            operation: crate::request::FsOperation::WriteContent,
        };

        {
            let authority = PolicyEngine::open(self::source(source), &path).expect("policy opens");
            assert!(
                !authority
                    .decide(&governed, &principal, &attempted_read)
                    .0
                    .is_allow(),
                "the first attempt must be denied"
            );
        }

        {
            let recovered =
                PolicyEngine::open(self::source(source), &path).expect("history recovers");
            assert!(
                !recovered
                    .decide(&governed, &principal, &dependent_write)
                    .0
                    .is_allow(),
                "the recovered denied attempt must remain in force within one hour"
            );
        }

        let recovered_at = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("wall clock is after the Unix epoch")
                .as_secs(),
        )
        .expect("wall-clock seconds fit in i64");
        {
            let within_window = policy_at(source, &path, recovered_at.saturating_add(60));
            assert!(
                !within_window
                    .decide(&governed, &principal, &dependent_write)
                    .0
                    .is_allow(),
                "reapplying the same policy must retain the attempt within one hour"
            );
        }

        let after_window = recovered_at.saturating_add(3_601);
        let recovered = policy_at(source, &path, after_window);
        assert!(
            recovered
                .decide(&governed, &principal, &dependent_write)
                .0
                .is_allow(),
            "the recovered denied attempt must expire after one hour"
        );
    }

    #[test]
    fn final_flush_reports_a_clock_delayed_outcome_until_recovery() {
        use std::time::Duration;
        let history = tempfile::tempdir().expect("history directory");
        let engine = Arc::new(policy_at(
            "permit(principal, action, resource);",
            &history.path().join("history.redb"),
            1_000_000,
        ));
        engine
            .set_periodic_history(u32::MAX, Duration::from_secs(3600))
            .expect("periodic history");
        let file = history.path().join("read-marker");
        std::fs::write(&file, b"marker").expect("fixture file");
        let file = file.canonicalize().expect("canonical fixture");
        let approved = ApprovedPath::interpreter_resolved(&file);
        let governed = GovernedBox::assigned("clock-final");
        let principal = Principal::agent();
        let (verdict, request) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &approved,
                operation: crate::FsOperation::ReadContent,
            },
        );
        assert!(verdict.is_allow(), "{verdict:?}");
        assert_eq!(std::fs::read(&file).expect("permitted read"), b"marker");
        engine.authority.advance_clock(-400);
        assert!(matches!(
            engine.record(
                &governed,
                &principal,
                &request.expect("request token"),
                &Outcome::Fs {
                    path: &file,
                    operation: crate::FsOperation::ReadContent,
                    result: crate::FsResult::Completed,
                }
            ),
            Err(PolicyError::OutcomeKept(_))
        ));
        let error = engine
            .start_history_flusher(Duration::from_secs(3600))
            .expect("timer starts")
            .shutdown()
            .expect_err("final flush must report the kept outcome");
        assert!(
            error
                .to_string()
                .contains("policy outcome kept until the history accepts it"),
            "{error}"
        );
        engine.authority.advance_clock(410);
        engine
            .start_history_flusher(Duration::from_secs(3600))
            .expect("failed final flush releases ownership")
            .shutdown()
            .expect("a recovered final flush can record the outcome");
    }

    #[test]
    fn periodic_flush_keeps_a_clock_delayed_outcome_retryable() {
        use std::time::{Duration, Instant};
        const SOURCE: &str = r#"
permit(principal, action in [Box::Action::"fs:read", Box::Action::"fs:write"], resource);
forbid(principal, action == Box::Action::"fs:write", resource)
when temporal { formerly within 1h (Box::Action::"fs:read"::response{
    input.operation: Box::FsReadOperation::"read_content"
}) };
"#;
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        let engine = Arc::new(policy_at(SOURCE, &path, 1_000_000));
        engine
            .set_periodic_history(u32::MAX, Duration::from_secs(3600))
            .expect("disable automatic flush thresholds");
        let file = history.path().join("read-marker");
        std::fs::write(&file, b"marker").expect("fixture file");
        let file = file.canonicalize().expect("canonical fixture");
        let approved = ApprovedPath::interpreter_resolved(&file);
        let governed = GovernedBox::assigned("clock-retry");
        let principal = Principal::agent();
        let (verdict, request) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &approved,
                operation: crate::FsOperation::ReadContent,
            },
        );
        assert!(verdict.is_allow(), "{verdict:?}");
        assert_eq!(std::fs::read(&file).expect("permitted read"), b"marker");
        engine.authority.advance_clock(-400);
        assert!(matches!(
            engine.record(
                &governed,
                &principal,
                &request.expect("confirmed request"),
                &Outcome::Fs {
                    path: &file,
                    operation: crate::FsOperation::ReadContent,
                    result: crate::FsResult::Completed,
                }
            ),
            Err(PolicyError::OutcomeKept(_))
        ));
        let flusher = engine
            .start_history_flusher(Duration::from_millis(10))
            .expect("timer starts");
        let wait_for = |attempts: u64| {
            let deadline = Instant::now() + Duration::from_secs(3);
            while flusher.snapshot().attempts < attempts {
                assert!(
                    Instant::now() < deadline,
                    "timer did not complete {attempts} attempts"
                );
                std::thread::sleep(Duration::from_millis(2));
            }
        };
        wait_for(3);
        let delayed = flusher.snapshot();
        assert_eq!(
            delayed.failures, 0,
            "clock delay must not become a fatal timer failure: {delayed:?}"
        );
        assert!(delayed.last_error.is_none());
        assert!(delayed.successes >= 3, "accepted history was flushed");
        let blocked = engine
            .decide(
                &governed,
                &principal,
                &Request::Fs {
                    path: &approved,
                    operation: crate::FsOperation::WriteContent,
                },
            )
            .0;
        assert!(
            matches!(
                blocked,
                Decision::Deny {
                    reason: crate::DenyReason::InternalFault,
                    ..
                }
            ),
            "kept outcome still denies requests: {blocked:?}"
        );
        engine.authority.advance_clock(410);
        wait_for(delayed.attempts + 3);
        let stopped = flusher
            .stop()
            .expect("recovered timer has no latched failure");
        assert_eq!(stopped.failures, 0);
        let copy = history.path().join("copy.redb");
        std::fs::copy(&path, &copy).expect("copy before original engine drop");
        let recovered = policy_at(SOURCE, &copy, 1_000_020);
        let verdict = recovered
            .decide(
                &governed,
                &principal,
                &Request::Fs {
                    path: &approved,
                    operation: crate::FsOperation::WriteContent,
                },
            )
            .0;
        assert!(
            matches!(
                verdict,
                Decision::Deny {
                    reason: crate::DenyReason::Forbidden,
                    ..
                }
            ),
            "timer must durably retry the completed read: {verdict:?}"
        );
    }

    #[test]
    fn a_slow_store_holds_every_verdict_until_it_resumes() {
        use dogwood_local_engine::fault_injection::{FaultInjector, FaultPoint};

        let history = tempfile::tempdir().expect("history directory");
        let faults = std::sync::Arc::new(FaultInjector::new());
        let authority = PolicyEngine::open_with_faults(
            self::source(r#"permit(principal == Box::Agent::"self", action == Box::Action::"fs:read", resource);"#),
            &history.path().join("dogwood.redb"),
            std::sync::Arc::clone(&faults),
        )
        .expect("policy opens");
        let governed = GovernedBox::assigned("test-box");
        let principal = Principal::agent();
        let notes = ApprovedPath::interpreter_resolved("/workspace/notes.txt");
        let request = Request::Fs {
            path: &notes,
            operation: crate::request::FsOperation::ReadContent,
        };
        let (decided, verdicts) = std::sync::mpsc::channel();

        faults.arm(FaultPoint::AppendBeforeCommit);
        let verdict = std::thread::scope(|scope| {
            scope.spawn(|| {
                let verdict = authority.decide(&governed, &principal, &request).0;
                decided.send(verdict).expect("the test is waiting");
            });
            let reached = faults.wait_until_reached(std::time::Duration::from_secs(30));
            let early = verdicts.recv_timeout(std::time::Duration::from_millis(200));
            faults.release();
            assert!(reached, "the decision must reach the store's append");
            assert!(
                matches!(early, Err(std::sync::mpsc::RecvTimeoutError::Timeout)),
                "no verdict may return while the store blocks: {early:?}"
            );
            verdicts
                .recv_timeout(std::time::Duration::from_secs(30))
                .expect("the decision completes once the store resumes")
        });
        assert!(verdict.is_allow(), "{verdict:?}");
    }

    /// Five live permits, one per action family the vocabulary names.
    fn five_permits() -> PolicyFixture {
        policy(
            r#"
permit(principal == Box::Agent::"self", action == Box::Action::"fs:read", resource);
permit(principal == Box::Agent::"self", action == Box::Action::"fs:write", resource);
permit(principal == Box::Agent::"self", action == Box::Action::"fs:delete", resource);
permit(principal == Box::Agent::"self", action == Box::Action::"shell:exec", resource);
permit(principal == Box::Agent::"self", action == Box::Action::"http:request", resource);
"#,
        )
    }

    fn five_requests(notes: &ApprovedPath) -> [Request<'_>; 5] {
        [
            Request::Fs {
                path: notes,
                operation: crate::request::FsOperation::ReadContent,
            },
            Request::Fs {
                path: notes,
                operation: crate::request::FsOperation::WriteContent,
            },
            Request::Fs {
                path: notes,
                operation: crate::request::FsOperation::RemoveFile,
            },
            Request::ShellExec {
                command: "printf ready",
                program: "printf",
                args: &[],
                cwd: "/workspace",
            },
            Request::Http {
                host: "api.example.com",
                port: 443,
                method: "POST",
                path: "/v1",
                body_bytes: 10,
                intercepted: true,
                websocket: false,
                body: crate::BodyContent::Unread,
                enrichment: crate::EnrichmentFacts::none(),
            },
        ]
    }

    fn assert_every_permit_is_live(authority: &PolicyEngine, notes: &ApprovedPath) -> RequestId {
        let governed = GovernedBox::assigned("test-box");
        let principal = Principal::agent();
        let mut first_request_id = None;
        for request in &five_requests(notes) {
            let (decision, request_id) = authority.decide(&governed, &principal, request);
            assert!(
                decision.is_allow(),
                "every permit is live before the fault: {request:?}"
            );
            let request_id = request_id.expect("the permitted request has an identifier");
            first_request_id.get_or_insert(request_id);
        }
        first_request_id.expect("the first request has an identifier")
    }

    /// Ten decisions across the five requests, each an `InternalFault` with the rendered text,
    /// then a record that is refused rather than lost.
    fn assert_every_verdict_is_an_internal_fault(
        authority: &PolicyEngine,
        notes: &ApprovedPath,
        request_id: &RequestId,
    ) {
        let governed = GovernedBox::assigned("test-box");
        let principal = Principal::agent();
        for request in five_requests(notes).iter().cycle().take(10) {
            let decision = authority.decide(&governed, &principal, request).0;
            assert!(
                matches!(
                    decision,
                    Decision::Deny {
                        reason: crate::DenyReason::InternalFault,
                        ..
                    }
                ),
                "{request:?} -> {decision:?}"
            );
            assert!(
                decision
                    .to_string()
                    .ends_with(" because the request could not be evaluated."),
                "{decision}"
            );
        }
        assert!(
            authority
                .record(
                    &governed,
                    &principal,
                    request_id,
                    &Outcome::Fs {
                        path: Path::new("/workspace/notes.txt"),
                        operation: crate::request::FsOperation::ReadContent,
                        result: crate::FsResult::Completed,
                    },
                )
                .is_err(),
            "a record after the fault is refused rather than lost"
        );
    }

    #[test]
    fn every_decision_after_the_store_poisons_is_an_internal_fault() {
        let authority = five_permits();
        let notes = ApprovedPath::interpreter_resolved("/workspace/notes.txt");
        let request_id = assert_every_permit_is_live(&authority, &notes);

        authority.poison_store_for_test();

        assert_every_verdict_is_an_internal_fault(&authority, &notes, &request_id);
    }

    #[test]
    #[cfg(unix)]
    #[ignore = "runs only as the child process that every_decision_after_a_storage_write_error_is_an_internal_fault starts through rerun::stderr_of"]
    fn decisions_meet_a_store_that_refuses_every_write() {
        let authority = five_permits();
        let notes = ApprovedPath::interpreter_resolved("/workspace/notes.txt");
        let request_id = assert_every_permit_is_live(&authority, &notes);

        crate::rerun::refuse_every_file_write();

        assert_every_verdict_is_an_internal_fault(&authority, &notes, &request_id);
    }

    #[test]
    #[cfg(unix)]
    fn every_decision_after_a_storage_write_error_is_an_internal_fault() {
        let stderr = crate::rerun::stderr_of(&crate::rerun::test_name(
            module_path!(),
            "decisions_meet_a_store_that_refuses_every_write",
        ));
        assert!(
            stderr.contains("File too large"),
            "the store itself must have refused the first append: {stderr}"
        );
        assert!(
            stderr.contains("Previous I/O error occurred"),
            "the store must hold every later append closed: {stderr}"
        );
    }

    /// `validate` answers exactly what `open` would, and yields nothing to hold.
    ///
    /// The agreement is the whole property. A validator that accepts text the authority would
    /// refuse is worse than no validator: it moves the refusal from before the write to after
    /// it, which is the atomic-recomposition failure it exists to prevent.
    ///
    /// Both directions are asserted, because only one of them looks like a bug. An over-strict
    /// validator refuses a good bundle loudly. A lax one writes a bundle the daemon then cannot
    /// load, and the box that will not start is a different box from the one that was edited.
    #[test]
    fn validation_accepts_and_refuses_exactly_what_open_does() {
        let good = r#"permit(principal, action == Box::Action::"fs:read", resource);"#;
        // A typo'd action. `lower()` alone accepts this and it then matches nothing, so it is
        // the case strict validation exists for rather than a parse failure.
        let bad = r#"permit(principal, action == Box::Action::"fs:reed", resource);"#;

        assert!(
            PolicyEngine::validate(&Operator::unanchored(), &source(good)).is_ok(),
            "text `open` accepts must validate"
        );
        assert!(
            try_open(source(good)).is_ok(),
            "and the control: `open` really does accept it"
        );

        assert!(
            PolicyEngine::validate(&Operator::unanchored(), &source(bad)).is_err(),
            "an unknown action must be refused before it is written, not after"
        );
        assert!(
            try_open(source(bad)).is_err(),
            "and the control: `open` really does refuse it, so the two agree"
        );
    }

    /// An empty source set validates, because that is default-deny rather than an error.
    #[test]
    fn validating_no_sources_is_default_deny_not_an_error() {
        assert!(PolicyEngine::validate(&Operator::unanchored(), &[]).is_ok());
    }

    /// Integration metadata cannot change the fixed principal.
    #[test]
    fn every_principal_uses_agent_self() {
        let policy = policy(
            r#"permit(
                   principal == Box::Agent::"self",
                   action == Box::Action::"fs:read",
                   resource
               );"#,
        );
        let approved = ApprovedPath::interpreter_resolved("/workspace/main.py");
        let request = Request::Fs {
            path: &approved,
            operation: crate::request::FsOperation::ReadContent,
        };

        assert!(
            policy
                .decide(
                    &GovernedBox::assigned("test-box"),
                    &Principal::agent(),
                    &request
                )
                .0
                .is_allow(),
            "the rule names Box::Agent::\"self\", which is what the default principal is"
        );
        assert!(
            policy
                .decide(
                    &GovernedBox::assigned("test-box"),
                    &Principal::agent().with_id("worker-1"),
                    &request
                )
                .0
                .is_allow(),
            "integration ids must not change the fixed Box::Agent::\"self\" identity"
        );
    }

    /// No authored source opens an empty policy set, and an empty set has no `permit` to match.
    #[test]
    fn an_absent_policy_opens_an_empty_set_and_denies_by_default() {
        let policy = try_open(Vec::new()).expect("an empty policy set opens");
        assert_eq!(policy.effective().policy_id, "<deny-by-default>");
        assert!(
            !policy
                .decide(
                    &GovernedBox::assigned("test-box"),
                    &Principal::agent(),
                    &Request::ShellExec {
                        command: "printf hello",
                        program: "printf",
                        args: &["hello".to_string()],
                        cwd: "/home",
                    }
                )
                .0
                .is_allow()
        );
    }

    /// A sink that keeps what it was told, so a test reads the record rather than a side effect.
    #[derive(Default)]
    struct Recording {
        seen: std::sync::Mutex<Vec<(String, String, bool, String)>>,
    }

    impl crate::DecisionObserver for Recording {
        fn observed(&self, action: &str, resource: &str, decision: &Decision) {
            let rule = match decision {
                Decision::Allow { rule, .. } | Decision::Deny { rule, .. } => rule.to_string(),
            };
            if let Ok(mut seen) = self.seen.lock() {
                seen.push((
                    action.to_string(),
                    resource.to_string(),
                    decision.is_allow(),
                    rule,
                ));
            }
        }
    }

    /// The observer sees every verdict, and a refusal is the one an audit store most needs.
    #[test]
    fn an_observer_sees_a_permit_and_a_default_deny() {
        let history = tempfile::tempdir().expect("history directory");
        let recording = std::sync::Arc::new(Recording::default());
        let authority = PolicyEngine::open(
            vec![Policy {
                origin: PathBuf::from("observed.dw"),
                text: r#"permit(principal, action == Box::Action::"fs:read", resource);"#
                    .to_string(),
            }],
            &history.path().join("dogwood.redb"),
        )
        .expect("policy opens")
        .observed_by(recording.clone());

        let governed = GovernedBox::assigned("observed-box");
        let approved = ApprovedPath::interpreter_resolved("/workspace/main.py");
        let permitted = authority
            .decide(
                &governed,
                &Principal::agent(),
                &Request::Fs {
                    path: &approved,
                    operation: crate::request::FsOperation::ReadContent,
                },
            )
            .0;
        // Nothing permits a write, so this is the default deny.
        let refused = authority
            .decide(
                &governed,
                &Principal::agent(),
                &Request::Fs {
                    path: &approved,
                    operation: crate::request::FsOperation::WriteContent,
                },
            )
            .0;

        assert!(permitted.is_allow());
        assert!(!refused.is_allow());

        let seen = recording.seen.lock().expect("the recording").clone();
        assert_eq!(seen.len(), 2, "both verdicts were reported: {seen:?}");
        assert_eq!(seen[0].0, r#"Box::Action::"fs:read""#);
        assert_eq!(seen[0].1, "/workspace/main.py");
        assert!(seen[0].2, "the permit is reported as a permit");
        assert_eq!(seen[1].0, r#"Box::Action::"fs:write""#);
        assert!(!seen[1].2, "the refusal is reported as a refusal");
        assert_eq!(
            seen[1].3,
            crate::RuleId::DEFAULT_DENY,
            "and a default deny names the sentinel rather than nothing"
        );
    }

    /// An observer is not an authority: an authority with none decides identically.
    #[test]
    fn an_observer_changes_no_verdict() {
        let source = r#"permit(principal, action == Box::Action::"fs:read", resource);"#;
        let observed_history = tempfile::tempdir().expect("history directory");
        let plain_history = tempfile::tempdir().expect("history directory");
        let make = |history: &tempfile::TempDir| {
            PolicyEngine::open(
                vec![Policy {
                    origin: PathBuf::from("candidate.dw"),
                    text: source.to_string(),
                }],
                &history.path().join("dogwood.redb"),
            )
            .expect("policy opens")
        };

        let observed =
            make(&observed_history).observed_by(std::sync::Arc::new(Recording::default()));
        let plain = make(&plain_history);

        let governed = GovernedBox::assigned("test-box");
        let approved = ApprovedPath::interpreter_resolved("/workspace/main.py");
        for operation in [
            crate::request::FsOperation::ReadContent,
            crate::request::FsOperation::WriteContent,
        ] {
            let request = Request::Fs {
                path: &approved,
                operation,
            };
            assert_eq!(
                observed
                    .decide(&governed, &Principal::agent(), &request)
                    .0
                    .is_allow(),
                plain
                    .decide(&governed, &Principal::agent(), &request)
                    .0
                    .is_allow(),
                "an observer must not move a verdict for {operation:?}"
            );
        }
    }

    #[test]
    fn an_undeclared_refinement_observes_one_final_allow() {
        let history = tempfile::tempdir().expect("history directory");
        let recording = std::sync::Arc::new(Recording::default());
        let authority = PolicyEngine::open(
            source(r#"permit(principal, action == Box::Action::"mcp:call", resource);"#),
            &history.path().join("dogwood.redb"),
        )
        .expect("the policy opens")
        .observed_by(recording.clone());

        let decision = authority
            .refine_tool_call(
                &GovernedBox::assigned("test-box"),
                &Principal::agent(),
                "issues-mcp",
                "read",
                &serde_json::json!({"path": "/workspace/input"}),
            )
            .0;

        assert!(decision.is_allow());
        assert!(decision.attribution().is_empty());
        let seen = recording.seen.lock().expect("the recording").clone();
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert_eq!(seen[0].0, r#"issues_mcp::Action::"read""#);
        assert_eq!(seen[0].1, "issues-mcp/read");
        assert!(seen[0].2);
        assert_eq!(seen[0].3, crate::RuleId::DEFAULT_DENY);
    }

    #[test]
    fn a_refinement_no_match_observes_one_final_allow() {
        let history = tempfile::tempdir().expect("history directory");
        let recording = std::sync::Arc::new(Recording::default());
        let authority = PolicyEngine::open_with_mcp_schemas(
            source(r#"permit(principal, action == Box::Action::"mcp:call", resource);"#),
            &[mcp_fragment("issues-mcp", "read")],
            &history.path().join("dogwood.redb"),
        )
        .expect("the policy opens")
        .observed_by(recording.clone());
        let arguments = serde_json::json!({"path": "/workspace/input"});

        let decision = authority
            .refine_tool_call(
                &GovernedBox::assigned("test-box"),
                &Principal::agent(),
                "issues-mcp",
                "read",
                &arguments,
            )
            .0;

        assert!(decision.is_allow());
        assert!(decision.attribution().is_empty());
        let seen = recording.seen.lock().expect("the recording").clone();
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert_eq!(seen[0].0, r#"issues_mcp::Action::"read""#);
        assert_eq!(seen[0].1, "issues-mcp/read");
        assert!(seen[0].2);
        assert_eq!(seen[0].3, crate::RuleId::DEFAULT_DENY);
    }

    #[test]
    fn a_refinement_forbid_observes_one_final_denial() {
        let history = tempfile::tempdir().expect("history directory");
        let recording = std::sync::Arc::new(Recording::default());
        let authority = PolicyEngine::open_with_mcp_schemas(
            source(
                r#"
permit(principal, action == Box::Action::"mcp:call", resource);
forbid(principal, action == issues_mcp::Action::"read", resource);
"#,
            ),
            &[mcp_fragment("issues-mcp", "read")],
            &history.path().join("dogwood.redb"),
        )
        .expect("the policy opens")
        .observed_by(recording.clone());
        let arguments = serde_json::json!({"path": "/workspace/input"});

        let decision = authority
            .refine_tool_call(
                &GovernedBox::assigned("test-box"),
                &Principal::agent(),
                "issues-mcp",
                "read",
                &arguments,
            )
            .0;

        assert!(matches!(
            decision,
            Decision::Deny {
                reason: crate::DenyReason::Forbidden,
                ..
            }
        ));
        let seen = recording.seen.lock().expect("the recording").clone();
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert_eq!(seen[0].0, r#"issues_mcp::Action::"read""#);
        assert!(!seen[0].2);
    }

    #[test]
    fn a_refinement_internal_fault_observes_one_final_denial() {
        let history = tempfile::tempdir().expect("history directory");
        let recording = std::sync::Arc::new(Recording::default());
        let authority = PolicyEngine::open_with_mcp_schemas(
            source(r#"permit(principal, action == Box::Action::"mcp:call", resource);"#),
            &[mcp_fragment("issues-mcp", "read")],
            &history.path().join("dogwood.redb"),
        )
        .expect("the policy opens")
        .observed_by(recording.clone());
        authority.authority.poison_live_for_test();
        let arguments = serde_json::json!({"path": "/workspace/input"});

        let decision = authority
            .refine_tool_call(
                &GovernedBox::assigned("test-box"),
                &Principal::agent(),
                "issues-mcp",
                "read",
                &arguments,
            )
            .0;

        assert!(matches!(
            decision,
            Decision::Deny {
                reason: crate::DenyReason::InternalFault,
                ..
            }
        ));
        let seen = recording.seen.lock().expect("the recording").clone();
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert_eq!(seen[0].0, r#"issues_mcp::Action::"read""#);
        assert!(!seen[0].2);
        assert_eq!(seen[0].3, crate::RuleId::DEFAULT_DENY);
    }

    #[test]
    fn tool_action_lookup_poison_denies_refinement() {
        let history = tempfile::tempdir().expect("history directory");
        let schema = crate::generate_mcp_schema(
            "alpha",
            r#"{
                "result": {
                    "tools": [{
                        "name": "read",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"path": {"type": "string"}},
                            "required": ["path"]
                        }
                    }]
                }
            }"#,
        )
        .expect("the MCP schema generates");
        let authority = PolicyEngine::open_with_mcp_schemas(
            source(r#"permit(principal, action == Box::Action::"mcp:call", resource);"#),
            &[schema],
            &history.path().join("dogwood.redb"),
        )
        .expect("the authority opens");
        authority.authority.poison_live_for_test();

        let arguments = serde_json::json!({"path": "/workspace/input"});
        assert!(matches!(
            authority
                .refine_tool_call(
                    &GovernedBox::assigned("test-box"),
                    &Principal::agent(),
                    "alpha",
                    "read",
                    &arguments,
                )
                .0,
            Decision::Deny {
                reason: crate::DenyReason::InternalFault,
                ..
            }
        ));
    }

    /// Every box maps to the fixed resource.
    #[test]
    fn every_box_uses_resource_unused() {
        let request = Request::ShellExec {
            command: "printf hello",
            program: "printf",
            args: &[],
            cwd: "/home",
        };
        let shell = Principal::agent();
        let fixed = policy(r#"permit(principal, action, resource == Box::Resource::"unused");"#);
        let other = policy(r#"permit(principal, action, resource == Box::Resource::"other");"#);

        for name in ["codex", "review"] {
            let governed = GovernedBox::assigned(name);
            assert!(
                fixed.decide(&governed, &shell, &request).0.is_allow(),
                "{name} must map to Resource::\"unused\""
            );
            assert!(
                !other.decide(&governed, &shell, &request).0.is_allow(),
                "no box may map to another resource id"
            );
        }
    }

    /// The write target the two reload tests name. Virtual namespace, so no filesystem
    /// is touched.
    fn reload_target() -> ApprovedPath {
        crate::path::PathResolver::over([PathBuf::from("/home")])
            .expect("the root is absolute")
            .approve_virtual(std::path::Path::new("/home/project/README.md"))
            .unwrap_or_else(|refusal| panic!("a fixture path must resolve: {refusal}"))
    }

    fn write_allowed(engine: &PolicyEngine, path: &ApprovedPath) -> bool {
        matches!(
            engine
                .decide(
                    &GovernedBox::assigned("test-box"),
                    &Principal::agent(),
                    &Request::Fs {
                        path,
                        operation: crate::request::FsOperation::WriteContent,
                    },
                )
                .0,
            Decision::Allow { .. }
        )
    }

    /// A write denied under one authored policy is permitted after a reload, on one live
    /// engine, with no restart.
    #[test]
    fn reload_installs_a_new_authored_policy_on_a_live_engine() {
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");

        let read_only = source(r#"permit(principal, action == Box::Action::"fs:read", resource);"#);
        let read_and_write = source(
            r#"permit(principal, action == Box::Action::"fs:read", resource);
               permit(principal, action == Box::Action::"fs:write", resource);"#,
        );

        let engine = PolicyEngine::open_staged(&Operator::unanchored(), read_only, &path)
            .expect("the first policy opens");
        let target = reload_target();

        assert!(
            !write_allowed(&engine, &target),
            "the first policy names no fs:write rule, so the write is denied"
        );

        engine
            .reload(&read_and_write)
            .expect("the second policy reloads onto the live engine");

        assert!(
            write_allowed(&engine, &target),
            "after the reload the same engine permits the same write"
        );
    }

    /// A reload that does not validate is refused in full, and the policy already
    /// installed keeps serving every request.
    #[test]
    fn a_reload_that_does_not_validate_leaves_the_previous_policy_in_force() {
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");

        let working = source(r#"permit(principal, action == Box::Action::"fs:write", resource);"#);
        let engine = PolicyEngine::open_staged(&Operator::unanchored(), working, &path)
            .expect("the working policy opens");
        let target = reload_target();
        assert!(
            write_allowed(&engine, &target),
            "the working policy permits the write"
        );

        engine
            .reload(&source("this is not a policy {{{"))
            .expect_err("a policy that does not parse is refused");

        assert!(
            write_allowed(&engine, &target),
            "the refused reload validated before the live lock, so the previous policy serves"
        );
    }

    /// A reload whose rule carries an unknown annotation is refused, and the previous policy
    /// keeps serving.
    #[test]
    fn a_reload_with_an_unknown_annotation_is_refused_and_leaves_the_previous_policy_in_force() {
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");

        let working = source(r#"permit(principal, action == Box::Action::"fs:write", resource);"#);
        let engine = PolicyEngine::open_staged(&Operator::unanchored(), working, &path)
            .expect("the working policy opens");
        let target = reload_target();
        assert!(
            write_allowed(&engine, &target),
            "the working policy permits the write"
        );

        let error = engine
            .reload(&source(
                r#"@owner("team-a")
                   forbid(principal, action == Box::Action::"fs:write", resource);"#,
            ))
            .expect_err("a rule with an unknown annotation is refused");
        assert!(
            matches!(
                error,
                PolicyStagingError::Policy(PolicyError::UnknownAnnotation(_))
            ),
            "expected an unknown-annotation refusal, got {error}"
        );

        assert!(
            write_allowed(&engine, &target),
            "the refused reload left the previous policy in force"
        );
    }

    fn read_tool(engine: &PolicyEngine, server: &str) -> Decision {
        engine
            .refine_tool_call(
                &GovernedBox::assigned("test-box"),
                &Principal::agent(),
                server,
                "read",
                &serde_json::json!({"path": "/workspace/input"}),
            )
            .0
    }

    /// During discovery, a reload that names a server whose tools have not arrived is refused,
    /// and the installed forbid keeps serving through the end of discovery.
    #[test]
    fn a_reload_naming_an_undiscovered_server_is_refused_and_keeps_the_forbid() {
        let history = tempfile::tempdir().expect("history directory");
        let engine = PolicyEngine::open_staged(
            &Operator::unanchored(),
            source(
                r#"permit(principal, action, resource);
                   forbid(principal, action == gamma::Action::"read", resource);"#,
            ),
            &history.path().join("dogwood.redb"),
        )
        .unwrap();
        engine
            .stage_mcp_schema("alpha", mcp_fragment("alpha", "read"))
            .unwrap();
        assert!(matches!(
            read_tool(&engine, "gamma"),
            Decision::Deny {
                reason: crate::DenyReason::PolicyPending,
                ..
            }
        ));
        engine
            .reload(&source(
                r#"permit(principal, action, resource);
                   forbid(principal, action == alpha::Action::"read", resource);"#,
            ))
            .unwrap();
        assert!(!read_tool(&engine, "alpha").is_allow());

        for rule in [
            r#"forbid(principal, action == beta::Action::"read", resource);"#,
            r#"forbid(principal, action in [alpha::Action::"read", beta::Action::"read"], resource);"#,
        ] {
            let replacement = source(&format!("permit(principal, action, resource);\n{rule}"));
            assert!(engine.reload(&replacement).is_err(), "{rule}");
            assert!(
                !read_tool(&engine, "alpha").is_allow(),
                "the forbid must remain"
            );
        }
        engine.finish_mcp_discovery().unwrap();
        assert!(
            !read_tool(&engine, "alpha").is_allow(),
            "the forbid must survive discovery"
        );
    }

    #[test]
    fn an_unchanged_policy_is_refused_after_tool_discovery_is_denied() {
        let original = r#"permit(principal, action == Box::Action::"mcp:call", resource)
                when { context.input.server == "alpha" };
            forbid(principal, action == Box::Action::"mcp:call", resource)
                when { context.input.server == "alpha" && context.input.method == "tools/list" };
            forbid(principal, action == alpha::Action::"read", resource);"#;
        let history = tempfile::tempdir().unwrap();
        let engine = PolicyEngine::open_staged(
            &Operator::unanchored(),
            source(original),
            &history.path().join("dogwood.redb"),
        )
        .unwrap();
        assert_eq!(
            engine.finish_mcp_discovery().unwrap(),
            vec!["alpha".to_string()]
        );
        assert!(engine.reload(&source(original)).is_err());
        assert!(
            !read_tool(&engine, "alpha").is_allow(),
            "a refused reload must keep the tool blocked"
        );
    }

    /// A staged tool whose server degrades stays denied, and a reload that drops the
    /// unresolved rule lifts the block.
    #[test]
    fn a_degraded_tool_stays_denied_until_a_reload_drops_its_rule() {
        let history = tempfile::tempdir().expect("history directory");
        let engine = PolicyEngine::open_staged(
            &Operator::unanchored(),
            source(
                r#"permit(principal, action, resource);
                   forbid(principal, action == alpha::Action::"read", resource)
                   when { context.input.never_declared == "x" };"#,
            ),
            &history.path().join("dogwood.redb"),
        )
        .unwrap();
        engine
            .stage_mcp_schema("alpha", mcp_fragment("alpha", "read"))
            .unwrap();
        engine.finish_mcp_discovery().unwrap();
        assert!(
            !read_tool(&engine, "alpha").is_allow(),
            "an unresolved forbid must keep its staged tool blocked"
        );

        engine
            .reload(&source("permit(principal, action, resource);"))
            .unwrap();
        assert!(read_tool(&engine, "alpha").is_allow());
    }

    /// **An evaluation fault still denies in log-only mode**, through the whole engine.
    #[test]
    fn an_evaluation_fault_still_denies_in_log_only_mode() {
        let history = tempfile::tempdir().expect("history directory");
        let engine = PolicyEngine::open(
            source("permit(principal, action, resource);"),
            &history.path().join("dogwood.redb"),
        )
        .unwrap()
        .log_only();
        engine.poison_store_for_test();
        let (decision, _) = engine.decide(
            &GovernedBox::assigned("test-box"),
            &Principal::agent(),
            &Request::Connect {
                host: "example.com",
                ip: None,
                port: 443,
                enrichment: &crate::EnrichmentFacts::NONE,
            },
        );
        assert!(
            matches!(
                decision,
                Decision::Deny {
                    reason: crate::DenyReason::InternalFault,
                    ..
                }
            ),
            "{decision:?}"
        );
    }

    /// **A trial lets a path that servers split differently through, and names the denial that an
    /// enforced policy makes of it**: the rule that forbids it as written, or no permit.
    #[cfg(feature = "egress-adapter")]
    #[test]
    fn a_trial_lets_an_ambiguous_path_through_as_a_would_be_denial() {
        let rules = r#"
            permit(principal, action == Box::Action::"http:request", resource);
            @id("no-drafts")
            forbid(principal, action == Box::Action::"http:request", resource)
            when { context.input.path like "*/drafts" };"#;
        let histories = [(); 2].map(|()| tempfile::tempdir().expect("history directory"));
        let open = |history: &tempfile::TempDir| {
            PolicyEngine::open(source(rules), &history.path().join("dogwood.redb")).unwrap()
        };
        let trial = open(&histories[0]).log_only();
        let enforced = open(&histories[1]);
        let agent = Principal::agent();
        for (path, reason) in [
            ("/catalog//drafts", Some(crate::DenyReason::Forbidden)),
            ("/catalog/drafts%2Fold", Some(crate::DenyReason::NoMatch)),
            ("/catalog/prints", None),
        ] {
            let decide = |engine: &PolicyEngine| {
                let (host, port, method) = ("textures.example", 443, "GET");
                let refused_early = egress_gateway::HttpPathContext::ambiguous_spelling(path)
                    .is_some()
                    && engine
                        .check_ambiguous_http_path(
                            &agent,
                            egress_gateway::HttpPathContext {
                                host,
                                port,
                                method,
                                body_bytes: 0,
                                intercepted: true,
                                websocket: false,
                            },
                        )
                        .is_err();
                let request = Request::Http {
                    host,
                    port,
                    method,
                    path,
                    body_bytes: 0,
                    intercepted: true,
                    websocket: false,
                    body: crate::BodyContent::Unread,
                    enrichment: crate::EnrichmentFacts::none(),
                };
                let (decision, _) =
                    engine.decide(&GovernedBox::assigned("test-box"), &agent, &request);
                (refused_early, decision)
            };
            let (refused_early, decision) = decide(&trial);
            assert!(
                !refused_early && decision.is_allow(),
                "{path}: {decision:?}"
            );
            assert_eq!(decision.would_deny(), reason.as_ref(), "{path}");
            let (_, decision) = decide(&enforced);
            assert_eq!(
                decision.is_allow(),
                reason.is_none(),
                "{path}: {decision:?}"
            );
        }
    }

    /// **A degraded tool still denies in log-only mode.** Its rule never validated, so letting it
    /// through would make a broken policy fail open.
    #[test]
    fn a_degraded_tool_still_denies_in_log_only_mode() {
        let history = tempfile::tempdir().expect("history directory");
        let engine = PolicyEngine::open_staged(
            &Operator::unanchored(),
            source(
                r#"permit(principal, action, resource);
                   forbid(principal, action == alpha::Action::"read", resource)
                   when { context.input.never_declared == "x" };"#,
            ),
            &history.path().join("dogwood.redb"),
        )
        .unwrap()
        .log_only();
        engine
            .stage_mcp_schema("alpha", mcp_fragment("alpha", "read"))
            .unwrap();
        engine.finish_mcp_discovery().unwrap();
        let decision = read_tool(&engine, "alpha");
        assert!(
            !decision.is_allow(),
            "a degraded tool stays blocked: {decision:?}"
        );
    }
}
