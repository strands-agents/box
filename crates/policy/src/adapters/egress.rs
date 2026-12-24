//! Adapters from the policy facade to egress effect interception.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::thread::ThreadId;

use egress_gateway::{
    EffectAttempt as EgressEffectAttempt, EffectInterceptor as EgressEffectInterceptor,
    EffectOutcome as EgressEffectOutcome, EffectPermit as EgressEffectPermit, McpFrame,
    McpListReply, McpSource, ReplyObserver as EgressReplyObserver, RequestContent,
};

use crate::GovernedBox;
use crate::{
    BodyContent, BodyRequest, Decision, Delivery, DenyReason, EnrichmentFacts, McpReply, Outcome,
    PendingToolResponse, PolicyEngine, PolicyError, Principal, Request, RequestEnricher, RequestId,
};
use crate::{
    CatalogRefusal, CatalogStage, DiscoveryFailure, ListPage, McpServerKind, ToolCatalogs,
};

/// Binds one policy and egress principal to outbound effect interception.
pub struct EgressPolicyInterceptor {
    policy: Arc<PolicyEngine>,
    principal: Principal,
    /// Integration metadata for the box this boundary serves.
    governed: GovernedBox,
    /// The hosts of the configured remote MCP servers, which the pending-verdict arms below admit.
    /// Those arms cannot fire, because a pending verdict is raised only for an MCP tool call
    /// (docs/design/decisions.md#a-pending-authority-bootstraps-a-handshake-and-never-an-act).
    mcp_hosts: BTreeSet<String>,
    /// The box's tool catalogs, which hold each remote server's accepted `tools/list`.
    catalogs: Arc<ToolCatalogs>,
    /// Reports the egress door finished to the box's discovery coordinator
    /// (docs/design/decisions.md#the-box-coordinates-discovery-completion).
    on_remote_finished: Arc<dyn Fn() + Send + Sync>,
    /// What each declared enrichment entry says about a destination host.
    enricher: Arc<dyn RequestEnricher>,
    /// The facts each recent connection's host decision read, which its address decisions read.
    decided: Mutex<DecidedHosts>,
}

/// The enricher of a box that declares no enrichment entry.
struct NoEnrichment;

impl RequestEnricher for NoEnrichment {
    fn enrich(&self, _host: &str) -> EnrichmentFacts {
        EnrichmentFacts::NONE
    }
}

/// How many host decisions the adapter keeps the facts of, because the workload chooses the hosts.
const DECIDED_HOSTS: usize = 1024;

/// One connection, by the thread, host, and port of its decisions, since the gateway makes a
/// connection's host decision and its address decisions on one thread.
type Connection = (ThreadId, String, u16);

/// The enrichment facts of the latest host decision of each connection, oldest first.
#[derive(Default)]
struct DecidedHosts {
    order: VecDeque<Connection>,
    facts: HashMap<Connection, EnrichmentFacts>,
}

impl DecidedHosts {
    /// Keep `facts` as what this thread's host decision on `host` and `port` read, dropping the
    /// oldest connection when full.
    fn keep(&mut self, host: &str, port: u16, facts: EnrichmentFacts) {
        let key = (std::thread::current().id(), host.to_string(), port);
        if !self.facts.contains_key(&key) {
            if self.order.len() >= DECIDED_HOSTS
                && let Some(oldest) = self.order.pop_front()
            {
                self.facts.remove(&oldest);
            }
            self.order.push_back(key.clone());
        }
        self.facts.insert(key, facts);
    }

    /// What this thread's latest host decision on `host` and `port` read, while it is kept.
    fn read(&self, host: &str, port: u16) -> Option<EnrichmentFacts> {
        self.facts
            .get(&(std::thread::current().id(), host.to_string(), port))
            .cloned()
    }
}

impl EgressPolicyInterceptor {
    /// Construct the egress effect-interceptor handle, with no remote MCP servers to track.
    pub fn into_handle(
        policy: Arc<PolicyEngine>,
        principal: Principal,
        governed: GovernedBox,
    ) -> Arc<dyn EgressEffectInterceptor> {
        let catalogs = Arc::new(ToolCatalogs::new(Arc::clone(&policy), Vec::new()));
        Self::into_handle_with_discovery(
            policy,
            principal,
            governed,
            Vec::new(),
            catalogs,
            Arc::new(|| {}),
            Arc::new(NoEnrichment),
        )
    }

    /// Construct the handle and track lazy remote MCP discovery in `catalogs`, calling
    /// `on_remote_finished` once every HTTP server there is terminal, and put what `enricher` says
    /// about each destination host on its `net:connect`.
    pub fn into_handle_with_discovery(
        policy: Arc<PolicyEngine>,
        principal: Principal,
        governed: GovernedBox,
        remote_servers: Vec<(String, String)>,
        catalogs: Arc<ToolCatalogs>,
        on_remote_finished: Arc<dyn Fn() + Send + Sync>,
        enricher: Arc<dyn RequestEnricher>,
    ) -> Arc<dyn EgressEffectInterceptor> {
        let mcp_hosts: BTreeSet<String> = remote_servers
            .iter()
            .map(|(host, _)| host.clone())
            .collect();
        Arc::new(Self {
            policy,
            principal,
            governed,
            mcp_hosts,
            catalogs,
            on_remote_finished,
            enricher,
            decided: Mutex::new(DecidedHosts::default()),
        })
    }

    /// Refuse a call to a tracked server unless its accepted `tools/list` names `tool` exactly.
    fn require_accepted_tool(&self, server: &str, tool: &str) -> Result<(), String> {
        match self.catalogs.require_listed(server, tool) {
            Ok(()) | Err(CatalogRefusal::Undeclared) => Ok(()),
            Err(refusal @ CatalogRefusal::NotListed) => Err(format!(
                "mcp-catalog (server {:?} tool {:?}): {refusal}",
                diagnostic_context(server),
                diagnostic_context(tool)
            )),
            Err(refusal @ CatalogRefusal::NotAccepted) => Err(format!(
                "mcp-catalog (server {:?}): {refusal}",
                diagnostic_context(server)
            )),
        }
    }

    /// What the declared entries say about a `net:connect` attempt's host. The host decision asks,
    /// and each address decision of its connection reads what it read, asking again only when no
    /// host decision of that connection is kept.
    fn enrichment(&self, effect: &EgressEffectAttempt<'_>) -> EnrichmentFacts {
        if let EgressEffectAttempt::HttpRequest {
            port,
            body_bytes,
            intercepted,
            ..
        } = effect
            && let Some(request) = body_request(effect)
        {
            return self.body_enrichment(&request, *port, *body_bytes, *intercepted);
        }
        let (host, port, address) = match effect {
            EgressEffectAttempt::Resolve { host, port } => (*host, *port, None),
            EgressEffectAttempt::Connect {
                host,
                port,
                address,
                ..
            } => (*host, *port, Some(address.ip())),
            _ => return EnrichmentFacts::NONE,
        };
        // With no entry read, no source is asked, so there is nothing to keep or to spare.
        if self.policy.read_enrichment().is_empty() {
            return self.enricher.enrich(host);
        }
        let Some(ip) = address else {
            let facts = self.asked(host, None, port);
            if let Ok(mut decided) = self.decided.lock() {
                decided.keep(host, port, facts.clone());
            }
            return facts;
        };
        self.decided
            .lock()
            .ok()
            .and_then(|decided| decided.read(host, port))
            .unwrap_or_else(|| self.asked(host, Some(ip), port))
    }

    /// Admit the request `build` makes from `enrichment`, under one hold of the live authority. When
    /// an answer the screen skipped no longer holds, because a reload landed between the screen and
    /// the decision, ask the enricher about `effect` and admit with its answer instead, which is
    /// right under any installed rules; `enrichment` is left holding the facts the decision read.
    fn admit_screened(
        &self,
        effect: &EgressEffectAttempt<'_>,
        enrichment: &mut EnrichmentFacts,
        build: impl Fn(&EnrichmentFacts, &dyn Fn(&Request<'_>) -> Option<Admitted>) -> Option<Admitted>,
    ) -> Result<RequestId, Decision> {
        let screened = |request: &Request<'_>| {
            self.policy
                .admit_screened(&self.governed, &self.principal, request)
        };
        if let Some(admitted) = build(enrichment, &screened) {
            return admitted;
        }
        *enrichment = match effect {
            EgressEffectAttempt::Resolve { host, port }
            | EgressEffectAttempt::Connect { host, port, .. } => {
                let facts = self.enricher.enrich(host);
                if let Ok(mut decided) = self.decided.lock() {
                    decided.keep(host, *port, facts.clone());
                }
                facts
            }
            _ => body_request(effect).map_or(EnrichmentFacts::NONE, |request| {
                self.enricher.enrich_body(&request)
            }),
        };
        let admit = |request: &Request<'_>| {
            Some(self.policy.admit(&self.governed, &self.principal, request))
        };
        *enrichment = std::mem::take(enrichment).declared(self.policy.enrichment_names());
        build(enrichment, &admit).unwrap_or_else(|| Err(Decision::internal_fault()))
    }

    /// What the enricher says about `host`, or every entry unanswered with no source asked when the
    /// installed rules refuse this `net:connect` whatever a source says, so no source learns a
    /// name that policy refuses anyway.
    fn asked(&self, host: &str, ip: Option<IpAddr>, port: u16) -> EnrichmentFacts {
        let request = Request::Connect {
            host,
            ip,
            port,
            enrichment: &EnrichmentFacts::NONE,
        };
        match self
            .policy
            .refused_whatever_answered(&self.principal, &request)
        {
            Some(skipped) => self.enricher.skipped(skipped),
            None => self.enricher.enrich(host),
        }
    }

    /// What the body entries say about `request`, or every body entry unanswered with no source
    /// asked when the installed rules decide this `http:request` alike whatever a source says, so
    /// no source reads a body whose answer cannot matter.
    fn body_enrichment(
        &self,
        request: &BodyRequest<'_>,
        port: u16,
        body_bytes: usize,
        intercepted: bool,
    ) -> EnrichmentFacts {
        if self.policy.read_enrichment().is_empty() {
            return self.enricher.enrich_body(request);
        }
        let decided = Request::Http {
            host: request.host,
            port,
            method: request.method,
            path: request.path,
            body_bytes,
            intercepted,
            websocket: false,
            enrichment: EnrichmentFacts::none(),
        };
        match self
            .policy
            .refused_whatever_answered(&self.principal, &decided)
        {
            Some(skipped) => self.enricher.skipped(skipped),
            None => self.enricher.enrich_body(request),
        }
    }

    /// Report the egress door finished once every remote server is terminal.
    fn report_if_remote_finished(&self) {
        if self.catalogs.kind_done(McpServerKind::Http) {
            (self.on_remote_finished)();
        }
    }

    /// The two MCP gates on an allowed `http:request`: `mcp:call` identity, then the per-tool typed
    /// refinement. A non-MCP request carries no frame and passes.
    fn mcp_gates(
        &self,
        mcp: &Option<McpFrame<'_>>,
        source: Option<McpSource<'_>>,
    ) -> Result<McpGrant, String> {
        let Some(frame) = mcp else {
            return Ok((None, None));
        };
        // Gate one: `mcp:call` (identity). `{:?}` quotes the server and method, so a hostile
        // identity cannot forge a log line; identity and args are omitted from it.
        let request = mcp_request(frame);
        let request_id = match authorize(&self.policy, &self.governed, &self.principal, &request) {
            Ok(request_id) => request_id,
            Err(reason) => {
                // A denied `tools/list` produces no reply, so the server is marked terminal here, and
                // discovery can finish with that one server degraded.
                if let McpFrame::List { server, method } = *frame
                    && method == "tools/list"
                {
                    if let Some(source) = source {
                        self.catalogs.remote_list_denied(server, source);
                    } else {
                        self.catalogs.list_denied(server);
                    }
                    self.report_if_remote_finished();
                }
                return Err(format!(
                    "mcp:call gate (server {:?} method {:?}): {reason}",
                    diagnostic_context(frame.server()),
                    diagnostic_context(frame.method())
                ));
            }
        };
        // Gate two: the namespaced per-tool action, a refinement of the `mcp:call` allow. A tracked
        // server's tool must first be named exactly by its accepted `tools/list`. The refinement then
        // blocks only on an explicit `forbid`, and an unruled tool rides the coarse allow. `McpFrame`
        // is `Copy`.
        if let McpFrame::ToolCall {
            server,
            tool,
            arguments,
        } = *frame
        {
            let identity = crate::schema::ActionIdentity::mcp_tool(server, tool);
            let action = identity.observer_action();
            // The raw `params.arguments` JSON, typed against the tool's generated schema. A parse
            // failure is fail-closed.
            let arguments: serde_json::Value =
                serde_json::from_str(arguments).map_err(|error| {
                    format!(
                        "per-tool gate ({}): invalid arguments JSON: {error}",
                        diagnostic_context(&action)
                    )
                })?;
            let (decision, tool_response) = match source {
                Some(source) => match self.catalogs.refine_remote_tool_call(
                    &self.governed,
                    &self.principal,
                    server,
                    source,
                    tool,
                    &arguments,
                ) {
                    Ok(decision) => decision,
                    Err(CatalogRefusal::Undeclared) => self.policy.refine_tool_call(
                        &self.governed,
                        &self.principal,
                        server,
                        tool,
                        &arguments,
                    ),
                    Err(refusal) => {
                        let hint = if refusal == CatalogRefusal::NotAccepted {
                            ". Refresh the tool list with tools/list at the same address, using the current session ID if present. Fetch every page. Retry once only if the tool still accepts these inputs."
                        } else {
                            ""
                        };
                        return Err(format!(
                            "mcp-catalog (server {:?} tool {:?}): {refusal}{hint}",
                            diagnostic_context(server),
                            diagnostic_context(tool),
                        ));
                    }
                },
                None => {
                    if self.catalogs.state(server).is_some() {
                        return Err("mcp-catalog: the remote catalog source is missing".to_string());
                    }
                    self.require_accepted_tool(server, tool)?;
                    self.policy.refine_tool_call(
                        &self.governed,
                        &self.principal,
                        server,
                        tool,
                        &arguments,
                    )
                }
            };
            if let Decision::Deny { .. } = decision {
                return Err(format!(
                    "per-tool gate ({}): {decision}",
                    diagnostic_context(&action)
                ));
            }
            return Ok((Some(request_id), tool_response));
        }
        Ok((Some(request_id), None))
    }
}

impl EgressEffectInterceptor for EgressPolicyInterceptor {
    fn labels_responses(&self, host: &str) -> bool {
        !self.policy.response_enrichment().is_empty()
            && self.enricher.response_limit(host).is_some()
    }

    fn check_ambiguous_http_path(
        &self,
        request: egress_gateway::HttpPathContext<'_>,
    ) -> io::Result<()> {
        self.policy
            .check_ambiguous_http_path(&self.principal, request)
    }

    fn intercept(
        &self,
        effect: &EgressEffectAttempt<'_>,
    ) -> io::Result<Box<dyn EgressEffectPermit>> {
        let mut enrichment = self
            .enrichment(effect)
            .declared(self.policy.enrichment_names());
        let decision = match effect {
            // Name resolution records a request, and a response only when the lookup fails; each
            // address has its own connect attempt.
            EgressEffectAttempt::Resolve { host, port } => {
                match self.admit_screened(effect, &mut enrichment, |enrichment, admit| {
                    admit(&Request::Connect {
                        host,
                        ip: None,
                        port: *port,
                        enrichment,
                    })
                }) {
                    Ok(request_id) => Ok((Some(request_id), (None, None))),
                    Err(Decision::Deny {
                        reason: DenyReason::PolicyPending,
                        ..
                    }) if self.mcp_hosts.contains(*host) => Ok((None, (None, None))),
                    Err(decision) => Err(decision.to_string()),
                }
            }
            EgressEffectAttempt::Connect {
                host,
                port,
                address,
                ..
            } => self
                .admit_screened(effect, &mut enrichment, |enrichment, admit| {
                    admit(&Request::Connect {
                        host,
                        ip: Some(address.ip()),
                        port: *port,
                        enrichment,
                    })
                })
                .map_err(|decision| decision.to_string())
                .map(|request_id| (Some(request_id), (None, None))),
            EgressEffectAttempt::HttpRequest {
                host,
                port,
                method,
                path,
                body_bytes,
                intercepted,
                mcp,
                mcp_source,
                websocket,
                ..
            } => {
                // HTTP and MCP decisions are separate requests, even in one gateway exchange.
                self.admit_screened(effect, &mut enrichment, |enrichment, admit| {
                    admit(&Request::Http {
                        host,
                        port: *port,
                        method,
                        path,
                        body_bytes: *body_bytes,
                        intercepted: *intercepted,
                        websocket: *websocket,
                        enrichment,
                    })
                })
                .map_err(|decision| {
                    let reason = decision.to_string();
                    let action = crate::schema::http_action_id(*websocket);
                    format!("{action} gate: {reason}")
                })
                .and_then(|request_id| {
                    self.mcp_gates(mcp, *mcp_source)
                        .map(|mcp_grant| (Some(request_id), mcp_grant))
                })
            }
            // Response release records nothing: the HTTP permit already records the reply.
            EgressEffectAttempt::ResponseRelease { .. } => Ok((None, (None, None))),
            _ => Err("policy does not support this egress effect".to_string()),
        };

        // A response entry that a temporal rule reads labels each reply that arrives.
        let response_limit = match effect {
            EgressEffectAttempt::HttpRequest {
                host,
                websocket: false,
                ..
            } if !self.policy.response_enrichment().is_empty() => self
                .enricher
                .response_limit(host)
                .map(|limit| (limit, (*host).to_string())),
            _ => None,
        };
        decision
            .map(|(request_id, (mcp_request_id, tool_response))| {
                Box::new(LocalPolicyEffectPermit {
                    enricher: response_limit
                        .map(|(limit, host)| (Arc::clone(&self.enricher), limit, host)),
                    response: EnrichmentFacts::NONE,
                    policy: Arc::clone(&self.policy),
                    principal: self.principal.clone(),
                    governed: self.governed.clone(),
                    attempt: AttemptIdentity::capture(effect, enrichment),
                    request_id,
                    mcp_request_id,
                    tool_response,
                    tool_leg: None,
                }) as Box<dyn EgressEffectPermit>
            })
            .map_err(permission_denied)
    }

    fn stage_mcp_catalog(&self, server: &str, reply: McpListReply<'_>) -> io::Result<()> {
        let staged = self.observe_list_reply(server, reply);
        self.report_if_remote_finished();
        staged
    }
}

impl EgressPolicyInterceptor {
    /// Observe one `tools/list` reply, and stage the catalog once its last page arrives
    /// (docs/design/decisions.md#remote-tool-schemas-are-discovered-at-runtime-in-memory).
    fn observe_list_reply(&self, server: &str, reply: McpListReply<'_>) -> io::Result<()> {
        let source = McpSource {
            endpoint: reply.endpoint,
            session: reply.session,
        };
        let message = std::str::from_utf8(reply.body)
            .ok()
            .and_then(|body| tools_list_json(body, reply.request_id));
        let Some(message) = message else {
            self.catalogs
                .remote_list_failed(server, source, DiscoveryFailure::CatalogCapture);
            return Err(io::Error::other(format!(
                "no tools/list JSON in the {server:?} response"
            )));
        };
        let page = self
            .catalogs
            .observe_remote_page(server, source, reply.cursor, &message, reply.body.len())
            .map_err(|failure| {
                io::Error::other(format!("{server:?} tools/list failed during {failure}"))
            })?;
        let ListPage::Complete(catalog) = page else {
            return Ok(());
        };
        match self.catalogs.stage(catalog) {
            Ok(CatalogStage::Accepted { .. } | CatalogStage::Unchanged) => Ok(()),
            Ok(CatalogStage::Rejected { reason, .. }) => Err(io::Error::other(format!(
                "schema for {server:?} rejected: {reason}"
            ))),
            Err(error) => Err(io::Error::other(format!(
                "stage schema for {server:?}: {error}"
            ))),
        }
    }
}

/// The one catalog response whose identifier matches the intercepted list request.
fn tools_list_json(body: &str, request_id: &str) -> Option<serde_json::Value> {
    let expected: serde_json::Value = serde_json::from_str(request_id).ok()?;
    let body = body.strip_prefix('\u{feff}').unwrap_or(body);
    if body.trim_start().starts_with('{') {
        return tools_list_event(body, &expected).ok().flatten();
    }
    let mut data = String::new();
    let mut response = None;
    let stream = body.replace("\r\n", "\n").replace('\r', "\n");
    for line in stream.split_terminator('\n') {
        if let Some(rest) = line.strip_prefix("data:") {
            if !data.is_empty() {
                data.push('\n');
            }
            data.push_str(rest.strip_prefix(' ').unwrap_or(rest));
        } else if line.is_empty() {
            if let Some(found) = tools_list_event(&data, &expected).ok()? {
                if response.is_some() {
                    return None;
                }
                response = Some(found);
            }
            data.clear();
        }
    }
    response
}

fn tools_list_event(
    data: &str,
    expected: &serde_json::Value,
) -> Result<Option<serde_json::Value>, ()> {
    if data.is_empty() {
        return Ok(None);
    }
    egress_gateway::refuse_duplicate_mcp_keys(data.as_bytes()).map_err(|_| ())?;
    let value: serde_json::Value = serde_json::from_str(data).map_err(|_| ())?;
    let object = value.as_object().ok_or(())?;
    if object.contains_key("method") {
        return if object.contains_key("result") || object.contains_key("error") {
            Err(())
        } else {
            Ok(None)
        };
    }
    if object.get("id") != Some(expected) {
        return Ok(None);
    }
    if object.get("jsonrpc").and_then(serde_json::Value::as_str) != Some("2.0")
        || object.contains_key("error")
        || !object
            .get("result")
            .and_then(|result| result.get("tools"))
            .is_some_and(serde_json::Value::is_array)
    {
        return Err(());
    }
    Ok(Some(value))
}

/// What the permit must remember to build a history event.
/// The MCP identity of an `http:request` that carried an `mcp:call`, kept so the delivery outcome
/// can record the `mcp:call::response` leg for a remote (http) MCP server. Owned,
/// because the source `McpFrame` is borrowed for the request only.
struct McpCallIdentity {
    server: String,
    method: String,
    tool: Option<String>,
    prompt: Option<String>,
    uri: Option<String>,
}

enum AttemptIdentity {
    /// The host decision before DNS. It records only a failed lookup, with the enrichment facts
    /// the decision read; each address's own connect records the socket.
    Resolve {
        host: String,
        port: u16,
        enrichment: EnrichmentFacts,
    },
    Connect {
        host: String,
        port: u16,
        address: SocketAddr,
        /// The enrichment facts the decision read, which the outcome repeats.
        enrichment: EnrichmentFacts,
    },
    Http {
        host: String,
        port: u16,
        method: String,
        path: String,
        /// Whether the gateway decrypted a TLS exchange, carried from the attempt so the
        /// response leg reports the transport the request leg reported.
        intercepted: bool,
        /// Present when this request carried an `mcp:call`; drives the response-leg recording.
        mcp: Option<McpCallIdentity>,
        websocket: bool,
        /// The body entries' facts the decision read, which the outcome repeats.
        enrichment: EnrichmentFacts,
    },
    /// An attempt kind this adapter does not map, and the release of a reply. Each is admitted
    /// only if the authorization arm above allowed it, and it records nothing.
    Unmapped,
}

impl AttemptIdentity {
    /// The identity of `effect`, keeping the `enrichment` facts its decision read.
    fn capture(effect: &EgressEffectAttempt<'_>, enrichment: EnrichmentFacts) -> Self {
        match effect {
            EgressEffectAttempt::Resolve { host, port } => Self::Resolve {
                host: (*host).to_string(),
                port: *port,
                enrichment,
            },
            EgressEffectAttempt::Connect {
                host,
                port,
                address,
                ..
            } => Self::Connect {
                host: (*host).to_string(),
                port: *port,
                address: *address,
                enrichment,
            },
            EgressEffectAttempt::HttpRequest {
                host,
                port,
                method,
                path,
                intercepted,
                mcp,
                websocket,
                ..
            } => Self::Http {
                host: (*host).to_string(),
                port: *port,
                method: (*method).to_string(),
                path: (*path).to_string(),
                intercepted: *intercepted,
                websocket: *websocket,
                enrichment,
                // Record a response leg only for an actual tool/resource/prompt CALL — never for
                // `List`/enumeration (tools/list, resources/list, prompts/list). Discovery drives
                // those `List` frames through the gateway at startup; counting them would inflate a
                // temporal usage cap so it fires before the first real call.
                mcp: mcp.as_ref().and_then(|frame| match frame {
                    McpFrame::List { .. } => None,
                    McpFrame::ToolCall { server, tool, .. } => Some(McpCallIdentity {
                        server: (*server).to_string(),
                        method: frame.method().to_string(),
                        tool: Some((*tool).to_string()),
                        prompt: None,
                        uri: None,
                    }),
                    McpFrame::PromptGet { server, prompt, .. } => Some(McpCallIdentity {
                        server: (*server).to_string(),
                        method: frame.method().to_string(),
                        tool: None,
                        prompt: Some((*prompt).to_string()),
                        uri: None,
                    }),
                    McpFrame::ResourceRead { server, uri, .. } => Some(McpCallIdentity {
                        server: (*server).to_string(),
                        method: frame.method().to_string(),
                        tool: None,
                        prompt: None,
                        uri: Some((*uri).to_string()),
                    }),
                }),
            },
            _ => Self::Unmapped,
        }
    }
}

struct LocalPolicyEffectPermit {
    /// The enricher that labels this request's response, with the longest body it reads and the
    /// request's host, or `None` when no response entry asks about it.
    enricher: Option<(Arc<dyn RequestEnricher>, usize, String)>,
    /// What the response entries said about this request's response.
    response: EnrichmentFacts,
    policy: Arc<PolicyEngine>,
    principal: Principal,
    /// Integration metadata for the box this boundary serves.
    governed: GovernedBox,
    attempt: AttemptIdentity,
    request_id: Option<RequestId>,
    mcp_request_id: Option<RequestId>,
    /// The per-tool `::response` an allowed `tools/call` owes, recorded beside `mcp:call::response`.
    tool_response: Option<PendingToolResponse>,
    /// The tool's leg, shared with the reply observer that took `tool_response`.
    tool_leg: Option<Arc<Mutex<ToolLeg>>>,
}

/// What the request's outcome did with the coarse `mcp:call::response`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CoarseLeg {
    Pending,
    Recorded,
    Skipped,
}

/// The tool's pending `::response`, which the request permit or its reply observer records,
/// whichever ends second.
struct ToolLeg {
    policy: Arc<PolicyEngine>,
    coarse: CoarseLeg,
    reply: Option<ReplyEnd>,
    response: Option<PendingToolResponse>,
}

/// How the reply observer saw a tool call end.
enum ReplyEnd {
    /// The server's JSON-RPC reply.
    Reply(serde_json::Value),
    /// No reply was read: the stream ended without one, was cut off, or was over the limit.
    Indeterminate,
}

impl ToolLeg {
    fn settle(&mut self) {
        let recorded = match (self.coarse, &self.reply) {
            (CoarseLeg::Skipped, _) => {
                self.response = None;
                return;
            }
            (CoarseLeg::Recorded, Some(end)) => {
                let Some(response) = self.response.take() else {
                    return;
                };
                match end {
                    ReplyEnd::Reply(reply) => self.policy.record_tool_reply(response, reply),
                    ReplyEnd::Indeterminate => self
                        .policy
                        .record_tool_response(response, McpReply::Indeterminate),
                }
            }
            _ => return,
        };
        if recorded.is_err() {
            unconfirmed();
        }
    }

    fn set_coarse(leg: &Mutex<Self>, coarse: CoarseLeg) {
        let Ok(mut leg) = leg.lock() else {
            return unconfirmed();
        };
        leg.coarse = coarse;
        leg.settle();
    }

    fn set_reply(leg: &Mutex<Self>, reply: ReplyEnd) {
        let Ok(mut leg) = leg.lock() else {
            return unconfirmed();
        };
        if leg.reply.is_none() {
            leg.reply = Some(reply);
        }
        leg.settle();
    }
}

/// Warn that a tool call's response was not recorded.
fn unconfirmed() {
    diagnostics::diag!(P0301, "policy outcome recording was not confirmed");
}

/// Hands a remote tool call's reply to its shared [`ToolLeg`].
struct ToolReplyObserver {
    leg: Arc<Mutex<ToolLeg>>,
    reader: ReplyReader,
}

impl ToolReplyObserver {
    fn new(leg: Arc<Mutex<ToolLeg>>, request_id: Option<&str>) -> Self {
        Self {
            leg,
            reader: ReplyReader::for_request(request_id),
        }
    }
}

/// Reads one remote `tools/call` reply body, plain JSON or Server-Sent Events, as it grows.
///
/// The box reads every remote tool reply for its tool-call log record with this reader, so the
/// record and the per-tool `::response` read a reply the same way.
pub struct ReplyReader {
    /// The JSON text of the request's JSON-RPC `id`, which the reply must carry.
    request_id: Option<String>,
    /// How many bytes of the reply have been read as Server-Sent Event lines.
    scanned: usize,
    /// How far the search for the end of the current line has reached.
    searched: usize,
    /// The `data` of the Server-Sent Event being read.
    data: String,
    /// The reply to the request, once an event carried it.
    reply: Option<serde_json::Value>,
}

impl ReplyReader {
    /// A reader for the reply to the request whose JSON-RPC `id` is `request_id`, as JSON text.
    #[must_use]
    pub fn for_request(request_id: Option<&str>) -> Self {
        Self {
            request_id: request_id.map(str::to_string),
            scanned: 0,
            searched: 0,
            data: String::new(),
            reply: None,
        }
    }

    /// Whether the body so far already holds the reply, reading only what it has not read.
    pub fn holds_the_reply(&mut self, body: &[u8]) -> bool {
        // A plain JSON reply is read once, when it ends.
        if !is_plain_json(body) {
            self.scan_events(body);
        }
        self.reply.is_some()
    }

    /// The reply in a body that has ended, or `None` when it carries none.
    pub fn reply_in(&mut self, body: &[u8]) -> Option<serde_json::Value> {
        if is_plain_json(body) {
            return std::str::from_utf8(body)
                .ok()
                .and_then(|text| matching_reply(text, self.request_id.as_deref()));
        }
        self.scan_events(body);
        if self.reply.is_none() && self.scanned < body.len() {
            let rest = body[self.scanned..].to_vec();
            self.event_line(&rest);
        }
        if self.reply.is_none() {
            // A stream may end without the blank line after its last event.
            self.event_line(b"");
        }
        self.reply.take()
    }

    /// Read the reply's whole lines that were not read yet, until one event carries the reply.
    fn scan_events(&mut self, body: &[u8]) {
        while self.reply.is_none() {
            let from = self.searched.max(self.scanned);
            let Some(offset) = body[from..].iter().position(|&byte| byte == b'\n') else {
                self.searched = body.len();
                return;
            };
            let end = from + offset;
            let line = &body[self.scanned..end];
            self.scanned = end + 1;
            self.searched = self.scanned;
            self.event_line(line);
        }
    }

    /// Read one Server-Sent Event line; a blank line ends the event.
    fn event_line(&mut self, line: &[u8]) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if let Some(rest) = line.strip_prefix(b"data:") {
            let rest = rest.strip_prefix(b" ").unwrap_or(rest);
            if !self.data.is_empty() {
                self.data.push('\n');
            }
            self.data.push_str(&String::from_utf8_lossy(rest));
        } else if line.iter().all(u8::is_ascii_whitespace) {
            self.reply = matching_reply(&self.data, self.request_id.as_deref());
            self.data.clear();
        }
    }
}

/// Whether a reply body is one JSON document rather than a stream of Server-Sent Events.
fn is_plain_json(body: &[u8]) -> bool {
    body.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{')
}

impl EgressReplyObserver for ToolReplyObserver {
    fn complete(&mut self, reply: &[u8]) -> bool {
        self.reader.holds_the_reply(reply)
    }

    fn finished(mut self: Box<Self>, reply: &[u8]) {
        let found = self.reader.reply_in(reply);
        ToolLeg::set_reply(
            &self.leg,
            found.map_or(ReplyEnd::Indeterminate, ReplyEnd::Reply),
        );
    }

    fn abandoned(self: Box<Self>) {
        ToolLeg::set_reply(&self.leg, ReplyEnd::Indeterminate);
    }
}

impl Drop for ToolReplyObserver {
    fn drop(&mut self) {
        ToolLeg::set_reply(&self.leg, ReplyEnd::Indeterminate);
    }
}

/// The JSON-RPC reply to `request_id` in one JSON document. Without an id, any reply.
fn matching_reply(data: &str, request_id: Option<&str>) -> Option<serde_json::Value> {
    let request_id = request_id.map(serde_json::from_str::<serde_json::Value>);
    serde_json::from_str::<serde_json::Value>(data)
        .ok()
        .filter(|value| {
            (value.get("result").is_some() || value.get("error").is_some())
                && match &request_id {
                    None => true,
                    Some(Ok(id)) => value.get("id").is_some_and(|reply| same_id(reply, id)),
                    Some(Err(_)) => false,
                }
        })
}

/// Whether a reply's JSON-RPC `id` names the request's, so `1` and `1.0` are one id.
fn same_id(reply: &serde_json::Value, request: &serde_json::Value) -> bool {
    if let (Some(reply), Some(request)) = (reply.as_i64(), request.as_i64()) {
        return reply == request;
    }
    if let (Some(reply), Some(request)) = (reply.as_u64(), request.as_u64()) {
        return reply == request;
    }
    // An integer outside f64's exact range only matches itself, which the integer arms covered.
    let exact = |id: &serde_json::Value| {
        id.is_f64()
            || id
                .as_f64()
                .is_some_and(|n| n.abs() <= 9_007_199_254_740_992.0)
    };
    match (reply.as_f64(), request.as_f64()) {
        (Some(left), Some(right)) if exact(reply) && exact(request) => left == right,
        _ => reply == request,
    }
}

/// The `mcp:call` request an allowed MCP frame recorded, and the per-tool response it owes.
type McpGrant = (Option<RequestId>, Option<PendingToolResponse>);

impl LocalPolicyEffectPermit {
    /// Submit this effect's history, translating the proxy's outcome into the policy
    /// vocabulary.
    fn submit(mut self, outcome: EgressEffectOutcome) -> io::Result<()> {
        let tool_response = self.tool_response.take();
        let tool_leg = self.tool_leg.take();
        // The tool's leg records only after `mcp:call::response` did, so the tool never counts a
        // call `mcp:call` missed.
        let mut coarse_recorded = false;
        let Some(request_id) = self.request_id.as_ref() else {
            // Response release and bootstrap resolution have no outcome event.
            if let Some(leg) = tool_leg {
                ToolLeg::set_coarse(&leg, CoarseLeg::Skipped);
            }
            return Ok(());
        };
        let delivery = delivery_of(outcome);
        let recorded = match (&self.attempt, delivery) {
            // A permitted host that failed to resolve is a connect that did not open.
            (
                AttemptIdentity::Resolve {
                    host,
                    port,
                    enrichment,
                },
                _,
            ) if matches!(outcome, EgressEffectOutcome::ConnectFailed(_)) => {
                self.policy.record_enriched(
                    &self.governed,
                    &self.principal,
                    request_id,
                    &Outcome::Unresolved { host, port: *port },
                    enrichment,
                    &EnrichmentFacts::NONE,
                )
            }
            (
                AttemptIdentity::Connect {
                    host,
                    port,
                    address,
                    enrichment,
                },
                _,
            ) => self.policy.record_enriched(
                &self.governed,
                &self.principal,
                request_id,
                &Outcome::Connect {
                    host,
                    port: *port,
                    address: *address,
                    // False only for a connect that definitely failed. An
                    // indeterminate outcome may have opened the socket, so a rule
                    // that counts opened sockets still counts it.
                    connected: !matches!(outcome, EgressEffectOutcome::ConnectFailed(_)),
                },
                enrichment,
                &EnrichmentFacts::NONE,
            ),
            (
                AttemptIdentity::Http {
                    host,
                    port,
                    method,
                    path,
                    intercepted,
                    mcp,
                    websocket,
                    enrichment,
                },
                Some(delivery),
            ) => {
                let http = self.policy.record_enriched(
                    &self.governed,
                    &self.principal,
                    request_id,
                    &Outcome::Http {
                        host,
                        port: *port,
                        method,
                        path,
                        delivery,
                        status: reply_status_of(outcome),
                        intercepted: *intercepted,
                        websocket: *websocket,
                    },
                    enrichment,
                    &self.response,
                );
                // Record the `mcp:call::response` leg for a remote (http) MCP call, so temporal caps
                // over `mcp:call::response` fire for http-transport servers too — the gateway twin of
                // the stdio broker's `forward_server_frame` recording. Record for every
                // delivery EXCEPT a definite `Failed`, exactly matching `outcome_kind(Outcome::Http)`:
                // a `Partial` or `Indeterminate` delivery counts as a `::response` too. This is the
                // soundness rule — an attacker who forces an uncertain outcome (e.g. a TLS reset after
                // flush) must not be able to slip a call past an `mcp:call` cap when the same trick
                // would not slip it past the `http:request` cap on the identical request. A completed
                // call is a `response` whatever the server then replies (a JSON-RPC error is still
                // `::response`, like a delivered `Http` request with a 500); only a definite `Failed`
                // — the effect provably did not occur — records nothing.
                match mcp.as_ref().zip(self.mcp_request_id.as_ref()) {
                    Some((mcp, mcp_request_id)) if !matches!(delivery, Delivery::Failed) => {
                        let coarse = self.policy.record(
                            &self.governed,
                            &self.principal,
                            mcp_request_id,
                            &Outcome::Mcp {
                                server: &mcp.server,
                                method: &mcp.method,
                                tool: mcp.tool.as_deref(),
                                prompt: mcp.prompt.as_deref(),
                                uri: mcp.uri.as_deref(),
                            },
                        );
                        // A kept coarse event appends later, and the tool's leg queues behind it.
                        coarse_recorded =
                            matches!(coarse, Ok(()) | Err(PolicyError::OutcomeKept(_)));
                        let tool = match tool_response {
                            // No reply observer took this call's response, so how it ended is
                            // not known.
                            Some(response) if coarse_recorded => self
                                .policy
                                .record_tool_response(response, McpReply::Indeterminate),
                            _ => Ok(()),
                        };
                        http.and(coarse).and(tool)
                    }
                    _ => http,
                }
            }
            // A message attempt whose outcome carries no delivery, or an unmapped
            // attempt: nothing truthful to record.
            _ => Ok(()),
        };
        if let Some(leg) = tool_leg {
            ToolLeg::set_coarse(
                &leg,
                if coarse_recorded {
                    CoarseLeg::Recorded
                } else {
                    CoarseLeg::Skipped
                },
            );
        }

        if recorded.is_err() {
            diagnostics::diag!(P0301, "policy outcome recording was not confirmed");
        }
        Ok(())
    }
}

impl EgressEffectPermit for LocalPolicyEffectPermit {
    fn reply_observer(&mut self, request_id: Option<&str>) -> Option<Box<dyn EgressReplyObserver>> {
        let response = self.tool_response.take()?;
        let leg = Arc::new(Mutex::new(ToolLeg {
            policy: Arc::clone(&self.policy),
            coarse: CoarseLeg::Pending,
            reply: None,
            response: Some(response),
        }));
        self.tool_leg = Some(Arc::clone(&leg));
        Some(Box::new(ToolReplyObserver::new(leg, request_id)))
    }

    fn response_limit(&self) -> Option<usize> {
        self.enricher.as_ref().map(|(_, limit, _)| *limit)
    }

    fn label_response(&mut self, content: RequestContent<'_>) {
        let Some((enricher, _, host)) = &self.enricher else {
            return;
        };
        let content = match content {
            RequestContent::Held(bytes) => BodyContent::Held(bytes),
            RequestContent::Encoded => BodyContent::Encoded,
            RequestContent::Streamed => BodyContent::Streamed,
            _ => BodyContent::Unread,
        };
        self.response = enricher
            .enrich_response(host, content)
            .declared(self.policy.enrichment_names());
    }

    fn record_outcome(self: Box<Self>, outcome: EgressEffectOutcome) -> io::Result<()> {
        (*self).submit(outcome)
    }

    fn mark_indeterminate(self: Box<Self>) {
        // An admitted effect that ended with no terminal outcome. Record it as an
        // indeterminate delivery of zero known bytes rather than silently dropping it:
        // a rule that counts attempts must still see that one happened.
        let _ = (*self).submit(EgressEffectOutcome::Indeterminate { accepted_bytes: 0 });
    }
}

/// Translate the proxy's outcome into the policy's delivery vocabulary.
fn delivery_of(outcome: EgressEffectOutcome) -> Option<Delivery> {
    match outcome {
        EgressEffectOutcome::Completed(bytes)
        | EgressEffectOutcome::Replied {
            accepted_bytes: bytes,
            ..
        } => Some(Delivery::Completed { bytes }),
        EgressEffectOutcome::Partial { accepted_bytes, .. } => {
            Some(Delivery::Partial { accepted_bytes })
        }
        EgressEffectOutcome::Failed { .. } => Some(Delivery::Failed),
        EgressEffectOutcome::Indeterminate { accepted_bytes } => {
            Some(Delivery::Indeterminate { accepted_bytes })
        }
        EgressEffectOutcome::Connected(_) | EgressEffectOutcome::ConnectFailed(_) => None,
        // An outcome variant added upstream is recorded as an INDETERMINATE delivery,
        // not dropped. Returning `None` here would silently omit the effect from
        // history, so a rule looking back for it would conclude it never happened —
        // history that is quietly incomplete is worse than history that says "unknown".
        _ => Some(Delivery::Indeterminate { accepted_bytes: 0 }),
    }
}

/// The upstream's reply status, when the exchange got one.
fn reply_status_of(outcome: EgressEffectOutcome) -> Option<u16> {
    match outcome {
        EgressEffectOutcome::Replied { status, .. } => Some(status),
        _ => None,
    }
}

/// Map a classified MCP frame onto the `mcp:call` request. `server` and `method` are on every
/// frame; the per-item identity is set only for the method that carries it.
fn mcp_request<'a>(frame: &McpFrame<'a>) -> Request<'a> {
    let server = frame.server();
    let method = frame.method();
    match frame {
        McpFrame::ToolCall { tool, .. } => Request::McpCall {
            server,
            method,
            tool: Some(*tool),
            prompt: None,
            uri: None,
            arguments: None,
        },
        McpFrame::PromptGet { prompt, .. } => Request::McpCall {
            server,
            method,
            tool: None,
            prompt: Some(*prompt),
            uri: None,
            arguments: None,
        },
        McpFrame::ResourceRead { uri, .. } => Request::McpCall {
            server,
            method,
            tool: None,
            prompt: None,
            uri: Some(*uri),
            arguments: None,
        },
        McpFrame::List { .. } => Request::McpCall {
            server,
            method,
            tool: None,
            prompt: None,
            uri: None,
            arguments: None,
        },
    }
}

/// An admitted request's token, or the decision that refused it.
type Admitted = Result<RequestId, Decision>;

/// The body question of an `http:request` that is not a WebSocket handshake, including a message
/// to a remote MCP server.
fn body_request<'a>(effect: &EgressEffectAttempt<'a>) -> Option<BodyRequest<'a>> {
    let EgressEffectAttempt::HttpRequest {
        host,
        method,
        path,
        body,
        websocket: false,
        ..
    } = *effect
    else {
        return None;
    };
    Some(BodyRequest {
        host,
        method,
        path,
        content: match body {
            RequestContent::Held(bytes) => BodyContent::Held(bytes),
            RequestContent::Encoded => BodyContent::Encoded,
            _ => BodyContent::Unread,
        },
    })
}

fn authorize(
    policy: &PolicyEngine,
    governed: &GovernedBox,
    principal: &Principal,
    request: &Request<'_>,
) -> Result<RequestId, String> {
    policy
        .admit(governed, principal, request)
        .map_err(|decision| decision.to_string())
}

fn diagnostic_context(value: &str) -> String {
    const LIMIT: usize = 128;
    let mut text: String = value.chars().take(LIMIT).collect();
    if value.chars().nth(LIMIT).is_some() {
        text.push_str("...");
    }
    text
}

fn permission_denied(reason: String) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, reason)
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::ops::Deref;
    use std::path::PathBuf;

    use super::*;

    fn demo_catalogs(policy: &Arc<PolicyEngine>) -> Arc<ToolCatalogs> {
        Arc::new(ToolCatalogs::new(
            Arc::clone(policy),
            [("demo".to_string(), McpServerKind::Http)],
        ))
    }

    fn root_reply(body: &[u8]) -> McpListReply<'_> {
        McpListReply {
            endpoint: [1; 32],
            request_id: "1",
            session: None,
            cursor: None,
            body,
        }
    }

    fn page_reply<'a>(cursor: &'a str, body: &'a [u8]) -> McpListReply<'a> {
        McpListReply {
            endpoint: [1; 32],
            request_id: "1",
            session: None,
            cursor: Some(cursor),
            body,
        }
    }
    use crate::Policy;

    struct InterceptorFixture {
        interceptor: Arc<dyn EgressEffectInterceptor>,
        _history: tempfile::TempDir,
    }

    impl Deref for InterceptorFixture {
        type Target = dyn EgressEffectInterceptor;

        fn deref(&self) -> &Self::Target {
            self.interceptor.as_ref()
        }
    }

    fn interceptor(source: &str) -> InterceptorFixture {
        let history = tempfile::tempdir().expect("history directory");
        let policy = PolicyEngine::open(
            vec![Policy {
                origin: PathBuf::from("adapter-test.cedar"),
                text: source.to_string(),
            }],
            &history.path().join("dogwood.redb"),
        )
        .expect("policy opens");
        let interceptor = EgressPolicyInterceptor::into_handle(
            Arc::new(policy),
            Principal::agent(),
            GovernedBox::assigned("test-box"),
        );
        InterceptorFixture {
            interceptor,
            _history: history,
        }
    }

    fn catalog_request(host: &str) -> egress_gateway::HttpPathContext<'_> {
        egress_gateway::HttpPathContext {
            host,
            port: 443,
            method: "GET",
            body_bytes: 0,
            intercepted: true,
            websocket: false,
        }
    }

    #[test]
    fn http_path_scope_uses_the_current_host_method_port_and_action() {
        let policy = interceptor(
            r#"
            permit(principal, action == Box::Action::"http:request", resource);
            forbid(principal, action == Box::Action::"http:request", resource) when {
                context.input.path == "/catalog" && context.input.host == "textures.example" &&
                context.input.port == 443 && context.input.method == "GET"
            };"#,
        );
        let catalog = catalog_request("textures.example");
        assert_eq!(
            policy
                .check_ambiguous_http_path(catalog)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        for independent in [
            catalog_request("labels.example"),
            egress_gateway::HttpPathContext {
                method: "HEAD",
                ..catalog
            },
            egress_gateway::HttpPathContext {
                port: 8443,
                ..catalog
            },
            egress_gateway::HttpPathContext {
                websocket: true,
                ..catalog
            },
        ] {
            policy.check_ambiguous_http_path(independent).unwrap();
        }
    }

    #[test]
    fn http_path_scope_preflight_records_no_request_and_admission_records_one() {
        use crate::adapters::correlation_tests::events;
        let rule = r#"permit(principal, action == Box::Action::"http:request", resource) when { context.input.host == "labels.example" };"#;
        let host = "labels.example";
        let preflight = interceptor(rule);
        preflight
            .check_ambiguous_http_path(catalog_request(host))
            .unwrap();
        drop(preflight.interceptor);
        assert!(events(&preflight._history.path().join("dogwood.redb")).is_empty());

        let policy = interceptor(rule);
        let log = policy._history.path().join("dogwood.redb");
        policy
            .check_ambiguous_http_path(catalog_request(host))
            .unwrap();
        policy
            .intercept(&EgressEffectAttempt::HttpRequest {
                host,
                port: 443,
                method: "GET",
                path: "/labels//blue",
                body_bytes: 0,
                intercepted: true,
                websocket: false,
                body: egress_gateway::RequestContent::Held(b""),
                mcp: None,
                mcp_source: None,
            })
            .unwrap()
            .record_outcome(EgressEffectOutcome::Completed(0))
            .unwrap();
        drop(policy.interceptor);
        let recorded = events(&log);
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].action(), "http:request");
        assert_eq!(recorded[1].kind(), "response");
        crate::adapters::correlation_tests::assert_pair(&recorded[0], &recorded[1]);
    }

    #[test]
    fn http_path_scope_uses_only_temporal_fields_that_read_this_requests_path() {
        let rules = r#"
            permit(principal, action == Box::Action::"http:request", resource);
            forbid(principal, action == Box::Action::"http:request", resource)
            when temporal { formerly within 1h (Box::Action::"http:request"::request{
                input.host: "textures.example", input.path: "/catalog" }) };"#;
        let policy = interceptor(rules);
        assert_eq!(
            policy
                .check_ambiguous_http_path(catalog_request("textures.example"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        policy
            .check_ambiguous_http_path(catalog_request("labels.example"))
            .unwrap();
    }

    #[test]
    fn http_path_scope_covers_a_recorded_path_that_a_later_decision_reads() {
        let permits = r#"
            permit(principal, action == Box::Action::"http:request", resource);
            permit(principal, action == Box::Action::"websocket:connect", resource);"#;
        let later_host = r#"when { context.input.host == "prints.example" }"#;
        for (later, guard, recorded, read) in [
            (
                "http:request",
                later_host,
                r#"response{ input.host: "textures.example", input.path: "/catalog" }"#,
                true,
            ),
            (
                "http:request",
                "",
                r#"request{ input.host: context.input.host, input.path: "/catalog" }"#,
                true,
            ),
            (
                "websocket:connect",
                later_host,
                r#"response{ input.path: "/catalog" }"#,
                true,
            ),
            (
                "http:request",
                later_host,
                r#"response{ input.host: "labels.example", input.path: "/catalog" }"#,
                false,
            ),
            (
                "http:request",
                later_host,
                r#"response{ input.host: "textures.example", input.path: _ }"#,
                false,
            ),
        ] {
            let policy = interceptor(&format!(
                r#"{permits}
                forbid(principal, action == Box::Action::"{later}", resource) {guard}
                when temporal {{ formerly within 1h (Box::Action::"http:request"::{recorded}) }};"#
            ));
            assert_eq!(
                policy
                    .check_ambiguous_http_path(catalog_request("textures.example"))
                    .is_err(),
                read,
                "{later} after {recorded}"
            );
        }
    }

    #[test]
    fn http_path_scope_finds_a_recorded_path_at_any_depth_of_a_history_rule() {
        let path = r#"Box::Action::"http:request"::request{ input.path: "/catalog" }"#;
        let method = r#"Box::Action::"http:request"::request{ input.method: "HEAD" }"#;
        for history in [
            format!("!(formerly within 1h ({path}))"),
            format!("!{path} since within 1h {method}"),
            format!("!{method} since within 1h {path}"),
            format!(
                "exists (total: Long). ((count for (t: Timepoint). where (
                    formerly within 1h ({path} && tp(t)))) == total && total >= 2)"
            ),
            // false for this request's host, and true for a later one
            format!(r#"formerly within 1h (context.input.host == "prints.example" && {path})"#),
        ] {
            let policy = interceptor(&format!(
                r#"permit(principal, action == Box::Action::"http:request", resource);
                forbid(principal, action == Box::Action::"http:request", resource)
                when {{ context.input.host == "prints.example" }} when temporal {{ {history} }};"#
            ));
            assert!(
                policy
                    .check_ambiguous_http_path(catalog_request("textures.example"))
                    .is_err(),
                "{history}"
            );
        }
    }

    #[test]
    fn http_path_scope_ignores_a_path_rule_that_cannot_change_the_decision() {
        let rule = |effect: &str, condition: &str| {
            format!(
                r#"{effect}(principal, action == Box::Action::"http:request", resource) when {{ {condition} }};"#
            )
        };
        let host = r#"context.input.host == "labels.example""#;
        let path = r#"context.input.path like "/public/*""#;
        let overflow = format!("{path} && context.input.body_bytes * {} > 0", i64::MAX);
        let cap = format!(
            r#"forbid(principal, action == Box::Action::"http:request", resource) when {{ {host} }}
            when temporal {{ exists (total: Long). ((count for (t: Timepoint). where (
                formerly within 10m (Box::Action::"http:request"::response{{
                    input.host: "labels.example" }} && tp(t)))) == total && total >= 60) }};"#
        );
        let wide = rule("permit", host);
        let narrow = rule("permit", path);
        for (rules, depends) in [
            (format!("{wide}{narrow}{cap}"), false),
            (rule("permit", &format!("{path} || {host}")), false),
            (rule("permit", &format!("{host} || {path}")), false),
            (format!("{narrow}{cap}"), true),
            (format!("{wide}{}{cap}", rule("forbid", path)), true),
            // the multiplication overflows for a path below `/public`, and a failed rule denies
            (format!("{wide}{}", rule("permit", &overflow)), true),
            (rule("permit", &format!("({overflow}) || {host}")), true),
        ] {
            assert_eq!(
                interceptor(&rules)
                    .check_ambiguous_http_path(egress_gateway::HttpPathContext {
                        body_bytes: 4,
                        ..catalog_request("labels.example")
                    })
                    .is_err(),
                depends,
                "{rules}"
            );
        }
    }

    #[test]
    fn http_path_scope_preserves_definite_denials_and_host_guards_in_temporal_rules() {
        let policy = interceptor(
            r#"
            forbid(principal, action == Box::Action::"http:request", resource);
            permit(principal, action == Box::Action::"http:request", resource) when {context.input.path == "/catalog"};"#,
        );
        policy
            .check_ambiguous_http_path(catalog_request("labels.example"))
            .unwrap();
        let policy = interceptor(
            r#"
            permit(principal, action == Box::Action::"http:request", resource);
            forbid(principal, action == Box::Action::"http:request", resource)
            when temporal { formerly within 1h (context.input.host == "textures.example" &&
                context.input.path == "/catalog" &&
                Box::Action::"http:request"::request{input.method: "GET"}) };"#,
        );
        policy
            .check_ambiguous_http_path(catalog_request("labels.example"))
            .unwrap();
        assert_eq!(
            policy
                .check_ambiguous_http_path(catalog_request("textures.example"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn admission_refuses_a_path_that_servers_split_differently_only_under_a_path_rule() {
        let permit = r#"permit(principal, action == Box::Action::"http:request", resource)"#;
        for (rule, admitted) in [
            (format!("{permit};"), true),
            (
                format!(r#"{permit} when {{ context.input.path like "/labels/*" }};"#),
                false,
            ),
        ] {
            let decision = interceptor(&rule).intercept(&EgressEffectAttempt::HttpRequest {
                host: "labels.example",
                port: 443,
                method: "GET",
                path: "/labels/blue;v=1",
                body_bytes: 0,
                intercepted: true,
                websocket: false,
                body: egress_gateway::RequestContent::Held(b""),
                mcp: None,
                mcp_source: None,
            });
            assert_eq!(decision.is_ok(), admitted, "{rule}");
        }
    }

    #[test]
    fn http_path_scope_rechecks_the_installed_policy_at_admission_after_reload() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("catalog.redb");
        let source = |text: &str| Policy {
            origin: "catalog.dw".into(),
            text: text.into(),
        };
        let wide = source(r#"permit(principal, action == Box::Action::"http:request", resource);"#);
        let limited = source(
            r#"permit(principal, action == Box::Action::"http:request", resource) unless { context.input.path == "/catalog/retired" };"#,
        );
        let engine = Arc::new(
            PolicyEngine::open_staged(&crate::Operator::unanchored(), vec![wide.clone()], &log)
                .unwrap(),
        );
        let interceptor = EgressPolicyInterceptor::into_handle(
            Arc::clone(&engine),
            Principal::agent(),
            GovernedBox::assigned("catalog"),
        );
        let host = "labels.example";
        let attempt = EgressEffectAttempt::HttpRequest {
            host,
            port: 443,
            method: "GET",
            path: "/labels//blue",
            body_bytes: 0,
            intercepted: true,
            websocket: false,
            body: egress_gateway::RequestContent::Held(b""),
            mcp: None,
            mcp_source: None,
        };
        interceptor
            .check_ambiguous_http_path(catalog_request(host))
            .unwrap();
        engine.reload(&[limited]).unwrap();
        assert_eq!(
            interceptor
                .intercept(&attempt)
                .err()
                .expect("new rule applies")
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        engine.reload(&[wide]).unwrap();
        interceptor
            .intercept(&attempt)
            .unwrap()
            .record_outcome(EgressEffectOutcome::Completed(0))
            .unwrap();
        drop(interceptor);
        drop(engine);
        let recorded = crate::adapters::correlation_tests::events(&log);
        assert_eq!(recorded.len(), 2);
        crate::adapters::correlation_tests::assert_pair(&recorded[0], &recorded[1]);
    }

    #[test]
    fn http_and_mcp_outcomes_keep_their_own_ids_when_calls_finish_out_of_order() {
        use crate::adapters::correlation_tests::{assert_pair, events, id};
        let fixture = interceptor(DEMO_PERMITS);
        let path = fixture._history.path().join("dogwood.redb");
        let attempt = mcp_call_attempt("demo", "add", r#"{"a":1,"b":2}"#);
        let first = fixture.intercept(&attempt).expect("first call admitted");
        let second = fixture
            .intercept(&attempt)
            .expect("identical second call admitted");
        second
            .record_outcome(EgressEffectOutcome::Completed(64))
            .expect("second records");
        first
            .record_outcome(EgressEffectOutcome::Completed(64))
            .expect("first records");
        drop(fixture.interceptor);
        let events = events(&path);
        assert_eq!(
            events.len(),
            8,
            "two HTTP and two MCP request/response pairs"
        );
        assert_pair(&events[2], &events[4]);
        assert_pair(&events[3], &events[5]);
        assert_pair(&events[0], &events[6]);
        assert_pair(&events[1], &events[7]);
        assert_eq!(events[0].action(), "http:request");
        assert_eq!(events[1].action(), "mcp:call");
        assert_eq!(events[..4].iter().map(id).collect::<BTreeSet<_>>().len(), 4);
    }

    /// The demo server's `tools/list`, which generates the typed `demo::Action::"add"` action.
    const DEMO_TOOLS: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[
      {"name":"add","description":"add","inputSchema":{"type":"object",
        "properties":{"a":{"type":"integer"},"b":{"type":"integer"}},"required":["a","b"]}}
    ]}}"#;

    /// An interceptor whose authority is blocked until the demo schema stages.
    fn blocked_interceptor() -> InterceptorFixture {
        tracked_interceptor(&format!(
            r#"{DEMO_PERMITS}
            forbid(principal, action == demo::Action::"add", resource)
            when {{ context.input has a && context.input.a > 5 }};"#
        ))
    }

    /// A `*/list` discovery frame to the demo MCP server.
    fn mcp_list_attempt(
        server: &'static str,
        method: &'static str,
    ) -> EgressEffectAttempt<'static> {
        EgressEffectAttempt::HttpRequest {
            host: "mcp-fixture.demo",
            port: 8931,
            method: "POST",
            path: "/mcp",
            body_bytes: 32,
            body: egress_gateway::RequestContent::Held(b""),
            intercepted: false,
            mcp_source: Some(McpSource {
                endpoint: [1; 32],
                session: None,
            }),
            websocket: false,
            mcp: Some(McpFrame::List { server, method }),
        }
    }

    /// A `tools/call` act frame to the demo MCP server.
    fn mcp_call_attempt(
        server: &'static str,
        tool: &'static str,
        arguments: &'static str,
    ) -> EgressEffectAttempt<'static> {
        EgressEffectAttempt::HttpRequest {
            host: "mcp-fixture.demo",
            port: 8931,
            method: "POST",
            path: "/mcp",
            body_bytes: 64,
            body: egress_gateway::RequestContent::Held(b""),
            intercepted: false,
            mcp_source: Some(McpSource {
                endpoint: [1; 32],
                session: None,
            }),
            websocket: false,
            mcp: Some(McpFrame::ToolCall {
                server,
                tool,
                arguments,
            }),
        }
    }

    /// A handshake and a `tools/list` to a configured MCP server are admitted while discovery runs.
    #[test]
    fn a_pending_authority_bootstraps_a_discovery_list() {
        let fixture = blocked_interceptor();
        fixture
            .intercept(&mcp_list_attempt("demo", "initialize"))
            .expect("initialize bootstraps while the authority is pending");
        fixture
            .intercept(&mcp_list_attempt("demo", "tools/list"))
            .expect("a tools/list bootstraps while the authority is pending");
    }

    /// The bootstrap is scoped to discovery frames: a `tools/call` never rides it, so no tool
    /// argument escapes the per-tool gate while the schema is still pending.
    #[test]
    fn a_pending_authority_never_bootstraps_a_tool_call() {
        let fixture = blocked_interceptor();
        assert!(
            fixture
                .intercept(&mcp_call_attempt("demo", "add", r#"{"a":9,"b":2}"#))
                .is_err(),
            "a tools/call must be denied while pending, not bootstrapped"
        );
    }

    /// Remote leg: a remote (http) MCP tool call records `mcp:call::response` on
    /// delivery, so a temporal cap over `mcp:call::response` fires for http-transport servers too —
    /// the gateway twin of the stdio broker's recording. Two delivered calls → the 3rd is denied by
    /// the cap. Before this change the gateway recorded no response leg, so the count stayed 0 and
    /// the documented cap was inert. Guards the `submit`-records-`Outcome::Mcp` wiring — remove that
    /// and the 3rd call is admitted.
    #[test]
    fn a_remote_mcp_call_records_a_response_leg_a_temporal_cap_counts() {
        let source = r#"
            permit(principal, action == Box::Action::"http:request", resource)
            when { context.input.host == "mcp-fixture.demo" };
            permit(principal, action == Box::Action::"mcp:call", resource)
            when { context.input.server == "demo" };
            forbid(principal, action == Box::Action::"mcp:call", resource)
            when { context.input.server == "demo" && context.input.method == "tools/call" }
            when temporal {
              exists (n: Long). (
                (count for (t: Timepoint). where (
                  formerly within 3600s (
                    Box::Action::"mcp:call"::response{ input.server: "demo" } && tp(t)
                  )
                )) == n
                && n >= 2
              )
            };
        "#;
        let fixture = interceptor(source);
        // Two calls under the cap: each admitted, each records a response leg on delivery.
        for _ in 0..2 {
            fixture
                .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":1}"#))
                .expect("a call under the cap is admitted")
                .record_outcome(EgressEffectOutcome::Completed(4))
                .expect("the delivered call records its response leg");
        }
        // The third: count(mcp:call::response for demo) == 2 → the temporal forbid fires.
        assert!(
            fixture
                .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":1}"#))
                .is_err(),
            "the 3rd remote mcp:call must be denied — the response leg now counts http calls"
        );
    }

    /// Remote leg: a DEFINITE `Failed` delivery — the write provably never reached the
    /// server — records NO `mcp:call::response` leg. Only `Failed` is excluded (matching
    /// `outcome_kind(Outcome::Http)`, which maps `Failed` to `::error` and everything else to
    /// `::response`); uncertain deliveries still count (see the two tests below). Here two FAILED
    /// deliveries record nothing, so the count stays 0 and a later call is still admitted.
    #[test]
    fn a_remote_mcp_call_that_failed_to_deliver_records_no_response_leg() {
        let source = r#"
            permit(principal, action == Box::Action::"http:request", resource)
            when { context.input.host == "mcp-fixture.demo" };
            permit(principal, action == Box::Action::"mcp:call", resource)
            when { context.input.server == "demo" };
            forbid(principal, action == Box::Action::"mcp:call", resource)
            when { context.input.server == "demo" && context.input.method == "tools/call" }
            when temporal {
              exists (n: Long). (
                (count for (t: Timepoint). where (
                  formerly within 3600s (
                    Box::Action::"mcp:call"::response{ input.server: "demo" } && tp(t)
                  )
                )) == n
                && n >= 2
              )
            };
        "#;
        let fixture = interceptor(source);
        // Two calls that FAIL to deliver: each admitted at the gate, but the write never reaches the
        // server, so neither records a response leg.
        for _ in 0..2 {
            fixture
                .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":1}"#))
                .expect("a call under the cap is admitted")
                .record_outcome(EgressEffectOutcome::Failed {
                    accepted_bytes: 0,
                    error_kind: std::io::ErrorKind::ConnectionReset,
                })
                .expect("a failed delivery records no response leg");
        }
        // The count is still 0 (no response legs recorded), so a further call is admitted.
        fixture
            .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":1}"#))
            .expect("a call must be admitted — failed deliveries never counted toward the cap");
    }

    /// An UNCERTAIN delivery counts toward an `mcp:call::response` cap, exactly
    /// as it counts toward the `http:request::response` cap (`outcome_kind(Outcome::Http)` maps
    /// everything but `Failed` to `::response`). This is the soundness rule: an attacker who forces an
    /// uncertain outcome must not slip a call past an `mcp:call` cap when the same trick would not slip
    /// it past the http cap. Two uncertain deliveries trip a `count(::response) >= 2` cap on the 3rd.
    fn an_uncertain_delivery_counts_toward_the_mcp_cap(outcome: EgressEffectOutcome) {
        let source = r#"
            permit(principal, action == Box::Action::"http:request", resource)
            when { context.input.host == "mcp-fixture.demo" };
            permit(principal, action == Box::Action::"mcp:call", resource)
            when { context.input.server == "demo" };
            forbid(principal, action == Box::Action::"mcp:call", resource)
            when { context.input.server == "demo" && context.input.method == "tools/call" }
            when temporal {
              exists (n: Long). (
                (count for (t: Timepoint). where (
                  formerly within 3600s (
                    Box::Action::"mcp:call"::response{ input.server: "demo" } && tp(t)
                  )
                )) == n
                && n >= 2
              )
            };
        "#;
        let fixture = interceptor(source);
        for _ in 0..2 {
            fixture
                .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":1}"#))
                .expect("a call under the cap is admitted")
                .record_outcome(outcome)
                .expect("an uncertain delivery records a response leg");
        }
        assert!(
            fixture
                .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":1}"#))
                .is_err(),
            "the 3rd remote mcp:call must be denied — uncertain deliveries count, matching the http cap"
        );
    }

    #[test]
    fn a_partial_remote_mcp_delivery_counts_toward_the_cap() {
        an_uncertain_delivery_counts_toward_the_mcp_cap(EgressEffectOutcome::Partial {
            accepted_bytes: 8,
            error_kind: std::io::ErrorKind::ConnectionReset,
        });
    }

    #[test]
    fn an_indeterminate_remote_mcp_delivery_counts_toward_the_cap() {
        an_uncertain_delivery_counts_toward_the_mcp_cap(EgressEffectOutcome::Indeterminate {
            accepted_bytes: 8,
        });
    }

    /// A denied `tools/list` for a configured MCP server marks that server terminal, so the
    /// egress door can report finished and the box degrades the one server instead of hanging in
    /// `Discovering`. The denial happens at the `mcp:call` gate (the `http:request` gate allowed the
    /// host), which is where the terminal mark now fires. Without it `on_remote_finished` never runs.
    #[test]
    fn a_denied_tools_list_marks_the_remote_terminal_so_discovery_finishes() {
        let source = r#"
            permit(principal, action == Box::Action::"http:request", resource)
            when { context.input.host == "mcp-fixture.demo" };
            permit(principal, action == Box::Action::"mcp:call", resource)
            when { context.input.server == "demo" };
            forbid(principal, action == Box::Action::"mcp:call", resource)
            when { context.input.method == "tools/list" };
            forbid(principal, action == demo::Action::"add", resource)
            when { context.input has a && context.input.a > 5 };
        "#;
        let history = tempfile::tempdir().expect("history directory");
        let policy = PolicyEngine::open_staged(
            &crate::Operator::unanchored(),
            vec![Policy {
                origin: PathBuf::from("adapter-test.cedar"),
                text: source.to_string(),
            }],
            &history.path().join("dogwood.redb"),
        )
        .expect("the staged policy opens Discovering");
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = Arc::clone(&finished);
        let policy = Arc::new(policy);
        let interceptor = EgressPolicyInterceptor::into_handle_with_discovery(
            Arc::clone(&policy),
            Principal::agent(),
            GovernedBox::assigned("test-box"),
            vec![("mcp-fixture.demo".to_string(), "demo".to_string())],
            demo_catalogs(&policy),
            Arc::new(move || flag.store(true, std::sync::atomic::Ordering::SeqCst)),
            Arc::new(NoEnrichment),
        );
        assert!(
            interceptor
                .intercept(&mcp_list_attempt("demo", "tools/list"))
                .is_err(),
            "a forbidden tools/list must be denied, not bootstrapped"
        );
        assert!(
            finished.load(std::sync::atomic::Ordering::SeqCst),
            "the denied tools/list must mark demo terminal and finish discovery"
        );
    }

    /// A tracked demo server over a staged policy, with its policy and its catalogs.
    fn tracked_demo(
        source: &str,
    ) -> (
        Arc<PolicyEngine>,
        Arc<ToolCatalogs>,
        Arc<dyn EgressEffectInterceptor>,
        tempfile::TempDir,
    ) {
        let history = tempfile::tempdir().expect("history directory");
        let policy = Arc::new(
            PolicyEngine::open_staged(
                &crate::Operator::unanchored(),
                vec![Policy {
                    origin: PathBuf::from("adapter-test.cedar"),
                    text: source.to_string(),
                }],
                &history.path().join("dogwood.redb"),
            )
            .expect("the staged policy opens"),
        );
        let catalogs = demo_catalogs(&policy);
        let interceptor = EgressPolicyInterceptor::into_handle_with_discovery(
            Arc::clone(&policy),
            Principal::agent(),
            GovernedBox::assigned("test-box"),
            vec![("mcp-fixture.demo".to_string(), "demo".to_string())],
            Arc::clone(&catalogs),
            Arc::new(|| {}),
            Arc::new(NoEnrichment),
        );
        (policy, catalogs, interceptor, history)
    }

    /// The per-tool refinement of one `demo` `add`, without the catalog gate in front of it.
    fn refine_add(policy: &PolicyEngine, a: i64) -> Decision {
        policy
            .refine_tool_call(
                &GovernedBox::assigned("test-box"),
                &Principal::agent(),
                "demo",
                "add",
                &serde_json::json!({"a": a, "b": 2}),
            )
            .0
    }

    /// The forbid that a staged demo schema arms.
    const DEMO_ADD_FORBID: &str = r#"
        forbid(principal, action == demo::Action::"add", resource)
        when { context.input.a > 5 };
    "#;

    /// A rule that reads history refuses one `tools/list` and permits the next, and the later list
    /// lifts the degraded refusal.
    #[test]
    fn a_remote_server_whose_list_policy_refused_recovers_when_a_later_list_is_permitted() {
        let (policy, catalogs, interceptor, _history) = tracked_demo(&format!(
            r#"{DEMO_PERMITS}
            forbid(principal, action == Box::Action::"mcp:call", resource)
            when {{ context.input.method == "tools/list" }}
            unless temporal {{
                formerly within 600s
                    Box::Action::"mcp:call"::request{{ input.method: "prompts/list" }}
            }};
            {DEMO_ADD_FORBID}"#
        ));
        assert!(
            interceptor
                .intercept(&mcp_list_attempt("demo", "tools/list"))
                .is_err(),
            "no prompts/list is in history yet, so the forbid refuses the first tools/list"
        );
        assert_eq!(
            catalogs.state("demo"),
            Some(crate::ServerDiscovery::Failed(
                DiscoveryFailure::ToolsListDenied
            ))
        );
        assert_eq!(
            policy
                .finish_mcp_discovery()
                .expect("completion degrades rather than fataling"),
            vec!["demo".to_string()]
        );
        let held = refine_add(&policy, 9);
        assert!(
            matches!(
                held,
                Decision::Deny {
                    reason: DenyReason::NoMatch,
                    ..
                }
            ),
            "the degraded refusal holds the tool: {held:?}"
        );

        interceptor
            .intercept(&mcp_list_attempt("demo", "prompts/list"))
            .expect("the coarse permit admits prompts/list");
        interceptor
            .intercept(&mcp_list_attempt("demo", "tools/list"))
            .expect("the same policy permits this tools/list, because history changed");
        interceptor
            .stage_mcp_catalog("demo", root_reply(DEMO_TOOLS.as_bytes()))
            .expect("the later list stages");
        assert_eq!(catalogs.state("demo"), Some(crate::ServerDiscovery::Ready));
        interceptor
            .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":2}"#))
            .expect("an add the forbid does not name passes");
        let forbidden = refine_add(&policy, 9);
        assert!(
            matches!(
                forbidden,
                Decision::Deny {
                    reason: DenyReason::Forbidden,
                    ..
                }
            ),
            "the per-tool forbid, not a stale mark, refuses the add it names: {forbidden:?}"
        );
        assert!(
            interceptor
                .intercept(&mcp_call_attempt("demo", "add", r#"{"a":9,"b":2}"#))
                .is_err(),
            "the gateway refuses the add the forbid names"
        );
    }

    /// A remote server that replaces a schema the policy refused with one it accepts lifts the
    /// degraded refusal.
    #[test]
    fn a_remote_server_recovers_when_it_corrects_the_schema_the_policy_refused() {
        let (policy, catalogs, interceptor, _history) =
            tracked_demo(&format!("{DEMO_PERMITS}{DEMO_ADD_FORBID}"));
        assert!(
            interceptor
                .stage_mcp_catalog("demo", root_reply(b"not a tools/list reply"))
                .is_err()
        );
        assert_eq!(
            catalogs.state("demo"),
            Some(crate::ServerDiscovery::Failed(
                DiscoveryFailure::CatalogCapture
            ))
        );
        assert_eq!(
            policy
                .finish_mcp_discovery()
                .expect("completion degrades rather than fataling"),
            vec!["demo".to_string()]
        );

        let renamed = r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"add","inputSchema":{"type":"object",
          "properties":{"x":{"type":"integer"},"y":{"type":"integer"}},"required":["x","y"]}}]}}"#;
        let refused = interceptor
            .stage_mcp_catalog("demo", root_reply(renamed.as_bytes()))
            .expect_err("the forbid reads an argument this schema does not declare");
        assert!(refused.to_string().contains("rejected"), "{refused}");
        assert_eq!(
            catalogs.state("demo"),
            Some(crate::ServerDiscovery::Failed(
                DiscoveryFailure::PolicyStaging
            ))
        );
        let held = refine_add(&policy, 9);
        assert!(
            matches!(
                held,
                Decision::Deny {
                    reason: DenyReason::NoMatch,
                    ..
                }
            ),
            "the degraded refusal still holds the tool: {held:?}"
        );

        interceptor
            .stage_mcp_catalog("demo", root_reply(DEMO_TOOLS.as_bytes()))
            .expect("the corrected list stages");
        assert_eq!(catalogs.state("demo"), Some(crate::ServerDiscovery::Ready));
        interceptor
            .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":2}"#))
            .expect("an add the forbid does not name passes");
        let forbidden = refine_add(&policy, 9);
        assert!(
            matches!(
                forbidden,
                Decision::Deny {
                    reason: DenyReason::Forbidden,
                    ..
                }
            ),
            "the per-tool forbid, not a stale mark, refuses the add it names: {forbidden:?}"
        );
        assert!(
            interceptor
                .intercept(&mcp_call_attempt("demo", "add", r#"{"a":9,"b":2}"#))
                .is_err(),
            "the gateway refuses the add the forbid names"
        );
    }

    /// Staging a catalog declares the per-tool action, so the complete bundle validates, the
    /// authority becomes Ready, and the per-tool `forbid` takes effect.
    #[test]
    fn staging_a_catalog_flips_readiness_and_arms_the_per_tool_rule() {
        let fixture = blocked_interceptor();
        fixture
            .stage_mcp_catalog("demo", root_reply(DEMO_TOOLS.as_bytes()))
            .expect("the demo catalog stages");
        fixture
            .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":2}"#))
            .expect("an add within the limit passes once the authority is Ready");
        assert!(
            fixture
                .intercept(&mcp_call_attempt("demo", "add", r#"{"a":9,"b":2}"#))
                .is_err(),
            "the per-tool forbid is armed once the schema is staged"
        );
    }

    /// A real remote catalog arrives as MCP Streamable-HTTP Server-Sent Events, not raw JSON. The
    /// `data:` payload is unwrapped before generation, so staging an SSE body flips readiness too.
    #[test]
    fn staging_an_sse_framed_catalog_succeeds() {
        let sse = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[\
            {\"name\":\"add\",\"inputSchema\":{\"type\":\"object\",\
            \"properties\":{\"a\":{\"type\":\"integer\"},\"b\":{\"type\":\"integer\"}},\
            \"required\":[\"a\",\"b\"]}}]}}\n\n";
        let fixture = blocked_interceptor();
        fixture
            .stage_mcp_catalog("demo", root_reply(sse.as_bytes()))
            .expect("an SSE-framed catalog stages");
        assert!(
            fixture
                .intercept(&mcp_call_attempt("demo", "add", r#"{"a":9,"b":2}"#))
                .is_err(),
            "the per-tool forbid is armed after staging the SSE catalog"
        );
    }

    /// A plain JSON catalog led by a byte-order mark stages like the same catalog without one.
    #[test]
    fn staging_a_plain_json_catalog_after_a_byte_order_mark_succeeds() {
        for lead in ["\u{feff}", "\u{feff} \n"] {
            let (_policy, catalogs, interceptor, _history) = tracked_demo(DEMO_PERMITS);
            interceptor
                .stage_mcp_catalog("demo", root_reply(format!("{lead}{DEMO_TOOLS}").as_bytes()))
                .expect("a BOM-led JSON catalog stages");
            assert_eq!(catalogs.state("demo"), Some(crate::ServerDiscovery::Ready));
        }
    }

    /// A `tools/list` page carrying a `nextCursor` accumulates but does not stage — the catalog is
    /// incomplete — so the authority stays blocked. The final page, with no cursor, stages the merged
    /// catalog and arms the per-tool rule.
    #[test]
    fn a_paginated_catalog_stages_only_on_the_final_page() {
        // Page one: a `search` tool and a `nextCursor`. Nothing about `add` yet.
        const PAGE_ONE: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[
            {"name":"search","inputSchema":{"type":"object",
              "properties":{"q":{"type":"string"}}}}
        ],"nextCursor":"page-2"}}"#;
        // Page two: the `add` tool and no cursor, so the merged catalog is complete.
        const PAGE_TWO: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[
            {"name":"add","description":"add","inputSchema":{"type":"object",
              "properties":{"a":{"type":"integer"},"b":{"type":"integer"}},"required":["a","b"]}}
        ]}}"#;
        let fixture = blocked_interceptor();

        fixture
            .stage_mcp_catalog("demo", root_reply(PAGE_ONE.as_bytes()))
            .expect("a page with a nextCursor accumulates");
        assert!(
            fixture
                .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":2}"#))
                .is_err(),
            "the authority stays blocked while the catalog is still paginating"
        );

        fixture
            .stage_mcp_catalog("demo", page_reply("page-2", PAGE_TWO.as_bytes()))
            .expect("the final page stages the merged catalog");
        fixture
            .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":2}"#))
            .expect("an in-limit add passes once the merged catalog is Ready");
        assert!(
            fixture
                .intercept(&mcp_call_attempt("demo", "add", r#"{"a":9,"b":2}"#))
                .is_err(),
            "the per-tool forbid is armed after the final page merges add"
        );
    }

    /// An interceptor under `source` that tracks the demo server, so its host is a bootstrap target
    /// while pending.
    fn tracked_interceptor(source: &str) -> InterceptorFixture {
        let (_, _, interceptor, history) = tracked_demo(source);
        InterceptorFixture {
            interceptor,
            _history: history,
        }
    }

    const DEMO_PERMITS: &str = r#"
        permit(principal, action == Box::Action::"http:request", resource)
        when { context.input.host == "mcp-fixture.demo" };
        permit(principal, action == Box::Action::"mcp:call", resource)
        when { context.input.server == "demo" };
    "#;

    /// The demo permits, plus a cap of two `demo::Action::"add"::response` events with `a` of 1.
    fn per_tool_capped_interceptor() -> InterceptorFixture {
        let fixture = tracked_interceptor(&format!(
            r#"{DEMO_PERMITS}
            forbid(principal, action == demo::Action::"add", resource)
            when temporal {{
              exists (n: Long). (
                (count for (t: Timepoint). where (
                  formerly within 3600s (demo::Action::"add"::response{{ input.a: 1 }} && tp(t))
                )) == n
                && n >= 2
              )
            }};"#
        ));
        fixture
            .stage_mcp_catalog("demo", root_reply(DEMO_TOOLS.as_bytes()))
            .expect("the demo catalog stages");
        fixture
    }

    /// A delivered remote tool call records the tool's own `::response` with its input, so a cap on
    /// the tool counts http calls exactly as the same cap on `mcp:call::response` does.
    #[test]
    fn a_remote_tool_call_records_its_own_response_a_per_tool_cap_counts() {
        let fixture = per_tool_capped_interceptor();
        // A call with another `a` records a response the cap's input filter does not match.
        fixture
            .intercept(&mcp_call_attempt("demo", "add", r#"{"a":2,"b":1}"#))
            .expect("a call under the cap is admitted")
            .record_outcome(EgressEffectOutcome::Completed(4))
            .expect("the delivered call records");
        for _ in 0..2 {
            fixture
                .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":1}"#))
                .expect("a call under the cap is admitted")
                .record_outcome(EgressEffectOutcome::Completed(4))
                .expect("the delivered call records");
        }
        assert!(
            fixture
                .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":1}"#))
                .is_err(),
            "two recorded demo::Action::\"add\"::response events with a = 1 fire the cap"
        );
    }

    /// A definite `Failed` delivery records no per-tool `::response`, as it records no
    /// `mcp:call::response`; an indeterminate one records both.
    #[test]
    fn a_remote_tool_call_records_its_own_response_exactly_when_mcp_call_does() {
        let fixture = per_tool_capped_interceptor();
        for _ in 0..2 {
            fixture
                .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":1}"#))
                .expect("a call under the cap is admitted")
                .record_outcome(EgressEffectOutcome::Failed {
                    accepted_bytes: 0,
                    error_kind: std::io::ErrorKind::ConnectionReset,
                })
                .expect("a failed delivery records no response");
        }
        for _ in 0..2 {
            fixture
                .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":1}"#))
                .expect("failed deliveries never counted toward the cap")
                .mark_indeterminate();
        }
        assert!(
            fixture
                .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":1}"#))
                .is_err(),
            "two indeterminate deliveries record the per-tool ::response and fire the cap"
        );
    }

    /// Without a reply observer, a remote tool call records `output.reply` as `indeterminate`,
    /// so a precondition that requires `result` stays unmet.
    #[test]
    fn a_remote_tool_call_never_satisfies_a_result_precondition() {
        let fixture = tracked_interceptor(&format!(
            r#"{DEMO_PERMITS}
            forbid(principal, action == demo::Action::"add", resource)
            when {{ context.input.a == 9 }}
            unless temporal {{
              formerly within 3600s (demo::Action::"add"::response{{ output.reply: "result" }})
            }};"#
        ));
        fixture
            .stage_mcp_catalog("demo", root_reply(DEMO_TOOLS.as_bytes()))
            .expect("the demo catalog stages");
        fixture
            .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":1}"#))
            .expect("an ordinary call is admitted")
            .record_outcome(EgressEffectOutcome::Replied {
                accepted_bytes: 4,
                status: 200,
            })
            .expect("the answered call records");
        assert!(
            fixture
                .intercept(&mcp_call_attempt("demo", "add", r#"{"a":9,"b":1}"#))
                .is_err(),
            "a 200 status does not show that the tool's result arrived"
        );
    }

    /// The demo permits, plus a rule that refuses `add` with `a` of 9 unless an earlier `add`
    /// ended with a `result`.
    fn result_precondition_interceptor() -> InterceptorFixture {
        let fixture = tracked_interceptor(&format!(
            r#"{DEMO_PERMITS}
            forbid(principal, action == demo::Action::"add", resource)
            when {{ context.input.a == 9 }}
            unless temporal {{
              formerly within 3600s (demo::Action::"add"::response{{ output.reply: "result" }})
            }};"#
        ));
        fixture
            .stage_mcp_catalog("demo", root_reply(DEMO_TOOLS.as_bytes()))
            .expect("the demo catalog stages");
        fixture
    }

    /// One remote `add` the way the gateway runs it: the permit hands over its reply observer, the
    /// request outcome records, and the reply reaches the observer once it has streamed.
    fn remote_add(
        fixture: &InterceptorFixture,
        outcome: EgressEffectOutcome,
        reply: Option<&[u8]>,
    ) {
        let mut permit = fixture
            .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":1}"#))
            .expect("an ordinary call is admitted");
        let observer = permit
            .reply_observer(Some("1"))
            .expect("a tool call offers an observer");
        permit
            .record_outcome(outcome)
            .expect("the request outcome records");
        match reply {
            Some(reply) => observer.finished(reply),
            None => observer.abandoned(),
        }
    }

    fn the_guarded_add_is_admitted(fixture: &InterceptorFixture) -> bool {
        fixture
            .intercept(&mcp_call_attempt("demo", "add", r#"{"a":9,"b":1}"#))
            .is_ok()
    }

    const REPLIED: EgressEffectOutcome = EgressEffectOutcome::Replied {
        accepted_bytes: 4,
        status: 200,
    };

    #[test]
    fn a_remote_reply_records_how_the_tool_call_ended() {
        for (reply, satisfied) in [
            (&br#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#[..], true),
            (
                b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[]}}\n\n",
                true,
            ),
            (br#"{"jsonrpc":"2.0","id":1,"result":{"content":[],"isError":true}}"#, false),
            (br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"no"}}"#, false),
            (
                b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n",
                false,
            ),
            // A server asking the client for input has not answered the call.
            (
                br#"{"jsonrpc":"2.0","id":1,"result":{"resultType":"input_required","inputRequests":{"r":{"method":"elicitation/create","params":{}}},"requestState":"s"}}"#,
                false,
            ),
            // A server that compresses its reply anyway: the bytes are not JSON.
            (b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03not json", false),
        ] {
            let fixture = result_precondition_interceptor();
            remote_add(&fixture, REPLIED, Some(reply));
            assert_eq!(
                the_guarded_add_is_admitted(&fixture),
                satisfied,
                "{}",
                String::from_utf8_lossy(reply)
            );
        }
    }

    #[test]
    fn an_abandoned_remote_reply_records_indeterminate_and_still_counts() {
        let fixture = result_precondition_interceptor();
        remote_add(&fixture, REPLIED, None);
        assert!(
            !the_guarded_add_is_admitted(&fixture),
            "abandoned is not a result"
        );

        let capped = per_tool_capped_interceptor();
        for _ in 0..2 {
            let mut permit = capped
                .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":1}"#))
                .expect("a call under the cap is admitted");
            let observer = permit.reply_observer(Some("1")).expect("an observer");
            permit.record_outcome(REPLIED).expect("the outcome records");
            observer.abandoned();
        }
        assert!(
            capped
                .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":1}"#))
                .is_err(),
            "two abandoned replies still count toward the cap"
        );
    }

    #[test]
    fn a_failed_remote_delivery_records_no_tool_response_even_with_an_observer() {
        let capped = per_tool_capped_interceptor();
        for _ in 0..2 {
            let mut permit = capped
                .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":1}"#))
                .expect("a call under the cap is admitted");
            let observer = permit.reply_observer(Some("1")).expect("an observer");
            permit
                .record_outcome(EgressEffectOutcome::Failed {
                    accepted_bytes: 0,
                    error_kind: std::io::ErrorKind::ConnectionReset,
                })
                .expect("a failed delivery records nothing");
            drop(observer);
        }
        assert!(
            capped
                .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":1}"#))
                .is_ok(),
            "failed deliveries are not responses on either leg"
        );
    }

    #[test]
    fn a_reply_observer_dropped_before_a_failed_delivery_records_nothing() {
        let capped = per_tool_capped_interceptor();
        for _ in 0..2 {
            let mut permit = capped
                .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":1}"#))
                .expect("a call under the cap is admitted");
            drop(permit.reply_observer(Some("1")).expect("an observer"));
            permit
                .record_outcome(EgressEffectOutcome::Failed {
                    accepted_bytes: 0,
                    error_kind: std::io::ErrorKind::ConnectionReset,
                })
                .expect("a failed delivery records nothing");
        }
        assert!(
            capped
                .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":1}"#))
                .is_ok(),
            "the tool counts no call that mcp:call did not record"
        );
    }

    #[test]
    fn a_reply_that_ends_before_the_request_outcome_records_once_the_outcome_is_known() {
        let fixture = result_precondition_interceptor();
        let mut permit = fixture
            .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":1}"#))
            .expect("an ordinary call is admitted");
        let observer = permit.reply_observer(Some("1")).expect("an observer");
        observer.finished(br#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#);
        assert!(
            !the_guarded_add_is_admitted(&fixture),
            "nothing records before the outcome"
        );
        permit.record_outcome(REPLIED).expect("the outcome records");
        assert!(
            the_guarded_add_is_admitted(&fixture),
            "the result records with the outcome"
        );
    }

    #[test]
    fn a_long_progress_stream_is_read_once_and_its_reply_ends_the_observer() {
        let progress = "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progress\":1}}\r\n\r\n";
        let reply = "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[]}}\r\n\r\n";
        let mut body = progress
            .repeat(16 * 1024 * 1024 / progress.len())
            .into_bytes();
        let replied_at = body.len() + reply.len();
        body.extend_from_slice(reply.as_bytes());
        body.extend_from_slice(progress.as_bytes());

        let fixture = result_precondition_interceptor();
        let mut permit = fixture
            .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":1}"#))
            .expect("an ordinary call is admitted");
        let mut observer = permit
            .reply_observer(Some("1"))
            .expect("a tool call offers an observer");
        let started = std::time::Instant::now();
        let mut seen = 0;
        let mut completed_at = None;
        while seen < body.len() {
            seen = (seen + 8 * 1024).min(body.len());
            if observer.complete(&body[..seen]) {
                completed_at = Some(seen);
                break;
            }
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "{:?}",
            started.elapsed()
        );
        assert!(
            completed_at.is_some_and(|at| at >= replied_at),
            "the observer finishes at the reply, not before it ({completed_at:?})"
        );
        permit.record_outcome(REPLIED).expect("the outcome records");
        observer.finished(&body[..completed_at.unwrap_or(body.len())]);
        assert!(the_guarded_add_is_admitted(&fixture));
    }

    #[test]
    fn a_long_reply_on_one_line_is_searched_once() {
        let text = "x".repeat(16 * 1024 * 1024 - 1024);
        let body = format!(
            "data: {{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{text}\"}}]}}}}\n\n"
        )
        .into_bytes();
        let fixture = result_precondition_interceptor();
        let mut permit = fixture
            .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":1}"#))
            .expect("an ordinary call is admitted");
        let mut observer = permit
            .reply_observer(Some("1"))
            .expect("a tool call offers an observer");
        let started = std::time::Instant::now();
        let mut seen = 0;
        let mut completed = false;
        while seen < body.len() && !completed {
            seen = (seen + 8 * 1024).min(body.len());
            completed = observer.complete(&body[..seen]);
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "{:?}",
            started.elapsed()
        );
        assert!(completed, "the reply ends the observer");
        permit.record_outcome(REPLIED).expect("the outcome records");
        observer.finished(&body);
        assert!(the_guarded_add_is_admitted(&fixture));
    }

    #[test]
    fn a_reply_that_spells_the_request_id_another_way_is_still_its_reply() {
        let fixture = result_precondition_interceptor();
        let mut permit = fixture
            .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":1}"#))
            .expect("an ordinary call is admitted");
        let observer = permit
            .reply_observer(Some("1.0"))
            .expect("a tool call offers an observer");
        permit.record_outcome(REPLIED).expect("the outcome records");
        observer.finished(br#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#);
        assert!(the_guarded_add_is_admitted(&fixture));
    }

    #[test]
    fn distinct_large_integer_ids_stay_distinct() {
        let id = |text: &str| serde_json::from_str::<serde_json::Value>(text).unwrap();
        assert!(!same_id(&id("9007199254740993"), &id("9007199254740992")));
        assert!(!same_id(
            &id("18446744073709551615"),
            &id("18446744073709551614")
        ));
        assert!(same_id(&id("9007199254740993"), &id("9007199254740993")));
        assert!(same_id(&id("1"), &id("1.0")));
        assert!(same_id(&id("\"a\""), &id("\"a\"")));
        assert!(!same_id(&id("1"), &id("\"1\"")));
    }

    #[test]
    fn a_stream_that_ends_without_a_blank_line_still_reads_its_last_event() {
        let fixture = result_precondition_interceptor();
        remote_add(
            &fixture,
            REPLIED,
            Some(b"data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[]}}"),
        );
        assert!(the_guarded_add_is_admitted(&fixture));
    }

    #[test]
    fn a_remote_reply_is_matched_to_its_request_by_id() {
        for (body, satisfied) in [
            (
                &b"data: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[]}}\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[],\"isError\":true}}\n\n"[..],
                false,
            ),
            (
                b"data: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[],\"isError\":true}}\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[]}}\n\n",
                true,
            ),
        ] {
            let fixture = result_precondition_interceptor();
            remote_add(&fixture, REPLIED, Some(body));
            assert_eq!(
                the_guarded_add_is_admitted(&fixture),
                satisfied,
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }

    #[test]
    fn an_observer_is_complete_only_once_its_own_reply_arrives() {
        let fixture = result_precondition_interceptor();
        let mut permit = fixture
            .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":1}"#))
            .expect("an ordinary call is admitted");
        let mut observer = permit.reply_observer(Some("1")).expect("an observer");
        let other = b"data: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[]}}\n\n";
        assert!(
            !observer.complete(other),
            "another call's reply is not this one"
        );
        let mine = [
            &other[..],
            b"data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n",
        ]
        .concat();
        assert!(observer.complete(&mine));
        drop(observer);
        permit.record_outcome(REPLIED).expect("the outcome records");
    }

    #[test]
    fn a_compressed_remote_reply_records_indeterminate_and_still_counts() {
        let gzip = [0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef, 0xff, 0x00];
        let fixture = result_precondition_interceptor();
        remote_add(&fixture, REPLIED, Some(&gzip));
        assert!(
            !the_guarded_add_is_admitted(&fixture),
            "a reply Box cannot read is not a result"
        );
        let capped = per_tool_capped_interceptor();
        for _ in 0..2 {
            let mut permit = capped
                .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":1}"#))
                .expect("a call under the cap is admitted");
            let observer = permit.reply_observer(Some("1")).expect("an observer");
            permit.record_outcome(REPLIED).expect("the outcome records");
            observer.finished(&gzip);
        }
        assert!(
            capped
                .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":1}"#))
                .is_err(),
            "unreadable replies still count toward the cap"
        );
    }

    fn refusal(fixture: &InterceptorFixture, attempt: &EgressEffectAttempt<'_>) -> String {
        match fixture.intercept(attempt) {
            Ok(_) => panic!("the call must be refused"),
            Err(error) => error.to_string(),
        }
    }

    #[test]
    fn a_tool_call_before_any_accepted_catalog_is_refused() {
        let fixture = tracked_interceptor(DEMO_PERMITS);
        let reason = refusal(
            &fixture,
            &mcp_call_attempt("demo", "add", r#"{"a":1,"b":2}"#),
        );
        assert!(
            reason.contains("the MCP tool catalog is not accepted"),
            "{reason}"
        );
    }

    #[test]
    fn a_tool_the_catalog_does_not_list_is_refused() {
        let fixture = tracked_interceptor(DEMO_PERMITS);
        fixture
            .stage_mcp_catalog("demo", root_reply(DEMO_TOOLS.as_bytes()))
            .expect("the demo catalog stages");
        fixture
            .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":2}"#))
            .expect("a listed tool passes");
        let reason = refusal(&fixture, &mcp_call_attempt("demo", "hidden", "{}"));
        assert!(
            reason.contains("the tool is not in the accepted MCP catalog"),
            "{reason}"
        );
    }

    #[test]
    fn a_respelled_tool_name_is_refused() {
        let fixture = tracked_interceptor(DEMO_PERMITS);
        fixture
            .stage_mcp_catalog("demo", root_reply(DEMO_TOOLS.as_bytes()))
            .expect("the demo catalog stages");
        for spelling in ["add ", "add\t", "add\n", "add\u{200b}", "Add", " add"] {
            let reason = refusal(
                &fixture,
                &mcp_call_attempt("demo", spelling, r#"{"a":9,"b":2}"#),
            );
            assert!(
                reason.contains("the tool is not in the accepted MCP catalog"),
                "{spelling:?}: {reason}"
            );
        }
    }

    #[test]
    fn a_respelled_tool_name_cannot_escape_a_per_tool_forbid() {
        let fixture = blocked_interceptor();
        fixture
            .stage_mcp_catalog("demo", root_reply(DEMO_TOOLS.as_bytes()))
            .expect("the demo catalog stages");
        assert!(
            fixture
                .intercept(&mcp_call_attempt("demo", "add ", r#"{"a":9,"b":2}"#))
                .is_err(),
            "a trailing space must not reach the coarse allow past the per-tool forbid"
        );
    }

    #[test]
    fn a_respelled_tool_name_cannot_escape_a_tool_name_forbid() {
        let source = format!(
            r#"{DEMO_PERMITS}
            forbid(principal, action == Box::Action::"mcp:call", resource)
            when {{ context.input has tool && context.input.tool == "add" }};"#
        );
        let fixture = tracked_interceptor(&source);
        fixture
            .stage_mcp_catalog("demo", root_reply(DEMO_TOOLS.as_bytes()))
            .expect("the demo catalog stages");
        assert!(
            fixture
                .intercept(&mcp_call_attempt("demo", "add ", r#"{"a":1,"b":2}"#))
                .is_err(),
            "a trailing space must not miss a forbid on the tool name"
        );
    }

    #[test]
    fn a_fresh_tools_list_replaces_the_accepted_names() {
        const ECHO_ONLY: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[
            {"name":"echo","inputSchema":{"type":"object",
              "properties":{"text":{"type":"string"}}}}
        ]}}"#;
        let fixture = tracked_interceptor(DEMO_PERMITS);
        fixture
            .stage_mcp_catalog("demo", root_reply(DEMO_TOOLS.as_bytes()))
            .expect("the demo catalog stages");
        fixture
            .stage_mcp_catalog("demo", root_reply(ECHO_ONLY.as_bytes()))
            .expect("the fresh catalog stages");
        fixture
            .intercept(&mcp_call_attempt("demo", "echo", r#"{"text":"x"}"#))
            .expect("a tool of the fresh list passes");
        assert!(
            fixture
                .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":2}"#))
                .is_err(),
            "a tool only the earlier list named is refused"
        );
    }

    #[test]
    fn a_failed_catalog_withdraws_the_accepted_names() {
        let fixture = tracked_interceptor(DEMO_PERMITS);
        fixture
            .stage_mcp_catalog("demo", root_reply(DEMO_TOOLS.as_bytes()))
            .expect("the demo catalog stages");
        assert!(
            fixture
                .stage_mcp_catalog(
                    "demo",
                    root_reply(br#"{"jsonrpc":"2.0","id":1,"result":{"tools":"not a list"}}"#)
                )
                .is_err()
        );
        let reason = refusal(
            &fixture,
            &mcp_call_attempt("demo", "add", r#"{"a":1,"b":2}"#),
        );
        assert!(
            reason.contains("the MCP tool catalog is not accepted"),
            "{reason}"
        );
    }

    #[test]
    fn an_untracked_server_is_not_held_to_a_catalog() {
        let fixture = interceptor(DEMO_PERMITS);
        fixture
            .intercept(&mcp_call_attempt("demo", "add", r#"{"a":1,"b":2}"#))
            .expect("a server the box does not track has no catalog to match");
    }

    #[test]
    fn tools_list_json_unwraps_plain_json_and_sse() {
        let body = r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}"#;
        let expected = serde_json::from_str::<serde_json::Value>(body).unwrap();
        assert_eq!(tools_list_json(body, "1"), Some(expected.clone()));
        let sse = format!("event: message\ndata: {body}\n\n");
        assert_eq!(tools_list_json(&sse, "1"), Some(expected));
        assert!(tools_list_json("event: ping\ndata: {}\n\n", "1").is_none());
    }

    #[test]
    fn a_catalog_reply_must_match_the_request_and_be_a_response() {
        let body = serde_json::json!({"jsonrpc":"2.0","id":1,"result":{"tools":[]}});
        for field in ["method", "error"] {
            let mut invalid = body.clone();
            invalid[field] = serde_json::Value::Null;
            assert!(tools_list_json(&invalid.to_string(), "1").is_none());
        }
        assert!(tools_list_json(&body.to_string(), "2").is_none());
        assert!(tools_list_json(&body.to_string(), "\"1\"").is_none());
        let mut invalid = body.clone();
        invalid["jsonrpc"] = serde_json::json!("1.0");
        assert!(tools_list_json(&invalid.to_string(), "1").is_none());
        let unrelated = serde_json::json!({"jsonrpc":"2.0","id":2,"result":{"tools":[]}});
        let events = format!("data: {unrelated}\n\ndata: {body}\n\n");
        assert_eq!(tools_list_json(&events, "1"), Some(body.clone()));
        let duplicate = format!("data: {body}\n\ndata: {body}\n\n");
        assert!(tools_list_json(&duplicate, "1").is_none());
        let error = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"failed"}}"#;
        let conflict = format!("data: {error}\n\ndata: {body}\n\n");
        assert!(tools_list_json(&conflict, "1").is_none());
        let repeated_id = r#"{"jsonrpc":"2.0","id":2,"id":1,"result":{"tools":[]}}"#;
        assert!(tools_list_json(repeated_id, "1").is_none());
    }

    #[test]
    fn a_ready_no_match_is_not_bootstrapped() {
        let fixture = interceptor(
            r#"permit(principal, action == Box::Action::"net:connect", resource)
               when { context.input.port == 443 };"#,
        );
        assert!(
            fixture
                .intercept(&mcp_list_attempt("demo", "tools/list"))
                .is_err(),
            "a tools/list on a Ready authority with no matching permit is denied"
        );
    }

    fn resolve_attempt(host: &'static str) -> EgressEffectAttempt<'static> {
        EgressEffectAttempt::Resolve { host, port: 443 }
    }

    /// A host forbid refuses the name before it is resolved, so no DNS query is made for it.
    #[test]
    fn a_host_forbid_refuses_resolution() {
        let fixture = interceptor(
            r#"permit(principal, action == Box::Action::"net:connect", resource);
               forbid(principal, action == Box::Action::"net:connect", resource)
               when { context.input.host == "exfil.attacker.test" };"#,
        );
        assert!(
            fixture
                .intercept(&resolve_attempt("exfil.attacker.test"))
                .is_err()
        );
        assert!(
            fixture
                .intercept(&resolve_attempt("api.github.com"))
                .is_ok()
        );
    }

    /// With no `net:connect` permit, every name is refused before it is resolved.
    #[test]
    fn default_deny_refuses_resolution() {
        let fixture =
            interceptor(r#"permit(principal, action == Box::Action::"http:request", resource);"#);
        assert!(
            fixture
                .intercept(&resolve_attempt("api.github.com"))
                .is_err()
        );
    }

    /// An address rule does not decide resolution, because no address exists yet; it decides the
    /// per-address `Connect` that follows.
    #[test]
    fn an_address_forbid_decides_the_connect_not_the_resolution() {
        let fixture = interceptor(
            r#"permit(principal, action == Box::Action::"net:connect", resource);
               forbid(principal, action == Box::Action::"net:connect", resource)
               when { context.input has ip4 && context.input.ip4 like "10.*" };"#,
        );
        assert!(
            fixture
                .intercept(&resolve_attempt("api.github.com"))
                .is_ok()
        );
        assert!(
            fixture
                .intercept(&connect_attempt("10.1.2.3:443".parse().unwrap()))
                .is_err()
        );
    }

    /// A permitted name that fails to resolve records its connect as a `response` against the host
    /// decision's request, with the host and port, no address, and `output.connected` false, so a
    /// rule reads it as a connect that did not open.
    #[test]
    fn a_failed_resolution_records_a_connect_response_with_no_address() {
        use crate::adapters::correlation_tests::{assert_pair, events};
        let fixture =
            interceptor(r#"permit(principal, action == Box::Action::"net:connect", resource);"#);
        let path = fixture._history.path().join("dogwood.redb");
        fixture
            .intercept(&resolve_attempt("api.github.com"))
            .expect("the host is permitted")
            .record_outcome(EgressEffectOutcome::ConnectFailed(io::ErrorKind::NotFound))
            .expect("the failed lookup records");
        drop(fixture.interceptor);
        let events = events(&path);
        assert_eq!(
            events.len(),
            2,
            "the host request and its response: {events:?}"
        );
        assert_pair(&events[0], &events[1]);
        assert_eq!(events[1].action(), "net:connect");
        assert_eq!(events[1].kind(), "response");
        assert_eq!(
            events[1].field_path(&["output".to_string(), "connected".to_string()]),
            Some(&dogwood_language::Value::Bool(false)),
            "no socket opened"
        );
        let field = |name: &str| events[1].field_path(&["input".to_string(), name.to_string()]);
        assert_eq!(
            field("host"),
            Some(&dogwood_language::Value::String(
                "api.github.com".to_string()
            ))
        );
        assert_eq!(field("port"), Some(&dogwood_language::Value::Int(443)));
        assert_eq!(field("ip4"), None, "no address was resolved");
        assert_eq!(field("ip6"), None, "no address was resolved");
    }

    /// A history rule on a connect that did not open sees a failed lookup.
    #[test]
    fn a_rule_on_a_failed_connect_sees_a_failed_lookup() {
        let fixture = interceptor(
            r#"permit(principal, action == Box::Action::"net:connect", resource);
               forbid(principal, action == Box::Action::"net:connect", resource)
               when { context.input.port == 9443 }
               when temporal {
                   formerly within 3600s (
                       Box::Action::"net:connect"::response{
                           input.host: "api.github.com", output.connected: false
                       }
                   )
               };"#,
        );
        let probe = EgressEffectAttempt::Resolve {
            host: "api.github.com",
            port: 9443,
        };
        assert!(
            fixture.intercept(&probe).is_ok(),
            "no connect has failed yet"
        );
        fixture
            .intercept(&resolve_attempt("api.github.com"))
            .expect("the host is permitted")
            .record_outcome(EgressEffectOutcome::ConnectFailed(io::ErrorKind::NotFound))
            .expect("the failed lookup records");
        assert!(
            fixture.intercept(&probe).is_err(),
            "the failed lookup is a connect that did not open, which the rule reads"
        );
    }

    /// A host decision records only a failed lookup: the address's own connect records the open
    /// socket, so any other outcome on the host decision adds no event.
    #[test]
    fn a_resolution_records_no_outcome_but_a_failed_lookup() {
        use crate::adapters::correlation_tests::events;
        let fixture =
            interceptor(r#"permit(principal, action == Box::Action::"net:connect", resource);"#);
        let path = fixture._history.path().join("dogwood.redb");
        fixture
            .intercept(&resolve_attempt("api.github.com"))
            .expect("the host is permitted")
            .record_outcome(EgressEffectOutcome::Connected(
                "203.0.113.7:443".parse().unwrap(),
            ))
            .expect("the outcome is accepted");
        drop(fixture.interceptor);
        let events = events(&path);
        assert_eq!(events.len(), 1, "only the host request: {events:?}");
        assert_eq!(events[0].kind(), "request");
    }

    fn connect_attempt(address: SocketAddr) -> EgressEffectAttempt<'static> {
        EgressEffectAttempt::Connect {
            host: "api.github.com",
            port: 443,
            address,
            http_visibility: true,
        }
    }

    /// Every attempt the gateway raises reaches the adapter, and the response phase is
    /// admitted without a rule naming it — there is no response action to name.
    #[test]
    fn effect_interceptor_maps_every_attempt() {
        let interceptor = interceptor(
            r#"
            permit(principal, action == Box::Action::"net:connect", resource)
            when {
                context.input.host == "api.github.com" &&
                context.input.port == 443
            };
            permit(principal, action == Box::Action::"http:request", resource)
            when {
                context.input.host == "api.github.com" &&
                context.input.port == 443 &&
                context.input.method == "POST" &&
                context.input.path == "/v1/messages" &&
                context.input.body_bytes == 42 &&
                context.input.intercepted
            };
"#,
        );
        let peer: SocketAddr = "192.0.2.1:443".parse().unwrap();
        interceptor
            .intercept(&connect_attempt(peer))
            .expect("connect is allowed")
            .record_outcome(EgressEffectOutcome::Connected(peer))
            .expect("local outcome recording succeeds");
        interceptor
            .intercept(&EgressEffectAttempt::HttpRequest {
                host: "api.github.com",
                port: 443,
                method: "POST",
                path: "/v1/messages",
                body_bytes: 42,
                body: egress_gateway::RequestContent::Held(b""),
                intercepted: true,
                mcp_source: None,
                websocket: false,
                mcp: None,
            })
            .expect("request is allowed")
            .record_outcome(EgressEffectOutcome::Completed(100))
            .expect("local outcome recording succeeds");
        interceptor
            .intercept(&EgressEffectAttempt::ResponseRelease {
                host: "api.github.com",
                port: 443,
                method: "POST",
                path: "/v1/messages",
                status: 201,
            })
            .expect("response release is allowed")
            .record_outcome(EgressEffectOutcome::Completed(120))
            .expect("local outcome recording succeeds");
    }

    /// The request is decided; the release of a reply is not, and the reply is recorded once, on
    /// the request permit, as `output.status`.
    #[test]
    fn the_request_is_decided_and_the_reply_is_recorded_once() {
        let request = EgressEffectAttempt::HttpRequest {
            host: "api.github.com",
            port: 443,
            method: "GET",
            path: "/",
            body_bytes: 0,
            body: egress_gateway::RequestContent::Held(b""),
            intercepted: true,
            mcp_source: None,
            websocket: false,
            mcp: None,
        };
        let response = EgressEffectAttempt::ResponseRelease {
            host: "api.github.com",
            port: 443,
            method: "GET",
            path: "/",
            status: 200,
        };

        // A cap of two `::response` records within the window. One exchange must leave it unfired.
        let request_only = interceptor(
            r#"permit(principal, action == Box::Action::"http:request", resource)
               when { context.input.host == "api.github.com" };
               forbid(principal, action == Box::Action::"http:request", resource)
               when temporal {
                 exists (n: Long). (
                   (count for (t: Timepoint). where (
                     formerly within 3600s (
                       Box::Action::"http:request"::response{ input.host: "api.github.com" } && tp(t)
                     )
                   )) == n
                   && n >= 2
                 )
               };"#,
        );
        request_only
            .intercept(&request)
            .expect("http:request allows the request")
            .record_outcome(EgressEffectOutcome::Replied {
                accepted_bytes: 10,
                status: 200,
            })
            .expect("the reply records");
        request_only
            .intercept(&response)
            .expect("the release takes no decision, so it is admitted")
            .record_outcome(EgressEffectOutcome::Completed(64))
            .expect("the release records nothing");
        request_only
            .intercept(&request)
            .expect("one exchange is one ::response, so a cap of two does not fire")
            .record_outcome(EgressEffectOutcome::Replied {
                accepted_bytes: 10,
                status: 200,
            })
            .expect("the reply records");
        assert!(
            request_only.intercept(&request).is_err(),
            "two exchanges are two ::response records, so the cap fires on the third request"
        );

        let nothing =
            interceptor(r#"permit(principal, action == Box::Action::"net:connect", resource);"#);
        let denied = match nothing.intercept(&request) {
            Ok(_) => panic!("an unpermitted request must be refused"),
            Err(error) => error,
        };
        assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);
        nothing
            .intercept(&response)
            .expect("the release is admitted whatever policy says")
            .mark_indeterminate();
    }

    /// The forbid a reply status arms: three 500s within the window refuse the fourth request,
    /// and 200s never do.
    fn three_replies_then_a_fourth_request(status: u16) -> bool {
        let fixture = interceptor(
            r#"permit(principal, action == Box::Action::"http:request", resource)
               when { context.input.host == "api.github.com" };
               forbid(principal, action == Box::Action::"http:request", resource)
               when temporal {
                 exists (n: Long). (
                   (count for (t: Timepoint). where (
                     formerly within 3600s (
                       Box::Action::"http:request"::response{ input.host: "api.github.com", output.status: 500 } && tp(t)
                     )
                   )) == n
                   && n >= 3
                 )
               };"#,
        );
        let request = EgressEffectAttempt::HttpRequest {
            host: "api.github.com",
            port: 443,
            method: "GET",
            path: "/",
            body_bytes: 0,
            body: egress_gateway::RequestContent::Held(b""),
            intercepted: true,
            mcp_source: None,
            websocket: false,
            mcp: None,
        };
        for _ in 0..3 {
            fixture
                .intercept(&request)
                .expect("a request under the cap is admitted")
                .record_outcome(EgressEffectOutcome::Replied {
                    accepted_bytes: 10,
                    status,
                })
                .expect("the reply records");
        }
        fixture.intercept(&request).is_ok()
    }

    #[test]
    fn three_server_errors_refuse_the_fourth_request() {
        assert!(
            !three_replies_then_a_fourth_request(500),
            "three 500 replies must arm the forbid"
        );
    }

    #[test]
    fn three_successes_admit_the_fourth_request() {
        assert!(
            three_replies_then_a_fourth_request(200),
            "200 replies must not match a rule on output.status: 500"
        );
    }

    /// A request that got no reply still records its one `::response`, with no `output`, so an
    /// outbound count still sees it and a rule on `output.status` does not match it.
    #[test]
    fn a_request_with_no_reply_records_a_response_without_a_status() {
        let count_all = r#"permit(principal, action == Box::Action::"http:request", resource)
               when { context.input.host == "api.github.com" };
               forbid(principal, action == Box::Action::"http:request", resource)
               when temporal {
                 exists (n: Long). (
                   (count for (t: Timepoint). where (
                     formerly within 3600s (
                       Box::Action::"http:request"::response{ input.host: "api.github.com" } && tp(t)
                     )
                   )) == n
                   && n >= 1
                 )
               };"#;
        let count_errors = r#"permit(principal, action == Box::Action::"http:request", resource)
               when { context.input.host == "api.github.com" };
               forbid(principal, action == Box::Action::"http:request", resource)
               when temporal {
                 exists (n: Long). (
                   (count for (t: Timepoint). where (
                     formerly within 3600s (
                       Box::Action::"http:request"::response{ input.host: "api.github.com", output.status: 500 } && tp(t)
                     )
                   )) == n
                   && n >= 1
                 )
               };"#;
        let request = EgressEffectAttempt::HttpRequest {
            host: "api.github.com",
            port: 443,
            method: "GET",
            path: "/",
            body_bytes: 0,
            body: egress_gateway::RequestContent::Held(b""),
            intercepted: true,
            mcp_source: None,
            websocket: false,
            mcp: None,
        };
        for (source, admitted_after) in [(count_all, false), (count_errors, true)] {
            let fixture = interceptor(source);
            fixture
                .intercept(&request)
                .expect("the first request is admitted")
                .record_outcome(EgressEffectOutcome::Completed(10))
                .expect("a delivery with no reply records");
            assert_eq!(
                fixture.intercept(&request).is_ok(),
                admitted_after,
                "a reply-less exchange is one ::response with no output"
            );
        }
    }

    /// A clause per family refuses the pinned address and leaves every other address to the
    /// permit. One `ip4` clause covers every IPv6 encoding that carries the address.
    #[test]
    fn an_address_forbid_refuses_only_its_addresses() {
        let fixture = interceptor(
            r#"permit(principal, action == Box::Action::"net:connect", resource);
               forbid(principal, action == Box::Action::"net:connect", resource)
               when { (context.input has ip4 && context.input.ip4 like "169.254.*")
                      || (context.input has ip6 && context.input.ip6 == "fd00:ec2::254") };"#,
        );
        for refused in [
            "169.254.169.254:80",
            "169.254.170.2:80",
            "[fd00:ec2::254]:80",
            "[::ffff:169.254.169.254]:80",
            "[2002:a9fe:a9fe::]:80",
            "[64:ff9b::a9fe:a9fe]:80",
            "[::ffff:0:a9fe:a9fe]:80",
        ] {
            assert!(
                fixture
                    .intercept(&connect_attempt(refused.parse().unwrap()))
                    .is_err(),
                "{refused} is refused"
            );
        }
        for admitted in [
            "93.184.216.34:443",
            "169.253.0.1:80",
            "[fd00:ec2::253]:80",
            "[2606:2800:220:1::1]:443",
        ] {
            fixture
                .intercept(&connect_attempt(admitted.parse().unwrap()))
                .unwrap_or_else(|error| panic!("{admitted} is admitted: {error}"));
        }
    }

    /// An `ip6` clause refuses the translator prefix itself, which no `ip4` clause can state: the
    /// wrapped address is reachable under a different IPv6 prefix.
    #[test]
    fn a_translator_prefix_forbid_refuses_the_wire_form_and_not_the_address_it_carries() {
        let fixture = interceptor(
            r#"permit(principal, action == Box::Action::"net:connect", resource);
               @id("no_nat64_translator")
               forbid(principal, action == Box::Action::"net:connect", resource)
               when { context.input has ip6 && context.input.ip6 like "64:ff9b::*" };"#,
        );
        for refused in ["[64:ff9b::5db8:d822]:443", "[64:ff9b::a9fe:a9fe]:80"] {
            assert!(
                fixture
                    .intercept(&connect_attempt(refused.parse().unwrap()))
                    .is_err(),
                "{refused} routes through the translator"
            );
        }
        for admitted in ["93.184.216.34:443", "[2002:5db8:d822::]:443"] {
            fixture
                .intercept(&connect_attempt(admitted.parse().unwrap()))
                .unwrap_or_else(|error| panic!("{admitted} is admitted: {error}"));
        }
    }

    /// `ip4` is a string, so the Cedar `ipaddr` form fails when the policy loads.
    #[test]
    fn an_ipaddr_rule_is_refused_when_the_policy_loads() {
        let history = tempfile::tempdir().expect("history directory");
        let Err(refusal) = PolicyEngine::open(
            vec![Policy {
                origin: PathBuf::from("adapter-test.cedar"),
                text: r#"forbid(principal, action == Box::Action::"net:connect", resource)
                    when { context.input has ip4 && context.input.ip4.isInRange(ip("10.0.0.0/8")) };"#
                    .to_string(),
            }],
            &history.path().join("dogwood.redb"),
        ) else {
            panic!("an ipaddr comparison does not load");
        };
        let refusal = refusal.to_string();
        assert!(
            refusal.contains("expected ipaddr but saw String"),
            "{refusal}"
        );
    }

    /// The request leg projects `port` and `body_bytes` into its decision. No rule runs on the
    /// release of a reply, so a reply's `port` or `body_bytes` is not read;
    /// `the_request_is_decided_and_the_reply_is_recorded_once` pins the admission, and
    /// `tests/temporal_egress_budget.rs::a_reply_adds_nothing_to_an_outbound_budget` the history.
    #[test]
    fn the_request_leg_projects_port_and_body_bytes() {
        let interceptor = interceptor(
            r#"
            permit(principal, action == Box::Action::"http:request", resource)
            when {
                context.input.host == "api.github.com" &&
                context.input.port == 443 &&
                context.input.body_bytes == 42
            };
            "#,
        );

        let request = |port, body_bytes| EgressEffectAttempt::HttpRequest {
            host: "api.github.com",
            port,
            method: "POST",
            path: "/v1/messages",
            body_bytes,
            body: egress_gateway::RequestContent::Held(b""),
            intercepted: true,
            mcp_source: None,
            websocket: false,
            mcp: None,
        };

        interceptor
            .intercept(&request(443, 42))
            .expect("matching request metadata is allowed")
            .mark_indeterminate();
        assert!(interceptor.intercept(&request(8443, 42)).is_err());
        assert!(interceptor.intercept(&request(443, 43)).is_err());
    }

    /// A rule keyed on `context.input.intercepted` distinguishes a TLS-terminated request from a
    /// plain-HTTP one. The transport is threaded through the attempt, so a TLS route reports
    /// `intercepted == true` and a plain-HTTP route `false`. Before that, the adapter hardcoded
    /// `true`, and a "TLS-only" rule silently admitted plaintext.
    #[test]
    fn the_request_leg_projects_the_intercepted_transport() {
        let interceptor = interceptor(
            r#"
            permit(principal, action == Box::Action::"http:request", resource)
            when { context.input.intercepted };
            "#,
        );

        let request = |intercepted| EgressEffectAttempt::HttpRequest {
            host: "api.github.com",
            port: 443,
            method: "POST",
            path: "/v1/messages",
            body_bytes: 0,
            body: egress_gateway::RequestContent::Held(b""),
            intercepted,
            mcp_source: None,
            websocket: false,
            mcp: None,
        };

        // TLS-terminated (intercepted == true) satisfies the rule.
        interceptor
            .intercept(&request(true))
            .expect("a TLS-intercepted request satisfies an intercepted rule")
            .mark_indeterminate();
        // Plain HTTP (intercepted == false) is refused by the same TLS-only rule.
        assert!(
            interceptor.intercept(&request(false)).is_err(),
            "a plain-HTTP request must not satisfy a rule that requires intercepted"
        );
    }

    /// A `http:request::response` reports the transport the exchange really used. A plain-HTTP
    /// exchange records `intercepted: false`, and a TLS-intercepted exchange records `true`.
    #[test]
    fn the_response_leg_reports_the_real_transport() {
        // One `::response` with `input.intercepted: true` arms the forbid. A plain-HTTP
        // exchange must leave it unarmed; a TLS-intercepted exchange must arm it.
        let tls_only_history = || {
            interceptor(
                r#"permit(principal, action == Box::Action::"http:request", resource);
                   forbid(principal, action == Box::Action::"http:request", resource)
                   when temporal {
                     formerly within 3600s (
                       Box::Action::"http:request"::response{ input.intercepted: true }
                     )
                   };"#,
            )
        };
        let request = |intercepted| EgressEffectAttempt::HttpRequest {
            host: "api.github.com",
            port: 443,
            method: "POST",
            path: "/v1/messages",
            body_bytes: 0,
            body: egress_gateway::RequestContent::Held(b""),
            intercepted,
            mcp_source: None,
            websocket: false,
            mcp: None,
        };
        let exchange = |fixture: &InterceptorFixture, intercepted| {
            fixture
                .intercept(&request(intercepted))
                .expect("the permit admits the request")
                .record_outcome(EgressEffectOutcome::Replied {
                    accepted_bytes: 10,
                    status: 200,
                })
                .expect("the reply records");
        };

        let plain = tls_only_history();
        exchange(&plain, false);
        plain
            .intercept(&request(false))
            .expect("a plain-HTTP response records intercepted: false, so the forbid stays unarmed")
            .mark_indeterminate();

        let tls = tls_only_history();
        exchange(&tls, true);
        assert!(
            tls.intercept(&request(true)).is_err(),
            "a TLS-intercepted response records intercepted: true, which arms the forbid"
        );
    }
    fn source_call(
        source: McpSource<'static>,
        arguments: &'static str,
    ) -> EgressEffectAttempt<'static> {
        let mut call = mcp_call_attempt("demo", "echo", arguments);
        if let EgressEffectAttempt::HttpRequest { mcp_source, .. } = &mut call {
            *mcp_source = Some(source);
        }
        call
    }

    fn source_catalog(kind: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "jsonrpc":"2.0", "id":1, "result":{"tools":[{
                "name":"echo", "inputSchema":{"type":"object",
                "properties":{"value":{"type":kind}}, "required":["value"]}
            }]}
        }))
        .unwrap()
    }

    fn stage_source(
        fixture: &InterceptorFixture,
        source: McpSource<'_>,
        body: &[u8],
    ) -> io::Result<()> {
        fixture.stage_mcp_catalog(
            "demo",
            McpListReply {
                endpoint: source.endpoint,
                session: source.session,
                request_id: "1",
                cursor: None,
                body,
            },
        )
    }

    #[test]
    fn remote_list_hint_applies_only_when_the_current_session_needs_discovery() {
        let policy = format!(
            r#"{DEMO_PERMITS}
            forbid(principal, action == demo::Action::"echo", resource)
            when {{ context.input has value && context.input.value == "blocked" }};"#
        );
        let fixture = tracked_interceptor(&policy);
        let session = |id| McpSource {
            endpoint: [1; 32],
            session: Some(id),
        };
        let refusal = |call: &EgressEffectAttempt<'_>| {
            let error = fixture.intercept(call).err().expect("Box refused the call");
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            error.to_string()
        };
        let catalog = source_catalog("string");
        stage_source(&fixture, session("first"), &catalog).unwrap();
        let call = source_call(session("second"), r#"{"value":"hello"}"#);
        let missing = refusal(&call);
        let hint = "Refresh the tool list";
        for required in [
            hint,
            "tools/list",
            "same address",
            "current session ID if present",
            "every page",
            "Retry once only if the tool still accepts these inputs",
        ] {
            assert!(missing.contains(required), "{missing}");
        }

        stage_source(&fixture, session("second"), &catalog).unwrap();
        fixture
            .intercept(&call)
            .expect("the same call succeeds after listing")
            .mark_indeterminate();
        let forbidden = refusal(&source_call(session("second"), r#"{"value":"blocked"}"#));
        assert!(
            forbidden.contains("per-tool gate") && !forbidden.contains(hint),
            "{forbidden}"
        );

        let mut unlisted_call = mcp_call_attempt("demo", "add", r#"{"a":1,"b":2}"#);
        if let EgressEffectAttempt::HttpRequest { mcp_source, .. } = &mut unlisted_call {
            *mcp_source = Some(session("second"));
        }
        let unlisted = refusal(&unlisted_call);
        assert!(
            unlisted.contains("not in the accepted MCP catalog") && !unlisted.contains(hint),
            "{unlisted}"
        );
    }

    #[test]
    fn remote_catalog_cache_reuses_slots_and_requires_evicted_sources_to_list_again() {
        let fixture = tracked_interceptor(DEMO_PERMITS);
        let catalog = source_catalog("string");
        let source = |number| McpSource {
            endpoint: [number; 32],
            session: Some("session"),
        };
        for number in 0..64 {
            stage_source(&fixture, source(number), &catalog).unwrap();
            fixture
                .intercept(&source_call(source(number), r#"{"value":"hello"}"#))
                .unwrap()
                .record_outcome(EgressEffectOutcome::Completed(4))
                .unwrap();
        }
        fixture
            .intercept(&source_call(source(0), r#"{"value":"hello"}"#))
            .expect("using the oldest source keeps it in the cache")
            .record_outcome(EgressEffectOutcome::Completed(4))
            .unwrap();
        stage_source(&fixture, source(64), &catalog)
            .expect("a new source can replace the least recently used catalog");
        assert!(
            fixture
                .intercept(&source_call(source(1), r#"{"value":"hello"}"#))
                .is_err(),
            "an evicted source cannot borrow a retained source's catalog"
        );
        for number in [0, 64] {
            fixture
                .intercept(&source_call(source(number), r#"{"value":"hello"}"#))
                .expect("the recently used and newly discovered sources remain usable")
                .record_outcome(EgressEffectOutcome::Completed(4))
                .unwrap();
        }
        stage_source(&fixture, source(1), &catalog).unwrap();
        fixture
            .intercept(&source_call(source(1), r#"{"value":"hello"}"#))
            .expect("an evicted source recovers by listing its tools again")
            .record_outcome(EgressEffectOutcome::Completed(4))
            .unwrap();
    }

    #[test]
    fn malformed_new_remote_catalogs_do_not_exhaust_source_slots() {
        let fixture = tracked_interceptor(DEMO_PERMITS);
        for number in 0..80 {
            let source = McpSource {
                endpoint: [number; 32],
                session: None,
            };
            assert!(stage_source(&fixture, source, b"malformed catalog").is_err());
        }
        let source = McpSource {
            endpoint: [80; 32],
            session: None,
        };
        stage_source(&fixture, source, &source_catalog("string"))
            .expect("failed first lists leave room for a valid source");
        fixture
            .intercept(&source_call(source, r#"{"value":"hello"}"#))
            .unwrap()
            .record_outcome(EgressEffectOutcome::Completed(4))
            .unwrap();
    }

    #[test]
    fn remote_catalog_switching_does_not_write_schema_changes() {
        let run = |alternate: bool| {
            let fixture = tracked_interceptor(DEMO_PERMITS);
            let first = McpSource {
                endpoint: [1; 32],
                session: None,
            };
            let second = McpSource {
                endpoint: [2; 32],
                session: None,
            };
            stage_source(&fixture, first, &source_catalog("string")).unwrap();
            stage_source(&fixture, second, &source_catalog("integer")).unwrap();
            for index in 0..8 {
                let call = if alternate && index % 2 == 0 {
                    source_call(first, r#"{"value":"hello"}"#)
                } else {
                    source_call(second, r#"{"value":7}"#)
                };
                fixture
                    .intercept(&call)
                    .expect("each valid source call is admitted")
                    .record_outcome(EgressEffectOutcome::Completed(4))
                    .expect("each admitted call records its response");
            }
            let InterceptorFixture {
                interceptor,
                _history: history,
            } = fixture;
            drop(interceptor);
            let log = dogwood_local_engine::DurableLog::open(history.path().join("dogwood.redb"))
                .unwrap();
            let mut schema_changes = 0;
            let mut tool_requests = 0;
            let mut tool_replies = 0;
            log.scan_from(0, |_, bytes| {
                match dogwood_local_engine::Record::decode(bytes).unwrap() {
                    dogwood_local_engine::Record::SetActionSchema { .. }
                    | dogwood_local_engine::Record::AppendActionSchema { .. } => {
                        schema_changes += 1;
                    }
                    dogwood_local_engine::Record::Event(event) if event.action() == "echo" => {
                        match event.kind() {
                            "request" => tool_requests += 1,
                            "response" => tool_replies += 1,
                            _ => {}
                        }
                    }
                    _ => {}
                }
            })
            .unwrap();
            assert_eq!(tool_requests, 8, "all typed requests actually ran");
            assert_eq!(
                tool_replies, 8,
                "all typed responses reached shared history"
            );
            schema_changes
        };
        let repeated_source = run(false);
        let alternating_sources = run(true);
        assert_eq!(
            alternating_sources, repeated_source,
            "selecting an unchanged catalog must not append durable schema records"
        );
    }

    #[test]
    fn remote_catalogs_keep_disjoint_tool_sets_callable() {
        let fixture = tracked_interceptor(DEMO_PERMITS);
        let first = McpSource {
            endpoint: [1; 32],
            session: None,
        };
        let second = McpSource {
            endpoint: [2; 32],
            session: None,
        };
        stage_source(&fixture, first, &source_catalog("string")).unwrap();
        stage_source(&fixture, second, DEMO_TOOLS.as_bytes()).unwrap();
        let call = |source, tool, arguments| {
            let mut call = mcp_call_attempt("demo", tool, arguments);
            if let EgressEffectAttempt::HttpRequest { mcp_source, .. } = &mut call {
                *mcp_source = Some(source);
            }
            call
        };
        for _ in 0..3 {
            for request in [
                call(first, "echo", r#"{"value":"hello"}"#),
                call(second, "add", r#"{"a":1,"b":2}"#),
            ] {
                fixture
                    .intercept(&request)
                    .expect("each source can call its own declared tool")
                    .record_outcome(EgressEffectOutcome::Completed(4))
                    .unwrap();
            }
            assert!(
                fixture
                    .intercept(&call(first, "add", r#"{"a":1,"b":2}"#))
                    .is_err()
            );
            assert!(
                fixture
                    .intercept(&call(second, "echo", r#"{"value":"hello"}"#))
                    .is_err()
            );
        }
    }

    #[test]
    fn an_evicted_remote_catalog_keeps_its_pending_reply_and_shared_history() {
        let policy = format!(
            r#"{DEMO_PERMITS}
            forbid(principal, action == demo::Action::"echo", resource)
            when temporal {{ formerly within 3600s (demo::Action::"echo"::response{{
                input.value: _, output.reply: "result", output.structured.accepted: true
            }}) }};"#
        );
        let fixture = tracked_interceptor(&policy);
        let source = |number| McpSource {
            endpoint: [number; 32],
            session: None,
        };
        let catalog = |kind: &str| {
            let mut response: serde_json::Value =
                serde_json::from_slice(&source_catalog(kind)).unwrap();
            response["result"]["tools"][0]["outputSchema"] = serde_json::json!({
                "type":"object", "properties":{
                    "accepted":{"type":"boolean"}, "token":{"type":kind}
                }, "required":["accepted","token"]
            });
            serde_json::to_vec(&response).unwrap()
        };
        stage_source(&fixture, source(0), &catalog("string")).unwrap();
        let mut pending = fixture
            .intercept(&source_call(source(0), r#"{"value":"hello"}"#))
            .unwrap();
        let reply = pending.reply_observer(Some("1")).unwrap();
        pending.record_outcome(REPLIED).unwrap();
        for number in 1..=64 {
            stage_source(&fixture, source(number), &catalog("integer")).unwrap();
        }
        assert!(
            fixture
                .intercept(&source_call(source(0), r#"{"value":"hello"}"#))
                .is_err(),
            "eviction requires rediscovery even while an earlier reply is pending"
        );
        fixture
            .intercept(&source_call(source(64), r#"{"value":7}"#))
            .expect("another source is allowed before the delayed reply arms the rule")
            .record_outcome(EgressEffectOutcome::Completed(4))
            .unwrap();
        reply.finished(
            br#"{"jsonrpc":"2.0","id":1,"result":{
            "content":[],"structuredContent":{"accepted":true,"token":"first-source"}}}"#,
        );
        assert!(
            fixture
                .intercept(&source_call(source(64), r#"{"value":7}"#))
                .is_err(),
            "the evicted source's delayed reply still arms the shared rule"
        );
        stage_source(&fixture, source(0), &catalog("string")).unwrap();
        assert!(
            fixture
                .intercept(&source_call(source(0), r#"{"value":"hello"}"#))
                .is_err(),
            "rediscovery does not reset the shared rule's history"
        );
        let InterceptorFixture {
            interceptor,
            _history: history,
        } = fixture;
        drop(interceptor);
        let log =
            dogwood_local_engine::DurableLog::open(history.path().join("dogwood.redb")).unwrap();
        let mut preserved = 0;
        log.scan_from(0, |_, bytes| {
            if let dogwood_local_engine::Record::Event(event) =
                dogwood_local_engine::Record::decode(bytes).unwrap()
                && event.action() == "echo"
                && event.kind() == "response"
                && format!("{:?}", event.field_path(&["input".into(), "value".into()]))
                    == "Some(String(\"hello\"))"
            {
                assert_eq!(
                    format!(
                        "{:?}",
                        event.field_path(&[
                            "output".into(),
                            "structured".into(),
                            "accepted".into()
                        ])
                    ),
                    "Some(Bool(true))"
                );
                preserved += 1;
            }
        })
        .unwrap();
        assert_eq!(
            preserved, 1,
            "the original typed reply is recorded exactly once"
        );
    }

    #[test]
    fn remote_catalogs_keep_argument_types_separate_by_address_and_session() {
        let first = McpSource {
            endpoint: [1; 32],
            session: Some("one"),
        };
        for second in [
            McpSource {
                endpoint: [2; 32],
                session: Some("one"),
            },
            McpSource {
                endpoint: [1; 32],
                session: Some("two"),
            },
        ] {
            let fixture = tracked_interceptor(DEMO_PERMITS);
            stage_source(&fixture, first, &source_catalog("string")).unwrap();
            stage_source(&fixture, second, &source_catalog("integer")).unwrap();
            for _ in 0..3 {
                assert!(
                    fixture
                        .intercept(&source_call(first, r#"{"value":"hello"}"#))
                        .is_ok()
                );
                assert!(
                    fixture
                        .intercept(&source_call(first, r#"{"value":7}"#))
                        .is_err()
                );
                assert!(
                    fixture
                        .intercept(&source_call(second, r#"{"value":7}"#))
                        .is_ok()
                );
                assert!(
                    fixture
                        .intercept(&source_call(second, r#"{"value":"hello"}"#))
                        .is_err()
                );
            }
        }
    }

    #[test]
    fn a_delayed_remote_reply_uses_its_request_source_output_schema() {
        let first = McpSource {
            endpoint: [1; 32],
            session: Some("one"),
        };
        let second = McpSource {
            endpoint: [2; 32],
            session: Some("two"),
        };
        let catalog = |kind: &str| {
            let mut response: serde_json::Value =
                serde_json::from_slice(&source_catalog(kind)).unwrap();
            response["result"]["tools"][0]["outputSchema"] = serde_json::json!({
                "type":"object", "properties":{
                    "accepted":{"type":"boolean"}, "token":{"type":kind}
                }, "required":["accepted","token"]
            });
            serde_json::to_vec(&response).unwrap()
        };
        let source = format!(
            r#"{DEMO_PERMITS}
            forbid(principal, action == demo::Action::"echo", resource)
            when temporal {{ formerly within 3600s (demo::Action::"echo"::response{{
                input.value: _, output.reply: "result", output.structured.accepted: true
            }}) }};"#
        );
        for (token, should_block) in [
            (serde_json::json!("first-source"), true),
            (serde_json::json!(7), false),
        ] {
            let fixture = tracked_interceptor(&source);
            stage_source(&fixture, first, &catalog("string")).unwrap();
            stage_source(&fixture, second, &catalog("integer")).unwrap();

            let mut first_permit = fixture
                .intercept(&source_call(first, r#"{"value":"hello"}"#))
                .expect("the first source call is admitted");
            let first_reply = first_permit.reply_observer(Some("1")).unwrap();
            first_permit.record_outcome(REPLIED).unwrap();

            let mut second_permit = fixture
                .intercept(&source_call(second, r#"{"value":7}"#))
                .expect("the second source selects its incompatible input and output schema");
            let second_reply = second_permit.reply_observer(Some("2")).unwrap();
            second_permit.record_outcome(REPLIED).unwrap();
            second_reply.finished(
                br#"{"jsonrpc":"2.0","id":2,"result":{
                "content":[],"structuredContent":{"accepted":false,"token":7}}}"#,
            );

            first_reply.finished(
                &serde_json::to_vec(&serde_json::json!({
                    "jsonrpc":"2.0", "id":1, "result":{
                        "content":[], "structuredContent":{"accepted":true,"token":token}
                    }
                }))
                .unwrap(),
            );
            for (source, arguments) in [(second, r#"{"value":7}"#), (first, r#"{"value":"hello"}"#)]
            {
                match fixture.intercept(&source_call(source, arguments)) {
                    Ok(permit) => {
                        assert!(
                            !should_block,
                            "the delayed first-source output must arm the shared temporal forbid"
                        );
                        permit.mark_indeterminate();
                    }
                    Err(error) => assert!(
                        should_block,
                        "a value valid only for the other source must not arm the forbid: {error}"
                    ),
                }
            }

            let InterceptorFixture {
                interceptor,
                _history: history,
            } = fixture;
            drop(interceptor);
            let log = dogwood_local_engine::DurableLog::open(history.path().join("dogwood.redb"))
                .expect("the shared history opens after the interceptor closes");
            let mut replies = Vec::new();
            log.scan_from(0, |_, bytes| {
                if let dogwood_local_engine::Record::Event(event) =
                    dogwood_local_engine::Record::decode(bytes).unwrap()
                    && event.action() == "echo"
                    && event.kind() == "response"
                {
                    replies.push((
                        format!("{:?}", event.field_path(&["input".into(), "value".into()])),
                        format!(
                            "{:?}",
                            event.field_path(&[
                                "output".into(),
                                "structured".into(),
                                "accepted".into()
                            ])
                        ),
                    ));
                }
            })
            .unwrap();
            assert_eq!(
                replies[0],
                ("Some(Int(7))".into(), "Some(Bool(false))".into())
            );
            assert_eq!(replies[1].0, "Some(String(\"hello\"))");
            assert_eq!(
                replies[1].1,
                if should_block {
                    "Some(Bool(true))"
                } else {
                    "None"
                }
            );
        }
    }

    #[test]
    fn remote_union_arguments_keep_their_source_shape_on_delayed_responses() {
        let first = McpSource {
            endpoint: [1; 32],
            session: Some("one"),
        };
        let second = McpSource {
            endpoint: [2; 32],
            session: Some("two"),
        };
        let catalog = |members: serde_json::Value| {
            let mut response: serde_json::Value =
                serde_json::from_slice(&source_catalog("string")).unwrap();
            response["result"]["tools"][0]["inputSchema"]["properties"]["value"] =
                serde_json::json!({"anyOf":members});
            serde_json::to_vec(&response).unwrap()
        };
        let fixture = tracked_interceptor(DEMO_PERMITS);
        stage_source(
            &fixture,
            first,
            &catalog(serde_json::json!([
                {"type":"integer"}, {"type":"string"}
            ])),
        )
        .unwrap();
        stage_source(
            &fixture,
            second,
            &catalog(serde_json::json!([
                {"type":"string"}, {"type":"integer"}
            ])),
        )
        .unwrap();
        let first_permit = fixture
            .intercept(&source_call(first, r#"{"value":7}"#))
            .unwrap();
        let second_permit = fixture
            .intercept(&source_call(second, r#"{"value":7}"#))
            .unwrap();
        first_permit.record_outcome(REPLIED).unwrap();
        second_permit.record_outcome(REPLIED).unwrap();
        assert!(
            fixture
                .intercept(&source_call(first, r#"{"value":{"typeChoice0":7}}"#))
                .is_err()
        );
        let InterceptorFixture {
            interceptor,
            _history: history,
        } = fixture;
        drop(interceptor);
        let log =
            dogwood_local_engine::DurableLog::open(history.path().join("dogwood.redb")).unwrap();
        let mut inputs = Vec::new();
        log.scan_from(0, |_, bytes| {
            if let dogwood_local_engine::Record::Event(event) =
                dogwood_local_engine::Record::decode(bytes).unwrap()
                && event.action() == "echo"
                && event.kind() == "response"
            {
                inputs.push((
                    format!(
                        "{:?}",
                        event.field_path(&["input".into(), "value".into(), "typeChoice0".into()])
                    ),
                    format!(
                        "{:?}",
                        event.field_path(&["input".into(), "value".into(), "typeChoice1".into()])
                    ),
                ));
            }
        })
        .unwrap();
        assert_eq!(
            inputs,
            vec![
                ("Some(Int(7))".into(), "None".into()),
                ("None".into(), "Some(Int(7))".into()),
            ]
        );
    }

    #[test]
    fn remote_catalog_failure_and_refresh_affect_only_their_own_source() {
        let first = McpSource {
            endpoint: [1; 32],
            session: None,
        };
        let second = McpSource {
            endpoint: [2; 32],
            session: None,
        };
        let fixture = tracked_interceptor(DEMO_PERMITS);
        stage_source(&fixture, first, &source_catalog("string")).unwrap();
        assert!(
            fixture
                .intercept(&source_call(second, r#"{"value":"hello"}"#))
                .is_err()
        );
        stage_source(&fixture, second, &source_catalog("integer")).unwrap();
        assert!(stage_source(&fixture, second, b"invalid response").is_err());
        assert!(
            fixture
                .intercept(&source_call(first, r#"{"value":"hello"}"#))
                .is_ok()
        );
        assert!(
            fixture
                .intercept(&source_call(second, r#"{"value":7}"#))
                .is_err()
        );
        stage_source(&fixture, second, &source_catalog("string")).unwrap();
        assert!(
            fixture
                .intercept(&source_call(second, r#"{"value":"hello"}"#))
                .is_ok()
        );
        assert!(
            fixture
                .intercept(&source_call(first, r#"{"value":"hello"}"#))
                .is_ok()
        );
    }

    #[test]
    fn remote_catalog_call_without_source_is_refused() {
        let (_, catalogs, fixture, _history) = tracked_demo(DEMO_PERMITS);
        let source = McpSource {
            endpoint: [1; 32],
            session: None,
        };
        let response = serde_json::from_slice(&source_catalog("string")).unwrap();
        let ListPage::Complete(catalog) = catalogs
            .observe_page("demo", "legacy", None, &response, 100)
            .unwrap()
        else {
            panic!("declared catalog is complete");
        };
        catalogs.stage(catalog).unwrap();
        let mut call = source_call(source, r#"{"value":"hello"}"#);
        if let EgressEffectAttempt::HttpRequest { mcp_source, .. } = &mut call {
            *mcp_source = None;
        }
        assert!(fixture.intercept(&call).is_err());
    }

    #[test]
    fn remote_catalog_pages_cannot_continue_another_address_or_session() {
        let fixture = tracked_interceptor(DEMO_PERMITS);
        let first = McpSource {
            endpoint: [1; 32],
            session: Some("one"),
        };
        let mut page: serde_json::Value =
            serde_json::from_slice(&source_catalog("string")).unwrap();
        page["result"]["nextCursor"] = serde_json::json!("next");
        stage_source(&fixture, first, &serde_json::to_vec(&page).unwrap()).unwrap();
        let last = br#"{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}"#;
        for other in [
            McpSource {
                endpoint: [2; 32],
                session: Some("one"),
            },
            McpSource {
                endpoint: [1; 32],
                session: Some("two"),
            },
        ] {
            fixture
                .stage_mcp_catalog(
                    "demo",
                    McpListReply {
                        endpoint: other.endpoint,
                        session: other.session,
                        request_id: "1",
                        cursor: Some("next"),
                        body: last,
                    },
                )
                .unwrap();
            assert!(
                fixture
                    .intercept(&source_call(other, r#"{"value":"hello"}"#))
                    .is_err()
            );
        }
        fixture
            .stage_mcp_catalog(
                "demo",
                McpListReply {
                    endpoint: first.endpoint,
                    session: first.session,
                    request_id: "1",
                    cursor: Some("next"),
                    body: last,
                },
            )
            .unwrap();
        assert!(
            fixture
                .intercept(&source_call(first, r#"{"value":"hello"}"#))
                .is_ok()
        );
    }

    #[test]
    fn remote_catalog_switching_preserves_the_shared_call_budget() {
        let source = format!(
            r#"{DEMO_PERMITS}
            forbid(principal, action == Box::Action::"mcp:call", resource)
            when {{ context.input.server == "demo" && context.input.method == "tools/call" }}
            when temporal {{
              exists (n: Long). (
                (count for (t: Timepoint). where (
                  formerly within 3600s (
                    Box::Action::"mcp:call"::response{{ input.server: "demo" }} && tp(t)
                  )
                )) == n && n >= 2
              )
            }};"#
        );
        let fixture = tracked_interceptor(&source);
        let first = McpSource {
            endpoint: [1; 32],
            session: None,
        };
        let second = McpSource {
            endpoint: [2; 32],
            session: None,
        };
        stage_source(&fixture, first, &source_catalog("string")).unwrap();
        stage_source(&fixture, second, &source_catalog("integer")).unwrap();
        for call in [
            source_call(first, r#"{"value":"hello"}"#),
            source_call(second, r#"{"value":7}"#),
        ] {
            fixture
                .intercept(&call)
                .unwrap()
                .record_outcome(EgressEffectOutcome::Completed(4))
                .unwrap();
        }
        assert!(
            fixture
                .intercept(&source_call(first, r#"{"value":"hello"}"#))
                .is_err()
        );
        assert!(
            fixture
                .intercept(&source_call(second, r#"{"value":7}"#))
                .is_err()
        );
        let InterceptorFixture {
            interceptor,
            _history,
        } = fixture;
        drop(interceptor);
        let policy = Arc::new(
            PolicyEngine::open_staged(
                &crate::Operator::unanchored(),
                vec![Policy {
                    origin: PathBuf::from("adapter-test.cedar"),
                    text: source,
                }],
                &_history.path().join("dogwood.redb"),
            )
            .unwrap(),
        );
        let catalogs = demo_catalogs(&policy);
        let interceptor = EgressPolicyInterceptor::into_handle_with_discovery(
            policy,
            Principal::agent(),
            GovernedBox::assigned("test-box"),
            vec![("mcp-fixture.demo".to_string(), "demo".to_string())],
            catalogs,
            Arc::new(|| {}),
            Arc::new(NoEnrichment),
        );
        let fixture = InterceptorFixture {
            interceptor,
            _history,
        };
        stage_source(&fixture, first, &source_catalog("string")).unwrap();
        stage_source(&fixture, second, &source_catalog("integer")).unwrap();
        assert!(
            fixture
                .intercept(&source_call(first, r#"{"value":"hello"}"#))
                .is_err()
        );
        assert!(
            fixture
                .intercept(&source_call(second, r#"{"value":7}"#))
                .is_err()
        );
    }

    #[test]
    fn concurrent_remote_calls_keep_their_own_argument_types() {
        let fixture = tracked_interceptor(DEMO_PERMITS);
        let first = McpSource {
            endpoint: [1; 32],
            session: None,
        };
        let second = McpSource {
            endpoint: [2; 32],
            session: None,
        };
        stage_source(&fixture, first, &source_catalog("string")).unwrap();
        stage_source(&fixture, second, &source_catalog("integer")).unwrap();
        std::thread::scope(|threads| {
            for (source, arguments) in [(first, r#"{"value":"hello"}"#), (second, r#"{"value":7}"#)]
            {
                let fixture = &fixture;
                threads.spawn(move || {
                    for _ in 0..8 {
                        fixture
                            .intercept(&source_call(source, arguments))
                            .unwrap()
                            .record_outcome(EgressEffectOutcome::Completed(4))
                            .unwrap();
                    }
                });
            }
        });
    }

    #[test]
    fn catalog_events_require_a_real_terminator_and_accept_sse_line_endings() {
        let body = r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}"#;
        let expected: serde_json::Value = serde_json::from_str(body).unwrap();
        for suffix in ["", "\n", "\r", "\r\n"] {
            assert!(tools_list_json(&format!("data: {body}{suffix}"), "1").is_none());
        }
        let notice = r#"{"jsonrpc":"2.0","method":"notifications/message"}"#;
        for newline in ["\n", "\r", "\r\n"] {
            let stream = format!("data: {notice}{newline}{newline}data: {body}{newline}{newline}");
            assert_eq!(tools_list_json(&stream, "1"), Some(expected.clone()));
            assert_eq!(
                tools_list_json(&format!("\u{feff}{stream}"), "1"),
                Some(expected.clone())
            );
            assert_eq!(
                tools_list_json(&format!("\u{feff}data: {body}{newline}{newline}"), "1"),
                Some(expected.clone())
            );
        }
    }
}
