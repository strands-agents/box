//! Credential injection: the edits the gateway applies to a request, and the leak-back scrub of its
//! response.
//!
//! | Rule | Where it lives |
//! | --- | --- |
//! | A response's header names are checked against the same list of scrubbers its header values and body are scanned with, never a list built for names | `names_hold_a_credential` reads that list on both response paths, and on the streamed path before `for_status` drops a form |

mod credential;
mod host;

use std::collections::HashMap;

use credentials::{DestinationPattern, ResponseRedactor};

pub use credential::CredentialCapability;
pub use host::{is_bindable_host, normalize_host};

use zeroize::Zeroizing;

use crate::boundary::{
    HeaderMap, InterceptedRequest, InterceptedResponse, Mutation, MutationTarget, Target,
};
use crate::error::{ProxyError, Result};
// `BackendDial` lives in the `tls-intercept`-gated `intercept::mitm` module, and the backend
// signature pass that uses it runs only there, so keep this socket-free module buildable with
// `--no-default-features`.
#[cfg(feature = "tls-intercept")]
use crate::intercept::mitm::BackendDial;

/// What one capability produced for a request or a response: the edits to apply (empty when it
/// does not apply), or the non-secret reason it cannot perform its edit safely, so nothing may
/// egress.
type Outcome = std::result::Result<Vec<Mutation>, String>;

/// Whether the caller can retain the response scrubbers from the attachments it applies.
#[derive(Clone, Copy)]
enum RequestMode {
    Unpaired,
    #[cfg(feature = "tls-intercept")]
    Paired,
}

/// The response checks from the capabilities matched by this exchange's request.
pub(crate) enum ExchangeResponse {
    Unmatched,
    Matched(Vec<ResponseRedactor>),
}

impl ExchangeResponse {
    fn capture(&mut self, redactor: Option<ResponseRedactor>) {
        match self {
            Self::Unmatched => *self = Self::Matched(redactor.into_iter().collect()),
            Self::Matched(redactors) => redactors.extend(redactor),
        }
    }

    /// Add the response checks of a request edit made after the request leg, such as the backend
    /// signature of a re-route.
    #[cfg(feature = "tls-intercept")]
    pub(crate) fn extend(&mut self, redactors: Vec<ResponseRedactor>) {
        for redactor in redactors {
            self.capture(Some(redactor));
        }
    }

    /// Apply the header checks to a response with `status`, and return its body checks.
    #[cfg(feature = "tls-intercept")]
    pub(crate) fn controls(
        self,
        status: u16,
        headers: &mut HeaderMap,
    ) -> std::result::Result<ResponseControls, ResponseRefusal> {
        let Self::Matched(redactors) = self else {
            return Ok(ResponseControls::default());
        };
        // Names are checked first, against every form: a name is short, so the forms kept for an
        // error response only are searched for on every status.
        if names_hold_a_credential(&redactors, headers) {
            return Err(ResponseRefusal::HeaderName);
        }
        // Some forms are scanned only in an error response, where an upstream echoes the request.
        let redactors: Vec<ResponseRedactor> = redactors
            .into_iter()
            .filter_map(|redactor| redactor.for_status(status))
            .collect();
        let requires_empty_body = credential::content_encoding(headers).is_some();
        let edits = header_edits(&redactors, headers);
        let mut scratch = Target::new("", 0);
        for mutation in fold(vec![Ok(edits)]).map_err(ResponseRefusal::Edit)? {
            mutation.apply(headers, &mut scratch);
        }
        Ok(ResponseControls {
            redactors,
            requires_empty_body,
        })
    }
}

/// Why [`ExchangeResponse::controls`] refuses a response whose request has already been sent.
#[cfg(feature = "tls-intercept")]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ResponseRefusal {
    /// A header name holds a credential the response is scanned for.
    HeaderName,
    /// The header edits could not be applied, for a reason that stays out of the response.
    Edit(String),
}

#[cfg(feature = "tls-intercept")]
impl ResponseRefusal {
    /// The body of the `403` the workload gets, which names the rule and never the header or the
    /// credential.
    pub(crate) fn body(&self) -> &'static [u8] {
        match self {
            Self::HeaderName => HEADER_NAME_REFUSAL.as_bytes(),
            Self::Edit(_) => b"response blocked by egress control",
        }
    }
}

/// The body of the `403` for a response whose header name holds a credential.
#[cfg(feature = "tls-intercept")]
const HEADER_NAME_REFUSAL: &str =
    "response blocked by egress control: a header name holds a credential";

/// Why a response whose header name holds a credential is refused, without the name or the
/// credential.
const HEADER_NAME_REASON: &str = "a response header name holds a credential the response is \
     scanned for, which cannot be replaced in place; the response is refused";

/// Whether any header name holds a credential in `redactors`, which is the list this response's
/// header values and body are scanned with, taken before [`ResponseRedactor::for_status`] drops a
/// form.
fn names_hold_a_credential(redactors: &[ResponseRedactor], headers: &HeaderMap) -> bool {
    headers
        .iter()
        .any(|(name, _)| ResponseRedactor::finds_in_header_name(redactors, name))
}

/// One edit per header value that any of `redactors` finds a secret in, each masked against the
/// original value so overlapping secrets of several credentials leave no fragment.
fn header_edits(redactors: &[ResponseRedactor], headers: &HeaderMap) -> Vec<Mutation> {
    headers
        .iter()
        .filter_map(|(name, value)| {
            ResponseRedactor::redact_header_all(redactors, value).map(|value| Mutation::SetHeader {
                name: name.to_string(),
                value: Zeroizing::new(value),
            })
        })
        .collect()
}

/// The host half of `pattern` as written, without its port or path, so a wildcard keeps its `*`.
#[cfg(feature = "tls-intercept")]
fn written_host(pattern: &credentials::DestinationPattern) -> String {
    let written = pattern.as_written();
    let end = written.find([':', '/']).unwrap_or(written.len());
    written[..end].to_string()
}

/// The body checks retained after response-header edits have passed the capability fold.
#[cfg(feature = "tls-intercept")]
#[derive(Debug, Default)]
pub(crate) struct ResponseControls {
    pub(crate) redactors: Vec<credentials::ResponseRedactor>,
    pub(crate) requires_empty_body: bool,
}

/// The credential capabilities the gateway applies. Several capabilities on one destination pattern
/// are the credentials of one route, each with its own vault.
#[derive(Default)]
pub struct CapabilitySet {
    credentials: Vec<CredentialCapability>,
}

impl CapabilitySet {
    /// The set of `credentials`. [`validate`](Self::validate) refuses one vault registered twice on
    /// one pattern.
    pub fn new(credentials: Vec<CredentialCapability>) -> Self {
        Self { credentials }
    }

    /// Check path scope before any credential lookup, signing or edits for this exchange.
    #[cfg(feature = "tls-intercept")]
    pub(crate) fn prepare_http_request(
        &self,
        request: &mut InterceptedRequest,
        body_bytes: usize,
        intercepted: bool,
        websocket: bool,
        check_policy: impl FnOnce(crate::HttpPathContext<'_>) -> std::io::Result<()>,
    ) -> std::result::Result<ExchangeResponse, String> {
        let dest = request.target.as_destination();
        if let Some(spelling) = crate::HttpPathContext::ambiguous_spelling(dest.path) {
            if self
                .credentials
                .iter()
                .any(|credential| credential.restricts_path_on(&dest))
            {
                return Err(format!(
                    "credential selection depends on the request path, which holds {spelling}"
                ));
            }
            check_policy(crate::HttpPathContext {
                host: dest.host,
                port: dest.port,
                method: &request.method,
                body_bytes,
                intercepted,
                websocket,
            })
            .map_err(|reason| format!("{reason}, which holds {spelling}"))?;
        }
        self.apply_exchange_request(request)
    }

    /// Whether any credential matches `destination`, that is, whether a secret would be attached.
    /// The plain-HTTP path uses this to refuse a request a credential would fire on: a secret must
    /// only ever ride TLS (docs/design/decisions.md#a-secret-rides-only-tls), never a cleartext
    /// request.
    pub fn matches_any(&self, destination: &credentials::Destination<'_>) -> bool {
        self.credentials
            .iter()
            .any(|credential| credential.pattern().matches(destination))
    }

    /// Whether some credential matches `destination` and each match names `host` exactly.
    #[cfg(feature = "tls-intercept")]
    pub(crate) fn every_match_names_host(
        &self,
        destination: &credentials::Destination<'_>,
        host: &str,
    ) -> bool {
        let matching = self.matching(destination);
        !matching.is_empty()
            && matching
                .iter()
                .all(|credential| written_host(credential.pattern()) == host)
    }

    /// The credentials whose pattern matches `destination`. Only these act, so an off-route
    /// credential never adds an edit that collides with the governing one's.
    fn matching(&self, destination: &credentials::Destination<'_>) -> Vec<&CredentialCapability> {
        self.credentials
            .iter()
            .filter(|credential| credential.pattern().matches(destination))
            .collect()
    }

    /// Apply the edits of every credential that matches `req` in place, or return why the request
    /// must not go out. Cedar already authorized the request at the effect seam, so a request no
    /// credential matches goes out unedited.
    ///
    /// Rotating credentials require the gateway's paired request and response legs and are refused
    /// by this method before the request edits are applied.
    pub fn apply_to_request(
        &self,
        req: &mut InterceptedRequest,
    ) -> std::result::Result<(), String> {
        self.apply_request_edits(req, RequestMode::Unpaired)
            .map(|_| ())
    }

    /// Apply the request edits and retain the response checks from the matched capabilities.
    #[cfg(feature = "tls-intercept")]
    pub(crate) fn apply_exchange_request(
        &self,
        req: &mut InterceptedRequest,
    ) -> std::result::Result<ExchangeResponse, String> {
        self.apply_request_edits(req, RequestMode::Paired)
    }

    fn apply_request_edits(
        &self,
        req: &mut InterceptedRequest,
        mode: RequestMode,
    ) -> std::result::Result<ExchangeResponse, String> {
        let mut response = ExchangeResponse::Unmatched;
        let mut advisory: Vec<String> = Vec::new();
        let mut evaluate = |credential: &CredentialCapability, req: &InterceptedRequest| {
            let edits = credential.on_request(req, mode)?;
            response.capture(edits.redactor);
            advisory.extend(edits.advisory);
            Ok(edits.mutations)
        };
        // A signer signs the headers that leave, so it runs after every other credential of the
        // destination has attached, over the request those credentials produced.
        let (signers, attachers): (Vec<_>, Vec<_>) = self
            .matching(&req.target.as_destination())
            .into_iter()
            .partition(|credential| credential.signs(req));
        let mut outcomes: Vec<(&DestinationPattern, Outcome)> = attachers
            .iter()
            .map(|credential| (credential.pattern(), evaluate(credential, req)))
            .collect();
        if !signers.is_empty() {
            // A signer signs the request as the attachers leave it. With no attacher, it signs
            // the request itself, so a plain signed route copies no body.
            let staged = if outcomes.is_empty() {
                None
            } else {
                let attached = fold_by_pattern(
                    outcomes
                        .iter()
                        .map(|(pattern, outcome)| (*pattern, outcome.clone())),
                )?;
                let mut staged = req.clone();
                for mutation in attached {
                    mutation.apply(&mut staged.headers, &mut staged.target);
                }
                Some(staged)
            };
            let signed = staged.as_ref().unwrap_or(req);
            let signatures: Vec<_> = signers
                .iter()
                .map(|credential| (credential.pattern(), evaluate(credential, signed)))
                .collect();
            outcomes.extend(signatures);
        }
        for mutation in fold_by_pattern(outcomes)? {
            mutation.apply(&mut req.headers, &mut req.target);
        }
        if !advisory.is_empty() {
            req.advisory_note = Some(advisory.join("; "));
        }
        Ok(response)
    }

    /// Sign a re-routed request for its backend, AFTER the gateway has rewritten the `Host` to the
    /// backend and built the forwarded target. Finds the capability governing `original` (the backend
    /// vault, registered under the original destination) and applies the SigV4 edits its signed route
    /// produces over the BACKEND host and `fwd_target`. A backend with no signing auth produces no
    /// edits (its routes are keyed on the original destination, which the backend `Outbound` does not
    /// match), so this is a no-op for the env:// and no-auth cases.
    /// `req_headers` and `body` are the bytes that will leave (the `Host` already rewritten, the
    /// phantom already stripped, the forwarded body). Returns the mutations to apply to the request —
    /// the caller applies them, so this borrows nothing mutably and composes with a live borrow of
    /// the body. It also returns the scrubbers for the backend's response, which the caller adds to
    /// the exchange's response checks. Empty results mean no backend signature applies.
    #[cfg(feature = "tls-intercept")]
    pub fn backend_signature_mutations<'a>(
        &self,
        original: &credentials::Destination<'_>,
        method: &str,
        req_headers: impl Iterator<Item = (&'a str, &'a str)>,
        backend: &BackendDial,
        fwd_target: &str,
        body: &[u8],
    ) -> std::result::Result<(Vec<Mutation>, Vec<ResponseRedactor>), String> {
        let matching = self.matching(original);
        if matching.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        // Sign over the headers already present (backend `Host`, phantom stripped) plus forced
        // `identity`, the forwarded target, and the forwarded body — the bytes that leave, less the
        // headers that botocore does not sign.
        let headers = credential::headers_for_signing(req_headers);
        let scheme = if backend.tls { "https" } else { "http" };
        let default_port = if backend.tls { 443 } else { 80 };
        let authority = if backend.port == default_port {
            backend.host.clone()
        } else {
            format!("{host}:{port}", host = backend.host, port = backend.port)
        };
        let url = format!("{scheme}://{authority}{fwd_target}");
        let (fwd_path, fwd_query) = fwd_target.split_once('?').unwrap_or((fwd_target, ""));
        let mut redactors = Vec::new();
        let outcomes: Vec<Outcome> = matching
            .iter()
            .map(|credential| {
                let edits = credential.on_backend_request(credentials::Outbound {
                    destination: credentials::Destination {
                        host: &backend.host,
                        port: backend.port,
                        path: fwd_path,
                    },
                    method,
                    url: &url,
                    query: fwd_query,
                    headers: &headers,
                    body,
                })?;
                redactors.extend(edits.redactor);
                Ok(edits.mutations)
            })
            .collect();
        Ok((fold(outcomes)?, redactors))
    }

    /// Scrub `res`, the response to a request for `target`, in place, or return why it must not
    /// reach the workload.
    pub fn apply_to_response(
        &self,
        res: &mut InterceptedResponse,
        target: &Target,
    ) -> std::result::Result<(), String> {
        let matching = self.matching(&target.as_destination());
        let redactors: Vec<ResponseRedactor> = matching
            .iter()
            .filter_map(|credential| credential.response_redactor(target))
            .collect();
        // The names are checked against the list the values are masked with.
        let names: Outcome = if names_hold_a_credential(&redactors, &res.headers) {
            Err(HEADER_NAME_REASON.to_string())
        } else {
            Ok(Vec::new())
        };
        let edits = header_edits(&redactors, &res.headers);
        let outcomes = std::iter::once(names)
            .chain(
                matching
                    .into_iter()
                    .map(|credential| credential.on_response(res, target).map(|()| Vec::new())),
            )
            .chain(std::iter::once(Ok(edits)))
            .collect::<Vec<_>>();
        // Response edits only touch headers, so a throwaway target absorbs path and query edits.
        let mut scratch = Target::new("", 0);
        for mutation in fold(outcomes)? {
            mutation.apply(&mut res.headers, &mut scratch);
        }
        Ok(())
    }

    /// Config-load fail-closed gate: a hard [`Config`](ProxyError::Config) error, never a silent
    /// downgrade.
    pub fn validate(&self) -> Result<()> {
        // One vault per pattern once: a vault registered twice on one pattern attaches its secret
        // twice. `DestinationPattern` is `Eq` but not `Hash`, so a pairwise check rather than a set.
        // O(n^2) over a handful of credential routes — trivially small.
        for (i, a) in self.credentials.iter().enumerate() {
            for b in &self.credentials[i + 1..] {
                if a.duplicates(b) {
                    return Err(ProxyError::Config(format!(
                        "one credential vault is registered twice on the pattern {:?}; register \
                         each credential of a destination once",
                        a.pattern()
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Fold the outcomes of each capability, keyed by its pattern. Every attachment forces
/// `accept-encoding: identity`, so the credentials of one pattern keep one copy of that edit; two
/// patterns that both attach to one request still collide on it, because one request has one route.
fn fold_by_pattern<'a>(
    outcomes: impl IntoIterator<Item = (&'a DestinationPattern, Outcome)>,
) -> std::result::Result<Vec<Mutation>, String> {
    // The patterns whose `accept-encoding: identity` edit is already kept. A pattern counts only
    // once an edit of it is kept, so a credential that attaches nothing never drops the next one's.
    let mut forced: Vec<&DestinationPattern> = Vec::new();
    let outcomes = outcomes
        .into_iter()
        .map(|(pattern, outcome)| {
            outcome.map(|mutations| {
                mutations
                    .into_iter()
                    .filter(|mutation| {
                        if !credential::forces_identity(mutation) {
                            return true;
                        }
                        if forced.contains(&pattern) {
                            return false;
                        }
                        forced.push(pattern);
                        true
                    })
                    .collect()
            })
        })
        .collect();
    fold(outcomes)
}

/// Fold every capability's outcome into the edits to apply. The first unavailable capability
/// refuses the exchange whatever the order, and two edits of one target from different capabilities
/// refuse it as a configuration collision.
fn fold(outcomes: Vec<Outcome>) -> std::result::Result<Vec<Mutation>, String> {
    let mut mutations = Vec::new();
    let mut first_fault = None;
    for outcome in outcomes {
        match outcome {
            Ok(edits) => mutations.extend(edits),
            Err(message) => {
                first_fault.get_or_insert(message);
            }
        }
    }
    // A mechanism failure, not a policy verdict: the boundary could not perform the edit, so
    // nothing egresses.
    if let Some(message) = first_fault {
        return Err(format!("credential denied: {message}"));
    }
    if let Some(target) = first_collision(&mutations) {
        return Err(format!(
            "mutation collision: conflicting mutations to the same target ({target:?}) — a config \
             collision"
        ));
    }
    Ok(mutations)
}

/// The first target key edited by more than one mutation, if any. A strip is skipped, so one
/// capability's strip-then-set swap does not collide with itself.
fn first_collision(mutations: &[Mutation]) -> Option<MutationTarget> {
    let mut set_like: HashMap<MutationTarget, usize> = HashMap::new();
    for m in mutations {
        let is_set_like = !matches!(
            m,
            Mutation::StripHeader { .. } | Mutation::StripQueryParam { .. }
        );
        if is_set_like {
            let count = set_like.entry(m.target_key()).or_insert(0);
            *count += 1;
            if *count > 1 {
                return Some(m.target_key());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use credentials::{Backend, InjectMode, PhantomCheck, RouteSpec, Vault, VaultConfig};
    use zeroize::Zeroizing;

    use super::credential::tests::{env_locator, header_capability};
    use super::*;
    use crate::boundary::HeaderMap;

    fn set(name: &str, value: &str) -> Mutation {
        Mutation::SetHeader {
            name: name.to_string(),
            value: Zeroizing::new(value.to_string()),
        }
    }

    // --- the fold: deny-overrides, edits accumulate, collisions fail closed -----------------

    #[test]
    fn edits_are_carried_and_an_empty_fold_allows() {
        assert_eq!(
            fold(vec![Ok(vec![set("Authorization", "Bearer real")])])
                .unwrap()
                .len(),
            1
        );
        // No credential matched. Cedar already authorized this request at the effect seam; an empty
        // fold has nothing to add and nothing to deny.
        assert!(fold(Vec::new()).unwrap().is_empty());
    }

    #[test]
    fn an_unavailable_capability_refuses_regardless_of_order() {
        let denying = || Err("phantom mismatch".to_string());
        let editing = || Ok(vec![set("X-A", "1")]);
        for outcomes in [vec![denying(), editing()], vec![editing(), denying()]] {
            assert_eq!(
                fold(outcomes).unwrap_err(),
                "credential denied: phantom mismatch"
            );
        }
    }

    #[test]
    fn edits_from_distinct_capabilities_accumulate() {
        let edits = fold(vec![Ok(vec![set("X-A", "1")]), Ok(vec![set("X-B", "2")])]).unwrap();
        assert_eq!(edits.len(), 2);
    }

    #[test]
    fn strip_then_set_same_header_is_not_a_collision() {
        // The credential swap idiom (one capability emits strip + set of Authorization) is fine.
        let swap = vec![
            Mutation::StripHeader {
                name: "Authorization".to_string(),
            },
            set("Authorization", "Bearer real"),
        ];
        assert_eq!(fold(vec![Ok(swap)]).unwrap().len(), 2, "both edits survive");
    }

    #[test]
    fn two_capabilities_setting_same_header_collide() {
        // Two capabilities fighting over one header is a misconfiguration → fail closed
        // (case-insensitive).
        let refused = fold(vec![
            Ok(vec![set("Authorization", "one")]),
            Ok(vec![set("authorization", "two")]),
        ]);
        assert!(refused.unwrap_err().starts_with("mutation collision: "));
    }

    /// The `QueryParam` swap idiom from ONE capability must not self-collide.
    #[test]
    fn strip_then_add_query_param_from_one_capability_is_not_a_collision() {
        let swap = vec![
            Mutation::StripQueryParam {
                name: "api_key".to_string(),
            },
            Mutation::AddQueryParam {
                name: "api_key".to_string(),
                value: Zeroizing::new("wk_live_real".to_string()),
            },
        ];
        assert_eq!(fold(vec![Ok(swap)]).unwrap().len(), 2, "both edits survive");
    }

    /// Two capabilities adding the same parameter, or rewriting the path, still collide.
    #[test]
    fn two_capabilities_adding_one_query_param_or_path_collide() {
        let add = |value: &str| Mutation::AddQueryParam {
            name: "api_key".to_string(),
            value: Zeroizing::new(value.to_string()),
        };
        assert!(fold(vec![Ok(vec![add("one")]), Ok(vec![add("two")])]).is_err());
        let rewrite = |path: &str| Mutation::RewritePath {
            path: Zeroizing::new(path.to_string()),
        };
        assert!(fold(vec![Ok(vec![rewrite("/a")]), Ok(vec![rewrite("/b")])]).is_err());
    }

    // --- the set over real credentials --------------------------------------------------

    fn request(host: &str, headers: HeaderMap) -> InterceptedRequest {
        InterceptedRequest {
            target: Target::new(host, 443),
            method: "GET".to_string(),
            headers,
            body: Vec::new(),
            advisory_note: None,
        }
    }

    /// An empty set means "inject no credentials", not "deny everything": authorization is Cedar's.
    #[test]
    fn an_empty_set_leaves_the_request_alone() {
        let mut req = request("api.example.com", HeaderMap::new());
        assert!(CapabilitySet::default().apply_to_request(&mut req).is_ok());
        assert!(req.headers.is_empty());
    }

    /// One capability per host over one shared vault, so each one's vault also holds the other
    /// host's route. Returns them with the phantom each route minted.
    fn shared_vault(hosts: &[&str], secret: &str) -> (Vec<CredentialCapability>, Vec<String>) {
        let pattern = |host: &str| DestinationPattern::parse(host).unwrap();
        let mut config = VaultConfig::new(Backend::local(), "tenant");
        for host in hosts {
            let header = InjectMode::header("Bearer {}".to_string(), None).unwrap();
            config = config.route(RouteSpec::opaque(
                pattern(host),
                env_locator(secret),
                header,
            ));
        }
        let opened = Vault::open(config).unwrap();
        let phantoms = opened.phantoms().iter().map(|p| p.token().to_string());
        let phantoms = phantoms.collect();
        let vault = Arc::new(opened.into_vault());
        let capabilities = hosts
            .iter()
            .map(|host| CredentialCapability::new(pattern(host), vault.clone()))
            .collect();
        (capabilities, phantoms)
    }

    #[cfg(feature = "tls-intercept")]
    #[test]
    fn http_path_scope_precedes_credential_edits_and_ignores_the_query() {
        let (credentials, phantoms) = shared_vault(&["labels.example"], "sample-label");
        let set = CapabilitySet::new(credentials);
        let mut headers = HeaderMap::new();
        let placeholder = format!("Bearer {}", phantoms[0]);
        headers.append("Authorization", placeholder.clone());
        let mut req = request("labels.example", headers);
        req.target.path = "/labels/blue%2Fgreen".into();
        set.prepare_http_request(&mut req, 0, true, false, |context| {
            assert_eq!(context.host, "labels.example");
            Err(std::io::ErrorKind::PermissionDenied.into())
        })
        .err()
        .expect("policy requires a plain path");
        assert_eq!(req.headers.get("Authorization"), Some(placeholder.as_str()));
        set.prepare_http_request(&mut req, 0, true, false, |_| Ok(()))
            .expect("host-wide access");
        assert_eq!(
            req.headers.get("Authorization"),
            Some("Bearer sample-label")
        );

        req.headers.set("Authorization", placeholder);
        req.target.path = "/labels/blue".into();
        req.target.query = "label=blue%2Fgreen".into();
        set.prepare_http_request(&mut req, 0, true, false, |_| panic!("ordinary path"))
            .unwrap();
        assert_eq!(
            req.headers.get("Authorization"),
            Some("Bearer sample-label")
        );
    }

    #[cfg(feature = "tls-intercept")]
    #[test]
    fn http_path_scope_respects_credential_host_port_and_pattern() {
        for route in [
            "*.catalog.example:8443/cards",
            "*.catalog.example:8443/*.svg",
        ] {
            let (credentials, _) = shared_vault(&[route], "sample-card");
            let set = CapabilitySet::new(credentials);
            for (host, port, restricted) in [
                ("en.catalog.example", 8443, true),
                ("en.catalog.example", 443, false),
                ("paper.example", 8443, false),
            ] {
                let mut req = request(host, HeaderMap::new());
                req.target.port = port;
                req.target.path = "/labels//blue".into();
                assert_eq!(
                    set.prepare_http_request(&mut req, 0, true, false, |_| Ok(()))
                        .is_err(),
                    restricted,
                    "{route} on {host}:{port}"
                );
            }
        }
        for route in ["labels.example/", "labels.example/*"] {
            let (credentials, phantoms) = shared_vault(&[route], "sample-label");
            let mut req = request("labels.example", HeaderMap::new());
            req.headers
                .set("Authorization", format!("Bearer {}", phantoms[0]));
            req.target.path = "/labels//blue".into();
            CapabilitySet::new(credentials)
                .prepare_http_request(&mut req, 0, true, false, |_| Ok(()))
                .unwrap();
            assert_eq!(
                req.headers.get("Authorization"),
                Some("Bearer sample-label")
            );
        }
    }

    #[cfg(feature = "tls-intercept")]
    #[test]
    fn http_path_scope_honors_the_binding_inside_a_host_wide_capability() {
        let restricted = DestinationPattern::parse("labels.example/cards").unwrap();
        let opened = Vault::open(VaultConfig::new(Backend::local(), "labels").route(
            RouteSpec::opaque(
                restricted,
                env_locator("sample-card"),
                InjectMode::header("Bearer {}", None).unwrap(),
            ),
        ))
        .unwrap();
        let host = DestinationPattern::parse("labels.example").unwrap();
        let set = CapabilitySet::new(vec![CredentialCapability::new(
            host,
            Arc::new(opened.into_vault()),
        )]);
        let mut req = request("labels.example", HeaderMap::new());
        req.target.path = "/labels//blue".into();
        let reason = set
            .prepare_http_request(&mut req, 0, true, false, |_| Ok(()))
            .err()
            .expect("vault checks its binding");
        assert!(reason.contains("credential selection depends on the request path"));
        assert!(req.headers.is_empty());
    }

    /// Only the credential whose pattern matches applies, and its edits land on the request. Over a
    /// shared vault, another credential would attach the same secret again and collide.
    #[test]
    fn only_the_matching_credential_applies() {
        let (credentials, phantoms) = shared_vault(&["api.github.com", "api.stripe.com"], "real");
        let set = CapabilitySet::new(credentials);
        let mut headers = HeaderMap::new();
        headers.append("Authorization", format!("Bearer {}", phantoms[0]));
        let mut req = request("api.github.com", headers);

        set.apply_to_request(&mut req).unwrap();

        assert_eq!(req.headers.get("authorization"), Some("Bearer real"));
    }

    /// A response is scrubbed only by the credential its request's target matches. Over a shared
    /// vault, another credential would emit a second scrub that collides and refuses the response.
    /// The scrub lands on both the headers and the body.
    #[test]
    fn only_the_matching_credential_scrubs_a_response() {
        let (credentials, _) = shared_vault(&["api.github.com", "api.stripe.com"], "real-secret");
        let set = CapabilitySet::new(credentials);
        let mut headers = HeaderMap::new();
        headers.append("X-Echo", "real-secret");
        let mut res = InterceptedResponse::http(200, headers, b"real-secret".to_vec());

        set.apply_to_response(&mut res, &Target::new("api.github.com", 443))
            .unwrap();

        assert_eq!(res.headers.get("x-echo"), Some("[REDACTED]"));
        assert_eq!(res.body, b"[REDACTED]");
    }

    /// Two controls in one set that both attach to a request refuse it as a collision, so neither
    /// edits the request and neither advisory note survives to overwrite the other. The controls set
    /// different headers, so they collide only on the `accept-encoding` each attachment forces.
    #[test]
    fn two_attaching_controls_in_one_set_collide_and_record_no_note() {
        let advisory = |host: &str, header: &str| {
            let route = RouteSpec::opaque(
                DestinationPattern::parse(host).unwrap(),
                env_locator("secret"),
                InjectMode::header("{}", Some(header.to_string())).unwrap(),
            )
            .phantom_check(credentials::PhantomCheck::Advisory);
            let vault = Vault::open(VaultConfig::new(Backend::local(), "tenant").route(route))
                .unwrap()
                .into_vault();
            CredentialCapability::new(DestinationPattern::parse(host).unwrap(), Arc::new(vault))
        };
        let set = CapabilitySet::new(vec![
            advisory("*.example.com", "X-First"),
            advisory("api.example.com", "X-Second"),
        ]);
        set.validate().unwrap();
        let mut req = request("api.example.com", HeaderMap::new());
        let refusal = set.apply_to_request(&mut req).unwrap_err();
        assert!(refusal.starts_with("mutation collision:"), "{refusal}");
        assert!(req.headers.is_empty(), "a refused request carries no edit");
        assert!(req.advisory_note.is_none());
        #[cfg(feature = "tls-intercept")]
        {
            let refusal = set.apply_exchange_request(&mut req).err().unwrap();
            assert!(refusal.starts_with("mutation collision:"), "{refusal}");
            assert!(req.advisory_note.is_none());
        }
    }

    /// Two credentials of one route are two vaults on one pattern, which loads; one vault registered
    /// twice on one pattern would attach its secret twice, which does not.
    #[test]
    fn validate_refuses_one_vault_registered_twice_on_one_pattern() {
        let one = || header_capability("*.example.com", "secret").0;
        assert!(CapabilitySet::default().validate().is_ok());
        assert!(CapabilitySet::new(vec![one()]).validate().is_ok());
        assert!(
            CapabilitySet::new(vec![one(), header_capability("*.other.com", "s").0])
                .validate()
                .is_ok()
        );
        assert!(
            CapabilitySet::new(vec![one(), one()]).validate().is_ok(),
            "two credentials of one route, each with its own vault, load"
        );
        let (capabilities, _) = shared_vault(&["api.github.com", "api.github.com"], "real");
        assert!(
            CapabilitySet::new(capabilities).validate().is_err(),
            "one vault on one pattern twice must be a config-load error"
        );
    }

    /// One credential of a route on one pattern: a header placement under `header`, checked as
    /// `check` asks. Returns it with its phantom.
    fn credential(
        header: &str,
        secret: &str,
        check: credentials::PhantomCheck,
    ) -> (CredentialCapability, String) {
        let pattern = DestinationPattern::parse("api.datadoghq.com").unwrap();
        let route = RouteSpec::opaque(
            pattern.clone(),
            env_locator(secret),
            InjectMode::header("{}", Some(header.to_string())).unwrap(),
        )
        .phantom_check(check);
        let opened =
            Vault::open(VaultConfig::new(Backend::local(), "tenant").route(route)).unwrap();
        let phantom = opened.phantoms()[0].token().to_string();
        (
            CredentialCapability::new(pattern, Arc::new(opened.into_vault())),
            phantom,
        )
    }

    /// **Two credentials in two headers on one destination are each swapped in**, and the request
    /// carries one `accept-encoding` edit between them.
    #[test]
    fn two_credentials_on_one_destination_each_swap_their_own_header() {
        let (api, api_phantom) = credential("DD-API-KEY", "api-real", PhantomCheck::Strict);
        let (app, app_phantom) = credential("DD-APPLICATION-KEY", "app-real", PhantomCheck::Strict);
        let set = CapabilitySet::new(vec![api, app]);
        set.validate().unwrap();
        let mut headers = HeaderMap::new();
        headers.append("DD-API-KEY", api_phantom.as_str());
        headers.append("DD-APPLICATION-KEY", app_phantom.as_str());
        let mut req = request("api.datadoghq.com", headers);

        set.apply_to_request(&mut req).unwrap();

        assert_eq!(req.headers.get("dd-api-key"), Some("api-real"));
        assert_eq!(req.headers.get("dd-application-key"), Some("app-real"));
        assert_eq!(req.headers.get("accept-encoding"), Some("identity"));
        let text = format!("{:?}", req.headers.iter().collect::<Vec<_>>());
        assert!(!text.contains(&api_phantom) && !text.contains(&app_phantom));
    }

    /// A request missing a required credential's placeholder, or carrying a wrong one, is refused;
    /// a request missing an optional credential's placeholder goes out with the other credential
    /// only.
    #[test]
    fn a_missing_or_wrong_placeholder_refuses_unless_the_credential_is_optional() {
        let foreign =
            "strands_box_0000000000000000000000000000000000000000000000000000000000000000";
        for (check, present, expected) in [
            (PhantomCheck::Strict, None, Err("no phantom token")),
            (PhantomCheck::Strict, Some(foreign), Err("does not match")),
            (PhantomCheck::Optional, Some(foreign), Err("does not match")),
            (PhantomCheck::Optional, None, Ok(None)),
            (PhantomCheck::Optional, Some("own"), Ok(Some("app-real"))),
        ] {
            let (api, api_phantom) = credential("DD-API-KEY", "api-real", PhantomCheck::Strict);
            let (app, app_phantom) = credential("DD-APPLICATION-KEY", "app-real", check);
            let set = CapabilitySet::new(vec![api, app]);
            let mut headers = HeaderMap::new();
            headers.append("DD-API-KEY", api_phantom.as_str());
            match present {
                Some("own") => headers.append("DD-APPLICATION-KEY", app_phantom.as_str()),
                Some(value) => headers.append("DD-APPLICATION-KEY", value),
                None => {}
            }
            let mut req = request("api.datadoghq.com", headers);
            let case = format!("{check:?} with {present:?}");

            match (set.apply_to_request(&mut req), expected) {
                (Err(refusal), Err(reason)) => {
                    assert!(refusal.contains(reason), "{case}: {refusal}");
                }
                (Ok(()), Ok(app)) => {
                    assert_eq!(req.headers.get("dd-api-key"), Some("api-real"), "{case}");
                    assert_eq!(req.headers.get("dd-application-key"), app, "{case}");
                }
                (outcome, expected) => panic!("{case}: got {outcome:?}, expected {expected:?}"),
            }
        }
    }

    /// **An optional credential that attaches nothing leaves the next credential's identity edit**,
    /// whatever order the route's credentials run in, so the response arrives uncompressed.
    #[test]
    fn an_optional_credential_that_attaches_nothing_keeps_the_next_identity_edit() {
        for optional_first in [true, false] {
            let (api, api_phantom) = credential("DD-API-KEY", "api-real", PhantomCheck::Strict);
            let (app, _) = credential("DD-APPLICATION-KEY", "app-real", PhantomCheck::Optional);
            let credentials = if optional_first {
                vec![app, api]
            } else {
                vec![api, app]
            };
            let set = CapabilitySet::new(credentials);
            let mut headers = HeaderMap::new();
            headers.append("DD-API-KEY", api_phantom.as_str());
            headers.append("accept-encoding", "gzip");
            let mut req = request("api.datadoghq.com", headers);

            set.apply_to_request(&mut req).unwrap();

            assert_eq!(req.headers.get("dd-api-key"), Some("api-real"));
            assert_eq!(
                req.headers.get("accept-encoding"),
                Some("identity"),
                "optional first: {optional_first}"
            );
        }
    }

    /// **A request that an optional credential skips still asks for an uncompressed response**, so
    /// a client that offers gzip gets its response rather than a refusal.
    #[test]
    fn a_request_an_optional_credential_skips_still_forces_identity() {
        let (app, _) = credential("DD-APPLICATION-KEY", "app-real", PhantomCheck::Optional);
        let set = CapabilitySet::new(vec![app]);
        let mut headers = HeaderMap::new();
        headers.append("accept-encoding", "gzip");
        let mut req = request("api.datadoghq.com", headers);

        set.apply_to_request(&mut req).unwrap();

        assert_eq!(req.headers.get("dd-application-key"), None);
        assert_eq!(req.headers.get("accept-encoding"), Some("identity"));
    }

    #[cfg(feature = "tls-intercept")]
    mod streaming {
        use super::*;
        use crate::capability::credential::tests::advisory_header_capability;

        // Build the response state without the request fold, which refuses two attachments as a
        // collision (`two_attaching_controls_in_one_set_collide_and_record_no_note`). The gateway
        // never reaches this state; these tests pin `controls` for more than one scrubber.
        fn overlapping_response(set: &CapabilitySet, target: &Target) -> ExchangeResponse {
            let req = request(&target.host, HeaderMap::new());
            let mut response = ExchangeResponse::Unmatched;
            for credential in set.matching(&target.as_destination()) {
                let edits = credential.on_request(&req, RequestMode::Paired).unwrap();
                response.capture(edits.redactor);
            }
            response
        }

        #[test]
        fn redactors_preserve_the_whole_body_capability_order() {
            for reverse in [false, true] {
                let mut credentials = vec![
                    advisory_header_capability("*.example.com", "red").0,
                    advisory_header_capability("api.example.com", "[REDACTED]-blue").0,
                ];
                if reverse {
                    credentials.reverse();
                }
                let set = CapabilitySet::new(credentials);
                set.validate().unwrap();
                let target = Target::new("api.example.com", 443);
                let mut baseline =
                    InterceptedResponse::http(200, HeaderMap::new(), b"red-blue".to_vec());
                set.apply_to_response(&mut baseline, &target).unwrap();

                let controls = overlapping_response(&set, &target)
                    .controls(200, &mut HeaderMap::new())
                    .unwrap();
                let mut body = b"red-blue".to_vec();
                for mut redactor in controls.redactors {
                    let mut scrubbed = redactor.push(&body);
                    scrubbed.extend(redactor.finish());
                    body = scrubbed;
                }
                assert_eq!(body, baseline.body);
                assert_eq!(
                    body.as_slice(),
                    if reverse {
                        b"[REDACTED]-blue".as_slice()
                    } else {
                        b"[REDACTED]".as_slice()
                    }
                );
            }
        }

        /// Two credentials whose secrets overlap in one echoed header mask it against its
        /// original value, in either order, on both the streaming and the whole-response path.
        #[test]
        fn overlapping_secrets_in_one_header_are_masked_as_one_stretch() {
            for reverse in [false, true] {
                let mut credentials = vec![
                    advisory_header_capability("*.example.com", "abc123").0,
                    advisory_header_capability("api.example.com", "123xyz").0,
                ];
                if reverse {
                    credentials.reverse();
                }
                let set = CapabilitySet::new(credentials);
                let target = Target::new("api.example.com", 443);
                let mut headers = HeaderMap::new();
                headers.append("X-Echo", "echo abc123xyz end");
                headers.append("X-Other", "red-blue");
                let mut baseline = InterceptedResponse::http(200, headers.clone(), Vec::new());
                set.apply_to_response(&mut baseline, &target).unwrap();
                overlapping_response(&set, &target)
                    .controls(200, &mut headers)
                    .unwrap();
                assert_eq!(headers.get("x-echo"), Some("echo [REDACTED] end"));
                assert_eq!(headers.get("x-other"), Some("red-blue"));
                assert_eq!(headers, baseline.headers);
            }
        }

        /// Two values of one header that each hold a secret would need two edits of one name, so
        /// both paths refuse the response and leave the headers as they were.
        #[test]
        fn a_repeated_header_holding_a_secret_twice_is_refused_on_both_paths() {
            let set = CapabilitySet::new(vec![
                advisory_header_capability("api.example.com", "abc123").0,
            ]);
            let target = Target::new("api.example.com", 443);
            let mut headers = HeaderMap::new();
            headers.append("X-Echo", "first abc123");
            headers.append("X-Echo", "second abc123");
            let original = headers.clone();
            let mut baseline = InterceptedResponse::http(200, original.clone(), Vec::new());
            let expected = set.apply_to_response(&mut baseline, &target).unwrap_err();
            let actual = overlapping_response(&set, &target)
                .controls(200, &mut headers)
                .unwrap_err();
            assert!(expected.starts_with("mutation collision:"), "{expected}");
            assert_eq!(actual.body(), b"response blocked by egress control");
            assert_eq!(actual, ResponseRefusal::Edit(expected));
            assert_eq!(headers, original);
            assert_eq!(baseline.headers, original);
        }

        /// A header name that holds a credential, in any letter case and whether or not the name
        /// holds other text around it, refuses the response on both paths, each with its own whole
        /// reason, and leaves the headers as they were.
        #[test]
        fn a_credential_in_a_header_name_is_refused_on_both_paths() {
            let set = CapabilitySet::new(vec![
                advisory_header_capability("api.example.com", "Abc123").0,
            ]);
            let target = Target::new("api.example.com", 443);
            for name in ["Abc123", "x-abc123-echo", "ABC123"] {
                let mut headers = HeaderMap::new();
                headers.append("content-type", "text/plain");
                headers.append(name, "1");
                let original = headers.clone();
                let mut baseline = InterceptedResponse::http(200, original.clone(), Vec::new());
                assert_eq!(
                    set.apply_to_response(&mut baseline, &target),
                    Err(
                        "credential denied: a response header name holds a credential the \
                         response is scanned for, which cannot be replaced in place; the \
                         response is refused"
                            .to_string()
                    ),
                    "{name}"
                );
                let refusal = overlapping_response(&set, &target)
                    .controls(200, &mut headers)
                    .unwrap_err();
                assert_eq!(refusal, ResponseRefusal::HeaderName, "{name}");
                assert_eq!(
                    refusal.body(),
                    b"response blocked by egress control: a header name holds a credential"
                );
                assert_eq!(headers, original, "{name}");
                assert_eq!(baseline.headers, original, "{name}");
            }
        }

        /// A header name that holds only part of the credential, and a value that holds all of it,
        /// do not refuse the response: the value is replaced as before.
        #[test]
        fn a_header_name_with_part_of_a_credential_is_delivered() {
            let set = CapabilitySet::new(vec![
                advisory_header_capability("api.example.com", "Abc123").0,
            ]);
            let target = Target::new("api.example.com", 443);
            let mut headers = HeaderMap::new();
            headers.append("x-abc12", "Abc123");
            let mut expected = HeaderMap::new();
            expected.append("x-abc12", "[REDACTED]");
            let mut baseline = InterceptedResponse::http(200, headers.clone(), Vec::new());
            assert_eq!(set.apply_to_response(&mut baseline, &target), Ok(()));
            assert_eq!(baseline.headers, expected);
            overlapping_response(&set, &target)
                .controls(200, &mut headers)
                .unwrap();
            assert_eq!(headers, expected);
        }

        /// An optional bearer token route to `api.example.com` whose stand-in daemon gives
        /// `first` for three seconds and then `second`, with its vault and the placeholder.
        fn token_route_set(first: &str, second: &str) -> (CapabilitySet, Arc<Vault>, String) {
            use std::io::{BufRead, BufReader, Write};
            use std::sync::atomic::{AtomicU32, Ordering};
            use std::time::{Duration, SystemTime};

            static NEXT: AtomicU32 = AtomicU32::new(0);
            let socket = std::env::temp_dir().join(format!(
                "box-test-names-{}-{}.sock",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_file(&socket);
            let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
            let tokens = [first.to_owned(), second.to_owned()];
            std::thread::spawn(move || {
                for (index, token) in tokens.into_iter().enumerate() {
                    let (mut stream, _) = listener.accept().unwrap();
                    let mut request = Vec::new();
                    let _ =
                        BufReader::new(stream.try_clone().unwrap()).read_until(b'\n', &mut request);
                    let expires_at = if index == 0 {
                        let since_epoch = SystemTime::now()
                            .duration_since(SystemTime::UNIX_EPOCH)
                            .unwrap();
                        let utc = rcgen::date_time_ymd(1970, 1, 1)
                            + Duration::from_secs(since_epoch.as_secs() + 3);
                        format!(
                            "{}T{:02}:{:02}:{:02}Z",
                            utc.date(),
                            utc.hour(),
                            utc.minute(),
                            utc.second()
                        )
                    } else {
                        "2099-01-01T00:00:00Z".to_owned()
                    };
                    let reply = format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"credential\":\"echo\",\
                         \"material\":{{\"type\":\"access_token\",\"token\":\"{token}\",\
                         \"token_type\":\"Bearer\"}},\"expires_at\":\"{expires_at}\"}}}}\n"
                    );
                    stream.write_all(reply.as_bytes()).unwrap();
                }
            });
            let opened = Vault::open(
                VaultConfig::new(Backend::local(), "tenant")
                    .credsd_socket(socket)
                    .route(
                        RouteSpec::opaque(
                            DestinationPattern::parse("api.example.com").unwrap(),
                            credentials::Locator::parse_uri("credsd://echo").unwrap(),
                            InjectMode::header("Bearer {}", None).unwrap(),
                        )
                        .phantom_check(PhantomCheck::Optional),
                    ),
            )
            .unwrap();
            let placeholder = opened.phantoms()[0].token().to_owned();
            let store = Arc::new(opened.into_vault());
            let set = CapabilitySet::new(vec![CredentialCapability::new(
                DestinationPattern::parse("api.example.com").unwrap(),
                Arc::clone(&store),
            )]);
            (set, store, placeholder)
        }

        /// The token `store` attaches to a request to `api.example.com` that holds `placeholder`.
        fn attached_token(store: &Vault, placeholder: &str) -> Option<String> {
            let headers = [("authorization".to_owned(), format!("Bearer {placeholder}"))];
            let outbound = credentials::Outbound {
                destination: credentials::Destination {
                    host: "api.example.com",
                    port: 443,
                    path: "/",
                },
                method: "GET",
                url: "https://api.example.com/",
                query: "",
                headers: &headers,
                body: &[],
            };
            let (attachment, _) = store.attach_with_redactor(outbound).ok()??;
            let (_, value) = attachment.set_headers().next()?;
            Some(value.as_str().trim_start_matches("Bearer ").to_owned())
        }

        /// Whether a reply with a header named `name` is refused by the whole-response path and
        /// by a streamed response whose request was sent now.
        fn name_is_refused(set: &CapabilitySet, target: &Target, name: &str) -> [bool; 2] {
            let mut headers = HeaderMap::new();
            headers.append("content-type", "text/plain");
            headers.append(name, "1");
            let mut whole = InterceptedResponse::http(200, headers.clone(), Vec::new());
            let whole = set.apply_to_response(&mut whole, target)
                == Err(
                    "credential denied: a response header name holds a credential the response \
                     is scanned for, which cannot be replaced in place; the response is refused"
                        .to_string(),
                );
            let streamed = matches!(
                overlapping_response(set, target).controls(200, &mut headers),
                Err(ResponseRefusal::HeaderName)
            );
            [whole, streamed]
        }

        /// A reply whose header name holds a token that a credsd token route keeps is refused on
        /// both paths: the held token, a token read after the request was sent, and an earlier
        /// token within its 30 seconds.
        #[test]
        fn a_kept_credsd_token_in_a_header_name_is_refused_on_both_paths() {
            let (first, second) = (
                "fake-first-token-0123456789",
                "fake-second-token-0123456789",
            );
            let (set, store, placeholder) = token_route_set(first, second);
            let target = Target::new("api.example.com", 443);
            let (first_name, second_name) = (format!("x-{first}"), format!("X-{second}-Echo"));
            assert_eq!(name_is_refused(&set, &target, &first_name), [true; 2]);
            assert_eq!(name_is_refused(&set, &target, &second_name), [false; 2]);
            // This request is sent while the first token is the only one Box holds.
            let sent_before = overlapping_response(&set, &target);

            // The first token expires within three seconds, and a request then reads the second.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            while attached_token(&store, &placeholder).as_deref() != Some(second) {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the second token is read"
                );
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            assert_eq!(name_is_refused(&set, &target, &second_name), [true; 2]);
            // The first token is an earlier one now, kept for 30 seconds past its expiry.
            assert_eq!(name_is_refused(&set, &target, &first_name), [true; 2]);
            assert_eq!(
                name_is_refused(&set, &target, "x-fake-first-token-012345678"),
                [false; 2],
                "part of a token"
            );
            // The headers of the earlier request arrive after the read.
            let mut headers = HeaderMap::new();
            headers.append(second_name, "1");
            assert_eq!(
                sent_before.controls(200, &mut headers).unwrap_err(),
                ResponseRefusal::HeaderName
            );
        }

        /// A `basic_auth` route to `api.example.com` whose stored `user:password` text is `pair`.
        fn basic_auth_set(pair: &str) -> CapabilitySet {
            opaque_set(pair, InjectMode::basic_auth())
        }

        /// A route to `api.example.com` that places the stored `secret` as `inject` says.
        fn opaque_set(secret: &str, inject: InjectMode) -> CapabilitySet {
            let opened = Vault::open(
                VaultConfig::new(Backend::local(), "tenant").route(
                    RouteSpec::opaque(
                        DestinationPattern::parse("api.example.com").unwrap(),
                        env_locator(secret),
                        inject,
                    )
                    .phantom_check(PhantomCheck::Advisory),
                ),
            )
            .unwrap();
            CapabilitySet::new(vec![CredentialCapability::new(
                DestinationPattern::parse("api.example.com").unwrap(),
                Arc::new(opened.into_vault()),
            )])
        }

        /// A `basic_auth` route whose password is one letter still delivers a reply whose header
        /// names hold that letter or the user name, and refuses one whose header name holds the
        /// base64 value of the whole credential.
        #[test]
        fn header_names_are_not_checked_for_one_part_of_a_basic_auth_pair() {
            let set = basic_auth_set("fake-api-key-012345678:X");
            let target = Target::new("api.example.com", 443);
            let mut headers = HeaderMap::new();
            headers.append("x-fake-api-key-012345678", "1");
            headers.append("x-request-id", "abc");
            headers.append("content-type", "application/json");
            let mut res = InterceptedResponse::http(200, headers.clone(), Vec::new());
            assert_eq!(set.apply_to_response(&mut res, &target), Ok(()));
            let mut live = headers.clone();
            overlapping_response(&set, &target)
                .controls(200, &mut live)
                .unwrap();
            assert_eq!(live, headers);
            // The base64 value of the pair (24 bytes, so no `=` padding) in a name is still refused.
            headers.append("x-zmfrzs1hcgkta2v5ltaxmjm0nty3odpy", "1");
            let mut res = InterceptedResponse::http(200, headers.clone(), Vec::new());
            assert_eq!(
                set.apply_to_response(&mut res, &target),
                Err(
                    "credential denied: a response header name holds a credential the response \
                     is scanned for, which cannot be replaced in place; the response is refused"
                        .to_string()
                )
            );
            assert_eq!(
                overlapping_response(&set, &target)
                    .controls(200, &mut headers)
                    .unwrap_err(),
                ResponseRefusal::HeaderName
            );
        }

        /// A `basic_auth` route stored as `<key>:`, as for an API that takes its key as the user
        /// name, refuses a reply whose header name holds the key, and delivers one whose header
        /// name holds all but its last character.
        #[test]
        fn header_names_are_checked_for_a_basic_auth_user_name_with_an_empty_password() {
            assert_a_name_with_the_whole_key_is_refused("fake-api-key-012345678:");
        }

        /// A `basic_auth` route stored as `:<key>`, with an empty user name, does the same.
        #[test]
        fn header_names_are_checked_for_a_basic_auth_password_with_an_empty_user_name() {
            assert_a_name_with_the_whole_key_is_refused(":fake-api-key-012345678");
        }

        /// A `query_param` route refuses a reply whose header name holds the credential as
        /// stored, and delivers one whose header name holds all but its last character.
        #[test]
        fn header_names_are_checked_for_a_query_param_credential_as_stored() {
            assert_a_name_is_refused(
                &opaque_set(
                    "fake-api-key-012345678",
                    InjectMode::query_param("api_key").unwrap(),
                ),
                "x-fake-api-key-01234567",
                "x-fake-api-key-012345678",
            );
        }

        /// A `query_param` route whose credential holds `/` and `+` refuses a reply whose header
        /// name holds its percent-encoded spelling, here with lowercase hex digits.
        #[test]
        fn header_names_are_checked_for_a_percent_encoded_query_param_credential() {
            assert_a_name_is_refused(
                &opaque_set(
                    "fake/api+key-012345678",
                    InjectMode::query_param("api_key").unwrap(),
                ),
                "x-fake%2fapi%2bkey-01234567",
                "x-fake%2fapi%2bkey-012345678",
            );
        }

        /// On both response paths, a `basic_auth` route storing `pair` delivers a reply whose
        /// header name holds `fake-api-key-01234567` and refuses one whose header name holds
        /// `fake-api-key-012345678`.
        fn assert_a_name_with_the_whole_key_is_refused(pair: &str) {
            assert_a_name_is_refused(
                &basic_auth_set(pair),
                "x-fake-api-key-01234567",
                "x-fake-api-key-012345678",
            );
        }

        /// On both response paths, `set` delivers a reply with the header name `delivered` and
        /// refuses one that also has the header name `refused`.
        fn assert_a_name_is_refused(
            set: &CapabilitySet,
            delivered: &'static str,
            refused: &'static str,
        ) {
            let target = Target::new("api.example.com", 443);
            let mut headers = HeaderMap::new();
            headers.append(delivered, "1");
            headers.append("x-request-id", "abc");
            let mut res = InterceptedResponse::http(200, headers.clone(), Vec::new());
            assert_eq!(set.apply_to_response(&mut res, &target), Ok(()));
            let mut live = headers.clone();
            overlapping_response(set, &target)
                .controls(200, &mut live)
                .unwrap();
            assert_eq!(live, headers);
            headers.append(refused, "1");
            let mut res = InterceptedResponse::http(200, headers.clone(), Vec::new());
            assert_eq!(
                set.apply_to_response(&mut res, &target),
                Err(
                    "credential denied: a response header name holds a credential the response \
                     is scanned for, which cannot be replaced in place; the response is refused"
                        .to_string()
                )
            );
            assert_eq!(
                overlapping_response(set, &target)
                    .controls(200, &mut headers)
                    .unwrap_err(),
                ResponseRefusal::HeaderName
            );
        }

        #[test]
        fn only_matching_capabilities_produce_response_controls() {
            let (credentials, phantoms) =
                shared_vault(&["api.github.com", "api.stripe.com"], "real-secret");
            let target = Target::new("api.github.com", 443);
            let mut headers = HeaderMap::new();
            headers.append("X-Echo", "real-secret");
            headers.append("Content-Encoding", "gzip");

            let set = CapabilitySet::new(credentials);
            let mut outside = request("unmatched.example.com", HeaderMap::new());
            let mut original = headers.clone();
            let off_route = set
                .apply_exchange_request(&mut outside)
                .unwrap()
                .controls(200, &mut original)
                .unwrap();
            assert_eq!(original, headers);
            assert!(off_route.redactors.is_empty());
            assert!(!off_route.requires_empty_body);

            let mut outbound = HeaderMap::new();
            outbound.append("Authorization", format!("Bearer {}", phantoms[0]));
            let mut req = request(&target.host, outbound);
            let mut baseline = InterceptedResponse::http(200, headers.clone(), Vec::new());
            set.apply_to_response(&mut baseline, &target).unwrap();
            let controls = set
                .apply_exchange_request(&mut req)
                .unwrap()
                .controls(200, &mut headers)
                .unwrap();
            assert_eq!(controls.redactors.len(), 1);
            assert!(controls.requires_empty_body);
            assert_eq!(headers, baseline.headers);
        }

        #[test]
        fn encoded_body_refusal_does_not_depend_on_an_opaque_binding() {
            let vault = Vault::open(VaultConfig::new(Backend::local(), "tenant"))
                .unwrap()
                .into_vault();
            let set = CapabilitySet::new(vec![CredentialCapability::new(
                DestinationPattern::parse("api.example.com").unwrap(),
                Arc::new(vault),
            )]);
            let target = Target::new("api.example.com", 443);
            for (encodings, must_be_empty) in [
                (&["gzip"][..], true),
                (&["identity, br"], true),
                (&["identity", "gzip"], true),
                (&["", "br"], true),
                (&["IDENTITY"], false),
                (&["identity", ""], false),
            ] {
                let mut headers = HeaderMap::new();
                for encoding in encodings {
                    headers.append("Content-Encoding", *encoding);
                }
                let mut baseline = InterceptedResponse::http(200, headers.clone(), vec![1]);
                assert_eq!(
                    set.apply_to_response(&mut baseline, &target).is_err(),
                    must_be_empty
                );
                let controls = set
                    .apply_exchange_request(&mut request(&target.host, HeaderMap::new()))
                    .unwrap()
                    .controls(200, &mut headers)
                    .unwrap();
                assert!(controls.redactors.is_empty());
                assert_eq!(controls.requires_empty_body, must_be_empty);
            }
        }

        #[test]
        fn encoding_is_checked_before_its_header_value_is_redacted() {
            for (secret, requires_empty_body) in [("gzip", true), ("identity", false)] {
                let (capability, phantom) = header_capability("api.example.com", secret);
                let set = CapabilitySet::new(vec![capability]);
                let mut outbound = HeaderMap::new();
                outbound.append("Authorization", format!("Bearer {phantom}"));
                let mut req = request("api.example.com", outbound);
                let mut headers = HeaderMap::new();
                headers.append("Content-Encoding", secret);
                let controls = set
                    .apply_exchange_request(&mut req)
                    .unwrap()
                    .controls(200, &mut headers)
                    .unwrap();
                assert_eq!(headers.get("content-encoding"), Some("[REDACTED]"));
                assert_eq!(controls.requires_empty_body, requires_empty_body);
            }
        }
    }
}
