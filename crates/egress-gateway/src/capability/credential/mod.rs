//! [`CredentialCapability`] — the phantom→real swap at the boundary, via the `credentials` vault.

use std::sync::Arc;

use credentials::{DestinationPattern, Inbound, Outbound, ResponseRedactor, Vault};
use zeroize::{Zeroize, Zeroizing};

use super::RequestMode;
use crate::boundary::{InterceptedRequest, InterceptedResponse, Mutation, Target};

/// The `accept-encoding` every credentialed request carries.
pub(super) const IDENTITY_ENCODING: &str = "identity";

/// The credential-injection capability.
pub struct CredentialCapability {
    pattern: DestinationPattern,
    store: Arc<Vault>,
}

/// Staged edits, the advisory reason, and the scrubber for this attachment.
#[derive(Debug, Default)]
pub(super) struct RequestEdits {
    pub(super) mutations: Vec<Mutation>,
    pub(super) advisory: Option<String>,
    pub(super) redactor: Option<ResponseRedactor>,
}

impl CredentialCapability {
    /// Build a `CredentialCapability` scoped to `pattern`, resolving against the vault `store`.
    pub fn new(pattern: DestinationPattern, store: Arc<Vault>) -> Self {
        Self { pattern, store }
    }

    #[cfg(feature = "tls-intercept")]
    pub(super) fn restricts_path_on(&self, destination: &credentials::Destination<'_>) -> bool {
        self.pattern.restricts_path_on(destination)
            || (self.pattern.matches(destination) && self.store.restricts_path_on(destination))
    }

    /// The destination pattern selecting which requests this capability governs — a
    /// `credentials::DestinationPattern`, so the proxy and the vault use the **same** matcher.
    pub(super) fn pattern(&self) -> &DestinationPattern {
        &self.pattern
    }

    /// Whether this capability signs `req` rather than swapping a placeholder, so it runs after
    /// every other credential of its destination has attached.
    pub(super) fn signs(&self, req: &InterceptedRequest) -> bool {
        self.store.signs(&req.target.as_destination())
    }

    /// Whether `other` registers this capability's vault on this capability's pattern again.
    pub(super) fn duplicates(&self, other: &Self) -> bool {
        self.pattern == other.pattern && Arc::ptr_eq(&self.store, &other.store)
    }

    /// The request edits, retaining a redactor for any rotating credential attached.
    pub(super) fn on_request(
        &self,
        req: &InterceptedRequest,
        mode: RequestMode,
    ) -> Result<RequestEdits, String> {
        // Not applicable to this request → no edits. A mutation capability simply does not act
        // off-route.
        if !self.pattern.matches(&req.target.as_destination()) {
            return Ok(RequestEdits::default());
        }

        // The vault signs these headers, so each one must already hold the value that goes on the
        // wire, including the `accept-encoding` this capability forces.
        let headers = headers_for_signing(req.headers.iter());
        let url = req.target.url();
        let outbound = Outbound {
            destination: req.target.as_destination(),
            method: &req.method,
            url: &url,
            query: &req.target.query,
            headers: &headers,
            body: &req.body,
        };
        // `headers` wipes its value copies on drop (`SigningHeaders`); it outlives this `Outbound`.
        self.edits_for(outbound, mode)
    }

    /// The SigV4 edits for a re-routed request whose `Host` the gateway has already rewritten to the
    /// backend. `outbound` presents the BACKEND host and the forwarded path, so the backend vault's
    /// signed route (keyed on the backend host) matches and signs over exactly the bytes the backend
    /// receives. A backend carrying no signing auth matches nothing and returns no edits. The edits
    /// carry the scrubber for the backend's response, which can echo the signing credentials. Used
    /// only by the `tls-intercept` backend signature pass.
    #[cfg(feature = "tls-intercept")]
    pub(super) fn on_backend_request(
        &self,
        outbound: Outbound<'_>,
    ) -> Result<RequestEdits, String> {
        self.edits_for(outbound, RequestMode::Paired)
    }

    /// Convert the vault attachment into staged request edits.
    fn edits_for(&self, outbound: Outbound<'_>, mode: RequestMode) -> Result<RequestEdits, String> {
        let attachment = match mode {
            RequestMode::Unpaired => self
                .store
                .attach_for(outbound)
                .map(|attachment| attachment.map(|attachment| (attachment, None))),
            #[cfg(feature = "tls-intercept")]
            RequestMode::Paired => self.store.attach_with_redactor(outbound),
        };
        match attachment {
            // The vault governs no credential for this destination.
            Ok(None) => Ok(RequestEdits::default()),
            Ok(Some((attachment, redactor))) => {
                let advisory = attachment.advisory_reason().map(str::to_string);
                let mut mutations = Vec::new();
                // Strips first: the phantom must be gone before the real secret is set, and for a
                // signed route every inbound signing artifact must be gone before the signature lands.
                for name in attachment.strip_headers() {
                    mutations.push(Mutation::StripHeader {
                        name: name.to_string(),
                    });
                }
                for name in attachment.strip_query() {
                    mutations.push(Mutation::StripQueryParam {
                        name: name.to_string(),
                    });
                }
                // The vault vends each secret-bearing value as `&Zeroizing<String>`, and the mutation
                // holds the same type — so this clones the wrapper, not the bare bytes, and the copy
                // is wiped when the mutation drops. `value.to_string()` also compiles here (the
                // wrapper derefs) and would produce a plain `String` freed without scrubbing.
                for (name, value) in attachment.set_headers() {
                    mutations.push(Mutation::SetHeader {
                        name: name.to_string(),
                        value: value.clone(),
                    });
                }
                if let Some(path) = attachment.rewrite_path_to() {
                    mutations.push(Mutation::RewritePath { path: path.clone() });
                }
                for (name, value) in attachment.set_query() {
                    mutations.push(Mutation::AddQueryParam {
                        name: name.to_string(),
                        value: value.clone(),
                    });
                }
                // The leak-back scrub reads the response as plain bytes, so the origin must not encode it.
                mutations.push(Mutation::SetHeader {
                    name: "accept-encoding".to_string(),
                    value: Zeroizing::new(IDENTITY_ENCODING.to_string()),
                });
                Ok(RequestEdits {
                    mutations,
                    advisory,
                    redactor,
                })
            }
            // An ambiguous binding, a missing or mismatched phantom, an underivable signing scope, or a
            // signer error. Every one of them means the request must not go out carrying this
            // credential. The vault's messages are non-secret by construction.
            Err(err) => Err(err.to_string()),
        }
    }

    /// Whether `other` resolves against the same vault, so its secrets are already scanned for.
    pub(super) fn shares_store(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.store, &other.store)
    }

    /// Whether this credential's vault scans a response from `target`'s host and port for a fixed
    /// secret, on any path, without building a scrubber.
    pub(super) fn scans_host(&self, target: &Target) -> bool {
        self.store.scans_host(&target.host, target.port)
    }

    /// One scrubber per fixed secret this credential's vault scans a response from `target`'s host
    /// and port for, on any path. The vault's own routes decide which hosts and ports those are. With `attached`, the
    /// request's own attachment already scans for the secret bound to `target`, so it is left out
    /// and the stream holds no second tail for it.
    pub(super) fn host_redactors(&self, target: &Target, attached: bool) -> Vec<ResponseRedactor> {
        let destination = target.as_destination();
        let mut redactors = self.store.other_route_redactors(destination);
        if !attached {
            redactors.extend(self.store.response_redactor(destination));
        }
        redactors
    }

    /// The body scrub of `res`, the response from `target`'s host and port, rewritten in place, or
    /// why it must not reach the workload. The set masks headers across all its credentials at
    /// once, and calls this only for a credential whose route matched the request or whose vault
    /// holds a fixed secret for the host and port: a server can echo on one path a secret it got
    /// on another.
    pub(super) fn on_response(
        &self,
        res: &mut InterceptedResponse,
        target: &Target,
    ) -> std::result::Result<(), String> {
        if !res.body.is_empty()
            && let Some(encoding) = content_encoding(&res.headers)
        {
            return Err(format!(
                "the response to a credentialed request arrived with Content-Encoding {encoding}, \
                 which the leak-back scrub cannot read; it is refused rather than delivered unscanned"
            ));
        }
        // The vault scans for every fixed secret it can send to this host and port. Headers are the set's to
        // mask, so none are copied here.
        let inbound = Inbound {
            destination: target.as_destination(),
            headers: &[],
            body: &res.body,
        };

        if let Some(scrubbed) = self
            .store
            .redact_leaks(inbound)
            .and_then(|redactions| redactions.body().map(<[u8]>::to_vec))
        {
            res.body = scrubbed;
        }
        Ok(())
    }
}

/// Whether `mutation` is the `accept-encoding: identity` edit every attachment carries.
pub(super) fn forces_identity(mutation: &Mutation) -> bool {
    matches!(
        mutation,
        Mutation::SetHeader { name, value }
            if name.eq_ignore_ascii_case("accept-encoding") && value.as_str() == IDENTITY_ENCODING
    )
}

/// The request headers to sign over: every header except `accept-encoding` and `content-length`,
/// then `identity` forced. The signer gets each header that leaves, with its wire value, and signs
/// all but the headers that botocore does not sign. `accept-encoding` is re-added as `identity`
/// (the scrub needs an unencoded response). `content-length` is dropped because the forwarding
/// layer owns it — `write_request` refreshes it, and omits it entirely on a bodyless request — so
/// signing the workload's value would attest a header the request may not send, which a strict
/// SigV4 verifier rejects. AWS SDKs likewise leave `content-length` unsigned.
pub(super) fn headers_for_signing<'a>(
    headers: impl Iterator<Item = (&'a str, &'a str)>,
) -> SigningHeaders {
    let mut out: Vec<(String, String)> = headers
        .filter(|(name, _)| {
            !name.eq_ignore_ascii_case("accept-encoding")
                && !name.eq_ignore_ascii_case("content-length")
        })
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect();
    out.push(("accept-encoding".to_string(), IDENTITY_ENCODING.to_string()));
    SigningHeaders(out)
}

/// The signing headers, with every value copy wiped on drop. The signer needs a
/// `&[(String, String)]` slice ([`Outbound::headers`](credentials::Outbound)), so the values cannot
/// each be `Zeroizing`; a re-routed `env://` backend token can sit in a copied value, so the whole
/// buffer is wiped on drop instead of freed un-scrubbed.
pub(super) struct SigningHeaders(Vec<(String, String)>);

impl std::ops::Deref for SigningHeaders {
    type Target = [(String, String)];
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for SigningHeaders {
    fn drop(&mut self) {
        for (_, value) in &mut self.0 {
            value.zeroize();
        }
    }
}

/// The first `Content-Encoding` value, over every repeated header, naming a non-`identity` coding.
pub(super) fn content_encoding(headers: &crate::boundary::HeaderMap) -> Option<&str> {
    headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-encoding"))
        .map(|(_, value)| value)
        .find(|value| {
            value
                .split(',')
                .map(str::trim)
                .any(|coding| !coding.is_empty() && !coding.eq_ignore_ascii_case("identity"))
        })
        .map(str::trim)
}

#[cfg(test)]
pub(super) mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use credentials::{Backend, InjectMode, Locator, PhantomCheck, RouteSpec, VaultConfig};

    use super::*;
    use crate::boundary::HeaderMap;
    use crate::capability::CapabilitySet;

    /// Place `secret` in a uniquely-named environment variable and return its `env://` locator.
    pub(in crate::capability) fn env_locator(secret: &str) -> Locator {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            "CREDENTIAL_CAPABILITY_TEST_{}",
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        // SAFETY: the name is unique to this call, so no other test reads or writes it.
        unsafe { std::env::set_var(&name, secret) };
        Locator::parse_uri(&format!("env://{name}")).unwrap()
    }

    fn pattern(dest: &str) -> DestinationPattern {
        DestinationPattern::parse(dest).unwrap()
    }

    /// A capability over one opaque header route; returns it with the minted phantom.
    pub(in crate::capability) fn header_capability(
        dest: &str,
        secret: &str,
    ) -> (CredentialCapability, String) {
        let opened = Vault::open(
            VaultConfig::new(Backend::local(), "tenant").route(RouteSpec::opaque(
                pattern(dest),
                env_locator(secret),
                InjectMode::header("Bearer {}".to_string(), None)
                    .expect("a valid header placement"),
            )),
        )
        .unwrap();
        let phantom = opened.phantoms()[0].token().to_string();
        (
            CredentialCapability::new(pattern(dest), Arc::new(opened.into_vault())),
            phantom,
        )
    }

    /// A capability over one opaque header route in `advisory` mode; returns it with the phantom.
    pub(in crate::capability) fn advisory_header_capability(
        dest: &str,
        secret: &str,
    ) -> (CredentialCapability, String) {
        let opened = Vault::open(
            VaultConfig::new(Backend::local(), "tenant").route(
                RouteSpec::opaque(
                    pattern(dest),
                    env_locator(secret),
                    InjectMode::header("Bearer {}".to_string(), None)
                        .expect("a valid header placement"),
                )
                .phantom_check(PhantomCheck::Advisory),
            ),
        )
        .unwrap();
        let phantom = opened.phantoms()[0].token().to_string();
        (
            CredentialCapability::new(pattern(dest), Arc::new(opened.into_vault())),
            phantom,
        )
    }

    /// Assert that `outcome` swaps in the real secret and strips the placeholder location.
    fn assert_swapped_to_real_secret(outcome: &Result<RequestEdits, String>) {
        let edits = &outcome
            .as_ref()
            .expect("advisory must inject, not refuse")
            .mutations;
        assert!(
            edits.iter().any(|m| matches!(
                m,
                Mutation::SetHeader { name, value }
                    if name == "Authorization" && value.as_str() == "Bearer real-secret"
            )),
            "the real secret must be attached: {edits:?}"
        );
        assert!(
            edits
                .iter()
                .any(|m| matches!(m, Mutation::StripHeader { name } if name == "Authorization")),
            "the placeholder location must be stripped: {edits:?}"
        );
    }

    fn request(host: &str, headers: HeaderMap) -> InterceptedRequest {
        InterceptedRequest {
            target: Target::new(host, 443),
            method: "GET".to_string(),
            headers,
            body: Vec::new(),
            advisory_note: None,
        }
    }

    /// The happy path: a request presenting the phantom gets the real secret, and the phantom is
    /// stripped rather than left beside it.
    #[test]
    fn a_matching_phantom_is_swapped_for_the_real_secret() {
        let (capability, phantom) = header_capability("api.github.com", "real-secret");
        let mut headers = HeaderMap::new();
        headers.append("Authorization", format!("Bearer {phantom}"));
        let req = request("api.github.com", headers);

        let outcome = capability.on_request(&req, RequestMode::Unpaired);

        let edits = outcome.expect("the happy path produces edits").mutations;
        assert!(
            edits.iter().any(|m| matches!(
                m,
                Mutation::SetHeader { name, value }
                    if name == "Authorization" && value.as_str() == "Bearer real-secret"
            )),
            "the real secret must be attached: {edits:?}"
        );
        assert!(
            edits
                .iter()
                .any(|m| matches!(m, Mutation::StripHeader { name } if name == "Authorization")),
            "the phantom must be stripped, not left beside the secret: {edits:?}"
        );
        // Strips precede sets, or the strip would remove the secret just attached.
        let strip = edits
            .iter()
            .position(|m| matches!(m, Mutation::StripHeader { .. }))
            .expect("a strip is present");
        let set = edits
            .iter()
            .position(|m| matches!(m, Mutation::SetHeader { .. }))
            .expect("a set is present");
        assert!(strip < set, "strip must precede set: {edits:?}");
    }

    /// A phantom that does not match the binding stops the exchange.
    #[test]
    fn a_mismatched_phantom_is_unavailable() {
        let (capability, _phantom) = header_capability("api.github.com", "real-secret");
        let mut headers = HeaderMap::new();
        headers.append("Authorization", "Bearer strands_box_not-the-right-phantom");
        let req = request("api.github.com", headers);

        let outcome = capability.on_request(&req, RequestMode::Unpaired);

        assert!(
            outcome.is_err(),
            "an unrecognised placeholder must stop the exchange, not attach a secret"
        );
    }

    /// A request presenting **no** phantom is refused too: there is nothing to recognise, so attaching
    /// a secret would credential a request the harness never marked.
    #[test]
    fn a_missing_phantom_is_unavailable() {
        let (capability, _) = header_capability("api.github.com", "real-secret");
        let req = request("api.github.com", HeaderMap::new());

        assert!(capability.on_request(&req, RequestMode::Unpaired).is_err());
    }

    /// An advisory route injects the real secret when the request presents no placeholder.
    #[test]
    fn advisory_injects_when_the_placeholder_is_absent() {
        let (capability, _) = advisory_header_capability("api.github.com", "real-secret");
        let req = request("api.github.com", HeaderMap::new());

        let outcome = capability.on_request(&req, RequestMode::Unpaired);
        assert_swapped_to_real_secret(&outcome);
    }

    /// An advisory route injects the real secret even when the presented placeholder does not match.
    #[test]
    fn advisory_injects_when_the_placeholder_mismatches() {
        let (capability, _phantom) = advisory_header_capability("api.github.com", "real-secret");
        let mut headers = HeaderMap::new();
        headers.append("Authorization", "Bearer strands_box_not-the-right-phantom");
        let req = request("api.github.com", headers);

        let outcome = capability.on_request(&req, RequestMode::Unpaired);
        assert_swapped_to_real_secret(&outcome);
    }

    /// A matching placeholder on an advisory route still swaps normally.
    #[test]
    fn advisory_swaps_a_matching_placeholder() {
        let (capability, phantom) = advisory_header_capability("api.github.com", "real-secret");
        let mut headers = HeaderMap::new();
        headers.append("Authorization", format!("Bearer {phantom}"));
        let req = request("api.github.com", headers);

        let outcome = capability.on_request(&req, RequestMode::Unpaired);
        assert_swapped_to_real_secret(&outcome);
        assert!(
            outcome.unwrap().advisory.is_none(),
            "a matching placeholder is not an advisory override"
        );
    }

    /// An advisory injection annotates the request with a non-secret reason for the audit journal.
    #[test]
    fn advisory_injection_annotates_the_request_for_the_journal() {
        let (capability, _) = advisory_header_capability("api.github.com", "real-secret");
        let mut req = request("api.github.com", HeaderMap::new());
        CapabilitySet::new(vec![capability])
            .apply_to_request(&mut req)
            .unwrap();
        let note = req
            .advisory_note
            .as_deref()
            .expect("an advisory injection annotates the request for the journal");
        assert!(
            note.contains("inject = always"),
            "the note names the always-inject decision: {note}"
        );
        assert!(
            !note.contains("real-secret"),
            "the note carries no secret: {note}"
        );
    }

    /// A later normal swap on the same request does not clobber an advisory note already recorded —
    /// so the allow decision keeps the reason even when two controls match one destination.
    #[test]
    fn a_normal_swap_does_not_clobber_an_earlier_advisory_note() {
        let (advisory_cap, _) = advisory_header_capability("api.github.com", "real-secret");
        let (strict_cap, phantom) = header_capability("api.github.com", "real-secret");
        let mut req = request("api.github.com", HeaderMap::new());

        // Advisory injection (absent placeholder) records the note.
        CapabilitySet::new(vec![advisory_cap])
            .apply_to_request(&mut req)
            .unwrap();
        assert!(req.advisory_note.is_some(), "advisory records the note");

        // A second control that matches its own phantom is a normal swap and must not erase it.
        req.headers
            .set("Authorization", format!("Bearer {phantom}"));
        CapabilitySet::new(vec![strict_cap])
            .apply_to_request(&mut req)
            .unwrap();
        assert!(
            req.advisory_note.is_some(),
            "a normal swap must not clobber the advisory note"
        );
    }

    /// A strict route leaves no note — it refuses rather than injecting.
    #[test]
    fn a_strict_miss_leaves_no_advisory_note() {
        let (capability, _) = header_capability("api.github.com", "real-secret");
        let mut req = request("api.github.com", HeaderMap::new());

        let outcome = CapabilitySet::new(vec![capability]).apply_to_request(&mut req);
        assert!(outcome.is_err(), "strict fails closed");
        assert!(req.advisory_note.is_none(), "a refusal is not an allow");
    }

    /// Off-route requests get no edits: a mutation capability does not act outside its pattern.
    #[test]
    fn an_off_route_request_gets_no_edits() {
        let (capability, phantom) = header_capability("api.github.com", "real-secret");
        let mut headers = HeaderMap::new();
        headers.append("Authorization", format!("Bearer {phantom}"));
        let req = request("api.stripe.com", headers);

        let outcome = capability.on_request(&req, RequestMode::Unpaired).unwrap();
        assert!(outcome.mutations.is_empty());
    }

    /// A secret echoed back by the upstream is redacted out of the response body.
    #[test]
    fn a_leaked_secret_is_redacted_from_the_response_body() {
        let (capability, _) = header_capability("api.github.com", "real-secret");
        let mut res = InterceptedResponse::http(
            200,
            HeaderMap::new(),
            b"{\"echo\":\"real-secret\"}".to_vec(),
        );

        let outcome = capability.on_response(&mut res, &Target::new("api.github.com", 443));

        assert!(!outcome.is_err());
        let body = String::from_utf8(res.body.clone()).unwrap();
        assert!(!body.contains("real-secret"), "the secret leaked: {body}");
        assert!(body.contains("[REDACTED]"), "got {body}");
    }

    /// A credentialed request asks the origin for an unencoded response, whatever the workload sent.
    #[test]
    fn a_credentialed_request_asks_for_an_unencoded_response() {
        let (capability, phantom) = header_capability("api.github.com", "real-secret");
        let mut headers = HeaderMap::new();
        headers.append("Authorization", format!("Bearer {phantom}"));
        headers.append("Accept-Encoding", "gzip, br");
        let req = request("api.github.com", headers);

        let outcome = capability.on_request(&req, RequestMode::Unpaired);

        assert!(
            outcome.as_ref().unwrap().mutations.iter().any(|m| matches!(
                m,
                Mutation::SetHeader { name, value }
                    if name == "accept-encoding" && value.as_str() == "identity"
            )),
            "the request must ask for identity: {outcome:?}"
        );
    }

    /// An off-route request is not rewritten, so its encoding is left to the workload.
    #[test]
    fn an_off_route_request_keeps_its_accept_encoding() {
        let (capability, _) = header_capability("api.github.com", "real-secret");
        let mut headers = HeaderMap::new();
        headers.append("Accept-Encoding", "gzip");
        let req = request("example.com", headers);

        let outcome = capability.on_request(&req, RequestMode::Unpaired).unwrap();

        assert!(outcome.mutations.is_empty());
    }

    /// A compressed body on a credentialed route is refused, because the scrub cannot read it.
    #[test]
    fn an_encoded_response_body_is_refused() {
        let (capability, _) = header_capability("api.github.com", "real-secret");
        for codings in [
            &["gzip"][..],
            &["GZIP"],
            &["br"],
            &["deflate"],
            &["identity, gzip"],
            &["identity", "gzip"],
            &["", "gzip"],
            &["gzip", "identity"],
        ] {
            let mut headers = HeaderMap::new();
            for coding in codings {
                headers.append("Content-Encoding", *coding);
            }
            let mut res = InterceptedResponse::http(200, headers, vec![0x1f, 0x8b, 0x08, 0x00]);

            let outcome = capability.on_response(&mut res, &Target::new("api.github.com", 443));

            assert!(
                outcome.is_err(),
                "Content-Encoding {codings:?} must be refused"
            );
        }
    }

    /// Repeated `identity` or empty codings name nothing the scrub cannot read.
    #[test]
    fn repeated_identity_codings_are_delivered() {
        let (capability, _) = header_capability("api.github.com", "real-secret");
        let mut headers = HeaderMap::new();
        headers.append("Content-Encoding", "identity");
        headers.append("Content-Encoding", "");
        let mut res =
            InterceptedResponse::http(200, headers, b"{\"echo\":\"real-secret\"}".to_vec());

        let outcome = capability.on_response(&mut res, &Target::new("api.github.com", 443));

        assert!(outcome.is_ok());
        let body = String::from_utf8(res.body.clone()).unwrap();
        assert!(
            !body.contains("real-secret"),
            "the body is scrubbed: {body}"
        );
    }

    /// An `identity` coding, or an empty body, carries nothing the scrub cannot read.
    #[test]
    fn an_identity_or_empty_encoded_response_is_delivered() {
        let (capability, _) = header_capability("api.github.com", "real-secret");
        let mut headers = HeaderMap::new();
        headers.append("Content-Encoding", "identity");
        let mut plain =
            InterceptedResponse::http(200, headers, b"{\"echo\":\"real-secret\"}".to_vec());
        let outcome = capability.on_response(&mut plain, &Target::new("api.github.com", 443));
        assert!(!outcome.is_err());
        let body = String::from_utf8(plain.body.clone()).unwrap();
        assert!(
            !body.contains("real-secret"),
            "the identity body is still scrubbed: {body}"
        );

        let mut headers = HeaderMap::new();
        headers.append("Content-Encoding", "gzip");
        let mut empty = InterceptedResponse::http(304, headers, Vec::new());
        assert!(
            !capability
                .on_response(&mut empty, &Target::new("api.github.com", 443))
                .is_err()
        );
    }

    /// A credential hands the set a scrubber for its secret on every path of the host and port its
    /// vault's route names; another port, and a host the vault binds nothing on, get none.
    #[test]
    fn a_credential_gives_a_header_scrubber_for_its_host_and_port() {
        let (capability, _) = header_capability("api.github.com/v1/", "real-secret");

        assert!(
            capability
                .host_redactors(&Target::new("api.github.com", 8443), false)
                .is_empty()
        );
        assert!(!capability.scans_host(&Target::new("api.github.com", 8443)));
        // A route with no port is scanned for on ports 443 and 80.
        for (host, port) in [
            ("api.github.com", 443),
            ("api.github.com", 80),
            ("API.GitHub.com", 443),
        ] {
            let mut target = Target::new(host, port);
            target.path = "/other".to_string();
            assert!(capability.scans_host(&target), "{host}:{port}");
            let redactors = capability.host_redactors(&target, false);
            assert_eq!(redactors.len(), 1, "{host}:{port}");
            assert_eq!(
                redactors[0].redact_header("echo real-secret").as_deref(),
                Some("echo [REDACTED]")
            );
        }
        // The vault's route decides the host, whatever pattern the capability is registered on.
        let wider = CredentialCapability::new(
            DestinationPattern::parse("*.github.com").unwrap(),
            Arc::clone(&capability.store),
        );
        assert!(
            wider
                .host_redactors(&Target::new("cdn.github.com", 443), false)
                .is_empty()
        );
        assert!(
            capability
                .host_redactors(&Target::new("github.com", 443), false)
                .is_empty()
        );
        // On the bound route itself the attachment scans for the secret, so the host adds none.
        let mut bound = Target::new("api.github.com", 443);
        bound.path = "/v1/x".to_string();
        assert!(capability.host_redactors(&bound, true).is_empty());
        assert_eq!(capability.host_redactors(&bound, false).len(), 1);
    }

    /// A clean response is left alone.
    #[test]
    fn a_clean_response_gets_no_edits() {
        let (capability, _) = header_capability("api.github.com", "real-secret");
        let mut res = InterceptedResponse::http(200, HeaderMap::new(), b"{\"ok\":true}".to_vec());

        let outcome = capability.on_response(&mut res, &Target::new("api.github.com", 443));
        assert_eq!(outcome, Ok(()));
        assert_eq!(res.body, b"{\"ok\":true}");
    }
}
