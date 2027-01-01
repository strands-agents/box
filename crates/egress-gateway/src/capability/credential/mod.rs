//! [`CredentialCapability`] — the phantom→real swap at the boundary, via the `credentials` vault.

use std::sync::Arc;

use credentials::{DestinationPattern, Inbound, Outbound, ResponseRedactor, Vault};
use zeroize::{Zeroize, Zeroizing};

use super::RequestMode;
use crate::boundary::{InterceptedRequest, InterceptedResponse, Mutation, Target};

/// The `accept-encoding` every credentialed request carries.
pub(super) const IDENTITY_ENCODING: &str = "identity";

/// The request field that asks for a response in a named charset, which no credentialed request
/// carries.
pub(super) const CHARSET_FIELD: &str = "Accept-Charset";

/// The request fields that ask for part of a response: `Range` and `If-Range`, Apache httpd's
/// `Request-Range`, and Azure Blob's `x-ms-range`.
pub(super) const RANGE_FIELDS: [&str; 4] = ["Range", "If-Range", "Request-Range", "x-ms-range"];

/// The methods whose request asks for content, so a [`RANGE_FIELDS`] entry on it asks for part of
/// the response. On a write, such as Azure Blob's Put Range, `x-ms-range` or `Range` says where
/// the bytes it carries go, so a request with any other method keeps its fields.
const READ_METHODS: [&str; 2] = ["GET", "HEAD"];

/// Whether `method` is one of [`READ_METHODS`], in any letter case.
pub(super) fn reads(method: &str) -> bool {
    READ_METHODS
        .iter()
        .any(|read| read.eq_ignore_ascii_case(method))
}

/// The edits that remove every [`RANGE_FIELDS`] entry from a `GET` or `HEAD`, the request half of
/// the whole-response rule in the [module table](super).
pub(super) fn whole_response_edits() -> impl Iterator<Item = Mutation> {
    RANGE_FIELDS.into_iter().map(|name| Mutation::StripHeader {
        name: name.to_string(),
    })
}

/// Whether a `Content-Range` value gives its range in bytes. The unit is the letters the value
/// starts with, so `bytes 0-9/40`, `BYTES\t0-9/40` and `bytes=0-9/40` are in bytes, and
/// `items 0-9/40` and a bare `0-9/40` are not.
fn in_bytes(content_range: &str) -> bool {
    let value = content_range.trim_start();
    let unit = value
        .find(|c: char| !c.is_ascii_alphabetic())
        .map_or(value, |end| &value[..end]);
    unit.eq_ignore_ascii_case("bytes")
}

/// What marks a response with `status` and `headers` as a range of bytes of a larger body, the
/// response half of the whole-response rule: a `Content-Range` field in bytes, a
/// `multipart/byteranges` media type, or a `206` status with no `Content-Range` field to say in
/// which unit. A `Content-Range` in another unit, or with none, counts whole items (rows of a
/// listing), so the body is all of what the server chose to send and is scanned as one.
pub(super) fn partial_response(
    status: u16,
    headers: &crate::boundary::HeaderMap,
) -> Option<&'static str> {
    let content_ranges = || {
        headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("content-range"))
            .map(|(_, value)| value)
    };
    if content_ranges().any(in_bytes) {
        return Some("a Content-Range field in bytes");
    }
    if headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .any(|(_, value)| {
            let media_type = value.split(';').next().unwrap_or(value).trim();
            media_type.eq_ignore_ascii_case("multipart/byteranges")
        })
    {
        return Some("a multipart/byteranges body");
    }
    (status == 206 && content_ranges().all(|value| value.trim().is_empty()))
        .then_some("status 206 with no Content-Range field")
}

/// Why a partial response to a request on a credential route is not delivered.
pub(super) fn partial_response_refusal(what: &str) -> String {
    format!(
        "the response to a request on a credential route is partial ({what}); it is refused \
         rather than delivered in part"
    )
}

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
    /// Whether the edits strip the request `Cookie` header.
    pub(super) strip_set_cookie: bool,
    /// Whether a partial response to this request is refused.
    pub(super) whole_response: bool,
    /// Whether the edits include [`whole_response_edits`].
    pub(super) range_fields_removed: bool,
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
        self.signs_target(&req.target)
    }

    /// Whether this capability signs a request for `target`.
    pub(super) fn signs_target(&self, target: &Target) -> bool {
        self.store.signs(&target.compared().as_destination())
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
        let compared = req.target.compared();
        if !self.pattern.matches(&compared.as_destination()) {
            return Ok(RequestEdits::default());
        }

        // The vault signs these headers, so each one must already hold the value that goes on the
        // wire, including the `accept-encoding` this capability forces.
        let headers = headers_for_signing(req.headers.iter());
        let url = req.target.url();
        let outbound = Outbound {
            destination: compared.as_destination(),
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
        // A request that only a signer edits keeps its range fields, so a ranged read on a signed
        // route still works. The signature is made over the headers as they arrive here, so the
        // fields are not removed after it. See `whole_response_edits` for the rule.
        let signs = self.store.signs(&outbound.destination);
        let range_fields_removed = !signs && reads(outbound.method);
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
                let strip_set_cookie = attachment
                    .strip_headers()
                    .any(|name| name.eq_ignore_ascii_case("cookie"));
                let mut mutations = Vec::new();
                // Strips first: the phantom must be gone before the real secret is set, and for a
                // signed route every inbound signing artifact must be gone before the signature lands.
                for name in attachment.strip_headers() {
                    mutations.push(Mutation::StripHeader {
                        name: name.to_string(),
                    });
                }
                if range_fields_removed {
                    mutations.extend(whole_response_edits());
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
                // For the same reason the request does not ask for a charset: the origin then
                // answers in its default one.
                mutations.push(Mutation::StripHeader {
                    name: CHARSET_FIELD.to_string(),
                });
                Ok(RequestEdits {
                    mutations,
                    advisory,
                    redactor,
                    strip_set_cookie,
                    whole_response: !signs,
                    range_fields_removed,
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
    /// secret or a kept token, on any path, without building a scrubber.
    pub(super) fn scans_host(&self, target: &Target) -> bool {
        self.store.scans_host(&target.host, target.port)
    }

    /// One scrubber per fixed secret or token route this credential's vault scans a response from `target`'s host
    /// and port for, on any path. The vault's own routes decide which hosts and ports those are. With `attached`, the
    /// request's own attachment already scans for the secret bound to `target`, so it is left out
    /// and the stream holds no second tail for it.
    pub(super) fn host_redactors(&self, target: &Target, attached: bool) -> Vec<ResponseRedactor> {
        let compared = target.compared();
        let destination = compared.as_destination();
        let mut redactors = self.store.other_route_redactors(destination);
        if !attached {
            redactors.extend(self.store.response_redactor(destination));
        }
        redactors
    }

    /// The body scrub of `res`, the response from `target`'s host and port, rewritten in place, or
    /// why it must not reach the workload. The set masks headers across all its credentials at
    /// once, and calls this only for a credential whose route matched the request or whose vault
    /// holds a fixed secret or a token route for the host and port: a server can echo on one path a secret it got
    /// on another.
    pub(super) fn on_response(
        &self,
        res: &mut InterceptedResponse,
        target: &Target,
    ) -> std::result::Result<(), String> {
        let compared = target.compared();
        if !res.body.is_empty()
            && let Some(encoding) = content_encoding(&res.headers)
        {
            return Err(format!(
                "the response to a credentialed request arrived with Content-Encoding {encoding}, \
                 which the leak-back scrub cannot read; it is refused rather than delivered unscanned"
            ));
        }
        if !res.body.is_empty() && unread_charset(&res.headers).is_some() {
            return Err(UNREAD_CHARSET_REASON.to_string());
        }
        // A partial response on this credential's route is refused, unless the request was signed.
        // A signed route's response is scanned below in the parts the server sends. The set
        // refuses a partial response from another path of a scanned host and port, where no
        // route matched.
        if self.pattern.matches(&compared.as_destination())
            && !self.store.signs(&compared.as_destination())
            && let Some(what) = partial_response(res.status, &res.headers)
        {
            return Err(partial_response_refusal(what));
        }
        // The vault scans for every fixed secret and kept token it can send to this host and port. Headers are the set's to
        // mask, so none are copied here.
        let inbound = Inbound {
            destination: compared.as_destination(),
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

/// The request headers to sign over: every header except `accept-encoding`, `accept-charset` and
/// `content-length`, then `identity` forced. `accept-charset` is dropped because the request
/// leaves without it. The signer gets each header that leaves, with its wire value, and signs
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
                && !name.eq_ignore_ascii_case(CHARSET_FIELD)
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
pub(crate) fn content_encoding(headers: &crate::boundary::HeaderMap) -> Option<&str> {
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

/// The first charset, over every `Content-Type` header, that the response scan cannot read.
pub(super) fn unread_charset(headers: &crate::boundary::HeaderMap) -> Option<&str> {
    headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .flat_map(|(_, value)| crate::charset::named_in(value))
        .find(|charset| crate::charset::hides_ascii(charset))
}

/// Why a response with a body in a charset the scan cannot read is refused, in fixed words: the
/// name a `Content-Type` gives is the server's text, and stays out of the reason.
pub(super) const UNREAD_CHARSET_REASON: &str = "the response to a credentialed request arrived \
     with a Content-Type charset that the response scan cannot read; it is refused rather than \
     delivered unscanned";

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

    /// The headers of `req` after `capability` edits it, names in lower case, sorted.
    fn edited_headers(
        capability: &CredentialCapability,
        req: &InterceptedRequest,
    ) -> Vec<(String, String)> {
        let edits = capability.on_request(req, RequestMode::Unpaired).unwrap();
        let mut edited = req.clone();
        for mutation in edits.mutations {
            mutation.apply(&mut edited.headers, &mut edited.target);
        }
        let mut headers: Vec<(String, String)> = edited
            .headers
            .iter()
            .map(|(name, value)| (name.to_ascii_lowercase(), value.to_string()))
            .collect();
        headers.sort();
        headers
    }

    /// A request on a credential route leaves without each field that asks for part of the
    /// response, sent alone and in any letter case, and keeps its other headers.
    #[test]
    fn each_range_field_alone_is_removed_from_a_request_on_a_credential_route() {
        let (capability, phantom) = header_capability("api.github.com", "fake-value-0001");
        for name in [
            "Range",
            "range",
            "RANGE",
            "If-Range",
            "if-range",
            "Request-Range",
            "REQUEST-RANGE",
            "x-ms-range",
            "X-Ms-Range",
        ] {
            let mut headers = HeaderMap::new();
            headers.append("Authorization", format!("Bearer {phantom}"));
            headers.append(name, "bytes=0-9");
            headers.append("If-None-Match", "\"v1\"");
            let req = request("api.github.com", headers);
            assert_eq!(
                edited_headers(&capability, &req),
                [
                    ("accept-encoding", "identity"),
                    ("authorization", "Bearer fake-value-0001"),
                    ("if-none-match", "\"v1\""),
                ]
                .map(|(name, value)| (name.to_string(), value.to_string())),
                "{name}"
            );
        }
    }

    /// A `GET` and a `HEAD`, in any letter case, lose all four fields. A write keeps them, because
    /// there they say where the bytes it carries go, and a partial response to it is still
    /// refused.
    #[test]
    fn only_a_get_or_a_head_on_a_credential_route_loses_its_range_fields() {
        let (capability, phantom) = header_capability("api.github.com", "fake-value-0001");
        let fields = [
            ("if-range", "\"v1\""),
            ("range", "bytes=0-9"),
            ("request-range", "bytes=0-9"),
            ("x-ms-range", "bytes=0-9"),
        ];
        for (method, kept) in [
            ("GET", false),
            ("HEAD", false),
            ("get", false),
            ("Head", false),
            ("PUT", true),
            ("POST", true),
            ("PATCH", true),
            ("DELETE", true),
            ("OPTIONS", true),
            ("GETS", true),
        ] {
            let mut headers = HeaderMap::new();
            headers.append("Authorization", format!("Bearer {phantom}"));
            for (name, value) in fields {
                headers.append(name, value);
            }
            let mut req = request("api.github.com", headers);
            req.method = method.to_string();

            let mut expected = vec![
                ("accept-encoding", "identity"),
                ("authorization", "Bearer fake-value-0001"),
            ];
            if kept {
                expected.extend(fields);
            }
            assert_eq!(
                edited_headers(&capability, &req),
                expected
                    .into_iter()
                    .map(|(name, value)| (name.to_string(), value.to_string()))
                    .collect::<Vec<_>>(),
                "{method}"
            );
            let edits = capability.on_request(&req, RequestMode::Unpaired).unwrap();
            assert!(edits.whole_response, "{method}");
            assert_eq!(edits.range_fields_removed, !kept, "{method}");
        }
    }

    /// A range field sent on two lines is removed from both.
    #[test]
    fn a_range_field_sent_twice_is_removed_from_a_request_on_a_credential_route() {
        let (capability, phantom) = header_capability("api.github.com", "fake-value-0001");
        let mut headers = HeaderMap::new();
        headers.append("Range", "bytes=0-9");
        headers.append("Authorization", format!("Bearer {phantom}"));
        headers.append("range", "bytes=10-19");
        let req = request("api.github.com", headers);
        assert_eq!(
            edited_headers(&capability, &req),
            [
                ("accept-encoding", "identity"),
                ("authorization", "Bearer fake-value-0001"),
            ]
            .map(|(name, value)| (name.to_string(), value.to_string()))
        );
    }

    /// A `Range` in a unit other than bytes is removed like any other, and `Range-Unit`, which
    /// asks for nothing alone, stays.
    #[test]
    fn a_range_in_another_unit_is_removed_from_a_request_on_a_credential_route() {
        let (capability, phantom) = header_capability("api.github.com", "fake-value-0001");
        for value in ["0-24", "items=0-24", "posts=0-24"] {
            let mut headers = HeaderMap::new();
            headers.append("Authorization", format!("Bearer {phantom}"));
            headers.append("Range", value);
            headers.append("Range-Unit", "items");
            let req = request("api.github.com", headers);
            assert_eq!(
                edited_headers(&capability, &req),
                [
                    ("accept-encoding", "identity"),
                    ("authorization", "Bearer fake-value-0001"),
                    ("range-unit", "items"),
                ]
                .map(|(name, value)| (name.to_string(), value.to_string())),
                "{value}"
            );
        }
    }

    /// A request off the route keeps its range fields.
    #[test]
    fn a_request_off_the_route_keeps_its_range_fields() {
        let (capability, _phantom) = header_capability("api.github.com", "fake-value-0001");
        let mut headers = HeaderMap::new();
        headers.append("Range", "bytes=0-9");
        headers.append("If-Range", "\"v1\"");
        let req = request("example.com", headers);
        assert_eq!(
            edited_headers(&capability, &req),
            [("if-range", "\"v1\""), ("range", "bytes=0-9")]
                .map(|(name, value)| (name.to_string(), value.to_string()))
        );
    }

    fn headers_of(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(*name, *value);
        }
        headers
    }

    /// The table of cases for [`partial_response`]: a response is partial when a `Content-Range`
    /// field gives a range in bytes, when its media type is `multipart/byteranges`, or when its
    /// status is `206` and no `Content-Range` field says in which unit.
    #[test]
    fn a_response_is_partial_only_when_it_is_a_range_of_bytes() {
        const BYTES: Option<&str> = Some("a Content-Range field in bytes");
        const MULTIPART: Option<&str> = Some("a multipart/byteranges body");
        const UNMARKED: Option<&str> = Some("status 206 with no Content-Range field");
        type Case = (
            u16,
            &'static [(&'static str, &'static str)],
            Option<&'static str>,
        );
        let cases: &[Case] = &[
            // The unit `bytes`, in any letter case and with any separator after it.
            (200, &[("Content-Range", "bytes 0-9/40")], BYTES),
            (206, &[("Content-Range", "bytes 0-9/40")], BYTES),
            (200, &[("content-range", "bytes 0-9/*")], BYTES),
            (200, &[("CONTENT-RANGE", "BYTES 0-9/40")], BYTES),
            (200, &[("Content-Range", "Bytes  0-9/40")], BYTES),
            (200, &[("Content-Range", " bytes 0-9/40")], BYTES),
            (200, &[("Content-Range", "bytes\t0-9/40")], BYTES),
            (200, &[("Content-Range", "bytes=0-9/40")], BYTES),
            (200, &[("Content-Range", "bytes0-9/40")], BYTES),
            (200, &[("Content-Range", "bytes")], BYTES),
            // A 416 that says how long the resource is.
            (416, &[("Content-Range", "bytes */40")], BYTES),
            // One field in bytes beside one that is not.
            (
                206,
                &[
                    ("Content-Range", "items 0-9/40"),
                    ("content-range", "bytes 0-9/40"),
                ],
                BYTES,
            ),
            // The media type, in any letter case, with parameters, and on a repeated header.
            (200, &[("Content-Type", "multipart/byteranges")], MULTIPART),
            (
                200,
                &[("Content-Type", "Multipart/ByteRanges; boundary=part")],
                MULTIPART,
            ),
            (
                206,
                &[("Content-Type", " multipart/byteranges ;boundary=part")],
                MULTIPART,
            ),
            (
                200,
                &[
                    ("Content-Type", "text/plain"),
                    ("content-type", "multipart/byteranges; boundary=part"),
                ],
                MULTIPART,
            ),
            (
                206,
                &[
                    ("Content-Range", "items 0-9/40"),
                    ("Content-Type", "multipart/byteranges; boundary=part"),
                ],
                MULTIPART,
            ),
            // A 206 that names no unit at all.
            (206, &[], UNMARKED),
            (206, &[("Accept-Ranges", "bytes")], UNMARKED),
            (206, &[("Content-Range", "")], UNMARKED),
            (206, &[("Content-Range", "  ")], UNMARKED),
            // A range counted in another unit is a whole body of that many items.
            (200, &[("Content-Range", "items 0-24/319")], None),
            (206, &[("Content-Range", "items 0-24/319")], None),
            (206, &[("Content-Range", "posts 0-24/319")], None),
            (200, &[("Content-Range", "posts 0-24/319")], None),
            (206, &[("Content-Range", "bytesets 0-24/319")], None),
            // A range with no unit, as some servers that page by rows send it.
            (200, &[("Content-Range", "0-14/*")], None),
            (206, &[("Content-Range", "0-24/3573458")], None),
            (200, &[("Content-Range", "*/0")], None),
            (206, &[("content-range", "0-24/3573458")], None),
            // A whole response.
            (200, &[], None),
            (204, &[], None),
            (304, &[], None),
            (416, &[], None),
            (200, &[("Accept-Ranges", "bytes")], None),
            (200, &[("Range-Unit", "bytes")], None),
            (
                200,
                &[("Content-Type", "multipart/form-data; boundary=part")],
                None,
            ),
            (
                200,
                &[("Content-Type", "text/plain; note=multipart/byteranges")],
                None,
            ),
            (200, &[("X-Note", "multipart/byteranges")], None),
            (200, &[("X-Note", "bytes 0-9/40")], None),
        ];
        for (status, pairs, expected) in cases {
            assert_eq!(
                partial_response(*status, &headers_of(pairs)),
                *expected,
                "{status} {pairs:?}"
            );
        }
    }

    /// The unpaired response path refuses each kind of partial response on a credential route,
    /// and leaves one off the route alone.
    #[test]
    fn a_partial_response_on_a_credential_route_is_refused() {
        let (capability, _phantom) = header_capability("api.github.com", "fake-value-0001");
        let on_route = Target::new("api.github.com", 443);
        for (status, pairs, what) in [
            (206, vec![], "status 206 with no Content-Range field"),
            (
                200,
                vec![("Content-Range", "bytes 0-9/40")],
                "a Content-Range field in bytes",
            ),
            (
                200,
                vec![("Content-Type", "multipart/byteranges; boundary=part")],
                "a multipart/byteranges body",
            ),
        ] {
            let mut res = InterceptedResponse::http(status, headers_of(&pairs), b"part".to_vec());
            assert_eq!(
                capability.on_response(&mut res, &on_route).unwrap_err(),
                format!(
                    "the response to a request on a credential route is partial \
                     ({what}); it is refused rather than delivered in part"
                )
            );
            let mut res = InterceptedResponse::http(status, headers_of(&pairs), b"part".to_vec());
            capability
                .on_response(&mut res, &Target::new("example.com", 443))
                .unwrap();
            assert_eq!(res.body, b"part");
        }
        // A whole response is delivered, and so is one whose range counts rows.
        for (status, pairs) in [
            (200, vec![]),
            (200, vec![("Content-Range", "0-14/*")]),
            (206, vec![("Content-Range", "0-24/3573458")]),
            (206, vec![("Content-Range", "posts 0-24/319")]),
        ] {
            let mut whole =
                InterceptedResponse::http(status, headers_of(&pairs), b"whole".to_vec());
            capability.on_response(&mut whole, &on_route).unwrap();
            assert_eq!(whole.body, b"whole", "{status} {pairs:?}");
        }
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

    /// A request that gets a credential leaves without `Accept-Charset`, and one off the route
    /// keeps it.
    #[test]
    fn a_credentialed_request_leaves_without_accept_charset() {
        let (capability, phantom) = header_capability("api.github.com", "real-secret");
        let removes = |mutations: &[Mutation]| {
            mutations.iter().any(
                |m| matches!(m, Mutation::StripHeader { name } if name.eq_ignore_ascii_case("accept-charset")),
            )
        };
        let mut headers = HeaderMap::new();
        headers.append("Authorization", format!("Bearer {phantom}"));
        headers.append("accept-charset", "utf-16");
        let on_route = capability
            .on_request(&request("api.github.com", headers), RequestMode::Unpaired)
            .unwrap();
        assert!(removes(&on_route.mutations));

        let mut headers = HeaderMap::new();
        headers.append("Accept-Charset", "utf-16");
        let off_route = capability
            .on_request(&request("example.com", headers), RequestMode::Unpaired)
            .unwrap();
        assert!(!removes(&off_route.mutations));
    }

    /// A signature covers neither `Accept-Charset`, which the request leaves without, nor the
    /// workload's `Accept-Encoding`, and it covers every other header.
    #[test]
    fn the_headers_to_sign_leave_out_accept_charset() {
        let headers = headers_of(&[
            ("Host", "example.com"),
            ("ACCEPT-CHARSET", "utf-16"),
            ("Accept-Encoding", "gzip"),
            ("Accept", "text/plain;charset=utf-16"),
        ]);
        let signed = headers_for_signing(headers.iter());
        let names: Vec<&str> = signed.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["Host", "Accept", "accept-encoding"]);
    }

    /// The table of cases for [`unread_charset`]: the first name, over every `Content-Type`
    /// header, of a charset the scan cannot read.
    #[test]
    fn a_charset_the_scan_does_not_read_is_found_in_every_content_type() {
        for (pairs, unread) in [
            (vec![], None),
            (vec![("Content-Type", "application/json")], None),
            (
                vec![("Content-Type", "application/json; charset=utf-8")],
                None,
            ),
            (
                vec![("Content-Type", "text/html; charset=ISO-8859-1")],
                None,
            ),
            (
                vec![("Content-Type", "application/json; charset=utf-16")],
                None,
            ),
            (
                vec![("Content-Type", "text/plain; charset=some-new-name")],
                None,
            ),
            (vec![("X-Other", "text/plain; charset=utf-7")], None),
            (
                vec![("Content-Type", "application/json; charset=utf-7")],
                Some("utf-7"),
            ),
            (
                vec![("content-type", "application/json;charset=\"IBM037\"")],
                Some("IBM037"),
            ),
            (
                vec![(
                    "CONTENT-TYPE",
                    "text/plain; charset=utf-8; charset=iso-2022-kr",
                )],
                Some("iso-2022-kr"),
            ),
            (
                vec![
                    ("Content-Type", "text/plain; charset=utf-8"),
                    ("Content-Type", "text/plain; charset=utf-7"),
                ],
                Some("utf-7"),
            ),
            (
                vec![("Content-Type", "text/plain; charset*=iso-8859-1'en'utf-7")],
                Some("iso-8859-1'en'utf-7"),
            ),
            (
                vec![("Content-Type", "text/plain; charset=\";utf-7\"")],
                Some(";utf-7"),
            ),
            (
                vec![("Content-Type", "text/plain; charset=';utf-7'")],
                Some(";utf-7"),
            ),
            (
                vec![("Content-Type", "text/plain; charset=\"utf-7")],
                Some("\"utf-7"),
            ),
            (
                vec![("Content-Type", "text/plain; charset=\"utf-8\"utf-7")],
                Some("\"utf-8\"utf-7"),
            ),
            (vec![("Content-Type", "text/plain; charset=\"utf-8")], None),
        ] {
            assert_eq!(unread_charset(&headers_of(&pairs)), unread, "{pairs:?}");
        }
    }

    /// The unpaired response path refuses a body in a charset the scan cannot read, and leaves
    /// one off the route alone.
    #[test]
    fn a_response_in_a_charset_the_scan_does_not_read_is_refused() {
        let (capability, _phantom) = header_capability("api.github.com", "fake-value-0001");
        let on_route = Target::new("api.github.com", 443);
        let other_hosts = crate::capability::CapabilitySet::new(vec![
            header_capability("api.github.com", "fake-value-0001").0,
        ]);
        let body = b"+AGYAYQBrAGU-";
        for charset in ["utf-7", "ibm037", "iso-2022-jp", "hz-gb-2312"] {
            let pairs = [("Content-Type", &*format!("text/plain; charset={charset}"))];
            let mut res = InterceptedResponse::http(200, headers_of(&pairs), body.to_vec());
            assert_eq!(
                capability.on_response(&mut res, &on_route).unwrap_err(),
                UNREAD_CHARSET_REASON,
                "{charset}"
            );
            // A host that no route names is not checked: the set calls no credential for it.
            let mut res = InterceptedResponse::http(200, headers_of(&pairs), body.to_vec());
            other_hosts
                .apply_to_response(&mut res, &Target::new("example.com", 443))
                .unwrap();
            assert_eq!(res.body, body);
            // A response with no body is delivered whatever charset it names.
            let mut empty = InterceptedResponse::http(200, headers_of(&pairs), Vec::new());
            capability.on_response(&mut empty, &on_route).unwrap();
        }
    }

    /// The unpaired response path delivers a body in a charset the scan reads, or in one it does
    /// not know, with the value replaced.
    #[test]
    fn a_response_in_a_charset_the_scan_reads_is_delivered_with_the_value_replaced() {
        let (capability, _phantom) = header_capability("api.github.com", "fake-value-0001");
        let on_route = Target::new("api.github.com", 443);
        for charset in ["utf-8", "ISO-8859-1", "windows-1252", "cp949", "undefined"] {
            let mut read = InterceptedResponse::http(
                200,
                headers_of(&[("Content-Type", &format!("text/plain; charset={charset}"))]),
                b"Bearer fake-value-0001".to_vec(),
            );
            capability.on_response(&mut read, &on_route).unwrap();
            assert_eq!(read.body, b"Bearer [REDACTED]", "{charset}");
        }
    }

    /// The unpaired response path replaces a value written in UTF-16 or UTF-32, in either byte
    /// order, with or without a byte-order mark or a `Content-Type` that names the charset.
    #[test]
    fn a_value_between_zero_bytes_is_replaced_in_a_response() {
        let (capability, _phantom) = header_capability("api.github.com", "fake-value-0001");
        let on_route = Target::new("api.github.com", 443);
        let wide = |charset: &str, text: &str| -> Vec<u8> {
            let units = text.chars().map(u32::from);
            match charset {
                "utf-16le" => text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
                "utf-16be" => text.encode_utf16().flat_map(u16::to_be_bytes).collect(),
                "utf-32le" => units.flat_map(u32::to_le_bytes).collect(),
                _ => units.flat_map(u32::to_be_bytes).collect(),
            }
        };
        for charset in ["utf-16le", "utf-16be", "utf-32le", "utf-32be"] {
            for mark in ["", "\u{feff}"] {
                for label in [None, Some(charset), Some("utf-8")] {
                    let named = label.map(|label| format!("text/plain; charset={label}"));
                    let pairs: Vec<(&str, &str)> = named
                        .iter()
                        .map(|value| ("Content-Type", value.as_str()))
                        .collect();
                    let body = wide(charset, &format!("{mark}Bearer fake-value-0001\n"));
                    let mut res = InterceptedResponse::http(200, headers_of(&pairs), body);
                    capability.on_response(&mut res, &on_route).unwrap();
                    assert_eq!(
                        res.body,
                        wide(charset, &format!("{mark}Bearer [REDACTED]\n")),
                        "{charset} {mark:?} {label:?}"
                    );
                }
            }
        }
    }

    /// The reason a charset is refused is the same fixed words whatever the `Content-Type` holds.
    #[test]
    fn the_reason_a_charset_is_refused_holds_no_text_of_the_reply() {
        let (capability, _phantom) = header_capability("api.github.com", "fake-value-0001");
        let on_route = Target::new("api.github.com", 443);
        for value in [
            "text/plain; charset=utf-7-fake-value-0001",
            "text/plain; charset=utf-7 and some text a server wrote here",
            "text/plain; charset=utf-7",
        ] {
            let mut res = InterceptedResponse::http(
                200,
                headers_of(&[("Content-Type", value)]),
                b"body".to_vec(),
            );
            let reason = capability.on_response(&mut res, &on_route).unwrap_err();
            assert_eq!(reason, UNREAD_CHARSET_REASON, "{value}");
            assert!(!reason.contains("fake-value-0001"), "{value}");
        }
    }

    /// A part of a body on a credential route is refused as a part, whatever bytes it starts
    /// with, and a whole body that starts with a byte-order mark is delivered.
    #[test]
    fn a_part_of_a_body_is_refused_as_a_part_whatever_it_starts_with() {
        let (capability, _phantom) = header_capability("api.github.com", "fake-value-0001");
        let on_route = Target::new("api.github.com", 443);
        let part = vec![0xff, 0xfe, 0x10, 0x20];
        for pairs in [vec![("Content-Range", "bytes 8-11/100")], vec![]] {
            let mut res = InterceptedResponse::http(206, headers_of(&pairs), part.clone());
            let reason = capability.on_response(&mut res, &on_route).unwrap_err();
            assert!(reason.contains("is partial"), "{pairs:?}: {reason}");
        }
        let mut whole = InterceptedResponse::http(200, headers_of(&[]), part.clone());
        capability.on_response(&mut whole, &on_route).unwrap();
        assert_eq!(whole.body, part);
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
