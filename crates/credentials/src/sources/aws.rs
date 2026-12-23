//! AWS SigV4 signing and the AWS credential source.

use std::sync::Arc;

use zeroize::Zeroizing;

use crate::{AwsSessionCredentials, CredentialError, Locator, Result};

// ===================================================================================================
// SigV4 signer
// ===================================================================================================

/// The SigV4 algorithm identifier.
const ALGORITHM: &str = "AWS4-HMAC-SHA256";

/// The fixed terminator string for the credential scope and signing-key derivation.
const REQUEST_TYPE: &str = "aws4_request";

/// The headers that the signer does not sign, which are the same as in
/// `SigV4Auth.headers_to_sign` of `botocore/auth.py` in botocore 1.43.127.
const UNSIGNED_HEADERS: &[&str] = &[
    "baggage",
    "connection",
    "expect",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "traceparent",
    "tracestate",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "user-agent",
    "x-amzn-trace-id",
];

/// Sign an outbound request with AWS Signature Version 4, returning the headers to attach.
pub(crate) fn sign_request(
    credentials: &AwsSessionCredentials,
    service: &str,
    region: &str,
    method: &str,
    url: &str,
    clean_headers: &[(String, String)],
    body: &[u8],
) -> Result<Vec<(String, Zeroizing<String>)>> {
    sign_request_at(
        credentials,
        service,
        region,
        method,
        url,
        clean_headers,
        body,
        &SigningTime::now()?,
    )
}

/// [`sign_request`] with the signing timestamp supplied explicitly (the deterministic test seam).
#[allow(clippy::too_many_arguments)]
fn sign_request_at(
    credentials: &AwsSessionCredentials,
    service: &str,
    region: &str,
    method: &str,
    url: &str,
    clean_headers: &[(String, String)],
    body: &[u8],
    time: &SigningTime,
) -> Result<Vec<(String, Zeroizing<String>)>> {
    if service.is_empty() {
        return Err(CredentialError::Credential(
            "SigV4 signing requires a non-empty service (from the route binding)".to_string(),
        ));
    }
    if region.is_empty() {
        return Err(CredentialError::Credential(
            "SigV4 signing requires a non-empty region (from the route binding)".to_string(),
        ));
    }

    let (authority, path, query) = split_url(url)?;
    // A session token is signed iff it is present and non-empty (`Option` replaces the old
    // empty-string sentinel; `Some("")` is still treated as "no token"). `session_token` names it
    // once so the `Some(token)` branches below reuse the borrow.
    let session_token = credentials
        .session_token
        .as_deref()
        .filter(|t| !t.is_empty());

    // --- Canonical headers -----------------------------------------------------------------------
    // Collect the headers we sign: the clean headers from the caller but not `UNSIGNED_HEADERS`,
    // plus the amz headers we add. Keyed by lowercased name (BTreeMap → sorted); duplicate names
    // have their values comma-joined per the SigV4 spec.
    use std::collections::BTreeMap;
    fn add(signed: &mut BTreeMap<String, Vec<String>>, name: &str, value: String) {
        signed
            .entry(name.to_ascii_lowercase())
            .or_default()
            .push(value);
    }
    let mut signed: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, value) in clean_headers.iter().filter(|(name, _)| {
        !UNSIGNED_HEADERS
            .iter()
            .any(|unsigned| name.eq_ignore_ascii_case(unsigned))
    }) {
        add(&mut signed, name, canonical_header_value(value));
    }
    // A host header is mandatory in the signature; derive it from the URL when absent.
    if !signed.contains_key("host") {
        add(&mut signed, "host", authority.clone());
    }
    add(&mut signed, "x-amz-date", time.amz_date.clone());
    if let Some(token) = session_token {
        add(
            &mut signed,
            "x-amz-security-token",
            canonical_header_value(token),
        );
    }
    // The payload hash over the body this boundary is actually forwarding.
    //
    // S3 *requires* `x-amz-content-sha256` on every request (without it the
    // service answers `400 InvalidRequest: Missing required header`), and the
    // caller strips any inbound one so a workload cannot have a value of its own
    // choosing signed — which leaves the signer as its only author. It is added
    // to the signed set, not merely attached, so the signature vouches for the
    // hash rather than leaving it unattested.
    //
    // S3 only: the header is scoped the way the AWS SDKs scope it, in an
    // S3-specific signer (botocore adds it in `S3SigV4Auth`, not in the base
    // `SigV4Auth`). Signing it for every service would also break conformance
    // with the published SigV4 `get-vanilla` vector, whose signed set is
    // `host;x-amz-date`.
    let hashed_payload = sha256_hex(body);
    let signs_payload_header = uses_s3_rules(service);
    if signs_payload_header {
        add(&mut signed, "x-amz-content-sha256", hashed_payload.clone());
    }

    // `canonical_headers` and, through it, `canonical_request` embed the **session token** when the
    // credentials carry one, so both are wiped on drop. Without the wrapper each was a plain `String`
    // the allocator freed unscrubbed — one copy of the token per signed request, for every request the
    // daemon signs. `signed_headers` is only the *names*, so it stays plain.
    let canonical_headers: Zeroizing<String> = Zeroizing::new(
        signed
            .iter()
            .map(|(name, values)| format!("{name}:{}\n", values.join(",")))
            .collect(),
    );
    let signed_headers: String = signed.keys().cloned().collect::<Vec<_>>().join(";");

    // --- Canonical request -----------------------------------------------------------------------
    let canonical_request = Zeroizing::new(format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        canonical_uri(service, &path),
        canonical_query(&query),
        *canonical_headers,
        signed_headers,
        hashed_payload,
    ));

    // --- String to sign --------------------------------------------------------------------------
    // The string-to-sign holds only a *hash* of the canonical request, so it carries no secret and
    // needs no wrapper: the scope, the date, and a SHA-256 digest.
    let credential_scope = format!("{}/{region}/{service}/{REQUEST_TYPE}", time.date_stamp);
    let string_to_sign = format!(
        "{ALGORITHM}\n{}\n{credential_scope}\n{}",
        time.amz_date,
        sha256_hex(canonical_request.as_bytes()),
    );

    // --- Signing key + signature -----------------------------------------------------------------
    let signature = to_hex(&signing_signature(
        &credentials.secret_access_key,
        &time.date_stamp,
        region,
        service,
        string_to_sign.as_bytes(),
    ));

    // Carries the access key id, which is credential material even though it is not the secret half.
    let authorization = Zeroizing::new(format!(
        "{ALGORITHM} Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
        credentials.access_key_id,
    ));

    // Headers the caller attaches to the outbound request, in a stable order.
    // When the payload hash is in the signed set it has to go on the wire too —
    // a signature naming a header the request omits does not verify.
    //
    // Every value is `Zeroizing`: the security token and the `Authorization` value are credential
    // material, and the date and payload hash are not — but the vector is one type, and wrapping a
    // non-secret costs a wipe of bytes nobody minds losing. The alternative, a per-entry "is this
    // secret" flag, is a decision every future caller could get wrong.
    let mut out = vec![(
        "X-Amz-Date".to_string(),
        Zeroizing::new(time.amz_date.clone()),
    )];
    if signs_payload_header {
        out.push((
            "X-Amz-Content-Sha256".to_string(),
            Zeroizing::new(hashed_payload),
        ));
    }
    if let Some(token) = session_token {
        out.push((
            "X-Amz-Security-Token".to_string(),
            Zeroizing::new(token.to_string()),
        ));
    }
    out.push(("Authorization".to_string(), authorization));
    Ok(out)
}

/// Derive the SigV4 signing key and return the final signature bytes (HMAC-SHA256 of the
/// string-to-sign under the derived key).
fn signing_signature(
    secret_access_key: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
    string_to_sign: &[u8],
) -> Zeroizing<Vec<u8>> {
    // `AWS4` ‖ secret, wrapped so the seed is wiped on drop.
    //
    // One honest limit: `format!` grows its own buffer internally, so if its final capacity was
    // reached by growing, an intermediate allocation held a prefix of the secret and was freed
    // un-scrubbed. `Zeroizing` covers the buffer it receives, not `format!`'s history. Bounding that
    // would mean building this by hand into a pre-sized `Zeroizing<String>`; it is left as-is because
    // the daemon's memory protection
    // (docs/design/decisions.md#the-trusted-processs-memory-is-a-defended-asset) is what defends
    // this class, and the same limit applies to every `format!` on the path.
    let seed = Zeroizing::new(format!("AWS4{secret_access_key}"));
    let k_date = Zeroizing::new(hmac_sha256(seed.as_bytes(), date_stamp.as_bytes()));
    let k_region = Zeroizing::new(hmac_sha256(&k_date, region.as_bytes()));
    let k_service = Zeroizing::new(hmac_sha256(&k_region, service.as_bytes()));
    let k_signing = Zeroizing::new(hmac_sha256(&k_service, REQUEST_TYPE.as_bytes()));
    Zeroizing::new(hmac_sha256(&k_signing, string_to_sign))
}

/// The signing timestamp in the two forms SigV4 needs: the full ISO-8601 basic `amz_date`
/// (`YYYYMMDDTHHMMSSZ`) used in the string-to-sign and the `X-Amz-Date` header, and the
/// `date_stamp` (`YYYYMMDD`) used in the credential scope and signing-key derivation.
struct SigningTime {
    amz_date: String,
    date_stamp: String,
}

impl SigningTime {
    /// The current UTC wall-clock time. A clock set before the Unix epoch is a hard error rather
    /// than a wrong (fail-open) signature.
    fn now() -> Result<Self> {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| {
                CredentialError::Credential(
                    "system clock is before the Unix epoch; cannot form a SigV4 timestamp"
                        .to_string(),
                )
            })?
            .as_secs();
        Ok(Self::from_unix_secs(secs as i64))
    }

    /// Build the timestamp from a Unix epoch second count (UTC). Pure integer date math — no
    /// dependency on a calendar crate — so the signer stays `std`-only.
    fn from_unix_secs(secs: i64) -> Self {
        let days = secs.div_euclid(86_400);
        let rem = secs.rem_euclid(86_400);
        let (hour, min, sec) = (rem / 3600, (rem % 3600) / 60, rem % 60);
        let (year, month, day) = civil_from_days(days);
        Self {
            amz_date: format!("{year:04}{month:02}{day:02}T{hour:02}{min:02}{sec:02}Z"),
            date_stamp: format!("{year:04}{month:02}{day:02}"),
        }
    }
}

/// Convert a day count since 1970-01-01 to a `(year, month, day)` civil date (Howard Hinnant's
/// `civil_from_days`, valid for the proleptic Gregorian calendar).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

/// Whether `service` signs with S3's SigV4 rules: the payload-hash header and the path as sent.
fn uses_s3_rules(service: &str) -> bool {
    service.eq_ignore_ascii_case("s3")
}

/// The canonical URI of `path`: the path as sent for S3, and the path encoded again otherwise.
fn canonical_uri(service: &str, path: &str) -> String {
    if uses_s3_rules(service) {
        path.to_string()
    } else {
        uri_encode(path, false)
    }
}

/// URI-encode per RFC 3986 (SigV4 rules): the unreserved set (`A-Z a-z 0-9 - _ . ~`) passes
/// through, `/` is preserved when `encode_slash` is false (canonical path), and everything else is
/// percent-encoded with uppercase hex.
fn uri_encode(s: &str, encode_slash: bool) -> String {
    uri_encode_bytes(s.as_bytes(), encode_slash)
}

/// RFC 3986 percent-encode `bytes`, leaving the unreserved set and (optionally) `/`.
fn uri_encode_bytes(bytes: &[u8], encode_slash: bool) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b'/' if !encode_slash => out.push('/'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Percent-decode `s` to raw bytes, leaving a lone or malformed `%` as a literal byte. The query
/// arrives already percent-encoded from the URL, so each key and value is decoded here before
/// `canonical_query` re-encodes it exactly once — otherwise `%3A` becomes `%253A` and the signature
/// no longer matches what the service decodes.
fn percent_decode(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_value(bytes[i + 1]), hex_value(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// The numeric value of one hex digit, or `None` for any other byte.
fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Build the canonical query string: split on `&`, URI-encode each key and value (encoding `/`
/// too), sort by encoded key/value, and rejoin with `&`. An empty query yields an empty string.
fn canonical_query(query: &str) -> String {
    if query.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<(String, String)> = query
        .split('&')
        .filter(|kv| !kv.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            // Decode first: the query is already encoded on the wire, so re-encoding without
            // decoding would double-encode (`%3A` → `%253A`).
            (
                uri_encode_bytes(&percent_decode(k), true),
                uri_encode_bytes(&percent_decode(v), true),
            )
        })
        .collect();
    pairs.sort();
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Canonicalize a header value: trim surrounding whitespace and collapse internal runs of spaces to
/// a single space (SigV4's trimall). Interior structure otherwise survives.
fn canonical_header_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut prev_space = false;
    for c in value.trim().chars() {
        if c == ' ' {
            if !prev_space {
                out.push(' ');
            }
            prev_space = true;
        } else {
            out.push(c);
            prev_space = false;
        }
    }
    out
}

/// Split a URL into `(authority, path, query)`. `authority` is the host (with port if present) used
/// for the `host` header; `path` keeps its leading `/` (defaulting to `/`); `query` excludes the
/// `?`. A URL with no authority is a hard, fail-closed error.
fn split_url(url: &str) -> Result<(String, String, String)> {
    let after_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
    let (authority, rest) = match after_scheme.split_once('/') {
        Some((a, r)) => (a, format!("/{r}")),
        None => (after_scheme, "/".to_string()),
    };
    // An authority may carry `user@` or a trailing `#fragment`; strip a fragment from the path.
    let (path_part, query) = match rest.split_once('?') {
        Some((p, q)) => (
            p.to_string(),
            q.split_once('#').map_or(q, |(q, _)| q).to_string(),
        ),
        None => (
            rest.split_once('#')
                .map_or(rest.as_str(), |(p, _)| p)
                .to_string(),
            String::new(),
        ),
    };
    if authority.is_empty() {
        return Err(CredentialError::Credential(
            "SigV4 signing requires a URL with a host".to_string(),
        ));
    }
    Ok((authority.to_string(), path_part, query))
}

/// HMAC-SHA256 of `data` under `key`.
fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key)
        .expect("HMAC-SHA256 accepts a key of any length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// Lowercase hex of the SHA-256 digest of `data`.
fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(data);
    to_hex(&hasher.finalize())
}

/// Lowercase hex encoding (hand-rolled so the crate takes no `hex` dependency).
fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

// ===================================================================================================
// AWS source
// ===================================================================================================

/// The `aws` URI scheme and structured-config `source` tag. Shared across the crate so one spelling
/// is not written three times.
pub(crate) const AWS_SCHEME: &str = "aws";

/// How the ambient AWS credential chain may be used when no scoped `profile` is declared.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AmbientFallbackPolicy {
    /// Ambient fallback is allowed; the source resolves the ambient chain and reports the fallback
    /// through the returned [`AwsAcquisition`] with a warning (the default).
    #[default]
    AllowWithWarning,
    /// Ambient fallback is refused: a config with no scoped `profile` is a **hard**, fail-closed
    /// [`CredentialError::Credential`], so a deployment can require a declared scoped identity.
    Deny,
}

/// How a set of AWS credentials was acquired — the *outcome* the acquisition audit records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AwsAcquisition {
    /// Credentials came from the declared scoped `profile`.
    Profile(String),
    /// Credentials came from the named `credsd` credential. Never an ambient fallback, so it
    /// carries no warning.
    Credsd(String),
    /// No scoped `profile` was declared; the AWS SDK default credential provider chain was resolved
    /// (allowed-with-warning). The chain reads the host's ambient identity — environment, profile
    /// files, web identity, the container endpoint, then instance metadata.
    DefaultChain,
}

impl AwsAcquisition {
    /// The operator-facing warning for this acquisition, if any. Present only for
    /// [`DefaultChain`](Self::DefaultChain) — a scoped profile or a `credsd` credential names its
    /// identity, so neither needs a warning.
    pub(crate) fn warning(&self) -> Option<&'static str> {
        match self {
            AwsAcquisition::Profile(_) | AwsAcquisition::Credsd(_) => None,
            AwsAcquisition::DefaultChain => Some("signs with this machine's AWS identity"),
        }
    }
}

/// The result of resolving an AWS credential reference: the [`AwsSessionCredentials`]
/// material plus how it was [acquired](AwsAcquisition).
pub(crate) struct AwsResolution {
    /// The resolved credentials, wiped on drop.
    pub credentials: Zeroizing<AwsSessionCredentials>,
    /// How the credentials were acquired — recorded by the caller's acquisition audit.
    pub acquisition: AwsAcquisition,
}

impl std::fmt::Debug for AwsResolution {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The credentials redact themselves, but keep the field explicitly redacted so a change to
        // their Debug can never make this leak.
        f.debug_struct("AwsResolution")
            .field("credentials", &"[REDACTED]")
            .field("acquisition", &self.acquisition)
            .finish()
    }
}

/// Materializes AWS session credentials — the seam the SDK-backed provider plugs into, and the one
/// the vault injects (a fake in a test, the shared singleton in production). Crate-internal: no
/// external caller supplies an AWS provider.
pub(crate) trait AwsCredentialProvider: Send + Sync + std::fmt::Debug {
    /// Resolve credentials for `profile` (or the bare default chain when `None`).
    fn provide(&self, profile: Option<&str>) -> Result<AwsSessionCredentials>;
}

/// The default provider: the AWS SDK resolves both forms.
///
/// With no profile it resolves the SDK default credential provider chain
/// ([`SdkChainProvider`](super::aws_chain::SdkChainProvider)) — environment, profile files
/// (including `credential_process`), web identity, the container endpoint, then instance metadata.
/// With a profile it resolves only that profile through a profile-only provider (static keys,
/// `credential_process`, assume-role, or web identity), never the ambient `AWS_*` keys or instance
/// metadata; a missing profile is a hard error. Both forms share one worker, one cache, and one risk
/// (docs/design/decisions.md#a-provider-refuses-an-identity-it-cannot-honour).
#[derive(Debug)]
struct DefaultAwsProvider;

impl AwsCredentialProvider for DefaultAwsProvider {
    fn provide(&self, profile: Option<&str>) -> Result<AwsSessionCredentials> {
        super::aws_chain::SdkChainProvider::shared().provide(profile)
    }
}

/// A handle to the production default provider, forwarding to the process-wide shared SDK worker.
/// The vault stores this by default; a test stores a fake instead.
pub(crate) fn default_aws_provider() -> Arc<dyn AwsCredentialProvider> {
    // A vault opens before the workload starts, and the worker can start after it.
    super::credential_process::search_path();
    Arc::new(DefaultAwsProvider)
}

/// Whether `loc` is a bare `aws://` that resolves the default credential provider chain (no scoped
/// profile). A named profile, a `credsd://` route, or any other scheme is not. Used to decide
/// whether the vault eagerly validates the chain at open.
pub(crate) fn is_bare_aws_default_chain(loc: &Locator) -> bool {
    matches!(AwsSource::parse_profile(loc), Ok(None))
}

/// The AWS credential source: selected by structured config (`source = "aws"`, optional `profile`),
/// returns [`AwsSessionCredentials`] material.
pub(crate) struct AwsSource {
    provider: Arc<dyn AwsCredentialProvider>,
    ambient_policy: AmbientFallbackPolicy,
}

impl AwsSource {
    /// Construct the source backed by the default provider, with the default allowed-with-warning
    /// ambient-fallback policy.
    pub(crate) fn new() -> Self {
        Self::with_policy(AmbientFallbackPolicy::default())
    }

    /// Construct the source backed by the default provider, with an explicit ambient-fallback
    /// `policy`.
    pub(crate) fn with_policy(policy: AmbientFallbackPolicy) -> Self {
        Self::with_provider(default_aws_provider(), policy)
    }

    /// Construct the source backed by `provider` and `policy`. The vault passes its stored provider
    /// here; a test passes a fake to exercise the config-parse, ambient-fallback, and error-mapping
    /// paths without a real AWS environment.
    pub(crate) fn with_provider(
        provider: Arc<dyn AwsCredentialProvider>,
        policy: AmbientFallbackPolicy,
    ) -> Self {
        Self {
            provider,
            ambient_policy: policy,
        }
    }

    /// Resolve an AWS credential reference to [`AwsSessionCredentials`] material.
    pub(crate) fn resolve(&self, loc: &Locator) -> Result<AwsResolution> {
        let profile = Self::parse_profile(loc)?;

        let (acquisition, provider_profile) = match &profile {
            Some(p) => (AwsAcquisition::Profile(p.clone()), Some(p.as_str())),
            None => {
                if self.ambient_policy == AmbientFallbackPolicy::Deny {
                    return Err(CredentialError::Credential(
                        "no scoped AWS profile declared and ambient fallback is disabled"
                            .to_string(),
                    ));
                }
                (AwsAcquisition::DefaultChain, None)
            }
        };

        let credentials = self.provider.provide(provider_profile)?;
        Ok(AwsResolution {
            credentials: Zeroizing::new(credentials),
            acquisition,
        })
    }

    /// Extract the optional scoped `profile` from either locator form.
    fn parse_profile(loc: &Locator) -> Result<Option<String>> {
        match loc {
            Locator::Uri(uri) => {
                // The scheme is checked, not discarded. Without this, `split_once("://")` handed back
                // whatever followed *any* scheme and recorded the whole body as the scoped profile:
                // `env://AWS_THING` and `file:///etc/passwd` both became AWS signing routes signed
                // with the ambient identity, while the acquisition record attested a profile. It also
                // made `AmbientFallbackPolicy::Deny` unreachable, since this arm always yielded
                // `Some`. Mirrors the `Structured` arm's own `source` check below.
                let (scheme, body) = uri.split_once("://").ok_or_else(|| {
                    CredentialError::Credential(format!(
                        "malformed aws credential reference {uri:?} (expected `aws://<profile>`)"
                    ))
                })?;
                if scheme != AWS_SCHEME {
                    // The scheme is a non-secret source *kind*, so it may appear; the body may not.
                    return Err(CredentialError::Credential(format!(
                        "an aws route needs an aws:// reference, not {scheme:?}"
                    )));
                }
                Ok(Some(body.to_string()).filter(|profile| !profile.is_empty()))
            }
            Locator::Structured(fields) => {
                match fields.get("source").map(String::as_str) {
                    Some(AWS_SCHEME) => {}
                    _ => {
                        return Err(CredentialError::Credential(
                            "the aws source config must set source = \"aws\"".to_string(),
                        ));
                    }
                }
                Ok(fields.get("profile").filter(|p| !p.is_empty()).cloned())
            }
        }
    }
}

impl Default for AwsSource {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for AwsSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The provider holds no secret material; keep the output a stable audit line naming only the
        // (non-secret) ambient-fallback policy.
        f.debug_struct("AwsSource")
            .field("ambient_policy", &self.ambient_policy)
            .finish_non_exhaustive()
    }
}

// ===================================================================================================
// credsd AWS delivery adapter
// ===================================================================================================

use super::credsd::{CredentialResult, CredsdClient, SESSION_CREDENTIALS_TYPE};

/// Turn one `credsd` `credential/get` result into [`AwsSessionCredentials`] for the signed-AWS
/// route. The one AWS-aware piece of the credsd path — the client itself names no type.
pub(crate) fn credsd_session_credentials(
    client: &CredsdClient,
    credential: &str,
) -> Result<AwsSessionCredentials> {
    session_credentials_from(client.get(credential)?, credential)
}

/// Map a `credsd` result onto [`AwsSessionCredentials`], asserting the material tag.
///
/// A material tag other than `session_credentials`, or a `session_credentials` payload with any empty
/// field, is a hard credential failure that surfaces no credentials. The token is `Some` and
/// the region is `None` — the signing region comes from the route host, never from credsd.
fn session_credentials_from(
    result: CredentialResult,
    credential: &str,
) -> Result<AwsSessionCredentials> {
    let mut material = result.material;
    if material.kind != SESSION_CREDENTIALS_TYPE {
        return Err(CredentialError::Credential(format!(
            "credsd credential {credential:?} returned {kind:?} material, but an AWS route needs \
             {SESSION_CREDENTIALS_TYPE}",
            kind = material.kind
        )));
    }
    // A daemon that returns session_credentials with an empty field would have the box sign a
    // malformed SigV4 request (an empty access key id, or an empty X-Amz-Security-Token), which AWS
    // rejects as its own error — so refuse here and keep every credsd failure a hard, credsd-named
    // one. Session credentials always carry all three fields.
    if material.access_key_id.is_empty()
        || material.secret_access_key.is_empty()
        || material.session_token.is_empty()
    {
        return Err(CredentialError::Credential(format!(
            "credsd credential {credential:?} returned session_credentials with an empty access \
             key id, secret access key, or session token"
        )));
    }
    // Move each field out rather than clone, so no transient second plaintext copy exists. `Material`
    // implements `Drop`, so a direct field move will not compile; `mem::take` transfers the
    // allocation and leaves an empty `String` its `Drop` still zeroizes (a no-op).
    Ok(AwsSessionCredentials {
        access_key_id: std::mem::take(&mut material.access_key_id),
        secret_access_key: std::mem::take(&mut material.secret_access_key),
        session_token: Some(std::mem::take(&mut material.session_token)),
        region: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    // --- SigV4 signer --------------------------------------------------------

    fn fixed_creds() -> AwsSessionCredentials {
        // The canonical AWS SigV4 test-suite credentials (get-vanilla), with no session token.
        AwsSessionCredentials {
            access_key_id: "AKIDEXAMPLE".to_string(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".to_string(),
            session_token: None,
            region: None,
        }
    }

    /// An already-encoded query is decoded then encoded exactly once (not double-encoded), and the
    /// parameters are sorted. A GitHub-style `q=repo:o/r` arrives as `q=repo%3Ao%2Fr`, and the
    /// canonical form must reproduce it, not `q=repo%253Ao%252Fr`.
    #[test]
    fn canonical_query_encodes_each_parameter_exactly_once() {
        assert_eq!(canonical_query("q=repo%3Ao%2Fr&b=2"), "b=2&q=repo%3Ao%2Fr");
        // A value the client sent unencoded still encodes once, and sorting is by encoded key.
        assert_eq!(canonical_query("type=code&q=a b"), "q=a%20b&type=code");
        assert_eq!(canonical_query(""), "");
    }

    #[test]
    fn only_the_s3_signing_name_uses_s3_rules() {
        assert!(uses_s3_rules("s3"));
        assert!(uses_s3_rules("S3"));
        for service in ["execute-api", "dynamodb", "s3-outposts", "s3express", ""] {
            assert!(!uses_s3_rules(service), "{service}");
        }
    }

    #[test]
    fn canonical_uri_keeps_an_s3_path_as_sent() {
        for path in [
            "/bucket/a%2Fb",
            "/bucket/my%20key",
            "/bucket/a-b_c.d~e/f",
            "/",
        ] {
            assert_eq!(canonical_uri("s3", path), path);
        }
    }

    #[test]
    fn canonical_uri_encodes_a_non_s3_path_again() {
        assert_eq!(canonical_uri("service", "/a%2Fb"), "/a%252Fb");
        assert_eq!(canonical_uri("service", "/my%20key"), "/my%2520key");
        assert_eq!(canonical_uri("service", "/a-b_c.d~e/f"), "/a-b_c.d~e/f");
    }

    /// Each signature is the one that `S3SigV4Auth` or `SigV4Auth` in AWS CLI 2.34.27 makes.
    #[test]
    fn sign_request_matches_botocore_for_an_encoded_path() {
        let time = SigningTime::from_unix_secs(1_440_938_160);
        for (service, host, path, signature) in [
            (
                "s3",
                "s3.us-east-1.amazonaws.com",
                "/bucket/a%2Fb",
                "32b9c8e5f4a215a254d796d934aa995c21b4eddfaf8bf6dfd89fc5db3359ef58",
            ),
            (
                "s3",
                "s3.us-east-1.amazonaws.com",
                "/bucket/my%20key",
                "1c03c06f40e389fa53430a4a733e7380cebc4c5be920008b562f08243d31e576",
            ),
            (
                "service",
                "example.amazonaws.com",
                "/a%2Fb",
                "1f6a184cf6814c4a68548c923194021e047ba5e48b0caba93a1c8936b11c5328",
            ),
        ] {
            let headers = [("Host".to_string(), host.to_string())];
            let signed = sign_request_at(
                &fixed_creds(),
                service,
                "us-east-1",
                "GET",
                &format!("https://{host}{path}"),
                &headers,
                b"",
                &time,
            )
            .unwrap();
            let authorization = signed
                .iter()
                .find(|(k, _)| k == "Authorization")
                .map(|(_, v)| v.as_str())
                .expect("Authorization header present");
            assert!(
                authorization.ends_with(&format!("Signature={signature}")),
                "{service} {path}: {authorization}"
            );
        }
    }

    /// The signing-time integer date math reproduces the canonical `get-vanilla` timestamp.
    #[test]
    fn signing_time_formats_utc() {
        // 2015-08-30T12:36:00Z == 1440938160 Unix seconds.
        let t = SigningTime::from_unix_secs(1_440_938_160);
        assert_eq!(t.amz_date, "20150830T123600Z");
        assert_eq!(t.date_stamp, "20150830");
    }

    /// Signing with fixed credentials reproduces the published AWS `get-vanilla` SigV4
    /// test vector exactly, proving the canonical-request / string-to-sign / signing-key pipeline.
    #[test]
    fn sign_request_matches_get_vanilla_vector() {
        let time = SigningTime::from_unix_secs(1_440_938_160);
        let headers = [("Host".to_string(), "example.amazonaws.com".to_string())];
        let signed = sign_request_at(
            &fixed_creds(),
            "service",
            "us-east-1",
            "GET",
            "https://example.amazonaws.com/",
            &headers,
            b"",
            &time,
        )
        .unwrap();

        let authorization = signed
            .iter()
            .find(|(k, _)| k == "Authorization")
            .map(|(_, v)| v.as_str())
            .expect("Authorization header present");

        assert_eq!(
            authorization,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
             SignedHeaders=host;x-amz-date, \
             Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
        );
        // The signer also returns the date header it signed; no security-token header without one.
        assert!(
            signed
                .iter()
                .any(|(k, v)| k == "X-Amz-Date" && v.as_str() == "20150830T123600Z")
        );
        assert!(!signed.iter().any(|(k, _)| k == "X-Amz-Security-Token"));
    }

    /// A session token is signed (appears in `SignedHeaders`) and returned as an `X-Amz-Security-Token`
    /// header. Signing is deterministic for fixed inputs.
    #[test]
    fn sign_request_signs_and_returns_session_token() {
        let creds = AwsSessionCredentials {
            access_key_id: "AKIDEXAMPLE".to_string(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".to_string(),
            session_token: Some("SESSIONTOKEN123".to_string()),
            region: None,
        };
        let time = SigningTime::from_unix_secs(1_440_938_160);
        let headers = [("Host".to_string(), "example.amazonaws.com".to_string())];
        let signed = sign_request_at(
            &creds,
            "service",
            "us-east-1",
            "GET",
            "https://example.amazonaws.com/",
            &headers,
            b"",
            &time,
        )
        .unwrap();

        let authorization = signed
            .iter()
            .find(|(k, _)| k == "Authorization")
            .unwrap()
            .1
            .to_string();
        assert!(
            authorization.contains("SignedHeaders=host;x-amz-date;x-amz-security-token"),
            "session token must be in the signed headers: {authorization}"
        );
        assert!(
            signed
                .iter()
                .any(|(k, v)| k == "X-Amz-Security-Token" && v.as_str() == "SESSIONTOKEN123"),
            "the session token must be returned as a header"
        );
        // The secret access key never appears in any returned header.
        for (_, v) in &signed {
            assert!(
                !v.contains("wJalrXUtnFEMI"),
                "secret key leaked: {}",
                v.as_str()
            );
        }
    }

    /// A `None` session token signs with no `X-Amz-Security-Token`, byte-for-byte identical
    /// to the get-vanilla vector — the `Option` shape preserves the empty-string sentinel's behavior.
    #[test]
    fn sign_request_omits_security_token_when_none() {
        let time = SigningTime::from_unix_secs(1_440_938_160);
        let headers = [("Host".to_string(), "example.amazonaws.com".to_string())];
        // fixed_creds() carries session_token: None.
        let signed = sign_request_at(
            &fixed_creds(),
            "service",
            "us-east-1",
            "GET",
            "https://example.amazonaws.com/",
            &headers,
            b"",
            &time,
        )
        .unwrap();
        assert!(!signed.iter().any(|(k, _)| k == "X-Amz-Security-Token"));
        let authorization = signed.iter().find(|(k, _)| k == "Authorization").unwrap();
        assert!(authorization.1.contains("SignedHeaders=host;x-amz-date,"));
    }

    /// S3 rejects a request without `x-amz-content-sha256` (`400 InvalidRequest:
    /// Missing required header`), and the egress boundary strips any inbound one
    /// so a workload cannot choose the value. The signer therefore authors it for
    /// S3: attached to the outbound request, carrying the hash of the body being
    /// forwarded, and inside `SignedHeaders` so the signature covers it.
    #[test]
    fn sign_request_signs_and_attaches_payload_hash_for_s3() {
        let time = SigningTime::from_unix_secs(1_440_938_160);
        let headers = [("Host".to_string(), "s3.us-east-1.amazonaws.com".to_string())];
        let body = b"payload-bytes";
        let signed = sign_request_at(
            &fixed_creds(),
            "s3",
            "us-east-1",
            "PUT",
            "https://s3.us-east-1.amazonaws.com/bucket/key",
            &headers,
            body,
            &time,
        )
        .unwrap();

        let attached = signed
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("x-amz-content-sha256"))
            .expect("S3 request carries the payload-hash header");
        assert_eq!(
            attached.1.as_str(),
            sha256_hex(body),
            "the attached hash covers the forwarded body"
        );

        let authorization = signed
            .iter()
            .find(|(k, _)| k == "Authorization")
            .expect("Authorization present");
        assert!(
            authorization.1.contains("x-amz-content-sha256"),
            "the payload hash must be signed, not merely attached: {}",
            authorization.1.as_str()
        );
    }

    /// ...and only for S3. The AWS SDKs scope the header to an S3-specific signer
    /// (botocore's `S3SigV4Auth`, not the base `SigV4Auth`), and signing it
    /// everywhere would diverge from the published `get-vanilla` vector.
    #[test]
    fn sign_request_omits_payload_hash_for_non_s3_services() {
        let time = SigningTime::from_unix_secs(1_440_938_160);
        let headers = [(
            "Host".to_string(),
            "bedrock-runtime.us-east-1.amazonaws.com".to_string(),
        )];
        let signed = sign_request_at(
            &fixed_creds(),
            "bedrock",
            "us-east-1",
            "POST",
            "https://bedrock-runtime.us-east-1.amazonaws.com/model/invoke",
            &headers,
            b"{}",
            &time,
        )
        .unwrap();

        assert!(
            !signed
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("x-amz-content-sha256")),
            "non-S3 services must not carry the payload-hash header"
        );
        let authorization = signed
            .iter()
            .find(|(k, _)| k == "Authorization")
            .expect("Authorization present");
        assert!(!authorization.1.contains("x-amz-content-sha256"));
    }

    /// An empty-string `Some("")` session token is still treated as "no token" — the `Option` shape
    /// keeps the old empty-string sentinel's behavior for a defensively-constructed value.
    #[test]
    fn sign_request_treats_empty_session_token_as_absent() {
        let creds = AwsSessionCredentials {
            session_token: Some(String::new()),
            ..fixed_creds()
        };
        let time = SigningTime::from_unix_secs(1_440_938_160);
        let headers = [("Host".to_string(), "example.amazonaws.com".to_string())];
        let signed = sign_request_at(
            &creds,
            "service",
            "us-east-1",
            "GET",
            "https://example.amazonaws.com/",
            &headers,
            b"",
            &time,
        )
        .unwrap();
        assert!(!signed.iter().any(|(k, _)| k == "X-Amz-Security-Token"));
    }

    /// The signer derives a `host` header from the URL when the caller did not supply one, so the
    /// signature always covers the host.
    #[test]
    fn sign_request_derives_host_from_url() {
        let time = SigningTime::from_unix_secs(1_440_938_160);
        let signed = sign_request_at(
            &fixed_creds(),
            "service",
            "us-east-1",
            "GET",
            "https://example.amazonaws.com/",
            &[], // no host header supplied
            b"",
            &time,
        )
        .unwrap();
        let authorization = signed
            .iter()
            .find(|(k, _)| k == "Authorization")
            .unwrap()
            .1
            .to_string();
        // Same vector as get-vanilla: deriving the host reproduces the identical signature.
        assert!(
            authorization.contains("SignedHeaders=host;x-amz-date"),
            "{authorization}"
        );
        assert!(
            authorization.ends_with(
                "Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
            ),
            "{authorization}"
        );
    }

    const GATEWAY_HOST: &str = "gw.gateway.bedrock-agentcore.us-east-1.amazonaws.com";

    const GATEWAY_BODY: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;

    /// The signed headers of a request to an AgentCore Gateway.
    fn gateway_headers() -> Vec<(String, String)> {
        [
            ("Host", GATEWAY_HOST),
            ("Content-Type", "application/json"),
            ("Accept-Encoding", "identity"),
        ]
        .into_iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect()
    }

    /// One of each header that botocore does not sign, with mixed uppercase and lowercase letters.
    fn unsigned_headers() -> Vec<(String, String)> {
        [
            (
                "X-Amzn-Trace-Id",
                "Root=1-5759e988-bd862e3fe1be46a994272793;Parent=53995c3f42cd8ad8;Sampled=1",
            ),
            (
                "traceparent",
                "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
            ),
            ("TraceState", "rojo=00f067aa0ba902b7"),
            ("BAGGAGE", "userId=alice"),
            ("User-Agent", "Boto3/1.40.0 md/Botocore#1.43.127"),
            ("Expect", "100-continue"),
            ("Connection", "keep-alive"),
            ("Keep-Alive", "timeout=5"),
            ("TE", "trailers"),
            ("Trailer", "Expires"),
            ("Transfer-Encoding", "chunked"),
            ("Upgrade", "websocket"),
            ("Proxy-Authorization", "Basic ZHVtbXk6ZHVtbXk="),
            ("Proxy-Authenticate", "Basic realm=\"dummy\""),
        ]
        .into_iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect()
    }

    /// The `Authorization` value for a `POST` of `body` to `url` with `headers`.
    fn authorization_for(
        service: &str,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> String {
        sign_request_at(
            &fixed_creds(),
            service,
            "us-east-1",
            "POST",
            url,
            headers,
            body,
            &SigningTime::from_unix_secs(1_440_938_160),
        )
        .unwrap()
        .into_iter()
        .find(|(name, _)| name == "Authorization")
        .expect("Authorization header present")
        .1
        .to_string()
    }

    /// A request with the headers that botocore does not sign gets the signature that botocore
    /// 1.43.127 calculates for the same input.
    #[test]
    fn sign_request_matches_botocore_when_the_request_carries_unsigned_headers() {
        let mut headers = gateway_headers();
        headers.extend(unsigned_headers());
        assert_eq!(
            authorization_for(
                "bedrock-agentcore",
                &format!("https://{GATEWAY_HOST}/mcp"),
                &headers,
                GATEWAY_BODY,
            ),
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/bedrock-agentcore/aws4_request, \
             SignedHeaders=accept-encoding;content-type;host;x-amz-date, \
             Signature=738d2b606d098cc4c8bf2efa4091bb40259b2c49ac2530f2afc660d244f18dba",
        );
    }

    /// Each unsigned header, in lowercase, uppercase, or mixed letters, keeps the canonical request
    /// the same.
    #[test]
    fn an_unsigned_header_in_any_case_leaves_the_signature_unchanged() {
        let url = format!("https://{GATEWAY_HOST}/mcp");
        let baseline =
            authorization_for("bedrock-agentcore", &url, &gateway_headers(), GATEWAY_BODY);
        for (name, value) in unsigned_headers() {
            for spelling in [
                name.clone(),
                name.to_ascii_lowercase(),
                name.to_ascii_uppercase(),
            ] {
                let mut headers = gateway_headers();
                headers.push((spelling.clone(), value.clone()));
                assert_eq!(
                    authorization_for("bedrock-agentcore", &url, &headers, GATEWAY_BODY),
                    baseline,
                    "{spelling} must stay out of the signature"
                );
            }
        }
    }

    /// A header that only starts with an unsigned name is signed, and so is the S3 payload hash.
    #[test]
    fn sign_request_still_signs_every_other_header() {
        let mut headers = vec![
            ("Host".to_string(), "s3.us-east-1.amazonaws.com".to_string()),
            ("Content-Type".to_string(), "text/plain".to_string()),
            ("X-Amzn-Trace-Id-Copy".to_string(), "copy".to_string()),
            ("User-Agent-Extra".to_string(), "extra".to_string()),
        ];
        headers.extend(unsigned_headers());
        let authorization = authorization_for(
            "s3",
            "https://s3.us-east-1.amazonaws.com/bucket/key",
            &headers,
            b"payload-bytes",
        );
        assert!(
            authorization.contains(
                "SignedHeaders=content-type;host;user-agent-extra;x-amz-content-sha256;\
                 x-amz-date;x-amzn-trace-id-copy,"
            ),
            "{authorization}"
        );
    }

    /// Empty service or region, or a URL with no host, is a hard, fail-closed error.
    #[test]
    fn sign_request_rejects_missing_scope_or_host() {
        let time = SigningTime::from_unix_secs(1_440_938_160);
        let creds = fixed_creds();
        let url = "https://example.amazonaws.com/";
        let host = [("Host".to_string(), "example.amazonaws.com".to_string())];

        for (service, region, url) in [
            ("", "us-east-1", url),
            ("service", "", url),
            ("service", "us-east-1", "https:///"),
        ] {
            let err = sign_request_at(&creds, service, region, "GET", url, &host, b"", &time)
                .unwrap_err();
            assert!(
                !err.is_soft(),
                "must fail closed for {service:?}/{region:?}/{url:?}"
            );
        }
    }

    // --- AWS source: config parse + acquisition ------------------------------

    /// A provider that records the profile it was handed and returns fixed credentials.
    #[derive(Debug)]
    struct RecordingProvider(std::sync::Mutex<Vec<Option<String>>>);
    impl AwsCredentialProvider for RecordingProvider {
        fn provide(&self, profile: Option<&str>) -> Result<AwsSessionCredentials> {
            self.0.lock().unwrap().push(profile.map(str::to_string));
            Ok(AwsSessionCredentials {
                access_key_id: "AKIA".to_string(),
                secret_access_key: "secret".to_string(),
                session_token: Some("token".to_string()),
                region: Some("us-west-2".to_string()),
            })
        }
    }

    /// A provider that always reports the chain unreachable.
    #[derive(Debug)]
    struct UnreachableProvider;
    impl AwsCredentialProvider for UnreachableProvider {
        fn provide(&self, _profile: Option<&str>) -> Result<AwsSessionCredentials> {
            Err(CredentialError::KeystoreAccess("chain down".to_string()))
        }
    }

    fn structured(pairs: &[(&str, &str)]) -> Locator {
        let fields: BTreeMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Locator::structured(fields).unwrap()
    }

    /// `aws://<profile>` names the same profile as the structured form: both spellings reach
    /// the provider with the same scope, so config can carry a plain string.
    #[test]
    fn uri_and_structured_forms_name_the_same_profile() {
        for locator in [
            Locator::parse_uri("aws://prod").unwrap(),
            structured(&[("source", "aws"), ("profile", "prod")]),
        ] {
            assert_eq!(
                AwsSource::parse_profile(&locator).unwrap(),
                Some("prod".to_string()),
                "locator={locator:?}"
            );
            // Both dispatch to this source by the same routing key.
            assert_eq!(locator.scheme(), AWS_SCHEME);
        }
    }

    /// A bare `aws://` parses and resolves to no profile, which is what names the default chain.
    /// Both surface forms — the bare URI and a structured block with no `profile` — reach the
    /// provider with `None`.
    #[test]
    fn the_bare_uri_form_resolves_to_no_profile() {
        assert_eq!(
            AwsSource::parse_profile(&Locator::parse_uri("aws://").unwrap()).unwrap(),
            None,
            "a bare aws:// names no profile"
        );
        // The structured form can omit the profile, which is the same request.
        assert_eq!(
            AwsSource::parse_profile(&structured(&[("source", "aws")])).unwrap(),
            None
        );
    }

    /// `source = "aws"` with a `profile` resolves to `Aws` material, forwards the profile to
    /// the provider, and records a scoped acquisition.
    #[test]
    fn resolve_structured_profile_returns_aws_material() {
        let recorder = std::sync::Arc::new(RecordingProvider(std::sync::Mutex::new(Vec::new())));
        #[derive(Debug)]
        struct Forward(std::sync::Arc<RecordingProvider>);
        impl AwsCredentialProvider for Forward {
            fn provide(&self, p: Option<&str>) -> Result<AwsSessionCredentials> {
                self.0.provide(p)
            }
        }
        let src = AwsSource::with_provider(
            Arc::new(Forward(recorder.clone())),
            AmbientFallbackPolicy::AllowWithWarning,
        );

        let resolution = src
            .resolve(&structured(&[("source", "aws"), ("profile", "prod")]))
            .unwrap();

        assert!(!resolution.credentials.access_key_id.is_empty());
        assert_eq!(
            resolution.acquisition,
            AwsAcquisition::Profile("prod".to_string())
        );
        assert!(resolution.acquisition.warning().is_none());
        assert_eq!(
            recorder.0.lock().unwrap().as_slice(),
            [Some("prod".to_string())]
        );
    }

    /// No `profile` → ambient fallback, allowed-with-warning, still returns `Aws` (never a None
    /// sentinel), and the provider is called with `None`.
    #[test]
    fn resolve_without_profile_falls_back_to_ambient_with_warning() {
        let recorder = std::sync::Arc::new(RecordingProvider(std::sync::Mutex::new(Vec::new())));
        #[derive(Debug)]
        struct Forward(std::sync::Arc<RecordingProvider>);
        impl AwsCredentialProvider for Forward {
            fn provide(&self, p: Option<&str>) -> Result<AwsSessionCredentials> {
                self.0.provide(p)
            }
        }
        let src = AwsSource::with_provider(
            Arc::new(Forward(recorder.clone())),
            AmbientFallbackPolicy::AllowWithWarning,
        );

        let resolution = src.resolve(&structured(&[("source", "aws")])).unwrap();

        assert!(!resolution.credentials.access_key_id.is_empty());
        assert_eq!(resolution.acquisition, AwsAcquisition::DefaultChain);
        assert!(
            resolution.acquisition.warning().is_some(),
            "the default chain must warn"
        );
        assert_eq!(recorder.0.lock().unwrap().as_slice(), [None]);
    }

    /// A scoped profile names its identity, so its acquisition carries no warning.
    #[test]
    fn scoped_profile_acquisition_does_not_warn() {
        assert!(
            AwsAcquisition::Profile("prod".to_string())
                .warning()
                .is_none(),
            "a scoped profile does not warn"
        );
    }

    /// A provider that panics if it is ever reached.
    #[derive(Debug)]
    struct PanicProvider;

    impl AwsCredentialProvider for PanicProvider {
        fn provide(&self, _p: Option<&str>) -> Result<AwsSessionCredentials> {
            panic!("the provider must not be reached when the config is refused");
        }
    }

    /// With the tightened `Deny` policy, a config with no scoped profile is a hard refusal —
    /// the provider is never consulted.
    #[test]
    fn resolve_without_profile_is_refused_under_deny_policy() {
        let src = AwsSource::with_provider(Arc::new(PanicProvider), AmbientFallbackPolicy::Deny);
        let err = src.resolve(&structured(&[("source", "aws")])).unwrap_err();
        assert!(!err.is_soft(), "denied ambient fallback must fail closed");
    }

    /// A bare `aws://` under `Deny` is a hard `CredentialError::Credential`, and the provider is
    /// never reached.
    #[test]
    fn bare_aws_is_refused_under_deny() {
        let src = AwsSource::with_provider(Arc::new(PanicProvider), AmbientFallbackPolicy::Deny);
        let err = src
            .resolve(&Locator::parse_uri("aws://").unwrap())
            .unwrap_err();
        assert!(
            matches!(err, CredentialError::Credential(_)),
            "a bare aws:// under Deny is a hard Credential refusal: {err:?}"
        );
    }

    /// A scoped profile resolves normally under `Deny`: the switch refuses only the no-profile form.
    #[test]
    fn scoped_profile_resolves_under_deny() {
        let src = AwsSource::with_provider(
            Arc::new(RecordingProvider(std::sync::Mutex::new(Vec::new()))),
            AmbientFallbackPolicy::Deny,
        );
        let resolution = src
            .resolve(&Locator::parse_uri("aws://prod").unwrap())
            .expect("a scoped profile resolves under Deny");
        assert_eq!(
            resolution.acquisition,
            AwsAcquisition::Profile("prod".to_string())
        );
    }

    /// A non-`aws` URI scheme or source tag is a hard config error.
    #[test]
    fn resolve_rejects_wrong_form_or_source() {
        let src = AwsSource::with_provider(
            Arc::new(PanicProvider),
            AmbientFallbackPolicy::AllowWithWarning,
        );

        for locator in [
            Locator::parse_uri("env://AWS_THING").unwrap(),
            Locator::parse_uri("file:///etc/passwd").unwrap(),
            Locator::parse_uri("garbage://x").unwrap(),
        ] {
            let err = src
                .resolve(&locator)
                .expect_err("a non-aws scheme is not an aws route");
            assert!(!err.is_soft(), "a wrong scheme fails closed");
            assert!(
                !err.to_string().contains("passwd"),
                "the locator body must not leak: {err}"
            );
        }

        let wrong = structured(&[("source", "gcp"), ("profile", "prod")]);
        let err = src
            .resolve(&wrong)
            .expect_err("a non-aws source tag is refused");
        assert!(!err.is_soft());
    }

    /// A bare reference reaches the provider with `None`, returns session credentials, and records
    /// the default-chain acquisition (driven through the injected fake, not the SDK).
    #[test]
    fn bare_aws_resolves_through_the_sdk_chain() {
        let recorder = std::sync::Arc::new(RecordingProvider(std::sync::Mutex::new(Vec::new())));
        #[derive(Debug)]
        struct Forward(std::sync::Arc<RecordingProvider>);
        impl AwsCredentialProvider for Forward {
            fn provide(&self, p: Option<&str>) -> Result<AwsSessionCredentials> {
                self.0.provide(p)
            }
        }
        let src = AwsSource::with_provider(
            Arc::new(Forward(recorder.clone())),
            AmbientFallbackPolicy::AllowWithWarning,
        );

        let resolution = src.resolve(&Locator::parse_uri("aws://").unwrap()).unwrap();
        assert!(resolution.credentials.session_token.is_some());
        assert_eq!(resolution.acquisition, AwsAcquisition::DefaultChain);
        assert_eq!(recorder.0.lock().unwrap().as_slice(), [None]);
    }

    /// A scoped `aws://PROFILE` reaches the profile path with the named profile, not the chain.
    #[test]
    fn scoped_profile_still_reads_the_profile_files() {
        let recorder = std::sync::Arc::new(RecordingProvider(std::sync::Mutex::new(Vec::new())));
        #[derive(Debug)]
        struct Forward(std::sync::Arc<RecordingProvider>);
        impl AwsCredentialProvider for Forward {
            fn provide(&self, p: Option<&str>) -> Result<AwsSessionCredentials> {
                self.0.provide(p)
            }
        }
        let src = AwsSource::with_provider(
            Arc::new(Forward(recorder.clone())),
            AmbientFallbackPolicy::AllowWithWarning,
        );

        let resolution = src
            .resolve(&Locator::parse_uri("aws://prod").unwrap())
            .unwrap();
        assert_eq!(
            resolution.acquisition,
            AwsAcquisition::Profile("prod".to_string())
        );
        assert_eq!(
            recorder.0.lock().unwrap().as_slice(),
            [Some("prod".to_string())],
            "a named profile reaches the provider with its profile, not None"
        );
    }

    /// A provider-chain reachability failure propagates as `KeystoreAccess`, unchanged.
    #[test]
    fn resolve_maps_unreachable_chain_to_keystore_access() {
        let src = AwsSource::with_provider(
            Arc::new(UnreachableProvider),
            AmbientFallbackPolicy::AllowWithWarning,
        );
        let err = src.resolve(&structured(&[("source", "aws")])).unwrap_err();
        assert!(!err.is_soft());
        assert!(
            matches!(err, CredentialError::KeystoreAccess(_)),
            "got {err:?}"
        );
    }

    /// The resolution's `Debug` redacts the material and shows only the non-secret acquisition.
    #[test]
    fn resolution_debug_redacts_material() {
        let src = AwsSource::with_provider(
            Arc::new(RecordingProvider(std::sync::Mutex::new(Vec::new()))),
            AmbientFallbackPolicy::AllowWithWarning,
        );
        let resolution = src
            .resolve(&structured(&[("source", "aws"), ("profile", "prod")]))
            .unwrap();
        let rendered = format!("{resolution:?}");
        assert!(rendered.contains("[REDACTED]"), "got {rendered}");
        assert!(!rendered.contains("secret"), "material leaked: {rendered}");
        assert!(
            rendered.contains("prod"),
            "acquisition should be visible: {rendered}"
        );
    }

    // --- credsd AWS delivery adapter -----------------------------------------

    use super::super::credsd::Material;

    /// One `credsd` result carrying `kind` and a session token.
    fn credsd_result(kind: &str, session_token: &str) -> CredentialResult {
        CredentialResult {
            material: Material {
                kind: kind.to_string(),
                access_key_id: "ASIACREDSDEXAMPLE".to_string(),
                secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".to_string(),
                session_token: session_token.to_string(),
                token: Default::default(),
                token_type: String::new(),
            },
            expires_at: None,
        }
    }

    /// `session_credentials` maps onto the three fields, token `Some`, region `None`.
    #[test]
    fn session_credentials_map_onto_aws_credentials() {
        let creds = session_credentials_from(credsd_result(SESSION_CREDENTIALS_TYPE, "tok"), "dev")
            .expect("session_credentials material maps");
        assert_eq!(creds.access_key_id, "ASIACREDSDEXAMPLE");
        assert_eq!(
            creds.secret_access_key,
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
        );
        assert_eq!(
            creds.session_token.as_deref(),
            Some("tok"),
            "the token is Some"
        );
        assert_eq!(
            creds.region, None,
            "the signing region comes from the route host"
        );
    }

    /// Any other material type is a hard credential failure that surfaces no credentials.
    #[test]
    fn a_non_session_credentials_type_is_refused() {
        let error = session_credentials_from(credsd_result("api_key", ""), "prod-inference")
            .expect_err("a non-session_credentials type must fail");
        assert!(
            matches!(error, CredentialError::Credential(_)),
            "a hard credential failure"
        );
        assert!(
            error.to_string().contains("prod-inference"),
            "the error names the credential"
        );
        assert!(
            !error.to_string().contains("wJalr"),
            "no material in the message"
        );
    }

    /// A session_credentials payload with any empty field — key id, secret, or session token — is
    /// refused, so the box never signs a malformed SigV4 request with empty credentials.
    #[test]
    fn empty_aws_fields_are_refused() {
        for (access_key_id, secret_access_key, session_token) in [
            ("", "wJalrSecret", "tok"),
            ("ASIA", "", "tok"),
            ("ASIA", "wJalrSecret", ""),
        ] {
            let result = CredentialResult {
                material: Material {
                    kind: SESSION_CREDENTIALS_TYPE.to_string(),
                    access_key_id: access_key_id.to_string(),
                    secret_access_key: secret_access_key.to_string(),
                    session_token: session_token.to_string(),
                    token: Default::default(),
                    token_type: String::new(),
                },
                expires_at: None,
            };
            let error = session_credentials_from(result, "prod-inference")
                .expect_err("empty AWS fields must fail closed");
            assert!(matches!(error, CredentialError::Credential(_)));
            assert!(
                error.to_string().contains("prod-inference"),
                "names the credential: {error}"
            );
        }
    }

    /// The same session credentials reached through the default-chain seam and through the profile
    /// path sign to identical bytes at a fixed time — both feed the one unchanged signer, so the
    /// resolution path cannot change the signature. The chain fills the region as `None` and a
    /// profile may carry one; the signer derives the region from the host, so the two still match.
    #[test]
    fn chain_and_profile_sign_identically() {
        let token = "FQoGZXIvYXdzEXAMPLETOKEN";
        // What the SDK default chain would produce: a session token, no region hint.
        let via_chain = AwsSessionCredentials {
            access_key_id: "ASIACHAINEXAMPLE".to_string(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".to_string(),
            session_token: Some(token.to_string()),
            region: None,
        };
        // What the profile path would produce for the same identity: a region hint the signer
        // ignores.
        let via_profile = AwsSessionCredentials {
            region: Some("eu-west-1".to_string()),
            ..via_chain.clone()
        };

        let time = SigningTime::from_unix_secs(1_440_938_160);
        let headers = [(
            "Host".to_string(),
            "bedrock-runtime.us-west-2.amazonaws.com".to_string(),
        )];
        let sign = |creds: &AwsSessionCredentials| {
            sign_request_at(
                creds,
                "bedrock",
                "us-west-2",
                "POST",
                "https://bedrock-runtime.us-west-2.amazonaws.com/model/invoke",
                &headers,
                b"{}",
                &time,
            )
            .expect("signing succeeds")
        };
        assert_eq!(
            sign(&via_chain),
            sign(&via_profile),
            "the same credentials sign identically regardless of the resolution path"
        );
    }

    /// A credsd-vended credential signs to the same bytes an aws:// route would, at a fixed
    /// time — the credsd path feeds the identical signer, so only the credential source differs.
    #[test]
    fn credsd_credentials_sign_identically_to_an_aws_route() {
        let material_token = "FQoGZXIvYXdzEXAMPLETOKEN";
        // The same credentials, reached two ways: the AWS provider seam and the credsd adapter.
        let via_aws = AwsSessionCredentials {
            access_key_id: "ASIACREDSDEXAMPLE".to_string(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".to_string(),
            session_token: Some(material_token.to_string()),
            // An aws:// route may carry a region hint; the signer ignores it, deriving from the host.
            region: Some("us-west-2".to_string()),
        };
        let via_credsd = session_credentials_from(
            credsd_result(SESSION_CREDENTIALS_TYPE, material_token),
            "prod",
        )
        .expect("session_credentials map");

        let time = SigningTime::from_unix_secs(1_440_938_160);
        let headers = [(
            "Host".to_string(),
            "bedrock-runtime.us-west-2.amazonaws.com".to_string(),
        )];
        let sign = |creds: &AwsSessionCredentials| {
            sign_request_at(
                creds,
                "bedrock",
                "us-west-2",
                "POST",
                "https://bedrock-runtime.us-west-2.amazonaws.com/model/invoke",
                &headers,
                b"{}",
                &time,
            )
            .expect("signing succeeds")
        };
        assert_eq!(
            sign(&via_aws),
            sign(&via_credsd),
            "identical credentials must sign to identical bytes regardless of source"
        );
    }
}
