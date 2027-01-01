//! The two request-leg implementations behind [`Vault::attach_for`].
//!
//! [`Vault::attach_for`]: crate::Vault::attach_for

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use zeroize::Zeroizing;

use crate::attach::{Attachment, Outbound, extract_slot, header_value, query_names, query_value};
use crate::sources::{
    AwsAcquisition, AwsResolution, AwsSource, CREDSD_SCHEME, CredsdClient,
    credsd_session_credentials,
};
use crate::vault::{OpaqueBinding, StripBinding};
use crate::{
    AwsSessionCredentials, CredentialError, InjectMode, Locator, PhantomCheck, RequestId, Result,
    Vault, sign_request,
};

/// The header the `Header` / `BasicAuth` inject modes use when the mode carries no explicit name.
/// `InjectMode::Header { header_name: None }` (and every `BasicAuth`) means the standard
/// `Authorization` header; `Some(name)` names a non-`Authorization` header such as `x-api-key`.
const DEFAULT_CRED_HEADER: &str = "Authorization";

/// The correlation id a per-request signing resolve audits under.
const SIGN_CORRELATION: &str = "credential-store-sign";

/// The inbound signing artifacts stripped unconditionally before signing.
const STRIP_SIGNING_HEADERS: &[&str] = &[
    "authorization",
    "x-amz-date",
    "x-amz-security-token",
    "x-amz-content-sha256",
    "x-amz-signature",
];

impl Vault {
    /// Check the phantom on `req` per the binding's mode, then produce the strip + attach-real edits,
    /// which are empty when an `Optional` binding's request carries no placeholder.
    pub(crate) fn swap_phantom(
        &self,
        binding: &OpaqueBinding,
        req: &Outbound<'_>,
        paired: bool,
    ) -> Result<(Attachment, Option<crate::ResponseRedactor>)> {
        // Read the phantom the harness placed, wherever it placed it. A `Strict` route fails closed
        // on an absent or mismatched placeholder; an `Advisory` route warns and attaches anyway,
        // for a workload the box cannot seed the placeholder into; an `Optional` route attaches
        // nothing to a request without the placeholder, and fails closed on a mismatch.
        let observed = observe_phantom(req, binding.harness());
        let matches = observed
            .as_deref()
            .is_some_and(|token| token == binding.phantom());

        // `Some` only for an advisory override, carrying the non-secret reason to journal.
        let mut advisory: Option<&'static str> = None;
        if !matches {
            let against = if observed.is_none() {
                "no placeholder token"
            } else {
                "an unrecognised placeholder token"
            };
            match binding.phantom_check() {
                // Only an empty location means "no placeholder"; a value there that holds no
                // placeholder slot, such as `token <phantom>` for `Bearer {}`, is refused below.
                PhantomCheck::Optional
                    if observed.is_none() && !location_holds_a_value(req, binding.harness()) =>
                {
                    return Ok((Attachment::new(), None));
                }
                PhantomCheck::Strict if observed.is_none() => {
                    return Err(CredentialError::UnsupportedInjectType(
                        "no phantom token found at the harness credential location; refusing to \
                         attach a secret to a request that presents no placeholder"
                            .to_string(),
                    ));
                }
                PhantomCheck::Strict | PhantomCheck::Optional => {
                    return Err(CredentialError::UnsupportedInjectType(
                        "observed phantom token does not match the destination's bound credential; \
                         refusing to attach a secret against an unrecognised placeholder"
                            .to_string(),
                    ));
                }
                PhantomCheck::Advisory => advisory = Some(against),
            }
        }

        let mut attachment = Attachment::new();
        let redactor = binding.attach(&mut attachment, paired)?;
        // The harness may have placed the phantom at a *different* location than the one the secret
        // attaches to. `attach_secret` clears the attach location; when the harness location differs,
        // clear that one too so the phantom never rides upstream.
        strip_location(binding.harness(), &mut attachment)?;

        if let Some(against) = advisory {
            self.warn(&format!(
                "attaching the real credential to {host} against {against}: the route sets \
                 secret.inject = \"always\", so the box injects without a matching placeholder",
                host = req.destination.host,
            ));
            // Journalled on the gateway's allow decision (with the destination and requester
            // correlation the vault does not hold), so an advisory injection is reconstructable.
            attachment.note_advisory(format!("inject = always, against {against}"));
        }

        Ok((attachment, redactor))
    }

    /// SigV4-sign `req` in-boundary against the AWS `config` bound to its destination. `scope` is the
    /// route's explicit `(service, region)`, used verbatim when present (a re-routed backend whose
    /// host carries no derivable scope); otherwise the scope is derived from the request host.
    pub(crate) fn sign_aws(
        &self,
        config: &Locator,
        scope: Option<&(String, String)>,
        req: &Outbound<'_>,
        paired: bool,
    ) -> Result<(Attachment, Option<crate::ResponseRedactor>)> {
        // An explicit route scope wins; else derive from the request host, never from the credential
        // (whose region is a non-secret hint). An underivable host with no explicit scope fails closed
        // rather than signing under a guessed scope.
        let (service, region) = match scope {
            Some((service, region)) => (service.clone(), region.clone()),
            None => derive_service_region(req.destination.host).ok_or_else(|| {
                CredentialError::Credential(format!(
                    "cannot derive an AWS service/region from host {host:?}; refusing to sign with a \
                     guessed scope",
                    host = req.destination.host,
                ))
            })?,
        };

        // Session credentials expire, so this resolve happens per request — and therefore gets its own
        // audit record, exactly like a load-time one. A signed route resolves nothing at open,
        // so without this an AWS credential acquisition would never be audited at all.
        let resolution = self.audit_aws_resolve(config)?;
        // The source's return type is the credentials themselves, so there is no "wrong material kind"
        // branch left to get wrong here.
        let credentials = &*resolution.credentials;

        // Strip-then-sign: assemble the cleaned header set. The signer signs these headers, but not
        // the headers in `UNSIGNED_HEADERS`.
        let clean_headers: Vec<(String, String)> = req
            .headers
            .iter()
            .filter(|(name, _)| {
                !STRIP_SIGNING_HEADERS
                    .iter()
                    .any(|stripped| name.eq_ignore_ascii_case(stripped))
            })
            .cloned()
            .collect();

        let signed = sign_request(
            credentials,
            &service,
            &region,
            req.method,
            req.url,
            &clean_headers,
            req.body,
        )?;

        // The upstream can echo the request, so the response is also scanned for the signature
        // this request carries. Read before `signed` moves into the attachment.
        let signature = paired.then(|| request_signature(&signed)).flatten();

        let mut attachment = Attachment::new();
        for name in STRIP_SIGNING_HEADERS {
            attachment.strip_header(*name);
        }
        // Already `Zeroizing` from the signer, so this moves the wrapper rather than re-wrapping a
        // plaintext copy.
        for (name, value) in signed {
            attachment.set_header(name, value);
        }
        // The upstream can echo the injected token and key id, as S3 does in a signature error, so
        // the response is scanned for the credentials this request was signed with.
        let redactor = paired
            .then(|| {
                let signature = signature.as_ref().map(|signature| signature.as_str());
                let (forms, error_forms) = signed_wire_forms(credentials, signature);
                crate::ResponseRedactor::from_forms(forms, error_forms)
            })
            .flatten();
        Ok((attachment, redactor))
    }
}

impl Vault {
    /// Resolve a signed route's AWS credentials, auditing the attempt.
    ///
    /// A `credsd://` locator routes to the credsd client and the AWS delivery adapter; every other
    /// signed locator is the ambient/scoped AWS source. The audit reference names the credsd
    /// credential; a structured aws route has no such non-secret label, so it keeps the
    /// `scheme://structured` form.
    pub(crate) fn audit_aws_resolve(&self, config: &Locator) -> Result<AwsResolution> {
        let request_id = RequestId::new(SIGN_CORRELATION);
        let reference = match config {
            Locator::Uri(uri) if config.scheme() == CREDSD_SCHEME => uri.clone(),
            _ => format!("{}://structured", config.scheme()),
        };
        crate::audit_resolve(
            self.emitter(),
            self.tenant_label(),
            config.scheme(),
            &reference,
            &request_id,
            || self.resolve_signed(config),
        )
    }

    /// Resolve one signed route's credentials, dispatching on the locator scheme.
    fn resolve_signed(&self, config: &Locator) -> Result<AwsResolution> {
        if config.scheme() == CREDSD_SCHEME {
            return self.resolve_credsd(config);
        }
        AwsSource::with_provider(self.aws_provider(), self.ambient_policy()).resolve(config)
    }

    /// Resolve a `credsd://<credential>` locator to AWS session credentials.
    ///
    /// A `credsd` route always names a credential, so there is no unscoped case and no ambient
    /// fallback — the acquisition carries no warning.
    fn resolve_credsd(&self, config: &Locator) -> Result<AwsResolution> {
        let credential = credsd_credential(config)?;
        let socket = self.credsd_socket().ok_or_else(|| {
            CredentialError::KeystoreAccess(format!(
                "no credsd socket was resolved for credential {credential:?}"
            ))
        })?;
        let client = CredsdClient::new(socket.to_path_buf());
        let credentials = credsd_session_credentials(&client, credential)?;
        Ok(AwsResolution {
            credentials: zeroize::Zeroizing::new(credentials),
            acquisition: AwsAcquisition::Credsd(credential.to_string()),
        })
    }
}

/// The credential a `credsd://<credential>` locator names.
pub(crate) fn credsd_credential(config: &Locator) -> Result<&str> {
    match config {
        Locator::Uri(uri) => {
            let (scheme, credential) = uri.split_once("://").ok_or_else(|| {
                CredentialError::Credential(format!(
                    "malformed credsd credential reference {uri:?} (expected `credsd://<credential>`)"
                ))
            })?;
            if scheme != CREDSD_SCHEME {
                return Err(CredentialError::Credential(format!(
                    "a credsd route needs a credsd:// reference, not {scheme:?}"
                )));
            }
            if credential.is_empty() {
                return Err(CredentialError::Credential(
                    "a credsd:// reference names no credential".to_string(),
                ));
            }
            Ok(credential)
        }
        Locator::Structured(_) => Err(CredentialError::Credential(
            "a credsd route needs a credsd:// reference, not a structured block".to_string(),
        )),
    }
}

/// Strip the workload's placeholder at the binding's harness location, attaching nothing. For a
/// re-routed destination's own secret: the real credential is never injected, and no placeholder
/// rides upstream. A `url_path` harness is refused, as it is on the opaque path. Writes into
/// `attachment` so it can compose with a box-owned attach in one `attach_for`.
pub(crate) fn strip_phantom(binding: &StripBinding, attachment: &mut Attachment) -> Result<()> {
    strip_location(binding.harness(), attachment)
}

/// Strip the placeholder at `location` from `attachment`, so it does not ride upstream. Shared by
/// `swap_phantom` and `strip_phantom`.
fn strip_location(location: &InjectMode, attachment: &mut Attachment) -> Result<()> {
    match location {
        InjectMode::Header { header_name, .. } => {
            attachment.strip_header(header_name.as_deref().unwrap_or(DEFAULT_CRED_HEADER));
        }
        InjectMode::BasicAuth => attachment.strip_header(DEFAULT_CRED_HEADER),
        InjectMode::QueryParam { name, .. } => attachment.strip_query_param(name.clone()),
        // A `UrlPath` harness location has no standalone strip: clearing a phantom spliced into the
        // path means rewriting the whole path, which only a `UrlPath` *attach* does. When the attach
        // rewrites the path the phantom is overwritten and there is nothing to do; when it does not,
        // the phantom would ride upstream beside the real secret, so refuse the exchange.
        InjectMode::UrlPath { .. } if !attachment.rewrites_path() => {
            return Err(CredentialError::UnsupportedInjectType(
                "the phantom is spliced into the request path but the credential attaches \
                 elsewhere, so the path phantom cannot be cleared; pair a url_path harness \
                 location with a url_path inject mode"
                    .to_string(),
            ));
        }
        InjectMode::UrlPath { .. } => {}
    }
    Ok(())
}

/// Write the strip-attach-location + attach-real edits for `inject` into `attachment`, honoring its
/// mode.
pub(crate) fn attach_secret(inject: &InjectMode, secret: &str, attachment: &mut Attachment) {
    match inject {
        InjectMode::Header {
            format,
            header_name,
            ..
        } => {
            let name = header_name.as_deref().unwrap_or(DEFAULT_CRED_HEADER);
            attachment.strip_header(name);
            attachment.set_header(name, Zeroizing::new(format.replacen("{}", secret, 1)));
        }
        InjectMode::BasicAuth => {
            // The raw credential is the `user:pass` pair; encode it as HTTP Basic.
            //
            // `encoded` is wrapped even though only the `format!` result was before: base64 is an
            // encoding, not a protection, so the encoded form is the credential and left an unwiped
            // copy in freed heap on every Basic-auth request.
            let encoded = Zeroizing::new(BASE64.encode(secret.as_bytes()));
            attachment.strip_header(DEFAULT_CRED_HEADER);
            attachment.set_header(
                DEFAULT_CRED_HEADER,
                Zeroizing::new(format!("Basic {}", *encoded)),
            );
        }
        InjectMode::UrlPath { pattern, .. } => {
            // Rewriting the path with the secret spliced in subsumes any phantom already there.
            attachment.rewrite_path(Zeroizing::new(pattern.replacen("{}", secret, 1)));
        }
        InjectMode::QueryParam { name, .. } => {
            // The set appends, so the swap must strip first: without the strip the phantom and the real
            // secret both egress as duplicate parameters, and which one the upstream honors is
            // server-dependent.
            attachment.strip_query_param(name.clone());
            attachment.set_query_param(name.clone(), Zeroizing::new(secret.to_string()));
        }
    }
}

/// Whether the wire forms of a credential under `inject` are scanned together over the original
/// bytes, so overlapping spellings are masked under one marker, rather than one after another.
pub(crate) fn scans_forms_together(inject: &InjectMode) -> bool {
    matches!(inject, InjectMode::QueryParam { .. })
}

/// Whether a response is scanned for every token a rotating route redacts in one pass over the
/// original bytes, as every placement but `basic_auth` is, so one tail is held however many
/// tokens are kept.
pub(crate) fn scans_tokens_together(inject: &InjectMode) -> bool {
    !matches!(inject, InjectMode::BasicAuth)
}

/// One wire form of a credential, and how a response scrub compares it.
pub(crate) struct Spelling {
    pub(crate) text: Zeroizing<String>,
    /// How many bytes after each `%` of `text` are hex digits that match in either letter case:
    /// none for text compared as written, two for a percent-encoded form, and four for a form
    /// encoded twice, where each `%` became `%25`.
    pub(crate) hex_after_percent: usize,
}

impl Spelling {
    /// The text and how many bytes after each `%` match in either case, as the masks take them.
    pub(crate) fn parts(&self) -> (&str, usize) {
        (self.text.as_str(), self.hex_after_percent)
    }
}

/// Whether the `text.len()` bytes that `byte_at` reads are a copy of `text`, with the
/// `hex_after_percent` bytes after each `%` of `text` matching in either letter case.
pub(crate) fn is_spelled_by(
    text: &[u8],
    hex_after_percent: usize,
    byte_at: impl Fn(usize) -> u8,
) -> bool {
    let mut hex_left = 0;
    text.iter().enumerate().all(|(index, &want)| {
        let got = byte_at(index);
        let same = if hex_left > 0 {
            got.eq_ignore_ascii_case(&want)
        } else {
            got == want
        };
        hex_left = if want == b'%' {
            hex_after_percent
        } else {
            hex_left.saturating_sub(1)
        };
        same
    })
}

/// List each spelling of `secret` under `inject`, in the order a response scrub scans them.
pub(crate) fn spellings(inject: &InjectMode, secret: &str) -> Vec<Spelling> {
    let literal = |text| Spelling {
        text,
        hex_after_percent: 0,
    };
    if !matches!(inject, InjectMode::QueryParam { .. }) {
        return wire_forms(inject, secret)
            .into_iter()
            .map(|form| literal(form.text))
            .collect();
    }
    // A query parameter value is sent percent-encoded per RFC 3986, so a server that repeats the
    // request URL writes the encoded spelling, not the literal one. The request writes uppercase
    // `%XX`; a server can also write any of those hex digits in lowercase. A server that rebuilds
    // the query as an HTML form writes a space as `+` instead, and one that puts the URL it
    // received inside another URL encodes it once more. A secret made only of unreserved bytes
    // encodes to the literal alone.
    let encoded = percent_encoded(secret, true);
    let twice = percent_encoded(&encoded, true);
    let mut spellings = vec![literal(Zeroizing::new(secret.to_owned()))];
    for (text, hex_after_percent) in [(encoded, 2), (form_encoded(secret), 2), (twice, 4)] {
        if !spellings.iter().any(|known| *known.text == *text) {
            spellings.push(Spelling {
                text,
                hex_after_percent,
            });
        }
    }
    spellings
}

/// One wire form of a credential, and whether a response header name is searched for it.
pub(crate) struct WireForm {
    pub(crate) text: Zeroizing<String>,
    /// False for the password of a `basic_auth` pair that has both parts, which can be one letter
    /// that most header names hold; header values and bodies are still scanned for it.
    pub(crate) in_names: bool,
}

impl WireForm {
    fn new(text: &str, in_names: bool) -> Self {
        Self {
            text: Zeroizing::new(text.to_owned()),
            in_names,
        }
    }
}

/// List each wire form of `secret` under `inject` that a response scrub compares as written, in
/// the order it scans them. [`spellings`] adds the encoded forms of a `QueryParam` secret.
pub(crate) fn wire_forms(inject: &InjectMode, secret: &str) -> Vec<WireForm> {
    let mut forms = Vec::with_capacity(3);
    forms.push(WireForm::new(secret, true));
    if matches!(inject, InjectMode::BasicAuth) {
        forms.push(WireForm::new(&BASE64.encode(secret.as_bytes()), true));
        // The password goes last: a short one can sit inside the base64 text, and redacting it
        // first would break that match and leave the rest of the base64 readable. With an empty
        // password the user name is the only secret part, so it takes that place. Only this form
        // can be empty, since `Secret` refuses an empty value, and an empty one is not pushed.
        // Header names are searched for this part when the other part is empty and it is the
        // whole credential: the pair and its base64 value then hold `:` or `=`, which a header
        // name cannot. They are not searched for a password beside a user name, which can be one
        // letter.
        if let Some((user, password)) = secret.split_once(':') {
            let last = if password.is_empty() { user } else { password };
            let in_names = user.is_empty() || password.is_empty();
            if !last.is_empty() {
                forms.push(WireForm::new(last, in_names));
            }
        }
    }
    forms
}

/// `value` percent-encoded as [`percent_encoded`] writes it, but with a space as `+`, as a server
/// that rebuilds a query as an HTML form writes one.
fn form_encoded(value: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(value.len() * 3));
    for &byte in value.as_bytes() {
        if byte == b' ' {
            out.push('+');
        } else if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            push_hex(&mut out, byte, true);
        }
    }
    out
}

/// Whether the request holds any value where `location` reads the phantom, counting a query key
/// under every spelling the gateway strips.
fn location_holds_a_value(req: &Outbound<'_>, location: &InjectMode) -> bool {
    match location {
        InjectMode::Header { header_name, .. } => header_value(
            req.headers,
            header_name.as_deref().unwrap_or(DEFAULT_CRED_HEADER),
        )
        .is_some(),
        InjectMode::BasicAuth => header_value(req.headers, DEFAULT_CRED_HEADER).is_some(),
        // A path is always there, so a path route never reads an absent placeholder.
        InjectMode::UrlPath { .. } => true,
        InjectMode::QueryParam { name, .. } => query_names(req.query, name),
    }
}

/// The forms of signed credentials a response can carry: each value as text, then, for an error
/// response only, its percent-encodings and the spaced hex bytes S3 echoes.
///
/// The session token, the secret access key, and the access key id are each scanned, then the
/// `signature` of the one request the scrubber is paired with. S3 echoes the canonical request,
/// which embeds the token, in a `SignatureDoesNotMatch` error, once as text and once as
/// `<CanonicalRequestBytes>` hex.
pub(crate) fn signed_wire_forms(
    credentials: &AwsSessionCredentials,
    signature: Option<&str>,
) -> (Vec<Zeroizing<String>>, Vec<Zeroizing<String>>) {
    let values: Vec<&str> = credentials
        .session_token
        .iter()
        .map(String::as_str)
        .chain([
            credentials.secret_access_key.as_str(),
            credentials.access_key_id.as_str(),
        ])
        .chain(signature)
        .filter(|value| !value.is_empty())
        .collect();
    let forms: Vec<Zeroizing<String>> = values
        .iter()
        .map(|value| Zeroizing::new((*value).to_owned()))
        .collect();
    let mut error_forms: Vec<Zeroizing<String>> = Vec::new();
    for value in &values {
        for upper in [true, false] {
            for form in [percent_encoded(value, upper), spaced_hex(value, upper)] {
                let seen = forms.iter().chain(&error_forms).any(|known| *known == form);
                if !seen {
                    error_forms.push(form);
                }
            }
        }
    }
    (forms, error_forms)
}

/// The signature that `signed` puts on a request: the text after `Signature=`, which ends the
/// `Authorization` value.
fn request_signature(signed: &[(String, Zeroizing<String>)]) -> Option<Zeroizing<String>> {
    let (_, authorization) = signed
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))?;
    let (_, signature) = authorization.rsplit_once("Signature=")?;
    Some(Zeroizing::new(signature.to_owned()))
}

/// Percent-encode every byte of `value` outside the RFC 3986 unreserved set.
fn percent_encoded(value: &str, upper: bool) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(value.len() * 3));
    for &byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            push_hex(&mut out, byte, upper);
        }
    }
    out
}

/// The bytes of `value` as two-digit hex separated by single spaces, as S3 writes them.
fn spaced_hex(value: &str, upper: bool) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(value.len() * 3));
    for (index, &byte) in value.as_bytes().iter().enumerate() {
        if index > 0 {
            out.push(' ');
        }
        push_hex(&mut out, byte, upper);
    }
    out
}

/// Append `byte` as two hex digits, without an intermediate allocation.
fn push_hex(out: &mut String, byte: u8, upper: bool) {
    let digits: &[u8; 16] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    out.push(char::from(digits[usize::from(byte >> 4)]));
    out.push(char::from(digits[usize::from(byte & 0x0f)]));
}

/// Read the phantom the harness placed at `location`.
fn observe_phantom(req: &Outbound<'_>, location: &InjectMode) -> Option<Zeroizing<String>> {
    let observed = match location {
        InjectMode::Header {
            format,
            header_name,
            ..
        } => {
            let name = header_name.as_deref().unwrap_or(DEFAULT_CRED_HEADER);
            let value = header_value(req.headers, name)?;
            extract_slot(format, value)?.to_string()
        }
        InjectMode::BasicAuth => {
            let value = header_value(req.headers, DEFAULT_CRED_HEADER)?;
            let b64 = value.strip_prefix("Basic ").unwrap_or(value);
            let decoded = BASE64.decode(b64.trim()).ok()?;
            let pair = String::from_utf8(decoded).ok()?;
            // The phantom is the password half of `user:pass`.
            pair.split_once(':').map(|(_, pw)| pw.to_string())?
        }
        InjectMode::UrlPath { pattern, .. } => {
            extract_slot(pattern, req.destination.path)?.to_string()
        }
        InjectMode::QueryParam { name, .. } => query_value(req.query, name)?.to_string(),
    };
    // A phantom is non-secret, but it is read out of a request that may carry a real credential at the
    // same location, so the extracted value is wiped on drop regardless.
    Some(Zeroizing::new(observed))
}

/// The suffixes an AWS endpoint host may carry.
///
/// **`.api.aws` is not decoration, and omitting it made a whole product unreachable.** AWS's newer
/// endpoints use it — Bedrock's OpenAI-compatible surface is `bedrock-mantle.<region>.api.aws` —
/// and this function returned `None` for every one of them. `None` means "cannot derive a signing
/// scope", so the signed leg refused to sign, and the gateway answered the workload
/// `403 blocked by egress control`.
///
/// That failure names nothing useful. Measured with Codex against Bedrock: five reconnect attempts
/// and then `error sending request for url`, which reads as a network fault rather than as an
/// endpoint shape this signer does not know.
///
/// The two suffixes are disjoint — no host ends with both — so the order here carries no meaning.
const AWS_HOST_SUFFIXES: [&str; 2] = [".amazonaws.com", ".api.aws"];

/// Whether `host` is a signable AWS host that anyone can create and serve from their own backend.
pub(crate) fn is_customer_created_host(host: &str) -> bool {
    // An API Gateway host forwards to a backend its owner picks. A us-east-1 EC2 public name,
    // `ec2-<ip>.compute-1.amazonaws.com`, is the owner's instance and derives a nonsense scope.
    // Every other customer-created shape derives no scope, so `sign_aws` already refuses it.
    // When `derive_service_region` learns a new shape, add it here if a customer can create a host
    // of that shape and serve it themselves, and add it to
    // `customer_created_aws_hosts_are_unsigned_or_refused`.
    derive_service_region(host)
        .is_some_and(|(service, region)| service == "execute-api" || region == "compute-1")
}

/// Derive `(service, region)` from an AWS endpoint host.
pub(crate) fn derive_service_region(host: &str) -> Option<(String, String)> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let rest = AWS_HOST_SUFFIXES
        .iter()
        .find_map(|suffix| host.strip_suffix(suffix))?;
    if rest.is_empty() {
        return None;
    }
    let labels: Vec<&str> = rest.split('.').collect();

    match labels.as_slice() {
        // {service}.amazonaws.com — a global service signs under us-east-1.
        [service] => Some((signing_name(service), "us-east-1".to_string())),
        // {service}.{region}.amazonaws.com — the regional form.
        [service, region] => Some((signing_name(service), (*region).to_string())),
        // {api-id}.execute-api.{region}.amazonaws.com — API Gateway; the service is always execute-api.
        [_, service, region] if *service == "execute-api" => {
            Some(("execute-api".to_string(), (*region).to_string()))
        }
        // Any other multi-label form is non-standard → fail closed. A re-routed backend whose host is
        // not derivable (a gateway or custom domain) carries an explicit scope on its `aws://` auth
        // instead (`RouteSpec::aws_scope`), so Box holds no per-vendor host shapes.
        _ => None,
    }
}

/// Map an AWS endpoint prefix to its SigV4 signing name.
fn signing_name(endpoint_prefix: &str) -> String {
    match endpoint_prefix {
        // Bedrock's data-plane endpoints are `bedrock-runtime.*` / `bedrock-agent-runtime.*` but both
        // sign as `bedrock`.
        //
        // **`bedrock-mantle` is deliberately NOT mapped, and it was mapped twice wrongly.** First it
        // was refused outright, on the reasoning that the surface reads a Bearer token rather than a
        // signature. Then it was mapped to `bedrock`. Both came from watching one client instead of
        // reading the reference implementation.
        //
        // `openai/codex` signs Mantle with the service name `bedrock-mantle` unchanged
        // (`codex-rs/model-provider/src/amazon_bedrock/mantle.rs`,
        // `aws_auth_config_uses_profile_and_mantle_service`). Measured against production
        // 2026-08-19, `bedrock` and `bedrock-mantle` both return `200`, so the service accepts
        // either — which is exactly why a probe was the wrong evidence. The default arm passes the
        // prefix through, so matching the reference costs no code at all.
        "bedrock-runtime" | "bedrock-agent-runtime" => "bedrock".to_string(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::vault::drain_captured_warnings;
    use crate::{
        AwsSessionCredentials, Backend, Destination, DestinationPattern, RouteSpec, Vault,
        VaultConfig,
    };
    use std::sync::Arc;

    /// A provider that returns fixed credentials for any profile, without touching the SDK, the
    /// process-wide worker, or the host environment — the injectable seam the vault now exposes.
    #[derive(Debug)]
    struct FixedProvider;

    impl crate::sources::AwsCredentialProvider for FixedProvider {
        fn provide(&self, _profile: Option<&str>) -> Result<AwsSessionCredentials> {
            Ok(AwsSessionCredentials {
                access_key_id: "AKIATESTONLYNOTREAL".to_string(),
                secret_access_key: "test-only-not-real".to_string(),
                session_token: None,
                region: None,
            })
        }
    }

    /// Open a signed-`aws://` vault over `pattern` with the fake provider injected, sign `requests`
    /// requests to an AWS host, and return the warnings emitted at open and while signing. Drives the real
    /// `Vault::sign_aws` path end to end, through the seam a process-wide provider did not allow.
    fn sign_through_fake(
        pattern: &str,
        locator: &str,
        requests: usize,
    ) -> (Vec<String>, Vec<String>) {
        let _ = drain_captured_warnings();
        let opened = Vault::open_with_aws_provider(
            VaultConfig::new(Backend::local(), "tenant-a").route(RouteSpec::signed_aws(
                DestinationPattern::parse(pattern).unwrap(),
                Locator::parse_uri(locator).unwrap(),
            )),
            Arc::new(FixedProvider),
        )
        .expect("the signed route opens with the injected provider");
        let at_open = drain_captured_warnings();
        let vault = opened.into_vault();
        for _ in 0..requests {
            vault
                .attach_for(Outbound {
                    destination: Destination {
                        host: "s3.us-west-2.amazonaws.com",
                        port: 443,
                        path: "/",
                    },
                    method: "GET",
                    url: "https://s3.us-west-2.amazonaws.com/",
                    query: "",
                    headers: &[],
                    body: b"",
                })
                .expect("the signed route attaches")
                .expect("a credential is bound for this destination");
        }
        (at_open, drain_captured_warnings())
    }

    /// A `QueryParam` secret rides percent-encoded, so its spellings list the literal, then the
    /// percent-encoded spelling, then that spelling encoded once more. An unreserved-only secret
    /// needs no encoding and is listed once, never duplicated.
    #[test]
    fn query_param_wire_forms_include_percent_encoded_spellings() {
        let inject = InjectMode::query_param("api_key").unwrap();
        let forms: Vec<String> = spellings(&inject, "q+secret/with=chars")
            .iter()
            .map(|form| form.text.to_string())
            .collect();
        assert_eq!(
            forms,
            [
                "q+secret/with=chars",
                "q%2Bsecret%2Fwith%3Dchars",
                "q%252Bsecret%252Fwith%253Dchars",
            ]
        );

        let forms: Vec<String> = spellings(&inject, "unreserved_9.~-value")
            .iter()
            .map(|form| form.text.to_string())
            .collect();
        assert_eq!(forms, ["unreserved_9.~-value"]);
    }

    /// A `QueryParam` secret holding a space is also listed with the space as `+`, after the `%20`
    /// spelling; a literal `+` still encodes as `%2B`.
    #[test]
    fn query_param_wire_forms_include_a_space_written_as_plus() {
        let inject = InjectMode::query_param("api_key").unwrap();
        let forms: Vec<String> = spellings(&inject, "a b+c/d")
            .iter()
            .map(|form| form.text.to_string())
            .collect();
        assert_eq!(
            forms,
            [
                "a b+c/d",
                "a%20b%2Bc%2Fd",
                "a+b%2Bc%2Fd",
                "a%2520b%252Bc%252Fd",
            ]
        );
        // Without a space, the `+` spelling equals the `%20` one and is listed once.
        let forms = spellings(&inject, "q+secret/with=chars");
        assert_eq!(forms.len(), 3);
    }

    /// Each spelling says which of its bytes match in either letter case: none of the literal's,
    /// the two hex digits after each `%` of an encoded spelling, and the four after each `%` of
    /// the spelling encoded twice. Another placement's forms are all compared as written.
    #[test]
    fn query_param_spellings_say_which_hex_digits_match_in_either_case() {
        let listed = |inject: &InjectMode, secret: &str| -> Vec<(String, usize)> {
            spellings(inject, secret)
                .iter()
                .map(|spelling| (spelling.text.to_string(), spelling.hex_after_percent))
                .collect()
        };
        let inject = InjectMode::query_param("api_key").unwrap();
        assert_eq!(
            listed(&inject, "a b/c"),
            [
                ("a b/c".to_string(), 0),
                ("a%20b%2Fc".to_string(), 2),
                ("a+b%2Fc".to_string(), 2),
                ("a%2520b%252Fc".to_string(), 4),
            ]
        );
        assert_eq!(
            listed(&InjectMode::BasicAuth, "u:%2f"),
            [
                ("u:%2f".to_string(), 0),
                ("dTolMmY=".to_string(), 0),
                ("%2f".to_string(), 0),
            ]
        );
    }

    /// Every credential is scanned as text in any response, and as percent-encoded text and S3 hex
    /// bytes in an error response, with a form that equals an earlier one listed once.
    #[test]
    fn signed_wire_forms_cover_each_credential_in_each_encoding() {
        let credentials = AwsSessionCredentials {
            access_key_id: "ASIAKEY".to_string(),
            secret_access_key: "sec/ret".to_string(),
            session_token: Some("tok+en=".to_string()),
            region: None,
        };
        let (forms, error_forms) = signed_wire_forms(&credentials, None);
        let forms: Vec<&str> = forms.iter().map(|form| form.as_str()).collect();
        let error_forms: Vec<&str> = error_forms.iter().map(|form| form.as_str()).collect();

        assert_eq!(forms, ["tok+en=", "sec/ret", "ASIAKEY"]);
        assert_eq!(
            error_forms,
            [
                "tok%2Ben%3D",
                "74 6F 6B 2B 65 6E 3D",
                "tok%2ben%3d",
                "74 6f 6b 2b 65 6e 3d",
                "sec%2Fret",
                "73 65 63 2F 72 65 74",
                "sec%2fret",
                "73 65 63 2f 72 65 74",
                // The key id needs no escape, so its percent-encoding is its text and is not listed.
                "41 53 49 41 4B 45 59",
                "41 53 49 41 4b 45 59",
            ]
        );
    }

    /// A long-lived key with no session token scans for the key pair alone.
    #[test]
    fn signed_wire_forms_without_a_session_token_cover_the_key_pair() {
        let credentials = AwsSessionCredentials {
            access_key_id: "AKIAKEY".to_string(),
            secret_access_key: "secret".to_string(),
            session_token: None,
            region: None,
        };
        let (forms, _) = signed_wire_forms(&credentials, None);
        let forms: Vec<&str> = forms.iter().map(|form| form.as_str()).collect();
        assert_eq!(forms, ["secret", "AKIAKEY"]);
    }

    /// The signature of the paired request is scanned after the credentials, as text in any
    /// response and as S3 hex bytes in an error response. Its percent-encoding is its text.
    #[test]
    fn signed_wire_forms_cover_the_request_signature_after_the_credentials() {
        let credentials = AwsSessionCredentials {
            access_key_id: "AKIAKEY".to_string(),
            secret_access_key: "secret".to_string(),
            session_token: None,
            region: None,
        };
        let (forms, error_forms) = signed_wire_forms(&credentials, Some("0a1b"));
        let forms: Vec<&str> = forms.iter().map(|form| form.as_str()).collect();
        let error_forms: Vec<&str> = error_forms.iter().map(|form| form.as_str()).collect();

        assert_eq!(forms, ["secret", "AKIAKEY", "0a1b"]);
        assert_eq!(
            error_forms,
            [
                "73 65 63 72 65 74",
                "41 4B 49 41 4B 45 59",
                "41 4b 49 41 4b 45 59",
                "30 61 31 62",
            ]
        );
    }

    /// The signature is the text after the last `Signature=` of the `Authorization` value, whatever
    /// the letter case of the header name, and a request without one has none.
    #[test]
    fn request_signature_is_the_end_of_the_authorization_value() {
        let header =
            |name: &str, value: &str| (name.to_string(), Zeroizing::new(value.to_string()));
        let date = header("X-Amz-Date", "20150830T123600Z");
        for name in ["Authorization", "authorization"] {
            let signed = [
                date.clone(),
                header(
                    name,
                    "AWS4-HMAC-SHA256 Credential=Signature=x/scope, SignedHeaders=host, Signature=0a1b",
                ),
            ];
            assert_eq!(
                request_signature(&signed).as_deref().map(String::as_str),
                Some("0a1b")
            );
        }
        assert!(request_signature(std::slice::from_ref(&date)).is_none());
        assert!(request_signature(&[date, header("Authorization", "Bearer a=b")]).is_none());
    }

    /// End to end through `Vault::sign_aws`: a bare `aws://` warns once when the vault opens and
    /// never on a sign, and a scoped `aws://PROFILE` warns not at all. Hermetic because the injected
    /// provider resolves the credentials, so no SDK, worker, or `AWS_*` environment is reached.
    #[test]
    fn sign_aws_warns_on_bare_and_not_on_scoped() {
        let (at_open, signing) = sign_through_fake("s3.us-west-2.amazonaws.com:443", "aws://", 1);
        assert_eq!(
            at_open.len(),
            1,
            "a bare route warns once at open: {at_open:?}"
        );
        assert!(
            at_open[0].starts_with(
                "strands-box: warning[B0602]: aws:// for s3.us-west-2.amazonaws.com:443 "
            ),
            "the warning keeps its prefix and names its destination: {}",
            at_open[0]
        );
        assert!(signing.is_empty(), "a bare sign warns no more: {signing:?}");

        let (at_open, signing) = sign_through_fake("s3.us-west-2.amazonaws.com", "aws://prod", 1);
        assert!(
            at_open.is_empty() && signing.is_empty(),
            "a scoped profile emits no warning: {at_open:?} {signing:?}"
        );
    }

    /// Each bare route in a vault warns once at open and names its host, and a scoped route warns not.
    #[test]
    fn each_bare_route_names_its_host_at_open() {
        let _ = drain_captured_warnings();
        let route = |pattern: &str, locator: &str| {
            RouteSpec::signed_aws(
                DestinationPattern::parse(pattern).unwrap(),
                Locator::parse_uri(locator).unwrap(),
            )
        };
        let _opened = Vault::open_with_aws_provider(
            VaultConfig::new(Backend::local(), "tenant-a")
                .route(route("bedrock-runtime.us-west-2.amazonaws.com", "aws://"))
                .route(route("logs.us-west-2.amazonaws.com", "aws://"))
                .route(route("s3.us-west-2.amazonaws.com", "aws://prod")),
            Arc::new(FixedProvider),
        )
        .expect("the signed routes open with the injected provider");
        let warnings = drain_captured_warnings();
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        for destination in [
            "bedrock-runtime.us-west-2.amazonaws.com",
            "logs.us-west-2.amazonaws.com",
        ] {
            assert!(
                warnings.iter().any(|warning| warning.contains(destination)),
                "{destination} is not named: {warnings:?}"
            );
        }
    }

    /// Two vaults that open the same bare destination, as a telemetry target and its preflight
    /// do, print its warning once.
    #[test]
    fn a_destination_warns_once_across_vaults() {
        let (first, _) = sign_through_fake("sts.us-west-2.amazonaws.com", "aws://", 0);
        let (second, _) = sign_through_fake("sts.us-west-2.amazonaws.com", "aws://", 0);
        assert_eq!(first.len(), 1, "{first:?}");
        assert!(
            second.is_empty(),
            "the second vault warns again: {second:?}"
        );
    }

    /// Many signed requests through a bare `aws://` leave exactly one ambient-identity warning.
    #[test]
    fn many_bare_signs_leave_one_ambient_warning() {
        let (at_open, signing) = sign_through_fake("s3.us-west-2.amazonaws.com", "aws://", 7);
        let all: Vec<&String> = at_open.iter().chain(&signing).collect();
        assert_eq!(
            all.iter()
                .filter(|warning| warning.contains("machine's AWS identity"))
                .count(),
            1,
            "{all:?}"
        );
    }

    /// A signed route strips no trace, agent, or hop-by-hop header, and signs none of them.
    #[test]
    fn a_signed_route_keeps_unsigned_headers_on_the_request_and_out_of_the_signature() {
        let unsigned = [
            "X-Amzn-Trace-Id",
            "traceparent",
            "TraceState",
            "Baggage",
            "User-Agent",
            "Expect",
            "Keep-Alive",
        ];
        let mut headers = vec![
            (
                "Host".to_string(),
                "bedrock-runtime.us-east-1.amazonaws.com".to_string(),
            ),
            ("Content-Type".to_string(), "application/json".to_string()),
        ];
        headers.extend(
            unsigned
                .iter()
                .map(|name| (name.to_string(), "workload-value".to_string())),
        );
        let vault = Vault::open_with_aws_provider(
            VaultConfig::new(Backend::local(), "tenant-a").route(RouteSpec::signed_aws(
                DestinationPattern::parse("*.amazonaws.com").unwrap(),
                Locator::parse_uri("aws://prod").unwrap(),
            )),
            Arc::new(FixedProvider),
        )
        .expect("the signed route opens with the injected provider")
        .into_vault();
        let attachment = vault
            .attach_for(Outbound {
                destination: Destination {
                    host: "bedrock-runtime.us-east-1.amazonaws.com",
                    port: 443,
                    path: "/model/m/invoke",
                },
                method: "POST",
                url: "https://bedrock-runtime.us-east-1.amazonaws.com/model/m/invoke",
                query: "",
                headers: &headers,
                body: b"{}",
            })
            .expect("the signed route attaches")
            .expect("a credential is bound for this destination");

        let stripped: Vec<&str> = attachment.strip_headers().collect();
        for name in unsigned {
            assert!(
                !stripped.iter().any(|s| s.eq_ignore_ascii_case(name)),
                "{name} must stay on the request: {stripped:?}"
            );
        }
        let authorization = attachment
            .set_headers()
            .find(|(name, _)| *name == "Authorization")
            .map(|(_, value)| value.to_string())
            .expect("a signature");
        assert!(
            authorization.contains("SignedHeaders=content-type;host;x-amz-date,"),
            "{authorization}"
        );
    }

    #[test]
    fn regional_and_global_hosts_derive_their_scope() {
        assert_eq!(
            derive_service_region("s3.us-east-1.amazonaws.com"),
            Some(("s3".to_string(), "us-east-1".to_string()))
        );
        // A global service signs under us-east-1.
        assert_eq!(
            derive_service_region("iam.amazonaws.com"),
            Some(("iam".to_string(), "us-east-1".to_string()))
        );
        // API Gateway's four-label form.
        assert_eq!(
            derive_service_region("abc123.execute-api.eu-west-1.amazonaws.com"),
            Some(("execute-api".to_string(), "eu-west-1".to_string()))
        );
    }

    /// A `.api.aws` host derives its scope, and `bedrock-mantle` signs as `bedrock`.
    ///
    /// **Both halves are required and each failed on its own.** Without the suffix the host derived
    /// nothing and the gateway refused to sign it, answering `403 blocked by egress control`. With
    /// the suffix and no signing-name entry the request would be signed as service `bedrock-mantle`,
    /// which Bedrock rejects — a wrong signature rather than a missing one.
    #[test]
    fn a_dot_api_dot_aws_host_derives_its_scope() {
        // A `.api.aws` service that really does take SigV4 derives its scope.
        assert_eq!(
            derive_service_region("s3.us-east-2.api.aws"),
            Some(("s3".to_string(), "us-east-2".to_string()))
        );
        // The `.amazonaws.com` form still derives, so the added suffix widened nothing.
        assert_eq!(
            derive_service_region("bedrock-runtime.us-east-2.amazonaws.com"),
            Some(("bedrock".to_string(), "us-east-2".to_string()))
        );
        // A host carrying neither suffix is still refused, so this is not "any host signs".
        assert_eq!(derive_service_region("s3.us-east-2.api.example"), None);
        assert_eq!(derive_service_region("evil.com"), None);
    }

    /// A gateway / prefixed host is NOT derived — Box holds no per-vendor host shapes. A re-routed
    /// backend over such a host (an AgentCore gateway, a custom domain) carries an explicit
    /// `(service, region)` on its `aws://` auth instead.
    #[test]
    fn a_gateway_host_is_not_derived_and_needs_an_explicit_scope() {
        assert_eq!(
            derive_service_region(
                "passthrough-tr144gw4id.gateway.bedrock-agentcore.us-east-1.amazonaws.com"
            ),
            None
        );
        assert_eq!(
            derive_service_region("x.gateway.something-else.us-east-1.amazonaws.com"),
            None
        );
    }

    /// **A Mantle host signs as `bedrock-mantle`, which is the prefix unchanged.**
    ///
    /// This got two wrong answers before the right one, and both came from probing instead of
    /// reading the reference. It was refused outright — "the surface reads a Bearer token, not a
    /// signature" — and then mapped to `bedrock`. `openai/codex` signs it with `bedrock-mantle`
    /// (`aws_auth_config_uses_profile_and_mantle_service`), and measured against production
    /// 2026-08-19 both service names return `200`. So a probe could not distinguish them and the
    /// reference implementation could.
    #[test]
    fn a_mantle_host_signs_as_its_own_prefix() {
        assert_eq!(
            derive_service_region("bedrock-mantle.us-east-2.api.aws"),
            Some(("bedrock-mantle".to_string(), "us-east-2".to_string()))
        );
        // Its sibling data-plane endpoints do map, so the pass-through is specific rather than a
        // decision to stop mapping anything.
        assert_eq!(
            derive_service_region("bedrock-runtime.us-east-2.api.aws"),
            Some(("bedrock".to_string(), "us-east-2".to_string()))
        );
    }

    /// The endpoint prefix is mapped to the signing name, or the signature would not validate.
    #[test]
    fn bedrock_runtime_signs_as_bedrock() {
        assert_eq!(
            derive_service_region("bedrock-runtime.us-west-2.amazonaws.com"),
            Some(("bedrock".to_string(), "us-west-2".to_string()))
        );
        assert_eq!(
            derive_service_region("bedrock-agent-runtime.us-west-2.amazonaws.com"),
            Some(("bedrock".to_string(), "us-west-2".to_string()))
        );
    }

    /// A host the mapping does not recognise yields `None`, so the caller refuses to sign rather than
    /// guessing a scope.
    #[test]
    fn unrecognised_hosts_fail_closed() {
        assert!(derive_service_region("api.github.com").is_none());
        assert!(derive_service_region("amazonaws.com").is_none());
        assert!(derive_service_region("vpce-1234.s3.us-east-1.vpce.amazonaws.com").is_none());
        // A trailing dot (a fully-qualified name) still resolves, so it cannot be used to dodge the
        // mapping and reach the `None` branch with a real AWS host.
        assert_eq!(
            derive_service_region("s3.us-east-1.amazonaws.com."),
            Some(("s3".to_string(), "us-east-1".to_string()))
        );
    }

    /// Open a signed `aws://prod` vault over `pattern` with the fake provider, and return the
    /// warnings emitted at open with the vault.
    fn open_signed(pattern: &str) -> (Vec<String>, Vault) {
        let _ = drain_captured_warnings();
        let opened = Vault::open_with_aws_provider(
            VaultConfig::new(Backend::local(), "tenant-a").route(RouteSpec::signed_aws(
                DestinationPattern::parse(pattern).unwrap(),
                Locator::parse_uri("aws://prod").unwrap(),
            )),
            Arc::new(FixedProvider),
        )
        .expect("the signed route opens");
        (drain_captured_warnings(), opened.into_vault())
    }

    /// Ask `vault` for the edits of one GET to `host`, unpaired or paired with a response scrubber.
    fn attach_to(vault: &Vault, host: &str, paired: bool) -> Result<Option<Attachment>> {
        let url = format!("https://{host}/");
        let req = Outbound {
            destination: Destination {
                host,
                port: 443,
                path: "/",
            },
            method: "GET",
            url: &url,
            query: "",
            headers: &[],
            body: b"",
        };
        if paired {
            Ok(vault
                .attach_with_redactor(req)?
                .map(|(attachment, _)| attachment))
        } else {
            vault.attach_for(req)
        }
    }

    /// Under a wildcard, an API Gateway or us-east-1 EC2 host is refused before signing, on both
    /// attach paths, while an AWS service host under the same wildcard is still signed.
    #[test]
    fn a_wildcard_signed_route_refuses_an_api_gateway_host() {
        for (pattern, gateway) in [
            (
                "*.amazonaws.com",
                "abc123.execute-api.us-west-2.amazonaws.com",
            ),
            (
                "*.us-west-2.amazonaws.com",
                "abc123.execute-api.us-west-2.amazonaws.com",
            ),
            (
                "*.execute-api.us-west-2.amazonaws.com",
                "abc123.execute-api.us-west-2.amazonaws.com",
            ),
            ("*.api.aws", "abc123.execute-api.us-west-2.api.aws"),
            ("*", "abc123.execute-api.us-west-2.amazonaws.com"),
            ("*.amazonaws.com", "ec2-203-0-113-7.compute-1.amazonaws.com"),
            (
                "*.compute-1.amazonaws.com",
                "ec2-203-0-113-7.compute-1.amazonaws.com",
            ),
        ] {
            let (_, vault) = open_signed(pattern);
            for paired in [false, true] {
                let error = attach_to(&vault, gateway, paired)
                    .expect_err("an unnamed API Gateway host is not signed");
                assert!(
                    error
                        .to_string()
                        .contains("anyone can create a host like it"),
                    "{pattern} on {gateway}, paired {paired}: {error}"
                );
            }
        }

        let (_, vault) = open_signed("*.amazonaws.com");
        let signed = attach_to(&vault, "s3.us-west-2.amazonaws.com", false)
            .expect("an AWS service host under the wildcard is signed")
            .expect("a credential is bound for this destination");
        assert!(
            signed
                .set_headers()
                .any(|(name, _)| name.eq_ignore_ascii_case("authorization")),
            "the request is signed"
        );
    }

    /// A route that names an API Gateway host exactly still signs for it.
    #[test]
    fn a_named_api_gateway_host_is_signed() {
        let host = "abc123.execute-api.us-west-2.amazonaws.com";
        let (_, vault) = open_signed(host);
        let signed = attach_to(&vault, host, false)
            .expect("a named API Gateway host is signed")
            .expect("a credential is bound for this destination");
        assert!(
            signed
                .set_headers()
                .any(|(name, _)| name.eq_ignore_ascii_case("authorization")),
            "the request is signed"
        );
    }

    /// A wildcard signed route warns at open and names its destination, and an exact one does not.
    #[test]
    fn a_wildcard_signed_route_warns_at_open() {
        let (warnings, _) = open_signed("*.eu-north-1.amazonaws.com");
        assert!(
            warnings
                .iter()
                .any(|warning| warning.contains("*.eu-north-1.amazonaws.com")
                    && warning.contains("Name each host")),
            "{warnings:?}"
        );

        let (warnings, _) = open_signed("s3.eu-north-1.amazonaws.com");
        assert!(warnings.is_empty(), "an exact host warns not: {warnings:?}");
    }

    /// Each host shape a customer can create under an AWS suffix either derives no scope, so nothing
    /// is signed for it, or is refused under a wildcard.
    #[test]
    fn customer_created_aws_hosts_are_unsigned_or_refused() {
        for host in [
            "abc123.execute-api.us-west-2.amazonaws.com",
            "abc123.execute-api.us-west-2.api.aws",
            "ec2-203-0-113-7.compute-1.amazonaws.com",
            "attacker-bucket.s3.us-west-2.amazonaws.com",
            "attacker-bucket.s3-website.us-west-2.amazonaws.com",
            "my-alb-1234.us-west-2.elb.amazonaws.com",
            "ec2-203-0-113-7.us-west-2.compute.amazonaws.com",
            "abc123.appsync-api.us-west-2.amazonaws.com",
            "search-domain-abc123.us-west-2.es.amazonaws.com",
            "abc123-ats.iot.us-west-2.amazonaws.com",
        ] {
            assert!(
                derive_service_region(host).is_none() || is_customer_created_host(host),
                "{host} is signed under a wildcard"
            );
        }

        // A legacy S3 bucket host derives a scope, but AWS ends its TLS session, so the bucket owner
        // never reads the headers.
        let legacy_bucket = "attacker-bucket.s3.amazonaws.com";
        assert!(
            derive_service_region(legacy_bucket).is_some()
                && !is_customer_created_host(legacy_bucket),
            "{legacy_bucket}"
        );
    }
}
