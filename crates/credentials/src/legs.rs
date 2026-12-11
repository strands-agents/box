//! The two request-leg implementations behind [`Vault::attach_for`].
//!
//! [`Vault::attach_for`]: crate::Vault::attach_for

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use zeroize::Zeroizing;

use crate::attach::{Attachment, Outbound, extract_slot, header_value, query_value};
use crate::sources::{
    AwsAcquisition, AwsResolution, AwsSource, CREDSD_SCHEME, CredsdClient,
    credsd_session_credentials,
};
use crate::vault::{OpaqueBinding, StripBinding};
use crate::{
    CredentialError, InjectMode, Locator, PhantomCheck, RequestId, Result, Vault, sign_request,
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
    /// Check the phantom on `req` per the binding's mode, then produce the strip + attach-real edits.
    pub(crate) fn swap_phantom(
        &self,
        binding: &OpaqueBinding,
        req: &Outbound<'_>,
        paired: bool,
    ) -> Result<(Attachment, Option<crate::ResponseRedactor>)> {
        // Read the phantom the harness placed, wherever it placed it. A `Strict` route fails closed
        // on an absent or mismatched placeholder; an `Advisory` route warns and attaches anyway,
        // for a workload the box cannot seed the placeholder into.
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
                PhantomCheck::Strict if observed.is_none() => {
                    return Err(CredentialError::UnsupportedInjectType(
                        "no phantom token found at the harness credential location; refusing to \
                         attach a secret to a request that presents no placeholder"
                            .to_string(),
                    ));
                }
                PhantomCheck::Strict => {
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
            // Once per route, not once per request: a `git` push over HTTPS makes one request per
            // leg, and the condition holds for every request this vault serves (#708).
            self.warn_once(&format!(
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
    ) -> Result<Attachment> {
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

        let mut attachment = Attachment::new();
        for name in STRIP_SIGNING_HEADERS {
            attachment.strip_header(*name);
        }
        // Already `Zeroizing` from the signer, so this moves the wrapper rather than re-wrapping a
        // plaintext copy.
        for (name, value) in signed {
            attachment.set_header(name, value);
        }
        Ok(attachment)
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

/// List each wire form of `secret` under `inject`, in the order a response scrub scans them.
pub(crate) fn wire_forms(inject: &InjectMode, secret: &str) -> Vec<Zeroizing<String>> {
    let mut forms = Vec::with_capacity(3);
    forms.push(Zeroizing::new(secret.to_owned()));
    if matches!(inject, InjectMode::BasicAuth) {
        forms.push(Zeroizing::new(BASE64.encode(secret.as_bytes())));
        // The password goes last: a short one can sit inside the base64 text, and redacting it
        // first would break that match and leave the rest of the base64 readable. With an empty
        // password the user name is the only secret part, so it takes that place. Only this form
        // can be empty, since `Secret` refuses an empty value, and an empty one is not pushed.
        if let Some((user, password)) = secret.split_once(':') {
            let last = if password.is_empty() { user } else { password };
            if !last.is_empty() {
                forms.push(Zeroizing::new(last.to_owned()));
            }
        }
    }
    forms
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

        let (at_open, signing) = sign_through_fake("*.amazonaws.com", "aws://prod", 1);
        assert!(
            at_open.is_empty() && signing.is_empty(),
            "a scoped profile emits no warning: {at_open:?} {signing:?}"
        );
    }

    /// An advisory route warns once however many requests pass through it, and names its host.
    #[test]
    fn an_advisory_route_warns_once_for_any_number_of_requests() {
        // SAFETY: the name is scoped to this test, so no other test reads or writes it.
        unsafe { std::env::set_var("LEGS_ADVISORY_TOKEN", "advisory-real-secret") };
        let _ = drain_captured_warnings();
        let vault = Vault::open(
            VaultConfig::new(Backend::local(), "tenant-a").route(
                RouteSpec::opaque(
                    DestinationPattern::parse("api.advisory.example").unwrap(),
                    Locator::parse_uri("env://LEGS_ADVISORY_TOKEN").unwrap(),
                    InjectMode::header("Bearer {}", None).unwrap(),
                )
                .phantom_check(PhantomCheck::Advisory),
            ),
        )
        .expect("the advisory route opens")
        .into_vault();

        for _ in 0..5 {
            vault
                .attach_for(Outbound {
                    destination: Destination {
                        host: "api.advisory.example",
                        port: 443,
                        path: "/",
                    },
                    method: "GET",
                    url: "https://api.advisory.example/",
                    query: "",
                    headers: &[],
                    body: b"",
                })
                .expect("the advisory route attaches")
                .expect("a credential is bound for this destination");
        }

        // SAFETY: as above.
        unsafe { std::env::remove_var("LEGS_ADVISORY_TOKEN") };
        let warnings = drain_captured_warnings();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("api.advisory.example"),
            "the warning names its host: {warnings:?}"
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
        let (first, _) = sign_through_fake("*.us-west-2.amazonaws.com", "aws://", 0);
        let (second, _) = sign_through_fake("*.us-west-2.amazonaws.com", "aws://", 0);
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
}
