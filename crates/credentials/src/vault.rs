//! The tenant-keyed [`Vault`] for credential attachment and response redaction.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::attach::{Attachment, Inbound, Outbound, Redactions};
use crate::config::MissingRoutePolicy;
use crate::model::RouteKind;
use crate::rotating::{CachedToken, Clock, RotatingToken, TokenSource};

use crate::sources::{
    AmbientFallbackPolicy, AwsCredentialProvider, CREDSD_SCHEME, CredsdClient, credsd_access_token,
    default_aws_provider, is_bare_aws_default_chain, resolve_credsd_socket,
};
use crate::{
    Backend, CredentialDiagnostic, CredentialError, Destination, DestinationPattern, InjectMode,
    Locator, Opened, Phantom, PhantomCheck, PhantomToken, RequestId, ResponseRedactor, Result,
    RouteSpec, Secret, Skipped, VaultConfig,
};

/// The `basic_auth` password length, in characters, below which Box warns at open.
const SHORT_PASSWORD_CHARS: usize = 16;

/// The correlation id the eager load uses for its audit records.
const LOAD_CORRELATION: &str = "credential-store-load";

/// The `cmd://` scheme, refused at open because no request-time capture path is wired.
pub(crate) const CMD_SCHEME: &str = "cmd";

/// The deferred-mint scheme an operator config could once name.
pub(crate) const OAUTH2_SCHEME: &str = "oauth2";

/// Bindings of one credsd reference share its current acquisition within this vault.
#[derive(Clone)]
enum BoundSecret {
    Fixed(Secret),
    Rotating(Arc<RotatingToken>),
}

impl BoundSecret {
    fn attach(
        &self,
        inject: &InjectMode,
        attachment: &mut Attachment,
        paired: bool,
    ) -> Result<Option<ResponseRedactor>> {
        let acquired;
        let secret = match self {
            Self::Fixed(secret) => secret,
            Self::Rotating(_) if !paired => {
                return Err(CredentialError::Credential(
                    "a rotating credential requires a paired response redactor".into(),
                ));
            }
            Self::Rotating(token) => {
                acquired = token.acquire()?;
                crate::legs::attach_secret(inject, acquired.as_str(), attachment);
                // A token the vault replaced can still be valid at its issuer, so the scrubber
                // covers it too, and any token read while this response streams.
                return Ok(Some(ResponseRedactor::rotating(
                    token,
                    inject,
                    Some(&acquired),
                )));
            }
        };
        Ok(attach_fixed(secret, inject, attachment, paired))
    }
}

/// The secret a response to a destination is scanned for.
#[derive(Clone, Copy)]
enum Held<'a> {
    Fixed(&'a Secret),
    Rotating(&'a Arc<RotatingToken>),
}

impl Held<'_> {
    /// Whether `other` is the same fixed secret, or the same rotating token route.
    fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Fixed(one), Self::Fixed(two)) => one.as_str() == two.as_str(),
            (Self::Rotating(one), Self::Rotating(two)) => Arc::ptr_eq(one, two),
            _ => false,
        }
    }
}

/// Attach `secret`, with a scrubber for it when the caller keeps one.
fn attach_fixed(
    secret: &Secret,
    inject: &InjectMode,
    attachment: &mut Attachment,
    paired: bool,
) -> Option<ResponseRedactor> {
    crate::legs::attach_secret(inject, secret.as_str(), attachment);
    paired.then(|| ResponseRedactor::new(secret, inject))
}

/// One resolved opaque binding: the secret, how it attaches, and the phantom standing in for it.
pub(crate) struct OpaqueBinding {
    /// How the real secret attaches to the outbound request.
    inject: InjectMode,
    /// Where the harness placed the phantom, so it can be recognised and stripped.
    harness: InjectMode,
    /// The resolved secret, wiped on drop and validated at construction
    /// (docs/design/decisions.md#an-unusable-secret-value-is-unrepresentable).
    secret: BoundSecret,
    /// The phantom minted to stand in for this secret.
    phantom: PhantomToken,
    /// How strictly `swap_phantom` checks the placeholder before it attaches the secret.
    phantom_check: PhantomCheck,
}

impl OpaqueBinding {
    pub(crate) fn attach(
        &self,
        attachment: &mut Attachment,
        paired: bool,
    ) -> Result<Option<ResponseRedactor>> {
        self.secret.attach(&self.inject, attachment, paired)
    }

    /// Where the harness placed the phantom, so it can be recognised and stripped.
    pub(crate) fn harness(&self) -> &InjectMode {
        &self.harness
    }

    /// The phantom minted to stand in for this secret (non-secret, unguessable).
    pub(crate) fn phantom(&self) -> &str {
        self.phantom.as_str()
    }

    /// How strictly `swap_phantom` checks the placeholder before attaching the secret.
    pub(crate) fn phantom_check(&self) -> PhantomCheck {
        self.phantom_check
    }
}

impl std::fmt::Debug for OpaqueBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Non-secret routing fields print in the clear; the plaintext renders `[REDACTED]`. The
        // phantom is non-secret, so it prints — a diagnostic can pair it with the secret it stands for.
        f.debug_struct("OpaqueBinding")
            .field("inject", &self.inject)
            .field("harness", &self.harness)
            .field("secret", &"[REDACTED]")
            .field("phantom", &self.phantom)
            .field("phantom_check", &self.phantom_check)
            .finish()
    }
}

/// One resolved box-owned binding: the real secret and where the box attaches it. No phantom is
/// minted, because the workload never presents a placeholder for it.
struct BoxOwnedBinding {
    /// How the real secret attaches to the outbound request.
    inject: InjectMode,
    /// The resolved secret, wiped on drop and validated at construction. A box-owned route never
    /// reads a credsd token, so it holds a fixed secret.
    secret: Secret,
}

impl std::fmt::Debug for BoxOwnedBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoxOwnedBinding")
            .field("inject", &self.inject)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// One strip-phantom binding: where the placeholder is, so the vault strips it before the request
/// egresses. It holds no secret: nothing is attached, only stripped.
#[derive(Debug)]
pub(crate) struct StripBinding {
    /// Where the harness placed the placeholder, so it is stripped before the request goes upstream.
    harness: InjectMode,
}

impl StripBinding {
    pub(crate) fn harness(&self) -> &InjectMode {
        &self.harness
    }
}

/// A signed-AWS route's resolved form: its config locator and an optional explicit `(service,
/// region)` to sign under (a re-routed backend whose host carries no derivable scope).
type SignedAwsRoute = (Locator, Option<(String, String)>);

/// The loaded credential set for one tenant.
#[derive(Debug)]
pub struct Vault {
    /// The tenant every binding here belongs to. Held for the vault's lifetime and never consulted
    /// while matching — isolation is by instance.
    tenant: String,
    /// destination pattern → resolved opaque binding.
    opaque: Vec<(DestinationPattern, OpaqueBinding)>,
    /// destination pattern → resolved box-owned binding (a credential the box attaches itself).
    box_owned: Vec<(DestinationPattern, BoxOwnedBinding)>,
    /// destination pattern → strip-phantom binding (strip the placeholder, attach nothing).
    strip: Vec<(DestinationPattern, StripBinding)>,
    /// destination pattern → the structured AWS config a signed route signs with.
    signed_aws: Vec<(DestinationPattern, SignedAwsRoute)>,
    /// The backend that resolves fixed secrets at open.
    backend: Backend,
    /// Whether a signed route may fall back to the ambient AWS provider chain when it declares no
    /// scoped profile. Held here because the resolve happens per request, so the policy has to outlive
    /// the open that chose it.
    ambient_policy: AmbientFallbackPolicy,
    /// The AWS credential provider a signed route resolves through. Defaults to the process-wide
    /// shared SDK worker; a test injects a fake. An injectable field, so signing runs through the
    /// vault rather than a hardcoded global, which both restores the end-to-end `sign_aws` test seam
    /// and lets `open` validate the chain eagerly.
    aws_provider: Arc<dyn AwsCredentialProvider>,
    /// The acquisition-audit sink. Every resolve emits one record through it, success or
    /// failure; the default discards, since the shared L2 lane does not exist yet.
    emitter: Arc<dyn crate::Emitter>,
    /// The resolved absolute `credsd` socket a `credsd://` route connects to, retained because the
    /// resolve happens per request. `Some` only when a `credsd://` route was declared.
    credsd_socket: Option<PathBuf>,
}

impl Vault {
    /// Resolve every declared route and open the vault.
    pub fn open(config: VaultConfig) -> Result<Opened> {
        Self::open_with(
            config,
            Box::new(crate::audit::DiscardingEmitter),
            default_aws_provider(),
        )
    }

    /// [`open`](Self::open) with the audit sink supplied, so a test can observe that every resolve
    /// emits exactly one record. The public entry point injects the discarding sink; when the shared L2
    /// audit lane lands it is substituted here rather than added as a new path.
    #[cfg(test)]
    fn open_with_emitter(config: VaultConfig, emitter: Box<dyn crate::Emitter>) -> Result<Opened> {
        Self::open_with(config, emitter, default_aws_provider())
    }

    /// [`open`](Self::open) with the AWS provider injected, so a test drives the real signing and
    /// eager-validate paths through a fake provider rather than the live SDK chain.
    #[cfg(test)]
    pub(crate) fn open_with_aws_provider(
        config: VaultConfig,
        aws_provider: Arc<dyn AwsCredentialProvider>,
    ) -> Result<Opened> {
        Self::open_with(
            config,
            Box::new(crate::audit::DiscardingEmitter),
            aws_provider,
        )
    }

    /// The one open path: resolve every route, then eagerly validate a bare `aws://` chain.
    fn open_with(
        config: VaultConfig,
        emitter: Box<dyn crate::Emitter>,
        aws_provider: Arc<dyn AwsCredentialProvider>,
    ) -> Result<Opened> {
        let (backend, tenant, routes, missing, ambient_policy, credsd_socket_config) =
            config.into_parts();
        let mut vault = Self {
            tenant,
            opaque: Vec::new(),
            box_owned: Vec::new(),
            strip: Vec::new(),
            signed_aws: Vec::new(),
            backend,
            ambient_policy,
            aws_provider,
            emitter: Arc::from(emitter),
            credsd_socket: None,
        };
        // A `credsd://` route needs a socket, resolved and validated absolute once here — a relative
        // path is a configuration error the vault refuses at open, not a runtime failure. It is
        // resolved before any route, because an opaque `credsd://` route reads its token at open.
        let declares_credsd = routes.iter().any(|route| match route.kind() {
            RouteKind::SignedAws { config, .. } => config.scheme() == CREDSD_SCHEME,
            _ => route.credential_ref().scheme() == CREDSD_SCHEME,
        });
        if declares_credsd {
            vault.credsd_socket = Some(resolve_credsd_socket(credsd_socket_config.as_deref())?);
        }
        let mut phantoms = Vec::new();
        let mut skipped = Vec::new();
        // Every minted phantom, to enforce vault-wide uniqueness: a collision is a
        // fail-closed error, never two credentials sharing one placeholder.
        let mut seen_phantoms = std::collections::HashSet::new();
        // The phantom each credential minted, keyed by its reference and prefix. Routes that name
        // one credential share its phantom, so one placeholder works at every destination it serves.
        let mut minted: Vec<(Locator, String, PhantomToken)> = Vec::new();
        // Each `credsd://` token this open read, keyed by its reference, so every route that names
        // one token reads it once.
        let mut credsd_tokens: Vec<(Locator, BoundSecret)> = Vec::new();

        // Mint a unique phantom, failing closed on a vault-wide collision. The caller records the
        // per-destination `phantoms` mapping, so a shared phantom is recorded at each host it serves.
        let mut mint = |prefix: &str| -> Result<PhantomToken> {
            let phantom = PhantomToken::generate(prefix)?;
            if !seen_phantoms.insert(phantom.as_str().to_string()) {
                return Err(CredentialError::Credential(
                    "phantom-token collision across the vault; refusing to bind two credentials to \
                     one placeholder"
                        .to_string(),
                ));
            }
            Ok(phantom)
        };

        for route in &routes {
            // Refuse before dispatching, so no branch can claim a route first and leave an unsupported
            // field unread.
            Self::refuse_unsupported(route)?;

            match route.kind() {
                // A signed route carries a config block resolved at use, not a secret held here.
                RouteKind::SignedAws { config, scope } => {
                    if !route.destination().names_one_host() {
                        vault.warn_at_open(&format!(
                            "{} signs AWS requests for every host under it. Box refuses to sign \
                             for an API Gateway or EC2 host it does not name, but each other AWS host \
                             under it receives the signing headers, session token included. Name \
                             each host to sign for, and let policy name the hosts the workload may \
                             reach.",
                            route.destination_display()
                        ));
                    }
                    vault
                        .signed_aws
                        .push((route.destination().clone(), (config.clone(), scope.clone())));
                }
                // A strip-phantom route mints a placeholder (so a workload harness has one) and
                // resolves NO real secret. The strip at request time is unconditional.
                RouteKind::StripPhantom {
                    harness,
                    phantom_prefix,
                } => {
                    let phantom = mint(phantom_prefix)?;
                    phantoms.push(Phantom::new(route.destination().clone(), phantom));
                    vault.strip.push((
                        route.destination().clone(),
                        StripBinding {
                            harness: harness.clone(),
                        },
                    ));
                }
                // An opaque route resolves a real secret and mints a phantom to stand in for it.
                RouteKind::Opaque {
                    inject,
                    harness,
                    phantom_check,
                    phantom_prefix,
                } => {
                    if let Some(secret) = Self::classify_resolve(
                        vault.resolve_secret_once(route, &mut credsd_tokens),
                        route,
                        missing,
                        &mut skipped,
                    )? {
                        if let BoundSecret::Fixed(fixed) = &secret {
                            vault.warn_on_short_password(route, inject, fixed);
                        }
                        // Routes naming one credential (by reference and prefix) share one phantom,
                        // so a single placeholder works at every destination the credential serves.
                        // A new credential mints one (which records its per-destination mapping); a
                        // shared one reuses the token and records this destination's mapping too.
                        let phantom = match minted.iter().find(|(locator, prefix, _)| {
                            locator == route.credential_ref() && prefix == phantom_prefix
                        }) {
                            Some((_, _, phantom)) => {
                                let phantom = phantom.clone();
                                phantoms.push(Phantom::new(
                                    route.destination().clone(),
                                    phantom.clone(),
                                ));
                                phantom
                            }
                            None => {
                                let phantom = mint(phantom_prefix)?;
                                phantoms.push(Phantom::new(
                                    route.destination().clone(),
                                    phantom.clone(),
                                ));
                                minted.push((
                                    route.credential_ref().clone(),
                                    phantom_prefix.clone(),
                                    phantom.clone(),
                                ));
                                phantom
                            }
                        };
                        vault.opaque.push((
                            route.destination().clone(),
                            OpaqueBinding {
                                inject: inject.clone(),
                                harness: harness.clone(),
                                secret,
                                phantom,
                                phantom_check: *phantom_check,
                            },
                        ));
                    }
                }
                // A box-owned route resolves a real secret and attaches it itself, with no phantom.
                RouteKind::BoxOwned { inject } => {
                    if let Some(secret) = Self::classify_resolve(
                        vault.resolve_secret(route),
                        route,
                        missing,
                        &mut skipped,
                    )? {
                        vault.warn_on_short_password(route, inject, &secret);
                        vault.box_owned.push((
                            route.destination().clone(),
                            BoxOwnedBinding {
                                inject: inject.clone(),
                                secret,
                            },
                        ));
                    }
                }
            }
        }

        // Eagerly validate the bare default chain at open, so a broken chain (an unreadable profile,
        // an SSO-only default, a stuck `credential_process` within the resolve timeout) fails at
        // `box run` rather than on the first signed request. Only when a bare `aws://` route exists
        // and ambient fallback is allowed: a named-profile-only vault, a `credsd://` vault, or one
        // under `require_scoped_aws_profile` does no resolve at open, so a box that never signs a
        // bare route forces no credentials to exist. The resolve primes the shared provider cache when
        // the credential has an expiry, `audit_aws_resolve` emits the one prepare-step record, and the
        // vault warns once here for each bare route.
        if vault.ambient_policy != AmbientFallbackPolicy::Deny
            && let Some(locator) = vault
                .signed_aws
                .iter()
                .find_map(|(_, (loc, _))| is_bare_aws_default_chain(loc).then(|| loc.clone()))
        {
            let resolution = vault.audit_aws_resolve(&locator)?;
            if let Some(warning) = resolution.acquisition.warning() {
                for (pattern, (route, _)) in &vault.signed_aws {
                    if is_bare_aws_default_chain(route) {
                        vault.warn_at_open(&format!(
                            "aws:// for {} {warning}",
                            pattern.as_written()
                        ));
                    }
                }
            }
        }

        Ok(Opened::new(vault, phantoms, skipped))
    }

    /// Classify a secret resolution: `Ok(Some)` is a resolved secret, `Ok(None)` a soft miss under
    /// the skip policy (recorded in `skipped`), and `Err` a hard failure. Shared by the opaque and
    /// box-owned routes, which both resolve a real secret.
    fn classify_resolve<T>(
        result: Result<T>,
        route: &RouteSpec,
        missing: MissingRoutePolicy,
        skipped: &mut Vec<Skipped>,
    ) -> Result<Option<T>> {
        match result {
            Ok(secret) => Ok(Some(secret)),
            // A genuinely absent secret is the one soft failure — unless the caller asked for no soft
            // tier, in which case it is fatal like everything else.
            Err(err) if err.is_soft() && missing == MissingRoutePolicy::Skip => {
                skipped.push(Skipped::new(CredentialDiagnostic::new(
                    "secret_not_found",
                    &err,
                    route.destination_display(),
                    &route.reference_display(),
                    format!("{err}"),
                    "ensure the referenced secret exists before opening the vault",
                )));
                Ok(None)
            }
            Err(err) if err.is_soft() => Err(CredentialError::Credential(format!(
                "{destination} declares a credential that did not resolve ({err}), and every route \
                 is required: the destination would stay reachable with no credential attached",
                destination = route.destination_display(),
            ))),
            Err(err) => Err(err),
        }
    }

    /// Refuse a route naming a credential this vault has no way to produce.
    fn refuse_unsupported(route: &RouteSpec) -> Result<()> {
        let scheme = route.credential_ref().scheme();
        let unsupported = match scheme {
            CMD_SCHEME => Some("request-time capture is not wired"),
            OAUTH2_SCHEME => Some("no token-exchange lifecycle is wired"),
            _ => None,
        };
        if let Some(reason) = unsupported {
            return Err(CredentialError::Credential(format!(
                "{destination} names a `{scheme}://` credential, which this vault cannot produce: \
                 {reason}, so the route would send an uncredentialed request. Use an `env://`, \
                 `file://`, or `op://` reference instead.",
                destination = route.destination_display(),
            )));
        }
        Ok(())
    }

    /// Resolve an opaque route at open, sharing one acquisition and refresh lock per credsd reference.
    fn resolve_secret_once(
        &self,
        route: &RouteSpec,
        read: &mut Vec<(Locator, BoundSecret)>,
    ) -> Result<BoundSecret> {
        let locator = route.credential_ref();
        if let Some((_, secret)) = read.iter().find(|(earlier, _)| earlier == locator) {
            return Ok(secret.clone());
        }
        crate::audit_resolve(
            self.emitter.as_ref(),
            &self.tenant,
            locator.scheme(),
            &route.reference_display(),
            &RequestId::new(LOAD_CORRELATION),
            || {
                if locator.scheme() != CREDSD_SCHEME {
                    let secret = self.backend.resolve_secret(locator)?;
                    return Ok(BoundSecret::Fixed(secret));
                }
                let credential = crate::legs::credsd_credential(locator)?;
                let (secret, expires_at) = self.read_credsd_token(credential)?;
                let binding = match expires_at {
                    Some(expiry) => {
                        let source = TokenSource {
                            credential: credential.to_owned(),
                            socket: self.credsd_socket().map(Path::to_path_buf).ok_or_else(|| {
                                CredentialError::KeystoreAccess(format!(
                                    "no credsd socket was resolved for credential {credential:?}"
                                ))
                            })?,
                            tenant: self.tenant.clone(),
                            emitter: Arc::clone(&self.emitter),
                            clock: Clock::current(),
                            read_wait: crate::rotating::read_wait_limit(),
                        };
                        let first = CachedToken::new(secret, &expiry, source.clock.now()).map_err(
                            |failure| CredentialError::Credential(failure.message(credential)),
                        )?;
                        BoundSecret::Rotating(RotatingToken::new(source, first))
                    }
                    None => BoundSecret::Fixed(secret),
                };
                read.push((locator.clone(), binding.clone()));
                Ok(binding)
            },
        )
    }

    /// Resolve one route's secret through the backend, auditing the attempt. The backend has no
    /// credsd source, so a box-owned `credsd://` route is refused here.
    fn resolve_secret(&self, route: &RouteSpec) -> Result<Secret> {
        let locator = route.credential_ref();
        crate::audit_resolve(
            self.emitter.as_ref(),
            &self.tenant,
            locator.scheme(),
            &route.reference_display(),
            &RequestId::new(LOAD_CORRELATION),
            || self.backend.resolve_secret(locator),
        )
    }

    fn read_credsd_token(&self, credential: &str) -> Result<(Secret, Option<String>)> {
        let socket = self.credsd_socket().ok_or_else(|| {
            CredentialError::KeystoreAccess(format!(
                "no credsd socket was resolved for credential {credential:?}"
            ))
        })?;
        let token = credsd_access_token(&CredsdClient::new(socket.to_path_buf()), credential)?;
        Ok((token.token, token.expires_at))
    }

    /// The tenant this vault is bound to. Read by the acquisition audit, which is what makes a record
    /// attributable — with isolation by instance, the tenant is not recoverable from anything else on
    /// the record. Never consulted while matching a destination.
    pub(crate) fn tenant_label(&self) -> &str {
        &self.tenant
    }

    /// The audit sink, for the per-request signing resolve in `legs`.
    pub(crate) fn emitter(&self) -> &dyn crate::Emitter {
        self.emitter.as_ref()
    }

    /// The ambient-fallback policy a signed route's credentials are resolved under.
    pub(crate) fn ambient_policy(&self) -> AmbientFallbackPolicy {
        self.ambient_policy
    }

    /// The AWS provider a signed route resolves through, for the per-request signing resolve in
    /// `legs`. A cheap `Arc` clone of the shared provider (or a test's injected fake).
    pub(crate) fn aws_provider(&self) -> Arc<dyn AwsCredentialProvider> {
        self.aws_provider.clone()
    }

    /// The resolved `credsd` socket, for the per-request credsd resolve in `legs`. `Some` whenever a
    /// `credsd://` route was declared.
    pub(crate) fn credsd_socket(&self) -> Option<&Path> {
        self.credsd_socket.as_deref()
    }

    /// Report a non-fatal operator-facing condition.
    pub(crate) fn warn(&self, message: &str) {
        warn_operator(&self.tenant, message);
        #[cfg(test)]
        CAPTURED_WARNINGS.with(|warnings| warnings.borrow_mut().push(message.to_string()));
    }

    /// Report, once for this process, a condition that holds for every request this vault serves.
    fn warn_at_open(&self, message: &str) {
        if !first_warning(message) {
            return;
        }
        let line = diagnostics::diag!(text B0602, "{message}");
        let _ = std::io::Write::write_all(&mut diagnostics::stderr().lock(), line.as_bytes());
        #[cfg(test)]
        CAPTURED_WARNINGS.with(|warnings| warnings.borrow_mut().push(line.trim_end().to_string()));
    }

    /// Warn, once per line in this process, when a fixed `basic_auth` credential is short.
    fn warn_on_short_password(&self, route: &RouteSpec, inject: &InjectMode, secret: &Secret) {
        // Only `basic_auth` is checked, and the route opens either way.
        if !matches!(inject, InjectMode::BasicAuth) {
            return;
        }
        // The lengths measured are those of the forms the gateway replaces in a response, so
        // `wire_forms` stays the one place that lists them. The shortest is the password, the
        // user name when the password is empty, or the whole value otherwise.
        let forms = crate::legs::wire_forms(inject, secret.as_str());
        if forms
            .iter()
            .all(|form| form.text.chars().count() >= SHORT_PASSWORD_CHARS)
        {
            return;
        }
        // The split only picks the words that name the short part.
        let what = match secret.as_str().split_once(':') {
            None => "credential, which has no `:`,",
            Some(("", "")) => "credential, with an empty user name and password,",
            Some((_, "")) => "user name, with an empty password,",
            Some(_) => "password",
        };
        self.warn_at_open(&format!(
            "{destination} sends a basic_auth {what} shorter than {SHORT_PASSWORD_CHARS} \
             characters. The route still opens. A random value of at least \
             {SHORT_PASSWORD_CHARS} characters is recommended.",
            destination = route.destination_display(),
        ));
    }

    /// Whether this vault signs a request to `destination` rather than swapping a placeholder.
    #[must_use]
    pub fn signs(&self, destination: &Destination<'_>) -> bool {
        Self::first_match(&self.signed_aws, destination).is_some()
    }

    /// Return request edits, refusing rotating credentials that require [`Self::attach_with_redactor`].
    pub fn attach_for(&self, req: Outbound<'_>) -> Result<Option<Attachment>> {
        Ok(self.attach(req, false)?.map(|(attachment, _)| attachment))
    }

    /// Return edits with a scrubber for the attached token, for a matching fixed secret, or for the
    /// credentials and the signature of a signed request.
    pub fn attach_with_redactor(
        &self,
        req: Outbound<'_>,
    ) -> Result<Option<(Attachment, Option<ResponseRedactor>)>> {
        let Some((attachment, redactor)) = self.attach(req, true)? else {
            return Ok(None);
        };
        // Signing and stripping can take precedence over a fixed secret that still needs scrubbing.
        let redactor = redactor.or_else(|| self.response_redactor(req.destination));
        Ok(Some((attachment, redactor)))
    }

    fn attach(
        &self,
        req: Outbound<'_>,
        paired: bool,
    ) -> Result<Option<(Attachment, Option<ResponseRedactor>)>> {
        // A signed AWS binding first: it is signed in-boundary and never phantom-swapped, because
        // nothing was minted to match.
        if let Some((pattern, (config, scope))) = self
            .signed_aws
            .iter()
            .find(|(pattern, _)| pattern.matches(&req.destination))
        {
            Self::refuse_customer_created_host(pattern, req.destination.host)?;
            let (attachment, signed) = self.sign_aws(config, scope.as_ref(), &req, paired)?;
            // A fixed secret bound to this destination can still be echoed back, so its scrubber
            // runs after the one for the signing credentials.
            let redactor = match (
                signed,
                paired.then(|| self.response_redactor(req.destination)),
            ) {
                (Some(signed), Some(Some(fixed))) => Some(signed.followed_by(fixed)),
                (signed, _) => signed,
            };
            return Ok(Some((attachment, redactor)));
        }
        // A re-route composes two edits on one destination (one credential authority, so one control):
        // a strip-phantom binding removes the workload's placeholder, and a box-owned binding attaches
        // the box's own token. On the same header the strip runs first, so the backend token wins and
        // no placeholder rides upstream. Either may be absent.
        let strip = Self::first_match(&self.strip, &req.destination);
        let box_owned = Self::first_match(&self.box_owned, &req.destination);
        if strip.is_some() || box_owned.is_some() {
            let mut attachment = Attachment::new();
            if let Some(binding) = strip {
                crate::legs::strip_phantom(binding, &mut attachment)?;
            }
            let redactor = box_owned.and_then(|binding| {
                attach_fixed(&binding.secret, &binding.inject, &mut attachment, paired)
            });
            return Ok(Some((attachment, redactor)));
        }
        match self.resolve_opaque(&req.destination)? {
            Some(binding) => self.swap_phantom(binding, &req, paired).map(Some),
            None => Ok(None),
        }
    }

    /// Scan for every secret this vault can send to the response's host and port, on any path:
    /// each fixed secret, and every token a rotating route still redacts.
    ///
    /// The scan follows the host and port the response came from, not the binding of its own path.
    pub fn redact_leaks(&self, res: Inbound<'_>) -> Option<Redactions> {
        let Destination { host, port, .. } = res.destination;
        let groups = self
            .host_secrets(host, port)
            .into_iter()
            .map(|(held, inject)| match held {
                Held::Fixed(secret) => (
                    crate::legs::spellings(inject, secret.as_str()),
                    crate::legs::scans_forms_together(inject),
                ),
                Held::Rotating(token) => {
                    let forms: Vec<_> = token
                        .redactable()
                        .iter()
                        .flat_map(|secret| crate::legs::spellings(inject, secret.as_str()))
                        .collect();
                    // One pass, as a streamed body gets, so a token that starts with another is
                    // replaced whole in both.
                    (forms, crate::legs::scans_tokens_together(inject))
                }
            });
        Redactions::scan_all(&res, groups)
    }

    /// One scrubber per secret [`Self::redact_leaks`] scans a response from `destination`'s host
    /// and port for, except the one [`Self::response_redactor`] returns for `destination` itself,
    /// which the request's own attachment already scans for. The scrubber for a rotating token
    /// covers each token it still redacts and each one read later.
    pub fn other_route_redactors(&self, destination: Destination<'_>) -> Vec<ResponseRedactor> {
        let own = self.response_secret(&destination);
        self.host_secrets(destination.host, destination.port)
            .into_iter()
            .filter(|(held, inject)| {
                !own.as_ref()
                    .is_some_and(|(own, placed)| own.same(held) && placed == inject)
            })
            .map(|(held, inject)| match held {
                Held::Fixed(secret) => ResponseRedactor::new(secret, inject),
                Held::Rotating(token) => ResponseRedactor::rotating(token, inject, None),
            })
            .collect()
    }

    /// Whether [`Self::redact_leaks`] scans a response from `host` on `port` for any secret,
    /// without building a scrubber or reading a token.
    pub fn scans_host(&self, host: &str, port: u16) -> bool {
        self.host_bindings(host, port).next().is_some()
    }

    /// The secret of each binding whose pattern matches `host` and `port`, whatever its path:
    /// fixed or rotating. A pattern with no port matches ports 443 and 80, as it does for a
    /// request.
    fn host_bindings<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> impl Iterator<Item = (Held<'a>, &'a InjectMode)> {
        let box_owned = self
            .box_owned
            .iter()
            .filter(move |(pattern, _)| pattern.host_matches(host, port))
            .map(|(_, owner)| (Held::Fixed(&owner.secret), &owner.inject));
        let opaque = self
            .opaque
            .iter()
            .filter(move |(pattern, _)| pattern.host_matches(host, port))
            .map(|(_, binding)| {
                let held = match &binding.secret {
                    BoundSecret::Fixed(secret) => Held::Fixed(secret),
                    BoundSecret::Rotating(token) => Held::Rotating(token),
                };
                (held, &binding.inject)
            });
        box_owned.chain(opaque)
    }

    /// The secrets this vault scans a response from `host` on `port` for: those of every binding
    /// whose pattern matches that host and port, whatever its path.
    ///
    /// A secret two routes share under one placement is listed once, so it is scanned for once.
    fn host_secrets<'a>(&'a self, host: &'a str, port: u16) -> Vec<(Held<'a>, &'a InjectMode)> {
        let mut secrets: Vec<(Held<'a>, &InjectMode)> = Vec::new();
        for (held, inject) in self.host_bindings(host, port) {
            if !secrets
                .iter()
                .any(|(seen, placed)| seen.same(&held) && *placed == inject)
            {
                secrets.push((held, inject));
            }
        }
        secrets
    }

    /// Create a scrubber for the secret bound to `destination`, which for a rotating token covers
    /// each token it still redacts and each one read later, without reading a new one itself.
    pub fn response_redactor(&self, destination: Destination<'_>) -> Option<ResponseRedactor> {
        match self.response_secret(&destination)? {
            (Held::Fixed(secret), inject) => Some(ResponseRedactor::new(secret, inject)),
            (Held::Rotating(token), inject) => {
                Some(ResponseRedactor::rotating(token, inject, None))
            }
        }
    }

    /// Return the secret bound to `destination` and the placement that puts it on the wire.
    fn response_secret(&self, destination: &Destination<'_>) -> Option<(Held<'_>, &InjectMode)> {
        if let Some(owner) = Self::first_match(&self.box_owned, destination) {
            return Some((Held::Fixed(&owner.secret), &owner.inject));
        }
        let binding = self.resolve_opaque(destination).ok()??;
        let held = match &binding.secret {
            BoundSecret::Fixed(secret) => Held::Fixed(secret),
            BoundSecret::Rotating(token) => Held::Rotating(token),
        };
        Some((held, &binding.inject))
    }

    /// Resolve the opaque binding for `dest`, failing closed on ambiguity.
    fn resolve_opaque(&self, dest: &Destination<'_>) -> Result<Option<&OpaqueBinding>> {
        let mut matched = self
            .opaque
            .iter()
            .filter(|(pattern, _)| pattern.matches(dest))
            .map(|(_, binding)| binding);

        let first = matched.next();
        match (first, matched.next()) {
            (None, _) => Ok(None),
            (Some(binding), None) => Ok(Some(binding)),
            (Some(_), Some(_)) => Err(CredentialError::Ambiguous(format!(
                "{host}:{port}{path} matched more than one credential binding — \
                 narrow the bindings so each destination matches exactly one",
                host = dest.host,
                port = dest.port,
                path = dest.path,
            ))),
        }
    }

    /// Refuse to sign for a host anyone can create when a wildcard matched it rather than named it.
    fn refuse_customer_created_host(pattern: &DestinationPattern, host: &str) -> Result<()> {
        // Such a host, an API Gateway endpoint or a us-east-1 EC2 name, delivers the request's
        // headers to a server its owner picks, which can sit outside AWS.
        if pattern.names_one_host() || !crate::legs::is_customer_created_host(host) {
            return Ok(());
        }
        Err(CredentialError::Credential(format!(
            "refusing to sign for {host:?}: anyone can create a host like it, such as an API \
             Gateway or EC2 host, and {pattern} matches it only by wildcard. To sign for it, replace \
             the wildcard with the exact hosts to sign for, including this one.",
            pattern = pattern.as_written(),
        )))
    }

    /// Whether a binding for the host and port of `dest` is limited to a path.
    pub fn restricts_path_on(&self, dest: &Destination<'_>) -> bool {
        Self::has_path_restriction(&self.opaque, dest)
            || Self::has_path_restriction(&self.box_owned, dest)
            || Self::has_path_restriction(&self.strip, dest)
            || Self::has_path_restriction(&self.signed_aws, dest)
    }

    fn has_path_restriction<T>(table: &[(DestinationPattern, T)], dest: &Destination<'_>) -> bool {
        table
            .iter()
            .any(|(pattern, _)| pattern.restricts_path_on(dest))
    }

    /// The first binding in `table` whose pattern matches `dest`.
    fn first_match<'a, T>(
        table: &'a [(DestinationPattern, T)],
        dest: &Destination<'_>,
    ) -> Option<&'a T> {
        table
            .iter()
            .find(|(pattern, _)| pattern.matches(dest))
            .map(|(_, value)| value)
    }
}

/// Report a non-fatal condition to the operator, naming the vault's tenant.
pub(crate) fn warn_operator(tenant: &str, message: &str) {
    diagnostics::diag!(B0602, "credentials [{tenant}]: {message}");
    #[cfg(test)]
    CAPTURED_OPERATOR_WARNINGS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push((tenant.to_string(), message.to_string()));
}

/// Every operator warning this test process reported, with its tenant, from any thread.
#[cfg(test)]
pub(crate) static CAPTURED_OPERATOR_WARNINGS: std::sync::Mutex<Vec<(String, String)>> =
    std::sync::Mutex::new(Vec::new());

/// Whether `line` is the first time this process prints it.
fn first_warning(line: &str) -> bool {
    static PRINTED: std::sync::Mutex<std::collections::BTreeSet<String>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    PRINTED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(line.to_string())
}

#[cfg(test)]
thread_local! {
    /// Warnings the vault emitted on this thread, so a test can observe a warning without capturing
    /// stderr. Drained by [`drain_captured_warnings`]. Hermetic: a test injects a
    /// fake AWS provider, so `warn` runs on the test thread and never reaches the SDK worker.
    static CAPTURED_WARNINGS: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Take and clear the warnings captured on this thread (test-only).
#[cfg(test)]
pub(crate) fn drain_captured_warnings() -> Vec<String> {
    CAPTURED_WARNINGS.with(|warnings| std::mem::take(&mut *warnings.borrow_mut()))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use super::*;
    use crate::sources::SecretSource;

    // --- test helpers --------------------------------------------------------

    /// A source that resolves every `test://` reference to one fixed secret.
    #[derive(Debug)]
    struct FixedSource(&'static str);

    impl SecretSource for FixedSource {
        fn scheme(&self) -> &'static str {
            "test"
        }
        fn fetch(&self, _loc: &Locator) -> Result<Secret> {
            Secret::new(zeroize::Zeroizing::new(self.0.to_string()), "test://stub")
        }
    }

    /// A source whose secret is always absent — the crate's one soft failure.
    #[derive(Debug)]
    struct MissingSource;

    impl SecretSource for MissingSource {
        fn scheme(&self) -> &'static str {
            "test"
        }
        fn fetch(&self, _loc: &Locator) -> Result<Secret> {
            Err(CredentialError::SecretNotFound(
                "test://[REDACTED]".to_string(),
            ))
        }
    }

    /// A source that fails hard, to prove a non-soft failure aborts the open.
    #[derive(Debug)]
    struct BrokenSource;

    impl SecretSource for BrokenSource {
        fn scheme(&self) -> &'static str {
            "test"
        }
        fn fetch(&self, _loc: &Locator) -> Result<Secret> {
            Err(CredentialError::Credential("provider unreachable".into()))
        }
    }

    fn backend_with(source: Box<dyn SecretSource>) -> Backend {
        Backend::local()
            .with_source(source)
            .expect("`test` is not claimed by the local set")
    }

    fn header_mode() -> InjectMode {
        InjectMode::header("Bearer {}".to_string(), None).unwrap()
    }

    fn a_ref() -> Locator {
        Locator::parse_uri("test://token").unwrap()
    }

    fn opaque_route(dest: &str) -> RouteSpec {
        RouteSpec::opaque(
            DestinationPattern::parse(dest).unwrap(),
            a_ref(),
            header_mode(),
        )
    }

    fn aws_config(profile: &str) -> Locator {
        let fields: BTreeMap<String, String> = [("source", "aws"), ("profile", profile)]
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Locator::structured(fields).unwrap()
    }

    fn dest<'a>(host: &'a str, port: u16, path: &'a str) -> Destination<'a> {
        Destination { host, port, path }
    }

    // --- open ----------------------------------------------------------------

    fn opaque_route_for(dest: &str, reference: &str) -> RouteSpec {
        RouteSpec::opaque(
            DestinationPattern::parse(dest).unwrap(),
            Locator::parse_uri(reference).unwrap(),
            header_mode(),
        )
    }

    /// Every resolved route is bound and two credentials mint two phantoms, and the vault comes up
    /// with no skips.
    #[test]
    fn open_binds_every_resolved_route_and_mints_one_phantom_each() {
        let opened = Vault::open(
            VaultConfig::new(backend_with(Box::new(FixedSource("s3cret"))), "tenant-a")
                .route(opaque_route_for("api.github.com", "test://github"))
                .route(opaque_route_for("api.stripe.com", "test://stripe")),
        )
        .expect("both routes resolve");

        assert_eq!(opened.phantoms().len(), 2);
        assert!(opened.skipped().is_empty());
        let tokens: Vec<&str> = opened.phantoms().iter().map(Phantom::token).collect();
        assert_ne!(
            tokens[0], tokens[1],
            "two secrets sharing one phantom would let either be swapped for the other"
        );
    }

    /// Routes that name one credential share one phantom, so one placeholder works at each host.
    #[test]
    fn routes_that_name_one_credential_share_one_phantom() {
        let vault_for = |second: &str| {
            Vault::open(
                VaultConfig::new(backend_with(Box::new(FixedSource("s3cret"))), "t")
                    .route(opaque_route_for("management.example.dev", "test://key"))
                    .route(opaque_route_for("runtime.example.dev", second)),
            )
            .unwrap()
        };

        let shared = vault_for("test://key");
        let tokens: Vec<&str> = shared.phantoms().iter().map(Phantom::token).collect();
        assert_eq!(tokens.len(), 2, "one phantom entry per route");
        assert_eq!(tokens[0], tokens[1], "one credential, one placeholder");

        let distinct = vault_for("test://other");
        let tokens: Vec<&str> = distinct.phantoms().iter().map(Phantom::token).collect();
        assert_ne!(
            tokens[0], tokens[1],
            "two credentials sharing one phantom would let either be swapped for the other"
        );
    }

    /// One credential with two phantom prefixes mints two phantoms: each carries its own prefix.
    #[test]
    fn one_credential_with_two_prefixes_mints_two_phantoms() {
        let route = |dest: &str, prefix: &str| {
            opaque_route_for(dest, "test://key")
                .phantom_prefix(prefix.to_string())
                .unwrap()
        };
        let opened = Vault::open(
            VaultConfig::new(backend_with(Box::new(FixedSource("s3cret"))), "t")
                .route(route("a.example.dev", "sk-a-"))
                .route(route("b.example.dev", "sk-b-")),
        )
        .unwrap();
        let tokens: Vec<&str> = opened.phantoms().iter().map(Phantom::token).collect();
        assert!(tokens[0].starts_with("sk-a-") && tokens[1].starts_with("sk-b-"));
    }

    /// A phantom names the destination it stands in for, so a supervisor can seed it correctly.
    #[test]
    fn each_phantom_names_its_destination() {
        let opened = Vault::open(
            VaultConfig::new(backend_with(Box::new(FixedSource("x"))), "t")
                .route(opaque_route("api.github.com")),
        )
        .unwrap();
        assert_eq!(
            opened.phantoms()[0].destination(),
            &DestinationPattern::parse("api.github.com").unwrap()
        );
    }

    /// A soft miss is reported and skipped: the vault still comes up.
    #[test]
    fn open_soft_miss_skips_the_route_and_still_opens() {
        let opened = Vault::open(
            VaultConfig::new(backend_with(Box::new(MissingSource)), "t")
                .route(opaque_route("api.github.com")),
        )
        .expect("a soft miss must not fail the open");

        assert_eq!(opened.skipped().len(), 1);
        assert_eq!(opened.skipped()[0].code(), "secret_not_found");
        assert_eq!(opened.skipped()[0].destination(), "api.github.com");
        assert!(
            opened.phantoms().is_empty(),
            "a skipped route has no secret, so it must mint no phantom"
        );
        // The skip is loggable: the reference body never survives into it.
        assert!(!opened.skipped()[0].to_string().contains("token"));
    }

    /// `require_every_route` turns that same soft miss into a hard failure, naming the destination.
    #[test]
    fn require_every_route_makes_a_soft_miss_fatal() {
        let err = Vault::open(
            VaultConfig::new(backend_with(Box::new(MissingSource)), "t")
                .route(opaque_route("api.github.com"))
                .require_every_route(),
        )
        .expect_err("the caller asked for no soft tier");

        assert!(!err.is_soft());
        let msg = err.to_string();
        assert!(msg.contains("api.github.com"), "got {msg}");
        assert!(
            msg.contains("no credential attached"),
            "the error should say what the consequence is: {msg}"
        );
    }

    /// A hard failure aborts the open rather than bringing the vault up with a gap.
    #[test]
    fn open_hard_failure_aborts() {
        let err = Vault::open(
            VaultConfig::new(backend_with(Box::new(BrokenSource)), "t")
                .route(opaque_route("api.github.com")),
        )
        .expect_err("a provider failure is hard");
        assert!(!err.is_soft());
    }

    /// A `cmd://` route is refused at open, not registered.
    #[test]
    fn open_refuses_a_cmd_route() {
        let route = RouteSpec::opaque(
            DestinationPattern::parse("api.github.com").unwrap(),
            Locator::parse_uri("cmd://gh auth token").unwrap(),
            header_mode(),
        );
        let err = Vault::open(
            VaultConfig::new(backend_with(Box::new(FixedSource("x"))), "t").route(route),
        )
        .expect_err("a cmd:// route must be refused");

        assert!(!err.is_soft());
        let msg = err.to_string();
        assert!(msg.contains("cmd://"), "got {msg}");
        assert!(msg.contains("api.github.com"), "the route is named: {msg}");
    }

    /// One refused route aborts the whole open — never a partial vault with the bad route missing.
    #[test]
    fn one_refused_route_aborts_the_whole_open() {
        let bad = RouteSpec::opaque(
            DestinationPattern::parse("api.bad.com").unwrap(),
            Locator::parse_uri("cmd://whoami").unwrap(),
            header_mode(),
        );
        let err = Vault::open(
            VaultConfig::new(backend_with(Box::new(FixedSource("x"))), "t")
                .route(opaque_route("api.github.com"))
                .route(bad),
        )
        .expect_err("the cmd:// route poisons the whole open");
        assert!(err.to_string().contains("cmd://"));
    }

    /// A signed route mints no phantom: nothing is placed for the vault to match.
    #[test]
    fn open_mints_no_phantom_for_a_signed_route() {
        let opened = Vault::open(
            VaultConfig::new(backend_with(Box::new(FixedSource("x"))), "t").route(
                RouteSpec::signed_aws(
                    DestinationPattern::parse("*.amazonaws.com").unwrap(),
                    aws_config("prod"),
                ),
            ),
        )
        .expect("a signed route registers without resolving");

        assert!(opened.phantoms().is_empty());
        assert!(opened.skipped().is_empty());
    }

    /// A signed route resolves nothing at open — proven by opening one against a backend that would
    /// fail hard if it were consulted. Session credentials expire, so they are resolved per request.
    #[test]
    fn a_signed_route_does_not_resolve_at_open() {
        let opened = Vault::open(
            VaultConfig::new(backend_with(Box::new(BrokenSource)), "t").route(
                RouteSpec::signed_aws(
                    DestinationPattern::parse("*.amazonaws.com").unwrap(),
                    aws_config("prod"),
                ),
            ),
        )
        .expect("a signed route must not touch the backend at open");
        assert!(opened.phantoms().is_empty());
    }

    /// An AWS provider that fails hard if it is ever consulted — proves whether `open` resolved.
    #[derive(Debug)]
    struct FailingAwsProvider;

    impl AwsCredentialProvider for FailingAwsProvider {
        fn provide(&self, _profile: Option<&str>) -> Result<crate::AwsSessionCredentials> {
            Err(CredentialError::KeystoreAccess(
                "the chain is broken".to_string(),
            ))
        }
    }

    /// A bare `aws://` route is eagerly validated at open, so a broken chain fails `box run` rather
    /// than the first signed request. The failing provider turns that eager resolve into a hard
    /// error; `aws_config("")` is the bare form (`is_bare_aws_default_chain` holds).
    #[test]
    fn a_broken_bare_aws_chain_fails_the_open() {
        let error = Vault::open_with_aws_provider(
            VaultConfig::new(backend_with(Box::new(BrokenSource)), "t").route(
                RouteSpec::signed_aws(
                    DestinationPattern::parse("*.amazonaws.com").unwrap(),
                    aws_config(""),
                ),
            ),
            Arc::new(FailingAwsProvider),
        )
        .expect_err("a broken bare chain must fail the open");
        assert!(
            !error.is_soft(),
            "a broken bare chain is a hard open failure: {error:?}"
        );
    }

    /// Only a bare route is eagerly validated. A named-profile-only vault does no resolve at open, so
    /// a box that never signs a bare route forces no credentials to exist — proven by a provider that
    /// would fail hard if it were consulted.
    #[test]
    fn a_named_profile_only_vault_does_not_resolve_at_open() {
        let opened = Vault::open_with_aws_provider(
            VaultConfig::new(backend_with(Box::new(BrokenSource)), "t").route(
                RouteSpec::signed_aws(
                    DestinationPattern::parse("*.amazonaws.com").unwrap(),
                    aws_config("prod"),
                ),
            ),
            Arc::new(FailingAwsProvider),
        )
        .expect("a named-profile-only vault must not resolve at open");
        assert!(
            opened.phantoms().is_empty(),
            "a signed route mints no phantom"
        );
    }

    /// An AWS provider that returns one fixed session credential.
    #[derive(Debug)]
    struct SessionAwsProvider;

    impl AwsCredentialProvider for SessionAwsProvider {
        fn provide(&self, _profile: Option<&str>) -> Result<crate::AwsSessionCredentials> {
            Ok(crate::AwsSessionCredentials {
                access_key_id: "ASIASESSIONTEST".to_string(),
                secret_access_key: "session-secret-test".to_string(),
                session_token: Some("session-token-test".to_string()),
                region: None,
            })
        }
    }

    /// A signed route takes precedence over a fixed secret bound to the same destination, and the
    /// response is still scanned for both: the credentials it was signed with, then the fixed secret.
    #[test]
    fn a_signed_route_scrubber_also_scans_a_fixed_secret_on_its_destination() {
        let host = "s3.us-west-2.amazonaws.com";
        let vault = Vault::open_with_aws_provider(
            VaultConfig::new(
                backend_with(Box::new(FixedSource("fixed-secret-test"))),
                "t",
            )
            .route(RouteSpec::signed_aws(
                DestinationPattern::parse(host).unwrap(),
                aws_config("prod"),
            ))
            .route(opaque_route(host)),
            Arc::new(SessionAwsProvider),
        )
        .expect("both routes open")
        .into_vault();

        let (attachment, redactor) = vault
            .attach_with_redactor(Outbound {
                destination: dest(host, 443, "/"),
                method: "GET",
                url: "https://s3.us-west-2.amazonaws.com/",
                query: "",
                headers: &[],
                body: b"",
            })
            .expect("the signed route attaches")
            .expect("the destination is bound");
        assert!(
            attachment
                .set_headers()
                .any(|(name, _)| name.eq_ignore_ascii_case("x-amz-security-token")),
            "the signed route, not the fixed secret, attaches"
        );

        let mut redactor = redactor
            .expect("a signed attachment carries a scrubber")
            .for_status(200)
            .expect("the text forms are scanned in a success response");
        let mut body = redactor.push(b"session-token-test fixed-secret-test ok");
        body.extend(redactor.finish());
        assert_eq!(body, b"[REDACTED] [REDACTED] ok");
    }

    /// A signed route's scrubber replaces the signature of the request it was made for, in a body
    /// and in a header value, and finds it in a header name. It leaves the signature of another
    /// request and a body that holds neither as they are. A request signed without a scrubber
    /// gets none.
    #[test]
    fn a_signed_route_scrubber_replaces_the_signature_of_its_own_request_only() {
        let host = "s3.us-west-2.amazonaws.com";
        let vault = Vault::open_with_aws_provider(
            VaultConfig::new(Backend::local(), "t").route(RouteSpec::signed_aws(
                DestinationPattern::parse(host).unwrap(),
                aws_config("prod"),
            )),
            Arc::new(SessionAwsProvider),
        )
        .expect("the signed route opens")
        .into_vault();
        let sign = |path: &str| {
            let (attachment, redactor) = vault
                .attach_with_redactor(Outbound {
                    destination: dest(host, 443, path),
                    method: "GET",
                    url: &format!("https://{host}{path}"),
                    query: "",
                    headers: &[],
                    body: b"",
                })
                .expect("the signed route attaches")
                .expect("the destination is bound");
            let signature = attachment
                .set_headers()
                .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
                .and_then(|(_, value)| value.rsplit_once("Signature="))
                .map(|(_, signature)| signature.to_string())
                .expect("the request is signed");
            (
                signature,
                redactor.expect("a signed attachment carries a scrubber"),
            )
        };
        for status in [200, 403] {
            let scan = |scrubber: ResponseRedactor, body: String| {
                let mut scrubber = scrubber.for_status(status).unwrap();
                let mut out = scrubber.push(body.as_bytes());
                out.extend(scrubber.finish());
                String::from_utf8(out).unwrap()
            };
            let (own, scrubber) = sign("/first");
            let (other, _) = sign("/second");
            assert_ne!(own, other);
            assert_eq!(own.len(), 64);
            assert_eq!(
                scan(scrubber, format!("Signature={own} Signature={other}")),
                format!("Signature=[REDACTED] Signature={other}")
            );
            // The bytes of the signature as S3 writes them are replaced in an error reply only.
            let (own, scrubber) = sign("/first");
            let hex_bytes = own
                .bytes()
                .map(|byte| format!("{byte:02x}"))
                .collect::<Vec<_>>()
                .join(" ");
            let expected = if status >= 400 {
                "[REDACTED]"
            } else {
                hex_bytes.as_str()
            };
            assert_eq!(scan(scrubber, hex_bytes.clone()), expected, "{status}");
            let (own, scrubber) = sign("/first");
            assert_eq!(
                scrubber.redact_header(&format!("{own} {other}")),
                Some(format!("[REDACTED] {other}"))
            );
            let scrubbers = [scrubber];
            assert!(ResponseRedactor::finds_in_header_name(
                &scrubbers,
                &format!("x-{own}")
            ));
            assert!(!ResponseRedactor::finds_in_header_name(
                &scrubbers,
                &format!("x-{other}")
            ));
            let [scrubber] = scrubbers;
            assert_eq!(
                scan(scrubber, "no signed value here".to_string()),
                "no signed value here"
            );
        }

        let unpaired = vault
            .attach(
                Outbound {
                    destination: dest(host, 443, "/first"),
                    method: "GET",
                    url: "https://s3.us-west-2.amazonaws.com/first",
                    query: "",
                    headers: &[],
                    body: b"",
                },
                false,
            )
            .expect("the signed route attaches")
            .expect("the destination is bound");
        assert!(unpaired.1.is_none());
    }

    // --- audit ---------------------------------------------------------------

    /// A successful resolve emits exactly one record, carrying the redacted reference.
    #[test]
    fn a_successful_resolve_emits_one_redacted_record() {
        let recorder = Recorder::new();
        let opened = Vault::open_with_emitter(
            VaultConfig::new(backend_with(Box::new(FixedSource("s3cret"))), "t")
                .route(opaque_route("api.github.com")),
            Box::new(recorder.clone()),
        )
        .unwrap();
        assert_eq!(opened.phantoms().len(), 1);

        let records = recorder.records();
        assert_eq!(records.len(), 1, "one resolve, one record");
        assert!(records[0].ok, "the resolve succeeded");
        assert_eq!(records[0].source, "test");
        // The reference is redacted at construction; the secret never enters the record.
        assert!(records[0].credential_ref.contains("[REDACTED]"));
        assert!(!records[0].credential_ref.contains("token"));
    }

    /// A *failed* resolve is audited too — failing to acquire a credential is itself
    /// security-relevant, so a silent failure would be the gap.
    #[test]
    fn a_failed_resolve_is_audited_too() {
        let recorder = Recorder::new();
        let opened = Vault::open_with_emitter(
            VaultConfig::new(backend_with(Box::new(MissingSource)), "t")
                .route(opaque_route("api.github.com")),
            Box::new(recorder.clone()),
        )
        .unwrap();
        assert_eq!(opened.skipped().len(), 1);

        let records = recorder.records();
        assert_eq!(records.len(), 1);
        assert!(!records[0].ok, "the record must show the failure");
    }

    // --- tenant isolation ----------------------------------------------------

    #[test]
    fn vault_holds_its_tenant_for_lifetime() {
        let opened = Vault::open(
            VaultConfig::new(backend_with(Box::new(FixedSource("x"))), "tenant-a")
                .route(opaque_route("api.github.com")),
        )
        .unwrap();
        assert_eq!(opened.into_vault().tenant_label(), "tenant-a");
    }

    /// Two vaults for two tenants share nothing. Isolation is by instance, so B's vault simply
    /// has no binding for A's destination.
    #[test]
    fn cross_tenant_no_bleed() {
        let a = Vault::open(
            VaultConfig::new(backend_with(Box::new(FixedSource("a-secret"))), "tenant-a")
                .route(opaque_route("api.github.com")),
        )
        .unwrap()
        .into_vault();
        let b = Vault::open(
            VaultConfig::new(backend_with(Box::new(FixedSource("b-secret"))), "tenant-b")
                .route(opaque_route("api.stripe.com")),
        )
        .unwrap()
        .into_vault();

        // Each vault answers only for its own destination.
        assert!(
            b.resolve_opaque(&dest("api.github.com", 443, "/"))
                .unwrap()
                .is_none(),
            "tenant B must not hold tenant A's binding"
        );
        assert!(
            a.resolve_opaque(&dest("api.github.com", 443, "/"))
                .unwrap()
                .is_some()
        );
    }

    // --- fail-closed ambiguity ----------------------------------------------

    /// Two matching bindings fail closed rather than the vault guessing which secret to attach.
    #[test]
    fn ambiguous_binding_fails_closed() {
        let vault = Vault::open(
            VaultConfig::new(backend_with(Box::new(FixedSource("x"))), "t")
                .route(opaque_route("*.github.com"))
                .route(opaque_route("api.github.com")),
        )
        .unwrap()
        .into_vault();

        let err = vault
            .resolve_opaque(&dest("api.github.com", 443, "/"))
            .expect_err("two bindings match");
        assert!(matches!(err, CredentialError::Ambiguous(_)));
        assert!(!err.is_soft());
    }

    #[test]
    fn zero_matches_is_none() {
        let vault = Vault::open(
            VaultConfig::new(backend_with(Box::new(FixedSource("x"))), "t")
                .route(opaque_route("api.github.com")),
        )
        .unwrap()
        .into_vault();
        assert!(
            vault
                .resolve_opaque(&dest("other.example.com", 443, "/"))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn response_redactor_preserves_destination_binding_and_outlives_the_vault() {
        let vault = Vault::open(
            VaultConfig::new(backend_with(Box::new(FixedSource("private-value"))), "t")
                .route(opaque_route("api.example.com:443/v1/chat")),
        )
        .unwrap()
        .into_vault();

        for destination in [
            dest("other.example.com", 443, "/v1/chat"),
            dest("api.example.com", 80, "/v1/chat"),
            dest("api.example.com", 443, "/v1/chatbot"),
        ] {
            assert!(vault.response_redactor(destination).is_none());
        }
        let mut redactor = vault
            .response_redactor(dest("API.EXAMPLE.COM", 443, "/v1/chat/completions"))
            .unwrap();
        drop(vault);
        assert_eq!(
            redactor.redact_header("private-value").unwrap(),
            "[REDACTED]"
        );
        assert!(redactor.push(b"private-").is_empty());
        let mut redacted = redactor.push(b"value");
        redacted.extend(redactor.finish());
        assert_eq!(redacted, b"[REDACTED]");
    }

    #[test]
    fn an_ambiguous_response_has_no_streaming_redactor() {
        let vault = Vault::open(
            VaultConfig::new(backend_with(Box::new(FixedSource("private-value"))), "t")
                .route(opaque_route("*.example.com"))
                .route(opaque_route("api.example.com")),
        )
        .unwrap()
        .into_vault();
        assert!(
            vault
                .response_redactor(dest("api.example.com", 443, "/"))
                .is_none()
        );
    }

    /// A `{:?}` of the whole vault must not print a resolved secret.
    #[test]
    fn vault_debug_never_prints_a_secret() {
        let vault = Vault::open(
            VaultConfig::new(
                backend_with(Box::new(FixedSource("super-secret-value"))),
                "t",
            )
            .route(opaque_route("api.github.com")),
        )
        .unwrap()
        .into_vault();

        let rendered = format!("{vault:?}");
        assert!(
            !rendered.contains("super-secret-value"),
            "secret leaked through the vault's Debug: {rendered}"
        );
        assert!(rendered.contains("[REDACTED]"), "got {rendered}");
    }

    // --- the audit recorder --------------------------------------------------

    use std::sync::{Arc, Mutex};

    /// An emitter that retains every record, so a test can assert one-record-per-resolve.
    #[derive(Debug, Clone)]
    struct Recorder(Arc<Mutex<Vec<crate::audit::CredentialAcquire>>>);

    impl Recorder {
        fn new() -> Self {
            Self(Arc::new(Mutex::new(Vec::new())))
        }
        fn records(&self) -> Vec<crate::audit::CredentialAcquire> {
            self.0
                .lock()
                .expect("the recorder mutex is not poisoned")
                .clone()
        }
    }

    impl crate::Emitter for Recorder {
        fn emit(&self, record: crate::audit::CredentialAcquire) {
            self.0
                .lock()
                .expect("the recorder mutex is not poisoned")
                .push(record);
        }
    }

    // --- credsd token routes -------------------------------------------------

    fn credsd_answering_once(name: &str, response: String) -> PathBuf {
        credsd_answering(name, [response])
    }

    fn credsd_answering<const N: usize>(name: &str, responses: [String; N]) -> PathBuf {
        credsd_answering_with(name, responses, |_| {})
    }

    /// A fake daemon returning successive acquisitions at a socket unique to this test.
    fn credsd_answering_with<const N: usize>(
        name: &str,
        responses: [String; N],
        mut before_reply: impl FnMut(usize) + Send + 'static,
    ) -> PathBuf {
        use std::io::{BufRead, Write};
        let path =
            std::env::temp_dir().join(format!("credsd-vault-{name}-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind the socket");
        std::thread::spawn(move || {
            for (index, response) in responses.into_iter().enumerate() {
                let (mut stream, _) = listener.accept().expect("accept one connection");
                let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
                let mut request = Vec::new();
                let _ = reader.read_until(b'\n', &mut request);
                before_reply(index);
                stream.write_all(response.as_bytes()).unwrap();
            }
        });
        path
    }

    /// An `access_token` reply, with `expires_at` as written (a JSON string or `null`).
    fn token_reply(expires_at: &str) -> String {
        format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"credential\":\"gh\",\"material\":{{\"type\":\"access_token\",\"token\":\"ghp_vault_example\",\"token_type\":\"Bearer\"}},\"expires_at\":{expires_at}}}}}\n"
        )
    }

    /// [`token_reply`] carrying `token` in place of its own.
    fn token_reply_of(expires_at: &str, token: &str) -> String {
        let reply = token_reply(expires_at);
        let (head, rest) = reply.split_once(r#""token":""#).unwrap();
        let (_, tail) = rest.split_once('"').unwrap();
        format!(r#"{head}"token":"{token}"{tail}"#)
    }

    /// An opaque `credsd://` route on `host`, attached as a bearer token.
    fn credsd_token_route(host: &str) -> RouteSpec {
        RouteSpec::opaque(
            DestinationPattern::parse(host).unwrap(),
            Locator::parse_uri("credsd://github").unwrap(),
            InjectMode::header("Bearer {}", None).unwrap(),
        )
    }

    fn token_request(headers: &[(String, String)]) -> Outbound<'_> {
        Outbound {
            destination: dest("first.example.com", 443, "/"),
            method: "GET",
            url: "https://first.example.com/",
            query: "",
            headers,
            body: &[],
        }
    }

    #[test]
    fn stripping_preserves_the_response_check_for_an_overlapping_fixed_secret() {
        let host = "first.example.com";
        let vault = Vault::open(
            VaultConfig::new(backend_with(Box::new(FixedSource("fixed-token"))), "t")
                .route(opaque_route(host))
                .route(RouteSpec::strip_phantom(
                    DestinationPattern::parse(host).unwrap(),
                    header_mode(),
                )),
        )
        .unwrap()
        .into_vault();
        let (attachment, redactor) = vault
            .attach_with_redactor(token_request(&[]))
            .unwrap()
            .unwrap();
        assert!(attachment.set_headers().next().is_none());
        assert_eq!(
            redactor.unwrap().redact_header("fixed-token").as_deref(),
            Some("[REDACTED]")
        );
    }

    /// The `Authorization` value a `basic_auth` credsd token route sends for a rotating
    /// `fake-user:fake-pass-0123` token, and the scrubber paired with that request.
    fn basic_auth_token_exchange(name: &str) -> (String, ResponseRedactor) {
        use base64::Engine;
        let host = "first.example.com";
        let socket = credsd_answering_once(
            name,
            token_reply(r#""2099-01-01T00:00:00Z""#)
                .replace("ghp_vault_example", "fake-user:fake-pass-0123"),
        );
        let opened = Vault::open(
            VaultConfig::new(Backend::local(), "t")
                .credsd_socket(socket.clone())
                .route(RouteSpec::opaque(
                    DestinationPattern::parse(host).unwrap(),
                    Locator::parse_uri("credsd://github").unwrap(),
                    InjectMode::basic_auth(),
                )),
        )
        .unwrap();
        let placeholder = base64::engine::general_purpose::STANDARD
            .encode(format!("fake-user:{}", opened.phantoms()[0].token()));
        let vault = opened.into_vault();
        // Panics unless the route holds a rotating token rather than a fixed secret.
        let _ = rotating_token(&vault, host);
        let headers = [("authorization".into(), format!("Basic {placeholder}"))];
        let (attachment, redactor) = vault
            .attach_with_redactor(token_request(&headers))
            .unwrap()
            .unwrap();
        let _ = std::fs::remove_file(&socket);
        let sent = attachment
            .set_headers()
            .next()
            .unwrap()
            .1
            .as_str()
            .to_owned();
        (sent, redactor.unwrap())
    }

    /// What `redactor` leaves of `echo` in a response header and in a body split inside the echo.
    fn scrubbed_echo(mut redactor: ResponseRedactor, echo: &str) -> [String; 2] {
        let text = format!("echo {echo} end");
        let header = redactor
            .redact_header(&text)
            .unwrap_or_else(|| text.clone());
        let (first, second) = text.as_bytes().split_at("echo ".len() + echo.len() / 2);
        let mut body = redactor.push(first);
        body.extend(redactor.push(second));
        body.extend(redactor.finish());
        [String::from_utf8(body).unwrap(), header]
    }

    #[test]
    fn a_basic_auth_token_route_redacts_an_echoed_pair() {
        let (_, redactor) = basic_auth_token_exchange("basic-pair");
        assert_eq!(
            scrubbed_echo(redactor, "fake-user:fake-pass-0123"),
            ["echo [REDACTED] end"; 2]
        );
    }

    #[test]
    fn a_basic_auth_token_route_redacts_an_echoed_password() {
        let (_, redactor) = basic_auth_token_exchange("basic-password");
        assert_eq!(
            scrubbed_echo(redactor, "fake-pass-0123"),
            ["echo [REDACTED] end"; 2]
        );
    }

    /// The echoed value is the `Authorization` header exactly as `attach_secret` sent it.
    #[test]
    fn a_basic_auth_token_route_redacts_an_echoed_base64_value() {
        let (sent, redactor) = basic_auth_token_exchange("basic-base64");
        assert!(sent.starts_with("Basic "), "a Basic header is sent");
        assert_eq!(
            scrubbed_echo(redactor, &sent),
            ["echo Basic [REDACTED] end"; 2]
        );
    }

    /// A JSON-RPC error reply carrying the credsd domain `code`.
    fn error_reply(code: &str) -> String {
        format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{{\"code\":-32000,\"message\":\"sensitive\",\"data\":{{\"code\":\"{code}\"}}}}}}\n"
        )
    }

    /// The token-route binding a vault holds for `host`.
    fn rotating_token(vault: &Vault, host: &str) -> Arc<RotatingToken> {
        match &vault
            .resolve_opaque(&dest(host, 443, "/"))
            .unwrap()
            .unwrap()
            .secret
        {
            BoundSecret::Rotating(token) => Arc::clone(token),
            BoundSecret::Fixed(_) => panic!("an expiring token rotates"),
        }
    }

    fn attached(vault: &Vault, request: Outbound<'_>) -> String {
        let (attachment, _) = vault.attach_with_redactor(request).unwrap().unwrap();
        attachment
            .set_headers()
            .next()
            .unwrap()
            .1
            .as_str()
            .to_owned()
    }

    /// Scrub `body` with `redactor` in one chunk.
    fn scrubbed(mut redactor: ResponseRedactor, body: &[u8]) -> Vec<u8> {
        let mut output = redactor.push(body);
        output.extend(redactor.finish());
        output
    }

    /// A vault holding one token route on `first.example.com` whose first token expires at 100s
    /// and whose second never does, with the request that presents the placeholder.
    fn rotating_vault(name: &str, check: PhantomCheck) -> (Vault, String) {
        let second = token_reply_of(r#""2099-01-01T00:00:00Z""#, "second-token");
        let first = token_reply_of(r#""1970-01-01T00:01:40Z""#, "first-token");
        let socket = credsd_answering(name, [first, second]);
        let opened = Vault::open(
            VaultConfig::new(Backend::local(), "t")
                .credsd_socket(socket)
                .route(credsd_token_route("first.example.com").phantom_check(check)),
        )
        .unwrap();
        let phantom = opened.phantoms()[0].token().to_owned();
        (opened.into_vault(), phantom)
    }

    /// Move past the first token's refresh deadline and let the vault read the second.
    fn rotate(vault: &Vault, clock: &crate::rotating::tests::ManualClock, request: Outbound<'_>) {
        clock.set(85);
        assert_eq!(attached(vault, request), "Bearer first-token");
        rotating_token(vault, "first.example.com").wait_settled();
        assert_eq!(attached(vault, request), "Bearer second-token");
    }

    #[test]
    fn a_replaced_token_is_redacted_until_it_expires_and_a_grace_passes() {
        let clock = crate::rotating::tests::ManualClock::install();
        let (vault, phantom) = rotating_vault("rotate-retired", PhantomCheck::Strict);
        let headers = [("authorization".into(), format!("Bearer {phantom}"))];
        let request = token_request(&headers);
        rotate(&vault, &clock, request);

        // The first token is still valid at its issuer until 100s, so a later response hides it.
        let (_, redactor) = vault.attach_with_redactor(request).unwrap().unwrap();
        let body = b"old first-token new second-token";
        assert_eq!(
            scrubbed(redactor.unwrap(), body),
            b"old [REDACTED] new [REDACTED]"
        );
        let scrub = |vault: &Vault| {
            vault
                .redact_leaks(Inbound {
                    destination: dest("first.example.com", 443, "/"),
                    headers: &[],
                    body,
                })
                .and_then(|found| found.body().map(<[u8]>::to_vec))
        };
        assert_eq!(scrub(&vault).unwrap(), b"old [REDACTED] new [REDACTED]");

        // Kept for 30 seconds past its expiry at 100s, then forgotten.
        clock.set(129);
        assert_eq!(scrub(&vault).unwrap(), b"old [REDACTED] new [REDACTED]");
        clock.set(130);
        assert_eq!(scrub(&vault).unwrap(), b"old first-token new [REDACTED]");
    }

    #[test]
    fn a_response_that_started_before_a_rotation_hides_the_next_token() {
        let clock = crate::rotating::tests::ManualClock::install();
        let (vault, phantom) = rotating_vault("rotate-streaming", PhantomCheck::Strict);
        let headers = [("authorization".into(), format!("Bearer {phantom}"))];
        let request = token_request(&headers);
        let (_, redactor) = vault.attach_with_redactor(request).unwrap().unwrap();
        let mut redactor = redactor.unwrap();
        let mut body = redactor.push(b"first first-token, then ");
        rotate(&vault, &clock, request);
        body.extend(redactor.push(b"second-"));
        body.extend(redactor.push(b"token"));
        body.extend(redactor.finish());
        assert_eq!(body, b"first [REDACTED], then [REDACTED]");
    }

    /// A token read while a response streams is found when it starts in bytes the scrubber still
    /// holds and ends in a later chunk.
    #[test]
    fn a_token_read_mid_response_is_hidden_across_the_held_bytes() {
        let clock = crate::rotating::tests::ManualClock::install();
        let third = "third-token-that-is-much-longer";
        let socket = credsd_answering(
            "rotate-split",
            [
                token_reply_of(r#""1970-01-01T00:01:40Z""#, "first-token"),
                token_reply_of(r#""1970-01-01T00:03:20Z""#, "second-token"),
                token_reply_of(r#""2099-01-01T00:00:00Z""#, third),
            ],
        );
        let vault = Vault::open(
            VaultConfig::new(Backend::local(), "t")
                .credsd_socket(socket)
                .route(credsd_token_route("first.example.com")),
        )
        .unwrap();
        let phantom = vault.phantoms()[0].token().to_owned();
        let vault = vault.into_vault();
        let headers = [("authorization".into(), format!("Bearer {phantom}"))];
        let request = token_request(&headers);
        rotate(&vault, &clock, request);
        // The scrubber looks for the second and first tokens and holds eleven bytes, so the first
        // ten bytes of the third token are all still held when Box reads it.
        let (_, redactor) = vault.attach_with_redactor(request).unwrap().unwrap();
        let mut redactor = redactor.unwrap();
        let mut body = redactor.push(format!("{}{}", "x".repeat(40), &third[..10]).as_bytes());
        clock.set(180);
        assert_eq!(attached(&vault, request), "Bearer second-token");
        rotating_token(&vault, "first.example.com").wait_settled();
        assert_eq!(attached(&vault, request), format!("Bearer {third}"));
        body.extend(redactor.push(&third.as_bytes()[10..]));
        body.extend(redactor.finish());
        assert_eq!(
            String::from_utf8(body).unwrap(),
            format!("{}[REDACTED]", "x".repeat(40))
        );
    }

    /// A replaced token stays redacted until both clocks pass its grace, so a wall-clock step
    /// forward alone does not stop redacting it.
    #[test]
    fn a_wall_clock_step_does_not_stop_redacting_a_replaced_token_early() {
        let clock = crate::rotating::tests::ManualClock::install();
        let (vault, phantom) = rotating_vault("rotate-wallstep", PhantomCheck::Strict);
        let headers = [("authorization".into(), format!("Bearer {phantom}"))];
        let request = token_request(&headers);
        rotate(&vault, &clock, request);
        // 86 s of real time have passed, so the first token is valid until 100 s; the wall clock
        // alone steps to 200 s.
        clock.set_split(86, 200);
        let found = vault
            .redact_leaks(Inbound {
                destination: dest("first.example.com", 443, "/"),
                headers: &[],
                body: b"old first-token",
            })
            .and_then(|found| found.body().map(<[u8]>::to_vec));
        assert_eq!(found.as_deref(), Some(&b"old [REDACTED]"[..]));
    }

    /// A response that stays open stops scanning for a token once it is past its grace and Box
    /// has read again, and the bytes held at that read come out in order.
    #[test]
    fn a_response_open_across_reads_stops_scanning_for_a_token_past_its_grace() {
        let clock = crate::rotating::tests::ManualClock::install();
        let socket = credsd_answering(
            "rotate-forget",
            [
                token_reply_of(r#""1970-01-01T00:01:40Z""#, "first-token"),
                token_reply_of(r#""1970-01-01T00:05:00Z""#, "second-token"),
                token_reply_of(r#""2099-01-01T00:00:00Z""#, "third-token"),
            ],
        );
        let vault = Vault::open(
            VaultConfig::new(Backend::local(), "t")
                .credsd_socket(socket)
                .route(credsd_token_route("first.example.com")),
        )
        .unwrap();
        let phantom = vault.phantoms()[0].token().to_owned();
        let vault = vault.into_vault();
        let headers = [("authorization".into(), format!("Bearer {phantom}"))];
        let request = token_request(&headers);
        rotate(&vault, &clock, request);
        // The scrubber looks for the second and first tokens. It holds the last eleven bytes,
        // which end on `first-to`, the start of the first token.
        let (_, redactor) = vault.attach_with_redactor(request).unwrap().unwrap();
        let mut redactor = redactor.unwrap();
        let mut body = redactor.push(b"a first-token b second-token c first-toward-and-on");
        // Past the first token's grace and the second token's refresh deadline, Box reads the third.
        clock.set(260);
        assert_eq!(attached(&vault, request), "Bearer second-token");
        rotating_token(&vault, "first.example.com").wait_settled();
        assert_eq!(attached(&vault, request), "Bearer third-token");
        body.extend(redactor.push(b" d third-token e second-token f first-token g"));
        body.extend(redactor.finish());
        assert_eq!(
            String::from_utf8(body).unwrap(),
            "a [REDACTED] b [REDACTED] c first-toward-and-on d [REDACTED] e [REDACTED] f first-token g"
        );
    }

    /// A `query_param` token route hides each encoded spelling of the held token and of a
    /// replaced one, in a response that streams across the read, in a whole body, and in a header.
    #[test]
    fn a_rotating_query_param_token_is_redacted_in_each_encoded_spelling() {
        let clock = crate::rotating::tests::ManualClock::install();
        let socket = credsd_answering(
            "rotate-query",
            [
                token_reply_of(r#""1970-01-01T00:01:40Z""#, "b a b"),
                token_reply_of(r#""2099-01-01T00:00:00Z""#, "c/d e"),
            ],
        );
        let vault = Vault::open(
            VaultConfig::new(Backend::local(), "t")
                .credsd_socket(socket)
                .route(RouteSpec::opaque(
                    DestinationPattern::parse("first.example.com").unwrap(),
                    Locator::parse_uri("credsd://github").unwrap(),
                    InjectMode::query_param("api_key").unwrap(),
                )),
        )
        .unwrap()
        .into_vault();
        let token = rotating_token(&vault, "first.example.com");
        let destination = dest("first.example.com", 443, "/");
        // `b+a+b`, the literal and `b%20a%20b` each start on the last byte of the one before.
        let before = "x b+a+b a b%20a%20b y ";
        // The second token with lowercase hex, encoded twice and with `+` for its space, then
        // the first token encoded twice.
        let after = "c%2fd%20e c%252fd%2520e c%2Fd+e b%2520a%2520b z";
        let expected = "x [REDACTED] y [REDACTED] [REDACTED] [REDACTED] [REDACTED] z";

        let mut streamed = vault.response_redactor(destination).unwrap();
        let mut body = streamed.push(before.as_bytes());
        clock.set(85);
        assert_eq!(token.acquire().unwrap().as_str(), "b a b");
        token.wait_settled();
        assert_eq!(token.acquire().unwrap().as_str(), "c/d e");
        body.extend(streamed.push(after.as_bytes()));
        body.extend(streamed.finish());
        assert_eq!(String::from_utf8(body).unwrap(), expected);

        let whole = format!("{before}{after}");
        let headers = [("x-request-url".to_owned(), whole.clone())];
        let found = vault
            .redact_leaks(Inbound {
                destination,
                headers: &headers,
                body: whole.as_bytes(),
            })
            .unwrap();
        assert_eq!(
            std::str::from_utf8(found.body().unwrap()).unwrap(),
            expected
        );
        assert_eq!(
            found.set_headers().collect::<Vec<_>>(),
            [("x-request-url", expected)]
        );
        for split in 0..=whole.len() {
            let mut redactor = vault.response_redactor(destination).unwrap();
            let mut body = redactor.push(&whole.as_bytes()[..split]);
            body.extend(redactor.push(&whole.as_bytes()[split..]));
            body.extend(redactor.finish());
            assert_eq!(String::from_utf8(body).unwrap(), expected, "split {split}");
        }
    }

    /// A token replaced faster than its earlier tokens pass their grace keeps every one of them
    /// redacted, and warns once that it holds more than four.
    #[test]
    fn more_than_four_replaced_tokens_are_all_redacted_and_warned_about_once() {
        let clock = crate::rotating::tests::ManualClock::install();
        let tenant = "kept-tokens";
        let reply =
            |expires_at: &str, value: &str| token_reply_of(&format!("\"{expires_at}\""), value);
        let socket = credsd_answering(
            "rotate-many",
            [
                reply("1970-01-01T00:01:40Z", "token-0"),
                reply("1970-01-01T00:01:45Z", "token-1"),
                reply("1970-01-01T00:01:50Z", "token-2"),
                reply("1970-01-01T00:01:55Z", "token-3"),
                reply("1970-01-01T00:02:00Z", "token-4"),
                reply("1970-01-01T00:02:05Z", "token-5"),
                reply("2099-01-01T00:00:00Z", "token-6"),
            ],
        );
        let vault = Vault::open(
            VaultConfig::new(Backend::local(), tenant)
                .credsd_socket(socket)
                .route(credsd_token_route("first.example.com")),
        )
        .unwrap()
        .into_vault();
        let token = rotating_token(&vault, "first.example.com");
        let warnings = || -> Vec<String> {
            CAPTURED_OPERATOR_WARNINGS
                .lock()
                .unwrap()
                .iter()
                .filter(|(from, _)| from == tenant)
                .map(|(_, message)| message.clone())
                .collect()
        };
        // Each read falls past the held token's refresh deadline and before its expiry.
        for (index, at) in [80, 100, 108, 114, 119, 124].into_iter().enumerate() {
            clock.set(at);
            assert_eq!(token.acquire().unwrap().as_str(), format!("token-{index}"));
            token.wait_settled();
            // The fifth replaced token is the first past four kept.
            assert_eq!(
                warnings().len(),
                usize::from(index >= 4),
                "after read {index}"
            );
        }
        assert_eq!(token.acquire().unwrap().as_str(), "token-6");
        assert_eq!(
            warnings(),
            [
                "Box holds more than 4 earlier tokens of credsd credential \"github\", each until \
              30s past its expiry; it scans responses on the credential's routes for every one \
              of them. This happens when the daemon gives tokens that live under about 10 \
              seconds; have it give tokens that live longer"
            ]
        );
        let body = "token-0 token-1 token-2 token-3 token-4 token-5 token-6";
        let found = vault
            .redact_leaks(Inbound {
                destination: dest("first.example.com", 443, "/"),
                headers: &[],
                body: body.as_bytes(),
            })
            .unwrap();
        assert_eq!(
            std::str::from_utf8(found.body().unwrap()).unwrap(),
            ["[REDACTED]"; 7].join(" ")
        );
    }

    /// A token that expired with no read since is scanned for until its grace ends, and not after.
    #[test]
    fn a_held_token_past_its_grace_with_no_read_is_no_longer_scanned_for() {
        let clock = crate::rotating::tests::ManualClock::install();
        let (vault, _) = rotating_vault("rotate-unread", PhantomCheck::Optional);
        let destination = dest("first.example.com", 443, "/");
        // One second before the grace ends on both clocks, then on either clock alone.
        for (monotonic, wall) in [(129, 129), (129, 4000), (4000, 129)] {
            clock.set_split(monotonic, wall);
            let held = vault.response_redactor(destination).unwrap();
            assert_eq!(
                scrubbed(held, b"first-token"),
                b"[REDACTED]",
                "{monotonic} {wall}"
            );
        }
        clock.set(130);
        let held = vault.response_redactor(destination).unwrap();
        assert_eq!(scrubbed(held, b"first-token"), b"first-token");
    }

    /// A token read after the last chunk of a response is still found in the bytes the scrubber
    /// holds when the response ends.
    #[test]
    fn a_token_read_before_a_response_ends_is_hidden_in_the_held_bytes() {
        let clock = crate::rotating::tests::ManualClock::install();
        let socket = credsd_answering(
            "rotate-finish",
            [
                token_reply_of(r#""1970-01-01T00:01:40Z""#, "first-token-that-is-longer"),
                token_reply_of(r#""2099-01-01T00:00:00Z""#, "tok-2"),
            ],
        );
        let vault = Vault::open(
            VaultConfig::new(Backend::local(), "t")
                .credsd_socket(socket)
                .route(credsd_token_route("first.example.com")),
        )
        .unwrap();
        let phantom = vault.phantoms()[0].token().to_owned();
        let vault = vault.into_vault();
        let headers = [("authorization".into(), format!("Bearer {phantom}"))];
        let request = token_request(&headers);
        let (_, redactor) = vault.attach_with_redactor(request).unwrap().unwrap();
        let mut redactor = redactor.unwrap();
        // Shorter than the first token, so the scrubber holds every byte.
        let mut body = redactor.push(b"now tok-2 end");
        assert!(body.is_empty());
        clock.set(85);
        assert_eq!(
            attached(&vault, request),
            "Bearer first-token-that-is-longer"
        );
        rotating_token(&vault, "first.example.com").wait_settled();
        assert_eq!(attached(&vault, request), "Bearer tok-2");
        body.extend(redactor.finish());
        assert_eq!(body, b"now [REDACTED] end");
    }

    /// A response open across a read holds back one tail for all its tokens, as long as the
    /// longest of them less one byte.
    #[test]
    fn a_response_open_across_a_read_holds_back_one_tail_for_all_its_tokens() {
        let clock = crate::rotating::tests::ManualClock::install();
        let (vault, phantom) = rotating_vault("rotate-tails", PhantomCheck::Strict);
        let headers = [("authorization".into(), format!("Bearer {phantom}"))];
        let request = token_request(&headers);
        let (_, redactor) = vault.attach_with_redactor(request).unwrap().unwrap();
        let mut redactor = redactor.unwrap();
        let chunk = [b'x'; 100];
        let (first_tail, second_tail) = ("first-token".len() - 1, "second-token".len() - 1);
        assert_eq!(redactor.push(&chunk), vec![b'x'; 100 - first_tail]);
        rotate(&vault, &clock, request);
        // The tail grows to the second token's, by one byte, and is held once.
        assert_eq!(
            redactor.push(&chunk),
            vec![b'x'; 100 + first_tail - second_tail]
        );
        assert_eq!(redactor.push(&chunk), chunk);
        assert_eq!(redactor.finish(), vec![b'x'; second_tail]);
    }

    /// A token that expired and could not be read again is still scanned for until its grace ends.
    #[test]
    fn a_token_whose_next_read_failed_is_still_redacted_within_its_grace() {
        let clock = crate::rotating::tests::ManualClock::install();
        let socket = credsd_answering(
            "rotate-failed",
            [token_reply_of(r#""1970-01-01T00:01:40Z""#, "first-token")],
        );
        let vault = Vault::open(
            VaultConfig::new(Backend::local(), "t")
                .credsd_socket(socket)
                .route(credsd_token_route("first.example.com")),
        )
        .unwrap();
        let phantom = vault.phantoms()[0].token().to_owned();
        let vault = vault.into_vault();
        let headers = [("authorization".into(), format!("Bearer {phantom}"))];
        let request = token_request(&headers);
        // The daemon answers no second read, so the expired token is refused and set aside.
        clock.set(100);
        assert!(vault.attach_with_redactor(request).is_err());
        rotating_token(&vault, "first.example.com").wait_settled();
        let held = vault.response_redactor(request.destination).unwrap();
        assert_eq!(scrubbed(held, b"old first-token"), b"old [REDACTED]");
    }

    /// A read that returns the token Box already holds still stops the scan for a token past its
    /// grace, and the bytes held at that read come out in order.
    #[test]
    fn a_read_of_the_same_token_stops_the_scan_for_a_token_past_its_grace() {
        let clock = crate::rotating::tests::ManualClock::install();
        let socket = credsd_answering(
            "rotate-same",
            [
                token_reply_of(r#""1970-01-01T00:01:40Z""#, "first-token"),
                token_reply_of(r#""1970-01-01T00:05:00Z""#, "second-token"),
                token_reply_of(r#""2099-01-01T00:00:00Z""#, "second-token"),
            ],
        );
        let vault = Vault::open(
            VaultConfig::new(Backend::local(), "t")
                .credsd_socket(socket)
                .route(credsd_token_route("first.example.com")),
        )
        .unwrap();
        let phantom = vault.phantoms()[0].token().to_owned();
        let vault = vault.into_vault();
        let headers = [("authorization".into(), format!("Bearer {phantom}"))];
        let request = token_request(&headers);
        rotate(&vault, &clock, request);
        // The scrubber looks for the second and first tokens, and holds a start of the first.
        let (_, redactor) = vault.attach_with_redactor(request).unwrap().unwrap();
        let mut redactor = redactor.unwrap();
        let mut body = redactor.push(b"a first-token b first-toward-and-on");
        clock.set(260);
        assert_eq!(attached(&vault, request), "Bearer second-token");
        rotating_token(&vault, "first.example.com").wait_settled();
        body.extend(redactor.push(b" c first-token d second-token"));
        body.extend(redactor.finish());
        assert_eq!(
            String::from_utf8(body).unwrap(),
            "a [REDACTED] b first-toward-and-on c first-token d [REDACTED]"
        );
    }

    /// A header of a response is masked for a token read after its request, before any body
    /// chunk has passed through the scrubber.
    #[test]
    fn a_header_is_masked_for_a_token_read_after_the_request() {
        let clock = crate::rotating::tests::ManualClock::install();
        let (vault, phantom) = rotating_vault("rotate-header", PhantomCheck::Strict);
        let headers = [("authorization".into(), format!("Bearer {phantom}"))];
        let request = token_request(&headers);
        let (_, redactor) = vault.attach_with_redactor(request).unwrap().unwrap();
        let redactor = redactor.unwrap();
        let value = "was first-token, is second-token";
        assert_eq!(
            redactor.redact_header(value).as_deref(),
            Some("was [REDACTED], is second-token")
        );
        rotate(&vault, &clock, request);
        assert_eq!(
            redactor.redact_header(value).as_deref(),
            Some("was [REDACTED], is [REDACTED]")
        );
    }

    /// A response that is open when a token passes its grace keeps scanning for it until Box
    /// next reads the token.
    #[test]
    fn a_response_keeps_scanning_for_a_token_past_its_grace_until_the_next_read() {
        let clock = crate::rotating::tests::ManualClock::install();
        let (vault, phantom) = rotating_vault("rotate-unfollowed", PhantomCheck::Strict);
        let headers = [("authorization".into(), format!("Bearer {phantom}"))];
        let request = token_request(&headers);
        rotate(&vault, &clock, request);
        // The scrubber looks for the second and first tokens, and the second never expires.
        let (_, redactor) = vault.attach_with_redactor(request).unwrap().unwrap();
        clock.set(131);
        assert_eq!(
            scrubbed(redactor.unwrap(), b"old first-token new second-token"),
            b"old [REDACTED] new [REDACTED]"
        );
    }

    /// A token the daemon issues a second time while Box still keeps its first copy is replaced
    /// in a response that is open across the reads, which still holds back one tail.
    #[test]
    fn a_token_issued_again_is_replaced_in_an_open_response() {
        let clock = crate::rotating::tests::ManualClock::install();
        let socket = credsd_answering(
            "rotate-again",
            [
                token_reply_of(r#""1970-01-01T00:01:40Z""#, "first-token"),
                token_reply_of(r#""1970-01-01T00:03:20Z""#, "second-token"),
                token_reply_of(r#""1970-01-01T00:03:05Z""#, "third-token"),
                token_reply_of(r#""2099-01-01T00:00:00Z""#, "second-token"),
            ],
        );
        let vault = Vault::open(
            VaultConfig::new(Backend::local(), "t")
                .credsd_socket(socket)
                .route(credsd_token_route("first.example.com")),
        )
        .unwrap();
        let phantom = vault.phantoms()[0].token().to_owned();
        let vault = vault.into_vault();
        let headers = [("authorization".into(), format!("Bearer {phantom}"))];
        let request = token_request(&headers);
        let token = rotating_token(&vault, "first.example.com");
        let (_, redactor) = vault.attach_with_redactor(request).unwrap().unwrap();
        let mut redactor = redactor.unwrap();
        // Three reads with no chunk between them: the second token, the third, the second again.
        for (at, held) in [
            (85, "first-token"),
            (180, "second-token"),
            (184, "third-token"),
        ] {
            clock.set(at);
            assert_eq!(attached(&vault, request), format!("Bearer {held}"));
            token.wait_settled();
        }
        assert_eq!(attached(&vault, request), "Bearer second-token");
        let tail = "second-token".len() - 1;
        assert_eq!(redactor.push(&[b'x'; 100]), vec![b'x'; 100 - tail]);
        let mut rest = redactor.push(b" second-token third-token first-token");
        rest.extend(redactor.finish());
        assert_eq!(
            String::from_utf8(rest).unwrap(),
            format!("{} [REDACTED] [REDACTED] [REDACTED]", "x".repeat(tail))
        );
    }

    #[test]
    fn an_optional_token_is_redacted_from_a_response_to_a_request_without_it() {
        let clock = crate::rotating::tests::ManualClock::install();
        let (vault, phantom) = rotating_vault("rotate-optional", PhantomCheck::Optional);
        let headers = [("authorization".into(), format!("Bearer {phantom}"))];
        let request = token_request(&headers);
        let without = Outbound {
            headers: &[],
            ..request
        };
        let (attachment, redactor) = vault.attach_with_redactor(without).unwrap().unwrap();
        assert_eq!(attachment.set_headers().count(), 0, "nothing is attached");
        assert_eq!(
            scrubbed(redactor.unwrap(), b"echo first-token"),
            b"echo [REDACTED]"
        );
        // After a rotation it covers both tokens, still without reading one for this request.
        rotate(&vault, &clock, request);
        let (_, redactor) = vault.attach_with_redactor(without).unwrap().unwrap();
        assert_eq!(
            scrubbed(redactor.unwrap(), b"first-token second-token"),
            b"[REDACTED] [REDACTED]"
        );
    }

    /// A token route on `pattern` that reads the credsd credential `name`.
    fn credsd_route_on(pattern: &str, name: &str) -> RouteSpec {
        RouteSpec::opaque(
            DestinationPattern::parse(pattern).unwrap(),
            Locator::parse_uri(&format!("credsd://{name}")).unwrap(),
            header_mode(),
        )
    }

    /// Pass `body` through each of `redactors` in turn, as a streamed response is.
    fn scrubbed_by(redactors: Vec<ResponseRedactor>, body: &str) -> String {
        let mut body = body.as_bytes().to_vec();
        for redactor in redactors {
            body = scrubbed(redactor, &body);
        }
        String::from_utf8(body).unwrap()
    }

    /// The body of `text` after the whole-response scan for a response from `destination`.
    fn scanned_body(vault: &Vault, destination: Destination<'_>, text: &str) -> String {
        vault
            .redact_leaks(Inbound {
                destination,
                headers: &[],
                body: text.as_bytes(),
            })
            .and_then(|found| found.body().map(<[u8]>::to_vec))
            .map_or_else(|| text.to_owned(), |body| String::from_utf8(body).unwrap())
    }

    /// A fixed secret and a token route of one host are both scanned for on every path of the
    /// host and port, each route leaves out only its own, and a scrubber built for another path
    /// follows a token read later and keeps the one it replaced.
    #[test]
    fn a_fixed_secret_and_a_kept_token_of_one_host_are_scanned_on_every_path() {
        let clock = crate::rotating::tests::ManualClock::install();
        let host = "first.example.com";
        let second = token_reply_of(r#""2099-01-01T00:00:00Z""#, "second-token");
        let first = token_reply_of(r#""1970-01-01T00:01:40Z""#, "first-token");
        let vault = Vault::open(
            VaultConfig::new(backend_with(Box::new(FixedSource("fixed-token"))), "t")
                .credsd_socket(credsd_answering("host-mixed", [first, second]))
                .route(opaque_route("first.example.com/a/"))
                .route(credsd_route_on("first.example.com/b/", "github")),
        )
        .unwrap()
        .into_vault();
        let text = "fixed-token first-token second-token";

        for port in [443, 80] {
            assert!(vault.scans_host(host, port), "{port}");
            assert_eq!(
                scanned_body(&vault, dest(host, port, "/other"), text),
                "[REDACTED] [REDACTED] second-token",
                "{port}"
            );
        }
        assert!(!vault.scans_host(host, 8443));
        assert_eq!(scanned_body(&vault, dest(host, 8443, "/other"), text), text);

        // Each route's own secret is left to its own scrubber.
        let others = |path: &'static str| vault.other_route_redactors(dest(host, 443, path));
        assert_eq!(others("/other").len(), 2);
        assert_eq!(others("/a/x").len(), 1);
        assert_eq!(others("/b/x").len(), 1);
        assert_eq!(
            scrubbed_by(others("/a/x"), text),
            "fixed-token [REDACTED] second-token"
        );
        assert_eq!(
            scrubbed_by(others("/b/x"), text),
            "[REDACTED] first-token second-token"
        );
        assert!(
            vault
                .other_route_redactors(dest(host, 8443, "/other"))
                .is_empty()
        );

        // Built before the read, used after it.
        let before = others("/other");
        let token = match &vault
            .resolve_opaque(&dest(host, 443, "/b/x"))
            .unwrap()
            .unwrap()
            .secret
        {
            BoundSecret::Rotating(token) => Arc::clone(token),
            BoundSecret::Fixed(_) => panic!("an expiring token rotates"),
        };
        read_next(&token, &clock, 85, "first-token", "second-token");
        let all = "[REDACTED] [REDACTED] [REDACTED]";
        assert_eq!(scrubbed_by(before, text), all);
        assert_eq!(scrubbed_by(others("/other"), text), all);
        assert_eq!(scanned_body(&vault, dest(host, 443, "/other"), text), all);
    }

    /// Two token routes of one host that read different credentials are both scanned for on
    /// every path, and each route leaves out only its own token.
    #[test]
    fn two_token_routes_of_one_host_are_both_scanned_on_every_path() {
        let _clock = crate::rotating::tests::ManualClock::install();
        let host = "first.example.com";
        let expiry = r#""2099-01-01T00:00:00Z""#;
        let vault = Vault::open(
            VaultConfig::new(Backend::local(), "t")
                .credsd_socket(credsd_answering(
                    "host-two-tokens",
                    [
                        token_reply_of(expiry, "token-one"),
                        token_reply_of(expiry, "token-two"),
                    ],
                ))
                .route(credsd_route_on("first.example.com/a/", "one"))
                .route(credsd_route_on("first.example.com/b/", "two")),
        )
        .unwrap()
        .into_vault();
        let text = "token-one token-two";
        let all = "[REDACTED] [REDACTED]";

        assert_eq!(scanned_body(&vault, dest(host, 443, "/other"), text), all);
        let others = |path: &'static str| vault.other_route_redactors(dest(host, 443, path));
        assert_eq!(others("/other").len(), 2);
        assert_eq!(scrubbed_by(others("/other"), text), all);
        assert_eq!(others("/a/x").len(), 1);
        assert_eq!(scrubbed_by(others("/a/x"), text), "token-one [REDACTED]");
        assert_eq!(others("/b/x").len(), 1);
        assert_eq!(scrubbed_by(others("/b/x"), text), "[REDACTED] token-two");
    }

    /// One credsd credential on two routes of one host is scanned for once on another path, and
    /// not again on either route.
    #[test]
    fn a_token_two_routes_of_one_host_share_is_scanned_for_once() {
        let _clock = crate::rotating::tests::ManualClock::install();
        let host = "first.example.com";
        let expiry = r#""2099-01-01T00:00:00Z""#;
        let vault = Vault::open(
            VaultConfig::new(Backend::local(), "t")
                .credsd_socket(credsd_answering(
                    "host-shared-token",
                    [
                        token_reply_of(expiry, "token-one"),
                        token_reply_of(expiry, "token-one"),
                    ],
                ))
                .route(credsd_route_on("first.example.com/a/", "github"))
                .route(credsd_route_on("first.example.com/b/", "github")),
        )
        .unwrap()
        .into_vault();
        let others = |path: &'static str| vault.other_route_redactors(dest(host, 443, path));
        assert_eq!(others("/other").len(), 1);
        assert_eq!(scrubbed_by(others("/other"), "x token-one"), "x [REDACTED]");
        assert!(others("/a/x").is_empty());
        assert!(others("/b/x").is_empty());
    }

    /// A bearer token route whose daemon answers each of `tokens` in turn, as `(expiry, token)`.
    fn bearer_rotating_vault<const N: usize>(name: &str, tokens: [(&str, &str); N]) -> Vault {
        rotating_vault_of(name, tokens, header_mode())
    }

    /// A token route on `first.example.com` under `inject` whose daemon answers each of `tokens`
    /// in turn, as `(expiry, token)`.
    fn rotating_vault_of<const N: usize>(
        name: &str,
        tokens: [(&str, &str); N],
        inject: InjectMode,
    ) -> Vault {
        let replies = tokens.map(|(expires_at, token)| {
            let expires_at = format!("\"{expires_at}\"");
            token_reply_of(&expires_at, token)
        });
        Vault::open(
            VaultConfig::new(Backend::local(), "t")
                .credsd_socket(credsd_answering(name, replies))
                .route(RouteSpec::opaque(
                    DestinationPattern::parse("first.example.com").unwrap(),
                    Locator::parse_uri("credsd://github").unwrap(),
                    inject,
                )),
        )
        .unwrap()
        .into_vault()
    }

    /// Let `token` read at `seconds`, where it still holds `held`, and check that it read `next`.
    fn read_next(
        token: &Arc<RotatingToken>,
        clock: &crate::rotating::tests::ManualClock,
        seconds: u64,
        held: &str,
        next: &str,
    ) {
        clock.set(seconds);
        assert_eq!(token.acquire().unwrap().as_str(), held);
        token.wait_settled();
        assert_eq!(token.acquire().unwrap().as_str(), next);
    }

    /// An earlier token that starts with the held one is replaced whole in a body, in a stream
    /// split anywhere, and in a header, because every token is found in the original bytes.
    #[test]
    fn an_earlier_token_that_starts_with_the_held_one_is_replaced_whole() {
        let clock = crate::rotating::tests::ManualClock::install();
        let vault = bearer_rotating_vault(
            "rotate-prefix",
            [
                ("1970-01-01T00:01:40Z", "tok-a-longer"),
                ("2099-01-01T00:00:00Z", "tok-a"),
            ],
        );
        let token = rotating_token(&vault, "first.example.com");
        read_next(&token, &clock, 85, "tok-a-longer", "tok-a");
        let destination = dest("first.example.com", 443, "/");
        let whole = "x tok-a-longer y tok-a z";
        let expected = "x [REDACTED] y [REDACTED] z";
        let headers = [("x-echoed-text".to_owned(), whole.to_owned())];
        let found = vault
            .redact_leaks(Inbound {
                destination,
                headers: &headers,
                body: whole.as_bytes(),
            })
            .unwrap();
        assert_eq!(
            std::str::from_utf8(found.body().unwrap()).unwrap(),
            expected
        );
        assert_eq!(
            found.set_headers().collect::<Vec<_>>(),
            [("x-echoed-text", expected)]
        );
        for split in 0..=whole.len() {
            let mut redactor = vault.response_redactor(destination).unwrap();
            let mut body = redactor.push(&whole.as_bytes()[..split]);
            body.extend(redactor.push(&whole.as_bytes()[split..]));
            body.extend(redactor.finish());
            assert_eq!(String::from_utf8(body).unwrap(), expected, "split {split}");
        }
    }

    /// A response that opened when Box had no token to look for is scanned for a token read
    /// while it is still arriving.
    #[test]
    fn a_response_opened_with_no_token_to_look_for_follows_a_later_read() {
        let clock = crate::rotating::tests::ManualClock::install();
        let (vault, phantom) = rotating_vault("rotate-late", PhantomCheck::Optional);
        let headers = [("authorization".into(), format!("Bearer {phantom}"))];
        let request = token_request(&headers);
        // The first token is past its grace and no request has asked for another.
        clock.set(130);
        let mut open = vault.response_redactor(request.destination).unwrap();
        let mut body = open.push(b"a first-token b ");
        assert_eq!(body, b"a first-token b ", "nothing is held back");
        assert_eq!(attached(&vault, request), "Bearer second-token");
        body.extend(open.push(b"second-token c"));
        body.extend(open.finish());
        assert_eq!(body, b"a first-token b [REDACTED] c");
    }

    /// A response keeps looking for the token its request carried after that token's grace, and
    /// a response whose request carried none does not.
    #[test]
    fn a_response_keeps_looking_for_the_token_its_request_carried_past_its_grace() {
        let clock = crate::rotating::tests::ManualClock::install();
        let vault = bearer_rotating_vault(
            "rotate-carried",
            [
                ("1970-01-01T00:01:40Z", "first-token"),
                ("1970-01-01T00:05:00Z", "second-token"),
                ("2099-01-01T00:00:00Z", "third-token"),
            ],
        );
        let token = rotating_token(&vault, "first.example.com");
        let first = token.acquire().unwrap();
        let mut carried = ResponseRedactor::rotating(&token, &header_mode(), Some(&first));
        let mut without = vault
            .response_redactor(dest("first.example.com", 443, "/"))
            .unwrap();
        let mut bodies = [carried.push(b"a "), without.push(b"a ")];
        read_next(&token, &clock, 85, "first-token", "second-token");
        // Past the first token's grace, Box reads the third.
        read_next(&token, &clock, 260, "second-token", "third-token");
        bodies[0].extend(carried.push(b"first-token b third-token"));
        bodies[0].extend(carried.finish());
        bodies[1].extend(without.push(b"first-token b third-token"));
        bodies[1].extend(without.finish());
        assert_eq!(bodies[0], b"a [REDACTED] b [REDACTED]");
        assert_eq!(bodies[1], b"a first-token b [REDACTED]");
    }

    /// The base64 text a `basic_auth` route sends for `pair`.
    fn base64_of(pair: &str) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(pair)
    }

    /// A `basic_auth` response that opened when Box had no token to look for is scanned for
    /// every form of a token read while it is still arriving.
    #[test]
    fn a_basic_auth_response_opened_with_no_token_to_look_for_follows_a_later_read() {
        let clock = crate::rotating::tests::ManualClock::install();
        let (first, second) = ("fake-user:first-pass-0123", "fake-user:second-pass-0123");
        let vault = rotating_vault_of(
            "rotate-late-basic",
            [
                ("1970-01-01T00:01:40Z", first),
                ("2099-01-01T00:00:00Z", second),
            ],
            InjectMode::basic_auth(),
        );
        let token = rotating_token(&vault, "first.example.com");
        clock.set(130);
        let mut open = vault
            .response_redactor(dest("first.example.com", 443, "/"))
            .unwrap();
        let mut body = open.push(format!("a {first} b ").as_bytes());
        // The first token has expired, so this request waits for the read of the second.
        assert_eq!(token.acquire().unwrap().as_str(), second);
        token.wait_settled();
        let rest = format!("{second} c {} d second-pass-0123 e", base64_of(second));
        body.extend(open.push(rest.as_bytes()));
        body.extend(open.finish());
        assert_eq!(
            String::from_utf8(body).unwrap(),
            format!("a {first} b [REDACTED] c [REDACTED] d [REDACTED] e")
        );
    }

    /// A new `basic_auth` token that equals the password of a kept one is scanned for in its own
    /// base64 form too.
    #[test]
    fn a_new_basic_auth_token_equal_to_a_kept_tokens_password_is_scanned_in_each_form() {
        let clock = crate::rotating::tests::ManualClock::install();
        let (first, second) = ("fake-user:fake-pass-0123", "fake-pass-0123");
        let vault = rotating_vault_of(
            "rotate-same-form",
            [
                ("1970-01-01T00:01:40Z", first),
                ("2099-01-01T00:00:00Z", second),
            ],
            InjectMode::basic_auth(),
        );
        let token = rotating_token(&vault, "first.example.com");
        let mut open = vault
            .response_redactor(dest("first.example.com", 443, "/"))
            .unwrap();
        let mut body = open.push(b"x ");
        read_next(&token, &clock, 85, first, second);
        body.extend(open.push(format!("{} y", base64_of(second)).as_bytes()));
        body.extend(open.finish());
        assert_eq!(body, b"x [REDACTED] y");
    }

    /// A `basic_auth` response open across reads keeps every form of the token its request
    /// carried, and one whose request carried none stops scanning for a token past its grace
    /// and releases the bytes that token's scrubbers held, in order.
    #[test]
    fn a_basic_auth_response_open_across_reads_keeps_only_the_token_its_request_carried() {
        let clock = crate::rotating::tests::ManualClock::install();
        let (first, second, third) = (
            "fake-user:first-pass-0123",
            "fake-user:second-pass-0123",
            "fake-user:third-pass-0123",
        );
        let vault = rotating_vault_of(
            "rotate-carried-basic",
            [
                ("1970-01-01T00:01:40Z", first),
                ("1970-01-01T00:05:00Z", second),
                ("2099-01-01T00:00:00Z", third),
            ],
            InjectMode::basic_auth(),
        );
        let token = rotating_token(&vault, "first.example.com");
        let sent = token.acquire().unwrap();
        let mut carried =
            ResponseRedactor::rotating(&token, &InjectMode::basic_auth(), Some(&sent));
        let mut without = vault
            .response_redactor(dest("first.example.com", 443, "/"))
            .unwrap();
        // The chunk ends inside the pair and inside the password, so each scrubber holds bytes.
        let opening = b"a first-pass-0123 b fake-user:first-pa";
        let mut bodies = [carried.push(opening), without.push(opening)];
        read_next(&token, &clock, 85, first, second);
        // Past the first token's grace, Box reads the third.
        read_next(&token, &clock, 260, second, third);
        let rest = format!(
            "ss-9 c first-pass-0123 d {} e third-pass-0123 f {first} g",
            base64_of(first)
        );
        bodies[0].extend(carried.push(rest.as_bytes()));
        bodies[0].extend(carried.finish());
        bodies[1].extend(without.push(rest.as_bytes()));
        bodies[1].extend(without.finish());
        assert_eq!(
            String::from_utf8(bodies[0].clone()).unwrap(),
            "a [REDACTED] b fake-user:first-pass-9 c [REDACTED] d [REDACTED] e [REDACTED] f \
             [REDACTED] g"
        );
        assert_eq!(
            String::from_utf8(bodies[1].clone()).unwrap(),
            format!(
                "a first-pass-0123 b fake-user:first-pass-9 c first-pass-0123 d {} e [REDACTED] f \
                 {first} g",
                base64_of(first)
            )
        );
    }

    /// When a `basic_auth` response stops scanning for a token past its grace, the bytes that
    /// token's scrubbers held pass through the scrubbers of a token Box still keeps, so the
    /// body comes out in order.
    #[test]
    fn a_basic_auth_token_past_its_grace_passes_its_held_bytes_on_in_order() {
        let clock = crate::rotating::tests::ManualClock::install();
        let tokens = [
            ("1970-01-01T00:01:40Z", "fake-user:first-pass-0123"),
            ("1970-01-01T00:01:50Z", "fake-user:second-pass-0123"),
            ("1970-01-01T00:02:16Z", "fake-user:third-pass-0123"),
            ("2099-01-01T00:00:00Z", "fake-user:fourth-pass-0123"),
        ];
        let vault = rotating_vault_of("rotate-order-basic", tokens, InjectMode::basic_auth());
        let token = rotating_token(&vault, "first.example.com");
        read_next(&token, &clock, 85, tokens[0].1, tokens[1].1);
        read_next(&token, &clock, 106, tokens[1].1, tokens[2].1);
        // The scrubbers of the third token come first, then the first token's, then the second's.
        let mut open = vault
            .response_redactor(dest("first.example.com", 443, "/"))
            .unwrap();
        let opening: Vec<u8> = (b'a'..=b'z').cycle().take(300).collect();
        let mut body = open.push(&opening);
        // Each token holds back its pair, its base64 text and its password, less one byte each.
        let tails = 2 * (24 + 35 + 14) + (25 + 35 + 15);
        assert_eq!(body.len(), opening.len() - tails);
        // The first token is past its grace at 130 and the second is kept until 140.
        read_next(&token, &clock, 131, tokens[2].1, tokens[3].1);
        body.extend(open.finish());
        assert_eq!(body, opening);
    }

    /// A `basic_auth` response holds back one tail for each form of a token, and looks once for
    /// the token its request carried, which Box also still holds.
    #[test]
    fn a_basic_auth_response_holds_back_one_tail_for_each_form_of_a_token() {
        let _clock = crate::rotating::tests::ManualClock::install();
        let vault = rotating_vault_of(
            "rotate-tails-basic",
            [("2099-01-01T00:00:00Z", "fake-user:first-pass-0123")],
            InjectMode::basic_auth(),
        );
        let token = rotating_token(&vault, "first.example.com");
        let sent = token.acquire().unwrap();
        let mut carried =
            ResponseRedactor::rotating(&token, &InjectMode::basic_auth(), Some(&sent));
        // The pair, its base64 text and the password, less one byte each.
        assert_eq!(carried.push(&[b'x'; 200]).len(), 200 - (24 + 35 + 14));
    }

    /// A token read while a response streams is found whole in the bytes still held, after
    /// earlier bytes were released.
    #[test]
    fn a_token_read_mid_response_is_hidden_in_the_held_bytes_after_a_release() {
        let clock = crate::rotating::tests::ManualClock::install();
        let first = "first-token-that-is-longer";
        let vault = bearer_rotating_vault(
            "rotate-released",
            [
                ("1970-01-01T00:01:40Z", first),
                ("2099-01-01T00:00:00Z", "tok-2"),
            ],
        );
        let token = rotating_token(&vault, "first.example.com");
        let mut open = vault
            .response_redactor(dest("first.example.com", 443, "/"))
            .unwrap();
        let mut body = open.push(format!("{} tok-2 end", "x".repeat(40)).as_bytes());
        assert_eq!(body, vec![b'x'; 25], "all but the held tail is released");
        read_next(&token, &clock, 85, first, "tok-2");
        body.extend(open.finish());
        assert_eq!(
            String::from_utf8(body).unwrap(),
            format!("{} [REDACTED] end", "x".repeat(40))
        );
    }

    /// A `query_param` token read while a response streams is replaced in the bytes still held,
    /// and text there that differs from it outside its hex digits is kept.
    #[test]
    fn a_query_param_token_read_mid_response_is_matched_exactly_in_the_held_bytes() {
        let clock = crate::rotating::tests::ManualClock::install();
        let first = "b a b a b a b a b";
        let vault = rotating_vault_of(
            "rotate-query-held",
            [
                ("1970-01-01T00:01:40Z", first),
                ("2099-01-01T00:00:00Z", "c/d e"),
            ],
            InjectMode::query_param("api_key").unwrap(),
        );
        let token = rotating_token(&vault, "first.example.com");
        let mut open = vault
            .response_redactor(dest("first.example.com", 443, "/"))
            .unwrap();
        // Shorter than the longest spelling of the first token, so every byte is held.
        let mut body = open.push(b"x C%2FD%20E y c%2fd+e z");
        assert!(body.is_empty());
        read_next(&token, &clock, 85, first, "c/d e");
        body.extend(open.finish());
        assert_eq!(body, b"x C%2FD%20E y [REDACTED] z");
    }

    /// Whether a header named `name` is refused for the tokens `scrubber` follows.
    fn name_is_refused(scrubber: &ResponseRedactor, name: &str) -> bool {
        ResponseRedactor::finds_in_header_name(std::slice::from_ref(scrubber), name)
    }

    /// A header name is checked for the tokens the scrubber was made with, as its header values
    /// are, and for the tokens Box keeps when the headers arrive: one read after the scrubber
    /// was made. A scrubber made after an earlier token's grace is not checked for that token.
    #[test]
    fn a_header_name_is_checked_for_the_tokens_kept_when_the_headers_arrive() {
        let clock = crate::rotating::tests::ManualClock::install();
        let (vault, phantom) = rotating_vault("rotate-names", PhantomCheck::Optional);
        let headers = [("authorization".into(), format!("Bearer {phantom}"))];
        let request = token_request(&headers);
        let scrubber = vault.response_redactor(request.destination).unwrap();
        assert!(name_is_refused(&scrubber, "x-first-token"));
        assert!(!name_is_refused(&scrubber, "x-second-token"));
        assert!(!name_is_refused(&scrubber, "x-first-toke"));

        // Box reads the second token after the scrubber was made, and still keeps the first.
        rotate(&vault, &clock, request);
        assert!(name_is_refused(&scrubber, "X-Second-Token-Echo"));
        assert!(name_is_refused(&scrubber, "x-first-token"));

        // One second before the first token's grace ends, and then at its end.
        clock.set(129);
        assert!(name_is_refused(&scrubber, "x-first-token"));
        clock.set(130);
        assert!(name_is_refused(&scrubber, "x-second-token"));
        // The scrubber was made with the first token, and still replaces it in a header value.
        assert!(name_is_refused(&scrubber, "x-first-token"));
        assert_eq!(
            ResponseRedactor::redact_header_all(std::slice::from_ref(&scrubber), "first-token")
                .as_deref(),
            Some("[REDACTED]")
        );
        // A scrubber made now is not checked for the first token.
        let later = vault.response_redactor(request.destination).unwrap();
        assert!(!name_is_refused(&later, "x-first-token"));
        assert!(name_is_refused(&later, "x-second-token"));
    }

    /// A header name stays checked for the token the request carried after that token's grace.
    #[test]
    fn a_header_name_is_checked_for_the_token_the_request_carried_past_its_grace() {
        let clock = crate::rotating::tests::ManualClock::install();
        let (vault, phantom) = rotating_vault("rotate-names-carried", PhantomCheck::Strict);
        let headers = [("authorization".into(), format!("Bearer {phantom}"))];
        let request = token_request(&headers);
        let (_, carried) = vault.attach_with_redactor(request).unwrap().unwrap();
        let carried = carried.unwrap();
        rotate(&vault, &clock, request);
        clock.set(130);
        assert!(name_is_refused(&carried, "x-first-token"));
        assert!(name_is_refused(&carried, "x-second-token"));
    }

    /// On a `basic_auth` token route a header name is checked for the base64 value of each kept
    /// pair and for a user name that is the whole credential, and not for a password beside a
    /// user name.
    #[test]
    fn a_basic_auth_header_name_is_checked_for_each_kept_token_in_its_name_forms() {
        let clock = crate::rotating::tests::ManualClock::install();
        // 24 bytes, so its base64 value has no `=` padding.
        let (first, second) = ("fake-user:first-pass-012", "second-key-0123:");
        let vault = rotating_vault_of(
            "rotate-names-basic",
            [
                ("1970-01-01T00:01:40Z", first),
                ("2099-01-01T00:00:00Z", second),
            ],
            InjectMode::basic_auth(),
        );
        let token = rotating_token(&vault, "first.example.com");
        let scrubber = vault
            .response_redactor(dest("first.example.com", 443, "/"))
            .unwrap();
        let first_base64 = format!("x-{}", base64_of(first).to_ascii_lowercase());
        assert!(name_is_refused(&scrubber, &first_base64));
        assert!(!name_is_refused(&scrubber, "x-first-pass-012"));
        assert!(!name_is_refused(&scrubber, "x-second-key-0123"));

        read_next(&token, &clock, 85, first, second);
        assert!(name_is_refused(&scrubber, "x-second-key-0123"));
        assert!(name_is_refused(&scrubber, &first_base64));
        assert!(!name_is_refused(&scrubber, "x-first-pass-012"));

        // A scrubber made after the first pair's grace is not checked for it.
        clock.set(130);
        let later = vault
            .response_redactor(dest("first.example.com", 443, "/"))
            .unwrap();
        assert!(!name_is_refused(&later, &first_base64));
        assert!(name_is_refused(&later, "x-second-key-0123"));
        assert!(name_is_refused(&scrubber, &first_base64));
    }

    /// A header name is checked for a fixed credential and for a kept token together, whichever
    /// scrubber comes first, and when one scrubber scans after the other's forms.
    #[test]
    fn a_header_name_is_checked_for_a_fixed_credential_beside_a_kept_token() {
        let clock = crate::rotating::tests::ManualClock::install();
        let (vault, phantom) = rotating_vault("rotate-names-beside", PhantomCheck::Optional);
        let headers = [("authorization".into(), format!("Bearer {phantom}"))];
        let request = token_request(&headers);
        let inject = InjectMode::header("Bearer {}", None).unwrap();
        let fixed = || {
            let secret = Secret::new(
                zeroize::Zeroizing::new("fake-fixed-value".to_owned()),
                "test://fixed",
            )
            .unwrap();
            ResponseRedactor::new(&secret, &inject)
        };
        let rotating = || vault.response_redactor(request.destination).unwrap();
        let lists = [
            vec![fixed(), rotating()],
            vec![rotating(), fixed()],
            vec![fixed().followed_by(rotating())],
        ];
        rotate(&vault, &clock, request);
        for list in &lists {
            for name in ["x-fake-fixed-value", "x-first-token", "x-second-token"] {
                assert!(ResponseRedactor::finds_in_header_name(list, name), "{name}");
            }
            assert!(!ResponseRedactor::finds_in_header_name(
                list,
                "x-request-id"
            ));
        }
    }

    /// On a `query_param` token route a header name is checked for each encoded spelling of
    /// the held token and of one read after the scrubber was made.
    #[test]
    fn a_query_param_header_name_is_checked_for_each_spelling_of_a_kept_token() {
        let clock = crate::rotating::tests::ManualClock::install();
        let vault = rotating_vault_of(
            "rotate-names-query",
            [
                ("1970-01-01T00:01:40Z", "b a b"),
                ("2099-01-01T00:00:00Z", "c/d e"),
            ],
            InjectMode::query_param("api_key").unwrap(),
        );
        let token = rotating_token(&vault, "first.example.com");
        let scrubber = vault
            .response_redactor(dest("first.example.com", 443, "/"))
            .unwrap();
        assert!(name_is_refused(&scrubber, "x-b+a+b"));
        assert!(!name_is_refused(&scrubber, "x-c%2fd+e"));
        read_next(&token, &clock, 85, "b a b", "c/d e");
        assert!(name_is_refused(&scrubber, "x-c%2fd+e"));
        assert!(name_is_refused(&scrubber, "x-b%2520a%2520b"));
    }

    #[test]
    fn credsd_refresh_is_shared_audited_backed_off_and_pins_each_response() {
        let clock = crate::rotating::tests::ManualClock::install();
        let second =
            token_reply(r#""2099-01-01T00:00:00Z""#).replace("ghp_vault_example", "second-token");
        let socket = credsd_answering(
            "rotate",
            [
                token_reply(r#""1970-01-01T00:01:40Z""#),
                token_reply("null").replace("Bearer", "sensitive-token-type"),
                token_reply(r#""invalid-sensitive-expiry""#),
                token_reply("null"),
                token_reply(r#""1970-01-01T00:00:00Z""#),
                error_reply("CREDENTIAL_NOT_FOUND"),
                error_reply("CONFIG_DRIFTED"),
                error_reply("PROVIDER_UNAVAILABLE"),
                // The daemon closes the connection with no answer.
                String::new(),
                second,
            ],
        );
        let recorder = Recorder::new();
        let opened = Vault::open_with_emitter(
            VaultConfig::new(Backend::local(), "t")
                .credsd_socket(socket.clone())
                .route(credsd_token_route("first.example.com"))
                .route(credsd_token_route("second.example.com")),
            Box::new(recorder.clone()),
        )
        .unwrap();
        let phantom = opened.phantoms()[0].token().to_owned();
        let vault = opened.into_vault();
        let headers = [("authorization".into(), format!("Bearer {phantom}"))];
        let request = token_request(&headers);
        let (original, redactor) = vault.attach_with_redactor(request).unwrap().unwrap();
        assert_eq!(
            original.set_headers().next().unwrap().1.as_str(),
            "Bearer ghp_vault_example"
        );
        // Past the first token's expiry, so each failed refresh refuses rather than serving it.
        clock.set(100);
        assert!(
            vault
                .attach_for(request)
                .unwrap_err()
                .to_string()
                .contains("paired")
        );
        // An expired token may still be valid at its issuer for a short while, so a response is
        // still scanned for it, without a read.
        let held = vault.response_redactor(request.destination).unwrap();
        let sent = original.set_headers().next().unwrap().1.as_str()["Bearer ".len()..].to_owned();
        assert_eq!(scrubbed(held, sent.as_bytes()), b"[REDACTED]");

        // A missing placeholder cannot provoke an acquisition.
        assert!(
            vault
                .attach_with_redactor(Outbound {
                    headers: &[],
                    ..request
                })
                .is_err()
        );
        assert_eq!(recorder.records().len(), 1);
        // Each failure keeps its reason, and the next read waits 1, 2, 4, 8, then at most 10 seconds.
        for (at, next, reason) in [
            (100, 101, "no usable bearer token"),
            (101, 103, "invalid expires_at"),
            (103, 107, "no expires_at"),
            (107, 115, "expired token"),
            (115, 125, "has no credential"),
            (125, 135, "`creds revalidate`"),
            (135, 145, "provider is unavailable"),
            (145, 155, "closed the connection"),
        ] {
            clock.set(at);
            let refusal = vault.attach_with_redactor(request).unwrap_err().to_string();
            assert!(refusal.contains(reason), "at {at}: {refusal}");
            assert!(!refusal.contains("ghp_vault_example"));
            assert!(!refusal.contains("sensitive"), "{refusal}");
            let reads = recorder.records().len();
            // Until the wait ends, a request is refused without reaching the daemon.
            for during in [at, next - 1] {
                clock.set(during);
                assert!(vault.attach_with_redactor(request).is_err());
                assert_eq!(recorder.records().len(), reads, "backed off at {during}");
            }
        }

        clock.set(155);
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for index in 0..8 {
                let req = if index % 2 == 0 {
                    request
                } else {
                    Outbound {
                        destination: dest("second.example.com", 443, "/"),
                        url: "https://second.example.com/",
                        ..request
                    }
                };
                let (vault, start) = (&vault, &start);
                scope.spawn(move || {
                    start.wait();
                    let (next, scrubber) = vault.attach_with_redactor(req).unwrap().unwrap();
                    assert_eq!(
                        next.set_headers().next().unwrap().1.as_str(),
                        "Bearer second-token"
                    );
                    assert_eq!(
                        scrubber.unwrap().redact_header("second-token").as_deref(),
                        Some("[REDACTED]")
                    );
                });
            }
        });
        let records = recorder.records();
        assert_eq!(
            records.iter().map(|r| r.ok).collect::<Vec<_>>(),
            [
                true, false, false, false, false, false, false, false, false, true
            ]
        );
        assert!(
            records
                .iter()
                .all(|r| r.source == "credsd" && r.credential_ref == "credsd://github")
        );
        assert_eq!(records[0].request_id, RequestId::new(LOAD_CORRELATION));
        assert!(
            records[1..]
                .iter()
                .all(|r| r.request_id == RequestId::new("credential-store-refresh"))
        );
        // Rotation cannot affect a response still in flight.
        let mut redactor = redactor.unwrap();
        let mut body = redactor.push(b"ghp_vault");
        body.extend(redactor.push(b"_example"));
        body.extend(redactor.finish());
        assert_eq!(body, b"[REDACTED]");
        std::fs::remove_file(&socket).unwrap();
    }

    /// An early refresh runs off the request path: a request in the refresh window attaches the
    /// still-valid token while the read is outstanding, and a failed read only delays the next one.
    #[test]
    fn early_credsd_refresh_runs_in_the_background_and_keeps_serving() {
        use std::sync::mpsc::channel;

        let timeout = Duration::from_secs(5);
        let (refresh_started, refresh_seen) = channel();
        let (reply_to_refresh, await_reply) = channel();
        let socket = credsd_answering_with(
            "refresh-overlap",
            [
                token_reply(r#""1970-01-01T01:00:00Z""#),
                error_reply("PROVIDER_UNAVAILABLE"),
                token_reply(r#""1970-01-01T02:00:00Z""#)
                    .replace("ghp_vault_example", "replacement-token"),
            ],
            move |index| {
                if index == 1 {
                    refresh_started.send(()).unwrap();
                    await_reply
                        .recv_timeout(timeout)
                        .expect("release failed reply");
                }
            },
        );
        let clock = crate::rotating::tests::ManualClock::install();
        let recorder = Recorder::new();
        let opened = Vault::open_with_emitter(
            VaultConfig::new(Backend::local(), "t")
                .credsd_socket(socket.clone())
                .route(credsd_token_route("first.example.com")),
            Box::new(recorder.clone()),
        )
        .unwrap();
        let headers = [(
            "authorization".into(),
            format!("Bearer {}", opened.phantoms()[0].token()),
        )];
        let vault = opened.into_vault();
        let token = rotating_token(&vault, "first.example.com");
        let request = token_request(&headers);
        clock.set(3539);
        assert_eq!(attached(&vault, request), "Bearer ghp_vault_example");
        assert_eq!(recorder.records().len(), 1, "no read before the window");

        // The first request in the window starts the read and still attaches at once.
        clock.set(3540);
        assert_eq!(attached(&vault, request), "Bearer ghp_vault_example");
        refresh_seen
            .recv_timeout(timeout)
            .expect("refresh reaches daemon");
        // While the daemon has not answered, another request attaches without waiting on it.
        assert_eq!(attached(&vault, request), "Bearer ghp_vault_example");
        reply_to_refresh.send(()).unwrap();
        token.wait_settled();
        assert_eq!(recorder.records().len(), 2);

        // Within the retry delay the original token serves with no daemon read.
        clock.set(3540);
        assert_eq!(attached(&vault, request), "Bearer ghp_vault_example");
        token.wait_settled();
        assert_eq!(recorder.records().len(), 2);

        // After it, the next request starts another read and gets the replacement once it lands.
        clock.set(3541);
        assert_eq!(attached(&vault, request), "Bearer ghp_vault_example");
        token.wait_settled();
        assert_eq!(attached(&vault, request), "Bearer replacement-token");
        assert_eq!(
            recorder
                .records()
                .iter()
                .map(|record| record.ok)
                .collect::<Vec<_>>(),
            [true, false, true]
        );
        drop(clock);
        let _ = std::fs::remove_file(&socket);
    }

    /// Every request with no valid token, including the one that starts the read, waits for it only
    /// up to its limit, so a daemon that never answers hangs no request.
    #[test]
    fn a_request_waiting_on_a_stuck_read_is_refused_at_its_limit() {
        use std::sync::mpsc::channel;

        let timeout = Duration::from_secs(5);
        let (read_started, read_seen) = channel();
        let (release_read, await_release) = channel::<()>();
        let socket = credsd_answering_with(
            "stuck-read",
            [
                token_reply(r#""1970-01-01T00:01:40Z""#),
                token_reply(r#""2099-01-01T00:00:00Z""#).replace("ghp_vault_example", "late-token"),
            ],
            move |index| {
                if index == 1 {
                    read_started.send(()).unwrap();
                    let _ = await_release.recv_timeout(timeout);
                }
            },
        );
        let clock = crate::rotating::tests::ManualClock::install();
        crate::rotating::tests::TEST_READ_WAIT.set(Some(Duration::from_millis(200)));
        let opened = Vault::open(
            VaultConfig::new(Backend::local(), "t")
                .credsd_socket(socket.clone())
                .route(credsd_token_route("first.example.com")),
        )
        .unwrap();
        crate::rotating::tests::TEST_READ_WAIT.set(None);
        let headers = [(
            "authorization".into(),
            format!("Bearer {}", opened.phantoms()[0].token()),
        )];
        let vault = opened.into_vault();
        let request = token_request(&headers);
        clock.set(100);
        let shared = &vault;
        let rotating = rotating_token(&vault, "first.example.com");
        std::thread::scope(|scope| {
            let (answered, answer) = channel();
            // The first request after expiry starts the read; it and a second request that joins it
            // are both refused at the limit while credsd holds the read.
            for _ in 0..2 {
                let answered = answered.clone();
                scope.spawn(move || {
                    let _ = answered.send(shared.attach_with_redactor(request).map(|_| ()));
                });
            }
            read_seen
                .recv_timeout(timeout)
                .expect("the read reaches credsd");
            for _ in 0..2 {
                let refusal = answer
                    .recv_timeout(timeout)
                    .expect("each request is answered at its limit")
                    .unwrap_err()
                    .to_string();
                assert!(refusal.contains("did not answer"), "{refusal}");
            }
            release_read.send(()).unwrap();
        });
        rotating.wait_settled();
        assert_eq!(attached(&vault, request), "Bearer late-token");
        drop(clock);
        let _ = std::fs::remove_file(&socket);
    }

    /// A failed read is retried no later than the token's expiry, however long the backoff has
    /// grown, and a success restarts the backoff at its first wait.
    #[test]
    fn a_failed_read_is_due_by_expiry_and_backoff_restarts_after_success() {
        let clock = crate::rotating::tests::ManualClock::install();
        let token = |expires_at: &str, value: &str| {
            token_reply(&format!("\"{expires_at}\"")).replace("ghp_vault_example", value)
        };
        let socket = credsd_answering(
            "retry-by-expiry",
            [
                token("1970-01-01T00:01:40Z", "first-token"),
                error_reply("PROVIDER_UNAVAILABLE"),
                error_reply("PROVIDER_UNAVAILABLE"),
                error_reply("PROVIDER_UNAVAILABLE"),
                error_reply("PROVIDER_UNAVAILABLE"),
                error_reply("PROVIDER_UNAVAILABLE"),
                token("1970-01-01T00:16:40Z", "second-token"),
                error_reply("PROVIDER_UNAVAILABLE"),
                token("2099-01-01T00:00:00Z", "third-token"),
            ],
        );
        let recorder = Recorder::new();
        let opened = Vault::open_with_emitter(
            VaultConfig::new(Backend::local(), "t")
                .credsd_socket(socket.clone())
                .route(credsd_token_route("first.example.com")),
            Box::new(recorder.clone()),
        )
        .unwrap();
        let headers = [(
            "authorization".into(),
            format!("Bearer {}", opened.phantoms()[0].token()),
        )];
        let vault = opened.into_vault();
        let rotating = rotating_token(&vault, "first.example.com");
        let request = token_request(&headers);
        // Early reads fail at 80, 81, 83, 87, and 95; the fifth backoff, 10 s, would end past expiry
        // at 100.
        for at in [80, 81, 83, 87, 95] {
            clock.set(at);
            assert_eq!(attached(&vault, request), "Bearer first-token");
            rotating.wait_settled();
        }
        assert_eq!(recorder.records().len(), 6);
        clock.set(100);
        assert_eq!(attached(&vault, request), "Bearer second-token");
        // The next failure waits the first 1 s again, not the grown backoff.
        clock.set(1000);
        assert!(vault.attach_with_redactor(request).is_err());
        clock.set(1001);
        assert_eq!(attached(&vault, request), "Bearer third-token");
        assert_eq!(recorder.records().len(), 9);
        drop(clock);
        let _ = std::fs::remove_file(&socket);
    }

    /// A daemon that needs the operator to sign in again is reported once for each run of failed
    /// reads, and each refusal names the remedy.
    #[test]
    fn credsd_reauthentication_is_reported_once_per_failure_run() {
        let clock = crate::rotating::tests::ManualClock::install();
        let socket = credsd_answering(
            "reauth",
            [
                token_reply(r#""1970-01-01T00:01:40Z""#),
                error_reply("REAUTH_REQUIRED"),
                error_reply("REAUTH_REQUIRED"),
                token_reply(r#""1970-01-01T00:16:40Z""#),
                error_reply("REAUTH_REQUIRED"),
            ],
        );
        let tenant = "reauth-tenant";
        let opened = Vault::open(
            VaultConfig::new(Backend::local(), tenant)
                .credsd_socket(socket.clone())
                .route(credsd_token_route("first.example.com")),
        )
        .unwrap();
        let headers = [(
            "authorization".into(),
            format!("Bearer {}", opened.phantoms()[0].token()),
        )];
        let vault = opened.into_vault();
        let rotating = rotating_token(&vault, "first.example.com");
        let request = token_request(&headers);
        let reports = || {
            CAPTURED_OPERATOR_WARNINGS
                .lock()
                .unwrap()
                .iter()
                .filter(|(from, message)| from == tenant && message.contains("re-authentication"))
                .count()
        };

        // While the first report is blocked on stderr, another request is still answered.
        clock.set(100);
        let (report_started, report_seen) = std::sync::mpsc::channel();
        let (release_report, await_release) = std::sync::mpsc::channel::<()>();
        let shared = &vault;
        *crate::rotating::tests::BEFORE_REPORT.lock().unwrap() = Some((
            tenant.to_string(),
            Box::new(move || {
                report_started.send(()).unwrap();
                let _ = await_release.recv_timeout(Duration::from_secs(5));
            }),
        ));
        std::thread::scope(|scope| {
            let reporting = scope.spawn(move || shared.attach_with_redactor(request).map(|_| ()));
            report_seen
                .recv_timeout(Duration::from_secs(5))
                .expect("the re-authentication report starts");
            let (answered, answer) = std::sync::mpsc::channel();
            scope.spawn(move || answered.send(shared.attach_with_redactor(request).is_err()));
            assert_eq!(
                answer.recv_timeout(Duration::from_secs(2)),
                Ok(true),
                "a request waits on no report"
            );
            release_report.send(()).unwrap();
            assert!(reporting.join().unwrap().is_err());
        });
        for (at, reported) in [(100, 1), (105, 1)] {
            clock.set(at);
            let refusal = vault.attach_with_redactor(request).unwrap_err().to_string();
            assert!(
                refusal.contains("`creds login --credential github`"),
                "{refusal}"
            );
            rotating.wait_settled();
            assert_eq!(reports(), reported, "at {at}");
        }
        clock.set(115);
        assert_eq!(attached(&vault, request), "Bearer ghp_vault_example");
        // A success ends the run, so the next failure is reported again.
        clock.set(1000);
        assert!(vault.attach_with_redactor(request).is_err());
        rotating.wait_settled();
        assert_eq!(reports(), 2);
        drop(clock);
        let _ = std::fs::remove_file(&socket);
    }

    /// The warnings opening one `basic_auth` route to `host` holding `credential` prints. Each
    /// call names its own host, because the same line prints once in a process.
    fn basic_auth_open_warnings(host: &str, credential: &'static str) -> Vec<String> {
        drain_captured_warnings();
        let _opened = Vault::open(
            VaultConfig::new(backend_with(Box::new(FixedSource(credential))), "t").route(
                RouteSpec::opaque(
                    DestinationPattern::parse(host).unwrap(),
                    a_ref(),
                    InjectMode::basic_auth(),
                ),
            ),
        )
        .expect("a short basic_auth credential still opens");
        drain_captured_warnings()
    }

    /// The whole line Box prints for `host`, with `what` naming the part that is short. The user
    /// page quotes this line.
    fn short_basic_auth_line(host: &str, what: &str) -> String {
        format!(
            "strands-box: warning[B0602]: {host} sends a basic_auth {what} shorter than 16 \
             characters. The route still opens. A random value of at least 16 characters is \
             recommended."
        )
    }

    #[test]
    fn a_fifteen_character_basic_auth_password_warns_at_open_and_still_opens() {
        assert_eq!(
            basic_auth_open_warnings("short.example.com", "fake-user:0123456789abcde"),
            [short_basic_auth_line("short.example.com", "password")],
            "the line names the destination and never the user name or the password"
        );
        // Characters, not bytes: 15 two-byte characters are still short.
        assert_eq!(
            basic_auth_open_warnings("multibyte.example.com", "u:ééééééééééééééé"),
            [short_basic_auth_line("multibyte.example.com", "password")]
        );
    }

    #[test]
    fn a_sixteen_character_basic_auth_password_does_not_warn() {
        assert!(basic_auth_open_warnings("long.example.com", "u:0123456789abcdef").is_empty());
        // The password is measured, not the whole value: a long user name does not make up for it.
        assert_eq!(
            basic_auth_open_warnings(
                "long-user.example.com",
                "0123456789abcdef-user:0123456789abcde"
            ),
            [short_basic_auth_line("long-user.example.com", "password")]
        );
    }

    /// With an empty password the user name is the part measured, at the same length.
    #[test]
    fn a_basic_auth_user_name_with_an_empty_password_warns_below_sixteen_characters() {
        assert_eq!(
            basic_auth_open_warnings("short-user.example.com", "0123456789abcde:"),
            [short_basic_auth_line(
                "short-user.example.com",
                "user name, with an empty password,"
            )]
        );
        assert!(
            basic_auth_open_warnings("long-user-only.example.com", "0123456789abcdef:").is_empty()
        );
    }

    /// A `basic_auth` value with no `:` is measured whole, at the same length.
    #[test]
    fn a_basic_auth_value_without_a_colon_warns_below_sixteen_characters() {
        assert_eq!(
            basic_auth_open_warnings("nocolon.example.com", "0123456789abcde"),
            [short_basic_auth_line(
                "nocolon.example.com",
                "credential, which has no `:`,"
            )]
        );
        assert!(
            basic_auth_open_warnings("nocolon-long.example.com", "0123456789abcdef").is_empty()
        );
    }

    /// With an empty user name and password the whole value, `:`, is measured.
    #[test]
    fn an_empty_basic_auth_pair_warns() {
        assert_eq!(
            basic_auth_open_warnings("empty.example.com", ":"),
            [short_basic_auth_line(
                "empty.example.com",
                "credential, with an empty user name and password,"
            )]
        );
    }

    /// Only `basic_auth` placement is checked.
    #[test]
    fn a_short_secret_in_another_placement_does_not_warn() {
        drain_captured_warnings();
        let _opened = Vault::open(
            VaultConfig::new(backend_with(Box::new(FixedSource("short"))), "t")
                .route(opaque_route("header.example.com"))
                .route(RouteSpec::opaque(
                    DestinationPattern::parse("query.example.com").unwrap(),
                    a_ref(),
                    InjectMode::query_param("api_key").unwrap(),
                ))
                .route(RouteSpec::opaque(
                    DestinationPattern::parse("path.example.com").unwrap(),
                    a_ref(),
                    InjectMode::url_path("/v1/{}/models").unwrap(),
                )),
        )
        .unwrap();
        assert!(drain_captured_warnings().is_empty());
    }

    /// The short-credential lines opening one `basic_auth` credsd token route to `host` prints,
    /// for a `fake-user:fake-pass-0123` token the daemon serves with `expires_at`.
    fn basic_auth_token_open_warnings(name: &str, host: &str, expires_at: &str) -> Vec<String> {
        drain_captured_warnings();
        let socket = credsd_answering_once(
            name,
            format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"credential\":\"gh\",\"material\":{{\"type\":\"access_token\",\"token\":\"fake-user:fake-pass-0123\",\"token_type\":\"Bearer\"}},\"expires_at\":{expires_at}}}}}\n"
            ),
        );
        let _opened = Vault::open(
            VaultConfig::new(Backend::local(), "t")
                .credsd_socket(socket.clone())
                .route(RouteSpec::opaque(
                    DestinationPattern::parse(host).unwrap(),
                    Locator::parse_uri("credsd://github").unwrap(),
                    InjectMode::basic_auth(),
                )),
        )
        .expect("the token route opens");
        let _ = std::fs::remove_file(&socket);
        let mut warnings = drain_captured_warnings();
        warnings.retain(|line| line.contains("basic_auth"));
        warnings
    }

    /// A credsd token is measured when it has no expiry, and not when it has one.
    #[test]
    fn a_short_basic_auth_credsd_token_warns_only_without_an_expiry() {
        assert_eq!(
            basic_auth_token_open_warnings("short-fixed", "token-fixed.example.com", "null"),
            [short_basic_auth_line("token-fixed.example.com", "password")]
        );
        assert!(
            basic_auth_token_open_warnings(
                "short-expiring",
                "token-expiring.example.com",
                r#""2099-01-01T00:00:00Z""#
            )
            .is_empty()
        );
    }

    /// A route Box attaches by itself, with no placeholder, is measured the same way.
    #[test]
    fn a_short_basic_auth_password_on_a_box_owned_route_warns() {
        drain_captured_warnings();
        let _opened = Vault::open(
            VaultConfig::new(
                backend_with(Box::new(FixedSource("u:0123456789abcde"))),
                "t",
            )
            .route(RouteSpec::box_owned(
                DestinationPattern::parse("owned.example.com").unwrap(),
                a_ref(),
                InjectMode::basic_auth(),
            )),
        )
        .expect("a short basic_auth credential still opens");
        assert_eq!(
            drain_captured_warnings(),
            [short_basic_auth_line("owned.example.com", "password")]
        );
    }

    /// A second vault with the same route in one process does not print the line again.
    #[test]
    fn a_short_basic_auth_password_warns_once_per_destination_in_a_process() {
        assert_eq!(
            basic_auth_open_warnings("twice.example.com", "u:fake-pass"),
            [short_basic_auth_line("twice.example.com", "password")]
        );
        assert!(basic_auth_open_warnings("twice.example.com", "u:fake-pass").is_empty());
    }

    /// A token with no expiry opens with no warning.
    #[test]
    fn a_credsd_token_that_never_expires_opens_with_no_warning() {
        drain_captured_warnings();
        let socket = credsd_answering_once("forever", token_reply("null"));
        let _opened = Vault::open(
            VaultConfig::new(Backend::local(), "t")
                .credsd_socket(socket.clone())
                .route(credsd_token_route("forever.example.com"))
                .require_every_route(),
        )
        .expect("the token route opens");
        assert!(
            drain_captured_warnings().is_empty(),
            "a token that never expires needs no warning"
        );
        let _ = std::fs::remove_file(&socket);
    }

    /// A token route whose environment serves AWS credentials fails the open, so no route loads
    /// with a credential it cannot attach.
    #[test]
    fn a_credsd_token_route_that_reads_aws_credentials_fails_the_open() {
        let socket = credsd_answering_once(
            "aws",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"material\":{\"type\":\"session_credentials\",\"access_key_id\":\"ASIAX\",\"secret_access_key\":\"vaultSecretExample\",\"session_token\":\"tok\"}}}\n".to_string(),
        );
        let error = Vault::open(
            VaultConfig::new(Backend::local(), "t")
                .credsd_socket(socket.clone())
                .route(credsd_token_route("aws.example.com")),
        )
        .expect_err("AWS material is no token");
        let message = error.to_string();
        assert!(
            message.contains("session_credentials") && message.contains("access_token"),
            "{message}"
        );
        assert!(
            !message.contains("vaultSecretExample"),
            "no material: {message}"
        );
        let _ = std::fs::remove_file(&socket);
    }

    /// Every route that names one credsd token shares one read: the fake daemon answers one
    /// connection, so a second read would fail the open.
    #[test]
    fn routes_that_name_one_credsd_token_read_it_once() {
        let socket = credsd_answering_once("shared", token_reply("null"));
        let recorder = Recorder::new();
        let opened = Vault::open_with_emitter(
            VaultConfig::new(Backend::local(), "t")
                .credsd_socket(socket.clone())
                .route(credsd_token_route("first.example.com"))
                .route(credsd_token_route("second.example.com"))
                .require_every_route(),
            Box::new(recorder.clone()),
        )
        .expect("both routes open on one read");
        assert_eq!(recorder.records().len(), 1, "one read, one record");
        let phantoms = opened.phantoms();
        assert_eq!(phantoms.len(), 2);
        assert_eq!(
            phantoms[0].token(),
            phantoms[1].token(),
            "one token, one placeholder"
        );
        let _ = std::fs::remove_file(&socket);
    }

    /// A box-owned `credsd://` route is refused at open: only an opaque route reads a credsd token,
    /// and no daemon is contacted for it.
    #[test]
    fn a_box_owned_credsd_route_is_refused() {
        let socket = std::env::temp_dir().join(format!(
            "credsd-vault-box-owned-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&socket);
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind the socket");
        listener
            .set_nonblocking(true)
            .expect("a nonblocking listener");
        let error = Vault::open(
            VaultConfig::new(Backend::local(), "t")
                .credsd_socket(socket.clone())
                .route(RouteSpec::box_owned(
                    DestinationPattern::parse("api.github.com").unwrap(),
                    Locator::parse_uri("credsd://github").unwrap(),
                    InjectMode::header("Bearer {}", None).unwrap(),
                )),
        )
        .expect_err("a box-owned credsd route has no source");
        assert!(
            error
                .to_string()
                .contains("no credential source registered for scheme \"credsd\""),
            "{error}"
        );
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
            "no daemon is contacted"
        );
        let _ = std::fs::remove_file(&socket);
    }
}
