//! [`RouteSpec`] — the unresolved config-input shape the loader consumes.

use crate::{
    DEFAULT_PHANTOM_PREFIX, DestinationPattern, InjectMode, Locator, Result, check_phantom_prefix,
};

/// The `credential_ref` a signed AWS route carries: a placeholder, never dereferenced.
pub(crate) const AWS_SENTINEL_REF: &str = "aws-signed://route";

/// The `credential_ref` a strip-phantom route carries: it resolves no secret, so the reference is a
/// placeholder, never dereferenced.
pub(crate) const STRIP_SENTINEL_REF: &str = "strip-phantom://route";

/// How strictly the vault checks the Phantom_Token before it attaches the Real_Secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PhantomCheck {
    /// Fail closed when the observed placeholder is absent or does not match the binding.
    #[default]
    Strict,
    /// Warn but attach the Real_Secret when the observed placeholder is absent or does not match.
    Advisory,
    /// Attach nothing when the placeholder is absent, and fail closed when it does not match.
    Optional,
}

/// Which credential shape a route is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RouteKind {
    /// A single secret attached at one location, standing behind a Phantom_Token.
    Opaque {
        /// How the real (vault-resolved) secret is attached to the outbound request, and where the
        /// harness has **already placed** the Phantom_Token that the vault recognises and replaces.
        inject: InjectMode,
        /// How strictly the vault checks the placeholder before it attaches the secret.
        phantom_check: PhantomCheck,
        /// The literal prefix the minted Phantom_Token carries, before its 64 hex chars.
        phantom_prefix: String,
    },
    /// A SigV4-signed AWS route: signed into several headers, so it has no single inject location and
    /// no phantom is minted for it.
    SignedAws {
        /// The `aws://` or `credsd://` reference that the signing credentials resolve from, for each
        /// request.
        config: Locator,
        /// An explicit `(service, region)` to sign under, instead of deriving them from the request
        /// host. Set for a re-routed backend whose host the box cannot derive a scope from (a gateway
        /// or a custom domain); `None` keeps host derivation for an ordinary AWS destination.
        scope: Option<(String, String)>,
    },
    /// A credential the box owns and attaches itself: the real secret is resolved at open and
    /// attached unconditionally, with no phantom minted and no placeholder check. A re-route's backend
    /// token uses this, because the workload never presents a placeholder for it.
    BoxOwned {
        /// How the real secret is attached to the outbound request.
        inject: InjectMode,
    },
    /// A phantom with no real secret behind it: minted so a workload harness has a placeholder in its
    /// environment, and stripped from the request before it goes upstream, with nothing attached. A
    /// re-routed destination's own `secret` uses this, because the box forwards to the backend and the
    /// real destination credential is never injected.
    StripPhantom {
        /// Where the harness places the placeholder, so the vault strips it before the request egresses.
        harness: InjectMode,
        /// The literal prefix the minted placeholder carries, before its 64 hex chars.
        phantom_prefix: String,
    },
}

/// One unresolved route declaration [`Vault::open`](crate::Vault::open) consumes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteSpec {
    /// Which outbound requests this route applies to (host + path pattern).
    destination: DestinationPattern,
    /// The pointer to the secret this route attaches.
    credential_ref: Locator,
    /// Which credential shape this route is.
    kind: RouteKind,
}

impl RouteSpec {
    /// An **opaque** route: one secret, attached at one location, standing behind a Phantom_Token.
    #[must_use]
    pub fn opaque(
        destination: DestinationPattern,
        credential_ref: Locator,
        inject: InjectMode,
    ) -> Self {
        Self {
            destination,
            credential_ref,
            kind: RouteKind::Opaque {
                inject,
                phantom_check: PhantomCheck::Strict,
                phantom_prefix: DEFAULT_PHANTOM_PREFIX.to_string(),
            },
        }
    }

    /// A signed **AWS route** from a destination and its `aws://` or `credsd://` reference.
    #[must_use]
    pub fn signed_aws(destination: DestinationPattern, config: Locator) -> Self {
        Self {
            destination,
            credential_ref: Locator::Uri(AWS_SENTINEL_REF.to_string()),
            kind: RouteKind::SignedAws {
                config,
                scope: None,
            },
        }
    }

    /// Sign under an explicit `(service, region)` instead of deriving them from the request host. For
    /// a re-routed backend whose host the box cannot derive a scope from. A no-op on a non-signed
    /// route.
    #[must_use]
    pub fn aws_scope(mut self, service: impl Into<String>, region: impl Into<String>) -> Self {
        if let RouteKind::SignedAws { scope, .. } = &mut self.kind {
            *scope = Some((service.into(), region.into()));
        }
        self
    }

    /// A **box-owned** route: the box resolves `credential_ref` at open and attaches it at `inject`
    /// unconditionally, with no phantom minted and no placeholder check. For a re-route's backend
    /// token, which the workload never sees.
    #[must_use]
    pub fn box_owned(
        destination: DestinationPattern,
        credential_ref: Locator,
        inject: InjectMode,
    ) -> Self {
        Self {
            destination,
            credential_ref,
            kind: RouteKind::BoxOwned { inject },
        }
    }

    /// A **strip-phantom** route: the vault mints a placeholder (so a workload harness has one) and
    /// strips it from each request to the destination, attaching nothing. It resolves no real secret.
    /// For a re-routed destination's own `secret`, which the box forwards to a backend and never
    /// injects.
    #[must_use]
    pub fn strip_phantom(destination: DestinationPattern, harness: InjectMode) -> Self {
        Self {
            destination,
            credential_ref: Locator::Uri(STRIP_SENTINEL_REF.to_string()),
            kind: RouteKind::StripPhantom {
                harness,
                phantom_prefix: DEFAULT_PHANTOM_PREFIX.to_string(),
            },
        }
    }

    /// Set how strictly the vault checks this route's Phantom_Token; a signed route ignores it.
    #[must_use]
    pub fn phantom_check(mut self, mode: PhantomCheck) -> Self {
        if let RouteKind::Opaque { phantom_check, .. } = &mut self.kind {
            *phantom_check = mode;
        }
        self
    }

    /// Set the literal prefix this route's minted Phantom_Token carries; a signed route ignores it.
    /// Refuses a prefix that is empty, over-long, or outside the unreserved character set.
    pub fn phantom_prefix(mut self, prefix: impl Into<String>) -> Result<Self> {
        let prefix = prefix.into();
        check_phantom_prefix(&prefix)?;
        match &mut self.kind {
            RouteKind::Opaque { phantom_prefix, .. }
            | RouteKind::StripPhantom { phantom_prefix, .. } => *phantom_prefix = prefix,
            RouteKind::SignedAws { .. } | RouteKind::BoxOwned { .. } => {}
        }
        Ok(self)
    }

    /// Which outbound requests this route governs.
    pub fn destination(&self) -> &DestinationPattern {
        &self.destination
    }

    /// The pointer to this route's secret. Crate-internal: a locator is disclosure-sensitive, and no
    /// consumer needs to read back what it declared.
    pub(crate) fn credential_ref(&self) -> &Locator {
        &self.credential_ref
    }

    /// Which credential shape this route is.
    pub(crate) fn kind(&self) -> &RouteKind {
        &self.kind
    }

    /// A non-secret, log-safe label for this route's destination, for a startup diagnostic.
    pub(crate) fn destination_display(&self) -> String {
        self.destination.as_written()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Locator;

    fn a_ref() -> Locator {
        Locator::parse_uri("env://GITHUB_TOKEN").unwrap()
    }

    fn header(format: &str) -> InjectMode {
        InjectMode::header(format.to_string(), None).unwrap()
    }

    /// An opaque route defaults to the fail-closed check and the box's own phantom prefix.
    #[test]
    fn opaque_defaults_to_the_strict_check_and_the_box_prefix() {
        let spec = RouteSpec::opaque(
            DestinationPattern::parse("*.github.com").unwrap(),
            a_ref(),
            header("Bearer {}"),
        );
        match spec.kind() {
            RouteKind::Opaque {
                inject,
                phantom_check,
                phantom_prefix,
            } => {
                assert_eq!(inject, &header("Bearer {}"));
                assert_eq!(
                    *phantom_check,
                    PhantomCheck::Strict,
                    "an opaque route defaults to the fail-closed check"
                );
                assert_eq!(
                    phantom_prefix, DEFAULT_PHANTOM_PREFIX,
                    "an opaque route defaults to the strands_box_ prefix"
                );
            }
            other => panic!("expected an opaque route, got {other:?}"),
        }
        assert_eq!(spec.credential_ref(), &a_ref());
    }

    /// The phantom-check builder overrides only the mode, leaving the placement intact.
    #[test]
    fn phantom_check_builder_sets_advisory_mode() {
        let spec = RouteSpec::opaque(
            DestinationPattern::parse("*.github.com").unwrap(),
            a_ref(),
            header("Bearer {}"),
        )
        .phantom_check(PhantomCheck::Advisory);

        match spec.kind() {
            RouteKind::Opaque {
                inject,
                phantom_check,
                ..
            } => {
                assert_eq!(inject, &header("Bearer {}"), "the placement is untouched");
                assert_eq!(*phantom_check, PhantomCheck::Advisory);
            }
            other => panic!("expected an opaque route, got {other:?}"),
        }
    }

    /// The phantom-prefix builder sets the minted prefix, and refuses an unsafe one.
    #[test]
    fn phantom_prefix_builder_sets_the_prefix_and_refuses_unsafe() {
        let spec = RouteSpec::opaque(
            DestinationPattern::parse("*.anthropic.com").unwrap(),
            a_ref(),
            header("Bearer {}"),
        )
        .phantom_prefix("sk-ant-")
        .expect("an unreserved prefix is accepted");
        match spec.kind() {
            RouteKind::Opaque { phantom_prefix, .. } => assert_eq!(phantom_prefix, "sk-ant-"),
            other => panic!("expected an opaque route, got {other:?}"),
        }

        let err = RouteSpec::opaque(
            DestinationPattern::parse("*.anthropic.com").unwrap(),
            a_ref(),
            header("Bearer {}"),
        )
        .phantom_prefix("sk ant")
        .expect_err("a space is outside the unreserved set");
        assert!(!err.is_soft(), "an unsafe prefix fails closed");
    }

    /// The phantom-prefix builder is a no-op on a signed route: it mints no phantom.
    #[test]
    fn phantom_prefix_is_a_no_op_on_a_signed_route() {
        let spec = RouteSpec::signed_aws(
            DestinationPattern::parse("*.amazonaws.com").unwrap(),
            Locator::parse_uri("aws://").unwrap(),
        );
        let refined = spec
            .clone()
            .phantom_prefix("sk-ant-")
            .expect("a signed route accepts and ignores a prefix");
        assert_eq!(refined, spec, "a signed route has no phantom to prefix");
    }

    /// The phantom-check builder is a no-op on a signed route: there is no placeholder to check.
    #[test]
    fn phantom_check_is_a_no_op_on_a_signed_route() {
        let spec = RouteSpec::signed_aws(
            DestinationPattern::parse("*.amazonaws.com").unwrap(),
            Locator::parse_uri("aws://").unwrap(),
        );
        let refined = spec.clone().phantom_check(PhantomCheck::Advisory);
        assert_eq!(refined, spec, "a signed route has no placeholder to check");
    }

    /// The signed constructor takes **no** inject mode — a signed route has no single
    /// injection location, and the type is what makes that unrepresentable rather than re-validated.
    #[test]
    fn signed_aws_carries_the_reference_and_no_inject_location() {
        let spec = RouteSpec::signed_aws(
            DestinationPattern::parse("*.amazonaws.com").unwrap(),
            Locator::parse_uri("aws://prod").unwrap(),
        );

        match spec.kind() {
            RouteKind::SignedAws { config, .. } => assert_eq!(config.scheme(), "aws"),
            other => panic!("expected a signed route, got {other:?}"),
        }
        // Clone + equality round-trip (every component derives Eq).
        assert_eq!(spec.clone(), spec);
    }

    /// The spec is only a pointer — its `Debug` must not leak the locator body (it derives from the
    /// redacting `Locator` Debug).
    #[test]
    fn spec_debug_does_not_leak_locator_body() {
        let spec = RouteSpec::opaque(
            DestinationPattern::parse("api.github.com").unwrap(),
            Locator::parse_uri("op://Private/GitHub/token").unwrap(),
            InjectMode::basic_auth(),
        );
        let rendered = format!("{spec:?}");
        assert!(!rendered.contains("Private"), "got {rendered}");
        assert!(rendered.contains("op://[REDACTED]"), "got {rendered}");
    }
}
