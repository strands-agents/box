//! The credential *reference*: the pointer to a secret.

use crate::sources::AWS_SCHEME;
use crate::{CredentialError, Result, redact_credential_ref};

/// A parsed credential reference.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Locator {
    /// URI form: a canonical locator string, stored verbatim (e.g. `op://vault/item/field`,
    /// `env://GITHUB_TOKEN`, `file:///etc/token`). The owning source parses its own structure.
    Uri(String),
}

impl Locator {
    /// Parse a URI-form reference (`op://…`, `env://VAR`, `file:///path`, `aws://[profile]`).
    ///
    /// An empty body is accepted only for the `aws` scheme, where `aws://` names the AWS default
    /// credential provider chain (docs/design/decisions.md). Every other scheme refuses an empty
    /// body as a malformed reference.
    pub fn parse_uri(s: &str) -> Result<Self> {
        match s.split_once("://") {
            Some((scheme, rest))
                if !scheme.is_empty() && (!rest.is_empty() || scheme == AWS_SCHEME) =>
            {
                Ok(Locator::Uri(s.to_string()))
            }
            _ => Err(CredentialError::Credential(format!(
                "malformed credential reference (expected `scheme://locator`): {:?}",
                redact_credential_ref(s)
            ))),
        }
    }

    /// The routing key the source registry dispatches on: the URI **scheme**, the text before `://`.
    pub fn scheme(&self) -> &str {
        self.as_str()
            .split_once("://")
            .map_or("", |(scheme, _)| scheme)
    }

    /// The reference as written, which a diagnostic or an audit record redacts.
    pub(crate) fn as_str(&self) -> &str {
        let Self::Uri(uri) = self;
        uri
    }
}

impl std::fmt::Debug for Locator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Keep the scheme (the useful routing kind), redact the locator body — a locator can
        // disclose vault/item structure.
        f.debug_tuple("Uri")
            .field(&redact_credential_ref(self.as_str()))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_uri_accepts_any_scheme_and_reports_it() {
        for (uri, scheme) in [
            ("op://Private/GitHub/token", "op"),
            ("env://GITHUB_TOKEN", "env"),
            ("file:///etc/secret", "file"),
        ] {
            let loc = Locator::parse_uri(uri).unwrap();
            assert_eq!(loc, Locator::Uri(uri.to_string()));
            // The routing key is the scheme; the shared contract never interprets the body.
            assert_eq!(loc.scheme(), scheme);
        }
    }

    #[test]
    fn parse_uri_rejects_malformed() {
        for bad in [
            "",                  // empty
            "GITHUB_TOKEN",      // no scheme separator
            "://orphan",         // empty scheme
            "op://",             // empty locator body (only `aws` accepts one)
            "env://",            // empty locator body
            "file://",           // empty locator body
            "no-separator-here", // no `://`
        ] {
            assert!(
                Locator::parse_uri(bad).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
    }

    /// A bare `aws://` parses, and its scheme is `aws`: the one empty-body form, naming the default
    /// credential provider chain.
    #[test]
    fn parse_uri_accepts_bare_aws() {
        let loc = Locator::parse_uri("aws://").expect("a bare aws:// parses");
        assert_eq!(loc, Locator::Uri("aws://".to_string()));
        assert_eq!(loc.scheme(), "aws");
    }

    // --- Debug redaction: a reference is disclosure-sensitive -----------------

    #[test]
    fn uri_debug_keeps_scheme_hides_body() {
        let loc = Locator::parse_uri("op://Private/GitHub/token").unwrap();
        let rendered = format!("{loc:?}");
        assert!(rendered.contains("op://[REDACTED]"), "got {rendered}");
        // The specific locator body must never survive Debug.
        assert!(!rendered.contains("Private"));
        assert!(!rendered.contains("GitHub"));
    }
}
