//! Fail-closed, typed error model for the proxy — [`ProxyError`].

/// Fail-closed, typed error model for the proxy.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProxyError {
    /// A config-load failure, fail closed: a malformed route, a `Control` needing more visibility
    /// than the interceptor can ever provide, or a route requiring interception while
    /// `tls-intercept` is off. Wraps the vault's [`CredentialError`](credentials::CredentialError)
    /// when a credential route cannot be built.
    #[error("invalid proxy config: {0}")]
    Config(String),

    /// The listener could not bind its localhost address.
    #[error("proxy bind failed: {0}")]
    Bind(String),

    /// A generic egress control denied the exchange → HTTP 403.
    #[error("control denied: {0}")]
    ControlDenied(String),

    /// The upstream connection failed → HTTP 502.
    #[error("upstream connect failed: {0}")]
    UpstreamConnect(String),

    /// A TLS-interception / MITM machinery failure → HTTP 502.
    #[error("intercept error: {0}")]
    Intercept(String),

    /// A response breached a configured size/content limit → HTTP 502.
    #[error("response limit exceeded: {0}")]
    ResponseLimit(String),

    /// An underlying I/O failure.
    #[error("io error: {0}")]
    Io(String),

    /// A failure whose [`FailureCategory`] was known where it happened; displays as the failure.
    #[error("{1}")]
    Classified(FailureCategory, Box<ProxyError>),
}

/// Why the gateway could not complete a request it did not refuse, as the one word it tells the
/// workload in place of the failure's own text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FailureCategory {
    /// The host's name did not resolve.
    DidNotResolve,
    /// The host refused the connection.
    Refused,
    /// The network or host was unreachable.
    Unreachable,
    /// The connection or the exchange ran out of time.
    TimedOut,
    /// The host's certificate has expired.
    CertificateExpired,
    /// The host's certificate does not name the host.
    CertificateWrongName,
    /// The host's certificate comes from an issuer the gateway does not trust.
    CertificateUnknownIssuer,
    /// The host's certificate was refused for another reason.
    CertificateRefused,
    /// The TLS handshake with the host failed.
    TlsHandshake,
    /// The host closed the connection without replying.
    ClosedWithoutReply,
    /// The connection dropped part way through the response.
    DroppedMidResponse,
    /// The response broke one of the gateway's limits.
    ResponseTooLarge,
    /// Any other failure, including one inside the gateway.
    CouldNotComplete,
}

impl FailureCategory {
    /// Every category, in a fixed order.
    pub const ALL: &'static [FailureCategory] = &[
        Self::DidNotResolve,
        Self::Refused,
        Self::Unreachable,
        Self::TimedOut,
        Self::CertificateExpired,
        Self::CertificateWrongName,
        Self::CertificateUnknownIssuer,
        Self::CertificateRefused,
        Self::TlsHandshake,
        Self::ClosedWithoutReply,
        Self::DroppedMidResponse,
        Self::ResponseTooLarge,
        Self::CouldNotComplete,
    ];

    /// The word the gateway writes as the body of its failure response.
    pub const fn word(self) -> &'static str {
        match self {
            Self::DidNotResolve => "did-not-resolve",
            Self::Refused => "connection-refused",
            Self::Unreachable => "unreachable",
            Self::TimedOut => "timed-out",
            Self::CertificateExpired => "certificate-expired",
            Self::CertificateWrongName => "certificate-wrong-name",
            Self::CertificateUnknownIssuer => "certificate-unknown-issuer",
            Self::CertificateRefused => "certificate-refused",
            Self::TlsHandshake => "tls-handshake-failed",
            Self::ClosedWithoutReply => "closed-without-reply",
            Self::DroppedMidResponse => "dropped-mid-response",
            Self::ResponseTooLarge => "response-too-large",
            Self::CouldNotComplete => "could-not-complete",
        }
    }

    /// The category a failure response's `word` names; `None` for any other text.
    pub fn from_word(word: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|category| category.word() == word)
    }

    /// The fixed phrase a message to the workload uses for this category.
    pub const fn phrase(self) -> &'static str {
        match self {
            Self::DidNotResolve => "the host did not resolve",
            Self::Refused => "the connection was refused",
            Self::Unreachable => "the network was unreachable",
            Self::TimedOut => "it timed out",
            Self::CertificateExpired => "the host's certificate has expired",
            Self::CertificateWrongName => "the host's certificate is for a different name",
            Self::CertificateUnknownIssuer => {
                "the host's certificate has an issuer the gateway does not trust"
            }
            Self::CertificateRefused => "the host's certificate was refused",
            Self::TlsHandshake => "the TLS handshake failed",
            Self::ClosedWithoutReply => "the connection closed without a reply",
            Self::DroppedMidResponse => "the connection dropped during the response",
            Self::ResponseTooLarge => "the response was too large",
            Self::CouldNotComplete => "the request could not be completed",
        }
    }

    /// The category of a connect or exchange that failed with `kind` and no finer cause.
    pub fn of_kind(kind: std::io::ErrorKind) -> Self {
        use std::io::ErrorKind;
        match kind {
            ErrorKind::TimedOut | ErrorKind::WouldBlock => Self::TimedOut,
            ErrorKind::ConnectionRefused => Self::Refused,
            ErrorKind::HostUnreachable
            | ErrorKind::NetworkUnreachable
            | ErrorKind::AddrNotAvailable => Self::Unreachable,
            ErrorKind::UnexpectedEof
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe => Self::ClosedWithoutReply,
            _ => Self::CouldNotComplete,
        }
    }
}

/// The header naming a response as the gateway's own.
///
/// The gateway forges the origin's leaf certificate on interception, so a response it synthesises
/// inside its own tunnel is otherwise indistinguishable from the origin answering with the same
/// status. Set on the responses the gateway originates and on nothing it relays, so there is no
/// upstream hop to forward it to. A trusted client turns a response carrying it into an error and
/// never renders it.
pub const PROXY_ORIGIN_HEADER: &str = "x-strands-box-egress";

/// The [`PROXY_ORIGIN_HEADER`] value on a refusal the gateway writes.
pub const PROXY_ORIGIN_VALUE: &str = "refused";

/// The [`PROXY_ORIGIN_HEADER`] value on a failure the gateway writes, for a request it did not
/// refuse but could not complete.
pub(crate) const PROXY_FAILURE_VALUE: &str = "failed";

impl ProxyError {
    /// The HTTP status code this error maps to when the proxy must answer the workload: `403` for
    /// a control denial, `502` for an upstream/intercept/response-limit or I/O failure, `503` for a
    /// config/bind failure.
    pub fn http_status(&self) -> u16 {
        match self {
            ProxyError::ControlDenied(_) => 403,
            ProxyError::UpstreamConnect(_)
            | ProxyError::Intercept(_)
            | ProxyError::ResponseLimit(_)
            | ProxyError::Io(_) => 502,
            ProxyError::Config(_) | ProxyError::Bind(_) => 503,
            ProxyError::Classified(_, error) => error.http_status(),
        }
    }

    /// This error marked with the `category` known where it happened.
    pub fn classified(self, category: FailureCategory) -> Self {
        ProxyError::Classified(category, Box::new(self))
    }

    /// The category the workload is told for this error.
    pub fn category(&self) -> FailureCategory {
        match self {
            ProxyError::Classified(category, _) => *category,
            ProxyError::ResponseLimit(_) => FailureCategory::ResponseTooLarge,
            _ => FailureCategory::CouldNotComplete,
        }
    }
}

/// A mapping failure preserves the vault's fail-closed reason — and
/// its `Display` never renders secret material, so this wrapper does not either.
impl From<credentials::CredentialError> for ProxyError {
    fn from(err: credentials::CredentialError) -> Self {
        ProxyError::Config(format!("route mapping failed: {err}"))
    }
}

/// Convenience alias for the crate's fallible operations.
pub type Result<T> = std::result::Result<T, ProxyError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_status_mapping() {
        assert_eq!(ProxyError::ControlDenied("x".into()).http_status(), 403);
        assert_eq!(ProxyError::UpstreamConnect("x".into()).http_status(), 502);
        assert_eq!(ProxyError::ResponseLimit("x".into()).http_status(), 502);
        assert_eq!(ProxyError::Config("x".into()).http_status(), 503);
        assert_eq!(ProxyError::Bind("x".into()).http_status(), 503);
    }

    /// Each category has its own word and reads back from it, so a client can name the failure
    /// from the body alone; any other text names none.
    #[test]
    fn every_category_word_reads_back_as_its_category() {
        let mut words = std::collections::HashSet::new();
        for &category in FailureCategory::ALL {
            assert!(
                words.insert(category.word()),
                "{category:?} shares its word"
            );
            assert_eq!(FailureCategory::from_word(category.word()), Some(category));
        }
        assert_eq!(
            FailureCategory::from_word("upstream connect failed: resolving x"),
            None
        );
    }

    /// A classified error keeps the reason, status, and category it was made with, so the
    /// operator's line is unchanged while the workload is told the category.
    #[test]
    fn a_classified_error_keeps_its_reason_status_and_category() {
        let error =
            ProxyError::Io("upstream deadline passed".into()).classified(FailureCategory::TimedOut);
        assert_eq!(error.to_string(), "io error: upstream deadline passed");
        assert_eq!(error.http_status(), 502);
        assert_eq!(error.category(), FailureCategory::TimedOut);
        assert_eq!(
            ProxyError::Io("x".into()).category(),
            FailureCategory::CouldNotComplete
        );
        assert_eq!(
            ProxyError::ResponseLimit("x".into()).category(),
            FailureCategory::ResponseTooLarge
        );
    }

    #[test]
    fn credential_error_maps_to_config_fail_closed() {
        let err = credentials::CredentialError::Credential("bad".into());
        assert!(matches!(ProxyError::from(err), ProxyError::Config(_)));
    }
}
