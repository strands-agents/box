//! CONNECT parsing and the caller check.

use std::net::IpAddr;

use crate::capability::{is_bindable_host, normalize_host};

use super::SharedState;

/// A parsed CONNECT request: the target `host` and `port`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConnectRequest {
    /// The target host from the CONNECT authority.
    pub(crate) host: String,
    /// The target port from the CONNECT authority.
    pub(crate) port: u16,
}

/// Parse an HTTP authority into an unbracketed host and port.
pub(crate) fn parse_authority(authority: &str, default_port: Option<u16>) -> Option<(String, u16)> {
    let authority = authority.trim_matches(|character| matches!(character, ' ' | '\t'));
    if authority.is_empty() {
        return None;
    }

    let (host, explicit_port) = if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &rest[..close];
        if !matches!(host.parse::<IpAddr>().ok(), Some(IpAddr::V6(_))) {
            return None;
        }
        let suffix = &rest[close + 1..];
        let port = if suffix.is_empty() {
            None
        } else {
            Some(parse_port(suffix.strip_prefix(':')?)?)
        };
        (host, port)
    } else {
        if authority.bytes().filter(|byte| *byte == b':').count() > 1 {
            return None;
        }
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(parse_port(port)?)),
            None => (authority, None),
        }
    };

    // Normalize the host to the one spelling the policy decision, the DNS resolve, and the audit
    // record must agree on (trailing-dot trim + lowercase), THEN validate the normalized value.
    // Validating the raw form first would accept an all-dots host like `.` or `...` (non-empty,
    // ASCII, only `.`), which normalizes to the empty string — binding an empty `context.input.host`
    // and defeating `is_bindable_host`'s non-empty guarantee. Binding the raw form instead would let
    // a host `forbid` miss while DNS still reaches the host. A bare IP literal is unaffected (no
    // trailing dot; only IPv6 hex is case-folded, which is canonical).
    let host = normalize_host(host);
    if !is_bindable_host(&host) {
        return None;
    }
    Some((host, explicit_port.or(default_port)?))
}

/// Split a plain-HTTP absolute-form request target (`http://host[:port]/path?query`) into the
/// destination host, port, and the origin-form target (`/path?query`) to forward upstream.
///
/// Returns `None` for anything that is not an absolute `http` URL, so an origin-form request arriving
/// without a CONNECT (which names no destination) is refused rather than guessed at.
///
/// `https://` is refused too. This path forwards over a plaintext upstream, so forwarding an https
/// request would send it in cleartext to an origin that expects TLS — a silent downgrade. A real
/// HTTPS client reaches the proxy with CONNECT (the TLS path) and never here, so an `https://`
/// absolute-form request is illegitimate rather than something to forward unencrypted.
pub(crate) fn parse_absolute_target(target: &str) -> Option<(String, u16, String)> {
    let default_port = 80u16;
    let rest = target.strip_prefix("http://")?;
    // A fragment is a client-only construct (RFC 3986 §3.5) and must never reach an origin server, so
    // drop it before anything else. The authority then ends at the first `/` or `?`; a query with no
    // path still needs an origin-form target that begins with `/`.
    let rest = rest.split('#').next().unwrap_or(rest);
    let (authority, origin) = match rest.find(['/', '?']) {
        Some(index) if rest.as_bytes()[index] == b'/' => {
            (&rest[..index], rest[index..].to_string())
        }
        Some(index) => (&rest[..index], format!("/{}", &rest[index..])),
        None => (rest, "/".to_string()),
    };
    let (host, port) = parse_authority(authority, Some(default_port))?;
    Some((host, port, origin))
}

/// The port plain HTTP names when its URL names none.
pub(crate) const HTTP_PORT: u16 = 80;

/// The port an upgraded request is decided and dialed on.
pub(crate) const HTTPS_PORT: u16 = 443;

/// The destination a plain-HTTP request is decided and sent to, and whether its upstream leg speaks
/// TLS. A request to port 80 of a host in `upgrade_http` becomes the same host on port 443 over TLS;
/// every other request keeps its own destination and stays plaintext.
pub(crate) fn plain_destination(
    upgrade_http: &[String],
    host: String,
    port: u16,
) -> (ConnectRequest, bool) {
    let upgraded = port == HTTP_PORT && upgrade_http.iter().any(|listed| same_host(listed, &host));
    let port = if upgraded { HTTPS_PORT } else { port };
    (ConnectRequest { host, port }, upgraded)
}

/// Compare authority hosts without making DNS names case- or trailing-dot-sensitive. The
/// dot-insensitivity keeps the Host-header-vs-CONNECT binding check (`validate_request_binding`) in
/// agreement with the normalized `ConnectRequest.host`: a client may spell a trailing-dot FQDN on one
/// side and not the other, and both name the same host.
pub(super) fn same_host(left: &str, right: &str) -> bool {
    match (left.parse::<IpAddr>(), right.parse::<IpAddr>()) {
        (Ok(left), Ok(right)) => left == right,
        (Err(_), Err(_)) => left
            .trim_end_matches('.')
            .eq_ignore_ascii_case(right.trim_end_matches('.')),
        _ => false,
    }
}

fn parse_port(port: &str) -> Option<u16> {
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let port = port.parse::<u16>().ok()?;
    (port != 0).then_some(port)
}

/// The reason a caller whose `Proxy-Authorization` does not hold the expected token is refused.
const FOREIGN_PROXY_CREDENTIALS: &str = "the caller presented proxy credentials that are not this \
                                         box's, and the gateway serves only the processes of its \
                                         own box";

/// A caller that the gateway answers with the `407` challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Uninvited {
    /// It sent no `Proxy-Authorization`, as a client does before a proxy challenges it.
    NoCredentials,
    /// It sent a `Proxy-Authorization` that does not hold the expected token.
    OtherCredentials,
}

impl Uninvited {
    /// The reason the decision record states, or `None` for a caller that leaves no record.
    ///
    /// A caller with no credentials is at the first step of proxy authentication, and a client that
    /// answers the challenge was never refused. Only a caller that presents credentials of its own
    /// leaves a record.
    pub(crate) fn recorded_reason(self) -> Option<&'static str> {
        match self {
            Self::NoCredentials => None,
            Self::OtherCredentials => Some(FOREIGN_PROXY_CREDENTIALS),
        }
    }
}

/// The proof that a caller passed the caller check, which only [`check_caller`] makes.
pub(crate) struct Invited(());

/// The proof that a caller that presents `observed` in `Proxy-Authorization` passes the caller
/// check of `state`'s own configuration, or why the gateway challenges it.
pub(crate) fn check_caller(
    state: &SharedState,
    observed: Option<&str>,
) -> Result<Invited, Uninvited> {
    match uninvited(state.config.expected_token.as_deref(), observed) {
        None => Ok(Invited(())),
        Some(refusal) => Err(refusal),
    }
}

/// Why a caller that presents `observed` does not pass with `expected`, or `None` when it passes.
fn uninvited(expected: Option<&str>, observed: Option<&str>) -> Option<Uninvited> {
    let expected = expected?;
    let Some(observed) = observed else {
        return Some(Uninvited::NoCredentials);
    };
    (!same_bytes(presented_credentials(observed), expected)).then_some(Uninvited::OtherCredentials)
}

/// Why no caller could present `expected` and pass, or why any caller would, or `None` for a token
/// the gateway can start with.
pub(crate) fn expected_token_fault(expected: &str) -> Option<&'static str> {
    if expected.is_empty() {
        Some("is empty, and an empty Proxy-Authorization value would match it")
    } else if expected != expected.trim() {
        Some(
            "starts or ends with whitespace, which a Proxy-Authorization value never does, so no \
             caller could present it",
        )
    } else if !expected.bytes().all(is_header_text) {
        Some(
            "holds a character that the gateway does not read from a Proxy-Authorization value, so \
             no caller could present it",
        )
    } else if presented_credentials(expected) != expected {
        Some(
            "starts with a `Basic` or `Bearer` scheme, and the gateway compares what follows the \
             scheme, so a caller that presents it is refused; set the credentials alone",
        )
    } else {
        None
    }
}

/// Whether `byte` is one that a header value read as text can hold: visible ASCII, a space, or a tab.
fn is_header_text(byte: u8) -> bool {
    byte == b'\t' || (b' '..=b'~').contains(&byte)
}

/// The credentials in a `Proxy-Authorization` value: what follows a `Basic` or `Bearer` scheme, or
/// the whole value when it names neither.
fn presented_credentials(observed: &str) -> &str {
    match observed.split_once(' ') {
        Some((scheme, credentials))
            if scheme.eq_ignore_ascii_case("Basic") || scheme.eq_ignore_ascii_case("Bearer") =>
        {
            credentials.trim_start()
        }
        _ => observed,
    }
}

/// Whether `left` equals `right`, compared in a time that depends on their lengths alone.
fn same_bytes(left: &str, right: &str) -> bool {
    left.len() == right.len()
        && left
            .bytes()
            .zip(right.bytes())
            .fold(0, |difference, (left, right)| difference | (left ^ right))
            == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority_supports_default_and_explicit_ports() {
        // The host is normalized (lowercased) as it enters the gateway, so the policy decision, the
        // DNS resolve, and the audit record all see one spelling.
        assert_eq!(
            parse_authority("Api.Example.com", Some(443)),
            Some(("api.example.com".to_string(), 443))
        );
        assert_eq!(
            parse_authority("api.example.com:8443", Some(443)),
            Some(("api.example.com".to_string(), 8443))
        );
        assert_eq!(
            parse_authority("[2001:db8::1]", Some(443)),
            Some(("2001:db8::1".to_string(), 443))
        );
        assert!(parse_authority("2001:db8::1:443", None).is_none());
        // A CONNECT authority has no default port.
        assert!(parse_authority("no-port", None).is_none());
        assert_eq!(
            parse_authority("[2001:db8::1]:8443", None),
            Some(("2001:db8::1".to_string(), 8443))
        );
    }

    /// FIX A (finding 2): a trailing-dot FQDN or mixed case must normalize to the one spelling the
    /// policy decision and the DNS resolve agree on, so a host `forbid` cannot be dodged by appending
    /// `.` or re-casing.
    #[test]
    fn parse_authority_normalizes_trailing_dot_and_case() {
        let bare = parse_authority("httpbin.org", Some(443)).unwrap();
        let trailing_dot = parse_authority("httpbin.org.", Some(443)).unwrap();
        let mixed_case = parse_authority("Httpbin.Org", Some(443)).unwrap();
        let both = parse_authority("Httpbin.Org.", Some(443)).unwrap();
        assert_eq!(bare.0, "httpbin.org");
        assert_eq!(
            trailing_dot, bare,
            "a trailing-dot FQDN must bind the same host as the bare form"
        );
        assert_eq!(
            mixed_case, bare,
            "a mixed-case host must bind the same host as the lowercase form"
        );
        assert_eq!(
            both, bare,
            "trailing dot and case together still collapse to one host"
        );
    }

    /// FIX A edge: an all-dots host is non-empty and passes the raw `is_bindable_host` check, but
    /// normalizes to the empty string. Validating the normalized value refuses it, so no empty host
    /// is ever bound to `context.input.host` / the resolve / the audit legs.
    #[test]
    fn parse_authority_refuses_an_all_dots_host() {
        for authority in [".", "..", "...", ".:443", "...:8080"] {
            assert!(
                parse_authority(authority, Some(443)).is_none(),
                "an all-dots host normalizes to empty and must be refused: {authority:?}"
            );
        }
    }

    #[test]
    fn same_host_ignores_case_and_trailing_dot() {
        assert!(same_host("httpbin.org", "Httpbin.Org."));
        assert!(same_host("httpbin.org.", "httpbin.org"));
        assert!(!same_host("httpbin.org", "evil.org"));
    }

    #[test]
    fn absolute_target_splits_authority_from_origin() {
        // Path present: the authority ends at the `/`, and the origin keeps the whole path+query.
        assert_eq!(
            parse_absolute_target("http://example.com/mcp?x=1"),
            Some(("example.com".to_string(), 80, "/mcp?x=1".to_string()))
        );
        // No path: the origin defaults to `/`, and the default port follows the `http` scheme.
        assert_eq!(
            parse_absolute_target("http://example.com"),
            Some(("example.com".to_string(), 80, "/".to_string()))
        );
        // `https://` absolute-form is refused: the plain path forwards over plaintext, so it must not
        // downgrade an https request to cleartext against a TLS origin. A real HTTPS client uses
        // CONNECT and never reaches this path.
        assert!(parse_absolute_target("https://example.com").is_none());
        // Explicit port with a path.
        assert_eq!(
            parse_absolute_target("http://127.0.0.1:8931/mcp"),
            Some(("127.0.0.1".to_string(), 8931, "/mcp".to_string()))
        );
        // Query but NO path: the authority ends at `?`, and the origin is rebuilt with a leading `/`.
        assert_eq!(
            parse_absolute_target("http://example.com?foo=bar"),
            Some(("example.com".to_string(), 80, "/?foo=bar".to_string()))
        );
        // Fragment is client-only (RFC 3986 §3.5): it is dropped, never forwarded. With no path the
        // origin is just `/`.
        assert_eq!(
            parse_absolute_target("http://example.com#frag"),
            Some(("example.com".to_string(), 80, "/".to_string()))
        );
        // Fragment after a path/query: the path and query are kept, the fragment is dropped.
        assert_eq!(
            parse_absolute_target("http://example.com/mcp?x=1#frag"),
            Some(("example.com".to_string(), 80, "/mcp?x=1".to_string()))
        );
        // Not an absolute URL: an origin-form target names no destination and is refused.
        assert!(parse_absolute_target("/mcp?foo=bar").is_none());
    }

    /// Only port 80 of a listed host is upgraded, to 443 over TLS; the list matches as `same_host`.
    #[test]
    fn only_port_80_of_a_listed_host_is_upgraded_to_443() {
        let listed = vec!["static.rust-lang.org".to_string()];
        let upgraded = |host: &str, port| plain_destination(&listed, host.to_string(), port);
        let to = |host: &str, port| ConnectRequest {
            host: host.to_string(),
            port,
        };

        assert_eq!(
            upgraded("static.rust-lang.org", 80),
            (to("static.rust-lang.org", 443), true)
        );
        assert_eq!(
            upgraded("Static.Rust-Lang.Org.", 80),
            (to("Static.Rust-Lang.Org.", 443), true),
            "the list matches without regard to case or a trailing dot"
        );
        assert_eq!(
            upgraded("static.rust-lang.org", 8080),
            (to("static.rust-lang.org", 8080), false),
            "another port of a listed host stays plain"
        );
        assert_eq!(
            upgraded("static.rust-lang.org", 443),
            (to("static.rust-lang.org", 443), false),
            "an explicit `http://host:443` stays plain, as today"
        );
        assert_eq!(
            upgraded("example.com", 80),
            (to("example.com", 80), false),
            "an unlisted host stays plain"
        );
        assert_eq!(
            upgraded("rust-lang.org", 80),
            (to("rust-lang.org", 80), false),
            "a parent domain of a listed host is not listed"
        );
        assert_eq!(
            plain_destination(&[], "static.rust-lang.org".to_string(), 80),
            (to("static.rust-lang.org", 80), false),
            "an empty list upgrades nothing"
        );
    }

    /// A caller passes when no token is expected, or when it presents the expected token bare or
    /// after a `Basic` or `Bearer` scheme. Any other caller is challenged, and only one that presents
    /// credentials has a reason for a record.
    #[test]
    fn an_expected_token_passes_only_a_caller_that_presents_it() {
        let (absent, foreign) = (
            Some(Uninvited::NoCredentials),
            Some(Uninvited::OtherCredentials),
        );
        // The expected token, the `Proxy-Authorization` value, and the refusal.
        let cases = [
            (None, None, None),
            (None, Some("anything"), None),
            (Some("tok"), None, absent),
            (Some("tok"), Some(""), foreign),
            (Some("tok"), Some("tok"), None),
            (Some("tok"), Some("Bearer tok"), None),
            (Some("tok"), Some("Basic tok"), None),
            (Some("tok"), Some("basic  tok"), None),
            (Some("tok"), Some("BEARER tok"), None),
            (Some("tok"), Some("Basic"), foreign),
            (Some("tok"), Some("Basic tok "), foreign),
            (Some("tok"), Some("tik"), foreign),
            (Some("tok"), Some("Basic tik"), foreign),
            (Some("tok"), Some("Basic to"), foreign),
            (Some("tok"), Some("Basic tokk"), foreign),
            (Some("tok"), Some("Basic tok tok"), foreign),
            (Some("tok"), Some("Bearer wrong"), foreign),
            (Some("tok"), Some("Digest tok"), foreign),
            (Some("to k"), Some("to k"), None),
        ];
        let decided: Vec<_> = cases
            .iter()
            .map(|&(expected, observed, _)| (expected, observed, uninvited(expected, observed)))
            .collect();
        assert_eq!(decided, cases);

        assert_eq!(
            [absent, foreign].map(|caller| caller.and_then(Uninvited::recorded_reason)),
            [None, Some(FOREIGN_PROXY_CREDENTIALS)],
            "a caller with no credentials leaves no record"
        );
    }

    /// An expected token is a fault when an empty header would match it, or when no header that the
    /// gateway reads could match it. Every other token starts.
    #[test]
    fn an_expected_token_that_is_empty_or_that_no_caller_could_present_is_a_fault() {
        let (empty, edges, text, scheme) = (
            Some("is empty"),
            Some("starts or ends with whitespace"),
            Some("does not read from a Proxy-Authorization value"),
            Some("starts with a `Basic` or `Bearer` scheme"),
        );
        // The expected token, and the words its fault holds.
        let cases = [
            ("", empty),
            (" tok", edges),
            ("tok ", edges),
            ("tok\t", edges),
            ("tok\n", edges),
            ("to\nk", text),
            ("to\u{7f}k", text),
            ("t\u{f6}k", text),
            ("Basic dG9r", scheme),
            ("bearer tok", scheme),
            ("tok", None),
            ("to k", None),
            ("to\tk", None),
            ("Basic", None),
            ("Digest tok", None),
            ("Ym94OnRvaw==", None),
        ];
        for (expected, fault) in cases {
            let found = expected_token_fault(expected);
            assert_eq!(
                found.map(|found| fault.is_some_and(|fault| found.contains(fault))),
                fault.map(|_| true),
                "{expected:?}: {found:?}"
            );
            // A token with no fault is one that a caller can present and pass with.
            if fault.is_none() {
                assert_eq!(uninvited(Some(expected), Some(expected)), None);
                let with_scheme = format!("Basic {expected}");
                assert_eq!(uninvited(Some(expected), Some(&with_scheme)), None);
            }
        }
    }
}
