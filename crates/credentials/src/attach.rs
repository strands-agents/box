//! The request-leg vocabulary: what the vault is shown, and what it answers with.

use zeroize::Zeroizing;

use crate::Destination;

/// An outbound request, as much of it as the vault needs to decide what to attach.
#[derive(Debug, Clone, Copy)]
pub struct Outbound<'a> {
    /// The concrete destination this request is bound for.
    pub destination: Destination<'a>,
    /// The HTTP method, for signing.
    pub method: &'a str,
    /// The absolute request URL, for signing.
    pub url: &'a str,
    /// The raw query string, with no leading `?`.
    pub query: &'a str,
    /// The request headers, in wire order.
    pub headers: &'a [(String, String)],
    /// The request body, for the SigV4 payload hash.
    pub body: &'a [u8],
}

/// The marker a leaked secret is replaced with. Never the real bytes, and never the phantom either — a
/// redaction is the safest re-substitution.
pub(crate) const REDACTION: &str = "[REDACTED]";

/// The edits an outbound request needs before it goes upstream.
#[derive(Clone, PartialEq, Eq)]
pub struct Attachment {
    strip_headers: Vec<String>,
    set_headers: Vec<(String, Zeroizing<String>)>,
    rewrite_path: Option<Zeroizing<String>>,
    strip_query: Vec<String>,
    set_query: Vec<(String, Zeroizing<String>)>,
    advisory: Option<String>,
}

impl Attachment {
    pub(crate) fn new() -> Self {
        Self {
            strip_headers: Vec::new(),
            set_headers: Vec::new(),
            rewrite_path: None,
            strip_query: Vec::new(),
            set_query: Vec::new(),
            advisory: None,
        }
    }

    pub(crate) fn strip_header(&mut self, name: impl Into<String>) {
        let name = name.into();
        // The attach half of a strip-then-set pair already clears the header, so a duplicate strip for
        // the same name is dropped: the caller applies these verbatim, and two strips of one header is
        // a redundant edit rather than a coordinated one.
        if !self
            .strip_headers
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&name))
        {
            self.strip_headers.push(name);
        }
    }

    pub(crate) fn set_header(&mut self, name: impl Into<String>, value: Zeroizing<String>) {
        self.set_headers.push((name.into(), value));
    }

    pub(crate) fn rewrite_path(&mut self, path: Zeroizing<String>) {
        self.rewrite_path = Some(path);
    }

    pub(crate) fn strip_query_param(&mut self, name: impl Into<String>) {
        let name = name.into();
        if !self.strip_query.contains(&name) {
            self.strip_query.push(name);
        }
    }

    pub(crate) fn set_query_param(&mut self, name: impl Into<String>, value: Zeroizing<String>) {
        self.set_query.push((name.into(), value));
    }

    /// Header names to remove, before the sets are applied.
    pub fn strip_headers(&self) -> impl Iterator<Item = &str> {
        self.strip_headers.iter().map(String::as_str)
    }

    /// Headers to set, as `(name, value)`. The value carries the real credential.
    pub fn set_headers(&self) -> impl Iterator<Item = (&str, &Zeroizing<String>)> {
        self.set_headers
            .iter()
            .map(|(name, value)| (name.as_str(), value))
    }

    /// The path to rewrite the request to, when the credential attaches into the URL path.
    pub fn rewrite_path_to(&self) -> Option<&Zeroizing<String>> {
        self.rewrite_path.as_ref()
    }

    /// Query parameter names to remove, before the sets are applied.
    pub fn strip_query(&self) -> impl Iterator<Item = &str> {
        self.strip_query.iter().map(String::as_str)
    }

    /// Query parameters to set, as `(name, value)`. The value carries the real credential.
    pub fn set_query(&self) -> impl Iterator<Item = (&str, &Zeroizing<String>)> {
        self.set_query
            .iter()
            .map(|(name, value)| (name.as_str(), value))
    }

    /// Record that this attachment was made in advisory mode, against an absent or unrecognised
    /// placeholder. The `reason` is non-secret and names no placeholder value.
    pub(crate) fn note_advisory(&mut self, reason: impl Into<String>) {
        self.advisory = Some(reason.into());
    }

    /// The non-secret reason this was an advisory override, or `None` for a normal swap.
    pub fn advisory_reason(&self) -> Option<&str> {
        self.advisory.as_deref()
    }

    /// Whether this attachment asks for no edits at all.
    pub fn is_empty(&self) -> bool {
        self.strip_headers.is_empty()
            && self.set_headers.is_empty()
            && self.rewrite_path.is_none()
            && self.strip_query.is_empty()
            && self.set_query.is_empty()
    }
}

impl std::fmt::Debug for Attachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The names are non-secret routing information and print in the clear; every *value* carries
        // the credential and renders `[REDACTED]`.
        f.debug_struct("Attachment")
            .field("strip_headers", &self.strip_headers)
            .field(
                "set_headers",
                &self
                    .set_headers
                    .iter()
                    .map(|(name, _)| (name.as_str(), REDACTION))
                    .collect::<Vec<_>>(),
            )
            .field(
                "rewrite_path",
                &self.rewrite_path.as_ref().map(|_| REDACTION),
            )
            .field("strip_query", &self.strip_query)
            .field(
                "set_query",
                &self
                    .set_query
                    .iter()
                    .map(|(name, _)| (name.as_str(), REDACTION))
                    .collect::<Vec<_>>(),
            )
            .field("advisory", &self.advisory)
            .finish()
    }
}

/// Mask every stretch of `value` that any of `forms` covers with one marker, matching each form
/// against the original text, returning `None` when none appears. Each form comes with how many
/// bytes after each of its `%` match in either letter case.
pub(crate) fn mask_in_str<'a>(
    value: &str,
    forms: impl IntoIterator<Item = (&'a str, usize)>,
) -> Option<String> {
    // A form is whole characters and only its ASCII hex digits match in either case, so each
    // covered stretch is whole characters too.
    let forms = forms.into_iter().map(|(form, hex)| (form.as_bytes(), hex));
    mask_in_bytes(value.as_bytes(), forms)
        .map(|masked| String::from_utf8_lossy(&masked).into_owned())
}

/// Mask every stretch of `value` that any of `forms` covers with one marker, matching each form
/// against the original bytes, returning `None` when none appears.
pub(crate) fn mask_in_bytes<'a>(
    value: &[u8],
    forms: impl IntoIterator<Item = (&'a [u8], usize)>,
) -> Option<Vec<u8>> {
    // Byte ranges only, so no secret is copied. Every start is tried, so overlapping copies of
    // one form all count.
    let mut covered: Vec<(usize, usize)> = Vec::new();
    for (form, hex_after_percent) in forms.into_iter().filter(|(form, _)| !form.is_empty()) {
        covered.extend(
            value
                .windows(form.len())
                .enumerate()
                .filter(|(_, window)| {
                    crate::legs::is_spelled_by(form, hex_after_percent, |index| window[index])
                })
                .map(|(start, _)| (start, start + form.len())),
        );
    }
    if covered.is_empty() {
        return None;
    }
    covered.sort_unstable();
    let mut masked = Vec::with_capacity(value.len());
    let mut written = 0;
    let mut covered = covered.into_iter().peekable();
    while let Some((start, mut end)) = covered.next() {
        // Overlapping ranges merge under one marker. Touching ones keep a marker each, as the body
        // scrub writes them.
        while let Some((_, next_end)) = covered.next_if(|&(next_start, _)| next_start < end) {
            end = end.max(next_end);
        }
        masked.extend_from_slice(&value[written..start]);
        masked.extend_from_slice(REDACTION.as_bytes());
        written = end;
    }
    masked.extend_from_slice(&value[written..]);
    Some(masked)
}

/// Extract the `{}` slot of a `template` from a concrete `value`: match the fixed prefix and suffix
/// around the single `{}` marker and return the middle. `None` when the value does not fit.
pub(crate) fn extract_slot<'a>(template: &str, value: &'a str) -> Option<&'a str> {
    let (prefix, suffix) = template.split_once("{}")?;
    let rest = value.strip_prefix(prefix)?;
    rest.strip_suffix(suffix)
}

/// The value of query parameter `name` in `query` (`a=1&b=2` form), if present.
pub(crate) fn query_value<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    query.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (k == name).then_some(v)
    })
}

/// Whether any parameter of `query` names `name` once its key is decoded, with or without a value.
pub(crate) fn query_names(query: &str, name: &str) -> bool {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .any(|pair| decode_query_key(pair.split_once('=').map_or(pair, |(key, _)| key)) == name)
}

/// Decode one query-string key: `+` becomes a space and `%XX` its byte, in either case.
pub fn decode_query_key(key: &str) -> String {
    let bytes = key.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let escaped = (bytes[i] == b'%')
            .then(|| bytes.get(i + 1..i + 3))
            .flatten()
            .and_then(|hex| Some((hex_digit(hex[0])? << 4) | hex_digit(hex[1])?));
        match (bytes[i], escaped) {
            (_, Some(byte)) => {
                out.push(byte);
                i += 3;
            }
            (b'+', None) => {
                out.push(b' ');
                i += 1;
            }
            (byte, None) => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The value of one hex digit, either case.
fn hex_digit(byte: u8) -> Option<u8> {
    (byte as char).to_digit(16).map(|digit| digit as u8)
}

/// Look up a header value case-insensitively, matching HTTP semantics.
pub(crate) fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The secret-bearing accessors vend the wiped wrapper, so the default copy carries the wipe.
    #[test]
    fn the_secret_bearing_accessors_vend_the_wrapper_not_a_bare_str() {
        let mut attachment = Attachment::new();
        attachment.set_header("Authorization", Zeroizing::new("Bearer real".to_string()));
        attachment.rewrite_path(Zeroizing::new("/v1/real-secret-in-path".to_string()));
        attachment.set_query_param("api_key", Zeroizing::new("real-key".to_string()));

        // Each binding compiles only because the accessor yields the wrapper, not `&str`.
        let (name, value): (&str, &Zeroizing<String>) =
            attachment.set_headers().next().expect("one header");
        assert_eq!(name, "Authorization");
        assert_eq!(value.as_str(), "Bearer real");

        let path: &Zeroizing<String> = attachment.rewrite_path_to().expect("a path rewrite");
        assert_eq!(path.as_str(), "/v1/real-secret-in-path");

        let (name, value): (&str, &Zeroizing<String>) =
            attachment.set_query().next().expect("one query param");
        assert_eq!(name, "api_key");
        assert_eq!(value.as_str(), "real-key");
    }

    /// An `Attachment`'s `Debug` prints the routing names but never a value.
    #[test]
    fn attachment_debug_redacts_every_value() {
        let mut attachment = Attachment::new();
        attachment.strip_header("Authorization");
        attachment.set_header(
            "Authorization",
            Zeroizing::new("Bearer super-secret".to_string()),
        );
        attachment.rewrite_path(Zeroizing::new("/v1/super-secret/models".to_string()));
        attachment.set_query_param("api_key", Zeroizing::new("super-secret".to_string()));

        let rendered = format!("{attachment:?}");
        assert!(
            !rendered.contains("super-secret"),
            "secret leaked through Debug: {rendered}"
        );
        assert!(rendered.contains("Authorization"), "got {rendered}");
        assert!(rendered.contains("[REDACTED]"), "got {rendered}");
    }

    /// A duplicate strip of the same header is dropped — the caller applies these verbatim.
    /// The advisory note defaults absent and round-trips a non-secret reason.
    #[test]
    fn advisory_reason_defaults_none_and_round_trips() {
        let mut attachment = Attachment::new();
        assert_eq!(attachment.advisory_reason(), None);
        attachment.note_advisory("inject = always, against no placeholder token");
        assert_eq!(
            attachment.advisory_reason(),
            Some("inject = always, against no placeholder token")
        );
    }

    #[test]
    fn duplicate_header_strips_collapse() {
        let mut attachment = Attachment::new();
        attachment.strip_header("Authorization");
        attachment.strip_header("authorization");
        assert_eq!(attachment.strip_headers().count(), 1);
    }

    #[test]
    fn extract_slot_matches_prefix_and_suffix() {
        assert_eq!(extract_slot("Bearer {}", "Bearer abc"), Some("abc"));
        assert_eq!(extract_slot("/v1/{}/models", "/v1/abc/models"), Some("abc"));
        // A value that does not fit the template yields nothing.
        assert_eq!(extract_slot("Bearer {}", "Basic abc"), None);
        assert_eq!(extract_slot("no-slot", "anything"), None);
    }

    #[test]
    fn query_value_reads_the_named_parameter() {
        assert_eq!(query_value("a=1&api_key=k&b=2", "api_key"), Some("k"));
        assert_eq!(query_value("a=1", "missing"), None);
    }

    /// Every spelling the gateway's strip treats as `name` counts as naming it.
    #[test]
    fn query_names_matches_every_spelling_of_the_key() {
        for query in [
            "api_key=x",
            "a=1&api%5Fkey=x",
            "api%5fkey=x",
            "%61pi_key",
            "api_key",
        ] {
            assert!(query_names(query, "api_key"), "{query}");
        }
        assert!(query_names("api+key=x", "api key"));
        for query in [
            "",
            "a=1",
            "api_keys=x",
            "xapi_key=x",
            "api%5Gkey=x",
            "v=api_key",
        ] {
            assert!(!query_names(query, "api_key"), "{query}");
        }
    }

    /// Every form is found in the original value, so overlapping secrets leave no fragment, while
    /// matches that only touch keep a marker each.
    #[test]
    fn mask_in_str_masks_each_covered_stretch_once() {
        for (value, forms, expected) in [
            // Staggered overlap: chaining would leave `abc` or `xyz` behind.
            (
                "x abc123xyz y",
                &["abc123", "123xyz"][..],
                Some("x [REDACTED] y"),
            ),
            (
                "x abc123xyz y",
                &["123xyz", "abc123"][..],
                Some("x [REDACTED] y"),
            ),
            // Nested, in both orders.
            ("red-blue", &["red", "red-blue"][..], Some("[REDACTED]")),
            ("red-blue", &["red-blue", "red"][..], Some("[REDACTED]")),
            // Overlapping copies of one form.
            ("aaa", &["aa"][..], Some("[REDACTED]")),
            // Touching matches, and a form that appears twice.
            ("abcdef", &["abc", "def"][..], Some("[REDACTED][REDACTED]")),
            ("k=s;k=s", &["s"][..], Some("k=[REDACTED];k=[REDACTED]")),
            // A marker-like form is matched against the original, never against a marker.
            ("u:RED", &["u:RED", "RED"][..], Some("[REDACTED]")),
            // Multibyte text around a match keeps its characters.
            ("é-tok-é", &["tok"][..], Some("é-[REDACTED]-é")),
            ("ééé", &["éé"][..], Some("[REDACTED]")),
            ("clean", &["secret", ""][..], None),
        ] {
            assert_eq!(
                mask_in_str(value, forms.iter().map(|form| (*form, 0))).as_deref(),
                expected,
                "{value} {forms:?}"
            );
        }
    }

    #[test]
    fn header_value_is_case_insensitive() {
        let headers = vec![("Authorization".to_string(), "Bearer x".to_string())];
        assert_eq!(header_value(&headers, "authorization"), Some("Bearer x"));
        assert_eq!(header_value(&headers, "AUTHORIZATION"), Some("Bearer x"));
        assert_eq!(header_value(&headers, "x-api-key"), None);
    }
}
