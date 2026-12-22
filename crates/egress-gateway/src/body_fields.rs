//! The declared fields of a JSON request body, read whole on a matching route for policy.
//!
//! | Item | Role |
//! |---|---|
//! | [`HttpBodyRoute`] | which requests a declaration reads, and the typed fields it reads |
//! | [`HttpBody`] | what an `HttpRequest` attempt carries: the fields read, or why none were |
//! | [`HttpBodyField`] | one declared field a body carried, read through its typed accessor |

use std::fmt;

use serde_json::Value;

use crate::boundary::HeaderMap;

/// The type a declared body field must have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HttpBodyKind {
    /// A JSON string.
    String,
    /// A JSON integer that fits an `i64`.
    Long,
    /// A JSON `true` or `false`.
    Bool,
    /// A JSON array whose every element is a string.
    StringSet,
}

impl fmt::Display for HttpBodyKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::String => "a string",
            Self::Long => "an integer that fits a signed 64-bit number",
            Self::Bool => "a boolean",
            Self::StringSet => "an array of strings",
        })
    }
}

/// One declared field: the name policy reads, the RFC 6901 pointer into the body, and its type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HttpBodyFieldSpec {
    /// The attribute a rule reads as `context.input.body.<name>`.
    pub(crate) name: String,
    /// The RFC 6901 JSON pointer that locates the value in the body.
    pub(crate) pointer: String,
    /// The type the value must have.
    pub(crate) kind: HttpBodyKind,
}

/// Which requests a declaration reads, and the fields it reads from each body.
#[derive(Debug, Clone)]
pub struct HttpBodyRoute {
    /// The destinations whose requests this route reads; any one matching selects the route.
    destinations: Vec<credentials::DestinationPattern>,
    /// The request methods this route reads, compared without regard to ASCII case.
    methods: Vec<String>,
    /// The largest body this route reads; a larger one is refused.
    max_bytes: usize,
    /// The fields this route reads.
    fields: Vec<HttpBodyFieldSpec>,
}

impl HttpBodyRoute {
    /// A route over `destinations`, each a destination pattern as `[egress.<name>]` writes one, that
    /// reads no field yet, or why it cannot be one: a pattern that does not parse, no method, or a
    /// zero `max_bytes`.
    pub fn new(
        destinations: &[String],
        methods: Vec<String>,
        max_bytes: usize,
    ) -> Result<Self, String> {
        let destinations = destinations
            .iter()
            .map(|destination| {
                credentials::DestinationPattern::parse(destination)
                    .map_err(|error| format!("destination {destination:?}: {error}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if destinations.is_empty() {
            return Err("a body route names no destination".to_string());
        }
        if methods.is_empty() {
            return Err("a body route names no method".to_string());
        }
        if max_bytes == 0 {
            return Err("a body route reads no byte".to_string());
        }
        Ok(Self {
            destinations,
            methods,
            max_bytes,
            fields: Vec::new(),
        })
    }

    /// This route, also reading `name` at the RFC 6901 `pointer` as a JSON string.
    #[must_use]
    pub fn string_field(self, name: &str, pointer: &str) -> Self {
        self.field(name, pointer, HttpBodyKind::String)
    }

    /// This route, also reading `name` at `pointer` as a JSON integer that fits an `i64`.
    #[must_use]
    pub fn long_field(self, name: &str, pointer: &str) -> Self {
        self.field(name, pointer, HttpBodyKind::Long)
    }

    /// This route, also reading `name` at `pointer` as a JSON `true` or `false`.
    #[must_use]
    pub fn bool_field(self, name: &str, pointer: &str) -> Self {
        self.field(name, pointer, HttpBodyKind::Bool)
    }

    /// This route, also reading `name` at `pointer` as a JSON array whose every element is a string.
    #[must_use]
    pub fn string_set_field(self, name: &str, pointer: &str) -> Self {
        self.field(name, pointer, HttpBodyKind::StringSet)
    }

    fn field(mut self, name: &str, pointer: &str, kind: HttpBodyKind) -> Self {
        self.fields.push(HttpBodyFieldSpec {
            name: name.to_string(),
            pointer: pointer.to_string(),
            kind,
        });
        self
    }

    /// Whether a request with `method` to `destination` is one this route reads.
    pub(crate) fn matches(&self, method: &str, destination: &credentials::Destination<'_>) -> bool {
        self.methods
            .iter()
            .any(|declared| declared.eq_ignore_ascii_case(method))
            && self
                .destinations
                .iter()
                .any(|pattern| pattern.matches(destination))
    }

    /// The declared fields of `body`, or why it is refused.
    ///
    /// `streamed` holds when the gateway could not hold the body whole, which is always larger than
    /// this route reads.
    #[cfg_attr(
        not(feature = "tls-intercept"),
        expect(dead_code, reason = "only the TLS-capable L7 leg reads a body")
    )]
    pub(crate) fn read<'a>(
        &'a self,
        headers: &HeaderMap,
        body: &[u8],
        streamed: bool,
    ) -> Result<Vec<HttpBodyField>, HttpBodyRefusal<'a>> {
        if streamed || body.len() > self.max_bytes {
            return Err(HttpBodyRefusal::TooLarge {
                max_bytes: self.max_bytes,
            });
        }
        if headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("content-encoding")
                && value
                    .split(',')
                    .map(str::trim)
                    .any(|coding| !coding.is_empty() && !coding.eq_ignore_ascii_case("identity"))
        }) {
            return Err(HttpBodyRefusal::Encoded);
        }
        if !is_json_content_type(headers) {
            return Err(HttpBodyRefusal::ContentType);
        }
        let document: Value = serde_json::from_slice(body).map_err(|_| HttpBodyRefusal::NotJson)?;
        if !document.is_object() {
            return Err(HttpBodyRefusal::NotObject);
        }
        if crate::mcp::refuse_duplicate_mcp_keys(body).is_err() {
            return Err(HttpBodyRefusal::DuplicateKey);
        }
        if self
            .fields
            .iter()
            .any(|spec| pointer_meets_a_folded_key(&document, &spec.pointer))
        {
            return Err(HttpBodyRefusal::CaseFoldedKey);
        }
        let mut fields = Vec::with_capacity(self.fields.len());
        for spec in &self.fields {
            let Some(found) = document.pointer(&spec.pointer) else {
                continue;
            };
            let wrong_type = || HttpBodyRefusal::WrongType {
                field: &spec.name,
                expected: spec.kind,
            };
            let value = match spec.kind {
                HttpBodyKind::String => {
                    HttpBodyValue::String(found.as_str().ok_or_else(wrong_type)?.to_string())
                }
                HttpBodyKind::Long => HttpBodyValue::Long(found.as_i64().ok_or_else(wrong_type)?),
                HttpBodyKind::Bool => HttpBodyValue::Bool(found.as_bool().ok_or_else(wrong_type)?),
                HttpBodyKind::StringSet => HttpBodyValue::StringSet(
                    found
                        .as_array()
                        .ok_or_else(wrong_type)?
                        .iter()
                        .map(|element| element.as_str().map(str::to_string))
                        .collect::<Option<Vec<_>>>()
                        .ok_or_else(wrong_type)?,
                ),
            };
            fields.push(HttpBodyField {
                name: spec.name.clone(),
                value,
            });
        }
        Ok(fields)
    }
}

/// The typed value of one declared body field.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum HttpBodyValue {
    /// A JSON string.
    String(String),
    /// A JSON integer that fits an `i64`.
    Long(i64),
    /// A JSON boolean.
    Bool(bool),
    /// A JSON array of strings, read as a set.
    StringSet(Vec<String>),
}

/// One declared field that a body carried, with its value.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpBodyField {
    /// The declared field name.
    pub(crate) name: String,
    /// The value the body carried at the field's pointer.
    pub(crate) value: HttpBodyValue,
}

impl HttpBodyField {
    /// The declared field name, as a rule reads it under `context.input.body`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The value, when the field is declared as a string.
    #[must_use]
    pub fn as_string(&self) -> Option<&str> {
        match &self.value {
            HttpBodyValue::String(value) => Some(value),
            _ => None,
        }
    }

    /// The value, when the field is declared as an integer.
    #[must_use]
    pub fn as_long(&self) -> Option<i64> {
        match self.value {
            HttpBodyValue::Long(value) => Some(value),
            _ => None,
        }
    }

    /// The value, when the field is declared as a boolean.
    #[must_use]
    pub fn as_bool(&self) -> Option<bool> {
        match self.value {
            HttpBodyValue::Bool(value) => Some(value),
            _ => None,
        }
    }

    /// The values, when the field is declared as an array of strings.
    #[must_use]
    pub fn as_string_set(&self) -> Option<&[String]> {
        match &self.value {
            HttpBodyValue::StringSet(values) => Some(values),
            _ => None,
        }
    }
}

impl fmt::Debug for HttpBodyField {
    /// The name in the clear, the value redacted: an attempt's `Debug` stays free of body content.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpBodyField")
            .field("name", &self.name)
            .field("value", &"<redacted>")
            .finish()
    }
}

/// Why a body on a matching route was not read; each reason names no body content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HttpBodyRefusal<'a> {
    /// The body is larger than the route reads, or too large for the gateway to hold.
    TooLarge {
        /// The largest body the route reads.
        max_bytes: usize,
    },
    /// The body carries a `Content-Encoding` other than `identity`.
    Encoded,
    /// The body is not JSON text.
    NotJson,
    /// The body is JSON, but not an object.
    NotObject,
    /// One object in the body names a key twice.
    DuplicateKey,
    /// An object a declared pointer walks through names another key that equals the pointer's
    /// own key once both are case-folded, which a server that matches keys without regard to case
    /// can read in its place.
    CaseFoldedKey,
    /// The request's `Content-Type` is missing, is not JSON, or names a charset other than UTF-8.
    ContentType,
    /// A declared field is present with another type, or is `null`.
    WrongType {
        /// The declared field name.
        field: &'a str,
        /// The declared type.
        expected: HttpBodyKind,
    },
}

impl fmt::Display for HttpBodyRefusal<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { max_bytes } => {
                write!(formatter, "the body is larger than {max_bytes} bytes")
            }
            Self::Encoded => formatter.write_str(
                "the body has a Content-Encoding other than identity, so the box cannot read it",
            ),
            Self::NotJson => formatter.write_str("the body is not JSON"),
            Self::NotObject => formatter.write_str("the body is not a JSON object"),
            Self::DuplicateKey => formatter.write_str(
                "the body names one key twice in an object, so servers can disagree on its value",
            ),
            Self::CaseFoldedKey => formatter.write_str(
                "the body names a key that differs from a declared field's key only in case, so \
                 servers can disagree on its value",
            ),
            Self::ContentType => formatter.write_str(
                "the request's Content-Type is not application/json or a +json type in UTF-8, so \
                 servers can read the body another way",
            ),
            Self::WrongType { field, expected } => {
                write!(formatter, "body field `{field}` is not {expected}")
            }
        }
    }
}

/// `key` case-folded: each character upper- then lowercased, twice, so `ſ` folds to `s`, the
/// Kelvin sign to `k`, and `ß` and `ẞ` to `ss`, as servers that match keys without regard to case
/// fold them. One pass leaves `ẞ` at `ß`; the second reaches the fixed point.
fn folded(key: &str) -> String {
    let once = |text: &str| -> String {
        text.chars()
            .flat_map(char::to_uppercase)
            .flat_map(char::to_lowercase)
            .collect()
    };
    once(&once(key))
}

/// Whether an object that `pointer` walks through, the root included, names a key other than the
/// pointer's own key there that folds to the same string.
fn pointer_meets_a_folded_key(document: &Value, pointer: &str) -> bool {
    let mut node = Some(document);
    for token in pointer.split('/').skip(1) {
        let token = token.replace("~1", "/").replace("~0", "~");
        match node {
            Some(Value::Object(object)) => {
                let wanted = folded(&token);
                if object
                    .keys()
                    .any(|key| *key != token && folded(key) == wanted)
                {
                    return true;
                }
                node = object.get(&token);
            }
            Some(Value::Array(items)) => {
                node = token
                    .parse::<usize>()
                    .ok()
                    .and_then(|index| items.get(index))
            }
            _ => return false,
        }
    }
    false
}

/// Whether `headers` carry one `Content-Type` that is `application/json` or a `+json` type, with
/// no charset or a UTF-8 one.
fn is_json_content_type(headers: &HeaderMap) -> bool {
    let mut values = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value);
    let (Some(value), None) = (values.next(), values.next()) else {
        return false;
    };
    let mut parts = value.split(';');
    let media = parts.next().unwrap_or_default().trim().to_ascii_lowercase();
    // RFC 9110 `token` characters only, so a `,` or a second `/` can't smuggle another media type
    // past this check to a server that splits the value differently.
    let token = |text: &str| {
        !text.is_empty()
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
    };
    let json = match media.split_once('/') {
        Some((kind, subtype)) => {
            token(kind)
                && token(subtype)
                && (media == "application/json"
                    || subtype
                        .strip_suffix("+json")
                        .is_some_and(|prefix| !prefix.is_empty()))
        }
        None => false,
    };
    json && parts.all(|parameter| match parameter.split_once('=') {
        Some((name, value)) if name.trim().eq_ignore_ascii_case("charset") => {
            value.trim().trim_matches('"').eq_ignore_ascii_case("utf-8")
        }
        _ => true,
    })
}

/// What an `HttpRequest` attempt to a declared route carries about its body: the declared fields
/// it carried, or why the gateway could not read it, in which case policy must deny the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpBody<'a>(BodyRead<'a>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyRead<'a> {
    Fields(&'a [HttpBodyField]),
    Refused(HttpBodyRefusal<'a>),
}

impl<'a> HttpBody<'a> {
    #[cfg_attr(
        not(feature = "tls-intercept"),
        expect(dead_code, reason = "only the TLS-capable L7 leg reads a body")
    )]
    pub(crate) fn read(read: Result<&'a [HttpBodyField], HttpBodyRefusal<'a>>) -> Self {
        Self(match read {
            Ok(fields) => BodyRead::Fields(fields),
            Err(refusal) => BodyRead::Refused(refusal),
        })
    }

    /// The declared fields the body carried, or `None` when the gateway could not read it.
    #[must_use]
    pub fn fields(&self) -> Option<&'a [HttpBodyField]> {
        match self.0 {
            BodyRead::Fields(fields) => Some(fields),
            BodyRead::Refused(_) => None,
        }
    }

    /// Why the gateway could not read the body, naming no body content, or `None` when it did.
    #[must_use]
    pub fn refusal(&self) -> Option<String> {
        match self.0 {
            BodyRead::Fields(_) => None,
            BodyRead::Refused(refusal) => Some(refusal.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(fields: &[(&str, &str, HttpBodyKind)]) -> HttpBodyRoute {
        let route = HttpBodyRoute::new(
            &["api.example.com/v1/".to_string()],
            vec!["POST".to_string()],
            80,
        )
        .unwrap();
        fields.iter().fold(route, |route, (name, pointer, kind)| {
            route.field(name, pointer, *kind)
        })
    }

    #[test]
    fn a_route_with_no_destination_method_or_byte_or_a_bad_pattern_is_refused() {
        let new = |destinations: &[&str], methods: &[&str], max_bytes| {
            HttpBodyRoute::new(
                &destinations
                    .iter()
                    .map(|d| d.to_string())
                    .collect::<Vec<_>>(),
                methods.iter().map(|m| m.to_string()).collect(),
                max_bytes,
            )
        };
        assert!(new(&["api.example.com"], &["POST"], 1).is_ok());
        assert!(new(&[], &["POST"], 1).is_err());
        assert!(new(&["api.example.com"], &[], 1).is_err());
        assert!(new(&["api.example.com"], &["POST"], 0).is_err());
        assert!(new(&["*.*.example.com"], &["POST"], 1).is_err());
    }

    fn json() -> HeaderMap {
        HeaderMap::from_pairs([("Content-Type".to_string(), "application/json".to_string())])
    }

    fn read(route: &HttpBodyRoute, body: &str) -> Result<Vec<HttpBodyField>, String> {
        route
            .read(&json(), body.as_bytes(), false)
            .map_err(|refusal| refusal.to_string())
    }

    #[test]
    fn a_route_matches_its_method_without_regard_to_case_and_its_destinations() {
        let route = route(&[]);
        let destination = |path| credentials::Destination {
            host: "api.example.com",
            port: 443,
            path,
        };
        assert!(route.matches("POST", &destination("/v1/search")));
        assert!(route.matches("post", &destination("/v1/search")));
        assert!(!route.matches("GET", &destination("/v1/search")));
        assert!(!route.matches("POST", &destination("/v2/search")));
    }

    #[test]
    fn each_declared_type_is_read_and_a_missing_field_is_left_out() {
        let route = route(&[
            ("space", "/filter/space", HttpBodyKind::String),
            ("limit", "/limit", HttpBodyKind::Long),
            ("draft", "/draft", HttpBodyKind::Bool),
            ("labels", "/labels", HttpBodyKind::StringSet),
            ("absent", "/nowhere/at/all", HttpBodyKind::String),
        ]);
        let fields = read(
            &route,
            r#"{"filter":{"space":"X"},"limit":5,"draft":true,"labels":["a","b"]}"#,
        )
        .expect("the body reads");
        assert_eq!(
            fields,
            vec![
                HttpBodyField {
                    name: "space".into(),
                    value: HttpBodyValue::String("X".into())
                },
                HttpBodyField {
                    name: "limit".into(),
                    value: HttpBodyValue::Long(5)
                },
                HttpBodyField {
                    name: "draft".into(),
                    value: HttpBodyValue::Bool(true)
                },
                HttpBodyField {
                    name: "labels".into(),
                    value: HttpBodyValue::StringSet(vec!["a".into(), "b".into()])
                },
            ]
        );
    }

    #[test]
    fn a_field_of_another_type_or_null_is_refused() {
        for (kind, body) in [
            (HttpBodyKind::String, r#"{"v":1}"#),
            (HttpBodyKind::String, r#"{"v":null}"#),
            (HttpBodyKind::Long, r#"{"v":1.5}"#),
            (HttpBodyKind::Long, r#"{"v":"1"}"#),
            (HttpBodyKind::Long, r#"{"v":9223372036854775808}"#),
            (HttpBodyKind::Bool, r#"{"v":"true"}"#),
            (HttpBodyKind::StringSet, r#"{"v":["a",1]}"#),
            (HttpBodyKind::StringSet, r#"{"v":"a"}"#),
        ] {
            let error = read(&route(&[("v", "/v", kind)]), body).expect_err(body);
            assert_eq!(error, format!("body field `v` is not {kind}"), "{body}");
        }
    }

    #[test]
    fn a_body_the_box_cannot_judge_is_refused_without_quoting_it() {
        let route = route(&[("v", "/v", HttpBodyKind::String)]);
        for (body, reason) in [
            ("not json", "the body is not JSON"),
            ("", "the body is not JSON"),
            (r#"["secret"]"#, "the body is not a JSON object"),
            (
                r#"{"v":"a","v":"secret"}"#,
                "the body names one key twice in an object, so servers can disagree on its value",
            ),
            (
                r#"{"v":"a","\u0076":"secret"}"#,
                "the body names one key twice in an object, so servers can disagree on its value",
            ),
            (
                r#"{"v":"01234567890123456789012345678901234567890123456789012345678901234567890123456789"}"#,
                "the body is larger than 80 bytes",
            ),
        ] {
            assert_eq!(read(&route, body).expect_err(body), reason, "{body}");
        }
        assert_eq!(
            route.read(&HeaderMap::new(), b"{}", true),
            Err(HttpBodyRefusal::TooLarge { max_bytes: 80 }),
            "a body the gateway could not hold is too large"
        );
    }

    #[test]
    fn an_encoded_body_is_refused_and_identity_is_read() {
        let route = route(&[("v", "/v", HttpBodyKind::String)]);
        for (value, refused) in [
            ("gzip", true),
            ("identity, br", true),
            ("identity", false),
            ("Identity", false),
        ] {
            let headers = HeaderMap::from_pairs([
                ("Content-Type".to_string(), "application/json".to_string()),
                ("Content-Encoding".to_string(), value.to_string()),
            ]);
            assert_eq!(
                route.read(&headers, br#"{"v":"a"}"#, false).is_err(),
                refused,
                "{value}"
            );
        }
    }

    #[test]
    fn each_accessor_reads_only_its_own_type_and_a_body_is_fields_or_a_refusal() {
        let route = HttpBodyRoute::new(
            &["api.example.com/v1/".to_string()],
            vec!["POST".to_string()],
            80,
        )
        .unwrap()
        .string_field("s", "/s")
        .long_field("l", "/l")
        .bool_field("b", "/b")
        .string_set_field("t", "/t");
        let fields = read(&route, r#"{"s":"x","l":5,"b":true,"t":["a"]}"#).unwrap();
        let body = HttpBody::read(Ok(&fields));
        assert!(body.refusal().is_none());
        let fields = body.fields().unwrap();
        let names: Vec<_> = fields.iter().map(HttpBodyField::name).collect();
        assert_eq!(names, ["s", "l", "b", "t"]);
        let typed = |field: &HttpBodyField| {
            (
                field.as_string().is_some(),
                field.as_long().is_some(),
                field.as_bool().is_some(),
                field.as_string_set().is_some(),
            )
        };
        assert_eq!(typed(&fields[0]), (true, false, false, false));
        assert_eq!(fields[0].as_string(), Some("x"));
        assert_eq!(typed(&fields[1]), (false, true, false, false));
        assert_eq!(fields[1].as_long(), Some(5));
        assert_eq!(typed(&fields[2]), (false, false, true, false));
        assert_eq!(fields[2].as_bool(), Some(true));
        assert_eq!(typed(&fields[3]), (false, false, false, true));
        assert_eq!(fields[3].as_string_set(), Some(&["a".to_string()][..]));

        let refused = HttpBody::read(Err(HttpBodyRefusal::NotObject));
        assert!(refused.fields().is_none());
        assert_eq!(
            refused.refusal(),
            Some(HttpBodyRefusal::NotObject.to_string())
        );
    }

    #[test]
    fn debug_names_a_field_and_never_its_value() {
        let field = HttpBodyField {
            name: "space".into(),
            value: HttpBodyValue::String("secret-space".into()),
        };
        let printed = format!("{:?}", HttpBody::read(Ok(std::slice::from_ref(&field))));
        assert!(printed.contains("space"), "{printed}");
        assert!(!printed.contains("secret-space"), "{printed}");
    }

    #[test]
    fn a_key_that_folds_onto_a_declared_key_on_its_path_is_refused_and_one_elsewhere_is_read() {
        const FOLDED: &str = "the body names a key that differs from a declared field's key only \
                              in case, so servers can disagree on its value";
        let nested = route(&[("space", "/filter/space", HttpBodyKind::String)]);
        for body in [
            // `ſ` (U+017F) folds to `s`, as Go's encoding/json folds it.
            r#"{"filter":{"space":"eng","ſpace":"fin"}}"#,
            r#"{"filter":{"Space":"fin"}}"#,
            // The root and each object on the path are judged.
            r#"{"filter":{"space":"eng"},"Filter":{"space":"fin"}}"#,
        ] {
            assert_eq!(read(&nested, body).expect_err(body), FOLDED, "{body}");
        }
        // The Kelvin sign (U+212A) folds to `k`, and `ß` to `ss`.
        let kelvin = route(&[("kind", "/kind", HttpBodyKind::String)]);
        assert_eq!(
            read(&kelvin, "{\"kind\":\"a\",\"\u{212a}ind\":\"b\"}").unwrap_err(),
            FOLDED
        );
        let sharp = route(&[("street", "/straße", HttpBodyKind::String)]);
        assert_eq!(
            read(&sharp, r#"{"straße":"a","STRASSE":"b"}"#).unwrap_err(),
            FOLDED
        );
        // `ẞ` (U+1E9E) lowercases to `ß`, which one pass of the fold leaves unfolded.
        assert_eq!(
            read(&sharp, r#"{"straße":"a","straẞe":"b"}"#).unwrap_err(),
            FOLDED
        );
        // A pointer's `~1` and `~0` are unescaped before its key is compared, so a sibling of an
        // escaped key is judged against the key the pointer reads.
        let escaped = route(&[("ab", "/a~1b", HttpBodyKind::String)]);
        assert_eq!(
            read(&escaped, r#"{"a/b":"x","A/B":"y"}"#).unwrap_err(),
            FOLDED
        );
        // A fold-equal pair off every declared path is free-form payload, and is read.
        assert_eq!(
            read(&nested, r#"{"filter":{"space":"eng"},"n":{"ID":1,"id":2}}"#)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn a_pointer_reads_a_key_through_its_tilde_escapes() {
        let route = route(&[
            ("slash", "/a~1b", HttpBodyKind::String),
            ("tilde", "/c~0d", HttpBodyKind::String),
        ]);
        let fields = read(&route, r#"{"a/b":"x","c~d":"y"}"#).unwrap();
        let values: Vec<_> = fields
            .iter()
            .map(|field| (field.name.as_str(), field.value.clone()))
            .collect();
        assert!(
            values
                == [
                    ("slash", HttpBodyValue::String("x".to_string())),
                    ("tilde", HttpBodyValue::String("y".to_string())),
                ],
            "each escaped pointer reads its own key"
        );
    }

    #[test]
    fn a_body_whose_content_type_is_not_utf8_json_is_refused() {
        let route = route(&[("v", "/v", HttpBodyKind::String)]);
        let typed = |values: &[&str]| {
            HeaderMap::from_pairs(
                values
                    .iter()
                    .map(|value| ("Content-Type".to_string(), (*value).to_string())),
            )
        };
        for (values, refused) in [
            (&[][..], true),
            (&["application/x-www-form-urlencoded"][..], true),
            (&["text/plain"][..], true),
            (&["application/json; charset=latin1"][..], true),
            (&["application/jsonx"][..], true),
            (&["application/+json"][..], true),
            (&["application/json", "application/json"][..], true),
            (&["application/x-www-form-urlencoded,a/b+json"][..], true),
            (&["multipart/form-data,x/y+json"][..], true),
            (&["application/x-www-form-urlencoded/x+json"][..], true),
            (&["/x+json"][..], true),
            (&["application/vnd api+json"][..], true),
            (&["application/json"][..], false),
            (&["Application/JSON; charset=\"UTF-8\""][..], false),
            (&["application/vnd.api+json; version=2"][..], false),
        ] {
            let result = route.read(&typed(values), br#"{"v":"a"}"#, false);
            assert_eq!(
                result.is_err(),
                refused,
                "{values:?}: {:?}",
                result.as_ref().err().map(ToString::to_string)
            );
            if refused {
                assert_eq!(result.unwrap_err(), HttpBodyRefusal::ContentType);
            }
        }
    }
}
