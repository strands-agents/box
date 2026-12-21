//! The declared fields of a JSON request body, read whole on a matching route for policy.
//!
//! | Item | Role |
//! |---|---|
//! | [`HttpBodyRoute`] | which requests a declaration reads, and the fields it reads |
//! | [`HttpBodyField`] | one declared field a body carried, with its typed value |
//! | [`HttpBodyRefusal`] | why a body on a matching route was not read, for a policy denial |
//! | [`HttpBody`] | what an `HttpRequest` attempt carries: the fields, or the refusal |

use std::fmt;

use serde_json::Value;

use crate::boundary::HeaderMap;

/// The type a declared body field must have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HttpBodyKind {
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
pub struct HttpBodyFieldSpec {
    /// The attribute a rule reads as `context.input.body.<name>`.
    pub name: String,
    /// The RFC 6901 JSON pointer that locates the value in the body.
    pub pointer: String,
    /// The type the value must have.
    pub kind: HttpBodyKind,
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
    /// A route over `destinations`, each a destination pattern as `[egress.<name>]` writes one, or
    /// why it cannot be one: a pattern that does not parse, no method, or a zero `max_bytes`.
    pub fn new(
        destinations: &[String],
        methods: Vec<String>,
        max_bytes: usize,
        fields: Vec<HttpBodyFieldSpec>,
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
            fields,
        })
    }

    /// Whether a request with `method` to `destination` is one this route reads.
    pub fn matches(&self, method: &str, destination: &credentials::Destination<'_>) -> bool {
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
        let document: Value = serde_json::from_slice(body).map_err(|_| HttpBodyRefusal::NotJson)?;
        if !document.is_object() {
            return Err(HttpBodyRefusal::NotObject);
        }
        if crate::mcp::refuse_duplicate_mcp_keys(body).is_err() {
            return Err(HttpBodyRefusal::DuplicateKey);
        }
        if keys_differ_only_in_case(&document) {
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
#[non_exhaustive]
pub enum HttpBodyValue {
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
    pub name: String,
    /// The value the body carried at the field's pointer.
    pub value: HttpBodyValue,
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
#[non_exhaustive]
pub enum HttpBodyRefusal<'a> {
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
    /// One object in the body names two keys that differ only in case, which a server that
    /// matches keys without regard to case can read as one.
    CaseFoldedKey,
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
                "the body names two keys in an object that differ only in case, so servers can \
                 disagree on its value",
            ),
            Self::WrongType { field, expected } => {
                write!(formatter, "body field `{field}` is not {expected}")
            }
        }
    }
}

/// Whether any object in `value` holds two keys that are equal once each is lowercased.
fn keys_differ_only_in_case(value: &Value) -> bool {
    match value {
        Value::Object(object) => {
            let mut seen = std::collections::BTreeSet::new();
            object.keys().any(|key| !seen.insert(key.to_lowercase()))
                || object.values().any(keys_differ_only_in_case)
        }
        Value::Array(items) => items.iter().any(keys_differ_only_in_case),
        _ => false,
    }
}

/// What an `HttpRequest` attempt to a declared route carries about its body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HttpBody<'a> {
    /// The body was read: each declared field it carried, with its value.
    Fields(&'a [HttpBodyField]),
    /// The body was not read, so policy must deny the request.
    Refused(HttpBodyRefusal<'a>),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(fields: &[(&str, &str, HttpBodyKind)]) -> HttpBodyRoute {
        HttpBodyRoute::new(
            &["api.example.com/v1/".to_string()],
            vec!["POST".to_string()],
            80,
            fields
                .iter()
                .map(|(name, pointer, kind)| HttpBodyFieldSpec {
                    name: (*name).to_string(),
                    pointer: (*pointer).to_string(),
                    kind: *kind,
                })
                .collect(),
        )
        .unwrap()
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
                Vec::new(),
            )
        };
        assert!(new(&["api.example.com"], &["POST"], 1).is_ok());
        assert!(new(&[], &["POST"], 1).is_err());
        assert!(new(&["api.example.com"], &[], 1).is_err());
        assert!(new(&["api.example.com"], &["POST"], 0).is_err());
        assert!(new(&["*.*.example.com"], &["POST"], 1).is_err());
    }

    fn read(route: &HttpBodyRoute, body: &str) -> Result<Vec<HttpBodyField>, String> {
        route
            .read(&HeaderMap::new(), body.as_bytes(), false)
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
                r#"{"v":"a","n":[{"k":1,"K":"secret"}]}"#,
                "the body names two keys in an object that differ only in case, so servers can \
                 disagree on its value",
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
            let headers =
                HeaderMap::from_pairs([("Content-Encoding".to_string(), value.to_string())]);
            assert_eq!(
                route.read(&headers, br#"{"v":"a"}"#, false).is_err(),
                refused,
                "{value}"
            );
        }
    }

    #[test]
    fn debug_names_a_field_and_never_its_value() {
        let field = HttpBodyField {
            name: "space".into(),
            value: HttpBodyValue::String("secret-space".into()),
        };
        let printed = format!("{:?}", HttpBody::Fields(std::slice::from_ref(&field)));
        assert!(printed.contains("space"), "{printed}");
        assert!(!printed.contains("secret-space"), "{printed}");
    }
}
