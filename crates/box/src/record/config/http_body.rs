//! `[http-body.<label>]`: which JSON request-body fields `http:request` reads, behind
//! `http-body-conditions`.
//!
//! | Key | Meaning |
//! |---|---|
//! | `destinations` | the `[egress.<name>]` destination patterns whose requests this table reads |
//! | `methods` | the request methods this table reads |
//! | `max_bytes` | the largest body this table reads; a larger one is denied |
//! | `fields.<name>` | an RFC 6901 `pointer` into the body and the `type` a rule reads it as |

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;

/// The body size a table reads when it sets no `max_bytes`.
pub(crate) const DEFAULT_MAX_BYTES: usize = 64 * 1024;

/// One `[http-body.<label>]` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HttpBodyEntry {
    /// The destination patterns whose requests this table reads.
    #[serde(deserialize_with = "super::egress::destinations_without_trailing_dot")]
    pub(crate) destinations: Vec<String>,
    /// The request methods this table reads.
    pub(crate) methods: Vec<String>,
    /// The largest body this table reads.
    #[serde(default = "default_max_bytes")]
    pub(crate) max_bytes: usize,
    /// The fields this table reads, by the name a rule reads.
    pub(crate) fields: BTreeMap<String, HttpBodyField>,
}

fn default_max_bytes() -> usize {
    DEFAULT_MAX_BYTES
}

/// One `fields.<name>` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HttpBodyField {
    /// The RFC 6901 JSON pointer that locates the value.
    pub(crate) pointer: String,
    /// The type a rule reads the value as.
    #[serde(rename = "type")]
    pub(crate) kind: HttpBodyFieldType,
}

/// The `type` of one field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum HttpBodyFieldType {
    String,
    Long,
    Bool,
    StringSet,
}

/// The largest body any table may read: the most the egress gateway holds of one request.
fn read_limit() -> usize {
    egress_gateway::ResponseLimits::default().max_body_bytes
}

fn refuse(label: &str, reason: impl std::fmt::Display) -> ConfigError {
    ConfigError::Contract {
        reason: format!("`[http-body.{label}]` {reason}"),
    }
}

/// Refuse a table while `http-body-conditions` is off, and every table no run could honor.
pub(crate) fn validate(
    tables: &BTreeMap<String, HttpBodyEntry>,
    enabled: bool,
) -> Result<(), ConfigError> {
    if let Some(label) = tables.keys().next()
        && !enabled
    {
        return Err(refuse(
            label,
            "is experimental: set `http-body-conditions = true` in `[experimental-features]` to \
             load it",
        ));
    }
    for (label, entry) in tables {
        entry.validate(label)?;
    }
    declarations(tables)?;
    refuse_overlaps(tables)
}

impl HttpBodyEntry {
    fn validate(&self, label: &str) -> Result<(), ConfigError> {
        if label.is_empty()
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(refuse(
                label,
                "has a label other than letters, digits, `-`, and `_`",
            ));
        }
        if self.destinations.is_empty() {
            return Err(refuse(
                label,
                "has no `destinations`; it would read nothing",
            ));
        }
        for destination in &self.destinations {
            if let Some(reason) = super::egress::destination_refusal(
                destination,
                "destination must name something narrower: this matches every host, so it \
                 would read the body of every request — a wildcard needs a domain such as \
                 *.example.com",
            ) {
                return Err(refuse(
                    label,
                    format!("destination {destination:?}: {reason}"),
                ));
            }
        }
        if self.methods.is_empty() {
            return Err(refuse(label, "has no `methods`; it would read nothing"));
        }
        for method in &self.methods {
            if method.is_empty() || !method.bytes().all(is_token_byte) {
                return Err(refuse(
                    label,
                    format!("method {method:?} is not an HTTP method name"),
                ));
            }
        }
        if self.max_bytes == 0 || self.max_bytes > read_limit() {
            return Err(refuse(
                label,
                format!(
                    "`max_bytes` must be greater than 0 and at most {}, the most the gateway \
                     holds of one request",
                    read_limit()
                ),
            ));
        }
        if self.fields.is_empty() {
            return Err(refuse(label, "has no `fields`; it would read nothing"));
        }
        for (name, field) in &self.fields {
            if let Some(reason) = pointer_refusal(&field.pointer) {
                return Err(refuse(
                    label,
                    format!(
                        "field `{name}` pointer {:?} is not an RFC 6901 JSON pointer: {reason}",
                        field.pointer
                    ),
                ));
            }
        }
        Ok(())
    }

    /// This table as the route the gateway reads bodies by.
    fn route(&self) -> Result<egress_gateway::HttpBodyRoute, String> {
        let route = egress_gateway::HttpBodyRoute::new(
            &self.destinations,
            self.methods.clone(),
            self.max_bytes,
        )?;
        Ok(self.fields.iter().fold(route, |route, (name, field)| {
            let pointer = &field.pointer;
            match field.kind {
                HttpBodyFieldType::String => route.string_field(name, pointer),
                HttpBodyFieldType::Long => route.long_field(name, pointer),
                HttpBodyFieldType::Bool => route.bool_field(name, pointer),
                HttpBodyFieldType::StringSet => route.string_set_field(name, pointer),
            }
        }))
    }
}

/// Whether `byte` may appear in an HTTP token, which a method name is.
fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// Why `pointer` is not an RFC 6901 JSON pointer to a member, or `None` when it is one.
fn pointer_refusal(pointer: &str) -> Option<&'static str> {
    if !pointer.starts_with('/') {
        return Some("it must start with `/`; the whole body is an object, not a field");
    }
    let mut escaped = pointer.split('~').skip(1);
    if escaped.any(|rest| !rest.starts_with(['0', '1'])) {
        return Some("`~` must be followed by `0` or `1`");
    }
    None
}

/// The fields every table declares, as policy composes them, or a refusal of one name declared
/// with two types or one that is not a Cedar identifier.
pub(crate) fn declarations(
    tables: &BTreeMap<String, HttpBodyEntry>,
) -> Result<policy::HttpBodyFields, ConfigError> {
    let mut seen: BTreeMap<&str, (&str, HttpBodyFieldType)> = BTreeMap::new();
    for (label, entry) in tables {
        for (name, field) in &entry.fields {
            if let Some((first, kind)) = seen.insert(name, (label, field.kind))
                && kind != field.kind
            {
                return Err(refuse(
                    label,
                    format!(
                        "field `{name}` has type {:?}, but `[http-body.{first}]` declares it as \
                         {:?}; one name has one type in every table",
                        type_name(field.kind),
                        type_name(kind)
                    ),
                ));
            }
        }
    }
    let mut declared = policy::HttpBodyFields::default();
    for (name, field) in tables.values().flat_map(|entry| entry.fields.iter()) {
        match field.kind {
            HttpBodyFieldType::String => declared.add_string(name),
            HttpBodyFieldType::Long => declared.add_long(name),
            HttpBodyFieldType::Bool => declared.add_bool(name),
            HttpBodyFieldType::StringSet => declared.add_string_set(name),
        }
        .map_err(|error| ConfigError::Contract {
            reason: format!("`[http-body]`: {error}"),
        })?;
    }
    Ok(declared)
}

fn type_name(kind: HttpBodyFieldType) -> &'static str {
    match kind {
        HttpBodyFieldType::String => "string",
        HttpBodyFieldType::Long => "long",
        HttpBodyFieldType::Bool => "bool",
        HttpBodyFieldType::StringSet => "string_set",
    }
}

/// Refuse two tables that could both read one request: a method in common and destinations that
/// overlap.
fn refuse_overlaps(tables: &BTreeMap<String, HttpBodyEntry>) -> Result<(), ConfigError> {
    let entries: Vec<_> = tables.iter().collect();
    for (index, (first_label, first)) in entries.iter().enumerate() {
        for (second_label, second) in &entries[index + 1..] {
            let shares_a_method = first.methods.iter().any(|method| {
                second
                    .methods
                    .iter()
                    .any(|other| other.eq_ignore_ascii_case(method))
            });
            if !shares_a_method {
                continue;
            }
            for one in &first.destinations {
                for other in &second.destinations {
                    let (Ok(one_pattern), Ok(other_pattern)) = (
                        credentials::DestinationPattern::parse(one),
                        credentials::DestinationPattern::parse(other),
                    ) else {
                        continue;
                    };
                    if one_pattern.overlaps(&other_pattern) {
                        return Err(refuse(
                            second_label,
                            format!(
                                "destination {other:?} overlaps {one:?} of \
                                 `[http-body.{first_label}]` for a method both read, so one \
                                 request would have two readings; narrow one table"
                            ),
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

/// The route of each table, for the gateway.
pub(crate) fn routes(
    tables: &BTreeMap<String, HttpBodyEntry>,
) -> Result<Vec<egress_gateway::HttpBodyRoute>, ConfigError> {
    tables
        .iter()
        .map(|(label, entry)| entry.route().map_err(|reason| refuse(label, reason)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tables(text: &str) -> Result<BTreeMap<String, HttpBodyEntry>, String> {
        #[derive(Deserialize)]
        struct File {
            #[serde(rename = "http-body")]
            http_body: BTreeMap<String, HttpBodyEntry>,
        }
        toml::from_str::<File>(text)
            .map(|file| file.http_body)
            .map_err(|error| error.to_string())
    }

    fn validated(text: &str) -> Result<BTreeMap<String, HttpBodyEntry>, String> {
        let tables = tables(text)?;
        validate(&tables, true).map_err(|error| error.to_string())?;
        Ok(tables)
    }

    const SEARCH: &str = r#"
[http-body.search]
destinations = ["api.example.com/v1/search"]
methods = ["POST"]
fields.space = { pointer = "/filter/space", type = "string" }
fields.limit = { pointer = "/limit", type = "long" }
fields.draft = { pointer = "/draft", type = "bool" }
fields.labels = { pointer = "/labels", type = "string_set" }
"#;

    #[test]
    fn a_table_loads_with_the_default_max_bytes_and_composes_its_fields() {
        let tables = validated(SEARCH).expect("the table loads");
        assert_eq!(tables["search"].max_bytes, 65536);
        let mut declared = policy::HttpBodyFields::default();
        declared.add_string("space").unwrap();
        declared.add_long("limit").unwrap();
        declared.add_bool("draft").unwrap();
        declared.add_string_set("labels").unwrap();
        assert_eq!(declarations(&tables).unwrap(), declared);
        let routes = routes(&tables).unwrap();
        let expected = egress_gateway::HttpBodyRoute::new(
            &["api.example.com/v1/search".to_string()],
            vec!["POST".to_string()],
            65536,
        )
        .unwrap()
        .bool_field("draft", "/draft")
        .string_set_field("labels", "/labels")
        .long_field("limit", "/limit")
        .string_field("space", "/filter/space");
        // The route has no equality, and its Debug names each field's pointer and type.
        assert_eq!(
            routes
                .iter()
                .map(|route| format!("{route:?}"))
                .collect::<Vec<_>>(),
            [format!("{expected:?}")]
        );
    }

    #[test]
    fn a_table_is_refused_while_the_feature_is_off() {
        let error = validate(&tables(SEARCH).unwrap(), false)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains(
                "`[http-body.search]` is experimental: set `http-body-conditions = true` in \
                 `[experimental-features]` to load it"
            ),
            "{error}"
        );
        validate(&BTreeMap::new(), false).expect("no table needs the feature");
    }

    #[test]
    fn each_malformed_table_is_refused_by_its_key() {
        let base = |body: &str| format!("[http-body.t]\n{body}");
        let ok_fields = r#"fields.v = { pointer = "/v", type = "string" }"#;
        for (body, expected) in [
            (
                format!("destinations = []\nmethods = [\"POST\"]\n{ok_fields}"),
                "has no `destinations`",
            ),
            (
                format!("destinations = [\"*\"]\nmethods = [\"POST\"]\n{ok_fields}"),
                "matches every host",
            ),
            (
                format!("destinations = [\"a b\"]\nmethods = [\"POST\"]\n{ok_fields}"),
                "contains whitespace",
            ),
            (
                format!(
                    "destinations = [\"api.example.com:0\"]\nmethods = [\"POST\"]\n{ok_fields}"
                ),
                "port must be between 1 and 65535",
            ),
            (
                format!("destinations = [\"api.example.com\"]\nmethods = []\n{ok_fields}"),
                "has no `methods`",
            ),
            (
                format!("destinations = [\"api.example.com\"]\nmethods = [\"PO ST\"]\n{ok_fields}"),
                "is not an HTTP method name",
            ),
            (
                format!(
                    "destinations = [\"api.example.com\"]\nmethods = [\"POST\"]\nmax_bytes = 0\n{ok_fields}"
                ),
                "`max_bytes` must be greater than 0 and at most 16777216",
            ),
            (
                format!(
                    "destinations = [\"api.example.com\"]\nmethods = [\"POST\"]\nmax_bytes = 16777217\n{ok_fields}"
                ),
                "`max_bytes` must be greater than 0 and at most 16777216",
            ),
            (
                "destinations = [\"api.example.com\"]\nmethods = [\"POST\"]\nfields = {}"
                    .to_string(),
                "has no `fields`",
            ),
            (
                "destinations = [\"api.example.com\"]\nmethods = [\"POST\"]\n\
                 fields.v = { pointer = \"v\", type = \"string\" }"
                    .to_string(),
                "is not an RFC 6901 JSON pointer",
            ),
            (
                "destinations = [\"api.example.com\"]\nmethods = [\"POST\"]\n\
                 fields.v = { pointer = \"/a~2\", type = \"string\" }"
                    .to_string(),
                "`~` must be followed by `0` or `1`",
            ),
            (
                "destinations = [\"api.example.com\"]\nmethods = [\"POST\"]\n\
                 fields.has = { pointer = \"/v\", type = \"string\" }"
                    .to_string(),
                "is not a Cedar identifier",
            ),
        ] {
            let error = validated(&base(&body)).expect_err(&body);
            assert!(error.contains(expected), "{body}\n{error}");
        }
        let error = validated(&format!(
            "[http-body.\"a.b\"]\ndestinations = [\"api.example.com\"]\nmethods = [\"POST\"]\n{ok_fields}"
        ))
        .expect_err("a label with a dot");
        assert!(
            error.contains("has a label other than letters, digits, `-`, and `_`"),
            "{error}"
        );
    }

    #[test]
    fn an_unknown_key_or_type_is_refused_when_the_table_parses() {
        for body in [
            "destinations = [\"api.example.com\"]\nmethods = [\"POST\"]\n\
             fields.v = { pointer = \"/v\", type = \"float\" }",
            "destinations = [\"api.example.com\"]\nmethods = [\"POST\"]\nmax_byte = 1\n\
             fields.v = { pointer = \"/v\", type = \"string\" }",
            "destinations = [\"api.example.com\"]\nmethods = [\"POST\"]\n\
             fields.v = { pointer = \"/v\", type = \"string\", default = \"x\" }",
        ] {
            tables(&format!("[http-body.t]\n{body}")).expect_err(body);
        }
    }

    #[test]
    fn one_field_name_with_two_types_across_tables_is_refused() {
        let error = validated(
            r#"
[http-body.a]
destinations = ["a.example.com"]
methods = ["POST"]
fields.space = { pointer = "/space", type = "string" }
[http-body.b]
destinations = ["b.example.com"]
methods = ["POST"]
fields.space = { pointer = "/s", type = "long" }
"#,
        )
        .unwrap_err();
        assert!(
            error.contains(
                "`[http-body.b]` field `space` has type \"long\", but `[http-body.a]` declares \
                 it as \"string\""
            ),
            "{error}"
        );
    }

    #[test]
    fn two_tables_that_could_read_one_request_are_refused_and_disjoint_ones_load() {
        let pair = |first: &str, second: &str, methods: &str| {
            format!(
                "[http-body.a]\ndestinations = [\"{first}\"]\nmethods = [\"POST\"]\n\
                 fields.v = {{ pointer = \"/v\", type = \"string\" }}\n\
                 [http-body.b]\ndestinations = [\"{second}\"]\nmethods = {methods}\n\
                 fields.v = {{ pointer = \"/w\", type = \"string\" }}\n"
            )
        };
        for (first, second, methods) in [
            ("api.example.com", "api.example.com/v1/", "[\"POST\"]"),
            ("*.example.com", "api.example.com", "[\"post\"]"),
            (
                "api.example.com/v1/",
                "api.example.com/v1/x",
                "[\"PUT\", \"POST\"]",
            ),
        ] {
            let error = validated(&pair(first, second, methods)).expect_err(second);
            assert!(error.contains("overlaps"), "{error}");
        }
        for (first, second, methods) in [
            ("api.example.com", "api.example.com", "[\"PUT\"]"),
            ("api.example.com/v1/", "api.example.com/v2/", "[\"POST\"]"),
            ("a.example.com", "b.example.com", "[\"POST\"]"),
        ] {
            validated(&pair(first, second, methods)).expect(second);
        }
    }
}
