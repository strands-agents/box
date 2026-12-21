//! The request-body fields a box declares for `http:request`, and the `body?` record they compose.
//!
//! | Item | Role |
//! |---|---|
//! | [`HttpBodyFields`] | the declared fields, checked, which the engine's openers take |
//! | `HttpBodyType` | the type of one declared field |
//! | `HttpBodyInput` | what one request carries: the declared values, or why the body was refused |

use std::collections::BTreeMap;
use std::fmt;

/// The type of one declared body field, as a rule reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HttpBodyType {
    /// A Cedar `String`.
    String,
    /// A Cedar `Long`.
    Long,
    /// A Cedar `Bool`.
    Bool,
    /// A Cedar `Set<String>`.
    StringSet,
}

impl HttpBodyType {
    fn cedar(self) -> &'static str {
        match self {
            Self::String => "String",
            Self::Long => "Long",
            Self::Bool => "Bool",
            Self::StringSet => "Set<String>",
        }
    }
}

/// The body fields `http:request` reads as `context.input.body`, each optional, keyed by name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpBodyFields(BTreeMap<String, HttpBodyType>);

/// Why a set of declared body fields was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpBodyFieldsError(String);

impl fmt::Display for HttpBodyFieldsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for HttpBodyFieldsError {}

/// The first line of the schema fragment that carries the declared fields; the composer reads a
/// fragment that starts with it as a change to `NetworkRequestInput`, not an appended schema.
pub(crate) const FRAGMENT_MARKER: &str = "// strands-box: http-request body fields\n";

/// The name of the record type the declared fields compose.
const BODY_TYPE: &str = "HttpRequestBody";

impl HttpBodyFields {
    /// Declare `name` as a Cedar `String`, or refuse it as [`Self::add_long`] says.
    pub fn add_string(&mut self, name: &str) -> Result<(), HttpBodyFieldsError> {
        self.add(name, HttpBodyType::String)
    }

    /// Declare `name` as a Cedar `Long`, or refuse a name that is not a Cedar identifier or that
    /// is already declared with another type.
    pub fn add_long(&mut self, name: &str) -> Result<(), HttpBodyFieldsError> {
        self.add(name, HttpBodyType::Long)
    }

    /// Declare `name` as a Cedar `Bool`, or refuse it as [`Self::add_long`] says.
    pub fn add_bool(&mut self, name: &str) -> Result<(), HttpBodyFieldsError> {
        self.add(name, HttpBodyType::Bool)
    }

    /// Declare `name` as a Cedar `Set<String>`, or refuse it as [`Self::add_long`] says.
    pub fn add_string_set(&mut self, name: &str) -> Result<(), HttpBodyFieldsError> {
        self.add(name, HttpBodyType::StringSet)
    }

    fn add(&mut self, name: &str, kind: HttpBodyType) -> Result<(), HttpBodyFieldsError> {
        if crate::schema::cedar_identifier(name) != name {
            return Err(HttpBodyFieldsError(format!(
                "body field name {name:?} is not a Cedar identifier: use letters, digits, and \
                 `_`, not starting with a digit, and not a Cedar keyword"
            )));
        }
        match self.0.get(name) {
            Some(first) if *first != kind => Err(HttpBodyFieldsError(format!(
                "body field `{name}` is declared as both {} and {}",
                first.cedar(),
                kind.cedar()
            ))),
            _ => {
                self.0.insert(name.to_string(), kind);
                Ok(())
            }
        }
    }

    /// Whether no field is declared, so `http:request` has no `body` attribute.
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The fragment the composer splices into the canonical schema, or `None` with no field.
    pub(crate) fn fragment(&self) -> Option<String> {
        if self.0.is_empty() {
            return None;
        }
        let attributes = self
            .0
            .iter()
            .map(|(name, kind)| format!("  {name}?: {}", kind.cedar()))
            .collect::<Vec<_>>()
            .join(",\n");
        Some(format!(
            "{FRAGMENT_MARKER}type {BODY_TYPE} = {{\n{attributes}\n}};\n"
        ))
    }

    /// The schema fragments an opener composes: each of `grammars`, then these fields.
    pub(crate) fn with_grammars(&self, grammars: &crate::ToolGrammars) -> Vec<String> {
        let mut schemas = grammars.schemas();
        schemas.extend(self.fragment());
        schemas
    }
}

/// The field names an effective action schema declares for `context.input.body`, or `None` when
/// it declares no body.
pub(crate) fn declared_names(schema_source: &str) -> Option<std::collections::BTreeSet<String>> {
    let opening = format!("type {BODY_TYPE} = {{\n");
    let start = schema_source.find(&opening)? + opening.len();
    let end = start + schema_source[start..].find("\n};")?;
    Some(
        schema_source[start..end]
            .lines()
            .filter_map(|line| line.trim().split_once("?:"))
            .map(|(name, _)| name.trim().to_string())
            .collect(),
    )
}

/// The canonical schema with the body fragment among `fragments` spliced in, and the fragments
/// left to append. Refuses a canonical schema whose `NetworkRequestInput` cannot be found.
pub(crate) fn spliced_base<'a>(
    base: &str,
    fragments: impl IntoIterator<Item = &'a String>,
) -> Result<(String, Vec<&'a String>), String> {
    let mut rest = Vec::new();
    let mut body = None;
    for fragment in fragments {
        match fragment.strip_prefix(FRAGMENT_MARKER) {
            Some(declaration) => {
                if body.replace(declaration).is_some() {
                    return Err("two http-request body fragments".to_string());
                }
            }
            None => rest.push(fragment),
        }
    }
    let Some(declaration) = body else {
        return Ok((base.to_string(), rest));
    };
    const OPENING: &str = "type NetworkRequestInput = {";
    let start = base
        .find(OPENING)
        .ok_or_else(|| "the canonical schema declares no NetworkRequestInput".to_string())?;
    let close = base[start..]
        .find("\n};")
        .map(|offset| start + offset)
        .ok_or_else(|| "the canonical NetworkRequestInput does not close".to_string())?;
    let after = close + "\n};".len();
    Ok((
        format!(
            "{},\n  body?: {BODY_TYPE}\n}};\n\n{}{}",
            &base[..close],
            declaration.trim_end(),
            &base[after..]
        ),
        rest,
    ))
}

/// One declared field's value, as a request carries it to the engine.
#[cfg_attr(
    not(any(test, feature = "egress-adapter")),
    expect(dead_code, reason = "only the egress adapter carries a request body")
)]
#[cfg_attr(
    all(test, not(feature = "egress-adapter")),
    allow(
        dead_code,
        reason = "a unit test builds only some of these without the egress adapter"
    )
)]
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum HttpBodyValue {
    String(String),
    Long(i64),
    Bool(bool),
    StringSet(Vec<String>),
}

/// What one `http:request` to a declared route carries about its body.
#[cfg_attr(
    not(any(test, feature = "egress-adapter")),
    expect(dead_code, reason = "only the egress adapter carries a request body")
)]
#[cfg_attr(
    all(test, not(feature = "egress-adapter")),
    allow(
        dead_code,
        reason = "a unit test builds only some of these without the egress adapter"
    )
)]
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum HttpBodyInput {
    /// The declared fields the body carried, by name.
    Fields(Vec<(String, HttpBodyValue)>),
    /// Why the gateway refused the body, which the authority denies with.
    Refused(String),
}

impl HttpBodyInput {
    /// The declared values as a Cedar record.
    pub(crate) fn cedar_record(
        fields: &[(String, HttpBodyValue)],
    ) -> Result<cedar_policy::RestrictedExpression, crate::PolicyError> {
        use cedar_policy::RestrictedExpression;
        let attributes = fields.iter().map(|(name, value)| {
            let value = match value {
                HttpBodyValue::String(value) => RestrictedExpression::new_string(value.clone()),
                HttpBodyValue::Long(value) => RestrictedExpression::new_long(*value),
                HttpBodyValue::Bool(value) => RestrictedExpression::new_bool(*value),
                HttpBodyValue::StringSet(values) => RestrictedExpression::new_set(
                    values.iter().cloned().map(RestrictedExpression::new_string),
                ),
            };
            (name.clone(), value)
        });
        RestrictedExpression::new_record(attributes).map_err(|error| {
            crate::PolicyError::Schema(format!("failed to build context.input.body: {error}"))
        })
    }

    /// The declared values as a history value.
    pub(crate) fn history_record(fields: &[(String, HttpBodyValue)]) -> dogwood_language::Value {
        use dogwood_language::Value;
        Value::Object(
            fields
                .iter()
                .map(|(name, value)| {
                    let value = match value {
                        HttpBodyValue::String(value) => Value::String(value.clone()),
                        HttpBodyValue::Long(value) => Value::Int(*value),
                        HttpBodyValue::Bool(value) => Value::Bool(*value),
                        HttpBodyValue::StringSet(values) => {
                            Value::Array(values.iter().cloned().map(Value::String).collect())
                        }
                    };
                    (name.clone(), value)
                })
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(declared: &[(&str, HttpBodyType)]) -> Result<HttpBodyFields, String> {
        let mut fields = HttpBodyFields::default();
        for (name, kind) in declared {
            fields.add(name, *kind).map_err(|error| error.to_string())?;
        }
        Ok(fields)
    }

    #[test]
    fn a_name_that_is_not_a_cedar_identifier_is_refused() {
        for name in ["", "1st", "has", "in", "a-b", "a.b", "space name"] {
            let error = fields(&[(name, HttpBodyType::String)]).expect_err(name);
            assert!(
                error.contains("is not a Cedar identifier"),
                "{name}: {error}"
            );
        }
        fields(&[("space", HttpBodyType::String), ("_x1", HttpBodyType::Long)])
            .expect("identifiers are accepted");
    }

    #[test]
    fn one_name_with_two_types_is_refused_and_with_one_is_kept_once() {
        let error = fields(&[("v", HttpBodyType::String), ("v", HttpBodyType::Long)])
            .expect_err("two types");
        assert_eq!(error, "body field `v` is declared as both String and Long");
        let kept = fields(&[("v", HttpBodyType::Long), ("v", HttpBodyType::Long)]).unwrap();
        assert_eq!(kept.0.get("v"), Some(&HttpBodyType::Long));
    }

    #[test]
    fn each_add_method_declares_its_own_type() {
        let mut fields = HttpBodyFields::default();
        fields.add_string("s").unwrap();
        fields.add_long("l").unwrap();
        fields.add_bool("b").unwrap();
        fields.add_string_set("t").unwrap();
        let declared: Vec<_> = fields
            .0
            .iter()
            .map(|(name, kind)| (name.as_str(), *kind))
            .collect();
        assert_eq!(
            declared,
            [
                ("b", HttpBodyType::Bool),
                ("l", HttpBodyType::Long),
                ("s", HttpBodyType::String),
                ("t", HttpBodyType::StringSet),
            ]
        );
        let error = fields.add_long("s").unwrap_err().to_string();
        assert_eq!(error, "body field `s` is declared as both String and Long");
    }

    #[test]
    fn no_field_composes_no_fragment_and_leaves_the_schema_unchanged() {
        let none = HttpBodyFields::default();
        assert!(none.fragment().is_none());
        let other = "namespace Tool {}".to_string();
        let (base, rest) =
            spliced_base(crate::schema::SCHEMA_SRC, [&other]).expect("no fragment splices");
        assert_eq!(base, crate::schema::SCHEMA_SRC);
        assert_eq!(rest, [&other]);
    }

    #[test]
    fn the_fields_compose_an_optional_body_record_on_http_request_alone() {
        let declared = fields(&[
            ("space", HttpBodyType::String),
            ("limit", HttpBodyType::Long),
            ("draft", HttpBodyType::Bool),
            ("labels", HttpBodyType::StringSet),
        ])
        .unwrap();
        let fragment = declared.fragment().unwrap();
        let (base, rest) = spliced_base(crate::schema::SCHEMA_SRC, [&fragment]).unwrap();
        assert!(rest.is_empty());
        let schema = cedar_policy::Schema::from_cedarschema_str(&base)
            .expect("the spliced schema parses")
            .0;
        let json = cedar_policy::SchemaFragment::from_cedarschema_str(&base)
            .unwrap()
            .0
            .to_json_value()
            .unwrap();
        let types = &json["Box"]["commonTypes"];
        let body = &types["NetworkRequestInput"]["attributes"]["body"];
        assert_eq!(body["type"], "EntityOrCommon");
        assert_eq!(body["name"], "HttpRequestBody");
        assert_eq!(body["required"], false);
        let record = &types["HttpRequestBody"]["attributes"];
        for name in ["space", "limit", "draft", "labels"] {
            assert_eq!(record[name]["required"], false, "{name}");
        }
        assert!(
            types["WebSocketConnectInput"]["attributes"]
                .get("body")
                .is_none(),
            "websocket:connect is unchanged"
        );
        drop(schema);
    }
}
