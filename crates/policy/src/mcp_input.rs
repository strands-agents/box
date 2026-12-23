//! MCP arguments projected onto declared fields, placed in their union members, and typed.

use std::collections::HashMap;
use std::sync::OnceLock;

use cedar_policy::EntityUid;
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Map, Value, json};

use crate::decision::ArgumentValidation;
use crate::error::PolicyError;

/// Why conforming one tool's arguments failed.
#[derive(Debug)]
pub(crate) enum ConformFailure {
    /// The composed schema could not be read.
    Fault(PolicyError),
    /// The call's arguments failed the generated schema.
    Invalid(ArgumentValidation),
}

impl From<PolicyError> for ConformFailure {
    fn from(error: PolicyError) -> Self {
        Self::Fault(error)
    }
}

impl From<ArgumentValidation> for ConformFailure {
    fn from(detail: ArgumentValidation) -> Self {
        Self::Invalid(detail)
    }
}

const UNION_MEMBER_PREFIX: &str = "typeChoice";

const EXTENSION_TYPES: [&str; 4] = ["datetime", "decimal", "duration", "ipaddr"];

/// The input record type of each MCP tool action in one composed schema, resolved on first use.
#[derive(Debug, Default)]
pub(crate) struct ToolInputs {
    source: Option<String>,
    tool_actions: Vec<EntityUid>,
    resolved: OnceLock<Result<ResolvedInputs, String>>,
}

impl ToolInputs {
    /// Hold the composed schema source for the tool actions it names.
    pub(crate) fn new<'a>(
        source: &str,
        tool_actions: impl IntoIterator<Item = &'a EntityUid>,
    ) -> Self {
        let tool_actions: Vec<_> = tool_actions.into_iter().cloned().collect();
        Self {
            source: (!tool_actions.is_empty()).then(|| source.to_string()),
            tool_actions,
            resolved: OnceLock::new(),
        }
    }

    /// Project one tool's open records and place union values in their `typeChoice` records.
    pub(crate) fn conform(
        &self,
        action: &EntityUid,
        arguments: &Value,
    ) -> Result<Option<Value>, ConformFailure> {
        let Some(resolved) = self.resolved()? else {
            return Ok(None);
        };
        resolved.conform(action, arguments)
    }

    /// A tool's `structuredContent` reduced to the fields its `outputSchema` declares, or `None`
    /// when the tool declares none or a required field does not conform.
    pub(crate) fn project_output(&self, action: &EntityUid, structured: &Value) -> Option<Value> {
        let resolved = self.resolved().ok()??;
        resolved.project(structured, resolved.outputs.get(action)?)
    }

    fn resolved(&self) -> Result<Option<&ResolvedInputs>, PolicyError> {
        let Some(source) = &self.source else {
            return Ok(None);
        };
        self.resolved
            .get_or_init(|| ResolvedInputs::from_schema(source, &self.tool_actions))
            .as_ref()
            .map(Some)
            .map_err(|error| PolicyError::Schema(error.clone()))
    }
}

/// The resolved input and output types of the tool actions.
#[derive(Debug)]
struct ResolvedInputs {
    inputs: HashMap<EntityUid, Value>,
    outputs: HashMap<EntityUid, Value>,
    common_types: HashMap<String, Value>,
}

impl ResolvedInputs {
    fn from_schema(source: &str, tool_actions: &[EntityUid]) -> Result<Self, String> {
        let (schema, _) = cedar_policy::schema_str_to_json_with_resolved_types(source)
            .map_err(|error| error.to_string())?;
        let mut common_types = HashMap::new();
        if let Some(namespaces) = schema.as_object() {
            for (namespace, fragment) in namespaces {
                let Some(types) = fragment.get("commonTypes").and_then(Value::as_object) else {
                    continue;
                };
                for (name, ty) in types {
                    let qualified = if namespace.is_empty() {
                        name.clone()
                    } else {
                        format!("{namespace}::{name}")
                    };
                    common_types.insert(qualified, ty.clone());
                }
            }
        }
        let mut resolved = Self {
            inputs: HashMap::new(),
            outputs: HashMap::new(),
            common_types,
        };
        resolved.outputs = tool_actions
            .iter()
            .filter_map(|action| {
                let (namespace, tool) = crate::schema::mcp_tool_action(action)?;
                let output = schema
                    .get(&namespace)?
                    .get("actions")?
                    .get(&tool)?
                    .pointer("/appliesTo/context/attributes/output/attributes/structured")?;
                Some((action.clone(), output.clone()))
            })
            .collect();
        resolved.inputs = tool_actions
            .iter()
            .filter_map(|action| {
                let (namespace, tool) = crate::schema::mcp_tool_action(action)?;
                let input = schema
                    .get(&namespace)?
                    .get("actions")?
                    .get(&tool)?
                    .pointer("/appliesTo/context/attributes/input")?;
                Some((action.clone(), input.clone()))
            })
            .collect();
        Ok(resolved)
    }

    fn conform(
        &self,
        action: &EntityUid,
        arguments: &Value,
    ) -> Result<Option<Value>, ConformFailure> {
        let Some(input) = self.inputs.get(action) else {
            return Ok(None);
        };
        self.conform_value(arguments, input, "")
            .map(Some)
            .map_err(ConformFailure::Invalid)
    }

    fn resolve<'a>(&'a self, ty: &'a Value) -> &'a Value {
        let mut ty = ty;
        for _ in 0..=self.common_types.len() {
            match ty
                .get("type")
                .and_then(Value::as_str)
                .and_then(|name| self.common_types.get(name))
            {
                Some(common) => ty = common,
                None => break,
            }
        }
        ty
    }

    fn conform_value(
        &self,
        value: &Value,
        ty: &Value,
        path: &str,
    ) -> Result<Value, ArgumentValidation> {
        let ty = self.resolve(ty);
        if let Some(members) = union_members(ty) {
            return self.union_value(value, members).ok_or_else(|| {
                ArgumentValidation::new(
                    path,
                    "union_mismatch",
                    Some("union"),
                    Some(json_type(value)),
                )
            });
        }
        if let Some(name) = extension_name(ty) {
            return match value {
                Value::String(text) => extension_value(name, text).ok_or_else(|| {
                    ArgumentValidation::new(
                        path,
                        "invalid_format",
                        Some(extension_json_type(name)),
                        Some("string"),
                    )
                }),
                other => Err(ArgumentValidation::new(
                    path,
                    "type_mismatch",
                    Some(extension_json_type(name)),
                    Some(json_type(other)),
                )),
            };
        }
        match ty.get("type").and_then(Value::as_str) {
            Some("Record") => self.conform_record(value, ty, path),
            Some("Set") => self.conform_set(value, ty, path),
            Some("String") => typed(value, path, "string", Value::is_string),
            Some("Long") => typed(value, path, "integer", is_integer),
            Some("Bool" | "Boolean") => typed(value, path, "boolean", Value::is_boolean),
            _ => Ok(value.clone()),
        }
    }

    fn conform_record(
        &self,
        value: &Value,
        ty: &Value,
        path: &str,
    ) -> Result<Value, ArgumentValidation> {
        let Value::Object(fields) = value else {
            return Err(ArgumentValidation::new(
                path,
                "type_mismatch",
                Some("object"),
                Some(json_type(value)),
            ));
        };
        let empty = Map::new();
        let attributes = ty
            .get("attributes")
            .and_then(Value::as_object)
            .unwrap_or(&empty);
        for (name, attribute) in attributes {
            if required(attribute) && !fields.contains_key(name) {
                return Err(ArgumentValidation::new(
                    child_path(path, name),
                    "missing_required",
                    Some(expected_type(self.resolve(attribute))),
                    None,
                ));
            }
        }
        if !is_open_record(ty) && fields.keys().any(|name| !attributes.contains_key(name)) {
            return Err(ArgumentValidation::new(
                path,
                "unexpected_field",
                Some("object"),
                Some("object"),
            ));
        }
        fields
            .iter()
            .filter(|(name, _)| !is_open_record(ty) || attributes.contains_key(*name))
            .map(|(name, field)| {
                let field = match attributes.get(name) {
                    Some(attribute) => {
                        self.conform_value(field, attribute, &child_path(path, name))?
                    }
                    None => field.clone(),
                };
                Ok((name.clone(), field))
            })
            .collect::<Result<Map<_, _>, _>>()
            .map(Value::Object)
    }

    fn conform_set(
        &self,
        value: &Value,
        ty: &Value,
        path: &str,
    ) -> Result<Value, ArgumentValidation> {
        let Value::Array(items) = value else {
            return Err(ArgumentValidation::new(
                path,
                "type_mismatch",
                Some("array"),
                Some(json_type(value)),
            ));
        };
        match ty.get("element") {
            Some(element) => items
                .iter()
                .enumerate()
                .map(|(index, item)| self.conform_value(item, element, &index_path(path, index)))
                .collect::<Result<Vec<_>, _>>()
                .map(Value::Array),
            None => Ok(value.clone()),
        }
    }

    fn member_value(&self, value: &Value, ty: &Value) -> Option<Value> {
        let ty = self.resolve(ty);
        if let Some(members) = union_members(ty) {
            return self.union_value(value, members);
        }
        match (ty.get("type").and_then(Value::as_str)?, value) {
            ("String", Value::String(_)) | ("Bool" | "Boolean", Value::Bool(_)) => {
                Some(value.clone())
            }
            ("Long", Value::Number(number)) if number.is_i64() => Some(value.clone()),
            (_, Value::String(text)) if let Some(name) = extension_name(ty) => {
                extension_value(name, text)
            }
            ("Set", Value::Array(items)) => {
                let element = ty.get("element")?;
                items
                    .iter()
                    .map(|item| self.member_value(item, element))
                    .collect::<Option<Vec<_>>>()
                    .map(Value::Array)
            }
            ("Record", Value::Object(fields)) => {
                let attributes = ty.get("attributes").and_then(Value::as_object);
                let empty = Map::new();
                let attributes = attributes.unwrap_or(&empty);
                let required_present = attributes.iter().all(|(name, attribute)| {
                    attribute.get("required").and_then(Value::as_bool) == Some(false)
                        || fields.contains_key(name)
                });
                if !required_present {
                    return None;
                }
                fields
                    .iter()
                    .filter(|(name, _)| !is_open_record(ty) || attributes.contains_key(*name))
                    .map(|(name, field)| {
                        self.member_value(field, attributes.get(name)?)
                            .map(|field| (name.clone(), field))
                    })
                    .collect::<Option<Map<_, _>>>()
                    .map(Value::Object)
            }
            _ => None,
        }
    }

    /// `value` as `ty` with every undeclared record field dropped, or `None` when a declared field
    /// is missing or a value does not have its declared type.
    fn project(&self, value: &Value, ty: &Value) -> Option<Value> {
        let ty = self.resolve(ty);
        if let Some(members) = union_members(ty) {
            return self.union_value(value, members);
        }
        match (ty.get("type").and_then(Value::as_str)?, value) {
            ("Record", Value::Object(fields)) => {
                let empty = Map::new();
                let attributes = ty
                    .get("attributes")
                    .and_then(Value::as_object)
                    .unwrap_or(&empty);
                let mut projected = Map::new();
                for (name, attribute) in attributes {
                    let required =
                        attribute.get("required").and_then(Value::as_bool) != Some(false);
                    // An optional field that does not conform is dropped like an undeclared
                    // one, so it costs a rule on another field nothing.
                    match fields.get(name).filter(|field| !field.is_null()) {
                        None if required => return None,
                        None => {}
                        Some(field) => match self.project(field, attribute) {
                            Some(field) => {
                                projected.insert(name.clone(), field);
                            }
                            None if required => return None,
                            None => {}
                        },
                    }
                }
                Some(Value::Object(projected))
            }
            ("Set", Value::Array(items)) => {
                let element = ty.get("element")?;
                items
                    .iter()
                    .map(|item| self.project(item, element))
                    .collect::<Option<Vec<_>>>()
                    .map(Value::Array)
            }
            _ => self.member_value(value, ty),
        }
    }

    /// Match a union member through array wrappers before projecting its record fields.
    fn union_member_value(&self, value: &Value, member: &Value) -> Option<Value> {
        let member = self.resolve(member);
        if member.get("type").and_then(Value::as_str) == Some("Set")
            && let Value::Array(items) = value
        {
            let element = member.get("element")?;
            return items
                .iter()
                .map(|item| self.union_member_value(item, element))
                .collect::<Option<Vec<_>>>()
                .map(Value::Array);
        }
        // Extra fields cannot select a named object alternative on their own.
        // Empty objects and alternatives with no declared fields still match.
        if is_open_record(member)
            && let (Some(fields), Some(attributes)) = (
                value.as_object(),
                member.get("attributes").and_then(Value::as_object),
            )
            && !fields.is_empty()
            && !attributes.is_empty()
            && !fields.keys().any(|name| attributes.contains_key(name))
        {
            return None;
        }
        self.member_value(value, member)
    }

    fn union_value(&self, value: &Value, members: Vec<(&String, &Value)>) -> Option<Value> {
        let placed = members
            .into_iter()
            .filter_map(|(name, member)| {
                self.union_member_value(value, member)
                    .map(|member_value| (name.clone(), member_value))
            })
            .collect::<Map<_, _>>();
        (!placed.is_empty()).then_some(Value::Object(placed))
    }
}

/// Whether the generated schema marks this record's undeclared input fields as opaque.
fn is_open_record(ty: &Value) -> bool {
    ty.get("annotations")
        .and_then(|annotations| annotations.get(crate::mcp_schema::OPEN_RECORD_ANNOTATION))
        .and_then(Value::as_str)
        == Some("true")
}

/// The members of a `typeChoice` record in declaration order, or `None` for any other record.
fn union_members(ty: &Value) -> Option<Vec<(&String, &Value)>> {
    let attributes = ty.get("attributes")?.as_object()?;
    let mut members = attributes
        .iter()
        .map(|(name, member)| Some((union_member_index(name)?, name, member)))
        .collect::<Option<Vec<_>>>()?;
    if members.is_empty() {
        return None;
    }
    members.sort_by_key(|(index, _, _)| *index);
    Some(
        members
            .into_iter()
            .map(|(_, name, member)| (name, member))
            .collect(),
    )
}

fn union_member_index(name: &str) -> Option<u64> {
    let digits = name.strip_prefix(UNION_MEMBER_PREFIX)?;
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

fn typed(
    value: &Value,
    path: &str,
    expected: &'static str,
    matches: impl Fn(&Value) -> bool,
) -> Result<Value, ArgumentValidation> {
    if matches(value) {
        Ok(value.clone())
    } else {
        Err(ArgumentValidation::new(
            path,
            "type_mismatch",
            Some(expected),
            Some(json_type(value)),
        ))
    }
}

fn is_integer(value: &Value) -> bool {
    value.as_i64().is_some()
}

fn required(attribute: &Value) -> bool {
    attribute.get("required").and_then(Value::as_bool) != Some(false)
}

fn json_type(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(number) if number.is_i64() || number.is_u64() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn expected_type(ty: &Value) -> &'static str {
    if union_members(ty).is_some() {
        return "union";
    }
    if let Some(name) = extension_name(ty) {
        return extension_json_type(name);
    }
    match ty.get("type").and_then(Value::as_str) {
        Some("String") => "string",
        Some("Long") => "integer",
        Some("Bool" | "Boolean") => "boolean",
        Some("Set") => "array",
        Some("Record") => "object",
        _ => "value",
    }
}

fn extension_json_type(name: &str) -> &'static str {
    match name {
        "datetime" => "datetime",
        "duration" => "duration",
        "ipaddr" => "ipaddr",
        "decimal" => "decimal",
        _ => "string",
    }
}

fn child_path(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}.{name}")
    }
}

fn index_path(parent: &str, index: usize) -> String {
    format!("{parent}[{index}]")
}

/// The Cedar extension type that `ty` names, in either of the forms a resolved schema writes it.
fn extension_name(ty: &Value) -> Option<&str> {
    let name = match ty.get("type").and_then(Value::as_str)? {
        "Extension" => ty.get("name").and_then(Value::as_str)?,
        name => name,
    };
    EXTENSION_TYPES.contains(&name).then_some(name)
}

/// The constructor Cedar names the extension type `name` by.
fn extension_constructor(name: &str) -> &str {
    if name == "ipaddr" { "ip" } else { name }
}

/// `text` as Cedar's JSON escape for a value of the extension type `name`, with a `datetime` or
/// `duration` spelling Cedar rejects rewritten first, or `None` when it spells no such value.
fn extension_value(name: &str, text: &str) -> Option<Value> {
    let arg = if extension_accepts(name, text) {
        text.to_string()
    } else {
        let rewritten = match name {
            "datetime" => cedar_datetime(text)?,
            "duration" => cedar_duration(text)?,
            _ => return None,
        };
        extension_accepts(name, &rewritten).then_some(rewritten)?
    };
    Some(json!({"__extn": {"fn": extension_constructor(name), "arg": arg}}))
}

/// An RFC 3339 date-time in a spelling Cedar's `datetime` accepts, cut to the millisecond Cedar
/// resolves; one without an offset is refused, since the server may read it in another zone.
fn cedar_datetime(text: &str) -> Option<String> {
    let at = DateTime::parse_from_rfc3339(text)
        .ok()
        .or_else(|| DateTime::parse_from_str(text, "%Y-%m-%dT%H:%M:%S%.f%z").ok())?;
    Some(if at.offset().local_minus_utc() == 0 {
        at.with_timezone(&Utc)
            .to_rfc3339_opts(SecondsFormat::Millis, true)
    } else {
        at.format("%Y-%m-%dT%H:%M:%S%.3f%z").to_string()
    })
}

/// An ISO 8601 duration in Cedar's `duration` spelling; one with years or months is refused,
/// since their length varies and Cedar's durations are fixed.
fn cedar_duration(text: &str) -> Option<String> {
    if has_count_past_u32(text) {
        return None;
    }
    // `iso8601::duration` ignores text after a duration, so a spelling must be read to its end.
    let (rest, duration) = iso8601::parsers::parse_duration(text.as_bytes()).ok()?;
    if !rest.is_empty() {
        return None;
    }
    let (days, parts) = match duration {
        iso8601::Duration::YMDHMS {
            year,
            month,
            day,
            hour,
            minute,
            second,
            millisecond,
        } if year == 0 && month == 0 => (
            u64::from(day),
            [
                (hour, "h"),
                (minute, "m"),
                (second, "s"),
                (millisecond, "ms"),
            ],
        ),
        iso8601::Duration::Weeks(weeks) => (u64::from(weeks) * 7, [(0, "h"); 4]),
        iso8601::Duration::YMDHMS { .. } => return None,
    };
    let spelled: String = std::iter::once((days, "d"))
        .chain(
            parts
                .into_iter()
                .map(|(count, unit)| (u64::from(count), unit)),
        )
        .filter(|(count, _)| *count != 0)
        .map(|(count, unit)| format!("{count}{unit}"))
        .collect();
    Some(if spelled.is_empty() {
        "0ms".to_string()
    } else {
        spelled
    })
}

/// Whether a whole number in `text` is too large for the `u32` that `iso8601` parses it into and
/// panics past, ignoring the fraction after a `.` or `,`, which it truncates instead.
fn has_count_past_u32(text: &str) -> bool {
    text.split(['.', ','])
        .enumerate()
        .flat_map(|(index, part)| {
            let counted = if index == 0 {
                part
            } else {
                part.trim_start_matches(|character: char| character.is_ascii_digit())
            };
            counted.split(|character: char| !character.is_ascii_digit())
        })
        .any(|digits| !digits.is_empty() && digits.parse::<u32>().is_err())
}

/// Whether Cedar's constructor for the extension type `name` accepts `text`.
fn extension_accepts(name: &str, text: &str) -> bool {
    if !EXTENSION_TYPES.contains(&name)
        || text
            .chars()
            .any(|character| character == '"' || character == '\\' || character.is_control())
    {
        return false;
    }
    let constructor = extension_constructor(name);
    let Ok(expression) = format!("{constructor}(\"{text}\")").parse::<cedar_policy::Expression>()
    else {
        return false;
    };
    let Ok(uid) = r#"Box::Agent::"conform""#.parse::<EntityUid>() else {
        return false;
    };
    let Ok(request) = cedar_policy::Request::new(
        uid.clone(),
        uid.clone(),
        uid,
        cedar_policy::Context::empty(),
        None,
    ) else {
        return false;
    };
    cedar_policy::eval_expression(&request, &cedar_policy::Entities::empty(), &expression).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arg(name: &str, text: &str) -> Option<String> {
        let value = extension_value(name, text)?;
        Some(value.pointer("/__extn/arg")?.as_str()?.to_string())
    }

    #[test]
    fn a_datetime_cedar_rejects_is_rewritten_to_the_instant_it_names() {
        for (text, cedar) in [
            ("2023-06-01T00:00:00Z", "2023-06-01T00:00:00Z"),
            ("2023-06-01T00:00:00+00:00", "2023-06-01T00:00:00.000Z"),
            ("2023-06-01T00:00:00.123456Z", "2023-06-01T00:00:00.123Z"),
            ("2023-06-01t00:00:00z", "2023-06-01T00:00:00.000Z"),
            ("2023-06-01T02:30:00+02:30", "2023-06-01T02:30:00.000+0230"),
            ("2023-06-01T00:00:00.5-0100", "2023-06-01T00:00:00.500-0100"),
            ("2023-06-01", "2023-06-01"),
        ] {
            assert_eq!(arg("datetime", text).as_deref(), Some(cedar), "{text}");
        }
        for text in [
            "yesterday",
            "2023-13-01",
            "2023-06-01T25:00:00Z",
            "2023-06-01T00:00:00Z trailing",
            "2023-06-01 00:00:00",
            "2023-6-1",
            "2023-12-31T23:59:60Z",
            "2023-06-01T00:00:00",
            "2023-06-01T00:00:00.5",
        ] {
            assert_eq!(arg("datetime", text), None, "{text}");
        }
    }

    #[test]
    fn an_iso_8601_duration_is_rewritten_to_cedar_units() {
        for (text, cedar) in [
            ("1h30m", "1h30m"),
            ("PT1H", "1h"),
            ("PT1H30M", "1h30m"),
            ("PT0.5S", "500ms"),
            ("P1DT2H", "1d2h"),
            ("P2W", "14d"),
            ("P0Y0M3D", "3d"),
            ("PT0S", "0ms"),
        ] {
            assert_eq!(arg("duration", text).as_deref(), Some(cedar), "{text}");
        }
        assert_eq!(
            arg("duration", "PT1.123456789012S").as_deref(),
            Some("1s123ms"),
            "a long fraction is cut, not counted"
        );
        for text in [
            "an hour",
            "PT1Hx",
            "-PT1H",
            "P",
            "P99999999999D",
            "PT4294967296M",
            "P4294967296W",
            "P1Y",
            "P1M",
            "P1Y2M",
            "P1MT1H",
        ] {
            assert_eq!(arg("duration", text), None, "{text}");
        }
    }

    #[test]
    fn a_typed_value_carries_cedar_constructor_name() {
        assert_eq!(
            extension_value("ipaddr", "10.0.0.1"),
            Some(json!({"__extn": {"fn": "ip", "arg": "10.0.0.1"}}))
        );
        assert_eq!(
            extension_value("decimal", "1.5"),
            Some(json!({"__extn": {"fn": "decimal", "arg": "1.5"}}))
        );
        assert_eq!(extension_value("ipaddr", "010.0.0.1"), None);
    }
}
