//! MCP arguments projected onto declared fields and placed in their union members.

use std::collections::HashMap;
use std::sync::OnceLock;

use cedar_policy::EntityUid;
use serde_json::{Map, Value};

use crate::error::PolicyError;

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
    ) -> Result<Option<Value>, PolicyError> {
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

    fn conform(&self, action: &EntityUid, arguments: &Value) -> Result<Option<Value>, PolicyError> {
        let Some(input) = self.inputs.get(action) else {
            return Ok(None);
        };
        self.conform_value(arguments, input).map(Some)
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

    fn conform_value(&self, value: &Value, ty: &Value) -> Result<Value, PolicyError> {
        let ty = self.resolve(ty);
        if let Some(members) = union_members(ty) {
            return self.union_value(value, members).ok_or_else(|| {
                PolicyError::Schema(format!(
                    "invalid MCP tool arguments: {} matches no member of the declared union",
                    shown(value)
                ))
            });
        }
        match (ty.get("type").and_then(Value::as_str), value) {
            (Some("Record"), Value::Object(fields)) => {
                let attributes = ty.get("attributes").and_then(Value::as_object);
                fields
                    .iter()
                    .filter(|(name, _)| {
                        !is_open_record(ty)
                            || attributes.is_some_and(|attributes| attributes.contains_key(*name))
                    })
                    .map(|(name, field)| {
                        let field = match attributes.and_then(|attributes| attributes.get(name)) {
                            Some(attribute) => self.conform_value(field, attribute)?,
                            None => field.clone(),
                        };
                        Ok((name.clone(), field))
                    })
                    .collect::<Result<Map<_, _>, _>>()
                    .map(Value::Object)
            }
            (Some("Set"), Value::Array(items)) => match ty.get("element") {
                Some(element) => items
                    .iter()
                    .map(|item| self.conform_value(item, element))
                    .collect::<Result<Vec<_>, _>>()
                    .map(Value::Array),
                None => Ok(value.clone()),
            },
            _ => Ok(value.clone()),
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
            ("Extension", Value::String(text)) => {
                let name = ty.get("name").and_then(Value::as_str)?;
                extension_accepts(name, text).then(|| value.clone())
            }
            (name, Value::String(text)) if EXTENSION_TYPES.contains(&name) => {
                extension_accepts(name, text).then(|| value.clone())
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

fn shown(value: &Value) -> String {
    const LIMIT: usize = 80;
    let text = value.to_string();
    match text.char_indices().nth(LIMIT) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text,
    }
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
    let constructor = if name == "ipaddr" { "ip" } else { name };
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
