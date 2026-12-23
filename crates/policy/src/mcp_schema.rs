//! Pure MCP tools/list to Cedar schema generation and composition validation.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use cedar_policy::{Schema, SchemaFragment};
use cedar_policy_mcp_schema_generator::{SchemaGenerator, SchemaGeneratorConfig};
use mcp_tools_sdk::description::{ServerDescription, ToolDescription};

use crate::schema::{SCHEMA_SRC, cedar_identifier, mcp_action_namespace};

const SCHEMA_STUB: &str = include_str!("../schema/mcp.cedarschema");
const SCHEMA_STUB_NAMESPACE: &str = "Server";

/// A generated record whose undeclared input fields are opaque to policy.
pub(crate) const OPEN_RECORD_ANNOTATION: &str = "box_open_record";

#[derive(Debug)]
struct GeneratedShape {
    namespaces: Vec<Option<String>>,
    box_entity_declarations: usize,
    has_grouped_action: bool,
    action_declarations: usize,
}

/// A generated MCP schema could not be rendered or composed.
#[derive(Debug, thiserror::Error)]
pub enum McpSchemaError {
    /// The tools/list response is not a valid server description.
    #[error("cannot parse the tools from MCP server {server:?}: {reason}")]
    Description {
        /// The declared server name.
        server: String,
        /// The parser's refusal.
        reason: String,
    },

    /// The schema generator refused the server description.
    #[error("cannot generate the Cedar schema for MCP server {server:?}: {reason}")]
    Generate {
        /// The declared server name.
        server: String,
        /// The generator's refusal.
        reason: String,
    },

    /// The generated schema does not have the required shape.
    #[error("cannot use the Cedar schema for MCP server {server:?}: {reason}")]
    GeneratedShape {
        /// The declared server name.
        server: String,
        /// The shape requirement that failed.
        reason: &'static str,
    },

    /// The generated schema cannot be rendered as Cedar schema text.
    #[error("cannot render the Cedar schema for MCP server {server:?}: {reason}")]
    Render {
        /// The declared server name.
        server: String,
        /// The renderer's refusal.
        reason: String,
    },

    /// The generated schemas do not compose with the canonical policy schema.
    #[error("generated MCP schemas do not compose with the Box schema: {reason}")]
    Composition {
        /// The composition refusal.
        reason: String,
    },

    /// Two server names normalize to the same Cedar namespace.
    #[error(
        "MCP servers {first:?} and {second:?} normalize to the same Cedar namespace {namespace:?}"
    )]
    NamespaceCollision {
        /// The first server that uses the namespace.
        first: String,
        /// The second server that uses the namespace.
        second: String,
        /// The colliding Cedar namespace.
        namespace: String,
    },

    /// Two tool names normalize to the same Cedar identifier.
    #[error(
        "MCP tools {first:?} and {second:?} from server {server:?} normalize to the same Cedar identifier {identifier:?}"
    )]
    ToolNameCollision {
        /// The declared server name.
        server: String,
        /// The first tool that uses the identifier.
        first: String,
        /// The second tool that uses the identifier.
        second: String,
        /// The colliding Cedar identifier.
        identifier: String,
    },
}

/// Generate one Cedar schema from an MCP server's raw tools/list response.
pub fn generate_mcp_schema(server: &str, tools_list: &str) -> Result<String, McpSchemaError> {
    let generated = generate_from_tools(server, tools_list);
    if generated.is_ok() {
        return generated;
    }
    // An `outputSchema` only adds `output.structured`, so one that Cedar cannot read must not
    // cost the server every tool.
    match without_unreadable_outputs(server, tools_list) {
        Some(readable) => generate_from_tools(server, &readable).or(generated),
        None => generated,
    }
}

/// `tools_list` without each `outputSchema` that does not generate alone, or without every
/// `outputSchema` when none fails alone; `None` when no tool declares one.
fn without_unreadable_outputs(server: &str, tools_list: &str) -> Option<String> {
    let mut response = serde_json::from_str::<serde_json::Value>(tools_list).ok()?;
    let pointer = tools_pointer(&response);
    let tools = response
        .pointer_mut(pointer)
        .and_then(serde_json::Value::as_array_mut)?;
    let mut removed = false;
    for tool in tools.iter_mut() {
        if !tool
            .get("outputSchema")
            .is_some_and(serde_json::Value::is_object)
        {
            continue;
        }
        let alone = serde_json::json!({ "result": { "tools": [tool.clone()] } }).to_string();
        if generate_from_tools(server, &alone).is_err()
            && let Some(tool) = tool.as_object_mut()
        {
            removed |= tool.remove("outputSchema").is_some();
        }
    }
    if !removed {
        for tool in tools
            .iter_mut()
            .filter_map(serde_json::Value::as_object_mut)
        {
            removed |= tool.remove("outputSchema").is_some();
        }
    }
    removed.then(|| response.to_string())
}

/// One MCP tool that Box leaves out of its server's schema, because the tool's own schema does not
/// generate or does not compose with the Box schema.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OmittedTool {
    /// The declared server name.
    pub server: String,
    /// The tool name, as the server lists it.
    pub tool: String,
    /// Why the tool's schema does not generate or compose.
    pub reason: String,
}

impl fmt::Display for OmittedTool {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "MCP server {:?} tool {:?} is left out, and its calls are refused: {}",
            self.server, self.tool, self.reason
        )
    }
}

/// [`generate_mcp_schema`], leaving out each tool whose schema does not generate and compose with
/// the Box entity types alone, or refusing the server with the whole list's error when nothing or
/// everything fails alone or the remaining tools still fail together.
pub fn generate_mcp_schema_with_omissions(
    server: &str,
    tools_list: &str,
) -> Result<(String, Vec<OmittedTool>), McpSchemaError> {
    let error = match schema_with_box_entities(server, tools_list) {
        Ok(schema) => return Ok((schema, Vec::new())),
        Err(error) => error,
    };
    let Ok(mut response) = serde_json::from_str::<serde_json::Value>(tools_list) else {
        return Err(error);
    };
    let pointer = tools_pointer(&response);
    let Some(tools) = response
        .pointer_mut(pointer)
        .and_then(serde_json::Value::as_array_mut)
        .map(std::mem::take)
    else {
        return Err(error);
    };
    let mut kept = Vec::with_capacity(tools.len());
    let mut omitted = Vec::new();
    let mut names = BTreeSet::new();
    for tool in tools {
        let Some(name) = tool.get("name").and_then(serde_json::Value::as_str) else {
            return Err(error);
        };
        let name = name.to_string();
        // A name listed twice is ambiguous, so the server is refused as it is without omissions.
        if !names.insert(name.clone()) {
            return Err(error);
        }
        let slot = response
            .pointer_mut(pointer)
            .expect("the tools array was just read");
        *slot = serde_json::Value::Array(vec![tool]);
        let alone = schema_with_box_entities(server, &response.to_string());
        let slot = response
            .pointer_mut(pointer)
            .expect("the tools array was just written");
        let tool = std::mem::take(slot);
        let serde_json::Value::Array(mut tool) = tool else {
            unreachable!("the slot holds the array written above")
        };
        let tool = tool.pop().expect("the array holds the one tool");
        match alone {
            Ok(_) => kept.push(tool),
            Err(refusal) => omitted.push(OmittedTool {
                server: server.to_string(),
                tool: name,
                reason: refusal_reason(&refusal),
            }),
        }
    }
    if omitted.is_empty() || kept.is_empty() {
        return Err(error);
    }
    *response
        .pointer_mut(pointer)
        .expect("the tools array was just read") = serde_json::Value::Array(kept);
    let schema = schema_with_box_entities(server, &response.to_string()).map_err(|_| error)?;
    Ok((schema, omitted))
}

/// [`generate_mcp_schema`], refused unless the schema of a list with a `$ref` also composes with
/// `Box::Agent` and `Box::Resource`, the only Box types a server schema names.
fn schema_with_box_entities(server: &str, tools_list: &str) -> Result<String, McpSchemaError> {
    const BOX_ENTITIES: &str = "namespace Box { entity Agent; entity Resource; }";
    let schema = generate_mcp_schema(server, tools_list)?;
    // Only a `$ref` can make a type cycle, the failure that generation alone misses. A list
    // without one skips this composition, which `stage_mcp_schema` repeats with the Box schema.
    if !tools_list.contains("\"$ref\"") {
        return Ok(schema);
    }
    let composition = |source: &str| McpSchemaError::Composition {
        reason: source.to_string(),
    };
    let fragments = [BOX_ENTITIES, schema.as_str()]
        .into_iter()
        .map(|source| {
            SchemaFragment::from_cedarschema_str(source)
                .map(|(fragment, _)| fragment)
                .map_err(|error| composition(&error.to_string()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Schema::from_schema_fragments(fragments).map_err(|error| composition(&error.to_string()))?;
    Ok(schema)
}

/// The JSON Pointer to the tools array of a tools/list response or result.
fn tools_pointer(response: &serde_json::Value) -> &'static str {
    if response.pointer("/result/tools").is_some() {
        "/result/tools"
    } else {
        "/tools"
    }
}

/// The refusal of `error` without the server name that [`OmittedTool`] already states.
fn refusal_reason(error: &McpSchemaError) -> String {
    match error {
        McpSchemaError::Description { reason, .. }
        | McpSchemaError::Generate { reason, .. }
        | McpSchemaError::Render { reason, .. }
        | McpSchemaError::Composition { reason } => reason.clone(),
        McpSchemaError::GeneratedShape { reason, .. } => (*reason).to_string(),
        other => other.to_string(),
    }
}

/// [`generate_mcp_schema`] for one tools/list response, with no retry.
fn generate_from_tools(server: &str, tools_list: &str) -> Result<String, McpSchemaError> {
    refuse_reserved_namespace(server)?;
    refuse_duplicate_tool_names(server, tools_list)?;
    // Lower each tool argument to a base Cedar type before generation, so a rule reads the
    // workload's bare value directly. The generator otherwise maps a JSON `enum` to a Cedar enum
    // *entity* and a JSON `number` to an opaque `Number` entity — neither of which the raw value a
    // tool call carries can satisfy, so the request fails schema conformance. See `lower_arg_types`.
    let tools_with_output = tools_declaring_output(tools_list);
    let compatible_tools_list =
        make_unsupported_schema_references_opaque(tools_list).map_err(|reason| {
            McpSchemaError::Generate {
                server: server.to_string(),
                reason: reason.to_string(),
            }
        })?;
    let tools_list = lower_arg_types(&compatible_tools_list);
    let (tools_list, open_record_marker) =
        mark_open_records(&tools_list).map_err(|reason| McpSchemaError::Generate {
            server: server.to_string(),
            reason: reason.to_string(),
        })?;
    let (tools_list, argument_names) = identify_arguments(&tools_list);
    let description = ServerDescription::from_json_str(&tools_list).map_err(|source| {
        McpSchemaError::Description {
            server: server.to_string(),
            reason: source.to_string(),
        }
    })?;
    let (description, action_names) = namespaced_description(server, &description)?;
    let server_namespace = mcp_action_namespace(server);
    let schema_stub = SCHEMA_STUB.replace(SCHEMA_STUB_NAMESPACE, &server_namespace);
    let config = SchemaGeneratorConfig::default()
        .objects_as_records(true)
        .flatten_namespaces(true)
        .include_outputs(true);
    let mut generator = SchemaGenerator::from_cedarschema_str_with_config(&schema_stub, config)
        .map_err(|source| McpSchemaError::Generate {
            server: server.to_string(),
            reason: source.to_string(),
        })?;
    generator
        .add_actions_from_server_description(&description)
        .map_err(|source| McpSchemaError::Generate {
            server: server.to_string(),
            reason: source.to_string(),
        })?;

    let mut fragment = generator.get_schema().clone();
    let box_entity_declarations = fragment
        .0
        .iter()
        .find(|(name, _)| {
            name.as_ref()
                .is_some_and(|name| name.to_string() == server_namespace)
        })
        .map(|(_, definition)| {
            definition
                .entity_types
                .keys()
                .filter(|name| matches!(name.to_string().as_str(), "Agent" | "Resource"))
                .count()
        })
        .unwrap_or_default();
    let generator_shape = GeneratedShape {
        namespaces: fragment
            .0
            .keys()
            .map(|namespace| namespace.as_ref().map(ToString::to_string))
            .collect(),
        box_entity_declarations,
        has_grouped_action: fragment.0.values().any(|definition| {
            definition.actions.values().any(|action| {
                action
                    .member_of
                    .as_ref()
                    .is_some_and(|parents| !parents.is_empty())
            })
        }),
        action_declarations: 0,
    };
    validate_generator_shape(server, &generator_shape, &server_namespace)?;

    let action_count = action_names.len();
    {
        let definition = fragment
            .0
            .iter_mut()
            .find_map(|(name, definition)| {
                name.as_ref()
                    .is_some_and(|name| name.to_string() == server_namespace)
                    .then_some(definition)
            })
            .ok_or_else(|| McpSchemaError::GeneratedShape {
                server: server.to_string(),
                reason: "the generated namespace disappeared",
            })?;
        definition
            .entity_types
            .retain(|name, _| !matches!(name.to_string().as_str(), "Agent" | "Resource"));
        for (generated_name, action_name) in action_names {
            let action = definition
                .actions
                .remove(generated_name.as_str())
                .ok_or_else(|| McpSchemaError::GeneratedShape {
                    server: server.to_string(),
                    reason: "a generated MCP action disappeared before it was named",
                })?;
            if definition
                .actions
                .insert(action_name.into(), action)
                .is_some()
            {
                return Err(McpSchemaError::GeneratedShape {
                    server: server.to_string(),
                    reason: "two generated MCP actions have the same identity",
                });
            }
        }
        let mut definition_value =
            serde_json::to_value(&*definition).map_err(|_| McpSchemaError::GeneratedShape {
                server: server.to_string(),
                reason: "the generated namespace could not be converted",
            })?;
        repair_nested_namespace_flattening(&mut definition_value, &server_namespace).map_err(
            |reason| McpSchemaError::GeneratedShape {
                server: server.to_string(),
                reason,
            },
        )?;
        refuse_action_type_collision(&definition_value).map_err(|reason| {
            McpSchemaError::GeneratedShape {
                server: server.to_string(),
                reason,
            }
        })?;
        annotate_open_records(&mut definition_value, &open_record_marker);
        finish_namespace(
            &mut definition_value,
            &server_namespace,
            &tools_with_output,
            &argument_names,
        );
        *definition = serde_json::from_value(definition_value).map_err(|_| {
            McpSchemaError::GeneratedShape {
                server: server.to_string(),
                reason: "the converted namespace could not be read",
            }
        })?;
    }
    let shape = GeneratedShape {
        namespaces: fragment
            .0
            .keys()
            .map(|namespace| namespace.as_ref().map(ToString::to_string))
            .collect(),
        box_entity_declarations,
        has_grouped_action: fragment.0.values().any(|definition| {
            definition.actions.values().any(|action| {
                action
                    .member_of
                    .as_ref()
                    .is_some_and(|parents| !parents.is_empty())
            })
        }),
        action_declarations: fragment
            .0
            .iter()
            .find(|(name, _)| {
                name.as_ref()
                    .is_some_and(|name| name.to_string() == server_namespace)
            })
            .map(|(_, definition)| definition.actions.len())
            .unwrap_or_default(),
    };
    validate_generated_shape(server, &shape, &server_namespace, action_count)?;
    fragment
        .to_cedarschema()
        .map_err(|source| McpSchemaError::Render {
            server: server.to_string(),
            reason: source.to_string(),
        })
}

fn validate_generator_shape(
    server: &str,
    shape: &GeneratedShape,
    expected_namespace: &str,
) -> Result<(), McpSchemaError> {
    if shape.namespaces.is_empty() {
        return Err(McpSchemaError::GeneratedShape {
            server: server.to_string(),
            reason: "the generator returned no namespace",
        });
    }
    let child_prefix = format!("{expected_namespace}::");
    for namespace in &shape.namespaces {
        let Some(namespace) = namespace else {
            return Err(McpSchemaError::GeneratedShape {
                server: server.to_string(),
                reason: "the generator returned a global namespace",
            });
        };
        if namespace != expected_namespace && !namespace.starts_with(&child_prefix) {
            return Err(McpSchemaError::GeneratedShape {
                server: server.to_string(),
                reason: "the generator returned an unexpected namespace",
            });
        }
    }
    if shape.has_grouped_action {
        return Err(McpSchemaError::GeneratedShape {
            server: server.to_string(),
            reason: "a generated MCP action belongs to an action group",
        });
    }
    if shape.box_entity_declarations != 2 {
        return Err(McpSchemaError::GeneratedShape {
            server: server.to_string(),
            reason: "the generated schema did not contain the Agent and Resource declarations",
        });
    }
    Ok(())
}

fn validate_generated_shape(
    server: &str,
    shape: &GeneratedShape,
    expected_namespace: &str,
    expected_action_count: usize,
) -> Result<(), McpSchemaError> {
    let namespaces = shape.namespaces.iter().cloned().collect::<BTreeSet<_>>();
    let expected = [Some(expected_namespace.to_string())]
        .into_iter()
        .collect::<BTreeSet<_>>();
    if namespaces != expected {
        return Err(McpSchemaError::GeneratedShape {
            server: server.to_string(),
            reason: "the generated schema did not contain exactly one server namespace",
        });
    }
    if shape.action_declarations != expected_action_count {
        return Err(McpSchemaError::GeneratedShape {
            server: server.to_string(),
            reason: "the generated action count did not match the unique tool count",
        });
    }
    Ok(())
}

/// Validate that named generated schemas compose with the canonical policy schema.
pub fn validate_mcp_schema_composition(generated: &[(&str, &str)]) -> Result<(), McpSchemaError> {
    let mut fragments = Vec::with_capacity(generated.len() + 1);
    let mut warnings = 0;
    let (canonical, canonical_warnings) = SchemaFragment::from_cedarschema_str(SCHEMA_SRC)
        .map_err(|source| McpSchemaError::Composition {
            reason: source.to_string(),
        })?;
    warnings += canonical_warnings.count();
    fragments.push(canonical);

    let mut namespaces = BTreeMap::new();
    for (server, source) in generated {
        let namespace = mcp_action_namespace(server);
        if let Some(first) = namespaces.insert(namespace.clone(), (*server).to_string()) {
            return Err(McpSchemaError::NamespaceCollision {
                first,
                second: (*server).to_string(),
                namespace,
            });
        }
        validate_bound_mcp_schema(server, source)?;
        let (fragment, fragment_warnings) =
            SchemaFragment::from_cedarschema_str(source).map_err(|source| {
                McpSchemaError::Composition {
                    reason: source.to_string(),
                }
            })?;
        warnings += fragment_warnings.count();
        fragments.push(fragment);
    }
    if warnings != 0 {
        return Err(McpSchemaError::Composition {
            reason: format!("Cedar reported {warnings} schema warnings"),
        });
    }
    Schema::from_schema_fragments(fragments).map_err(|source| McpSchemaError::Composition {
        reason: source.to_string(),
    })?;
    Ok(())
}

/// Each MCP server namespace that `composed` declares and `base` does not, with its own fragment.
pub(crate) fn mcp_schemas_in(composed: &str, base: &str) -> Vec<(String, String)> {
    let namespaces = |source: &str| match SchemaFragment::from_cedarschema_str(source)
        .ok()
        .and_then(|(fragment, _)| fragment.to_json_value().ok())
    {
        Some(serde_json::Value::Object(definitions)) => Some(definitions),
        _ => None,
    };
    let (Some(definitions), Some(built_in)) = (namespaces(composed), namespaces(base)) else {
        return Vec::new();
    };
    definitions
        .into_iter()
        .filter(|(namespace, _)| {
            !namespace.is_empty() && !namespace.contains("::") && !built_in.contains_key(namespace)
        })
        .filter_map(|(namespace, definition)| {
            let single = serde_json::Value::Object(serde_json::Map::from_iter([(
                namespace.clone(),
                definition,
            )]));
            let source = SchemaFragment::from_json_value(single)
                .ok()?
                .to_cedarschema()
                .ok()?;
            validate_unbound_mcp_schema(&source).ok()?;
            Some((namespace, source))
        })
        .collect()
}

pub(crate) fn validate_unbound_mcp_schema(source: &str) -> Result<(), McpSchemaError> {
    validate_mcp_schema_namespaces(None, source)
}

fn validate_bound_mcp_schema(server: &str, source: &str) -> Result<(), McpSchemaError> {
    validate_mcp_schema_namespaces(Some(server), source)
}

fn validate_mcp_schema_namespaces(
    server: Option<&str>,
    source: &str,
) -> Result<(), McpSchemaError> {
    let (fragment, warnings) = SchemaFragment::from_cedarschema_str(source).map_err(|error| {
        McpSchemaError::Composition {
            reason: error.to_string(),
        }
    })?;
    let warning_count = warnings.count();
    if warning_count != 0 {
        return Err(McpSchemaError::Composition {
            reason: format!("Cedar reported {warning_count} schema warnings"),
        });
    }
    let json = fragment
        .clone()
        .to_json_value()
        .map_err(|error| McpSchemaError::Composition {
            reason: error.to_string(),
        })?;
    let definitions = json
        .as_object()
        .ok_or_else(|| McpSchemaError::Composition {
            reason: "an MCP schema fragment was not an object".to_string(),
        })?;
    if definitions.len() != 1 || definitions.contains_key("") {
        return Err(McpSchemaError::Composition {
            reason: "an MCP schema fragment must contain one server namespace".to_string(),
        });
    }

    let namespace = definitions
        .keys()
        .next()
        .expect("the length check found one namespace");
    if namespace == "Box" {
        return Err(McpSchemaError::Composition {
            reason: "the Box namespace is reserved for the canonical policy schema".to_string(),
        });
    }
    if let Some(server) = server {
        let expected = mcp_action_namespace(server);
        if namespace != &expected {
            return Err(McpSchemaError::Composition {
                reason: format!(
                    "MCP server {server:?} requires namespace {expected:?}, found {namespace:?}"
                ),
            });
        }
    }

    let definition = definitions
        .get(namespace)
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| McpSchemaError::Composition {
            reason: "the MCP server namespace was not a schema definition".to_string(),
        })?;
    let generated_entities = definition
        .get("entityTypes")
        .and_then(serde_json::Value::as_object)
        .into_iter()
        .flat_map(serde_json::Map::keys);
    if generated_entities
        .into_iter()
        .any(|name| matches!(name.as_str(), "Agent" | "Resource"))
    {
        return Err(McpSchemaError::Composition {
            reason: "the MCP server namespace redeclares a Box entity".to_string(),
        });
    }
    if definition
        .get("actions")
        .and_then(serde_json::Value::as_object)
        .into_iter()
        .flat_map(serde_json::Map::values)
        .any(|action| {
            !action_applies_to(action, "principalTypes", "Box::Agent")
                || !action_applies_to(action, "resourceTypes", "Box::Resource")
        })
    {
        return Err(McpSchemaError::Composition {
            reason: "an MCP action does not apply to the Box principal and resource".to_string(),
        });
    }

    let complete = format!("{SCHEMA_SRC}\n{source}");
    let (schema, warnings) =
        Schema::from_cedarschema_str(&complete).map_err(|error| McpSchemaError::Composition {
            reason: error.to_string(),
        })?;
    let warning_count = warnings.count();
    if warning_count != 0 {
        return Err(McpSchemaError::Composition {
            reason: format!("Cedar reported {warning_count} schema warnings"),
        });
    }
    let expected_action_type = format!("{namespace}::Action");
    if schema.actions().any(|action| {
        action.type_name().namespace_components().next().is_some()
            && action.type_name().to_string() != "Box::Action"
            && action.type_name().to_string() != expected_action_type
    }) {
        return Err(McpSchemaError::Composition {
            reason: "an MCP schema fragment declares an action outside its server namespace"
                .to_string(),
        });
    }
    if schema
        .action_groups()
        .any(|action| action.type_name().to_string() != "Box::Action")
    {
        return Err(McpSchemaError::Composition {
            reason: "an MCP schema fragment declares an action group".to_string(),
        });
    }
    Ok(())
}

fn action_applies_to(action: &serde_json::Value, field: &str, expected: &str) -> bool {
    action
        .get("appliesTo")
        .and_then(|applies_to| applies_to.get(field))
        .and_then(serde_json::Value::as_array)
        .is_some_and(|types| {
            types.len() == 1 && types.first().and_then(serde_json::Value::as_str) == Some(expected)
        })
}

/// Lower every argument in a `tools/list` response to a base Cedar type: drop each `enum`
/// constraint (the field keeps its declared `type`, so the generator emits `String`/`Long`/`Bool`
/// instead of an enum entity) and rewrite `number`/`float` to `integer` (Cedar has no float, and
/// `decimal` needs a wrapped form, so an integer-valued number maps to `Long`; a fractional value
/// then fails conformance, which is rare). The bare value a tool call carries then conforms, and a
/// rule reads it as a plain value (`context.input.state == "open"`). Returns the original text
/// unchanged when it does not parse, so the generator surfaces the parse error.
fn lower_arg_types(tools_list: &str) -> String {
    let Ok(mut value) = serde_json::from_str::<serde_json::Value>(tools_list) else {
        return tools_list.to_string();
    };
    lower_schema_node(&mut value);
    value.to_string()
}

/// Carry input object openness through the generator with a collision-free temporary property.
fn mark_open_records(tools_list: &str) -> Result<(String, String), &'static str> {
    let Ok(mut response) = serde_json::from_str::<serde_json::Value>(tools_list) else {
        return Ok((tools_list.to_string(), String::new()));
    };
    let mut taken = BTreeSet::new();
    collect_property_names(&response, &mut taken);
    let mut marker = "boxOpenRecord".to_string();
    while taken.contains(&marker) {
        marker.push('_');
    }
    fn mark(schema: &mut serde_json::Value, marker: &str, root: bool) -> Result<(), &'static str> {
        if root && let Some(wrapped) = schema.get_mut("json") {
            return mark(wrapped, marker, true);
        }
        let Some(object) = schema.as_object_mut() else {
            return Ok(());
        };
        // The SDK ignores sibling constraints on these wrappers, so projection could open them.
        if !root
            && !object.contains_key("type")
            && object.get("additionalProperties") == Some(&serde_json::Value::Bool(false))
            && ["$ref", "anyOf", "oneOf"]
                .iter()
                .any(|key| object.contains_key(*key))
        {
            return Err(
                "additionalProperties: false on an untyped $ref, anyOf, or oneOf wrapper is \
                 unsupported; put the restriction on the object schema",
            );
        }
        let is_object = root
            || object.get("type").is_some_and(|ty| {
                ty == "object"
                    || ty
                        .as_array()
                        .is_some_and(|types| types.iter().any(|ty| ty == "object"))
            });
        if is_object && object.get("additionalProperties") != Some(&serde_json::Value::Bool(false))
        {
            // Dynamic keys cannot be named by typed policy; their declared siblings still can.
            if object
                .get("additionalProperties")
                .is_some_and(serde_json::Value::is_object)
            {
                object.remove("additionalProperties");
            }
            if let Some(properties) = object
                .entry("properties")
                .or_insert_with(|| serde_json::json!({}))
                .as_object_mut()
            {
                properties.insert(marker.to_string(), serde_json::json!({"type": "boolean"}));
            }
        }
        for (key, child) in object.iter_mut() {
            match key.as_str() {
                "properties" | "$defs" => {
                    if let Some(schemas) = child.as_object_mut() {
                        for schema in schemas.values_mut() {
                            mark(schema, marker, false)?;
                        }
                    }
                }
                _ if SCHEMA_KEYWORDS.contains(&key.as_str()) => {
                    if let Some(schemas) = child.as_array_mut() {
                        for schema in schemas {
                            mark(schema, marker, false)?;
                        }
                    } else {
                        mark(child, marker, false)?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
    let tools = match &mut response {
        serde_json::Value::Object(object) => match object.get_mut("result") {
            Some(serde_json::Value::Object(result)) => {
                if let Some(definitions) = result
                    .get_mut("$defs")
                    .and_then(serde_json::Value::as_object_mut)
                {
                    for schema in definitions.values_mut() {
                        mark(schema, &marker, false)?;
                    }
                }
                result
                    .get_mut("tools")
                    .and_then(serde_json::Value::as_array_mut)
                    .map(|tools| tools.iter_mut().collect::<Vec<_>>())
                    .unwrap_or_default()
            }
            Some(_) => Vec::new(),
            None => vec![&mut response],
        },
        serde_json::Value::Array(tools) => tools.iter_mut().collect(),
        _ => Vec::new(),
    };
    for tool in tools {
        let Some(tool) = tool.as_object_mut() else {
            continue;
        };
        let input = if tool.contains_key("parameters") {
            "parameters"
        } else {
            "inputSchema"
        };
        if let Some(schema) = tool.get_mut(input) {
            mark(schema, &marker, true)?;
        }
        if let Some(definitions) = tool
            .get_mut("$defs")
            .and_then(serde_json::Value::as_object_mut)
        {
            for schema in definitions.values_mut() {
                mark(schema, &marker, false)?;
            }
        }
    }
    Ok((response.to_string(), marker))
}

/// Replace the generator-only property with metadata on each open record's common type.
fn annotate_open_records(namespace: &mut serde_json::Value, marker: &str) {
    let Some(types) = namespace
        .get_mut("commonTypes")
        .and_then(serde_json::Value::as_object_mut)
    else {
        return;
    };
    for ty in types.values_mut() {
        if ty
            .get_mut("attributes")
            .and_then(serde_json::Value::as_object_mut)
            .is_some_and(|attributes| attributes.remove(marker).is_some())
        {
            ty["annotations"] = serde_json::json!({OPEN_RECORD_ANNOTATION: "true"});
        }
    }
}

/// Recursively lower schema nodes: remove `enum`, and lower each `type` to base types.
fn lower_schema_node(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            map.remove("enum");
            if let Some(ty) = map.get("type").and_then(lower_type) {
                map.insert("type".to_string(), ty);
            }
            for child in map.values_mut() {
                lower_schema_node(child);
            }
        }
        serde_json::Value::Array(items) => {
            for child in items {
                lower_schema_node(child);
            }
        }
        _ => {}
    }
}

/// Lower a JSON Schema `type`, returning the replacement or `None` when it needs none. A
/// `number`/`float` becomes `integer` (→ Cedar `Long`). A `type` **array** (a union, or the common
/// `["X","null"]` nullable form) drops `null` and lowers each member; if one distinct member
/// remains it collapses to that scalar, so a nullable field becomes a plain type. A genuine
/// multi-member union stays an array — the generator renders it as a `typeChoice` record, and
/// `ToolInputs::conform` places a call's bare value in the member it matches.
fn lower_type(ty: &serde_json::Value) -> Option<serde_json::Value> {
    fn lower_scalar(kind: &str) -> &str {
        if kind == "number" || kind == "float" {
            "integer"
        } else {
            kind
        }
    }
    match ty {
        serde_json::Value::String(kind) if kind == "number" || kind == "float" => {
            Some(serde_json::Value::String("integer".to_string()))
        }
        serde_json::Value::Array(kinds) => {
            let mut distinct: Vec<String> = Vec::new();
            for kind in kinds {
                let Some(kind) = kind.as_str() else { continue };
                if kind == "null" {
                    continue;
                }
                let kind = lower_scalar(kind).to_string();
                if !distinct.contains(&kind) {
                    distinct.push(kind);
                }
            }
            Some(if distinct.len() == 1 {
                serde_json::Value::String(distinct.pop().unwrap_or_default())
            } else {
                serde_json::Value::Array(
                    distinct
                        .into_iter()
                        .map(serde_json::Value::String)
                        .collect(),
                )
            })
        }
        _ => None,
    }
}

/// The JSON Schema keywords below a schema whose values are schemas the generator reads, besides
/// the `properties` and `$defs` maps.
const SCHEMA_KEYWORDS: [&str; 6] = [
    "additionalProperties",
    "anyOf",
    "items",
    "json",
    "oneOf",
    "prefixItems",
];

/// The record fields that the generator and [`declare_reply_output`] add, which no argument
/// identifier may take.
const GENERATED_FIELDS: [&str; 4] = ["input", "output", "reply", "structured"];

/// `tools_list` with each input argument name that is not a Cedar identifier renamed to one, and
/// the exact name of each renamed identifier. `tools_list` is unchanged when it does not parse.
fn identify_arguments(tools_list: &str) -> (String, BTreeMap<String, String>) {
    let Ok(mut value) = serde_json::from_str::<serde_json::Value>(tools_list) else {
        return (tools_list.to_string(), BTreeMap::new());
    };
    let mut names = ArgumentNames::for_response(&value);
    names.rename_tools(&mut value);
    if names.exact.is_empty() {
        return (tools_list.to_string(), BTreeMap::new());
    }
    (value.to_string(), names.exact)
}

/// Each property name in a schema value, at every depth.
fn collect_property_names(value: &serde_json::Value, names: &mut BTreeSet<String>) {
    match value {
        serde_json::Value::Object(object) => {
            if let Some(properties) = object
                .get("properties")
                .and_then(serde_json::Value::as_object)
            {
                names.extend(properties.keys().cloned());
            }
            for child in object.values() {
                collect_property_names(child, names);
            }
        }
        serde_json::Value::Array(values) => {
            for child in values {
                collect_property_names(child, names);
            }
        }
        _ => {}
    }
}

/// The input argument renames of one server's tools.
#[derive(Default)]
struct ArgumentNames {
    /// Every property name the server declares, renamed or not.
    taken: BTreeSet<String>,
    /// The identifier given to each renamed exact name.
    identifiers: BTreeMap<String, String>,
    /// The exact name of each identifier given.
    exact: BTreeMap<String, String>,
    /// The next suffix to try for each base identifier.
    next_suffix: BTreeMap<String, u32>,
}

impl ArgumentNames {
    /// The renames for one tools/list response, with every name it declares already taken.
    fn for_response(response: &serde_json::Value) -> Self {
        let mut names = Self::default();
        names
            .taken
            .extend(GENERATED_FIELDS.iter().map(|field| field.to_string()));
        collect_property_names(response, &mut names.taken);
        names
    }

    /// Rename the arguments of each tool in a tools/list response, in the three shapes the
    /// generator reads: a `result` with `tools` and shared `$defs`, an array of tools, or one tool.
    fn rename_tools(&mut self, response: &mut serde_json::Value) {
        let tools = match response {
            serde_json::Value::Object(object) => match object.get_mut("result") {
                Some(serde_json::Value::Object(result)) => {
                    if let Some(serde_json::Value::Object(definitions)) = result.get_mut("$defs") {
                        for schema in definitions.values_mut() {
                            self.rename_in(schema);
                        }
                    }
                    match result.get_mut("tools") {
                        Some(serde_json::Value::Array(tools)) => tools.iter_mut().collect(),
                        _ => Vec::new(),
                    }
                }
                Some(_) => Vec::new(),
                None => vec![response],
            },
            serde_json::Value::Array(tools) => tools.iter_mut().collect(),
            _ => Vec::new(),
        };
        for tool in tools {
            let Some(tool) = tool.as_object_mut() else {
                continue;
            };
            let input = if tool.contains_key("parameters") {
                "parameters"
            } else {
                "inputSchema"
            };
            if let Some(schema) = tool.get_mut(input) {
                self.rename_in(schema);
            }
            if let Some(serde_json::Value::Object(definitions)) = tool.get_mut("$defs") {
                for definition in definitions.values_mut() {
                    self.rename_in(definition);
                }
            }
        }
    }

    /// Rename the arguments in one input schema value and the schemas below it.
    fn rename_in(&mut self, value: &mut serde_json::Value) {
        match value {
            serde_json::Value::Object(object) => {
                if let Some(serde_json::Value::Object(properties)) = object.get_mut("properties") {
                    let renames = self.rename_properties(properties);
                    if let Some(serde_json::Value::Array(required)) = object.get_mut("required") {
                        for name in required.iter_mut() {
                            if let Some(identifier) =
                                name.as_str().and_then(|name| renames.get(name))
                            {
                                *name = serde_json::Value::String(identifier.clone());
                            }
                        }
                    }
                }
                for (key, child) in object.iter_mut() {
                    match key.as_str() {
                        "properties" | "$defs" => {
                            if let serde_json::Value::Object(schemas) = child {
                                for schema in schemas.values_mut() {
                                    self.rename_in(schema);
                                }
                            }
                        }
                        _ if SCHEMA_KEYWORDS.contains(&key.as_str()) => self.rename_in(child),
                        _ => {}
                    }
                }
            }
            serde_json::Value::Array(values) => {
                for child in values {
                    self.rename_in(child);
                }
            }
            _ => {}
        }
    }

    /// Rename the keys of one `properties` object, and return each rename it made.
    fn rename_properties(
        &mut self,
        properties: &mut serde_json::Map<String, serde_json::Value>,
    ) -> BTreeMap<String, String> {
        let renamed = properties
            .keys()
            .filter(|name| cedar_identifier(name) != **name)
            .cloned()
            .collect::<Vec<_>>();
        let mut renames = BTreeMap::new();
        for name in renamed {
            let identifier = self.identifier_for(&name);
            if let Some(schema) = properties.remove(&name) {
                properties.insert(identifier.clone(), schema);
            }
            renames.insert(name, identifier);
        }
        renames
    }

    /// The identifier for one exact name, unique among the server's property names.
    fn identifier_for(&mut self, name: &str) -> String {
        if let Some(identifier) = self.identifiers.get(name) {
            return identifier.clone();
        }
        let base = cedar_identifier(name);
        let next = self.next_suffix.entry(base.clone()).or_insert(1);
        let identifier = loop {
            let candidate = if *next == 1 {
                base.clone()
            } else {
                format!("{base}_{next}")
            };
            *next += 1;
            if !self.taken.contains(&candidate) && !self.exact.contains_key(&candidate) {
                break candidate;
            }
        };
        self.identifiers
            .insert(name.to_string(), identifier.clone());
        self.exact.insert(identifier.clone(), name.to_string());
        identifier
    }
}

/// Give a generated namespace its exact argument names, Box's entities, and Box's reply output.
fn finish_namespace(
    value: &mut serde_json::Value,
    namespace: &str,
    tools_with_output: &BTreeSet<String>,
    argument_names: &BTreeMap<String, String>,
) {
    // Restore first: Box's own fields do not exist yet, so the restore cannot rename one.
    restore_argument_names(value, argument_names);
    use_box_entities(value, namespace);
    declare_reply_output(value, tools_with_output);
}

/// Give each record attribute that [`identify_arguments`] renamed its exact argument name again.
fn restore_argument_names(value: &mut serde_json::Value, exact: &BTreeMap<String, String>) {
    if exact.is_empty() {
        return;
    }
    match value {
        serde_json::Value::Object(object) => {
            if let Some(serde_json::Value::Object(attributes)) = object.get_mut("attributes") {
                let renamed = attributes
                    .keys()
                    .filter(|name| exact.contains_key(*name))
                    .cloned()
                    .collect::<Vec<_>>();
                for identifier in renamed {
                    if let (Some(attribute), Some(name)) =
                        (attributes.remove(&identifier), exact.get(&identifier))
                    {
                        attributes.insert(name.clone(), attribute);
                    }
                }
            }
            for child in object.values_mut() {
                restore_argument_names(child, exact);
            }
        }
        serde_json::Value::Array(values) => {
            for child in values {
                restore_argument_names(child, exact);
            }
        }
        _ => {}
    }
}

/// Compose the canonical action schema with ordered generated MCP schemas.
pub fn compose_action_schema(generated: &[(&str, &str)]) -> Result<String, McpSchemaError> {
    crate::ToolGrammars::default().compose_action_schema(generated)
}

fn make_unsupported_schema_references_opaque(
    tools_list: &str,
) -> Result<Cow<'_, str>, &'static str> {
    let Ok(mut response) = serde_json::from_str::<serde_json::Value>(tools_list) else {
        return Ok(Cow::Borrowed(tools_list));
    };
    let tools = match &response {
        serde_json::Value::Array(tools) => tools.iter().collect::<Vec<_>>(),
        serde_json::Value::Object(object) => match object.get("result") {
            Some(result) => result
                .get("tools")
                .and_then(serde_json::Value::as_array)
                .map(|tools| tools.iter().collect())
                .unwrap_or_default(),
            None => vec![&response],
        },
        _ => Vec::new(),
    };
    for tool in tools {
        let Some(input) = tool.get("parameters").or_else(|| tool.get("inputSchema")) else {
            continue;
        };
        let input = input.get("json").unwrap_or(input);
        // The SDK reads only root properties; refuse alternatives before a $ref can erase them.
        if (input.get("anyOf").is_some() || input.get("oneOf").is_some())
            && !root_union_preserves_fields(input)
        {
            return Err(
                "root anyOf or oneOf uses unsupported alternatives; put the union in an \
                 object property",
            );
        }
    }
    if !make_unsupported_schema_references_opaque_in(&mut response) {
        return Ok(Cow::Borrowed(tools_list));
    }
    Ok(Cow::Owned(response.to_string()))
}

fn root_union_preserves_fields(input: &serde_json::Value) -> bool {
    let Some(properties) = input
        .get("properties")
        .and_then(serde_json::Value::as_object)
        .filter(|properties| !properties.is_empty())
    else {
        return false;
    };
    input.get("$ref").is_none()
        && ["anyOf", "oneOf"].iter().all(|keyword| {
            input.get(keyword).is_none_or(|alternatives| {
                alternatives.as_array().is_some_and(|alternatives| {
                    !alternatives.is_empty()
                        && alternatives
                            .iter()
                            .all(|schema| is_constraint_only_schema(schema, Some(properties)))
                })
            })
        })
}

fn is_constraint_only_schema(
    schema: &serde_json::Value,
    declared_properties: Option<&serde_json::Map<String, serde_json::Value>>,
) -> bool {
    schema.as_object().is_some_and(|schema| {
        schema
            .iter()
            .all(|(keyword, value)| match keyword.as_str() {
                "required" | "minProperties" | "maxProperties" | "title" | "description"
                | "$comment" | "const" | "enum" | "type" => true,
                "not" => is_constraint_only_schema(value, declared_properties),
                "properties" => value.as_object().is_some_and(|properties| {
                    properties.iter().all(|(name, constraint)| {
                        declared_properties
                            .and_then(|properties| properties.get(name))
                            .is_some_and(|declared| {
                                // A reference or unknown type can hide sibling properties from the SDK.
                                let nested = if declared.get("$ref").is_none()
                                    && declared.get("type").and_then(serde_json::Value::as_str)
                                        == Some("object")
                                {
                                    declared
                                        .get("properties")
                                        .and_then(serde_json::Value::as_object)
                                } else {
                                    None
                                };
                                is_constraint_only_schema(constraint, nested)
                            })
                    })
                }),
                _ => false,
            })
    })
}

fn make_unsupported_schema_references_opaque_in(value: &mut serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(object) => {
            if object
                .get("$ref")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|reference| !reference.starts_with("#/$defs/"))
            {
                object.clear();
                return true;
            }
            let mut changed = false;
            for child in object.values_mut() {
                changed |= make_unsupported_schema_references_opaque_in(child);
            }
            changed
        }
        serde_json::Value::Array(values) => {
            let mut changed = false;
            for child in values {
                changed |= make_unsupported_schema_references_opaque_in(child);
            }
            changed
        }
        _ => false,
    }
}

fn refuse_duplicate_tool_names(server: &str, tools_list: &str) -> Result<(), McpSchemaError> {
    let Ok(response) = serde_json::from_str::<serde_json::Value>(tools_list) else {
        return Ok(());
    };
    let Some(tools) = response
        .get("result")
        .and_then(|result| result.get("tools"))
        .and_then(serde_json::Value::as_array)
    else {
        return Ok(());
    };
    let mut names = BTreeSet::new();
    for tool in tools {
        let Some(name) = tool.get("name").and_then(serde_json::Value::as_str) else {
            continue;
        };
        if !names.insert(name) {
            return Err(McpSchemaError::GeneratedShape {
                server: server.to_string(),
                reason: "two generated MCP actions have the same identity",
            });
        }
    }
    Ok(())
}

fn refuse_reserved_namespace(server: &str) -> Result<(), McpSchemaError> {
    if mcp_action_namespace(server) == "Box" {
        return Err(McpSchemaError::GeneratedShape {
            server: server.to_string(),
            reason: "the normalized server namespace is reserved for the Box schema",
        });
    }
    Ok(())
}

fn namespaced_description(
    server: &str,
    description: &ServerDescription,
) -> Result<(ServerDescription, BTreeMap<String, String>), McpSchemaError> {
    let mut source_tools = description.tool_descriptions().collect::<Vec<_>>();
    source_tools.sort_by_key(|tool| tool.name());
    let mut normalized_tools = BTreeMap::new();
    let mut action_names = BTreeMap::new();
    let tools = source_tools
        .into_iter()
        .map(|tool| {
            let normalized = cedar_identifier(tool.name());
            if let Some(first) =
                normalized_tools.insert(normalized.clone(), tool.name().to_string())
            {
                return Err(McpSchemaError::ToolNameCollision {
                    server: server.to_string(),
                    first,
                    second: tool.name().to_string(),
                    identifier: normalized,
                });
            }
            if action_names
                .insert(normalized.clone(), tool.name().to_string())
                .is_some()
            {
                return Err(McpSchemaError::GeneratedShape {
                    server: server.to_string(),
                    reason: "two generated MCP actions have the same identity",
                });
            }
            Ok(ToolDescription::new(
                normalized.into(),
                tool.inputs().clone(),
                tool.outputs().clone(),
                tool.type_definitions()
                    .map(|definition| (definition.name().into(), definition.clone()))
                    .collect(),
                tool.description().map(str::to_string),
            ))
        })
        .collect::<Result<Vec<_>, McpSchemaError>>()?;
    let type_definitions = description
        .type_definitions()
        .map(|definition| (definition.name().into(), definition.clone()))
        .collect();
    Ok((
        ServerDescription::new(tools.into_iter(), type_definitions),
        action_names,
    ))
}

fn repair_nested_namespace_flattening(
    value: &mut serde_json::Value,
    namespace: &str,
) -> Result<(), &'static str> {
    let Some(definition) = value.as_object_mut() else {
        return Err("the generated namespace could not be converted");
    };
    let server_namespace = namespace.rsplit("::").next().unwrap_or(namespace);
    let redundant_prefix = format!("{server_namespace}_");
    let mut renames = BTreeMap::new();

    for declaration_kind in ["commonTypes", "entityTypes"] {
        let Some(declarations) = definition
            .get_mut(declaration_kind)
            .and_then(serde_json::Value::as_object_mut)
        else {
            continue;
        };
        let original = std::mem::take(declarations);
        for (name, declaration) in original {
            let repaired = name
                .strip_prefix(&redundant_prefix)
                .unwrap_or(&name)
                .to_string();
            if repaired != name {
                renames.insert(name.clone(), repaired.clone());
                renames.insert(
                    format!("{namespace}::{name}"),
                    format!("{namespace}::{repaired}"),
                );
            }
            if declarations.insert(repaired, declaration).is_some() {
                return Err("flattening the generated MCP types produced a name collision");
            }
        }
    }

    rewrite_schema_type_references(value, &renames);
    Ok(())
}

fn refuse_action_type_collision(value: &serde_json::Value) -> Result<(), &'static str> {
    let Some(definition) = value.as_object() else {
        return Err("the generated namespace could not be converted");
    };
    if ["commonTypes", "entityTypes"].into_iter().any(|kind| {
        definition
            .get(kind)
            .and_then(serde_json::Value::as_object)
            .is_some_and(|declarations| declarations.contains_key("Action"))
    }) {
        return Err("a generated type is named Action");
    }
    Ok(())
}

fn rewrite_schema_type_references(
    value: &mut serde_json::Value,
    renames: &BTreeMap<String, String>,
) {
    let serde_json::Value::Object(object) = value else {
        return;
    };
    let type_kind = object
        .get("type")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);

    if let Some(type_name) = object
        .get("type")
        .and_then(serde_json::Value::as_str)
        .and_then(|name| renames.get(name))
        .cloned()
    {
        object.insert("type".to_string(), serde_json::Value::String(type_name));
    }
    if matches!(type_kind.as_deref(), Some("Entity" | "EntityOrCommon"))
        && let Some(type_name) = object
            .get("name")
            .and_then(serde_json::Value::as_str)
            .and_then(|name| renames.get(name))
            .cloned()
    {
        object.insert("name".to_string(), serde_json::Value::String(type_name));
    }

    for (field, child) in object {
        if matches!(
            field.as_str(),
            "principalTypes" | "resourceTypes" | "memberOfTypes"
        ) {
            rewrite_schema_name_list(child, renames);
        } else if field != "enum" {
            match child {
                serde_json::Value::Object(_) => rewrite_schema_type_references(child, renames),
                serde_json::Value::Array(values) => {
                    for value in values {
                        rewrite_schema_type_references(value, renames);
                    }
                }
                _ => {}
            }
        }
    }
}

fn rewrite_schema_name_list(value: &mut serde_json::Value, renames: &BTreeMap<String, String>) {
    let Some(names) = value.as_array_mut() else {
        return;
    };
    for name in names {
        let Some(repaired) = name.as_str().and_then(|name| renames.get(name)) else {
            continue;
        };
        *name = serde_json::Value::String(repaired.clone());
    }
}

/// Declare the Box-owned `output.reply` on every generated tool action's context, and move the
/// generator's `output` (the tool's `<tool>Output` type, from its `outputSchema`) under it as
/// `output.structured`, so a tool output field never collides with a Box field.
fn declare_reply_output(value: &mut serde_json::Value, tools_with_output: &BTreeSet<String>) {
    let Some(actions) = value
        .get_mut("actions")
        .and_then(serde_json::Value::as_object_mut)
    else {
        return;
    };
    for (name, action) in actions.iter_mut() {
        if let Some(attributes) = action
            .pointer_mut("/appliesTo/context/attributes")
            .and_then(serde_json::Value::as_object_mut)
        {
            let generated = attributes.remove("output");
            let mut output = serde_json::json!({
                "reply": { "type": "String" }
            });
            if let Some(mut structured) = generated.filter(|_| tools_with_output.contains(name)) {
                structured["required"] = serde_json::Value::Bool(false);
                output["structured"] = structured;
            }
            attributes.insert(
                "output".to_string(),
                serde_json::json!({
                    "type": "Record",
                    "required": false,
                    "attributes": output
                }),
            );
        }
    }
}

/// The action names (as generated) of tools that declare an `outputSchema`.
fn tools_declaring_output(tools_list: &str) -> BTreeSet<String> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(tools_list) else {
        return BTreeSet::new();
    };
    value
        .pointer("/result/tools")
        .or_else(|| value.get("tools"))
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter(|tool| {
            tool.get("outputSchema")
                .is_some_and(serde_json::Value::is_object)
        })
        .filter_map(|tool| tool.get("name").and_then(serde_json::Value::as_str))
        .map(|name| name.to_string())
        .collect()
}

fn use_box_entities(value: &mut serde_json::Value, namespace: &str) {
    let Some(definition) = value.as_object_mut() else {
        return;
    };
    if let Some(actions) = definition
        .get_mut("actions")
        .and_then(serde_json::Value::as_object_mut)
    {
        for action in actions.values_mut() {
            use_box_entities_in_action(action, namespace);
        }
    }
}

fn use_box_entities_in_action(value: &mut serde_json::Value, namespace: &str) {
    let Some(action) = value.as_object_mut() else {
        return;
    };
    let Some(applies_to) = action
        .get_mut("appliesTo")
        .and_then(serde_json::Value::as_object_mut)
    else {
        return;
    };
    use_box_entity(
        applies_to.get_mut("principalTypes"),
        &format!("{namespace}::Agent"),
        "Agent",
        "Box::Agent",
    );
    use_box_entity(
        applies_to.get_mut("resourceTypes"),
        &format!("{namespace}::Resource"),
        "Resource",
        "Box::Resource",
    );
}

fn use_box_entity(
    value: Option<&mut serde_json::Value>,
    namespaced: &str,
    local: &str,
    box_entity: &str,
) {
    let Some(names) = value.and_then(serde_json::Value::as_array_mut) else {
        return;
    };
    for name in names {
        if matches!(name.as_str(), Some(name) if name == namespaced || name == local) {
            *name = serde_json::Value::String(box_entity.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use cedar_policy::{PolicySet, ValidationMode, Validator};

    use super::*;

    #[test]
    fn an_output_schema_cedar_cannot_read_drops_only_that_tools_output() {
        for unreadable in [
            r#"{"type":"object","properties":{"if":{"type":"string"}}}"#,
            r##"{"type":"object","properties":{"a":{"$ref":"#/$defs/Missing"}}}"##,
            r#"{"type":"object","properties":{"a b":{"type":"string"}}}"#,
            r#"{"type":"object","properties":{"__cedar":{"type":"string"}}}"#,
        ] {
            let tools = format!(
                r#"{{"result":{{"tools":[
                    {{"name":"read","inputSchema":{{"type":"object","properties":{{"q":{{"type":"string"}}}}}},
                      "outputSchema":{{"type":"object","properties":{{"verified":{{"type":"boolean"}}}}}}}},
                    {{"name":"broken","inputSchema":{{"type":"object","properties":{{"q":{{"type":"string"}}}}}},
                      "outputSchema":{unreadable}}}]}}}}"#
            );
            let schema = generate_mcp_schema("desk", &tools)
                .unwrap_or_else(|error| panic!("{unreadable}: {error:?}"));
            assert!(schema.contains(r#"action "broken""#), "{unreadable}");
            let action = |name: &str| {
                let start = schema
                    .find(&format!("action \"{name}\""))
                    .expect("the action is declared");
                schema[start..]
                    .split("};")
                    .next()
                    .unwrap_or_default()
                    .to_string()
            };
            assert!(
                action("read").contains("structured?: readOutput"),
                "a readable output is kept: {unreadable}\n{schema}"
            );
            assert!(
                !action("broken").contains("structured"),
                "the unreadable output is dropped: {unreadable}\n{schema}"
            );
        }
    }

    /// The four tools of #637: `get_zone` generates, and each other one fails in its own way.
    const ONE_GOOD_THREE_BAD: &str = r##"{"result":{"tools":[
        {"name":"get_zone","inputSchema":{"type":"object",
            "properties":{"zone_id":{"type":"string"}}}},
        {"name":"create_account","inputSchema":{"type":"object",
            "properties":{"account":{"$ref":"#/$defs/create-account"}},
            "$defs":{"create-account":{"type":"object"}}}},
        {"name":"bulk_write","inputSchema":{"type":"object",
            "$defs":{"rows":{"type":"array","items":{"type":"object"}}}}},
        {"name":"validate_rule","inputSchema":{"type":"object",
            "$defs":{"Group":{"type":"array","items":{"$ref":"#/$defs/Group"}}}}}
    ]}}"##;

    fn omitted_names(omitted: &[OmittedTool]) -> Vec<&str> {
        omitted.iter().map(|tool| tool.tool.as_str()).collect()
    }

    #[test]
    fn a_tool_whose_schema_does_not_generate_is_left_out_and_the_rest_compose() {
        assert!(
            generate_mcp_schema("repro", ONE_GOOD_THREE_BAD)
                .and_then(|schema| validate_mcp_schema_composition(&[("repro", &schema)]))
                .is_err(),
            "the whole list does not generate and compose"
        );
        let (schema, omitted) = generate_mcp_schema_with_omissions("repro", ONE_GOOD_THREE_BAD)
            .expect("the server generates without its bad tools");
        assert_eq!(
            omitted_names(&omitted),
            ["create_account", "bulk_write", "validate_rule"]
        );
        assert!(schema.contains(r#"action "get_zone""#), "{schema}");
        for tool in ["create_account", "bulk_write", "validate_rule"] {
            assert!(!schema.contains(&format!("action \"{tool}\"")), "{schema}");
        }
        validate_mcp_schema_composition(&[("repro", &schema)])
            .expect("the schema composes with the Box schema");
    }

    #[test]
    fn each_left_out_tool_names_its_server_tool_and_reason() {
        let (_, omitted) = generate_mcp_schema_with_omissions("repro", ONE_GOOD_THREE_BAD)
            .expect("the server generates without its bad tools");
        assert_eq!(
            omitted[0].to_string(),
            "MCP server \"repro\" tool \"create_account\" is left out, and its calls are \
             refused: unexpected token `-`"
        );
        assert!(
            omitted[2]
                .reason
                .contains("cycle in common type references"),
            "a tool that fails only against the Box schema is left out too: {:?}",
            omitted[2]
        );
    }

    #[test]
    fn a_list_that_generates_leaves_out_nothing_and_keeps_its_schema() {
        let (schema, omitted) =
            generate_mcp_schema_with_omissions("Tool", TOOLS).expect("the schema generates");
        assert!(omitted.is_empty());
        assert_eq!(
            schema,
            generate_mcp_schema("Tool", TOOLS).expect("the schema generates")
        );
    }

    #[test]
    fn a_server_definition_stays_available_to_a_tool_tried_alone() {
        let tools = r##"{"result":{
            "$defs":{"Zone":{"type":"object","properties":{"id":{"type":"string"}}}},
            "tools":[
                {"name":"get_zone","inputSchema":{"type":"object",
                    "properties":{"zone":{"$ref":"#/$defs/Zone"}}}},
                {"name":"create_account","inputSchema":{"type":"object",
                    "$defs":{"create-account":{}}}}
            ]}}"##;
        let (schema, omitted) = generate_mcp_schema_with_omissions("repro", tools)
            .expect("the server generates without its bad tool");
        assert_eq!(omitted_names(&omitted), ["create_account"]);
        assert!(schema.contains(r#"action "get_zone""#), "{schema}");
    }

    #[test]
    fn a_server_that_lists_one_tool_twice_is_still_refused() {
        let tools = r#"{"result":{"tools":[
            {"name":"x","inputSchema":{"type":"object","properties":{"v":{"type":"string"}}}},
            {"name":"x","inputSchema":{"type":"object","$defs":{"x-y":{}}}},
            {"name":"y","inputSchema":{"type":"object"}}
        ]}}"#;
        let strict = generate_mcp_schema("repro", tools)
            .expect_err("the strict schema is refused")
            .to_string();
        let lenient = generate_mcp_schema_with_omissions("repro", tools)
            .expect_err("the duplicate still refuses the server")
            .to_string();
        assert_eq!(lenient, strict);
    }

    #[test]
    fn a_server_is_still_refused_when_every_tool_fails_alone() {
        let tools = r#"{"result":{"tools":[
            {"name":"a","inputSchema":{"type":"object","$defs":{"a-b":{}}}},
            {"name":"b","inputSchema":{"type":"object","$defs":{"c-d":{}}}}
        ]}}"#;
        let strict = generate_mcp_schema("repro", tools)
            .expect_err("the strict schema is refused")
            .to_string();
        let lenient = generate_mcp_schema_with_omissions("repro", tools)
            .expect_err("the server is still refused")
            .to_string();
        assert_eq!(lenient, strict);
    }

    #[test]
    fn a_server_is_still_refused_when_the_kept_tools_do_not_generate_together() {
        let tools = r#"{"result":{"tools":[
            {"name":"bad","inputSchema":{"type":"object","$defs":{"a-b":{}}}},
            {"name":"zone-id","inputSchema":{"type":"object"}},
            {"name":"zone_id","inputSchema":{"type":"object"}}
        ]}}"#;
        for alone in ["zone-id", "zone_id"] {
            let list = format!(
                r#"{{"result":{{"tools":[{{"name":"{alone}","inputSchema":{{"type":"object"}}}}]}}}}"#
            );
            generate_mcp_schema("repro", &list).expect("each kept tool generates alone");
        }
        let strict = generate_mcp_schema("repro", tools)
            .expect_err("the strict schema is refused")
            .to_string();
        let lenient = generate_mcp_schema_with_omissions("repro", tools)
            .expect_err("the kept tools still clash, so the server is refused")
            .to_string();
        assert_eq!(lenient, strict);
    }

    const TOOLS: &str = r#"
    {
        "result": {
            "tools": [{
                "name": "read",
                "description": "Read one item",
                "inputSchema": {
                    "type": "object",
                    "properties": {"path": {"type": "string"}},
                    "required": ["path"]
                }
            }]
        }
    }
    "#;

    fn shared_type_tools(kind: &str) -> String {
        format!(
            r##"{{
                "result": {{
                    "tools": [{{
                        "name": "read",
                        "inputSchema": {{
                            "type": "object",
                            "properties": {{"shared": {{"$ref": "#/$defs/SharedText"}}}},
                            "required": ["shared"]
                        }}
                    }}],
                    "$defs": {{"SharedText": {{"type": "{kind}"}}}}
                }}
            }}"##
        )
    }

    #[test]
    fn a_composed_schema_yields_each_server_fragment_and_no_other_namespace() {
        let alpha = generate_mcp_schema("alpha", TOOLS).expect("alpha generates");
        let beta =
            generate_mcp_schema("beta", &shared_type_tools("string")).expect("beta generates");
        let composed = crate::schema::composed_action_schema(&[], &[alpha, beta])
            .expect("the schemas compose");

        let recovered = mcp_schemas_in(&composed.source, SCHEMA_SRC);
        assert_eq!(
            recovered
                .iter()
                .map(|(namespace, _)| namespace.as_str())
                .collect::<Vec<_>>(),
            ["alpha", "beta"]
        );
        let fragments = recovered
            .into_iter()
            .map(|(_, fragment)| fragment)
            .collect::<Vec<_>>();
        let recomposed = crate::schema::composed_action_schema(&[], &fragments)
            .expect("the recovered fragments compose");
        let actions = |schema: &Schema| {
            schema
                .actions()
                .map(ToString::to_string)
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(actions(&recomposed.cedar), actions(&composed.cedar));
        assert!(
            mcp_schemas_in(SCHEMA_SRC, SCHEMA_SRC).is_empty(),
            "Box is not a server"
        );
        assert!(mcp_schemas_in("not a schema", SCHEMA_SRC).is_empty());
    }

    #[test]
    fn a_previous_build_of_the_box_actions_is_not_read_as_a_server() {
        let stored = format!(
            "namespace Box {{ entity Agent; action \"retired:action\" appliesTo {{ principal: [Agent], resource: [Agent] }}; }}\n{}",
            generate_mcp_schema("alpha", TOOLS).expect("alpha generates")
        );
        let recovered = mcp_schemas_in(&stored, SCHEMA_SRC);
        assert_eq!(
            recovered
                .iter()
                .map(|(namespace, _)| namespace.as_str())
                .collect::<Vec<_>>(),
            ["alpha"]
        );
        let base = format!(
            "{SCHEMA_SRC}\n{}",
            generate_mcp_schema("alpha", TOOLS).expect("alpha generates")
        );
        assert!(
            mcp_schemas_in(&stored, &base).is_empty(),
            "a namespace this build declares is never read as a server"
        );
    }

    #[test]
    fn actions_types_and_box_entities_are_rendered_in_one_server_namespace() {
        let tools = TOOLS.replace(r#""read""#, r#""read.wiki""#);
        let schema = generate_mcp_schema("issues-mcp", &tools).expect("generated schema");

        assert!(schema.contains("namespace issues_mcp {"));
        assert!(schema.contains("type read_wikiInput ="));
        assert!(schema.contains(r#"action "read.wiki" appliesTo"#));
        assert!(schema.contains("input: read_wikiInput"));
        assert!(schema.contains("principal: [Box::Agent]"), "{schema}");
        assert!(schema.contains("resource: [Box::Resource]"), "{schema}");
        assert!(!schema.contains("entity Agent"));
        assert!(!schema.contains("entity Resource"));
        assert!(!schema.contains("namespace Mcp::"));
        assert!(!schema.contains("McpTool_"));
        assert!(!schema.contains("McpType_"));
    }

    #[test]
    fn server_type_names_are_readable_and_compose_without_warnings() {
        let first =
            generate_mcp_schema("alpha", &shared_type_tools("string")).expect("first schema");
        let second =
            generate_mcp_schema("beta", &shared_type_tools("integer")).expect("second schema");

        assert!(first.contains("namespace alpha {"));
        assert!(second.contains("namespace beta {"));
        assert!(first.contains("type SharedText = String;"));
        assert!(second.contains("type SharedText = Long;"));
        assert!(!first.contains("McpType_"));
        assert!(!second.contains("McpType_"));
        validate_mcp_schema_composition(&[("alpha", &first), ("beta", &second)])
            .expect("composed schemas");
        let public = compose_action_schema(&[("alpha", &first), ("beta", &second)])
            .expect("public composition");
        let engine = crate::schema::action_schema(&[first, second])
            .expect("engine composition")
            .source;
        assert_eq!(public, engine);
    }

    #[test]
    fn a_zero_tool_catalog_has_one_namespace_and_no_generated_actions() {
        let generated = generate_mcp_schema("empty-server", r#"{"result":{"tools":[]}}"#)
            .expect("empty schema generates");

        assert!(
            generated.contains("namespace empty_server {"),
            "{generated}"
        );
        assert_eq!(generated.matches("namespace ").count(), 1, "{generated}");
        let (schema, warnings) =
            Schema::from_cedarschema_str(&format!("{SCHEMA_SRC}\n{generated}"))
                .expect("empty schema composes");
        assert_eq!(warnings.count(), 0);
        assert_eq!(
            schema
                .actions()
                .filter(|action| action.type_name().to_string() != "Box::Action")
                .count(),
            0
        );
    }

    #[test]
    fn exact_tool_names_survive_cedar_escaping() {
        let tool = "read.\"wiki\":item";
        let tools = serde_json::json!({
            "result": {
                "tools": [{
                    "name": tool,
                    "inputSchema": {"type": "object", "properties": {}}
                }]
            }
        });
        let generated =
            generate_mcp_schema("issues-mcp", &tools.to_string()).expect("schema generates");
        let (schema, warnings) =
            Schema::from_cedarschema_str(&format!("{SCHEMA_SRC}\n{generated}"))
                .expect("schema composes");

        assert_eq!(warnings.count(), 0);
        let action = schema
            .actions()
            .find(|action| action.type_name().to_string() == "issues_mcp::Action")
            .expect("the namespaced tool action exists");
        assert_eq!(action.id().unescaped(), tool);
    }

    fn validates(schema: &Schema, action: &str, condition: &str) -> bool {
        let policy: PolicySet = format!(
            r#"permit (
                principal == Box::Agent::"self",
                action == {action},
                resource == Box::Resource::"unused"
            ) when {{ {condition} }};"#
        )
        .parse()
        .expect("valid policy");
        Validator::new(schema.clone())
            .validate(&policy, ValidationMode::Strict)
            .validation_passed()
    }

    /// The attribute names of one generated record type.
    fn attributes(generated: &str, namespace: &str, record: &str) -> Vec<String> {
        let (fragment, _) =
            SchemaFragment::from_cedarschema_str(generated).expect("the fragment parses");
        let json = fragment.to_json_value().expect("the fragment converts");
        json.pointer(&format!("/{namespace}/commonTypes/{record}/attributes"))
            .and_then(serde_json::Value::as_object)
            .unwrap_or_else(|| panic!("{record} is a record\n{generated}"))
            .keys()
            .cloned()
            .collect()
    }

    #[test]
    fn an_argument_name_that_is_not_a_cedar_identifier_keeps_its_exact_name() {
        let tools = serde_json::json!({
            "result": {
                "tools": [
                    {
                        "name": "get_zone",
                        "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}}}
                    },
                    {
                        "name": "list_records",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "zone-id": {"type": "string"},
                                "a b": {"type": "string"},
                                "$filter": {"type": "string"},
                                "1st": {"type": "integer"},
                                "if": {"type": "boolean"},
                                "__cedar": {"type": "string"},
                                "x__cedar": {"type": "string"},
                                "filter": {
                                    "type": "object",
                                    "properties": {"x-api-key": {"type": "string"}},
                                    "required": ["x-api-key"]
                                },
                                "shared": {"$ref": "#/$defs/Shared"}
                            },
                            "required": ["zone-id"]
                        }
                    }
                ],
                "$defs": {
                    "Shared": {"type": "object", "properties": {"a.b": {"type": "string"}}}
                }
            }
        });
        let generated =
            generate_mcp_schema("cf", &tools.to_string()).expect("the schema generates");
        let (schema, warnings) =
            Schema::from_cedarschema_str(&format!("{SCHEMA_SRC}\n{generated}"))
                .expect("the schema composes");
        assert_eq!(warnings.count(), 0);

        let records = r#"cf::Action::"list_records""#;
        for condition in [
            r#"context.input["zone-id"] == "abc""#,
            r#"context.input has "a b" && context.input["a b"] == "abc""#,
            r#"context.input has "$filter" && context.input["$filter"] == "abc""#,
            r#"context.input has "1st" && context.input["1st"] > 1"#,
            r#"context.input has "if" && context.input["if"]"#,
            r#"context.input has "__cedar" && context.input["__cedar"] == "abc""#,
            r#"context.input has "x__cedar" && context.input["x__cedar"] == "abc""#,
            r#"context.input has filter && context.input.filter["x-api-key"] == "abc""#,
            r#"context.input has shared && context.input.shared has "a.b"
                && context.input.shared["a.b"] == "abc""#,
        ] {
            assert!(
                validates(&schema, records, condition),
                "{condition}\n{generated}"
            );
        }
        assert_eq!(
            attributes(&generated, "cf", "list_recordsInput"),
            [
                "$filter", "1st", "__cedar", "a b", "filter", "if", "shared", "x__cedar", "zone-id"
            ]
        );
        assert_eq!(
            attributes(&generated, "cf", "list_records_Input_filter"),
            ["x-api-key"]
        );
        assert_eq!(attributes(&generated, "cf", "Shared"), ["a.b"]);
        assert_eq!(attributes(&generated, "cf", "get_zoneInput"), ["q"]);
    }

    #[test]
    fn malformed_additional_properties_are_not_erased() {
        for additional in [
            serde_json::json!(7),
            serde_json::json!("invalid"),
            serde_json::json!([]),
        ] {
            let tools = serde_json::json!({"result": {"tools": [{
                "name": "send",
                "inputSchema": {"type": "object", "properties": {
                    "input": {"type": "object", "additionalProperties": additional}
                }}
            }]}});
            assert!(
                generate_mcp_schema("cf", &tools.to_string()).is_err(),
                "{additional}"
            );
        }
    }

    #[test]
    fn an_argument_name_below_each_schema_keyword_keeps_its_exact_name() {
        let tools = serde_json::json!({"result": {"tools": [{
            "name": "send",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "headers": {
                        "type": "array",
                        "items": {"type": "object", "properties": {"x-name": {"type": "string"}}}
                    },
                    "target": {
                        "anyOf": [
                            {"type": "object", "properties": {"zone-id": {"type": "string"}}},
                            {"type": "string"}
                        ]
                    },
                    "pair": {
                        "type": "array",
                        "prefixItems": [
                            {"type": "object", "properties": {"first-key": {"type": "string"}}}
                        ],
                        "items": false
                    },
                    "labels": {
                        "type": "object",
                        "properties": {"label-key": {"type": "string"}},
                        "additionalProperties": {
                            "type": "object",
                            "properties": {"label-value": {"type": "string"}}
                        }
                    },
                    "x__cedar": {"type": "object", "properties": {"q": {"type": "string"}}}
                }
            }
        }]}});
        let generated =
            generate_mcp_schema("cf", &tools.to_string()).expect("the schema generates");
        for name in ["x-name", "zone-id", "first-key", "label-key"] {
            assert!(
                generated.contains(&format!("\"{name}\"?: String")),
                "{name}\n{generated}"
            );
        }
        assert!(
            !generated.contains("label-value"),
            "undeclared label contents are opaque to policy\n{generated}"
        );
        assert!(
            generated.contains("type send_Input_x__cedar = {"),
            "an identifier that already parses keeps the type name it had before\n{generated}"
        );
    }

    #[test]
    fn restoring_argument_names_never_renames_a_field_box_adds() {
        // An identifier map that names Box's own fields, as it would if Box added a field whose
        // name an argument identifier can take (for example `reply_text` beside `reply-text`).
        let exact = BTreeMap::from([
            ("zone_id".to_string(), "zone-id".to_string()),
            ("reply".to_string(), "re-ply".to_string()),
            ("structured".to_string(), "struc-tured".to_string()),
        ]);
        let mut namespace = serde_json::json!({
            "commonTypes": {
                "lookupInput": {
                    "type": "Record",
                    "attributes": {"zone_id": {"type": "String", "required": false}}
                },
                "lookupOutput": {
                    "type": "Record",
                    "attributes": {"q": {"type": "String", "required": false}}
                }
            },
            "entityTypes": {},
            "actions": {"lookup": {"appliesTo": {
                "principalTypes": ["Agent"],
                "resourceTypes": ["Resource"],
                "context": {"type": "Record", "attributes": {
                    "input": {"type": "EntityOrCommon", "name": "lookupInput"},
                    "output": {"type": "EntityOrCommon", "name": "lookupOutput"}
                }}
            }}}
        });

        finish_namespace(
            &mut namespace,
            "cf",
            &BTreeSet::from(["lookup".to_string()]),
            &exact,
        );

        let output = namespace
            .pointer("/actions/lookup/appliesTo/context/attributes/output/attributes")
            .and_then(serde_json::Value::as_object)
            .expect("Box declares the reply output");
        assert_eq!(
            output.keys().collect::<Vec<_>>(),
            ["reply", "structured"],
            "{namespace:#}"
        );
        assert!(
            namespace
                .pointer("/commonTypes/lookupInput/attributes/zone-id")
                .is_some(),
            "the argument keeps its exact name\n{namespace:#}"
        );
    }

    #[test]
    fn no_argument_identifier_can_take_a_name_box_or_the_generator_adds() {
        let names = ArgumentNames::for_response(&serde_json::json!({"result": {"tools": []}}));
        for field in ["input", "output", "reply", "structured"] {
            assert!(names.taken.contains(field), "{field} is reserved");
        }
    }

    #[test]
    fn an_argument_spelled_like_a_generated_field_keeps_every_field() {
        let tools = serde_json::json!({"result": {"tools": [{
            "name": "lookup",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "in-put": {"type": "string"},
                    "out-put": {"type": "string"},
                    "re-ply": {"type": "string"},
                    "struc-tured": {"type": "string"},
                    "type-Choice0": {"type": "string"},
                    "proj-0": {"type": "string"},
                    "either": {"type": ["string", "integer"]}
                }
            },
            "outputSchema": {"type": "object", "properties": {"q": {"type": "string"}}}
        }]}});
        let generated =
            generate_mcp_schema("cf", &tools.to_string()).expect("the schema generates");
        let (schema, warnings) =
            Schema::from_cedarschema_str(&format!("{SCHEMA_SRC}\n{generated}"))
                .expect("the schema composes");
        assert_eq!(warnings.count(), 0);
        assert_eq!(
            attributes(&generated, "cf", "lookupInput"),
            [
                "either",
                "in-put",
                "out-put",
                "proj-0",
                "re-ply",
                "struc-tured",
                "type-Choice0"
            ]
        );
        let lookup = r#"cf::Action::"lookup""#;
        for condition in [
            r#"context.input has "in-put" && context.input["in-put"] == "x""#,
            r#"context.input has either && context.input.either has typeChoice0
                && context.input.either.typeChoice0 == "x""#,
            r#"context has output && context.output.reply == "result"
                && context.output has structured && context.output.structured has q"#,
        ] {
            assert!(
                validates(&schema, lookup, condition),
                "{condition}\n{generated}"
            );
        }
    }

    #[test]
    fn many_names_on_one_base_each_keep_their_exact_name() {
        let names = (0x4e00_u32..0x4e00 + 2_000)
            .filter_map(char::from_u32)
            .map(String::from)
            .collect::<Vec<_>>();
        let properties = names
            .iter()
            .map(|name| (name.clone(), serde_json::json!({"type": "string"})))
            .collect::<serde_json::Map<_, _>>();
        let tools = serde_json::json!({"result": {"tools": [{
            "name": "wide",
            "inputSchema": {"type": "object", "properties": properties}
        }]}});
        let generated =
            generate_mcp_schema("cf", &tools.to_string()).expect("the schema generates");
        let mut expected = names;
        expected.sort();
        assert_eq!(attributes(&generated, "cf", "wideInput"), expected);
    }

    #[test]
    fn a_properties_object_outside_an_input_schema_is_not_an_argument_list() {
        let tools = serde_json::json!({"result": {
            "tools": [{
                "name": "lookup",
                "_meta": {"properties": {"zone-id": true, "zone_id": true}},
                "annotations": {"properties": {"zone-id": 1, "zone_id": 2}},
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "zone-id": {
                            "type": "string",
                            "default": {"properties": {"a-b": 1, "a_b": 2}},
                            "x-vendor": {"properties": {"c-d": 1, "c_d": 2}}
                        },
                        "tool-local": {"$ref": "#/$defs/ToolLocal"},
                        "input-local": {"$ref": "#/$defs/InputLocal"}
                    },
                    "$defs": {
                        "InputLocal": {"type": "object", "properties": {"i-j": {"type": "string"}}}
                    }
                },
                "$defs": {
                    "ToolLocal": {"type": "object", "properties": {"g-h": {"type": "string"}}}
                },
                "outputSchema": {"type": "object", "properties": {"q": {"type": "string"}}}
            }],
            "_meta": {"properties": {"e-f": 1, "e_f": 2}}
        }});
        let generated =
            generate_mcp_schema("cf", &tools.to_string()).expect("the schema generates");
        assert_eq!(
            attributes(&generated, "cf", "lookupInput"),
            ["input-local", "tool-local", "zone-id"]
        );
        assert_eq!(attributes(&generated, "cf", "lookupOutput"), ["q"]);
        let (schema, warnings) =
            Schema::from_cedarschema_str(&format!("{SCHEMA_SRC}\n{generated}"))
                .expect("the schema composes");
        assert_eq!(warnings.count(), 0);
        for condition in [
            r#"context.input has "tool-local" && context.input["tool-local"] has "g-h"
                && context.input["tool-local"]["g-h"] == "x""#,
            r#"context.input has "input-local" && context.input["input-local"] has "i-j"
                && context.input["input-local"]["i-j"] == "x""#,
        ] {
            assert!(
                validates(&schema, r#"cf::Action::"lookup""#, condition),
                "{condition}\n{generated}"
            );
        }
    }

    #[test]
    fn two_arguments_of_one_object_that_normalize_to_one_identifier_keep_their_exact_names() {
        for (properties, record, names) in [
            (
                serde_json::json!({"zone-id": {"type": "string"}, "zone_id": {"type": "string"}}),
                "list_recordsInput",
                vec!["zone-id", "zone_id"],
            ),
            (
                serde_json::json!({"zone-id": {"type": "string"}, "zone.id": {"type": "string"}}),
                "list_recordsInput",
                vec!["zone-id", "zone.id"],
            ),
            (
                serde_json::json!({"名前": {"type": "string"}, "住所": {"type": "string"}}),
                "list_recordsInput",
                vec!["住所", "名前"],
            ),
            (
                serde_json::json!({"filter": {"type": "object", "properties": {
                    "zone-id": {"type": "string"}, "zone_id": {"type": "string"}
                }, "required": ["zone-id", "zone_id"]}}),
                "list_records_Input_filter",
                vec!["zone-id", "zone_id"],
            ),
        ] {
            let tools = serde_json::json!({"result": {"tools": [
                {
                    "name": "get_zone",
                    "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}}}
                },
                {
                    "name": "list_records",
                    "inputSchema": {"type": "object", "properties": properties}
                }
            ]}});
            let generated = generate_mcp_schema("cf", &tools.to_string())
                .unwrap_or_else(|error| panic!("{names:?}: {error}"));
            let (schema, warnings) =
                Schema::from_cedarschema_str(&format!("{SCHEMA_SRC}\n{generated}"))
                    .expect("the schema composes");
            assert_eq!(warnings.count(), 0);
            assert_eq!(attributes(&generated, "cf", record), names, "{generated}");
            assert_eq!(attributes(&generated, "cf", "get_zoneInput"), ["q"]);
            if record == "list_recordsInput" {
                for name in &names {
                    assert!(
                        validates(
                            &schema,
                            r#"cf::Action::"list_records""#,
                            &format!(
                                r#"context.input has "{name}" && context.input["{name}"] == "x""#
                            )
                        ),
                        "{name}\n{generated}"
                    );
                }
            }
        }
    }

    #[test]
    fn one_identifier_in_two_tools_keeps_each_exact_name() {
        let tools = serde_json::json!({"result": {"tools": [
            {
                "name": "hyphen",
                "inputSchema": {"type": "object", "properties": {"zone-id": {"type": "string"}}}
            },
            {
                "name": "underscore",
                "inputSchema": {"type": "object", "properties": {
                    "zone_id": {"type": "string"},
                    "zone_id_2": {"type": "string"}
                }}
            },
            {
                "name": "dot",
                "inputSchema": {"type": "object", "properties": {"zone.id": {"type": "string"}}}
            }
        ]}});
        let generated =
            generate_mcp_schema("cf", &tools.to_string()).expect("the schema generates");
        let (schema, warnings) =
            Schema::from_cedarschema_str(&format!("{SCHEMA_SRC}\n{generated}"))
                .expect("the schema composes");
        assert_eq!(warnings.count(), 0);

        let hyphen = r#"cf::Action::"hyphen""#;
        let underscore = r#"cf::Action::"underscore""#;
        let dot = r#"cf::Action::"dot""#;
        assert!(validates(&schema, hyphen, r#"context.input has "zone-id""#));
        assert!(validates(
            &schema,
            underscore,
            "context.input has zone_id_2"
        ));
        assert!(validates(&schema, dot, r#"context.input has "zone.id""#));
        assert_eq!(attributes(&generated, "cf", "hyphenInput"), ["zone-id"]);
        assert_eq!(
            attributes(&generated, "cf", "underscoreInput"),
            ["zone_id", "zone_id_2"]
        );
        assert_eq!(attributes(&generated, "cf", "dotInput"), ["zone.id"]);
    }

    #[test]
    fn two_servers_can_declare_the_same_tool_name() {
        let alpha = generate_mcp_schema("alpha", TOOLS).expect("Alpha schema");
        let beta = generate_mcp_schema("beta", TOOLS).expect("Beta schema");

        validate_mcp_schema_composition(&[("alpha", &alpha), ("beta", &beta)])
            .expect("like-named tools compose");
    }

    #[test]
    fn a_generated_type_cannot_collide_with_the_server_action_type() {
        let tools = r##"
        {
            "result": {
                "tools": [{
                    "name": "read",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"value": {"$ref": "#/$defs/Action"}},
                        "required": ["value"]
                    }
                }],
                "$defs": {"Action": {"type": "string"}}
            }
        }
        "##;
        let error = generate_mcp_schema("server", tools)
            .expect_err("a generated type must not collide with Cedar's Action type");
        assert!(matches!(
            error,
            McpSchemaError::GeneratedShape {
                reason: "a generated type is named Action",
                ..
            }
        ));
    }

    #[test]
    fn the_box_namespace_is_reserved_for_the_canonical_schema() {
        let error = generate_mcp_schema("Box", TOOLS)
            .expect_err("a generated server must not own the Box namespace");
        assert!(matches!(
            error,
            McpSchemaError::GeneratedShape {
                reason: "the normalized server namespace is reserved for the Box schema",
                ..
            }
        ));

        let fragment = r#"
namespace Box {
    type readInput = { path: String };
    action "read" appliesTo {
        principal: [Box::Agent],
        resource: [Box::Resource],
        context: { input: readInput }
    };
}
"#;
        validate_unbound_mcp_schema(fragment)
            .expect_err("an unbound fragment must not claim the Box namespace");
    }

    #[test]
    fn bound_composition_refuses_another_server_namespace() {
        let generated = generate_mcp_schema("alpha", TOOLS).expect("Alpha schema");
        let mismatched = generated.replace("namespace alpha", "namespace beta");

        validate_bound_mcp_schema("alpha", &mismatched)
            .expect_err("the fragment must use the declared server namespace");
    }

    #[test]
    fn composition_refuses_an_action_outside_the_box_identity() {
        let generated = generate_mcp_schema("alpha", TOOLS).expect("Alpha schema");
        let mismatched = generated.replace("principal: [Box::Agent]", "principal: [Box::Resource]");

        let error = validate_bound_mcp_schema("alpha", &mismatched)
            .expect_err("the generated action must use the Box principal");
        assert!(matches!(
            error,
            McpSchemaError::Composition { reason }
                if reason == "an MCP action does not apply to the Box principal and resource"
        ));
    }

    #[test]
    fn type_arrays_lower_nullable_to_a_scalar_and_a_number_to_long() {
        let tools = r#"
        {
            "result": {
                "tools": [{
                    "name": "act",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "note": {"type": ["string", "null"]},
                            "count": {"type": ["number", "null"]},
                            "value": {"type": ["string", "number", "boolean"]}
                        },
                        "required": ["note", "count", "value"]
                    }
                }]
            }
        }
        "#;
        let generated = generate_mcp_schema("srv", tools).expect("schema generates");
        // A nullable string collapses to `String`; a nullable number to `Long`.
        assert!(generated.contains("note: String"), "{generated}");
        assert!(generated.contains("count: Long"), "{generated}");
        // No opaque `Number` entity survives, even inside a genuine multi-type union.
        assert!(!generated.contains("entity Number"), "{generated}");
        validate_mcp_schema_composition(&[("srv", &generated)]).expect("composes");
    }

    #[test]
    fn a_union_argument_accepts_each_member_and_refuses_a_non_member() {
        let tools = r#"
        {
            "result": {
                "tools": [{
                    "name": "ask",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "repoName": {
                                "anyOf": [
                                    {"type": "string"},
                                    {"type": "array", "items": {"type": "string"}}
                                ]
                            },
                            "limit": {"type": ["string", "integer", "null"]},
                            "note": {"type": ["string", "null"]},
                            "since": {
                                "anyOf": [
                                    {"type": "string", "format": "date-time"},
                                    {"type": "null"}
                                ]
                            },
                            "at": {
                                "anyOf": [
                                    {"type": "string", "format": "date-time"},
                                    {"type": "string"}
                                ]
                            },
                            "host": {
                                "anyOf": [
                                    {"type": "string", "format": "ipv4"},
                                    {"type": "integer"}
                                ]
                            },
                            "link": {
                                "anyOf": [
                                    {"type": "string", "format": "uri"},
                                    {"type": "string"}
                                ]
                            },
                            "filter": {
                                "type": "object",
                                "properties": {
                                    "labels": {
                                        "type": "array",
                                        "items": {
                                            "oneOf": [
                                                {"type": "boolean"},
                                                {
                                                    "type": "object",
                                                    "properties": {"name": {"type": "string"}},
                                                    "required": ["name"]
                                                }
                                            ]
                                        }
                                    }
                                }
                            }
                        },
                        "required": ["repoName"]
                    }
                }]
            }
        }
        "#;
        let generated = generate_mcp_schema("wiki", tools).expect("schema generates");
        assert!(generated.contains("note?: String"), "{generated}");
        let schema = crate::schema::action_schema(&[generated]).expect("schema composes");
        let identity = crate::schema::ActionIdentity::mcp_tool("wiki", "ask");
        let action = identity.cedar_uid().expect("tool action");
        let decided = |arguments: serde_json::Value| {
            let conformed = schema
                .tool_inputs
                .conform(&action, &arguments)
                .map_err(|error| match error {
                    crate::mcp_input::ConformFailure::Fault(error) => error,
                    crate::mcp_input::ConformFailure::Invalid(detail) => {
                        crate::PolicyError::Schema(format!(
                            "invalid MCP tool arguments: {}",
                            detail.category()
                        ))
                    }
                })?
                .expect("the tool declares its input");
            let request = crate::Request::McpCall {
                server: "wiki",
                method: "tools/call",
                tool: Some("ask"),
                prompt: None,
                uri: None,
                arguments: Some(&conformed),
            };
            crate::schema::to_cedar_request(
                &crate::Principal::agent(),
                &request,
                &identity,
                &schema.cedar,
            )?;
            Ok::<_, crate::PolicyError>(conformed)
        };

        for (arguments, read) in [
            (
                serde_json::json!({"repoName": "strands-agents/box"}),
                serde_json::json!({"repoName": {"typeChoice0": "strands-agents/box"}}),
            ),
            (
                serde_json::json!({"repoName": ["a/b", "c/d"]}),
                serde_json::json!({"repoName": {"typeChoice1": ["a/b", "c/d"]}}),
            ),
            (
                serde_json::json!({"repoName": "a/b", "limit": 5, "note": "n"}),
                serde_json::json!({
                    "repoName": {"typeChoice0": "a/b"},
                    "limit": {"typeChoice1": 5},
                    "note": "n"
                }),
            ),
            (
                serde_json::json!({
                    "repoName": "a/b",
                    "since": "2025-01-01T00:00:00Z",
                    "at": "2025-01-01",
                    "host": "10.0.0.1"
                }),
                serde_json::json!({
                    "repoName": {"typeChoice0": "a/b"},
                    "since": {"typeChoice0": {
                        "__extn": {"fn": "datetime", "arg": "2025-01-01T00:00:00Z"}
                    }},
                    "at": {
                        "typeChoice0": {"__extn": {"fn": "datetime", "arg": "2025-01-01"}},
                        "typeChoice1": "2025-01-01"
                    },
                    "host": {"typeChoice0": {"__extn": {"fn": "ip", "arg": "10.0.0.1"}}}
                }),
            ),
            (
                serde_json::json!({"repoName": "a/b", "at": "next tuesday", "host": 7}),
                serde_json::json!({
                    "repoName": {"typeChoice0": "a/b"},
                    "at": {"typeChoice1": "next tuesday"},
                    "host": {"typeChoice1": 7}
                }),
            ),
            (
                serde_json::json!({"repoName": "a/b", "link": "https://example.com"}),
                serde_json::json!({
                    "repoName": {"typeChoice0": "a/b"},
                    "link": {
                        "typeChoice0": "https://example.com",
                        "typeChoice1": "https://example.com"
                    }
                }),
            ),
            (
                serde_json::json!({
                    "repoName": "a/b",
                    "filter": {"labels": [true, {"name": "bug"}]}
                }),
                serde_json::json!({
                    "repoName": {"typeChoice0": "a/b"},
                    "filter": {"labels": [{"typeChoice0": true}, {"typeChoice1": {"name": "bug"}}]}
                }),
            ),
        ] {
            assert_eq!(
                decided(arguments.clone()).expect("a union member is accepted"),
                read,
                "{arguments}"
            );
        }

        for arguments in [
            serde_json::json!({"repoName": 7}),
            serde_json::json!({"repoName": ["a/b", 7]}),
            serde_json::json!({"repoName": {"typeChoice0": "a/b"}}),
            serde_json::json!({"repoName": "a/b", "limit": true}),
            serde_json::json!({"repoName": "a/b", "since": "not a date"}),
            serde_json::json!({"repoName": "a/b", "host": "10.0.0.1\")"}),
            serde_json::json!({"repoName": "a/b", "filter": {"labels": ["bug"]}}),
            serde_json::json!({"repoName": "a/b", "filter": {"labels": [{"title": "bug"}]}}),
        ] {
            let refusal = decided(arguments.clone()).expect_err("a non-member is refused");
            let text = refusal.to_string();
            assert!(
                text.contains("invalid MCP tool arguments"),
                "{arguments}: {refusal}"
            );
            assert!(
                !text.contains("not a date") && !text.contains("10.0.0.1"),
                "a refusal must not echo argument values: {arguments}: {refusal}"
            );
        }
    }

    #[test]
    fn nested_server_namespace_flattens_and_composes_with_lowered_arg_types() {
        let tools = r#"
        {
            "result": {
                "tools": [{
                    "name": "calculate",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "number": {"type": "number"},
                            "mode": {
                                "type": "string",
                                "enum": ["Mcp::admin", "user"]
                            }
                        },
                        "required": ["number", "mode"]
                    }
                }]
            }
        }
        "#;

        let generated = generate_mcp_schema("issues-mcp", tools).expect("nested namespace schema");

        assert_eq!(generated.matches("namespace ").count(), 1, "{generated}");
        assert!(generated.contains("namespace issues_mcp {"));
        assert!(generated.contains("type calculateInput ="));
        assert!(generated.contains(r#"action "calculate" appliesTo"#));
        assert!(generated.contains("input: calculateInput"));
        assert!(!generated.contains("issues_mcp_"), "{generated}");
        // Arg types are lowered so a rule reads the workload's bare value: the enum `mode` becomes a
        // `String` (no enum entity, no `"Mcp::admin"` variant) and the `number` becomes `Long` (no
        // `Number` entity).
        assert!(generated.contains("mode: String"), "{generated}");
        assert!(!generated.contains("enum ["), "{generated}");
        assert!(!generated.contains("Mcp::admin"), "{generated}");
        assert!(generated.contains("number: Long"), "{generated}");
        assert!(!generated.contains("entity Number"), "{generated}");
        validate_mcp_schema_composition(&[("issues-mcp", &generated)])
            .expect("warning-free canonical composition");
    }

    #[test]
    fn recursive_json_pointer_is_opaque_without_erasing_known_fields() {
        let tools = r##"
        {
            "result": {
                "tools": [{
                    "name": "create_canvas",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "title": {"type": "string"},
                            "blocks": {
                                "type": "array",
                                "items": {
                                    "anyOf": [
                                        {"type": "string"},
                                        {"$ref": "#/properties/blocks/items"}
                                    ]
                                }
                            }
                        },
                        "required": ["title"]
                    }
                }]
            }
        }
        "##;

        let generated =
            generate_mcp_schema("slack-mcp", tools).expect("recursive schema generates");

        assert!(generated.contains("title: String"));
        assert!(generated.contains("entity Unknown"));
        validate_mcp_schema_composition(&[("slack-mcp", &generated)])
            .expect("recursive schema composes");
    }

    #[test]
    fn input_local_type_shadows_the_server_type() {
        let tools = r##"
        {
            "result": {
                "tools": [{
                    "name": "read",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"shared": {"$ref": "#/$defs/SharedText"}},
                        "required": ["shared"],
                        "$defs": {"SharedText": {"type": "integer"}}
                    }
                }],
                "$defs": {"SharedText": {"type": "string"}}
            }
        }
        "##;
        let generated = generate_mcp_schema("shadow", tools).expect("generated schema");
        let (schema, warnings) =
            Schema::from_cedarschema_str(&format!("{SCHEMA_SRC}\n{generated}"))
                .expect("composed schema");
        assert_eq!(warnings.count(), 0);
        let policy = |value: &str| -> PolicySet {
            format!(
                r#"permit (
                    principal == Box::Agent::"self",
                    action == shadow::Action::"read",
                    resource == Box::Resource::"unused"
                ) when {{
                    context.input.shared == {value}
                }};"#
            )
            .parse()
            .expect("valid policy")
        };

        assert!(
            Validator::new(schema.clone())
                .validate(&policy("7"), ValidationMode::Strict)
                .validation_passed()
        );
        assert!(
            !Validator::new(schema)
                .validate(&policy(r#""server""#), ValidationMode::Strict)
                .validation_passed()
        );
    }

    #[test]
    fn generated_shape_refuses_no_namespaces() {
        let shape = GeneratedShape {
            namespaces: Vec::new(),
            box_entity_declarations: 2,
            has_grouped_action: false,
            action_declarations: 0,
        };
        let error = validate_generator_shape("server", &shape, "server")
            .expect_err("missing namespace must be refused");
        assert!(matches!(
            error,
            McpSchemaError::GeneratedShape {
                reason: "the generator returned no namespace",
                ..
            }
        ));
    }

    #[test]
    fn generated_shape_refuses_a_global_namespace() {
        let shape = GeneratedShape {
            namespaces: vec![None],
            box_entity_declarations: 2,
            has_grouped_action: false,
            action_declarations: 0,
        };
        let error = validate_generator_shape("server", &shape, "server")
            .expect_err("global namespace must be refused");
        assert!(matches!(
            error,
            McpSchemaError::GeneratedShape {
                reason: "the generator returned a global namespace",
                ..
            }
        ));
    }

    #[test]
    fn generated_shape_refuses_an_unexpected_namespace() {
        let shape = GeneratedShape {
            namespaces: vec![Some("other".to_string())],
            box_entity_declarations: 2,
            has_grouped_action: false,
            action_declarations: 0,
        };
        let error = validate_generator_shape("server", &shape, "server")
            .expect_err("unexpected namespace must be refused");
        assert!(matches!(
            error,
            McpSchemaError::GeneratedShape {
                reason: "the generator returned an unexpected namespace",
                ..
            }
        ));
    }

    #[test]
    fn generated_shape_refuses_an_action_group() {
        let shape = GeneratedShape {
            namespaces: vec![Some("server".to_string())],
            box_entity_declarations: 2,
            has_grouped_action: true,
            action_declarations: 0,
        };
        let error = validate_generator_shape("server", &shape, "server")
            .expect_err("action group must be refused");
        assert!(matches!(
            error,
            McpSchemaError::GeneratedShape {
                reason: "a generated MCP action belongs to an action group",
                ..
            }
        ));
    }

    #[test]
    fn generated_shape_refuses_missing_box_entities() {
        let shape = GeneratedShape {
            namespaces: vec![Some("server".to_string())],
            box_entity_declarations: 1,
            has_grouped_action: false,
            action_declarations: 0,
        };
        let error = validate_generator_shape("server", &shape, "server")
            .expect_err("missing entity must be refused");
        assert!(matches!(
            error,
            McpSchemaError::GeneratedShape {
                reason: "the generated schema did not contain the Agent and Resource declarations",
                ..
            }
        ));
    }

    #[test]
    fn final_shape_allows_one_server_namespace_with_actions_and_types() {
        let valid = GeneratedShape {
            namespaces: vec![Some("server".to_string())],
            box_entity_declarations: 2,
            has_grouped_action: false,
            action_declarations: 1,
        };
        validate_generated_shape("server", &valid, "server", 1).expect("valid final shape");

        let invalid = GeneratedShape {
            namespaces: vec![Some("server".to_string()), Some("Mcp::server".to_string())],
            ..valid
        };
        let error = validate_generated_shape("server", &invalid, "server", 1)
            .expect_err("an extra namespace must be refused");
        assert!(matches!(
            error,
            McpSchemaError::GeneratedShape {
                reason: "the generated schema did not contain exactly one server namespace",
                ..
            }
        ));
    }

    #[test]
    fn generated_shape_refuses_duplicate_tool_names() {
        let tools = r#"
        {
            "result": {
                "tools": [
                    {"name": "repeat", "inputSchema": {"type": "object", "properties": {}}},
                    {"name": "repeat", "inputSchema": {"type": "object", "properties": {}}}
                ]
            }
        }
        "#;
        let error =
            generate_mcp_schema("duplicate", tools).expect_err("duplicate tools must be refused");
        assert!(matches!(
            error,
            McpSchemaError::GeneratedShape {
                reason: "two generated MCP actions have the same identity",
                ..
            }
        ));
    }

    #[test]
    fn tool_normalization_collision_names_both_tools() {
        let tools = r#"
        {
            "result": {
                "tools": [
                    {
                        "name": "read-wiki",
                        "inputSchema": {"type": "object", "properties": {}}
                    },
                    {
                        "name": "read.wiki",
                        "inputSchema": {"type": "object", "properties": {}}
                    }
                ]
            }
        }
        "#;

        let error =
            generate_mcp_schema("issues-mcp", tools).expect_err("collision must be refused");
        assert!(matches!(
            error,
            McpSchemaError::ToolNameCollision {
                server,
                first,
                second,
                identifier
            } if server == "issues-mcp"
                && first == "read-wiki"
                && second == "read.wiki"
                && identifier == "read_wiki"
        ));
    }

    #[test]
    fn composition_names_both_servers_for_a_namespace_collision() {
        let first = generate_mcp_schema("a-b", TOOLS).expect("first schema");
        let second = generate_mcp_schema("a.b", TOOLS).expect("second schema");

        let error = validate_mcp_schema_composition(&[("a-b", &first), ("a.b", &second)])
            .expect_err("colliding namespaces must be refused");
        assert!(matches!(
            error,
            McpSchemaError::NamespaceCollision {
                first,
                second,
                namespace
            } if first == "a-b" && second == "a.b" && namespace == "a_b"
        ));
    }

    #[test]
    fn namespaced_actions_avoid_the_old_separator_collision() {
        let first_tools = TOOLS.replace(r#""read""#, r#""b___read""#);
        let first = generate_mcp_schema("a", &first_tools).expect("first schema");
        let second = generate_mcp_schema("a___b", TOOLS).expect("second schema");

        validate_mcp_schema_composition(&[("a", &first), ("a___b", &second)])
            .expect("server namespaces keep the actions distinct");
    }
}
