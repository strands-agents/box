//! Open MCP objects preserve declared policy fields without refusing their additional arguments.

use std::path::PathBuf;

use policy::{
    Decision, DenyReason, GovernedBox, Policy, PolicyEngine, Principal, Request, SchemaStage,
    generate_mcp_schema,
};
use serde_json::{Value, json};

#[test]
fn closed_object_constraints_on_schema_wrappers_are_refused() {
    let fields = json!({"type": "object",
        "properties": {"name": {"type": "string"}}, "required": ["name"]});
    for wrapper in [
        json!({"anyOf": [fields.clone(), {"type": "string"}]}),
        json!({"oneOf": [fields.clone(), {"type": "string"}]}),
        json!({"$ref": "#/$defs/Fields"}),
    ] {
        let mut input = wrapper;
        input["properties"] = json!({"name": {"type": "string"}});
        input["additionalProperties"] = json!(false);
        let tools = json!({"result": {"tools": [{
            "name": "ticket",
            "inputSchema": {"type": "object",
                "$defs": {"Fields": fields},
                "properties": {"input": input}}
        }]}});
        let error = generate_mcp_schema("desk", &tools.to_string())
            .expect_err("the generator cannot preserve a wrapper's closed-object constraint");
        assert!(
            error.to_string().contains("additionalProperties"),
            "{error}"
        );
    }
}

fn engine(input: Value, rules: &str) -> (tempfile::TempDir, PolicyEngine) {
    let directory = tempfile::tempdir().expect("history directory");
    let authority = PolicyEngine::open_staged(
        &policy::Operator::unanchored(),
        vec![Policy {
            origin: PathBuf::from("policy.dw"),
            text: format!(
                r#"permit(principal, action == Box::Action::"mcp:call", resource)
                   when {{ context.input.server == "desk" }}; {rules}"#
            ),
        }],
        &directory.path().join("history.redb"),
    )
    .expect("policy opens");
    let tools = json!({"result": {"tools": [{"name": "ticket", "inputSchema": input}]}});
    let generated = generate_mcp_schema("desk", &tools.to_string()).expect("schema generates");
    assert_eq!(
        authority
            .stage_mcp_schema("desk", generated)
            .expect("schema stages"),
        SchemaStage::Accepted {
            authority_ready: true
        }
    );
    (directory, authority)
}

fn call(authority: &PolicyEngine, arguments: Value) -> Decision {
    let governed = GovernedBox::assigned("test-box");
    let principal = Principal::agent();
    let (coarse, _) = authority.decide(
        &governed,
        &principal,
        &Request::McpCall {
            server: "desk",
            method: "tools/call",
            tool: Some("ticket"),
            prompt: None,
            uri: None,
            arguments: None,
        },
    );
    assert!(coarse.is_allow(), "{coarse:?}");
    let (decision, pending) =
        authority.refine_tool_call(&governed, &principal, "desk", "ticket", &arguments);
    if let Some(pending) = pending {
        authority
            .record_tool_reply(pending, &json!({"result": {"content": []}}))
            .expect("tool response records");
    }
    decision
}

#[test]
fn free_form_objects_and_permitted_extra_fields_pass_the_tool_gate() {
    for input in [
        json!({"type": "object", "additionalProperties": {}}),
        json!({"type": "object", "additionalProperties": {"type": "string"}}),
        json!({"type": "object", "additionalProperties": true}),
        json!({"type": "object"}),
        json!({"type": "object", "properties": {"t": {"type": "string"}}}),
        json!({"type": "object", "properties": {"t": {"type": "string"}},
               "additionalProperties": {}}),
    ] {
        let (_directory, authority) = engine(
            json!({"type": "object", "properties": {
                "action": {"type": "string", "enum": ["get-ticket"]}, "input": input
            }, "required": ["action"], "additionalProperties": false}),
            "",
        );
        for arguments in [
            json!({"action": "get-ticket"}),
            json!({"action": "get-ticket", "input": {}}),
            json!({"action": "get-ticket", "input": {"t": "x", "extra": "y"}}),
        ] {
            let decision = call(&authority, arguments.clone());
            assert!(decision.is_allow(), "{input}: {arguments}: {decision:?}");
        }
    }
    let (_directory, authority) = engine(
        json!({"type": "object", "properties": {
            "input": {"type": "object", "additionalProperties": {}}
        }}),
        "",
    );
    assert!(
        call(
            &authority,
            json!({"input": {"ticketId": "T1", "maxWorklogs": 20, "nested": [null, true, 1.5]}})
        )
        .is_allow()
    );
}

#[test]
fn declared_fields_and_object_presence_still_enforce_forbids() {
    let (_directory, authority) = engine(
        json!({"type": "object", "properties": {
            "action": {"type": "string"},
            "input": {"type": "object", "properties": {"path": {"type": "string"}},
                      "additionalProperties": {}}
        }, "required": ["action"]}),
        r#"forbid(principal, action == desk::Action::"ticket", resource)
           when { context.input.action == "delete"
               || (context.input has input && context.input.input has path
                   && context.input.input.path like "/etc/*") };"#,
    );
    for arguments in [
        json!({"action": "delete", "input": {"ticketId": "T1", "maxWorklogs": 20}}),
        json!({"action": "get", "input": {"path": "/etc/passwd", "extra": true}}),
    ] {
        assert!(matches!(
            call(&authority, arguments),
            Decision::Deny {
                reason: DenyReason::Forbidden,
                ..
            }
        ));
    }
    assert!(
        call(
            &authority,
            json!({"action": "get", "input": {"path": "/work", "extra": true}})
        )
        .is_allow()
    );

    let (_directory, authority) = engine(
        json!({"type": "object", "properties": {
            "input": {"type": "object", "additionalProperties": {}}
        }}),
        r#"forbid(principal, action == desk::Action::"ticket", resource)
           when { context.input has input };"#,
    );
    assert!(call(&authority, json!({})).is_allow());
    assert!(matches!(
        call(&authority, json!({"input": {"anything": 20}})),
        Decision::Deny {
            reason: DenyReason::Forbidden,
            ..
        }
    ));
}

#[test]
fn an_undeclared_field_is_not_checked_as_an_alias_of_a_declared_field() {
    let (_directory, authority) = engine(
        json!({"type": "object", "properties": {"path": {"type": "string"}}}),
        r#"forbid(principal, action == desk::Action::"ticket", resource)
           when { context.input has path && context.input.path like "/etc/*" };"#,
    );
    assert!(
        call(
            &authority,
            json!({"path": "/work", "file_path": "/etc/passwd"})
        )
        .is_allow()
    );
    assert!(matches!(
        call(
            &authority,
            json!({"path": "/etc/passwd", "file_path": "/work"})
        ),
        Decision::Deny {
            reason: DenyReason::Forbidden,
            ..
        }
    ));
}

#[test]
fn closed_objects_and_invalid_declared_fields_remain_refused() {
    let (_directory, authority) = engine(
        json!({"type": "object", "properties": {
            "open": {"type": "object", "properties": {"name": {"type": "string"}},
                     "required": ["name"], "additionalProperties": {}},
            "closed": {"type": "object", "properties": {"name": {"type": "string"}},
                       "additionalProperties": false},
            "choices": {"type": "array", "items": {"anyOf": [
                {"type": "object", "properties": {"name": {"type": "string"}},
                 "required": ["name"], "additionalProperties": false},
                {"type": "string"}
            ]}}
        }, "additionalProperties": false}),
        "",
    );
    assert!(
        call(
            &authority,
            json!({"open": {"name": "x", "extra": 3}, "closed": {"name": "x"},
                   "choices": [{"name": "x"}, "x"]})
        )
        .is_allow()
    );
    for arguments in [
        json!({"extra": 3}),
        json!({"closed": {"extra": 3}}),
        json!({"open": {"extra": 3}}),
        json!({"open": {"name": 3}}),
        json!({"open": "not an object"}),
        json!({"choices": [{"name": "x", "extra": 3}]}),
    ] {
        let decision = call(&authority, arguments.clone());
        assert!(
            matches!(
                decision,
                Decision::Deny {
                    reason: DenyReason::InternalFault,
                    ..
                }
            ),
            "{arguments}: {decision:?}"
        );
    }
}

#[test]
fn open_records_inside_arrays_unions_and_references_preserve_their_fields() {
    let (_directory, authority) = engine(
        json!({"type": "object",
        "$defs": {"Filter": {"type": "object", "properties": {"path": {"type": "string"}},
                             "required": ["path"], "additionalProperties": {}}},
        "properties": {
            "items": {"type": "array", "items": {"$ref": "#/$defs/Filter"}},
            "choice": {"anyOf": [
                {"$ref": "#/$defs/Filter"},
                {"type": "string"}
            ]}
        }}),
        r#"forbid(principal, action == desk::Action::"ticket", resource)
           when { context.input has choice && context.input.choice has typeChoice0
                  && context.input.choice.typeChoice0.path == "/etc/passwd" };"#,
    );
    assert!(
        call(
            &authority,
            json!({
                "items": [{"path": "/work", "extra": 3}],
                "choice": {"path": "/work", "extra": 3},
                "topExtra": true
            })
        )
        .is_allow()
    );
    assert!(matches!(
        call(
            &authority,
            json!({"choice": {"path": "/etc/passwd", "extra": 3}})
        ),
        Decision::Deny {
            reason: DenyReason::Forbidden,
            ..
        }
    ));
}

#[test]
fn openness_metadata_preserves_real_argument_names_and_wrapped_schemas() {
    let fields = json!({"properties": {
        "boxOpenRecord": {"type": "string"},
        "boxOpenRecord_": {"type": "integer"},
        "additionalProperties": {"type": "object", "properties": {
            "label-value": {"type": "string"}
        }, "additionalProperties": {}}
    }, "required": ["boxOpenRecord", "boxOpenRecord_"]});
    for schema in [fields.clone(), json!({"json": fields})] {
        let (_directory, authority) = engine(
            schema,
            r#"forbid(principal, action == desk::Action::"ticket", resource)
               when { context.input.boxOpenRecord == "deny" || context.input.boxOpenRecord_ == 4 };"#,
        );
        let mut arguments = json!({
            "boxOpenRecord": "allow", "boxOpenRecord_": 3,
            "additionalProperties": {"label-value": "x", "extra": 3}, "extra": true
        });
        assert!(call(&authority, arguments.clone()).is_allow());
        arguments["boxOpenRecord"] = json!("deny");
        assert!(matches!(
            call(&authority, arguments.clone()),
            Decision::Deny {
                reason: DenyReason::Forbidden,
                ..
            }
        ));
        arguments["boxOpenRecord"] = json!("allow");
        arguments["boxOpenRecord_"] = json!(4);
        assert!(matches!(
            call(&authority, arguments),
            Decision::Deny {
                reason: DenyReason::Forbidden,
                ..
            }
        ));
    }
}

#[test]
fn tool_history_keeps_only_declared_fields_of_open_objects() {
    use dogwood_local_engine::{DurableLog, Record};

    let (directory, authority) = engine(
        json!({"type": "object", "properties": {
            "input": {"type": "object", "properties": {"ticketId": {"type": "string"}},
                      "additionalProperties": {}}
        }}),
        "",
    );
    assert!(
        call(
            &authority,
            json!({"input": {"ticketId": "T1", "secretExtra": "hidden"}})
        )
        .is_allow()
    );
    drop(authority);
    let log = DurableLog::open(directory.path().join("history.redb")).expect("history opens");
    let mut inputs = Vec::new();
    log.scan_from(0, |_, bytes| {
        if let Record::Event(event) = Record::decode(bytes).expect("record decodes")
            && event.action() == "ticket"
        {
            inputs.push((
                event.kind().to_string(),
                format!("{:?}", event.field_path(&["input".to_string()])),
            ));
        }
    })
    .expect("history scans");
    assert_eq!(inputs.len(), 2, "{inputs:?}");
    assert_eq!(inputs[0].0, "request");
    assert_eq!(inputs[1].0, "response");
    for (_, input) in inputs {
        assert!(
            input.contains("ticketId") && input.contains("T1"),
            "{input}"
        );
        assert!(
            !input.contains("secretExtra") && !input.contains("hidden"),
            "{input}"
        );
    }
}
