//! Open MCP objects preserve declared policy fields without refusing their additional arguments.

use std::path::PathBuf;

use policy::{
    Decision, DenyReason, GovernedBox, Policy, PolicyEngine, Principal, Request, SchemaStage,
    generate_mcp_schema, generate_mcp_schema_with_omissions,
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
                    reason: DenyReason::InvalidArguments,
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

#[test]
fn open_union_members_do_not_match_only_by_dropping_every_field() {
    use dogwood_local_engine::{DurableLog, Record};

    for keyword in ["anyOf", "oneOf"] {
        let alternatives = json!({keyword: [
            {"$ref": "#/$defs/Read"},
            {"type": "object", "properties": {"write": {"type": "string"}},
             "required": ["write"]}
        ]});
        let (directory, authority) = engine(
            json!({"type": "object",
            "$defs": {"Read": {"type": "object",
                "properties": {"read": {"type": "string"}}}},
            "properties": {
                "op": alternatives,
                "ops": {"type": "array", "items": alternatives}
            }}),
            r#"forbid(principal, action == desk::Action::"ticket", resource)
               when { context.input has op && context.input.op has typeChoice0 };"#,
        );
        for arguments in [
            json!({"op": {"write": "x"}}),
            json!({"op": {"write": "x", "noise": true}}),
        ] {
            let decision = call(&authority, arguments.clone());
            assert!(decision.is_allow(), "{keyword}: {arguments}: {decision:?}");
        }
        for arguments in [
            json!({"op": {"read": "x"}}),
            json!({"op": {"read": "x", "write": "x"}}),
            json!({"op": {}}),
        ] {
            let decision = call(&authority, arguments.clone());
            assert!(
                matches!(
                    decision,
                    Decision::Deny {
                        reason: DenyReason::Forbidden,
                        ..
                    }
                ),
                "{keyword}: {arguments}: {decision:?}"
            );
        }
        for arguments in [
            json!({"op": {"noise": true}}),
            json!({"op": {"write": 42}}),
            json!({"ops": [{"noise": true}]}),
        ] {
            let decision = call(&authority, arguments.clone());
            assert!(
                matches!(
                    decision,
                    Decision::Deny {
                        reason: DenyReason::InvalidArguments,
                        ..
                    }
                ),
                "{keyword}: {arguments}: {decision:?}"
            );
        }
        drop(authority);
        let log = DurableLog::open(directory.path().join("history.redb")).expect("history opens");
        let mut writes = Vec::new();
        log.scan_from(0, |_, bytes| {
            if let Record::Event(event) = Record::decode(bytes).expect("record decodes")
                && event.action() == "ticket"
            {
                writes.push(format!("{:?}", event.field_path(&["input".to_string()])));
            }
        })
        .expect("history scans");
        assert!(writes.len() >= 4, "{writes:?}");
        for input in &writes[..4] {
            assert!(
                input.contains("typeChoice1") && input.contains("write"),
                "{input}"
            );
            assert!(
                !input.contains("typeChoice0") && !input.contains("noise"),
                "{input}"
            );
        }
        assert!(
            writes.iter().any(|input| input.contains("read")
                && input.contains("write")
                && input.contains("typeChoice0")
                && input.contains("typeChoice1")),
            "both populated alternatives remain in history: {writes:?}"
        );
    }
}

#[test]
fn array_union_members_do_not_match_by_dropping_their_elements_fields() {
    for keyword in ["anyOf", "oneOf"] {
        for depth in [1, 2] {
            let array_schema = |mut item| {
                for _ in 0..depth {
                    item = json!({"type": "array", "items": item});
                }
                item
            };
            let array_value = |mut item| {
                for _ in 0..depth {
                    item = json!([item]);
                }
                item
            };
            let (_directory, authority) = engine(
                json!({"type": "object", "properties": {"op": {keyword: [
                    array_schema(json!({"type": "object",
                        "properties": {"read": {"type": "string"}}})),
                    array_schema(json!({"type": "object",
                        "properties": {"write": {"type": "string"}}, "required": ["write"]}))
                ]}}, "required": ["op"]}),
                r#"forbid(principal, action == desk::Action::"ticket", resource)
                   when { context.input.op has typeChoice0
                       || !(context.input.op has typeChoice1) };"#,
            );
            let decision = call(
                &authority,
                json!({"op": array_value(json!({"write": "x", "noise": true}))}),
            );
            assert!(
                decision.is_allow(),
                "{keyword}, depth {depth}: {decision:?}"
            );
            for item in [json!({"noise": true}), json!({"write": 42})] {
                let decision = call(&authority, json!({"op": array_value(item)}));
                assert!(
                    matches!(
                        decision,
                        Decision::Deny {
                            reason: DenyReason::InvalidArguments,
                            ..
                        }
                    ),
                    "{keyword}, depth {depth}: {decision:?}"
                );
            }
            for value in [json!([]), array_value(json!({}))] {
                let decision = call(&authority, json!({"op": value}));
                assert!(
                    matches!(
                        decision,
                        Decision::Deny {
                            reason: DenyReason::Forbidden,
                            ..
                        }
                    ),
                    "{keyword}, depth {depth}: {decision:?}"
                );
            }
        }
    }
}

#[test]
fn open_union_members_keep_empty_free_form_and_nested_objects() {
    use dogwood_local_engine::{DurableLog, Record};

    let (directory, authority) = engine(
        json!({"type": "object", "properties": {"op": {"anyOf": [
            {"type": "object", "properties": {"read": {"type": "string"}}},
            {"type": "object", "additionalProperties": {}},
            {"type": "object", "properties": {"filter": {
                "type": "object", "properties": {"path": {"type": "string"}}
            }}, "required": ["filter"]}
        ]}}, "required": ["op"]}),
        r#"forbid(principal, action == desk::Action::"ticket", resource)
           when { !(context.input.op has typeChoice1)
               || (context.input.op has typeChoice0 && context.input.op has typeChoice2) };"#,
    );
    for arguments in [
        json!({"op": {}}),
        json!({"op": {"noise": true}}),
        json!({"op": {"read": "x", "noise": true}}),
        json!({"op": {"filter": {"noise": true}}}),
    ] {
        let decision = call(&authority, arguments.clone());
        assert!(decision.is_allow(), "{arguments}: {decision:?}");
    }
    drop(authority);
    let log = DurableLog::open(directory.path().join("history.redb")).expect("history opens");
    let mut inputs = Vec::new();
    log.scan_from(0, |_, bytes| {
        if let Record::Event(event) = Record::decode(bytes).expect("record decodes")
            && event.action() == "ticket"
            && event.kind() == "request"
        {
            inputs.push(format!("{:?}", event.field_path(&["input".to_string()])));
        }
    })
    .expect("history scans");
    assert_eq!(inputs.len(), 4, "{inputs:?}");
    for (input, expected) in inputs.iter().zip([
        [true, true, false],
        [false, true, false],
        [true, true, false],
        [false, true, true],
    ]) {
        for (index, present) in expected.into_iter().enumerate() {
            assert_eq!(
                input.contains(&format!("typeChoice{index}")),
                present,
                "{input}"
            );
        }
        assert!(!input.contains("noise"), "{input}");
    }
    assert!(inputs[3].contains("filter"), "{inputs:?}");
}

#[test]
fn constraint_only_root_unions_preserve_declared_policy_fields() {
    for keyword in ["anyOf", "oneOf"] {
        for alternatives in [
            json!([{"required": ["a"]}, {"required": ["b"]}]),
            json!([{"not": {"required": ["b"]}}, {"required": ["b"]}]),
            json!([
                {"minProperties": 1, "title": "one or more"},
                {"maxProperties": 0, "description": "empty", "$comment": "metadata"}
            ]),
        ] {
            let input = json!({"type": "object",
                "properties": {"a": {"type": "string"}, "b": {"type": "string"}},
                keyword: alternatives});
            let (_directory, authority) = engine(
                input,
                r#"forbid(principal, action == desk::Action::"ticket", resource)
                   when { (context.input has a && context.input.a == "bad")
                       || (context.input has b && context.input.b == "bad") };"#,
            );
            for arguments in [json!({"a": "x"}), json!({"b": "x"}), json!({})] {
                let decision = call(&authority, arguments.clone());
                assert!(decision.is_allow(), "{keyword}, {arguments}: {decision:?}");
            }
            for arguments in [json!({"a": "bad"}), json!({"b": "bad"})] {
                let decision = call(&authority, arguments.clone());
                assert!(
                    matches!(
                        decision,
                        Decision::Deny {
                            reason: DenyReason::Forbidden,
                            ..
                        }
                    ),
                    "{keyword}, {arguments}: {decision:?}"
                );
            }
            let decision = call(&authority, json!({"a": 42}));
            assert!(
                matches!(
                    decision,
                    Decision::Deny {
                        reason: DenyReason::InvalidArguments,
                        ..
                    }
                ),
                "{keyword}: {decision:?}"
            );
        }
    }
}

#[test]
fn root_union_discriminators_preserve_declared_property_paths() {
    for keyword in ["anyOf", "oneOf"] {
        for restriction in ["const", "enum"] {
            let value = |name: &str| {
                if restriction == "enum" {
                    json!([name])
                } else {
                    json!(name)
                }
            };
            let input = json!({"type": "object", "properties": {
                "kind": {"type": "string", "enum": ["file", "url"]},
                "path": {"type": "string"}, "url": {"type": "string"},
                "nested": {"type": "object", "properties": {"kind": {"type": "string"}},
                    "required": ["kind"]}
            }, "required": ["kind", "nested"], keyword: [
                {"type": "object", "properties": {
                    "kind": {"type": "string", restriction: value("file")},
                    "nested": {"properties": {"kind": {restriction: value("file")}}}
                }, "required": ["path"],
                    "not": {"properties": {"nested": {"properties": {"kind": {"const": "bad"}}}}}},
                {"properties": {
                    "kind": {restriction: value("url")},
                    "nested": {"properties": {"kind": {restriction: value("url")}}}
                }, "required": ["url"]}
            ]});
            let (_directory, authority) = engine(
                input,
                r#"forbid(principal, action == desk::Action::"ticket", resource)
                   when { context.input.nested.kind == "bad"
                       || (context.input.kind == "file"
                           && context.input has path && context.input.path == "bad")
                       || (context.input.kind == "url"
                           && context.input has url && context.input.url == "bad") };"#,
            );
            for arguments in [
                json!({"kind": "file", "nested": {"kind": "file"}, "path": "ok"}),
                json!({"kind": "url", "nested": {"kind": "url"}, "url": "ok"}),
            ] {
                let decision = call(&authority, arguments.clone());
                assert!(
                    decision.is_allow(),
                    "{keyword}, {restriction}, {arguments}: {decision:?}"
                );
            }
            for arguments in [
                json!({"kind": "file", "nested": {"kind": "file"}, "path": "bad"}),
                json!({"kind": "url", "nested": {"kind": "url"}, "url": "bad"}),
                json!({"kind": "file", "nested": {"kind": "bad"}}),
            ] {
                let decision = call(&authority, arguments.clone());
                assert!(
                    matches!(
                        decision,
                        Decision::Deny {
                            reason: DenyReason::Forbidden,
                            ..
                        }
                    ),
                    "{keyword}, {restriction}, {arguments}: {decision:?}"
                );
            }
            let decision = call(&authority, json!({"kind": "file", "nested": {"kind": 42}}));
            assert!(
                matches!(
                    decision,
                    Decision::Deny {
                        reason: DenyReason::InvalidArguments,
                        ..
                    }
                ),
                "{keyword}, {restriction}: {decision:?}"
            );
        }
    }
}

#[test]
fn root_union_constraints_do_not_trust_hidden_nested_properties() {
    for declared in [
        json!({"properties": {"kind": {"type": "string"}}}),
        json!({"type": "string", "properties": {"kind": {"type": "string"}}}),
        json!({"type": "object", "$ref": "https://example.invalid/schema",
            "properties": {"kind": {"type": "string"}}}),
        json!({"$ref": "#/$defs/Other", "properties": {"kind": {"type": "string"}}}),
        json!({"anyOf": [{"type": "string"}, {"type": "boolean"}],
            "properties": {"kind": {"type": "string"}}}),
    ] {
        let input = json!({"type": "object", "properties": {"nested": declared},
            "oneOf": [{"properties": {"nested": {"properties": {"kind": {"const": "file"}}}}}]});
        let tools = json!({"result": {"tools": [{"name": "ticket", "inputSchema": input}]}});
        let error = generate_mcp_schema("desk", &tools.to_string())
            .expect_err("raw sibling properties do not establish policy-visible fields");
        assert!(
            error.to_string().contains("root anyOf or oneOf"),
            "{input}: {error}"
        );
    }
}

#[test]
fn root_union_constraints_cannot_hide_fields_or_erase_root_properties() {
    for keyword in ["anyOf", "oneOf"] {
        let root = json!({"type": "object",
            "properties": {"a": {"type": "string"}, "b": {"type": "string"},
                "nested": {"type": "object", "properties": {"a": {"type": "string"}}}},
            keyword: [{"required": ["a"]}, {"required": ["b"]}]});
        for (field, value) in [
            ("$ref", json!("https://example.invalid/schema")),
            ("$ref", json!("#/properties/other")),
            ("$ref", json!("#/$defs/Other")),
            ("properties", json!({})),
            ("properties", Value::Null),
            (keyword, json!([])),
            (keyword, json!({})),
            (keyword, json!([true])),
            (
                keyword,
                json!([{"not": {"properties": {"hidden": {"type": "string"}}}}]),
            ),
            (keyword, json!([{"not": {"$ref": "#/$defs/Other"}}])),
            (keyword, json!([{"anyOf": [{"required": ["a"]}]}])),
            (keyword, json!([{"oneOf": [{"required": ["a"]}]}])),
            (keyword, json!([{"allOf": [{"required": ["a"]}]}])),
            (keyword, json!([{"properties": true}])),
            (
                keyword,
                json!([{"properties": {"a": {"$ref": "#/$defs/Other"}}}]),
            ),
            (
                keyword,
                json!([{"properties": {"nested": {"properties": {"b": {"const": "x"}}}}}]),
            ),
            (
                keyword,
                json!([{"not": {"properties": {"nested": {"properties": {"b": {"const": "x"}}}}}}]),
            ),
            (
                keyword,
                json!([{"properties": {"a": {"properties": {"hidden": {"const": "x"}}}}}]),
            ),
            (
                "oneOf",
                json!([{"type": "object", "properties": {"hidden": {"type": "string"}}}]),
            ),
        ] {
            let mut input = root.clone();
            input[field] = value;
            let tools = json!({"result": {"tools": [
                {"name": "ticket", "inputSchema": input},
                {"name": "ordinary", "inputSchema": {"type": "object",
                    "properties": {"path": {"type": "string"}}}}
            ]}});
            let error = generate_mcp_schema("desk", &tools.to_string())
                .expect_err("the exception must preserve root fields without hiding alternatives");
            assert!(
                error.to_string().contains("root anyOf or oneOf"),
                "{input}: {error}"
            );
            let (schema, omitted) = generate_mcp_schema_with_omissions("desk", &tools.to_string())
                .expect("the ordinary tool still generates");
            assert_eq!(omitted.len(), 1, "{input}: {omitted:?}");
            assert_eq!(omitted[0].tool, "ticket");
            assert!(schema.contains(r#"action "ordinary""#), "{schema}");
            assert!(!schema.contains(r#"action "ticket""#), "{schema}");
        }
    }
}

#[test]
fn unsupported_root_unions_are_omitted_instead_of_erasing_their_arguments() {
    for keyword in ["anyOf", "oneOf"] {
        let union = json!({keyword: [
            {"type": "object", "properties": {"read": {"type": "string"}},
             "required": ["read"]},
            {"type": "object", "properties": {"write": {"type": "string"}},
             "required": ["write"]}
        ]});
        for shape in 0..6 {
            let mut root = union.clone();
            if shape >= 1 {
                root["type"] = json!("object");
            }
            if shape >= 2 {
                root["properties"] = json!({"label": {"type": "string"}});
            }
            if shape == 3 {
                root["additionalProperties"] = json!(false);
            }
            if shape == 4 {
                root["$ref"] = json!("https://example.invalid/schema");
            }
            if shape == 5 {
                root["$ref"] = json!("#/properties/other");
            }
            let mut root_with_json = root.clone();
            root_with_json["json"] = json!({});
            for input in [
                root.clone(),
                json!({"json": root}),
                json!({"json": root_with_json}),
            ] {
                let tools = json!({"result": {"tools": [
                    {"name": "ticket", "inputSchema": input},
                    {"name": "ordinary", "inputSchema": {"type": "object",
                        "properties": {"path": {"type": "string"}}}}
                ]}});
                let error = generate_mcp_schema("desk", &tools.to_string())
                    .expect_err("root alternatives cannot become an empty record");
                assert!(error.to_string().contains("root anyOf or oneOf"), "{error}");
                let (schema, omitted) =
                    generate_mcp_schema_with_omissions("desk", &tools.to_string())
                        .expect("the ordinary tool still generates");
                assert_eq!(omitted.len(), 1, "{omitted:?}");
                assert_eq!(omitted[0].tool, "ticket");
                assert!(schema.contains(r#"action "ordinary""#), "{schema}");
                assert!(!schema.contains(r#"action "ticket""#), "{schema}");
            }
        }
    }
}
