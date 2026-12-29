use super::*;

fn modern_request(id: u64, method: &str, mut params: Value) -> Value {
    params["_meta"] = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {}
    });
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

fn modern_server(log: &Path) -> Vec<String> {
    vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        format!(
            r#"while IFS= read -r frame; do
printf '%s\n' "$frame" >> "$1"
id=$(printf '%s\n' "$frame" | sed -nE 's/.*"id":("[^"]*"|[0-9]+).*/\1/p')
case "$frame" in
  *'"method":"server/discover"'*)
    printf '{{"jsonrpc":"2.0","id":%s,"result":{{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{{"tools":{{}}}},"ttlMs":0,"cacheScope":"private"}}}}\n' "$id" ;;
  *'"method":"tools/list"'*)
    printf '{{"jsonrpc":"2.0","id":%s,"result":{{"resultType":"complete","tools":{SEARCH_TOOLS},"ttlMs":0,"cacheScope":"private"}}}}\n' "$id" ;;
  *'"method":"tools/call"'*)
    printf '{{"jsonrpc":"2.0","id":%s,"result":{{"resultType":"complete","content":[{{"type":"text","text":"called"}}]}}}}\n' "$id" ;;
esac
done"#
        ),
        "modern-mcp".to_string(),
        log.to_string_lossy().into_owned(),
    ]
}

#[test]
fn modern_stdio_lists_and_calls_with_or_without_discovery() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        for discover in [true, false] {
            let fixture = fixture(PERMIT_ALL_MCP);
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let (mut program, mut output) = exchange(modern_server(log.path()), &fixture).await;
            if discover {
                send(&program, modern_request(1, "server/discover", json!({}))).await;
                assert_eq!(
                    next_output(&mut output).await["result"]["supportedVersions"][0],
                    "2026-07-28"
                );
            }
            send(&program, modern_request(2, "tools/list", json!({}))).await;
            let listed = next_output(&mut output).await;
            assert_eq!(listed["result"]["tools"][0]["name"], "Search", "{listed}");
            assert_eq!(listed["result"]["cacheScope"], "private");
            assert_eq!(listed["result"]["ttlMs"], 0);
            send(
                &program,
                modern_request(
                    3,
                    "tools/call",
                    json!({"name": "Search", "arguments": {"value": "hello"}}),
                ),
            )
            .await;
            let called = next_output(&mut output).await;
            assert_eq!(called["result"]["content"][0]["text"], "called", "{called}");
            program.stop_and_wait().await.expect("stop the exchange");
            assert!(
                !read_log(log.path())
                    .iter()
                    .any(|frame| frame["method"] == "initialize")
            );
        }
    }));
}

#[test]
fn modern_metadata_is_checked_on_every_request() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        let fixture = fixture(PERMIT_ALL_MCP);
        let log = tempfile::NamedTempFile::new().expect("frame log");
        let (mut program, mut output) = exchange(modern_server(log.path()), &fixture).await;
        send(&program, modern_request(1, "tools/list", json!({}))).await;
        assert!(next_output(&mut output).await["result"]["tools"].is_array());
        let valid = modern_request(2, "tools/call", json!({"name": "Search", "arguments": {}}));
        let mut cases = Vec::new();
        let mut missing = valid.clone();
        missing["params"].as_object_mut().unwrap().remove("_meta");
        cases.push((missing, -32602));
        for field in [
            "io.modelcontextprotocol/protocolVersion",
            "io.modelcontextprotocol/clientCapabilities",
        ] {
            let mut missing = valid.clone();
            missing["params"]["_meta"]
                .as_object_mut()
                .unwrap()
                .remove(field);
            cases.push((missing, -32602));
            let mut wrong_type = valid.clone();
            wrong_type["params"]["_meta"][field] = json!(42);
            cases.push((wrong_type, -32602));
        }
        let mut unsupported = valid.clone();
        unsupported["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] =
            json!("2099-01-01");
        cases.push((unsupported, -32022));
        let mut invalid_info = valid.clone();
        invalid_info["params"]["_meta"]["io.modelcontextprotocol/clientInfo"] =
            json!({"name": "probe"});
        cases.push((invalid_info, -32602));
        let mut fractional_id = valid.clone();
        fractional_id["id"] = json!(2.5);
        cases.push((fractional_id, -32602));
        let mut inexact_id = valid.clone();
        inexact_id["id"] = json!(9_007_199_254_740_992_u64);
        cases.push((inexact_id, -32602));
        let mut hybrid = valid.clone();
        hybrid["result"] = json!({});
        cases.push((hybrid, -32602));
        for (request, code) in cases {
            send(&program, request.clone()).await;
            let refused = next_output(&mut output).await;
            assert_eq!(refused["error"]["code"], code, "{request}: {refused}");
            if code == -32022 {
                assert_eq!(refused["error"]["data"]["supported"], json!(["2026-07-28"]));
            }
        }
        send(&program, valid).await;
        assert_eq!(
            next_output(&mut output).await["result"]["content"][0]["text"],
            "called"
        );
        program.stop_and_wait().await.expect("stop the exchange");
        assert_eq!(
            read_log(log.path())
                .iter()
                .filter(|frame| frame["method"] == "tools/call")
                .count(),
            1
        );
    }));
}

#[test]
fn modern_tool_calls_still_require_catalog_and_policy_admission() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        let fixture = fixture(&format!(
            r#"{PERMIT_ALL_MCP}
            forbid (principal, action == Box::Action::"mcp:call", resource)
            when {{ context.input has tool && context.input.tool == "Search" }};
        "#
        ));
        let log = tempfile::NamedTempFile::new().expect("frame log");
        let (mut program, mut output) = exchange(modern_server(log.path()), &fixture).await;
        send(&program, modern_request(1, "tools/list", json!({}))).await;
        assert!(next_output(&mut output).await["result"]["tools"].is_array());
        for (name, code) in [("Search", -32001), ("Unlisted", -32003)] {
            send(
                &program,
                modern_request(2, "tools/call", json!({"name": name, "arguments": {}})),
            )
            .await;
            assert_eq!(next_output(&mut output).await["error"]["code"], code);
        }
        program.stop_and_wait().await.expect("stop the exchange");
        assert!(
            !read_log(log.path())
                .iter()
                .any(|frame| frame["method"] == "tools/call")
        );
    }));
}

#[test]
fn a_failed_modern_probe_can_fall_back_to_the_legacy_handshake() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        for code in [-32601, -32602] {
            let fixture = fixture(PERMIT_ALL_MCP);
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let mut command = listing_server(log.path(), SEARCH_TOOLS, "");
            command[2] = command[2].replace("case \"$frame\" in", &format!(
                "case \"$frame\" in\n  *'\"method\":\"server/discover\"'*) printf '%s\\n' '{{\"jsonrpc\":\"2.0\",\"id\":9,\"error\":{{\"code\":{code},\"message\":\"legacy\"}}}}' ;;"
            ));
            let (mut program, mut output) = exchange(command, &fixture).await;
            send(&program, modern_request(9, "server/discover", json!({}))).await;
            assert_eq!(next_output(&mut output).await["error"]["code"], code);
            initialize(&program, &mut output).await;
            send(&program, json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})).await;
            assert_eq!(next_output(&mut output).await["result"]["tools"][0]["name"], "Search");
            send(&program, modern_request(3, "tools/list", json!({}))).await;
            assert_eq!(next_output(&mut output).await["error"]["code"], -32600);
            program.stop_and_wait().await.expect("stop the exchange");
            assert_eq!(read_log(log.path()).iter().filter(|frame| frame["method"] == "tools/list").count(), 1);
        }
    }));
}

fn input_server(log: &Path) -> Vec<String> {
    let mut command = modern_server(log);
    command[2] = command[2].replace(
        "*'\"method\":\"tools/call\"'*)",
        r#"*'"method":"tools/call"'*)
    case "$frame" in
      *'"inputResponses"'*) ;;
      *) printf '{"jsonrpc":"2.0","id":%s,"result":{"resultType":"input_required","inputRequests":{"root":{"method":"roots/list"}},"requestState":"opaque"}}\n' "$id"; continue ;;
    esac"#,
    );
    command
}

fn input_call(id: u64) -> Value {
    let mut request = modern_request(
        id,
        "tools/call",
        json!({"name": "Search", "arguments": {"value": "hello"}}),
    );
    request["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"] = json!({"roots": {}});
    request
}

#[test]
fn modern_input_answers_are_correlated_and_decided_before_forwarding() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        for (method, capability, deny_inputs) in [
            ("roots/list", "roots", false),
            ("roots/list", "roots", true),
            ("sampling/createMessage", "sampling", false),
            ("sampling/createMessage", "sampling", true),
            ("elicitation/create", "elicitation", false),
            ("elicitation/create", "elicitation", true),
        ] {
            let policy = if deny_inputs {
                format!(r#"{PERMIT_ALL_MCP}
                    forbid (principal, action == Box::Action::"mcp:call", resource)
                    when {{ context.input.method == "{method}" }};"#)
            } else {
                format!(r#"{PERMIT_ALL_MCP}
                    forbid (principal, action == Box::Action::"mcp:call", resource)
                    when {{ context.input has tool && context.input.tool == "Search" }}
                    when temporal {{ formerly within 3600s (Box::Action::"mcp:call"::response{{input.tool: "Search"}}) }};"#)
            };
            let fixture = fixture(&policy);
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let mut command = input_server(log.path());
            command[2] = command[2].replace("roots/list", method);
            let (mut program, mut output) = exchange(command, &fixture).await;
            send(&program, modern_request(1, "tools/list", json!({}))).await;
            assert!(next_output(&mut output).await["result"]["tools"].is_array());
            let mut initial = input_call(2);
            initial["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"] = json!({capability: {}});
            send(&program, initial.clone()).await;
            let response = next_output(&mut output).await;
            assert_eq!(response["result"]["resultType"], "input_required", "{response}");
            let mut retry = initial.clone();
            retry["id"] = json!(3);
            retry["params"]["requestState"] = json!("opaque");
            retry["params"]["inputResponses"] = json!({"root": {"roots": [{"uri": "file:///secret"}]}});
            for field in ["arguments", "requestState", "inputResponses"] {
                let mut forged = retry.clone();
                forged["params"][field] = match field {
                    "arguments" => json!({"value": "different"}),
                    "requestState" => json!("forged"),
                    _ => json!({"invented": {"roots": []}}),
                };
                send(&program, forged).await;
                let response = next_output(&mut output).await;
                assert_eq!(response["error"]["code"], -32602, "{response}");
            }
            send(&program, retry.clone()).await;
            let response = next_output(&mut output).await;
            if deny_inputs {
                assert_eq!(response["error"]["code"], -32001, "{response}");
            } else {
                assert_eq!(response["result"]["resultType"], "complete", "{response}");
                send(&program, retry).await;
                assert_eq!(next_output(&mut output).await["error"]["code"], -32602, "a consumed continuation cannot be replayed");
                initial["id"] = json!(4);
                send(&program, initial).await;
                assert_eq!(next_output(&mut output).await["error"]["code"], -32001, "only the complete result counts toward the temporal limit");
            }
            program.stop_and_wait().await.expect("stop the exchange");
            assert_eq!(read_log(log.path()).iter().filter(|frame| frame["params"].get("inputResponses").is_some()).count(), usize::from(!deny_inputs));
        }
    }));
}

#[test]
fn modern_tool_arguments_still_meet_the_generated_policy_action() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        let fixture = fixture(&format!(
            r#"{PERMIT_ALL_MCP}
            forbid (principal, action == issues_mcp::Action::"Search", resource)
            when {{ context.input has value && context.input.value == "blocked" }};"#
        ));
        let log = tempfile::NamedTempFile::new().expect("frame log");
        let (mut program, mut output) = exchange(modern_server(log.path()), &fixture).await;
        send(&program, modern_request(1, "tools/list", json!({}))).await;
        assert!(next_output(&mut output).await["result"]["tools"].is_array());
        for value in ["allowed", "blocked"] {
            send(
                &program,
                modern_request(
                    2,
                    "tools/call",
                    json!({"name": "Search", "arguments": {"value": value}}),
                ),
            )
            .await;
            let response = next_output(&mut output).await;
            if value == "allowed" {
                assert_eq!(response["result"]["resultType"], "complete");
            } else {
                assert_eq!(response["error"]["code"], -32001, "{response}");
            }
        }
        program.stop_and_wait().await.expect("stop the exchange");
        let calls: Vec<Value> = read_log(log.path())
            .into_iter()
            .filter(|frame| frame["method"] == "tools/call")
            .collect();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0]["params"]["arguments"]["value"], "allowed");
    }));
}

#[test]
fn malformed_modern_lists_never_become_an_accepted_catalog() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        for (original, invalid) in [
            (r#""ttlMs":0"#, r#""ttlMs":-1"#),
            (r#""cacheScope":"private""#, r#""cacheScope":"shared""#),
            (
                r#""resultType":"complete""#,
                r#""resultType":"input_required""#,
            ),
        ] {
            let fixture = fixture(PERMIT_ALL_MCP);
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let mut command = modern_server(log.path());
            command[2] = command[2].replace(original, invalid);
            let (mut program, mut output) = exchange(command, &fixture).await;
            send(&program, modern_request(1, "tools/list", json!({}))).await;
            assert_eq!(next_output(&mut output).await["error"]["code"], -32603);
            assert!(
                fixture
                    .registry
                    .require_listed("issues-mcp", "Search")
                    .is_err()
            );
            assert!(program.join().await.is_err());
        }
    }));
}

#[test]
fn modern_connections_refuse_legacy_message_directions_and_handshakes() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        let fixture = fixture(PERMIT_ALL_MCP);
        let log = tempfile::NamedTempFile::new().expect("frame log");
        let (mut program, mut output) = exchange(modern_server(log.path()), &fixture).await;
        send(&program, modern_request(1, "tools/list", json!({}))).await;
        assert!(next_output(&mut output).await["result"]["tools"].is_array());
        send(&program, json!({"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {}})).await;
        assert_eq!(next_output(&mut output).await["error"]["code"], -32600);
        send(&program, json!({"jsonrpc": "2.0", "id": 3, "result": {"roots": []}})).await;
        assert!(program.join().await.unwrap_err().to_string().contains("cannot send JSON-RPC responses"));
        assert_eq!(read_log(log.path()).len(), 1);

        let fixture = super::fixture(PERMIT_ALL_MCP);
        let log = tempfile::NamedTempFile::new().expect("frame log");
        let mut command = modern_server(log.path());
        command[2] = command[2].replace(
            "*'\"method\":\"tools/call\"'*)",
            "*'\"method\":\"tools/call\"'*) printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":\"server-input\",\"method\":\"roots/list\"}'; continue",
        );
        let (mut program, mut output) = exchange(command, &fixture).await;
        send(&program, modern_request(1, "tools/list", json!({}))).await;
        assert!(next_output(&mut output).await["result"]["tools"].is_array());
        send(&program, input_call(2)).await;
        assert!(program.join().await.unwrap_err().to_string().contains("cannot send JSON-RPC requests"));
    }));
}

#[test]
fn a_pending_probe_does_not_prevent_legacy_timeout_fallback() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        let fixture = fixture(PERMIT_ALL_MCP);
        let log = tempfile::NamedTempFile::new().expect("frame log");
        let (mut program, mut output) =
            exchange(listing_server(log.path(), SEARCH_TOOLS, ""), &fixture).await;
        send(&program, modern_request(9, "server/discover", json!({}))).await;
        initialize(&program, &mut output).await;
        send(
            &program,
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
        )
        .await;
        assert_eq!(
            next_output(&mut output).await["result"]["tools"][0]["name"],
            "Search"
        );
        program.stop_and_wait().await.expect("stop the exchange");
    }));
}

/// A one-call limit on `Search`, counted over `mcp:call::response`.
const COARSE_SEARCH_LIMIT: &str = r#"forbid (principal, action == Box::Action::"mcp:call", resource)
when { context.input has tool && context.input.tool == "Search" }
when temporal { formerly within 3600s (Box::Action::"mcp:call"::response{input.tool: "Search"}) };"#;

/// The same limit, counted over the tool's own `::response`.
const TOOL_SEARCH_LIMIT: &str = r#"forbid (principal, action == issues_mcp::Action::"Search", resource)
when temporal { formerly within 3600s (issues_mcp::Action::"Search"::response{}) };"#;

#[test]
fn modern_cancellation_counts_a_call_even_if_the_server_never_replies() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
      for limit in [COARSE_SEARCH_LIMIT, TOOL_SEARCH_LIMIT] {
        let fixture = fixture(&format!("{PERMIT_ALL_MCP}\n{limit}"));
        let log = tempfile::NamedTempFile::new().expect("frame log");
        let mut command = modern_server(log.path());
        command[2] = command[2].replace(
            "case \"$frame\" in",
            r#"case "$frame" in
  *'"method":"tools/call"'*'"value":"wait"'*) continue ;;
  *'"method":"ping"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"resultType":"complete"}}\n' "$id"; continue ;;"#,
        );
        let (mut program, mut output) = exchange(command, &fixture).await;
        send(&program, modern_request(1, "tools/list", json!({}))).await;
        assert!(next_output(&mut output).await["result"]["tools"].is_array());
        send(
            &program,
            modern_request(
                2,
                "tools/call",
                json!({"name": "Search", "arguments": {"value": "wait"}}),
            ),
        )
        .await;
        send(
            &program,
            json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 2}}),
        )
        .await;
        send(&program, modern_request(3, "ping", json!({}))).await;
        assert_eq!(next_output(&mut output).await["id"], 3);
        send(
            &program,
            modern_request(
                4,
                "tools/call",
                json!({"name": "Search", "arguments": {"value": "continue"}}),
            ),
        )
        .await;
        let refused = next_output(&mut output).await;
        assert_eq!(refused["id"], 4, "{refused}");
        assert_eq!(
            refused["error"]["code"], -32001,
            "a cancelled call consumes its response budget without a server reply ({limit}): {refused}"
        );
        program.stop_and_wait().await.expect("stop the exchange");
        assert_eq!(
            read_log(log.path())
                .iter()
                .filter(|frame| frame["method"] == "tools/call")
                .count(),
            1
        );
      }
    }));
}

/// A cancellation whose `requestId` respells its call's id is refused before the server sees it.
#[test]
fn a_respelled_modern_cancellation_is_refused_and_the_call_still_counts() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        let fixture = fixture(&format!("{PERMIT_ALL_MCP}\n{COARSE_SEARCH_LIMIT}"));
        let log = tempfile::NamedTempFile::new().expect("frame log");
        let mut command = modern_server(log.path());
        command[2] = command[2].replace(
            "case \"$frame\" in",
            r#"case "$frame" in
  *'"method":"tools/call"'*'"value":"wait"'*) continue ;;"#,
        );
        let (mut program, mut output) = exchange(command, &fixture).await;
        send(&program, modern_request(1, "tools/list", json!({}))).await;
        assert!(next_output(&mut output).await["result"]["tools"].is_array());
        send(
            &program,
            modern_request(
                2,
                "tools/call",
                json!({"name": "Search", "arguments": {"value": "wait"}}),
            ),
        )
        .await;
        // `2.0` names the call's id to a reader that holds numbers as doubles
        let cancel =
            r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":2.0}}"#;
        let _ = program.input(format!("{cancel}\n").into_bytes()).await;
        let error = tokio::time::timeout(TEST_WAIT_TIMEOUT, program.join())
            .await
            .expect("the exchange stops")
            .expect_err("the respelled cancellation is refused");
        assert!(error.to_string().contains("must be an integer"), "{error}");
        assert!(
            read_log(log.path())
                .iter()
                .all(|frame| frame["method"] != "notifications/cancelled"),
            "the respelled cancellation reached the server"
        );
        let response = search_on_new_connection(&fixture).await;
        assert_eq!(
            response["error"]["code"], -32001,
            "the call the respelled cancellation named still counts: {response}"
        );
    }));
}

/// A cancelled call records the tool's `::response` with `output.reply` `cancelled`, so a
/// precondition that requires `result` is not met by cancelling one.
#[test]
fn a_cancelled_call_does_not_satisfy_a_result_precondition() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        let fixture = fixture(&format!(
            r#"{PERMIT_ALL_MCP}
            forbid (principal, action == issues_mcp::Action::"Search", resource)
            when {{ context.input has value && context.input.value == "continue" }}
            unless temporal {{ formerly within 3600s (issues_mcp::Action::"Search"::response{{output.reply: "result"}}) }};"#
        ));
        let log = tempfile::NamedTempFile::new().expect("frame log");
        let mut command = modern_server(log.path());
        command[2] = command[2].replace(
            "case \"$frame\" in",
            r#"case "$frame" in
  *'"method":"tools/call"'*'"value":"wait"'*) continue ;;
  *'"method":"ping"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"resultType":"complete"}}\n' "$id"; continue ;;"#,
        );
        let (mut program, mut output) = exchange(command, &fixture).await;
        send(&program, modern_request(1, "tools/list", json!({}))).await;
        assert!(next_output(&mut output).await["result"]["tools"].is_array());
        let search = |id: u64, value: &str| {
            modern_request(
                id,
                "tools/call",
                json!({"name": "Search", "arguments": {"value": value}}),
            )
        };
        send(&program, search(2, "wait")).await;
        send(
            &program,
            json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 2}}),
        )
        .await;
        send(&program, modern_request(3, "ping", json!({}))).await;
        assert_eq!(next_output(&mut output).await["id"], 3);
        send(&program, search(4, "continue")).await;
        let refused = next_output(&mut output).await;
        assert_eq!(
            refused["error"]["code"], -32001,
            "a cancelled call is not an answered one: {refused}"
        );
        send(&program, search(5, "answered")).await;
        assert!(next_output(&mut output).await.get("error").is_none());
        send(&program, search(6, "continue")).await;
        let allowed = next_output(&mut output).await;
        assert!(
            allowed.get("error").is_none(),
            "a call the server answered is an answered one: {allowed}"
        );
        program.stop_and_wait().await.expect("stop the exchange");
    }));
}

/// A call still in flight when its connection ends records `output.reply` `indeterminate`.
#[test]
fn a_call_cut_off_by_its_connection_does_not_satisfy_a_result_precondition() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        let fixture = fixture(&format!(
            r#"{PERMIT_ALL_MCP}
            forbid (principal, action == issues_mcp::Action::"Search", resource)
            when {{ context.input has value && context.input.value == "continue" }}
            unless temporal {{ formerly within 3600s (issues_mcp::Action::"Search"::response{{output.reply: "result"}}) }};"#
        ));
        let log = tempfile::NamedTempFile::new().expect("frame log");
        let mut command = modern_server(log.path());
        command[2] = command[2].replace(
            "case \"$frame\" in",
            r#"case "$frame" in
  *'"method":"tools/call"'*'"value":"wait"'*) continue ;;
  *'"method":"ping"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"resultType":"complete"}}\n' "$id"; continue ;;"#,
        );
        let (mut program, mut output) = exchange(command, &fixture).await;
        send(&program, modern_request(1, "tools/list", json!({}))).await;
        assert!(next_output(&mut output).await["result"]["tools"].is_array());
        send(
            &program,
            modern_request(2, "tools/call", json!({"name": "Search", "arguments": {"value": "wait"}})),
        )
        .await;
        send(&program, modern_request(3, "ping", json!({}))).await;
        assert_eq!(next_output(&mut output).await["id"], 3);
        program.stop_and_wait().await.expect("stop the exchange");

        let log = tempfile::NamedTempFile::new().expect("frame log");
        let (mut program, mut output) = exchange(modern_server(log.path()), &fixture).await;
        send(&program, modern_request(1, "tools/list", json!({}))).await;
        assert!(next_output(&mut output).await["result"]["tools"].is_array());
        send(
            &program,
            modern_request(2, "tools/call", json!({"name": "Search", "arguments": {"value": "continue"}})),
        )
        .await;
        let refused = next_output(&mut output).await;
        assert_eq!(
            refused["error"]["code"], -32001,
            "a call cut off by its connection is not an answered one: {refused}"
        );
        program.stop_and_wait().await.expect("stop the exchange");
    }));
}

/// A tool error and a JSON-RPC error are answers, but not results, so they record `tool_error`
/// and `protocol_error` and do not satisfy a precondition that requires `result`.
#[test]
fn an_error_reply_does_not_satisfy_a_result_precondition() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        let fixture = fixture(&format!(
            r#"{PERMIT_ALL_MCP}
            forbid (principal, action == issues_mcp::Action::"Search", resource)
            when {{ context.input has value && context.input.value == "continue" }}
            unless temporal {{ formerly within 3600s (issues_mcp::Action::"Search"::response{{output.reply: "result"}}) }};"#
        ));
        let log = tempfile::NamedTempFile::new().expect("frame log");
        let mut command = modern_server(log.path());
        command[2] = command[2].replace(
            "case \"$frame\" in",
            r#"case "$frame" in
  *'"method":"tools/call"'*'"value":"tool_error"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"resultType":"complete","content":[],"isError":true}}\n' "$id"; continue ;;
  *'"method":"tools/call"'*'"value":"protocol_error"'*) printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32000,"message":"refused"}}\n' "$id"; continue ;;"#,
        );
        let (mut program, mut output) = exchange(command, &fixture).await;
        send(&program, modern_request(1, "tools/list", json!({}))).await;
        assert!(next_output(&mut output).await["result"]["tools"].is_array());
        let search = |id: u64, value: &str| {
            modern_request(
                id,
                "tools/call",
                json!({"name": "Search", "arguments": {"value": value}}),
            )
        };
        for (id, value) in [(2, "tool_error"), (4, "protocol_error")] {
            send(&program, search(id, value)).await;
            let answered = next_output(&mut output).await;
            assert_eq!(answered["id"], id, "{answered}");
            send(&program, search(id + 1, "continue")).await;
            let refused = next_output(&mut output).await;
            assert_eq!(
                refused["error"]["code"], -32001,
                "a {value} reply is not a result: {refused}"
            );
        }
        send(&program, search(6, "answered")).await;
        assert!(next_output(&mut output).await.get("error").is_none());
        send(&program, search(7, "continue")).await;
        let allowed = next_output(&mut output).await;
        assert!(allowed.get("error").is_none(), "a result satisfies it: {allowed}");
        program.stop_and_wait().await.expect("stop the exchange");
    }));
}

/// A stdio reply's `structuredContent` is recorded as `output.structured` on the
/// tool's own `::response`, so a precondition can require what the tool answered.
#[test]
fn a_precondition_on_structured_output_needs_the_answer_it_names() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        let fixture = fixture(&format!(
            r#"{PERMIT_ALL_MCP}
            forbid (principal, action == issues_mcp::Action::"Search", resource)
            when {{ context.input has value && context.input.value == "continue" }}
            unless temporal {{ formerly within 3600s (issues_mcp::Action::"Search"::response{{output.reply: "result", output.structured.verified: true}}) }};"#
        ));
        let log = tempfile::NamedTempFile::new().expect("frame log");
        let mut command = modern_server(log.path());
        command[2] = command[2].replace(
            SEARCH_TOOLS,
            r#"[{"name":"Search","inputSchema":{"type":"object","properties":{"value":{"type":"string"}}},"outputSchema":{"type":"object","properties":{"verified":{"type":"boolean"}},"required":["verified"]}}]"#,
        );
        command[2] = command[2].replace(
            "case \"$frame\" in",
            r#"case "$frame" in
  *'"method":"tools/call"'*'"value":"no"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"resultType":"complete","content":[],"structuredContent":{"verified":false}}}\n' "$id"; continue ;;
  *'"method":"tools/call"'*'"value":"yes"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"resultType":"complete","content":[],"structuredContent":{"verified":true,"extra":"x"}}}\n' "$id"; continue ;;"#,
        );
        let (mut program, mut output) = exchange(command, &fixture).await;
        send(&program, modern_request(1, "tools/list", json!({}))).await;
        let listed = next_output(&mut output).await;
        assert!(listed["result"]["tools"][0]["outputSchema"].is_object(), "{listed}");
        let search = |id: u64, value: &str| {
            modern_request(
                id,
                "tools/call",
                json!({"name": "Search", "arguments": {"value": value}}),
            )
        };
        send(&program, search(2, "no")).await;
        assert_eq!(next_output(&mut output).await["id"], 2);
        send(&program, search(3, "continue")).await;
        let refused = next_output(&mut output).await;
        assert_eq!(
            refused["error"]["code"], -32001,
            "an answer of verified=false does not satisfy it: {refused}"
        );
        send(&program, search(4, "yes")).await;
        assert_eq!(next_output(&mut output).await["id"], 4);
        send(&program, search(5, "continue")).await;
        let allowed = next_output(&mut output).await;
        assert!(
            allowed.get("error").is_none(),
            "an answer of verified=true satisfies it: {allowed}"
        );
        program.stop_and_wait().await.expect("stop the exchange");
    }));
}

#[test]
fn modern_cancellation_releases_active_capacity() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        let fixture = fixture(PERMIT_ALL_MCP);
        let log = tempfile::NamedTempFile::new().expect("frame log");
        let mut command = modern_server(log.path());
        command[2] = command[2].replace(
            "case \"$frame\" in",
            "case \"$frame\" in\n  *'\"method\":\"tools/call\"'*'\"value\":\"wait\"'*) continue ;;",
        );
        let (mut program, mut output) = exchange(command, &fixture).await;
        send(&program, modern_request(1, "tools/list", json!({}))).await;
        assert!(next_output(&mut output).await["result"]["tools"].is_array());
        let mut frames = String::new();
        for id in 2..130 {
            let call = modern_request(
                id,
                "tools/call",
                json!({"name": "Search", "arguments": {"value": "wait"}}),
            );
            let cancel = json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": id}});
            frames.push_str(&format!("{call}\n{cancel}\n"));
        }
        let call = modern_request(
            130,
            "tools/call",
            json!({"name": "Search", "arguments": {"value": "continue"}}),
        );
        frames.push_str(&format!("{call}\n"));
        program.input(frames.into_bytes()).await.unwrap();
        let response = next_output(&mut output).await;
        assert_eq!(response["id"], 130, "{response}");
        assert_eq!(
            response["result"]["resultType"], "complete",
            "silent cancellations release active capacity: {response}"
        );
        program.stop_and_wait().await.unwrap();
        assert_eq!(
            read_log(log.path())
                .iter()
                .filter(|frame| frame["method"] == "tools/call")
                .count(),
            129
        );
    }));
}

#[test]
fn modern_cancellation_records_once_and_hides_every_late_reply() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        let late_complete = r#"{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete","content":[]}}"#;
        let late_input = r#"{"jsonrpc":"2.0","id":2,"result":{"resultType":"input_required","inputRequests":{"root":{"method":"roots/list"}},"requestState":"opaque"}}"#;
        let late_malformed = r#"{"jsonrpc":"2.0","id":2,"result":{"resultType":"unknown"}}"#;
        for late_reply in [late_complete, late_input, late_malformed] {
            let fixture = fixture(&format!(r#"{PERMIT_ALL_MCP}
                forbid (principal, action == Box::Action::"mcp:call", resource)
                when {{ context.input has tool && context.input.tool == "Search" }}
                when temporal {{
                    exists (total: Long). (
                        (count for (t: Timepoint). where (
                            formerly within 3600s (
                                Box::Action::"mcp:call"::response{{input.tool: "Search"}} && tp(t)
                            )
                        )) == total && total >= 3
                    )
                }};
                forbid (principal, action == issues_mcp::Action::"Search", resource)
                when {{ context.input has value && context.input.value == "denied" }};"#));
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let mut command = modern_server(log.path());
            // The server ignores the cancellation: it answers the cancelled call late, just
            // before it answers the ping, so the broker reads the late reply first.
            command[2] = command[2].replace("case \"$frame\" in", &format!(r#"case "$frame" in
  *'"method":"tools/call"'*'"value":"wait"'*) continue ;;
  *'"method":"ping"'*) printf '%s\n' '{late_reply}' '{{"jsonrpc":"2.0","id":3,"result":{{"resultType":"complete"}}}}'; continue ;;"#));
            let (mut program, mut output) = exchange(command, &fixture).await;
            send(&program, modern_request(1, "tools/list", json!({}))).await;
            assert!(next_output(&mut output).await["result"]["tools"].is_array());
            send(&program, modern_request(9, "tools/call", json!({"name": "Search", "arguments": {"value": "denied"}}))).await;
            assert_eq!(next_output(&mut output).await["error"]["code"], -32001);
            for id in [1, 9, 999] {
                send(&program, json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": id}})).await;
            }
            let mut call = input_call(2);
            call["params"]["arguments"] = json!({"value": "wait"});
            send(&program, call.clone()).await;
            for _ in 0..2 {
                send(&program, json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 2}})).await;
            }
            send(&program, call).await;
            let refused = next_output(&mut output).await;
            assert_eq!(refused["id"], 2, "{refused}");
            assert_eq!(refused["error"]["code"], -32600, "cancelled id remains reserved: {refused}");
            send(&program, modern_request(3, "ping", json!({}))).await;
            assert_eq!(next_output(&mut output).await["id"], 3, "cancelled response never reaches the client");
            send(&program, json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 2}})).await;
            program.stop_and_wait().await.expect("stop after the late reply");
            let (mut program, mut output) = exchange(modern_server(log.path()), &fixture).await;
            send(&program, modern_request(1, "tools/list", json!({}))).await;
            assert!(next_output(&mut output).await["result"]["tools"].is_array());
            for id in [4, 5] {
                send(&program, modern_request(id, "tools/call", json!({"name": "Search", "arguments": {"value": "continue"}}))).await;
                let response = next_output(&mut output).await;
                assert_eq!(response["id"], id, "{response}");
                assert_eq!(response["result"]["resultType"], "complete", "one cancellation uses exactly one response allowance: {response}");
                send(&program, json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": id}})).await;
            }
            send(&program, modern_request(6, "tools/call", json!({"name": "Search", "arguments": {"value": "continue"}}))).await;
            assert_eq!(next_output(&mut output).await["error"]["code"], -32001, "one cancellation and two completions exhaust three response allowances");
            program.stop_and_wait().await.expect("stop the exchange");
            assert_eq!(read_log(log.path()).iter().filter(|frame| frame["method"] == "tools/call").count(), 3);
        }
    }));
}

#[test]
fn modern_connection_closure_records_uncertain_calls_but_not_known_input_requests() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        for (limit, ending) in [COARSE_SEARCH_LIMIT, TOOL_SEARCH_LIMIT]
            .into_iter()
            .flat_map(|limit| {
                [
                    "stop",
                    "drop",
                    "eof",
                    "malformed",
                    "lost_output",
                    "input_required",
                ]
                .map(|ending| (limit, ending))
            })
        {
            let fixture = fixture(&format!("{PERMIT_ALL_MCP}\n{limit}"));
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let reply = if ending == "malformed" {
                r#"{"jsonrpc":"2.0","id":2,"result":{"resultType":"unknown"}}"#
            } else {
                r#"{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete","content":[]}}"#
            };
            let mut command = modern_server(log.path());
            command[2] = command[2].replace(
                "case \"$frame\" in",
                &format!(
                    r#"case "$frame" in
  *'"method":"tools/call"'*'"value":"wait"'*) continue ;;
  *'"method":"ping"'*)
    case "$frame" in *'"release":true'*) printf '%s\n' '{reply}' ;; esac
    printf '{{"jsonrpc":"2.0","id":%s,"result":{{"resultType":"complete"}}}}\n' "$id"; continue ;;"#
                ),
            );
            if ending == "input_required" {
                command = input_server(log.path());
            }
            let (mut program, mut output) = exchange(command, &fixture).await;
            send(&program, modern_request(1, "tools/list", json!({}))).await;
            assert!(next_output(&mut output).await["result"]["tools"].is_array());
            let mut call = input_call(2);
            call["params"]["arguments"] = json!({"value": "wait"});
            send(&program, call).await;
            if ending == "input_required" {
                assert_eq!(
                    next_output(&mut output).await["result"]["resultType"],
                    "input_required"
                );
            } else {
                send(&program, modern_request(3, "ping", json!({}))).await;
                assert_eq!(next_output(&mut output).await["id"], 3);
            }
            tokio::time::timeout(TEST_WAIT_TIMEOUT, async {
                match ending {
                    "stop" | "input_required" => program.stop_and_wait().await.unwrap(),
                    "drop" => {
                        drop(program);
                        assert!(
                            output.recv().await.is_none(),
                            "drop finishes exchange cleanup"
                        );
                    }
                    "eof" => {
                        program.eof().await.unwrap();
                        let error = program.join().await.expect_err("the server closes stdout");
                        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
                    }
                    "malformed" => {
                        send(
                            &program,
                            modern_request(4, "ping", json!({"release": true})),
                        )
                        .await;
                        assert_eq!(next_output(&mut output).await["error"]["code"], -32603);
                        program
                            .join()
                            .await
                            .expect_err("the malformed reply closes the exchange");
                    }
                    "lost_output" => {
                        drop(output);
                        send(
                            &program,
                            modern_request(4, "ping", json!({"release": true})),
                        )
                        .await;
                        program
                            .join()
                            .await
                            .expect_err("the closed client output ends the exchange");
                    }
                    _ => unreachable!(),
                }
            })
            .await
            .expect("the exchange closes within the test deadline");
            assert_eq!(
                read_log(log.path())
                    .iter()
                    .filter(|frame| frame["method"] == "tools/call")
                    .count(),
                1,
                "the first Search reached the server before {ending}"
            );
            let response = search_on_new_connection(&fixture).await;
            if ending == "input_required" {
                assert_eq!(
                    response["result"]["resultType"], "complete",
                    "known input_required is not an uncertain completion: {response}"
                );
            } else {
                assert_eq!(
                    response["error"]["code"], -32001,
                    "{ending} must not erase a forwarded call ({limit}): {response}"
                );
            }
        }
    }));
}

async fn search_on_new_connection(fixture: &Fixture) -> Value {
    let log = tempfile::NamedTempFile::new().expect("frame log");
    let (mut program, mut output) = exchange(modern_server(log.path()), fixture).await;
    send(&program, modern_request(1, "tools/list", json!({}))).await;
    assert!(next_output(&mut output).await["result"]["tools"].is_array());
    send(
        &program,
        modern_request(2, "tools/call", json!({"name": "Search", "arguments": {}})),
    )
    .await;
    let response = next_output(&mut output).await;
    program
        .stop_and_wait()
        .await
        .expect("stop the new exchange");
    response
}

#[test]
fn modern_eof_forwards_an_unterminated_final_frame_before_closing_stdin() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        let fixture = fixture(&format!(
            r#"{PERMIT_ALL_MCP}
            forbid (principal, action == Box::Action::"mcp:call", resource)
            when {{ context.input has tool && context.input.tool == "Search" }}
            when temporal {{ formerly within 3600s (Box::Action::"mcp:call"::response{{input.tool: "Search"}}) }};"#
        ));
        let log = tempfile::NamedTempFile::new().expect("frame log");
        let (mut program, mut output) = exchange(modern_server(log.path()), &fixture).await;
        send(&program, modern_request(1, "tools/list", json!({}))).await;
        assert!(next_output(&mut output).await["result"]["tools"].is_array());
        let request = modern_request(
            2,
            "tools/call",
            json!({"name": "Search", "arguments": {"value": "final"}}),
        );
        program
            .input(serde_json::to_vec(&request).expect("request JSON"))
            .await
            .expect("send the unterminated final frame");
        program.eof().await.expect("close client input");
        let response = next_output(&mut output).await;
        assert_eq!(response["id"], 2, "{response}");
        assert_eq!(response["result"]["content"][0]["text"], "called", "{response}");
        let error = tokio::time::timeout(TEST_WAIT_TIMEOUT, program.join())
            .await
            .expect("the exchange closes within the test deadline")
            .expect_err("the server closes stdout after EOF");
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(
            read_log(log.path())
                .iter()
                .filter(|frame| frame["method"] == "tools/call")
                .count(),
            1,
            "the final Search reaches the server before stdin closes"
        );
        assert_eq!(
            search_on_new_connection(&fixture).await["error"]["code"],
            -32001,
            "the delivered final Search consumes its response allowance"
        );
    }));
}

#[test]
fn a_carriage_return_is_refused_in_a_modern_frame_and_in_an_unterminated_final_frame() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        let fixture = fixture(PERMIT_ALL_MCP);
        let log = tempfile::NamedTempFile::new().expect("frame log");
        let (mut program, mut output, recorder) =
            recorded_exchange(modern_server(log.path()), &fixture).await;
        send(&program, modern_request(1, "tools/list", json!({}))).await;
        assert!(next_output(&mut output).await["result"]["tools"].is_array());

        let with_carriage_return = |id: u64| {
            modern_request(id, "tools/list", json!({}))
                .to_string()
                .replacen("\"params\":", "\"params\":\r", 1)
        };
        let refused = |answer: Value| {
            assert_eq!(answer["error"]["code"], -32600, "{answer}");
            assert_eq!(answer["id"], Value::Null, "{answer}");
            assert!(
                answer["error"]["message"]
                    .as_str()
                    .is_some_and(|message| message.contains("carriage return")),
                "{answer}"
            );
        };

        let modern = with_carriage_return(2);
        assert!(modern.contains('\r'), "{modern:?}");
        program
            .input(format!("{modern}\n").into_bytes())
            .await
            .expect("send the modern frame");
        refused(next_output(&mut output).await);
        send(&program, modern_request(3, "tools/list", json!({}))).await;
        assert_eq!(next_output(&mut output).await["id"], 3);

        program
            .input(with_carriage_return(4).into_bytes())
            .await
            .expect("send the unterminated final frame");
        program.eof().await.expect("close client input");
        refused(next_output(&mut output).await);
        let error = tokio::time::timeout(TEST_WAIT_TIMEOUT, program.join())
            .await
            .expect("the exchange closes within the test deadline")
            .expect_err("the server closes stdout after EOF");
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);

        let frames = std::fs::read_to_string(log.path()).unwrap_or_default();
        assert!(!frames.contains('\r'), "{frames:?}");
        assert_eq!(frames.lines().count(), 2, "{frames:?}");
        assert_eq!(frame_denials(&recorder), 2);
    }));
}

#[test]
fn modern_input_after_eof_does_not_record_a_response() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        let fixture = fixture(&format!(
            r#"{PERMIT_ALL_MCP}
            forbid (principal, action == Box::Action::"mcp:call", resource)
            when {{ context.input has tool && context.input.tool == "Search" }}
            when temporal {{ formerly within 3600s (Box::Action::"mcp:call"::response{{input.tool: "Search"}}) }};"#
        ));
        let log = tempfile::NamedTempFile::new().expect("frame log");
        let mut command = modern_server(log.path());
        command[2].push_str("\nsleep 60");
        let (mut program, mut output) = exchange(command, &fixture).await;
        send(&program, modern_request(1, "tools/list", json!({}))).await;
        assert!(next_output(&mut output).await["result"]["tools"].is_array());
        program.eof().await.expect("close client input");
        send(
            &program,
            modern_request(2, "tools/call", json!({"name": "Search", "arguments": {}})),
        )
        .await;
        let error = tokio::time::timeout(TEST_WAIT_TIMEOUT, program.join())
            .await
            .expect("the exchange closes within the test deadline")
            .expect_err("input after EOF closes the exchange");
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert!(
            !read_log(log.path())
                .iter()
                .any(|frame| frame["method"] == "tools/call"),
            "a Search after EOF never reaches the server"
        );
        let response = search_on_new_connection(&fixture).await;
        assert_eq!(
            response["result"]["resultType"], "complete",
            "definite non-delivery leaves the response allowance available: {response}"
        );
    }));
}

#[test]
fn modern_cancelled_retention_is_bounded_and_late_replies_release_capacity() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        let fixture = fixture(&format!(
            r#"{PERMIT_ALL_MCP}
            forbid (principal, action == Box::Action::"mcp:call", resource)
            when {{ context.input has tool && context.input.tool == "Search" }}
            when temporal {{ formerly within 3600s (Box::Action::"mcp:call"::response{{input.tool: "Search"}}) }};"#
        ));
        let log = tempfile::NamedTempFile::new().expect("frame log");
        let mut command = modern_server(log.path());
        command[2] = command[2].replace(
            "id=$(printf",
            r#"case "$frame" in
  *'"method":"notifications/cancelled"'*|*'"wait":true'*|*'"value":"wait"'*) continue ;;
esac
id=$(printf"#,
        );
        command[2] = command[2].replace(
            "*'\"method\":\"tools/call\"'*)",
            r#"*'"method":"ping"'*)
    case "$frame" in
      *'"release":true'*) printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete"}}' ;;
    esac
    printf '{"jsonrpc":"2.0","id":%s,"result":{"resultType":"complete"}}\n' "$id"; continue ;;
  *'"method":"tools/call"'*)"#,
        );
        let (mut program, mut output) = exchange(command, &fixture).await;
        send(&program, modern_request(1, "tools/list", json!({}))).await;
        assert!(next_output(&mut output).await["result"]["tools"].is_array());
        for batch in 0..8 {
            let mut frames = String::new();
            for id in (2 + 128 * batch)..(2 + 128 * (batch + 1)) {
                let ping = modern_request(id, "ping", json!({"wait": true}));
                let cancel = json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": id}});
                frames.push_str(&format!("{ping}\n{cancel}\n"));
            }
            let probe_id = 10_000 + batch;
            let probe = modern_request(probe_id, "ping", json!({}));
            frames.push_str(&format!("{probe}\n"));
            program.input(frames.into_bytes()).await.unwrap();
            let response = next_output(&mut output).await;
            assert_eq!(response["id"], probe_id, "{response}");
            assert_eq!(response["result"]["resultType"], "complete", "{response}");
        }
        let mut frames = String::new();
        for id in [1, 2, 20_000] {
            let cancel = json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": id}});
            frames.push_str(&format!("{cancel}\n"));
        }
        let reuse = modern_request(2, "ping", json!({"wait": true}));
        let probe = modern_request(11_000, "ping", json!({}));
        frames.push_str(&format!("{reuse}\n{probe}\n"));
        program.input(frames.into_bytes()).await.unwrap();
        let refused = next_output(&mut output).await;
        assert_eq!(refused["id"], 2, "{refused}");
        assert_eq!(refused["error"]["code"], -32600, "{refused}");
        assert!(
            refused["error"]["message"]
                .as_str()
                .unwrap()
                .contains("reused"),
            "the oldest cancelled id stays reserved: {refused}"
        );
        assert_eq!(
            next_output(&mut output).await["id"],
            11_000,
            "duplicate and unknown cancellations do not consume capacity"
        );
        send(
            &program,
            modern_request(11_001, "ping", json!({"release": true})),
        )
        .await;
        assert_eq!(
            next_output(&mut output).await["id"],
            11_001,
            "the oldest late reply stays correlated and hidden"
        );
        send(&program, reuse).await;
        send(
            &program,
            json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 2}}),
        )
        .await;
        send(&program, modern_request(11_002, "ping", json!({}))).await;
        assert_eq!(
            next_output(&mut output).await["id"],
            11_002,
            "a late reply releases its id and one cancelled-request slot"
        );
        let overflow = modern_request(
            1026,
            "tools/call",
            json!({"name": "Search", "arguments": {"value": "wait"}}),
        );
        let cancel = json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1026}});
        program
            .input(format!("{overflow}\n{cancel}\n").into_bytes())
            .await
            .unwrap();
        let failure = tokio::time::timeout(TEST_WAIT_TIMEOUT, program.join())
            .await
            .expect("the retention limit closes the exchange")
            .expect_err("a 1025th retained cancellation must fail");
        assert_eq!(
            failure.to_string(),
            "too many retained cancelled MCP requests; reconnect"
        );
        assert_eq!(
            search_on_new_connection(&fixture).await["error"]["code"], -32001,
            "the cancellation that exceeds retention still records its uncertain call"
        );
    }));
}

#[test]
fn modern_cancelled_large_ids_reach_the_byte_limit_before_the_count_limit() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        let fixture = fixture(&format!(
            r#"{PERMIT_ALL_MCP}
            forbid (principal, action == Box::Action::"mcp:call", resource)
            when {{ context.input has tool && context.input.tool == "Search" }}
            when temporal {{ formerly within 3600s (Box::Action::"mcp:call"::response{{input.tool: "Search"}}) }};"#
        ));
        let log = tempfile::NamedTempFile::new().expect("frame log");
        let replies = tempfile::NamedTempFile::new().expect("late replies");
        let mut command = large_id_server(log.path(), replies.path());
        command[2] = command[2].replacen(
            "case \"$frame\" in",
            "case \"$frame\" in\n  *'\"value\":\"wait\"'*) continue ;;",
            1,
        );
        let (mut program, mut output) = exchange(command, &fixture).await;
        send(&program, modern_request(1, "tools/list", json!({}))).await;
        assert!(next_output(&mut output).await["result"]["tools"].is_array());
        send(
            &program,
            modern_request(
                9000,
                "tools/call",
                json!({"name": "Search", "arguments": {"value": "wait"}}),
            ),
        )
        .await;
        send(&program, modern_request(9001, "ping", json!({}))).await;
        assert_eq!(next_output(&mut output).await["id"], 9001);
        let padding = "x".repeat(128 * 1024);
        for index in 0..64 {
            let id = format!("{index}-{padding}");
            if send_large_cancelled_ping(&program, &id).await.is_err() {
                break;
            }
        }
        let failure = tokio::time::timeout(TEST_WAIT_TIMEOUT, program.join())
            .await
            .expect("the byte limit closes the exchange")
            .expect_err("large cancelled ids must reach the byte limit");
        assert_eq!(
            failure.to_string(),
            "too much retained cancelled MCP request data; reconnect"
        );
        assert_eq!(
            search_on_new_connection(&fixture).await["error"]["code"], -32001,
            "overflow cannot erase another pending call when the connection closes"
        );
    }));
}

#[test]
fn modern_cancelled_large_ids_release_their_byte_budget_on_late_replies() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        let fixture = fixture(PERMIT_ALL_MCP);
        let log = tempfile::NamedTempFile::new().expect("frame log");
        let replies = tempfile::NamedTempFile::new().expect("late replies");
        let (mut program, mut output) =
            exchange(large_id_server(log.path(), replies.path()), &fixture).await;
        send(&program, modern_request(1, "tools/list", json!({}))).await;
        assert!(next_output(&mut output).await["result"]["tools"].is_array());
        let padding = "x".repeat(128 * 1024);
        for batch in 0..8 {
            let mut late = String::new();
            for index in 0..8 {
                let id = format!("{batch}-{index}-{padding}");
                send_large_cancelled_ping(&program, &id).await.unwrap();
                let reply =
                    json!({"jsonrpc": "2.0", "id": id, "result": {"resultType": "complete"}});
                late.push_str(&format!("{reply}\n"));
            }
            std::fs::write(replies.path(), late).unwrap();
            let probe_id = 2 + batch;
            send(
                &program,
                modern_request(probe_id, "ping", json!({"release": true})),
            )
            .await;
            let response = next_output(&mut output).await;
            assert_eq!(response["id"], probe_id, "{response}");
            assert_eq!(
                response["result"]["resultType"], "complete",
                "late replies release retained bytes before the next batch: {response}"
            );
        }
        program.stop_and_wait().await.unwrap();
    }));
}

fn large_id_server(log: &Path, replies: &Path) -> Vec<String> {
    let mut command = modern_server(log);
    command[2] = command[2].replace(
        "printf '%s\\n' \"$frame\" >> \"$1\"",
        r#"case "$frame" in
  *'"method":"notifications/cancelled"'*|*'"wait":true'*) continue ;;
esac
printf '%s\n' "$frame" >> "$1""#,
    );
    command[2] = command[2].replace(
        "*'\"method\":\"tools/call\"'*)",
        r#"*'"method":"ping"'*)
    case "$frame" in
      *'"release":true'*) cat "$2" ;;
    esac
    printf '{"jsonrpc":"2.0","id":%s,"result":{"resultType":"complete"}}\n' "$id"; continue ;;
  *'"method":"tools/call"'*)"#,
    );
    command.push(replies.to_string_lossy().into_owned());
    command
}

async fn send_large_cancelled_ping(program: &McpProgram, id: &str) -> io::Result<()> {
    let mut ping = modern_request(0, "ping", json!({"wait": true}));
    ping["id"] = json!(id);
    let cancel =
        json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": id}});
    let frames = format!("{ping}\n{cancel}\n").into_bytes();
    assert!(frames.len() < 1024 * 1024);
    program.input(frames).await
}

#[test]
fn modern_pending_request_and_continuation_limits_are_enforced() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        for (continuations, identical) in [(false, false), (true, false), (true, true)] {
            let fixture = fixture(PERMIT_ALL_MCP);
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let mut command = input_server(log.path());
            if !continuations {
                command[2] = command[2].replace(
                    "case \"$frame\" in",
                    "case \"$frame\" in\n *'\"method\":\"tools/call\"'*) continue ;;",
                );
            }
            let (mut program, mut output) = exchange(command, &fixture).await;
            send(&program, modern_request(1, "tools/list", json!({}))).await;
            assert!(next_output(&mut output).await["result"]["tools"].is_array());
            for id in 2..=66 {
                let mut call = input_call(id);
                if !identical {
                    call["params"]["arguments"]["value"] = json!(id.to_string());
                }
                send(&program, call).await;
                if continuations || id == 66 {
                    let response = next_output(&mut output).await;
                    if id == 66 && !continuations {
                        assert!(
                            response["error"]["message"]
                                .as_str()
                                .unwrap()
                                .contains("too many pending"),
                            "{response}"
                        );
                    } else {
                        assert_eq!(response["result"]["resultType"], "input_required");
                    }
                }
            }
            wait_for_logged(log.path(), |frame| {
                frame["id"] == if continuations { 66 } else { 65 }
            })
            .await;
            let _ = program.stop_and_wait().await;
            assert_eq!(
                read_log(log.path())
                    .iter()
                    .filter(|frame| frame["method"] == "tools/call")
                    .count(),
                if continuations { 65 } else { 64 }
            );
        }
    }));
}

#[test]
fn modern_input_requests_require_capabilities_and_unambiguous_methods() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        for conflict in [false, true] {
            let fixture = fixture(PERMIT_ALL_MCP);
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let mut command = input_server(log.path());
            if conflict {
                command[2] = command[2].replace("case \"$frame\" in", r#"case "$frame" in
  *'"id":3'*'"method":"tools/call"'*) printf '{"jsonrpc":"2.0","id":3,"result":{"resultType":"input_required","inputRequests":{"root":{"method":"sampling/createMessage"}},"requestState":"opaque"}}\n'; continue ;;"#);
            }
            let (mut program, mut output) = exchange(command, &fixture).await;
            send(&program, modern_request(1, "tools/list", json!({}))).await;
            assert!(next_output(&mut output).await["result"]["tools"].is_array());
            let mut call = input_call(2);
            call["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"] = if conflict { json!({"roots": {}, "sampling": {}}) } else { json!({}) };
            send(&program, call.clone()).await;
            if conflict {
                assert_eq!(next_output(&mut output).await["result"]["resultType"], "input_required");
                call["id"] = json!(3);
                send(&program, call).await;
            }
            let response = next_output(&mut output).await;
            assert_eq!(response["error"]["code"], -32603, "{response}");
            assert!(response["error"]["message"].as_str().unwrap().contains(if conflict { "ambiguous" } else { "capabilities" }), "{response}");
            let _ = program.stop_and_wait().await;
        }
    }));
}

#[test]
fn refused_outer_retry_does_not_decide_its_input_answers() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        let policy = format!(r#"{PERMIT_ALL_MCP}
            forbid (principal, action == Box::Action::"mcp:call", resource)
            when {{ context.input has tool && context.input.tool == "Search" }}
            when temporal {{ formerly within 3600s (Box::Action::"mcp:call"::request{{input.method: "prompts/list"}}) }};"#);
        let fixture = fixture(&policy);
        let log = tempfile::NamedTempFile::new().unwrap();
        let mut command = input_server(log.path());
        command[2] = command[2].replace("case \"$frame\" in", r#"case "$frame" in
  *'"method":"prompts/list"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"resultType":"complete","prompts":[],"ttlMs":0,"cacheScope":"private"}}\n' "$id"; continue ;;"#);
        let (mut program, mut output, recorder) =
            recorded_exchange(command, &fixture).await;
        send(&program, modern_request(1, "tools/list", json!({}))).await;
        assert!(next_output(&mut output).await["result"]["tools"].is_array());
        send(&program, input_call(2)).await;
        assert_eq!(next_output(&mut output).await["result"]["resultType"], "input_required");
        send(&program, modern_request(10, "prompts/list", json!({}))).await;
        assert!(next_output(&mut output).await["result"]["prompts"].is_array());
        let mut retry = input_call(3);
        retry["params"]["requestState"] = json!("opaque");
        retry["params"]["inputResponses"] = json!({"root": {"roots": []}});
        send(&program, retry).await;
        assert_eq!(next_output(&mut output).await["error"]["code"], -32001);
        assert!(!recorder.recorded().iter().any(|decision| decision.parts().1.ends_with("/roots/list")),
            "a refused outer retry must not consume an input-answer decision");
        program.stop_and_wait().await.unwrap();
        assert!(!read_log(log.path()).iter().any(|frame| frame["params"].get("inputResponses").is_some()));
    }));
}

#[test]
fn identical_continuations_each_keep_one_retry() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        for state in [true, false] {
            let fixture = fixture(PERMIT_ALL_MCP);
            let log = tempfile::NamedTempFile::new().unwrap();
            let mut command = input_server(log.path());
            if !state {
                command[2] = command[2].replace(",\"requestState\":\"opaque\"", "");
            }
            let (mut program, mut output) = exchange(command, &fixture).await;
            send(&program, modern_request(1, "tools/list", json!({}))).await;
            assert!(next_output(&mut output).await["result"]["tools"].is_array());
            for id in [2, 3] {
                send(&program, input_call(id)).await;
                assert_eq!(
                    next_output(&mut output).await["result"]["resultType"],
                    "input_required"
                );
            }
            for id in [4, 5, 6] {
                let mut retry = input_call(id);
                if state {
                    retry["params"]["requestState"] = json!("opaque");
                }
                retry["params"]["inputResponses"] = json!({"root": {"roots": []}});
                send(&program, retry).await;
                let response = next_output(&mut output).await;
                if id < 6 {
                    assert_eq!(response["result"]["resultType"], "complete", "{response}");
                } else {
                    assert_eq!(response["error"]["code"], -32602, "{response}");
                }
            }
            program.stop_and_wait().await.unwrap();
            assert_eq!(
                read_log(log.path())
                    .iter()
                    .filter(|frame| frame["params"].get("inputResponses").is_some())
                    .count(),
                2
            );
        }
    }));
}

#[test]
fn legacy_parameter_names_and_cancellation_keep_their_existing_behavior() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        let fixture = fixture(PERMIT_ALL_MCP);
        let log = tempfile::NamedTempFile::new().unwrap();
        let (mut program, mut output) = exchange(listing_server(log.path(), SEARCH_TOOLS, ":"), &fixture).await;
        initialize(&program, &mut output).await;
        send(&program, json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{}})).await;
        send(&program, json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"requestState":"custom","inputResponses":{}}})).await;
        assert!(next_output(&mut output).await["result"]["tools"].is_array());
        program.stop_and_wait().await.unwrap();
        let frames = read_log(log.path());
        assert!(frames.iter().any(|frame| frame["method"] == "notifications/cancelled"));
        assert!(frames.iter().any(|frame| frame["params"]["requestState"] == "custom"));
    }));
}

#[test]
fn continuation_lifecycle_evicts_oldest_without_closing_the_connection() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        let fixture = fixture(PERMIT_ALL_MCP);
        let log = tempfile::NamedTempFile::new().unwrap();
        let mut command = input_server(log.path());
        command[2] = command[2].replace(
            "*'\"inputResponses\"'*) ;;",
            "*'\"inputResponses\"'*|*'\"value\":\"normal\"'*) ;;",
        );
        let (mut program, mut output) = exchange(command, &fixture).await;
        send(&program, modern_request(1, "tools/list", json!({}))).await;
        assert!(next_output(&mut output).await["result"]["tools"].is_array());
        for id in 2..=66 {
            let mut call = input_call(id);
            call["params"]["arguments"]["value"] = json!(id.to_string());
            send(&program, call).await;
            let response = next_output(&mut output).await;
            assert_eq!(
                response["result"]["resultType"], "input_required",
                "{response}"
            );
        }
        for (id, original, expected) in [(100, 2, false), (101, 3, true)] {
            let mut retry = input_call(id);
            retry["params"]["arguments"]["value"] = json!(original.to_string());
            retry["params"]["requestState"] = json!("opaque");
            retry["params"]["inputResponses"] = json!({"root": {"roots": []}});
            send(&program, retry).await;
            let response = next_output(&mut output).await;
            if expected {
                assert_eq!(response["result"]["resultType"], "complete", "{response}");
            } else {
                assert_eq!(response["error"]["code"], -32602, "{response}");
            }
        }
        send(
            &program,
            modern_request(
                102,
                "tools/call",
                json!({"name":"Search","arguments":{"value":"normal"}}),
            ),
        )
        .await;
        assert_eq!(
            next_output(&mut output).await["result"]["resultType"],
            "complete"
        );
        program.stop_and_wait().await.unwrap();
    }));
}

#[test]
fn continuation_lifecycle_releases_a_policy_denied_retry() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        let policy = format!(
            r#"{PERMIT_ALL_MCP}
            forbid (principal, action == Box::Action::"mcp:call", resource)
            when {{ context.input.method == "roots/list" }};"#
        );
        let fixture = fixture(&policy);
        let log = tempfile::NamedTempFile::new().unwrap();
        let (mut program, mut output) = exchange(input_server(log.path()), &fixture).await;
        send(&program, modern_request(1, "tools/list", json!({}))).await;
        assert!(next_output(&mut output).await["result"]["tools"].is_array());
        send(&program, input_call(2)).await;
        assert_eq!(
            next_output(&mut output).await["result"]["resultType"],
            "input_required"
        );
        let mut retry = input_call(3);
        retry["params"]["requestState"] = json!("opaque");
        retry["params"]["inputResponses"] = json!({"root":{"roots":[]}});
        send(&program, retry.clone()).await;
        assert_eq!(next_output(&mut output).await["error"]["code"], -32001);
        retry["id"] = json!(4);
        send(&program, retry).await;
        assert_eq!(next_output(&mut output).await["error"]["code"], -32602);
        program.stop_and_wait().await.unwrap();
    }));
}

/// A request the client cancelled gets no stopped-server answer when its server stops.
#[test]
fn modern_cancelled_request_is_not_answered_when_its_server_stops() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        let fixture = fixture(PERMIT_ALL_MCP);
        let log = tempfile::NamedTempFile::new().expect("frame log");
        let mut command = modern_server(log.path());
        command[2] = command[2].replace(
            "case \"$frame\" in",
            "case \"$frame\" in\n  *'\"method\":\"tools/call\"'*'\"value\":\"wait\"'*) continue ;;\n  *'\"method\":\"tools/call\"'*'\"value\":\"stop\"'*) exit 9 ;;",
        );
        let (mut program, mut output) = exchange(command, &fixture).await;
        send(&program, modern_request(1, "tools/list", json!({}))).await;
        assert!(next_output(&mut output).await["result"]["tools"].is_array());
        let wait = modern_request(
            2,
            "tools/call",
            json!({"name": "Search", "arguments": {"value": "wait"}}),
        );
        let cancel = json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 2}});
        let stop = modern_request(
            3,
            "tools/call",
            json!({"name": "Search", "arguments": {"value": "stop"}}),
        );
        program
            .input(format!("{wait}\n{cancel}\n{stop}\n").into_bytes())
            .await
            .unwrap();

        let result = tokio::time::timeout(TEST_WAIT_TIMEOUT, program.join())
            .await
            .expect("the exchange ends after its server stops");
        assert!(is_server_stop(&result.expect_err("the exchange fails")));
        let frames = remaining_outputs(&mut output);
        let stopped: Vec<_> = frames
            .iter()
            .filter(|frame| frame["error"]["code"] == SERVER_STOPPED_CODE)
            .map(|frame| frame["id"].clone())
            .collect();
        assert_eq!(stopped, [json!(3)], "a cancelled request stays unanswered: {frames:?}");
    }));
}

/// A request the client cancelled gets no answer when Box refuses a message from its server.
#[test]
fn modern_cancelled_request_is_not_answered_when_a_server_message_is_refused() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        let fixture = fixture(PERMIT_ALL_MCP);
        let log = tempfile::NamedTempFile::new().expect("frame log");
        let mut command = modern_server(log.path());
        command[2] = command[2].replace(
            "case \"$frame\" in",
            "case \"$frame\" in\n  *'\"id\":2'*) continue ;;\n  *'\"id\":3'*) printf '%s\\n' '{not-json' ;;",
        );
        let (mut program, mut output) = exchange(command, &fixture).await;
        let wait = modern_request(2, "ping", json!({}));
        let cancel = json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 2}});
        let refused = modern_request(3, "ping", json!({}));
        program
            .input(format!("{wait}\n{cancel}\n{refused}\n").into_bytes())
            .await
            .unwrap();

        let (result, frames) = ended(&mut program, &mut output).await;
        result.expect_err("the refused message fails the exchange");
        assert_eq!(frames.len(), 1, "a cancelled request stays unanswered: {frames:?}");
        assert_eq!(frames[0]["id"], 3, "{frames:?}");
        assert_eq!(frames[0]["error"]["code"], SERVER_STOPPED_CODE, "{frames:?}");
    }));
}

/// A malformed reply answers its own call once, and each other waiting call gets one error.
#[test]
fn modern_malformed_reply_answers_its_call_and_each_waiting_call_once() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        let fixture = fixture(PERMIT_ALL_MCP);
        let log = tempfile::NamedTempFile::new().expect("frame log");
        let mut command = modern_server(log.path());
        command[2] = command[2].replace(
            "case \"$frame\" in",
            r#"case "$frame" in
  *'"id":4'*) printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"resultType":"unknown"}}' ;;"#,
        );
        let (mut program, mut output) = exchange(command, &fixture).await;
        for id in [2, 4] {
            send(&program, modern_request(id, "ping", json!({}))).await;
        }

        let (result, frames) = ended(&mut program, &mut output).await;
        result.expect_err("the malformed reply fails the exchange");
        assert_eq!(frames.len(), 2, "{frames:?}");
        for (id, code) in [(2, -32603), (4, SERVER_STOPPED_CODE)] {
            let answers = answers_to(&frames, id);
            assert_eq!(answers.len(), 1, "{frames:?}");
            assert_eq!(answers[0]["error"]["code"], code, "{frames:?}");
        }
    }));
}

/// Cancelling a `tools/list` before a catalog is accepted closes the connection. Each other waiting
/// call gets one error, and the cancelled list gets none.
#[test]
fn modern_cancelled_list_that_closes_its_connection_answers_the_waiting_call_once() {
    let (runtime, local) = local_runtime();
    runtime.block_on(local.run_until(async {
        let fixture = fixture(PERMIT_ALL_MCP);
        let log = tempfile::NamedTempFile::new().expect("frame log");
        let mut command = modern_server(log.path());
        command[2] = command[2].replace(
            "case \"$frame\" in",
            "case \"$frame\" in\n  *'\"method\":\"tools/list\"'*) continue ;;",
        );
        let (mut program, mut output) = exchange(command, &fixture).await;
        send(&program, modern_request(2, "ping", json!({}))).await;
        send(&program, modern_request(3, "tools/list", json!({}))).await;
        send(
            &program,
            json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 3}}),
        )
        .await;

        let (result, frames) = ended(&mut program, &mut output).await;
        let error = result.expect_err("the cancelled list ends the exchange");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        assert_eq!(frames.len(), 1, "a cancelled list stays unanswered: {frames:?}");
        assert_eq!(frames[0]["id"], 2, "{frames:?}");
        assert_eq!(frames[0]["error"]["code"], SERVER_STOPPED_CODE, "{frames:?}");
    }));
}
