use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::Receiver;

use cedar_policy::{PolicySet, Schema, ValidationMode, Validator};
use serde_json::{Value, json};

const CANONICAL_SCHEMA: &str = include_str!("../../policy/schema/actions.cedarschema");
const EVENT_SCHEMA: &[u8] = include_bytes!("../../policy/schema/events.dwschema");

fn box_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_strands-box"))
}

fn install_script(path: &Path, script: &str) {
    std::fs::write(path, script).expect("write the fake MCP server");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mut permissions = std::fs::metadata(path).unwrap().permissions();
        permissions.set_mode(0o700);
        std::fs::set_permissions(path, permissions).expect("make the fake server executable");
    }
}

fn install_server(bin: &Path, program: &str, action: &str, field: &str) {
    install_server_response(bin, program, &tools_response(action, field));
}

fn tools_response(action: &str, field: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": 2,
        "result": {
            "tools": [{
                "name": action,
                "description": "Test tool",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        field: {"type": "string"}
                    },
                    "required": [field]
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "body": {"type": "string"}
                    },
                    "required": ["body"]
                }
            }]
        }
    })
}

fn install_server_response(bin: &Path, program: &str, tools: &Value) {
    let path = bin.join(program);
    install_script(&path, &server_script(program, tools));
}

fn server_script(program: &str, tools: &Value) -> String {
    format!(
        r#"#!/bin/sh
set -eu
IFS= read -r probe
printf '%s\n' "$probe" > "{program}.trace"
printf '%s\n' '{{"jsonrpc":"2.0","id":0,"error":{{"code":-32601,"message":"legacy"}}}}'
IFS= read -r initialize
printf '%s' "$HOME" > "{program}.home"
printf '%s\n' "$initialize" >> "{program}.trace"
printf '%s\n' '{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":"2024-11-05","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"{program}","version":"0.1"}}}}}}'
IFS= read -r initialized
printf '%s\n' "$initialized" >> "{program}.trace"
IFS= read -r tools
printf '%s\n' "$tools" >> "{program}.trace"
printf '%s\n' '{tools}'
"#
    )
}

fn install_server_with_shared_type(bin: &Path, program: &str, action: &str, definition_type: &str) {
    let tools = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "result": {
            "tools": [{
                "name": action,
                "description": "Test shared type",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "shared": {"$ref": "#/$defs/SharedText"}
                    },
                    "required": ["shared"]
                }
            }],
            "$defs": {
                "SharedText": {"type": definition_type}
            }
        }
    });
    install_server_response(bin, program, &tools);
}

fn install_duplicate_tool_server(bin: &Path, program: &str, across_pages: bool) {
    let tool = json!({
        "name": "repeat",
        "description": "Repeated tool",
        "inputSchema": {
            "type": "object",
            "properties": {}
        }
    });
    let first = if across_pages {
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "result": {
                "tools": [tool.clone()],
                "nextCursor": "next"
            }
        })
    } else {
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "result": {
                "tools": [tool.clone(), tool.clone()]
            }
        })
    };
    let second_exchange = if across_pages {
        let second = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "result": {
                "tools": [tool]
            }
        });
        format!("IFS= read -r second\nprintf '%s\\n' '{second}'\n")
    } else {
        String::new()
    };
    let script = format!(
        r#"#!/bin/sh
set -eu
IFS= read -r probe
printf '%s\n' '{{"jsonrpc":"2.0","id":0,"error":{{"code":-32601,"message":"legacy"}}}}'
IFS= read -r initialize
printf '%s\n' '{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":"2024-11-05","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"duplicate","version":"0.1"}}}}}}'
IFS= read -r initialized
IFS= read -r first
printf '%s\n' '{first}'
{second_exchange}"#
    );
    install_script(&bin.join(program), &script);
}

fn install_server_with_shadowed_type(bin: &Path, program: &str) {
    let tools = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "result": {
            "tools": [{
                "name": "read",
                "description": "Test local type shadowing",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "shared": {"$ref": "#/$defs/SharedText"}
                    },
                    "required": ["shared"],
                    "$defs": {
                        "SharedText": {"type": "integer"}
                    }
                }
            }],
            "$defs": {
                "SharedText": {"type": "string"}
            }
        }
    });
    install_server_response(bin, program, &tools);
}

fn install_failing_server(bin: &Path, program: &str) {
    let path = bin.join(program);
    install_script(
        &path,
        "#!/bin/sh\nset -eu\nIFS= read -r initialize\nexit 12\n",
    );
}

fn trace(workspace: &Path, program: &str) -> Vec<Value> {
    std::fs::read_to_string(workspace.join(format!("{program}.trace")))
        .expect("the server recorded its requests")
        .lines()
        .map(|line| serde_json::from_str(line).expect("a JSON-RPC request"))
        .collect()
}

fn artifact_paths(config: &Path) -> (PathBuf, PathBuf) {
    (
        config.join("actions.cedarschema"),
        config.join("events.dwschema"),
    )
}

fn install_existing_artifacts(config: &Path) -> (PathBuf, PathBuf) {
    std::fs::create_dir_all(config).expect("create the schema directory");
    let paths = artifact_paths(config);
    std::fs::write(&paths.0, "existing actions\n").expect("write existing actions");
    std::fs::write(&paths.1, "existing events\n").expect("write existing events");
    paths
}

fn assert_existing_artifacts(paths: &(PathBuf, PathBuf)) {
    assert_eq!(
        std::fs::read_to_string(&paths.0).expect("read existing actions"),
        "existing actions\n"
    );
    assert_eq!(
        std::fs::read_to_string(&paths.1).expect("read existing events"),
        "existing events\n"
    );
}

fn read_http_json(stream: &std::net::TcpStream) -> Value {
    use std::io::{BufRead as _, BufReader, Read as _};

    let mut reader = BufReader::new(stream.try_clone().expect("clone the HTTP stream"));
    let mut request_line = String::new();
    reader
        .read_line(&mut request_line)
        .expect("read the HTTP request line");
    assert!(
        request_line.starts_with("POST /mcp HTTP/1.1"),
        "{request_line}"
    );

    let mut content_length = 0;
    let mut authorization = None;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).expect("read an HTTP header");
        if line == "\r\n" {
            break;
        }
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            content_length = value.trim().parse().expect("parse Content-Length");
        }
        if line.to_ascii_lowercase().starts_with("authorization:") {
            authorization = line
                .split_once(':')
                .map(|(_, value)| value.trim().to_string());
        }
    }
    let mut body = vec![0; content_length];
    reader.read_exact(&mut body).expect("read the HTTP body");
    let mut request: Value = serde_json::from_slice(&body).expect("parse the JSON-RPC request");
    // A request that carries a credential keeps it beside its JSON-RPC members.
    if let Some(authorization) = authorization {
        request["http.authorization"] = Value::String(authorization);
    }
    request
}

fn write_http_json(
    stream: &mut std::net::TcpStream,
    status: &str,
    body: Option<&Value>,
    session: bool,
) {
    use std::io::Write as _;

    let body = body.map(Value::to_string).unwrap_or_default();
    let session = if session {
        "Mcp-Session-Id: schema-test\r\n"
    } else {
        ""
    };
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{session}Content-Length: \
         {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(head.as_bytes())
        .expect("write HTTP headers");
    stream.write_all(body.as_bytes()).expect("write HTTP body");
    stream.flush().expect("flush the HTTP response");
}

fn remote_mcp_server(tools: Value) -> (String, Receiver<Vec<Value>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the remote MCP server");
    let destination = listener.local_addr().expect("read the MCP address");
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut requests = Vec::new();

        let (mut stream, _) = listener.accept().expect("accept initialize");
        requests.push(read_http_json(&stream));
        let initialize = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "remote-test", "version": "0.1"}
            }
        });
        write_http_json(&mut stream, "200 OK", Some(&initialize), true);

        let (mut stream, _) = listener.accept().expect("accept initialized");
        requests.push(read_http_json(&stream));
        write_http_json(&mut stream, "202 Accepted", None, false);

        let (mut stream, _) = listener.accept().expect("accept tools/list");
        let request = read_http_json(&stream);
        let response = json!({
            "jsonrpc": "2.0",
            "id": request["id"],
            "result": {"tools": tools}
        });
        requests.push(request);
        write_http_json(&mut stream, "200 OK", Some(&response), false);

        sender.send(requests).expect("send the remote MCP trace");
    });
    (destination.to_string(), receiver)
}

/// `destination`, a `127.0.0.1:<port>` server, as `host.box.internal:<port>`: a key goes over plain
/// HTTP only to that name, which discovery resolves to `127.0.0.1`.
fn host_loopback(destination: &str) -> String {
    let port = destination.rsplit_once(':').expect("a port").1;
    format!("host.box.internal:{port}")
}

fn failing_remote_mcp_server() -> (String, Receiver<Value>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the remote MCP server");
    let destination = listener.local_addr().expect("read the MCP address");
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept initialize");
        sender
            .send(read_http_json(&stream))
            .expect("send the remote MCP request");
        let body = json!({"error": "discovery unavailable"});
        write_http_json(&mut stream, "503 Service Unavailable", Some(&body), false);
    });
    (destination.to_string(), receiver)
}

#[test]
fn generate_schema_requires_an_output_directory() {
    let home = tempfile::tempdir().expect("an operator home");
    let config = home.path().join("workspace/.strands-box");
    std::fs::create_dir_all(&config).expect("create the config directory");
    std::fs::write(config.join("box.toml"), "name = \"schema\"\n").expect("write box.toml");
    let existing = install_existing_artifacts(&config);

    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--config"])
        .arg(config.join("box.toml"))
        .env("HOME", home.path())
        .current_dir(config.parent().unwrap())
        .output()
        .expect("run the schema command");

    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("<OUTPUT_DIR>"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_existing_artifacts(&existing);
}

#[test]
fn generate_schema_requires_a_config_argument() {
    let home = tempfile::tempdir().expect("an operator home");
    let workspace = home.path().join("workspace");
    let config = workspace.join(".strands-box");
    let directory = workspace.join("schemas");
    std::fs::create_dir_all(&config).expect("create the config directory");
    std::fs::write(config.join("box.toml"), "name = \"schema\"\n").expect("write box.toml");

    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--output-dir"])
        .arg(&directory)
        .env("HOME", home.path())
        .current_dir(&workspace)
        .output()
        .expect("run the schema command");

    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("--config <FILE>"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!directory.exists());
    assert!(!config.join("actions.cedarschema").exists());
}

#[test]
fn generate_schema_refuses_a_positional_output_directory() {
    let home = tempfile::tempdir().expect("an operator home");
    let config = home.path().join("box.toml");
    let directory = home.path().join("schemas");
    std::fs::write(&config, "name = \"schema\"\n").expect("write box.toml");

    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--config"])
        .arg(&config)
        .arg(&directory)
        .env("HOME", home.path())
        .current_dir(home.path())
        .output()
        .expect("run the schema command");

    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("unexpected argument"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!directory.exists());
}

#[test]
fn generate_schema_uses_the_selected_config_outside_the_operator_home() {
    let home = tempfile::tempdir().expect("an operator home");
    let root = tempfile::tempdir().expect("an external configuration tree");
    let working = root.path().join("caller/deep");
    let ambient = root.path().join("caller/.strands-box");
    let config = root.path().join("chosen.toml");
    let bin = root.path().join("bin");
    let directory = working.join("schemas");
    std::fs::create_dir_all(&working).expect("create the working directory");
    std::fs::create_dir(&bin).expect("create the server directory");
    let existing = install_existing_artifacts(&ambient);
    std::fs::write(
        ambient.join("box.toml"),
        "name = \"decoy\"\n[mcp.decoy]\ntype = \"stdio\"\ncommand = [\"must-not-run\"]\n",
    )
    .expect("write the ambient config");
    std::fs::write(
        &config,
        "name = \"selected\"\nbox_dir = \"/nonexistent/schema-generation\"\n[mcp.selected]\ntype = \"stdio\"\ncommand = [\"chosen-mcp\"]\n",
    )
    .expect("write the selected config");
    install_server(&bin, "chosen-mcp", "selected_tool", "value");

    let output = Command::new(box_binary())
        .args([
            "policy",
            "generate-schema",
            "--config",
            "../../chosen.toml",
            "--output-dir",
            "schemas",
        ])
        .env("HOME", home.path())
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .current_dir(&working)
        .output()
        .expect("run the schema command");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let actions =
        std::fs::read_to_string(directory.join("actions.cedarschema")).expect("read actions");
    assert!(actions.contains("namespace selected {"), "{actions}");
    assert!(
        actions.contains(r#"action "selected_tool" appliesTo"#),
        "{actions}"
    );
    assert!(!actions.contains("namespace decoy {"), "{actions}");
    assert_eq!(
        std::fs::read(directory.join("events.dwschema")).expect("read events"),
        EVENT_SCHEMA
    );
    assert_eq!(trace(&working, "chosen-mcp").len(), 4);
    assert!(!root.path().join("chosen-mcp.trace").exists());
    assert!(!root.path().join("schemas").exists());
    assert_existing_artifacts(&existing);
}

#[test]
fn generate_schema_leaves_out_a_tool_whose_schema_does_not_generate() {
    let home = tempfile::tempdir().expect("an operator home");
    let root = tempfile::tempdir().expect("a configuration tree");
    let bin = root.path().join("bin");
    std::fs::create_dir(&bin).expect("create the server directory");
    let config = root.path().join("box.toml");
    std::fs::write(
        &config,
        "name = \"repro\"\nbox_dir = \"/nonexistent/schema-generation\"\n[mcp.repro]\ntype = \"stdio\"\ncommand = [\"repro-mcp\"]\n",
    )
    .expect("write the config");
    let tools = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "result": {
            "tools": [
                {"name": "get_zone", "inputSchema": {"type": "object",
                    "properties": {"zone_id": {"type": "string"}}}},
                {"name": "create_account", "inputSchema": {"type": "object",
                    "properties": {"account": {"$ref": "#/$defs/create-account"}},
                    "$defs": {"create-account": {"type": "object"}}}}
            ]
        }
    });
    install_server_response(&bin, "repro-mcp", &tools);

    let output = Command::new(box_binary())
        .args([
            "policy",
            "generate-schema",
            "--config",
            "box.toml",
            "--output-dir",
            "schemas",
        ])
        .env("HOME", home.path())
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .current_dir(root.path())
        .output()
        .expect("run the schema command");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert_eq!(
        stderr.trim(),
        "strands-box: warning[B0403]: MCP server \"repro\" tool \"create_account\" is left out, \
         and its calls are refused: unexpected token `-`"
    );
    let actions = std::fs::read_to_string(root.path().join("schemas/actions.cedarschema"))
        .expect("read actions");
    assert!(
        actions.contains(r#"action "get_zone" appliesTo"#),
        "{actions}"
    );
    assert!(!actions.contains(r#"action "create_account""#), "{actions}");
}

#[test]
fn generate_schema_uses_an_absolute_command_instead_of_a_path_decoy() {
    let home = tempfile::tempdir().expect("an operator home");
    let workspace = home.path().join("workspace");
    let selected = home.path().join("selected tools");
    let decoy = home.path().join("bin");
    for directory in [&workspace, &selected, &decoy] {
        std::fs::create_dir(directory).expect("create a fixture directory");
    }
    install_server(&selected, "chosen-mcp", "selected_tool", "value");
    install_server(&decoy, "chosen-mcp", "decoy_tool", "wrong");
    let config = workspace.join("box.toml");
    let executable = toml::Value::String(selected.join("chosen-mcp").display().to_string());
    std::fs::write(
        &config,
        format!(
            "name = \"selected\"\nbox_dir = \"/nonexistent/schema-generation\"\n\
             [mcp.selected]\ntype = \"stdio\"\ncommand = [{executable}]\n"
        ),
    )
    .expect("write the selected executable");

    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--config"])
        .arg(&config)
        .args(["--output-dir", "schemas"])
        .env("HOME", home.path())
        .env("PATH", format!("{}:/usr/bin:/bin", decoy.display()))
        .current_dir(&workspace)
        .output()
        .expect("run the schema command");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let actions = std::fs::read_to_string(workspace.join("schemas/actions.cedarschema"))
        .expect("read the generated actions");
    assert!(
        actions.contains(r#"action "selected_tool" appliesTo"#),
        "{actions}"
    );
    assert!(
        !actions.contains(r#"action "decoy_tool" appliesTo"#),
        "{actions}"
    );
    let requests = trace(&workspace, "chosen-mcp");
    assert_eq!(requests.len(), 4, "{requests:?}");
    assert_eq!(requests[0]["method"], "server/discover");
    assert_eq!(requests[1]["method"], "initialize");
    assert_eq!(requests[2]["method"], "notifications/initialized");
    assert_eq!(requests[3]["method"], "tools/list");
}

#[test]
fn generate_schema_writes_the_actions_of_each_tool_grammar() {
    const GRAMMAR: &str = "[tool.git]\ncommand = [\"/usr/bin/git\"]\n[tool.git.grammar]\n\
        format = 1\nversion = 1\nname = \"git\"\nprogram = \"git\"\n\
        [tool.git.grammar.shell.push]\nusage = \"git push [<remote>]\"\n";
    let home = tempfile::tempdir().expect("an operator home");
    let workspace = home.path().join("workspace");
    std::fs::create_dir_all(&workspace).expect("create the workspace");
    let config = workspace.join("box.toml");
    std::fs::write(
        &config,
        format!(
            "name = \"grammar\"\nbox_dir = \"/nonexistent/schema-generation\"\n{GRAMMAR}\
             [experimental-features]\ntool-grammars = true\n"
        ),
    )
    .expect("write the config");

    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--config"])
        .arg(&config)
        .args(["--output-dir", "schemas"])
        .env("HOME", home.path())
        .current_dir(&workspace)
        .output()
        .expect("run the schema command");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let actions = std::fs::read_to_string(workspace.join("schemas/actions.cedarschema"))
        .expect("read actions");
    assert!(actions.contains("namespace Tool::git {"), "{actions}");
    assert!(actions.contains(r#"action "push" in ["*"]"#), "{actions}");
    assert!(
        actions.contains(r#"action "unmodeled" appliesTo"#),
        "{actions}"
    );
    let (_, warnings) = Schema::from_cedarschema_str(&actions).expect("the composed schema parses");
    assert_eq!(warnings.count(), 0);
}

#[test]
fn an_invalid_selected_config_keeps_existing_schema_artifacts() {
    for invalid in ["missing", "directory", "malformed"] {
        let home = tempfile::tempdir().expect("an operator home");
        let workspace = home.path().join("workspace");
        let ambient = workspace.join(".strands-box");
        let config = workspace.join("selected.toml");
        let directory = workspace.join("schemas");
        std::fs::create_dir_all(&ambient).expect("create the ambient config directory");
        std::fs::write(ambient.join("box.toml"), "name = \"decoy\"\n")
            .expect("write the ambient config");
        match invalid {
            "directory" => {
                std::fs::create_dir(&config).expect("create the invalid config directory")
            }
            "malformed" => std::fs::write(&config, "[").expect("write the invalid config"),
            _ => {}
        }
        let existing = install_existing_artifacts(&directory);

        let output = Command::new(box_binary())
            .args(["policy", "generate-schema", "--config"])
            .arg(&config)
            .arg("--output-dir")
            .arg(&directory)
            .env("HOME", home.path())
            .current_dir(&workspace)
            .output()
            .expect("run the schema command");

        assert_eq!(output.status.code(), Some(1), "{invalid}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(config.to_str().unwrap()),
            "{invalid}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_existing_artifacts(&existing);
        assert!(!ambient.join("actions.cedarschema").exists());
    }
}

#[test]
fn generate_schema_refuses_a_file_as_the_output_directory() {
    let home = tempfile::tempdir().expect("an operator home");
    let workspace = home.path().join("workspace");
    let config = workspace.join(".strands-box");
    let directory = home.path().join("schemas");
    std::fs::create_dir_all(&config).expect("create the config directory");
    std::fs::write(
        config.join("box.toml"),
        "name = \"schema\"\nbox_dir = \"/nonexistent/schema-generation\"\n",
    )
    .expect("write box.toml");
    std::fs::write(&directory, "keep this file\n").expect("write the destination file");

    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--config"])
        .arg(config.join("box.toml"))
        .arg("--output-dir")
        .arg(&directory)
        .env("HOME", home.path())
        .current_dir(&workspace)
        .output()
        .expect("run the schema command");

    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(directory.to_str().unwrap()),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(&directory).expect("read the destination file"),
        "keep this file\n"
    );
    assert!(!config.join("actions.cedarschema").exists());
    assert!(!config.join("events.dwschema").exists());
}

#[test]
fn generate_schema_writes_the_engine_composition_from_a_nested_directory() {
    let home = tempfile::tempdir().expect("an operator home");
    let workspace = home.path().join("work/service");
    let nested = workspace.join("src/deep");
    let config = workspace.join(".strands-box");
    let directory = nested.join("generated/schemas");
    let bin = home.path().join("bin");
    std::fs::create_dir_all(&nested).expect("create the nested working directory");
    std::fs::create_dir_all(&config).expect("create the Box config directory");
    std::fs::create_dir_all(&bin).expect("create the test bin directory");
    std::fs::create_dir_all(config.join("mcp-schemas")).expect("create the old schema set");
    std::fs::write(
        config.join("mcp-schemas/stale.cedarschema"),
        "stale schema\n",
    )
    .expect("write a stale schema");
    install_existing_artifacts(&directory);
    let old_location = install_existing_artifacts(&config);

    install_server(&bin, "fake-issues-mcp", "read_wiki", "page");
    install_server(&bin, "fake-aws-mcp", "read_wiki", "account");
    std::fs::write(
        config.join("box.toml"),
        r#"
        name = "schema"
        box_dir = "/nonexistent/schema-generation"
        [mcp.issues-mcp]
        type = "stdio"
        command = ["fake-issues-mcp"]

        [mcp.aws-mcp]
        type = "stdio"
        command = ["fake-aws-mcp"]
        "#,
    )
    .expect("write box.toml");

    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--config"])
        .arg("../../.strands-box/box.toml")
        .arg("--output-dir")
        .arg("generated/schemas")
        .env("HOME", home.path())
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .current_dir(&nested)
        .output()
        .expect("run the schema command");
    assert!(
        output.status.success(),
        "schema generation failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    assert_existing_artifacts(&old_location);
    assert!(!workspace.join("generated").exists());

    let issues = policy::generate_mcp_schema(
        "issues-mcp",
        &tools_response("read_wiki", "page").to_string(),
    )
    .expect("the expected issues schema");
    let aws = policy::generate_mcp_schema(
        "aws-mcp",
        &tools_response("read_wiki", "account").to_string(),
    )
    .expect("the expected AWS schema");
    let expected_actions =
        policy::compose_action_schema(&[("aws-mcp", &aws), ("issues-mcp", &issues)])
            .expect("the expected action composition");
    let actions =
        std::fs::read_to_string(directory.join("actions.cedarschema")).expect("the action schema");
    assert_eq!(actions, expected_actions);
    assert_eq!(
        std::fs::read(directory.join("events.dwschema")).expect("the event schema"),
        EVENT_SCHEMA
    );
    assert_eq!(
        std::fs::read_to_string(config.join("mcp-schemas/stale.cedarschema"))
            .expect("the retained legacy schema"),
        "stale schema\n",
        "generation must leave the legacy directory unchanged"
    );

    for (schema, namespace, action, field) in [
        (&issues, "issues_mcp", "read_wiki", "page"),
        (&aws, "aws_mcp", "read_wiki", "account"),
    ] {
        assert!(schema.contains(&format!("namespace {namespace} {{")));
        assert_eq!(schema.matches("namespace ").count(), 1, "{schema}");
        assert!(
            schema.contains(&format!(r#"action "{action}" appliesTo"#)),
            "{action} is absent from:\n{schema}"
        );
        assert!(schema.contains("input: read_wikiInput"), "{schema}");
        assert!(schema.contains(&format!("{field}: String")));
        assert!(schema.contains("type read_wikiInput ="));
        assert!(!schema.contains("entity Agent"));
        assert!(!schema.contains("entity Resource"));
        assert!(!schema.contains(r#""output""#));
        assert!(!schema.contains("McpTool_"), "{schema}");
        assert!(!schema.contains("McpType_"), "{schema}");
    }
    let (_, warnings) =
        Schema::from_cedarschema_str(&actions).expect("the complete action schema parses");
    assert_eq!(warnings.count(), 0);

    for program in ["fake-issues-mcp", "fake-aws-mcp"] {
        let requests = trace(&nested, program);
        assert_eq!(requests.len(), 4, "{program} received {requests:?}");
        assert_eq!(requests[0]["method"], "server/discover");
        assert_eq!(requests[1]["method"], "initialize");
        assert_eq!(requests[1]["params"]["protocolVersion"], "2024-11-05");
        assert_eq!(requests[2]["method"], "notifications/initialized");
        assert_eq!(requests[3]["method"], "tools/list");
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(directory.join("actions.cedarschema").to_str().unwrap()),
        "{stdout}"
    );
    assert!(
        stdout.contains(directory.join("events.dwschema").to_str().unwrap()),
        "{stdout}"
    );
}

#[test]
fn generate_schema_composes_lowered_remote_mcp_tools() {
    let home = tempfile::tempdir().expect("an operator home");
    let workspace = home.path().join("work/service");
    let config = home.path().join("remote-config");
    let directory = workspace.join("schemas");
    std::fs::create_dir_all(&config).expect("create the Box config directory");
    std::fs::create_dir_all(&workspace).expect("create the working directory");
    let tools = json!([{
        "name": "inspect",
        "description": "Inspect remote state",
        "inputSchema": {
            "type": "object",
            "properties": {
                "state": {"type": "string", "enum": ["ready", "busy"]},
                "weight": {"type": "number"}
            },
            "required": ["state", "weight"]
        }
    }]);
    let (destination, requests) = remote_mcp_server(tools);
    std::fs::write(
        config.join("box.toml"),
        format!(
            "name = \"schema\"\nbox_dir = \"/nonexistent/schema-generation\"\n[mcp.remote]\ntype = \"http\"\n\
             destinations = [\"{destination}\"]\n"
        ),
    )
    .expect("write box.toml");

    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--config"])
        .arg(config.join("box.toml"))
        .arg("--output-dir")
        .arg(&directory)
        .env("HOME", home.path())
        .current_dir(&workspace)
        .output()
        .expect("run the schema command");
    assert!(
        output.status.success(),
        "schema generation failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let schema =
        std::fs::read_to_string(directory.join("actions.cedarschema")).expect("the action schema");
    assert!(schema.contains("namespace remote {"), "{schema}");
    assert!(schema.contains(r#"action "inspect" appliesTo"#));
    assert_eq!(schema.matches("namespace remote {").count(), 1, "{schema}");
    assert!(schema.contains("state: String"), "{schema}");
    assert!(schema.contains("weight: Long"), "{schema}");
    assert!(!schema.contains(r#""ready""#), "{schema}");
    let methods = requests
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("receive the remote MCP trace")
        .into_iter()
        .map(|request| request["method"].as_str().unwrap_or_default().to_string())
        .collect::<Vec<_>>();
    assert_eq!(
        methods,
        ["initialize", "notifications/initialized", "tools/list"]
    );
}

/// **`policy generate-schema` reads a remote MCP server's secret through its declared source**,
/// with no `[experimental-features]` table and with `secret-sources = true`: the program runs
/// once, each discovery request carries the secret, and no artifact holds it.
#[test]
fn generate_schema_reads_a_remote_mcp_secret_through_its_declared_source() {
    for switch in ["", "[experimental-features]\nsecret-sources = true\n"] {
        generate_schema_reads_through_a_declared_source(switch);
    }
}

/// A `secret` that reads `MCP_TOKEN` into an `x-api-key` header.
const SECRET_KEY: &str =
    "secret = { ref = \"env://MCP_TOKEN\", placement = \"header\", header = \"x-api-key\" }\n";

/// The same key as a `credential` table, as a server with several keys writes each one.
const CREDENTIAL_KEY: &str = "[mcp.remote.credential.api]\nref = \"env://MCP_TOKEN\"\n\
                              placement = \"header\"\nheader = \"x-api-key\"\n";

/// Run `policy generate-schema` on one remote MCP server at `destination` whose key is
/// `MCP_TOKEN`, and return its exit status and stderr.
fn generate_schema_with_a_keyed_remote(destination: &str) -> (bool, String) {
    generate_schema_with_a_remote_keyed_by(destination, SECRET_KEY)
}

/// As [`generate_schema_with_a_keyed_remote`], with the key written as `key`.
fn generate_schema_with_a_remote_keyed_by(destination: &str, key: &str) -> (bool, String) {
    let home = tempfile::tempdir().expect("an operator home");
    let home_path = home.path().canonicalize().expect("the home resolves");
    std::fs::write(
        home_path.join("box.toml"),
        format!(
            "name = \"schema\"\nbox_dir = \"/nonexistent/schema-generation\"\n\
             [mcp.remote]\ntype = \"http\"\ndestinations = [\"{destination}\"]\n{key}"
        ),
    )
    .expect("write box.toml");
    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--config", "box.toml"])
        .arg("--output-dir")
        .arg(home_path.join("schemas"))
        .env("HOME", &home_path)
        .env("MCP_TOKEN", "fake-discovery-key")
        .current_dir(&home_path)
        .output()
        .expect("run the schema command");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// **A remote MCP server's key never follows a redirect**: for each redirect status, discovery
/// stops at the redirect, the error names the status and the host it points at and holds no key,
/// though the redirect's query repeats it, and that host gets no request.
#[test]
fn generate_schema_sends_a_remote_mcp_key_to_no_redirect_target() {
    use std::io::Write as _;

    for status in [
        "301 Moved Permanently",
        "302 Found",
        "303 See Other",
        "307 Temporary Redirect",
        "308 Permanent Redirect",
    ] {
        let target = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the redirect target");
        target.set_nonblocking(true).expect("a non-blocking target");
        let location = format!(
            "http://{}/mcp?session=1&key=fake-discovery-key",
            target.local_addr().expect("an address")
        );
        let origin = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the server");
        let destination = origin.local_addr().expect("an address").to_string();
        std::thread::spawn(move || {
            for stream in origin.incoming() {
                let mut stream = stream.expect("accept a request");
                read_http_json(&stream);
                let head = format!(
                    "HTTP/1.1 {status}\r\nLocation: {location}\r\n\
                     Content-Length: 0\r\nConnection: close\r\n\r\n"
                );
                stream
                    .write_all(head.as_bytes())
                    .expect("write the redirect");
            }
        });

        let (success, stderr) = generate_schema_with_a_keyed_remote(&host_loopback(&destination));
        assert!(!success, "{status}: {stderr}");
        assert!(
            stderr.contains(&format!(
                "cannot discover MCP server \"remote\": MCP server returned HTTP {status} to host \
                 127.0.0.1:"
            )),
            "{status}: {stderr}"
        );
        assert!(
            !stderr.contains("fake-discovery-key"),
            "{status}: the error holds the key: {stderr}"
        );
        assert!(!stderr.contains("session=1"), "{status}: {stderr}");
        assert!(
            matches!(target.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
            "{status}: the redirect target got a connection"
        );
    }
}

/// **A remote MCP server's key goes over plain HTTP only to `host.box.internal`**: a key on a
/// custom port of `127.0.0.1` or `localhost` is refused before any connection, and the error names
/// the entry; a key on another host goes over HTTPS on every port, as `box run` carries it.
#[test]
fn generate_schema_sends_a_remote_mcp_key_over_plain_http_only_to_host_box_internal() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind a server");
    listener
        .set_nonblocking(true)
        .expect("a non-blocking server");
    let port = listener.local_addr().expect("an address").port();
    for key in [SECRET_KEY, CREDENTIAL_KEY] {
        for host in ["127.0.0.1", "localhost"] {
            let destination = format!("{host}:{port}");
            let (success, stderr) = generate_schema_with_a_remote_keyed_by(&destination, key);
            assert!(!success, "{stderr}");
            assert!(
                stderr.contains(&format!(
                    "cannot discover MCP server \"remote\": http://{destination}/mcp is plain HTTP, \
                     and the server's credential is sent only over HTTPS, or over HTTP to \
                     host.box.internal: write a server on this machine as host.box.internal:<port>"
                )),
                "{destination}: {stderr}"
            );
        }
        for (destination, url, hint) in [
            ("mcp.example.test", "https://mcp.example.test/mcp", false),
            (
                "mcp.example.test:80",
                "https://mcp.example.test:80/mcp",
                true,
            ),
            (
                "mcp.example.test:8443",
                "https://mcp.example.test:8443/mcp",
                true,
            ),
        ] {
            let (success, stderr) = generate_schema_with_a_remote_keyed_by(destination, key);
            assert!(!success, "nothing serves {destination}: {stderr}");
            assert!(
                stderr.contains(&format!(
                    "cannot discover MCP server \"remote\": error sending request for url ({url})"
                )),
                "{destination}: {stderr}"
            );
            assert_eq!(
                stderr.contains(
                    "a server with a credential on a host that is not this machine is reached \
                     over HTTPS on every port"
                ),
                hint,
                "the hint is for a port other than 443 only: {destination}: {stderr}"
            );
        }
    }
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
        "a refused server got a connection"
    );
}

/// **A remote MCP server's key reaches `host.box.internal.`, spelled with a trailing dot, at
/// `127.0.0.1`**: the loader drops the dot, as it does for every destination, so discovery and
/// the load checks read `host.box.internal`, and each request carries the key.
#[test]
fn generate_schema_sends_a_key_to_host_box_internal_spelled_with_a_trailing_dot() {
    let tools = json!([{"name": "inspect", "inputSchema": {"type": "object"}}]);
    let (destination, requests) = remote_mcp_server(tools);
    let port = destination.rsplit_once(':').expect("a port").1;
    let (success, stderr) = generate_schema_with_a_remote_keyed_by(
        &format!("host.box.internal.:{port}"),
        "secret = { ref = \"env://MCP_TOKEN\" }\n",
    );
    assert!(success, "{stderr}");
    let authorizations = requests
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("receive the remote MCP trace")
        .into_iter()
        .map(|request| request["http.authorization"].as_str().map(str::to_string))
        .collect::<Vec<_>>();
    assert_eq!(
        authorizations,
        vec![Some("Bearer fake-discovery-key".to_string()); 3]
    );
}

/// **A remote MCP server's key reaches `HOST.BOX.INTERNAL`, spelled in upper case, at
/// `127.0.0.1`**: the name is read in any letter case, so the server keeps plain HTTP and each
/// request carries the key.
#[test]
fn generate_schema_sends_a_key_to_host_box_internal_spelled_in_upper_case() {
    let tools = json!([{"name": "inspect", "inputSchema": {"type": "object"}}]);
    let (destination, requests) = remote_mcp_server(tools);
    let port = destination.rsplit_once(':').expect("a port").1;
    let (success, stderr) = generate_schema_with_a_remote_keyed_by(
        &format!("HOST.BOX.INTERNAL:{port}"),
        "secret = { ref = \"env://MCP_TOKEN\" }\n",
    );
    assert!(success, "{stderr}");
    let authorizations = requests
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("receive the remote MCP trace")
        .into_iter()
        .map(|request| request["http.authorization"].as_str().map(str::to_string))
        .collect::<Vec<_>>();
    assert_eq!(
        authorizations,
        vec![Some("Bearer fake-discovery-key".to_string()); 3]
    );
}

/// **A remote MCP server at an IPv6 address stops `generate-schema` at the load checks**: the
/// loader refuses the destination, with or without a key, before discovery connects.
#[test]
fn generate_schema_refuses_an_ipv6_remote_mcp_destination_before_discovery() {
    // A machine with no IPv6 loopback has nothing to bind: the refusal is checked on a fixed port.
    let listener = std::net::TcpListener::bind("[::1]:0").ok();
    let port = listener.as_ref().map_or(4259, |listener| {
        listener
            .set_nonblocking(true)
            .expect("a non-blocking server");
        listener.local_addr().expect("an address").port()
    });
    let destination = format!("[::1]:{port}");
    for key in [SECRET_KEY, CREDENTIAL_KEY, ""] {
        let (success, stderr) = generate_schema_with_a_remote_keyed_by(&destination, key);
        assert!(!success, "{stderr}");
        assert!(
            stderr.contains(&format!(
                "invalid credential entry for host \"{destination}\""
            )),
            "{stderr}"
        );
        assert!(!stderr.contains("cannot discover MCP server"), "{stderr}");
    }
    if let Some(listener) = listener {
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
            "a refused server got a connection"
        );
    }
}

/// **A failed discovery prints at most 256 characters of the server's reply**: a longer reply is
/// cut there and marked with `...`, and a reply of 256 characters is printed whole.
#[test]
fn generate_schema_cuts_a_long_remote_mcp_reply_in_its_error() {
    for (letters, printed) in [
        (254, format!("\"{}\"\n", "é".repeat(254))),
        (300, format!("\"{}...\n", "é".repeat(255))),
    ] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the server");
        let destination = listener.local_addr().expect("an address").to_string();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept initialize");
            read_http_json(&stream);
            let body = Value::String("é".repeat(letters));
            write_http_json(&mut stream, "503 Service Unavailable", Some(&body), false);
        });
        let (success, stderr) = generate_schema_with_a_remote_keyed_by(&destination, "");
        assert!(!success, "{stderr}");
        assert!(
            stderr.ends_with(&format!(
                "cannot discover MCP server \"remote\": MCP server returned HTTP 503 Service \
                 Unavailable: {printed}"
            )),
            "{letters}: {stderr}"
        );
    }
}

/// **A remote MCP server with no key follows a redirect**: a server on a custom port that answers
/// with a redirect is reached at the URL it names.
#[test]
fn generate_schema_follows_a_redirect_for_a_remote_mcp_server_with_no_key() {
    use std::io::Write as _;

    let tools = json!([{
        "name": "inspect",
        "description": "Inspect remote state",
        "inputSchema": {"type": "object", "properties": {"state": {"type": "string"}}}
    }]);
    let (target, requests) = remote_mcp_server(tools);
    let location = format!("http://{target}/mcp");
    let origin = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the server");
    let destination = origin.local_addr().expect("an address").to_string();
    std::thread::spawn(move || {
        for stream in origin.incoming() {
            let mut stream = stream.expect("accept a request");
            read_http_json(&stream);
            let head = format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\n\
                 Content-Length: 0\r\nConnection: close\r\n\r\n"
            );
            stream
                .write_all(head.as_bytes())
                .expect("write the redirect");
        }
    });
    let home = tempfile::tempdir().expect("an operator home");
    let home_path = home.path().canonicalize().expect("the home resolves");
    std::fs::write(
        home_path.join("box.toml"),
        format!(
            "name = \"schema\"\nbox_dir = \"/nonexistent/schema-generation\"\n\
             [mcp.remote]\ntype = \"http\"\ndestinations = [\"{destination}\"]\n"
        ),
    )
    .expect("write box.toml");
    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--config", "box.toml"])
        .arg("--output-dir")
        .arg(home_path.join("schemas"))
        .env("HOME", &home_path)
        .current_dir(&home_path)
        .output()
        .expect("run the schema command");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let methods = requests
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("receive the remote MCP trace")
        .into_iter()
        .map(|request| request["method"].as_str().unwrap_or_default().to_string())
        .collect::<Vec<_>>();
    assert_eq!(
        methods,
        ["initialize", "notifications/initialized", "tools/list"]
    );
}

/// Run `policy generate-schema` on one remote MCP server at `host.box.internal:<port>`, where
/// nothing listens on `127.0.0.1`, with `key` and with `HTTP_PROXY`, `http_proxy`, and `ALL_PROXY`
/// naming a local proxy, and return each request the proxy read and stderr.
fn host_box_internal_beside_a_proxy(key: &str) -> (Vec<String>, String) {
    use std::io::Read as _;

    let proxy = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the proxy");
    let proxy_url = format!("http://{}", proxy.local_addr().expect("an address"));
    let (sender, received) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        for stream in proxy.incoming() {
            let mut stream = stream.expect("accept");
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .expect("a timeout");
            let mut bytes = vec![0; 8192];
            let read = stream.read(&mut bytes).unwrap_or(0);
            let _ = sender.send(String::from_utf8_lossy(&bytes[..read]).into_owned());
        }
    });
    // Nothing listens on this port on 127.0.0.1, so only the proxy can see a request.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("a free port");
    let port = closed.local_addr().expect("an address").port();
    drop(closed);
    let home = tempfile::tempdir().expect("an operator home");
    let home_path = home.path().canonicalize().expect("the home resolves");
    std::fs::write(
        home_path.join("box.toml"),
        format!(
            "name = \"schema\"\nbox_dir = \"/nonexistent/schema-generation\"\n\
             [mcp.remote]\ntype = \"http\"\ndestinations = [\"host.box.internal:{port}\"]\n{key}"
        ),
    )
    .expect("write box.toml");
    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--config", "box.toml"])
        .arg("--output-dir")
        .arg(home_path.join("schemas"))
        .env("HOME", &home_path)
        .env("MCP_TOKEN", "fake-discovery-key")
        .env("HTTP_PROXY", &proxy_url)
        .env("http_proxy", &proxy_url)
        .env("ALL_PROXY", &proxy_url)
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .current_dir(&home_path)
        .output()
        .expect("run the schema command");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        !output.status.success(),
        "nothing serves the port: {stderr}"
    );
    (received.try_iter().collect(), stderr)
}

/// **A remote MCP server's key on `host.box.internal` goes to `127.0.0.1`, not to a proxy**: with
/// `HTTP_PROXY`, `http_proxy`, and `ALL_PROXY` set, the proxy gets no request.
#[test]
fn generate_schema_sends_a_host_box_internal_key_past_a_proxy() {
    let (seen, stderr) = host_box_internal_beside_a_proxy(SECRET_KEY);
    assert!(
        seen.is_empty(),
        "the proxy got a request: {seen:?}\n{stderr}"
    );
    // Plain HTTP to `host.box.internal` is allowed, so a failed connection gets no HTTPS hint.
    assert!(
        !stderr.contains("reached over HTTPS on every port"),
        "{stderr}"
    );
}

/// **A `host.box.internal` server with no key keeps the proxy from the environment**: the proxy
/// gets the request, as for any other host.
#[test]
fn generate_schema_sends_a_host_box_internal_request_with_no_key_through_a_proxy() {
    let (seen, stderr) = host_box_internal_beside_a_proxy("");
    assert!(
        seen.first()
            .is_some_and(|request| request.starts_with("POST http://host.box.internal:")),
        "the proxy got: {seen:?}\n{stderr}"
    );
}

/// **`policy generate-schema` refuses `secret-sources = false` beside a table**, as `run` does,
/// and starts no program.
#[test]
fn generate_schema_refuses_the_former_switch_at_false_beside_a_table() {
    let home = tempfile::tempdir().expect("an operator home");
    let home_path = home.path().canonicalize().expect("the home resolves");
    let runs = home_path.join("runs");
    std::fs::write(
        home_path.join("box.toml"),
        format!(
            "name = \"schema\"\nbox_dir = \"/nonexistent/schema-generation\"\n\
             [experimental-features]\nsecret-sources = false\n\
             [secret-source.vault]\nprotocol = \"box.secret-source.v1\"\n\
             command = [\"/usr/bin/touch\", {:?}, \"{{ref}}\"]\n\
             [mcp.remote]\ntype = \"http\"\ndestinations = [\"mcp.example.test\"]\n\
             secret.ref = \"vault://team/remote\"\nsecret.env = \"REMOTE_TOKEN\"\n",
            runs.display().to_string()
        ),
    )
    .expect("write box.toml");
    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--config", "box.toml"])
        .arg("--output-dir")
        .arg(home_path.join("schemas"))
        .env("HOME", &home_path)
        .current_dir(&home_path)
        .output()
        .expect("run the schema command");
    assert!(!output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "strands-box: error[B0104]: invalid `[secret-source.vault]` table: `secret-sources = \
         false` in `[experimental-features]` does not stop a secret source: remove this table to \
         stop the source, or remove the key\n"
    );
    assert!(!runs.exists(), "no program starts");
}

/// One run of `policy generate-schema` over a remote MCP server whose secret a declared source
/// reads, in a configuration that holds the `[experimental-features]` text `switch`.
fn generate_schema_reads_through_a_declared_source(switch: &str) {
    use std::os::unix::fs::PermissionsExt as _;

    let home = tempfile::tempdir().expect("an operator home");
    let home_path = home.path().canonicalize().expect("the home resolves");
    let workspace = home_path.join("work");
    let directory = workspace.join("schemas");
    std::fs::create_dir_all(&workspace).expect("create the working directory");
    let program = home_path.join("vault-stand-in");
    let runs = home_path.join("runs");
    std::fs::write(
        &program,
        format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\nprintf 'fake-discovery-key\\n'\n",
            runs.display()
        ),
    )
    .expect("write the stand-in program");
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755))
        .expect("make the stand-in program executable");
    let tools = json!([{
        "name": "inspect",
        "inputSchema": {"type": "object", "properties": {"state": {"type": "string"}}}
    }]);
    let (destination, requests) = remote_mcp_server(tools);
    let destination = host_loopback(&destination);
    std::fs::write(
        workspace.join("box.toml"),
        format!(
            "name = \"schema\"\nbox_dir = \"/nonexistent/schema-generation\"\n\
             {switch}\
             [secret-source.vault]\nprotocol = \"box.secret-source.v1\"\n\
             command = [{:?}, \"read\", \"{{ref}}\"]\n\
             [mcp.remote]\ntype = \"http\"\ndestinations = [\"{destination}\"]\n\
             secret.ref = \"vault://team/remote\"\nsecret.env = \"REMOTE_TOKEN\"\n",
            program.display().to_string()
        ),
    )
    .expect("write box.toml");

    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--config", "box.toml"])
        .arg("--output-dir")
        .arg(&directory)
        .env("HOME", &home_path)
        .current_dir(&workspace)
        .output()
        .expect("run the schema command");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "schema generation failed with {switch:?}: {stderr}"
    );
    assert_eq!(
        stderr,
        format!(
            "strands-box: note[B0203]: [secret-source.vault]: reads each vault:// secret with {}, which runs \
             outside every sandbox\n",
            program.display()
        )
    );
    assert_eq!(
        std::fs::read_to_string(&runs).expect("the program ran"),
        "read team/remote\n",
        "the program runs once, with the reference"
    );
    let authorizations = requests
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("receive the remote MCP trace")
        .into_iter()
        .map(|request| request["http.authorization"].as_str().map(str::to_string))
        .collect::<Vec<_>>();
    assert_eq!(
        authorizations,
        vec![Some("Bearer fake-discovery-key".to_string()); 3]
    );
    for artifact in ["actions.cedarschema", "events.dwschema"] {
        let text = std::fs::read_to_string(directory.join(artifact)).expect("the artifact");
        assert!(!text.contains("fake-discovery-key"), "{artifact}");
    }
}

/// **`policy generate-schema` checks no program when no server names a declared scheme**: a
/// declaration whose program is absent does not stop it, and it prints no line.
#[test]
fn generate_schema_checks_no_program_when_no_server_names_a_declared_scheme() {
    let home = tempfile::tempdir().expect("an operator home");
    let home_path = home.path().canonicalize().expect("the home resolves");
    let directory = home_path.join("schemas");
    let tools = json!([{"name": "inspect", "inputSchema": {"type": "object"}}]);
    let (destination, _requests) = remote_mcp_server(tools);
    std::fs::write(
        home_path.join("box.toml"),
        format!(
            "name = \"schema\"\nbox_dir = \"/nonexistent/schema-generation\"\n\
             [secret-source.vault]\nprotocol = \"box.secret-source.v1\"\n\
             command = [\"/nonexistent/vault\", \"read\", \"{{ref}}\"]\n\
             [mcp.remote]\ntype = \"http\"\ndestinations = [\"{destination}\"]\n"
        ),
    )
    .expect("write box.toml");

    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--config", "box.toml"])
        .arg("--output-dir")
        .arg(&directory)
        .env("HOME", &home_path)
        .current_dir(&home_path)
        .output()
        .expect("run the schema command");
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
    assert!(output.status.success());
    assert!(directory.join("actions.cedarschema").exists());
}

/// **`policy generate-schema` starts no source program that a write grant covers**: the refusal
/// names the grant and the program, and the program does not run.
#[test]
fn generate_schema_refuses_a_write_grant_over_a_source_program() {
    use std::os::unix::fs::PermissionsExt as _;

    let home = tempfile::tempdir().expect("an operator home");
    let home_path = home.path().canonicalize().expect("the home resolves");
    let tools = home_path.join("tools");
    std::fs::create_dir(&tools).expect("create the program folder");
    let program = tools.join("vault-stand-in");
    let runs = home_path.join("runs");
    std::fs::write(
        &program,
        format!(
            "#!/bin/sh\necho run >> '{}'\nprintf 'secret\\n'\n",
            runs.display()
        ),
    )
    .expect("write the stand-in program");
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755))
        .expect("make the stand-in program executable");
    std::fs::write(
        home_path.join("box.toml"),
        format!(
            "name = \"schema\"\nbox_dir = \"/nonexistent/schema-generation\"\n\
             [agent]\ncommand = [\"/bin/bash\"]\n\
             [agent.filesystem]\nread = [{tools:?}]\nwrite = [{tools:?}]\n\
             [secret-source.vault]\nprotocol = \"box.secret-source.v1\"\n\
             command = [{:?}, \"read\", \"{{ref}}\"]\n\
             [mcp.remote]\ntype = \"http\"\ndestinations = [\"127.0.0.1:9\"]\n\
             secret.ref = \"vault://team/remote\"\nsecret.env = \"REMOTE_TOKEN\"\n",
            program.display().to_string(),
            tools = tools.display().to_string()
        ),
    )
    .expect("write box.toml");

    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--config", "box.toml"])
        .arg("--output-dir")
        .arg(home_path.join("schemas"))
        .env("HOME", &home_path)
        .current_dir(&home_path)
        .output()
        .expect("run the schema command");
    assert!(!output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        format!(
            "strands-box: error[B0102]: `[agent]` filesystem entry {:?} is refused: this write grant \
             can change [secret-source.vault] command {} or its path. Keep the program of each \
             secret source outside every process's write grants\n",
            tools.display().to_string(),
            program.display()
        )
    );
    assert!(!runs.exists(), "the program must not start");
}

/// **`policy generate-schema` starts no source program in a configuration that lets a workload
/// go around the source**: a grant that reaches a path of the source.
#[test]
fn generate_schema_refuses_a_table_that_exposes_a_secret_source() {
    use std::os::unix::fs::PermissionsExt as _;

    let home = tempfile::tempdir().expect("an operator home");
    let home_path = home.path().canonicalize().expect("the home resolves");
    let store = home_path.join("store");
    std::fs::create_dir(&store).expect("create the folder of the vault");
    let program = home_path.join("vault-stand-in");
    let runs = home_path.join("runs");
    std::fs::write(
        &program,
        format!(
            "#!/bin/sh\necho run >> '{}'\nprintf 'secret\\n'\n",
            runs.display()
        ),
    )
    .expect("write the stand-in program");
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755))
        .expect("make the stand-in program executable");
    let store_text = store.display().to_string();
    std::fs::write(
        home_path.join("box.toml"),
        format!(
            "name = \"schema\"\nbox_dir = \"/nonexistent/schema-generation\"\n\
             [agent]\ncommand = [\"/bin/bash\"]\n\
             [agent.filesystem]\nread = [{store_text:?}]\n\
             [secret-source.vault]\nprotocol = \"box.secret-source.v1\"\n\
             command = [{:?}, \"read\", \"{{ref}}\"]\n\
             pass-secret-env = [\"VAULT_TOKEN\"]\nreads = [{store_text:?}]\n\
             [mcp.remote]\ntype = \"http\"\ndestinations = [\"127.0.0.1:9\"]\n\
             secret.ref = \"vault://team/remote\"\nsecret.env = \"REMOTE_TOKEN\"\n",
            program.display().to_string()
        ),
    )
    .expect("write box.toml");

    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--config", "box.toml"])
        .arg("--output-dir")
        .arg(home_path.join("schemas"))
        .env("HOME", &home_path)
        .current_dir(&home_path)
        .output()
        .expect("run the schema command");
    assert!(!output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        format!(
            "strands-box: error[B0102]: `[agent]` filesystem entry {store_text:?} is refused: this \
             grant reaches {store_text}, which the secret source `vault` keeps from each \
             workload (its `reads` entry {store_text:?}). Keep each grant outside the paths \
             that a secret source names in `reads` and `deny`\n"
        )
    );
    assert!(!runs.exists(), "the program must not start");
}

/// **On Linux, `policy generate-schema` skips an entry whose path is absent and names it**, in
/// a configuration with no process table, and it reads the secret.
#[cfg(target_os = "linux")]
#[test]
fn generate_schema_skips_and_names_an_entry_whose_path_is_absent() {
    use std::os::unix::fs::PermissionsExt as _;

    let home = tempfile::tempdir().expect("an operator home");
    let home_path = home.path().canonicalize().expect("the home resolves");
    let directory = home_path.join("schemas");
    let program = home_path.join("vault-stand-in");
    let runs = home_path.join("runs");
    std::fs::write(
        &program,
        format!(
            "#!/bin/sh\necho run >> '{}'\nprintf 'secret\\n'\n",
            runs.display()
        ),
    )
    .expect("write the stand-in program");
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755))
        .expect("make the stand-in program executable");
    let tools = json!([{"name": "inspect", "inputSchema": {"type": "object"}}]);
    let (destination, _requests) = remote_mcp_server(tools);
    let destination = host_loopback(&destination);
    std::fs::write(
        home_path.join("box.toml"),
        format!(
            "name = \"schema\"\nbox_dir = \"/nonexistent/schema-generation\"\n\
             [secret-source.vault]\nprotocol = \"box.secret-source.v1\"\n\
             command = [{:?}, \"read\", \"{{ref}}\"]\nreads = [\"~/store\"]\n\
             [mcp.remote]\ntype = \"http\"\ndestinations = [\"{destination}\"]\n\
             secret.ref = \"vault://team/remote\"\nsecret.env = \"REMOTE_TOKEN\"\n",
            program.display().to_string()
        ),
    )
    .expect("write box.toml");
    let generate = || {
        Command::new(box_binary())
            .args(["policy", "generate-schema", "--config", "box.toml"])
            .arg("--output-dir")
            .arg(&directory)
            .env("HOME", &home_path)
            .current_dir(&home_path)
            .output()
            .expect("run the schema command")
    };

    let line = format!(
        "strands-box: note[B0203]: [secret-source.vault]: reads each vault:// secret with {}, which runs \
         outside every sandbox\n",
        program.display()
    );
    let output = generate();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        format!(
            "{line}strands-box: note[B0203]: [secret-source.vault]: `reads` entry \"~/store\" names {}, which \
             does not exist when the box starts, so no sandbox denies it in this run\n",
            home_path.join("store").display()
        )
    );
    assert_eq!(
        std::fs::read_to_string(&runs).expect("the program ran"),
        "run\n"
    );
    assert!(directory.join("actions.cedarschema").exists());
}

/// **`policy generate-schema` refuses a placement that discovery cannot use before it starts
/// the program** of the secret source that holds that secret.
#[test]
fn generate_schema_refuses_a_placement_before_it_starts_the_program() {
    use std::os::unix::fs::PermissionsExt as _;

    let home = tempfile::tempdir().expect("an operator home");
    let home_path = home.path().canonicalize().expect("the home resolves");
    let program = home_path.join("vault-stand-in");
    let runs = home_path.join("runs");
    std::fs::write(
        &program,
        format!(
            "#!/bin/sh\necho run >> '{}'\nprintf 'secret\\n'\n",
            runs.display()
        ),
    )
    .expect("write the stand-in program");
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755))
        .expect("make the stand-in program executable");
    std::fs::write(
        home_path.join("box.toml"),
        format!(
            "name = \"schema\"\nbox_dir = \"/nonexistent/schema-generation\"\n\
             [secret-source.vault]\nprotocol = \"box.secret-source.v1\"\n\
             command = [{:?}, \"read\", \"{{ref}}\"]\n\
             [mcp.remote]\ntype = \"http\"\ndestinations = [\"127.0.0.1:9\"]\n\
             secret.ref = \"vault://team/remote\"\nsecret.env = \"REMOTE_TOKEN\"\n\
             secret.placement = \"query_param\"\nsecret.param = \"key\"\n",
            program.display().to_string()
        ),
    )
    .expect("write box.toml");

    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--config", "box.toml"])
        .arg("--output-dir")
        .arg(home_path.join("schemas"))
        .env("HOME", &home_path)
        .current_dir(&home_path)
        .output()
        .expect("run the schema command");
    assert!(!output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        format!(
            "strands-box: note[B0203]: [secret-source.vault]: reads each vault:// secret with {}, which runs \
             outside every sandbox\n\
             strands-box: error[B0109]: MCP server \"remote\" uses credential placement \
             \"query_param\", which schema discovery does not support\n",
            program.display()
        )
    );
    assert!(!runs.exists(), "the program must not start");
}

/// **A secret source that fails stops `policy generate-schema` before a stdio server starts**,
/// and the refusal names the server.
#[test]
fn generate_schema_stops_when_a_declared_source_returns_no_secret() {
    use std::os::unix::fs::PermissionsExt as _;

    let home = tempfile::tempdir().expect("an operator home");
    let home_path = home.path().canonicalize().expect("the home resolves");
    let directory = home_path.join("schemas");
    let program = home_path.join("vault-stand-in");
    std::fs::write(
        &program,
        "#!/bin/sh\necho 'no item of that name' >&2\nexit 3\n",
    )
    .expect("write the stand-in program");
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755))
        .expect("make the stand-in program executable");
    // A stdio server that leaves a marker when it starts.
    let server = home_path.join("stdio-server");
    let started = home_path.join("stdio-server-started");
    std::fs::write(
        &server,
        format!("#!/bin/sh\ntouch '{}'\n", started.display()),
    )
    .expect("write the stdio server");
    std::fs::set_permissions(&server, std::fs::Permissions::from_mode(0o755))
        .expect("make the stdio server executable");
    std::fs::write(
        home_path.join("box.toml"),
        format!(
            "name = \"schema\"\nbox_dir = \"/nonexistent/schema-generation\"\n\
             [secret-source.vault]\nprotocol = \"box.secret-source.v1\"\n\
             command = [{:?}, \"read\", \"{{ref}}\"]\n\
             [mcp.local]\ntype = \"stdio\"\ncommand = [{:?}]\n\
             [mcp.remote]\ntype = \"http\"\ndestinations = [\"127.0.0.1:9\"]\n\
             secret.ref = \"vault://team/remote\"\nsecret.env = \"REMOTE_TOKEN\"\n",
            program.display().to_string(),
            server.display().to_string()
        ),
    )
    .expect("write box.toml");

    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--config", "box.toml"])
        .arg("--output-dir")
        .arg(&directory)
        .env("HOME", &home_path)
        .current_dir(&home_path)
        .output()
        .expect("run the schema command");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        stderr,
        format!(
            "strands-box: note[B0203]: [secret-source.vault]: reads each vault:// secret with {program}, \
             which runs outside every sandbox\n\
             strands-box: error[B0109]: cannot resolve the credential for MCP server \"remote\": \
             credential error: the secret source \"vault\" (\"{program}\") for \
             vault://[REDACTED] exited unsuccessfully (exit status: 3): no item of that name\n",
            program = program.display()
        )
    );
    assert!(!directory.join("actions.cedarschema").exists());
    assert!(
        !started.exists(),
        "no stdio server starts before the secret source returns its secret"
    );
}

#[test]
fn a_remote_mcp_failure_keeps_existing_schema_artifacts() {
    let home = tempfile::tempdir().expect("an operator home");
    let workspace = home.path().join("work/service");
    let config = workspace.join(".strands-box");
    let directory = workspace.join("schemas");
    std::fs::create_dir_all(&config).expect("create the Box config directory");
    let existing = install_existing_artifacts(&directory);
    let (destination, request) = failing_remote_mcp_server();
    std::fs::write(
        config.join("box.toml"),
        format!(
            "name = \"schema\"\nbox_dir = \"/nonexistent/schema-generation\"\n[mcp.remote]\ntype = \"http\"\n\
             destinations = [\"{destination}\"]\n"
        ),
    )
    .expect("write box.toml");

    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--config"])
        .arg(config.join("box.toml"))
        .arg("--output-dir")
        .arg(&directory)
        .env("HOME", home.path())
        .current_dir(&workspace)
        .output()
        .expect("run the schema command");
    assert!(!output.status.success(), "remote discovery must fail");
    assert_existing_artifacts(&existing);
    let request = request
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("receive the remote MCP request");
    assert_eq!(request["method"], "initialize");
}

#[test]
fn top_level_type_names_are_readable_and_scoped_per_server() {
    let home = tempfile::tempdir().expect("an operator home");
    let workspace = home.path().join("work/service");
    let config = workspace.join(".strands-box");
    let directory = workspace.join("schemas");
    let bin = home.path().join("bin");
    std::fs::create_dir_all(&config).expect("create the Box config directory");
    std::fs::create_dir_all(&bin).expect("create the test bin directory");

    install_server_with_shared_type(&bin, "fake-issues-mcp", "read", "string");
    install_server_with_shared_type(&bin, "fake-aws-mcp", "lookup", "integer");
    std::fs::write(
        config.join("box.toml"),
        r#"
        name = "schema"
        box_dir = "/nonexistent/schema-generation"
        [mcp.issues-mcp]
        type = "stdio"
        command = ["fake-issues-mcp"]

        [mcp.aws-mcp]
        type = "stdio"
        command = ["fake-aws-mcp"]
        "#,
    )
    .expect("write box.toml");

    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--config"])
        .arg(config.join("box.toml"))
        .arg("--output-dir")
        .arg(&directory)
        .env("HOME", home.path())
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .current_dir(&workspace)
        .output()
        .expect("run the schema command");
    assert!(
        output.status.success(),
        "schema generation failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let actions = std::fs::read_to_string(directory.join("actions.cedarschema")).unwrap();
    assert!(actions.contains("namespace issues_mcp {"), "{actions}");
    assert!(actions.contains("namespace aws_mcp {"), "{actions}");
    assert!(!actions.contains("namespace Mcp::"), "{actions}");
    assert!(actions.contains(r#"action "read" appliesTo"#));
    assert!(actions.contains(r#"action "lookup" appliesTo"#));
    assert!(actions.contains("type SharedText = String;"), "{actions}");
    assert!(actions.contains("type SharedText = Long;"), "{actions}");
    assert!(!actions.contains("McpType_"), "{actions}");

    let (_, warnings) =
        Schema::from_cedarschema_str(&actions).expect("server-scoped common types compose");
    assert_eq!(warnings.count(), 0);
}

#[test]
fn duplicate_tool_names_are_refused_before_schema_install() {
    for across_pages in [false, true] {
        let home = tempfile::tempdir().expect("an operator home");
        let workspace = home.path().join("work/service");
        let config = workspace.join(".strands-box");
        let directory = workspace.join("schemas");
        let bin = home.path().join("bin");
        std::fs::create_dir_all(&config).expect("create the config directory");
        std::fs::create_dir_all(&bin).expect("create the test bin directory");
        let existing = install_existing_artifacts(&directory);

        install_duplicate_tool_server(&bin, "fake-duplicate-mcp", across_pages);
        std::fs::write(
            config.join("box.toml"),
            format!(
                r#"
            name = "schema"
        box_dir = "/nonexistent/schema-generation"
            [mcp.duplicate]
            type = "stdio"
            command = ["/usr/bin/env", "/bin/sh", {}]
            "#,
                serde_json::to_string(&bin.join("fake-duplicate-mcp"))
                    .expect("quote the fake server path"),
            ),
        )
        .expect("write box.toml");

        let output = Command::new(box_binary())
            .args(["policy", "generate-schema", "--config"])
            .arg(config.join("box.toml"))
            .arg("--output-dir")
            .arg(&directory)
            .env("HOME", home.path())
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .current_dir(&workspace)
            .output()
            .expect("run the schema command");
        assert!(!output.status.success(), "duplicate tools must be refused");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(r#"repeated the tool name "repeat""#),
            "{stderr}"
        );
        assert_existing_artifacts(&existing);
    }
}

#[cfg(unix)]
#[test]
fn colliding_server_namespaces_are_refused_before_schema_install() {
    let home = tempfile::tempdir().expect("an operator home");
    let workspace = home.path().join("work/service");
    let config = workspace.join(".strands-box");
    let directory = workspace.join("schemas");
    let bin = home.path().join("bin");
    std::fs::create_dir_all(&config).expect("create the config directory");
    std::fs::create_dir_all(&bin).expect("create the test bin directory");
    let existing = install_existing_artifacts(&directory);

    let dot_server_script = toml::Value::String(server_script(
        "fake-a-dot-mcp",
        &tools_response("first", "first"),
    ));
    let dash_server_script = toml::Value::String(server_script(
        "fake-a-dash-mcp",
        &tools_response("second", "second"),
    ));
    std::os::unix::fs::symlink("/bin/sh", bin.join("fake-a-dot-mcp"))
        .expect("install the dot fake MCP server");
    std::os::unix::fs::symlink("/bin/sh", bin.join("fake-a-dash-mcp"))
        .expect("install the dash fake MCP server");
    std::fs::write(
        config.join("box.toml"),
        format!(
            r#"
        name = "schema"
        box_dir = "/nonexistent/schema-generation"
        [mcp.a-b]
        type = "stdio"
        command = ["fake-a-dash-mcp", "-c", {dash_server_script}]

        [mcp."a.b"]
        type = "stdio"
        command = ["fake-a-dot-mcp", "-c", {dot_server_script}]
        "#,
        ),
    )
    .expect("write box.toml");

    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--config"])
        .arg(config.join("box.toml"))
        .arg("--output-dir")
        .arg(&directory)
        .env("HOME", home.path())
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .current_dir(&workspace)
        .output()
        .expect("run the schema command");
    assert!(
        !output.status.success(),
        "colliding namespaces must be refused"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(r#""a-b""#), "{stderr}");
    assert!(stderr.contains(r#""a.b""#), "{stderr}");
    assert!(stderr.contains(r#""a_b""#), "{stderr}");
    assert_existing_artifacts(&existing);
}

#[test]
fn input_local_type_shadows_the_same_named_server_type() {
    let home = tempfile::tempdir().expect("an operator home");
    let workspace = home.path().join("work/service");
    let config = workspace.join(".strands-box");
    let directory = workspace.join("schemas");
    let bin = home.path().join("bin");
    std::fs::create_dir_all(&config).expect("create the Box config directory");
    std::fs::create_dir_all(&bin).expect("create the test bin directory");

    install_server_with_shadowed_type(&bin, "fake-shadow-mcp");
    std::fs::write(
        config.join("box.toml"),
        r#"
        name = "schema"
        box_dir = "/nonexistent/schema-generation"
        [mcp.shadow]
        type = "stdio"
        command = ["fake-shadow-mcp"]
        "#,
    )
    .expect("write box.toml");

    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--config"])
        .arg(config.join("box.toml"))
        .arg("--output-dir")
        .arg(&directory)
        .env("HOME", home.path())
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .current_dir(&workspace)
        .output()
        .expect("run the schema command");
    assert!(
        output.status.success(),
        "schema generation failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let generated = std::fs::read_to_string(directory.join("actions.cedarschema")).unwrap();
    assert!(generated.contains("namespace shadow {"), "{generated}");
    assert!(generated.contains(r#"action "read" appliesTo"#));
    assert!(generated.contains(" = String;"), "{generated}");
    assert!(generated.contains(" = Long;"), "{generated}");

    let (schema, warnings) =
        Schema::from_cedarschema_str(&generated).expect("the shadowed schema composes");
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
        .expect("valid policy syntax")
    };
    assert!(
        Validator::new(schema.clone())
            .validate(&policy("7"), ValidationMode::Strict)
            .validation_passed(),
        "the input-local Long type must apply:\n{generated}"
    );
    assert!(
        !Validator::new(schema)
            .validate(&policy(r#""server""#), ValidationMode::Strict)
            .validation_passed(),
        "the server-level String type must not replace the input-local type:\n{generated}"
    );
}

#[test]
fn paginated_tools_and_a_server_ping_complete_one_schema() {
    let home = tempfile::tempdir().expect("an operator home");
    let workspace = home.path().join("work/service");
    let config = workspace.join(".strands-box");
    let directory = workspace.join("schemas");
    let bin = home.path().join("bin");
    std::fs::create_dir_all(&config).expect("create the Box config directory");
    std::fs::create_dir_all(&bin).expect("create the test bin directory");

    install_script(
        &bin.join("fake-paged-mcp"),
        r##"#!/bin/sh
set -eu
IFS= read -r probe
printf '%s\n' '{"jsonrpc":"2.0","id":0,"error":{"code":-32601,"message":"legacy"}}'
IFS= read -r initialize
printf '%s\n' "$initialize" > paged.trace
printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"paged","version":"0.1"}}}'
IFS= read -r initialized
printf '%s\n' "$initialized" >> paged.trace
IFS= read -r first_page
printf '%s\n' "$first_page" >> paged.trace
printf '%s\n' '{"jsonrpc":"2.0","id":99,"method":"ping","params":{}}'
IFS= read -r ping
printf '%s\n' "$ping" >> paged.trace
printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"paged__first","description":"First","inputSchema":{"type":"object","properties":{"one":{"type":"string"},"mode":{"type":"string","enum":["Mcp::admin"]}},"required":["one","mode"]}}],"$defs":{"SharedText":{"type":"string"}},"nextCursor":"page-2"}}'
IFS= read -r second_page
printf '%s\n' "$second_page" >> paged.trace
printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{"tools":[{"name":"second","description":"Second","inputSchema":{"type":"object","properties":{"two":{"$ref":"#/$defs/SharedText"}},"required":["two"]}}]}}'
"##,
    );
    std::fs::write(
        config.join("box.toml"),
        r#"
        name = "schema"
        box_dir = "/nonexistent/schema-generation"
        [mcp.paged]
        type = "stdio"
        command = ["fake-paged-mcp"]
        "#,
    )
    .expect("write box.toml");

    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--config"])
        .arg(config.join("box.toml"))
        .arg("--output-dir")
        .arg(&directory)
        .env("HOME", home.path())
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .current_dir(&workspace)
        .output()
        .expect("run the schema command");
    assert!(
        output.status.success(),
        "schema generation failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let schema =
        std::fs::read_to_string(directory.join("actions.cedarschema")).expect("the action schema");
    assert!(schema.contains("namespace paged {"), "{schema}");
    assert!(schema.contains(r#"action "paged__first" appliesTo"#));
    assert!(schema.contains(r#"action "second" appliesTo"#));
    assert_eq!(schema.matches("namespace paged {").count(), 1, "{schema}");
    assert!(schema.contains("type SharedText = String;"), "{schema}");
    assert!(!schema.contains("McpType_"), "{schema}");
    assert!(!schema.contains("McpTool_"), "{schema}");
    // The `mode` enum is lowered to `String` at generation, so a rule reads its bare value; the
    // enum entity (and its `"Mcp::admin"` variant) is gone.
    assert!(schema.contains("mode: String"), "{schema}");
    assert!(!schema.contains("Mcp::admin"), "{schema}");

    let requests = trace(&workspace, "paged");
    assert_eq!(requests.len(), 5, "{requests:?}");
    assert_eq!(requests[2]["method"], "tools/list");
    assert_eq!(requests[3]["id"], 99);
    assert_eq!(requests[3]["result"], json!({}));
    assert_eq!(requests[4]["method"], "tools/list");
    assert_eq!(requests[4]["params"]["cursor"], "page-2");
}

#[cfg(unix)]
#[test]
fn non_utf8_home_and_workspace_paths_keep_their_approved_identity() {
    use std::ffi::OsString;
    use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};

    let root = tempfile::tempdir().expect("a fixture root");
    let home = root.path().join(OsString::from_vec(b"home-\xff".to_vec()));
    let workspace = home.join("work/service");
    let lossy_workspace = root.path().join("home-\u{fffd}/work/service");
    let config = workspace.join(".strands-box");
    let directory = workspace.join("schemas");
    let bin = home.join("bin");
    // macOS APFS refuses non-UTF-8 filenames at the syscall level (EILSEQ), so
    // the property this test pins has no way to be observed there. Skip rather
    // than fail; the Linux leg still exercises it.
    if let Err(error) = std::fs::create_dir_all(&config) {
        if error.raw_os_error() == Some(libc::EILSEQ) {
            eprintln!("skipping: this filesystem refuses non-UTF-8 pathnames ({error})");
            return;
        }
        panic!("create the Box config directory: {error:?}");
    }
    std::fs::create_dir_all(&bin).expect("create the test bin directory");
    std::fs::create_dir_all(&lossy_workspace).expect("create the lossy-spelling decoy");

    let server_script = toml::Value::String(server_script(
        "fake-path-mcp",
        &tools_response("read", "path"),
    ));
    std::os::unix::fs::symlink("/bin/sh", bin.join("fake-path-mcp"))
        .expect("install the fake MCP server");
    std::fs::write(
        config.join("box.toml"),
        format!(
            r#"
        name = "schema"
        box_dir = "/nonexistent/schema-generation"
        [mcp.path]
        type = "stdio"
        command = ["fake-path-mcp", "-c", {server_script}]
        "#
        ),
    )
    .expect("write box.toml");

    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--config"])
        .arg(config.join("box.toml"))
        .arg("--output-dir")
        .arg(&directory)
        .env("HOME", &home)
        .env(
            "PATH",
            std::env::join_paths([bin.as_path(), Path::new("/usr/bin"), Path::new("/bin")])
                .expect("join the test PATH"),
        )
        .current_dir(&workspace)
        .output()
        .expect("run the schema command");
    assert!(
        output.status.success(),
        "schema generation failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(workspace.join("fake-path-mcp.trace").exists());
    assert!(!lossy_workspace.join("fake-path-mcp.trace").exists());
    assert_eq!(
        std::fs::read(workspace.join("fake-path-mcp.home")).expect("the server's HOME trace"),
        home.as_os_str().as_bytes()
    );
    assert!(directory.join("actions.cedarschema").is_file());
    assert!(directory.join("events.dwschema").is_file());
}

#[test]
fn an_incompatible_initialize_result_is_refused_before_tools_list() {
    let home = tempfile::tempdir().expect("an operator home");
    let workspace = home.path().join("work/service");
    let config = workspace.join(".strands-box");
    let directory = workspace.join("schemas");
    let bin = home.path().join("bin");
    std::fs::create_dir_all(&config).expect("create the Box config directory");
    std::fs::create_dir_all(&bin).expect("create the test bin directory");

    install_script(
        &bin.join("fake-future-mcp"),
        r#"#!/bin/sh
set -eu
IFS= read -r probe
printf '%s\n' '{"jsonrpc":"2.0","id":0,"error":{"code":-32601,"message":"legacy"}}'
IFS= read -r initialize
printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2099-01-01","capabilities":{},"serverInfo":{"name":"future","version":"0.1"}}}'
"#,
    );
    std::fs::write(
        config.join("box.toml"),
        r#"
        name = "schema"
        box_dir = "/nonexistent/schema-generation"
        [mcp.future]
        type = "stdio"
        command = ["fake-future-mcp"]
        "#,
    )
    .expect("write box.toml");

    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--config"])
        .arg(config.join("box.toml"))
        .arg("--output-dir")
        .arg(&directory)
        .env("HOME", home.path())
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .current_dir(&workspace)
        .output()
        .expect("run the schema command");
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("unsupported protocol version"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!directory.join("actions.cedarschema").exists());
    assert!(!directory.join("events.dwschema").exists());
}

#[test]
fn a_server_without_the_tools_capability_is_refused_before_tools_list() {
    let home = tempfile::tempdir().expect("an operator home");
    let workspace = home.path().join("work/service");
    let config = workspace.join(".strands-box");
    let directory = workspace.join("schemas");
    let bin = home.path().join("bin");
    std::fs::create_dir_all(&config).expect("create the Box config directory");
    std::fs::create_dir_all(&bin).expect("create the test bin directory");

    install_script(
        &bin.join("fake-no-tools-mcp"),
        r#"#!/bin/sh
set -eu
IFS= read -r probe
printf '%s\n' '{"jsonrpc":"2.0","id":0,"error":{"code":-32601,"message":"legacy"}}'
IFS= read -r initialize
printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"no-tools","version":"0.1"}}}'
"#,
    );
    std::fs::write(
        config.join("box.toml"),
        r#"
        name = "schema"
        box_dir = "/nonexistent/schema-generation"
        [mcp.no-tools]
        type = "stdio"
        command = ["fake-no-tools-mcp"]
        "#,
    )
    .expect("write box.toml");

    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--config"])
        .arg(config.join("box.toml"))
        .arg("--output-dir")
        .arg(&directory)
        .env("HOME", home.path())
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .current_dir(&workspace)
        .output()
        .expect("run the schema command");
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("does not advertise the tools capability"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!directory.join("actions.cedarschema").exists());
    assert!(!directory.join("events.dwschema").exists());
}

#[test]
fn no_declared_servers_write_both_canonical_artifacts_and_keep_legacy_files() {
    let home = tempfile::tempdir().expect("an operator home");
    let workspace = home.path().join("work/service");
    let config = workspace.join(".strands-box");
    let directory = home.path().join("generated/policy schemas");
    let legacy = config.join("mcp-schemas/removed.cedarschema");
    std::fs::create_dir_all(legacy.parent().expect("the legacy directory"))
        .expect("create the legacy schema directory");
    std::fs::write(&legacy, "old\n").expect("write the legacy schema");
    std::fs::write(
        config.join("box.toml"),
        "name = \"schema\"\nbox_dir = \"/nonexistent/schema-generation\"\n",
    )
    .expect("write box.toml");

    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--config"])
        .arg(config.join("box.toml"))
        .arg("--output-dir")
        .arg(&directory)
        .env("HOME", home.path())
        .current_dir(&workspace)
        .output()
        .expect("run the schema command");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!config.join("actions.cedarschema").exists());
    assert!(!config.join("events.dwschema").exists());
    assert_eq!(
        std::fs::read_to_string(directory.join("actions.cedarschema")).expect("read actions"),
        CANONICAL_SCHEMA
    );
    assert_eq!(
        std::fs::read(directory.join("events.dwschema")).expect("read events"),
        EVENT_SCHEMA
    );
    assert_eq!(
        std::fs::read_to_string(legacy).expect("read the retained legacy schema"),
        "old\n"
    );
}

#[test]
fn one_server_failure_leaves_every_existing_schema_unchanged() {
    let home = tempfile::tempdir().expect("an operator home");
    let workspace = home.path().join("work/service");
    let config = workspace.join(".strands-box");
    let directory = workspace.join("schemas");
    let bin = home.path().join("bin");
    std::fs::create_dir_all(&config).expect("create the config directory");
    std::fs::create_dir_all(&bin).expect("create the test bin directory");

    install_server(&bin, "fake-good-mcp", "read", "path");
    install_failing_server(&bin, "fake-broken-mcp");
    let existing = install_existing_artifacts(&directory);
    std::fs::write(
        config.join("box.toml"),
        r#"
        name = "schema"
        box_dir = "/nonexistent/schema-generation"
        [mcp.a-good]
        type = "stdio"
        command = ["fake-good-mcp"]

        [mcp.z-broken]
        type = "stdio"
        command = ["fake-broken-mcp"]
        "#,
    )
    .expect("write box.toml");

    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--config"])
        .arg(config.join("box.toml"))
        .arg("--output-dir")
        .arg(&directory)
        .env("HOME", home.path())
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .current_dir(&workspace)
        .output()
        .expect("run the schema command");
    assert!(!output.status.success(), "the broken server must fail");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("z-broken"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_existing_artifacts(&existing);
}
