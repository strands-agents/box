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

/// Box validates each filesystem grant against the path the kernel sees. On macOS `/var` is a link.
fn schema_fixture_root() -> tempfile::TempDir {
    let parent = Path::new("/var/tmp")
        .canonicalize()
        .expect("resolve the fixture root");
    tempfile::tempdir_in(parent).expect("create the fixture directory")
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

/// Grant read access to the fixture and its shell, plus read-write access to any trace files.
fn allow_server_fixture(
    config: &Path,
    workspace: &Path,
    name: &str,
    trace: Option<&str>,
    executable: &Path,
) {
    use std::io::Write as _;
    let mut reads = vec![
        Path::new("/bin/sh")
            .canonicalize()
            .expect("resolve the shell interpreter"),
    ];
    let mut writes = Vec::new();
    // On macOS the executable grant lets the kernel start a script. Its interpreter still has
    // to open the script to read it. An alias of the shell itself is already covered above.
    let executable = executable
        .canonicalize()
        .expect("resolve the fixture executable");
    if !reads.contains(&executable) {
        reads.push(executable);
    }
    if let Some(program) = trace {
        for extension in ["trace", "home"] {
            let path = workspace.join(format!("{program}.{extension}"));
            std::fs::write(&path, []).expect("create the fixture trace file");
            reads.push(path.clone());
            writes.push(path);
        }
    }
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(config)
        .unwrap();
    writeln!(
        file,
        "\n[mcp.{name:?}.filesystem]\nread_file = {reads:?}\nwrite_file = {writes:?}"
    )
    .unwrap();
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
    let home = schema_fixture_root();
    let root = schema_fixture_root();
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

    allow_server_fixture(
        &config,
        &working,
        "selected",
        Some("chosen-mcp"),
        &bin.join("chosen-mcp"),
    );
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
    let home = schema_fixture_root();
    let root = schema_fixture_root();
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

    allow_server_fixture(
        &config,
        root.path(),
        "repro",
        Some("repro-mcp"),
        &bin.join("repro-mcp"),
    );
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
        stderr
            .lines()
            .filter(|line| line.contains("warning[B0403]"))
            .collect::<Vec<_>>(),
        [
            "strands-box: warning[B0403]: MCP server \"repro\" tool \"create_account\" is left out, \
         and its calls are refused: unexpected token `-`"
        ]
    );
    let actions = std::fs::read_to_string(root.path().join("schemas/actions.cedarschema"))
        .expect("read actions");
    assert!(
        actions.contains(r#"action "get_zone" appliesTo"#),
        "{actions}"
    );
    assert!(!actions.contains(r#"action "create_account""#), "{actions}");
}

#[cfg(unix)]
#[test]
fn a_shell_server_lists_tools_with_read_access_to_its_script() {
    let fixture = schema_fixture_root();
    let root = fixture.path();
    let workspace = root.join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let config = root.join("box.toml");
    let server = root.join("catalog");
    let shell = std::fs::canonicalize("/bin/sh").unwrap();
    let previous = install_existing_artifacts(&workspace.join("schemas"));
    install_server(root, "catalog", "catalog_tool", "value");
    let base_config = format!(
        r#"name = "schema"
box_dir = {state:?}

[mcp.catalog]
type = "stdio"
command = [{server:?}]
"#,
        state = root.join("state")
    );
    let list = |readable_executable: &Path| {
        std::fs::write(&config, &base_config).unwrap();
        allow_server_fixture(
            &config,
            &workspace,
            "catalog",
            Some("catalog"),
            readable_executable,
        );
        Command::new(box_binary())
            .args(["policy", "generate-schema", "--config"])
            .arg(&config)
            .args(["--output-dir", "schemas"])
            .current_dir(&workspace)
            .env("HOME", root)
            .output()
            .unwrap()
    };
    if cfg!(target_os = "macos") {
        let first = list(&shell);
        assert!(
            !first.status.success(),
            "Seatbelt requires the interpreter to be able to read the script"
        );
        let stderr = String::from_utf8_lossy(&first.stderr);
        assert!(
            stderr.contains("cannot discover MCP server \"catalog\""),
            "{stderr}"
        );
        assert_existing_artifacts(&previous);
        assert!(
            std::fs::read(workspace.join("catalog.trace"))
                .unwrap()
                .is_empty()
        );
    }
    let granted = list(&server);
    assert!(
        granted.status.success(),
        "{}",
        String::from_utf8_lossy(&granted.stderr)
    );
    assert!(
        std::fs::read_to_string(previous.0)
            .unwrap()
            .contains(r#"action "catalog_tool""#)
    );
}

#[test]
fn generate_schema_uses_an_absolute_command_instead_of_a_path_decoy() {
    let home = schema_fixture_root();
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

    allow_server_fixture(
        &config,
        &workspace,
        "selected",
        Some("chosen-mcp"),
        &selected.join("chosen-mcp"),
    );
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
    let home = schema_fixture_root();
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

    allow_server_fixture(
        &config.join("box.toml"),
        &nested,
        "issues-mcp",
        Some("fake-issues-mcp"),
        &bin.join("fake-issues-mcp"),
    );
    allow_server_fixture(
        &config.join("box.toml"),
        &nested,
        "aws-mcp",
        Some("fake-aws-mcp"),
        &bin.join("fake-aws-mcp"),
    );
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

/// **`policy generate-schema` reads a remote MCP server's secret through its declared source**:
/// the program runs once, each discovery request carries the secret, and no artifact holds it.
#[test]
fn generate_schema_reads_a_remote_mcp_secret_through_its_declared_source() {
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
            "#!/bin/sh\necho \"$*\" >> '{}'\nprintf 'sk_live_discovery_secret_4a7f\\n'\n",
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
    std::fs::write(
        workspace.join("box.toml"),
        format!(
            "name = \"schema\"\nbox_dir = \"/nonexistent/schema-generation\"\n\
             [experimental-features]\nsecret-sources = true\n\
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
        "schema generation failed: {stderr}"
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
        vec![Some("Bearer sk_live_discovery_secret_4a7f".to_string()); 3]
    );
    for artifact in ["actions.cedarschema", "events.dwschema"] {
        let text = std::fs::read_to_string(directory.join(artifact)).expect("the artifact");
        assert!(
            !text.contains("sk_live_discovery_secret_4a7f"),
            "{artifact}"
        );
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
             [experimental-features]\nsecret-sources = true\n\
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
             [experimental-features]\nsecret-sources = true\n\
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
             [experimental-features]\nsecret-sources = true\n\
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
    std::fs::write(
        home_path.join("box.toml"),
        format!(
            "name = \"schema\"\nbox_dir = \"/nonexistent/schema-generation\"\n\
             [experimental-features]\nsecret-sources = true\n\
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
             [experimental-features]\nsecret-sources = true\n\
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
             [experimental-features]\nsecret-sources = true\n\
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
    let home = schema_fixture_root();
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

    allow_server_fixture(
        &config.join("box.toml"),
        &workspace,
        "issues-mcp",
        Some("fake-issues-mcp"),
        &bin.join("fake-issues-mcp"),
    );
    allow_server_fixture(
        &config.join("box.toml"),
        &workspace,
        "aws-mcp",
        Some("fake-aws-mcp"),
        &bin.join("fake-aws-mcp"),
    );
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
        let home = schema_fixture_root();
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
            command = [{}]
            "#,
                serde_json::to_string(&bin.join("fake-duplicate-mcp"))
                    .expect("quote the fake server path"),
            ),
        )
        .expect("write box.toml");

        allow_server_fixture(
            &config.join("box.toml"),
            &workspace,
            "duplicate",
            None,
            &bin.join("fake-duplicate-mcp"),
        );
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
    let home = schema_fixture_root();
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

    allow_server_fixture(
        &config.join("box.toml"),
        &workspace,
        "a.b",
        Some("fake-a-dot-mcp"),
        &bin.join("fake-a-dot-mcp"),
    );
    allow_server_fixture(
        &config.join("box.toml"),
        &workspace,
        "a-b",
        Some("fake-a-dash-mcp"),
        &bin.join("fake-a-dash-mcp"),
    );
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
    let home = schema_fixture_root();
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

    allow_server_fixture(
        &config.join("box.toml"),
        &workspace,
        "shadow",
        Some("fake-shadow-mcp"),
        &bin.join("fake-shadow-mcp"),
    );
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
    let home = schema_fixture_root();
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

    allow_server_fixture(
        &config.join("box.toml"),
        &workspace,
        "paged",
        Some("paged"),
        &bin.join("fake-paged-mcp"),
    );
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
fn unrepresentable_home_and_workspace_paths_refuse_offline_launch() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt as _;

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
        !output.status.success(),
        "a contained server needs representable paths"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("UTF-8") || stderr.contains("invalid unicode"),
        "{stderr}"
    );
    assert!(!workspace.join("fake-path-mcp.trace").exists());
    assert!(!lossy_workspace.join("fake-path-mcp.trace").exists());
    assert!(!directory.join("actions.cedarschema").exists());
    assert!(!directory.join("events.dwschema").exists());
}

#[test]
fn an_incompatible_initialize_result_is_refused_before_tools_list() {
    let home = schema_fixture_root();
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

    allow_server_fixture(
        &config.join("box.toml"),
        &workspace,
        "future",
        None,
        &bin.join("fake-future-mcp"),
    );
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
    let home = schema_fixture_root();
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

    allow_server_fixture(
        &config.join("box.toml"),
        &workspace,
        "no-tools",
        None,
        &bin.join("fake-no-tools-mcp"),
    );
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

#[cfg(unix)]
#[test]
fn npx_lists_a_cached_version_offline_and_preserves_schemas_with_an_empty_cache() {
    use base64::Engine as _;
    use sha2::{Digest as _, Sha512};
    use std::io::{BufRead as _, Read as _, Write as _};

    // Match the npm/Node installation on PATH; hosted macOS uses the Node 22 distribution.
    let installed = |name: &str| {
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .map(|dir| dir.join(name))
            .find(|candidate| candidate.is_file())
            .and_then(|path| path.canonicalize().ok())
    };
    let (Some(node), Some(npx)) = (installed("node"), installed("npx")) else {
        assert!(
            std::env::var_os("CI").is_none(),
            "CI must install Node.js and its bundled npx for offline discovery tests"
        );
        eprintln!("skipping: install Node.js and its bundled npx to test offline npm discovery");
        return;
    };
    let fixture = schema_fixture_root();
    let root = fixture.path();
    let workspace = root.join("work");
    let server_workspace = root.join("npm-workspace");
    let home = root.join("home");
    let package = root.join("package");
    let trusted = root.join("trusted-cache");
    let warm = root.join("server-cache");
    let empty = root.join("empty-cache");
    for directory in [
        &workspace,
        &server_workspace,
        &home,
        &package,
        &trusted,
        &empty,
    ] {
        std::fs::create_dir(directory).unwrap();
    }
    // npm opens the user and global configuration separately, before it initializes its log.
    let user_config = server_workspace.join("user.npmrc");
    let global_config = server_workspace.join("global.npmrc");
    for config in [&user_config, &global_config] {
        std::fs::write(config, []).unwrap();
    }
    let name = "box-schema-fixture";
    let version = "1.0.0";
    let package_spec = format!("{name}@{version}");
    let mut manifest =
        json!({"name":name,"version":version,"bin":{"box-schema-fixture":"server.js"}});
    std::fs::write(package.join("package.json"), manifest.to_string()).unwrap();
    let tools = tools_response("cached_profile_tool", "value");
    install_script(
        &package.join("server.js"),
        &format!(
            r#"#!/usr/bin/env node
if (process.argv.includes('--version')) {{ console.log('1.0.0'); process.exit(0); }}
require('node:readline').createInterface({{input:process.stdin}}).on('line', line => {{
  const {{method, id}} = JSON.parse(line);
  if (id === undefined) return;
  if (method === 'tools/list') {{ console.log(JSON.stringify({tools})); return; }}
  const answer = method === 'initialize'
    ? {{result:{{protocolVersion:'2024-11-05',capabilities:{{tools:{{}}}},serverInfo:{{name:'cached',version:'1'}}}}}}
    : {{error:{{code:-32601,message:'unsupported method'}}}};
  console.log(JSON.stringify({{jsonrpc:'2.0', id, ...answer}}));
}});
"#
        ),
    );
    let tar = Command::new("tar")
        .args(["-czf", "-", "package"])
        .current_dir(root)
        .output()
        .unwrap();
    assert!(
        tar.status.success(),
        "{}",
        String::from_utf8_lossy(&tar.stderr)
    );
    let archive = tar.stdout;
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let registry = format!("http://{address}");
    let integrity = base64::engine::general_purpose::STANDARD.encode(Sha512::digest(&archive));
    manifest["dist"] = json!({"tarball":format!("{registry}/fixture.tgz"),"integrity":format!("sha512-{integrity}")});
    let index = json!({"name":name,"dist-tags":{"latest":version},"versions":{(version):manifest}})
        .to_string();
    let registry_thread = std::thread::spawn(move || {
        for socket in listener.incoming() {
            let mut socket = socket.unwrap();
            let mut lines = std::io::BufReader::new(&socket).lines();
            let Some(Ok(request)) = lines.next() else {
                break;
            }; // Closing connection from the test.
            for line in lines {
                if line.unwrap().is_empty() {
                    break;
                }
            }
            let (content_type, bytes): (_, &[u8]) = match request.split_whitespace().nth(1) {
                Some("/box-schema-fixture") => ("application/json", index.as_bytes()),
                Some("/fixture.tgz") => ("application/octet-stream", &archive),
                _ => panic!("unexpected registry request: {request}"),
            };
            write!(socket,"HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", bytes.len()).unwrap();
            socket.write_all(bytes).unwrap();
        }
    });
    let search_path = std::env::join_paths([
        node.parent().unwrap(),
        Path::new("/usr/bin"),
        Path::new("/bin"),
    ])
    .unwrap();
    let primed = Command::new(&npx)
        .args(["--yes", &package_spec, "--version"])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", &search_path)
        .env("npm_config_registry", &registry)
        .env("npm_config_cache", &trusted)
        .env("npm_config_fetch_retries", "0")
        .env("npm_config_userconfig", &user_config)
        .env("npm_config_globalconfig", &global_config)
        .env("npm_config_audit", "false")
        .env("npm_config_update_notifier", "false")
        .current_dir(&workspace)
        .output()
        .unwrap();
    drop(std::net::TcpStream::connect(address).unwrap());
    registry_thread.join().unwrap(); // Neither listing below has a running registry.
    assert!(
        primed.status.success(),
        "{}",
        String::from_utf8_lossy(&primed.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&primed.stdout).trim(), version);

    let copied = Command::new("cp")
        .arg("-R")
        .arg(&trusted)
        .arg(&warm)
        .output()
        .unwrap();
    assert!(
        copied.status.success(),
        "{}",
        String::from_utf8_lossy(&copied.stderr)
    );
    let output_dir = workspace.join("schemas");
    let paths = artifact_paths(&output_dir);
    let npm = npx.parent().unwrap().parent().unwrap();
    let bin = node.parent().unwrap();
    let prefix = bin.parent().unwrap();
    // On macOS, npx from a Node bundle needs to read that bundle's bin directory to start.
    let read_bundle_bin = cfg!(target_os = "macos")
        && prefix.join("include/node/node_version.h").is_file()
        && npm == prefix.join("lib/node_modules/npm")
        && !matches!(
            prefix.to_str(),
            Some("/" | "/usr" | "/usr/local" | "/opt/homebrew")
        );
    let shell = std::fs::canonicalize("/bin/bash").unwrap();
    let env = std::fs::canonicalize("/usr/bin/env").unwrap();
    let diagnostic = server_workspace.join("report-npx-error");
    install_script(
        &diagnostic,
        r#"#!/bin/bash
exec 2>>"$npm_config_cache/fixture-stderr"
printf 'Starting npx\n' >&2
"$@"
status=$?
printf 'npx exited with status %s\n' "$status" >&2
exit "$status"
"#,
    );
    let list = |cache: &Path, trace: bool| {
        let mut readable = vec![npm, cache, &server_workspace];
        let mut readable_files = vec![&env, &shell];
        if read_bundle_bin {
            readable.push(bin);
        } else {
            readable_files.push(&node);
        }
        let mut command = vec![npx.to_str().unwrap(), "--yes", &package_spec];
        if trace {
            command.insert(0, diagnostic.to_str().unwrap());
        }
        std::fs::write(
            workspace.join("box.toml"),
            format!(
                r#"name = "offline-npx"
box_dir = {state:?}
[mcp.cached]
type = "stdio"
command = {command:?}
workspace = {server_workspace:?}
env.PATH = {search_path:?}
# Both Node processes use an empty OpenSSL configuration in this offline fixture.
env.OPENSSL_CONF = "/dev/null"
env.npm_config_registry = {registry:?}
env.npm_config_cache = {cache:?}
env.npm_config_offline = "true"
env.npm_config_userconfig = {user_config:?}
env.npm_config_globalconfig = {global_config:?}
env.npm_config_script_shell = {shell:?}
[mcp.cached.filesystem]
read = {readable:?}
write = [{cache:?}]
read_file = {readable_files:?}
"#,
                state = root.join("state")
            ),
        )
        .unwrap();
        Command::new(box_binary())
            .args([
                "policy",
                "generate-schema",
                "--config",
                "box.toml",
                "--output-dir",
                "schemas",
            ])
            .env("HOME", &home)
            .current_dir(&workspace)
            .output()
            .unwrap()
    };
    // Run the real npx command first. Only retry with stderr captured when an assertion fails.
    let report = |cache: &Path| {
        let retried = list(cache, true);
        let mut bytes = Vec::new();
        if let Ok(file) = std::fs::File::open(cache.join("fixture-stderr")) {
            file.take(4096).read_to_end(&mut bytes).unwrap();
        }
        let text = String::from_utf8_lossy(&bytes);
        format!(
            "diagnostic listing status: {}; fixture stderr: {:?}",
            retried.status,
            text.replace(root.to_str().unwrap(), "<fixture>")
        )
    };
    let listed = list(&warm, false);
    assert!(
        listed.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&listed.stderr),
        report(&warm)
    );
    let actions = std::fs::read(&paths.0).unwrap();
    let events = std::fs::read(&paths.1).unwrap();
    assert!(String::from_utf8_lossy(&actions).contains(r#"action "cached_profile_tool""#));
    let refused = list(&empty, false);
    assert!(!refused.status.success());
    let error = String::from_utf8_lossy(&refused.stderr);
    assert!(
        error.contains("offline listing") && error.contains("cached"),
        "{error}"
    );
    assert!(!error.contains("did not complete within"), "{error}");
    let cache_miss = std::fs::read_dir(empty.join("_logs"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|log| std::fs::read_to_string(log.path()).ok())
        .any(|text| text.contains("ENOTCACHED") && text.contains(name));
    assert!(
        cache_miss,
        "npm must report that the requested package is absent from the cache\n{}",
        report(&empty)
    );
    assert_eq!(std::fs::read(&paths.0).unwrap(), actions);
    assert_eq!(std::fs::read(&paths.1).unwrap(), events);
}

#[cfg(unix)]
#[test]
fn offline_retry_uses_the_same_profile_without_network_or_gateway() {
    let scratch = schema_fixture_root();
    let root = scratch.path();
    let operator = root.join("operator");
    let home = root.join("profile");
    let workspace = root.join("project");
    for directory in [&operator, &home, &workspace] {
        std::fs::create_dir(directory).unwrap();
    }
    let settings = home.join("tools");
    std::fs::write(&settings, "profile_tool\n").unwrap();
    let trace = workspace.join("launches");
    std::fs::write(&trace, b"").unwrap();
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let script = r#"
set -eu
if (echo test > "/dev/tcp/127.0.0.1/$TEST_PORT") 2>/dev/null; then exit 2; fi
IFS= read -r tool < "$HOME/tools"
printf '%s|%s|%s|%s|%s|%s\n' "$HOME" "$PWD" "$PROFILE" "${MOCK_GATEWAY_CREDENTIAL-unset}" "${HTTPS_PROXY-unset}" "${OTEL_EXPORTER_OTLP_ENDPOINT-unset}" >> launches
IFS= read -r request
case $request in *server/discover*) exit 0;; esac
printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"offline","version":"1"}}}'
IFS= read -r initialized
IFS= read -r tools
printf '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"%s","inputSchema":{"type":"object","properties":{}}}]}}\n' "$tool"
"#;
    let config = workspace.join("box.toml");
    let bash = Path::new("/bin/bash").canonicalize().unwrap();
    let server = root.join("catalog-server");
    install_script(&server, &format!("#!/bin/bash\n{script}"));
    let state = root.join("unused-state");
    std::fs::write(
        &config,
        format!(
            r#"
name = "offline"
box_dir = {state:?}
[experimental-features]
inherit-agent-home = true
secret-sources = true
[secret-source.unused]
protocol = "box.secret-source.v1"
command = ["/nonexistent/schema-fixture/reader", "read", "{{ref}}"]
[tool.optional]
command = ["/nonexistent/schema-fixture/optional"]
[agent]
command = ["/bin/echo"]
env.HOME = {home:?}
[mcp.catalog]
type = "stdio"
command = [{server:?}]
network.contain_egress = false
env.PROFILE = "catalog"
env.TEST_PORT = "{port}"
[mcp.catalog.filesystem]
read_file = [{server:?}, {bash:?}, {settings:?}, {trace:?}]
write_file = [{trace:?}]
"#,
        ),
    )
    .unwrap();
    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--config"])
        .arg(config)
        .args(["--output-dir", "schemas"])
        .current_dir(&workspace)
        .env("HOME", &operator)
        .env("MOCK_GATEWAY_CREDENTIAL", "fixture")
        .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://example.invalid")
        .env("HTTPS_PROXY", "http://example.invalid")
        .env("PATH", "/usr/bin:/bin")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let expected = format!(
        "{}|{}|catalog|unset|unset|unset\n",
        home.display(),
        workspace.display()
    );
    assert_eq!(std::fs::read_to_string(trace).unwrap(), expected.repeat(2));
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert!(
        std::fs::read_to_string(workspace.join("schemas/actions.cedarschema"))
            .unwrap()
            .contains(r#"action "profile_tool""#)
    );
    assert!(
        !state.exists(),
        "listing must not create persistent box state"
    );
}

#[cfg(unix)]
#[test]
fn an_offline_server_cannot_write_either_schema_before_discovery_succeeds() {
    let scratch = schema_fixture_root();
    let root = scratch.path();
    let workspace = root.join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let directory = root.join("output");
    let previous = install_existing_artifacts(&directory);
    let server = root.join("fixture-server");
    install_failing_server(root, "fixture-server");
    let config = workspace.join("box.toml");
    for schema in [&previous.0, &previous.1] {
        std::fs::write(
            &config,
            format!(
                r#"name="offline"
box_dir="/nonexistent/schema-generation"
[mcp.example]
type="stdio"
command=[{server:?}]
[mcp.example.filesystem]
read_file=[{shell:?}, {schema:?}]
write_file=[{schema:?}]
"#,
                shell = Path::new("/bin/sh").canonicalize().unwrap()
            ),
        )
        .unwrap();
        let output = Command::new(box_binary())
            .args(["policy", "generate-schema", "--config"])
            .arg(&config)
            .arg("--output-dir")
            .arg(&directory)
            .env("HOME", root)
            .current_dir(&workspace)
            .output()
            .unwrap();
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("could change schema output"), "{stderr}");
        assert_existing_artifacts(&previous);
    }
}

#[cfg(unix)]
#[test]
fn offline_listing_inherits_native_filesystem_policy_unless_the_server_opts_out() {
    let scratch = schema_fixture_root();
    let root = scratch.path();
    let workspace = root.join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let previous = install_existing_artifacts(&workspace.join("schemas"));
    let server = root.join("catalog-server");
    install_server(root, "catalog-server", "catalog_tool", "value");
    let config = workspace.join("box.toml");
    let list = |selection: &str| {
        std::fs::write(
            &config,
            format!(
                r#"name="offline"
box_dir="/nonexistent/schema-generation"
[experimental-features]
native-filesystem-policy=true
[mcp.catalog]
type="stdio"
command=[{server:?}]
{selection}
"#
            ),
        )
        .unwrap();
        allow_server_fixture(
            &config,
            &workspace,
            "catalog",
            Some("catalog-server"),
            &server,
        );
        Command::new(box_binary())
            .args([
                "policy",
                "generate-schema",
                "--config",
                "box.toml",
                "--output-dir",
                "schemas",
            ])
            .env("HOME", root)
            .current_dir(&workspace)
            .output()
            .unwrap()
    };
    let output = list("");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_existing_artifacts(&previous);
    if cfg!(all(
        feature = "native-filesystem-policy",
        any(
            target_os = "macos",
            all(target_os = "linux", target_arch = "aarch64")
        )
    )) {
        assert!(
            stderr.contains("offline discovery cannot attach") && stderr.contains("catalog"),
            "{stderr}"
        );
        let opted_out = list("native-filesystem-policy=false");
        assert!(
            opted_out.status.success(),
            "{}",
            String::from_utf8_lossy(&opted_out.stderr)
        );
        let actions = std::fs::read_to_string(previous.0).unwrap();
        assert!(actions.contains(r#"action "catalog_tool""#), "{actions}");
    } else {
        // Builds without a native backend reject the global setting before preparing any server.
        assert!(
            stderr.contains("experimental feature `native-filesystem-policy` requires a supported"),
            "{stderr}"
        );
    }
}

#[test]
fn one_server_failure_leaves_every_existing_schema_unchanged() {
    let home = schema_fixture_root();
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

    allow_server_fixture(
        &config.join("box.toml"),
        &workspace,
        "a-good",
        Some("fake-good-mcp"),
        &bin.join("fake-good-mcp"),
    );
    allow_server_fixture(
        &config.join("box.toml"),
        &workspace,
        "z-broken",
        None,
        &bin.join("fake-broken-mcp"),
    );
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
