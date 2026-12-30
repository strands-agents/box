use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::Receiver;

use cedar_policy::{PolicySet, Schema, ValidationMode, Validator};
use serde_json::{Value, json};

#[path = "support/namespace_launcher.rs"]
mod namespace_launcher;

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

/// The lists that a server needs to run a script of `bin` and to write in `directory`, which Linux grants
/// only together with a read.
fn script_grants(server: &str, bin: &Path, directory: &Path) -> String {
    // `/bin/sh` and `/bin/bash` are one file on some Linux systems
    let shells: std::collections::BTreeSet<_> = ["/bin/sh", "/bin/bash"]
        .map(|path| Path::new(path).canonicalize().expect("a host shell"))
        .into();
    let shells = Vec::from_iter(shells);
    format!(
        "[mcp.{server}.filesystem]\nread = [{bin:?}, {directory:?}]\nread_file = {shells:?}\nwrite = [{directory:?}]\n"
    )
}

/// Let each of `servers` in `config` run a script of `bin` and write in `directory`.
fn grant_scripts(config: &Path, servers: &[&str], bin: &Path, directory: &Path) {
    let mut tables = std::fs::read_to_string(config).expect("read the configuration");
    let resolved = |path: &Path| path.canonicalize().expect("the folder resolves");
    for server in servers {
        tables.push('\n');
        tables.push_str(&script_grants(server, &resolved(bin), &resolved(directory)));
    }
    std::fs::write(config, tables).expect("write the configuration");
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
    if !namespace_launcher::namespace_launcher_is_usable() {
        return;
    }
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
    grant_scripts(&config, &["selected"], &bin, &working);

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
    if !namespace_launcher::namespace_launcher_is_usable() {
        return;
    }
    let home = tempfile::tempdir().expect("an operator home");
    let root = tempfile::tempdir().expect("a configuration tree");
    let bin = root.path().join("bin");
    let working = root.path().join("work");
    for directory in [&bin, &working] {
        std::fs::create_dir(directory).expect("create a fixture directory");
    }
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
    grant_scripts(&config, &["repro"], &bin, &working);

    let output = Command::new(box_binary())
        .args([
            "policy",
            "generate-schema",
            "--config",
            "../box.toml",
            "--output-dir",
            "schemas",
        ])
        .env("HOME", home.path())
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .current_dir(&working)
        .output()
        .expect("run the schema command");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    // after the grants of the server
    let (grants, left_out) = stderr
        .split_once("strands-box: warning")
        .expect("a warning");
    assert!(grants.contains("[mcp.repro] runs "), "{stderr}");
    assert_eq!(
        left_out.trim(),
        "[B0403]: MCP server \"repro\" tool \"create_account\" is left out, and its calls are \
         refused: unexpected token `-`"
    );
    let actions =
        std::fs::read_to_string(working.join("schemas/actions.cedarschema")).expect("read actions");
    assert!(
        actions.contains(r#"action "get_zone" appliesTo"#),
        "{actions}"
    );
    assert!(!actions.contains(r#"action "create_account""#), "{actions}");
}

/// **A program that left its server's process group ends with the command**, also when the server
/// answers nothing. On Linux it ends with the server's process namespace.
#[cfg(target_os = "macos")]
#[test]
fn generate_schema_ends_a_program_that_left_its_servers_process_group() {
    for answers in [true, false] {
        let home = tempfile::tempdir().expect("an operator home");
        let root = tempfile::tempdir().expect("a configuration tree");
        let bin = root.path().join("bin");
        let working = root.path().join("work");
        for directory in [&bin, &working] {
            std::fs::create_dir(directory).expect("create a fixture directory");
        }
        let config = root.path().join("box.toml");
        std::fs::write(
            &config,
            "name = \"left\"\nbox_dir = \"/nonexistent/schema-generation\"\n[mcp.left]\ntype = \"stdio\"\ncommand = [\"left-mcp\"]\n",
        )
        .expect("write the config");
        // `set -m` gives a background job a process group of its own
        let leave =
            "set -m\n/bin/sleep 60 < /dev/null > /dev/null 2>&1 &\nset +m\necho $! >> left.pids\n";
        let script = server_script("left-mcp", &tools_response("get_zone", "zone_id"));
        let (shebang, rest) = script.split_once('\n').expect("a script");
        let rest = if answers { rest } else { "exit 7\n" };
        install_script(&bin.join("left-mcp"), &format!("{shebang}\n{leave}{rest}"));
        grant_scripts(&config, &["left"], &bin, &working);
        let tables = std::fs::read_to_string(&config).expect("read the configuration");
        let tables = tables.replace("read_file = [", "read_file = [\"/bin/sleep\", ");
        std::fs::write(&config, tables).expect("write the configuration");

        let output = Command::new(box_binary())
            .args(["policy", "generate-schema", "--config", "../box.toml"])
            .args(["--output-dir", "schemas"])
            .env("HOME", home.path())
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .current_dir(&working)
            .output()
            .expect("run the schema command");

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.success(), answers, "{stderr}");
        // one for each start, because Box starts a server that stops at the first request again
        let left = std::fs::read_to_string(working.join("left.pids")).expect("a program started");
        // an ended program still answers signal 0 until launchd collects it
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        for pid in left.lines().map(|pid| pid.parse().expect("a process ID")) {
            // SAFETY: signal 0 only asks whether the process exists.
            while unsafe { libc::kill(pid, 0) } == 0 {
                assert!(
                    std::time::Instant::now() < deadline,
                    "{pid} outlived the command: {stderr}"
                );
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
        assert!(stderr.contains("note[B1009]"), "{stderr}");
    }
}

#[test]
fn generate_schema_uses_an_absolute_command_instead_of_a_path_decoy() {
    if !namespace_launcher::namespace_launcher_is_usable() {
        return;
    }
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
    grant_scripts(&config, &["selected"], &selected, &workspace);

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
    if !namespace_launcher::namespace_launcher_is_usable() {
        return;
    }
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
    grant_scripts(
        &config.join("box.toml"),
        &["issues-mcp", "aws-mcp"],
        &bin,
        &nested,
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
    generate_schema_in(
        home.path(),
        &format!("[mcp.remote]\ntype = \"http\"\ndestinations = [\"{destination}\"]\n{key}"),
    )
}

/// Run `policy generate-schema` in `home` on a `box.toml` that holds `tables`, with `MCP_TOKEN`
/// set, and return its exit status and stderr.
fn generate_schema_in(home: &Path, tables: &str) -> (bool, String) {
    let home_path = home.canonicalize().expect("the home resolves");
    std::fs::write(
        home_path.join("box.toml"),
        format!("name = \"schema\"\nbox_dir = \"/nonexistent/schema-generation\"\n{tables}"),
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

/// **A remote MCP server's key follows no redirect to another scheme, host or port**: for each
/// redirect status, discovery stops at the redirect, the error names the status and the host it
/// points at and holds no key, though the redirect's query repeats it, and the server and the
/// redirect target get no further connection.
#[test]
fn generate_schema_sends_a_remote_mcp_key_to_no_redirect_target() {
    use std::io::Write as _;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    for status in [
        "300 Multiple Choices",
        "301 Moved Permanently",
        "302 Found",
        "303 See Other",
        "305 Use Proxy",
        "307 Temporary Redirect",
        "308 Permanent Redirect",
    ] {
        // Each redirect leaves `http://host.box.internal:<server port>`: by its host and port, its
        // port, its host, or its scheme.
        for (scheme, host, other_port) in [
            ("http", "127.0.0.1", true),
            ("http", "host.box.internal", true),
            ("http", "127.0.0.1", false),
            ("http", "localhost", false),
            ("https", "host.box.internal", false),
        ] {
            let target =
                std::net::TcpListener::bind("127.0.0.1:0").expect("bind the redirect target");
            target.set_nonblocking(true).expect("a non-blocking target");
            let origin = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the server");
            let destination = origin.local_addr().expect("an address").to_string();
            let port = if other_port { &target } else { &origin }
                .local_addr()
                .expect("an address")
                .port();
            let location = format!("{scheme}://{host}:{port}/mcp?session=1&key=fake-discovery-key");
            let case = format!("{status} to {scheme}://{host}:{port}");
            let connections = Arc::new(AtomicUsize::new(0));
            let accepted = Arc::clone(&connections);
            std::thread::spawn(move || {
                for stream in origin.incoming() {
                    let mut stream = stream.expect("accept a request");
                    if accepted.fetch_add(1, Ordering::SeqCst) > 0 {
                        // A second connection fails the test below; it gets no answer.
                        continue;
                    }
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

            let (success, stderr) =
                generate_schema_with_a_keyed_remote(&host_loopback(&destination));
            assert!(!success, "{case}: {stderr}");
            assert!(
                stderr.contains(&format!(
                    "cannot discover MCP server \"remote\": MCP server returned HTTP {status} to \
                     host {host}:"
                )),
                "{case}: {stderr}"
            );
            assert!(
                !stderr.contains("fake-discovery-key"),
                "{case}: the error holds the key: {stderr}"
            );
            assert!(!stderr.contains("session=1"), "{case}: {stderr}");
            assert_eq!(
                connections.load(Ordering::SeqCst),
                1,
                "{case}: the server got a connection after its redirect"
            );
            assert!(
                matches!(target.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
                "{case}: the redirect target got a connection"
            );
        }
    }
}

/// One request a [`redirecting_mcp_server`] read: its request line, its `x-api-key` header, and its
/// JSON-RPC method, which is empty for a request with no body.
#[derive(Debug, PartialEq)]
struct Redirected {
    line: String,
    key: Option<String>,
    method: String,
}

/// The path of hop `hop` of a [`redirecting_mcp_server`]: `/mcp`, then `/mcp/`, then `/mcp/2` on.
fn hop_path(hop: usize) -> String {
    match hop {
        0 => "/mcp".to_string(),
        1 => "/mcp/".to_string(),
        hop => format!("/mcp/{hop}"),
    }
}

/// An MCP server on `127.0.0.1` that answers `/mcp` and each of the next `hops - 1` paths with
/// `status` and a `Location` for the path after it, and serves discovery at the last path. The
/// `Location` is a path, or with `absolute` a URL at `host.box.internal` and the server's port.
/// Returns the port and each request the server read.
fn redirecting_mcp_server(
    status: &'static str,
    hops: usize,
    absolute: bool,
) -> (u16, Receiver<Redirected>) {
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the server");
    let port = listener.local_addr().expect("an address").port();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.expect("accept a request");
            let mut reader = BufReader::new(stream.try_clone().expect("clone the stream"));
            let mut line = String::new();
            reader.read_line(&mut line).expect("read the request line");
            let line = line.trim_end().to_string();
            let mut length = 0;
            let mut key = None;
            loop {
                let mut header = String::new();
                reader.read_line(&mut header).expect("read a header");
                let Some((name, value)) = header.trim_end().split_once(':') else {
                    break;
                };
                if name.eq_ignore_ascii_case("content-length") {
                    length = value.trim().parse().expect("parse Content-Length");
                } else if name.eq_ignore_ascii_case("x-api-key") {
                    key = Some(value.trim().to_string());
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).expect("read the body");
            let request: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            let method = request["method"].as_str().unwrap_or_default().to_string();
            let path = line.split(' ').nth(1).unwrap_or_default().to_string();
            let hop = (0..=hops).find(|hop| hop_path(*hop) == path);
            sender
                .send(Redirected {
                    line,
                    key,
                    method: method.clone(),
                })
                .expect("report the request");
            match (hop, method.as_str()) {
                (Some(hop), _) if hop < hops => {
                    let next = hop_path(hop + 1);
                    let location = if absolute {
                        format!("http://host.box.internal:{port}{next}")
                    } else {
                        next
                    };
                    let head = format!(
                        "HTTP/1.1 {status}\r\nLocation: {location}\r\n\
                         Content-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    stream
                        .write_all(head.as_bytes())
                        .expect("write the redirect");
                }
                (Some(_), "initialize") => {
                    let initialize = json!({"jsonrpc": "2.0", "id": 1, "result": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "redirect-test", "version": "0.1"}
                    }});
                    write_http_json(&mut stream, "200 OK", Some(&initialize), true);
                }
                (Some(_), "notifications/initialized") => {
                    write_http_json(&mut stream, "202 Accepted", None, false);
                }
                (Some(_), "tools/list") => {
                    let tools = json!({"jsonrpc": "2.0", "id": request["id"], "result": {
                        "tools": [{"name": "inspect", "inputSchema": {"type": "object"}}]
                    }});
                    write_http_json(&mut stream, "200 OK", Some(&tools), false);
                }
                // A request that is not a discovery POST, such as a GET after a 303.
                _ => write_http_json(&mut stream, "405 Method Not Allowed", None, false),
            }
        }
    });
    (port, receiver)
}

/// **A remote MCP server's key follows a 307 or 308 to the same scheme, host and port**: a server
/// at `host.box.internal` that answers `/mcp` with a redirect to `/mcp/`, written as a path or as a
/// URL, is discovered, and each request, to `/mcp` and to `/mcp/`, is a POST with the key and its
/// JSON-RPC body, sent to `127.0.0.1`.
#[test]
fn generate_schema_follows_a_remote_mcp_redirect_to_the_same_host_and_port_with_its_key() {
    for status in ["307 Temporary Redirect", "308 Permanent Redirect"] {
        for absolute in [false, true] {
            let (port, requests) = redirecting_mcp_server(status, 1, absolute);
            let (success, stderr) =
                generate_schema_with_a_keyed_remote(&format!("host.box.internal:{port}"));
            assert!(success, "{status}, absolute {absolute}: {stderr}");
            let expected = ["initialize", "notifications/initialized", "tools/list"]
                .into_iter()
                .flat_map(|method| {
                    ["POST /mcp HTTP/1.1", "POST /mcp/ HTTP/1.1"].map(|line| Redirected {
                        line: line.to_string(),
                        key: Some("fake-discovery-key".to_string()),
                        method: method.to_string(),
                    })
                })
                .collect::<Vec<_>>();
            assert_eq!(
                requests.try_iter().collect::<Vec<_>>(),
                expected,
                "{status}, absolute {absolute}"
            );
        }
    }
}

/// **A remote MCP server's key follows no 301, 302 or 303, even to the same host and port**: those
/// turn the POST into a GET, so discovery stops, the error names the status and the host, and the
/// server gets the first request alone.
#[test]
fn generate_schema_stops_at_a_remote_mcp_redirect_that_drops_the_post() {
    for status in ["301 Moved Permanently", "302 Found", "303 See Other"] {
        let (port, requests) = redirecting_mcp_server(status, 1, false);
        let (success, stderr) =
            generate_schema_with_a_keyed_remote(&format!("host.box.internal:{port}"));
        assert!(!success, "{status}: {stderr}");
        assert!(
            stderr.contains(&format!(
                "cannot discover MCP server \"remote\": MCP server returned HTTP {status} to host \
                 host.box.internal:"
            )),
            "{status}: {stderr}"
        );
        assert_eq!(
            requests.try_iter().collect::<Vec<_>>(),
            [Redirected {
                line: "POST /mcp HTTP/1.1".to_string(),
                key: Some("fake-discovery-key".to_string()),
                method: "initialize".to_string(),
            }],
            "{status}"
        );
    }
}

/// **A remote MCP server's key follows at most ten redirects for one request**: a server that
/// redirects ten times is discovered, and one that redirects fifteen times stops discovery after
/// the first request and ten more, with an error that names the status and the host.
#[test]
fn generate_schema_follows_at_most_ten_remote_mcp_redirects_with_a_key() {
    let (port, requests) = redirecting_mcp_server("307 Temporary Redirect", 10, false);
    let (success, stderr) =
        generate_schema_with_a_keyed_remote(&format!("host.box.internal:{port}"));
    assert!(success, "{stderr}");
    assert_eq!(requests.try_iter().count(), 33, "three requests of 11 hops");

    let (port, requests) = redirecting_mcp_server("307 Temporary Redirect", 15, false);
    let (success, stderr) =
        generate_schema_with_a_keyed_remote(&format!("host.box.internal:{port}"));
    assert!(!success, "{stderr}");
    assert!(
        stderr.contains(
            "cannot discover MCP server \"remote\": MCP server returned HTTP 307 Temporary \
             Redirect to host host.box.internal:"
        ),
        "{stderr}"
    );
    let lines = requests
        .try_iter()
        .map(|request| request.line)
        .collect::<Vec<_>>();
    let expected = (0..=10)
        .map(|hop| format!("POST {} HTTP/1.1", hop_path(hop)))
        .collect::<Vec<_>>();
    assert_eq!(lines, expected);
}

/// **A reply that repeats the credential prints `[REDACTED]` in its place**: a server that answers
/// 401 with the `Authorization` value it got, and with the token alone, stops discovery with an
/// error that holds neither, also when the 256-character cut falls inside the value.
#[test]
fn generate_schema_prints_no_credential_value_from_a_remote_mcp_reply() {
    for (padding, printed) in [
        (0, "\"[REDACTED] and [REDACTED]\"\n".to_string()),
        (250, format!("\"{}[REDA...\n", "x".repeat(250))),
    ] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the server");
        let destination = listener.local_addr().expect("an address").to_string();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept initialize");
            let request = read_http_json(&stream);
            let value = request["http.authorization"]
                .as_str()
                .expect("a credential");
            let token = value.strip_prefix("Bearer ").expect("a bearer token");
            let body = Value::String(format!("{}{value} and {token}", "x".repeat(padding)));
            write_http_json(&mut stream, "401 Unauthorized", Some(&body), false);
        });
        let (success, stderr) = generate_schema_with_a_remote_keyed_by(
            &host_loopback(&destination),
            "secret = { ref = \"env://MCP_TOKEN\" }\n",
        );
        assert!(!success, "{stderr}");
        assert!(
            stderr.ends_with(&format!(
                "cannot discover MCP server \"remote\": MCP server returned HTTP 401 \
                 Unauthorized: {printed}"
            )),
            "{padding}: {stderr}"
        );
        assert!(!stderr.contains("fake-"), "{padding}: {stderr}");
    }
}

/// **A key over plain HTTP to a host other than `host.box.internal` stops `generate-schema` before
/// a server starts**: the error names the entry, a stdio server beside it never runs, and the
/// remote server gets no connection.
#[test]
fn generate_schema_refuses_a_remote_mcp_key_over_plain_http_before_it_starts_a_server() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind a server");
    listener
        .set_nonblocking(true)
        .expect("a non-blocking server");
    let destination = listener.local_addr().expect("an address").to_string();
    let home = tempfile::tempdir().expect("an operator home");
    let home_path = home.path().canonicalize().expect("the home resolves");
    install_server(&home_path, "local-mcp", "local_tool", "value");
    let (success, stderr) = generate_schema_in(
        &home_path,
        &format!(
            "[mcp.local]\ntype = \"stdio\"\ncommand = [\"{}\"]\n\
             [mcp.remote]\ntype = \"http\"\ndestinations = [\"{destination}\"]\n{SECRET_KEY}",
            home_path.join("local-mcp").display()
        ),
    );
    assert!(!success, "{stderr}");
    assert!(
        stderr.contains(&plain_http_refusal(&destination)),
        "{stderr}"
    );
    assert!(
        !home_path.join("local-mcp.trace").exists(),
        "the stdio server ran: {stderr}"
    );
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
        "a refused server got a connection"
    );
}

/// What `generate-schema` prints for a server named `remote` whose key would go over plain HTTP to
/// `destination`.
fn plain_http_refusal(destination: &str) -> String {
    format!(
        "invalid MCP server \"remote\": destination \"{destination}\" is reached over plain HTTP, \
         and generate-schema sends a credential only over HTTPS, or over plain HTTP to \
         `host.box.internal`; write a server on this machine as \"host.box.internal:<port>\""
    )
}

/// **A key for `host.box.internal` on an `[[agent.ingress]]` port, or with no port, stops
/// `generate-schema`, as it stops `box run`**: the error names the entry and the port, and nothing
/// that listens on the port gets a connection.
#[test]
fn generate_schema_refuses_a_host_box_internal_key_on_an_agent_ingress_port() {
    let listen = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the listen port");
    let workload = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the workload port");
    for listener in [&listen, &workload] {
        listener
            .set_nonblocking(true)
            .expect("a non-blocking server");
    }
    let listen_port = listen.local_addr().expect("an address").port();
    let workload_port = workload.local_addr().expect("an address").port();
    let ingress = format!(
        "[experimental-features]\ningress = true\n[agent]\ncommand = [\"/bin/bash\"]\n\
         [[agent.ingress]]\nlisten = \"127.0.0.1:{listen_port}\"\n\
         workload_port = {workload_port}\n"
    );
    let home = tempfile::tempdir().expect("an operator home");
    for key in [SECRET_KEY, CREDENTIAL_KEY] {
        for (destination, reason) in [
            (
                format!("host.box.internal:{listen_port}"),
                format!(
                    "carries a secret to port {listen_port}, which an `[[agent.ingress]]` entry \
                     uses"
                ),
            ),
            (
                format!("host.box.internal:{workload_port}"),
                format!(
                    "carries a secret to port {workload_port}, which an `[[agent.ingress]]` entry \
                     uses"
                ),
            ),
            (
                "host.box.internal".to_string(),
                "carries a secret to `host.box.internal` with no port".to_string(),
            ),
        ] {
            let (success, stderr) = generate_schema_in(
                home.path(),
                &format!(
                    "{ingress}[mcp.remote]\ntype = \"http\"\n\
                     destinations = [\"{destination}\"]\n{key}"
                ),
            );
            assert!(!success, "{destination}: {stderr}");
            assert!(
                stderr.contains(&format!("destination \"{destination}\" {reason}")),
                "{destination}: {stderr}"
            );
            assert!(
                !stderr.contains("cannot discover MCP server"),
                "{destination}: {stderr}"
            );
        }
    }
    for listener in [&listen, &workload] {
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
            "a refused server got a connection"
        );
    }
}

/// **A remote MCP server's key goes over plain HTTP only to `host.box.internal`**: a key on a
/// custom port of `127.0.0.1` or `localhost` is refused at load, before any connection, and the
/// error names the entry; a key on another host goes over HTTPS on every port, as `box run`
/// carries it.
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
                stderr.contains(&plain_http_refusal(&destination)),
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
             [mcp.remote]\ntype = \"http\"\ndestinations = [\"host.box.internal:9\"]\n\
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
             [mcp.remote]\ntype = \"http\"\ndestinations = [\"host.box.internal:9\"]\n\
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
             [mcp.remote]\ntype = \"http\"\ndestinations = [\"host.box.internal:9\"]\n\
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
    let working = home_path.join("work");
    let bin = home_path.join("bin");
    for directory in [&working, &bin] {
        std::fs::create_dir(directory).expect("create a fixture directory");
    }
    let directory = working.join("schemas");
    let program = home_path.join("vault-stand-in");
    std::fs::write(
        &program,
        "#!/bin/sh\necho 'no item of that name' >&2\nexit 3\n",
    )
    .expect("write the stand-in program");
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755))
        .expect("make the stand-in program executable");
    // A stdio server that leaves a marker when it starts.
    let server = bin.join("stdio-server");
    let started = working.join("stdio-server-started");
    std::fs::write(
        &server,
        format!("#!/bin/sh\ntouch '{}'\n", started.display()),
    )
    .expect("write the stdio server");
    std::fs::set_permissions(&server, std::fs::Permissions::from_mode(0o755))
        .expect("make the stdio server executable");
    let config = home_path.join("box.toml");
    std::fs::write(
        &config,
        format!(
            "name = \"schema\"\nbox_dir = \"/nonexistent/schema-generation\"\n\
             [secret-source.vault]\nprotocol = \"box.secret-source.v1\"\n\
             command = [{:?}, \"read\", \"{{ref}}\"]\n\
             [mcp.local]\ntype = \"stdio\"\ncommand = [{:?}]\n\
             [mcp.remote]\ntype = \"http\"\ndestinations = [\"host.box.internal:9\"]\n\
             secret.ref = \"vault://team/remote\"\nsecret.env = \"REMOTE_TOKEN\"\n",
            program.display().to_string(),
            server.display().to_string()
        ),
    )
    .expect("write box.toml");
    grant_scripts(&config, &["local"], &bin, &working);

    let output = Command::new(box_binary())
        .args(["policy", "generate-schema", "--config", "../box.toml"])
        .arg("--output-dir")
        .arg(&directory)
        .env("HOME", &home_path)
        .current_dir(&working)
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
    if !namespace_launcher::namespace_launcher_is_usable() {
        return;
    }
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
    grant_scripts(
        &config.join("box.toml"),
        &["issues-mcp", "aws-mcp"],
        &bin,
        &workspace,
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
    if !namespace_launcher::namespace_launcher_is_usable() {
        return;
    }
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
            command = ["/usr/bin/env", {:?}, {}]
            "#,
                Path::new("/bin/bash").canonicalize().expect("a host shell"),
                serde_json::to_string(&bin.join("fake-duplicate-mcp"))
                    .expect("quote the fake server path"),
            ),
        )
        .expect("write box.toml");
        grant_scripts(&config.join("box.toml"), &["duplicate"], &bin, &workspace);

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
    if !namespace_launcher::namespace_launcher_is_usable() {
        return;
    }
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
    grant_scripts(&config.join("box.toml"), &["shadow"], &bin, &workspace);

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
    if !namespace_launcher::namespace_launcher_is_usable() {
        return;
    }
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
    grant_scripts(&config.join("box.toml"), &["paged"], &bin, &workspace);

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
fn a_server_below_a_path_that_is_not_utf8_does_not_start() {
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
    // no sandbox can name such a path, so no server starts, here or under the lossy spelling
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "the server starts");
    assert!(stderr.contains("invalid UTF-8"), "{stderr}");
    for workspace in [&workspace, &lossy_workspace] {
        assert!(!workspace.join("fake-path-mcp.trace").exists());
    }
    assert!(!directory.exists());
}

#[test]
fn an_incompatible_initialize_result_is_refused_before_tools_list() {
    if !namespace_launcher::namespace_launcher_is_usable() {
        return;
    }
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
    grant_scripts(&config.join("box.toml"), &["future"], &bin, &workspace);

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
    if !namespace_launcher::namespace_launcher_is_usable() {
        return;
    }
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
    grant_scripts(&config.join("box.toml"), &["no-tools"], &bin, &workspace);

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
    if !namespace_launcher::namespace_launcher_is_usable() {
        return;
    }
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
    grant_scripts(
        &config.join("box.toml"),
        &["a-good", "z-broken"],
        &bin,
        &workspace,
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

/// A stdio server with native network access and its box, each part in a folder of its own.
///
/// The server may write `work` alone.
#[cfg(unix)]
struct SandboxScene {
    root: tempfile::TempDir,
}

#[cfg(unix)]
impl SandboxScene {
    /// A server named `local` that runs `script`, with the keys that `top` gives at the top of the
    /// configuration.
    fn new(script: &str, top: impl FnOnce(&Self) -> String) -> Self {
        let root = tempfile::tempdir().expect("a folder for the scene");
        let scene = Self { root };
        for folder in ["home", "bin", "work", "boxes"] {
            std::fs::create_dir(scene.path(folder)).expect("create a folder of the scene");
        }
        install_script(&scene.path("bin/local-mcp"), script);
        let grants = script_grants("local", &scene.path("bin"), &scene.path("work"));
        let config = format!(
            "name = \"schema\"\nbox_dir = {:?}\n{}\n[mcp.local]\ntype = \"stdio\"\n\
             command = [\"local-mcp\"]\n{grants}[mcp.local.network]\ncontain_egress = false\n",
            scene.path("boxes/box"),
            top(&scene),
        );
        std::fs::write(scene.path("box.toml"), config).expect("write box.toml");
        scene
    }

    fn path(&self, name: &str) -> PathBuf {
        let root = self.root.path().canonicalize();
        root.expect("the scene resolves").join(name)
    }

    /// Generate the schema from `work`, with `TMPDIR` in the scene.
    fn generate(&self) -> std::process::Output {
        let output = self.command().output();
        output.expect("run the schema command")
    }

    fn command(&self) -> Command {
        let mut command = Command::new(box_binary());
        command
            .args(["policy", "generate-schema", "--config"])
            .arg(self.path("box.toml"))
            .arg("--output-dir")
            .arg(self.path("schemas"))
            .env("HOME", self.path("home"))
            .env("TMPDIR", self.path("work"))
            .env("AWS_CONFIG_FILE", self.path("aws-config"))
            .env("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.path("bin").display()),
            )
            .current_dir(self.path("work"));
        command
    }

    /// Put the box in the folder `box_dir`.
    fn place_the_box(&self, box_dir: &Path) {
        let config = std::fs::read_to_string(self.path("box.toml")).expect("the configuration");
        let placed = config.replace(
            &format!("{:?}", self.path("boxes/box")),
            &format!("{box_dir:?}"),
        );
        assert_ne!(placed, config);
        std::fs::write(self.path("box.toml"), placed).expect("write the configuration");
    }

    fn names_in(&self, folder: &str) -> Vec<String> {
        let entries = std::fs::read_dir(self.path(folder)).expect("list a folder of the scene");
        let mut names: Vec<String> = entries
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

/// **A stdio server lists its tools in its own sandbox**: it can't read or write a file outside its
/// lists, and it reaches no network, also with `contain_egress = false`.
#[cfg(unix)]
#[test]
fn a_stdio_server_lists_its_tools_inside_its_own_sandbox() {
    if !namespace_launcher::namespace_launcher_is_usable() {
        return;
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a listener");
    listener.set_nonblocking(true).expect("a polled listener");
    let port = listener.local_addr().expect("its address").port();
    let replies = server_script("local", &tools_response("read_page", "page"));
    let script = format!(
        "#!/bin/bash\n\
         cat ../home/private > reached 2> /dev/null\n\
         echo changed > ../home/changed\n\
         (exec 3<> /dev/tcp/127.0.0.1/{port}) 2> /dev/null && echo connected >> reached\n\
         {replies}"
    );
    // a tool that is not installed, which a run leaves out
    let scene = SandboxScene::new(&script, |_| {
        "[tool.missing]\ncommand = [\"missing-tool\"]\n".to_string()
    });
    std::fs::write(scene.path("home/private"), "private\n").expect("a file outside the lists");

    let output = scene.generate();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    let actions = std::fs::read_to_string(scene.path("schemas/actions.cedarschema"));
    assert!(
        actions
            .expect("the actions")
            .contains(r#"action "read_page""#)
    );
    let reached = std::fs::read_to_string(scene.path("work/reached"));
    assert_eq!(reached.expect("the server ran"), "");
    assert_eq!(scene.names_in("home"), ["private"]);
    let refused = listener.accept().expect_err("no connection arrives");
    assert_eq!(refused.kind(), std::io::ErrorKind::WouldBlock);
}

/// A server that can't start in its sandbox stops the command, which names the lists to change and
/// leaves no file and no folder.
#[cfg(unix)]
#[test]
fn a_stdio_server_that_needs_more_than_its_lists_stops_the_command() {
    if !namespace_launcher::namespace_launcher_is_usable() {
        return;
    }
    let scene = SandboxScene::new(
        "#!/bin/sh\ncat ../home/library > /dev/null 2>&1 || exit 1\ntouch loaded\n",
        |_| String::new(),
    );
    std::fs::write(scene.path("home/library"), "library\n").expect("a file outside the lists");

    let output = scene.generate();

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    // after the grants of the server
    let error = stderr.find("strands-box: error").unwrap_or_default();
    assert_eq!(
        &stderr[error..],
        "strands-box: error[B0109]: cannot list the tools of MCP server \"local\": MCP server closed \
         stdout before it sent a complete response. `policy generate-schema` starts a stdio server \
         in its own sandbox, with the filesystem lists of its `[mcp.<name>]` table and no network. \
         Add each file that the server needs to those lists, and install a server that its `command` \
         downloads. If it can't start without the network, generate the schema from a box.toml \
         without this server, and write its `mcp:call` rules by hand\n"
    );
    assert_eq!(scene.names_in("work"), [""; 0]);
    assert_eq!(scene.names_in("boxes"), [""; 0]);
    assert!(!scene.path("schemas").exists());
}

/// The policy that the schema helps to write can be absent or unfinished, and a server still can't
/// write its file.
#[cfg(unix)]
#[test]
fn an_unfinished_policy_stops_no_schema_and_stays_outside_every_write_grant() {
    if !namespace_launcher::namespace_launcher_is_usable() {
        return;
    }
    let script = server_script("local", &tools_response("read_page", "page"));
    for (policy, file, listed) in [
        ("home/policy.dw", None, true),
        ("home/policy.dw", Some("home/policy.dw"), true),
        ("home/policy.dw", Some("work/linked.dw"), false),
        ("work/policy.dw", None, false),
        ("work/policy.dw", Some("work/policy.dw"), false),
    ] {
        let scene = SandboxScene::new(&script, |scene| {
            format!("policy = {:?}\n", scene.path(policy))
        });
        if let Some(file) = file {
            std::fs::write(scene.path(file), "permit(").expect("an unfinished policy");
            if file != policy {
                std::os::unix::fs::symlink(scene.path(file), scene.path(policy)).expect("a link");
            }
        }

        let output = scene.generate();

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.success(), listed, "{policy}: {stderr}");
        assert_eq!(
            stderr.contains("`write` reaches this box's policy file"),
            !listed,
            "{policy}: {stderr}"
        );
        assert_eq!(scene.path("work/local.trace").exists(), listed, "{policy}");
    }
}

/// A server whose list reaches the state of the declared box, which a run refuses, doesn't start, and
/// the message doesn't ask for more grants.
#[cfg(unix)]
#[test]
fn a_list_that_reaches_the_declared_box_starts_no_server() {
    let script = server_script("local", &tools_response("read_page", "page"));
    for (box_dir, table) in [("work", "[mcp.local]"), ("work/absent", "\"local\"")] {
        let scene = SandboxScene::new(&script, |_| String::new());
        scene.place_the_box(&scene.path(box_dir));

        let output = scene.generate();

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{stderr}");
        assert!(
            stderr.contains(table)
                && stderr.contains("the grant would expose private Box state")
                && !stderr.contains("Add each file"),
            "{stderr}"
        );
        assert!(!scene.path("work/local.trace").exists());
    }
}

/// A box folder that leaves no room for a longer name beside it stops no schema.
#[cfg(unix)]
#[test]
fn a_long_box_directory_stops_no_schema() {
    if !namespace_launcher::namespace_launcher_is_usable() {
        return;
    }
    let script = server_script("local", &tools_response("read_page", "page"));
    let scene = SandboxScene::new(&script, |_| String::new());
    // the socket of a box here has the longest path that a run accepts
    let boxes = scene.path("boxes");
    let room = 103 - boxes.join("b/run/box.sock").as_os_str().len();
    let long = boxes.join("p".repeat(room - 1));
    std::fs::create_dir(&long).expect("a long folder");
    scene.place_the_box(&long.join("b"));

    // outside the server's lists
    let output = scene.command().env("TMPDIR", &boxes).output();

    let output = output.expect("run the schema command");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert_eq!(scene.names_in("boxes").len(), 1, "no folder stays");
}

/// A server whose list reaches the file of an AWS helper, which a run refuses, doesn't start.
#[cfg(unix)]
#[test]
fn a_list_that_a_run_refuses_starts_no_server() {
    let script = server_script("local", &tools_response("read_page", "page"));
    let scene = SandboxScene::new(&script, |scene| {
        let program = scene.path("work/aws-helper");
        std::fs::write(&program, "").expect("a helper");
        let profile = format!("[default]\ncredential_process = {}\n", program.display());
        std::fs::write(scene.path("aws-config"), profile).expect("the AWS configuration");
        "[egress.sts]\ndestinations = [\"sts.us-east-1.amazonaws.com\"]\nsecret.ref = \"aws://\"\n"
            .to_string()
    });

    let output = scene.generate();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("`[mcp.local]` filesystem entry") && stderr.contains("credential_process"),
        "{stderr}"
    );
    assert!(!scene.path("work/local.trace").exists());
}
