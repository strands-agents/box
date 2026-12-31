use crate::support::*;

/// A fake host whose Kiro CLI runtime folder is filled, as the pack requires before a run, in both
/// of the pack's places, so a test that runs as another OS finds it too.
fn kiro_host() -> FakeHost {
    let host = FakeHost::new();
    for folder in [".local/share/kiro-cli/runtime", ".kiro-runtime"] {
        std::fs::create_dir_all(host.home().join(folder)).expect("a runtime folder");
    }
    host
}

/// **A missing runtime folder stops the run with a refusal that says the folder is not there**,
/// instead of Box Core's bare refusal of the grant.
#[test]
fn a_kiro_run_without_its_runtime_folder_is_refused_as_a_folder_that_is_not_there() {
    let host = FakeHost::new();
    let refusal = format!("{:?}", kiro(&host).generate().expect_err("a refusal"));
    assert!(refusal.contains("which is not there"), "{refusal}");
}

/// **`box profile create` saves a Kiro profile before the runtime folder is filled and lists the
/// missing folder as a step before running**: a new user signs in on the host only after setup, so
/// refusing the profile would stop setup at its first step.
#[test]
fn a_kiro_profile_is_saved_without_its_runtime_folder_and_lists_it_as_a_step_before_running() {
    let host = FakeHost::new();
    let created = host
        .profile()
        .with("kiro")
        .create()
        .expect("a profile before the runtime folder is filled");
    let summary = created.guided_summary(false);
    let (_, steps) = summary
        .split_once("BEFORE RUNNING\n")
        .unwrap_or_else(|| panic!("the steps before running: {summary}"));
    let steps = steps.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(steps.contains("which is not there"), "{steps}");
    let plain = created.summary(false);
    assert!(
        !plain.contains("Kiro CLI is not on this host") && plain.contains("which is not there"),
        "the plain summary names a step, not a missing program: {plain}"
    );
}

/// A host with one installed legacy power, `probe-power`, that names an MCP server.
fn host_with_a_power() -> FakeHost {
    let host = kiro_host();
    let power = host.home().join(".kiro/powers/installed/probe-power");
    std::fs::create_dir_all(&power).expect("a folder");
    for (file, text) in [
        (
            "POWER.md",
            "---\nname: probe-power\ndescription: feature-probe-power\n---\n",
        ),
        (
            "mcp.json",
            r#"{"mcpServers":{"probe":{"command":"probe-server","env":{"KEY":"secret"}}}}"#,
        ),
    ] {
        std::fs::write(power.join(file), text).expect("a power file");
    }
    host
}

#[test]
fn import_powers_reports_the_file_its_row_excludes_and_a_sync_leaves_it_out_too() {
    let host = host_with_a_power();
    host.profile()
        .with("kiro")
        .option("kiro.import-powers", "true")
        .create()
        .expect("a profile")
        .write(false)
        .expect("a write");
    let preview = host
        .launcher()
        .preview("kiro", &host.project())
        .expect("a preview");
    assert_eq!(
        preview.links,
        [(
            "~/.kiro/powers/installed/probe-power/mcp.json".to_string(),
            "not copied: the row's `exclude` names it".to_string()
        )]
    );
    let launch = host
        .launcher()
        .prepare("kiro", &host.project(), None)
        .expect("a launch");
    let power = storage_root(&host.home().join(".strands/box"), "kiro")
        .join("agent/home/.kiro/powers/installed/probe-power");
    assert!(power.join("POWER.md").is_file(), "the copy ran");
    assert!(!power.join("mcp.json").exists(), "the MCP servers stay out");
    assert_eq!(
        launch.not_copied(),
        [(
            "~/.kiro/powers/installed/probe-power/mcp.json".to_string(),
            "the row's `exclude` names it".to_string()
        )]
    );
    std::fs::write(
        host.home()
            .join(".kiro/powers/installed/probe-power/mcp.json"),
        r#"{"mcpServers":{}}"#,
    )
    .expect("a host edit");
    host.launcher()
        .prepare("kiro", &host.project(), None)
        .expect("a second launch");
    assert!(
        !power.join("mcp.json").exists(),
        "a sync leaves the MCP servers out too"
    );
}

fn kiro(host: &FakeHost) -> Trial {
    host.trial().with("kiro").option("kiro.sign-in", "api-key")
}

/// **A `kiro.runtime` that holds Kiro CLI's sign-in folder is refused; a runtime beside it is
/// not**: SQLite removes and makes again `data.sqlite3-wal` and `-shm`, and a file made again
/// during the run escapes a running deny, so the sign-in is safe only outside the grant, even with
/// every sign-in file there. Kiro CLI's own `runtime` folder and a folder elsewhere still load.
#[test]
fn a_kiro_runtime_that_holds_kiro_clis_sign_in_folder_is_refused_and_one_beside_it_is_not() {
    let host = FakeHost::new();
    let data = host.home().join(".local/share/kiro-cli");
    let elsewhere = host.home().join("kiro-runtime");
    for folder in [data.join("runtime"), elsewhere.clone()] {
        std::fs::create_dir_all(folder).expect("a runtime folder");
    }
    for file in ["data.sqlite3", "data.sqlite3-wal", "data.sqlite3-shm"] {
        std::fs::write(data.join(file), "sign-in").expect("a sign-in file");
    }
    for broad in [data.clone(), host.home().join(".local/share"), host.home()] {
        let refusal = format!(
            "{:?}",
            kiro(&host)
                .os("linux")
                .option("kiro.runtime", broad.display().to_string())
                .generate()
                .expect_err("a refusal")
        );
        for part in [
            data.join("data.sqlite3").display().to_string(),
            "is optional, so it can be absent or made again".to_string(),
            broad.display().to_string(),
        ] {
            assert!(refusal.contains(&part), "{part}: {refusal}");
        }
    }
    for runtime in [data.join("runtime"), elsewhere] {
        let generated = kiro(&host)
            .os("linux")
            .option("kiro.runtime", runtime.display().to_string())
            .generate()
            .unwrap_or_else(|error| panic!("{}: {error:?}", runtime.display()));
        let file: toml::Value = toml::from_str(generated.box_toml()).expect("TOML");
        let exec = string_list(file["agent"]["filesystem"].get("exec"));
        assert!(
            exec.contains(&runtime.display().to_string()),
            "exec: {exec:?}"
        );
    }
}

#[test]
fn the_next_steps_of_a_kiro_profile_name_its_key_for_both_hosts() {
    let host = kiro_host();
    let steps = host
        .profile()
        .with("kiro")
        .option("kiro.sign-in", "api-key")
        .create()
        .expect("a profile")
        .next_steps(false);
    assert!(
        steps.contains(
            "  1. Put the key for management.us-east-1.kiro.dev and runtime.us-east-1.kiro.dev \
             in KIRO_API_KEY.\n  2. Start Kiro CLI in the box"
        ),
        "{steps}"
    );
}

#[test]
fn a_kiro_run_with_import_memory_copies_the_memory_once_and_writes_nothing_back() {
    let host = kiro_host();
    host.profile()
        .with("kiro")
        .option("kiro.import-memory", "true")
        .create()
        .expect("a profile")
        .write(false)
        .expect("a write");
    let memory = host.home().join(".kiro/memories/memories.db");
    std::fs::create_dir_all(memory.parent().expect("a parent")).expect("a folder");
    std::fs::write(&memory, "shared").expect("a memory");
    host.launcher()
        .prepare("kiro", &host.project(), None)
        .expect("a launch");
    let copy = storage_root(&host.home().join(".strands/box"), "kiro")
        .join("agent/home/.kiro/memories/memories.db");
    assert_eq!(
        std::fs::read_to_string(&copy).expect("a copy"),
        "shared",
        "the first run copies the memory"
    );

    std::fs::write(&copy, "saved in the box").expect("a box edit");
    std::fs::write(&memory, "host, later").expect("a write");
    host.launcher()
        .prepare("kiro", &host.project(), None)
        .expect("a second launch");
    assert_eq!(
        std::fs::read_to_string(&copy).expect("the copy"),
        "saved in the box",
        "no sync: the box keeps its memory"
    );
    assert_eq!(
        std::fs::read_to_string(&memory).expect("host"),
        "host, later",
        "nothing goes back to the host"
    );
}

#[test]
fn mcp_import_declares_the_hosts_kiro_servers_and_keeps_their_keys_out_of_the_boxs_mcp_json() {
    let host = kiro_host();
    brew_program(&host, "mcp-local");
    let source = host.home().join(".kiro/settings/mcp.json");
    std::fs::create_dir_all(source.parent().expect("a parent")).expect("a folder");
    std::fs::write(
        &source,
        r#"{"mcpServers": {
            "local": {"command": "mcp-local", "args": ["--quiet"], "env": {"TOKEN": "${LOCAL_TOKEN}"}, "autoApprove": ["probe"], "timeout": 120000},
            "resting": {"command": "mcp-local", "disabled": true},
            "docs": {"url": "https://docs.example.com/mcp", "headers": {"Authorization": "Bearer ${DOCS_TOKEN}"}}}}"#,
    )
    .expect("the host's servers");
    host.profile()
        .with("kiro")
        .option("kiro.import-mcp", "true")
        .create()
        .expect("a profile")
        .write(false)
        .expect("a write");
    let launch = host
        .launcher()
        .environment(&[
            ("LOCAL_TOKEN", "local-secret"),
            ("DOCS_TOKEN", "docs-secret"),
        ])
        .prepare("kiro", &host.project(), None)
        .expect("a launch");
    let compiled: toml::Table =
        toml::from_str(&std::fs::read_to_string(launch.config()).expect("box.toml")).expect("TOML");
    let docs: toml::Value = toml::from_str(
        r#"
type = "http"
destinations = ["docs.example.com"]
[secret]
ref = "env://DOCS_TOKEN"
header = "Authorization"
prefix = "Bearer "
"#,
    )
    .expect("expected");
    assert_eq!(compiled["mcp"]["docs"], docs);
    let local = compiled["mcp"]["local"].as_table().expect("local");
    assert_eq!(local["env"]["TOKEN"].as_str(), Some("local-secret"));
    assert!(
        compiled["mcp"].get("resting").is_none(),
        "a server turned off with disabled = true gets no program, host, or key: {:?}",
        compiled["mcp"].get("resting")
    );

    let target = storage_root(&host.home().join(".strands/box"), "kiro")
        .join("agent/home/.kiro/settings/mcp.json");
    let text = std::fs::read_to_string(&target).expect("the box's mcp.json");
    for secret in ["local-secret", "docs-secret"] {
        assert!(!text.contains(secret), "{text}");
    }
    let saved: serde_json::Value = serde_json::from_str(&text).expect("JSON");
    assert_eq!(
        saved["mcpServers"]["local"]["autoApprove"],
        serde_json::json!(["probe"])
    );
    assert_eq!(
        saved["mcpServers"]["resting"]["disabled"],
        serde_json::json!(true)
    );

    host.profile()
        .with("kiro")
        .create()
        .expect("a profile")
        .write(true)
        .expect("a write");
    std::fs::remove_file(&target).expect("remove the import");
    let off = host
        .launcher()
        .prepare("kiro", &host.project(), None)
        .expect("a launch");
    let compiled: toml::Table =
        toml::from_str(&std::fs::read_to_string(off.config()).expect("box.toml")).expect("TOML");
    assert!(compiled.get("mcp").is_none(), "off by default");
    assert!(!target.exists(), "off by default writes no mcp.json");
}

/// **With `XDG_DATA_HOME` set, the box reads the runtime and denies the sign-in there**, because
/// Kiro CLI keeps its data folder under it then, so `~/.local/share` would hold neither.
#[test]
fn a_kiro_box_follows_xdg_data_home_for_the_runtime_and_the_sign_in() {
    let host = FakeHost::new();
    let xdg = host.home().join("xdg");
    let data = xdg.join("kiro-cli");
    std::fs::create_dir_all(data.join("runtime")).expect("a runtime folder");
    std::fs::write(data.join("data.sqlite3"), "sign-in").expect("a sign-in");
    let generated = kiro(&host)
        .os("linux")
        .variable("XDG_DATA_HOME", xdg.display().to_string())
        .generate()
        .expect("a configuration");
    let file: toml::Value = toml::from_str(generated.box_toml()).expect("TOML");
    let agent = &file["agent"];
    assert_eq!(
        agent["env"]["KIRO_RUNTIME_DIR"].as_str(),
        Some(data.join("runtime").display().to_string().as_str())
    );
    let deny = string_list(agent["filesystem"].get("deny"));
    let sign_in = data.join("data.sqlite3").display().to_string();
    assert!(deny.contains(&sign_in), "deny: {deny:?}");
}

/// **A sign-in that is there when the run starts is denied**: Kiro CLI keeps it beside its
/// runtime, so the box gets the runtime and a deny of the sign-in.
#[test]
fn a_kiro_sign_in_on_the_host_is_denied_beside_the_runtime() {
    let host = FakeHost::new();
    let data = host.home().join(".local/share/kiro-cli");
    std::fs::create_dir_all(data.join("runtime")).expect("a runtime folder");
    std::fs::write(data.join("data.sqlite3"), "sign-in").expect("a sign-in");
    let generated = kiro(&host).os("linux").generate().expect("a configuration");
    let file: toml::Value = toml::from_str(generated.box_toml()).expect("TOML");
    let deny = string_list(file["agent"]["filesystem"].get("deny"));
    let sign_in = data.join("data.sqlite3").display().to_string();
    assert!(deny.contains(&sign_in), "deny: {deny:?}");
}

/// Prepares a launch, writes a made-up address under both sign-in keys and all three request keys in
/// the stored `cli.json`, prepares a second launch, and asserts that each address is what the first
/// launch gave it.
fn addresses_do_not_last(host: &FakeHost) {
    host.launcher()
        .prepare("kiro", &host.project(), None)
        .expect("a launch");
    let copy = storage_root(&host.home().join(".strands/box"), "kiro")
        .join("agent/home/.kiro/settings/cli.json");
    let made_up = "https://portal.example.test";
    let first: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&copy).expect("the copy")).expect("JSON");
    let mut settings = first.clone();
    for key in ["auth.portalUrl", "api.kiroauth.service"] {
        settings[key] = serde_json::Value::String(made_up.into());
    }
    for key in [
        "api.krs.service",
        "api.cps.service",
        "api.codewhisperer.service",
    ] {
        settings[key] = serde_json::json!({ "endpoint": made_up, "region": "us-east-1" });
    }
    std::fs::write(&copy, settings.to_string()).expect("the edited copy");
    host.launcher()
        .prepare("kiro", &host.project(), None)
        .expect("a second launch");
    let settings: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&copy).expect("the copy")).expect("JSON");
    for key in [
        "auth.portalUrl",
        "api.kiroauth.service",
        "api.codewhisperer.service",
    ] {
        assert_eq!(settings[key], first[key], "{key}: {settings}");
    }
    for key in ["api.krs.service", "api.cps.service"] {
        assert_eq!(
            settings[key]["endpoint"], first[key]["endpoint"],
            "{key}: {settings}"
        );
    }
}

/// Each start undoes an address set in an earlier run: Kiro CLI reads where to sign in from
/// `auth.portalUrl` and `api.kiroauth.service` in the stored `cli.json`, and where to send its
/// requests from `api.krs.service`, `api.cps.service` and `api.codewhisperer.service`.
#[test]
fn a_kiro_run_does_not_keep_an_address_from_an_earlier_run() {
    let host = kiro_host();
    host.profile()
        .with("kiro")
        .create()
        .expect("a profile")
        .write(false)
        .expect("a write");
    addresses_do_not_last(&host);
}

/// The same, through the pack's `cli.json` row for `kiro.import-agents = true`.
#[test]
fn a_kiro_run_with_import_agents_does_not_keep_an_address_from_an_earlier_run() {
    let host = kiro_host();
    host.profile()
        .with("kiro")
        .option("kiro.import-agents", "true")
        .create()
        .expect("a profile")
        .write(false)
        .expect("a write");
    addresses_do_not_last(&host);
}
