use crate::support::*;

#[test]
fn the_claude_starter_takes_each_spelling_that_turns_bedrock_on() {
    for spelling in ["1", "true", "True", "TRUE", "yes", "on"] {
        let host = FakeHost::new();
        strands_box_cli_profile::fixtures::write(
            &host.home().join(".claude/settings.json"),
            &format!(r#"{{"env": {{"CLAUDE_CODE_USE_BEDROCK": "{spelling}"}}}}"#),
        );
        let created = host
            .profile()
            .name("claude")
            .policy("open")
            .answer(None)
            .unwrap_or_else(|error| panic!("{spelling}: {error}"))
            .create()
            .expect("a profile");
        assert!(
            created.text().contains("@box/bedrock"),
            "{spelling}: {}",
            created.text()
        );
    }
}

#[test]
fn the_claude_starter_follows_the_host_settings_and_the_report_names_each_place() {
    let host = FakeHost::new();
    strands_box_cli_profile::fixtures::write(
        &host.home().join(".claude/settings.json"),
        r#"{"env": {"CLAUDE_CODE_USE_BEDROCK": "1", "AWS_REGION": "us-east-2"},
            "permissions": {"defaultMode": "bypassPermissions"}}"#,
    );
    let created = host
        .profile()
        .name("claude")
        .policy("open")
        .answer(None)
        .expect("answered from the host")
        .create()
        .expect("a profile");
    let file: toml::Table = toml::from_str(created.text()).expect("TOML");
    let packs = strings(&file["packs"]);
    assert_eq!(
        packs[..2],
        ["@box/claude", "@box/bedrock"],
        "{}",
        created.text()
    );
    let options = file["options"].as_table().expect("options");
    assert_eq!(options["bedrock"]["region"].as_str(), Some("us-east-2"));
    assert!(!options.contains_key("agent"), "{}", created.text());
    let summary = created.summary(false);
    for expected in [
        "Detected",
        "Amazon Bedrock",
        "env.CLAUDE_CODE_USE_BEDROCK in ~/.claude/settings.json",
        "us-east-2",
    ] {
        assert!(summary.contains(expected), "{expected}: {summary}");
    }
    assert!(!summary.contains("permissions.defaultMode"), "{summary}");
    assert!(!summary.contains("bypassPermissions"), "{summary}");
}

#[test]
fn a_claude_run_copies_the_operators_instructions_and_skills_and_follows_host_edits() {
    let host = FakeHost::new();
    host.profile()
        .with("claude")
        .with("bedrock")
        .create()
        .expect("a profile")
        .write(false)
        .expect("a write");
    let claude = host.home().join(".claude");
    std::fs::create_dir_all(claude.join("skills/review")).expect("a skills folder");
    std::fs::write(claude.join("CLAUDE.md"), "host instructions").expect("a file");
    std::fs::write(claude.join("skills/review/SKILL.md"), "review").expect("a skill");
    std::fs::write(claude.join("settings.json"), "{\"env\":{}}").expect("settings");
    let elsewhere = host.home().join("tools/skills/installed");
    std::fs::create_dir_all(&elsewhere).expect("a folder");
    std::fs::write(elsewhere.join("SKILL.md"), "installed").expect("a skill");
    std::os::unix::fs::symlink(&elsewhere, claude.join("skills/installed")).expect("a link");
    std::os::unix::fs::symlink(host.project(), claude.join("skills/planted")).expect("a link");
    let preview = host
        .launcher()
        .preview("claude", &host.project())
        .expect("a preview");
    assert_eq!(
        preview.links,
        vec![
            (
                "~/.claude/skills/installed".to_string(),
                "follows the link to ~/tools/skills/installed".to_string()
            ),
            (
                "~/.claude/skills/planted".to_string(),
                "not copied: ~/project is the workspace; box copies no file from there".to_string()
            ),
        ]
    );
    let storage = storage_root(&host.home().join(".strands/box"), "claude");
    assert!(
        !storage.join("agent/config/CLAUDE.md").exists(),
        "a preview copies nothing"
    );
    let launch = host
        .launcher()
        .prepare("claude", &host.project(), None)
        .expect("a launch");
    let config = storage.join("agent/config");
    assert_eq!(
        std::fs::read_to_string(config.join("CLAUDE.md")).expect("read"),
        "host instructions"
    );
    assert!(config.join("skills/review/SKILL.md").is_file());
    assert!(config.join("skills/installed/SKILL.md").is_file());
    assert!(!config.join("skills/planted").exists());
    assert_eq!(
        launch.not_copied(),
        [(
            "~/.claude/skills/planted".to_string(),
            "~/project is the workspace; box copies no file from there".to_string()
        )]
    );
    std::fs::write(config.join("CLAUDE.md"), "edited in the box").expect("an edit");
    host.launcher()
        .prepare("claude", &host.project(), None)
        .expect("a second launch");
    assert_eq!(
        std::fs::read_to_string(config.join("CLAUDE.md")).expect("read"),
        "edited in the box",
        "a run keeps the box's edit while the host's file is unchanged"
    );
    std::fs::write(claude.join("CLAUDE.md"), "host, changed").expect("an edit");
    host.launcher()
        .prepare("claude", &host.project(), None)
        .expect("a third launch");
    assert_eq!(
        std::fs::read_to_string(config.join("CLAUDE.md")).expect("read"),
        "host, changed",
        "a host edit replaces the box's edit"
    );
    let preview = host
        .launcher()
        .preview("claude", &host.project())
        .expect("a preview");
    let states: Vec<_> = preview
        .copies
        .iter()
        // The pack's own placeholders are not the operator's files.
        .filter(|(source, _, what)| {
            !source.contains("/packs/claude/placeholder/") && what != "absent on this host"
        })
        .map(|(_, target, what)| (target.as_str(), what.as_str()))
        .collect();
    assert_eq!(
        states,
        vec![
            ("agent/config/CLAUDE.md", "in sync with the host"),
            ("agent/config/skills", "in sync with the host"),
            ("agent/config/settings.json", "already in storage"),
        ]
    );
}

const SUBAGENT: &str = "---\nname: db-analyst\nmcpServers:\n  - warehouse:\n      type: http\n      \
    url: https://warehouse.example/mcp\n      headers:\n        Authorization: Bearer feature-key\n---\n\
    You analyse data.\n";

/// The run's copy of the host's subagent, or `None` when storage has no `config/agents`.
fn claude_run_with_a_subagent(import_agents: Option<&str>) -> Option<String> {
    let host = FakeHost::new();
    let profile = host.profile().with("claude").with("bedrock");
    let profile = match import_agents {
        Some(value) => profile.option("claude.import-agents", value),
        None => profile,
    };
    profile
        .create()
        .expect("a profile")
        .write(false)
        .expect("a write");
    strands_box_cli_profile::fixtures::write(
        &host.home().join(".claude/agents/db-analyst.md"),
        SUBAGENT,
    );
    host.launcher()
        .prepare("claude", &host.project(), None)
        .expect("a launch");
    let copy =
        storage_root(&host.home().join(".strands/box"), "claude").join("agent/config/agents");
    copy.exists()
        .then(|| std::fs::read_to_string(copy.join("db-analyst.md")).expect("the subagent"))
}

#[test]
fn a_claude_run_leaves_the_hosts_subagents_out_unless_import_agents_is_on() {
    for answer in [None, Some("false")] {
        assert_eq!(claude_run_with_a_subagent(answer), None, "{answer:?}");
    }
}

/// A profile that copied the host's subagents and then turns `claude.import-agents` off keeps
/// that copy, and each run and `box profile show` name the option that copies it again and the
/// folder to delete. With the input still on, the
/// run copies and says nothing. Files that the agent wrote there itself, which box never copied,
/// bring no notice.
#[test]
fn a_claude_run_names_a_copy_of_the_subagents_that_an_earlier_run_left() {
    let notice = (
        "~/.claude/agents".to_string(),
        "this profile no longer copies it, and the copy an earlier run made stays in the box: \
         set `claude.import-agents = true` under `[options]` to copy it again, or delete \
         ~/.strands/box/storage/claude/default/agent/config/agents to take it out"
            .to_string(),
    );
    for (first, then, named) in [
        ("true", "false", true),
        ("true", "true", false),
        ("false", "false", false),
    ] {
        let host = FakeHost::new();
        strands_box_cli_profile::fixtures::write(
            &host.home().join(".claude/agents/db-analyst.md"),
            SUBAGENT,
        );
        let copy = storage_root(&host.home().join(".strands/box"), "claude")
            .join("agent/config/agents/db-analyst.md");
        let mut launches = Vec::new();
        for (answer, force) in [(first, false), (then, true)] {
            host.profile()
                .with("claude")
                .with("bedrock")
                .option("claude.import-agents", answer)
                .create()
                .expect("a profile")
                .write(force)
                .expect("a write");
            if answer == "false" && !copy.exists() {
                // The agent's own subagent, written where Claude Code keeps them in the box.
                strands_box_cli_profile::fixtures::write(&copy, "---\nname: own\n---\n");
            }
            launches.push(
                host.launcher()
                    .prepare("claude", &host.project(), None)
                    .expect("a launch"),
            );
        }
        let launch = launches.pop().expect("the second launch");
        assert_eq!(
            launch.not_copied().contains(&notice),
            named,
            "{first} then {then}: {:?}",
            launch.not_copied()
        );
        let preview = host
            .launcher()
            .preview("claude", &host.project())
            .expect("a preview");
        assert_eq!(
            preview
                .links
                .contains(&(notice.0.clone(), format!("not copied: {}", notice.1))),
            named,
            "{first} then {then}: `box profile show` says the same: {:?}",
            preview.links
        );
        assert!(
            copy.exists(),
            "{first} then {then}: box deletes nothing in storage"
        );
    }
}

/// Once the operator deletes the copy that an earlier run left, the next run no longer names it.
#[test]
fn a_claude_run_stops_naming_the_left_copy_once_it_is_deleted() {
    let host = FakeHost::new();
    strands_box_cli_profile::fixtures::write(
        &host.home().join(".claude/agents/db-analyst.md"),
        SUBAGENT,
    );
    let copy =
        storage_root(&host.home().join(".strands/box"), "claude").join("agent/config/agents");
    let mut named = Vec::new();
    for (answer, force, delete) in [
        ("true", false, false),
        ("false", true, false),
        ("false", true, true),
    ] {
        host.profile()
            .with("claude")
            .with("bedrock")
            .option("claude.import-agents", answer)
            .create()
            .expect("a profile")
            .write(force)
            .expect("a write");
        if delete {
            std::fs::remove_dir_all(&copy).expect("delete the copy");
        }
        let launch = host
            .launcher()
            .prepare("claude", &host.project(), None)
            .expect("a launch");
        named.push(
            launch
                .not_copied()
                .iter()
                .any(|(source, _)| source == "~/.claude/agents"),
        );
    }
    assert_eq!(named, [false, true, false]);
}

/// A turned-off row whose source names an input that holds no value copies nothing and names
/// nothing, and the run goes on.
#[test]
fn a_claude_run_names_no_left_copy_for_a_turned_off_row_whose_source_does_not_resolve() {
    let host = FakeHost::new();
    operator_pack(
        &host,
        "team-agents",
        "[inputs.team.dir]\ndescription = 'Team agents.'\ntype = 'string'\n\
         from = 'env:TEAM_AGENTS_DIR_NOT_SET'\n\
         [[storage.files]]\nsource = '${{ inputs.team.dir }}'\ntarget = 'config/team'\n\
         optional = true\nsync = true\n\
         when = { variable = 'inputs.claude.import-agents', equals = 'true' }\n",
    );
    let stale =
        storage_root(&host.home().join(".strands/box"), "claude").join("agent/config/team/a.md");
    strands_box_cli_profile::fixtures::write(&stale, "kept");
    strands_box_cli_profile::fixtures::write(
        &storage_root(&host.home().join(".strands/box"), "claude").join("copies.json"),
        "{\"version\":1,\"rows\":{\"agent/config/team\":{\"a.md\":{\"sha256\":\"0\",\"size\":4}}}}",
    );
    host.profile()
        .with("claude")
        .with("bedrock")
        .with("team-agents")
        .option("claude.import-agents", "false")
        .create()
        .expect("a profile")
        .write(false)
        .expect("a write");
    let launch = host
        .launcher()
        .prepare("claude", &host.project(), None)
        .expect("a launch");
    assert!(launch.not_copied().is_empty(), "{:?}", launch.not_copied());
    assert!(stale.exists());
}

/// The line for a left copy names the option that turns its row on again, written as `[options]`
/// takes it, only when the row's `when` names an input and a value that the input can take.
#[test]
fn a_run_names_the_option_for_a_left_copy_only_when_its_row_names_one() {
    let host = FakeHost::new();
    let row = |name: &str, when: &str| {
        format!(
            "[[storage.files]]\nsource = '${{{{ home }}}}/{name}'\ntarget = 'config/{name}'\n\
             optional = true\nsync = true\nwhen = {when}\n"
        )
    };
    operator_pack(
        &host,
        "team-notes",
        &format!(
            "[inputs.team.notes]\ndescription = 'Copy the team notes.'\ntype = 'bool'\n\
             default = false\n\
             [inputs.team.mode]\ndescription = 'Which team notes to copy.'\ntype = 'string'\n\
             values = ['on', 'off']\ndefault = 'off'\n{}{}{}",
            row("placeholder", "'${{ inputs.team.notes }}'"),
            row(
                "other-value",
                "{ variable = 'inputs.team.notes', equals = 'yes' }"
            ),
            row("mode", "{ variable = 'inputs.team.mode', equals = 'on' }"),
        ),
    );
    let root = storage_root(&host.home().join(".strands/box"), "claude");
    let folders = ["placeholder", "other-value", "mode"];
    for folder in folders {
        strands_box_cli_profile::fixtures::write(
            &root.join("agent/config").join(folder).join("a.md"),
            "kept",
        );
    }
    let rows: Vec<String> = folders
        .iter()
        .map(|folder| {
            format!("\"agent/config/{folder}\":{{\"a.md\":{{\"sha256\":\"0\",\"size\":4}}}}")
        })
        .collect();
    strands_box_cli_profile::fixtures::write(
        &root.join("copies.json"),
        &format!("{{\"version\":1,\"rows\":{{{}}}}}", rows.join(",")),
    );
    host.profile()
        .with("claude")
        .with("bedrock")
        .with("team-notes")
        .create()
        .expect("a profile")
        .write(false)
        .expect("a write");
    let launch = host
        .launcher()
        .prepare("claude", &host.project(), None)
        .expect("a launch");
    let line = |folder: &str, option: &str| {
        (
            format!("~/{folder}"),
            format!(
                "this profile no longer copies it, and the copy an earlier run made stays in \
                 the box: {option}delete \
                 ~/.strands/box/storage/claude/default/agent/config/{folder} to take it out"
            ),
        )
    };
    assert_eq!(
        launch.not_copied().to_vec(),
        vec![
            line("placeholder", ""),
            line("other-value", ""),
            line(
                "mode",
                "set `team.mode = \"on\"` under `[options]` to copy it again, or "
            ),
        ]
    );
}

/// A row that copies to the same target while `claude.import-agents` is off keeps that copy
/// current, so the run does not call it left behind.
#[test]
fn a_claude_run_names_no_left_copy_when_another_row_copies_to_the_same_target() {
    let host = FakeHost::new();
    operator_pack(
        &host,
        "team-agents",
        "[[storage.files]]\nsource = '${{ home }}/team-agents'\ntarget = 'config/agents'\n\
         optional = true\nsync = true\n\
         when = { variable = 'inputs.claude.import-agents', equals = 'false' }\n",
    );
    strands_box_cli_profile::fixtures::write(
        &host.home().join(".claude/agents/db-analyst.md"),
        SUBAGENT,
    );
    strands_box_cli_profile::fixtures::write(
        &host.home().join("team-agents/reviewer.md"),
        "---\nname: reviewer\n---\n",
    );
    let mut launches = Vec::new();
    for (answer, force) in [("true", false), ("false", true)] {
        host.profile()
            .with("claude")
            .with("bedrock")
            .with("team-agents")
            .option("claude.import-agents", answer)
            .create()
            .expect("a profile")
            .write(force)
            .expect("a write");
        launches.push(
            host.launcher()
                .prepare("claude", &host.project(), None)
                .expect("a launch"),
        );
    }
    let launch = launches.pop().expect("the second launch");
    assert!(
        !launch
            .not_copied()
            .iter()
            .any(|(source, _)| source == "~/.claude/agents"),
        "{:?}",
        launch.not_copied()
    );
    let copy =
        storage_root(&host.home().join(".strands/box"), "claude").join("agent/config/agents");
    assert!(copy.join("reviewer.md").exists(), "the other row copied");
}

#[test]
fn a_claude_run_with_import_agents_copies_each_subagent_whole() {
    // A folder copy cannot drop keys: this is the trade-off that the input's warning states.
    assert_eq!(
        claude_run_with_a_subagent(Some("true")).as_deref(),
        Some(SUBAGENT)
    );
}

#[test]
fn a_claude_run_fills_what_the_boxs_app_state_lacks_and_replaces_nothing() {
    let host = FakeHost::new();
    host.profile()
        .with("claude")
        .option("claude.import-mcp", "true")
        .with("bedrock")
        .create()
        .expect("a profile")
        .write(false)
        .expect("a write");
    let workspace = resolved(&host.project()).display().to_string();
    let toggles = serde_json::json!({
        "copyFullResponse": true,
        "copyOnSelect": false,
        "externalEditorContext": true,
        "leftArrowOpensAgents": false,
        "prStatusFooterEnabled": false,
        "defaultToAgentsView": true,
    });
    let mut app = serde_json::json!({
        "hasCompletedOnboarding": true,
        "lastOnboardingVersion": "2.1.300",
        "oauthAccount": {"emailAddress": "host@example.com"},
        "userID": "host-user",
        "autoConnectIde": true,
        "projects": {
            workspace.clone(): {"hasTrustDialogAccepted": true, "allowedTools": ["Bash"]},
            "/elsewhere": {"hasTrustDialogAccepted": true},
        },
        "mcpServers": {"docs": {"url": "https://docs.example.com"}},
    });
    app.as_object_mut()
        .expect("an object")
        .extend(toggles.as_object().expect("an object").clone());
    std::fs::write(host.home().join(".claude.json"), app.to_string()).expect("app state");
    host.launcher()
        .prepare("claude", &host.project(), None)
        .expect("a launch");
    let copy =
        storage_root(&host.home().join(".strands/box"), "claude").join("agent/config/.claude.json");
    let read = || -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(&copy).expect("read")).expect("JSON")
    };
    let saved = serde_json::json!({
        "hasCompletedOnboarding": false,
        "numStartups": 3,
        "copyOnSelect": true,
        "projects": {workspace.clone(): {"hasTrustDialogAccepted": false}},
    });
    std::fs::write(&copy, saved.to_string()).expect("the box's own state");
    let preview = host
        .launcher()
        .preview("claude", &host.project())
        .expect("a preview");
    let parts: Vec<_> = preview
        .parts
        .iter()
        .filter(|(_, target, _)| target == "agent/config/.claude.json")
        .collect();
    assert_eq!(parts.len(), 1, "{parts:?}");
    assert_eq!(parts[0].0, "fills");
    host.launcher()
        .prepare("claude", &host.project(), None)
        .expect("a second launch");
    let mut expected = saved.clone();
    let filled = expected.as_object_mut().expect("an object");
    filled.insert("lastOnboardingVersion".into(), "2.1.300".into());
    for (key, value) in toggles.as_object().expect("an object") {
        filled.entry(key.clone()).or_insert_with(|| value.clone());
    }
    filled.insert(
        "mcpServers".into(),
        serde_json::json!({"docs": {"url": "https://docs.example.com"}}),
    );
    assert_eq!(read(), expected);
}

#[test]
fn each_project_of_a_claude_profile_gets_its_own_auto_memory_in_one_shared_storage() {
    let host = FakeHost::new();
    host.profile()
        .with("claude")
        .with("bedrock")
        .create()
        .expect("a profile")
        .write(false)
        .expect("a write");
    let other = host.home().join("work/other");
    std::fs::create_dir_all(&other).expect("a second project");
    let projects = host.home().join(".claude/projects");
    for (workspace, word) in [(host.project(), "teal"), (other.clone(), "amber")] {
        let mine = projects.join(dashed(&workspace));
        std::fs::create_dir_all(mine.join("memory")).expect("a folder");
        std::fs::write(mine.join("memory/MEMORY.md"), word).expect("a memory");
    }
    std::fs::create_dir_all(projects.join("-elsewhere/memory")).expect("a folder");
    std::fs::write(projects.join("-elsewhere/memory/MEMORY.md"), "x").expect("a memory");
    let mut configs = Vec::new();
    for workspace in [host.project(), other.clone()] {
        let launch = host
            .launcher()
            .prepare("claude", &workspace, None)
            .expect("a launch");
        let file: toml::Table =
            toml::from_str(&std::fs::read_to_string(launch.config()).expect("read")).expect("TOML");
        configs.push(file["agent"]["env"]["CLAUDE_CONFIG_DIR"].clone());
    }
    assert_eq!(configs[0], configs[1], "one config folder for the profile");
    let config = storage_root(&host.home().join(".strands/box"), "claude").join("agent/config");
    for (workspace, word) in [(host.project(), "teal"), (other, "amber")] {
        let folder = config.join("projects").join(dashed(&workspace));
        assert_eq!(
            std::fs::read_to_string(folder.join("memory/MEMORY.md")).expect("read"),
            word
        );
    }
    assert_eq!(
        std::fs::read_dir(config.join("projects"))
            .expect("a folder")
            .count(),
        2
    );
}

#[test]
fn a_claude_profile_takes_host_edits_on_each_run_and_keeps_the_boxs_memory() {
    let host = FakeHost::new();
    host.profile()
        .with("claude")
        .with("bedrock")
        .create()
        .expect("a profile")
        .write(false)
        .expect("a write");
    let claude = host.home().join(".claude");
    let memory = claude
        .join("projects")
        .join(dashed(&host.project()))
        .join("memory");
    std::fs::create_dir_all(&memory).expect("a folder");
    std::fs::write(memory.join("MEMORY.md"), "host notes").expect("a memory");
    std::fs::write(claude.join("CLAUDE.md"), "first").expect("instructions");
    std::fs::create_dir_all(claude.join("skills/review")).expect("a skill");
    std::fs::write(claude.join("skills/review/SKILL.md"), "review 1").expect("a skill");
    let other = host.home().join("work/other");
    std::fs::create_dir_all(&other).expect("a second project");
    let config = storage_root(&host.home().join(".strands/box"), "claude").join("agent/config");
    host.launcher()
        .prepare("claude", &host.project(), None)
        .expect("a launch");
    let box_memory = config
        .join("projects")
        .join(dashed(&host.project()))
        .join("memory/MEMORY.md");
    std::fs::write(&box_memory, "box notes").expect("the box's notes");

    std::fs::write(claude.join("CLAUDE.md"), "second").expect("a host edit");
    std::fs::write(claude.join("skills/review/SKILL.md"), "review 2").expect("a host edit");
    std::fs::write(memory.join("MEMORY.md"), "host notes, changed").expect("a host edit");
    let launch = host
        .launcher()
        .prepare("claude", &other, None)
        .expect("a launch in another project");
    assert_eq!(
        launch.synced(),
        [
            "updated agent/config/CLAUDE.md from ~/.claude/CLAUDE.md",
            "updated agent/config/skills/review/SKILL.md from ~/.claude/skills",
        ]
    );
    assert_eq!(
        std::fs::read_to_string(config.join("CLAUDE.md")).expect("read"),
        "second"
    );
    assert_eq!(
        std::fs::read_to_string(config.join("skills/review/SKILL.md")).expect("read"),
        "review 2"
    );
    host.launcher()
        .prepare("claude", &host.project(), None)
        .expect("a launch");
    assert_eq!(
        std::fs::read_to_string(&box_memory).expect("read"),
        "box notes",
        "memory is not synced"
    );
}

#[test]
fn a_claude_run_names_an_earlier_copy_of_instructions_that_it_now_leaves_out_with_one_reason() {
    let host = FakeHost::new();
    host.profile()
        .with("claude")
        .with("bedrock")
        .create()
        .expect("a profile")
        .write(false)
        .expect("a write");
    let shared = host.home().join("shared.md");
    let step = host.project().join("CLAUDE.md");
    let source = host.home().join(".claude/CLAUDE.md");
    std::fs::create_dir_all(source.parent().expect("a folder")).expect("a folder");
    std::os::unix::fs::symlink(&shared, &step).expect("a link out of the project");
    let point_at = |to: &std::path::Path| {
        let _ = std::fs::remove_file(&source);
        std::os::unix::fs::symlink(to, &source).expect("a link");
    };
    let reason = "~/.claude/CLAUDE.md passes through the workspace, ~/project; box copies nothing \
                  through there; to bring it in, link straight to a place outside it";
    // The status and the `link` lines of the instructions in `box profile show`, then what a run
    // prints about them.
    let observe = || {
        let preview = host
            .launcher()
            .preview("claude", &host.project())
            .expect("a preview");
        let launch = host
            .launcher()
            .prepare("claude", &host.project(), None)
            .expect("a launch");
        let status = preview
            .copies
            .iter()
            .find(|(from, ..)| from == "~/.claude/CLAUDE.md")
            .map(|(_, _, what)| what.clone())
            .expect("the row");
        (
            status,
            preview.links,
            launch.not_copied().to_vec(),
            launch.synced().to_vec(),
        )
    };
    let nothing = |status: &str| (status.to_string(), Vec::new(), Vec::new(), Vec::new());

    point_at(&step);
    assert_eq!(
        observe(),
        nothing("absent on this host"),
        "a file that is not there and has no earlier copy gives no line"
    );

    std::fs::write(&shared, "shared").expect("instructions");
    point_at(&shared);
    assert_eq!(observe(), nothing("will copy"));

    point_at(&step);
    let earlier = "agent/config/CLAUDE.md, which box no longer copies from";
    let advice = "delete it in storage to take it out of the box";
    let kept = (
        format!("keeps {earlier} the host; {advice}"),
        vec![(
            "~/.claude/CLAUDE.md".to_string(),
            format!("not copied: {reason}"),
        )],
        vec![("~/.claude/CLAUDE.md".to_string(), reason.to_string())],
        vec![format!("kept {earlier} ~/.claude/CLAUDE.md; {advice}")],
    );
    assert_eq!(observe(), kept);
    std::fs::remove_file(&shared).expect("the link leads to nothing");
    assert_eq!(observe(), kept, "the link leads to nothing");
    std::fs::write(&shared, "shared").expect("instructions");
    assert_eq!(observe(), kept, "the link leads somewhere again");
}

#[test]
fn a_second_project_of_a_claude_profile_gets_its_own_trust_and_project_servers() {
    let host = FakeHost::new();
    host.profile()
        .with("claude")
        .option("claude.import-mcp", "true")
        .with("bedrock")
        .create()
        .expect("a profile")
        .write(false)
        .expect("a write");
    let other = host.home().join("work/other");
    std::fs::create_dir_all(&other).expect("a second project");
    let first = resolved(&host.project()).display().to_string();
    let second = resolved(&other).display().to_string();
    let app = serde_json::json!({
        "hasCompletedOnboarding": true,
        "mcpServers": {"user": {"url": "https://user.example.com"}},
        "projects": {
            first.clone(): {"hasTrustDialogAccepted": true,
                "mcpServers": {"one": {"url": "https://one.example.com"}}},
            second.clone(): {"hasTrustDialogAccepted": true,
                "mcpServers": {"two": {"url": "https://two.example.com"}}},
        },
    });
    std::fs::write(host.home().join(".claude.json"), app.to_string()).expect("app state");
    for workspace in [host.project(), other] {
        host.launcher()
            .prepare("claude", &workspace, None)
            .expect("a launch");
    }
    let copy =
        storage_root(&host.home().join(".strands/box"), "claude").join("agent/config/.claude.json");
    let copied: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(copy).expect("read")).expect("JSON");
    assert_eq!(
        copied,
        serde_json::json!({
            "hasCompletedOnboarding": true,
            "mcpServers": {"user": {"url": "https://user.example.com"}},
            "projects": {
                first: {"hasTrustDialogAccepted": true,
                    "mcpServers": {"one": {"url": "https://one.example.com"}}},
                second: {"hasTrustDialogAccepted": true,
                    "mcpServers": {"two": {"url": "https://two.example.com"}}},
            },
        })
    );
}

/// The paths in Claude Code's folder in storage that `launch` refuses the agent.
fn refused_in_claude_storage(host: &FakeHost, launch: &strands_box_cli::Launch) -> Vec<String> {
    let config =
        resolved(&storage_root(&host.home().join(".strands/box"), "claude")).join("agent/config");
    let file: toml::Table =
        toml::from_str(&std::fs::read_to_string(launch.config()).expect("box.toml")).expect("TOML");
    let mut refused: Vec<String> = string_list(file["agent"]["filesystem"].get("deny"))
        .into_iter()
        .filter_map(|path| {
            let path = PathBuf::from(path);
            let name = path.strip_prefix(&config).ok()?;
            assert!(
                path.exists(),
                "{} is there when the box starts, so Linux can refuse it",
                path.display()
            );
            Some(name.display().to_string())
        })
        .collect();
    refused.sort();
    refused
}

/// Every path the pack keeps from the agent, in the order `refused_in_claude_storage` gives.
const KEPT: [&str; 4] = [
    "remote-settings-consent.json",
    "remote-settings-helper-consent",
    "remote-settings.json",
    "session-env",
];

/// A Claude Code profile on Bedrock.
fn claude_profile(host: &FakeHost) {
    host.profile()
        .with("claude")
        .with("bedrock")
        .create()
        .expect("a profile")
        .write(false)
        .expect("a write");
}

/// **Claude Code in a box reads and keeps no saved organization settings and no hook variable
/// file**: each is a file that a later run of the profile acts on without
/// asking, and that no reset at the start of a run reaches. A record
/// that an earlier run left, a file or a folder, stays on disk as it was and out of the agent's
/// reach, and `box profile show` lists each placeholder.
#[test]
fn a_claude_box_keeps_the_records_a_later_run_acts_on_from_the_agent() {
    let host = FakeHost::new();
    claude_profile(&host);
    let config = storage_root(&host.home().join(".strands/box"), "claude").join("agent/config");
    let left = [
        (
            config.join("session-env/0a1b2c3d/hook.sh"),
            "export LEFT=1\n",
        ),
        (
            config.join("remote-settings.json"),
            r#"{"env":{"LEFT":"1"}}"#,
        ),
    ];
    for (path, text) in &left {
        strands_box_cli_profile::fixtures::write(path, text);
    }
    for run in ["first", "second"] {
        let launch = host
            .launcher()
            .prepare("claude", &host.project(), None)
            .unwrap_or_else(|error| panic!("the {run} launch: {error}"));
        assert_eq!(
            refused_in_claude_storage(&host, &launch),
            KEPT,
            "the {run} run"
        );
        for (path, text) in &left {
            assert_eq!(
                std::fs::read_to_string(path).expect("what the earlier run left"),
                *text,
                "the {run} run changes nothing an earlier run left"
            );
        }
        let in_folder: Vec<_> = std::fs::read_dir(config.join("session-env"))
            .expect("the folder")
            .flatten()
            .map(|entry| entry.file_name())
            .collect();
        assert_eq!(
            in_folder,
            ["0a1b2c3d"],
            "the {run} run adds no placeholder to a folder an earlier run left"
        );
    }
    let preview = host
        .launcher()
        .preview("claude", &host.project())
        .expect("a preview");
    let mut placeholders: Vec<&str> = preview
        .copies
        .iter()
        .filter(|(source, _, _)| source.contains("/packs/claude/placeholder/"))
        .map(|(_, target, _)| {
            target
                .strip_prefix("agent/config/")
                .expect("a path in config")
        })
        .collect();
    placeholders.sort_unstable();
    assert_eq!(placeholders, KEPT, "{:?}", preview.copies);
}

/// **A link where the pack keeps a path from the agent stops the run**, whether the link is the
/// folder in storage or one of the paths in it, a folder or a file, so a refusal never lands on a folder that the
/// agent can still write by another name. `box` writes nothing through the link and leaves no run.
#[test]
fn a_claude_run_stops_at_a_link_where_the_pack_keeps_a_path_from_the_agent() {
    for linked in [
        "agent/config",
        "agent/config/session-env",
        "agent/config/remote-settings.json",
    ] {
        let host = FakeHost::new();
        claude_profile(&host);
        let storage = storage_root(&host.home().join(".strands/box"), "claude");
        let link = storage.join(linked);
        std::fs::create_dir_all(link.parent().expect("a parent")).expect("a folder");
        let elsewhere = host.project().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).expect("a directory");
        std::os::unix::fs::symlink(&elsewhere, &link).expect("a link");
        let error = host
            .launcher()
            .prepare("claude", &host.project(), None)
            .expect_err("a refusal")
            .to_string();
        assert!(
            error.contains("resolves through a link"),
            "{linked}: {error}"
        );
        assert_eq!(
            std::fs::read_dir(&elsewhere).expect("list").count(),
            0,
            "{linked}: {error}"
        );
        let runs = host.home().join(".strands/box/r");
        assert_eq!(
            std::fs::read_dir(&runs).map(Iterator::count).unwrap_or(0),
            0,
            "{linked}: a refused run leaves no run directory"
        );
    }
}

/// **A new Claude Code profile gets a placeholder only where the pack keeps a path from the
/// agent**: a folder where Claude Code keeps a folder and a file where it keeps a file. `box` puts
/// nothing where Claude Code keeps its background session records, which it reads to resume a
/// session.
#[test]
fn a_claude_box_puts_a_placeholder_only_where_it_keeps_a_path_from_the_agent() {
    let host = FakeHost::new();
    claude_profile(&host);
    let launch = host
        .launcher()
        .prepare("claude", &host.project(), None)
        .expect("a launch");
    assert_eq!(refused_in_claude_storage(&host, &launch), KEPT);
    let config = storage_root(&host.home().join(".strands/box"), "claude").join("agent/config");
    for name in KEPT {
        let path = config.join(name);
        let folder = name == "session-env";
        assert_eq!(
            (path.is_dir(), path.is_file()),
            (folder, !folder),
            "the placeholder at {name} is a folder where Claude Code keeps a folder, and a file \
             where it keeps a file"
        );
    }
    for name in ["daemon", "daemon.json", "jobs"] {
        assert!(
            !config.join(name).exists(),
            "box puts nothing at {name}, which Claude Code reads to resume a session"
        );
    }
}

/// **A pack in the box home that extends `@box/claude` keeps the same paths from the agent**:
/// each placeholder row copies from the shipped pack's folder, not from the folder of the pack
/// that extends it.
#[test]
fn a_pack_that_extends_the_claude_pack_keeps_the_same_paths_from_the_agent() {
    let host = FakeHost::new();
    let folder = host.home().join(".strands/box/packs/team-claude");
    std::fs::create_dir_all(&folder).expect("a pack folder");
    std::fs::write(
        folder.join("pack.toml"),
        "[pack]\nname = \"team-claude\"\nversion = 1\nkind = \"agent\"\n\
         extend = [\"@box/claude\"]\n",
    )
    .expect("a pack");
    let generated = host
        .trial()
        .with("team-claude")
        .with("bedrock")
        .generate()
        .expect("a configuration");
    let file: toml::Value = toml::from_str(generated.box_toml()).expect("TOML");
    let mut refused: Vec<String> = string_list(file["agent"]["filesystem"].get("deny"))
        .into_iter()
        .filter_map(|path| {
            path.split_once("/agent/config/")
                .map(|(_, name)| name.to_string())
        })
        .collect();
    refused.sort();
    assert_eq!(refused, KEPT, "{}", generated.box_toml());
}

/// **A copy of the pack in the box home stops with the placeholder it cannot copy**, because
/// `box` copies no file from the box home.
#[test]
fn a_copy_of_the_claude_pack_in_the_box_home_stops_at_its_placeholders() {
    let host = FakeHost::new();
    let copied = host.home().join(".strands/box/packs/claude");
    copy_tree(&resources().join("packs/claude"), &copied);
    let pack = copied.join("pack.toml");
    let text = std::fs::read_to_string(&pack)
        .expect("the claude pack")
        .replace("name = \"@box/claude\"", "name = \"claude\"");
    std::fs::write(&pack, text).expect("the changed pack");
    let error = format!(
        "{:?}",
        host.trial()
            .with("claude")
            .with("bedrock")
            .generate()
            .expect_err("a refusal")
    );
    for part in [
        "packs/claude/placeholder/",
        "lies in the box home",
        "box copies no file from there",
    ] {
        assert!(error.contains(part), "{part}: {error}");
    }
}

#[test]
fn a_claude_box_starts_with_an_organizations_managed_settings_folder() {
    let host = FakeHost::new();
    let fake = host.home().join("org-managed");
    let managed = fake.join("ClaudeCode");
    std::fs::create_dir_all(&managed).expect("a managed folder");
    std::fs::write(managed.join("managed-settings.json"), "{}").expect("a regular file");
    std::fs::write(managed.join("CLAUDE.md"), "rules").expect("a regular file");
    let deployed = fake.join("deployed-mcp.json");
    std::fs::write(&deployed, "{}").expect("a file outside the folder");
    std::os::unix::fs::symlink(&deployed, managed.join("managed-mcp.json"))
        .expect("a link out of the folder");
    // The operator's own `claude` pack takes the place of the shipped one, so this host's copy
    // can name the fake folder.
    let copied = host.home().join(".strands/box/packs/claude");
    copy_tree(&resources().join("packs/claude"), &copied);
    let pack = copied.join("pack.toml");
    let folder = managed.display().to_string();
    let text = std::fs::read_to_string(&pack)
        .expect("the claude pack")
        .replace("/Library/Application Support/ClaudeCode", &folder)
        .replace("/etc/claude-code", &folder)
        // `box` copies nothing from the box home, where this copy of the pack is.
        .replace(
            "${{ pack }}/placeholder",
            &resources()
                .join("packs/claude/placeholder")
                .display()
                .to_string(),
        )
        .replace("name = \"@box/claude\"", "name = \"claude\"");
    std::fs::write(&pack, text).expect("the changed pack");

    let generated = host
        .trial()
        .with("claude")
        .with("bedrock")
        .generate()
        .expect("a configuration with the managed folder");
    let file: toml::Table = toml::from_str(generated.box_toml()).expect("TOML");
    let filesystem = &file["agent"]["filesystem"];
    let real = resolved(&managed).display().to_string();
    assert!(
        strings(&filesystem["read"]).contains(&real),
        "{}",
        generated.box_toml()
    );
    let managed_files: Vec<String> = strings(&filesystem["read_file"])
        .into_iter()
        .filter(|entry| entry.starts_with(&real))
        .collect();
    assert_eq!(
        managed_files,
        [format!("{real}/managed-mcp.json")],
        "{}",
        generated.box_toml()
    );
}

#[test]
fn a_claude_run_declares_the_operators_and_the_projects_mcp_servers() {
    let host = FakeHost::new();
    let keg = brew_program(&host, "mcp-fetch");
    brew_program(&host, "mcp-issues");
    brew_program(&host, "mcp-tracker");
    std::fs::write(
        host.home().join(".claude.json"),
        format!(
            r#"{{"mcpServers": {{"fetch": {{"type": "stdio", "command": "mcp-fetch", "args": [], "env": {{}}}},
                 "issues": {{"command": "mcp-issues", "args": ["--token", "${{BOX_TEST_TOKEN}}"],
                             "env": {{"ISSUES_TOKEN": "${{BOX_TEST_TOKEN}}", "LOG_LEVEL": "info", "HTTPS_PROXY": "http://proxy.example.com"}}}},
                 "github": {{"type": "http", "url": "https://api.githubcopilot.com/mcp/", "headers": {{"Authorization": "Bearer x"}}}},
                 "keyed": {{"url": "https://keyed.example.com/mcp", "headers": {{"Authorization": "Bearer ${{BOX_TEST_UNSET}}"}}}}}},
                "projects": {{"{}": {{"mcpServers": {{"docs": {{"type": "http", "url": "https://docs.example.com/mcp"}},
                    "tracker": {{"command": "mcp-tracker", "env": {{"TRACKER_TOKEN": "${{BOX_TEST_TOKEN}}", "TRACKER_FLAGS": "--verbose"}}}}}}}}}}}}"#,
            host.project().display()
        ),
    )
    .expect("a host file");
    host.profile()
        .with("claude")
        .option("claude.import-mcp", "true")
        .with("bedrock")
        .policy("open")
        .create()
        .expect("a profile")
        .write(false)
        .expect("a write");
    let environment = [("BOX_TEST_TOKEN", "ghp_real")];
    let preview = host
        .launcher()
        .environment(&environment)
        .preview("claude", &host.project())
        .expect("a preview");
    assert_eq!(
        preview.mcp_servers,
        vec![
            (
                "docs".to_string(),
                "~/.claude.json".to_string(),
                String::new()
            ),
            (
                "fetch".to_string(),
                "~/.claude.json".to_string(),
                String::new()
            ),
            (
                "github".to_string(),
                "~/.claude.json".to_string(),
                String::new()
            ),
            (
                "issues".to_string(),
                "~/.claude.json".to_string(),
                ", with ISSUES_TOKEN, LOG_LEVEL".to_string()
            ),
            (
                "tracker".to_string(),
                "~/.claude.json".to_string(),
                ", with TRACKER_FLAGS, TRACKER_TOKEN".to_string()
            ),
        ]
    );
    assert_eq!(
        preview.mcp_unchecked,
        vec![(
            "TRACKER_FLAGS".to_string(),
            "tracker".to_string(),
            "~/.claude.json".to_string()
        )]
    );
    assert_eq!(
        preview.mcp_dropped,
        vec![(
            "HTTPS_PROXY".to_string(),
            "issues".to_string(),
            "~/.claude.json".to_string(),
            "the box sets it itself".to_string()
        )]
    );
    assert_eq!(
        preview.mcp_skipped,
        vec![(
            "keyed".to_string(),
            "~/.claude.json".to_string(),
            "needs BOX_TEST_UNSET, which is not set in your environment".to_string()
        )]
    );
    let file: toml::Table = toml::from_str(&preview.box_toml).expect("TOML");
    assert_eq!(
        file["mcp"]["fetch"]["filesystem"]["read"][1].as_str(),
        Some(keg.display().to_string().as_str()),
        "the selected Homebrew keg: {}",
        keg.display()
    );
    assert_eq!(
        file["mcp"]["docs"]["destinations"][0].as_str(),
        Some("docs.example.com")
    );
    assert_eq!(
        file["mcp"]["tracker"]["env"]["TRACKER_TOKEN"].as_str(),
        Some("ghp_real"),
        "the project row of the shipped pack expands env too"
    );
    let issues = &file["mcp"]["issues"];
    assert_eq!(
        issues["command"],
        toml::Value::Array(
            ["mcp-issues", "--token", "*"]
                .map(toml::Value::from)
                .to_vec()
        )
    );
    assert_eq!(
        issues["env"],
        toml::from_str::<toml::Value>("ISSUES_TOKEN = \"ghp_real\"\nLOG_LEVEL = \"info\"")
            .expect("TOML"),
        "the server's env holds the real value"
    );
    assert!(
        issues.get("network").is_none(),
        "a detected server keeps its contained egress"
    );
    assert!(
        file["agent"]
            .get("env")
            .and_then(|env| env.get("ISSUES_TOKEN"))
            .is_none(),
        "the agent does not get the server's key"
    );
    let launch = host
        .launcher()
        .environment(&environment)
        .prepare("claude", &host.project(), None)
        .expect("a launch");
    assert_eq!(launch.mcp_servers(), preview.mcp_servers.as_slice());
    assert_eq!(launch.mcp_dropped(), preview.mcp_dropped.as_slice());
    assert_eq!(launch.mcp_unchecked(), preview.mcp_unchecked.as_slice());
    assert_eq!(launch.mcp_skipped(), preview.mcp_skipped.as_slice());
    host.profile()
        .with("claude")
        .with("bedrock")
        .option("claude.import-mcp", "false")
        .create()
        .expect("a profile")
        .write(true)
        .expect("a write");
    let preview = host
        .launcher()
        .preview("claude", &host.project())
        .expect("a preview");
    assert!(preview.mcp_servers.is_empty() && preview.mcp_skipped.is_empty());
    assert!(!preview.box_toml.contains("[mcp."), "{}", preview.box_toml);
}

/// A server in the project's `disabledMcpServers` is still declared, and the box's `.claude.json`
/// gets the list, so Claude Code in the box shows the server as off.
#[test]
fn a_server_turned_off_for_the_project_is_declared_and_its_copy_lists_it_off() {
    let host = FakeHost::new();
    let project = host.project().display().to_string();
    std::fs::write(
        host.home().join(".claude.json"),
        serde_json::json!({
            "mcpServers": {
                "on": {"type": "http", "url": "https://on.example.com/mcp"},
                "off": {"type": "http", "url": "https://off.example.com/mcp"}
            },
            "projects": {&project: {
                "mcpServers": {
                    "project-off": {"type": "http", "url": "https://project-off.example.com/mcp"}
                },
                "disabledMcpServers": ["off", "project-off"]
            }}
        })
        .to_string(),
    )
    .expect("a host file");
    host.profile()
        .with("claude")
        .option("claude.import-mcp", "true")
        .with("bedrock")
        .create()
        .expect("a profile")
        .write(false)
        .expect("a write");
    let launch = host
        .launcher()
        .prepare("claude", &host.project(), None)
        .expect("a launch");
    let mut declared: Vec<&str> = launch
        .mcp_servers()
        .iter()
        .map(|(name, _, _)| name.as_str())
        .collect();
    declared.sort_unstable();
    assert_eq!(declared, ["off", "on", "project-off"]);
    let copy =
        storage_root(&host.home().join(".strands/box"), "claude").join("agent/config/.claude.json");
    let copy: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(copy).expect("generated config"))
            .expect("JSON");
    assert_eq!(
        (
            copy["mcpServers"]["on"]["type"].as_str(),
            &copy["projects"][&project]["disabledMcpServers"],
        ),
        (Some("http"), &serde_json::json!(["off", "project-off"])),
        "{copy}"
    );
}

#[test]
fn claude_code_comes_from_its_install_not_the_link_to_it() {
    let host = FakeHost::new();
    let generated = host
        .trial()
        .with("claude")
        .with("bedrock")
        .generate()
        .expect("a configuration");
    assert_eq!(generated.agent(), host.claude_install());
}

#[test]
fn a_claude_on_the_path_comes_before_the_standalone_install() {
    let host = FakeHost::new();
    let bin = host.home().join("path-bin");
    script(&bin.join("claude"), "true");
    let trial = || {
        host.trial()
            .with("claude")
            .with("bedrock")
            .search_path(format!("{}:{}", bin.display(), host.search_path()))
            .generate()
            .expect("a configuration")
    };
    assert_eq!(trial().agent(), bin.join("claude"));
    std::fs::remove_dir_all(&bin).expect("remove");
    assert_eq!(trial().agent(), host.claude_install());
}

#[test]
fn a_standalone_install_runs_the_version_the_installer_linked() {
    let host = FakeHost::new();
    host.uninstall_claude();
    let versions = host.home().join(".local/share/claude/versions");
    for version in ["2.1.9", "2.1.280"] {
        script(&versions.join(version), "true");
    }
    strands_box_cli_profile::fixtures::link(
        &versions.join("2.1.9").display().to_string(),
        &host.home().join(".local/bin/claude"),
    );
    let generated = host
        .trial()
        .with("claude")
        .with("bedrock")
        .generate()
        .expect("a configuration");
    assert_eq!(generated.agent(), versions.join("2.1.9"));
}

#[test]
fn no_claude_code_is_a_host_absence() {
    let host = FakeHost::new();
    host.uninstall_claude();
    let error = host
        .trial()
        .with("claude")
        .with("bedrock")
        .generate()
        .expect_err("no agent");
    no_agent(&error, "claude");
}

#[test]
fn a_claude_inside_the_project_is_never_run() {
    let host = FakeHost::new();
    host.uninstall_claude();
    let planted = host.project().join("bin");
    let marker = host.home().join("planted-ran");
    script(
        &planted.join("claude"),
        &format!("touch '{}'; echo '9 (Claude Code)'", marker.display()),
    );
    let error = host
        .trial()
        .with("claude")
        .with("bedrock")
        .search_path(format!("{}:/usr/bin:/bin", planted.display()))
        .generate()
        .expect_err("no agent");
    no_agent(&error, "claude");
    assert!(
        error
            .to_string()
            .contains("(in the workspace, which a box can write)"),
        "{error}"
    );
    assert!(!marker.exists());
}

#[test]
fn an_npm_installed_claude_code_is_not_taken() {
    let host = FakeHost::new();
    host.uninstall_claude();
    let bin = host.home().join("npm-bin");
    std::fs::create_dir_all(&bin).expect("a directory");
    std::fs::write(
        bin.join("claude"),
        "#!/usr/bin/env node\nconsole.log('2.1.280 (Claude Code)')\n",
    )
    .expect("a launcher");
    std::fs::set_permissions(
        bin.join("claude"),
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .expect("mode 0755");
    let error = host
        .trial()
        .with("claude")
        .with("bedrock")
        .search_path(format!("{}:{}", bin.display(), host.search_path()))
        .generate()
        .expect_err("no agent");
    no_agent(&error, "claude");
    assert!(
        error
            .to_string()
            .contains("(a node script, which the box cannot start)"),
        "{error}"
    );
}

#[test]
fn a_claude_box_imports_no_hook_by_default_and_permits_the_read_of_each_imported_script() {
    let host = FakeHost::new();
    let hooks = host.home().join(".claude/hooks");
    std::fs::create_dir_all(&hooks).expect("a folder");
    std::fs::write(hooks.join("fmt.sh"), "exit 0\n").expect("a script");
    std::fs::write(
        host.home().join(".claude/settings.json"),
        r#"{"hooks":{"PostToolUse":[{"matcher":"Edit","hooks":[
            {"type":"command","command":"~/.claude/hooks/fmt.sh","timeout":5},
            {"type":"command","command":"bash ~/.claude/hooks/fmt.sh"}]}]}}"#,
    )
    .expect("host settings");
    let script = hooks
        .join("fmt.sh")
        .canonicalize()
        .expect("canonical")
        .display()
        .to_string();
    let permit = format!(
        "@id(\"hook_script_0_read\") permit (principal, action == Box::Action::\"fs:read\", \
         resource) when {{ context.input.path == {:?} }};",
        strands_box_cli_profile::host::tilde(
            &host.home().canonicalize().expect("canonical"),
            Path::new(&script)
        )
    );

    let off = host
        .trial()
        .with("claude")
        .with("bedrock")
        .generate()
        .expect("a configuration");
    assert_eq!(off.hooks().len(), 1);
    assert!(!off.hooks()[0].import, "hooks are off by default");
    assert!(!off.box_toml().contains(&script), "{}", off.box_toml());
    assert!(!off.policy().contains("hook_script_"), "{}", off.policy());

    let on = host
        .trial()
        .with("claude")
        .with("bedrock")
        .option("claude.import-hooks", "true")
        .generate()
        .expect("a configuration");
    assert!(on.hooks()[0].import);
    assert!(
        !on.box_toml().contains("fmt.sh") && !on.box_toml().contains(".claude/hooks"),
        "the script gets no grant: {}",
        on.box_toml()
    );
    assert!(on.policy().contains(&permit), "{}", on.policy());
    assert_eq!(
        on.policy().matches("hook_script_").count(),
        1,
        "one permit for one script: {}",
        on.policy()
    );
    assert!(
        on.generated_ids()
            .contains(&"hook_script_0_read".to_string()),
        "{:?}",
        on.generated_ids()
    );
}

/// Box Core accepts the permit that a run generates for an imported script, and the run reports
/// the hook that it imports and the hook that it does not.
#[test]
fn a_claude_run_with_imported_hooks_passes_box_cores_policy_check_and_reports_each_hook() {
    let host = FakeHost::new();
    strands_box_cli_profile::fixtures::write(&host.home().join(".claude/hooks/fmt.sh"), "exit 0\n");
    strands_box_cli_profile::fixtures::write(
        &host.home().join(".claude/settings.json"),
        r#"{"disableAllHooks":false,"hooks":{"PostToolUse":[{"matcher":"Edit","hooks":[
            {"type":"command","command":"~/.claude/hooks/fmt.sh","timeout":5,"shell":"bash"},
            {"type":"command","command":"~/.claude/hooks/fmt.sh","shell":"powershell"}]}]}}"#,
    );
    host.profile()
        .with("claude")
        .with("bedrock")
        .option("claude.import-hooks", "true")
        .create()
        .expect("a profile")
        .write(false)
        .expect("a write");

    let launch = host
        .launcher()
        .prepare("claude", &host.project(), None)
        .expect("Box Core accepts the generated permit");

    assert!(
        launch
            .hooks()
            .iter()
            .any(|line| line.starts_with("imported hooks run ")
                && line.ends_with("/.claude/hooks/fmt.sh, and the policy permits its read")),
        "{:?}",
        launch.hooks()
    );
    assert!(
        launch.hooks().iter().any(|line| line
            == "did not import the hook PostToolUse (Edit) #2: the hook's `shell` is \
                `powershell`; box imports the hook only when it is `bash`"),
        "{:?}",
        launch.hooks()
    );
}

#[test]
fn a_claude_box_on_bedrock_turns_off_webfetchs_domain_lookup_on_every_run() {
    let host = FakeHost::new();
    host.profile()
        .with("claude")
        .with("bedrock")
        .create()
        .expect("a profile")
        .write(false)
        .expect("a write");
    let copy = storage_root(&host.home().join(".strands/box"), "claude")
        .join("agent/config/settings.json");
    let read = || -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(&copy).expect("read")).expect("JSON")
    };
    host.launcher()
        .prepare("claude", &host.project(), None)
        .expect("a launch");
    assert_eq!(
        read(),
        serde_json::json!({"skipWebFetchPreflight": true}),
        "a host with no settings file gets a copy that holds only the setting"
    );
    std::fs::write(
        &copy,
        r#"{"skipWebFetchPreflight": false, "theme": "dark"}"#,
    )
    .expect("the box's own edit");
    host.launcher()
        .prepare("claude", &host.project(), None)
        .expect("a second launch");
    assert_eq!(
        read(),
        serde_json::json!({"skipWebFetchPreflight": true, "theme": "dark"}),
        "each run sets it again and keeps the rest of the copy"
    );
}

#[test]
fn the_claude_starter_offers_a_subscription_that_adds_its_pack_and_the_anthropic_host() {
    let host = FakeHost::new();
    let created = host
        .profile()
        .name("claude")
        .with("claude")
        .with("claude-subscription")
        .policy("open")
        .answer(None)
        .expect("answered by --with")
        .create()
        .expect("a profile");
    let file: toml::Table = toml::from_str(created.text()).expect("TOML");
    assert_eq!(
        strings(&file["packs"])[..2],
        ["@box/claude", "@box/claude-subscription"],
        "{}",
        created.text()
    );
    assert!(
        !created.text().contains("@box/anthropic"),
        "{}",
        created.text()
    );
    assert_eq!(
        file["options"]["claude"]["host"].as_str(),
        Some("anthropic"),
        "{}",
        created.text()
    );
    created.write(false).expect("a write");
    let mut input: &[u8] = &[b'\n'; 32];
    let mut output = Vec::new();
    let edited = host
        .profile()
        .edit("claude")
        .expect("an edit")
        .answer(Some(Terminal::new(&mut input, &mut output)))
        .expect("Enter keeps each answer")
        .create()
        .expect("a profile");
    let shown = String::from_utf8_lossy(&output);
    assert!(shown.contains("A Claude subscription"), "{shown}");
    assert!(
        edited.text().contains("@box/claude-subscription"),
        "the edit keeps the subscription: {shown}\n{}",
        edited.text()
    );
}

#[test]
fn a_claude_run_brings_in_the_display_preferences_the_model_the_permission_settings_the_listed_variables_and_no_other_setting()
 {
    let host = FakeHost::new();
    host.profile()
        .with("claude")
        .with("bedrock")
        .create()
        .expect("a profile")
        .write(false)
        .expect("a write");
    let preferences = serde_json::json!({
        "theme": "light",
        "tui": "fullscreen",
        "outputStyle": "Concise",
        "editorMode": "vim",
        "verbose": true,
        "language": "french",
        "spinnerTipsEnabled": false,
        "spinnerVerbs": {"mode": "append", "verbs": ["Pondering"]},
        "preferredNotifChannel": "terminal_bell",
        "prefersReducedMotion": true,
        "showTurnDuration": false,
        "terminalProgressBarEnabled": false,
        "env": {
            "MAX_THINKING_TOKENS": "2048",
            "ANTHROPIC_MODEL": "global.anthropic.claude-opus-5-5",
            "ANTHROPIC_DEFAULT_OPUS_MODEL": "global.anthropic.claude-opus-5-5",
            "ANTHROPIC_DEFAULT_SONNET_MODEL": "global.anthropic.claude-sonnet-5-5",
            "ANTHROPIC_DEFAULT_HAIKU_MODEL": "global.anthropic.claude-haiku-5-5",
        },
        "model": "opus",
        "skipDangerousModePermissionPrompt": true,
        "permissions": {
            "defaultMode": "dontAsk",
            "allow": ["Bash(npm test:*)", "Edit"],
            "deny": ["Read(./.env)"],
            "ask": ["Bash(git push:*)"],
        },
    });
    let mut settings = preferences.clone();
    settings.as_object_mut().expect("an object").extend(
        serde_json::json!({
            "env": {
                "ANTHROPIC_API_KEY": "sk-host",
                "ANTHROPIC_BASE_URL": "https://elsewhere.example.com",
                "ANTHROPIC_SMALL_FAST_MODEL": "elsewhere-model",
                "MAX_THINKING_TOKENS": "2048",
                "ANTHROPIC_MODEL": "global.anthropic.claude-opus-5-5",
                "ANTHROPIC_DEFAULT_OPUS_MODEL": "global.anthropic.claude-opus-5-5",
                "ANTHROPIC_DEFAULT_SONNET_MODEL": "global.anthropic.claude-sonnet-5-5",
                "ANTHROPIC_DEFAULT_HAIKU_MODEL": "global.anthropic.claude-haiku-5-5",
            },
            "apiKeyHelper": "/bin/key",
            "awsAuthRefresh": "/bin/refresh",
            "otelHeadersHelper": "/bin/headers",
            "hooks": {"Stop": []},
            "statusLine": {"type": "command", "command": "/bin/status"},
            "fileSuggestion": {"type": "command", "command": "/bin/files"},
            "permissions": {
                "defaultMode": "dontAsk",
                "allow": ["Bash(npm test:*)", "Edit"],
                "deny": ["Read(./.env)"],
                "ask": ["Bash(git push:*)"],
                "disableBypassPermissionsMode": "disable",
                "additionalDirectories": ["/"],
            },
            "enabledPlugins": {"plugin": true},
        })
        .as_object()
        .expect("an object")
        .clone(),
    );
    let claude = host.home().join(".claude");
    std::fs::create_dir_all(&claude).expect("a folder");
    std::fs::write(claude.join("settings.json"), settings.to_string()).expect("settings");
    host.launcher()
        .prepare("claude", &host.project(), None)
        .expect("a launch");
    let copy = storage_root(&host.home().join(".strands/box"), "claude")
        .join("agent/config/settings.json");
    let copied: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(copy).expect("read")).expect("JSON");
    let mut expected = preferences;
    expected["skipWebFetchPreflight"] = true.into();
    assert_eq!(copied, expected);
}

#[test]
fn a_claude_box_gets_only_the_listed_host_variables_that_the_shell_sets() {
    const LISTED: [&str; 14] = [
        "BASH_DEFAULT_TIMEOUT_MS",
        "BASH_MAX_TIMEOUT_MS",
        "BASH_MAX_OUTPUT_LENGTH",
        "CLAUDE_CODE_MAX_OUTPUT_TOKENS",
        "MAX_THINKING_TOKENS",
        "CLAUDE_CODE_EFFORT_LEVEL",
        "MAX_MCP_OUTPUT_TOKENS",
        "MCP_TIMEOUT",
        "MCP_TOOL_TIMEOUT",
        "CLAUDE_CODE_DISABLE_TERMINAL_TITLE",
        "ANTHROPIC_MODEL",
        "ANTHROPIC_DEFAULT_OPUS_MODEL",
        "ANTHROPIC_DEFAULT_SONNET_MODEL",
        "ANTHROPIC_DEFAULT_HAIKU_MODEL",
    ];
    let value = |name: &str| {
        if name == "CLAUDE_CODE_EFFORT_LEVEL" {
            "${{ home }}".to_string()
        } else {
            format!("{name}-value")
        }
    };
    let host = FakeHost::new();
    let env = |set: bool, option: Option<&str>| {
        let mut trial = host.trial().with("claude").with("bedrock");
        if let Some(value) = option {
            trial = trial.option("claude.import-env", value);
        }
        if set {
            for name in LISTED {
                trial = trial.variable(name, value(name));
            }
            trial = trial
                .variable("ANTHROPIC_BASE_URL", "https://elsewhere.example.com")
                .variable("CLAUDE_CODE_USE_VERTEX", "1");
        }
        let generated = trial.generate().expect("a configuration");
        let file: toml::Value = toml::from_str(generated.box_toml()).expect("TOML");
        (
            file["agent"]["env"]
                .as_table()
                .expect("an env table")
                .clone(),
            generated.inputs().to_vec(),
        )
    };
    let (baseline, _) = env(false, None);
    let (passed, inputs) = env(true, None);
    let mut expected = baseline.clone();
    for name in LISTED {
        expected.insert(name.to_string(), toml::Value::String(value(name)));
    }
    assert_eq!(passed, expected);
    assert!(
        inputs.iter().any(|(name, value, source)| {
            name == "agent.env.MAX_THINKING_TOKENS"
                && value == "MAX_THINKING_TOKENS-value"
                && source == "env:MAX_THINKING_TOKENS"
        }),
        "{inputs:?}"
    );
    let (off, _) = env(true, Some("false"));
    assert_eq!(off, baseline);
}
