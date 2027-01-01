use std::path::{Path, PathBuf};

use super::*;
use crate::shared::SharedFiles;
use crate::test_support::{FakeHost, link, operator_pack, script, script_with, write};

const WRITES_PROJECT: &str = "[project]\naccess = \"write\"";

/// A pack that imports the hooks of `~/shared/hooks.json`.
const HOOKS_PACK: &str = r#"
[storage]
directories = ["config"]
[[storage.hooks]]
source = "${{ home }}/shared/hooks.json"
target = "config/hooks.json"
kind = "json"
key = ["hooks", "*"]
command = ["run"]
[[storage.hooks.set]]
key = ["run"]
value = ". ${{ script }}"
"#;

/// Save the profile `name` with the lines `rest`, in place of an earlier one.
fn profile(host: &FakeHost, name: &str, rest: &str) {
    write(
        &host
            .home()
            .join(format!(".strands/box/profiles/{name}/profile.toml")),
        &format!("packs = [\"@box/base\"]\n[agent]\ncommand = [\"/usr/bin/true\"]\n{rest}\n"),
    );
}

/// The end of a question about a file with an earlier yes.
const CHANGED: &str = ". It changed since your last yes";

fn publish(command: &Path) -> String {
    format!("[tool.publish]\ncommand = [\"{}\"]", command.display())
}

/// Run `name` in `workspace` with a yes to each question, and return the questions.
fn asked_in(host: &FakeHost, workspace: &Path, name: &str) -> Vec<String> {
    let mut questions = Vec::new();
    host.launcher()
        .prepare_asking(name, workspace, None, |shared| {
            questions.push(shared.text.clone());
            assert!(questions.len() < 9, "asks forever: {questions:?}");
            Ok(())
        })
        .result
        .unwrap_or_else(|error| panic!("{name}: {error}"));
    questions
}

/// Run `name` in the project with a yes to each question, and return the questions.
fn asked(host: &FakeHost, name: &str) -> Vec<String> {
    asked_in(host, &host.project(), name)
}

/// Run `name` in the project, where nothing needs an answer.
fn run(host: &FakeHost, name: &str) {
    assert_eq!(asked(host, name), [""; 0], "{name}");
}

/// The run folders.
fn runs(host: &FakeHost) -> Vec<PathBuf> {
    let launcher = host.launcher();
    let names = launcher.runs().expect("the run folders");
    let folder = |name| launcher.runs_root().join(name);
    names.into_iter().map(folder).collect()
}

/// Run a box of `claude` that can write a script in the project, which `release` then runs.
fn shared_script(host: &FakeHost) -> PathBuf {
    let file = host.project().join("publish.sh");
    script(&file, "echo v1");
    profile(host, "claude", WRITES_PROJECT);
    profile(host, "release", &publish(&file));
    run(host, "release");
    run(host, "claude");
    file
}

#[test]
fn a_yes_holds_for_each_version_of_the_script() {
    let host = FakeHost::new();
    let file = shared_script(&host);
    let question = |boxes: &str| {
        format!("a box{boxes} could write \"~/project/publish.sh\", which `release` uses{CHANGED}")
    };
    let first = question(" of `claude`").replace(CHANGED, "");
    assert_eq!(asked(&host, "release"), [first]);
    run(&host, "release");

    profile(&host, "codex", WRITES_PROJECT);
    run(&host, "codex");
    run(&host, "release");
    script(&file, "echo v2");
    let both = " of `claude` or `codex`";
    assert_eq!(asked(&host, "release"), [question(both)]);
    for version in ["v1", "v2"] {
        script(&file, &format!("echo {version}"));
        run(&host, "release");
    }

    for run in runs(&host) {
        std::fs::remove_file(run.join(PROFILE_RECORD)).expect("a profile name");
    }
    script(&file, "echo v3");
    assert_eq!(asked(&host, "release"), [question("")], "no name to read");
}

#[test]
fn a_no_starts_nothing_and_is_not_kept() {
    let host = FakeHost::new();
    shared_script(&host);
    let storage = host.home().join(".strands/box/storage/release");
    let before = runs(&host);
    let error = host
        .launcher()
        .prepare_asking("release", &host.project(), None, |shared| {
            Err(Error::SharedFiles(shared.clone()))
        })
        .result
        .expect_err("a no");
    assert!(matches!(error, Error::SharedFiles(_)), "{error}");
    assert_eq!(runs(&host), before);
    assert!(!storage.exists());
}

/// `--no-ask` runs a profile file only while no earlier box could write it or a file that it uses.
#[test]
fn no_ask_refuses_a_file_that_an_earlier_box_could_write() {
    let refused = |host: &FakeHost, no_ask: bool| {
        let ask = |shared: &SharedFiles| {
            assert!(!no_ask, "asks");
            Err(Error::SharedFiles(shared.clone()))
        };
        let project = host.home().join("src/app");
        let argument = project.join(".box/profile.toml").display().to_string();
        let launcher = host.launcher().no_ask(no_ask);
        let prepared = launcher.prepare_asking(&argument, &project, None, ask);
        prepared.result.err().map(|error| error.to_string())
    };
    let refused_for = |host: &FakeHost, path: &str| {
        let error = refused(host, true).expect("a refusal");
        let question = format!("a box of `claude` could write \"{path}\", which `byfile` uses\n");
        assert!(error.starts_with(&question), "{error}");
        assert!(
            error.contains("at a terminal without `--no-ask`"),
            "{error}"
        );
    };
    let host = FakeHost::new();
    let script = shared_script(&host);
    let project = profile_file(&host, "src/app");
    let error = refused(&host, false).expect("a refusal");
    let hint = "In a script or CI, `--no-ask` runs it without the question";
    assert!(error.ends_with(hint), "{error}");
    assert_eq!(refused(&host, true), None);
    let uses_script = format!("{BY_FILE}{}", publish(&script));
    write(&project.join(".box/profile.toml"), &uses_script);
    refused_for(&host, "~/project/publish.sh");

    let host = FakeHost::new();
    profile_file(&host, "src");
    refused_for(&host, "~/src/app/.box/profile.toml");
}

/// The operator's check of a file says little while its writer can change it again.
#[test]
fn a_question_says_when_a_box_that_could_write_the_file_still_runs() {
    let host = FakeHost::new();
    let file = shared_script(&host);
    let running = |questions: Vec<String>| {
        assert_eq!(questions.len(), 1, "{questions:?}");
        let line = questions[0]
            .lines()
            .find(|it| it.starts_with(STILL_RUNNING));
        line.map(str::to_string)
    };
    let start = |name| {
        host.launcher()
            .prepare(name, &host.project(), None)
            .expect("a box")
    };
    profile(&host, "reader", "[project]\naccess = \"read\"");
    let _reader = start("reader");
    let claude = start("claude");
    let line = running(asked(&host, "release")).expect("claude still runs");
    let only_claude = format!("{STILL_RUNNING} {}. ", claude.name());
    assert!(line.starts_with(&only_claude), "{line}");

    drop(claude);
    script(&file, "echo v2");
    assert_eq!(running(asked(&host, "release")), None);
}

/// This process holds the folder of the box that it runs again.
#[test]
fn a_box_that_runs_again_does_not_count_as_running() {
    let host = FakeHost::new();
    let file = host.project().join("publish.sh");
    script(&file, "echo v1");
    profile(&host, "release", WRITES_PROJECT);
    let first = host.launcher().prepare("release", &host.project(), None);
    let id = first.expect("a box").name().to_string();
    profile(&host, "release", &publish(&file));
    let again = host
        .launcher()
        .prepare("release", &host.project(), Some(&id));
    let question = again.expect_err("a question").to_string();
    assert!(question.contains("publish.sh"), "{question}");
    assert!(!question.contains(STILL_RUNNING), "{question}");
}

/// A file that changes while the question waits is not the file that the operator answered for.
#[test]
fn a_script_that_changes_during_the_question_asks_again() {
    let host = FakeHost::new();
    let file = shared_script(&host);
    let mut questions = 0;
    host.launcher()
        .prepare_asking("release", &host.project(), None, |_| {
            questions += 1;
            if questions == 1 {
                script(&file, "echo v2");
            }
            Ok(())
        })
        .result
        .expect("a run");
    assert_eq!(questions, 2);
}

#[test]
fn a_yes_in_another_terminal_during_the_question_is_kept() {
    let host = FakeHost::new();
    let file = shared_script(&host);
    host.launcher()
        .prepare_asking("release", &host.project(), None, |_| {
            script(&file, "echo v2");
            assert_eq!(asked(&host, "release").len(), 1);
            script(&file, "echo v1");
            Ok(())
        })
        .result
        .expect("a run");
    run(&host, "release");
    script(&file, "echo v2");
    run(&host, "release");
}

/// A file of one TiB, whose contents would take an hour to read.
#[test]
fn a_large_file_asks_at_each_run() {
    let host = FakeHost::new();
    let file = shared_script(&host);
    let open = std::fs::OpenOptions::new().write(true).open(&file);
    let mut open = open.expect("a script");
    open.set_len(1 << 40).expect("a file with a hole");
    let stopped = host.launcher().prepare("release", &host.project(), None);
    let stopped = stopped.expect_err("a question").to_string();
    assert!(stopped.ends_with("`--no-ask`, where box asks"), "{stopped}");
    for _ in 0..2 {
        let questions = asked(&host, "release");
        assert_eq!(questions.len(), 1, "{questions:?}");
        assert!(questions[0].ends_with("so `box` asks at each run"));
    }
    let mut questions = 0;
    let run = host
        .launcher()
        .prepare_asking("release", &host.project(), None, |_| {
            questions += 1;
            if questions == 1 {
                open.write_all(b"#").expect("a write that keeps the length");
            }
            Ok(())
        });
    run.result.expect("a run");
    assert_eq!(questions, 2, "a write during the question asks again");
}

/// What the record of the earlier box says about a script decides, whatever its profile says now.
#[test]
fn only_a_box_that_could_write_the_script_asks() {
    let agent = |rest: &str| format!("{WRITES_PROJECT}\n{rest}");
    let closed = "deny_write = [\"${{ workspace }}/scripts\"]";
    let server = "[mcp.a]\ntype = \"stdio\"\ncommand = [\"/usr/bin/true\"]\n";
    for (why, writer, reached) in [
        ("no grant", "[project]\naccess = \"read\"".to_string(), None),
        ("the project", agent(""), Some("scripts")),
        (
            "the file",
            "filesystem.write_file = [\"~/project/scripts/publish.sh\"]".to_string(),
            Some("scripts"),
        ),
        (
            "a closed folder",
            agent(&format!("[filesystem]\n{closed}")),
            None,
        ),
        (
            "a folder closed to the agent, not to a server",
            format!(
                "filesystem.{closed}\n{}",
                agent(&format!("{server}filesystem.write = [\"~/project\"]"))
            ),
            Some("scripts"),
        ),
    ] {
        let host = FakeHost::new();
        let file = host.project().join("scripts/publish.sh");
        script(&file, "echo v1");
        let hidden = host.project().join(".box/publish.sh");
        script(&hidden, "echo v1");
        profile(&host, "writer", &writer);
        run(&host, "writer");
        std::fs::remove_dir_all(host.home().join(".strands/box/profiles/writer"))
            .expect("the writer's profile");
        for script in [&file, &hidden] {
            profile(&host, "release", &publish(script));
            let expected =
                reached.is_some_and(|folder| script.starts_with(host.project().join(folder)));
            assert_eq!(
                asked(&host, "release").len(),
                usize::from(expected),
                "{why}: {}",
                script.display()
            );
        }
    }
}

/// The profile's own earlier box counts too, when it ran in another folder.
#[test]
fn a_script_from_the_same_profile_in_another_project_asks() {
    let host = FakeHost::new();
    let other = host.home().join("other");
    let file = other.join("publish.sh");
    script(&file, "echo v1");
    profile(&host, "release", WRITES_PROJECT);
    assert_eq!(asked_in(&host, &other, "release"), [""; 0]);
    profile(&host, "release", &publish(&file));
    assert_eq!(asked(&host, "release").len(), 1);
}

/// A `profile.toml` with one rule file, `rules.dw`.
const BY_FILE: &str = "packs = [\"@box/base\"]\npolicies = [\"rules.dw\"]\n[agent]\n\
                       command = [\"/usr/bin/true\"]\n[profile]\nname = \"byfile\"\n";

/// Save `BY_FILE` in the `.box` of `~/src/app`, run a box in `~/<folder>`, and return the project.
fn profile_file(host: &FakeHost, folder: &str) -> PathBuf {
    let project = host.home().join("src/app");
    write(&project.join(".box/profile.toml"), BY_FILE);
    write(&project.join(".box/rules.dw"), "");
    profile(host, "claude", WRITES_PROJECT);
    asked_in(host, &host.home().join(folder), "claude");
    project
}

/// A box that starts in the folder above is not denied the project's `.box`.
#[test]
fn a_profile_file_and_its_policy_ask_after_a_box_in_the_folder_above() {
    for (folder, expected) in [("src/app", 0), ("src", 1)] {
        let host = FakeHost::new();
        let project = profile_file(&host, folder);
        let argument = project.join(".box/profile.toml").display().to_string();
        for rules in ["", "// new"] {
            write(&project.join(".box/rules.dw"), rules);
            let mut questions = asked_in(&host, &project, &argument);
            questions.retain(|question| question.contains("a box of `"));
            assert_eq!(questions.len(), expected, "{folder}: {questions:?}");
            let names_file = |question: &String| question.contains("app/.box/profile.toml\"");
            let first = rules.is_empty();
            assert!(
                questions
                    .iter()
                    .all(|it| names_file(it) == first && it.contains("rules.dw\""))
            );
        }
    }
}

/// A project can bring its own profile file, so each version of it and of its rules asks.
#[test]
fn a_profile_file_that_runs_by_its_path_asks_about_each_version() {
    let host = FakeHost::new();
    let project = host.project();
    let file = project.join(".box/profile.toml");
    let rules = project.join(".box/rules.dw");
    let argument = file.display().to_string();
    let asks = |names: &[&str], end: &str| {
        let reach = "sets what the box of `byfile` can reach, such as your files and your keys";
        let line = |name: &&str| format!("\"~/project/.box/{name}\" {reach}{end}");
        let question = Vec::from_iter(names.iter().map(line)).join("\n");
        assert_eq!(asked_in(&host, &project, &argument), [question]);
        assert_eq!(asked_in(&host, &project, &argument), [""; 0], "the yes");
    };
    write(&file, BY_FILE);
    write(&rules, "");
    asks(&["profile.toml", "rules.dw"], "");
    write(&rules, "// new");
    asks(&["rules.dw"], CHANGED);
    write(&file, &format!("{BY_FILE}[agent.env]\nA = \"1\"\n"));
    asks(&["profile.toml"], CHANGED);

    profile(&host, "claude", WRITES_PROJECT);
    run(&host, "claude");
}

/// A hooks file and an MCP settings file name scripts and programs that the run then allows, so those
/// that a profile file brings ask with it.
#[test]
fn a_settings_file_that_came_with_a_profile_file_asks_with_it() {
    let host = FakeHost::new();
    let home = host.home();
    let beside = home.join("src/clone/box");
    let app = home.join("src/clone/app");
    std::fs::create_dir_all(&app).expect("a folder to run in");
    let hooks = beside.join("hooks.json");
    let hook = |script: &Path| {
        let text = serde_json::json!({ "hooks": { "after": { "run": script } } });
        write(&hooks, &text.to_string());
    };
    script(&home.join("mine/hook.sh"), "true");
    hook(&home.join("mine/hook.sh"));
    write(&beside.join("servers.json"), "{ \"mcpServers\": {} }");
    let rows = HOOKS_PACK.replace("${{ home }}/shared", "${{ profile }}");
    operator_pack(
        &host,
        "servers",
        "[[mcp-servers]]\nfile = \"${{ home }}/src/clone/box/servers.json\"\nkind = \"json\"\n\
         key = [\"mcpServers\"]\n",
    );
    let file = beside.join("profile.toml");
    let argument = file.display().to_string();
    let text = BY_FILE
        .replace("policies = [\"rules.dw\"]\n", "")
        .replace("\"@box/base\"", "\"@box/base\", \"servers\"")
        .replace("[agent]\n", &format!("{rows}[agent]\n"));
    write(&file, &text);
    let asks = |names: &[&str]| {
        let questions = asked_in(&host, &app, &argument).join("\n");
        for name in ["profile.toml", "hooks.json", "servers.json"] {
            let line =
                format!("\"~/src/clone/box/{name}\" sets what the box of `byfile` can reach");
            assert_eq!(
                questions.contains(&line),
                names.contains(&name),
                "{name}: {questions}"
            );
        }
    };
    asks(&["profile.toml", "hooks.json", "servers.json"]);
    asks(&[]);
    script(&home.join("mine/other.sh"), "true");
    hook(&home.join("mine/other.sh"));
    asks(&["hooks.json"]);
    let no_ask = host.launcher().no_ask(true);
    hook(&home.join("mine/hook.sh"));
    no_ask.prepare(&argument, &app, None).expect("trusted");
}

/// The text of a profile file does not show where a link that came with it leads.
#[test]
fn a_profile_file_uses_no_link_that_can_have_come_with_it() {
    const BESIDE: &str = "${{ profile }}";
    const PROJECT: &str = "${{ workspace.parent.parent }}";
    let grant = |list: &str, folder: &str, path: &str| {
        format!("[agent.filesystem]\n{list} = [\"{folder}/{path}\"]\n")
    };
    let copy = |folder: &str, path: &str| {
        format!(
            "[storage]\ndirectories = [\"kept\"]\n[[storage.files]]\n\
             source = \"{folder}/{path}\"\ntarget = \"kept/copy\"\n"
        )
    };
    let host = FakeHost::new();
    let home = host.home();
    let project = home.join("src/clone");
    let api = project.join("packages/api");
    std::fs::create_dir_all(&api).expect("a folder to run in");
    // the folder of another project is a repository, and so is the folder above both
    std::fs::create_dir(home.join("src/.git")).expect("a repository");
    write(&home.join("secret/key"), "stand-in");
    let secret = home.join("secret").display().to_string();
    for folder in ["box", "links"] {
        let folder = project.join(folder);
        write(&folder.join("own/note"), "note");
        link("note", &folder.join("own/again"));
        link(&secret, &folder.join("out"));
        link(&format!("{secret}/key"), &folder.join("own/key"));
        link("own", &folder.join("inside"));
    }
    write(&home.join("src/other/note"), "another project");
    link("../../other", &project.join("links/other"));
    let file = project.join("box/profile.toml");
    let argument = file.display().to_string();
    let text = BY_FILE.replace("policies = [\"rules.dw\"]\n", "");
    let run_in = |workspace: &Path, argument: &str, rows: &str| {
        write(
            &file,
            &text.replace("[agent]\n", &format!("{rows}[agent]\n")),
        );
        let launcher = host.launcher().no_ask(true);
        let prepared = launcher.prepare(argument, workspace, None);
        prepared.map(|_| ()).map_err(|error| error.to_string())
    };
    let run = |rows: &str| run_in(&api, &argument, rows);
    for folder in [BESIDE.to_string(), format!("{PROJECT}/links")] {
        for rows in [
            grant("read", &folder, "out"),
            grant("write", &folder, "out"),
            grant("read", &folder, "inside"),
            grant("read_file", &folder, "own/key"),
            copy(&folder, "out/key"),
            copy(&folder, "own/key"),
        ] {
            let error = run(&rows).expect_err(&rows);
            let reason = "goes through a link that can have come with the profile file";
            assert!(error.contains(reason), "{rows}: {error}");
        }
        run(&grant("read", &folder, "own")).expect("a real folder");
        run(&copy(&folder, "own")).expect("a folder with links");
        let storage = home.join(".strands/box/storage/byfile");
        let copied = storage.join("default/agent/kept/copy");
        assert!(copied.join("again").exists(), "a link in the copied folder");
        assert!(!copied.join("key").exists(), "a link out of it");
        std::fs::remove_dir_all(storage).expect("forget");
    }
    run(&grant("read", PROJECT, "links/other")).expect_err("a link to another project");

    let elsewhere = home.join("work/app");
    std::fs::create_dir_all(&elsewhere).expect("another folder to run in");
    let named = grant("read", "~/src/clone", "links/out");
    run_in(&elsewhere, &argument, &named).expect_err("a run in another folder");
    link(&secret, &home.join("mine"));
    run(&grant("read_file", "~", "mine/key")).expect("a link of the operator");
    #[cfg(target_os = "macos")]
    for alias in ["/.nofollow", "/System/Volumes/Data"] {
        let real = home.canonicalize().expect("a home folder");
        let below = format!("{alias}{}", real.display());
        let argument = format!("{below}/src/clone/box/profile.toml");
        run_in(&api, &argument, &named).expect_err("the file by another name");
        let beside = grant("read", BESIDE, "own");
        run_in(&api, &argument, &beside).expect("one record for the file");
        let other = grant("read", &format!("{below}/src/clone"), "links/out");
        run(&other).expect_err("the link by another name");
    }

    // the operator wrote a profile that runs by its name
    link(&secret, &home.join(".strands/mine"));
    for (folder, path) in [(PROJECT, "links/out"), ("~/.strands", "mine")] {
        profile(&host, "named", &grant("read", folder, path));
        assert_eq!(asked_in(&host, &api, "named"), [""; 0]);
    }
}

/// A box that runs meanwhile can change a file after `box` has parsed it.
#[test]
fn a_yes_is_for_the_profile_and_the_rules_that_box_parsed() {
    let host = FakeHost::new();
    let project = profile_file(&host, "src");
    let file = project.join(".box/profile.toml");
    let rules = project.join(".box/rules.dw");
    let argument = file.display().to_string();
    let launcher = host.launcher();
    let parsed = launcher
        .locate(&argument, &project, |_| {})
        .expect("a profile");
    std::fs::remove_file(&file).expect("the profile file");
    write(&rules, "// new");
    let instance = preview_instance(&launcher.host.box_home);
    let shared = launcher.shared("byfile", &instance).expect("the records");
    let compiled = compile_run(
        Loaded {
            profile: &parsed.profile,
            name: "byfile",
            policy: parsed.policy.as_deref(),
            trusted: &[],
            by_path: true,
        },
        &launcher.host,
        &project,
        &instance,
        &[],
        &process_env,
        RunSettings {
            display: Display::Direct,
            observations: None,
            resources: None,
            install: None,
            shared: Some(&shared),
            start: None,
        },
    );
    let Some(Error::SharedFiles(question)) = compiled.err() else {
        panic!("no question");
    };
    launcher.allow(&question).expect("a yes");
    write(&file, BY_FILE);
    write(&rules, "");
    assert_eq!(asked_in(&host, &project, &argument), [""; 0]);
}

/// Box Core starts no box from a `box.toml` that it cannot parse, so that box wrote nothing.
#[test]
fn a_record_without_a_readable_box_toml_asks_nothing() {
    let host = FakeHost::new();
    shared_script(&host);
    for run in runs(&host) {
        std::fs::write(run.join("box.toml"), "[agent").expect("a record");
    }
    run(&host, "release");
    for run in runs(&host) {
        std::fs::remove_file(run.join("box.toml")).expect("a record");
    }
    run(&host, "release");
}

#[test]
fn a_record_that_box_cannot_read_stops_the_run() {
    let host = FakeHost::new();
    shared_script(&host);
    let record = runs(&host)[0].join("box.toml");
    std::fs::remove_file(&record).expect("a record");
    std::fs::create_dir(&record).expect("a folder");
    let run = host.launcher().prepare("release", &host.project(), None);
    let error = run.expect_err("no record").to_string();
    assert!(error.contains(&record.display().to_string()), "{error}");
}

#[test]
fn a_link_that_a_box_could_turn_asks_for_each_target() {
    let host = FakeHost::new();
    let home = host.home();
    script(&home.join("kept/one.sh"), "echo one");
    script(&home.join("kept/two.sh"), "echo two");
    let current = host.project().join("current.sh");
    link(&home.join("kept/one.sh").display().to_string(), &current);
    profile(&host, "claude", WRITES_PROJECT);
    run(&host, "claude");
    profile(&host, "release", &publish(&current));
    assert_eq!(asked(&host, "release").len(), 1);
    run(&host, "release");
    std::fs::remove_file(&current).expect("unlink");
    link(&home.join("kept/two.sh").display().to_string(), &current);
    assert_eq!(asked(&host, "release").len(), 1);
}

/// Each way that a run starts a file in `~/shared` or passes it to a program.
#[test]
fn each_way_that_a_run_uses_a_file_asks_about_it() {
    let host = FakeHost::new();
    let home = host.home();
    let shared = home.join("shared");
    let at = |name: &str| shared.join(name).display().to_string();
    for name in ["check", "python", "vault", "hook.sh"] {
        script(&shared.join(name), "exit 0");
    }
    write(&shared.join("serve.sh"), "");
    for name in ["vault.conf", "start.sh", "ca.pem", "settings"] {
        write(&shared.join(name), "");
    }
    script_with(&home.join("kept/direct"), &format!("#!{}\n", at("python")));
    script_with(&home.join("kept/named"), "#!/usr/bin/env python\n");
    // the first `#!` line leads to one that box does not follow
    script_with(&home.join("kept/chain"), &format!("#!{}\n", at("odd")));
    script_with(&shared.join("odd"), "#!/usr/bin/env -i python\n");
    write(
        &shared.join("hooks.json"),
        &serde_json::json!({ "hooks": { "after": { "run": at("hook.sh") } } }).to_string(),
    );
    operator_pack(&host, "hooks", HOOKS_PACK);
    profile(&host, "writer", "filesystem.write = [\"~/shared\"]");
    run(&host, "writer");
    let server = "[mcp.server]\ntype = \"stdio\"\ncommand = ";
    let source = "[secret-source.vault]\nprotocol = \"box.secret-source.v1\"\ncommand = ";
    let search = format!("env.PATH = \"{}:/usr/bin:/bin\"", shared.display());
    for (use_, lines, files) in [
        ("program", publish(&shared.join("check")), "check"),
        ("found", format!("{server}[\"check\"]\n{search}"), "check"),
        ("interpreter", publish(&home.join("kept/direct")), "python"),
        (
            "interpreter with a line of its own",
            publish(&home.join("kept/chain")),
            "odd",
        ),
        (
            "env interpreter",
            format!("{server}[\"~/kept/named\"]\n{search}")
                .replace('~', &home.display().to_string()),
            "python",
        ),
        (
            "argument",
            format!("{server}[\"/usr/bin/true\", \"{}\"]", at("serve.sh")),
            "serve.sh",
        ),
        (
            "source",
            format!("{source}[\"{}\", \"{{ref}}\"]", at("vault")),
            "vault",
        ),
        (
            "source argument",
            format!(
                "{source}[\"/usr/bin/true\", \"{}\", \"{{ref}}\"]",
                at("vault.conf")
            ),
            "vault.conf",
        ),
        (
            "variable",
            format!("env.BASH_ENV = \"{}\"", at("start.sh")),
            "start.sh",
        ),
        (
            "variable of a server",
            format!("{server}[\"/usr/bin/true\"]\nenv.CA = \"{}\"", at("ca.pem")),
            "ca.pem",
        ),
        (
            "copy",
            format!(
                "[storage]\ndirectories = [\"kept\"]\n[[storage.files]]\nsource = \"{}\"\n\
                 target = \"kept/settings\"",
                at("settings")
            ),
            "settings",
        ),
        ("hook", String::new(), "hooks.json hook.sh"),
    ] {
        profile(&host, "user", &lines);
        if use_ == "hook" {
            let file = home.join(".strands/box/profiles/user/profile.toml");
            let text = std::fs::read_to_string(&file).expect("the profile");
            write(
                &file,
                &text.replace("\"@box/base\"", "\"@box/base\", \"hooks\""),
            );
        }
        let question =
            |file| format!("a box of `writer` could write \"~/shared/{file}\", which `user` uses");
        let questions: Vec<_> = files.split(' ').map(question).collect();
        assert_eq!(asked(&host, "user"), [questions.join("\n")], "{use_}");
        assert_eq!(asked(&host, "user"), [""; 0], "{use_}");
        std::fs::remove_dir_all(home.join(".strands/box/storage/user")).expect("forget");
    }
}

/// The settings file names a server that the box could write too, and only a run that has read the
/// file can ask about that one.
#[test]
fn an_mcp_settings_file_is_not_read_before_the_yes() {
    let host = FakeHost::new();
    let shared = host.home().join("shared");
    script(&shared.join("server"), "exit 0");
    write(&shared.join("server.conf"), "");
    operator_pack(
        &host,
        "servers",
        "[[mcp-servers]]\nfile = \"${{ home }}/shared/agent.json\"\nkind = \"json\"\n\
         key = [\"mcpServers\"]\n",
    );
    profile(&host, "writer", "filesystem.write = [\"~/shared\"]");
    run(&host, "writer");
    let user = |rest: &str| {
        write(
            &host.home().join(".strands/box/profiles/user/profile.toml"),
            &format!(
                "packs = [\"@box/base\", \"servers\"]\n[agent]\n\
                 command = [\"/usr/bin/true\"]\n{rest}"
            ),
        );
    };
    user("");
    run(&host, "user");

    // the arguments of an imported server count once a profile extends it
    user("[mcp.server]\nfilesystem.read = [\"~/shared\"]\n");
    let server = serde_json::json!({
        "command": shared.join("server"), "args": [shared.join("server.conf")],
    });
    let servers = serde_json::json!({ "mcpServers": { "server": server } });
    write(&shared.join("agent.json"), &servers.to_string());
    let question = |file: &str| {
        format!("a box of `writer` could write \"~/shared/{file}\", which `user` uses")
    };
    let both = [question("server"), question("server.conf")].join("\n");
    assert_eq!(asked(&host, "user"), [question("agent.json"), both]);
    run(&host, "user");
}

/// `box` cannot tell a script from data. A profile accepts what its own box can do to its arguments,
/// and not what the box of another profile can.
#[test]
fn an_argument_asks_unless_only_the_same_profile_could_write_it() {
    let host = FakeHost::new();
    let project = host.project();
    for name in ["options", "started"] {
        write(&project.join(name), "v1");
    }
    script(&project.join("program"), "v1");
    let user = |command: &str, rest: &str| {
        write(
            &host.home().join(".strands/box/profiles/user/profile.toml"),
            &format!("packs = [\"@box/base\"]\n[agent]\ncommand = [{command}]\n{rest}\n"),
        );
        asked(&host, "user")
    };
    let question = |box_: &str, file: &str| {
        format!("a box of `{box_}` could write \"~/project/{file}\", which `user` uses")
    };
    let command = "\"/bin/bash\", \"--rcfile\", \"options\", \"started\"";
    assert_eq!(user(command, WRITES_PROJECT), [""; 0]);
    assert_eq!(user(command, WRITES_PROJECT), [""; 0], "its own box");
    let both = ["options", "started"].map(|file| question("user", file));
    assert_eq!(user(command, ""), [both.join("\n")], "out of its reach now");
    let tool = publish(&project.join("program"));
    let asks = user("\"/usr/bin/true\"", &tool);
    assert_eq!(asks, [question("user", "program")], "a program");

    profile(&host, "claude", WRITES_PROJECT);
    run(&host, "claude");
    for file in ["options", "started"] {
        write(&project.join(file), "v2");
    }
    let both = ["options", "started"].map(|file| question("claude", file) + CHANGED);
    assert_eq!(user(command, WRITES_PROJECT), [both.join("\n")]);
    assert_eq!(user(command, WRITES_PROJECT), [""; 0]);

    for run in runs(&host) {
        std::fs::remove_file(run.join(PROFILE_RECORD)).expect("a profile name");
    }
    write(&project.join("started"), "v3");
    assert_eq!(user(command, WRITES_PROJECT).len(), 1, "no name to read");
}

/// A server starts where the agent starts, also in a folder of the project, so a name in its arguments
/// is a file there.
#[test]
fn a_server_that_names_a_writable_file_from_where_it_starts_is_refused() {
    let host = FakeHost::new();
    let start = host.project().join("packages/web");
    write(&start.join("server.conf"), "");
    let program = host.home().join("shared/server");
    script(&program, "exit 0");
    operator_pack(
        &host,
        "servers",
        "[[mcp-servers]]\nfile = \"${{ home }}/shared/agent.json\"\nkind = \"json\"\n\
         key = [\"mcpServers\"]\n",
    );
    let servers = serde_json::json!({
        "mcpServers": { "server": { "command": program, "args": ["server.conf"] } },
    });
    write(&host.home().join("shared/agent.json"), &servers.to_string());
    write(
        &host.home().join(".strands/box/profiles/user/profile.toml"),
        &format!(
            "packs = [\"@box/base\", \"servers\"]\n[agent]\ncommand = [\"/usr/bin/true\"]\n\
             [mcp.server]\nfilesystem.read = [\"~/shared\"]\n{WRITES_PROJECT}\n"
        ),
    );
    let mut launcher = host.launcher();
    let [project, folder] = [&host.project(), &start].map(|it| Folder::at(it).expect("a folder"));
    let project = launcher.work_on(project, folder);
    let error = launcher.prepare("user", &project.path, None);
    let Err(Error::ProgramUnderWrite { program, .. }) = error else {
        panic!(
            "a server runs a file that its box can write: {:?}",
            error.err()
        );
    };
    assert_eq!(program, start.join("server.conf"));
}

/// The value of a variable is judged as an argument is.
#[test]
fn a_variable_asks_unless_only_the_same_profile_could_write_it() {
    let host = FakeHost::new();
    let file = host.project().join("start.sh");
    write(&file, "v1");
    let variable = format!("env.BASH_ENV = \"{}\"\n", file.display());
    profile(&host, "user", &format!("{variable}{WRITES_PROJECT}"));
    run(&host, "user");
    run(&host, "user");
    profile(&host, "claude", WRITES_PROJECT);
    run(&host, "claude");
    assert_eq!(asked(&host, "user").len(), 1, "another box");
    write(&file, "v2");
    profile(&host, "user", &variable);
    assert_eq!(asked(&host, "user").len(), 1, "out of its reach now");
}

/// `box` takes no hook from a hooks file that leads into the project.
#[test]
fn a_hooks_file_that_box_does_not_read_asks_nothing() {
    let host = FakeHost::new();
    let file = host.project().join("hooks.json");
    write(&file, "{ \"hooks\": {} }");
    link(
        &file.display().to_string(),
        &host.home().join("shared/hooks.json"),
    );
    operator_pack(&host, "hooks", HOOKS_PACK);
    write(
        &host.home().join(".strands/box/profiles/user/profile.toml"),
        &format!(
            "packs = [\"@box/base\", \"hooks\"]\n[agent]\n\
             command = [\"/usr/bin/true\"]\n{WRITES_PROJECT}\n"
        ),
    );
    run(&host, "user");
    run(&host, "user");
}

/// A box that still runs can change a file after `box` has read it.
#[test]
fn a_yes_is_for_the_text_that_box_read() {
    let host = FakeHost::new();
    shared_script(&host);
    let launcher = host.launcher();
    let instance = preview_instance(&launcher.host.box_home);
    let shared = launcher.shared("release", &instance).expect("the records");
    let file = host.project().join("publish.sh");
    let read = |text| Used {
        text: Some(text),
        ..file.clone().into()
    };
    let Err(Error::SharedFiles(question)) = shared.check([read("one")]) else {
        panic!("no question");
    };
    launcher.allow(&question).expect("a yes");
    let shared = launcher.shared("release", &instance).expect("the records");
    shared.check([read("one")]).expect("the yes holds");
    shared.check([read("two")]).expect_err("another text");
}

/// A rule file has the text of the joined policy, and an argument the hash of the file.
#[test]
fn a_rule_file_that_a_command_also_names_asks_once() {
    let host = FakeHost::new();
    let project = profile_file(&host, "src");
    let file = project.join(".box/profile.toml");
    let command = "\"/usr/bin/true\", \".box/rules.dw\"";
    let text = BY_FILE.replace("\"/usr/bin/true\"", command);
    let rules = "[\"rules.dw\", \"more.dw\"]";
    write(&file, &text.replace("[\"rules.dw\"]", rules));
    write(&project.join(".box/more.dw"), "// more");
    let argument = file.display().to_string();
    assert_eq!(asked_in(&host, &project, &argument).len(), 1);
    assert_eq!(asked_in(&host, &project, &argument), [""; 0]);
}

/// The shipped starters all write their project, and none starts or reads a file from it.
#[test]
fn shipped_starters_share_a_project_without_a_question() {
    let host = FakeHost::new();
    for runtime in [".kiro-runtime", ".local/share/kiro-cli/runtime"] {
        std::fs::create_dir_all(host.home().join(runtime)).expect("a Kiro runtime");
    }
    let starters = [
        ("claude", "bedrock"),
        ("codex", "bedrock-mantle"),
        ("kiro", "base"),
    ];
    for (starter, provider) in starters {
        host.profile()
            .with(starter)
            .with(provider)
            .tools(["cargo", "git", "node", "npm"])
            .policy("scoped")
            .create()
            .unwrap_or_else(|error| panic!("{starter}: {error}"))
            .write(false)
            .expect("written");
        run(&host, starter);
    }
    for (starter, _) in starters {
        run(&host, starter);
    }
}
