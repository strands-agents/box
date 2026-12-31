//! Hosted Shell and Monty access incoming storage through normal public configuration and aliases.
#![cfg(target_os = "linux")]

#[path = "support/fixture.rs"]
mod fixture;

use fixture::namespace_launcher_is_usable;
use serde_json::{Value, json};
use std::ffi::CString;
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

include!("support/mount_publisher.rs");

#[derive(Clone, Copy)]
enum Selection {
    Agent,
    AgentAlias,
    ToolOnly,
    Omitted,
}

struct Publisher {
    root: PathBuf,
    selected: PathBuf,
    other: PathBuf,
    payload: PathBuf,
    nested: PathBuf,
    replacement: PathBuf,
    config: PathBuf,
    stderr: PathBuf,
}

impl Publisher {
    fn new(root: &Path, selection: Selection) -> Self {
        let selected = root.join("source/selected");
        let other = root.join("source/other");
        let payload = root.join("payload");
        let nested = root.join("nested");
        let replacement = root.join("replacement");
        let bin = root.join("bin");
        let home = root.join("home");
        let agent_home = home.join("agent");
        let workspace = root.join("workspace");
        let state = home.join("state");
        for path in [
            &selected,
            &other,
            &payload,
            &nested,
            &replacement,
            &bin,
            &agent_home,
            &workspace,
            &state,
        ] {
            std::fs::create_dir_all(path).unwrap();
        }
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        for path in [&selected, &payload, &replacement] {
            std::fs::create_dir(path.join("nested")).unwrap();
        }
        for (path, value) in [
            (&selected, "initial"),
            (&other, "outside"),
            (&payload, "arrived"),
            (&nested, "nested"),
            (&replacement, "replacement"),
        ] {
            std::fs::write(path.join("value"), value).unwrap();
        }
        std::fs::write(payload.join("blocked"), "policy-denied").unwrap();
        for path in [&selected, &other] {
            mount(Some(path), path, libc::MS_BIND);
            mount(None, path, libc::MS_SHARED);
        }
        let python = Path::new("/usr/bin/python3").canonicalize().unwrap();
        let runtime = Command::new(&python)
            .args(["-I", "-c", "import json,sysconfig; print(json.dumps(sorted({sysconfig.get_path('stdlib'),sysconfig.get_path('platstdlib')})))"])
            .output().unwrap();
        assert!(runtime.status.success());
        let libraries: Vec<PathBuf> = serde_json::from_slice(&runtime.stdout).unwrap();
        let libraries: Vec<_> = libraries
            .into_iter()
            .map(|path| path.canonicalize().unwrap())
            .collect();
        let command = bin.join("hosted-mount-agent");
        std::fs::write(
            &command,
            format!(
                "#!{}\n{}",
                python.display(),
                include_str!("support/hosted_incoming_mounts_agent.py")
            ),
        )
        .unwrap();
        std::fs::set_permissions(&command, std::fs::Permissions::from_mode(0o755)).unwrap();
        let alias_parent = root.join("native-alias");
        let alias = alias_parent.join("data");
        if matches!(selection, Selection::AgentAlias) {
            std::fs::create_dir(&alias_parent).unwrap();
            std::os::unix::fs::symlink(&selected, &alias).unwrap();
        }
        let mut read = [
            vec![
                bin.clone(),
                agent_home.clone(),
                selected.clone(),
                other.clone(),
            ],
            libraries.clone(),
        ]
        .concat();
        if matches!(selection, Selection::AgentAlias) {
            // Make the link visible to native code while grants still name canonical storage.
            read.push(alias_parent);
        }
        let exec = [
            vec![python.clone(), selected.clone(), other.clone()],
            libraries,
        ]
        .concat();
        let receive = match selection {
            Selection::Agent => format!("receive_mounts = [{selected:?}]\n"),
            Selection::AgentAlias => format!("receive_mounts = [{alias:?}]\n"),
            _ => String::new(),
        };
        let mut text = format!(
            "name = 'hosted-incoming'\nbox_dir = {state:?}\npolicy = 'policy.dw'\n\
             [agent]\ncommand = [{command:?}]\nworkspace = {workspace:?}\n\
             env = {{ HOME = {agent_home:?}, PYTHONDONTWRITEBYTECODE = '1' }}\n\
             [agent.filesystem]\nread = {read:?}\nread_file = [{python:?}]\n\
             write = [{agent_home:?}, {selected:?}, {other:?}]\nexec = {exec:?}\n{receive}"
        );
        if matches!(selection, Selection::ToolOnly) {
            text.push_str(&format!(
                "[tool.reader]\ncommand = ['/bin/true']\n\
                 [tool.reader.filesystem]\nread = [{selected:?}]\nwrite = [{selected:?}]\n\
                 receive_mounts = [{selected:?}]\n"
            ));
        }
        let config = workspace.join("box.toml");
        std::fs::write(&config, text).unwrap();
        std::fs::write(workspace.join("policy.dw"),
            "permit(principal, action, resource);\n\
             forbid(principal, action in [Box::Action::\"fs:read\", Box::Action::\"fs:write\"], resource) when { context.input.path like \"*/blocked\" };\n"
        ).unwrap();
        Self {
            root: root.to_path_buf(),
            selected,
            other,
            payload,
            nested,
            replacement,
            config,
            stderr: root.join("stderr"),
        }
    }

    fn start(&self) -> Run {
        let mut command = Command::new(fixture::box_binary());
        command
            .args(["run", "--config"])
            .arg(&self.config)
            .env("HOME", self.root.join("home"))
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.root.join("bin").display()),
            )
            .env("TMPDIR", "/var/tmp")
            .env_remove("EXPERIMENTAL_LINUX_SUPPORT")
            .env_remove("EXPERIMENTAL_X86_SUPPORT")
            .current_dir(self.config.parent().unwrap())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(File::create(&self.stderr).unwrap());
        // SAFETY: the hook only drops capabilities and sets the child death signal before exec.
        unsafe { command.pre_exec(drop_publisher_capabilities) };
        let mut child = command.spawn().unwrap();
        let input = child.stdin.take().unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        let mut run = Run {
            child,
            input: Some(input),
            output,
            stderr: self.stderr.clone(),
        };
        assert_eq!(run.frame(), json!({"ready": true}));
        run
    }

    fn arrive(&self, readonly: bool) {
        mount(Some(&self.payload), &self.payload, libc::MS_BIND);
        if readonly {
            mount(
                None,
                &self.payload,
                libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY,
            );
        }
        mount(
            Some(&self.payload),
            &self.selected,
            libc::MS_BIND | libc::MS_REC,
        );
    }
}

struct Run {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
    stderr: PathBuf,
}

impl Run {
    fn frame(&mut self) -> Value {
        let mut line = String::new();
        assert_ne!(
            self.output.read_line(&mut line).unwrap(),
            0,
            "workload closed: {}",
            std::fs::read_to_string(&self.stderr).unwrap()
        );
        serde_json::from_str(&line).unwrap_or_else(|error| panic!("{error}: {line}"))
    }

    fn request(&mut self, interpreter: &str, operation: &str, path: &Path, text: &str) -> Value {
        let request =
            json!({"interpreter": interpreter, "operation": operation, "path": path, "text": text});
        let input = self.input.as_mut().unwrap();
        writeln!(input, "{request}").unwrap();
        input.flush().unwrap();
        self.frame()
    }

    fn read(&mut self, interpreter: &str, path: &Path, expected: &str) {
        let result = self.request(interpreter, "read", path, "");
        assert_eq!(result["status"], 0, "{interpreter}: {result}");
        assert_eq!(result["stdout"], expected, "{interpreter}: {result}");
    }

    fn refused(&mut self, interpreter: &str, operation: &str, path: &Path) {
        let result = self.request(interpreter, operation, path, "forbidden-change");
        assert_ne!(result["status"], 0, "{interpreter} {operation}: {result}");
        assert_eq!(
            result["stdout"], "",
            "a refused read exposes no content: {result}"
        );
    }

    fn finish(mut self) {
        self.input.take();
        let status = self.child.wait().unwrap();
        assert!(
            status.success(),
            "{status}: {}",
            std::fs::read_to_string(&self.stderr).unwrap()
        );
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        if self.child.try_wait().unwrap().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[test]
fn hosted_interpreters_follow_selected_live_root_nested_and_replacement_mounts() {
    isolated(|root| {
        let publisher = Publisher::new(root, Selection::Agent);
        let mut run = publisher.start();
        for interpreter in ["shell", "monty"] {
            run.read(interpreter, &publisher.selected.join("value"), "initial");
            run.refused(interpreter, "read", &publisher.other.join("value"));
        }
        assert_eq!(
            std::fs::read_to_string(publisher.other.join("value")).unwrap(),
            "outside"
        );
        publisher.arrive(false);
        for interpreter in ["shell", "monty"] {
            run.read(interpreter, &publisher.selected.join("value"), "arrived");
            let created = publisher.selected.join(format!("{interpreter}-created"));
            let result = run.request(interpreter, "write", &created, "written");
            assert_eq!(result["status"], 0, "{result}");
            assert_eq!(
                std::fs::read_to_string(publisher.payload.join(format!("{interpreter}-created")))
                    .unwrap(),
                "written"
            );
        }
        mount(
            Some(&publisher.nested),
            &publisher.selected.join("nested"),
            libc::MS_BIND,
        );
        for interpreter in ["shell", "monty"] {
            run.read(
                interpreter,
                &publisher.selected.join("nested/value"),
                "nested",
            );
        }
        mount(
            Some(&publisher.replacement),
            &publisher.selected,
            libc::MS_BIND | libc::MS_REC,
        );
        for interpreter in ["shell", "monty"] {
            run.read(
                interpreter,
                &publisher.selected.join("value"),
                "replacement",
            );
            run.refused(
                interpreter,
                "read",
                &publisher.selected.join("nested/value"),
            );
        }
        run.finish();
    });
}

#[test]
fn hosted_interpreters_do_not_inherit_tool_selections_or_ordinary_native_grants() {
    for selection in [Selection::Omitted, Selection::ToolOnly] {
        isolated(|root| {
            let publisher = Publisher::new(root, selection);
            let mut run = publisher.start();
            publisher.arrive(false);
            assert_eq!(
                std::fs::read_to_string(publisher.selected.join("value")).unwrap(),
                "arrived"
            );
            for interpreter in ["shell", "monty"] {
                run.refused(interpreter, "read", &publisher.selected.join("value"));
            }
            run.finish();
        });
    }
}

#[test]
fn hosted_incoming_storage_keeps_policy_and_protected_identity_floors() {
    isolated(|root| {
        let publisher = Publisher::new(root, Selection::Agent);
        let mut run = publisher.start();
        let policy = publisher.config.parent().unwrap().join("policy.dw");
        let policy_before = std::fs::read_to_string(&policy).unwrap();
        std::fs::hard_link(&policy, publisher.payload.join("authority-alias")).unwrap();
        std::os::unix::fs::symlink(&publisher.other, publisher.payload.join("escape")).unwrap();
        let state_marker = root.join("home/state/hosted-floor-marker");
        std::fs::write(&state_marker, "protected-state").unwrap();
        std::os::unix::fs::symlink(
            root.join("home/state"),
            publisher.payload.join("state-alias"),
        )
        .unwrap();
        publisher.arrive(false);
        for interpreter in ["shell", "monty"] {
            run.read(interpreter, &publisher.selected.join("value"), "arrived");
            // The operator home is already reachable, so only the state floor refuses this path.
            assert_eq!(
                std::fs::read_to_string(&state_marker).unwrap(),
                "protected-state"
            );
            run.refused(interpreter, "read", &state_marker);
            run.refused(interpreter, "write", &state_marker);
            for relative in [
                "blocked",
                "authority-alias",
                "escape/value",
                "state-alias/hosted-floor-marker",
            ] {
                let path = publisher.selected.join(relative);
                assert!(
                    std::fs::read_to_string(&path).is_ok(),
                    "outside control: {}",
                    path.display()
                );
                run.refused(interpreter, "read", &path);
                run.refused(interpreter, "write", &path);
            }
        }
        assert_eq!(std::fs::read_to_string(&policy).unwrap(), policy_before);
        assert_eq!(
            std::fs::read_to_string(&state_marker).unwrap(),
            "protected-state"
        );
        assert_eq!(
            std::fs::read_to_string(publisher.payload.join("blocked")).unwrap(),
            "policy-denied"
        );
        assert_eq!(
            std::fs::read_to_string(publisher.other.join("value")).unwrap(),
            "outside"
        );
        run.finish();
    });
}

#[test]
fn hosted_interpreters_obey_readonly_options_on_arriving_mounts() {
    isolated(|root| {
        let publisher = Publisher::new(root, Selection::Agent);
        let mut run = publisher.start();
        publisher.arrive(true);
        assert!(std::fs::write(publisher.selected.join("value"), "outside-write").is_err());
        for interpreter in ["shell", "monty"] {
            run.read(interpreter, &publisher.selected.join("value"), "arrived");
            run.refused(interpreter, "write", &publisher.selected.join("value"));
        }
        assert_eq!(
            std::fs::read_to_string(publisher.payload.join("value")).unwrap(),
            "arrived"
        );
        run.finish();
    });
}

#[test]
fn an_authored_receiving_alias_keeps_canonical_hosted_paths_and_policy() {
    for policy_path in ["permit", "authored", "canonical"] {
        isolated(|root| {
            let publisher = Publisher::new(root, Selection::AgentAlias);
            // The alias is outside every hosted root; its parent has only a native read grant.
            let alias = root.join("native-alias/data");
            let forbidden = match policy_path {
                "authored" => Some(&alias),
                "canonical" => Some(&publisher.selected),
                _ => None,
            };
            let mut policy = "permit(principal, action, resource);\n".to_owned();
            if let Some(path) = forbidden {
                let pattern = format!("{}/*", path.display());
                policy.push_str(&format!(
                    "forbid(principal, action in [Box::Action::\"fs:read\", Box::Action::\"fs:write\"], resource) when {{ context.input.path like {pattern:?} }};\n"
                ));
            }
            std::fs::write(publisher.config.parent().unwrap().join("policy.dw"), policy).unwrap();
            let mut run = publisher.start();
            for path in [&alias, &publisher.selected] {
                run.read("native", &path.join("value"), "initial");
            }
            publisher.arrive(false);
            for path in [&alias, &publisher.selected] {
                run.read("native", &path.join("value"), "arrived");
            }
            let policy_denied = |result: &Value| {
                assert_ne!(result["status"], 0, "{policy_path}: {result}");
                assert_eq!(result["stdout"], "", "{policy_path}: {result}");
                assert!(
                    result["stderr"]
                        .as_str()
                        .unwrap()
                        .contains("policy denied this operation"),
                    "{policy_path}: {result}"
                );
            };
            for interpreter in ["shell", "monty"] {
                let canonical_read =
                    run.request(interpreter, "read", &publisher.selected.join("value"), "");
                let created_name = format!("{interpreter}-created");
                let canonical_write = run.request(
                    interpreter,
                    "write",
                    &publisher.selected.join(&created_name),
                    "canonical-write",
                );
                if policy_path == "canonical" {
                    policy_denied(&canonical_read);
                    policy_denied(&canonical_write);
                    assert!(!publisher.payload.join(&created_name).exists());
                } else {
                    assert_eq!(canonical_read["status"], 0, "{canonical_read}");
                    assert_eq!(canonical_read["stdout"], "arrived", "{canonical_read}");
                    assert_eq!(canonical_write["status"], 0, "{canonical_write}");
                    assert_eq!(
                        std::fs::read_to_string(publisher.payload.join(&created_name)).unwrap(),
                        "canonical-write"
                    );
                }
                for (operation, name) in [
                    ("read", "value"),
                    ("write", "value"),
                    ("write", "alias-created"),
                ] {
                    let result =
                        run.request(interpreter, operation, &alias.join(name), "alias-write");
                    if policy_path == "authored" {
                        // Policy checks the requested spelling before Monty's reach check.
                        policy_denied(&result);
                    } else if interpreter == "monty" {
                        assert_ne!(result["status"], 0, "{result}");
                        assert!(
                            result["stderr"]
                                .as_str()
                                .unwrap()
                                .contains("outside this box's home and every declared bind"),
                            "{result}"
                        );
                    }
                    if operation == "read" {
                        assert_ne!(result["stdout"], "arrived", "{result}");
                    }
                    // Shell may use an ordinary virtual path here; it must not alias host storage.
                    assert_eq!(
                        std::fs::read_to_string(publisher.payload.join("value")).unwrap(),
                        "arrived"
                    );
                    assert!(!publisher.payload.join("alias-created").exists());
                }
            }
            // The same authored alias still reaches the arrived mount through native grants.
            let native_write = run.request("native", "write", &alias.join("value"), "native-write");
            assert_eq!(native_write["status"], 0, "{native_write}");
            run.read("native", &publisher.selected.join("value"), "native-write");
            assert_eq!(
                std::fs::read_to_string(publisher.payload.join("value")).unwrap(),
                "native-write"
            );
            run.finish();
            eprintln!("authored receiving alias: {policy_path} scenario passed after real arrival");
        });
    }
}
