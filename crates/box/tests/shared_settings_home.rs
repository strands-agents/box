//! A run protects a shared settings directory while leaving unrelated session data writable.

mod support {
    pub mod fixture;
}

use std::fs;
use support::fixture::{Request, namespace_launcher_is_usable};

const POLICY: &str = "permit(principal, action, resource);";
const INHERIT: &str =
    "[experimental-features]\ninherit-agent-home = true\n[tool.viewer]\ncommand = [\"/bin/echo\"]";

#[test]
fn shared_home_keeps_settings_readable_and_refuses_a_mediated_write_on_each_run() {
    if !namespace_launcher_is_usable() {
        eprintln!("skipping: the namespace launcher is unavailable");
        return;
    }
    let request = Request::with_config("shared-home", POLICY, INHERIT);
    let home = request.operator_home().join("agent-home");
    fs::create_dir_all(&home).unwrap();
    let settings = home.join("preferences");
    fs::write(&settings, "blue\n").unwrap();
    let box_ = request
        .without_agent_home()
        .agent_env("HOME", home.to_str().unwrap())
        .agent_read(&[&home])
        .expect();
    for _ in 0..2 {
        let result =
            box_.bash(r#"zsh -c 'cat "$HOME/preferences"; echo green > "$HOME/preferences"' 2>&1"#);
        let stdout = String::from_utf8_lossy(&result.stdout);
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(stdout.contains("blue"), "stdout={stdout} stderr={stderr}");
        assert!(!result.status.success(), "stdout={stdout} stderr={stderr}");
        assert!(
            stdout.contains("read-only settings directory") && stdout.contains("preferences"),
            "stdout={stdout} stderr={stderr}"
        );
        assert_eq!(fs::read_to_string(&settings).unwrap(), "blue\n");
        let other = box_.bash(r#"zsh -c 'echo session > session.txt; cat session.txt'"#);
        assert!(other.status.success(), "{other:?}");
        assert_eq!(String::from_utf8_lossy(&other.stdout).trim(), "session");
    }
}

#[test]
fn shared_home_refuses_a_writer_in_any_process_and_an_external_settings_alias() {
    if !namespace_launcher_is_usable() {
        eprintln!("skipping: the namespace launcher is unavailable");
        return;
    }
    for which in ["parent", "file", "alias", "local-server"] {
        let body = if which == "local-server" {
            format!(
                "{INHERIT}\n[mcp.writer]\ntype = \"stdio\"\ncommand = [\"/bin/echo\", \"local\"]\n[mcp.writer.filesystem]\nread = [\"~/agent-home\"]\nwrite = [\"~/agent-home\"]"
            )
        } else if which == "parent" {
            format!("{INHERIT}\nenv.HOME = \"{{box_home}}/nested\"")
        } else {
            INHERIT.to_owned()
        };
        let request = Request::with_config("home-conflict", POLICY, &body);
        let home = request.operator_home().join("agent-home");
        fs::create_dir_all(&home).unwrap();
        let file = home.join("preferences");
        fs::write(&file, "blue").unwrap();
        fs::create_dir(home.join("nested")).unwrap();
        let request = request
            .without_agent_home()
            .agent_env("HOME", home.to_str().unwrap());
        let request = match which {
            "parent" => request.agent_read(&[&home]).agent_write(&[&home]),
            "file" => request
                .agent_list("read_file", &["~/agent-home/preferences"])
                .agent_list("write_file", &["~/agent-home/preferences"]),
            "alias" => {
                fs::hard_link(&file, request.operator_home().join("other-name")).unwrap();
                request
            }
            _ => request,
        };
        let (_box, output) = request.attempt();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{which}: {stderr}");
        assert!(
            stderr.contains("shared settings directory")
                || stderr.contains("read-only settings directory"),
            "{which}: {stderr}"
        );
        assert!(stderr.contains("[tool.viewer]"), "{which}: {stderr}");
        if which == "local-server" {
            assert!(stderr.contains("[mcp.writer]"), "{stderr}");
        }
        assert_eq!(fs::read_to_string(file).unwrap(), "blue");
    }
}
