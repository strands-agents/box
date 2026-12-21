//! The helpers that only the tests of the shipped packs use.

pub(crate) use std::path::{Path, PathBuf};

pub(crate) use strands_box_cli::test_support::{
    Trees, box_toml, brew_program, codex_settings, copy_tree, macos_cargo, no_agent, operator_pack,
    pack, profiles_root, resolution, resources, run_folder, script_with, strings, text, tool,
    trial,
};
pub(crate) use strands_box_cli::{Error, FakeHost, Terminal, Trial, Trialed};
pub(crate) use strands_box_cli_profile::fixtures::{binary, executable, script, write};
pub(crate) use strands_box_cli_profile::host::resolved;
pub(crate) use strands_box_cli_profile::lang::storage_root;

pub(crate) fn agent_command(generated: &Trialed) -> Vec<String> {
    let file: toml::Value = toml::from_str(generated.box_toml()).expect("TOML");
    file["agent"]["command"]
        .as_array()
        .expect("a command")
        .iter()
        .map(|element| element.as_str().expect("a string element").to_string())
        .collect()
}

pub(crate) fn box_guidance(host: &FakeHost) -> [String; 4] {
    let guidance = resources().join("packs/claude/box.md");
    let profile = profiles_root(&host.home().join(".strands/box")).join("claude");
    let profile = profile.display();
    [
        "--append-system-prompt-file".to_string(),
        guidance.display().to_string(),
        "--append-system-prompt".to_string(),
        format!(
            "This run's box profile is the folder {profile}, and its file is {profile}/profile.toml."
        ),
    ]
}

pub(crate) fn string_list(value: Option<&toml::Value>) -> Vec<String> {
    value
        .and_then(toml::Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn dashed(workspace: &Path) -> String {
    strands_box_cli_profile::lang::dashed(&resolved(workspace).to_string_lossy())
}

/// The notes that each agent pack gives its agent, word for word, which `catalog` checks.
pub(crate) const SHARED_NOTES: [&str; 5] = [
    SHELL_NOTE,
    OUTSIDE_FILES_NOTE,
    DNS_NOTE,
    MCP_REFRESH_NOTE,
    RESTART_NOTE,
];

/// The shell note that each agent pack gives its agent, word for word.
const SHELL_NOTE: &str = "## Your shell

Your shell runs under a policy and is not a full bash. When a shell command gives an unexpected or
empty result, try a simpler, portable form and name files by explicit paths.
";

/// What each agent pack tells its agent about a file tool on a path outside the project.
const OUTSIDE_FILES_NOTE: &str =
    "Before you use a file tool on a path outside the project, other than your own settings folder
and `$TMPDIR`, use the shell first, so that the box's policy decides and records it.
";

/// The fact that each agent pack gives its agent about name lookups in the box.
const DNS_NOTE: &str =
    "The box has no DNS. A lookup of a network host fails, with an error such as `ENOTFOUND`,
`EAI_AGAIN`, or `Could not resolve host`, so the failure is not a DNS fault. Programs reach network
hosts through the box's proxy. On macOS, a tool that the profile lets connect directly is the
exception.
";

/// How each agent pack handles a remote tool call refused for a missing list.
const MCP_REFRESH_NOTE: &str =
    "- If Box asks you to refresh a remote tool list, use `tools/list` at the same address with the
  current session ID, if present. Fetch one complete list, up to 256 pages. If the tool is listed
  and your inputs match its definition, retry the call once. If you cannot finish the list, the
  tool or inputs no longer match, or the retry fails, stop and report the server and error.";

/// What each agent pack tells its agent about when a change takes effect.
const RESTART_NOTE: &str = "With the box banner on, a change to a policy
file takes effect in this session: the banner says UPDATE READY, and the user presses Ctrl+Alt+R.
Without the banner, and for a change to the profile's startup settings (its packs, tools, folders,
or egress routes), the user starts a new run.
";

/// Assert that `path` is `<storage>/tool/<tool>/<dir>` in the profile's storage, which names no
/// project, that the tool can read and write it, and that no entry of the agent's filesystem table
/// reaches it or a folder above it.
pub(crate) fn assert_in_tool_storage(generated: &Trialed, host: &FakeHost, path: &str, end: &str) {
    let storage = storage_root(&host.home().join(".strands/box"), "claude");
    assert_eq!(
        path,
        text(&storage.join(end.trim_start_matches('/'))),
        "one folder for every project of the profile"
    );
    assert!(!path.starts_with(&text(&host.project())), "{path}");
    let tool_name = end
        .trim_start_matches("/tool/")
        .split('/')
        .next()
        .expect("a tool");
    let filesystem = &tool(generated, tool_name)["filesystem"];
    assert!(
        strings(&filesystem["read"]).iter().any(|read| read == path),
        "{filesystem}"
    );
    assert!(
        strings(&filesystem["write"])
            .iter()
            .any(|write| write == path),
        "{filesystem}"
    );
    let file: toml::Value = toml::from_str(generated.box_toml()).expect("TOML");
    let agent = file["agent"]["filesystem"]
        .as_table()
        .expect("the agent's filesystem table");
    for (list, entries) in agent {
        for entry in entries.as_array().into_iter().flatten() {
            let entry = entry
                .as_str()
                .or_else(|| entry.get("path").and_then(toml::Value::as_str))
                .unwrap_or_default();
            assert!(
                entry.is_empty() || !Path::new(path).starts_with(entry),
                "the agent's `{list}` entry {entry} reaches {path}"
            );
        }
    }
}
