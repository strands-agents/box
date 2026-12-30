//! The helpers that only the tests of the shipped packs use.

pub(crate) use std::path::{Path, PathBuf};

pub(crate) use strands_box_cli::test_support::{
    Trees, box_toml, brew_program, copy_tree, macos_cargo, no_agent, operator_pack, pack,
    profiles_root, resolution, resources, run_folder, saved_page, script_with, strings, text, tool,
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
