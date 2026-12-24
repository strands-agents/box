use crate::support::*;

/// Assert that no grant of the stash tool in `generated` holds the data root `data`, a folder above
/// it, or a path in it other than `daemon.lock`, that the tool reads each file of the data root
/// that it writes, and that no grant of the agent holds the data root, a folder above it, or a
/// path in it.
fn assert_keeps_the_data_root_out(generated: &Trialed, data: &Path) {
    let stash = tool(generated, "stash");
    let filesystem = stash["filesystem"]
        .as_table()
        .expect("the tool's filesystem table");
    let data = resolved(data);
    let lock = data.join("daemon.lock");
    for (list, paths) in filesystem {
        if list.starts_with("deny") {
            continue;
        }
        for path in strings(paths) {
            let path = Path::new(&path);
            assert!(
                !data.starts_with(path),
                "{list} holds the whole data root: {stash}"
            );
            assert!(
                !path.starts_with(&data) || path == lock,
                "{list} holds a file of the daemon: {stash}"
            );
        }
    }
    // stash opens the lock for reading and writing at once, so half a grant stops every command.
    let in_data = |list: &str| -> Vec<String> {
        filesystem
            .get(list)
            .map(strings)
            .unwrap_or_default()
            .into_iter()
            .filter(|path| Path::new(path).starts_with(&data))
            .collect()
    };
    assert_eq!(
        in_data("read_file"),
        in_data("write_file"),
        "the tool reads and writes the same files of the data root: {stash}"
    );
    let file: toml::Value = toml::from_str(generated.box_toml()).expect("TOML");
    let agent = file["agent"]["filesystem"]
        .as_table()
        .expect("the agent's filesystem table");
    for (list, entries) in agent {
        if list.starts_with("deny") {
            continue;
        }
        for entry in entries.as_array().into_iter().flatten() {
            let Some(entry) = entry
                .as_str()
                .or_else(|| entry.get("path").and_then(toml::Value::as_str))
            else {
                continue;
            };
            let entry = Path::new(entry);
            assert!(
                !data.starts_with(entry) && !entry.starts_with(&data),
                "the agent's `{list}` entry {} reaches the data root",
                entry.display()
            );
        }
    }
}

#[test]
fn stash_gets_no_grant_in_the_data_root_that_the_host_names_but_the_lock() {
    let host = FakeHost::new();
    binary(&host.home().join(".cargo/bin/stash"));
    let data = host.scratch().join("stash-data");
    let control = host.scratch().join("stash-control");
    write(&data.join("daemon.lock"), "");
    write(&data.join("daemon.state"), "{}");
    write(&data.join("mounts/team/config.toml"), "");
    std::fs::create_dir_all(&control).unwrap();
    let generated = host
        .trial()
        .with("claude")
        .with("bedrock")
        .variable("STASH_DATA_ROOT", text(&data))
        .variable("STASH_CONTROL_ROOT", text(&control))
        .tools(["stash"])
        .generate()
        .expect("a configuration");
    assert_keeps_the_data_root_out(&generated, &data);
}

#[test]
fn stash_gets_no_grant_in_the_default_data_root_but_the_lock() {
    let host = FakeHost::new();
    binary(&host.home().join(".cargo/bin/stash"));
    let data = host.home().join(".stash");
    write(&data.join("daemon.lock"), "");
    write(&data.join("daemon.state"), "{}");
    write(&data.join("mounts/team/config.toml"), "");
    let generated = host
        .trial()
        .with("claude")
        .with("bedrock")
        .tools(["stash"])
        .generate()
        .expect("a configuration");
    assert_keeps_the_data_root_out(&generated, &data);
}

/// **A run without `daemon.lock` stops and says that the file is not there**, instead of starting
/// a box where every `stash` command fails.
#[test]
fn a_stash_run_without_the_lock_of_the_data_root_is_refused_as_a_file_that_is_not_there() {
    let host = FakeHost::new();
    binary(&host.home().join(".cargo/bin/stash"));
    std::fs::create_dir_all(host.home().join(".stash")).unwrap();
    let refusal = host
        .trial()
        .with("claude")
        .with("bedrock")
        .tools(["stash"])
        .generate()
        .expect_err("a refusal")
        .to_string();
    assert!(
        refusal.contains(".stash/daemon.lock, which is not there"),
        "{refusal}"
    );
    assert!(
        refusal.contains("`stash daemon start`"),
        "the refusal says how to make the file: {refusal}"
    );
}

#[test]
fn an_npm_stash_reads_its_global_node_modules() {
    let host = FakeHost::new();
    write(&host.home().join(".stash/daemon.lock"), "");
    let package = host.brew().join("lib/node_modules/@strands-agents/stash");
    write(
        &package.join("package.json"),
        r#"{"name":"@strands-agents/stash"}"#,
    );
    write(&package.join("bin/stash.js"), "#!/usr/bin/env node\n");
    executable(&package.join("bin/stash.js"));
    strands_box_cli_profile::fixtures::link(
        "../lib/node_modules/@strands-agents/stash/bin/stash.js",
        &host.brew().join("bin/stash"),
    );
    let generated = host
        .trial()
        .with("claude")
        .with("bedrock")
        .tools(["node", "stash"])
        .generate()
        .expect("a configuration");
    let read = strings(&tool(&generated, "stash")["filesystem"]["read"]);
    assert!(
        read.contains(&text(&host.brew().join("lib/node_modules"))),
        "the launcher reads its platform package: {read:?}"
    );
}
