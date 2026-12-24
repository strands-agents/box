use crate::support::*;

/// Assert that the stash tool in `generated` reaches `daemon.lock` in the data root `data`, and no
/// other path in that folder or above it.
fn assert_reaches_only_the_lock(generated: &Trialed, data: &Path) {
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
    for list in ["read_file", "write_file"] {
        let paths = filesystem.get(list).map(strings).unwrap_or_default();
        assert!(
            paths.contains(&text(&lock)),
            "stash opens the lock to check that the daemon runs, so {list} holds it: {stash}"
        );
    }
}

#[test]
fn stash_cannot_read_or_change_a_mount_in_the_data_root_that_the_host_names() {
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
    assert_reaches_only_the_lock(&generated, &data);
}

#[test]
fn stash_cannot_read_or_change_a_mount_in_the_default_data_root() {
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
    assert_reaches_only_the_lock(&generated, &data);
}

#[test]
fn an_npm_stash_reads_its_global_node_modules() {
    let host = FakeHost::new();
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
