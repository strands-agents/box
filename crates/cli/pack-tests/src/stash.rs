use crate::support::*;

/// Assert that no grant of the stash tool in `generated` holds the data root `data`, a folder above
/// it, or a path in it other than `daemon.lock`.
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
    assert_keeps_the_data_root_out(&generated, &data);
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
    assert_keeps_the_data_root_out(&generated, &data);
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
