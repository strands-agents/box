use crate::support::*;

#[test]
fn stash_reaches_the_daemon_roots_that_the_host_names() {
    let host = FakeHost::new();
    binary(&host.home().join(".cargo/bin/stash"));
    let data = host.scratch().join("stash-data");
    let control = host.scratch().join("stash-control");
    std::fs::create_dir_all(&data).unwrap();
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
    let stash = tool(&generated, "stash");
    assert_eq!(
        stash["env"]["STASH_DATA_ROOT"].as_str(),
        Some(text(&data).as_str()),
        "{stash}"
    );
    assert_eq!(
        stash["env"]["STASH_CONTROL_ROOT"].as_str(),
        Some(text(&control).as_str()),
        "{stash}"
    );
    let read = strings(&stash["filesystem"]["read"]);
    let write = strings(&stash["filesystem"]["write"]);
    assert!(read.contains(&text(&data)), "{read:?}");
    assert!(write.contains(&text(&data)), "{write:?}");
    assert!(write.contains(&text(&control)), "{write:?}");
    assert!(read.contains(&text(&control)), "{read:?}");
}

#[test]
fn stash_uses_the_default_roots_of_stash_when_the_host_names_none() {
    let host = FakeHost::new();
    binary(&host.home().join(".cargo/bin/stash"));
    std::fs::create_dir_all(host.home().join(".stash")).unwrap();
    let generated = host
        .trial()
        .with("claude")
        .with("bedrock")
        .tools(["stash"])
        .generate()
        .expect("a configuration");
    let stash = tool(&generated, "stash");
    let data = text(&host.home().join(".stash"));
    assert_eq!(
        stash["env"]["STASH_DATA_ROOT"].as_str(),
        Some(data.as_str()),
        "{stash}"
    );
    assert_eq!(
        stash["env"]["STASH_CONTROL_ROOT"].as_str(),
        Some("/tmp/stash-control"),
        "{stash}"
    );
    assert!(
        strings(&stash["filesystem"]["write"]).contains(&data),
        "{stash}"
    );
}

#[test]
fn an_npm_stash_reads_its_global_node_modules() {
    let host = FakeHost::new();
    let package = host.brew().join("lib/node_modules/@strands-agents/stash");
    strands_box_cli_profile::fixtures::write(
        &package.join("package.json"),
        r#"{"name":"@strands-agents/stash"}"#,
    );
    strands_box_cli_profile::fixtures::write(
        &package.join("bin/stash.js"),
        "#!/usr/bin/env node\n",
    );
    strands_box_cli_profile::fixtures::executable(&package.join("bin/stash.js"));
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
