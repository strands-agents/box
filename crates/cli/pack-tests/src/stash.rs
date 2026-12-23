use crate::support::*;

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
