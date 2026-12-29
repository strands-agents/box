use crate::support::*;

#[test]
fn gos_cache_is_in_its_own_storage_outside_the_project() {
    let host = FakeHost::new();
    let go = host.home().join("sdk/go/bin");
    binary(&go.join("go"));
    let generated = host
        .trial()
        .with("claude")
        .with("bedrock")
        .search_path(format!("{}:{}", go.display(), host.search_path()))
        .tools(["go"])
        .generate()
        .expect("a configuration");
    let write = strings(&tool(&generated, "go")["filesystem"]["write"]);
    let cache = write
        .iter()
        .find(|path| path.ends_with("/tool/go/cache"))
        .expect("go's cache");
    assert_in_tool_storage(&generated, &host, cache, "/tool/go/cache");
}
