use crate::support::*;

/// Bun as its own installer lays it out in the home: `~/.bun/bin/bun`, `bunx` as a link to it, and
/// beside `bin` the install cache and the global packages. Returns `~/.bun`.
fn standalone_bun(host: &FakeHost) -> PathBuf {
    let bun = host.home().join(".bun");
    binary(&bun.join("bin/bun"));
    strands_box_cli_profile::fixtures::link("bun", &bun.join("bin/bunx"));
    write(&bun.join("install/cache/0123456789abcdef.git/config"), "");
    write(&bun.join("install/global/package.json"), "{}");
    bun
}

/// Assert that no entry of `filesystem`, the filesystem table of `label`, holds `bun`, a folder
/// above it, or a path in it outside its `bin` folder.
fn assert_reads_no_more_of_bun_than_bin(label: &str, filesystem: &toml::Value, bun: &Path) {
    let bun = resolved(bun);
    let bin = bun.join("bin");
    let lists = filesystem.as_table().expect("a filesystem table");
    for (list, paths) in lists {
        if list.starts_with("deny") {
            continue;
        }
        for path in strings(paths) {
            let path = Path::new(&path);
            assert!(
                !bun.starts_with(path),
                "{label}: {list} holds the whole of ~/.bun: {filesystem}"
            );
            assert!(
                !path.starts_with(&bun) || path.starts_with(&bin),
                "{label}: {list} holds a path of ~/.bun outside bin: {filesystem}"
            );
        }
    }
}

#[test]
fn a_standalone_bunx_reads_its_bin_folder_and_not_the_rest_of_the_bun_home() {
    let host = FakeHost::new();
    let bun = standalone_bun(&host);
    let generated = host
        .trial()
        .with("claude")
        .with("bedrock")
        .tools(["node", "bunx"])
        .search_path(
            std::env::join_paths([&bun.join("bin"), &host.brew().join("bin")]).expect("a PATH"),
        )
        .generate()
        .expect("a configuration");
    let bunx = tool(&generated, "bunx");
    assert_reads_no_more_of_bun_than_bin("the bunx tool", &bunx["filesystem"], &bun);
    assert!(
        strings(&bunx["filesystem"]["read"]).contains(&text(&resolved(&bun).join("bin"))),
        "the bunx tool reads the folder of its program: {bunx}"
    );
}

#[test]
fn a_server_that_a_standalone_bunx_starts_reads_no_more_of_the_bun_home_than_bin() {
    let host = FakeHost::new();
    let bun = standalone_bun(&host);
    write(
        &host.home().join(".claude.json"),
        r#"{"mcpServers":{"memory":{"command":"bunx","args":["memory"]}}}"#,
    );
    let search = format!("{}:{}", bun.join("bin").display(), host.search_path());
    host.profile()
        .with("claude")
        .with("bedrock")
        .option("claude.import-mcp", "true")
        .tools(Vec::<String>::new())
        .search_path(&search)
        .create()
        .expect("a profile")
        .write(false)
        .expect("a profile on disk");
    let launch = host
        .launcher()
        .search_path(&search)
        .prepare("claude", &host.project(), None)
        .expect("a prepared run");
    let config: toml::Value =
        toml::from_str(&std::fs::read_to_string(launch.config()).expect("config")).expect("TOML");
    let server = config
        .get("mcp")
        .and_then(|mcp| mcp.get("memory"))
        .unwrap_or_else(|| panic!("the server is in the run: {:?}", launch.skipped()));
    assert_reads_no_more_of_bun_than_bin("the bunx server", &server["filesystem"], &bun);
    assert!(
        strings(&server["filesystem"]["read"]).contains(&text(&resolved(&bun).join("bin"))),
        "the bunx server reads the folder of its program: {server}"
    );
}
