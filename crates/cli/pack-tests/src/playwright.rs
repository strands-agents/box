use crate::support::*;

/// A host with Node, `npx`, and the browser caches of both OSes, whose `~/.claude.json` holds a
/// Playwright server that `npx` starts.
fn host_with() -> (FakeHost, Trees, String) {
    let host = FakeHost::new();
    let trees = Trees::new();
    let bin = trees.folder("launchers/bin");
    binary(&bin.join("node"));
    script_with(&bin.join("npx"), "#!/usr/bin/env node\n");
    // Both OSes' caches, so an entry that loses its `when` can't drop out as a missing path.
    for folder in [
        host.home().join(".cache/ms-playwright"),
        host.home().join("Library/Caches/ms-playwright"),
    ] {
        std::fs::create_dir_all(folder).expect("a folder");
    }
    write(&host.home().join(".claude.json"), PLAYWRIGHT);
    let search = format!("{}:{}", bin.display(), host.search_path());
    host.profile()
        .with("claude")
        .with("bedrock")
        .with("playwright")
        .option("claude.import-mcp", "true")
        .tools(Vec::<String>::new())
        .search_path(&search)
        .create()
        .expect("a profile")
        .write(false)
        .expect("a profile on disk");
    (host, trees, search)
}

/// The run's compiled `config.toml`.
fn prepared(host: &FakeHost, search: &str) -> toml::Value {
    let launch = host
        .launcher()
        .search_path(search)
        .prepare("claude", &host.project(), None)
        .expect("a prepared run");
    toml::from_str(&std::fs::read_to_string(launch.config()).expect("config")).expect("TOML")
}

/// Where Playwright keeps its browsers on this OS, in the fake home.
fn browsers(host: &FakeHost) -> PathBuf {
    if cfg!(target_os = "macos") {
        host.home().join("Library/Caches/ms-playwright")
    } else {
        host.home().join(".cache/ms-playwright")
    }
}

const PLAYWRIGHT: &str =
    r#"{"mcpServers":{"playwright":{"command":"npx","args":["@playwright/mcp@0.0.86"]}}}"#;

#[test]
fn the_playwright_server_reads_only_this_oss_browsers() {
    let (host, _trees, search) = host_with();
    let config = prepared(&host, &search);
    let filesystem = &config["mcp"]["playwright"]["filesystem"];
    let read = strings(&filesystem["read"]);
    let write = strings(&filesystem["write"]);
    let browsers = text(&resolved(&browsers(&host)));
    assert!(read.contains(&browsers), "{read:?}");
    let other = if cfg!(target_os = "macos") {
        ".cache/ms-playwright"
    } else {
        "Library/Caches/ms-playwright"
    };
    assert!(
        !read.iter().any(|path| path.ends_with(other)),
        "the other OS's cache stays out: {read:?}"
    );
    assert!(
        !write.iter().any(|path| path.ends_with("ms-playwright")),
        "the server can't change the browsers it runs: {write:?}"
    );
    assert!(
        !write
            .iter()
            .chain(&read)
            .any(|path| path.ends_with(".box-playwright")),
        "the profile, not the pack, grants the server's own folder: {read:?} {write:?}"
    );
}

#[test]
#[cfg(target_os = "linux")]
fn the_playwright_server_reads_the_fonts_on_linux() {
    let (host, _trees, search) = host_with();
    let config = prepared(&host, &search);
    let read = strings(&config["mcp"]["playwright"]["filesystem"]["read"]);
    for fonts in ["/etc/fonts", "/usr/share/fonts"] {
        if Path::new(fonts).is_dir() {
            assert!(
                read.iter().any(|path| path.as_str() == fonts),
                "Chromium draws blank text without {fonts}: {read:?}"
            );
        }
    }
}

#[test]
fn the_playwright_server_may_hand_chromium_its_mach_ports() {
    let (host, _trees, search) = host_with();
    let config = prepared(&host, &search);
    let mach = &config["mcp"]["playwright"]["mach"];
    let rendezvous = vec!["org.chromium.Chromium.MachPortRendezvousServer.*".to_owned()];
    assert_eq!(strings(&mach["register"]), rendezvous, "{mach:?}");
    assert_eq!(strings(&mach["lookup"]), rendezvous, "{mach:?}");
}
