use crate::support::*;

/// A host with Node, `npx`, the browsers folder, and Playwright's cache folder of both OSes, whose
/// `~/.claude.json` holds a Playwright server that `npx` starts.
fn host_with() -> (FakeHost, Trees, String) {
    let host = FakeHost::new();
    let trees = Trees::new();
    let bin = trees.folder("launchers/bin");
    binary(&bin.join("node"));
    script_with(&bin.join("npx"), "#!/usr/bin/env node\n");
    // Playwright's cache folders too, so an `optional` entry that names one can't drop out as a
    // missing path.
    for folder in [
        host.home().join(".box-playwright-browsers"),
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

/// The folder that holds only the browsers, in the fake home.
fn browsers(host: &FakeHost) -> PathBuf {
    host.home().join(".box-playwright-browsers")
}

const PLAYWRIGHT: &str =
    r#"{"mcpServers":{"playwright":{"command":"npx","args":["@playwright/mcp@0.0.86"]}}}"#;

#[test]
fn the_playwright_server_reads_only_the_browsers_folder() {
    let (host, _trees, search) = host_with();
    let config = prepared(&host, &search);
    let filesystem = &config["mcp"]["playwright"]["filesystem"];
    let read = strings(&filesystem["read"]);
    let write = strings(&filesystem["write"]);
    let write_file = filesystem
        .get("write_file")
        .map(strings)
        .unwrap_or_default();
    let browsers = resolved(&browsers(&host));
    assert!(read.contains(&text(&browsers)), "{read:?}");
    assert!(
        !write
            .iter()
            .chain(&write_file)
            .any(|path| browsers.starts_with(path) || Path::new(path).starts_with(&browsers)),
        "the server can't change the browsers it runs: {write:?} {write_file:?}"
    );
    let granted: Vec<String> = filesystem
        .as_table()
        .expect("the server's filesystem table")
        .iter()
        .filter(|(list, _)| !list.starts_with("deny"))
        .flat_map(|(_, paths)| strings(paths))
        .collect();
    for cache in [".cache/ms-playwright", "Library/Caches/ms-playwright"] {
        let cache = resolved(&host.home().join(cache));
        assert!(
            !granted
                .iter()
                .any(|path| cache.starts_with(path) || Path::new(path).starts_with(&cache)),
            "Playwright's cache folder holds more than browsers, so no grant reaches it: {granted:?}"
        );
    }
    assert!(
        !write
            .iter()
            .chain(&read)
            .any(|path| path.ends_with(".box-playwright")),
        "the profile, not the pack, grants the server's own folder: {read:?} {write:?}"
    );
}

/// **A missing browsers folder stops the run with how to fill it**, instead of Box Core's bare
/// refusal of the grant, and says when an empty folder is enough.
#[test]
fn a_playwright_run_without_its_browsers_folder_says_how_to_fill_it() {
    let (host, _trees, search) = host_with();
    std::fs::remove_dir(browsers(&host)).expect("the folder removed");
    let refusal = format!(
        "{:?}",
        host.launcher()
            .search_path(&search)
            .prepare("claude", &host.project(), None)
            .expect_err("a refusal")
    );
    for part in [
        ".box-playwright-browsers, which is not there",
        "install-browser chromium",
        "in place of 0.0.86",
        "an empty folder is enough",
    ] {
        assert!(refusal.contains(part), "{part}: {refusal}");
    }
}

/// **A `read` line in the profile, or a link, that reaches Playwright's cache folder stops the
/// run on Linux**, and on macOS the pack's `deny` of that folder goes into the run, where Box
/// Core then refuses the grant.
#[test]
fn the_playwright_server_is_kept_out_of_playwrights_cache_folder() {
    let cache = if cfg!(target_os = "linux") {
        ".cache/ms-playwright"
    } else {
        "Library/Caches/ms-playwright"
    };
    for link in [false, true] {
        let (host, _trees, search) = host_with();
        let cache = host.home().join(cache);
        let holder = if link { browsers(&host) } else { cache.clone() };
        if link {
            std::fs::remove_dir(browsers(&host)).expect("the folder removed");
            std::os::unix::fs::symlink(&cache, browsers(&host)).expect("a link");
        } else {
            let path = profiles_root(&host.home().join(".strands/box")).join("claude/profile.toml");
            let saved = std::fs::read_to_string(&path).expect("the profile");
            let read = format!(
                "{saved}\n[mcp.playwright.filesystem]\nread = [{:?}]\n",
                text(&cache)
            );
            std::fs::write(&path, read).expect("the profile with the read line");
        }
        if cfg!(target_os = "linux") {
            let refusal = format!(
                "{:?}",
                host.launcher()
                    .search_path(&search)
                    .prepare("claude", &host.project(), None)
                    .expect_err("a refusal")
            );
            let holds = format!("{} holds it", holder.display());
            for part in ["`mcp.playwright.filesystem.deny[0]`", holds.as_str()] {
                assert!(refusal.contains(part), "link {link}, {part}: {refusal}");
            }
        } else {
            let config = prepared(&host, &search);
            let deny = strings(&config["mcp"]["playwright"]["filesystem"]["deny"]);
            assert!(
                deny.contains(&text(&resolved(&cache))),
                "link {link}, the cache folder stays refused: {deny:?}"
            );
        }
    }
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
