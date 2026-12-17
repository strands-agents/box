use crate::support::*;

#[test]
fn a_standalone_pnpm_reads_its_program_and_not_pnpm_home() {
    let host = FakeHost::new();
    let standalone = host.home().join("Library/pnpm");
    binary(&standalone.join("pnpm"));
    let generated = host
        .trial()
        .with("claude")
        .with("bedrock")
        .tools(["node", "pnpm"])
        .search_path(std::env::join_paths([&standalone, &host.brew().join("bin")]).expect("a PATH"))
        .generate()
        .expect("a configuration");
    let pnpm = tool(&generated, "pnpm");
    let read = strings(&pnpm["filesystem"]["read"]);
    assert!(
        !read
            .iter()
            .any(|entry| standalone.starts_with(entry) || Path::new(entry).starts_with(&standalone)),
        "no read reaches PNPM_HOME, its store, or a folder above it: {read:?}"
    );
    let read_file = strings(&pnpm["filesystem"]["read_file"]);
    assert!(
        read_file.contains(&text(&standalone.join("pnpm"))),
        "{read_file:?}"
    );
}

/// The `read` and `read_file` lists of the pnpm table for an npm-global pnpm whose program is
/// `bin/<program>`, with the project and the Homebrew prefix written as `project` and `brew`.
fn npm_global_pnpm_reads(program: &str) -> (Vec<String>, Vec<String>) {
    let host = FakeHost::new();
    let package = host.brew().join("lib/node_modules/pnpm");
    write(&package.join("package.json"), r#"{"name":"pnpm"}"#);
    write(
        &package.join(format!("bin/{program}")),
        "#!/usr/bin/env node\n",
    );
    executable(&package.join(format!("bin/{program}")));
    write(&package.join("dist/pnpm.cjs"), "");
    strands_box_cli_profile::fixtures::link(
        &format!("../lib/node_modules/pnpm/bin/{program}"),
        &host.brew().join("bin/pnpm"),
    );
    let generated = host
        .trial()
        .with("claude")
        .with("bedrock")
        .tools(["node", "pnpm"])
        .generate()
        .expect("a configuration");
    let pnpm = tool(&generated, "pnpm");
    let brew = host.brew().display().to_string();
    let project = generated.project().display().to_string();
    let list = |name: &str| -> Vec<String> {
        strings(&pnpm["filesystem"][name])
            .into_iter()
            .map(|entry| entry.replace(&project, "project").replace(&brew, "brew"))
            .collect()
    };
    (list("read"), list("read_file"))
}

#[test]
fn an_npm_global_pnpm_reads_its_program_its_dist_and_its_package_json() {
    let hosts = if cfg!(target_os = "macos") {
        "/private/etc/hosts"
    } else {
        "/etc/hosts"
    };
    // A package's .bin shim starts with #!/bin/sh. Box resolves the folder, so /bin is /usr/bin on
    // a merged-/usr Linux, and keeps the file name.
    let shell = std::fs::canonicalize("/bin")
        .expect("/bin")
        .join("sh")
        .display()
        .to_string();
    let package = "brew/lib/node_modules/pnpm";
    for program in ["pnpm.cjs", "pnpm.mjs"] {
        let (read, read_file) = npm_global_pnpm_reads(program);
        let pnpm: Vec<&String> = read
            .iter()
            .filter(|entry| entry.contains("node_modules/pnpm"))
            .collect();
        assert_eq!(pnpm, [&format!("{package}/dist")], "{program}: {read:?}");
        assert!(
            !read.iter().any(|entry| package.starts_with(entry.as_str())),
            "{program}: nothing above the package is read: {read:?}"
        );
        assert_eq!(
            read_file,
            [
                shell.clone(),
                format!("{package}/bin/{program}"),
                format!("{package}/package.json"),
                hosts.to_string(),
            ],
            "{program}"
        );
    }
}

/// pnpm, a `#!/usr/bin/env node` script, gets @box/node's `env` through `extend` and keeps its own
/// variables, `PATH`, and `TMPDIR`.
#[test]
fn pnpm_gets_the_variables_of_box_node_which_it_extends() {
    let host = FakeHost::new();
    let trees = Trees::new();
    let bin = trees.folder("launchers/bin");
    binary(&bin.join("node"));
    script_with(&bin.join("pnpm"), "#!/usr/bin/env node\n");
    let generated = trial(&host, &[&bin])
        .os("linux")
        .tools(["pnpm"])
        .generate()
        .expect("a configuration");
    let pnpm = tool(&generated, "pnpm");
    let env = pnpm["env"].as_table().expect("an env table");
    let mut keys: Vec<&str> = env.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "COREPACK_ENABLE_DOWNLOAD_PROMPT",
            "COREPACK_HOME",
            "PATH",
            "PNPM_CONFIG_CACHE_DIR",
            "PNPM_CONFIG_STATE_DIR",
            "PNPM_CONFIG_STORE_DIR",
            "PNPM_HOME",
            "TMPDIR",
            "XDG_RUNTIME_DIR",
            "npm_config_audit",
            "npm_config_cache",
            "npm_config_cache_dir",
            "npm_config_fund",
            "npm_config_script_shell",
            "npm_config_state_dir",
            "npm_config_store_dir",
            "npm_config_update_notifier",
        ],
        "{pnpm}"
    );
    assert_eq!(
        env["npm_config_cache"].as_str(),
        Some(format!("{}/.npm", text(&host.project())).as_str())
    );
    assert_eq!(env["npm_config_script_shell"].as_str(), Some("/bin/sh"));
    assert_eq!(env["npm_config_audit"].as_str(), Some("false"));
    assert_eq!(env["npm_config_fund"].as_str(), Some("false"));
    assert_ne!(env["TMPDIR"], tool(&generated, "node")["env"]["TMPDIR"]);
    assert!(
        strings(&pnpm["filesystem"]["read_file"]).contains(&text(
            &std::fs::canonicalize("/etc/hosts").expect("the hosts file")
        )),
        "{pnpm}"
    );
}
