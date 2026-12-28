use crate::support::*;

#[test]
fn a_rustup_proxy_gets_a_table_on_the_proxy_and_a_permit_scoped_to_cargo() {
    let host = FakeHost::new();
    let generated = host
        .trial()
        .with("claude")
        .with("bedrock")
        .generate()
        .expect("a configuration");
    let cargo = resolution(&generated, "cargo");
    let proxy = host.home().join(".cargo/bin/rustup");
    assert_eq!(cargo.identity, proxy);
    assert_eq!(cargo.pack, "@box/cargo");
    assert!(
        generated
            .box_toml()
            .contains(&format!("command = [\"{}\"]", proxy.display()))
    );
    assert!(generated.policy().contains(
        r#"context.input.program_path == "~/.cargo/bin/rustup" && context.input.program == "cargo" }"#
    ));
}

#[test]
fn a_hard_linked_rustup_proxy_runs_as_its_own_file() {
    let host = FakeHost::new();
    let cargo = host.home().join(".cargo/bin/cargo");
    std::fs::remove_file(&cargo).expect("remove the symlink");
    std::fs::hard_link(host.home().join(".cargo/bin/rustup"), &cargo).expect("a hard link");
    let generated = host
        .trial()
        .with("claude")
        .with("bedrock")
        .generate()
        .expect("a configuration");
    let found = resolution(&generated, "cargo");
    assert_eq!(found.identity, cargo);
    assert!(!found.read.contains(&host.home().join(".cargo")));
    assert!(generated.policy().contains(
        r#"context.input.program_path == "~/.cargo/bin/cargo" && context.input.program == "cargo" }"#
    ));
}

#[test]
fn the_gateway_lists_a_host_that_two_tools_upgrade_once_and_no_tool_table_lists_it() {
    let host = FakeHost::new();
    pack(
        &host,
        "registry",
        "include = [\"@box/npm\"]\n[tool.npm]\n\
         hosts = [\"registry.npmjs.org\", \"static.rust-lang.org\"]\n\
         upgrade_http = [\"static.rust-lang.org\"]",
    );
    let generated = host
        .trial()
        .with("claude")
        .with("bedrock")
        .with("registry")
        .os("linux")
        .tools(["cargo", "npm"])
        .generate()
        .expect("a configuration");
    let config = box_toml(&generated);
    assert_eq!(
        strings(&config["gateway"]["upgrade_http"]),
        ["static.rust-lang.org"]
    );
    for name in ["cargo", "npm"] {
        assert!(
            tool(&generated, name).get("upgrade_http").is_none(),
            "{name}"
        );
    }
}

#[test]
fn cargo_finds_the_compiler_and_sdk_of_the_selected_developer_folder() {
    for (layout, toolchain, sdk) in [
        (
            "Xcode.app/Contents/Developer",
            "Toolchains/XcodeDefault.xctoolchain/usr/bin",
            "Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk",
        ),
        ("CommandLineTools", "usr/bin", "SDKs/MacOSX.sdk"),
    ] {
        let host = FakeHost::new();
        let trees = Trees::new();
        let developer = trees.folder(layout);
        binary(&developer.join(toolchain).join("cc"));
        binary(&developer.join("usr/bin/cc"));
        std::fs::create_dir_all(developer.join(sdk)).expect("an SDK");
        std::fs::create_dir_all(developer.join("SDKs/MacOSX.sdk")).expect("an SDK");
        let generated = macos_cargo(&host, &developer);
        for (name, value) in [("macos.toolchain", toolchain), ("macos.sdk_root", sdk)] {
            assert!(
                generated
                    .inputs()
                    .iter()
                    .any(|(read, found, source)| read == name
                        && found == &text(&developer.join(value))
                        && source == "macos.developer_dir"),
                "{name}: {:?}",
                generated.inputs()
            );
        }
    }
}

#[test]
fn a_developer_folder_with_no_compiler_skips_cargo_with_the_reason() {
    let host = FakeHost::new();
    let trees = Trees::new();
    let developer = trees.folder("Empty/Developer");
    std::fs::create_dir_all(developer.join("SDKs/MacOSX.sdk")).expect("an SDK");
    let generated = macos_cargo(&host, &developer);
    assert!(
        generated
            .skipped()
            .iter()
            .any(|(name, why)| name.starts_with("cargo") && why.contains("macos.toolchain")),
        "{:?}",
        generated.skipped()
    );
}

#[test]
fn a_dnf_cargo_does_not_read_the_folder_that_holds_it() {
    let host = FakeHost::new();
    let trees = Trees::new();
    binary(&trees.path("usr/bin/cargo"));
    let generated = trial(&host, &[&trees.path("usr/bin")])
        .os("linux")
        .variable("CARGO_HOME", text(&host.home().join("absent")))
        .tools(["cargo"])
        .generate()
        .expect("a configuration");
    let read = strings(&tool(&generated, "cargo")["filesystem"]["read"]);
    let bin = trees.path("usr/bin");
    assert!(!read.is_empty(), "cargo reads its own files");
    assert!(
        read.iter().all(|entry| !bin.starts_with(entry)),
        "no read reaches the folder that holds cargo, or a folder above it: {read:?}"
    );
}

#[test]
fn cargos_own_folder_is_in_the_tools_storage_outside_the_project() {
    let host = FakeHost::new();
    let generated = host
        .trial()
        .with("claude")
        .with("bedrock")
        .tools(["cargo"])
        .generate()
        .expect("a configuration");
    let write = strings(&tool(&generated, "cargo")["filesystem"]["write"]);
    let home = write
        .iter()
        .find(|path| path.ends_with("/tool/cargo/cargo"))
        .expect("cargo's own folder");
    assert_in_tool_storage(&generated, &host, home, "/tool/cargo/cargo");
}
