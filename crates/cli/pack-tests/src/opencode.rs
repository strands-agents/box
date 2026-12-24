use crate::support::*;

/// **An OpenCode box reads an organization's managed settings folder as on the host**: the folder,
/// each settings file that a link deploys from elsewhere, and on macOS plutil, which OpenCode runs
/// to read the managed preferences.
#[test]
fn an_opencode_box_reads_an_organizations_managed_settings_folder() {
    let host = opencode_host();
    let fake = host.home().join("org-managed");
    let managed = fake.join("opencode");
    std::fs::create_dir_all(&managed).expect("a managed folder");
    std::fs::write(managed.join("opencode.json"), "{}").expect("a regular file");
    let deployed = fake.join("deployed.jsonc");
    std::fs::write(&deployed, "{}").expect("a file outside the folder");
    std::os::unix::fs::symlink(&deployed, managed.join("opencode.jsonc"))
        .expect("a link out of the folder");
    // The operator's own `opencode` pack takes the place of the shipped one, so this host's copy
    // can name the fake folder. Its files stay outside the box home, where box copies none from.
    let copied = host.home().join(".strands/box/packs/opencode");
    copy_tree(&resources().join("packs/opencode"), &copied);
    let files = host.home().join("opencode-pack");
    copy_tree(&resources().join("packs/opencode"), &files);
    let pack = copied.join("pack.toml");
    let folder = managed.display().to_string();
    let text = std::fs::read_to_string(&pack)
        .expect("the opencode pack")
        .replace("/Library/Application Support/opencode", &folder)
        .replace("/etc/opencode", &folder)
        .replace("${{ pack }}", &files.display().to_string())
        .replace("name = \"@box/opencode\"", "name = \"opencode\"");
    std::fs::write(&pack, text).expect("the changed pack");

    let generated = host
        .trial()
        .with("opencode")
        .generate()
        .expect("a configuration with the managed folder");
    let file = box_toml(&generated);
    let filesystem = &file["agent"]["filesystem"];
    let real = resolved(&managed).display().to_string();
    assert!(
        strings(&filesystem["read"]).contains(&real),
        "{}",
        generated.box_toml()
    );
    let managed_files: Vec<String> = strings(&filesystem["read_file"])
        .into_iter()
        .filter(|entry| entry.starts_with(&real))
        .collect();
    assert_eq!(
        managed_files,
        [format!("{real}/opencode.jsonc")],
        "{}",
        generated.box_toml()
    );
    if cfg!(target_os = "macos") {
        assert!(
            strings(&filesystem["exec"]).contains(&"/usr/bin/plutil".to_string()),
            "{}",
            generated.box_toml()
        );
    }
}

/// A host with OpenCode installed by Homebrew and the rg that `@box/rg` finds.
fn opencode_host() -> FakeHost {
    let host = FakeHost::new();
    binary(&host.brew().join("bin/opencode"));
    binary(&host.home().join(".cargo/bin/rg"));
    host
}
