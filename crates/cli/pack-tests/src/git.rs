use crate::support::*;

#[test]
fn homebrew_git_reads_the_cellar_and_opt_links_of_its_prefix() {
    let host = FakeHost::new();
    let trees = Trees::new();
    let brew = trees.homebrew();
    let generated = trial(&host, &[&brew.join("bin")])
        .os("macos")
        .variable("HOMEBREW_PREFIX", text(&brew))
        .tools(["git"])
        .generate()
        .expect("a configuration");
    let git = tool(&generated, "git");
    let scratch = text(&run_folder(&generated).join("tool-tmp/git"));
    let mut read = strings(&git["filesystem"]["read"]);
    // Every Mac has it, and only some Linux machines that run this test do.
    read.retain(|path| path != "/usr/share/i18n");
    assert_eq!(
        read,
        [
            text(&host.project()),
            text(&generated.storage().join("tool/git/gitconfig")),
            text(&host.developer()),
            text(&brew.join("Cellar")),
            text(&brew.join("opt")),
            scratch,
        ],
        "{git}"
    );
}

#[test]
fn homebrew_git_with_homebrew_prefix_unset_reads_its_keg_and_not_its_whole_prefix() {
    let host = FakeHost::new();
    let trees = Trees::new();
    let brew = trees.homebrew();
    let generated = trial(&host, &[&brew.join("bin")])
        .os("macos")
        .tools(["git"])
        .generate()
        .expect("a configuration");
    let git = tool(&generated, "git");
    let read = strings(&git["filesystem"]["read"]);
    assert!(
        read.contains(&text(&brew.join("Cellar/git/2.56.0_1/libexec/git-core"))),
        "{git}"
    );
    for folder in ["Cellar", "opt"] {
        assert!(!read.contains(&text(&brew.join(folder))), "{git}");
    }
}

#[test]
fn an_apple_stub_git_runs_the_git_of_the_folder_xcode_select_reports() {
    let host = FakeHost::new();
    let trees = Trees::new();
    let (bin, developer) = trees.apple();
    let generated = trial(&host, &[&bin])
        .os("macos")
        .apple_stubs(&bin)
        .command_output(&["/usr/bin/xcode-select", "-p"], &text(&developer))
        .tools(["git"])
        .generate()
        .expect("a configuration");
    let git = tool(&generated, "git");
    assert_eq!(
        strings(&git["command"]),
        [text(&developer.join("usr/bin/git"))]
    );
    assert!(
        generated.policy().contains(&format!(
            "program_path == {:?}",
            text(&developer.join("usr/bin/git"))
        )),
        "{}",
        generated.policy()
    );
    assert!(git["env"].get("DEVELOPER_DIR").is_none(), "{git}");
    assert!(
        strings(&git["filesystem"]["read"]).contains(&text(&developer)),
        "{git}"
    );
    assert!(
        generated.inputs().contains(&(
            "macos.developer_dir".to_string(),
            text(&developer),
            "xcode-select -p".to_string()
        )),
        "{:?}",
        generated.inputs()
    );
    assert!(
        generated.dropped().contains(&(
            "git".to_string(),
            text(&developer.join("usr/libexec/git-core"))
        )),
        "{:?}",
        generated.dropped()
    );
}

#[test]
fn git_runs_as_path_finds_it_outside_the_stub_folder_or_off_macos() {
    let host = FakeHost::new();
    let trees = Trees::new();
    let (bin, developer) = trees.apple();
    for (os, stubs) in [("macos", trees.path("elsewhere")), ("linux", bin.clone())] {
        let generated = trial(&host, &[&bin])
            .os(os)
            .apple_stubs(&stubs)
            .command_output(&["/usr/bin/xcode-select", "-p"], &text(&developer))
            .tools(["git"])
            .generate()
            .expect("a configuration");
        assert_eq!(
            strings(&tool(&generated, "git")["command"]),
            [text(&bin.join("git"))],
            "{os}"
        );
    }
}

#[test]
fn a_developer_folder_without_git_skips_git_with_the_reason() {
    let host = FakeHost::new();
    let trees = Trees::new();
    let (bin, _) = trees.apple();
    let developer = trees.folder("Xcode.app/Contents/Developer");
    let generated = trial(&host, &[&bin])
        .os("macos")
        .apple_stubs(&bin)
        .command_output(&["/usr/bin/xcode-select", "-p"], &text(&developer))
        .tools(["git"])
        .generate()
        .expect("a configuration without git");
    assert!(
        generated.skipped().contains(&(
            "git (@box/git)".to_string(),
            format!(
                "the developer folder {} holds no usr/bin/git",
                text(&developer)
            )
        )),
        "{:?}",
        generated.skipped()
    );
}

#[test]
fn a_developer_folder_git_in_the_box_home_skips_git() {
    let host = FakeHost::new();
    let trees = Trees::new();
    let (bin, _) = trees.apple();
    let developer = host.home().join(".strands/box/Developer");
    binary(&developer.join("usr/bin/git"));
    let generated = trial(&host, &[&bin])
        .os("macos")
        .apple_stubs(&bin)
        .command_output(&["/usr/bin/xcode-select", "-p"], &text(&developer))
        .tools(["git"])
        .generate()
        .expect("a configuration without git");
    assert!(
        generated
            .skipped()
            .iter()
            .any(|(name, why)| name == "git (@box/git)" && why.contains("lies in")),
        "{:?}",
        generated.skipped()
    );
}

#[test]
fn without_the_command_line_tools_the_apple_stub_git_is_skipped() {
    let host = FakeHost::new();
    let trees = Trees::new();
    let (bin, _) = trees.apple();
    let generated = trial(&host, &[&bin])
        .os("macos")
        .apple_stubs(&bin)
        .command_output(&["/usr/bin/xcode-select", "-p"], "")
        .tools(["git"])
        .generate()
        .expect("a configuration without git");
    assert!(
        generated
            .skipped()
            .iter()
            .any(|(name, why)| name == "git (@box/git)" && why.contains("xcode-select")),
        "{:?}",
        generated.skipped()
    );
}
