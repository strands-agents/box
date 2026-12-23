use crate::support::*;

#[test]
fn a_standalone_pnpm_does_not_read_pnpm_home() {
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
fn an_npm_global_pnpm_reads_inside_its_package_and_only_the_program_that_exists() {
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
        let programs: Vec<&String> = read_file
            .iter()
            .filter(|entry| entry.starts_with(&format!("{package}/bin/")))
            .collect();
        assert_eq!(
            programs,
            [&format!("{package}/bin/{program}")],
            "{program}: {read_file:?}"
        );
    }
}
