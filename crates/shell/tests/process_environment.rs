//! A new Shell process starts with Box's own names, whatever the upstream Shell seeds.

mod support;

/// A new process holds `HOME`, `PATH`, `PWD`, and `USER`, and no name the upstream seed adds.
#[test]
fn a_new_process_holds_only_the_boxs_own_names() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let local = tokio::task::LocalSet::new();
    let out = runtime.block_on(local.run_until(async {
        let mut shell = support::builder().build().unwrap();
        shell.run("env").await
    }));

    assert_eq!(out.status, 0, "env runs: {}", out.stderr);
    let mut names: Vec<&str> = out
        .stdout
        .lines()
        .filter_map(|entry| entry.split_once('=').map(|(name, _)| name))
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["HOME", "PATH", "PWD", "USER"]);
}
