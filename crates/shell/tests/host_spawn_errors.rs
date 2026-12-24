//! A spawner's error names the program by the word the command used.

#![cfg(unix)]

mod support;

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::Arc;

use box_shell::HostSpawner;

/// Run `probe`, a link to `versions/probe`, by its declared name, by a relative path, and by its
/// absolute path, under a spawner that fails with `error` of the resolved path.
fn assert_named_as_called(error: fn(&str) -> String) {
    let folder = tempfile::tempdir().expect("host folder");
    let root = folder.path().canonicalize().expect("canonical");
    std::fs::create_dir(root.join("versions")).expect("an install directory");
    let resolved = root.join("versions/probe");
    std::fs::write(&resolved, "#!/bin/sh\n").expect("a program");
    std::fs::set_permissions(&resolved, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let link = root.join("probe");
    std::os::unix::fs::symlink(&resolved, &link).expect("a link");
    let spawner: HostSpawner = Arc::new(move |spawn| {
        let text = error(spawn.program.to_str().expect("UTF-8"));
        Box::pin(async { Err(std::io::Error::other(text)) })
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    tokio::task::LocalSet::new().block_on(&runtime, async {
        let mut shell = support::builder()
            .host_spawner(spawner)
            .programs(Arc::new(BTreeMap::from([(
                "probe".to_string(),
                link.clone(),
            )])))
            .build()
            .expect("shell builds");
        shell.proc.cwd = root.clone();
        for word in ["probe", "./probe", utf8(&link)] {
            let out = shell.run(word).await;

            assert_eq!(out.status, 126, "{}", out.stderr);
            assert_eq!(
                out.stderr,
                format!("strands-shell: {word}: {}\n", error(word))
            );
        }
    });
}

fn utf8(path: &Path) -> &str {
    path.to_str().expect("UTF-8")
}

#[test]
fn a_program_no_tool_runs_is_named_as_called() {
    assert_named_as_called(|program| {
        format!("no tool runs {program}: no `[tool.<name>] command` matches this program")
    });
}

#[test]
fn a_tool_changed_during_the_run_is_named_as_called() {
    assert_named_as_called(|program| {
        format!(
            "invalid `[tool.probe]` table: configured command {program} changed after this run \
             loaded it"
        )
    });
}

/// The interpreter's path stays, because it is the path to grant.
#[test]
fn a_script_without_its_interpreter_grant_is_named_as_called() {
    assert_named_as_called(|program| {
        format!(
            "invalid `[tool.probe]` table: {program} names the interpreter /bin/sh, which no \
             `read` entry of [tool.probe] authorizes; add /usr/bin/dash to `read_file`"
        )
    });
}
