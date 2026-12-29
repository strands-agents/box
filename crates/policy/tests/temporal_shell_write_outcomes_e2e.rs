//! The outcome a Shell content write records when its descriptor closes, and the write budget
//! from `docs/user/policy.md` that counts it.

#![cfg(feature = "shell-adapter")]

mod support;

use std::path::Path;
use std::sync::Arc;

use box_shell::{Filesystem, ShellKernel};
use policy::PolicyEngine;
use strands_shell::os::{Kernel as _, OpenFlags};
use strands_shell::{Output, Shell};

use support::shell::{adapter, policy, run, shell_on};

/// The Shell's own filesystem with a file size cap of `max_file_size` bytes, serving `project` at
/// `/work`.
fn backend_capped(project: &Path, max_file_size: usize) -> Arc<Filesystem> {
    let mut vfs = strands_shell::vfs_config::build_vfs(&Default::default()).expect("standard vfs");
    vfs.max_file_size = max_file_size;
    vfs.max_inodes = 10_000;
    let source = project.display().to_string();
    Arc::new(Filesystem::serving(vfs, &[(&source, "/work")]).expect("a filesystem"))
}

fn backend(project: &Path) -> Arc<Filesystem> {
    backend_capped(project, 10 * 1024 * 1024)
}

/// A project directory holding one regular file, `source`.
fn project() -> tempfile::TempDir {
    let project = tempfile::tempdir().expect("a project directory");
    std::fs::write(project.path().join("source"), "payload").expect("the project file");
    project
}

/// The budget from `docs/user/policy.md`, refusing a content write once `threshold` completed.
fn write_budget(threshold: u32) -> String {
    format!(
        r#"
permit(principal == Box::Agent::"self", action == Box::Action::"shell:exec", resource);
permit(principal == Box::Agent::"self", action == Box::Action::"fs:read", resource);
permit(principal == Box::Agent::"self", action == Box::Action::"fs:write", resource);
@id("write_budget")
@description("At most {threshold} content writes completed in one hour.")
forbid (principal, action == Box::Action::"fs:write", resource)
when {{ context.input.operation == Box::FsWriteOperation::"write_content" }}
when temporal {{
  exists (total: Long). (
    (count for (t: Timepoint). where (
      formerly within 1h (
        Box::Action::"fs:write"::response{{ input.path: _, input.operation: Box::FsWriteOperation::"write_content", output.result: Box::FsResponseResult::"completed" }} && tp(t)
      )
    )) == total && total >= {threshold}
  )
}};
"#
    )
}

fn rendered(out: &Output) -> String {
    format!(
        "status={} stdout={:?} stderr={:?}",
        out.status, out.stdout, out.stderr
    )
}

fn assert_allowed(out: &Output, what: &str) {
    assert_eq!(out.status, 0, "{what} must be allowed: {}", rendered(out));
}

fn assert_budget_refused(out: &Output, what: &str) {
    assert_ne!(out.status, 0, "{what} must be refused: {}", rendered(out));
    assert!(
        out.stderr.contains("[policy: write_budget]"),
        "{what} must be refused by the budget: {}",
        rendered(out)
    );
}

fn governed(project: &Path, source: &str) -> (Shell, Arc<PolicyEngine>, Arc<Filesystem>) {
    let policy = policy(source);
    let backend = backend(project);
    let shell = shell_on(&backend, adapter(Arc::clone(&policy), None));
    (shell, policy, backend)
}

/// With a budget of one, each Shell content write, a redirect in the Shell's own `/tmp` or in a
/// host folder, `tee`, or `cp`, counts, so the next write is refused.
#[test]
fn a_redirect_tee_or_cp_counts_toward_a_budget_of_one() {
    for write in [
        "printf x > /tmp/a.txt",
        "printf x > /work/a.txt",
        "printf z | tee /tmp/c.txt",
        "printf z | tee /work/c.txt",
        "cp /work/source /work/copy",
    ] {
        let project = project();
        let (mut shell, _policy, _backend) = governed(project.path(), &write_budget(1));
        run(async {
            assert_allowed(&shell.run(write).await, write);
            let next = shell.run("printf w > /work/d.txt").await;
            assert_budget_refused(&next, &format!("the write after `{write}`"));
            assert!(!project.path().join("d.txt").exists());
        });
    }
}

/// A budget of one refuses the second write on one command line.
///
/// `write_outcome_order.rs` pins the wait that orders the two with a slow recorder.
#[test]
fn a_budget_of_one_refuses_the_second_write_on_one_line() {
    let project = project();
    let (mut shell, _policy, _backend) = governed(project.path(), &write_budget(1));
    run(async {
        let out = shell
            .run("printf x > /work/a.txt; printf w > /work/d.txt")
            .await;
        assert_budget_refused(&out, "the second write on one line");
        assert_eq!(
            std::fs::read_to_string(project.path().join("a.txt")).expect("a.txt"),
            "x"
        );
        assert!(!project.path().join("d.txt").exists());
    });
}

/// One command that writes files in turn is held to the budget: its second file's open is
/// decided after its first file's `completed` lands.
#[test]
fn a_budget_of_one_refuses_the_second_file_of_one_sed() {
    let project = project();
    for name in ["a.txt", "b.txt"] {
        std::fs::write(project.path().join(name), "keep\n").expect("a project file");
    }
    let (mut shell, _policy, _backend) = governed(project.path(), &write_budget(1));
    run(async {
        let out = shell.run("sed -i d /work/a.txt /work/b.txt").await;
        assert_budget_refused(&out, "the second file of one sed");
        assert_eq!(
            std::fs::read_to_string(project.path().join("a.txt")).expect("a.txt"),
            ""
        );
        assert_eq!(
            std::fs::read_to_string(project.path().join("b.txt")).expect("b.txt"),
            "keep\n"
        );
    });
}

/// The budget from the policy-authoring skill, refusing every `fs:write` once `threshold`
/// content writes completed.
fn any_write_budget(threshold: u32) -> String {
    write_budget(threshold).replace(
        "when { context.input.operation == Box::FsWriteOperation::\"write_content\" }\n",
        "",
    )
}

/// A directory that one command creates after it wrote a file is held to the budget.
#[test]
fn a_budget_of_one_refuses_a_directory_one_cp_makes_after_a_file() {
    let project = project();
    std::fs::create_dir(project.path().join("sub")).expect("a source directory");
    std::fs::create_dir(project.path().join("dst")).expect("a destination directory");
    let (mut shell, _policy, _backend) = governed(project.path(), &any_write_budget(1));
    run(async {
        let out = shell.run("cp -r /work/source /work/sub /work/dst").await;
        assert_budget_refused(&out, "the directory after the file");
        assert!(project.path().join("dst/source").exists());
        assert!(!project.path().join("dst/sub").exists());
    });
}

/// A write of many chunks through one descriptor counts once: with a budget of two, one more
/// write is allowed after it, and the one after that is refused.
#[test]
fn a_write_of_many_chunks_counts_once() {
    let project = project();
    let (mut shell, _policy, _backend) = governed(project.path(), &write_budget(2));
    run(async {
        let big = shell
            .run("for i in 1 2 3 4 5 6 7 8 9 10; do echo line $i; done > /work/big.txt")
            .await;
        assert_allowed(&big, "the many-chunk write");
        assert_eq!(
            std::fs::read_to_string(project.path().join("big.txt"))
                .expect("big.txt")
                .lines()
                .count(),
            10
        );
        assert_allowed(
            &shell.run("printf y > /work/b.txt").await,
            "the second write",
        );
        assert_budget_refused(
            &shell.run("printf w > /work/d.txt").await,
            "the third write",
        );
    });
}

/// A descriptor still open when its Shell is dropped records once, as completed: with a budget of
/// two, one more write is allowed and the next is refused.
#[test]
fn a_descriptor_dropped_without_close_records_once() {
    let project = project();
    let policy = policy(&write_budget(2));
    let backend = backend(project.path());
    let kernel = Arc::new(ShellKernel::over(
        Arc::clone(&backend),
        adapter(Arc::clone(&policy), None),
    ));
    let mut shell = Shell::with_kernel(Arc::clone(&kernel) as Arc<dyn strands_shell::os::Kernel>);
    run(async {
        let opener = Arc::clone(shell.kernel());
        opener
            .open(&mut shell.proc, "/work/held.txt", OpenFlags::write())
            .await
            .expect("the held write opens");
        drop(shell);
        // The dropped Shell closes the descriptor; its drain then ends and records.
        kernel.settle().await;
        assert!(project.path().join("held.txt").is_file());
        let mut shell = shell_on(&backend, adapter(policy, None));
        assert_allowed(&shell.run("printf y > /work/b.txt").await, "the next write");
        assert_budget_refused(
            &shell.run("printf w > /work/d.txt").await,
            "the write after",
        );
    });
}

/// A write that fails partway records `indeterminate`, not `completed`, so the budget does not
/// count it, and a rule on `indeterminate` does.
#[test]
fn a_write_that_fails_partway_records_indeterminate_not_completed() {
    let source = format!(
        r#"{}
@id("after_indeterminate")
forbid (principal, action == Box::Action::"fs:write", resource)
when {{ context.input.path == "/tmp/probe" }}
when temporal {{
  formerly within 1h (
    Box::Action::"fs:write"::response{{ input.path: _, input.operation: Box::FsWriteOperation::"write_content", output.result: Box::FsResponseResult::"indeterminate" }}
  )
}};
"#,
        write_budget(1)
    );
    let project = project();
    let policy = policy(&source);
    let backend = backend_capped(project.path(), 4);
    let mut shell = shell_on(&backend, adapter(policy, None));
    run(async {
        let over = shell.run("printf 123456789 > /tmp/over.txt").await;
        assert_ne!(
            over.status,
            0,
            "the write over the cap fails: {}",
            rendered(&over)
        );
        assert!(
            !over.stderr.contains("policy denied"),
            "the write is admitted and fails afterwards: {}",
            rendered(&over)
        );
        let probe = shell.run("printf p > /tmp/probe").await;
        assert_ne!(probe.status, 0, "{}", rendered(&probe));
        assert!(
            probe.stderr.contains("[policy: after_indeterminate]"),
            "the failed write records indeterminate: {}",
            rendered(&probe)
        );
        assert_allowed(
            &shell.run("printf w > /tmp/d.txt").await,
            "a write after the failed one, which the budget did not count",
        );
    });
}

/// A write-only open in the Shell's own filesystem empties the file even without truncation, so
/// closing it with nothing written still counts.
#[test]
fn a_write_only_open_that_empties_a_shell_file_counts() {
    let project = project();
    let policy = policy(&write_budget(2));
    let backend = backend(project.path());
    let kernel = Arc::new(ShellKernel::over(
        Arc::clone(&backend),
        adapter(Arc::clone(&policy), None),
    ));
    let mut shell = Shell::with_kernel(Arc::clone(&kernel) as Arc<dyn strands_shell::os::Kernel>);
    run(async {
        assert_allowed(&shell.run("printf x > /tmp/e.txt").await, "the first write");
        let flags = OpenFlags {
            truncate: false,
            ..OpenFlags::write()
        };
        let fd = kernel
            .open(&mut shell.proc, "/tmp/e.txt", flags)
            .await
            .expect("the write-only open");
        shell.proc.close(fd);
        kernel.settle().await;
        assert_budget_refused(&shell.run("printf w > /tmp/d.txt").await, "the next write");
    });
}

/// A read-write open (`<>`) of a host file leaves its content, so closing it with nothing written
/// doesn't count, and one that writes does.
#[test]
fn a_read_write_open_of_a_host_file_counts_only_when_it_writes() {
    let project = project();
    let (mut shell, _policy, _backend) = governed(project.path(), &write_budget(1));
    let source = || std::fs::read_to_string(project.path().join("source")).expect("source");
    run(async {
        let empty = "true 1<> /work/source";
        assert_allowed(&shell.run(empty).await, empty);
        assert_eq!(source(), "payload");
        let write = "printf w 1<> /work/source";
        assert_allowed(&shell.run(write).await, write);
        assert_eq!(source(), "wayload");
        let next = shell.run("printf w > /work/d.txt").await;
        assert_budget_refused(&next, "the write after the second open");
    });
}

/// A rule that forbids commands after a write to a path fires as soon as the write opens, so a
/// command grouped inside the write's own redirect is refused before the write closes.
#[test]
fn a_rule_after_a_write_fires_while_the_write_is_still_open() {
    let project = project();
    let source = r#"
permit(principal == Box::Agent::"self", action == Box::Action::"shell:exec", resource);
permit(principal == Box::Agent::"self", action == Box::Action::"fs:read", resource);
permit(principal == Box::Agent::"self", action == Box::Action::"fs:write", resource);
@id("after_hook")
forbid (principal, action == Box::Action::"shell:exec", resource)
when temporal { formerly within 1h ( Box::Action::"fs:write"::response{ input.path: "/work/hook" } ) };
"#;
    let (mut shell, _policy, _backend) = governed(project.path(), source);
    run(async {
        let out = shell
            .run("{ printf evil; cat /work/source; } > /work/hook")
            .await;
        assert_ne!(
            out.status,
            0,
            "the grouped commands must be refused: {}",
            rendered(&out)
        );
        assert!(
            out.stderr.contains("[policy: after_hook]"),
            "the rule must refuse them: {}",
            rendered(&out)
        );
        assert_eq!(
            std::fs::read_to_string(project.path().join("hook")).expect("hook"),
            "",
            "no refused command may write into the hook"
        );
    });
}

/// A write that changes no content, a `touch` that creates a file, records `descriptor_issued`
/// once, at open, and nothing more when it closes.
#[test]
fn a_write_that_changes_no_content_records_its_descriptor_once() {
    let project = project();
    let source = r#"
permit(principal == Box::Agent::"self", action == Box::Action::"shell:exec", resource);
permit(principal == Box::Agent::"self", action == Box::Action::"fs:read", resource);
permit(principal == Box::Agent::"self", action == Box::Action::"fs:write", resource);
@id("second_descriptor")
forbid (principal, action == Box::Action::"fs:write", resource)
when temporal {
  exists (total: Long). (
    (count for (t: Timepoint). where (
      formerly within 1h (
        Box::Action::"fs:write"::response{ input.path: "/work/touched", output.result: Box::FsResponseResult::"descriptor_issued" } && tp(t)
      )
    )) == total && total >= 2
  )
};
"#;
    let (mut shell, _policy, _backend) = governed(project.path(), source);
    run(async {
        assert_allowed(&shell.run("touch /work/touched").await, "the touch");
        assert_allowed(
            &shell.run("printf x > /work/after.txt").await,
            "a write after one descriptor",
        );
    });
}

/// Over a loop of 25 writes in one command, a budget of 20 refuses exactly the last 5.
#[test]
fn a_loop_of_writes_spends_the_budget_exactly() {
    let project = project();
    let (mut shell, _policy, _backend) = governed(project.path(), &write_budget(20));
    let names: Vec<String> = (0..25).map(|index| format!("w{index:02}")).collect();
    run(async {
        let out = shell
            .run(&format!(
                "mkdir /work/loop; for name in {}; do printf x > /work/loop/$name; done",
                names.join(" ")
            ))
            .await;
        assert_eq!(
            out.stderr.matches("[policy: write_budget]").count(),
            5,
            "{}",
            rendered(&out)
        );
    });
    let mut written: Vec<String> = std::fs::read_dir(project.path().join("loop"))
        .expect("the loop folder")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    written.sort();
    assert_eq!(written, names[..20]);
}

const PERMIT_ALL: &str = r#"
permit(principal == Box::Agent::"self", action == Box::Action::"shell:exec", resource);
permit(principal == Box::Agent::"self", action == Box::Action::"fs:read", resource);
permit(principal == Box::Agent::"self", action == Box::Action::"fs:write", resource);
"#;

/// Each file a set of concurrent jobs creates lands, and none is refused as a moved path.
fn concurrent_jobs_all_land(command: &str, expected: &[String]) {
    let project = project();
    let mut shell = shell_on(&backend(project.path()), adapter(policy(PERMIT_ALL), None));
    let out = run(async { shell.run(command).await });
    let missing: Vec<&String> = expected
        .iter()
        .filter(|name| !project.path().join(name).exists())
        .collect();
    assert!(
        out.status == 0 && out.stderr.is_empty() && missing.is_empty(),
        "`{command}`: status={} missing={missing:?} stderr={:?}",
        out.status,
        out.stderr
    );
}

/// Background jobs that each create a file all land while another job's write is recorded.
#[test]
fn concurrent_background_touches_all_land() {
    let expected: Vec<String> = (1..=4).map(|i| format!("p{i}")).collect();
    concurrent_jobs_all_land(
        "for i in 1 2 3 4; do touch /work/p$i & done; wait",
        &expected,
    );
}

/// Concurrent jobs of group redirects that each create a file all land.
#[test]
fn concurrent_group_redirects_all_land() {
    let mut command = String::new();
    let mut expected = Vec::new();
    for job in 1..=8 {
        command.push_str("{ ");
        for k in 1..=4 {
            command.push_str(&format!("{{ echo {k}; }} > /work/g{job}.{k}; "));
            expected.push(format!("g{job}.{k}"));
        }
        command.push_str("} & ");
    }
    command.push_str("wait");
    concurrent_jobs_all_land(&command, &expected);
}
