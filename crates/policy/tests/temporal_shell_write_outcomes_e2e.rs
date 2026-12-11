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

/// A write closed earlier on the same command line counts before the next write is decided.
#[test]
fn a_write_counts_before_the_next_command_on_the_same_line_is_decided() {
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
        kernel.record_closed_writes().await;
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

/// A read-write open of a host file that writes nothing still empties the file, so it counts.
#[test]
fn a_read_write_open_that_empties_a_host_file_counts() {
    let project = project();
    let (mut shell, _policy, _backend) = governed(project.path(), &write_budget(1));
    run(async {
        assert_allowed(&shell.run(": <> /work/source").await, "the read-write open");
        assert_eq!(
            std::fs::read_to_string(project.path().join("source")).expect("source"),
            ""
        );
        assert_budget_refused(&shell.run("printf w > /work/d.txt").await, "the next write");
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
        kernel.record_closed_writes().await;
        assert_budget_refused(&shell.run("printf w > /tmp/d.txt").await, "the next write");
    });
}
