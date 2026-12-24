//! Checking a path takes time in proportion to its length.

mod support;

use std::io::ErrorKind;
use std::sync::Arc;
use std::time::{Duration, Instant};

use box_shell::{Filesystem, ShellKernel};
use strands_shell::os::Kernel as _;
use strands_shell::vfs::{LASH_GID, LASH_UID};

/// How many times longer the long path is than the short one.
const GROWTH: usize = 16;

/// Sixteen times the parts should take about sixteen times as long, and a quadratic walk about
/// 256 times. Timing both lengths in one run lets the bound follow the speed of the machine.
fn assert_grows_linearly(
    kernel: &ShellKernel,
    root: &str,
    short_parts: usize,
    error: Option<ErrorKind>,
) {
    let proc = kernel.new_process();
    let time_to_check = |parts: usize| {
        let path = format!("{root}{}", "/a".repeat(parts));
        let start = Instant::now();
        let checked = support::run(kernel.try_stat(&proc, &path));
        let elapsed = start.elapsed();
        assert_eq!(checked.err().map(|error| error.kind()), error);
        elapsed
    };
    let short = time_to_check(short_parts);
    assert!(
        short < Duration::from_secs(5),
        "{short_parts} parts under {root:?} took {short:?}"
    );
    let long_parts = GROWTH * short_parts;
    let long = time_to_check(long_parts);
    let bound = short * 32 + Duration::from_millis(500);
    assert!(
        long < bound,
        "{long_parts} parts under {root:?} took {long:?}, {short_parts} took {short:?}"
    );
}

fn assert_missing_grows_linearly(root: &str) {
    let folder = tempfile::tempdir().expect("a host folder");
    let (_shell, kernel) = support::builder()
        .bind_direct(folder.path().to_str().expect("UTF-8"), "/workspace")
        .build_with_kernel()
        .expect("shell builds");
    assert_grows_linearly(&kernel, root, 8_000, Some(ErrorKind::NotFound));
}

#[test]
fn a_missing_path_below_a_mount_is_checked_in_linear_time() {
    assert_missing_grows_linearly("/workspace");
}

#[test]
fn a_missing_path_in_memory_is_checked_in_linear_time() {
    assert_missing_grows_linearly("");
}

#[test]
fn an_existing_path_in_memory_is_checked_in_linear_time() {
    const SHORT: usize = 500;
    let mut vfs = strands_shell::vfs_config::build_vfs(&Default::default()).expect("vfs");
    vfs.mkdir("/a", 0o755, LASH_UID, LASH_GID)
        .expect("a folder");
    // Each new folder goes on top of the tree, so no step walks the depth built so far.
    for _ in 1..GROWTH * SHORT {
        vfs.mkdir("/top", 0o755, LASH_UID, LASH_GID)
            .expect("a folder");
        vfs.rename("/a", "/top/a").expect("the tree moves down");
        vfs.rename("/top", "/a")
            .expect("the new top takes its name");
    }
    let filesystem = Arc::new(Filesystem::serving(vfs, &[]).expect("a filesystem"));
    let kernel = ShellKernel::over(filesystem, Arc::new(support::PermitAll));
    assert_grows_linearly(&kernel, "", SHORT, None);
}
