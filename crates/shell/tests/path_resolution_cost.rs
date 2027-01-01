//! Checking a path takes memory and CPU time in proportion to its length.

mod support;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io::ErrorKind;
use std::sync::Arc;
use std::time::Duration;

use box_shell::{Filesystem, ShellKernel};
use strands_shell::os::Kernel as _;
use strands_shell::vfs::{LASH_GID, LASH_UID};

/// How many times longer the long path is than the short one.
const GROWTH: usize = 16;

thread_local! {
    static ALLOCATED_BYTES: Cell<usize> = const { Cell::new(0) };
}

/// The system's allocator, with a count of the bytes that each thread asks for.
struct CountingAllocator;

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

// SAFETY: the system's allocator does the work, and the count is a `const` thread-local with no
// destructor, so reading it never allocates.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATED_BYTES.set(ALLOCATED_BYTES.get() + layout.size());
        // SAFETY: the caller's own argument.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: the caller's own arguments, for memory that `alloc` took from the same allocator.
        unsafe { System.dealloc(pointer, layout) }
    }
}

/// The CPU time of this thread, in which waiting for a busy machine doesn't count.
fn cpu_time() -> Duration {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: the call writes one `timespec`, which lives through it.
    let read = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &raw mut time) };
    assert_eq!(read, 0, "{}", std::io::Error::last_os_error());
    Duration::new(time.tv_sec as u64, time.tv_nsec as u32)
}

/// Sixteen times the parts take up to 20 times the bytes and 25 times the CPU time, and a walk that copies or
/// reads the whole path at each part more than 90 times one of the two.
fn assert_grows_linearly(
    kernel: &ShellKernel,
    root: &str,
    short_parts: usize,
    error: Option<ErrorKind>,
) {
    let proc = kernel.new_process();
    let cost_of_check = |parts: usize| {
        let path = format!("{root}{}", "/a".repeat(parts));
        let (bytes, time) = (ALLOCATED_BYTES.get(), cpu_time());
        let checked = support::run(kernel.try_stat(&proc, &path));
        let cost = (ALLOCATED_BYTES.get() - bytes, cpu_time() - time);
        assert_eq!(checked.err().map(|error| error.kind()), error);
        cost
    };
    let short = cost_of_check(short_parts);
    let long_parts = GROWTH * short_parts;
    let long = cost_of_check(long_parts);
    // The lower bound fails when the work moves to another thread, which neither of the two counts.
    let bytes = GROWTH / 2 * short.0..2 * GROWTH * short.0;
    // Room for a Mac, whose slow cores take twice as long as its fast ones.
    let time = 64 * short.1;
    assert!(
        bytes.contains(&long.0) && long.1 < time,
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
