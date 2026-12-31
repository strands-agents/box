//! Checking a path allocates memory in proportion to its length.

mod support;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io::ErrorKind;
use std::sync::Arc;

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

/// Sixteen times the parts allocate 15 to 20 times the bytes, and a walk that copies the path so far
/// at each part more than 100 times.
// Blind to a walk that only reads the path again at each part. The lower bound fails when the work
// moves to another thread, which has a count of its own.
fn assert_grows_linearly(
    kernel: &ShellKernel,
    root: &str,
    short_parts: usize,
    error: Option<ErrorKind>,
) {
    let proc = kernel.new_process();
    let bytes_to_check = |parts: usize| {
        let path = format!("{root}{}", "/a".repeat(parts));
        let before = ALLOCATED_BYTES.get();
        let checked = support::run(kernel.try_stat(&proc, &path));
        let bytes = ALLOCATED_BYTES.get() - before;
        assert_eq!(checked.err().map(|error| error.kind()), error);
        bytes
    };
    let short = bytes_to_check(short_parts);
    let long_parts = GROWTH * short_parts;
    let long = bytes_to_check(long_parts);
    assert!(
        (GROWTH / 2 * short..2 * GROWTH * short).contains(&long),
        "{long_parts} parts under {root:?} allocated {long} bytes, {short_parts} allocated {short}"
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
fn a_missing_path_below_a_mount_allocates_in_proportion_to_its_length() {
    assert_missing_grows_linearly("/workspace");
}

#[test]
fn a_missing_path_in_memory_allocates_in_proportion_to_its_length() {
    assert_missing_grows_linearly("");
}

#[test]
fn an_existing_path_in_memory_allocates_in_proportion_to_its_length() {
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
