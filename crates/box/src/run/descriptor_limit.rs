//! The box's own open-file limit, raised for the gateway and the relays and put back in every child
//! it spawns.

use std::sync::atomic::{AtomicU64, Ordering};

/// The soft limit before [`raise`], or `0` when the limit was not raised.
static INHERITED_SOFT_LIMIT: AtomicU64 = AtomicU64::new(0);

/// Raise this process's soft `RLIMIT_NOFILE` as far as the hard limit allows, and return the soft
/// limit now in force.
pub(crate) fn raise() -> Option<u64> {
    // SAFETY: `getrlimit` and `setrlimit` read and write one local `rlimit`.
    unsafe {
        let mut limit: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
            return None;
        }
        // macOS refuses a soft limit above `OPEN_MAX`, even when the hard limit is unlimited.
        #[cfg(target_os = "macos")]
        let ceiling = limit.rlim_max.min(10_240);
        #[cfg(not(target_os = "macos"))]
        let ceiling = limit.rlim_max;
        if limit.rlim_cur < ceiling {
            let raised = libc::rlimit {
                rlim_cur: ceiling,
                rlim_max: limit.rlim_max,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &raised) == 0 {
                let _ = INHERITED_SOFT_LIMIT.compare_exchange(
                    0,
                    limit.rlim_cur as u64,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                );
                limit.rlim_cur = ceiling;
            }
        }
        Some(limit.rlim_cur as u64)
    }
}

/// Start `command` with the soft limit this process had before [`raise`].
pub(crate) fn restore_in_child(command: &mut tokio::process::Command) {
    let inherited = INHERITED_SOFT_LIMIT.load(Ordering::SeqCst);
    if inherited == 0 {
        return;
    }
    // SAFETY: the hook calls only `getrlimit` and `setrlimit` on a local before `exec`.
    unsafe {
        command.pre_exec(move || {
            let mut limit: libc::rlimit = std::mem::zeroed();
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            limit.rlim_cur = inherited as libc::rlim_t;
            if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

/// A test's own child process: its run, and its soft limit, read and lowered.
#[cfg(test)]
pub(crate) mod testing {
    /// Run one `#[ignore]`d test of this binary in a child process, require that it passes, and
    /// print its `skipping:` line when it has one.
    pub(crate) fn run_child(test: &str) {
        let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--exact",
                test,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .output()
            .expect("the child runs");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        // A child that skips still reports `1 passed`, so its reason goes to this test's output.
        for line in stdout.lines() {
            if let Some((_, reason)) = line.split_once("skipping:") {
                println!("skipping:{reason}");
            }
        }
    }

    /// This process's soft limit.
    pub(crate) fn soft_limit() -> u64 {
        // SAFETY: `getrlimit` writes one local `rlimit`.
        unsafe {
            let mut limit: libc::rlimit = std::mem::zeroed();
            assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
            limit.rlim_cur as u64
        }
    }

    /// Lower this process's soft limit to `limit`, or to its hard limit when that is lower.
    pub(crate) fn lower_soft_limit(limit: libc::rlim_t) {
        // SAFETY: `getrlimit` and `setrlimit` read and write one local `rlimit`.
        unsafe {
            let mut current: libc::rlimit = std::mem::zeroed();
            assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut current), 0);
            current.rlim_cur = limit.min(current.rlim_max);
            assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &current), 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{lower_soft_limit, run_child, soft_limit};
    use super::*;

    /// Run in a child process, so raising the limit leaves the test binary's own limit alone.
    #[tokio::test]
    #[ignore = "run by a_child_starts_with_the_limit_the_box_had_before_it_raised_it"]
    async fn raised_limit_child() {
        lower_soft_limit(256);
        let before = soft_limit();
        let raised = raise().expect("the limit is read");
        if raised == before {
            println!("skipping: the hard limit is {before}, so nothing was raised");
            return;
        }
        assert_eq!(soft_limit(), raised, "the box holds the raised limit");

        let mut command = tokio::process::Command::new("/bin/sh");
        command.args(["-c", "ulimit -n"]);
        restore_in_child(&mut command);
        let output = command.output().await.expect("the child runs");
        let child = String::from_utf8_lossy(&output.stdout).trim().to_string();
        assert_eq!(
            child,
            before.to_string(),
            "the child starts with the limit the box had before it raised it"
        );
    }

    #[test]
    fn a_child_starts_with_the_limit_the_box_had_before_it_raised_it() {
        run_child("run::descriptor_limit::tests::raised_limit_child");
    }
}
