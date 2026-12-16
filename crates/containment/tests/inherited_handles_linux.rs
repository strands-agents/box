//! Linux end-to-end proof for no inherited handles.

#![cfg(target_os = "linux")]

use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::path::Path;
use std::process::Command;

use containment::{ContainmentConfig, Network, Operation, Scope};
use sha2::{Digest as _, Sha256};

fn duplicate_at_or_above(source: i32, minimum: i32) -> OwnedFd {
    // SAFETY: `source` is open, and `F_DUPFD` returns a new owned descriptor.
    let descriptor = unsafe { libc::fcntl(source, libc::F_DUPFD, minimum) };
    assert!(
        descriptor >= minimum,
        "duplicate descriptor at or above {minimum}"
    );
    // SAFETY: `F_DUPFD` returned a new descriptor that this value now owns.
    unsafe { OwnedFd::from_raw_fd(descriptor) }
}

#[test]
fn containment_and_reexec_remove_inherited_handles() {
    if !the_host_can_build_a_view() {
        println!("skipping: this host cannot build a namespace mount view");
        return;
    }
    assert_no_inherited_handles(None, Carrier::Argument);
}

/// **The workload does not inherit the descriptor that carried its environment**, which the
/// launcher gets on an inherited socket, as Box passes it.
#[test]
fn the_workload_does_not_inherit_the_target_environment_descriptor() {
    if !the_host_can_build_a_view() {
        println!("skipping: this host cannot build a namespace mount view");
        return;
    }
    assert_no_inherited_handles(None, Carrier::Descriptor);
}

/// **The workload does not inherit the Unix socket channel to PID 1** when the box relays callers
/// to a listen port, though the channel stays open in PID 1.
#[test]
fn the_workload_does_not_inherit_the_channel_to_pid_one() {
    if !the_host_can_build_a_view() {
        println!("skipping: this host cannot build a namespace mount view");
        return;
    }
    assert_no_inherited_handles(
        Some(Network::localhost().connect(43_125).listen(43_126)),
        Carrier::Argument,
    );
}

/// How the launcher gets the target environment in one launch.
enum Carrier {
    /// `--target-env-json`, the text as one argument.
    Argument,
    /// `--target-env-fd`, an inherited socket that holds the text up to its end.
    Descriptor,
}

/// Run the probe through the real trampoline, and assert that no descriptor above stderr reaches
/// it. A `network` runs it in its own network namespace, with the channel the box keeps attached.
fn assert_no_inherited_handles(network: Option<Network>, carrier: Carrier) {
    let sentinel = tempfile::tempfile().expect("sentinel file");
    let ordinary = duplicate_at_or_above(sentinel.as_raw_fd(), 10);
    let high = duplicate_at_or_above(sentinel.as_raw_fd(), 900);

    for descriptor in [&ordinary, &high] {
        // SAFETY: clear close-on-exec on a descriptor that this test owns.
        assert_eq!(
            unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_SETFD, 0) },
            0,
            "clear FD_CLOEXEC"
        );
    }

    let probe = Path::new(env!("CARGO_BIN_EXE_containment-test-probe"));
    let ordinary_arg = ordinary.as_raw_fd().to_string();
    let high_arg = high.as_raw_fd().to_string();
    let uncontained = Command::new(probe)
        .args([
            "--verify-no-inherited-handles",
            "initial",
            &ordinary_arg,
            &high_arg,
        ])
        .output()
        .expect("launch the uncontained negative control");
    let uncontained_stderr = String::from_utf8_lossy(&uncontained.stderr);
    assert_eq!(
        uncontained.status.code(),
        Some(1),
        "the negative control did not receive the planted descriptors:\n{uncontained_stderr}"
    );
    assert!(
        uncontained_stderr.contains(&format!(
            "descriptors remained readable during initial: [{}, {}]",
            ordinary.as_raw_fd(),
            high.as_raw_fd()
        )),
        "the negative control did not observe both planted descriptors:\n{uncontained_stderr}"
    );

    let work_dir = tempfile::tempdir().expect("work directory");
    let mut config = ContainmentConfig::new()
        .allow(probe, Operation::Read, Scope::File)
        .expect("read probe")
        .allow(probe, Operation::Exec, Scope::File)
        .expect("execute probe")
        .allow(work_dir.path(), Operation::Read, Scope::Root)
        .expect("read working directory")
        .allow(work_dir.path(), Operation::Write, Scope::Root)
        .expect("write working directory");
    let channel = network.map(|network| {
        config = std::mem::take(&mut config)
            .set_network(network)
            .expect("set the network");
        let (box_side, sandbox_side) =
            std::os::unix::net::UnixStream::pair().expect("Unix socket channel");
        // SAFETY: clear close-on-exec on a descriptor that this test owns, as the box does.
        assert_eq!(
            unsafe { libc::fcntl(sandbox_side.as_raw_fd(), libc::F_SETFD, 0) },
            0,
            "clear FD_CLOEXEC"
        );
        (box_side, sandbox_side)
    });
    let config_json = config.to_json().expect("config json");
    let config_sha256 = Sha256::digest(config_json.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let config_file = tempfile::NamedTempFile::new().expect("config file");
    std::fs::write(config_file.path(), config_json).expect("write config");

    let mut trampoline = Command::new(env!("CARGO_BIN_EXE_strands-box-contain-trampoline"));
    if let Some((_, sandbox_side)) = &channel {
        trampoline
            .arg("--relay-control-fd")
            .arg(sandbox_side.as_raw_fd().to_string());
    }
    let environment = match carrier {
        Carrier::Argument => {
            trampoline.arg("--target-env-json").arg("{}");
            None
        }
        Carrier::Descriptor => {
            use std::io::Write as _;
            let (mut box_side, launcher_side) =
                std::os::unix::net::UnixStream::pair().expect("environment carrier");
            // SAFETY: clear close-on-exec on a descriptor that this test owns, as the box does.
            assert_eq!(
                unsafe { libc::fcntl(launcher_side.as_raw_fd(), libc::F_SETFD, 0) },
                0,
                "clear FD_CLOEXEC"
            );
            box_side.write_all(b"{}").expect("write the environment");
            box_side
                .shutdown(std::net::Shutdown::Write)
                .expect("end the environment");
            trampoline
                .arg("--target-env-fd")
                .arg(launcher_side.as_raw_fd().to_string());
            Some((box_side, launcher_side))
        }
    };
    let output = trampoline
        .current_dir(work_dir.path())
        .arg("--config")
        .arg(config_file.path())
        .arg("--config-sha256")
        .arg(config_sha256)
        .arg("--")
        .arg(probe)
        .args([
            "--verify-no-inherited-handles",
            "initial",
            &ordinary_arg,
            &high_arg,
        ])
        .output()
        .expect("launch the real containment trampoline");
    drop(environment);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "descriptor proof failed:\n{stderr}"
    );
    assert!(
        stderr.contains("no inherited handles survived containment or re-exec"),
        "the probe did not complete its post-reexec check:\n{stderr}"
    );
}

fn the_host_can_build_a_view() -> bool {
    // SAFETY: the child uses syscalls only and calls `_exit`.
    let child = unsafe { libc::fork() };
    if child < 0 {
        return true;
    }
    if child == 0 {
        // SAFETY: syscall-only child.
        unsafe {
            let namespaces = libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWPID;
            if libc::unshare(namespaces) != 0 {
                libc::_exit(10);
            }
            let inner = libc::fork();
            if inner < 0 {
                libc::_exit(12);
            }
            if inner == 0 {
                if libc::mount(
                    c"proc".as_ptr(),
                    c"/proc".as_ptr(),
                    c"proc".as_ptr(),
                    0,
                    std::ptr::null(),
                ) != 0
                {
                    libc::_exit(11);
                }
                libc::_exit(0);
            }
            let mut inner_status = 0;
            libc::waitpid(inner, &mut inner_status, 0);
            let mounted = libc::WIFEXITED(inner_status) && libc::WEXITSTATUS(inner_status) == 0;
            libc::_exit(if mounted { 0 } else { 11 });
        }
    }

    let mut status = 0;
    // SAFETY: wait for this process's child.
    unsafe { libc::waitpid(child, &mut status, 0) };
    libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
}
