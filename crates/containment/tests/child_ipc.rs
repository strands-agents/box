//! Native children and pathname sockets use the declared filesystem boundary.

use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::{Command, Output};

use containment::{ContainmentConfig, Network, Operation, Scope};
#[cfg(target_os = "linux")]
use host_view::the_host_can_build_a_view;
use sha2::{Digest as _, Sha256};

#[cfg(target_os = "linux")]
#[path = "support/host_view.rs"]
mod host_view;

fn config() -> ContainmentConfig {
    let config = ContainmentConfig::new()
        .allow(
            Path::new(env!("CARGO_BIN_EXE_containment-test-probe")),
            Operation::Exec,
            Scope::File,
        )
        .unwrap()
        .allow(Path::new("/"), Operation::Read, Scope::Dir)
        .unwrap()
        .allow(Path::new("/etc"), Operation::Metadata, Scope::Dir)
        .unwrap();
    if cfg!(target_os = "macos") {
        config
            .set_network(Network::localhost().connect(43123))
            .unwrap()
    } else {
        config
    }
}

fn launch(root: &Path, config: &ContainmentConfig, args: &[&str]) -> Output {
    let json = config.to_json().unwrap();
    let digest = Sha256::digest(json.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let path = root.join("containment.json");
    std::fs::write(&path, json).unwrap();
    Command::new(env!("CARGO_BIN_EXE_strands-box-contain-trampoline"))
        .args([
            "--config",
            path.to_str().unwrap(),
            "--config-sha256",
            &digest,
        ])
        .args(["--target-env-json", "{}", "--"])
        .arg(env!("CARGO_BIN_EXE_containment-test-probe"))
        .args(args)
        .current_dir("/")
        .output()
        .unwrap()
}

// A `skipping:` line is test-harness output.
#[allow(clippy::print_stderr)]
fn supported() -> bool {
    if cfg!(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "x86_64"))
    )) {
        eprintln!("skipping: Linux containment requires ARM64 or x86-64");
        return false;
    }
    #[cfg(target_os = "linux")]
    if !the_host_can_build_a_view() {
        return false;
    }
    true
}

#[test]
fn a_write_root_permits_a_unix_listener_and_roundtrip() {
    if !supported() {
        return;
    }
    let directory = tempfile::Builder::new()
        .prefix("ipc")
        .tempdir_in("/var/tmp")
        .unwrap();
    let root = directory.path().canonicalize().unwrap();
    let writable = root.join("write");
    std::fs::create_dir(&writable).unwrap();
    let config = config()
        .allow(&writable, Operation::Write, Scope::Root)
        .unwrap();
    #[cfg(target_os = "linux")]
    let config = config
        .allow(&writable, Operation::Read, Scope::Root)
        .unwrap();
    let socket = writable.join("peer.sock");
    let output = launch(
        &root,
        &config,
        &["--unix-ipc", "roundtrip", socket.to_str().unwrap()],
    );
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("IPC_OK"),
        "{output:?}"
    );
}

#[test]
fn unix_sockets_outside_grants_and_under_deny_stay_unreachable() {
    if !supported() {
        return;
    }
    let directory = tempfile::Builder::new()
        .prefix("ipc")
        .tempdir_in("/var/tmp")
        .unwrap();
    let root = directory.path().canonicalize().unwrap();
    let writable = root.join("write");
    let denied = writable.join("denied");
    std::fs::create_dir_all(&denied).unwrap();
    let outside = root.join("outside.sock");
    let outside_alias = writable.join("outside.sock");
    let denied_socket = denied.join("peer.sock");
    let _outside_listener = UnixListener::bind(&outside).unwrap();
    let _denied_listener = UnixListener::bind(&denied_socket).unwrap();
    std::os::unix::fs::symlink(&outside, &outside_alias).unwrap();
    let config = config()
        .allow(&writable, Operation::Write, Scope::Root)
        .unwrap()
        .refuse(&denied, Scope::Root)
        .unwrap();
    #[cfg(target_os = "linux")]
    let config = config
        .allow(&writable, Operation::Read, Scope::Root)
        .unwrap();
    for socket in [&outside, &outside_alias, &denied_socket] {
        assert!(std::os::unix::net::UnixStream::connect(socket).is_ok());
        let output = launch(
            &root,
            &config,
            &["--unix-ipc", "connect", socket.to_str().unwrap()],
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("IPC_READY"),
            "{output:?}"
        );
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            [libc::EPERM, libc::EACCES, libc::ENOENT]
                .iter()
                .any(|errno| stderr.contains(&format!("errno=Some({errno})"))),
            "{output:?}"
        );
    }
    for socket in [root.join("new.sock"), denied.join("new.sock")] {
        let output = launch(
            &root,
            &config,
            &["--unix-ipc", "roundtrip", socket.to_str().unwrap()],
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("IPC_READY"),
            "{output:?}"
        );
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(!socket.exists());
    }
}

#[test]
fn native_shell_children_need_exec_grants_and_keep_the_parent_boundary() {
    if !supported() {
        return;
    }
    let directory = tempfile::Builder::new()
        .prefix("ipc")
        .tempdir_in("/var/tmp")
        .unwrap();
    let root = directory.path().canonicalize().unwrap();
    let writable = root.join("write");
    std::fs::create_dir(&writable).unwrap();
    let output_file = writable.join("hooks.log");
    let secret = root.join("secret");
    std::fs::write(&secret, "outside\n").unwrap();
    let config = config()
        .allow(&writable, Operation::Write, Scope::Root)
        .unwrap();
    #[cfg(target_os = "linux")]
    let config = config
        .allow(&writable, Operation::Read, Scope::Root)
        .unwrap();
    let args = [
        "--shell-child",
        output_file.to_str().unwrap(),
        secret.to_str().unwrap(),
    ];
    let refused = launch(&root, &config, &args);
    assert!(
        String::from_utf8_lossy(&refused.stdout).contains("CHILD_READY"),
        "{refused:?}"
    );
    assert!(!refused.status.success(), "{refused:?}");
    assert!(!output_file.exists());
    let config = config
        .allow(Path::new("/bin/sh"), Operation::Exec, Scope::File)
        .unwrap()
        .allow(Path::new("/bin/bash"), Operation::Exec, Scope::File)
        .unwrap();
    let allowed = launch(&root, &config, &args);
    assert!(allowed.status.success(), "{allowed:?}");
    assert_eq!(std::fs::read_to_string(output_file).unwrap(), "hooked");
    assert_eq!(std::fs::read_to_string(secret).unwrap(), "outside\n");
}
