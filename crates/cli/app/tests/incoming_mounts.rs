//! CLI profiles carry mount selections through a real `box run` for each process role.
//!
//! The publisher owns a private test namespace. Each real Box process starts without capabilities;
//! only the publisher mounts fixture filesystems. Pipes order startup and arrivals without sleeps.
#![cfg(target_os = "linux")]

use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use nix::libc;
use serde_json::Value;

include!("../../../box/tests/support/namespace_launcher.rs");
include!("../../../box/tests/support/mount_publisher.rs");
include!("../../../box/tests/support/incoming_mounts.rs");

/// A profile under `root`, and the command that runs it.
fn box_command(root: &Path, agent: &str) -> Command {
    let profile = root.join("home/.strands/box/profiles/incoming");
    std::fs::create_dir_all(&profile).unwrap();
    let text = format!("policies = ['policy.dw']\n[project]\naccess = 'none'\n[agent]\n{agent}");
    std::fs::write(profile.join("profile.toml"), text).unwrap();
    std::fs::write(
        profile.join("policy.dw"),
        "permit(principal, action, resource);",
    )
    .unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_box"));
    command.args(["run", "incoming"]);
    command
}

/// The CLI refuses programs from a folder that the agent writes, unless its mounts are selected.
fn agent_programs<'a>(_grants: &'a [PathBuf], selection: &'a [PathBuf]) -> &'a [PathBuf] {
    selection
}

#[test]
fn a_cli_agent_receives_mounts_and_keeps_the_publishers_restrictions() {
    for before in [false, true] {
        isolated(|root| arrival_case(root, Process::Agent, before, true, true));
    }
}

#[test]
fn a_cli_tool_uses_its_own_selection_before_and_after_storage_arrives() {
    for before in [false, true] {
        isolated(|root| arrival_case(root, Process::Tool, before, false, true));
    }
}

#[test]
fn a_cli_local_mcp_uses_its_own_selection_before_and_after_storage_arrives() {
    for before in [false, true] {
        isolated(|root| arrival_case(root, Process::Mcp, before, false, true));
    }
}

#[test]
fn a_cli_profile_without_selections_keeps_the_private_mount_view() {
    isolated(|root| arrival_case(root, Process::Agent, false, false, false));
}
