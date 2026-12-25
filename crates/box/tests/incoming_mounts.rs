//! Public configuration reaches the Linux mount receiver for agents, tools, and local MCP servers.
//!
//! The publisher owns a private test namespace. Each real Box process starts without capabilities;
//! only the publisher mounts fixture filesystems. Pipes order startup and arrivals without sleeps.
#![cfg(target_os = "linux")]

#[path = "support/fixture.rs"]
mod fixture;

use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use fixture::namespace_launcher_is_usable;
use serde_json::Value;

include!("support/mount_publisher.rs");
include!("support/incoming_mounts.rs");

/// Box Core's settings under `root`, and the command that runs them.
fn box_command(root: &Path, agent: &str) -> Command {
    let workspace = root.join("workspace");
    let state = root.join("state");
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let config = workspace.join("box.toml");
    let text = format!(
        "name = 'incoming-mounts'\nbox_dir = {state:?}\npolicy = 'policy.dw'\n\
         [agent]\nworkspace = {workspace:?}\n{agent}"
    );
    std::fs::write(&config, text).unwrap();
    std::fs::write(
        workspace.join("policy.dw"),
        "permit(principal, action, resource);",
    )
    .unwrap();
    let mut command = Command::new(fixture::box_binary());
    command.args(["run", "--config"]).arg(&config);
    command
}

fn agent_programs<'a>(grants: &'a [PathBuf], _selection: &'a [PathBuf]) -> &'a [PathBuf] {
    grants
}

fn process_arrivals(process: Process, before: bool) {
    for restricted in [false, true] {
        isolated(|root| arrival_case(root, process, before, restricted, true));
    }
}

#[test]
fn an_agent_receives_root_and_nested_mounts_with_publisher_permissions() {
    process_arrivals(Process::Agent, false);
}

#[test]
fn an_agent_keeps_preexisting_storage_connected_and_restricted() {
    process_arrivals(Process::Agent, true);
}

#[test]
fn a_configured_tool_receives_only_its_own_mount_selection() {
    process_arrivals(Process::Tool, false);
}

#[test]
fn a_configured_tool_starts_after_storage_arrives_and_receives_more_mounts() {
    process_arrivals(Process::Tool, true);
}

#[test]
fn a_local_mcp_server_receives_only_its_own_mount_selection() {
    process_arrivals(Process::Mcp, false);
}

#[test]
fn a_local_mcp_server_starts_after_storage_arrives_and_receives_more_mounts() {
    process_arrivals(Process::Mcp, true);
}

#[test]
fn omitted_mount_selections_keep_the_ordinary_private_view() {
    isolated(|root| arrival_case(root, Process::Agent, false, false, false));
}
