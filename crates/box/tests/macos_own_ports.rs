//! The agent's own port on macOS, through a real box: the box holds it on every address beyond the
//! loopback, and the agent may not set an option that would share a held port.

#![cfg(all(target_os = "macos", feature = "test-support"))]

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::{Command, Output};

#[path = "support/bounded_output.rs"]
mod bounded_output;
#[path = "support/fixture.rs"]
mod fixture;

/// Each IPv4 address beyond `127.0.0.0/8` that `ifconfig` prints, with `port`.
fn network_addresses(port: u16) -> Vec<SocketAddr> {
    let output = Command::new("/sbin/ifconfig")
        .output()
        .expect("ifconfig runs");
    let mut found = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let mut words = line.split_whitespace();
        if line.starts_with(char::is_whitespace) && words.next() == Some("inet") {
            let address: Ipv4Addr = words.next().unwrap().parse().expect("an IPv4 address");
            if !address.is_loopback() {
                found.push(SocketAddr::from((address, port)));
            }
        }
    }
    found
}

/// A TCP socket bound to `address` with no option, and not listening.
fn bound(address: SocketAddr) -> std::io::Result<tokio::net::TcpSocket> {
    let socket = if address.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    socket.bind(address)?;
    Ok(socket)
}

/// A port from 20000 to 32767, below the ports that macOS gives outgoing connections, that no
/// socket uses on any address: the two wildcard binds with no option together conflict with each
/// of them, and no other test of this process drew it.
fn a_free_port() -> u16 {
    use std::hash::{BuildHasher as _, Hasher as _};
    static DRAWN: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());
    let mut drawn = DRAWN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let port = (0..100)
        .find_map(|_| {
            let draw = std::collections::hash_map::RandomState::new()
                .build_hasher()
                .finish();
            let port = 20000 + u16::try_from(draw % 12768).expect("below 12768");
            if drawn.contains(&port) {
                return None;
            }
            [
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)),
                SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)),
            ]
            .into_iter()
            .all(|wildcard| bound(wildcard).is_ok())
            .then_some(port)
        })
        .expect("a free port");
    drawn.push(port);
    port
}

/// The port probe's command, which tries the binds and options an agent may try on `port` and
/// binds it on each of `addresses`.
fn probe(port: u16, addresses: &[SocketAddr]) -> Vec<String> {
    let mut command = vec![
        env!("CARGO_BIN_EXE_box-port-probe").to_string(),
        port.to_string(),
    ];
    command.extend(addresses.iter().map(ToString::to_string));
    command
}

/// Run a box whose agent has the own port `port` and runs `command`.
fn run(port: u16, command: &[String]) -> Output {
    let home = fixture::short_temporary_home();
    let root = home.path().canonicalize().unwrap();
    let workspace = root.join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let config = root.join("box.toml");
    std::fs::write(
        &config,
        format!(
            "name = 'own-ports'\nbox_dir = {:?}\n[agent]\ncommand = {command:?}\n\
             workspace = {:?}\nloopback_ports = [{port}]\n",
            root.join("state").display().to_string(),
            workspace.display().to_string(),
        ),
    )
    .unwrap();
    let mut run = Command::new(fixture::box_binary());
    run.args(["run", "--config"])
        .arg(config)
        .env("HOME", &root)
        .current_dir(&workspace);
    bounded_output::bounded_output(run)
}

/// **The agent cannot take its own port on an address beyond the loopback**, which another
/// machine reaches, and may not set a reuse option; its server still listens on `127.0.0.1`.
#[test]
fn the_agent_cannot_take_its_own_port_beyond_the_loopback() {
    let port = a_free_port();
    let addresses = network_addresses(port);
    if addresses.is_empty() {
        println!("skipping: this Mac has no IPv4 address beyond the loopback");
        return;
    }
    let output = run(port, &probe(port, &addresses));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout}\n{stderr}");
    for option in ["SO_REUSEADDR", "SO_REUSEPORT"] {
        assert!(
            stdout.contains(&format!("reuse {option} EPERM")),
            "the agent may not set {option}: {stdout}"
        );
    }
    for address in &addresses {
        assert!(
            stdout.contains(&format!("bind {address} EADDRINUSE")),
            "the box holds {address}: {stdout}"
        );
    }
    assert!(
        stdout.contains("listen 127.0.0.1 ok"),
        "the agent's server listens: {stdout}"
    );
    assert!(
        stderr.contains("note[B0706]"),
        "the box names the port: {stderr}"
    );
}

/// **A port that another program uses on an address beyond the loopback refuses the start**,
/// before the agent runs, and the box names no held port.
#[test]
fn a_port_used_beyond_the_loopback_refuses_the_start() {
    let port = a_free_port();
    let Some(&address) = network_addresses(port).first() else {
        println!("skipping: this Mac has no IPv4 address beyond the loopback");
        return;
    };
    let _other = bound(address).expect("another program binds the port there");
    let output = run(port, &probe(port, &[]));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stdout}\n{stderr}");
    assert!(stderr.contains("[B0705]"), "the start is refused: {stderr}");
    assert!(
        !stderr.contains("[B0706]") && !stdout.contains("listen"),
        "the agent never starts: {stdout}\n{stderr}"
    );
}

/// **A port that another program listens on at `127.0.0.1` refuses the start** with `B0705`, before
/// the agent runs: the agent would reach that program and not its own server.
#[test]
fn a_port_another_program_listens_on_refuses_the_start() {
    let other = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("another program listens on 127.0.0.1");
    let port = other.local_addr().expect("its address").port();
    let output = run(port, &["/bin/echo".into(), "the agent ran".into()]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stdout}\n{stderr}");
    assert!(
        stderr.contains("[B0705]")
            && stderr.contains(&format!("already has a listener at 127.0.0.1:{port}")),
        "the start is refused: {stderr}"
    );
    assert!(
        !stdout.contains("the agent ran"),
        "the agent never starts: {stdout}"
    );
}
