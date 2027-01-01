//! The agent's own port on macOS, through a real box: the agent serves it on `127.0.0.1` and on no
//! other address.

#![cfg(all(target_os = "macos", feature = "test-support"))]

use std::net::{Ipv4Addr, SocketAddr};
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

/// A socket of another program's, bound to `address` with no option, and not listening.
fn taken(address: SocketAddr) -> std::io::Result<tokio::net::TcpSocket> {
    let socket = tokio::net::TcpSocket::new_v4()?;
    socket.bind(address)?;
    Ok(socket)
}

/// A port from 20000 to 32767, below the ports that macOS gives outgoing connections, that no IPv4
/// socket uses.
fn a_free_port() -> u16 {
    use std::hash::{BuildHasher as _, Hasher as _};
    (0..100)
        .map(|_| {
            let draw = std::collections::hash_map::RandomState::new()
                .build_hasher()
                .finish();
            20000 + u16::try_from(draw % 12768).expect("below 12768")
        })
        .find(|port| taken(SocketAddr::from((Ipv4Addr::UNSPECIFIED, *port))).is_ok())
        .expect("a free port")
}

/// The port probe's command, which tries on `port` what an agent may try, `addresses` included.
fn probe(port: u16, addresses: &[SocketAddr]) -> Vec<String> {
    let mut command = vec![
        env!("CARGO_BIN_EXE_box-port-probe").to_string(),
        port.to_string(),
    ];
    command.extend(addresses.iter().map(ToString::to_string));
    command
}

/// Run a box whose agent has the own port `port` and runs `command`, with the tables `more` in its
/// configuration.
fn run(port: u16, command: &[String], more: &str) -> Output {
    let home = fixture::short_temporary_home();
    let root = home.path().canonicalize().unwrap();
    let workspace = root.join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let config = root.join("box.toml");
    std::fs::write(
        &config,
        format!(
            "name = 'own-ports'\nbox_dir = {:?}\n[agent]\ncommand = {command:?}\n\
             workspace = {:?}\nloopback_ports = [{port}]\n{more}",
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

/// **The agent serves its own port on `127.0.0.1` and on no other address**: the box holds each IPv4
/// address and, through them, `0.0.0.0`, containment refuses every IPv6 one and both reuse options,
/// and an IPv6 call of the port is refused at once, so a client of `localhost` goes on to IPv4.
#[test]
fn the_agent_serves_its_own_port_on_the_loopback_alone() {
    let port = a_free_port();
    let mut held = network_addresses(port);
    if held.is_empty() {
        println!("skipping the held addresses: this Mac has none beyond the loopback");
    } else {
        // Refused through the others: it is tried before the agent's server listens, so before the
        // box holds it.
        held.push(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)));
    }
    let output = run(port, &probe(port, &held), "");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout}\n{stderr}");
    for address in &held {
        assert!(
            stdout.contains(&format!("bind {address} EADDRINUSE\n")),
            "the box holds {address}: {stdout}"
        );
    }
    for refused in [
        "reuse SO_REUSEADDR",
        "reuse SO_REUSEPORT",
        "bind [::1]",
        "bind [::]",
        "bind [::ffff:0.0.0.0]",
        "connect [::1]",
    ] {
        assert!(
            stdout.contains(&format!("{refused} EPERM\n")),
            "containment refuses `{refused}`: {stdout}"
        );
    }
    for served in ["listen 127.0.0.1", "connect 127.0.0.1"] {
        assert!(
            stdout.contains(&format!("{served} ok\n")),
            "the agent's server answers its client, `{served}`: {stdout}"
        );
    }
}

/// **A port that another program uses refuses the start** with `B0705`, before the agent runs, on
/// `127.0.0.1`, where the agent would reach that program, and beyond the loopback alike.
#[test]
fn a_port_another_program_uses_refuses_the_start() {
    let port = a_free_port();
    let elsewhere = network_addresses(port);
    for address in [SocketAddr::from((Ipv4Addr::LOCALHOST, port))]
        .iter()
        .chain(elsewhere.first())
    {
        let _other = taken(*address).expect("another program binds the port");
        let output = run(port, &["/bin/echo".into(), "the agent ran".into()], "");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{address}: {stdout}\n{stderr}");
        assert!(
            stderr.contains("[B0705]")
                && stderr.contains(&format!("port {port}, from `loopback_ports`, is in use")),
            "the start is refused for {address}: {stderr}"
        );
        assert!(
            !stdout.contains("the agent ran"),
            "the agent never starts: {stdout}\n{stderr}"
        );
    }
}

/// **The ban on the reuse options covers an ingress server's IPv4 socket, and not an IPv6 one**, which
/// can't bind the own port: beside an own port, the first gets `EPERM` and the second still binds its
/// `workload_port`. A server that sets no option answers a caller through the relay.
#[test]
fn an_ingress_server_beside_an_own_port_sets_a_reuse_option_only_on_an_ipv6_socket() {
    use std::io::Read as _;
    use std::time::{Duration, Instant};

    let mut ports = std::collections::BTreeSet::new();
    while ports.len() < 3 {
        ports.insert(a_free_port());
    }
    let [own, workload, relay]: [u16; 3] = Vec::from_iter(ports).try_into().unwrap();
    // The relay closes a caller that comes before the agent's server listens.
    let caller = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(50);
        let mut answer = String::new();
        while answer.is_empty() && Instant::now() < deadline {
            if let Ok(call) = std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, relay)) {
                let _ = call.take(6).read_to_string(&mut answer);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        answer
    });
    let command = [
        env!("CARGO_BIN_EXE_box-port-probe").to_string(),
        "ingress".into(),
        workload.to_string(),
    ];
    let more = format!(
        "[experimental-features]\ningress = true\n\
         [[agent.ingress]]\nlisten = '127.0.0.1:{relay}'\nworkload_port = {workload}\n"
    );
    let output = run(own, &command, &more);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout}\n{stderr}");
    for option in ["SO_REUSEADDR", "SO_REUSEPORT"] {
        assert!(
            stdout.contains(&format!("reuse {option} EPERM\n")),
            "containment refuses {option} in a box with an ingress port: {stdout}"
        );
    }
    assert!(
        stdout.contains("bind [::] ok\n"),
        "an IPv6 socket with the option binds the ingress port: {stdout}"
    );
    assert_eq!(caller.join().unwrap(), "served", "{stdout}\n{stderr}");
}
