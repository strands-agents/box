use super::*;

/// **The agent gets the one port and still may run its program**, which `box` becomes.
#[test]
fn the_agents_command_goes_through_box_with_its_port() {
    let own = OwnServer {
        port_flag: "--port".into(),
    };
    let mut agent = Process::default();
    agent.command = ["/opt/agent", "run"].map(String::from).to_vec();
    give_the_agent_a_port(&mut agent, &own, Path::new("/opt/box"), 23456).expect("wrapped");
    assert_eq!(
        agent.command,
        ["/opt/box", VERB, "23456", "--port", "/opt/agent", "run"]
    );
    assert_eq!(agent.loopback_ports, [23456]);
    assert_eq!(agent.filesystem.exec, ["/opt/agent"]);
}

/// **Only a 0 right after the port flag becomes the run's port.**
#[test]
fn only_port_0_becomes_the_runs_port() {
    for (given, expected) in [
        ("serve --stdio --port 0", "serve --stdio --port 23456"),
        ("--port 0 serve", "--port 23456 serve"),
        ("serve --port 4096", "serve --port 4096"),
        ("askpass 0", "askpass 0"),
        ("serve --port", "serve --port"),
    ] {
        let words = given.split(' ').map(OsString::from).collect();
        let got = with_the_port(words, "--port", "23456");
        assert_eq!(got.join(std::ffi::OsStr::new(" ")), *expected, "{given}");
    }
}

/// **The script starts `box` by one word**, so a path that the kernel would split is refused.
#[test]
fn a_path_of_box_that_a_script_cannot_name_is_refused() {
    let named = ["/opt/my agent", "--port", "23456"].map(OsString::from);
    let script = again(Path::new("/opt/box"), named.each_ref()).expect("a script");
    let expected = "#!/opt/box __own-server-again\n[\"/opt/my agent\",\"--port\",\"23456\"]\n";
    assert_eq!(script, expected);
    for path in ["/opt/my box", "/opt/#1/box"] {
        again(Path::new(path), named.each_ref()).expect_err(path);
    }
}

/// **A profile has one port in a folder**, another in another folder and for another profile, a port
/// that the kernel gives no outgoing connection by default.
#[test]
fn a_profile_has_one_port_in_a_folder() {
    let port = |profile: &str, folder: &str| candidate(Path::new(profile), Path::new(folder), 0);
    let first = port("/p/opencode/profile.toml", "/w/app");
    assert_eq!(port("/p/opencode/profile.toml", "/w/app"), first);
    assert_ne!(port("/p/opencode/profile.toml", "/w/api"), first);
    assert_ne!(port("/p/other/profile.toml", "/w/app"), first);
    assert!((20000..=32767).contains(&first), "{first}");
}

/// **A run takes its profile's port in the folder**, and the next one while another run claims the
/// first, even before that run's server listens, or while a program uses it.
#[test]
fn a_run_takes_its_port_unless_a_run_or_a_program_has_it() {
    let folder = tempfile::tempdir().expect("a folder of this test alone");
    let profile = folder.path().join("profile.toml");
    let take = || port_for(&profile, folder.path()).expect("a port");
    let (first, claim) = take();
    let next = take().0;
    assert_ne!(next, first, "two runs at once");
    drop(claim);
    assert_eq!(take().0, first, "a later run");
    let _program = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, first)).expect("a listener");
    assert_eq!(take().0, next, "a program uses the first");
}

/// **A port is free only when no IPv4 caller can meet another socket on it**: a listener at one
/// address or on `[::]`, a port that a connection was opened from, and the port of a closed
/// connection that still waits in the kernel, each of which Box Core's holds on macOS conflict with.
#[test]
fn a_port_that_another_socket_uses_is_not_free() {
    let used = |port: u16| !unused_on_every_ipv4_address(port).expect("the check");
    let listener =
        std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).expect("a listener");
    let server = listener.local_addr().expect("the listener's address");
    assert!(used(server.port()), "a listener's port");

    let client = std::net::TcpStream::connect(server).expect("a connection");
    let opened_from = client.local_addr().expect("the client's address").port();
    assert!(used(opened_from), "the port a connection was opened from");

    let (accepted, _) = listener.accept().expect("the server accepts");
    // The side that closes first keeps the port until the kernel's wait ends.
    drop(client);
    drop(accepted);
    assert!(used(opened_from), "the port of a closed connection");

    // A UDP connect picks this host's address for the route and sends nothing.
    let beyond = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .and_then(|route| route.connect(("192.0.2.1", 9)).and(route.local_addr()))
        .and_then(|address| std::net::TcpListener::bind((address.ip(), 0)));
    match beyond {
        Ok(beyond) => assert!(
            used(beyond.local_addr().expect("its address").port()),
            "a listener at an address beyond the loopback"
        ),
        Err(error) => println!("skipping the address beyond the loopback: {error}"),
    }

    match std::net::TcpListener::bind((std::net::Ipv6Addr::UNSPECIFIED, 0)) {
        Ok(both) => assert!(
            used(both.local_addr().expect("its address").port()),
            "a listener on [::] that takes IPv4 callers too, as Node's default is"
        ),
        Err(error) => println!("skipping the [::] case: no IPv6 on this host: {error}"),
    }
}
