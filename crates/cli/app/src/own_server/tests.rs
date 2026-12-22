use super::*;

/// **The launcher reads back exactly the command that `box run` writes**, whatever the agent's
/// own arguments hold, and the agent gets the one port the command names and may still run its
/// program.
#[test]
fn the_launcher_reads_the_command_that_box_run_writes() {
    let own = OwnServer {
        arguments: vec!["serve".into(), "--stdio".into()],
        port_flag: "--port".into(),
        ready_key: "url".into(),
        client_flag: "--server".into(),
        password_variable: "OPENCODE_PASSWORD".into(),
        direct_commands: vec![vec!["serve".into()], vec!["debug".into(), "paths".into()]],
        starts_its_own: vec![vec!["acp".into()]],
    };
    let mut agent = Process::default();
    agent.command = ["/opt/opencode", "run", "--port", "--"]
        .map(String::from)
        .to_vec();
    give_the_agent_its_own_server(&mut agent, &own, Path::new("/opt/box"), 23456).expect("wrapped");

    assert_eq!(agent.command[..2], ["/opt/box", VERB]);
    assert_eq!(agent.loopback_ports, [23456]);
    assert_eq!(agent.filesystem.exec, ["/opt/opencode"]);
    let mut by_name = Process::default();
    by_name.command = vec!["opencode".into()];
    give_the_agent_its_own_server(&mut by_name, &own, Path::new("/opt/box"), 23456)
        .expect("wrapped");
    assert!(by_name.filesystem.exec.is_empty(), "exec holds paths only");
    let request = Request::parse(agent.command[2..].iter().map(OsString::from).collect())
        .expect("the launcher reads its command");
    assert_eq!(
        request,
        Request {
            port: 23456,
            port_flag: "--port".into(),
            ready_key: "url".into(),
            client_flag: "--server".into(),
            password_variable: "OPENCODE_PASSWORD".into(),
            direct_commands: vec![vec!["serve".into()], vec!["debug".into(), "paths".into()]],
            starts_its_own: vec![vec!["acp".into()]],
            server_arguments: vec!["serve".into(), "--stdio".into()],
            client: ["/opt/opencode", "run", "--port", "--"]
                .map(OsString::from)
                .to_vec(),
        }
    );
}

/// **A path to `box` with a space or a `#` in it is refused**, because the kernel splits or ends a
/// script's first line there and would start another program.
#[test]
fn a_stand_in_needs_a_path_to_box_that_a_script_can_name() {
    let request = Request {
        port: 23456,
        port_flag: "--port".into(),
        ready_key: "url".into(),
        client_flag: "--server".into(),
        password_variable: "P".into(),
        direct_commands: Vec::new(),
        starts_its_own: Vec::new(),
        server_arguments: vec!["serve".into()],
        client: vec!["/opt/my agent".into()],
    };
    assert_eq!(
        request.stand_in(Path::new("/opt/box")).expect("a script"),
        "#!/opt/box __own-server\n[\"/opt/my agent\",\"serve\",\"--port\",\"23456\"]\n"
    );
    for refused in ["/opt/my box", "/opt/c#/box"] {
        assert!(request.stand_in(Path::new(refused)).is_err(), "{refused}");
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

/// **Only a JSON line whose key names exactly `127.0.0.1:<port>` starts the client.** A port that
/// the run's port begins with, `localhost`, and `[::1]` are other listeners.
#[test]
fn only_the_runs_own_url_starts_the_client() {
    let url = "http://127.0.0.1:5012";
    for (line, starts) in [
        (r#"{"url":"http://127.0.0.1:5012"}"#, true),
        (r#"{"url":"http://127.0.0.1:5012/","pid":7}"#, true),
        (r#"{"url":"http://127.0.0.1:50123"}"#, false),
        (r#"{"url":"http://localhost:5012"}"#, false),
        (r#"{"url":"http://[::1]:5012"}"#, false),
        (r#"{"address":"http://127.0.0.1:5012"}"#, false),
        (r#"{"url":5012}"#, false),
        ("http://127.0.0.1:5012", false),
    ] {
        assert_eq!(names(line, "url", url), starts, "{line}");
    }
}

/// **A direct command matches the words after the agent's leading flags, and only all of them**:
/// `debug paths` runs `debug paths --json` and `--print-logs debug paths` as given, not `debug`,
/// `debug agents`, `run acp`, or `-- acp`.
#[test]
fn a_direct_command_matches_its_own_words_only() {
    let request = |arguments: &[&str]| {
        let mut written: Vec<OsString> = [
            "--port",
            "5012",
            "--port-flag",
            "--port",
            "--ready-key",
            "url",
            "--client-flag",
            "--server",
            "--password-variable",
            "P",
            "--direct-commands",
            "acp,debug paths",
            "--starts-its-own",
            "",
            "--server-arguments",
            "1",
            "serve",
            "/opt/opencode",
        ]
        .map(OsString::from)
        .to_vec();
        written.extend(arguments.iter().map(OsString::from));
        Request::parse(written).expect("the launcher reads its command")
    };
    for (arguments, direct) in [
        (&["acp"][..], true),
        (&["debug", "paths"], true),
        (&["debug", "paths", "--json"], true),
        (&["debug"], false),
        (&["debug", "agents"], false),
        (&["run", "acp"], false),
        (&["--print-logs", "acp"], true),
        (&["--print-logs", "debug", "paths"], true),
        (&["--print-logs", "run", "acp"], false),
        (&["--", "acp"], false),
        (&[], false),
    ] {
        let request = request(arguments);
        assert_eq!(
            request.is_one_of(&request.direct_commands),
            direct,
            "{arguments:?}"
        );
    }
}
