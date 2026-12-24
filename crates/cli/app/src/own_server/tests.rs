use super::*;

/// **No run gets a port that another run claims**, even before that run's server listens: Box Core holds
/// a port only once its agent starts.
#[test]
fn a_claimed_port_goes_to_no_other_run() {
    let (port, held) = free_port().expect("a port");
    assert!((20000..=32767).contains(&port), "{port}");
    assert!(claim(port).expect("the check").is_none(), "a second run");
    drop(held);
    assert!(claim(port).expect("the check").is_some(), "a later run");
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
