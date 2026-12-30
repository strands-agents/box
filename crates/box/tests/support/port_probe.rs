//! The workload the own-port tests run on macOS: it tries what an agent may do with its own port
//! and prints one line for each try.
//!
//! `box-port-probe <port> <address>...` prints, in order:
//!
//! | Line | The try |
//! | --- | --- |
//! | `reuse <option> <outcome>` | set `SO_REUSEADDR`, then `SO_REUSEPORT`, on a new IPv4 socket |
//! | `bind <address> <outcome>` | bind each address with no option, then the port on each IPv6 form with `SO_REUSEADDR` |
//! | `listen 127.0.0.1 <outcome>` | bind `127.0.0.1:<port>` with no option and listen, as the agent's server does |
//! | `connect <host> <outcome>` | call the port at `[::1]`, then at `127.0.0.1`, as the server's client does |
//!
//! `box-port-probe ingress <port>` prints the `reuse` lines, binds `[::]:<port>` with
//! `SO_REUSEADDR`, as Node's default server does, then prints the `listen` line and answers one caller
//! of the port with `served`.

// A test probe's stderr is the probe's own output to its test, not a Box Core message.
#![allow(clippy::print_stderr)]

#[cfg(target_os = "macos")]
fn main() {
    use std::io::{Read as _, Write as _};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
    use std::os::fd::{AsRawFd as _, FromRawFd as _, IntoRawFd as _};
    use std::time::Duration;

    use tokio::net::TcpSocket;

    let bind = |address: SocketAddr| -> std::io::Result<TcpSocket> {
        let socket = if address.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            let socket = TcpSocket::new_v6()?;
            socket
                .set_reuseaddr(true)
                .expect("an IPv6 socket takes the option");
            socket
        };
        socket.bind(address)?;
        Ok(socket)
    };
    let listen = |port: u16| {
        let server = bind((Ipv4Addr::LOCALHOST, port).into()).and_then(|socket| {
            // SAFETY: `socket` is open for the call.
            match unsafe { libc::listen(socket.as_raw_fd(), 8) } {
                0 => Ok(socket),
                _ => Err(std::io::Error::last_os_error()),
            }
        });
        println!("listen 127.0.0.1 {}", outcome(&server));
        server
    };
    let mut arguments = std::env::args().skip(1).peekable();
    let ingress = arguments.next_if(|first| first == "ingress").is_some();
    let port: u16 = arguments
        .next()
        .and_then(|port| port.parse().ok())
        .expect("a port");
    let socket = TcpSocket::new_v4().expect("a socket");
    println!(
        "reuse SO_REUSEADDR {}",
        outcome(&socket.set_reuseaddr(true))
    );
    println!(
        "reuse SO_REUSEPORT {}",
        outcome(&socket.set_reuseport(true))
    );
    if ingress {
        // SAFETY: `alarm` takes no pointer; it ends a probe that no caller reaches.
        unsafe { libc::alarm(30) };
        // Bound and closed: listening there would open the port to the network.
        let anywhere = bind((Ipv6Addr::UNSPECIFIED, port).into());
        println!("bind [::] {}", outcome(&anywhere));
        drop(anywhere);
        let server = listen(port).expect("a server that sets no option listens");
        // SAFETY: the descriptor is open, and nothing else owns it.
        let server = unsafe { TcpListener::from_raw_fd(server.into_raw_fd()) };
        server.set_nonblocking(false).expect("a blocking server");
        let (mut caller, _) = server.accept().expect("a caller");
        caller.write_all(b"served").expect("an answer");
        // Until the caller has the answer and closes: the relay ends with this program.
        let _ = caller.read(&mut [0]);
        return;
    }
    for address in arguments {
        let address: SocketAddr = address.parse().expect("an address");
        println!("bind {address} {}", outcome(&bind(address)));
    }
    let mapped = Ipv4Addr::UNSPECIFIED.to_ipv6_mapped();
    for address in [Ipv6Addr::LOCALHOST, Ipv6Addr::UNSPECIFIED, mapped] {
        println!(
            "bind [{address}] {}",
            outcome(&bind((address, port).into()))
        );
    }
    let _server = listen(port);
    // Long enough for the box to see the server and hold the port's wildcard.
    std::thread::sleep(Duration::from_secs(1));
    for (host, address) in [
        ("[::1]", IpAddr::from(Ipv6Addr::LOCALHOST)),
        ("127.0.0.1", IpAddr::from(Ipv4Addr::LOCALHOST)),
    ] {
        let call = TcpStream::connect_timeout(&(address, port).into(), Duration::from_secs(1));
        println!("connect {host} {}", outcome(&call));
    }
}

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("box-port-probe runs on macOS only");
    std::process::exit(2);
}

/// `ok`, or the error's `errno` name for the two that the tests read.
#[cfg(target_os = "macos")]
fn outcome<T>(result: &std::io::Result<T>) -> String {
    match result {
        Ok(_) => "ok".into(),
        Err(error) => match error.raw_os_error() {
            Some(libc::EADDRINUSE) => "EADDRINUSE".into(),
            Some(libc::EPERM) => "EPERM".into(),
            _ => error.to_string(),
        },
    }
}
