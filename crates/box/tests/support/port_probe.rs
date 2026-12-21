//! The workload the own-port tests run on macOS: it tries what an agent may do with its own port
//! and prints one line for each try.
//!
//! `box-port-probe <port> <address>...` prints, in order:
//!
//! | Line | The try |
//! | --- | --- |
//! | `reuse <option> <outcome>` | set `SO_REUSEADDR`, then `SO_REUSEPORT`, on a new socket |
//! | `bind <address> <outcome>` | bind each address with no option |
//! | `listen 127.0.0.1 <outcome>` | bind `127.0.0.1:<port>` with no option and listen, as the agent's server does, for a second |

// A test probe's stderr is the probe's own output to its test, not a Box Core message.
#![allow(clippy::print_stderr)]

#[cfg(target_os = "macos")]
fn main() {
    use std::net::{Ipv4Addr, SocketAddr};

    let mut arguments = std::env::args().skip(1);
    let port: u16 = arguments
        .next()
        .and_then(|port| port.parse().ok())
        .expect("a port");
    for (name, option) in [
        ("SO_REUSEADDR", libc::SO_REUSEADDR),
        ("SO_REUSEPORT", libc::SO_REUSEPORT),
    ] {
        println!(
            "reuse {name} {}",
            outcome(&socket(libc::AF_INET).and_then(|socket| set(&socket, option)))
        );
    }
    for address in arguments {
        let address: SocketAddr = address.parse().expect("an address");
        println!("bind {address} {}", outcome(&bind(address)));
    }
    let server = bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).and_then(|socket| {
        use std::os::fd::AsRawFd as _;
        // SAFETY: `socket` is open for the call.
        if unsafe { libc::listen(socket.as_raw_fd(), 1) } == 0 {
            Ok(socket)
        } else {
            Err(std::io::Error::last_os_error())
        }
    });
    println!("listen 127.0.0.1 {}", outcome(&server));
    // Long enough for the box to see the server and hold the port's wildcards.
    std::thread::sleep(std::time::Duration::from_secs(1));
    drop(server);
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

/// A new TCP socket of `family`.
#[cfg(target_os = "macos")]
fn socket(family: libc::c_int) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd as _;
    // SAFETY: a new descriptor, owned at once.
    let descriptor = unsafe { libc::socket(family, libc::SOCK_STREAM, 0) };
    if descriptor < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `descriptor` is new and has no other owner.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(descriptor) })
}

/// Set the `SOL_SOCKET` option `name` to 1 on `socket`.
#[cfg(target_os = "macos")]
fn set(socket: &std::os::fd::OwnedFd, name: libc::c_int) -> std::io::Result<()> {
    use std::os::fd::AsRawFd as _;
    let one: libc::c_int = 1;
    // SAFETY: `one` outlives the call, and the length is its size.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            name,
            (&raw const one).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// A new TCP socket bound to `address` with no option.
#[cfg(target_os = "macos")]
fn bind(address: std::net::SocketAddr) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::net::SocketAddr;
    use std::os::fd::AsRawFd as _;
    let socket = socket(if address.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    })?;
    // SAFETY: each address is written in full before `bind` reads `length` bytes of it.
    let result = unsafe {
        match address {
            SocketAddr::V4(v4) => {
                let mut raw: libc::sockaddr_in = std::mem::zeroed();
                raw.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
                raw.sin_family = libc::AF_INET as libc::sa_family_t;
                raw.sin_port = v4.port().to_be();
                raw.sin_addr.s_addr = u32::from(*v4.ip()).to_be();
                libc::bind(
                    socket.as_raw_fd(),
                    (&raw const raw).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
            SocketAddr::V6(v6) => {
                let mut raw: libc::sockaddr_in6 = std::mem::zeroed();
                raw.sin6_len = std::mem::size_of::<libc::sockaddr_in6>() as u8;
                raw.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                raw.sin6_port = v6.port().to_be();
                raw.sin6_addr.s6_addr = v6.ip().octets();
                raw.sin6_scope_id = v6.scope_id();
                libc::bind(
                    socket.as_raw_fd(),
                    (&raw const raw).cast(),
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };
    if result == 0 {
        Ok(socket)
    } else {
        Err(std::io::Error::last_os_error())
    }
}
