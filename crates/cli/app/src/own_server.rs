//! The port of the agent's own server on macOS, where the agent shares the host's loopback: `box run`
//! picks one port, Box Core opens it to the agent alone, and the agent's pack hands it to the server.

use std::os::fd::AsRawFd as _;
use std::path::Path;

use nix::libc;

use crate::error::Error;
use crate::files::io_error;

/// The ports that `box run` gives an agent's own server: below the ports that macOS gives outgoing
/// connections by default, so that no connection takes the port before Box Core holds it.
const OWN_PORTS: std::ops::RangeInclusive<u16> = 20000..=32767;

/// A port for the agent's own server, drawn anew for each run. Two runs that start together and draw the
/// same one of 12,768 don't clash in silence: Box Core refuses the second.
pub(crate) fn free_port() -> Result<u16, Error> {
    let picked = |source| io_error("pick a port on", Path::new("127.0.0.1"), source);
    let span = u32::from(OWN_PORTS.end() - OWN_PORTS.start()) + 1;
    for _ in 0..100 {
        // SAFETY: it takes no pointer and cannot fail.
        let draw = unsafe { libc::arc4random_uniform(span) };
        let port = OWN_PORTS.start() + u16::try_from(draw).expect("within the span");
        if unused_on_every_ipv4_address(port).map_err(picked)? {
            return Ok(port);
        }
    }
    Err(picked(std::io::Error::from(std::io::ErrorKind::AddrInUse)))
}

/// Whether a TCP bind of `0.0.0.0:<port>` works with no reuse option, which conflicts with each
/// socket that an IPv4 caller could reach on the port or that a connection was opened from: at any
/// address, dual-stack IPv6 included, and for as long as the kernel keeps a closed connection.
fn unused_on_every_ipv4_address(port: u16) -> std::io::Result<bool> {
    use std::os::fd::{FromRawFd as _, OwnedFd};
    // SAFETY: a new descriptor, owned at once and closed when this function returns.
    let socket = unsafe {
        let descriptor = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        if descriptor < 0 {
            return Err(std::io::Error::last_os_error());
        }
        OwnedFd::from_raw_fd(descriptor)
    };
    // SAFETY: `socket` is open for the call. A child must not keep the port bound.
    if unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the address, zeroed for `0.0.0.0`, is complete before `bind` reads its whole length,
    // and the socket is open for the call. The standard library's bind would set `SO_REUSEADDR`.
    let bound = unsafe {
        let mut address: libc::sockaddr_in = std::mem::zeroed();
        address.sin_family = libc::AF_INET as libc::sa_family_t;
        address.sin_port = port.to_be();
        libc::bind(
            socket.as_raw_fd(),
            (&raw const address).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if bound == 0 {
        return Ok(true);
    }
    let error = std::io::Error::last_os_error();
    match error.kind() {
        std::io::ErrorKind::AddrInUse => Ok(false),
        _ => Err(error),
    }
}

#[cfg(test)]
mod tests;
