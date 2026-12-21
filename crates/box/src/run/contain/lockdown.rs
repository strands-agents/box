//! The agent's own ports on macOS, held by the box on every address of the Mac beyond the loopback while the box runs.
//!
//! | When | What the box binds, never listening | Why |
//! | --- | --- | --- |
//! | Before the agent starts | each own port on each address beyond the loopback | a bind rule names a port on every address, so a box program could listen where another machine reaches it; it may not set `SO_REUSEADDR` or `SO_REUSEPORT` (`refuse_port_reuse`), so its bind conflicts with a hold |
//! | When an address appears, until the port's server listens | the port on that address, or the box stops | the address is new, and no hold covers it yet |
//! | Once the agent's server listens on `127.0.0.1` | `0.0.0.0` and `[::]` on the port, then the port on each address once more, all with `SO_REUSEADDR`, or the box stops | a later bind of the port on any address, a new one too, conflicts with the wildcards, so nothing is left to watch; the wildcards let an earlier bind stand on an address that appeared after the last look |

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::error::{BoxError, SuperviseError};

/// How long the watcher waits between looks while the agent's server starts.
const QUICK: Duration = Duration::from_millis(20);

/// How long the watcher waits between looks once the server has taken longer than `QUICK_FOR`.
const SLOW: Duration = Duration::from_millis(250);

/// How long the watcher looks every `QUICK`.
const QUICK_FOR: Duration = Duration::from_secs(10);

/// The box's holds of the agent's own ports, kept by a watcher thread until the run ends.
pub(crate) struct Lockdown {
    /// Dropped to end the watcher, which then closes every hold.
    _stop: mpsc::Sender<()>,
    /// Why the watcher could not hold a port, once.
    breach: tokio::sync::oneshot::Receiver<String>,
}

impl Lockdown {
    /// Hold each of `ports` on every address of this Mac beyond the loopback, or refuse the start,
    /// then watch for new addresses and for the agent's server.
    pub(crate) fn hold(ports: &[u16]) -> Result<Self, BoxError> {
        Self::hold_with(ports, addresses)
    }

    /// [`hold`](Self::hold), with the addresses that `addresses` lists.
    pub(super) fn hold_with(
        ports: &[u16],
        addresses: fn() -> std::io::Result<Vec<SocketAddr>>,
    ) -> Result<Self, BoxError> {
        let mut holds = Holds {
            ports: ports.to_vec(),
            held: Vec::new(),
            wild: Vec::new(),
            addresses,
        };
        holds
            .hold_new()
            .map_err(|reason| SuperviseError::LoopbackPort { reason })?;
        let (stop, stopped) = mpsc::channel();
        let (breached, breach) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name("box-lockdown".into())
            .spawn(move || holds.watch(&stopped, breached))
            .map_err(|error| SuperviseError::LoopbackPort {
                reason: format!("starting the watcher of the agent's own ports: {error}"),
            })?;
        Ok(Self {
            _stop: stop,
            breach,
        })
    }

    /// The failure that stops the box once the watcher could not hold a port, or stopped; pending
    /// until then.
    pub(crate) async fn breached(&mut self) -> BoxError {
        let reason = (&mut self.breach).await.unwrap_or_else(|_| {
            // The watcher keeps its sender until the box ends, so a closed channel is a watcher
            // that died.
            "the watcher of the agent's own ports stopped".to_string()
        });
        SuperviseError::Lockdown { reason }.into()
    }
}

/// What the watcher holds.
struct Holds {
    /// The agent's own ports.
    ports: Vec<u16>,
    /// Each address and port that the box binds, and its socket.
    held: Vec<(SocketAddr, OwnedFd)>,
    /// The own ports whose wildcards the box binds, once their server listened.
    wild: Vec<u16>,
    /// The addresses of this Mac beyond the loopback, each with port 0.
    addresses: fn() -> std::io::Result<Vec<SocketAddr>>,
}

impl Holds {
    /// Look again until `stop` ends, or until a hold fails and `breached` carries why; on the way out
    /// every hold closes.
    fn watch(mut self, stop: &mpsc::Receiver<()>, breached: tokio::sync::oneshot::Sender<String>) {
        let routes = route_socket();
        let started = Instant::now();
        loop {
            if !matches!(stop.try_recv(), Err(mpsc::TryRecvError::Empty)) {
                return;
            }
            if let Err(reason) = self.hold_new().and_then(|()| self.hold_wildcards()) {
                let _ = breached.send(reason);
                break;
            }
            if self.wild.len() == self.ports.len() {
                break;
            }
            let interval = if started.elapsed() < QUICK_FOR {
                QUICK
            } else {
                SLOW
            };
            wait_for_a_route_change(routes.as_ref(), interval);
        }
        // Nothing left to look for: the holds stay until the run ends.
        let _ = stop.recv();
    }

    /// Bind each own port whose wildcards the box does not hold yet on each address that no hold
    /// covers yet.
    fn hold_new(&mut self) -> Result<(), String> {
        let addresses = self.list()?;
        for &port in &self.ports {
            // The port's wildcards cover every address, and a bind here would conflict with them.
            if !self.wild.contains(&port) {
                hold_each(&mut self.held, &addresses, port, false)?;
            }
        }
        Ok(())
    }

    /// The addresses of this Mac beyond the loopback, each with port 0.
    fn list(&self) -> Result<Vec<SocketAddr>, String> {
        (self.addresses)().map_err(|error| format!("listing this Mac's addresses: {error}"))
    }

    /// Bind `0.0.0.0` and `[::]` on each own port whose server now listens on `127.0.0.1`, then the
    /// port on each address once more; before the server listens, its own bind on `127.0.0.1` would
    /// conflict with the wildcards.
    fn hold_wildcards(&mut self) -> Result<(), String> {
        for &port in &self.ports {
            if self.wild.contains(&port) || !listens_on_loopback(port) {
                continue;
            }
            for address in [
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)),
                SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)),
            ] {
                // With the option, only the same address conflicts: the server's `127.0.0.1` and
                // the box's `[::1]` stay.
                let socket = bind(address, true).map_err(|error| {
                    format!("holding {address} for the agent's own port {port}: {error}")
                })?;
                self.held.push((address, socket));
            }
            // An address that appeared after the last look may carry a bind of the agent's with no
            // option, which wildcards with the option let stand.
            let addresses = self.list()?;
            hold_each(&mut self.held, &addresses, port, true)?;
            self.wild.push(port);
        }
        Ok(())
    }
}

/// Bind `port` on each of `addresses` that no hold in `held` covers yet, with `SO_REUSEADDR` when
/// `reuse`; an address that no socket may bind yet, such as a tentative IPv6 address, is left to a
/// later look or to the port's wildcards.
fn hold_each(
    held: &mut Vec<(SocketAddr, OwnedFd)>,
    addresses: &[SocketAddr],
    port: u16,
    reuse: bool,
) -> Result<(), String> {
    for &address in addresses {
        let mut address = address;
        address.set_port(port);
        if held.iter().any(|(held, _)| *held == address) {
            continue;
        }
        match bind(address, reuse) {
            Ok(socket) => held.push((address, socket)),
            Err(error) if error.raw_os_error() == Some(libc::EADDRNOTAVAIL) => {}
            Err(error) => {
                return Err(format!(
                    "holding {address} for the agent's own port {port}: {error}; another program \
                     may listen there, where another machine reaches it"
                ));
            }
        }
    }
    Ok(())
}

/// Whether a server answers on `127.0.0.1:<port>`.
fn listens_on_loopback(port: u16) -> bool {
    std::net::TcpStream::connect_timeout(
        &SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        Duration::from_millis(50),
    )
    .is_ok()
}

/// Each address of this Mac beyond `127.0.0.0/8` and `::1`, with port 0; an address added to the
/// loopback interface is one too.
fn addresses() -> std::io::Result<Vec<SocketAddr>> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `getifaddrs` fills `list`, which `freeifaddrs` releases below.
    if unsafe { libc::getifaddrs(&raw mut list) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut found = Vec::new();
    let mut entry = list;
    while !entry.is_null() {
        // SAFETY: `entry` is a node of the list that `getifaddrs` returned, live until it is freed.
        let interface = unsafe { &*entry };
        entry = interface.ifa_next;
        if interface.ifa_addr.is_null() {
            continue;
        }
        // SAFETY: `ifa_addr` is non-null, and its family names the shape of the address behind it.
        let address = unsafe {
            match i32::from((*interface.ifa_addr).sa_family) {
                libc::AF_INET => {
                    let ipv4 = &*interface.ifa_addr.cast::<libc::sockaddr_in>();
                    SocketAddr::from((Ipv4Addr::from(u32::from_be(ipv4.sin_addr.s_addr)), 0))
                }
                libc::AF_INET6 => {
                    let ipv6 = &*interface.ifa_addr.cast::<libc::sockaddr_in6>();
                    let (ip, scope) = without_embedded_scope(
                        Ipv6Addr::from(ipv6.sin6_addr.s6_addr),
                        ipv6.sin6_scope_id,
                    );
                    SocketAddr::V6(SocketAddrV6::new(ip, 0, 0, scope))
                }
                _ => continue,
            }
        };
        if !address.ip().is_loopback() {
            found.push(address);
        }
    }
    // SAFETY: `list` came from `getifaddrs` and is freed once.
    unsafe { libc::freeifaddrs(list) };
    found.sort();
    found.dedup();
    Ok(found)
}

/// `ip` and `scope`, with a link-local address's scope moved out of the address: the kernel's KAME
/// form carries it in the second 16-bit word, where a bind does not find the address.
fn without_embedded_scope(ip: Ipv6Addr, scope: u32) -> (Ipv6Addr, u32) {
    let mut segments = ip.segments();
    if !ip.is_unicast_link_local() || segments[1] == 0 {
        return (ip, scope);
    }
    let embedded = u32::from(segments[1]);
    segments[1] = 0;
    (
        Ipv6Addr::from(segments),
        if scope == 0 { embedded } else { scope },
    )
}

/// A TCP socket of the box bound to `address`, never listening; `reuse` sets `SO_REUSEADDR`, and
/// the IPv6 wildcard takes IPv6 alone, because XNU checks an IPv6 socket's bind of
/// `[::ffff:0.0.0.0]` only against the newest wildcard on the port, and lets it through when that
/// one is a dual-stack IPv6 socket.
fn bind(address: SocketAddr, reuse: bool) -> std::io::Result<OwnedFd> {
    let family = match address {
        SocketAddr::V4(_) => libc::AF_INET,
        SocketAddr::V6(_) => libc::AF_INET6,
    };
    // SAFETY: a new descriptor, owned at once.
    let socket = unsafe {
        let descriptor = libc::socket(family, libc::SOCK_STREAM, 0);
        if descriptor < 0 {
            return Err(std::io::Error::last_os_error());
        }
        OwnedFd::from_raw_fd(descriptor)
    };
    let descriptor = socket.as_raw_fd();
    // Close-on-exec, so the agent never receives a hold.
    // SAFETY: `descriptor` is open for the whole call.
    if unsafe { libc::fcntl(descriptor, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let set = |level: libc::c_int, name: libc::c_int| {
        let one: libc::c_int = 1;
        // SAFETY: `one` outlives the call, and the length is its size.
        let result = unsafe {
            libc::setsockopt(
                descriptor,
                level,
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
    };
    if reuse {
        set(libc::SOL_SOCKET, libc::SO_REUSEADDR)?;
    }
    if address.is_ipv6() && address.ip().is_unspecified() {
        set(libc::IPPROTO_IPV6, libc::IPV6_V6ONLY)?;
    }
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
                    descriptor,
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
                    descriptor,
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

/// A routing socket, which wakes the watcher when an address appears; `None` leaves the timer alone.
fn route_socket() -> Option<OwnedFd> {
    // SAFETY: a new descriptor, owned at once.
    unsafe {
        let descriptor = libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_UNSPEC);
        if descriptor < 0 {
            return None;
        }
        let socket = OwnedFd::from_raw_fd(descriptor);
        let nonblocking = libc::fcntl(descriptor, libc::F_SETFL, libc::O_NONBLOCK) == 0;
        let closed = libc::fcntl(descriptor, libc::F_SETFD, libc::FD_CLOEXEC) == 0;
        (nonblocking && closed).then_some(socket)
    }
}

/// Wait up to `interval` for a message on `routes`, then read every message that waits.
fn wait_for_a_route_change(routes: Option<&OwnedFd>, interval: Duration) {
    let Some(routes) = routes else {
        std::thread::sleep(interval);
        return;
    };
    let mut poll = libc::pollfd {
        fd: routes.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let timeout = libc::c_int::try_from(interval.as_millis()).unwrap_or(libc::c_int::MAX);
    // SAFETY: one `pollfd` that outlives the call.
    unsafe { libc::poll(&raw mut poll, 1, timeout) };
    let mut message = [0_u8; 2048];
    // SAFETY: `message` outlives each read, which writes at most its length.
    while unsafe { libc::read(poll.fd, message.as_mut_ptr().cast(), message.len()) } > 0 {}
}

/// What the tests of a box with an own port share.
#[cfg(test)]
pub(crate) mod testing {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    /// A TCP socket bound to `address` with no option, through tokio's conversion of the address,
    /// which shares nothing with the box's own `bind`.
    pub(crate) fn oracle_bind(address: SocketAddr) -> std::io::Result<tokio::net::TcpSocket> {
        let socket = if address.is_ipv4() {
            tokio::net::TcpSocket::new_v4()?
        } else {
            tokio::net::TcpSocket::new_v6()?
        };
        socket.bind(address)?;
        Ok(socket)
    }

    /// A port from 20000 to 32767, below the ports that macOS gives outgoing connections, that no
    /// socket uses on any address, since the two wildcard binds with no option together conflict
    /// with each of them, and that no other test of this process drew.
    pub(crate) fn a_free_port() -> u16 {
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
                .all(|wildcard| oracle_bind(wildcard).is_ok())
                .then_some(port)
            })
            .expect("a free port");
        drawn.push(port);
        port
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{a_free_port, oracle_bind};
    use super::*;

    /// Each address beyond `127.0.0.0/8` and `::1` that `ifconfig` prints, with `port`: a list
    /// apart from the `getifaddrs` one that the box holds.
    fn ifconfig_addresses(port: u16) -> Vec<SocketAddr> {
        let output = std::process::Command::new("/sbin/ifconfig")
            .output()
            .expect("ifconfig runs");
        let text = String::from_utf8(output.stdout).expect("ifconfig prints UTF-8");
        let mut found = Vec::new();
        for line in text.lines() {
            let words: Vec<&str> = line.split_whitespace().collect();
            // An address that the kernel lets no socket bind.
            let unusable = words
                .iter()
                .any(|word| matches!(*word, "tentative" | "duplicated" | "detached" | "anycast"));
            if !line.starts_with(char::is_whitespace) || unusable || words.len() < 2 {
                continue;
            }
            let address = match words[0] {
                "inet" => {
                    SocketAddr::from((words[1].parse::<Ipv4Addr>().expect("an IPv4 address"), port))
                }
                "inet6" => {
                    let ip = words[1]
                        .split('%')
                        .next()
                        .unwrap_or_default()
                        .parse::<Ipv6Addr>()
                        .expect("an IPv6 address");
                    let scope = words
                        .iter()
                        .position(|word| *word == "scopeid")
                        .map_or(0, |at| {
                            u32::from_str_radix(words[at + 1].trim_start_matches("0x"), 16)
                                .expect("a scope id")
                        });
                    SocketAddr::V6(SocketAddrV6::new(ip, port, 0, scope))
                }
                _ => continue,
            };
            if !address.ip().is_loopback() {
                found.push(address);
            }
        }
        found
    }

    /// The addresses of [`ifconfig_addresses`] that a socket binds now; it fails when `ifconfig`
    /// lists an IPv6 address and none binds, so that a wrong scope cannot pass for no IPv6.
    fn bindable(port: u16) -> Vec<SocketAddr> {
        let listed = ifconfig_addresses(port);
        let open: Vec<SocketAddr> = listed
            .iter()
            .copied()
            .filter(|address| match oracle_bind(*address) {
                Ok(_) => true,
                // No socket may bind it, so no program can listen there either.
                Err(error) if error.raw_os_error() == Some(libc::EADDRNOTAVAIL) => false,
                Err(error) => panic!("{address} is free before the box: {error}"),
            })
            .collect();
        assert!(
            !listed.iter().any(SocketAddr::is_ipv6) || open.iter().any(SocketAddr::is_ipv6),
            "ifconfig lists IPv6 addresses beyond the loopback, and none binds: {listed:?}"
        );
        open
    }

    /// A socket that listens on `address`, bound with no option, as the agent's server binds.
    fn listening(address: SocketAddr) -> OwnedFd {
        let socket = bind(address, false)
            .unwrap_or_else(|error| panic!("the agent's server binds {address}: {error}"));
        // SAFETY: `socket` is open for the call.
        let listened = unsafe { libc::listen(socket.as_raw_fd(), 1) };
        assert_eq!(listened, 0, "the agent's server listens on {address}");
        socket
    }

    /// Whether a bind of `address` with `SO_REUSEADDR` conflicts, as it does with a socket on that
    /// exact address alone.
    fn exactly_held(address: SocketAddr) -> bool {
        let socket = if address.is_ipv4() {
            tokio::net::TcpSocket::new_v4()
        } else {
            tokio::net::TcpSocket::new_v6()
        }
        .expect("a socket");
        socket.set_reuseaddr(true).expect("SO_REUSEADDR");
        socket
            .bind(address)
            .err()
            .and_then(|error| error.raw_os_error())
            == Some(libc::EADDRINUSE)
    }

    /// Whether `lsof` lists an IPv4 and an IPv6 socket of this process on `*:<port>`.
    fn wildcards_held(port: u16) -> bool {
        let output = std::process::Command::new("/usr/sbin/lsof")
            .args(["-nP", "-a", "-p", &std::process::id().to_string()])
            .arg(format!("-iTCP:{port}"))
            .arg("-Ftn")
            .output()
            .expect("lsof runs");
        let text = String::from_utf8_lossy(&output.stdout);
        let lines: Vec<&str> = text.lines().collect();
        let name = format!("n*:{port}");
        ["tIPv4", "tIPv6"].iter().all(|family| {
            lines
                .windows(2)
                .any(|pair| pair[0] == *family && pair[1] == name)
        })
    }

    /// **Each own port is held on every address that `ifconfig` lists beyond `127.0.0.0/8` and
    /// `::1`, IPv6 link-local ones too, until the hold drops**, and `127.0.0.1` stays free for the
    /// server.
    #[test]
    fn an_own_port_is_held_on_every_address_beyond_the_loopback() {
        let port = a_free_port();
        let open = bindable(port);
        if open.is_empty() {
            println!("skipping: this Mac has no address beyond the loopback");
            return;
        }
        let lockdown = Lockdown::hold(&[port]).expect("the holds");
        for address in &open {
            let refused = oracle_bind(*address)
                .err()
                .and_then(|error| error.raw_os_error());
            assert_eq!(
                refused,
                Some(libc::EADDRINUSE),
                "a bind with no option of {address} conflicts with the hold"
            );
        }
        let server = bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port)), false);
        assert!(server.is_ok(), "the agent's server binds 127.0.0.1:{port}");
        drop(server);
        drop(lockdown);
        let released = (0..50).any(|_| {
            std::thread::sleep(QUICK);
            open.iter().all(|address| oracle_bind(*address).is_ok())
        });
        assert!(released, "the holds close when the box ends");
    }

    /// **An address that no socket may bind yet leaves the start alone**; it stays out of the
    /// holds, so each later look tries it again.
    #[test]
    fn an_address_that_no_socket_may_bind_yet_leaves_the_start_alone() {
        fn absent() -> std::io::Result<Vec<SocketAddr>> {
            // TEST-NET-1, on no interface of this Mac.
            Ok(vec![SocketAddr::from(([192, 0, 2, 1], 0))])
        }
        Lockdown::hold_with(&[a_free_port()], absent).expect("the start goes on");
    }

    /// **A link-local address in the kernel's KAME form gives up its embedded scope**, which
    /// becomes its scope id; macOS 26 lists link-local addresses without it.
    #[test]
    fn a_kame_link_local_address_gives_up_its_embedded_scope() {
        let address = |text: &str| text.parse::<Ipv6Addr>().expect("an IPv6 address");
        let clean = address("fe80::1c2b:3c4d:5e6f:7a8b");
        assert_eq!(
            without_embedded_scope(address("fe80:e::1c2b:3c4d:5e6f:7a8b"), 0),
            (clean, 14)
        );
        assert_eq!(
            without_embedded_scope(address("fe80:e::1c2b:3c4d:5e6f:7a8b"), 7),
            (clean, 7),
            "a scope id the kernel sets wins over the embedded one"
        );
        assert_eq!(without_embedded_scope(clean, 14), (clean, 14));
        let global = address("2001:db8:1::5");
        assert_eq!(without_embedded_scope(global, 0), (global, 0));
    }

    /// **The wildcards wait for the agent's server**: before it listens, its bind of `127.0.0.1`
    /// with no option still works. Once it listens, the box holds both wildcards, and an IPv6
    /// socket's bind of `[::ffff:0.0.0.0]` conflicts too.
    #[test]
    fn the_wildcards_wait_for_the_agents_server() {
        fn none() -> std::io::Result<Vec<SocketAddr>> {
            Ok(Vec::new())
        }
        let port = a_free_port();
        let mut holds = Holds {
            ports: vec![port],
            held: Vec::new(),
            wild: Vec::new(),
            addresses: none,
        };
        holds.hold_wildcards().expect("no server yet");
        let _server = listening(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
        holds.hold_wildcards().expect("the server listens");
        for wildcard in [
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)),
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)),
        ] {
            assert!(exactly_held(wildcard), "the box holds {wildcard}");
        }
        let mapped = SocketAddr::from((Ipv4Addr::UNSPECIFIED.to_ipv6_mapped(), port));
        let refused = oracle_bind(mapped)
            .err()
            .and_then(|error| error.raw_os_error());
        assert_eq!(refused, Some(libc::EADDRINUSE), "a bind of {mapped}");
    }

    /// **An address that appears after one own port's wildcards are held is held for the other
    /// port alone**: a bind of the first port there would conflict with the box's own wildcard.
    #[test]
    fn a_new_address_is_held_for_the_ports_without_wildcards() {
        // `[::1]` stands in for the new address, which appears once the wildcards are held.
        static APPEARED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        fn appeared() -> std::io::Result<Vec<SocketAddr>> {
            Ok(if APPEARED.load(std::sync::atomic::Ordering::SeqCst) {
                vec![SocketAddr::from((Ipv6Addr::LOCALHOST, 0))]
            } else {
                Vec::new()
            })
        }
        let served = a_free_port();
        let waiting = std::iter::repeat_with(a_free_port)
            .find(|port| *port != served)
            .expect("a second port");
        let mut holds = Holds {
            ports: vec![served, waiting],
            held: Vec::new(),
            wild: Vec::new(),
            addresses: appeared,
        };
        let _server = listening(SocketAddr::from((Ipv4Addr::LOCALHOST, served)));
        holds.hold_wildcards().expect("the first port's wildcards");
        APPEARED.store(true, std::sync::atomic::Ordering::SeqCst);
        holds.hold_new().expect("the address that appeared");
        assert!(
            exactly_held(SocketAddr::from((Ipv6Addr::LOCALHOST, waiting))),
            "the box holds [::1]:{waiting}"
        );
    }

    /// **An address that appears with the port already bound by another socket breaches the
    /// lockdown**, with the code that stops the box.
    #[tokio::test]
    async fn an_address_the_box_cannot_hold_breaches_the_lockdown() {
        static APPEARED: std::sync::OnceLock<Vec<SocketAddr>> = std::sync::OnceLock::new();
        fn listed() -> std::io::Result<Vec<SocketAddr>> {
            Ok(APPEARED.get().cloned().unwrap_or_default())
        }
        let port = a_free_port();
        let mut lockdown = Lockdown::hold_with(&[port], listed).expect("no address yet");
        let _other = oracle_bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
            .expect("another program binds the address first");
        APPEARED
            .set(vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))])
            .expect("set once");
        let breach = tokio::time::timeout(Duration::from_secs(5), lockdown.breached())
            .await
            .expect("the watcher reports the breach");
        assert_eq!(breach.code(), ::diagnostics::Code::B0707.into(), "{breach}");
        assert!(
            breach
                .to_string()
                .contains(&format!("holding 127.0.0.1:{port}")),
            "the breach names the address and port: {breach}"
        );
    }

    /// **An address that appears after the watcher's last look, and that the agent binds the port on
    /// first, breaches the lockdown once the wildcards are held**: the wildcards set `SO_REUSEADDR`,
    /// so they let that bind stand, and the box looks at the addresses once more.
    #[test]
    fn an_address_bound_before_the_wildcards_breaches_the_lockdown() {
        static APPEARED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        fn listed() -> std::io::Result<Vec<SocketAddr>> {
            Ok(if APPEARED.load(std::sync::atomic::Ordering::SeqCst) {
                vec![SocketAddr::from((Ipv6Addr::LOCALHOST, 0))]
            } else {
                Vec::new()
            })
        }
        let port = a_free_port();
        let mut holds = Holds {
            ports: vec![port],
            held: Vec::new(),
            wild: Vec::new(),
            addresses: listed,
        };
        holds.hold_new().expect("no address yet");
        let _server = listening(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
        APPEARED.store(true, std::sync::atomic::Ordering::SeqCst);
        let _agent = oracle_bind(SocketAddr::from((Ipv6Addr::LOCALHOST, port)))
            .expect("the agent binds the port on the address that appeared");
        let refused = holds
            .hold_wildcards()
            .expect_err("the agent's bind there breaches the lockdown");
        assert!(
            refused.contains(&format!("holding [::1]:{port}")),
            "{refused}"
        );
    }

    /// **A failed bind of a wildcard breaches the lockdown**: another socket on `0.0.0.0` itself
    /// refuses the box's hold.
    #[test]
    fn a_wildcard_the_box_cannot_hold_breaches_the_lockdown() {
        fn none() -> std::io::Result<Vec<SocketAddr>> {
            Ok(Vec::new())
        }
        let port = a_free_port();
        let mut holds = Holds {
            ports: vec![port],
            held: Vec::new(),
            wild: Vec::new(),
            addresses: none,
        };
        let _server = listening(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
        let other = tokio::net::TcpSocket::new_v4().expect("a socket");
        other.set_reuseaddr(true).expect("SO_REUSEADDR");
        other
            .bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)))
            .expect("another program binds the wildcard first");
        let refused = holds
            .hold_wildcards()
            .expect_err("the box cannot hold 0.0.0.0");
        assert!(
            refused.contains(&format!("holding 0.0.0.0:{port}")),
            "{refused}"
        );
    }

    /// **A watcher with every wildcard held keeps watching quietly**: no breach comes while the
    /// box runs on.
    #[tokio::test]
    async fn a_watcher_with_every_wildcard_held_reports_no_breach() {
        let port = a_free_port();
        let mut lockdown = Lockdown::hold(&[port]).expect("the holds");
        let _server = listening(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
        let held = (0..100).any(|_| {
            std::thread::sleep(QUICK);
            wildcards_held(port)
        });
        assert!(held, "the box holds 0.0.0.0:{port} and [::]:{port}");
        let quiet = tokio::time::timeout(Duration::from_millis(300), lockdown.breached()).await;
        assert!(
            quiet.is_err(),
            "no breach: {:?}",
            quiet.map(|breach| breach.to_string())
        );
    }

    /// **A watcher that stops breaches the lockdown**, so that no box runs on unwatched.
    #[tokio::test]
    async fn a_watcher_that_stops_breaches_the_lockdown() {
        static LOOKS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        fn listed() -> std::io::Result<Vec<SocketAddr>> {
            if LOOKS.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 0 {
                panic!("the watcher dies at its first look, as this test plants");
            }
            Ok(Vec::new())
        }
        let mut lockdown = Lockdown::hold_with(&[a_free_port()], listed).expect("the start's look");
        let breach = tokio::time::timeout(Duration::from_secs(5), lockdown.breached())
            .await
            .expect("the watcher's end is a breach");
        assert_eq!(breach.code(), ::diagnostics::Code::B0707.into(), "{breach}");
    }
}
