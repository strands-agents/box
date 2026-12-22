//! The agent's own ports on macOS, which the box holds on every IPv4 address but `127.0.0.1` while it
//! runs.
//!
//! | When | What the box binds, never listening | Why |
//! | --- | --- | --- |
//! | First | each port on `0.0.0.0`, let go at once | the bind conflicts with every IPv4 socket on the port, so a port in use refuses the start |
//! | Before the agent starts | each port on each IPv4 address beyond the loopback | a bind rule names a port on every address, so a box program could listen where another machine reaches it |
//! | When an address appears, until the port's server listens | the port on that address, or the box stops | no hold covers the new address yet |
//! | Once the port's server listens on `127.0.0.1` | `0.0.0.0`, then the port on each address once more, or the box stops | a later bind of the port conflicts on every address, a new one too, so nothing is left to watch |

use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use tokio::net::TcpSocket;

use crate::error::{BoxError, SuperviseError};

/// How long the watcher waits between looks while the agent's server starts.
const QUICK: Duration = Duration::from_millis(20);

/// How long the watcher waits between looks once the server has taken longer than `QUICK_FOR`.
const SLOW: Duration = Duration::from_millis(250);

/// How long the watcher looks every `QUICK`.
const QUICK_FOR: Duration = Duration::from_secs(10);

/// Lists this host's IPv4 addresses beyond the loopback.
type Addresses = fn() -> std::io::Result<Vec<Ipv4Addr>>;

/// The box's holds of the agent's own ports, kept by a watcher thread until the run ends.
pub(crate) struct OwnPorts {
    /// Dropped to end the watcher, which then closes every hold.
    _stop: mpsc::Sender<()>,
    /// Why the watcher could not hold a port, once.
    breach: tokio::sync::oneshot::Receiver<String>,
}

impl OwnPorts {
    /// Hold each of `ports` until the run ends, or refuse the start; there is nothing to hold on
    /// Linux, where the agent's network namespace has a loopback of its own.
    pub(crate) fn hold(ports: &[u16]) -> Result<Option<Self>, BoxError> {
        if ports.is_empty() || !cfg!(target_os = "macos") {
            return Ok(None);
        }
        let held = Self::hold_with(ports, addresses)?;
        for port in ports {
            ::diagnostics::diag!(
                B0706,
                "[agent] the agent's own port {port} is on 127.0.0.1; box holds it on every other \
                 IPv4 address of this Mac until the run ends, and no relay reaches it"
            );
        }
        Ok(Some(held))
    }

    /// [`hold`](Self::hold), with the addresses that `addresses` lists.
    pub(crate) fn hold_with(ports: &[u16], addresses: Addresses) -> Result<Self, BoxError> {
        let refuse = |reason: String| SuperviseError::LoopbackPort { reason };
        let listed = list(addresses).map_err(refuse)?;
        let ports = ports
            .iter()
            .map(|&number| Port::taken_at_start(number, &listed))
            .collect::<Result<Vec<_>, _>>()
            .map_err(refuse)?;
        let watch = Watch { ports, addresses };
        let (stop, stopped) = mpsc::channel();
        let (breached, breach) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name("box-own-ports".into())
            .spawn(move || watch.run(&stopped, breached))
            .map_err(|error| {
                refuse(format!(
                    "starting the watcher of the agent's own ports: {error}"
                ))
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
        SuperviseError::UnheldLoopbackPort { reason }.into()
    }
}

/// What the watcher thread holds and looks at.
struct Watch {
    ports: Vec<Port>,
    addresses: Addresses,
}

impl Watch {
    /// Look again until `stop` ends, or until a hold fails and `breached` carries why; on the way out
    /// every hold closes.
    fn run(mut self, stop: &mpsc::Receiver<()>, breached: tokio::sync::oneshot::Sender<String>) {
        let routes = route_socket();
        let started = Instant::now();
        while self.ports.iter().any(|port| port.wildcard.is_none()) {
            if !matches!(stop.try_recv(), Err(mpsc::TryRecvError::Empty)) {
                return;
            }
            if let Err(reason) = self
                .hold_addresses()
                .and_then(|()| self.hold_served_wildcards())
            {
                let _ = breached.send(reason);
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

    /// Hold each port that has no wildcard yet on each address that no hold covers yet.
    fn hold_addresses(&mut self) -> Result<(), String> {
        let addresses = list(self.addresses)?;
        self.ports
            .iter_mut()
            .filter(|port| port.wildcard.is_none())
            .try_for_each(|port| port.hold_each(&addresses))
    }

    /// Hold the wildcard of each port whose server now listens on `127.0.0.1`, then the port on each
    /// address once more; before the server listens, its own bind would conflict with the wildcard.
    fn hold_served_wildcards(&mut self) -> Result<(), String> {
        for port in &mut self.ports {
            if port.wildcard.is_some() || !listens_on_loopback(port.number) {
                continue;
            }
            port.hold_wildcard()?;
            // The wildcard lets stand an earlier bind of the agent's on an address that appeared
            // after the last look.
            port.hold_each(&list(self.addresses)?)?;
        }
        Ok(())
    }
}

fn list(addresses: Addresses) -> Result<Vec<Ipv4Addr>, String> {
    addresses().map_err(|error| format!("listing this Mac's addresses: {error}"))
}

/// One own port, and the box's sockets on it.
struct Port {
    number: u16,
    /// The box's socket on each address beyond the loopback.
    held: Vec<(Ipv4Addr, TcpSocket)>,
    /// The box's socket on `0.0.0.0`, once the port's server listens.
    wildcard: Option<TcpSocket>,
}

impl Port {
    fn new(number: u16) -> Self {
        Self {
            number,
            held: Vec::new(),
            wildcard: None,
        }
    }

    /// The port held on each of `addresses`, or why it is in use.
    fn taken_at_start(number: u16, addresses: &[Ipv4Addr]) -> Result<Self, String> {
        // With no option this bind conflicts with every IPv4 socket on the port.
        bound(Ipv4Addr::UNSPECIFIED, number, false).map_err(|error| {
            format!(
                "the agent's own port {number} is in use: {error}; another program has it, or a \
                 connection that closed on it waits in the kernel, for up to 30 seconds"
            )
        })?;
        let mut port = Self::new(number);
        port.hold_each(addresses)?;
        Ok(port)
    }

    /// Bind the port on each of `addresses` that no hold covers yet.
    fn hold_each(&mut self, addresses: &[Ipv4Addr]) -> Result<(), String> {
        for &address in addresses {
            if self.held.iter().any(|(held, _)| *held == address) {
                continue;
            }
            match self.bind(address) {
                Ok(socket) => self.held.push((address, socket)),
                // Gone since the list was read.
                Err(error) if error.raw_os_error() == Some(libc::EADDRNOTAVAIL) => {}
                Err(error) => return Err(self.unheld(address, &error)),
            }
        }
        Ok(())
    }

    fn hold_wildcard(&mut self) -> Result<(), String> {
        let socket = self
            .bind(Ipv4Addr::UNSPECIFIED)
            .map_err(|error| self.unheld(Ipv4Addr::UNSPECIFIED, &error))?;
        self.wildcard = Some(socket);
        Ok(())
    }

    /// Bind the port on `address`, with `SO_REUSEADDR` only for and beside the wildcard: with it, the
    /// same address alone conflicts, so the server's `127.0.0.1` and the other holds stay.
    fn bind(&self, address: Ipv4Addr) -> std::io::Result<TcpSocket> {
        let reuse = address.is_unspecified() || self.wildcard.is_some();
        bound(address, self.number, reuse)
    }

    fn unheld(&self, address: Ipv4Addr, error: &std::io::Error) -> String {
        format!(
            "holding {address}:{0} for the agent's own port {0}: {error}; without that hold another \
             machine could reach a program there",
            self.number
        )
    }
}

/// A TCP socket bound to `address` at `port`, never listening, with `SO_REUSEADDR` when `reuse`.
fn bound(address: Ipv4Addr, port: u16, reuse: bool) -> std::io::Result<TcpSocket> {
    let socket = TcpSocket::new_v4()?;
    if reuse {
        socket.set_reuseaddr(true)?;
    }
    socket.bind(SocketAddr::from((address, port)))?;
    Ok(socket)
}

/// Whether a server answers on `127.0.0.1:<port>`.
fn listens_on_loopback(port: u16) -> bool {
    std::net::TcpStream::connect_timeout(
        &SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        Duration::from_millis(50),
    )
    .is_ok()
}

/// Each IPv4 address of this host beyond `127.0.0.0/8`; one added to the loopback interface is one
/// too.
fn addresses() -> std::io::Result<Vec<Ipv4Addr>> {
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
        // SAFETY: `ifa_addr` is non-null, and `AF_INET` names the shape of the address behind it.
        let address = unsafe {
            if i32::from((*interface.ifa_addr).sa_family) != libc::AF_INET {
                continue;
            }
            let ipv4 = &*interface.ifa_addr.cast::<libc::sockaddr_in>();
            Ipv4Addr::from(u32::from_be(ipv4.sin_addr.s_addr))
        };
        if !address.is_loopback() {
            found.push(address);
        }
    }
    // SAFETY: `list` came from `getifaddrs` and is freed once.
    unsafe { libc::freeifaddrs(list) };
    found.sort_unstable();
    found.dedup();
    Ok(found)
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
#[cfg(all(test, target_os = "macos"))]
pub(crate) mod testing {
    use std::net::Ipv4Addr;

    use tokio::net::TcpSocket;

    /// A socket of another program's, bound to `address` at `port` with no option.
    pub(crate) fn taken(address: Ipv4Addr, port: u16) -> std::io::Result<TcpSocket> {
        super::bound(address, port, false)
    }

    /// A port from 20000 to 32767, below the ports that macOS gives outgoing connections, that no
    /// IPv4 socket uses and that no other test of this process drew.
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
                (!drawn.contains(&port) && taken(Ipv4Addr::UNSPECIFIED, port).is_ok())
                    .then_some(port)
            })
            .expect("a free port");
        drawn.push(port);
        port
    }
}

#[cfg(test)]
mod tests {
    /// **A box holds a port only on macOS and only when the agent names one**: elsewhere the agent has a
    /// loopback of its own, and a box with holds gives its agent no time to stop.
    #[test]
    fn a_box_holds_nothing_without_a_port_or_off_macos() {
        let holds = |ports: &[u16]| {
            super::OwnPorts::hold(ports)
                .expect("nothing to refuse")
                .is_some()
        };
        assert!(!holds(&[]), "no port, no hold");
        if !cfg!(target_os = "macos") {
            assert!(!holds(&[30123]), "no hold off macOS");
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod macos_tests {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

    use super::testing::{a_free_port, taken};
    use super::*;

    const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;
    const WILDCARD: Ipv4Addr = Ipv4Addr::UNSPECIFIED;

    fn no_address() -> std::io::Result<Vec<Ipv4Addr>> {
        Ok(Vec::new())
    }

    fn watch(ports: &[u16], addresses: Addresses) -> Watch {
        Watch {
            ports: ports.iter().copied().map(Port::new).collect(),
            addresses,
        }
    }

    /// The agent's server: a socket bound to `127.0.0.1` with no option, and listening.
    fn a_server(port: u16) -> TcpSocket {
        let server = taken(LOOPBACK, port).expect("the agent's server binds 127.0.0.1");
        // SAFETY: `server` is open for the call.
        let listened = unsafe { libc::listen(server.as_raw_fd(), 1) };
        assert_eq!(listened, 0, "the agent's server listens");
        server
    }

    /// Whether a bind conflicts: with every socket on the port when `reuse` is false, and with one on
    /// the exact address alone when it is true.
    fn conflicts(address: Ipv4Addr, port: u16, reuse: bool) -> bool {
        bound(address, port, reuse)
            .err()
            .and_then(|error| error.raw_os_error())
            == Some(libc::EADDRINUSE)
    }

    /// Each IPv4 address beyond `127.0.0.0/8` that `ifconfig` prints: a list apart from the
    /// `getifaddrs` one that the box holds.
    fn ifconfig_addresses() -> Vec<Ipv4Addr> {
        let output = std::process::Command::new("/sbin/ifconfig")
            .output()
            .expect("ifconfig runs");
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter_map(|line| line.trim_start().strip_prefix("inet "))
            .map(|rest| {
                let address = rest.split_whitespace().next().unwrap_or_default();
                address.parse().expect("an IPv4 address")
            })
            .filter(|address: &Ipv4Addr| !address.is_loopback())
            .collect()
    }

    /// **Before the agent starts, the box holds its port on every IPv4 address that `ifconfig` lists
    /// beyond the loopback**, and `127.0.0.1` stays free for the agent's server.
    #[test]
    fn a_port_is_held_beyond_the_loopback_before_the_agent_starts() {
        let listed = ifconfig_addresses();
        if listed.is_empty() {
            println!("skipping: this Mac has no IPv4 address beyond the loopback");
            return;
        }
        let number = a_free_port();
        let addresses = addresses().expect("this Mac's addresses");
        let _held = Port::taken_at_start(number, &addresses).expect("the port is free");
        for &address in &listed {
            assert!(conflicts(address, number, true), "the box holds {address}");
        }
        taken(LOOPBACK, number).expect("the agent's server binds 127.0.0.1");
    }

    /// **A port that any IPv4 socket uses refuses the start**, whatever the address: a listener on
    /// `127.0.0.1`, a dual-stack listener on `[::]`, which answers IPv4 callers too, and the port of
    /// a connection that closed and still waits in the kernel.
    #[test]
    fn a_port_in_use_refuses_the_start() {
        let refused = |port: u16, user: &str| {
            let refusal = OwnPorts::hold_with(&[port], no_address)
                .err()
                .unwrap_or_else(|| panic!("{user} refuses the start"));
            assert_eq!(refusal.code(), ::diagnostics::Code::B0705.into(), "{user}");
        };
        let port = a_free_port();
        let _server = a_server(port);
        refused(port, "a listener on 127.0.0.1");

        let port = a_free_port();
        let dual = TcpSocket::new_v6().expect("an IPv6 socket");
        let anywhere = SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port));
        dual.bind(anywhere).expect("another program binds [::]");
        refused(port, "a dual-stack [::]");

        let listener = std::net::TcpListener::bind((LOOPBACK, 0)).expect("a listener");
        let server = listener.local_addr().expect("its address");
        let client = std::net::TcpStream::connect(server).expect("a connection");
        let port = client.local_addr().expect("its address").port();
        let (accepted, _) = listener.accept().expect("the server accepts");
        // The side that closes first keeps the port until the kernel's wait ends.
        drop(client);
        drop(accepted);
        refused(port, "a closed connection");
    }

    /// **An address that went away since the list was read leaves the start alone.**
    #[test]
    fn an_address_that_is_gone_leaves_the_start_alone() {
        fn gone() -> std::io::Result<Vec<Ipv4Addr>> {
            // TEST-NET-1, on no interface of this Mac.
            Ok(vec![Ipv4Addr::new(192, 0, 2, 1)])
        }
        OwnPorts::hold_with(&[a_free_port()], gone).expect("the start goes on");
    }

    /// **The wildcard waits for the agent's server**: before it listens, its bind of `127.0.0.1` with
    /// no option still works, and once it listens the box holds `0.0.0.0`.
    #[test]
    fn the_wildcard_waits_for_the_agents_server() {
        let port = a_free_port();
        let mut watch = watch(&[port], no_address);
        watch.hold_served_wildcards().expect("no server yet");
        let _server = a_server(port);
        watch.hold_served_wildcards().expect("the server listens");
        assert!(conflicts(WILDCARD, port, true), "the box holds 0.0.0.0");
    }

    /// **Each port gets its wildcard by its own server**, and an address that appears then is held for
    /// the other port alone: a bind of the served one there would conflict with its server.
    #[test]
    fn a_new_address_is_held_for_the_ports_without_a_wildcard() {
        // `127.0.0.1` stands in for the address that appears.
        static APPEARED: AtomicBool = AtomicBool::new(false);
        fn appeared() -> std::io::Result<Vec<Ipv4Addr>> {
            Ok(APPEARED
                .load(SeqCst)
                .then_some(LOOPBACK)
                .into_iter()
                .collect())
        }
        let (waiting, served) = (a_free_port(), a_free_port());
        let mut watch = watch(&[waiting, served], appeared);
        let _server = a_server(served);
        watch.hold_served_wildcards().expect("the one wildcard");
        assert!(conflicts(WILDCARD, served, true), "the box holds it");
        APPEARED.store(true, SeqCst);
        watch.hold_addresses().expect("the address that appeared");
        assert!(conflicts(LOOPBACK, waiting, true), "the box holds it");
    }

    /// **An address that appears with one port already bound by another socket stops the box**, which
    /// keeps every other hold until the run ends.
    #[tokio::test]
    async fn an_address_the_box_cannot_hold_stops_the_box() {
        // `127.0.0.1` stands in for the address that appears.
        static APPEARED: AtomicBool = AtomicBool::new(false);
        fn appeared() -> std::io::Result<Vec<Ipv4Addr>> {
            Ok(APPEARED
                .load(SeqCst)
                .then_some(LOOPBACK)
                .into_iter()
                .collect())
        }
        let (free, bound_first) = (a_free_port(), a_free_port());
        let mut held = OwnPorts::hold_with(&[free, bound_first], appeared).expect("the start");
        // Bound and not listening, so the watcher sees no server.
        let _other = taken(LOOPBACK, bound_first).expect("a box program binds it first");
        APPEARED.store(true, SeqCst);
        let breach = tokio::time::timeout(Duration::from_secs(5), held.breached())
            .await
            .expect("the watcher reports it");
        assert_eq!(breach.code(), ::diagnostics::Code::B0707.into(), "{breach}");
        let named = format!("holding 127.0.0.1:{bound_first}");
        assert!(breach.to_string().contains(&named), "{breach}");
        assert!(conflicts(LOOPBACK, free, true), "the other hold stays");
    }

    /// **An address that the agent bound just before the wildcard fails the hold**: the wildcard sets
    /// `SO_REUSEADDR` and lets that bind stand, so the box looks at the addresses once more.
    #[test]
    fn an_address_bound_before_the_wildcard_fails_the_hold() {
        // The server's own bind stands in for the agent's bind on the address that appeared.
        fn appeared() -> std::io::Result<Vec<Ipv4Addr>> {
            Ok(vec![LOOPBACK])
        }
        let port = a_free_port();
        let mut watch = watch(&[port], appeared);
        let _server = a_server(port);
        let refused = watch
            .hold_served_wildcards()
            .expect_err("the bind there fails the hold");
        assert!(
            refused.contains(&format!("holding 127.0.0.1:{port}")),
            "{refused}"
        );
    }

    /// **A wildcard that another socket holds fails the hold.**
    #[test]
    fn a_wildcard_the_box_cannot_hold_fails_the_hold() {
        let port = a_free_port();
        let mut watch = watch(&[port], no_address);
        let _server = a_server(port);
        let _other = bound(WILDCARD, port, true).expect("another program binds the wildcard");
        let refused = watch
            .hold_served_wildcards()
            .expect_err("the box cannot hold 0.0.0.0");
        assert!(
            refused.contains(&format!("holding 0.0.0.0:{port}")),
            "{refused}"
        );
    }

    /// **The watcher holds the wildcard of each port as its server starts, in any order, then stays
    /// quiet and keeps the holds until the box drops them.**
    #[tokio::test]
    async fn the_watcher_holds_each_wildcard_until_the_run_ends() {
        static LOOKS: AtomicUsize = AtomicUsize::new(0);
        fn counted() -> std::io::Result<Vec<Ipv4Addr>> {
            LOOKS.fetch_add(1, SeqCst);
            Ok(Vec::new())
        }
        // The watcher looks no more once it holds every wildcard. A probe of a wildcard before that
        // could meet the watcher's own bind.
        let looks_end = || {
            (0..50).any(|_| {
                let before = LOOKS.load(SeqCst);
                std::thread::sleep(QUICK * 10);
                LOOKS.load(SeqCst) == before
            })
        };
        let (first, second) = (a_free_port(), a_free_port());
        let mut held = OwnPorts::hold_with(&[first, second], counted).expect("the holds");
        let _second = a_server(second);
        std::thread::sleep(QUICK * 5);
        let looked = LOOKS.load(SeqCst);
        std::thread::sleep(QUICK * 10);
        assert!(LOOKS.load(SeqCst) > looked, "it goes on for the other port");
        let _first = a_server(first);
        assert!(looks_end(), "the watcher is done once both listen");
        for port in [first, second] {
            assert!(
                conflicts(WILDCARD, port, true),
                "the box holds 0.0.0.0:{port}"
            );
        }
        let quiet = tokio::time::timeout(QUICK * 5, held.breached()).await;
        assert!(quiet.is_err(), "no failure while the box runs on");
        drop(held);
        let released = (0..50).any(|_| {
            std::thread::sleep(QUICK);
            !conflicts(WILDCARD, first, true)
        });
        assert!(released, "the holds close when the box ends");
    }

    /// **A watcher that dies, or cannot list the addresses, stops the box**, so that no box runs on
    /// unwatched.
    #[tokio::test]
    async fn a_watcher_that_cannot_look_stops_the_box() {
        static DYING: AtomicUsize = AtomicUsize::new(0);
        fn dies() -> std::io::Result<Vec<Ipv4Addr>> {
            assert_eq!(
                DYING.fetch_add(1, SeqCst),
                0,
                "the watcher dies, as planted"
            );
            Ok(Vec::new())
        }
        static BLIND: AtomicUsize = AtomicUsize::new(0);
        fn fails() -> std::io::Result<Vec<Ipv4Addr>> {
            match BLIND.fetch_add(1, SeqCst) {
                0 => Ok(Vec::new()),
                _ => Err(std::io::Error::other("no list, as planted")),
            }
        }
        for (addresses, said) in [(dies as Addresses, "watcher"), (fails, "listing")] {
            let mut held = OwnPorts::hold_with(&[a_free_port()], addresses).expect("the start");
            let breach = tokio::time::timeout(Duration::from_secs(5), held.breached())
                .await
                .expect("the box stops");
            assert_eq!(breach.code(), ::diagnostics::Code::B0707.into(), "{breach}");
            assert!(breach.to_string().contains(said), "{breach}");
        }
    }

    /// **A route change ends the watcher's wait early, and one message ends one wait.**
    #[test]
    fn a_route_change_ends_one_wait() {
        assert!(
            route_socket().is_some(),
            "macOS gives the box a routing socket"
        );
        let (mut kernel, routes) = std::os::unix::net::UnixStream::pair().expect("a socket pair");
        routes.set_nonblocking(true).expect("as the routing socket");
        let routes = OwnedFd::from(routes);
        kernel.write_all(b"an address appeared").expect("a message");
        let waited = |interval| {
            let started = Instant::now();
            wait_for_a_route_change(Some(&routes), interval);
            started.elapsed()
        };
        assert!(waited(Duration::from_secs(20)) < Duration::from_secs(10));
        assert!(waited(QUICK * 2) >= QUICK * 2, "the message is read once");
    }
}
