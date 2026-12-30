//! The agent's own ports on macOS, which the box holds on every IPv4 address but `127.0.0.1` while it
//! runs; `docs/design/macos-enforcement.md` says when it binds what, and why.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use tokio::net::TcpSocket;

use crate::error::{BoxError, SuperviseError};

/// How long the watcher waits between looks while the agent starts.
const QUICK: Duration = Duration::from_millis(20);

/// How long the watcher waits between looks after `QUICK_FOR`; one list of the addresses takes 15 microseconds.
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
        Self::hold_with(ports, addresses).map(Some)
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
                    "box can't start watching the agent's ports: {error}. Start the box again"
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
            "box stopped watching the agent's ports, so it stopped the run. Start the box again"
                .to_string()
        });
        SuperviseError::LoopbackPort { reason }.into()
    }
}

/// What the watcher thread holds and looks at.
struct Watch {
    ports: Vec<Port>,
    addresses: Addresses,
}

impl Watch {
    /// Look until `stop` ends, or until a hold fails and `breached` carries why; every hold closes at
    /// the run's end.
    fn run(mut self, stop: &mpsc::Receiver<()>, breached: tokio::sync::oneshot::Sender<String>) {
        let started = Instant::now();
        loop {
            if let Err(reason) = self.look() {
                let _ = breached.send(reason);
                let _ = stop.recv();
                return;
            }
            let interval = if started.elapsed() < QUICK_FOR {
                QUICK
            } else {
                SLOW
            };
            if stop.recv_timeout(interval) != Err(mpsc::RecvTimeoutError::Timeout) {
                return;
            }
        }
    }

    /// Hold each port on each address, and its wildcard once its server listens on `127.0.0.1`: before
    /// that, the server's own bind would conflict with the wildcard.
    fn look(&mut self) -> Result<(), String> {
        let addresses = list(self.addresses)?;
        for port in &mut self.ports {
            port.hold(&addresses)?;
            if !port.holds_wildcard() && listens_on_loopback(port.number) {
                port.hold(&[Ipv4Addr::UNSPECIFIED])?;
            }
        }
        Ok(())
    }
}

fn list(addresses: Addresses) -> Result<Vec<Ipv4Addr>, String> {
    addresses().map_err(|error| format!(
            "box can't list this Mac's addresses: {error}. It can't keep other machines off the agent's \
             ports, so the run can't go on. Start the box again"
        ))
}

/// One own port, and the box's sockets on it.
struct Port {
    number: u16,
    /// By address beyond the loopback, and `0.0.0.0` once the port's server listens.
    held: BTreeMap<Ipv4Addr, TcpSocket>,
}

impl Port {
    /// The port held on each of `addresses`, or why it is in use.
    fn taken_at_start(number: u16, addresses: &[Ipv4Addr]) -> Result<Self, String> {
        // With no option this bind conflicts with every IPv4 socket on the port.
        bound(Ipv4Addr::UNSPECIFIED, number, false).map_err(|error| {
            if error.kind() == std::io::ErrorKind::AddrInUse {
                format!(
                    "port {number}, from `loopback_ports`, is in use. Stop the program that uses it, \
                     or name another port. If a run just ended, wait 30 seconds"
                )
            } else {
                format!(
                    "box can't check port {number}, from `loopback_ports`: {error}. Start the box again"
                )
            }
        })?;
        let mut port = Self {
            number,
            held: BTreeMap::new(),
        };
        port.hold(addresses)?;
        Ok(port)
    }

    fn holds_wildcard(&self) -> bool {
        self.held.contains_key(&Ipv4Addr::UNSPECIFIED)
    }

    /// Bind the port on each of `addresses` that no hold covers yet, then look for a connection there. With
    /// `SO_REUSEADDR` only a socket on the same address conflicts, so the hold of the wildcard can stay, and
    /// after the bind no program of the box can listen there any more. An accepted connection doesn't
    /// conflict, so the look comes second and misses none.
    fn hold(&mut self, addresses: &[Ipv4Addr]) -> Result<(), String> {
        for &address in addresses {
            if self.held.contains_key(&address) {
                continue;
            }
            let taken = bound(address, self.number, true).and_then(|socket| {
                if !address.is_unspecified() {
                    alone(address, self.number)?;
                }
                Ok(socket)
            });
            match taken {
                Ok(socket) => _ = self.held.insert(address, socket),
                // Gone since the list was read.
                Err(error) if error.raw_os_error() == Some(libc::EADDRNOTAVAIL) => {}
                Err(error) => {
                    return Err(format!(
                        "box can't reserve port {} on {address}: {error}. Other machines could reach \
                         a program there, so the run can't go on. Start the box again. If that doesn't \
                         help, stop the program that uses the port, or name another port",
                        self.number
                    ));
                }
            }
        }
        Ok(())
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

/// Refuse any TCP socket on `port` at `address` but the box's own, such as a connection whose listener is
/// closed. The box's own must be in the kernel's list, so another format of it is no pass.
fn alone(address: Ipv4Addr, port: u16) -> std::io::Result<()> {
    // `struct xtcpcb64` of `netinet/tcp_var.h`: its length, a `struct xinpcb64`, and later its state.
    const PEER: std::ops::Range<usize> = 20..22;
    const PORT: std::ops::Range<usize> = 22..24;
    const ADDRESS: std::ops::Range<usize> = 128..132;
    const STATE: std::ops::Range<usize> = 292..296;
    // Both sides closed such a connection, and no program can use it.
    const TIME_WAIT: [u8; 4] = 10_i32.to_ne_bytes();
    let list = tcp_sockets()?;
    let mut rest = list.as_slice();
    let mut found = Vec::new();
    while let Some(length) = rest.first_chunk().map(|length| u32::from_ne_bytes(*length))
        && let Some((socket, after)) = rest.split_at_checked(length as usize)
        && !socket.is_empty()
    {
        if socket.get(PORT) == Some(&port.to_be_bytes())
            && socket.get(ADDRESS) == Some(&address.octets())
            && socket.get(STATE) != Some(&TIME_WAIT)
        {
            found.push(socket[PEER] == [0, 0]);
        }
        rest = after;
    }
    match found.as_slice() {
        [true] => Ok(()),
        [] => Err(std::io::Error::other(
            "macOS does not list the box's own socket",
        )),
        _ => Err(std::io::Error::from_raw_os_error(libc::EADDRINUSE)),
    }
}

/// The kernel's list of this Mac's TCP sockets, which `netstat` reads too.
fn tcp_sockets() -> std::io::Result<Vec<u8>> {
    loop {
        let read = |list: *mut libc::c_void, size: &mut usize| {
            let name = c"net.inet.tcp.pcblist64".as_ptr();
            // SAFETY: `list` is null or writable for `size` bytes, and no new value is given.
            match unsafe { libc::sysctlbyname(name, list, size, std::ptr::null_mut(), 0) } {
                0 => Ok(()),
                _ => Err(std::io::Error::last_os_error()),
            }
        };
        let mut size = 0;
        read(std::ptr::null_mut(), &mut size)?;
        let mut list = vec![0; size + size / 4];
        size = list.len();
        match read(list.as_mut_ptr().cast(), &mut size) {
            // more sockets opened since the size was read
            Err(error) if error.raw_os_error() == Some(libc::ENOMEM) => {}
            read => return read.map(|()| list[..size].to_vec()),
        }
    }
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

#[cfg(all(test, not(target_os = "macos")))]
mod tests {
    /// **A box holds no port off macOS**, where the agent has a loopback of its own and a hold would take
    /// the host's port for nothing.
    #[test]
    fn a_box_holds_no_port_off_macos() {
        let own_ports = super::OwnPorts::hold(&[30123]).expect("nothing to refuse");
        assert!(own_ports.is_none());
    }
}

#[cfg(all(test, target_os = "macos"))]
mod macos_tests {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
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
            ports: ports
                .iter()
                .map(|&port| Port::taken_at_start(port, &[]).expect("the port is free"))
                .collect(),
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

    /// **The wildcard of each port waits for its own server**, and an address that appears then is held for
    /// each port: the box stops when another socket has the served one there.
    #[test]
    fn a_new_address_is_held_for_every_port() {
        // `127.0.0.1`, which the server of `served` has, stands in for the address that appears.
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
        watch.look().expect("the one wildcard");
        assert!(conflicts(WILDCARD, served, true), "the box holds it");
        APPEARED.store(true, SeqCst);
        let refused = watch.look().expect_err("the server has the address");
        assert!(refused.contains(&served.to_string()), "{refused}");
        assert!(conflicts(LOOPBACK, waiting, true), "the box holds it");
    }

    /// **A new address is held beside the wildcard, and a program that binds in a loop wins neither**, from
    /// before the address appears until after the box holds it.
    #[test]
    fn a_program_in_a_loop_wins_no_new_address() {
        // The Mac's own addresses stand in for one that appears.
        static APPEARED: AtomicBool = AtomicBool::new(false);
        fn appeared() -> std::io::Result<Vec<Ipv4Addr>> {
            if APPEARED.load(SeqCst) {
                addresses()
            } else {
                no_address()
            }
        }
        let new = addresses().expect("this Mac's addresses");
        if new.is_empty() {
            println!("skipping: this Mac has no IPv4 address beyond the loopback");
            return;
        }
        for _ in 0..50 {
            APPEARED.store(false, SeqCst);
            let port = a_free_port();
            let mut watch = watch(&[port], appeared);
            let _server =
                std::net::TcpListener::bind((LOOPBACK, port)).expect("the agent's server");
            watch.look().expect("the wildcard");
            let (tries, done) = (AtomicUsize::new(0), AtomicBool::new(false));
            std::thread::scope(|scope| {
                let racer = scope.spawn(|| {
                    while !done.load(SeqCst) {
                        for &address in new.iter().chain([&WILDCARD]) {
                            tries.fetch_add(1, SeqCst);
                            if taken(address, port).is_ok() {
                                return Some(address);
                            }
                        }
                    }
                    None
                });
                let wait_for_tries = || {
                    let before = tries.load(SeqCst);
                    while tries.load(SeqCst) < before + 10 && !racer.is_finished() {
                        std::hint::spin_loop();
                    }
                };
                wait_for_tries();
                APPEARED.store(true, SeqCst);
                let looked = watch.look();
                wait_for_tries();
                done.store(true, SeqCst);
                assert_eq!(racer.join().expect("the racer ends"), None);
                looked.expect("the new addresses");
            });
            for &address in new.iter().chain([&WILDCARD]) {
                assert!(conflicts(address, port, true), "the box holds {address}");
            }
        }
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
        assert_eq!(breach.code(), ::diagnostics::Code::B0705.into(), "{breach}");
        let named = format!("port {bound_first} on 127.0.0.1");
        assert!(breach.to_string().contains(&named), "{breach}");
        assert!(conflicts(LOOPBACK, free, true), "the other hold stays");
    }

    /// **A connection that a program of the box accepted on a new address stops the box**, also when it has
    /// closed its listener since: the bind succeeds beside the connection. One that both sides closed waits
    /// in the kernel, where no program can use it, and stops no box.
    #[test]
    fn an_open_connection_on_a_new_address_fails_the_hold() {
        // `127.0.0.1` stands in for the address that appears.
        static APPEARED: AtomicBool = AtomicBool::new(false);
        fn appeared() -> std::io::Result<Vec<Ipv4Addr>> {
            Ok(APPEARED
                .load(SeqCst)
                .then_some(LOOPBACK)
                .into_iter()
                .collect())
        }
        for open in [true, false] {
            APPEARED.store(false, SeqCst);
            let port = a_free_port();
            let mut watch = watch(&[port], appeared);
            let server = std::net::TcpListener::bind((LOOPBACK, port)).expect("the agent's server");
            server.set_nonblocking(true).expect("no wait for a caller");
            watch.look().expect("the wildcard");
            let caller = std::net::TcpStream::connect((LOOPBACK, port)).expect("a caller");
            // The first caller is the box, which asked whether the server listens.
            let accepted = [(); 2].map(|()| {
                (0..500)
                    .find_map(|_| {
                        std::thread::sleep(QUICK / 2);
                        server.accept().ok()
                    })
                    .expect("the agent accepts")
            });
            drop(server);
            assert!(!conflicts(LOOPBACK, port, true), "the option hides it");
            let connection = (accepted, caller);
            if !open {
                // The side that closes first keeps the port until the kernel's wait ends.
                drop(connection.0);
                drop(connection.1);
                std::thread::sleep(QUICK);
                APPEARED.store(true, SeqCst);
                watch.look().expect("no program can use the connection");
                assert!(conflicts(LOOPBACK, port, true), "the box holds it");
                continue;
            }
            APPEARED.store(true, SeqCst);
            let refused = watch.look().expect_err("the connection is still there");
            assert!(
                refused.contains(&format!("port {port} on 127.0.0.1")),
                "{refused}"
            );
        }
    }

    /// **A program that the box is about to start stops no run**: until its exec, the forked child holds a
    /// copy of each of the box's sockets, also while an address appears.
    #[test]
    fn a_new_address_is_held_while_a_forked_child_has_copies() {
        static APPEARED: AtomicBool = AtomicBool::new(false);
        fn appeared() -> std::io::Result<Vec<Ipv4Addr>> {
            if APPEARED.load(SeqCst) {
                addresses()
            } else {
                no_address()
            }
        }
        let port = a_free_port();
        let mut watch = watch(&[port], appeared);
        let _server = std::net::TcpListener::bind((LOOPBACK, port)).expect("the agent's server");
        watch.look().expect("the wildcard");
        // SAFETY: each descriptor is open for the call, and its copy is owned at once.
        let _copies: Vec<OwnedFd> = watch.ports[0]
            .held
            .values()
            .map(|socket| unsafe { OwnedFd::from_raw_fd(libc::dup(socket.as_raw_fd())) })
            .collect();
        APPEARED.store(true, SeqCst);
        watch.look().expect("the copies are the box's own sockets");
    }

    /// **A wildcard that another socket holds fails the hold.**
    #[test]
    fn a_wildcard_the_box_cannot_hold_fails_the_hold() {
        let port = a_free_port();
        let mut watch = watch(&[port], no_address);
        let _server = a_server(port);
        let _other = bound(WILDCARD, port, true).expect("another program binds the wildcard");
        let refused = watch.look().expect_err("the box cannot hold 0.0.0.0");
        assert!(
            refused.contains(&format!("port {port} on 0.0.0.0")),
            "{refused}"
        );
    }

    /// **The watcher holds the wildcard of each port as its server starts, in any order, and still
    /// stops the box when an address comes back with a socket bound to it**; the holds stay until the box
    /// drops them.
    #[tokio::test]
    async fn the_watcher_holds_each_wildcard_until_the_run_ends() {
        static LOOKS: AtomicUsize = AtomicUsize::new(0);
        // `127.0.0.1`, which a server has, stands in for the address that comes back.
        static BACK: AtomicBool = AtomicBool::new(false);
        fn counted() -> std::io::Result<Vec<Ipv4Addr>> {
            LOOKS.fetch_add(1, SeqCst);
            Ok(BACK.load(SeqCst).then_some(LOOPBACK).into_iter().collect())
        }
        // A probe of a wildcard before the watcher holds it could meet the watcher's own bind.
        let wait_for_a_whole_look = || {
            let before = LOOKS.load(SeqCst);
            let looked = (0..500).any(|_| {
                std::thread::sleep(QUICK);
                LOOKS.load(SeqCst) >= before + 2
            });
            assert!(looked, "the watcher looks on");
        };
        let (first, second) = (a_free_port(), a_free_port());
        let mut held = OwnPorts::hold_with(&[first, second], counted).expect("the holds");
        let _second = a_server(second);
        wait_for_a_whole_look();
        let _first = a_server(first);
        wait_for_a_whole_look();
        for port in [first, second] {
            assert!(
                conflicts(WILDCARD, port, true),
                "the box holds 0.0.0.0:{port}"
            );
        }
        let quiet = tokio::time::timeout(QUICK * 5, held.breached()).await;
        assert!(quiet.is_err(), "no failure while the box runs on");
        BACK.store(true, SeqCst);
        let breach = tokio::time::timeout(SLOW * 20, held.breached())
            .await
            .expect("the watcher still looks");
        assert!(breach.to_string().contains("on 127.0.0.1"), "{breach}");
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
        for (addresses, said) in [(dies as Addresses, "watching"), (fails, "can't list")] {
            let mut held = OwnPorts::hold_with(&[a_free_port()], addresses).expect("the start");
            let breach = tokio::time::timeout(Duration::from_secs(5), held.breached())
                .await
                .expect("the box stops");
            assert_eq!(breach.code(), ::diagnostics::Code::B0705.into(), "{breach}");
            assert!(breach.to_string().contains(said), "{breach}");
        }
    }
}
