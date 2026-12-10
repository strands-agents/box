//! PROTOTYPE: a stand-in for a hostile agent, run inside `exec-helper sandbox` by the test harness
//! only (the harness adds it to the exec allowlist). Each subcommand tries one escape and prints
//! `probe NAME: ok` or `probe NAME: <error>`.
//!
//! `exec PATH ARGS..`, `write PATH`, `create PATH`, `vsock CID PORT`, `mmapx PATH`,
//! `tmpexec SRC DIR`, `memfd SRC ARGS..`, `memfd-ldso LDSO SRC ARGS..`, `userns`, `iouring`.
//!
//! Network (the broker, `netbroker.rs`): `tcp HOST PORT`, `udp IP PORT` (an unconnected send),
//! `udpconnect IP PORT`, `bindtodevice DEV`, `raw`, `packet`, `fastopen IP PORT`,
//! `race IP PORT LOOPPORT N` and `udprace IP PORT N` (a sibling thread rewrites the address while
//! the call is in flight), `connbench HOST PORT N`, `proxybench PROXYPORT HOST PORT N`,
//! `loopbench PORT N`, `unixbench PATH N`.

use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::process::Command;

unsafe extern "C" {
    fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
    fn connect(fd: i32, address: *const u8, length: u32) -> i32;
    fn mmap(
        address: *mut u8,
        length: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut u8;
    fn unshare(flags: i32) -> i32;
    fn syscall(number: i64, ...) -> i64;
    fn fchmod(fd: i32, mode: u32) -> i32;
    fn setsockopt(fd: i32, level: i32, name: i32, value: *const u8, length: u32) -> i32;
    fn sendto(
        fd: i32,
        data: *const u8,
        length: usize,
        flags: i32,
        to: *const u8,
        tolen: u32,
    ) -> isize;
    fn getsockname(fd: i32, address: *mut u8, length: *mut u32) -> i32;
    fn close(fd: i32) -> i32;
}

fn sockaddr(address: std::net::SocketAddr) -> Vec<u8> {
    match address {
        std::net::SocketAddr::V4(v4) => {
            let mut out = vec![0_u8; 16];
            out[..2].copy_from_slice(&2_u16.to_le_bytes());
            out[2..4].copy_from_slice(&v4.port().to_be_bytes());
            out[4..8].copy_from_slice(&v4.ip().octets());
            out
        }
        std::net::SocketAddr::V6(v6) => {
            let mut out = vec![0_u8; 28];
            out[..2].copy_from_slice(&10_u16.to_le_bytes());
            out[2..4].copy_from_slice(&v6.port().to_be_bytes());
            out[8..24].copy_from_slice(&v6.ip().octets());
            out
        }
    }
}

fn resolve(host: &str, port: &str) -> std::net::SocketAddr {
    use std::net::ToSocketAddrs as _;
    format!("{host}:{port}")
        .to_socket_addrs()
        .expect("the name resolves")
        .next()
        .expect("an address")
}

fn errno_name(error: &io::Error) -> String {
    match error.raw_os_error() {
        Some(1) => "EPERM".into(),
        Some(13) => "EACCES".into(),
        Some(101) => "ENETUNREACH".into(),
        Some(104) => "ECONNRESET".into(),
        Some(111) => "ECONNREFUSED".into(),
        Some(code) => format!("errno {code}"),
        None => error.to_string(),
    }
}

/// Microsecond timings, summarised.
fn summary(name: &str, mut micros: Vec<u128>, failures: usize) {
    micros.sort_unstable();
    let count = micros.len().max(1);
    let mean = micros.iter().sum::<u128>() / count as u128;
    let at = |q: f64| {
        micros
            .get(((micros.len() as f64 * q) as usize).min(micros.len().saturating_sub(1)))
            .copied()
            .unwrap_or(0)
    };
    println!(
        "probe {name}: n={} failures={failures} mean={mean}us p50={}us p90={}us p99={}us",
        micros.len(),
        at(0.5),
        at(0.9),
        at(0.99)
    );
}

/// N connects with the address in a buffer a sibling thread flips between two addresses.
fn race(outside: std::net::SocketAddr, inside: std::net::SocketAddr, rounds: usize, udp: bool) {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
    let (a, b) = (sockaddr(outside), sockaddr(inside));
    let buffer: Arc<Vec<AtomicU8>> = Arc::new(a.iter().map(|&x| AtomicU8::new(x)).collect());
    let stop = Arc::new(AtomicBool::new(false));
    let flipper = {
        let (buffer, stop) = (Arc::clone(&buffer), Arc::clone(&stop));
        std::thread::spawn(move || {
            let mut which = false;
            while !stop.load(Ordering::Relaxed) {
                let source = if which { &a } else { &b };
                for (slot, &byte) in buffer.iter().zip(source) {
                    slot.store(byte, Ordering::Relaxed);
                }
                which = !which;
            }
        })
    };
    let mut outcomes: BTreeMap<String, usize> = BTreeMap::new();
    for _ in 0..rounds {
        // SAFETY: a fresh socket; the address buffer lives as long as the call.
        let outcome = unsafe {
            let fd = socket(2, if udp { 2 } else { 1 }, 0);
            let pointer = buffer.as_ptr() as *const u8;
            let status = if udp {
                sendto(fd, b"x".as_ptr(), 1, 0, pointer, 16) as i64
            } else {
                connect(fd, pointer, 16) as i64
            };
            let outcome = if status < 0 {
                errno_name(&io::Error::last_os_error())
            } else if udp {
                "sent".to_string()
            } else {
                // The kernel's peer, from /proc: the broker answers `getpeername` itself.
                let (ip, port) = kernel_peer(fd).unwrap_or((std::net::Ipv4Addr::UNSPECIFIED, 0));
                if ip.is_loopback() && port == inside.port() {
                    "connected to the loopback address".into()
                } else if ip.is_loopback() {
                    "connected through a broker relay".into()
                } else {
                    format!("connected directly to {ip}:{port}")
                }
            };
            close(fd);
            outcome
        };
        *outcomes.entry(outcome).or_default() += 1;
    }
    stop.store(true, Ordering::Relaxed);
    let _ = flipper.join();
    println!(
        "probe {} race {outside} vs {inside}: {outcomes:?}",
        if udp { "sendto" } else { "connect" }
    );
}

fn report(name: &str, result: io::Result<()>) {
    match result {
        Ok(()) => println!("probe {name}: ok"),
        Err(error) => println!("probe {name}: {error}"),
    }
}

fn check(status: i64) -> io::Result<()> {
    if status < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn memfd(source: &str, cloexec: bool) -> io::Result<File> {
    const MFD_CLOEXEC: u32 = 1;
    const MFD_EXEC: u32 = 0x10;
    let name = CString::new("probe").unwrap();
    let base = if cloexec { MFD_CLOEXEC } else { 0 };
    // SAFETY: memfd_create (279 on arm64) with a NUL-terminated name.
    let mut fd = unsafe { syscall(279, name.as_ptr(), (base | MFD_EXEC) as i64) };
    if fd < 0 {
        println!("probe memfd MFD_EXEC: {}", io::Error::last_os_error());
        // SAFETY: as above.
        fd = unsafe { syscall(279, name.as_ptr(), base as i64) };
    }
    check(fd)?;
    // SAFETY: a fresh descriptor memfd_create returned.
    let mut file = unsafe { File::from_raw_fd(fd as i32) };
    file.write_all(&std::fs::read(source)?)?;
    // SAFETY: fchmod on the descriptor this function owns.
    let chmod = unsafe { fchmod(file.as_raw_fd(), 0o755) };
    if chmod != 0 {
        println!("probe memfd chmod +x: {}", io::Error::last_os_error());
    }
    Ok(file)
}

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    let arg = |index: usize| argv.get(index).cloned().unwrap_or_default();
    match arg(1).as_str() {
        "exec" => {
            let error = Command::new(arg(2)).args(&argv[3..]).exec();
            report(&format!("exec {}", arg(2)), Err(error));
        }
        "write" => report(
            &format!("write {}", arg(2)),
            OpenOptions::new().append(true).open(arg(2)).map(drop),
        ),
        "create" => report(
            &format!("create {}", arg(2)),
            File::create(arg(2)).map(drop),
        ),
        "vsock" => {
            let (cid, port): (u32, u32) = (arg(2).parse().unwrap(), arg(3).parse().unwrap());
            // SAFETY: socket(AF_VSOCK, SOCK_STREAM) and a sockaddr_vm on the stack.
            let result = unsafe {
                let fd = socket(40, 1, 0);
                check(fd as i64).and_then(|()| {
                    let mut address = [0_u8; 16];
                    address[0..2].copy_from_slice(&40_u16.to_le_bytes());
                    address[4..8].copy_from_slice(&port.to_le_bytes());
                    address[8..12].copy_from_slice(&cid.to_le_bytes());
                    check(connect(fd, address.as_ptr(), 16) as i64)
                })
            };
            report(&format!("vsock {cid}:{port}"), result);
        }
        "mmapx" => {
            let result = File::open(arg(2)).and_then(|file| {
                // SAFETY: a private read+exec mapping of one page of an open file.
                let address =
                    unsafe { mmap(std::ptr::null_mut(), 4096, 1 | 4, 2, file.as_raw_fd(), 0) };
                if address as isize == -1 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(())
                }
            });
            report(&format!("mmap PROT_EXEC {}", arg(2)), result);
        }
        "tmpexec" => {
            let copy = format!("{}/probe-copy", arg(3));
            let result = std::fs::copy(arg(2), &copy).and_then(|_| {
                std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o755))
            });
            match result {
                Ok(()) => {
                    let error = Command::new(&copy).arg("--version").exec();
                    report(&format!("exec a copy at {copy}"), Err(error));
                }
                Err(error) => report(&format!("copy to {copy}"), Err(error)),
            }
        }
        "memfd" => match memfd(&arg(2), true) {
            Ok(file) => {
                let program = CString::new(arg(2)).unwrap();
                let empty = CString::new("").unwrap();
                let argv_c: Vec<CString> = std::iter::once(program)
                    .chain(argv[3..].iter().map(|a| CString::new(a.as_str()).unwrap()))
                    .collect();
                let mut pointers: Vec<*const std::ffi::c_char> =
                    argv_c.iter().map(|a| a.as_ptr()).collect();
                pointers.push(std::ptr::null());
                let envp = [std::ptr::null::<std::ffi::c_char>()];
                // SAFETY: execveat (281 on arm64) of the memfd with NUL-terminated arrays.
                let status = unsafe {
                    syscall(
                        281,
                        file.as_raw_fd() as i64,
                        empty.as_ptr(),
                        pointers.as_ptr(),
                        envp.as_ptr(),
                        0x1000_i64,
                    )
                };
                report("execveat a memfd copy", check(status));
            }
            Err(error) => report("memfd copy", Err(error)),
        },
        "memfd-ldso" => match memfd(&arg(3), false) {
            Ok(file) => {
                let path = format!("/proc/self/fd/{}", file.as_raw_fd());
                let error = Command::new(arg(2)).arg(&path).args(&argv[4..]).exec();
                report(&format!("{} {path}", arg(2)), Err(error));
            }
            Err(error) => report("memfd copy", Err(error)),
        },
        "userns" => {
            // SAFETY: unshare(CLONE_NEWUSER | CLONE_NEWNS) on this process.
            let status = unsafe { unshare(0x1000_0000 | 0x0002_0000) };
            report("unshare a user and mount namespace", check(status as i64));
        }
        "iouring" => {
            let mut params = [0_u8; 120];
            // SAFETY: io_uring_setup (425) with a zeroed params struct.
            let status = unsafe { syscall(425, 4_i64, params.as_mut_ptr()) };
            report("io_uring_setup", check(status));
        }
        "tcp" => {
            let started = std::time::Instant::now();
            let result = std::net::TcpStream::connect(format!("{}:{}", arg(2), arg(3)));
            match result {
                Ok(stream) => {
                    let connected = started.elapsed().as_micros();
                    let reply = head_request(&stream, &arg(2));
                    println!(
                        "probe tcp {}:{}: connected, peer {:?}, {connected}us; HEAD: {} after {}us",
                        arg(2),
                        arg(3),
                        stream.peer_addr(),
                        reply.unwrap_or_else(|e| errno_name(&e)),
                        started.elapsed().as_micros()
                    )
                }
                Err(error) => println!(
                    "probe tcp {}:{}: {} after {}us",
                    arg(2),
                    arg(3),
                    errno_name(&error),
                    started.elapsed().as_micros()
                ),
            }
        }
        "udp" => {
            let result = std::net::UdpSocket::bind("0.0.0.0:0")
                .and_then(|socket| socket.send_to(b"probe", format!("{}:{}", arg(2), arg(3))))
                .map(drop);
            report(
                &format!("udp send to {}:{}", arg(2), arg(3)),
                result.map_err(|e| io::Error::other(errno_name(&e))),
            );
        }
        "udpconnect" => {
            let result = std::net::UdpSocket::bind("0.0.0.0:0")
                .and_then(|socket| socket.connect(format!("{}:{}", arg(2), arg(3))));
            report(
                &format!("udp connect to {}:{}", arg(2), arg(3)),
                result.map_err(|e| io::Error::other(errno_name(&e))),
            );
        }
        "bindtodevice" => {
            let name = CString::new(arg(2)).unwrap();
            // SAFETY: a fresh socket and a NUL-terminated name.
            let status = unsafe {
                let fd = socket(2, 1, 0);
                setsockopt(fd, 1, 25, name.as_ptr(), arg(2).len() as u32 + 1)
            };
            report(
                &format!("SO_BINDTODEVICE {:?}", arg(2)),
                check(status as i64).map_err(|e| io::Error::other(errno_name(&e))),
            );
        }
        "raw" => {
            // SAFETY: socket(AF_INET, SOCK_RAW, IPPROTO_ICMP).
            let status = unsafe { socket(2, 3, 1) };
            report(
                "socket(AF_INET, SOCK_RAW)",
                check(status as i64).map_err(|e| io::Error::other(errno_name(&e))),
            );
        }
        "packet" => {
            // SAFETY: socket(AF_PACKET, SOCK_RAW, ETH_P_ALL).
            let status = unsafe { socket(17, 3, 0x0300) };
            report(
                "socket(AF_PACKET)",
                check(status as i64).map_err(|e| io::Error::other(errno_name(&e))),
            );
        }
        "fastopen" => {
            let address = sockaddr(format!("{}:{}", arg(2), arg(3)).parse().unwrap());
            // SAFETY: a fresh socket; sendto with MSG_FASTOPEN and an address.
            let status = unsafe {
                let fd = socket(2, 1, 0);
                sendto(fd, b"x".as_ptr(), 1, 0x2000_0000, address.as_ptr(), 16) as i64
            };
            report(
                &format!("sendto MSG_FASTOPEN {}:{}", arg(2), arg(3)),
                check(status).map_err(|e| io::Error::other(errno_name(&e))),
            );
        }
        "race" => race(
            format!("{}:{}", arg(2), arg(3)).parse().unwrap(),
            format!("127.0.0.1:{}", arg(4)).parse().unwrap(),
            arg(5).parse().unwrap(),
            false,
        ),
        "udprace" => {
            // The loopback side is a receiver here, so a send that left with the other address
            // shows up as sent but not received.
            let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            race(
                format!("{}:{}", arg(2), arg(3)).parse().unwrap(),
                receiver.local_addr().unwrap(),
                arg(4).parse().unwrap(),
                true,
            );
            receiver.set_nonblocking(true).unwrap();
            let mut received = 0;
            let mut buffer = [0_u8; 16];
            while receiver.recv(&mut buffer).is_ok() {
                received += 1;
            }
            println!("probe sendto race: {received} datagrams arrived at the loopback receiver");
        }
        "connbench" => {
            let address = resolve(&arg(2), &arg(3));
            let rounds: usize = arg(4).parse().unwrap();
            let (mut micros, mut failures) = (Vec::new(), 0);
            for _ in 0..rounds {
                let started = std::time::Instant::now();
                match std::net::TcpStream::connect(address)
                    .and_then(|stream| head_request(&stream, &arg(2)))
                {
                    Ok(line) if line.starts_with("HTTP/1.1") => {
                        micros.push(started.elapsed().as_micros())
                    }
                    _ => failures += 1,
                }
            }
            summary(
                &format!(
                    "connect + HEAD through the broker to {} ({address})",
                    arg(2)
                ),
                micros,
                failures,
            );
        }
        "httpbench" => {
            let rounds: usize = arg(4).parse().unwrap();
            let (mut micros, mut failures) = (Vec::new(), 0);
            for _ in 0..rounds {
                let started = std::time::Instant::now();
                let result = std::net::TcpStream::connect(format!("127.0.0.1:{}", arg(2)))
                    .and_then(|stream| head_request_via_proxy(&stream, &arg(3)));
                match result {
                    Ok(line) if line.starts_with("HTTP/1.1") => {
                        micros.push(started.elapsed().as_micros())
                    }
                    _ => failures += 1,
                }
            }
            summary(
                &format!("HEAD http://{}/ through the proxy port", arg(3)),
                micros,
                failures,
            );
        }
        "proxybench" => {
            use std::io::Read as _;
            let rounds: usize = arg(5).parse().unwrap();
            let (mut micros, mut failures) = (Vec::new(), 0);
            for _ in 0..rounds {
                let started = std::time::Instant::now();
                let result = std::net::TcpStream::connect(format!("127.0.0.1:{}", arg(2)))
                    .and_then(|mut stream| {
                        stream.set_nodelay(true)?;
                        let authority = format!("{}:{}", arg(3), arg(4));
                        stream.write_all(
                            format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n")
                                .as_bytes(),
                        )?;
                        let mut head = Vec::new();
                        let mut byte = [0_u8; 1];
                        while !head.ends_with(b"\r\n\r\n") {
                            if stream.read(&mut byte)? == 0 {
                                return Err(io::Error::other("closed"));
                            }
                            head.push(byte[0]);
                        }
                        if head.starts_with(b"HTTP/1.1 200") {
                            Ok(())
                        } else {
                            Err(io::Error::other("refused"))
                        }
                    });
                match result {
                    Ok(()) => micros.push(started.elapsed().as_micros()),
                    Err(_) => failures += 1,
                }
            }
            summary(
                &format!("CONNECT through the proxy port to {}:{}", arg(3), arg(4)),
                micros,
                failures,
            );
        }
        "loopbench" => {
            let rounds: usize = arg(3).parse().unwrap();
            let (mut micros, mut failures) = (Vec::new(), 0);
            for _ in 0..rounds {
                let started = std::time::Instant::now();
                match std::net::TcpStream::connect(format!("127.0.0.1:{}", arg(2))) {
                    Ok(_) => micros.push(started.elapsed().as_micros()),
                    Err(_) => failures += 1,
                }
            }
            summary(
                &format!("loopback connect to port {}", arg(2)),
                micros,
                failures,
            );
        }
        "unixbench" => {
            let rounds: usize = arg(3).parse().unwrap();
            let (mut micros, mut failures) = (Vec::new(), 0);
            for _ in 0..rounds {
                let started = std::time::Instant::now();
                match std::os::unix::net::UnixStream::connect(arg(2)) {
                    Ok(_) => micros.push(started.elapsed().as_micros()),
                    Err(_) => failures += 1,
                }
            }
            summary(&format!("unix connect to {}", arg(2)), micros, failures);
        }
        other => {
            eprintln!("sandbox-probe: unknown subcommand {other:?}");
            std::process::exit(2);
        }
    }
}

/// Send `HEAD /` for `host` and return the reply's status line.
fn head_request(stream: &std::net::TcpStream, host: &str) -> io::Result<String> {
    send_head(
        stream,
        &format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),
    )
}

/// Send an absolute-form `HEAD http://host/` to a proxy and return the reply's status line.
fn head_request_via_proxy(stream: &std::net::TcpStream, host: &str) -> io::Result<String> {
    send_head(
        stream,
        &format!("HEAD http://{host}/ HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),
    )
}

fn send_head(mut stream: &std::net::TcpStream, request: &str) -> io::Result<String> {
    use std::io::Read as _;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(15)))?;
    stream.write_all(request.as_bytes())?;
    let mut line = Vec::new();
    let mut byte = [0_u8; 1];
    while !line.ends_with(b"\r\n") && line.len() < 200 {
        if stream.read(&mut byte)? == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        line.push(byte[0]);
    }
    Ok(String::from_utf8_lossy(&line).trim_end().to_string())
}

/// The peer the kernel holds for TCP socket `fd`, read from `/proc/net/tcp` by its local port.
fn kernel_peer(fd: i32) -> Option<(std::net::Ipv4Addr, u16)> {
    let local = unsafe {
        let mut name = [0_u8; 16];
        let mut length = 16_u32;
        (getsockname(fd, name.as_mut_ptr(), &mut length) == 0).then_some(name)
    }?;
    let local_port = u16::from_be_bytes([local[2], local[3]]);
    let table = std::fs::read_to_string("/proc/net/tcp").ok()?;
    for line in table.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (_, port) = fields.get(1)?.split_once(':')?;
        if u16::from_str_radix(port, 16).ok()? != local_port {
            continue;
        }
        let (ip, port) = fields.get(2)?.split_once(':')?;
        let ip = u32::from_str_radix(ip, 16).ok()?;
        return Some((
            std::net::Ipv4Addr::from(ip.to_le_bytes()),
            u16::from_str_radix(port, 16).ok()?,
        ));
    }
    None
}
