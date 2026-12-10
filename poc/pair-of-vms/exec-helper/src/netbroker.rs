//! PROTOTYPE: the agent VM's network broker. The agent VM has no NIC; this gives every program in
//! it (the sandboxed agent, and the tools and MCP servers the helper spawns) TCP to the outside
//! only through Box's egress gateway in the trusted VM, whatever the program does with proxy
//! variables.
//!
//! | Piece | What it does |
//! |---|---|
//! | seccomp filter ([`program`]) | `socket(AF_INET/AF_INET6)`, `connect`, `sendmsg`, `sendmmsg` and a `sendto` with an address notify the broker; `AF_VSOCK` sockets fail EACCES, other families but `AF_UNIX`/`AF_NETLINK` EAFNOSUPPORT, `io_uring_setup` EPERM; Fast Open and interface-selection socket options EPERM |
//! | `socket` | The broker creates the socket, binds it to `lo` (`SO_BINDTODEVICE`), and injects it (`SECCOMP_IOCTL_NOTIF_ADDFD` with `SEND`). Only TCP and UDP |
//! | `connect` | The broker copies the address once, then acts on its copy with a duplicate of the workload's socket (`pidfd_getfd`): loopback is connected as asked; another TCP address is connected to a one-shot loopback relay. The broker peeks the program's first bytes there and opens `CONNECT name:port` to the gateway (vsock 2:1025), naming the TLS SNI, else the HTTP `Host`, else the name the resolver answered for the address, else the address; a refusal resets the connection. It never lets the kernel continue an INET connect |
//! | `getpeername` | On a relayed socket, the broker writes the address the program connected to |
//! | sends | On a UDP socket the broker sends each datagram itself from its copy, and one addressed past loopback fails EACCES; other sends continue |
//! | resolver | 127.0.0.53:53 forwards each query over vsock 2:1030 to the trusted VM, which resolves it, and returns the real answer; the broker maps each answered address to the name |

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::{Config, log};

// ---- arm64 syscall numbers and constants ----
const NR_SOCKET: u32 = 198;
const NR_CONNECT: u32 = 203;
const NR_GETPEERNAME: u32 = 205;
const NR_SENDTO: u32 = 206;
const NR_SETSOCKOPT: u32 = 208;
const NR_SENDMSG: u32 = 211;
const NR_SENDMMSG: u32 = 269;
const NR_IO_URING_SETUP: u32 = 425;
const SYS_SECCOMP: i64 = 277;
const SYS_PIDFD_OPEN: i64 = 434;
const SYS_PIDFD_GETFD: i64 = 438;

const AF_UNSPEC: i32 = 0;
const AF_UNIX: i32 = 1;
const AF_INET: i32 = 2;
const AF_INET6: i32 = 10;
const AF_NETLINK: i32 = 16;
const AF_VSOCK: i32 = 40;
const SOCK_STREAM: i32 = 1;
const SOCK_DGRAM: i32 = 2;
const SOCK_NONBLOCK: i32 = 0o4000;
const SOCK_CLOEXEC: i32 = 0o2000000;
const O_CLOEXEC: u32 = 0o2000000;
const SOL_SOCKET: i32 = 1;
const SO_TYPE: i32 = 3;
const SO_ERROR: i32 = 4;
const SO_PEERCRED: i32 = 17;
const SO_BINDTODEVICE: i32 = 25;
const SO_DOMAIN: i32 = 39;
const MSG_FASTOPEN: u32 = 0x2000_0000;

const EPERM: i32 = 1;
const EBADF: i32 = 9;
const EACCES: i32 = 13;
const EFAULT: i32 = 14;
const EINVAL: i32 = 22;
const EAFNOSUPPORT: i32 = 97;
const EPROTONOSUPPORT: i32 = 93;
const ENOTSOCK: i32 = 88;
const EISCONN: i32 = 106;
const EINPROGRESS: i32 = 115;
const ETIMEDOUT: i32 = 110;
const ENOTCONN: i32 = 107;

/// The gateway's vsock endpoint in the trusted VM.
const GATEWAY: (u32, u32) = (2, 1025);
/// The trusted VM's DNS endpoint: one length-prefixed query per stream, as DNS over TCP.
const DNS_UPSTREAM: (u32, u32) = (2, 1030);
/// How long the broker waits for a program's first bytes before it names the tunnel without them.
const PEEK: Duration = Duration::from_millis(300);
/// The most first bytes the broker holds while it looks for a name.
const MAX_PEEK: usize = 16 * 1024;
/// The resolver's address; `/etc/resolv.conf` names it.
pub const RESOLVER: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 53);

unsafe extern "C" {
    fn ioctl(fd: i32, request: u64, ...) -> i32;
    fn poll(fds: *mut PollFd, count: u64, timeout: i32) -> i32;
    fn getsockopt(fd: i32, level: i32, name: i32, value: *mut u8, length: *mut u32) -> i32;
    fn setsockopt(fd: i32, level: i32, name: i32, value: *const u8, length: u32) -> i32;
    fn getsockname(fd: i32, address: *mut u8, length: *mut u32) -> i32;
    fn getpeername(fd: i32, address: *mut u8, length: *mut u32) -> i32;
    fn process_vm_readv(
        pid: i32,
        local: *const IoVec,
        local_count: u64,
        remote: *const IoVec,
        remote_count: u64,
        flags: u64,
    ) -> isize;
    fn process_vm_writev(
        pid: i32,
        local: *const IoVec,
        local_count: u64,
        remote: *const IoVec,
        remote_count: u64,
        flags: u64,
    ) -> isize;
    fn sendto(
        fd: i32,
        data: *const u8,
        length: usize,
        flags: i32,
        to: *const u8,
        to_length: u32,
    ) -> isize;
    fn syscall(number: i64, ...) -> i64;
    fn read(fd: i32, buffer: *mut u8, count: usize) -> isize;
    fn write(fd: i32, buffer: *const u8, count: usize) -> isize;
    fn close(fd: i32) -> i32;
    fn getpid() -> i32;
}

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[repr(C)]
struct IoVec {
    base: *mut u8,
    length: usize,
}

// ---- the seccomp filter ----

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

const RET_ALLOW: u32 = 0x7fff_0000;
const RET_NOTIFY: u32 = 0x7fc0_0000;
const RET_KILL_PROCESS: u32 = 0x8000_0000;
const RET_ERRNO: u32 = 0x0005_0000;

/// One instruction of [`program`], with jumps by label.
enum Op {
    Load(u32),
    Eq(u32, &'static str),
    Set(u32, &'static str),
    Ret(u32),
    Label(&'static str),
}

/// The low word of syscall argument `n` (little-endian), the part the kernel reads for an int.
const fn arg(n: u32) -> u32 {
    16 + 8 * n
}

/// The broker's filter for arm64: see the module table.
pub fn program() -> Vec<SockFilter> {
    use Op::*;
    let ops = vec![
        Load(4),
        Eq(0xC000_00B7, "nr"),
        Ret(RET_KILL_PROCESS),
        Label("nr"),
        Load(0),
        Eq(NR_SOCKET, "socket"),
        Eq(NR_CONNECT, "notify"),
        Eq(NR_GETPEERNAME, "notify"),
        Eq(NR_SENDTO, "sendto"),
        Eq(NR_SENDMSG, "sendmsg"),
        Eq(NR_SENDMMSG, "sendmmsg"),
        Eq(NR_SETSOCKOPT, "setsockopt"),
        Eq(NR_IO_URING_SETUP, "eperm"),
        Ret(RET_ALLOW),
        Label("socket"),
        Load(arg(0)),
        Eq(AF_VSOCK as u32, "eacces"),
        Eq(AF_INET as u32, "notify"),
        Eq(AF_INET6 as u32, "notify"),
        Eq(AF_UNIX as u32, "allow"),
        Eq(AF_NETLINK as u32, "allow"),
        Ret(RET_ERRNO | EAFNOSUPPORT as u32),
        // A send with no address on any socket goes straight to the kernel.
        Label("sendto"),
        Load(arg(3)),
        Set(MSG_FASTOPEN, "eperm"),
        Load(arg(4)),
        Eq(0, "sendto_high"),
        Ret(RET_NOTIFY),
        Label("sendto_high"),
        Load(arg(4) + 4),
        Eq(0, "allow"),
        Ret(RET_NOTIFY),
        Label("sendmsg"),
        Load(arg(2)),
        Set(MSG_FASTOPEN, "eperm"),
        Ret(RET_NOTIFY),
        Label("sendmmsg"),
        Load(arg(3)),
        Set(MSG_FASTOPEN, "eperm"),
        Ret(RET_NOTIFY),
        Label("setsockopt"),
        Load(arg(1)),
        Eq(SOL_SOCKET as u32, "sol_socket"),
        Eq(0, "sol_ip"),
        Eq(41, "sol_ipv6"),
        Eq(6, "sol_tcp"),
        Ret(RET_ALLOW),
        Label("sol_socket"),
        Load(arg(2)),
        Eq(SO_BINDTODEVICE as u32, "eperm"),
        Eq(62, "eperm"), // SO_BINDTOIFINDEX
        Ret(RET_ALLOW),
        Label("sol_ip"),
        Load(arg(2)),
        Eq(50, "eperm"), // IP_UNICAST_IF
        Eq(32, "eperm"), // IP_MULTICAST_IF
        Ret(RET_ALLOW),
        Label("sol_ipv6"),
        Load(arg(2)),
        Eq(76, "eperm"), // IPV6_UNICAST_IF
        Eq(17, "eperm"), // IPV6_MULTICAST_IF
        Eq(1, "eperm"),  // IPV6_ADDRFORM
        Ret(RET_ALLOW),
        Label("sol_tcp"),
        Load(arg(2)),
        Eq(30, "eperm"), // TCP_FASTOPEN_CONNECT
        Ret(RET_ALLOW),
        Label("notify"),
        Ret(RET_NOTIFY),
        Label("allow"),
        Ret(RET_ALLOW),
        Label("eperm"),
        Ret(RET_ERRNO | EPERM as u32),
        Label("eacces"),
        Ret(RET_ERRNO | EACCES as u32),
    ];
    assemble(&ops)
}

fn assemble(ops: &[Op]) -> Vec<SockFilter> {
    let mut labels = HashMap::new();
    let mut index = 0_usize;
    for op in ops {
        match op {
            Op::Label(name) => {
                labels.insert(*name, index);
            }
            _ => index += 1,
        }
    }
    let mut out = Vec::new();
    for op in ops {
        let here = out.len();
        let jump = |name: &str| {
            let target = labels[name];
            let offset = target
                .checked_sub(here + 1)
                .expect("a forward jump in the filter");
            u8::try_from(offset).expect("a jump the filter can encode")
        };
        let filter = |code, jt, jf, k| SockFilter { code, jt, jf, k };
        match op {
            Op::Load(offset) => out.push(filter(0x20, 0, 0, *offset)),
            Op::Eq(value, target) => out.push(filter(0x15, jump(target), 0, *value)),
            Op::Set(mask, target) => out.push(filter(0x45, jump(target), 0, *mask)),
            Op::Ret(value) => out.push(filter(0x06, 0, 0, *value)),
            Op::Label(_) => {}
        }
    }
    out
}

/// Install `filter` on this thread with a new listener and return the listener's fd. Needs
/// `no_new_privs` or `CAP_SYS_ADMIN`. Async-signal-safe: it only makes the syscall.
///
/// `WAIT_KILLABLE_RECV` (Linux 5.19): once the broker has a notification, only a fatal signal
/// interrupts the caller, so a Go program's preemption signals don't restart a connect the broker
/// is already opening at the gateway.
pub fn install(filter: &[SockFilter]) -> i32 {
    const SECCOMP_SET_MODE_FILTER: i64 = 1;
    const SECCOMP_FILTER_FLAG_NEW_LISTENER: i64 = 1 << 3;
    const SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV: i64 = 1 << 5;
    let fprog = SockFprog {
        len: filter.len() as u16,
        filter: filter.as_ptr(),
    };
    let set = |flags: i64| {
        // SAFETY: a filter program that outlives the call.
        unsafe {
            syscall(
                SYS_SECCOMP,
                SECCOMP_SET_MODE_FILTER,
                flags,
                &fprog as *const SockFprog,
            ) as i32
        }
    };
    let listener = set(SECCOMP_FILTER_FLAG_NEW_LISTENER | SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV);
    if listener < 0 {
        return set(SECCOMP_FILTER_FLAG_NEW_LISTENER);
    }
    listener
}

/// In a process about to exec its workload: install the filter, hand the listener to the broker
/// over `channel` (the listener's fd number and this pid, then one byte back), and close the
/// listener. Async-signal-safe, so it runs in a `pre_exec` too. Returns 0 or an errno.
pub fn install_and_hand_over(filter: &[SockFilter], channel: i32) -> i32 {
    let listener = install(filter);
    if listener < 0 {
        return io::Error::last_os_error().raw_os_error().unwrap_or(EINVAL);
    }
    let mut message = [0_u8; 8];
    message[..4].copy_from_slice(&(listener as u32).to_le_bytes());
    // SAFETY: getpid has no preconditions.
    message[4..].copy_from_slice(&(unsafe { getpid() } as u32).to_le_bytes());
    let mut ack = [0_u8; 1];
    // SAFETY: plain reads and writes on descriptors this process owns; write and read are not
    // filtered, so they don't wait on the broker this hands the listener to.
    let ok = unsafe {
        write(channel, message.as_ptr(), 8) == 8 && read(channel, ack.as_mut_ptr(), 1) == 1
    };
    // SAFETY: the workload must never hold its own listener.
    unsafe {
        close(listener);
    }
    if ok && ack[0] == b'k' { 0 } else { EACCES }
}

// ---- notifications ----

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct Notification {
    id: u64,
    pid: u32,
    flags: u32,
    nr: i32,
    arch: u32,
    instruction_pointer: u64,
    args: [u64; 6],
}

#[repr(C)]
#[derive(Default)]
struct Response {
    id: u64,
    val: i64,
    error: i32,
    flags: u32,
}

#[repr(C)]
#[derive(Default)]
struct AddFd {
    id: u64,
    flags: u32,
    srcfd: u32,
    newfd: u32,
    newfd_flags: u32,
}

const fn ioc(direction: u64, number: u64, size: usize) -> u64 {
    (direction << 30) | ((size as u64) << 16) | ((b'!' as u64) << 8) | number
}
const NOTIF_RECV: u64 = ioc(3, 0, std::mem::size_of::<Notification>());
const NOTIF_SEND: u64 = ioc(3, 1, std::mem::size_of::<Response>());
const NOTIF_ID_VALID: u64 = ioc(1, 2, std::mem::size_of::<u64>());
const NOTIF_ADDFD: u64 = ioc(1, 3, std::mem::size_of::<AddFd>());
const FLAG_CONTINUE: u32 = 1;
const ADDFD_FLAG_SEND: u32 = 1 << 1;

/// What the broker answers a notification with.
enum Answer {
    Continue,
    Value(i64),
    Errno(i32),
    /// Already answered (ADDFD with SEND).
    Sent,
}

struct Listener {
    fd: OwnedFd,
}

impl Listener {
    fn valid(&self, id: u64) -> bool {
        // SAFETY: the ioctl reads one u64.
        unsafe { ioctl(self.fd.as_raw_fd(), NOTIF_ID_VALID, &id as *const u64) == 0 }
    }

    fn answer(&self, id: u64, answer: Answer) {
        let response = match answer {
            Answer::Sent => return,
            Answer::Continue => Response {
                id,
                flags: FLAG_CONTINUE,
                ..Response::default()
            },
            Answer::Value(val) => Response {
                id,
                val,
                ..Response::default()
            },
            Answer::Errno(errno) => Response {
                id,
                val: -1,
                error: -errno,
                ..Response::default()
            },
        };
        // SAFETY: the ioctl reads one response. An error means the syscall was interrupted.
        unsafe {
            ioctl(
                self.fd.as_raw_fd(),
                NOTIF_SEND,
                &response as *const Response,
            );
        }
    }
}

/// Serve one workload's listener until every process under its filter has exited.
pub fn serve(listener: OwnedFd, who: String, config: &'static Config) {
    let listener = std::sync::Arc::new(Listener { fd: listener });
    log(config, &format!("NET broker attached to {who}"));
    loop {
        let mut wait = PollFd {
            fd: listener.fd.as_raw_fd(),
            events: 1, // POLLIN
            revents: 0,
        };
        // SAFETY: one live pollfd.
        if unsafe { poll(&mut wait, 1, -1) } < 0 {
            continue;
        }
        if wait.revents & 1 == 0 {
            break; // POLLHUP: no process is left under the filter
        }
        let mut notification = Notification::default();
        // SAFETY: the kernel writes one notification.
        if unsafe { ioctl(listener.fd.as_raw_fd(), NOTIF_RECV, &mut notification) } != 0 {
            continue; // EINTR, or the caller was killed meanwhile
        }
        match notification.nr as u32 {
            NR_CONNECT => {
                let listener = std::sync::Arc::clone(&listener);
                std::thread::spawn(move || {
                    let answer = on_connect(&listener, &notification, config);
                    listener.answer(notification.id, answer);
                });
            }
            NR_GETPEERNAME => {
                let answer = on_getpeername(&listener, &notification);
                listener.answer(notification.id, answer);
            }
            NR_SOCKET => {
                let answer = on_socket(&listener, &notification);
                listener.answer(notification.id, answer);
            }
            NR_SENDTO | NR_SENDMSG | NR_SENDMMSG => {
                let answer = on_send(&listener, &notification, config);
                listener.answer(notification.id, answer);
            }
            _ => listener.answer(notification.id, Answer::Continue),
        }
    }
    log(config, &format!("NET broker detached from {who}"));
}

fn errno_of(error: &io::Error) -> i32 {
    error.raw_os_error().unwrap_or(EINVAL)
}

fn last_errno() -> i32 {
    errno_of(&io::Error::last_os_error())
}

/// `socket(AF_INET*)`: the broker's own socket, bound to `lo`, injected as the call's result.
fn on_socket(listener: &Listener, notification: &Notification) -> Answer {
    let domain = notification.args[0] as i32;
    let raw_kind = notification.args[1] as i32;
    let protocol = notification.args[2] as i32;
    if domain != AF_INET && domain != AF_INET6 {
        return Answer::Errno(EAFNOSUPPORT);
    }
    let base = raw_kind & !(SOCK_NONBLOCK | SOCK_CLOEXEC);
    match (base, protocol) {
        (SOCK_STREAM, 0 | 6) | (SOCK_DGRAM, 0 | 17) => {}
        (SOCK_STREAM | SOCK_DGRAM, _) => return Answer::Errno(EPROTONOSUPPORT),
        _ => return Answer::Errno(EACCES), // raw, packet, ICMP and the rest
    }
    // SAFETY: a fresh socket from validated arguments.
    let fd = unsafe { crate::socket(domain, raw_kind | SOCK_CLOEXEC, protocol) };
    if fd < 0 {
        return Answer::Errno(last_errno());
    }
    // SAFETY: the fresh descriptor.
    let source = unsafe { OwnedFd::from_raw_fd(fd) };
    let device = b"lo\0";
    // SAFETY: a NUL-terminated device name.
    if unsafe { setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, device.as_ptr(), 3) } != 0 {
        return Answer::Errno(last_errno());
    }
    let addfd = AddFd {
        id: notification.id,
        flags: ADDFD_FLAG_SEND,
        srcfd: source.as_raw_fd() as u32,
        newfd: 0,
        newfd_flags: if raw_kind & SOCK_CLOEXEC != 0 {
            O_CLOEXEC
        } else {
            0
        },
    };
    // SAFETY: the ioctl reads one addfd request; with SEND it also answers the notification.
    if unsafe { ioctl(listener.fd.as_raw_fd(), NOTIF_ADDFD, &addfd as *const AddFd) } < 0 {
        return Answer::Errno(last_errno());
    }
    Answer::Sent
}

/// Copy `length` bytes at `address` out of thread `tid`.
fn read_memory(tid: u32, address: u64, length: usize) -> Result<Vec<u8>, i32> {
    if address == 0 {
        return Err(EFAULT);
    }
    let mut bytes = vec![0_u8; length];
    let local = IoVec {
        base: bytes.as_mut_ptr(),
        length,
    };
    let remote = IoVec {
        base: address as *mut u8,
        length,
    };
    // SAFETY: one local buffer of `length` bytes; the kernel checks the remote range.
    let copied = unsafe { process_vm_readv(tid as i32, &local, 1, &remote, 1, 0) };
    if copied != length as isize {
        return Err(EFAULT);
    }
    Ok(bytes)
}

/// A duplicate of thread `tid`'s descriptor `fd`, taken only while the notification is live.
fn workload_fd(listener: &Listener, notification: &Notification, fd: u64) -> Result<OwnedFd, i32> {
    let tid = notification.pid;
    let status = std::fs::read_to_string(format!("/proc/{tid}/status")).map_err(|_| EBADF)?;
    let tgid: i64 = status
        .lines()
        .find_map(|line| line.strip_prefix("Tgid:"))
        .and_then(|value| value.trim().parse().ok())
        .ok_or(EBADF)?;
    // SAFETY: pidfd_open with no flags.
    let pidfd = unsafe { syscall(SYS_PIDFD_OPEN, tgid, 0_i64) };
    if pidfd < 0 {
        return Err(last_errno());
    }
    // SAFETY: the fresh pidfd.
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd as i32) };
    // The thread is still the caller, so the tgid read above wasn't reused.
    if !listener.valid(notification.id) {
        return Err(EBADF);
    }
    // SAFETY: pidfd_getfd copies one descriptor of the target.
    let dup = unsafe { syscall(SYS_PIDFD_GETFD, pidfd.as_raw_fd() as i64, fd as i64, 0_i64) };
    if dup < 0 {
        return Err(last_errno());
    }
    // SAFETY: a fresh descriptor (close-on-exec, per pidfd_getfd).
    Ok(unsafe { OwnedFd::from_raw_fd(dup as i32) })
}

fn socket_int(fd: RawFd, level: i32, name: i32) -> Result<i32, i32> {
    let mut value = 0_i32;
    let mut length = 4_u32;
    // SAFETY: one int of storage.
    if unsafe {
        getsockopt(
            fd,
            level,
            name,
            &mut value as *mut i32 as *mut u8,
            &mut length,
        )
    } != 0
    {
        return Err(last_errno());
    }
    Ok(value)
}

fn bound_device(fd: RawFd) -> Vec<u8> {
    let mut name = [0_u8; 16];
    let mut length = 16_u32;
    // SAFETY: a 16-byte buffer, the size of an interface name.
    if unsafe {
        getsockopt(
            fd,
            SOL_SOCKET,
            SO_BINDTODEVICE,
            name.as_mut_ptr(),
            &mut length,
        )
    } != 0
    {
        return Vec::new();
    }
    let used = &name[..length as usize];
    used.split(|&b| b == 0).next().unwrap_or_default().to_vec()
}

/// A socket address in its kernel form; `None` for another family or a short one.
pub fn decode(bytes: &[u8]) -> Option<SocketAddr> {
    let family = u16::from_le_bytes(bytes.get(..2)?.try_into().ok()?) as i32;
    let port = u16::from_be_bytes(bytes.get(2..4)?.try_into().ok()?);
    match family {
        AF_INET if bytes.len() >= 16 => {
            let ip: [u8; 4] = bytes[4..8].try_into().ok()?;
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port))
        }
        AF_INET6 if bytes.len() >= 24 => {
            let ip: [u8; 16] = bytes[8..24].try_into().ok()?;
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port))
        }
        _ => None,
    }
}

fn encode(address: SocketAddr) -> Vec<u8> {
    match address {
        SocketAddr::V4(v4) => {
            let mut out = vec![0_u8; 16];
            out[..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
            out[2..4].copy_from_slice(&v4.port().to_be_bytes());
            out[4..8].copy_from_slice(&v4.ip().octets());
            out
        }
        SocketAddr::V6(v6) => {
            let mut out = vec![0_u8; 28];
            out[..2].copy_from_slice(&(AF_INET6 as u16).to_le_bytes());
            out[2..4].copy_from_slice(&v6.port().to_be_bytes());
            out[8..24].copy_from_slice(&v6.ip().octets());
            out
        }
    }
}

/// The address with an IPv4-mapped IPv6 address turned back into IPv4.
pub fn unmapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

pub fn is_loopback(ip: IpAddr) -> bool {
    unmapped(ip).is_loopback()
}

fn local_or_peer(fd: RawFd, peer: bool) -> Option<SocketAddr> {
    let mut storage = [0_u8; 128];
    let mut length = 128_u32;
    // SAFETY: a 128-byte buffer, at least sockaddr_storage.
    let status = unsafe {
        if peer {
            getpeername(fd, storage.as_mut_ptr(), &mut length)
        } else {
            getsockname(fd, storage.as_mut_ptr(), &mut length)
        }
    };
    if status != 0 {
        return None;
    }
    decode(&storage[..length as usize])
}

/// `connect` on `fd` to the address in `bytes`, waiting (up to 10 s) if it's non-blocking; 0 or
/// an errno.
fn connect_now(fd: RawFd, bytes: &[u8], wait: bool) -> i32 {
    // SAFETY: an address buffer of its own length.
    if unsafe {
        crate::connect(
            fd,
            bytes.as_ptr() as *const crate::SockaddrVm,
            bytes.len() as u32,
        )
    } == 0
    {
        return 0;
    }
    let errno = last_errno();
    if errno != EINPROGRESS || !wait {
        return errno;
    }
    let mut ready = PollFd {
        fd,
        events: 4, // POLLOUT
        revents: 0,
    };
    // SAFETY: one live pollfd.
    if unsafe { poll(&mut ready, 1, 10_000) } <= 0 {
        return ETIMEDOUT;
    }
    socket_int(fd, SOL_SOCKET, SO_ERROR).unwrap_or(EINVAL)
}

fn on_connect(listener: &Listener, notification: &Notification, config: &'static Config) -> Answer {
    let [fd, address, length, ..] = notification.args;
    let length = (length as usize).min(128);
    if length < 2 {
        return Answer::Errno(EINVAL);
    }
    // The address is copied once; everything below acts on this copy, never on workload memory.
    let bytes = match read_memory(notification.pid, address, length) {
        Ok(bytes) => bytes,
        Err(errno) => return Answer::Errno(errno),
    };
    let socket = match workload_fd(listener, notification, fd) {
        Ok(socket) => socket,
        Err(errno) => return Answer::Errno(errno),
    };
    let domain = match socket_int(socket.as_raw_fd(), SOL_SOCKET, SO_DOMAIN) {
        Ok(domain) => domain,
        Err(ENOTSOCK) => return Answer::Errno(ENOTSOCK),
        Err(errno) => return Answer::Errno(errno),
    };
    if domain != AF_INET && domain != AF_INET6 {
        // AF_UNIX and AF_NETLINK keep their kernel semantics. A sibling thread swapping an INET
        // socket onto this fd before the kernel continues gets a `lo`-bound socket in a VM with
        // no NIC.
        return Answer::Continue;
    }
    if bound_device(socket.as_raw_fd()) != b"lo" {
        log(
            config,
            &format!(
                "NET refused tid={} fd={fd}: an INET socket not bound to lo",
                notification.pid
            ),
        );
        return Answer::Errno(EPERM);
    }
    let family = u16::from_le_bytes([bytes[0], bytes[1]]) as i32;
    let kind = socket_int(socket.as_raw_fd(), SOL_SOCKET, SO_TYPE).unwrap_or(0);
    if family == AF_UNSPEC {
        return match connect_now(socket.as_raw_fd(), &bytes, false) {
            0 => Answer::Value(0),
            errno => Answer::Errno(errno),
        };
    }
    let Some(destination) = decode(&bytes) else {
        return Answer::Errno(if family == AF_INET || family == AF_INET6 {
            EINVAL
        } else {
            EAFNOSUPPORT
        });
    };
    if is_loopback(destination.ip()) {
        // As asked, on the workload's own socket: the kernel's semantics, blocking or not.
        return match connect_now(socket.as_raw_fd(), &bytes, false) {
            0 => Answer::Value(0),
            errno => Answer::Errno(errno),
        };
    }
    let who = format!("tid={} {}", notification.pid, destination);
    if kind != SOCK_STREAM {
        log(
            config,
            &format!("NET refused {who}: UDP leaves the VM only as DNS to the resolver"),
        );
        return Answer::Errno(EACCES);
    }
    if local_or_peer(socket.as_raw_fd(), true).is_some() {
        return Answer::Errno(EISCONN);
    }
    if !listener.valid(notification.id) {
        return Answer::Errno(EINVAL);
    }
    let relay = match connect_to_relay(&socket, domain) {
        Ok(relay) => relay,
        Err(errno) => {
            log(config, &format!("NET failed {who}: relay errno {errno}"));
            return Answer::Errno(errno);
        }
    };
    let local = local_or_peer(socket.as_raw_fd(), false);
    if let Some(local) = local {
        peers().lock().unwrap().insert(local, bytes.clone());
    }
    std::thread::spawn(move || {
        tunnel(relay, destination, &who, config);
        if let Some(local) = local {
            peers().lock().unwrap().remove(&local);
        }
    });
    Answer::Value(0)
}

/// Name the relayed connection from its first bytes, open the gateway tunnel, and splice the two;
/// a refusal resets the program's connection.
fn tunnel(relay: TcpStream, destination: SocketAddr, who: &str, config: &'static Config) {
    let started = Instant::now();
    let (first, named) = match peek_name(&relay) {
        Ok(peeked) => peeked,
        Err(_) => return,
    };
    let (host, source) = match named {
        Some(named) => named,
        None => match answered_name(unmapped(destination.ip())) {
            Some(name) => (name, "dns"),
            None => (unmapped(destination.ip()).to_string(), "ip"),
        },
    };
    let authority = match host.parse::<Ipv6Addr>() {
        Ok(_) => format!("[{host}]:{}", destination.port()),
        Err(_) => format!("{host}:{}", destination.port()),
    };
    let refuse = |what: String| {
        log(config, &what);
        reset(&relay);
    };
    let (gateway, leftover, status) = match gateway_connect(&authority) {
        Ok(opened) => opened,
        Err(error) => {
            return refuse(format!(
                "NET failed {who} ({authority} by {source}): gateway: {error}"
            ));
        }
    };
    if !(200..300).contains(&status) {
        return refuse(format!(
            "NET denied {who} ({authority} by {source}): gateway {status}, reset, {}us",
            started.elapsed().as_micros()
        ));
    }
    let written = (&gateway)
        .write_all(&first)
        .and_then(|()| (&relay).write_all(&leftover));
    if let Err(error) = written {
        return refuse(format!("NET failed {who} ({authority}): {error}"));
    }
    log(
        config,
        &format!(
            "NET tunnel {who} ({authority} by {source}): gateway {status}, {} first bytes, {}us",
            first.len(),
            started.elapsed().as_micros()
        ),
    );
    crate::splice_both(OwnedFd::from(relay), OwnedFd::from(gateway));
}

/// Close `stream` with a reset, so the program's next read or write fails ECONNRESET.
fn reset(stream: &TcpStream) {
    let linger: [i32; 2] = [1, 0];
    // SAFETY: a valid descriptor and an 8-byte `struct linger`.
    unsafe {
        setsockopt(
            stream.as_raw_fd(),
            SOL_SOCKET,
            13, // SO_LINGER
            linger.as_ptr() as *const u8,
            8,
        );
    }
}

/// A tunnel's name, and where it came from.
type Named = (String, &'static str);

/// Read the program's first bytes for up to [`PEEK`], and the name they carry with where it came
/// from: the TLS SNI, or the HTTP `Host`.
fn peek_name(relay: &TcpStream) -> io::Result<(Vec<u8>, Option<Named>)> {
    let deadline = Instant::now() + PEEK;
    let mut first = Vec::new();
    let mut buffer = [0_u8; 4096];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        relay.set_read_timeout(Some(left))?;
        match (&*relay).read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => first.extend_from_slice(&buffer[..read]),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                break;
            }
            Err(error) => return Err(error),
        }
        match first_name(&first) {
            Peeked::More if first.len() < MAX_PEEK => {}
            Peeked::Name(name, source) => {
                relay.set_read_timeout(None)?;
                return Ok((first, Some((name, source))));
            }
            _ => break,
        }
    }
    relay.set_read_timeout(None)?;
    Ok((first, None))
}

/// What a program's first bytes say about the name it wants.
#[derive(Debug, PartialEq, Eq)]
pub enum Peeked {
    Name(String, &'static str),
    More,
    Nameless,
}

/// The name in a TLS ClientHello's SNI or an HTTP/1 request's `Host`.
pub fn first_name(first: &[u8]) -> Peeked {
    match first.first() {
        None => Peeked::More,
        Some(0x16) => client_hello_sni(first),
        Some(b) if b.is_ascii_uppercase() => http_host(first),
        Some(_) => Peeked::Nameless,
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
}

fn client_hello_sni(record: &[u8]) -> Peeked {
    let Some(header) = record.get(..5) else {
        return Peeked::More;
    };
    let length = u16::from_be_bytes([header[3], header[4]]) as usize;
    let Some(body) = record.get(5..5 + length) else {
        return Peeked::More;
    };
    let parse = || -> Option<String> {
        let mut at = 0;
        let take = |at: &mut usize, n: usize| -> Option<&[u8]> {
            let slice = body.get(*at..*at + n)?;
            *at += n;
            Some(slice)
        };
        let u8_at = |at: &mut usize| -> Option<usize> { Some(take(at, 1)?[0] as usize) };
        let u16_at = |at: &mut usize| -> Option<usize> {
            let b = take(at, 2)?;
            Some(u16::from_be_bytes([b[0], b[1]]) as usize)
        };
        if u8_at(&mut at)? != 1 {
            return None; // not a ClientHello
        }
        take(&mut at, 3 + 2 + 32)?; // length, version, random
        let session = u8_at(&mut at)?;
        take(&mut at, session)?;
        let suites = u16_at(&mut at)?;
        take(&mut at, suites)?;
        let compression = u8_at(&mut at)?;
        take(&mut at, compression)?;
        let extensions = u16_at(&mut at)?;
        let end = at + extensions;
        while at + 4 <= end {
            let kind = u16_at(&mut at)?;
            let size = u16_at(&mut at)?;
            let data = take(&mut at, size)?;
            if kind == 0 && data.len() >= 5 && data[2] == 0 {
                let name_length = u16::from_be_bytes([data[3], data[4]]) as usize;
                let name = std::str::from_utf8(data.get(5..5 + name_length)?).ok()?;
                return Some(name.trim_end_matches('.').to_ascii_lowercase());
            }
        }
        None
    };
    match parse() {
        Some(name) if valid_name(&name) => Peeked::Name(name, "sni"),
        _ => Peeked::Nameless,
    }
}

fn http_host(first: &[u8]) -> Peeked {
    let Some(end) = first.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Peeked::More;
    };
    let Ok(head) = std::str::from_utf8(&first[..end]) else {
        return Peeked::Nameless;
    };
    let mut lines = head.split("\r\n");
    let request = lines.next().unwrap_or("");
    if !request.contains(" HTTP/1.") {
        return Peeked::Nameless;
    }
    for line in lines {
        let Some((field, value)) = line.split_once(':') else {
            continue;
        };
        if !field.trim().eq_ignore_ascii_case("host") {
            continue;
        }
        let value = value.trim();
        let host = if let Some(rest) = value.strip_prefix('[') {
            rest.split(']').next().unwrap_or("")
        } else {
            value.rsplit_once(':').map_or(value, |(host, _)| host)
        };
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if valid_name(&host) || host.parse::<IpAddr>().is_ok() {
            return Peeked::Name(host, "host");
        }
        return Peeked::Nameless;
    }
    Peeked::Nameless
}

/// The original destination of each relayed socket, by the socket's loopback address.
fn peers() -> &'static Mutex<HashMap<SocketAddr, Vec<u8>>> {
    static PEERS: OnceLock<Mutex<HashMap<SocketAddr, Vec<u8>>>> = OnceLock::new();
    PEERS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// `getpeername` on a relayed socket answers the address the program connected to.
fn on_getpeername(listener: &Listener, notification: &Notification) -> Answer {
    let [fd, address, length, ..] = notification.args;
    let Ok(socket) = workload_fd(listener, notification, fd) else {
        return Answer::Continue;
    };
    let Some(local) = local_or_peer(socket.as_raw_fd(), false) else {
        return Answer::Continue;
    };
    if local_or_peer(socket.as_raw_fd(), true).is_none() {
        return Answer::Errno(ENOTCONN);
    }
    let Some(original) = peers().lock().unwrap().get(&local).cloned() else {
        return Answer::Continue;
    };
    let Ok(room) = read_memory(notification.pid, length, 4) else {
        return Answer::Errno(EFAULT);
    };
    let room = u32::from_ne_bytes([room[0], room[1], room[2], room[3]]) as usize;
    let actual = original.len() as u32;
    if !listener.valid(notification.id) {
        return Answer::Errno(EINVAL);
    }
    let copied = write_memory(
        notification.pid,
        address,
        &original[..room.min(original.len())],
    )
    .and_then(|()| write_memory(notification.pid, length, &actual.to_ne_bytes()));
    match copied {
        Ok(()) => Answer::Value(0),
        Err(errno) => Answer::Errno(errno),
    }
}

/// `CONNECT authority` to the gateway; the tunnel, any bytes past the response head, and the
/// status code.
fn gateway_connect(authority: &str) -> io::Result<(UnixStream, Vec<u8>, u16)> {
    let mut tunnel = crate::vsock_connect(GATEWAY.0, GATEWAY.1)?;
    tunnel.set_read_timeout(Some(Duration::from_secs(30)))?;
    tunnel.write_all(
        format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes(),
    )?;
    let mut head = Vec::new();
    let mut buffer = [0_u8; 1024];
    let end = loop {
        let read = tunnel.read(&mut buffer)?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the gateway closed before answering",
            ));
        }
        head.extend_from_slice(&buffer[..read]);
        if let Some(at) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        if head.len() > 16 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "a response head too long",
            ));
        }
    };
    let status = status_code(&head[..end])
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no status line"))?;
    tunnel.set_read_timeout(None)?;
    Ok((tunnel, head[end..].to_vec(), status))
}

/// The status code of an HTTP/1 response head.
pub fn status_code(head: &[u8]) -> Option<u16> {
    let line = head.split(|&b| b == b'\r').next()?;
    let line = std::str::from_utf8(line).ok()?;
    let mut parts = line.split(' ');
    parts
        .next()
        .filter(|version| version.starts_with("HTTP/1."))?;
    parts.next()?.parse().ok()
}

/// Connect the workload's socket to a one-shot loopback relay, and accept exactly that socket.
fn connect_to_relay(socket: &OwnedFd, domain: i32) -> Result<TcpStream, i32> {
    // A v6-only socket can't reach a v4-mapped address; it gets a relay on ::1.
    let v6_only = domain == AF_INET6 && socket_int(socket.as_raw_fd(), 41, 26) == Ok(1);
    let host = if v6_only {
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    } else {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    };
    let relay = TcpListener::bind((host, 0)).map_err(|e| errno_of(&e))?;
    let port = relay.local_addr().map_err(|e| errno_of(&e))?.port();
    let target = match host {
        IpAddr::V4(v4) if domain == AF_INET6 => {
            SocketAddr::new(IpAddr::V6(v4.to_ipv6_mapped()), port)
        }
        host => SocketAddr::new(host, port),
    };
    match connect_now(socket.as_raw_fd(), &encode(target), true) {
        0 => {}
        errno => return Err(errno),
    }
    let expected = local_or_peer(socket.as_raw_fd(), false).ok_or(EINVAL)?;
    relay.set_nonblocking(true).map_err(|e| errno_of(&e))?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let accepted = loop {
        match relay.accept() {
            Ok((stream, peer))
                if peer.port() == expected.port()
                    && unmapped(peer.ip()) == unmapped(expected.ip()) =>
            {
                break stream;
            }
            Ok(_) => {} // someone else raced to the relay port: drop it
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() > deadline {
                    return Err(ETIMEDOUT);
                }
                let mut wait = PollFd {
                    fd: relay.as_raw_fd(),
                    events: 1,
                    revents: 0,
                };
                // SAFETY: one live pollfd.
                unsafe {
                    poll(&mut wait, 1, 100);
                }
            }
            Err(error) => return Err(errno_of(&error)),
        }
    };
    accepted.set_nonblocking(false).map_err(|e| errno_of(&e))?;
    let _ = accepted.set_nodelay(true);
    Ok(accepted)
}

/// One datagram a workload send carries, copied out of its memory.
struct Datagram {
    name: Option<Vec<u8>>,
    data: Vec<u8>,
}

const EOPNOTSUPP: i32 = 95;
const EMSGSIZE: i32 = 90;
const MAX_DATAGRAM: usize = 256 * 1024;

/// Sends. On a UDP INET socket the broker sends the datagrams itself, from its copy of them, on
/// its duplicate of the socket, so a sibling thread rewriting the address after the check changes
/// nothing; an address past loopback fails EACCES. Other sockets continue: a TCP send ignores its
/// address (Fast Open is refused in the filter), and AF_UNIX doesn't leave the VM.
fn on_send(listener: &Listener, notification: &Notification, config: &'static Config) -> Answer {
    let tid = notification.pid;
    let args = notification.args;
    let socket = match workload_fd(listener, notification, args[0]) {
        Ok(socket) => socket,
        Err(errno) => return Answer::Errno(errno),
    };
    match socket_int(socket.as_raw_fd(), SOL_SOCKET, SO_DOMAIN) {
        Ok(AF_INET | AF_INET6) => {}
        _ => return Answer::Continue,
    }
    if socket_int(socket.as_raw_fd(), SOL_SOCKET, SO_TYPE) != Ok(SOCK_DGRAM) {
        return Answer::Continue;
    }
    let (datagrams, flags) = match notification.nr as u32 {
        NR_SENDTO => {
            let length = args[2] as usize;
            if length > MAX_DATAGRAM {
                return Answer::Errno(EMSGSIZE);
            }
            let data = match read_memory(tid, args[1], length) {
                Ok(data) => data,
                Err(errno) if length > 0 => return Answer::Errno(errno),
                Err(_) => Vec::new(),
            };
            let name = match read_memory(tid, args[4], (args[5] as usize).min(128)) {
                Ok(name) => name,
                Err(errno) => return Answer::Errno(errno),
            };
            (
                vec![Datagram {
                    name: Some(name),
                    data,
                }],
                args[3] as i32,
            )
        }
        NR_SENDMSG => match read_message(tid, args[1]) {
            Ok(datagram) => (vec![datagram], args[2] as i32),
            Err(errno) => return Answer::Errno(errno),
        },
        _ => {
            let count = (args[2] as usize).min(64);
            let mut datagrams = Vec::new();
            for index in 0..count {
                match read_message(tid, args[1] + 64 * index as u64) {
                    Ok(datagram) => datagrams.push(datagram),
                    Err(errno) => return Answer::Errno(errno),
                }
            }
            (datagrams, args[3] as i32)
        }
    };
    for datagram in &datagrams {
        let Some(name) = &datagram.name else { continue };
        match decode(name) {
            Some(address) if is_loopback(address.ip()) => {}
            Some(address) => {
                log(
                    config,
                    &format!(
                        "NET refused tid={tid} send to {address}: UDP leaves the VM only as DNS to the resolver"
                    ),
                );
                return Answer::Errno(EACCES);
            }
            None => return Answer::Errno(EAFNOSUPPORT),
        }
    }
    if !listener.valid(notification.id) {
        return Answer::Errno(EINVAL);
    }
    let mut sent = 0_i64;
    for (index, datagram) in datagrams.iter().enumerate() {
        let (name, length) = match &datagram.name {
            Some(name) => (name.as_ptr(), name.len() as u32),
            None => (std::ptr::null(), 0),
        };
        // SAFETY: the copied payload and address, on the broker's duplicate of the socket.
        let result = unsafe {
            sendto(
                socket.as_raw_fd(),
                datagram.data.as_ptr(),
                datagram.data.len(),
                flags,
                name,
                length,
            )
        };
        if result < 0 {
            let errno = last_errno();
            return if index == 0 {
                Answer::Errno(errno)
            } else {
                Answer::Value(sent)
            };
        }
        if notification.nr as u32 == NR_SENDMMSG {
            // sendmmsg reports each message's length in its msg_len.
            let _ = write_memory(
                tid,
                args[1] + 64 * index as u64 + 56,
                &(result as u32).to_le_bytes(),
            );
            sent += 1;
        } else {
            sent = result as i64;
        }
    }
    Answer::Value(sent)
}

/// The `msghdr` at `address` (arm64 layout): its address and its payload. Ancillary data (which
/// can carry a per-message source or interface) is refused.
fn read_message(tid: u32, address: u64) -> Result<Datagram, i32> {
    let header = read_memory(tid, address, 56)?;
    let word = |at: usize| u64::from_le_bytes(header[at..at + 8].try_into().unwrap());
    let (name, name_length) = (word(0), word(8) as u32 as usize);
    let (iov, iov_count) = (word(16), word(24) as usize);
    if word(40) != 0 {
        return Err(EOPNOTSUPP);
    }
    if iov_count > 1024 {
        return Err(EMSGSIZE);
    }
    let mut data = Vec::new();
    if iov_count > 0 {
        let vectors = read_memory(tid, iov, 16 * iov_count)?;
        for vector in vectors.as_chunks::<16>().0 {
            let base = u64::from_le_bytes(vector[..8].try_into().unwrap());
            let length = u64::from_le_bytes(vector[8..].try_into().unwrap()) as usize;
            if data.len() + length > MAX_DATAGRAM {
                return Err(EMSGSIZE);
            }
            if length > 0 {
                data.extend_from_slice(&read_memory(tid, base, length)?);
            }
        }
    }
    let name = if name == 0 || name_length == 0 {
        None
    } else {
        Some(read_memory(tid, name, name_length.min(128))?)
    };
    Ok(Datagram { name, data })
}

/// Write `bytes` at `address` in thread `tid`.
fn write_memory(tid: u32, address: u64, bytes: &[u8]) -> Result<(), i32> {
    let local = IoVec {
        base: bytes.as_ptr() as *mut u8,
        length: bytes.len(),
    };
    let remote = IoVec {
        base: address as *mut u8,
        length: bytes.len(),
    };
    // SAFETY: one local buffer; the kernel checks the remote range.
    let written = unsafe { process_vm_writev(tid as i32, &local, 1, &remote, 1, 0) };
    if written != bytes.len() as isize {
        return Err(EFAULT);
    }
    Ok(())
}

// ---- the broker's endpoints ----

/// The broker's socket for the agent's sandbox: a root peer sends its listener's fd number, the
/// broker takes the listener with `pidfd_getfd`, and answers one byte.
pub fn start(path: &str, config: &'static Config) -> io::Result<()> {
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    start_resolver(config)?;
    log(
        config,
        &format!("NET broker on {path}; resolver on {RESOLVER}:53"),
    );
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            std::thread::spawn(move || {
                let mut credentials = [0_u32; 3];
                let mut length = 12_u32;
                // SAFETY: a ucred-sized buffer.
                let status = unsafe {
                    getsockopt(
                        stream.as_raw_fd(),
                        SOL_SOCKET,
                        SO_PEERCRED,
                        credentials.as_mut_ptr() as *mut u8,
                        &mut length,
                    )
                };
                let (pid, uid) = (credentials[0], credentials[1]);
                if status != 0 || uid != 0 {
                    log(
                        config,
                        &format!("NET refused a handoff from uid {uid} pid {pid}"),
                    );
                    return;
                }
                take_listener(stream, Some(pid), format!("sandbox pid {pid}"), config);
            });
        }
    });
    Ok(())
}

/// The channel a spawned tool hands its listener over, and the thread that takes it.
pub fn channel_for_spawn(config: &'static Config, who: String) -> io::Result<OwnedFd> {
    let (ours, theirs) = UnixStream::pair()?;
    std::thread::spawn(move || take_listener(ours, None, who, config));
    Ok(OwnedFd::from(theirs))
}

/// Read the listener's fd number (and the sender's pid), take the listener, answer, and serve it.
/// `expected_pid` is the kernel's word for who connected, when there is one.
fn take_listener(
    mut stream: UnixStream,
    expected_pid: Option<u32>,
    who: String,
    config: &'static Config,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut message = [0_u8; 8];
    if stream.read_exact(&mut message).is_err() {
        return; // the spawn failed before the filter went in
    }
    let fd = u32::from_le_bytes(message[..4].try_into().unwrap());
    let pid = u32::from_le_bytes(message[4..].try_into().unwrap());
    if expected_pid.is_some_and(|expected| expected != pid) {
        log(
            config,
            &format!("NET refused a handoff: pid {pid} but the peer is {expected_pid:?}"),
        );
        return;
    }
    let taken = (|| {
        // SAFETY: pidfd_open with no flags.
        let pidfd = unsafe { syscall(SYS_PIDFD_OPEN, pid as i64, 0_i64) };
        if pidfd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the fresh pidfd.
        let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd as i32) };
        // SAFETY: pidfd_getfd copies one descriptor of the target, which is waiting on our answer.
        let listener =
            unsafe { syscall(SYS_PIDFD_GETFD, pidfd.as_raw_fd() as i64, fd as i64, 0_i64) };
        if listener < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a fresh descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(listener as i32) })
    })();
    match taken {
        Ok(listener) => {
            if stream.write_all(b"k").is_ok() {
                serve(listener, format!("{who} (pid {pid})"), config);
            }
        }
        Err(error) => {
            log(
                config,
                &format!("NET handoff from pid {pid} failed: {error}"),
            );
            let _ = stream.write_all(b"n");
        }
    }
}

// ---- the resolver ----

/// The most addresses the broker remembers names for; a full map starts over.
const MAX_ANSWERS: usize = 1 << 16;

/// The name each address was last answered for.
fn answers() -> &'static Mutex<HashMap<IpAddr, String>> {
    static ANSWERS: OnceLock<Mutex<HashMap<IpAddr, String>>> = OnceLock::new();
    ANSWERS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The name the resolver last answered `ip` for.
fn answered_name(ip: IpAddr) -> Option<String> {
    answers().lock().unwrap().get(&ip).cloned()
}

/// One question: its name, type, class, and where the question section ends.
pub struct Question {
    pub name: String,
    pub qtype: u16,
    pub end: usize,
}

/// The single question of a standard query, or the rcode to refuse it with.
pub fn question(query: &[u8]) -> Result<Question, u8> {
    let opcode = query[2] & 0x78;
    let questions = u16::from_be_bytes([query[4], query[5]]);
    if opcode != 0 || questions != 1 {
        return Err(4); // NOTIMP
    }
    let mut at = 12;
    let mut labels = Vec::new();
    loop {
        let length = *query.get(at).ok_or(1_u8)? as usize;
        at += 1;
        if length == 0 {
            break;
        }
        if length > 63 {
            return Err(1); // FORMERR: no compression in a question
        }
        let label = query.get(at..at + length).ok_or(1_u8)?;
        labels.push(std::str::from_utf8(label).map_err(|_| 1_u8)?);
        at += length;
    }
    let qtype = u16::from_be_bytes(query.get(at..at + 2).ok_or(1_u8)?.try_into().unwrap());
    query.get(at + 2..at + 4).ok_or(1_u8)?;
    let name = labels.join(".").to_ascii_lowercase();
    if !valid_name(&name) {
        return Err(3); // NXDOMAIN
    }
    Ok(Question {
        name,
        qtype,
        end: at + 4,
    })
}

/// A reply to `query` with no records: `rcode`, and the truncation bit when `truncated`.
fn bare_reply(query: &[u8], question_end: usize, rcode: u8, truncated: bool) -> Vec<u8> {
    let mut out = query[..2].to_vec();
    let flags = 0x80 | (query[2] & 0x79) | if truncated { 0x02 } else { 0 };
    out.extend_from_slice(&[flags, 0x80 | rcode]);
    let questions = u16::from(question_end > 12);
    out.extend_from_slice(&questions.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(&query[12..question_end]);
    out
}

/// The A and AAAA addresses in a DNS response's answer section.
pub fn answer_addresses(reply: &[u8]) -> Vec<IpAddr> {
    let mut found = Vec::new();
    let (Some(head), Ok(asked)) = (reply.get(..12), question(reply)) else {
        return found;
    };
    let answers = u16::from_be_bytes([head[6], head[7]]);
    let mut at = asked.end;
    for _ in 0..answers {
        // A name: labels, or a compression pointer that ends it.
        loop {
            let Some(&length) = reply.get(at) else {
                return found;
            };
            if length & 0xC0 == 0xC0 {
                at += 2;
                break;
            }
            at += 1 + length as usize;
            if length == 0 {
                break;
            }
        }
        let Some(fixed) = reply.get(at..at + 10) else {
            return found;
        };
        let (kind, size) = (
            u16::from_be_bytes([fixed[0], fixed[1]]),
            u16::from_be_bytes([fixed[8], fixed[9]]) as usize,
        );
        at += 10;
        let Some(data) = reply.get(at..at + size) else {
            return found;
        };
        match (kind, size) {
            (1, 4) => found.push(IpAddr::from(<[u8; 4]>::try_from(data).unwrap())),
            (28, 16) => found.push(IpAddr::from(<[u8; 16]>::try_from(data).unwrap())),
            _ => {}
        }
        at += size;
    }
    found
}

/// The largest UDP reply the query's sender accepts: its EDNS size, or 512.
fn udp_limit(query: &[u8], question_end: usize) -> usize {
    let additional = u16::from_be_bytes([query[10], query[11]]);
    // An OPT record right after the question: root name, type 41, class = payload size.
    if additional > 0
        && let Some(opt) = query.get(question_end..question_end + 5)
        && opt[0] == 0
        && u16::from_be_bytes([opt[1], opt[2]]) == 41
    {
        return (u16::from_be_bytes([opt[3], opt[4]]) as usize).max(512);
    }
    512
}

/// Send one query to the trusted VM's resolver and read its reply.
fn forward(query: &[u8]) -> io::Result<Vec<u8>> {
    let mut upstream = crate::vsock_connect(DNS_UPSTREAM.0, DNS_UPSTREAM.1)?;
    upstream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut framed = (query.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(query);
    upstream.write_all(&framed)?;
    let mut length = [0_u8; 2];
    upstream.read_exact(&mut length)?;
    let mut reply = vec![0_u8; u16::from_be_bytes(length) as usize];
    upstream.read_exact(&mut reply)?;
    Ok(reply)
}

/// The answer to one DNS query, resolved in the trusted VM, or `None` for a packet to drop.
/// `udp` caps the reply at what the sender accepts, setting the truncation bit past it.
pub fn answer_query(query: &[u8], udp: bool) -> Option<Vec<u8>> {
    answer_with(query, udp, forward)
}

fn answer_with(
    query: &[u8],
    udp: bool,
    resolve: impl Fn(&[u8]) -> io::Result<Vec<u8>>,
) -> Option<Vec<u8>> {
    if query.len() < 12 || query[2] & 0x80 != 0 {
        return None;
    }
    let asked = match question(query) {
        Ok(asked) => asked,
        Err(rcode) => return Some(bare_reply(query, 12, rcode, false)),
    };
    if asked.name == "localhost" || asked.name.ends_with(".localhost") {
        let mut out = bare_reply(query, asked.end, 0, false);
        if asked.qtype == 1 {
            out[7] = 1;
            out.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
            out.extend_from_slice(&60_u32.to_be_bytes());
            out.extend_from_slice(&4_u16.to_be_bytes());
            out.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
        }
        return Some(out);
    }
    let reply = match resolve(query) {
        Ok(reply) if reply.len() >= 12 && reply[..2] == query[..2] => reply,
        _ => return Some(bare_reply(query, asked.end, 2, false)), // SERVFAIL
    };
    {
        let mut answers = answers().lock().unwrap();
        for address in answer_addresses(&reply) {
            if answers.len() >= MAX_ANSWERS {
                answers.clear();
            }
            answers.insert(address, asked.name.clone());
        }
    }
    if udp && reply.len() > udp_limit(query, asked.end) {
        return Some(bare_reply(query, asked.end, reply[3] & 0x0f, true));
    }
    Some(reply)
}

fn start_resolver(config: &'static Config) -> io::Result<()> {
    let udp = UdpSocket::bind((RESOLVER, 53))?;
    let tcp = TcpListener::bind((RESOLVER, 53))?;
    std::thread::spawn(move || {
        let mut buffer = [0_u8; 1500];
        loop {
            let Ok((read, peer)) = udp.recv_from(&mut buffer) else {
                continue;
            };
            let query = buffer[..read].to_vec();
            let udp = udp.try_clone().expect("dup");
            std::thread::spawn(move || {
                if let Some(reply) = answer_query(&query, true) {
                    let _ = udp.send_to(&reply, peer);
                }
            });
        }
    });
    std::thread::spawn(move || {
        for stream in tcp.incoming() {
            let Ok(mut stream) = stream else { continue };
            let _ = stream.set_nodelay(true);
            std::thread::spawn(move || serve_dns_tcp(&mut stream));
        }
    });
    let _ = config;
    Ok(())
}

fn serve_dns_tcp(stream: &mut TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    loop {
        let mut length = [0_u8; 2];
        if stream.read_exact(&mut length).is_err() {
            return;
        }
        let mut query = vec![0_u8; u16::from_be_bytes(length) as usize];
        if stream.read_exact(&mut query).is_err() {
            return;
        }
        let Some(reply) = answer_query(&query, false) else {
            return;
        };
        let mut out = (reply.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&reply);
        if stream.write_all(&out).is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut out = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&1_u16.to_be_bytes());
        out
    }

    /// A reply to `query` with one A record for `ip`, its name compressed to the question.
    fn reply_with(query: &[u8], ip: [u8; 4]) -> Vec<u8> {
        let mut out = query.to_vec();
        out[2] |= 0x80;
        out[3] = 0x80;
        out[7] = 1;
        out.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        out.extend_from_slice(&ip);
        out
    }

    #[test]
    fn a_query_is_resolved_upstream_and_its_addresses_map_back_to_the_name() {
        let asked = query("Real.Example.COM", 1);
        let reply = answer_with(&asked, true, |q| Ok(reply_with(q, [93, 184, 215, 14]))).unwrap();
        assert_eq!(
            reply,
            reply_with(&asked, [93, 184, 215, 14]),
            "the real answer, verbatim"
        );
        assert_eq!(
            answered_name("93.184.215.14".parse().unwrap()).as_deref(),
            Some("real.example.com")
        );
    }

    #[test]
    fn a_failed_upstream_is_servfail_and_a_mismatched_id_is_not_trusted() {
        let asked = query("down.example", 1);
        let failed = answer_with(&asked, true, |_| Err(io::ErrorKind::TimedOut.into())).unwrap();
        assert_eq!(failed[3] & 0x0f, 2, "SERVFAIL");
        let forged = answer_with(&asked, true, |q| {
            let mut reply = reply_with(q, [10, 0, 0, 1]);
            reply[0] ^= 0xff;
            Ok(reply)
        })
        .unwrap();
        assert_eq!(forged[3] & 0x0f, 2, "SERVFAIL");
        assert_eq!(answered_name("10.0.0.1".parse().unwrap()), None);
    }

    #[test]
    fn a_udp_reply_past_512_bytes_is_truncated_and_tcp_gets_it_whole() {
        let asked = query("big.example", 16);
        let big = |q: &[u8]| {
            let mut reply = q.to_vec();
            reply[2] |= 0x80;
            reply.resize(900, 0);
            Ok(reply)
        };
        let udp = answer_with(&asked, true, big).unwrap();
        assert_eq!(udp[2] & 0x02, 0x02, "TC set");
        assert!(udp.len() <= 512);
        assert_eq!(answer_with(&asked, false, big).unwrap().len(), 900);
    }

    #[test]
    fn localhost_is_answered_here_and_never_forwarded() {
        let reply = answer_with(&query("localhost", 1), true, |_| panic!("forwarded")).unwrap();
        assert_eq!(&reply[reply.len() - 4..], &[127, 0, 0, 1]);
    }

    /// A minimal TLS 1.2 ClientHello naming `name`.
    fn client_hello(name: &str) -> Vec<u8> {
        let mut sni = vec![0, 0];
        let entry_length = (name.len() + 3) as u16;
        let mut extension = entry_length.to_be_bytes().to_vec();
        extension.push(0);
        extension.extend_from_slice(&(name.len() as u16).to_be_bytes());
        extension.extend_from_slice(name.as_bytes());
        sni.extend_from_slice(&(extension.len() as u16).to_be_bytes());
        sni.extend_from_slice(&extension);
        let mut body = vec![3, 3];
        body.extend_from_slice(&[7; 32]);
        body.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
        body.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        body.extend_from_slice(&sni);
        let mut handshake = vec![1, 0];
        handshake.extend_from_slice(&(body.len() as u16).to_be_bytes());
        handshake.extend_from_slice(&body);
        let mut record = vec![0x16, 3, 1];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn the_first_bytes_name_the_tunnel_by_sni_then_host() {
        let hello = client_hello("API.Example.com");
        assert_eq!(
            first_name(&hello),
            Peeked::Name("api.example.com".into(), "sni")
        );
        assert_eq!(
            first_name(&hello[..hello.len() - 3]),
            Peeked::More,
            "a split record"
        );
        assert_eq!(
            first_name(b"GET / HTTP/1.1\r\nhost: Files.Example:8080\r\n\r\n"),
            Peeked::Name("files.example".into(), "host")
        );
        assert_eq!(first_name(b"GET / HTTP/1.1\r\nHost: a"), Peeked::More);
        assert_eq!(
            first_name(b"GET / HTTP/1.0\r\n\r\n"),
            Peeked::Nameless,
            "no Host"
        );
        assert_eq!(
            first_name(b"\x00\x00\x00\x08\x04\xd2\x16\x2f"),
            Peeked::Nameless
        );
        assert_eq!(first_name(b""), Peeked::More);
    }

    #[test]
    fn mapped_loopback_is_loopback_and_mapped_outside_is_not() {
        assert!(is_loopback("::ffff:127.0.0.1".parse().unwrap()));
        assert!(is_loopback("127.0.0.53".parse().unwrap()));
        assert!(!is_loopback("::ffff:198.18.0.1".parse().unwrap()));
        assert_eq!(
            unmapped("::ffff:198.18.0.1".parse().unwrap()),
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))
        );
    }

    #[test]
    fn socket_addresses_round_trip_through_the_kernel_form() {
        for text in ["93.184.215.14:443", "[2001:db8::1]:8443"] {
            let address: SocketAddr = text.parse().unwrap();
            assert_eq!(decode(&encode(address)), Some(address));
        }
        assert_eq!(decode(&[1, 0, 0, 0]), None, "AF_UNIX is not INET");
    }

    #[test]
    fn the_gateway_status_line_is_read() {
        assert_eq!(
            status_code(b"HTTP/1.1 200 Connection established\r\n\r\n"),
            Some(200)
        );
        assert_eq!(status_code(b"HTTP/1.1 403 Forbidden\r\n\r\n"), Some(403));
        assert_eq!(status_code(b"SSH-2.0\r\n\r\n"), None);
    }

    #[test]
    fn every_filter_jump_lands_inside_the_program() {
        let filter = program();
        for (index, op) in filter.iter().enumerate() {
            if op.code == 0x15 || op.code == 0x45 {
                assert!(index + 1 + (op.jt as usize) < filter.len());
                assert!(index + 1 + (op.jf as usize) < filter.len());
            }
        }
        assert_eq!(filter.last().unwrap().code, 0x06, "ends in a return");
    }
}
