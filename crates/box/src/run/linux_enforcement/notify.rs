use std::io::{self, Read as _};
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

#[repr(C)]
#[derive(Default)]
pub(super) struct Data {
    pub number: i32,
    pub arch: u32,
    pub instruction: u64,
    pub args: [u64; 6],
}

#[repr(C)]
#[derive(Default)]
pub(super) struct Request {
    pub id: u64,
    pub pid: u32,
    pub flags: u32,
    pub data: Data,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PathArgument {
    pub directory: i32,
    pub argument: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Operation {
    Open {
        path: PathArgument,
        flags: u64,
        mode: u64,
    },
    Truncate {
        path: PathArgument,
        length: u64,
    },
    Remove {
        path: PathArgument,
        flags: u64,
    },
    Rename {
        source: PathArgument,
        destination: PathArgument,
        flags: u64,
    },
    Mkdir {
        path: PathArgument,
        mode: u64,
    },
    Symlink {
        path: PathArgument,
    },
}

impl Operation {
    pub(super) fn is_file(self) -> bool {
        match self {
            Self::Open { flags, .. } => {
                flags & libc::O_CREAT as u64 == 0 || flags & libc::O_PATH as u64 != 0
            }
            Self::Truncate { .. } => true,
            _ => false,
        }
    }
}

impl Request {
    pub(super) fn operation(&self) -> Option<Operation> {
        let args = self.data.args;
        let at = |directory: usize, argument| PathArgument {
            directory: args[directory] as i32,
            argument,
        };
        let current = |argument| PathArgument {
            directory: libc::AT_FDCWD,
            argument,
        };
        Some(match self.data.number as libc::c_long {
            libc::SYS_openat => Operation::Open {
                path: at(0, 1),
                flags: args[2],
                mode: args[3],
            },
            libc::SYS_truncate => Operation::Truncate {
                path: current(0),
                length: args[1],
            },
            libc::SYS_unlinkat => Operation::Remove {
                path: at(0, 1),
                flags: args[2],
            },
            libc::SYS_renameat | libc::SYS_renameat2 => Operation::Rename {
                source: at(0, 1),
                destination: at(2, 3),
                flags: if self.data.number as libc::c_long == libc::SYS_renameat2 {
                    args[4]
                } else {
                    0
                },
            },
            libc::SYS_mkdirat => Operation::Mkdir {
                path: at(0, 1),
                mode: args[2],
            },
            libc::SYS_symlinkat => Operation::Symlink { path: at(1, 2) },
            #[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
            libc::SYS_open => Operation::Open {
                path: current(0),
                flags: args[1],
                mode: args[2],
            },
            #[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
            libc::SYS_mkdir => Operation::Mkdir {
                path: current(0),
                mode: args[1],
            },
            #[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
            libc::SYS_unlink => Operation::Remove {
                path: current(0),
                flags: 0,
            },
            #[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
            libc::SYS_rmdir => Operation::Remove {
                path: current(0),
                flags: libc::AT_REMOVEDIR as u64,
            },
            #[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
            libc::SYS_rename => Operation::Rename {
                source: current(0),
                destination: current(1),
                flags: 0,
            },
            #[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
            libc::SYS_symlink => Operation::Symlink { path: current(1) },
            _ => return None,
        })
    }
}

fn native_architecture(arch: u32) -> bool {
    if !cfg!(target_pointer_width = "64") {
        return false;
    }
    let machine = match std::env::consts::ARCH {
        "aarch64" => libc::EM_AARCH64,
        "x86_64" => libc::EM_X86_64,
        _ => return false,
    };
    // Linux audit.h combines the ELF machine with the 64-bit and little-endian flags.
    arch == (u32::from(machine) | 0xc000_0000)
}

#[repr(C)]
#[derive(Default)]
struct Response {
    id: u64,
    value: i64,
    error: i32,
    flags: u32,
}

#[repr(C)]
#[derive(Default)]
struct AddFd {
    id: u64,
    flags: u32,
    source: u32,
    target: u32,
    target_flags: u32,
}

const fn ioctl(direction: u64, number: u64, size: usize) -> libc::c_ulong {
    ((direction << 30) | ((size as u64) << 16) | (33 << 8) | number) as libc::c_ulong
}

pub(super) fn checked(value: i32) -> io::Result<i32> {
    if value == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(value)
    }
}

#[cfg(test)]
pub(super) fn transfer(socket: &UnixStream, fds: &[RawFd]) -> io::Result<()> {
    let mut byte = 1_u8;
    let mut vector = libc::iovec {
        iov_base: (&mut byte as *mut u8).cast(),
        iov_len: 1,
    };
    let mut control = [0_usize; 8];
    // SAFETY: Zero is valid for msghdr; the live buffers and their lengths are assigned before use.
    let mut message: libc::msghdr = unsafe { zeroed() };
    message.msg_iov = &mut vector;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    // SAFETY: The test callers supply small descriptor slices; the buffer-size assertion guards the subsequent copy.
    message.msg_controllen =
        unsafe { libc::CMSG_SPACE(std::mem::size_of_val(fds) as u32) } as usize;
    assert!(message.msg_controllen <= size_of::<[usize; 8]>());
    // SAFETY: Aligned control storage fits the header and descriptors. All buffers remain live through sendmsg.
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&message);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(std::mem::size_of_val(fds) as u32) as usize;
        std::ptr::copy_nonoverlapping(fds.as_ptr(), libc::CMSG_DATA(header).cast(), fds.len());
        checked(libc::sendmsg(socket.as_raw_fd(), &message, libc::MSG_NOSIGNAL) as i32)?;
    }
    Ok(())
}

pub(super) fn receive_handles(socket: &UnixStream, count: usize) -> io::Result<Vec<OwnedFd>> {
    let mut byte = 0_u8;
    let mut vector = libc::iovec {
        iov_base: (&mut byte as *mut u8).cast(),
        iov_len: 1,
    };
    let mut control = [0_usize; 8];
    // SAFETY: Zero is valid for msghdr; the live buffers and their lengths are assigned before use.
    let mut message: libc::msghdr = unsafe { zeroed() };
    message.msg_iov = &mut vector;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = size_of::<[usize; 8]>();
    // SAFETY: recvmsg receives live, aligned buffers. Header bounds precede descriptor reads.
    // SCM_RIGHTS supplies fresh descriptors, each transferred once into OwnedFd for error-path cleanup.
    unsafe {
        let received = loop {
            match checked(
                libc::recvmsg(socket.as_raw_fd(), &mut message, libc::MSG_CMSG_CLOEXEC) as i32,
            ) {
                // a stop and `SIGCONT` interrupt a receive with a timeout, also with no handler
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                received => break received?,
            }
        };
        let mut handles = Vec::new();
        let mut headers = 0;
        let mut malformed = false;
        let mut header = libc::CMSG_FIRSTHDR(&message);
        while !header.is_null() {
            headers += 1;
            let length = (*header).cmsg_len;
            let minimum = libc::CMSG_LEN(0) as usize;
            let offset = (header as usize).saturating_sub(message.msg_control as usize);
            if length < minimum || offset.saturating_add(length) > message.msg_controllen {
                malformed = true;
                break;
            }
            if (*header).cmsg_level == libc::SOL_SOCKET && (*header).cmsg_type == libc::SCM_RIGHTS {
                let bytes = length - minimum;
                malformed |= !bytes.is_multiple_of(size_of::<RawFd>());
                for index in 0..bytes / size_of::<RawFd>() {
                    handles.push(OwnedFd::from_raw_fd(
                        *libc::CMSG_DATA(header).cast::<RawFd>().add(index),
                    ));
                }
            } else {
                malformed = true;
            }
            header = libc::CMSG_NXTHDR(&message, header);
        }
        if received != 1
            || byte != 1
            || message.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0
            || malformed
            || headers != 1
            || handles.len() != count
        {
            return Err(io::Error::other("invalid descriptor handoff"));
        }
        Ok(handles)
    }
}

pub(super) fn validate_registration(
    header: &[u8; 8],
    handles: &[OwnedFd],
    closed: u8,
) -> io::Result<()> {
    if header != b"BOXFS\0\x02\0" || handles.len() != 3 || closed != 1 {
        return Err(io::Error::other("invalid native filesystem registration"));
    }
    // A notification listener accepts ID_VALID; another descriptor kind does not.
    match valid(handles[0].as_raw_fd(), 0) {
        Ok(_) => {}
        Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {}
        Err(_) => {
            return Err(io::Error::other(
                "native registration has no notification listener",
            ));
        }
    }
    // SAFETY: Zero initializes every stat field before fstat fills the structure.
    let mut metadata = unsafe { zeroed::<libc::stat>() };
    // SAFETY: The handle count was checked and metadata is writable for the duration of fstat.
    checked(unsafe { libc::fstat(handles[1].as_raw_fd(), &mut metadata) })?;
    // SAFETY: F_GETFL takes no pointer argument and the OwnedFd keeps this descriptor live.
    let flags = checked(unsafe { libc::fcntl(handles[1].as_raw_fd(), libc::F_GETFL) })?;
    if metadata.st_mode & libc::S_IFMT != libc::S_IFDIR || flags & libc::O_PATH == 0 {
        return Err(io::Error::other(
            "native registration has no path-only root directory",
        ));
    }
    let mut kind = 0;
    let mut length = size_of::<i32>() as libc::socklen_t;
    // SAFETY: both output pointers cover the option and its length; the handle count was validated.
    checked(unsafe {
        libc::getsockopt(
            handles[2].as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut kind as *mut i32).cast(),
            &mut length,
        )
    })?;
    // SAFETY: zero initializes the socket address before getpeername fills it.
    let mut address: libc::sockaddr_un = unsafe { zeroed() };
    let mut address_length = size_of::<libc::sockaddr_un>() as libc::socklen_t;
    // SAFETY: getpeername writes into initialized storage of the declared length.
    checked(unsafe {
        libc::getpeername(
            handles[2].as_raw_fd(),
            (&mut address as *mut libc::sockaddr_un).cast(),
            &mut address_length,
        )
    })?;
    if kind != libc::SOCK_STREAM || address.sun_family != libc::AF_UNIX as libc::sa_family_t {
        return Err(io::Error::other(
            "native registration has no local forwarding stream",
        ));
    }
    Ok(())
}

/// Read one version-two request forwarded by the sole kernel-notification receiver.
pub(super) fn receive_forwarded(socket: &mut UnixStream) -> io::Result<Request> {
    let mut poll = libc::pollfd {
        fd: socket.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        // SAFETY: poll receives one initialized writable descriptor record.
        let ready = unsafe { libc::poll(&mut poll, 1, 50) };
        if ready == -1 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if ready == 0 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "forwarded notification wait",
            ));
        }
        break;
    }
    let mut bytes = [0_u8; 80];
    // Read the first byte separately so a clean shutdown cannot hide a truncated request.
    match socket.read(&mut bytes[..1]) {
        Ok(0) => {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "notification supervisor exited",
            ));
        }
        Ok(_) => {}
        Err(error) => return Err(error),
    }
    socket.read_exact(&mut bytes[1..]).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("incomplete forwarded notification: {error}"),
        )
    })?;
    let mut request = Request {
        id: u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
        pid: u32::from_le_bytes(bytes[8..12].try_into().unwrap()),
        flags: u32::from_le_bytes(bytes[12..16].try_into().unwrap()),
        data: Data {
            number: i32::from_le_bytes(bytes[16..20].try_into().unwrap()),
            arch: u32::from_le_bytes(bytes[20..24].try_into().unwrap()),
            instruction: u64::from_le_bytes(bytes[24..32].try_into().unwrap()),
            args: [0; 6],
        },
    };
    for (index, argument) in request.data.args.iter_mut().enumerate() {
        *argument = u64::from_le_bytes(bytes[32 + index * 8..40 + index * 8].try_into().unwrap());
    }
    if request.pid == 0
        || request.flags != 0
        || !native_architecture(request.data.arch)
        || request.operation().is_none()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid forwarded native operation",
        ));
    }
    Ok(request)
}

pub(super) fn receive(listener: RawFd) -> io::Result<Request> {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "notification wait"));
        }
        let mut poll = libc::pollfd {
            fd: listener,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll receives one initialized pollfd and writes only that live structure.
        let polled = unsafe { libc::poll(&mut poll, 1, remaining.as_millis() as i32) };
        if polled < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(error);
        }
        if polled == 0 {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "notification wait"));
        }
        if poll.revents & libc::POLLIN == 0 {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "listener has no requester",
            ));
        }
        let mut request = Request::default();
        // SAFETY: The ioctl size matches Request, whose initialized storage remains writable throughout the call.
        let received = unsafe {
            checked(libc::ioctl(
                listener,
                ioctl(3, 0, size_of::<Request>()),
                &mut request,
            ))
        };
        match received {
            Ok(_) => return Ok(request),
            Err(error) if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::EINTR)) => {
                // The requester can cancel after poll reports a pending request.
                continue;
            }
            Err(error) => return Err(error),
        }
    }
}

pub(super) fn reply(listener: RawFd, id: u64, error: i32) -> io::Result<()> {
    let response = Response {
        id,
        error: -error,
        ..Response::default()
    };
    // SAFETY: The ioctl size matches the initialized Response, which remains live throughout the call.
    unsafe {
        checked(libc::ioctl(
            listener,
            ioctl(3, 1, size_of::<Response>()),
            &response,
        ))?;
    }
    Ok(())
}

pub(super) fn valid(listener: RawFd, id: u64) -> io::Result<()> {
    // SAFETY: ID_VALID reads one live u64, matching the encoded ioctl size.
    unsafe {
        checked(libc::ioctl(listener, ioctl(1, 2, size_of::<u64>()), &id))?;
    }
    Ok(())
}

pub(super) fn inject(
    listener: RawFd,
    id: u64,
    source: RawFd,
    close_on_exec: bool,
) -> io::Result<i32> {
    let add = AddFd {
        id,
        flags: 2,
        source: source as u32,
        target_flags: if close_on_exec {
            libc::O_CLOEXEC as u32
        } else {
            0
        },
        ..AddFd::default()
    };
    // SAFETY: The initialized AddFd layout and size match the ioctl; the kernel validates descriptor values.
    unsafe { checked(libc::ioctl(listener, ioctl(1, 3, size_of::<AddFd>()), &add)) }
}

pub(super) fn read_path(request: &Request, argument: usize) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0_u8; 4096];
    let local = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    let remote = libc::iovec {
        iov_base: request.data.args[argument] as *mut libc::c_void,
        iov_len: bytes.len(),
    };
    // SAFETY: The local vector spans writable bytes. The kernel validates the remote address instead of Rust dereferencing it.
    let length = unsafe { libc::process_vm_readv(request.pid as i32, &local, 1, &remote, 1, 0) };
    if length == -1 {
        return Err(io::Error::last_os_error());
    }
    bytes.truncate(length as usize);
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "unterminated pathname"))?;
    bytes.truncate(end);
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn native_arch() -> u32 {
        match std::env::consts::ARCH {
            "aarch64" => 0xc000_00b7,
            "x86_64" => 0xc000_003e,
            _ => panic!("native test architecture is unsupported"),
        }
    }

    fn forwarded(number: i32, arch: u32, args: [u64; 6]) -> io::Result<Request> {
        use std::io::Write as _;
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let mut frame = [0_u8; 80];
        frame[..8].copy_from_slice(&91_u64.to_le_bytes());
        frame[8..12].copy_from_slice(&42_u32.to_le_bytes());
        frame[16..20].copy_from_slice(&number.to_le_bytes());
        frame[20..24].copy_from_slice(&arch.to_le_bytes());
        frame[24..32].copy_from_slice(&71_u64.to_le_bytes());
        for (i, argument) in args.iter().enumerate() {
            frame[32 + 8 * i..40 + 8 * i].copy_from_slice(&argument.to_le_bytes());
        }
        sender.write_all(&frame).unwrap();
        receive_forwarded(&mut receiver)
    }

    #[test]
    fn refused_handoff_closes_received_descriptors() {
        let (sender, receiver) = UnixStream::pair().unwrap();
        let mut pipe = [-1; 2];
        // SAFETY: pipe contains space for both returned descriptors.
        checked(unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) })
            .unwrap();
        // SAFETY: Successful pipe2 returned a new reader with no existing Rust owner.
        let reader = unsafe { OwnedFd::from_raw_fd(pipe[0]) };
        // SAFETY: Successful pipe2 returned a separate writer with no existing Rust owner.
        let writer = unsafe { OwnedFd::from_raw_fd(pipe[1]) };
        transfer(&sender, &[writer.as_raw_fd()]).unwrap();
        drop(writer);
        assert!(receive_handles(&receiver, 2).is_err());
        // A sibling test's forked child holds a copy of the writer until it execs, so wait briefly
        // for end of file. A writer the handoff leaked keeps the read at EAGAIN and fails.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut byte = 0_u8;
        let read = loop {
            // SAFETY: byte is writable for the one byte requested; the reader remains owned.
            let read = unsafe { libc::read(reader.as_raw_fd(), (&mut byte as *mut u8).cast(), 1) };
            if read == -1
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::EAGAIN)
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(std::time::Duration::from_millis(10));
                continue;
            }
            break read;
        };
        assert_eq!(read, 0);
    }

    #[test]
    fn accepted_handoff_preserves_close_on_exec() {
        let (sender, receiver) = UnixStream::pair().unwrap();
        transfer(&sender, &[sender.as_raw_fd()]).unwrap();
        let handles = receive_handles(&receiver, 1).unwrap();
        // SAFETY: F_GETFD takes no pointer argument; receive_handles checked the descriptor count.
        let flags = checked(unsafe { libc::fcntl(handles[0].as_raw_fd(), libc::F_GETFD) }).unwrap();
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
    }

    /// **A signal does not end the wait for a handoff**, as a pause of the run and `SIGCONT` would.
    #[test]
    fn a_signal_does_not_end_the_wait_for_a_handoff() {
        use std::os::unix::thread::JoinHandleExt as _;
        extern "C" fn nothing(_: libc::c_int) {}
        // SAFETY: an empty handler without SA_RESTART, for a signal that no other test uses.
        unsafe {
            let mut action: libc::sigaction = zeroed();
            action.sa_sigaction = nothing as *const () as usize;
            libc::sigaction(libc::SIGUSR2, &action, std::ptr::null_mut());
        }
        let (sender, receiver) = UnixStream::pair().unwrap();
        let wait = std::thread::spawn(move || receive_handles(&receiver, 1));
        for _ in 0..50 {
            // SAFETY: the thread is not joined yet.
            unsafe { libc::pthread_kill(wait.as_pthread_t(), libc::SIGUSR2) };
            std::thread::sleep(Duration::from_millis(1));
        }
        transfer(&sender, &[sender.as_raw_fd()]).unwrap();
        assert_eq!(wait.join().unwrap().unwrap().len(), 1);
    }
    struct Listener {
        descriptor: OwnedFd,
        child: libc::pid_t,
    }
    impl Drop for Listener {
        fn drop(&mut self) {
            // SAFETY: This guard owns the unreaped child; neither call accesses Rust memory.
            unsafe {
                libc::kill(self.child, libc::SIGKILL);
                libc::waitpid(self.child, std::ptr::null_mut(), 0);
            }
        }
    }
    fn listener() -> Listener {
        let (sender, receiver) = UnixStream::pair().unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        // SAFETY: The child follows the syscall-only branch below and exits without running Rust destructors.
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            // The helper cannot run workload code. It installs a filter on getpid
            // solely to obtain a real listener, sends that descriptor, and waits.
            // SAFETY: Filter and message buffers remain live through their calls; this child uses syscall wrappers and _exit.
            unsafe {
                libc::alarm(10);
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    libc::_exit(2);
                }
                let mut instructions = [
                    libc::sock_filter {
                        code: 0x20,
                        jt: 0,
                        jf: 0,
                        k: 0,
                    },
                    libc::sock_filter {
                        code: 0x15,
                        jt: 0,
                        jf: 1,
                        k: libc::SYS_getpid as u32,
                    },
                    libc::sock_filter {
                        code: 0x06,
                        jt: 0,
                        jf: 0,
                        k: 0x7fc00000,
                    },
                    libc::sock_filter {
                        code: 0x06,
                        jt: 0,
                        jf: 0,
                        k: 0x7fff0000,
                    },
                ];
                let filter = libc::sock_fprog {
                    len: instructions.len() as u16,
                    filter: instructions.as_mut_ptr(),
                };
                let descriptor = libc::syscall(libc::SYS_seccomp, 1, 8, &filter) as i32;
                if descriptor < 0 || transfer(&sender, &[descriptor]).is_err() {
                    libc::_exit(3);
                }
                libc::close(descriptor);
                loop {
                    libc::pause();
                }
            }
        }
        drop(sender);
        let handles = receive_handles(&receiver, 1).expect("helper listener");
        Listener {
            descriptor: handles.into_iter().next().unwrap(),
            child,
        }
    }
    fn root_directory() -> OwnedFd {
        // SAFETY: The path is NUL-terminated and these flags require no mode argument.
        let descriptor = checked(unsafe {
            libc::open(
                c"/".as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        })
        .unwrap();
        // SAFETY: open returned a new descriptor and checked rejected failure before this ownership transfer.
        unsafe { OwnedFd::from_raw_fd(descriptor) }
    }
    #[test]
    fn registration_accepts_a_kernel_listener_and_path_only_directory() {
        let listener = listener();
        let (socket, _peer) = UnixStream::pair().unwrap();
        let handles = [
            listener.descriptor.try_clone().unwrap(),
            root_directory(),
            socket.into(),
        ];
        validate_registration(b"BOXFS\0\x02\0", &handles, 1).unwrap();
    }
    #[test]
    fn registration_refuses_a_wrong_protocol_or_retained_listener() {
        let listener = listener();
        let (socket, _peer) = UnixStream::pair().unwrap();
        let handles = [
            listener.descriptor.try_clone().unwrap(),
            root_directory(),
            socket.into(),
        ];
        assert!(validate_registration(b"BOXFS\0\x01\0", &handles, 1).is_err());
        assert!(validate_registration(b"BOXFS\0\x02\0", &handles, 0).is_err());
        assert!(validate_registration(b"BOXFS\0\x02\0", &handles[..2], 1).is_err());
    }
    #[test]
    fn registration_refuses_swapped_duplicate_and_wrong_descriptor_kinds() {
        let listener = listener();
        let root = root_directory();
        let (socket, _peer) = UnixStream::pair().unwrap();
        let header = b"BOXFS\0\x02\0";
        let cases = [
            [
                root.try_clone().unwrap(),
                listener.descriptor.try_clone().unwrap(),
            ],
            [
                listener.descriptor.try_clone().unwrap(),
                listener.descriptor.try_clone().unwrap(),
            ],
            [root.try_clone().unwrap(), root.try_clone().unwrap()],
            [
                socket.try_clone().unwrap().into(),
                root.try_clone().unwrap(),
            ],
            [
                listener.descriptor.try_clone().unwrap(),
                std::fs::File::open("/").unwrap().into(),
            ],
        ];
        for [first, second] in cases {
            assert!(
                validate_registration(
                    header,
                    &[first, second, socket.try_clone().unwrap().into()],
                    1
                )
                .is_err()
            );
        }
        assert!(
            validate_registration(
                header,
                &[
                    listener.descriptor.try_clone().unwrap(),
                    root.try_clone().unwrap(),
                    root
                ],
                1
            )
            .is_err()
        );
        let (datagram, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        assert!(
            validate_registration(
                header,
                &[
                    listener.descriptor.try_clone().unwrap(),
                    root_directory(),
                    datagram.into()
                ],
                1
            )
            .is_err()
        );
    }

    #[test]
    fn forwarding_decodes_ordered_requests_and_refuses_truncation() {
        use std::io::Write as _;
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let mut frame = [0_u8; 80];
        frame[8..12].copy_from_slice(&42_u32.to_le_bytes());
        frame[16..20].copy_from_slice(&(libc::SYS_openat as i32).to_le_bytes());
        frame[20..24].copy_from_slice(&native_arch().to_le_bytes());
        for id in [7_u64, 8] {
            frame[..8].copy_from_slice(&id.to_le_bytes());
            frame[32..40].copy_from_slice(&123_u64.to_le_bytes());
            sender.write_all(&frame).unwrap();
        }
        for id in [7, 8] {
            let request = receive_forwarded(&mut receiver).unwrap();
            assert_eq!(request.id, id);
            assert_eq!(request.pid, 42);
            assert_eq!(request.data.args[0], 123);
        }
        assert_eq!(
            receive_forwarded(&mut receiver).err().unwrap().kind(),
            io::ErrorKind::TimedOut
        );
        sender.write_all(&frame[..40]).unwrap();
        drop(sender);
        assert_eq!(
            receive_forwarded(&mut receiver).err().unwrap().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            receive_forwarded(&mut receiver).err().unwrap().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[test]
    fn forwarding_refuses_non_native_requests_and_partial_frames() {
        use std::io::Write as _;
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let mut frame = [0_u8; 80];
        frame[8..12].copy_from_slice(&42_u32.to_le_bytes());
        frame[16..20].copy_from_slice(&(libc::SYS_statfs as i32).to_le_bytes());
        frame[20..24].copy_from_slice(&native_arch().to_le_bytes());
        sender.write_all(&frame).unwrap();
        assert_eq!(
            receive_forwarded(&mut receiver).err().unwrap().kind(),
            io::ErrorKind::InvalidData
        );
        sender.write_all(&frame[..1]).unwrap();
        assert_eq!(
            receive_forwarded(&mut receiver).err().unwrap().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn forwarding_refuses_other_architectures_and_compatibility_numbers() {
        let other = if cfg!(target_arch = "aarch64") {
            0xc000_003e
        } else {
            0xc000_00b7
        };
        for arch in [0, 0x4000_0003, native_arch() & !0x8000_0000, other] {
            assert_eq!(
                forwarded(libc::SYS_openat as i32, arch, [0; 6])
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::InvalidData,
                "architecture {arch:#x}"
            );
        }
        for number in [
            -1,
            libc::SYS_openat as i32 | 0x4000_0000,
            libc::SYS_statfs as i32,
        ] {
            assert_eq!(
                forwarded(number, native_arch(), [0; 6])
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::InvalidData,
                "syscall {number:#x}"
            );
        }
    }

    #[test]
    fn forwarding_preserves_native_open_flags_modes_and_request_identity() {
        let args = [
            u64::MAX,
            101,
            (libc::O_CREAT | libc::O_CLOEXEC) as u64,
            0o600,
            17,
            19,
        ];
        let request = forwarded(libc::SYS_openat as i32, native_arch(), args).unwrap();
        assert_eq!(request.id, 91);
        assert_eq!(request.pid, 42);
        assert_eq!(request.data.instruction, 71);
        assert_eq!(request.data.arch, native_arch());
        assert_eq!(request.data.args, args);
        assert_eq!(
            request.operation(),
            Some(Operation::Open {
                path: PathArgument {
                    directory: -1,
                    argument: 1
                },
                flags: (libc::O_CREAT | libc::O_CLOEXEC) as u64,
                mode: 0o600,
            })
        );
        assert!(!request.operation().unwrap().is_file());
    }

    #[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
    #[test]
    fn legacy_open_dispatch_uses_its_flags_and_ignores_the_unused_mode() {
        for (flags, mode, file) in [
            (libc::O_RDONLY, u64::MAX, true),
            (
                libc::O_WRONLY | libc::O_TRUNC | libc::O_CLOEXEC,
                u64::MAX,
                true,
            ),
            (
                libc::O_WRONLY | libc::O_CREAT | libc::O_CLOEXEC,
                0o640,
                false,
            ),
            (libc::O_PATH | libc::O_CREAT, 0, true),
        ] {
            let args = [101, flags as u64, mode, 0o7777, 103, 107];
            let request = forwarded(libc::SYS_open as i32, native_arch(), args).unwrap();
            assert_eq!(
                request.operation(),
                Some(Operation::Open {
                    path: PathArgument {
                        directory: libc::AT_FDCWD,
                        argument: 0
                    },
                    flags: flags as u64,
                    mode,
                })
            );
            assert_eq!(request.operation().unwrap().is_file(), file);
            assert_eq!(request.data.number, libc::SYS_open as i32);
            assert_eq!(request.data.args, args);
        }
    }

    #[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
    #[test]
    fn legacy_entry_decoding_preserves_path_roles_and_implicit_flags() {
        let current = |argument| PathArgument {
            directory: libc::AT_FDCWD,
            argument,
        };
        for (number, args, expected) in [
            (
                libc::SYS_mkdir,
                [101, 0o750, 0o7777, 103, 107, 109],
                Operation::Mkdir {
                    path: current(0),
                    mode: 0o750,
                },
            ),
            (
                libc::SYS_unlink,
                [101, u64::MAX, libc::AT_REMOVEDIR as u64, 103, 107, 109],
                Operation::Remove {
                    path: current(0),
                    flags: 0,
                },
            ),
            (
                libc::SYS_rmdir,
                [101, u64::MAX, 0, 103, 107, 109],
                Operation::Remove {
                    path: current(0),
                    flags: libc::AT_REMOVEDIR as u64,
                },
            ),
            (
                libc::SYS_rename,
                [101, 103, 107, 109, u64::MAX, 113],
                Operation::Rename {
                    source: current(0),
                    destination: current(1),
                    flags: 0,
                },
            ),
            (
                libc::SYS_symlink,
                [101, 103, 107, 109, 113, 127],
                Operation::Symlink { path: current(1) },
            ),
        ] {
            let request = forwarded(number as i32, native_arch(), args).unwrap();
            assert_eq!(request.operation(), Some(expected), "syscall {number}");
            assert!(!request.operation().unwrap().is_file());
            assert_eq!(request.data.number, number as i32);
            assert_eq!(request.data.args, args);
        }
        for number in [libc::SYS_creat, libc::SYS_chmod, libc::SYS_link] {
            assert_eq!(
                forwarded(number as i32, native_arch(), [0; 6])
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::InvalidData,
            );
        }
    }
}
