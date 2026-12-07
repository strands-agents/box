//! PROTOTYPE: the policy file server that answers an agent VM's virtio-fs requests.
//!
//! | Piece | Role |
//! |---|---|
//! | [`start_from_environment`] | Listens where `STRANDS_BOX_VMFS` says, one thread per connection |
//! | [`Exports`] | The roots served, from the agent's grants and workspace, and what each path may do |
//! | `serve_session` | Frames, decodes, and answers FUSE requests for one VM's mount |
//! | [`fs::PolicyFs`] | The inode table; asks policy for every effect, then acts on the held fd |
//!
//! The agent VM's VMM forwards each FUSE request unparsed. Frames are `u32` request length,
//! `u32` reply capacity, then the request; and `u32` reply length, then the reply. Every request
//! gets one reply frame, empty when FUSE expects no reply.

// PROTOTYPE: vmfs reports to stderr instead of through telemetry.
#![allow(clippy::print_stderr)]

mod exports;
mod fs;

pub(crate) use exports::Exports;

use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::sync::Arc;

use fuse_backend_rs::api::server::Server;
use fuse_backend_rs::transport::{FuseBuf, FuseDevWriter, Reader, Writer};

use crate::run::broker::shell::ShellSpec;

/// The largest request accepted: a 1 MiB write plus headers.
const MAX_REQUEST: usize = (1 << 20) + 4096;
/// The largest reply produced: a 1 MiB read plus headers.
const MAX_REPLY: usize = (1 << 20) + 4096;
/// The host's vsock address; only the host's VMM may connect.
const VMADDR_CID_HOST: u32 = 2;

/// Where the server listens.
enum Listen {
    /// An `AF_VSOCK` port in this VM.
    Vsock(u32),
    /// A Unix socket path, for tests and a same-host agent.
    Unix(PathBuf),
}

/// Start the server when `STRANDS_BOX_VMFS` is `vsock:<port>[:<manifest>]` or
/// `unix:<path>[:<manifest>]`; the manifest file tells the agent VM what to mount where.
pub(crate) fn start_from_environment(
    spec: Arc<ShellSpec>,
    exports: Arc<Exports>,
) -> io::Result<()> {
    let Ok(value) = std::env::var("STRANDS_BOX_VMFS") else {
        return Ok(());
    };
    let (listen, manifest) = parse(&value)?;
    for (path, why) in &exports.skipped {
        eprintln!("strands-box: [vmfs] not serving {path}: {why}");
    }
    if exports.roots.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no grant or workspace to serve",
        ));
    }
    for root in &exports.roots {
        eprintln!(
            "strands-box: [vmfs] serving {} ({})",
            root.mount,
            if root.dir { "tree" } else { "file" }
        );
    }
    if let Some(manifest) = manifest {
        // Written whole, then renamed, so the agent VM never reads half a manifest.
        let partial = manifest.with_extension("partial");
        std::fs::write(&partial, exports.manifest())?;
        std::fs::rename(&partial, &manifest)?;
    }
    let listener = bind(&listen)?;
    std::thread::Builder::new()
        .name("vmfs-listen".into())
        .spawn(move || accept_loop(listener, spec, exports))?;
    eprintln!("strands-box: [vmfs] serving the agent VM on {value}");
    Ok(())
}

fn parse(value: &str) -> io::Result<(Listen, Option<PathBuf>)> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "STRANDS_BOX_VMFS must be vsock:<port>[:<manifest>] or unix:<path>[:<manifest>], not {value:?}"
            ),
        )
    };
    let (scheme, rest) = value.split_once(':').ok_or_else(invalid)?;
    let (address, manifest) = match rest.split_once(':') {
        Some((address, manifest)) => {
            let manifest = PathBuf::from(manifest);
            if !manifest.is_absolute() {
                return Err(invalid());
            }
            (address, Some(manifest))
        }
        None => (rest, None),
    };
    let listen = match scheme {
        "vsock" => Listen::Vsock(address.parse().map_err(|_| invalid())?),
        "unix" => Listen::Unix(PathBuf::from(address)),
        _ => return Err(invalid()),
    };
    Ok((listen, manifest))
}

fn bind(listen: &Listen) -> io::Result<OwnedFd> {
    match listen {
        Listen::Unix(path) => {
            let listener = std::os::unix::net::UnixListener::bind(path)?;
            Ok(OwnedFd::from(listener))
        }
        Listen::Vsock(port) => {
            // SAFETY: plain socket syscalls on a freshly created descriptor.
            unsafe {
                let fd = libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                let owned = OwnedFd::from_raw_fd(fd);
                let mut address: libc::sockaddr_vm = std::mem::zeroed();
                address.svm_family = libc::AF_VSOCK as libc::sa_family_t;
                address.svm_port = *port;
                address.svm_cid = libc::VMADDR_CID_ANY;
                if libc::bind(
                    fd,
                    std::ptr::addr_of!(address).cast(),
                    std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
                ) < 0
                    || libc::listen(fd, 4) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(owned)
            }
        }
    }
}

fn accept_loop(listener: OwnedFd, spec: Arc<ShellSpec>, exports: Arc<Exports>) {
    loop {
        let accepted = match accept(listener.as_raw_fd()) {
            Ok(accepted) => accepted,
            Err(error) => {
                eprintln!("strands-box: [vmfs] accept failed: {error}");
                return;
            }
        };
        let spec = Arc::clone(&spec);
        let exports = Arc::clone(&exports);
        let spawned = std::thread::Builder::new()
            .name("vmfs-session".into())
            .spawn(move || {
                if let Err(error) = serve_session(accepted, &spec, exports) {
                    eprintln!("strands-box: [vmfs] session ended: {error}");
                }
            });
        if let Err(error) = spawned {
            eprintln!("strands-box: [vmfs] could not start a session: {error}");
        }
    }
}

/// Accept one connection, refusing a vsock peer that is not the host.
fn accept(listener: RawFd) -> io::Result<OwnedFd> {
    loop {
        // SAFETY: `accept4` writes at most `length` bytes into `address`.
        let (fd, address, length) = unsafe {
            let mut address: libc::sockaddr_storage = std::mem::zeroed();
            let mut length = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            let fd = libc::accept4(
                listener,
                std::ptr::addr_of_mut!(address).cast(),
                &mut length,
                libc::SOCK_CLOEXEC,
            );
            (fd, address, length)
        };
        if fd < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        // SAFETY: `accept4` returned a fresh descriptor this function now owns.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        if i32::from(address.ss_family) == libc::AF_VSOCK {
            // SAFETY: the family says the storage holds a `sockaddr_vm` of `length` bytes.
            let peer = unsafe { *std::ptr::addr_of!(address).cast::<libc::sockaddr_vm>() };
            if (length as usize) < std::mem::size_of::<libc::sockaddr_vm>()
                || peer.svm_cid != VMADDR_CID_HOST
            {
                eprintln!(
                    "strands-box: [vmfs] refused a connection from CID {}",
                    peer.svm_cid
                );
                continue;
            }
        }
        return Ok(owned);
    }
}

/// Answer one mount's requests until the VMM disconnects.
fn serve_session(connection: OwnedFd, spec: &ShellSpec, exports: Arc<Exports>) -> io::Result<()> {
    let mut stream = std::fs::File::from(connection);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let policy_fs = fs::PolicyFs::open(exports, spec, runtime)?;
    let policy_nanos = Arc::clone(&policy_fs.policy_nanos);
    let settle_nanos = Arc::clone(&policy_fs.settle_nanos);
    let admit_cpu_nanos = Arc::clone(&policy_fs.admit_cpu_nanos);
    let server = Server::new(policy_fs);
    let mut trace = std::env::var_os("VMFS_TRACE").map(|_| Trace::default());
    // Each reply is one `write` or `writev` by the protocol layer, so a memfd collects it whole.
    let replies = memfd()?;
    let mut request = vec![0u8; MAX_REQUEST];
    let mut reply = vec![0u8; MAX_REPLY];
    let mut out = Vec::with_capacity(4 + MAX_REPLY);
    loop {
        let mut header = [0u8; 8];
        match stream.read_exact(&mut header) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                if let Some(trace) = &trace {
                    trace.print();
                    eprintln!(
                        "strands-box: [vmfs] outcome recording: {} us in total",
                        settle_nanos.load(std::sync::atomic::Ordering::Relaxed) / 1000
                    );
                    eprintln!(
                        "strands-box: [vmfs] admit on-CPU (this thread): {} us in total; wall {} us",
                        admit_cpu_nanos.load(std::sync::atomic::Ordering::Relaxed) / 1000,
                        (policy_nanos.load(std::sync::atomic::Ordering::Relaxed)
                            - settle_nanos.load(std::sync::atomic::Ordering::Relaxed))
                            / 1000
                    );
                }
                return Ok(());
            }
            Err(error) => return Err(error),
        }
        let request_len = u32::from_le_bytes(header[..4].try_into().expect("four bytes")) as usize;
        let capacity = u32::from_le_bytes(header[4..].try_into().expect("four bytes")) as usize;
        if request_len > MAX_REQUEST || capacity > MAX_REPLY {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "a frame exceeds the forwarded maximum",
            ));
        }
        stream.read_exact(&mut request[..request_len])?;

        rewind(&replies)?;
        let started = std::time::Instant::now();
        let policy_before = policy_nanos.load(std::sync::atomic::Ordering::Relaxed);
        let written = {
            let reader = Reader::<()>::from_fuse_buffer(FuseBuf::new(&mut request[..request_len]))
                .map_err(|error| io::Error::other(error.to_string()))?;
            let writer = FuseDevWriter::<()>::new(replies.as_raw_fd(), &mut reply[..capacity])
                .map_err(|error| io::Error::other(error.to_string()))?;
            if let Err(error) = server.handle_message(reader, Writer::FuseDev(writer), None, None) {
                // No reply was written; the guest sees EIO for a request that expected one.
                eprintln!("strands-box: [vmfs] request failed: {error}");
            }
            collected(&replies, &mut out)?
        };
        if let Some(trace) = trace.as_mut() {
            let opcode = u32::from_le_bytes(request[4..8].try_into().expect("four bytes"));
            trace.add(
                opcode,
                started.elapsed().as_nanos() as u64,
                policy_nanos.load(std::sync::atomic::Ordering::Relaxed) - policy_before,
            );
        }
        if written > capacity {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "a reply exceeds the guest's buffer",
            ));
        }
        let mut frame = Vec::with_capacity(4 + written);
        frame.extend_from_slice(&(written as u32).to_le_bytes());
        frame.extend_from_slice(&out[..written]);
        stream.write_all(&frame)?;
    }
}

fn memfd() -> io::Result<OwnedFd> {
    // SAFETY: `memfd_create` with a static name and no flags beyond close-on-exec.
    let fd = unsafe { libc::memfd_create(c"vmfs-reply".as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh descriptor this function now owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn rewind(fd: &OwnedFd) -> io::Result<()> {
    // SAFETY: truncating and seeking a memfd this session owns.
    unsafe {
        if libc::ftruncate(fd.as_raw_fd(), 0) < 0
            || libc::lseek(fd.as_raw_fd(), 0, libc::SEEK_SET) < 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Copy the reply the protocol layer wrote into `out`, and return its length.
fn collected(fd: &OwnedFd, out: &mut Vec<u8>) -> io::Result<usize> {
    // SAFETY: `lseek` reports the memfd's current offset, which is the reply's length.
    let len = unsafe { libc::lseek(fd.as_raw_fd(), 0, libc::SEEK_CUR) };
    if len < 0 {
        return Err(io::Error::last_os_error());
    }
    let len = len as usize;
    if len > MAX_REPLY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "a reply exceeds the maximum",
        ));
    }
    out.resize(len, 0);
    let mut done = 0;
    while done < len {
        // SAFETY: reading into the initialized tail of `out`.
        let n = unsafe {
            libc::pread(
                fd.as_raw_fd(),
                out[done..].as_mut_ptr().cast(),
                len - done,
                done as libc::off_t,
            )
        };
        if n <= 0 {
            return Err(io::Error::last_os_error());
        }
        done += n as usize;
    }
    Ok(len)
}

/// Per-opcode request counts and times, for `VMFS_TRACE`.
#[derive(Default)]
struct Trace {
    by_opcode: std::collections::BTreeMap<u32, (u64, u64, u64)>,
}

impl Trace {
    fn add(&mut self, opcode: u32, total: u64, policy: u64) {
        let entry = self.by_opcode.entry(opcode).or_default();
        entry.0 += 1;
        entry.1 += total;
        entry.2 += policy;
    }

    fn print(&self) {
        for (opcode, (count, total, policy)) in &self.by_opcode {
            eprintln!(
                "strands-box: [vmfs] opcode {opcode:>2}: {count:>6} requests, {:>6} us served, {:>6} us of it policy",
                total / count / 1000,
                policy / count / 1000,
            );
        }
    }
}
