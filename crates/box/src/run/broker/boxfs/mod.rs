//! PROTOTYPE: the policy file server that answers an agent VM's virtio-fs requests.
//!
//! | Piece | Role |
//! |---|---|
//! | [`start_from_environment`] | Listens where `STRANDS_BOX_BOXFS` says, one thread per connection |
//! | [`Exports`] | The roots served, from the agent's grants, and what each path may reach |
//! | `serve` | Reads one VM's frames as they arrive and answers them on a bounded worker pool |
//! | [`fs::PolicyFs`] | The inode table; asks policy for every effect, then acts on the held fd |
//!
//! The agent VM's VMM forwards each FUSE request unparsed and pipelines them. Frames, little-endian:
//!
//! | Direction | Header | Body |
//! |---|---|---|
//! | VMM → Box | `u64` tag, `u32` request length, `u32` reply capacity | the request |
//! | Box → VMM | `u64` tag (the request's), `u32` reply length | the reply |
//!
//! The tag is the VMM's, so Box echoes it and never interprets it. Every request gets one reply
//! frame, empty when FUSE expects no reply, in whatever order requests finish.

// PROTOTYPE: boxfs reports to stderr instead of through telemetry.
#![allow(clippy::print_stderr)]

mod exports;
mod fs;

pub(crate) use exports::Exports;

use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use fuse_backend_rs::api::filesystem::FileSystem;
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

/// Start the server when `STRANDS_BOX_BOXFS` is `vsock:<port>[:<manifest>]` or
/// `unix:<path>[:<manifest>]`; the manifest file tells the agent VM what to mount where.
pub(crate) fn start_from_environment(
    spec: Arc<ShellSpec>,
    exports: Arc<Exports>,
) -> io::Result<()> {
    let Ok(value) = std::env::var("STRANDS_BOX_BOXFS") else {
        return Ok(());
    };
    let (listen, manifest) = parse(&value)?;
    for (path, why) in &exports.skipped {
        eprintln!("strands-box: [boxfs] not serving {path}: {why}");
    }
    if exports.roots.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "no grant to serve"));
    }
    for root in &exports.roots {
        eprintln!(
            "strands-box: [boxfs] serving {} ({})",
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
        .name("boxfs-listen".into())
        .spawn(move || accept_loop(listener, spec, exports))?;
    eprintln!("strands-box: [boxfs] serving the agent VM on {value}");
    Ok(())
}

fn parse(value: &str) -> io::Result<(Listen, Option<PathBuf>)> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "STRANDS_BOX_BOXFS must be vsock:<port>[:<manifest>] or unix:<path>[:<manifest>], not {value:?}"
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
                eprintln!("strands-box: [boxfs] accept failed: {error}");
                return;
            }
        };
        let spec = Arc::clone(&spec);
        let exports = Arc::clone(&exports);
        let spawned = std::thread::Builder::new()
            .name("boxfs-session".into())
            .spawn(move || {
                if let Err(error) = serve_session(accepted, &spec, exports) {
                    eprintln!("strands-box: [boxfs] session ended: {error}");
                }
            });
        if let Err(error) = spawned {
            eprintln!("strands-box: [boxfs] could not start a session: {error}");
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
                    "strands-box: [boxfs] refused a connection from CID {}",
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
    // Several workers decide at once, so the runtime that drives each decision is shared.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("boxfs-policy")
        .enable_all()
        .build()?;
    let policy_fs = fs::PolicyFs::open(exports, spec, runtime)?;
    let policy_nanos = Arc::clone(&policy_fs.policy_nanos);
    let settle_nanos = Arc::clone(&policy_fs.settle_nanos);
    let admit_cpu_nanos = Arc::clone(&policy_fs.admit_cpu_nanos);
    let trace = std::env::var_os("BOXFS_TRACE").map(|_| {
        Arc::new(Mutex::new(Trace {
            policy_nanos: Some(Arc::clone(&policy_nanos)),
            ..Trace::default()
        }))
    });
    let limits = Limits::from_environment();
    eprintln!(
        "strands-box: [boxfs] session: {} workers, at most {} requests in flight",
        limits.workers, limits.in_flight
    );
    let served = serve(
        std::fs::File::from(connection),
        Arc::new(Server::new(policy_fs)),
        limits,
        trace.clone(),
    );
    if let Some(trace) = trace {
        trace.lock().expect("never poisoned").print();
        eprintln!(
            "strands-box: [boxfs] outcome recording: {} us in total",
            settle_nanos.load(Ordering::Relaxed) / 1000
        );
        eprintln!(
            "strands-box: [boxfs] admit on-CPU (all workers): {} us in total; wall {} us",
            admit_cpu_nanos.load(Ordering::Relaxed) / 1000,
            (policy_nanos.load(Ordering::Relaxed) - settle_nanos.load(Ordering::Relaxed)) / 1000
        );
    }
    served
}

/// FUSE opcodes the session orders: `INIT` and `DESTROY` run alone; forgets run in stream order.
const FUSE_FORGET: u32 = 2;
const FUSE_INIT: u32 = 26;
const FUSE_DESTROY: u32 = 38;
const FUSE_BATCH_FORGET: u32 = 42;

/// How many requests one session serves at once.
#[derive(Clone, Copy)]
struct Limits {
    /// Threads that serve requests (`BOXFS_WORKERS`, default 8).
    workers: usize,
    /// Requests read and not yet answered (`BOXFS_IN_FLIGHT`, default 64); past it the session
    /// stops reading, so a VMM that never reads replies stalls only itself.
    in_flight: usize,
}

impl Limits {
    fn from_environment() -> Self {
        let read = |name: &str, default: usize| {
            std::env::var(name)
                .ok()
                .and_then(|n| n.parse().ok())
                .filter(|&n: &usize| n > 0)
                .unwrap_or(default)
        };
        let workers = read("BOXFS_WORKERS", 8);
        Self {
            workers,
            in_flight: read("BOXFS_IN_FLIGHT", 64).max(workers),
        }
    }
}

/// One request as read from the stream.
struct Job {
    tag: u64,
    capacity: usize,
    request: Vec<u8>,
}

/// The state a session's reader and workers share.
struct Session<F: FileSystem + Sync> {
    server: Arc<Server<F>>,
    /// Replies are written whole under this lock, so frames never interleave.
    writer: Mutex<std::fs::File>,
    /// The same socket, for shutting it down without waiting on a blocked writer.
    control: std::fs::File,
    /// Requests read and not yet answered.
    in_flight: Mutex<usize>,
    answered: Condvar,
    limit: usize,
    /// Set once the session must end: a broken stream or a reply that could not be framed.
    failed: AtomicBool,
    trace: Option<Arc<Mutex<Trace>>>,
}

impl<F: FileSystem + Sync> Session<F> {
    /// Wait for a free in-flight slot and take it.
    fn acquire(&self) {
        let mut in_flight = self.in_flight.lock().expect("never poisoned");
        while *in_flight >= self.limit {
            in_flight = self.answered.wait(in_flight).expect("never poisoned");
        }
        *in_flight += 1;
    }

    fn release(&self) {
        *self.in_flight.lock().expect("never poisoned") -= 1;
        self.answered.notify_all();
    }

    /// Wait until the caller's own request is the only one in flight.
    fn quiesce(&self) {
        let mut in_flight = self.in_flight.lock().expect("never poisoned");
        while *in_flight > 1 {
            in_flight = self.answered.wait(in_flight).expect("never poisoned");
        }
    }

    /// End the session: the reader's next read fails, and so does every later reply.
    fn fail(&self, why: &str) {
        if !self.failed.swap(true, Ordering::SeqCst) {
            eprintln!("strands-box: [boxfs] ending the session: {why}");
            // SAFETY: shutting down a socket this session owns; the descriptor stays open.
            unsafe { libc::shutdown(self.control.as_raw_fd(), libc::SHUT_RDWR) };
        }
    }

    /// Serve one request and send its reply; the slot it held is released either way.
    fn answer(&self, job: Job, scratch: &mut Scratch) {
        match scratch.serve(&self.server, job, self.trace.as_deref()) {
            Ok(frame) => {
                let sent = self
                    .writer
                    .lock()
                    .expect("never poisoned")
                    .write_all(&frame);
                if let Err(error) = sent {
                    self.fail(&format!("a reply could not be sent: {error}"));
                }
            }
            Err(error) => self.fail(&error.to_string()),
        }
        self.release();
    }
}

/// One thread's reply capture: a memfd the protocol layer writes into, and its buffers.
struct Scratch {
    replies: OwnedFd,
    reply: Vec<u8>,
    out: Vec<u8>,
}

impl Scratch {
    fn new() -> io::Result<Self> {
        Ok(Self {
            replies: memfd()?,
            reply: vec![0u8; MAX_REPLY],
            out: Vec::with_capacity(MAX_REPLY),
        })
    }

    /// Decode and answer one request, and return its reply frame.
    fn serve<F: FileSystem + Sync>(
        &mut self,
        server: &Server<F>,
        mut job: Job,
        trace: Option<&Mutex<Trace>>,
    ) -> io::Result<Vec<u8>> {
        rewind(&self.replies)?;
        let started = std::time::Instant::now();
        let policy_before = trace.map(|trace| trace.lock().expect("never poisoned").policy());
        let written = {
            let reader = Reader::<()>::from_fuse_buffer(FuseBuf::new(&mut job.request))
                .map_err(|error| io::Error::other(error.to_string()))?;
            let writer =
                FuseDevWriter::<()>::new(self.replies.as_raw_fd(), &mut self.reply[..job.capacity])
                    .map_err(|error| io::Error::other(error.to_string()))?;
            if let Err(error) = server.handle_message(reader, Writer::FuseDev(writer), None, None) {
                // No reply was written; the guest sees EIO for a request that expected one.
                eprintln!("strands-box: [boxfs] request failed: {error}");
            }
            collected(&self.replies, &mut self.out)?
        };
        if let (Some(trace), Some(before)) = (trace, policy_before) {
            let mut trace = trace.lock().expect("never poisoned");
            let policy = trace.policy() - before;
            trace.add(
                opcode(&job.request),
                started.elapsed().as_nanos() as u64,
                policy,
            );
        }
        if written > job.capacity {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "a reply exceeds the guest's buffer",
            ));
        }
        let mut frame = Vec::with_capacity(12 + written);
        frame.extend_from_slice(&job.tag.to_le_bytes());
        frame.extend_from_slice(&(written as u32).to_le_bytes());
        frame.extend_from_slice(&self.out[..written]);
        Ok(frame)
    }
}

/// The FUSE opcode of a request, or 0 when it is too short to have one.
fn opcode(request: &[u8]) -> u32 {
    request.get(4..8).map_or(0, |bytes| {
        u32::from_le_bytes(bytes.try_into().expect("four bytes"))
    })
}

/// Serve one mount's stream: read each frame as it arrives, answer it on a bounded pool of workers,
/// and write each reply, tagged as its request was, in the order they finish.
///
/// `INIT` is answered before any later request is read, and `INIT` or `DESTROY` arriving later
/// waits until nothing else is in flight. `FORGET` and `BATCH_FORGET` are served on the reading
/// thread, in stream order; one that races a request on the same inode leaves that request its
/// held descriptor, and a later request on the forgotten inode gets `ESTALE`.
fn serve<F>(
    stream: std::fs::File,
    server: Arc<Server<F>>,
    limits: Limits,
    trace: Option<Arc<Mutex<Trace>>>,
) -> io::Result<()>
where
    F: FileSystem + Send + Sync + 'static,
{
    let session = Arc::new(Session {
        server,
        writer: Mutex::new(stream.try_clone()?),
        control: stream.try_clone()?,
        in_flight: Mutex::new(0),
        answered: Condvar::new(),
        limit: limits.in_flight,
        failed: AtomicBool::new(false),
        trace,
    });
    let (jobs, queue) = std::sync::mpsc::sync_channel::<Job>(limits.in_flight);
    let queue = Arc::new(Mutex::new(queue));
    let mut workers = Vec::with_capacity(limits.workers);
    for _ in 0..limits.workers {
        let session = Arc::clone(&session);
        let queue = Arc::clone(&queue);
        let mut scratch = Scratch::new()?;
        workers.push(
            std::thread::Builder::new()
                .name("boxfs-worker".into())
                .spawn(move || {
                    loop {
                        let job = queue.lock().expect("never poisoned").recv();
                        let Ok(job) = job else {
                            return;
                        };
                        session.answer(job, &mut scratch);
                    }
                })?,
        );
    }
    let read = read_frames(stream, &session, &jobs);
    drop(jobs);
    for worker in workers {
        let _ = worker.join();
    }
    read
}

/// The session's reading side; returns at end of stream, or with the error that ended it.
fn read_frames<F: FileSystem + Sync>(
    mut stream: std::fs::File,
    session: &Session<F>,
    jobs: &std::sync::mpsc::SyncSender<Job>,
) -> io::Result<()> {
    let mut scratch = Scratch::new()?;
    let mut initialized = false;
    loop {
        session.acquire();
        let mut header = [0u8; 16];
        match stream.read_exact(&mut header) {
            Ok(()) => {}
            Err(_) if session.failed.load(Ordering::SeqCst) => {
                return Err(io::Error::other("the session failed"));
            }
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error),
        }
        let tag = u64::from_le_bytes(header[..8].try_into().expect("eight bytes"));
        let request_len =
            u32::from_le_bytes(header[8..12].try_into().expect("four bytes")) as usize;
        let capacity = u32::from_le_bytes(header[12..].try_into().expect("four bytes")) as usize;
        if request_len > MAX_REQUEST || capacity > MAX_REPLY {
            session.fail("a frame exceeds the forwarded maximum");
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "a frame exceeds the forwarded maximum",
            ));
        }
        let mut request = vec![0u8; request_len];
        stream.read_exact(&mut request)?;
        let job = Job {
            tag,
            capacity,
            request,
        };
        match opcode(&job.request) {
            // Nothing runs beside the negotiation, and nothing after it is read until it is answered.
            FUSE_INIT | FUSE_DESTROY => {
                session.quiesce();
                session.answer(job, &mut scratch);
                initialized = true;
            }
            FUSE_FORGET | FUSE_BATCH_FORGET => session.answer(job, &mut scratch),
            // Before INIT, requests are served one at a time, as they arrive.
            _ if !initialized => session.answer(job, &mut scratch),
            _ => {
                if jobs.send(job).is_err() {
                    return Err(io::Error::other("the session's workers stopped"));
                }
            }
        }
    }
}

fn memfd() -> io::Result<OwnedFd> {
    // SAFETY: `memfd_create` with a static name and no flags beyond close-on-exec.
    let fd = unsafe { libc::memfd_create(c"boxfs-reply".as_ptr(), libc::MFD_CLOEXEC) };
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

/// Per-opcode request counts and times, for `BOXFS_TRACE`.
#[derive(Default)]
struct Trace {
    by_opcode: std::collections::BTreeMap<u32, (u64, u64, u64)>,
    /// The policy time counter; with concurrent workers a request's share is approximate.
    policy_nanos: Option<Arc<AtomicU64>>,
}

impl Trace {
    fn policy(&self) -> u64 {
        self.policy_nanos
            .as_ref()
            .map_or(0, |nanos| nanos.load(Ordering::Relaxed))
    }

    fn add(&mut self, opcode: u32, total: u64, policy: u64) {
        let entry = self.by_opcode.entry(opcode).or_default();
        entry.0 += 1;
        entry.1 += total;
        entry.2 += policy;
    }

    fn print(&self) {
        for (opcode, (count, total, policy)) in &self.by_opcode {
            eprintln!(
                "strands-box: [boxfs] opcode {opcode:>2}: {count:>6} requests, {:>6} us served, {:>6} us of it policy",
                total / count / 1000,
                policy / count / 1000,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    use fuse_backend_rs::abi::fuse_abi::stat64;
    use fuse_backend_rs::api::filesystem::{Context, Entry, FsOptions};

    const FUSE_LOOKUP: u32 = 1;

    /// A filesystem whose LOOKUP of `slow*` sleeps and of `block*` waits for a gate.
    #[derive(Default)]
    struct Fake {
        initialized: AtomicBool,
        /// Requests served before INIT finished.
        early: AtomicUsize,
        forgets: AtomicUsize,
        running: AtomicUsize,
        peak: AtomicUsize,
        gate: Mutex<bool>,
        opened: Condvar,
    }

    impl Fake {
        fn open_gate(&self) {
            *self.gate.lock().unwrap() = true;
            self.opened.notify_all();
        }
    }

    impl FileSystem for Fake {
        type Inode = u64;
        type Handle = u64;

        fn init(&self, _capable: FsOptions) -> io::Result<FsOptions> {
            std::thread::sleep(Duration::from_millis(100));
            self.initialized.store(true, Ordering::SeqCst);
            Ok(FsOptions::empty())
        }

        fn lookup(&self, _ctx: &Context, _parent: u64, name: &CStr) -> io::Result<Entry> {
            if !self.initialized.load(Ordering::SeqCst) {
                self.early.fetch_add(1, Ordering::SeqCst);
            }
            let running = self.running.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(running, Ordering::SeqCst);
            let name = name.to_bytes();
            if name.starts_with(b"slow") {
                std::thread::sleep(Duration::from_millis(300));
            } else if name.starts_with(b"block") {
                let mut open = self.gate.lock().unwrap();
                while !*open {
                    open = self.opened.wait(open).unwrap();
                }
            }
            self.running.fetch_sub(1, Ordering::SeqCst);
            Ok(Entry {
                inode: 2,
                generation: 0,
                // SAFETY: an all-zero `stat64` is a valid value.
                attr: unsafe { std::mem::zeroed::<stat64>() },
                attr_flags: 0,
                attr_timeout: Duration::ZERO,
                entry_timeout: Duration::ZERO,
            })
        }

        fn forget(&self, _ctx: &Context, _inode: u64, _count: u64) {
            self.forgets.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// A FUSE request: the 40-byte `fuse_in_header`, then `body`.
    fn request(opcode: u32, unique: u64, nodeid: u64, body: &[u8]) -> Vec<u8> {
        let mut r = Vec::new();
        r.extend_from_slice(&((40 + body.len()) as u32).to_le_bytes());
        r.extend_from_slice(&opcode.to_le_bytes());
        r.extend_from_slice(&unique.to_le_bytes());
        r.extend_from_slice(&nodeid.to_le_bytes());
        r.extend_from_slice(&[0u8; 16]);
        r.extend_from_slice(body);
        r
    }

    fn init(unique: u64) -> Vec<u8> {
        let mut body = Vec::new();
        for word in [7u32, 31, 0, 0] {
            body.extend_from_slice(&word.to_le_bytes());
        }
        request(FUSE_INIT, unique, 0, &body)
    }

    fn lookup(unique: u64, name: &str) -> Vec<u8> {
        let mut body = name.as_bytes().to_vec();
        body.push(0);
        request(FUSE_LOOKUP, unique, 1, &body)
    }

    fn forget(unique: u64) -> Vec<u8> {
        request(FUSE_FORGET, unique, 2, &1u64.to_le_bytes())
    }

    fn send(stream: &mut UnixStream, tag: u64, request: &[u8]) {
        let mut frame = tag.to_le_bytes().to_vec();
        frame.extend_from_slice(&(request.len() as u32).to_le_bytes());
        frame.extend_from_slice(&4096u32.to_le_bytes());
        frame.extend_from_slice(request);
        stream.write_all(&frame).unwrap();
    }

    /// One reply frame: its tag, and the FUSE reply (empty for a forget).
    fn receive(stream: &mut UnixStream) -> (u64, Vec<u8>) {
        let mut header = [0u8; 12];
        stream.read_exact(&mut header).unwrap();
        let mut reply = vec![0u8; u32::from_le_bytes(header[8..].try_into().unwrap()) as usize];
        stream.read_exact(&mut reply).unwrap();
        (u64::from_le_bytes(header[..8].try_into().unwrap()), reply)
    }

    /// The `unique` and `error` of a FUSE reply.
    fn out_header(reply: &[u8]) -> (u64, i32) {
        (
            u64::from_le_bytes(reply[8..16].try_into().unwrap()),
            i32::from_le_bytes(reply[4..8].try_into().unwrap()),
        )
    }

    fn start(
        fake: Arc<Fake>,
        limits: Limits,
    ) -> (UnixStream, std::thread::JoinHandle<io::Result<()>>) {
        let (client, server) = UnixStream::pair().unwrap();
        let fs = FakeRef(fake);
        let session = std::thread::spawn(move || {
            serve(
                std::fs::File::from(OwnedFd::from(server)),
                Arc::new(Server::new(fs)),
                limits,
                None,
            )
        });
        (client, session)
    }

    /// The fake, shared with the test that inspects it.
    struct FakeRef(Arc<Fake>);

    impl FileSystem for FakeRef {
        type Inode = u64;
        type Handle = u64;

        fn init(&self, capable: FsOptions) -> io::Result<FsOptions> {
            self.0.init(capable)
        }

        fn lookup(&self, ctx: &Context, parent: u64, name: &CStr) -> io::Result<Entry> {
            self.0.lookup(ctx, parent, name)
        }

        fn forget(&self, ctx: &Context, inode: u64, count: u64) {
            self.0.forget(ctx, inode, count);
        }
    }

    const LIMITS: Limits = Limits {
        workers: 4,
        in_flight: 16,
    };

    #[test]
    fn replies_carry_the_vmm_tag_and_come_back_as_requests_finish() {
        let fake = Arc::new(Fake::default());
        let (mut client, session) = start(Arc::clone(&fake), LIMITS);
        send(&mut client, 100, &init(1));
        assert_eq!(receive(&mut client).0, 100);
        // The guest's `unique` repeats: only the VMM's tag says which reply is whose.
        send(&mut client, 1, &lookup(7, "slow"));
        send(&mut client, 2, &lookup(7, "fast"));
        let (first, reply) = receive(&mut client);
        assert_eq!(
            (first, out_header(&reply)),
            (2, (7, 0)),
            "the fast request finishes first"
        );
        let (second, reply) = receive(&mut client);
        assert_eq!((second, out_header(&reply)), (1, (7, 0)));
        drop(client);
        session.join().unwrap().unwrap();
    }

    #[test]
    fn nothing_after_init_is_served_until_init_is_answered() {
        let fake = Arc::new(Fake::default());
        let (mut client, session) = start(Arc::clone(&fake), LIMITS);
        send(&mut client, 10, &init(1));
        for tag in 11..19 {
            send(&mut client, tag, &lookup(tag, "fast"));
        }
        assert_eq!(receive(&mut client).0, 10, "INIT's reply comes first");
        let mut tags: Vec<u64> = (0..8).map(|_| receive(&mut client).0).collect();
        tags.sort_unstable();
        assert_eq!(tags, (11..19).collect::<Vec<_>>());
        assert_eq!(fake.early.load(Ordering::SeqCst), 0);
        drop(client);
        session.join().unwrap().unwrap();
    }

    #[test]
    fn the_session_stops_reading_at_its_in_flight_bound() {
        let fake = Arc::new(Fake::default());
        let limits = Limits {
            workers: 2,
            in_flight: 4,
        };
        let (mut client, session) = start(Arc::clone(&fake), limits);
        send(&mut client, 1, &init(1));
        receive(&mut client);
        // Ten requests that never finish on their own, then a forget, which the reader serves.
        for tag in 2..12 {
            send(&mut client, tag, &lookup(tag, "block"));
        }
        send(&mut client, 12, &forget(12));
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(
            fake.running.load(Ordering::SeqCst),
            2,
            "one request per worker"
        );
        assert_eq!(
            fake.forgets.load(Ordering::SeqCst),
            0,
            "past the bound the reader reads nothing more, so the forget waits"
        );
        fake.open_gate();
        let mut tags: Vec<u64> = (0..11).map(|_| receive(&mut client).0).collect();
        tags.sort_unstable();
        assert_eq!(tags, (2..13).collect::<Vec<_>>());
        assert_eq!(fake.forgets.load(Ordering::SeqCst), 1);
        assert!(fake.peak.load(Ordering::SeqCst) <= 2);
        drop(client);
        session.join().unwrap().unwrap();
    }

    #[test]
    fn requests_are_served_concurrently() {
        let fake = Arc::new(Fake::default());
        let (mut client, session) = start(Arc::clone(&fake), LIMITS);
        send(&mut client, 1, &init(1));
        receive(&mut client);
        let started = std::time::Instant::now();
        for tag in 2..6 {
            send(&mut client, tag, &lookup(tag, "slow"));
        }
        for _ in 2..6 {
            receive(&mut client);
        }
        // Four 300 ms requests on four workers take about 300 ms, not 1.2 s.
        assert!(
            started.elapsed() < Duration::from_millis(900),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(fake.peak.load(Ordering::SeqCst), 4);
        drop(client);
        session.join().unwrap().unwrap();
    }

    #[test]
    fn an_oversized_frame_ends_the_session() {
        let fake = Arc::new(Fake::default());
        let (mut client, session) = start(Arc::clone(&fake), LIMITS);
        let mut frame = 1u64.to_le_bytes().to_vec();
        frame.extend_from_slice(&((MAX_REQUEST + 1) as u32).to_le_bytes());
        frame.extend_from_slice(&4096u32.to_le_bytes());
        client.write_all(&frame).unwrap();
        assert!(session.join().unwrap().is_err());
        let mut rest = Vec::new();
        assert_eq!(
            client.read_to_end(&mut rest).unwrap(),
            0,
            "no reply, then end of stream"
        );
    }
}
