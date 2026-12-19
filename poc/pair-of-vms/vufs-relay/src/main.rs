//! PROTOTYPE: a vhost-user-fs backend that forwards each FUSE request, unparsed, to boxfs.
//!
//! Firecracker's vhost-user-fs frontend hands this process the agent VM's virtqueues and guest
//! memory. The relay copies the readable part of each descriptor chain to boxfs, keeps the
//! chain's writable part until boxfs's reply for it arrives, copies the reply there, and returns
//! the chain to the guest. It never parses FUSE. The framing is the libkrun forward backend's:
//!
//! | Direction | Header | Body |
//! |---|---|---|
//! | relay → boxfs | `u64` tag, `u32` request length, `u32` reply capacity | the request bytes |
//! | boxfs → relay | `u64` tag, `u32` reply length (≤ that request's capacity) | the reply bytes |
//!
//! The tag is the relay's own counter, never the guest's FUSE `unique`, and the lengths come from
//! the descriptor chain, never from the FUSE header. A reply with an unknown tag or a length
//! beyond its capacity, or a broken stream, fails every outstanding request with an empty reply
//! (the guest sees EIO), and every later one too.
//!
//! boxfs runs in the trusted VM. The relay reaches it through that VM's Firecracker vsock socket
//! (`fc:<uds>:<port>`, Firecracker's `CONNECT <port>` handshake) or a plain Unix socket
//! (`unix:<path>`).
//!
//! Usage: `vufs-relay --socket <vhost-user socket> --tag <mount tag> --boxfs fc:<uds>:<port>|unix:<path>`

use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;

use vhost::vhost_user::message::{VhostUserProtocolFeatures, VhostUserVirtioFeatures};
use vhost_user_backend::{VhostUserBackendMut, VhostUserDaemon, VringRwLock, VringT};
use virtio_bindings::virtio_config::VIRTIO_F_VERSION_1;
use virtio_queue::QueueT;
use vm_memory::{Bytes, GuestAddress, GuestAddressSpace, GuestMemoryAtomic, GuestMemoryMmap};
use vmm_sys_util::epoll::EventSet;

/// The largest request forwarded: a 1 MiB write plus headers.
const MAX_REQUEST: usize = (1 << 20) + 4096;
/// The largest reply accepted: a 1 MiB read plus headers.
const MAX_REPLY: usize = (1 << 20) + 4096;
const QUEUE_SIZE: usize = 1024;
/// The high-priority queue plus one request queue.
const NUM_QUEUES: usize = 2;

type Mem = GuestMemoryAtomic<GuestMemoryMmap>;

struct Pending {
    vring: VringRwLock,
    head: u16,
    regions: Vec<(GuestAddress, usize)>,
    capacity: usize,
}

#[derive(Default)]
struct State {
    pending: HashMap<u64, Pending>,
    next_tag: u64,
}

struct Shared {
    state: Mutex<State>,
    failed: AtomicBool,
    control: UnixStream,
    mem: Mem,
}

impl Shared {
    /// Return a chain to the guest with a reply of `len` bytes.
    fn complete(&self, p: &Pending, len: u32) {
        if p.vring.add_used(p.head, len).is_ok() {
            let _ = p.vring.signal_used_queue();
        }
    }

    /// Fail every outstanding request, and every later one, with an empty reply.
    fn fail(&self, why: &str) {
        if !self.failed.swap(true, Ordering::SeqCst) {
            eprintln!("vufs-relay: the boxfs stream failed ({why}); every request now gets an empty reply");
            let _ = self.control.shutdown(Shutdown::Both);
        }
        let failed: Vec<Pending> = self.state.lock().unwrap().pending.drain().map(|(_, p)| p).collect();
        for p in failed {
            self.complete(&p, 0);
        }
    }
}

struct Relay {
    tag: String,
    mem: Mem,
    boxfs: String,
    writer: Option<Arc<Mutex<UnixStream>>>,
    shared: Option<Arc<Shared>>,
}

fn connect_boxfs(spec: &str) -> io::Result<UnixStream> {
    if let Some(path) = spec.strip_prefix("unix:") {
        return UnixStream::connect(path);
    }
    let rest = spec
        .strip_prefix("fc:")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "boxfs is fc:<uds>:<port> or unix:<path>"))?;
    let (uds, port) = rest
        .rsplit_once(':')
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "fc:<uds>:<port>"))?;
    let mut s = UnixStream::connect(uds)?;
    s.write_all(format!("CONNECT {port}\n").as_bytes())?;
    // Firecracker answers "OK <host port>\n"; read it a byte at a time so no FUSE byte is consumed.
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    while line.len() < 64 {
        s.read_exact(&mut b)?;
        if b[0] == b'\n' {
            break;
        }
        line.push(b[0]);
    }
    if !line.starts_with(b"OK ") {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("vsock CONNECT {port}: {}", String::from_utf8_lossy(&line)),
        ));
    }
    Ok(s)
}

impl Relay {
    /// Connect to boxfs on first use, after the guest has given us its memory.
    fn ensure_connected(&mut self) -> io::Result<()> {
        if self.writer.is_some() {
            return Ok(());
        }
        let stream = connect_boxfs(&self.boxfs)?;
        let _ = stream.set_nodelay_compat();
        let shared = Arc::new(Shared {
            state: Mutex::new(State::default()),
            failed: AtomicBool::new(false),
            control: stream.try_clone()?,
            mem: self.mem.clone(),
        });
        let replies = stream.try_clone()?;
        let rs = Arc::clone(&shared);
        thread::Builder::new().name("vufs replies".into()).spawn(move || receive(replies, rs))?;
        self.writer = Some(Arc::new(Mutex::new(stream)));
        self.shared = Some(shared);
        eprintln!("vufs-relay: connected to boxfs at {}", self.boxfs);
        Ok(())
    }

    fn process_queue(&mut self, vring: &VringRwLock) -> io::Result<()> {
        self.ensure_connected()?;
        let shared = Arc::clone(self.shared.as_ref().unwrap());
        let writer = Arc::clone(self.writer.as_ref().unwrap());
        let mem = self.mem.memory();
        loop {
            let chain = vring.get_mut().get_queue_mut().pop_descriptor_chain(mem.clone());
            let Some(chain) = chain else { break };
            let head = chain.head_index();
            let mut frame = Vec::new();
            let mut regions = Vec::new();
            let mut capacity = 0usize;
            let mut bad = false;
            for desc in chain {
                let (addr, len) = (desc.addr(), desc.len() as usize);
                if desc.is_write_only() {
                    regions.push((addr, len));
                    capacity = capacity.saturating_add(len);
                } else {
                    if frame.len() + len > MAX_REQUEST {
                        bad = true;
                        break;
                    }
                    let start = frame.len();
                    frame.resize(start + len, 0);
                    if mem.read_slice(&mut frame[start..], addr).is_err() {
                        bad = true;
                        break;
                    }
                }
            }
            let capacity = capacity.min(MAX_REPLY);
            let p = Pending { vring: vring.clone(), head, regions, capacity };
            if bad || shared.failed.load(Ordering::SeqCst) {
                shared.complete(&p, 0);
                continue;
            }
            let tag = {
                let mut st = shared.state.lock().unwrap();
                let tag = st.next_tag;
                st.next_tag += 1;
                // Recorded before it is sent, so its reply always finds it.
                st.pending.insert(tag, p);
                tag
            };
            let mut header = [0u8; 16];
            header[..8].copy_from_slice(&tag.to_le_bytes());
            header[8..12].copy_from_slice(&(frame.len() as u32).to_le_bytes());
            header[12..].copy_from_slice(&(capacity as u32).to_le_bytes());
            let mut w = writer.lock().unwrap();
            if let Err(e) = w.write_all(&header).and_then(|()| w.write_all(&frame)) {
                drop(w);
                shared.fail(&format!("write: {e}"));
            }
        }
        Ok(())
    }
}

/// `TCP_NODELAY` has no meaning on a Unix socket; kept as a named no-op so the intent is visible.
trait NoDelay {
    fn set_nodelay_compat(&self) -> io::Result<()>;
}
impl NoDelay for UnixStream {
    fn set_nodelay_compat(&self) -> io::Result<()> {
        Ok(())
    }
}

/// Read replies until the stream fails, writing each into its chain's writable regions.
fn receive(stream: UnixStream, shared: Arc<Shared>) {
    let mut stream = BufReader::with_capacity(1 << 20, stream);
    let mut reply = Vec::with_capacity(MAX_REPLY);
    let why = loop {
        let mut header = [0u8; 12];
        if let Err(e) = stream.read_exact(&mut header) {
            break format!("read header: {e}");
        }
        let tag = u64::from_le_bytes(header[..8].try_into().unwrap());
        let len = u32::from_le_bytes(header[8..].try_into().unwrap()) as usize;
        let Some(p) = shared.state.lock().unwrap().pending.remove(&tag) else {
            break format!("a reply for tag {tag}, never sent");
        };
        if len > p.capacity {
            shared.complete(&p, 0);
            break format!("a {len}-byte reply exceeds its {}-byte buffer", p.capacity);
        }
        reply.resize(len, 0);
        if let Err(e) = stream.read_exact(&mut reply) {
            shared.complete(&p, 0);
            break format!("read body: {e}");
        }
        let mem = shared.mem.memory();
        let mut done = 0;
        let mut written = true;
        for &(addr, region_len) in &p.regions {
            if done == len {
                break;
            }
            let n = region_len.min(len - done);
            if mem.write_slice(&reply[done..done + n], addr).is_err() {
                written = false;
                break;
            }
            done += n;
        }
        shared.complete(&p, if written && done == len { len as u32 } else { 0 });
    };
    let _ = stream.fill_buf();
    shared.fail(&why);
}

impl VhostUserBackendMut for Relay {
    type Bitmap = ();
    type Vring = VringRwLock;

    fn num_queues(&self) -> usize {
        NUM_QUEUES
    }

    fn max_queue_size(&self) -> usize {
        QUEUE_SIZE
    }

    fn features(&self) -> u64 {
        (1 << VIRTIO_F_VERSION_1) | VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits()
    }

    fn protocol_features(&self) -> VhostUserProtocolFeatures {
        VhostUserProtocolFeatures::CONFIG | VhostUserProtocolFeatures::MQ
    }

    fn get_config(&self, offset: u32, size: u32) -> Vec<u8> {
        // struct virtio_fs_config { u8 tag[36]; le32 num_request_queues; }
        let mut cfg = [0u8; 40];
        let t = self.tag.as_bytes();
        cfg[..t.len().min(36)].copy_from_slice(&t[..t.len().min(36)]);
        cfg[36..].copy_from_slice(&((NUM_QUEUES - 1) as u32).to_le_bytes());
        let start = (offset as usize).min(cfg.len());
        let end = start.saturating_add(size as usize).min(cfg.len());
        let mut out = cfg[start..end].to_vec();
        out.resize(size as usize, 0);
        out
    }

    fn set_event_idx(&mut self, _enabled: bool) {}

    fn update_memory(&mut self, mem: Mem) -> io::Result<()> {
        self.mem = mem;
        Ok(())
    }

    fn handle_event(
        &mut self,
        device_event: u16,
        evset: EventSet,
        vrings: &[VringRwLock],
        _thread_id: usize,
    ) -> io::Result<()> {
        if evset != EventSet::IN {
            return Err(io::Error::other("unexpected event set"));
        }
        let Some(vring) = vrings.get(device_event as usize) else {
            return Err(io::Error::other("unknown queue"));
        };
        self.process_queue(vring)
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let arg = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1).cloned())
            .unwrap_or_else(|| {
                eprintln!("usage: vufs-relay --socket PATH --tag TAG --boxfs fc:UDS:PORT|unix:PATH");
                std::process::exit(2)
            })
    };
    let (socket, tag, boxfs) = (arg("--socket"), arg("--tag"), arg("--boxfs"));
    let mem = GuestMemoryAtomic::new(GuestMemoryMmap::new());
    let relay = Relay { tag, mem: mem.clone(), boxfs, writer: None, shared: None };
    let backend = Arc::new(RwLock::new(relay));
    let mut daemon = VhostUserDaemon::new("vufs-relay".into(), backend, mem).expect("daemon");
    let _ = std::fs::remove_file(&socket);
    eprintln!("vufs-relay: serving vhost-user-fs on {socket}");
    match daemon.serve(&socket) {
        Ok(()) => eprintln!("vufs-relay: the frontend disconnected"),
        Err(e) => eprintln!("vufs-relay: {e}"),
    }
}
