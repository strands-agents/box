//! PROTOTYPE: the agent VM's exec helper.
//!
//! Box in the trusted VM decides every spawn (`shell:spawn`), selects the tool and composes its
//! environment; this helper only executes what it is sent and returns the captured streams. It
//! holds no policy. It refuses a program whose file here does not hash to what Box bound.
//!
//! Usage: `exec-helper (--vsock PORT | --unix PATH) [--allow-cid CID] [--log FILE] [--sudo-uid UID]`
//!
//! Wire format: see `crates/box/src/run/remote_exec.rs`.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

const MAX_FIELD: u32 = 16 << 20;
const MAX_FIELDS: usize = 1 << 16;

// ---- minimal libc surface (std links libc already) ----
const AF_VSOCK: i32 = 40;
const SOCK_STREAM: i32 = 1;
const SOCK_CLOEXEC: i32 = 0o2000000;
const VMADDR_CID_ANY: u32 = u32::MAX;
const SIGKILL: i32 = 9;

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct SockaddrVm {
    family: u16,
    reserved1: u16,
    port: u32,
    cid: u32,
    flags: u8,
    zero: [u8; 3],
}

unsafe extern "C" {
    fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
    fn bind(fd: i32, address: *const SockaddrVm, length: u32) -> i32;
    fn listen(fd: i32, backlog: i32) -> i32;
    fn accept4(fd: i32, address: *mut SockaddrVm, length: *mut u32, flags: i32) -> i32;
    fn kill(pid: i32, signal: i32) -> i32;
}

// ---- sha256 (FIPS 180-4) ----
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

struct Sha256 {
    state: [u32; 8],
    block: [u8; 64],
    filled: usize,
    length: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            block: [0; 64],
            filled: 0,
            length: 0,
        }
    }

    fn compress(&mut self) {
        let mut w = [0_u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            *word = u32::from_be_bytes(self.block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (state, value) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *state = state.wrapping_add(value);
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.length += data.len() as u64;
        while !data.is_empty() {
            let take = (64 - self.filled).min(data.len());
            self.block[self.filled..self.filled + take].copy_from_slice(&data[..take]);
            self.filled += take;
            data = &data[take..];
            if self.filled == 64 {
                self.compress();
                self.filled = 0;
            }
        }
    }

    fn hex(mut self) -> String {
        let bits = self.length * 8;
        self.update(&[0x80]);
        while self.filled != 56 {
            self.update(&[0]);
        }
        self.block[56..].copy_from_slice(&bits.to_be_bytes());
        self.compress();
        self.state
            .iter()
            .map(|word| format!("{word:08x}"))
            .collect()
    }
}

/// The sha256 of an open file, cached by its inode, size and times.
fn digest(file: &mut File) -> io::Result<String> {
    type Key = (u64, u64, u64, i64, i64, i64, i64);
    static CACHE: OnceLock<Mutex<HashMap<Key, String>>> = OnceLock::new();
    let metadata = file.metadata()?;
    let key = (
        metadata.dev(),
        metadata.ino(),
        metadata.size(),
        metadata.mtime(),
        metadata.mtime_nsec(),
        metadata.ctime(),
        metadata.ctime_nsec(),
    );
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(hit) = cache.lock().unwrap().get(&key) {
        return Ok(hit.clone());
    }
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 1 << 16];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let hex = hasher.hex();
    cache.lock().unwrap().insert(key, hex.clone());
    Ok(hex)
}

// ---- request ----
struct Request {
    executable: String,
    identity: String,
    sha256: String,
    argument_zero: String,
    arguments: Vec<String>,
    environment: Vec<(String, String)>,
    working_directory: String,
}

fn field(stream: &mut impl Read) -> io::Result<String> {
    let mut length = [0_u8; 4];
    stream.read_exact(&mut length)?;
    let length = u32::from_le_bytes(length);
    if length > MAX_FIELD {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "field too long"));
    }
    let mut bytes = vec![0_u8; length as usize];
    stream.read_exact(&mut bytes)?;
    String::from_utf8(bytes).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "not UTF-8"))
}

fn count(stream: &mut impl Read) -> io::Result<usize> {
    let value: usize = field(stream)?
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad count"))?;
    if value > MAX_FIELDS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "too many fields",
        ));
    }
    Ok(value)
}

fn read_request(stream: &mut impl Read) -> io::Result<Request> {
    let mut magic = [0_u8; 4];
    stream.read_exact(&mut magic)?;
    if &magic != b"BXE1" {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad magic"));
    }
    let executable = field(stream)?;
    let identity = field(stream)?;
    let sha256 = field(stream)?;
    let argument_zero = field(stream)?;
    let mut arguments = Vec::new();
    for _ in 0..count(stream)? {
        arguments.push(field(stream)?);
    }
    let mut environment = Vec::new();
    for _ in 0..count(stream)? {
        environment.push((field(stream)?, field(stream)?));
    }
    let working_directory = field(stream)?;
    Ok(Request {
        executable,
        identity,
        sha256,
        argument_zero,
        arguments,
        environment,
        working_directory,
    })
}

fn reply(
    stream: &mut impl Write,
    refused: bool,
    status: i32,
    out: &[u8],
    err: &[u8],
) -> io::Result<()> {
    let mut frame = b"BXR1".to_vec();
    frame.extend_from_slice(&u32::from(refused).to_le_bytes());
    frame.extend_from_slice(&status.to_le_bytes());
    frame.extend_from_slice(&(out.len() as u64).to_le_bytes());
    frame.extend_from_slice(out);
    frame.extend_from_slice(&(err.len() as u64).to_le_bytes());
    frame.extend_from_slice(err);
    stream.write_all(&frame)
}

/// Why this VM's file is not the program Box bound, if it is not.
fn identity_mismatch(request: &Request) -> Option<String> {
    for path in [
        &request.executable,
        &request.identity,
        &request.working_directory,
    ] {
        if !path.starts_with('/') {
            return Some(format!("{path:?} is not absolute"));
        }
    }
    match std::fs::canonicalize(&request.executable) {
        Ok(resolved) if resolved == Path::new(&request.identity) => {}
        Ok(resolved) => {
            return Some(format!(
                "{} resolves to {} here, not {}",
                request.executable,
                resolved.display(),
                request.identity
            ));
        }
        Err(error) => return Some(format!("{}: {error}", request.executable)),
    }
    let here = File::open(&request.identity).and_then(|mut file| digest(&mut file));
    match here {
        Ok(here) if here == request.sha256 => None,
        Ok(here) => Some(format!(
            "sha256 mismatch for {}: this VM has {here}, Box bound {}",
            request.identity, request.sha256
        )),
        Err(error) => Some(format!("{}: {error}", request.identity)),
    }
}

struct Config {
    allow_cid: u32,
    log: Option<Mutex<File>>,
    sudo_uid: Option<String>,
}

fn log(config: &Config, line: &str) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs_f64())
        .unwrap_or_default();
    let line = format!("{now:.3} {line}\n");
    match &config.log {
        Some(file) => {
            let _ = file.lock().unwrap().write_all(line.as_bytes());
        }
        None => eprint!("{line}"),
    }
}

fn serve(stream: UnixStream, peer: String, config: &Config) -> io::Result<()> {
    let started = Instant::now();
    let mut reader = stream.try_clone()?;
    let mut writer = stream;
    let request = read_request(&mut reader)?;
    let summary = format!(
        "{peer} {} argv0={} args={:?} cwd={}",
        request.identity, request.argument_zero, request.arguments, request.working_directory
    );
    if let Some(reason) = identity_mismatch(&request) {
        log(config, &format!("REFUSED {summary}: {reason}"));
        let message = format!("exec-helper: refused: {reason}\n");
        return reply(&mut writer, true, 126, b"", message.as_bytes());
    }
    let mut command = Command::new(&request.executable);
    command
        .arg0(&request.argument_zero)
        .args(&request.arguments)
        .env_clear()
        .envs(
            request
                .environment
                .iter()
                .map(|(name, value)| (name, value)),
        )
        .current_dir(&request.working_directory)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    // PROTOTYPE: root runs tools here, so git's ownership check needs the workspace owner's uid.
    if let Some(uid) = &config.sudo_uid
        && !request
            .environment
            .iter()
            .any(|(name, _)| name == "SUDO_UID")
    {
        command.env("SUDO_UID", uid);
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            log(config, &format!("SPAWNFAIL {summary}: {error}"));
            let message = format!("exec-helper: {}: {error}\n", request.executable);
            return reply(&mut writer, false, 126, b"", message.as_bytes());
        }
    };
    let group = child.id() as i32;
    let done = Arc::new(AtomicBool::new(false));
    // stdin frames go to the child; the connection closing early kills the child's group.
    let mut child_stdin = child.stdin.take();
    let feeder_done = Arc::clone(&done);
    let feeder = std::thread::spawn(move || {
        let mut length = [0_u8; 4];
        loop {
            if reader.read_exact(&mut length).is_err() {
                break;
            }
            let length = u32::from_le_bytes(length) as usize;
            if length == 0 {
                drop(child_stdin.take());
                // Wait for the connection to end; an early end means Box dropped the spawn.
                let mut sink = [0_u8; 64];
                while matches!(reader.read(&mut sink), Ok(read) if read > 0) {}
                break;
            }
            let mut bytes = vec![0_u8; length];
            if reader.read_exact(&mut bytes).is_err() {
                break;
            }
            if let Some(stdin) = child_stdin.as_mut()
                && stdin.write_all(&bytes).is_err()
            {
                drop(child_stdin.take());
            }
        }
        if !feeder_done.load(Ordering::SeqCst) {
            // SAFETY: signalling the child's own process group.
            unsafe {
                kill(-group, SIGKILL);
            }
        }
    });
    let mut stdout = child.stdout.take().expect("piped");
    let mut stderr = child.stderr.take().expect("piped");
    let out_thread = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stdout.read_to_end(&mut bytes);
        bytes
    });
    let err_thread = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stderr.read_to_end(&mut bytes);
        bytes
    });
    let status = child.wait()?;
    done.store(true, Ordering::SeqCst);
    let out = out_thread.join().unwrap_or_default();
    let err = err_thread.join().unwrap_or_default();
    let code = status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0));
    log(
        config,
        &format!(
            "RAN {summary} status={code} out={}B err={}B {}us",
            out.len(),
            err.len(),
            started.elapsed().as_micros()
        ),
    );
    let sent = reply(&mut writer, false, code, &out, &err);
    let _ = writer.shutdown(std::net::Shutdown::Both);
    let _ = feeder.join();
    sent
}

fn vsock_listener(port: u32) -> io::Result<OwnedFd> {
    // SAFETY: plain socket syscalls on a fresh descriptor.
    unsafe {
        let fd = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = OwnedFd::from_raw_fd(fd);
        let address = SockaddrVm {
            family: AF_VSOCK as u16,
            port,
            cid: VMADDR_CID_ANY,
            ..SockaddrVm::default()
        };
        if bind(fd, &address, std::mem::size_of::<SockaddrVm>() as u32) < 0 || listen(fd, 16) < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(owned)
    }
}

fn main() {
    let mut vsock_port = None;
    let mut unix_path = None;
    let mut config = Config {
        allow_cid: 2,
        log: None,
        sudo_uid: None,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || args.next().expect("a flag needs a value");
        match arg.as_str() {
            "--vsock" => vsock_port = Some(value().parse::<u32>().expect("a port")),
            "--unix" => unix_path = Some(value()),
            "--allow-cid" => config.allow_cid = value().parse().expect("a CID"),
            "--log" => {
                let file = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(value())
                    .expect("the log opens");
                config.log = Some(Mutex::new(file));
            }
            "--sudo-uid" => config.sudo_uid = Some(value()),
            other => panic!("unknown argument {other}"),
        }
    }
    let config: &'static Config = Box::leak(Box::new(config));
    let accept: Box<dyn FnMut() -> io::Result<(UnixStream, String)>> = match (vsock_port, unix_path)
    {
        (Some(port), None) => {
            let listener = vsock_listener(port).expect("the vsock port binds");
            log(
                config,
                &format!(
                    "listening on vsock port {port}, peer CID {} only",
                    config.allow_cid
                ),
            );
            Box::new(move || {
                loop {
                    let mut peer = SockaddrVm::default();
                    let mut length = std::mem::size_of::<SockaddrVm>() as u32;
                    // SAFETY: `accept4` writes at most `length` bytes into `peer`.
                    let fd = unsafe {
                        accept4(listener.as_raw_fd(), &mut peer, &mut length, SOCK_CLOEXEC)
                    };
                    if fd < 0 {
                        let error = io::Error::last_os_error();
                        if error.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(error);
                    }
                    // SAFETY: a fresh descriptor `accept4` returned.
                    let stream = unsafe { UnixStream::from_raw_fd(fd) };
                    if peer.family != AF_VSOCK as u16 || peer.cid != config.allow_cid {
                        log(
                            config,
                            &format!(
                                "REFUSED connection from CID {} port {}",
                                peer.cid, peer.port
                            ),
                        );
                        continue;
                    }
                    return Ok((stream, format!("cid={}", peer.cid)));
                }
            })
        }
        (None, Some(path)) => {
            let _ = std::fs::remove_file(&path);
            let listener = UnixListener::bind(&path).expect("the socket binds");
            log(config, &format!("listening on {path}"));
            Box::new(move || {
                listener
                    .accept()
                    .map(|(stream, _)| (stream, "unix".to_string()))
            })
        }
        _ => panic!("give exactly one of --vsock PORT or --unix PATH"),
    };
    let mut accept = accept;
    loop {
        match accept() {
            Ok((stream, peer)) => {
                std::thread::spawn(move || {
                    if let Err(error) = serve(stream, peer, config) {
                        log(config, &format!("connection error: {error}"));
                    }
                });
            }
            Err(error) => {
                log(config, &format!("accept failed: {error}"));
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_known_vectors() {
        let hex = |data: &[u8]| {
            let mut hasher = Sha256::new();
            hasher.update(data);
            hasher.hex()
        };
        assert_eq!(
            hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&[b'a'; 1000]),
            "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"
        );
    }
}
