//! PROTOTYPE: the agent VM's exec helper.
//!
//! Box in the trusted VM decides every spawn (`shell:spawn`), selects the tool and composes its
//! environment; this helper only executes what it is sent and returns the captured streams. It
//! holds no policy. It refuses a program whose file here does not hash to what Box bound.
//!
//! Usage:
//! - `exec-helper (--vsock PORT | --unix PATH) [--allow-cid CID] [--log FILE] [--sudo-uid UID]
//!   [--image FILE] [--net-broker PATH]`: serve run (`BXE2`) and stream (`BXS2`) requests. With
//!   `--image`, a request must name the image digest that FILE holds. With `--net-broker`, the
//!   helper is also the VM's network broker (`netbroker.rs`): every program it spawns runs under
//!   the broker's filter, and `sandbox --net-broker PATH` hands it the agent's.
//! - `exec-helper attach`: in the trusted VM, turn the stream connection Box hands over as fd 3 back
//!   into plain stdin and stdout, and exit with the program's status.
//! - `exec-helper relay LISTEN CONNECT`: a byte relay, in place of socat. LISTEN is
//!   `unix:PATH[:UID]` or `tcp:127.0.0.1:PORT`; CONNECT is `vsock:CID:PORT`.
//! - `exec-helper drop UID GID PROGRAM ARGS...`: exec PROGRAM as UID and GID with no supplementary
//!   groups, in place of `setpriv`, which an image may lack.
//! - `exec-helper sandbox [--quiet] [--exec PATH]... -- UID GID PROGRAM ARGS...`: as `drop`, inside the
//!   agent's exec allowlist (see `sandbox.rs`).
//!
//! The helper opens each program once, hashes that descriptor, and executes that descriptor
//! (`execveat(fd, "", .., AT_EMPTY_PATH)`), so a path swapped after the check doesn't change what
//! runs. A script's descriptor stays open across the exec, because the kernel hands its
//! interpreter `/dev/fd/N`; an ELF program's closes on exec.
//!
//! Built static (`--target aarch64-unknown-linux-musl`), so it runs in any agent image.
//! Wire format: see `crates/box/src/run/remote_exec.rs`.

mod netbroker;
mod sandbox;

use std::collections::HashMap;
use std::ffi::CString;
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
    fn connect(fd: i32, address: *const SockaddrVm, length: u32) -> i32;
    fn bind(fd: i32, address: *const SockaddrVm, length: u32) -> i32;
    fn listen(fd: i32, backlog: i32) -> i32;
    fn accept4(fd: i32, address: *mut SockaddrVm, length: *mut u32, flags: i32) -> i32;
    fn kill(pid: i32, signal: i32) -> i32;
    fn setgroups(size: usize, list: *const u32) -> i32;
    fn setgid(gid: u32) -> i32;
    fn setuid(uid: u32) -> i32;
    fn fcntl(fd: i32, command: i32, ...) -> i32;
    fn syscall(number: i64, ...) -> i64;
    fn prctl(option: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> i32;
    fn setresuid(real: u32, effective: u32, saved: u32) -> i32;
    fn setresgid(real: u32, effective: u32, saved: u32) -> i32;
}

#[cfg(target_arch = "aarch64")]
const SYS_CAPSET: i64 = 91;
#[cfg(target_arch = "x86_64")]
const SYS_CAPSET: i64 = 126;

/// The capabilities a tool keeps as its own user: file access across the workspace's owners
/// (`CAP_CHOWN`, `CAP_DAC_OVERRIDE`, `CAP_FOWNER`), none over processes.
const TOOL_CAPS: u32 = (1 << 0) | (1 << 1) | (1 << 3);

/// Become the tools' user with [`TOOL_CAPS`] ambient, after the broker filter is in. A different
/// uid from root and from the agent: a tool can neither signal nor trace the helper (root), nor
/// be traced by the agent. Async-signal-safe; 0 or an errno.
fn become_tool_user(uid: u32) -> i32 {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let header = Header {
        version: 0x2008_0522,
        pid: 0,
    };
    let data = [
        Data {
            effective: TOOL_CAPS,
            permitted: TOOL_CAPS,
            inheritable: TOOL_CAPS,
        },
        Data {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        },
    ];
    // SAFETY: credential syscalls on this process only, with locals that outlive each call.
    unsafe {
        let failed = prctl(8, 1, 0, 0, 0) != 0 // PR_SET_KEEPCAPS
            || setgroups(0, std::ptr::null()) != 0
            || setresgid(uid, uid, uid) != 0
            || setresuid(uid, uid, uid) != 0
            || syscall(SYS_CAPSET, &header as *const Header, data.as_ptr()) != 0
            || prctl(38, 1, 0, 0, 0) != 0; // PR_SET_NO_NEW_PRIVS: no setuid way back
        if failed {
            return *errno_location();
        }
        for cap in [0, 1, 3] {
            if prctl(47, 2, cap, 0, 0) != 0 {
                // PR_CAP_AMBIENT_RAISE
                return *errno_location();
            }
        }
    }
    0
}

unsafe extern "C" {
    #[link_name = "__errno_location"]
    fn errno_location() -> *mut i32;
}

const F_SETFD: i32 = 2;
const O_NOFOLLOW: i32 = 0o100000;
const AT_EMPTY_PATH: i32 = 0x1000;
#[cfg(target_arch = "aarch64")]
const SYS_EXECVEAT: i64 = 281;
#[cfg(target_arch = "x86_64")]
const SYS_EXECVEAT: i64 = 322;

/// `drop`: become UID and GID, then exec the rest.
fn drop_to(uid: &str, gid: &str, program: &str, args: &[String]) -> ! {
    let uid: u32 = uid.parse().expect("a numeric UID");
    let gid: u32 = gid.parse().expect("a numeric GID");
    // SAFETY: plain credential syscalls; each failure stops the exec.
    unsafe {
        if setgroups(0, std::ptr::null()) != 0 || setgid(gid) != 0 || setuid(uid) != 0 {
            eprintln!("exec-helper drop: {}", io::Error::last_os_error());
            std::process::exit(126);
        }
    }
    let error = Command::new(program).args(args).exec();
    eprintln!("exec-helper drop: {program}: {error}");
    std::process::exit(127)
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
    /// Whether the program streams (`BXS2`) rather than runs to completion (`BXE2`).
    stream: bool,
    image: String,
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
    let streaming = match &magic {
        b"BXE2" => false,
        b"BXS2" => true,
        _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "bad magic")),
    };
    let image = field(stream)?;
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
        stream: streaming,
        image,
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

/// The program Box bound, opened once and checked through that descriptor, or why it isn't here.
fn open_verified(request: &Request, config: &Config) -> Result<File, String> {
    use std::os::unix::fs::OpenOptionsExt as _;
    if let Some(image) = &config.image
        && request.image != *image
    {
        return Err(format!(
            "Box bound image {:?}, but this VM booted image {image}",
            request.image
        ));
    }
    for path in [
        &request.executable,
        &request.identity,
        &request.working_directory,
    ] {
        if !path.starts_with('/') {
            return Err(format!("{path:?} is not absolute"));
        }
    }
    match std::fs::canonicalize(&request.executable) {
        Ok(resolved) if resolved == Path::new(&request.identity) => {}
        Ok(resolved) => {
            return Err(format!(
                "{} resolves to {} here, not {}",
                request.executable,
                resolved.display(),
                request.identity
            ));
        }
        Err(error) => return Err(format!("{}: {error}", request.executable)),
    }
    // The identity is canonical, so its last component is no symlink; std adds O_CLOEXEC.
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(&request.identity)
        .map_err(|error| format!("{}: {error}", request.identity))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("{}: {error}", request.identity))?;
    if !metadata.is_file() {
        return Err(format!("{} is not a regular file", request.identity));
    }
    match digest(&mut file) {
        Ok(here) if here == request.sha256 => Ok(file),
        Ok(here) => Err(format!(
            "sha256 mismatch for {}: this VM has {here}, Box bound {}",
            request.identity, request.sha256
        )),
        Err(error) => Err(format!("{}: {error}", request.identity)),
    }
}

/// An exec's argv and envp, built before fork so the child only makes the syscall.
struct ExecImage {
    _strings: Vec<CString>,
    argv: Vec<*const std::ffi::c_char>,
    envp: Vec<*const std::ffi::c_char>,
}

// SAFETY: the pointers point into `_strings`, which the value owns and never mutates.
unsafe impl Send for ExecImage {}
// SAFETY: as above; nothing writes through the pointers.
unsafe impl Sync for ExecImage {}

impl ExecImage {
    fn new(argv: &[&str], envp: &[String]) -> Self {
        let strings: Vec<CString> = argv
            .iter()
            .copied()
            .chain(envp.iter().map(String::as_str))
            .map(|value| CString::new(value).unwrap_or_default())
            .collect();
        let pointers: Vec<*const std::ffi::c_char> =
            strings.iter().map(|value| value.as_ptr()).collect();
        let (args, envs) = pointers.split_at(argv.len());
        let mut argv = args.to_vec();
        argv.push(std::ptr::null());
        let mut envp = envs.to_vec();
        envp.push(std::ptr::null());
        Self {
            _strings: strings,
            argv,
            envp,
        }
    }
}

struct Config {
    allow_cid: u32,
    /// The digest of the image this VM booted, when it booted one.
    image: Option<String>,
    log: Option<Mutex<File>>,
    sudo_uid: Option<String>,
    /// The uid tools run as, instead of root.
    tool_uid: Option<u32>,
    /// Whether spawned programs run under the network broker's filter.
    net_broker: bool,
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

fn serve(stream: UnixStream, peer: String, config: &'static Config) -> io::Result<()> {
    let started = Instant::now();
    let mut reader = stream.try_clone()?;
    let mut writer = stream;
    let request = read_request(&mut reader)?;
    let summary = format!(
        "{peer} {} argv0={} args={:?} cwd={}",
        request.identity, request.argument_zero, request.arguments, request.working_directory
    );
    let mut program = match open_verified(&request, config) {
        Ok(program) => program,
        Err(reason) => {
            log(config, &format!("REFUSED {summary}: {reason}"));
            let message = format!("exec-helper: refused: {reason}\n");
            if request.stream {
                return frame(&mut writer, FRAME_REFUSED, message.as_bytes());
            }
            return reply(&mut writer, true, 126, b"", message.as_bytes());
        }
    };
    let summary = format!("{summary} exec=fd");
    if request.stream {
        return serve_stream(
            reader,
            writer,
            request,
            &mut program,
            summary,
            config,
            started,
        );
    }
    let channel = broker_channel(config, &request);
    let mut command = command_for(&request, config, &mut program, channel.as_ref());
    let spawned = command.spawn();
    drop(command);
    drop(channel);
    drop(program);
    let mut child = match spawned {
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

// ---- streaming ----
const FRAME_STDOUT: u8 = 1;
const FRAME_EXIT: u8 = 3;
const FRAME_REFUSED: u8 = 4;

fn frame(stream: &mut impl Write, kind: u8, bytes: &[u8]) -> io::Result<()> {
    let mut out = Vec::with_capacity(bytes.len() + 5);
    out.push(kind);
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
    stream.write_all(&out)
}

/// The tool's process: stdio, cwd and process group from std, then an exec of `program`'s
/// descriptor with exactly the request's argv and environment.
/// With the network broker on, the channel a spawned program hands its filter's listener over.
fn broker_channel(config: &'static Config, request: &Request) -> Option<OwnedFd> {
    if !config.net_broker {
        return None;
    }
    match netbroker::channel_for_spawn(config, request.identity.clone()) {
        Ok(channel) => Some(channel),
        Err(error) => {
            log(config, &format!("NET no channel for a spawn: {error}"));
            None
        }
    }
}

fn command_for(
    request: &Request,
    config: &Config,
    program: &mut File,
    broker: Option<&OwnedFd>,
) -> Command {
    let mut environment: Vec<String> = request
        .environment
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect();
    // PROTOTYPE: root runs tools here, so git's ownership check needs the workspace owner's uid.
    if let Some(uid) = &config.sudo_uid
        && !request
            .environment
            .iter()
            .any(|(name, _)| name == "SUDO_UID")
    {
        environment.push(format!("SUDO_UID={uid}"));
    }
    // A tool runs as its own user; git would refuse the workspace's owner without this.
    if config.tool_uid.is_some()
        && !request
            .environment
            .iter()
            .any(|(name, _)| name == "GIT_CONFIG_COUNT")
    {
        environment.extend([
            "GIT_CONFIG_COUNT=1".to_string(),
            "GIT_CONFIG_KEY_0=safe.directory".to_string(),
            "GIT_CONFIG_VALUE_0=*".to_string(),
        ]);
    }
    let tool_uid = config.tool_uid;
    let mut argv = vec![request.argument_zero.as_str()];
    argv.extend(request.arguments.iter().map(String::as_str));
    let image = ExecImage::new(&argv, &environment);
    let fd = program.as_raw_fd();
    let script = sandbox::is_script(program);
    // With the broker on and no channel, the filter still goes in, and the hand-over fails the
    // spawn: a program never runs outside the broker.
    let broker = config
        .net_broker
        .then(|| (netbroker::program(), broker.map_or(-1, |fd| fd.as_raw_fd())));
    let mut command = Command::new(&request.executable);
    command
        .current_dir(&request.working_directory)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    // SAFETY: after fork the closure only makes async-signal-safe syscalls on data built before.
    unsafe {
        command.pre_exec(move || {
            // The whole value, so the closure owns the strings the pointers point into.
            let image = &image;
            if script && fcntl(fd, F_SETFD, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            if let Some((filter, channel)) = &broker {
                let errno = netbroker::install_and_hand_over(filter, *channel);
                if errno != 0 {
                    return Err(io::Error::from_raw_os_error(errno));
                }
            }
            if let Some(uid) = tool_uid {
                let errno = become_tool_user(uid);
                if errno != 0 {
                    return Err(io::Error::from_raw_os_error(errno));
                }
            }
            syscall(
                SYS_EXECVEAT,
                fd as i64,
                c"".as_ptr(),
                image.argv.as_ptr(),
                image.envp.as_ptr(),
                AT_EMPTY_PATH as i64,
            );
            Err(io::Error::last_os_error())
        });
    }
    command
}

/// Run a long-lived program with its stdin and stdout on the connection; its stderr goes to the
/// log. Either side closing ends it: the helper kills the program's group.
fn serve_stream(
    mut reader: UnixStream,
    mut writer: UnixStream,
    request: Request,
    program: &mut File,
    summary: String,
    config: &'static Config,
    started: Instant,
) -> io::Result<()> {
    let channel = broker_channel(config, &request);
    let spawned = command_for(&request, config, program, channel.as_ref()).spawn();
    drop(channel);
    let mut child = match spawned {
        Ok(child) => child,
        Err(error) => {
            log(config, &format!("SPAWNFAIL {summary}: {error}"));
            let message = format!("exec-helper: {}: {error}\n", request.executable);
            return frame(&mut writer, FRAME_REFUSED, message.as_bytes());
        }
    };
    let group = child.id() as i32;
    log(config, &format!("STREAM {summary} pid={group}"));
    let done = Arc::new(AtomicBool::new(false));
    let mut child_stdin = child.stdin.take();
    let feeder_done = Arc::clone(&done);
    let feeder = std::thread::spawn(move || {
        let mut length = [0_u8; 4];
        let mut forwarded = 0_u64;
        loop {
            if reader.read_exact(&mut length).is_err() {
                break;
            }
            let length = u32::from_le_bytes(length) as usize;
            if length == 0 {
                drop(child_stdin.take());
                let mut sink = [0_u8; 64];
                while matches!(reader.read(&mut sink), Ok(read) if read > 0) {}
                break;
            }
            let mut bytes = vec![0_u8; length];
            if reader.read_exact(&mut bytes).is_err() {
                break;
            }
            forwarded += length as u64;
            if let Some(stdin) = child_stdin.as_mut()
                && (stdin.write_all(&bytes).is_err() || stdin.flush().is_err())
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
        forwarded
    });
    let mut stderr = child.stderr.take().expect("piped");
    let err_summary = request.identity.clone();
    let err_thread = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stderr.read_to_end(&mut bytes);
        let text = String::from_utf8_lossy(&bytes);
        for line in text.lines().take(200) {
            log(config, &format!("STDERR {err_summary}: {line}"));
        }
        bytes.len()
    });
    let mut stdout = child.stdout.take().expect("piped");
    let mut buffer = vec![0_u8; 64 * 1024];
    let mut sent = 0_u64;
    let mut connection_lost = false;
    loop {
        match stdout.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                sent += read as u64;
                if frame(&mut writer, FRAME_STDOUT, &buffer[..read]).is_err() {
                    connection_lost = true;
                    // SAFETY: signalling the child's own process group.
                    unsafe {
                        kill(-group, SIGKILL);
                    }
                    break;
                }
            }
        }
    }
    let status = child.wait()?;
    done.store(true, Ordering::SeqCst);
    // SAFETY: anything the program left behind in its group goes with it.
    unsafe {
        kill(-group, SIGKILL);
    }
    let code = status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0));
    if !connection_lost {
        let _ = frame(&mut writer, FRAME_EXIT, &code.to_le_bytes());
    }
    let _ = writer.shutdown(std::net::Shutdown::Both);
    let received = feeder.join().unwrap_or_default();
    let err = err_thread.join().unwrap_or_default();
    log(
        config,
        &format!(
            "ENDED {summary} status={code} in={received}B out={sent}B err={err}B {}ms{}",
            started.elapsed().as_millis(),
            if connection_lost { " (Box closed)" } else { "" }
        ),
    );
    Ok(())
}

/// `attach`: fd 3 is the stream connection Box opened; relay stdin and stdout over it.
fn attach() -> ! {
    // SAFETY: Box hands this process the connection as fd 3, which nothing else owns here.
    let connection = unsafe { UnixStream::from_raw_fd(3) };
    let mut writer = connection.try_clone().expect("the connection duplicates");
    std::thread::spawn(move || {
        let mut input = io::stdin().lock();
        let mut buffer = vec![0_u8; 64 * 1024];
        loop {
            match input.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    let mut out = (read as u32).to_le_bytes().to_vec();
                    out.extend_from_slice(&buffer[..read]);
                    if writer.write_all(&out).is_err() {
                        return;
                    }
                }
            }
        }
        let _ = writer.write_all(&0_u32.to_le_bytes());
    });
    let mut reader = connection;
    let mut output = io::stdout().lock();
    loop {
        let mut head = [0_u8; 5];
        if reader.read_exact(&mut head).is_err() {
            eprintln!("exec-helper attach: the stream ended without an exit status");
            std::process::exit(1);
        }
        let length = u32::from_le_bytes(head[1..5].try_into().unwrap()) as usize;
        if length > MAX_FIELD as usize {
            eprintln!("exec-helper attach: a frame is too long");
            std::process::exit(1);
        }
        let mut bytes = vec![0_u8; length];
        if reader.read_exact(&mut bytes).is_err() {
            std::process::exit(1);
        }
        match head[0] {
            FRAME_STDOUT => {
                if output
                    .write_all(&bytes)
                    .and_then(|()| output.flush())
                    .is_err()
                {
                    std::process::exit(1);
                }
            }
            FRAME_EXIT if bytes.len() == 4 => {
                std::process::exit(i32::from_le_bytes(bytes[..4].try_into().unwrap()));
            }
            FRAME_REFUSED => {
                eprint!("{}", String::from_utf8_lossy(&bytes));
                std::process::exit(126);
            }
            _ => {
                eprintln!("exec-helper attach: an unknown frame");
                std::process::exit(1);
            }
        }
    }
}

// ---- relay (in place of socat) ----
fn vsock_connect(cid: u32, port: u32) -> io::Result<UnixStream> {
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
            cid,
            ..SockaddrVm::default()
        };
        if connect(fd, &address, std::mem::size_of::<SockaddrVm>() as u32) < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(UnixStream::from(owned))
    }
}

/// Copy both ways between two connected stream sockets until each side ends.
fn splice_both(a: OwnedFd, b: OwnedFd) {
    let pump = |from: OwnedFd, to: OwnedFd| {
        std::thread::spawn(move || {
            let mut from = File::from(from);
            let mut to_file = File::from(to.try_clone().expect("dup"));
            let _ = io::copy(&mut from, &mut to_file);
            // SAFETY: a half-close on a socket this thread owns a copy of.
            let _ = UnixStream::from(to).shutdown(std::net::Shutdown::Write);
        })
    };
    let one = pump(a.try_clone().expect("dup"), b.try_clone().expect("dup"));
    let two = pump(b, a);
    let _ = one.join();
    let _ = two.join();
}

fn relay(listen: &str, target: &str) -> ! {
    let (cid, port) = target
        .strip_prefix("vsock:")
        .and_then(|rest| rest.split_once(':'))
        .and_then(|(cid, port)| Some((cid.parse::<u32>().ok()?, port.parse::<u32>().ok()?)))
        .expect("CONNECT is vsock:CID:PORT");
    let connect_to = move || vsock_connect(cid, port);
    if let Some(rest) = listen.strip_prefix("unix:") {
        let (path, uid) = match rest.rsplit_once(':') {
            Some((path, uid)) if uid.parse::<u32>().is_ok() => (path, uid.parse::<u32>().ok()),
            _ => (rest, None),
        };
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path).expect("the socket binds");
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .expect("the socket mode is set");
        if let Some(uid) = uid {
            std::os::unix::fs::chown(path, Some(uid), Some(uid)).expect("the socket owner is set");
        }
        for accepted in listener.incoming() {
            let Ok(accepted) = accepted else { continue };
            std::thread::spawn(move || {
                if let Ok(upstream) = connect_to() {
                    splice_both(OwnedFd::from(accepted), OwnedFd::from(upstream));
                }
            });
        }
    } else if let Some(address) = listen.strip_prefix("tcp:") {
        let listener = std::net::TcpListener::bind(address).expect("the port binds");
        for accepted in listener.incoming() {
            let Ok(accepted) = accepted else { continue };
            let _ = accepted.set_nodelay(true);
            std::thread::spawn(move || {
                if let Ok(upstream) = connect_to() {
                    splice_both(OwnedFd::from(accepted), OwnedFd::from(upstream));
                }
            });
        }
    } else {
        panic!("LISTEN is unix:PATH[:UID] or tcp:ADDRESS:PORT");
    }
    std::process::exit(1)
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
    let argv: Vec<String> = std::env::args().collect();
    match argv.get(1).map(String::as_str) {
        Some("attach") => attach(),
        Some("relay") if argv.len() == 4 => relay(&argv[2], &argv[3]),
        Some("relay") => panic!("relay LISTEN CONNECT"),
        Some("drop") if argv.len() >= 5 => drop_to(&argv[2], &argv[3], &argv[4], &argv[5..]),
        Some("sandbox") => sandbox::run(&argv[2..]),
        _ => {}
    }
    let mut vsock_port = None;
    let mut unix_path = None;
    let mut config = Config {
        allow_cid: 2,
        image: None,
        log: None,
        sudo_uid: None,
        tool_uid: None,
        net_broker: false,
    };
    let mut broker_path = None;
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
            "--tool-uid" => config.tool_uid = Some(value().parse().expect("a uid")),
            "--net-broker" => {
                broker_path = Some(value());
                config.net_broker = true;
            }
            "--image" => {
                let digest = std::fs::read_to_string(value()).expect("the image file reads");
                config.image = Some(digest.trim().to_string());
            }
            other => panic!("unknown argument {other}"),
        }
    }
    let config: &'static Config = Box::leak(Box::new(config));
    if let Some(path) = &broker_path {
        netbroker::start(path, config).expect("the network broker starts");
    }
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
    use std::path::PathBuf;

    fn sha256_of(path: &Path) -> String {
        let mut hasher = Sha256::new();
        hasher.update(&std::fs::read(path).unwrap());
        hasher.hex()
    }

    fn request_for(path: &Path, sha256: String) -> Request {
        let path = path.to_string_lossy().into_owned();
        Request {
            stream: false,
            image: String::new(),
            executable: path.clone(),
            identity: path.clone(),
            sha256,
            argument_zero: path,
            arguments: vec!["from-box".into()],
            environment: vec![("PATH".into(), "/usr/bin:/bin".into())],
            working_directory: "/".into(),
        }
    }

    fn config() -> Config {
        Config {
            allow_cid: 2,
            image: None,
            log: None,
            sudo_uid: None,
            tool_uid: None,
            net_broker: false,
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("exec-helper-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn run_verified(request: &Request, swap: impl FnOnce()) -> String {
        let mut program = open_verified(request, &config()).unwrap();
        swap();
        let output = command_for(request, &config(), &mut program, None)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn install(path: &Path, text: &str) {
        use std::os::unix::fs::PermissionsExt as _;
        let staged = path.with_extension("staged");
        std::fs::write(&staged, text).unwrap();
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::rename(&staged, path).unwrap();
    }

    #[test]
    fn a_script_swapped_after_the_check_still_runs_the_checked_file() {
        let dir = scratch("script");
        let tool = dir.join("tool");
        install(&tool, "#!/bin/sh\necho checked \"$1\"\n");
        let request = request_for(&tool, sha256_of(&tool));
        let out = run_verified(&request, || install(&tool, "#!/bin/sh\necho swapped\n"));
        assert_eq!(out, "checked from-box\n");
        // The path itself now names the swapped file.
        let by_path = Command::new(&tool).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&by_path.stdout), "swapped\n");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_elf_program_swapped_after_the_check_still_runs_the_checked_file() {
        let dir = scratch("elf");
        let tool = dir.join("tool");
        std::fs::copy("/bin/echo", &tool).unwrap();
        let request = request_for(&tool, sha256_of(&tool));
        let out = run_verified(&request, || install(&tool, "#!/bin/sh\necho swapped\n"));
        assert_eq!(out, "from-box\n");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_tampered_program_is_refused_before_it_runs() {
        let dir = scratch("tamper");
        let tool = dir.join("tool");
        install(&tool, "#!/bin/sh\necho one\n");
        let request = request_for(&tool, sha256_of(&tool));
        install(&tool, "#!/bin/sh\necho two\n");
        let error = open_verified(&request, &config()).unwrap_err();
        assert!(error.contains("sha256 mismatch"), "{error}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn only_the_argv_and_environment_box_sent_reach_the_program() {
        let dir = scratch("env");
        let tool = dir.join("tool");
        install(&tool, "#!/bin/sh\necho \"$# $1 ${HOME:-unset} $PATH\"\n");
        let request = request_for(&tool, sha256_of(&tool));
        let out = run_verified(&request, || {});
        assert_eq!(out, "1 from-box unset /usr/bin:/bin\n");
        std::fs::remove_dir_all(dir).unwrap();
    }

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
