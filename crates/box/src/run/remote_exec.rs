//! PROTOTYPE: run a tool the Shell already admitted in the agent VM, through its exec helper.
//!
//! | Piece | Role |
//! |---|---|
//! | [`configured`] | Reads `STRANDS_BOX_REMOTE_EXEC` (`vsock:<cid>:<port>` or `unix:<path>`) once |
//! | [`Remote::run`] | Sends one translated spawn, streams its stdin, and returns the captured outcome |
//! | `program_digest` | The sha256 of the program file this VM bound, which the helper must match |
//!
//! The `shell:spawn` decision, tool selection and environment composition all stay here; the
//! helper only executes. Request: `BXE1`, then length-prefixed strings for the executable, the
//! program identity, its sha256, `argv[0]`, the arguments, the environment and the working
//! directory. Then stdin frames (`u32` length and bytes; length 0 ends stdin). Reply: `BXR1`,
//! `u32` kind (0 ran, 1 refused), `i32` status, then stdout and stderr as `u64` length and bytes.

// PROTOTYPE: the remote spawner reports to stderr instead of through telemetry.
#![allow(clippy::print_stderr)]

use std::collections::{BTreeMap, HashMap};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use sha2::{Digest, Sha256};

use crate::run::contain::boundary::Boundary;

/// The largest stdout or stderr accepted back from the helper.
const MAX_STREAM: u64 = 1 << 30;
/// How much stdin one frame carries.
const STDIN_FRAME: usize = 64 * 1024;

/// Where the exec helper listens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Remote {
    /// An `AF_VSOCK` address, as this VM's VMM maps it.
    Vsock { cid: u32, port: u32 },
    /// A Unix socket, for tests and a same-host helper.
    Unix(PathBuf),
}

/// The remote this run uses, from `STRANDS_BOX_REMOTE_EXEC`, or `None` to run tools here.
pub(crate) fn configured() -> io::Result<Option<Remote>> {
    static CONFIGURED: OnceLock<Result<Option<Remote>, String>> = OnceLock::new();
    CONFIGURED
        .get_or_init(|| match std::env::var("STRANDS_BOX_REMOTE_EXEC") {
            Ok(value) => {
                let parsed = parse(&value);
                if let Ok(remote) = &parsed {
                    eprintln!("strands-box: [remote-exec] tools run through {remote:?}");
                }
                parsed.map(Some)
            }
            Err(_) => Ok(None),
        })
        .clone()
        .map_err(io::Error::other)
}

fn parse(value: &str) -> Result<Remote, String> {
    let invalid = || {
        format!("STRANDS_BOX_REMOTE_EXEC must be vsock:<cid>:<port> or unix:<path>, not {value:?}")
    };
    match value.split_once(':') {
        Some(("vsock", rest)) => {
            let (cid, port) = rest.split_once(':').ok_or_else(invalid)?;
            Ok(Remote::Vsock {
                cid: cid.parse().map_err(|_| invalid())?,
                port: port.parse().map_err(|_| invalid())?,
            })
        }
        Some(("unix", path)) if path.starts_with('/') => Ok(Remote::Unix(PathBuf::from(path))),
        _ => Err(invalid()),
    }
}

/// What one remote spawn sends, taken from the boundary the local launch would have used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Request {
    pub(crate) executable: String,
    pub(crate) identity: String,
    pub(crate) sha256: String,
    pub(crate) argument_zero: String,
    pub(crate) arguments: Vec<String>,
    pub(crate) environment: BTreeMap<String, String>,
    pub(crate) working_directory: String,
}

impl Request {
    /// The request for `boundary`: its executable, identity, argv, composed environment and cwd.
    fn of(boundary: &Boundary) -> io::Result<Self> {
        let text = |path: &Path| {
            path.to_str().map(str::to_string).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "a remote spawn path is not UTF-8",
                )
            })
        };
        let environment: BTreeMap<String, String> =
            serde_json::from_str(boundary.target_environment()).map_err(io::Error::other)?;
        Ok(Self {
            executable: text(boundary.executable())?,
            identity: text(boundary.program_identity())?,
            sha256: program_digest(boundary.program_identity())?,
            argument_zero: text(boundary.argument_zero().unwrap_or(boundary.executable()))?,
            arguments: boundary.arguments().to_vec(),
            environment,
            working_directory: text(boundary.working_directory())?,
        })
    }

    /// The request header, before any stdin frame.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = b"BXE1".to_vec();
        let mut put = |value: &str| {
            out.extend_from_slice(&(value.len() as u32).to_le_bytes());
            out.extend_from_slice(value.as_bytes());
        };
        put(&self.executable);
        put(&self.identity);
        put(&self.sha256);
        put(&self.argument_zero);
        put(&self.arguments.len().to_string());
        for argument in &self.arguments {
            put(argument);
        }
        put(&self.environment.len().to_string());
        for (name, value) in &self.environment {
            put(name);
            put(value);
        }
        put(&self.working_directory);
        out
    }
}

/// The helper's answer.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Reply {
    pub(crate) refused: bool,
    pub(crate) status: i32,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
}

pub(crate) fn read_reply(stream: &mut impl Read) -> io::Result<Reply> {
    let mut magic = [0_u8; 4];
    stream.read_exact(&mut magic)?;
    if &magic != b"BXR1" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the exec helper sent an unknown reply",
        ));
    }
    let mut word = [0_u8; 4];
    stream.read_exact(&mut word)?;
    let kind = u32::from_le_bytes(word);
    stream.read_exact(&mut word)?;
    let status = i32::from_le_bytes(word);
    let mut stream_bytes = || -> io::Result<Vec<u8>> {
        let mut length = [0_u8; 8];
        stream.read_exact(&mut length)?;
        let length = u64::from_le_bytes(length);
        if length > MAX_STREAM {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the exec helper sent more output than the box accepts",
            ));
        }
        let mut bytes = Vec::new();
        stream.take(length).read_to_end(&mut bytes)?;
        if bytes.len() as u64 != length {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(bytes)
    };
    let stdout = stream_bytes()?;
    let stderr = stream_bytes()?;
    Ok(Reply {
        refused: kind != 0,
        status,
        stdout,
        stderr,
    })
}

/// The sha256 of the file at `identity`, cached by its inode, size and times.
fn program_digest(identity: &Path) -> io::Result<String> {
    type Key = (u64, u64, u64, i64, i64, i64, i64);
    static CACHE: OnceLock<Mutex<HashMap<Key, String>>> = OnceLock::new();
    let mut file = std::fs::File::open(identity)?;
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
    if let Some(digest) = cache.lock().ok().and_then(|cache| cache.get(&key).cloned()) {
        return Ok(digest);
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
    let digest: String = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if let Ok(mut cache) = cache.lock() {
        cache.insert(key, digest.clone());
    }
    Ok(digest)
}

/// Shuts the connection down when the spawn future is dropped, so a cancelled or timed-out
/// command ends the remote program too.
struct ShutdownOnDrop(Arc<OwnedFd>);

impl Drop for ShutdownOnDrop {
    fn drop(&mut self) {
        // SAFETY: `shutdown` on a descriptor this guard keeps open.
        unsafe {
            libc::shutdown(self.0.as_raw_fd(), libc::SHUT_RDWR);
        }
    }
}

impl Remote {
    fn connect(&self) -> io::Result<OwnedFd> {
        match self {
            Self::Unix(path) => Ok(OwnedFd::from(UnixStream::connect(path)?)),
            Self::Vsock { cid, port } => {
                // SAFETY: plain socket syscalls on a freshly created descriptor.
                unsafe {
                    let fd =
                        libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
                    if fd < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    let owned = OwnedFd::from_raw_fd(fd);
                    let mut address: libc::sockaddr_vm = std::mem::zeroed();
                    address.svm_family = libc::AF_VSOCK as libc::sa_family_t;
                    address.svm_port = *port;
                    address.svm_cid = *cid;
                    if libc::connect(
                        fd,
                        std::ptr::addr_of!(address).cast(),
                        std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
                    ) < 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(owned)
                }
            }
        }
    }

    /// Run the admitted spawn `boundary` describes in the agent VM and return what it printed.
    pub(crate) async fn run(
        &self,
        boundary: &Boundary,
        stdin: Option<OwnedFd>,
    ) -> io::Result<crate::run::contain::supervise::CapturedLeaf> {
        let request = Request::of(boundary)?;
        let started = std::time::Instant::now();
        let connection = Arc::new(self.connect()?);
        let _shutdown = ShutdownOnDrop(Arc::clone(&connection));
        let header = request.encode();
        let trace = std::env::var_os("REMOTE_EXEC_TRACE").is_some();
        let program = request.identity.clone();
        let reply = tokio::task::spawn_blocking(move || -> io::Result<Reply> {
            // A `UnixStream` reads and writes any connected stream socket, vsock included.
            let duplicate = connection.try_clone()?;
            let mut stream = UnixStream::from(duplicate);
            stream.write_all(&header)?;
            let mut writer = stream.try_clone()?;
            // stdin streams while the program runs, so a program that never reads it still ends.
            std::thread::Builder::new()
                .name("remote-exec-stdin".into())
                .spawn(move || {
                    if let Some(stdin) = stdin {
                        let mut input = std::fs::File::from(stdin);
                        let mut buffer = vec![0_u8; STDIN_FRAME];
                        loop {
                            match input.read(&mut buffer) {
                                Ok(0) | Err(_) => break,
                                Ok(read) => {
                                    let mut frame = (read as u32).to_le_bytes().to_vec();
                                    frame.extend_from_slice(&buffer[..read]);
                                    if writer.write_all(&frame).is_err() {
                                        return;
                                    }
                                }
                            }
                        }
                    }
                    let _ = writer.write_all(&0_u32.to_le_bytes());
                })?;
            read_reply(&mut stream)
        })
        .await
        .map_err(io::Error::other)??;
        if trace {
            eprintln!(
                "strands-box: [remote-exec] {program} {:?} -> {}{} in {} us",
                request.arguments,
                if reply.refused { "refused " } else { "" },
                reply.status,
                started.elapsed().as_micros()
            );
        }
        if reply.refused {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                String::from_utf8_lossy(&reply.stderr)
                    .trim_end()
                    .to_string(),
            ));
        }
        Ok(crate::run::contain::supervise::CapturedLeaf {
            status: reply.status,
            stdout: reply.stdout,
            stderr: reply.stderr,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_switch_names_a_vsock_address_or_an_absolute_socket() {
        assert_eq!(
            parse("vsock:2:1029"),
            Ok(Remote::Vsock { cid: 2, port: 1029 })
        );
        assert_eq!(
            parse("unix:/run/exec.sock"),
            Ok(Remote::Unix(PathBuf::from("/run/exec.sock")))
        );
        for bad in ["vsock:2", "vsock:x:1", "unix:relative", "tcp:1"] {
            assert!(parse(bad).is_err(), "{bad} parsed");
        }
    }

    #[test]
    fn a_reply_round_trips_and_an_oversized_stream_is_refused() {
        let mut frame = b"BXR1".to_vec();
        frame.extend_from_slice(&0_u32.to_le_bytes());
        frame.extend_from_slice(&7_i32.to_le_bytes());
        frame.extend_from_slice(&3_u64.to_le_bytes());
        frame.extend_from_slice(b"out");
        frame.extend_from_slice(&0_u64.to_le_bytes());
        let reply = read_reply(&mut frame.as_slice()).expect("the reply parses");
        assert_eq!(
            reply,
            Reply {
                refused: false,
                status: 7,
                stdout: b"out".to_vec(),
                stderr: Vec::new(),
            }
        );
        let mut huge = b"BXR1".to_vec();
        huge.extend_from_slice(&0_u32.to_le_bytes());
        huge.extend_from_slice(&0_i32.to_le_bytes());
        huge.extend_from_slice(&(MAX_STREAM + 1).to_le_bytes());
        assert!(read_reply(&mut huge.as_slice()).is_err());
    }

    #[test]
    fn the_digest_is_the_files_sha256() {
        let directory = tempfile::tempdir().expect("a temporary directory");
        let path = directory.path().join("program");
        std::fs::write(&path, b"abc").expect("the file is written");
        assert_eq!(
            program_digest(&path).expect("the digest"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
