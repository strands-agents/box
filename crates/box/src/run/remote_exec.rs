//! PROTOTYPE: run a tool the Shell already admitted in the agent VM, through its exec helper.
//!
//! | Piece | Role |
//! |---|---|
//! | [`configured`] | Reads `STRANDS_BOX_REMOTE_EXEC` (`vsock:<cid>:<port>` or `unix:<path>`) once |
//! | [`Remote::run`] | Sends one translated spawn, streams its stdin, and returns the captured outcome |
//! | [`Remote::run_image`] | The same for a tool that runs from the agent image ([`RemoteLaunch`]) |
//! | [`Remote::stream`] | Starts a long-lived program (a stdio MCP server) and returns a local child whose stdin and stdout are the program's |
//! | `program_digest` | The sha256 of the program file this VM bound, which the helper must match |
//!
//! The `shell:spawn` decision, tool selection and environment composition all stay here; the
//! helper only executes. Request: `BXE2` (run and capture) or `BXS2` (stream), then
//! length-prefixed strings for the image digest (empty without an agent image), the executable,
//! the program identity, its sha256, `argv[0]`, the arguments, the environment and the working
//! directory. Then stdin frames (`u32` length and bytes; length 0 ends stdin). `BXE2` reply:
//! `BXR1`, `u32` kind (0 ran, 1 refused), `i32` status, then stdout and stderr as `u64` length and
//! bytes. `BXS2` reply: frames of a `u8` kind and a `u32` length: 1 stdout bytes, 3 the exit
//! status (`i32`), 4 a refusal message. The stream's stderr stays in the helper's log.
//!
//! A stream runs behind a local `exec-helper attach` child, which owns the connection as fd 3 and
//! turns it back into plain stdin and stdout. The broker reads that child's stdout and decides
//! every frame exactly as it does for a local server; killing the child's process group closes the
//! connection, and the helper then kills the remote program's group.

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

use crate::run::contain::boundary::{Boundary, RemoteLaunch};

/// The helper binary in this VM that `attach`es a stream, unless `STRANDS_BOX_REMOTE_ATTACH` names
/// another.
const ATTACH_DEFAULT: &str = "/usr/local/libexec/box-exec-helper";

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
    /// The agent image's digest, or empty for a program this VM bound.
    pub(crate) image: String,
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
            image: String::new(),
            executable: text(boundary.executable())?,
            identity: text(boundary.program_identity())?,
            sha256: program_digest(boundary.program_identity())?,
            argument_zero: text(boundary.argument_zero().unwrap_or(boundary.executable()))?,
            arguments: boundary.arguments().to_vec(),
            environment,
            working_directory: text(boundary.working_directory())?,
        })
    }

    /// The request for a program that runs from the agent image, identified by the manifest.
    pub(crate) fn of_image(launch: &RemoteLaunch) -> io::Result<Self> {
        let text = |path: &Path| {
            path.to_str().map(str::to_string).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "a remote spawn path is not UTF-8",
                )
            })
        };
        Ok(Self {
            image: launch.image.clone(),
            executable: text(&launch.executable)?,
            identity: text(&launch.program_identity)?,
            sha256: launch.sha256.clone(),
            argument_zero: text(&launch.argument_zero)?,
            arguments: launch.arguments.clone(),
            environment: launch.environment.clone(),
            working_directory: text(&launch.working_directory)?,
        })
    }

    /// The request header, before any stdin frame: `BXE2` to run and capture, `BXS2` to stream.
    pub(crate) fn encode(&self, magic: &[u8; 4]) -> Vec<u8> {
        let mut out = magic.to_vec();
        let mut put = |value: &str| {
            out.extend_from_slice(&(value.len() as u32).to_le_bytes());
            out.extend_from_slice(value.as_bytes());
        };
        put(&self.image);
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
        self.run_request(Request::of(boundary)?, stdin).await
    }

    /// Run the admitted tool `launch` describes from the agent image and return what it printed.
    pub(crate) async fn run_image(
        &self,
        launch: &RemoteLaunch,
        stdin: Option<OwnedFd>,
    ) -> io::Result<crate::run::contain::supervise::CapturedLeaf> {
        self.run_request(Request::of_image(launch)?, stdin).await
    }

    /// Start the admitted long-lived program `launch` describes from the agent image, behind a
    /// local attach child whose stdin and stdout are the program's.
    pub(crate) fn stream(&self, launch: &RemoteLaunch) -> io::Result<tokio::process::Child> {
        let request = Request::of_image(launch)?;
        let connection = self.connect()?;
        {
            let mut stream = UnixStream::from(connection.try_clone()?);
            stream.write_all(&request.encode(b"BXS2"))?;
        }
        let attach = std::env::var_os("STRANDS_BOX_REMOTE_ATTACH")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(ATTACH_DEFAULT));
        let mut command = tokio::process::Command::new(&attach);
        command
            .arg("attach")
            .env_clear()
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .kill_on_drop(true)
            .process_group(0);
        let socket = connection.as_raw_fd();
        // SAFETY: only async-signal-safe `dup2` runs between fork and exec.
        unsafe {
            command.pre_exec(move || {
                let moved = if socket == 3 {
                    libc::fcntl(3, libc::F_SETFD, 0)
                } else {
                    libc::dup2(socket, 3)
                };
                if moved < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn().map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("start the remote attach {}: {error}", attach.display()),
            )
        })?;
        if std::env::var_os("REMOTE_EXEC_TRACE").is_some() {
            eprintln!(
                "strands-box: [remote-exec] stream {} {:?} in image {} through attach pid {:?}",
                request.identity,
                request.arguments,
                request.image,
                child.id()
            );
        }
        // The child holds its own copy; this one closes here.
        drop(connection);
        Ok(child)
    }

    async fn run_request(
        &self,
        request: Request,
        stdin: Option<OwnedFd>,
    ) -> io::Result<crate::run::contain::supervise::CapturedLeaf> {
        let started = std::time::Instant::now();
        let connection = Arc::new(self.connect()?);
        let _shutdown = ShutdownOnDrop(Arc::clone(&connection));
        let header = request.encode(b"BXE2");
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
