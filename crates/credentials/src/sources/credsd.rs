//! The `credsd` source: `credential/get` over a Unix domain socket, naming no credential type,
//! plus the two read methods the startup preflight needs.
//!
//! `credsd` speaks line-delimited JSON-RPC 2.0. [`CredsdClient::get`] sends one `credential/get`
//! request carrying only the `credential` field and returns the tagged [`CredentialResult`];
//! [`CredsdClient::health`] and [`CredsdClient::list`] send `system/health` and `credential/list`
//! over the same request path. The client calls no bootstrap and no login method, and it reads no
//! material field: the AWS delivery adapter in [`super::aws`] and [`credsd_access_token`] are the two
//! components that do.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::Deserialize;
use zeroize::{Zeroize, Zeroizing};

use crate::{CredentialError, Result, Secret};

/// The per-request credential fetch.
const GET_METHOD: &str = "credential/get";

/// The liveness and protocol-version probe the preflight sends first.
const HEALTH_METHOD: &str = "system/health";

/// The credential-name listing the preflight sends once.
const LIST_METHOD: &str = "credential/list";

/// The fixed JSON-RPC request id; a result whose id differs is refused.
const REQUEST_ID: u64 = 1;

/// The response-line ceiling, matching the credsd transport's 1 MiB line cap.
const MAX_RESPONSE_BYTES: u64 = 1024 * 1024;

/// The read granularity for one socket read.
const READ_CHUNK_BYTES: usize = 8192;

/// The per-read socket timeout, bounding one `read` syscall.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);

/// The bound on connecting to the socket, so a stuck daemon cannot hold the caller forever.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// The overall wall-clock bound on reading the one response, so a slow-drip peer cannot hold the
/// request hot path across many under-timeout reads.
const RESPONSE_DEADLINE: Duration = Duration::from_secs(10);

/// The longest one read can take: the connect bound, the overall deadline, and one blocked read.
pub(crate) const LONGEST_READ: Duration = CONNECT_TIMEOUT
    .saturating_add(RESPONSE_DEADLINE)
    .saturating_add(RESPONSE_TIMEOUT);

/// The URI scheme a `credsd://<credential>` reference carries.
pub(crate) const CREDSD_SCHEME: &str = "credsd";

/// The material tag an AWS credential carries.
pub(crate) const SESSION_CREDENTIALS_TYPE: &str = "session_credentials";

/// The material tag a bearer token for a non-AWS API carries.
pub(crate) const ACCESS_TOKEN_TYPE: &str = "access_token";

/// The one `token_type` the box can attach, compared without case (RFC 6749 section 5.1).
const BEARER_TOKEN_TYPE: &str = "Bearer";

/// The per-user tail beneath `HOME` for the macOS user-scoped install's socket (signed `.pkg` or
/// `credsd install --user`).
#[cfg(target_os = "macos")]
const MACOS_USER_SOCKET_TAIL: &str = "Library/Application Support/credsd/credsd.sock";
/// The macOS system install's socket (`sudo credsd install`, a LaunchDaemon), shared across users.
#[cfg(target_os = "macos")]
const MACOS_SYSTEM_SOCKET: &str = "/var/run/credsd/credsd.sock";
/// The tail beneath `HOME` for the Linux user data directory when `XDG_DATA_HOME` names none.
#[cfg(not(target_os = "macos"))]
const LINUX_HOME_DATA_TAIL: &str = ".local/share";
/// The tail beneath the Linux user data directory for the per-user socket of `credsd serve`.
#[cfg(not(target_os = "macos"))]
const LINUX_USER_SOCKET_TAIL: &str = "credsd/credsd.sock";
/// The Linux system install's socket, shared across users.
#[cfg(not(target_os = "macos"))]
const LINUX_SYSTEM_SOCKET: &str = "/run/credsd/credsd.sock";

/// The environment variable naming the socket, read once at open.
const SOCKET_VARIABLE: &str = "CREDSD_SOCKET";

/// The macOS platform default, mirroring the daemon's own client dial order: the per-user socket
/// when a socket exists beneath `HOME`, else the shared system socket. Probes the user socket, then
/// defers the choice to the pure [`default_socket_from_home`].
#[cfg(target_os = "macos")]
fn default_socket() -> Result<PathBuf> {
    let home = std::env::var_os("HOME");
    let home = home.as_deref().filter(|value| !value.is_empty());
    let user_present = home
        .map(|home| PathBuf::from(home).join(MACOS_USER_SOCKET_TAIL))
        .as_deref()
        .map(path_is_socket)
        .unwrap_or(false);
    Ok(default_socket_from_home(home, user_present))
}

/// The macOS default socket for a given `home` and user-socket presence: the per-user socket beneath
/// `home` when `user_present`, else the shared system socket. An absent or empty `home` falls back
/// to the system socket, which does not depend on `HOME`. Pure, so every row pins without host state.
#[cfg(target_os = "macos")]
fn default_socket_from_home(home: Option<&std::ffi::OsStr>, user_present: bool) -> PathBuf {
    match home.filter(|value| !value.is_empty()) {
        Some(home) if user_present => PathBuf::from(home).join(MACOS_USER_SOCKET_TAIL),
        _ => PathBuf::from(MACOS_SYSTEM_SOCKET),
    }
}

/// Whether `path` names an existing Unix domain socket, following symlinks.
fn path_is_socket(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::metadata(path)
        .map(|meta| meta.file_type().is_socket())
        .unwrap_or(false)
}

/// The Linux platform default, mirroring the daemon's own client dial order: the per-user socket
/// when a socket exists there, else the system socket.
#[cfg(not(target_os = "macos"))]
fn default_socket() -> Result<PathBuf> {
    Ok(linux_user_socket(|name| std::env::var_os(name))
        .filter(|socket| path_is_socket(socket))
        .unwrap_or_else(|| PathBuf::from(LINUX_SYSTEM_SOCKET)))
}

/// The Linux per-user socket path beneath `XDG_DATA_HOME`, else beneath `HOME`, as `variable`
/// reports them, treating an empty or relative value as unset.
#[cfg(not(target_os = "macos"))]
fn linux_user_socket(variable: impl Fn(&str) -> Option<std::ffi::OsString>) -> Option<PathBuf> {
    let directory = |name| {
        variable(name)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    directory("XDG_DATA_HOME")
        .or_else(|| directory("HOME").map(|home| home.join(LINUX_HOME_DATA_TAIL)))
        .map(|data| data.join(LINUX_USER_SOCKET_TAIL))
}

/// Resolve the effective credsd socket path — the caller's path, else `CREDSD_SOCKET`, else the
/// platform default — refusing a relative result with a configuration error.
pub(crate) fn resolve_credsd_socket(configured: Option<&Path>) -> Result<PathBuf> {
    let path = match configured {
        Some(path) => path.to_path_buf(),
        None => match std::env::var_os(SOCKET_VARIABLE).filter(|value| !value.is_empty()) {
            Some(value) => PathBuf::from(value),
            None => default_socket()?,
        },
    };
    if path.is_relative() {
        return Err(CredentialError::Credential(format!(
            "the credsd socket path {path} is relative; a socket the box connects to must be an \
             absolute path — set {SOCKET_VARIABLE} to an absolute path or supply one to the vault",
            path = path.display()
        )));
    }
    Ok(path)
}

/// A type-agnostic `credsd` client: one request per call.
pub(crate) struct CredsdClient {
    socket: PathBuf,
}

impl CredsdClient {
    /// A client connecting to `socket`, which must be the absolute path [`resolve_credsd_socket`] returned.
    pub(crate) fn new(socket: PathBuf) -> Self {
        Self { socket }
    }

    /// Fetch `credential` with one `credential/get`, returning the tagged result.
    ///
    /// Sends only the `credential` field. Every error names the credential and never the material.
    pub(crate) fn get(&self, credential: &str) -> Result<CredentialResult> {
        self.get_classified(credential).map_err(|(_, error)| error)
    }

    /// [`get`](Self::get), with the [`GetFailure`] class of a failure beside its error.
    fn get_classified(
        &self,
        credential: &str,
    ) -> std::result::Result<CredentialResult, (GetFailure, CredentialError)> {
        let subject = Subject::Credential(credential);
        let context = subject.to_string();
        let request = build_credential_request(GET_METHOD, credential);
        let other = |error| (GetFailure::Other, error);
        let stream = self.send(&request, &context).map_err(other)?;
        let line = read_response(&stream, &context).map_err(other)?;
        parse_classified(&line, subject)
    }

    /// Send `system/health` and return the daemon's protocol version.
    ///
    /// An unreachable socket or a daemon that answers no result is a keystore-access failure.
    pub(crate) fn health(&self) -> Result<u32> {
        let request = build_request(HEALTH_METHOD, serde_json::json!({}));
        let stream = self.send(&request, HEALTH_METHOD)?;
        let line = read_response(&stream, HEALTH_METHOD)?;
        parse_health(&line)
    }

    /// The name of each credential this caller holds, with one unfiltered `credential/list`.
    pub(crate) fn list(&self) -> Result<Vec<(String, String)>> {
        let request = build_request(LIST_METHOD, serde_json::json!({}));
        let stream = self.send(&request, LIST_METHOD)?;
        let line = read_response(&stream, LIST_METHOD)?;
        let result: ListResult = parse_response(&line, Subject::List)?;
        Ok(result
            .credentials
            .into_iter()
            .map(|entry| (entry.credential, entry.kind))
            .collect())
    }

    /// Connect, set the read and write timeouts, and write one request line, returning the open
    /// stream for the caller to read the response from. `context` names the operation in every error.
    fn send(&self, request: &str, context: &str) -> Result<UnixStream> {
        let stream = connect(&self.socket, CONNECT_TIMEOUT, context)?;
        stream
            .set_read_timeout(Some(RESPONSE_TIMEOUT))
            .and_then(|()| stream.set_write_timeout(Some(RESPONSE_TIMEOUT)))
            .map_err(|source| {
                CredentialError::KeystoreAccess(format!(
                    "cannot set a timeout on the credsd connection for {context}: {source}"
                ))
            })?;

        let mut writer = &stream;
        writer
            .write_all(request.as_bytes())
            .and_then(|()| writer.flush())
            .map_err(|source| {
                CredentialError::KeystoreAccess(format!(
                    "cannot send the credsd request for {context}: {source}"
                ))
            })?;
        Ok(stream)
    }
}

/// Connect to `socket` within `timeout`, naming `context` in every error.
fn connect(socket: &Path, timeout: Duration, context: &str) -> Result<UnixStream> {
    // `SockAddr::unix` copies an interior NUL into `sun_path`, where the kernel stops at it and
    // dials a shorter path than the one named; refuse it, as std's `UnixStream::connect` does.
    if std::os::unix::ffi::OsStrExt::as_bytes(socket.as_os_str()).contains(&0) {
        let source = std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "a socket path must not contain a NUL byte",
        );
        return Err(unreachable(socket, context, &source));
    }
    let address =
        socket2::SockAddr::unix(socket).map_err(|source| unreachable(socket, context, &source))?;
    // std has no connect timeout for a Unix socket, but a Linux connect waits while the accept
    // queue is full and honours `SO_SNDTIMEO`, failing with `EAGAIN` at the bound; macOS refuses
    // such a connect at once.
    connect_retrying(Instant::now() + timeout, |remaining| {
        // A fresh socket per attempt: POSIX lets an interrupted connect finish asynchronously, so
        // retrying on the same socket could report `EALREADY`. `Socket::new` sets close-on-exec.
        let attempt = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
        attempt.set_write_timeout(Some(remaining))?;
        attempt.connect(&address)?;
        Ok(UnixStream::from(attempt))
    })
    .map_err(|source| match source.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
            CredentialError::KeystoreAccess(format!(
                "the credsd socket {socket} did not accept a connection within {timeout:?} for \
                 {context}; the daemon may be stuck",
                socket = socket.display()
            ))
        }
        _ => unreachable(socket, context, &source),
    })
}

/// The refusal for a socket the client cannot connect to.
fn unreachable(socket: &Path, context: &str, source: &std::io::Error) -> CredentialError {
    CredentialError::KeystoreAccess(format!(
        "cannot reach the credsd socket {socket} for {context}: {source}",
        socket = socket.display()
    ))
}

/// Run `attempt` with the time left before `deadline`, again after each signal interruption.
fn connect_retrying(
    deadline: Instant,
    mut attempt: impl FnMut(Duration) -> std::io::Result<UnixStream>,
) -> std::io::Result<UnixStream> {
    loop {
        let Some(remaining) = attempt_budget(deadline, Instant::now()) else {
            return Err(std::io::ErrorKind::TimedOut.into());
        };
        match attempt(remaining) {
            Err(source) if source.kind() == std::io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

/// The time one connect attempt may take at `now`, or `None` once too little is left to bound it.
fn attempt_budget(deadline: Instant, now: Instant) -> Option<Duration> {
    // `SO_SNDTIMEO` truncates to whole microseconds and reads zero as no bound, so a smaller
    // remainder would connect unbounded.
    Some(deadline.saturating_duration_since(now)).filter(|remaining| *remaining >= MIN_ATTEMPT)
}

/// The shortest time left that still bounds a connect attempt.
const MIN_ATTEMPT: Duration = Duration::from_millis(1);

/// What one request addresses, which each of its error messages names.
#[derive(Clone, Copy)]
enum Subject<'a> {
    /// A `credential/get` for one credential.
    Credential(&'a str),
    /// The unfiltered `credential/list`.
    List,
}

impl std::fmt::Display for Subject<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Subject::Credential(name) => write!(f, "credential {name:?}"),
            Subject::List => f.write_str(LIST_METHOD),
        }
    }
}

/// Build one request line for `method` that addresses `credential`.
fn build_credential_request(method: &str, credential: &str) -> String {
    build_request(method, serde_json::json!({ "credential": credential }))
}

/// Build one request line for `method` carrying `params`.
fn build_request(method: &str, params: serde_json::Value) -> String {
    let request = serde_json::json!({
        "jsonrpc": "2.0",
        "id": REQUEST_ID,
        "method": method,
        "params": params,
    });
    // One compact JSON object per newline-terminated line (credsd transport).
    format!("{request}\n")
}

/// Read one response line, bounded in bytes and in wall-clock time, and wiped on drop.
///
/// The per-read socket timeout does not bound the whole operation, because each read that receives a
/// byte resets it; `RESPONSE_DEADLINE` is the overall bound a slow-drip peer cannot reset. `take`
/// caps the total at `MAX_RESPONSE_BYTES`; the read stops at the first newline, and an EOF before a
/// newline is a dropped line rather than a complete response, so it is refused.
fn read_response(stream: &UnixStream, context: &str) -> Result<Zeroizing<Vec<u8>>> {
    read_line(stream, context)
}

/// [`read_response`] over any reader, so a test can drive an interrupted read.
fn read_line(source: impl Read, context: &str) -> Result<Zeroizing<Vec<u8>>> {
    let deadline = Instant::now() + RESPONSE_DEADLINE;
    let mut reader = source.take(MAX_RESPONSE_BYTES);
    // Reserve the whole cap up front so the buffer never reallocates, whatever the response size:
    // a grown `Vec` frees its old allocation — holding credential bytes — without wiping it.
    // The 1 MiB reservation is lazily paged, so only the bytes actually read become resident.
    let mut buffer = Zeroizing::new(Vec::with_capacity(MAX_RESPONSE_BYTES as usize));
    // The read chunk holds response bytes, so it is wiped on drop like the buffer.
    let mut chunk = Zeroizing::new([0u8; READ_CHUNK_BYTES]);
    loop {
        if Instant::now() >= deadline {
            return Err(CredentialError::KeystoreAccess(format!(
                "the credsd daemon did not answer within {seconds}s for {context}",
                seconds = RESPONSE_DEADLINE.as_secs()
            )));
        }
        let read = match reader.read(&mut chunk[..]) {
            // A signal interrupted the read before any byte arrived; the deadline still bounds it.
            Err(source) if source.kind() == std::io::ErrorKind::Interrupted => continue,
            read => read.map_err(|source| {
                CredentialError::KeystoreAccess(format!(
                    "the credsd daemon did not answer for {context}: {source}"
                ))
            })?,
        };
        if read == 0 {
            // `take` returns 0 once the byte cap is exhausted, the same signal as EOF. A buffer at
            // the cap with no newline is a truncated line: refuse it rather than parse a partial
            // response, so an over-cap answer fails closed rather than through the JSON parser.
            if buffer.len() as u64 >= MAX_RESPONSE_BYTES {
                return Err(CredentialError::KeystoreAccess(format!(
                    "the credsd response for {context} exceeded the \
                     {MAX_RESPONSE_BYTES}-byte limit with no complete line"
                )));
            }
            // EOF. credsd terminates every response line with a newline (protocol v1), so a
            // complete response breaks the loop at that newline. Reaching EOF with bytes still
            // buffered is a line the connection dropped before completing: refuse it rather than
            // parse a partial response.
            if !buffer.is_empty() {
                return Err(CredentialError::KeystoreAccess(format!(
                    "the credsd daemon closed the connection mid-response for {context}"
                )));
            }
            break; // EOF with nothing buffered.
        }
        buffer.extend_from_slice(&chunk[..read]);
        if chunk[..read].contains(&b'\n') {
            break; // One line per response; stop rather than wait for the peer to close.
        }
    }
    if buffer.is_empty() {
        return Err(CredentialError::KeystoreAccess(format!(
            "the credsd daemon closed the connection with no response for {context}"
        )));
    }
    Ok(buffer)
}

/// The response bytes up to the first newline. The transport frames one JSON object per line, so
/// anything after it (a second framed line or padding) is ignored rather than fed to the parser as
/// trailing input.
fn first_line(buffer: &[u8]) -> &[u8] {
    buffer.split(|&byte| byte == b'\n').next().unwrap_or(buffer)
}

/// Parse one response line into a tagged result `R`, mapping every outcome to the crate error
/// classes. The message never carries the response bytes, which may hold credential material.
fn parse_response<R: serde::de::DeserializeOwned>(
    buffer: &[u8],
    subject: Subject<'_>,
) -> Result<R> {
    parse_classified(buffer, subject).map_err(|(_, error)| error)
}

/// [`parse_response`], with the [`GetFailure`] class of a failure beside its error.
fn parse_classified<R: serde::de::DeserializeOwned>(
    buffer: &[u8],
    subject: Subject<'_>,
) -> std::result::Result<R, (GetFailure, CredentialError)> {
    let refused = |message: String| (GetFailure::Other, CredentialError::Credential(message));
    let response: RpcResponse<R> =
        serde_json::from_slice(first_line(buffer)).map_err(|_source| {
            refused(format!(
                "credsd returned a malformed response for {subject}"
            ))
        })?;
    if let Some(error) = response.error {
        return Err(map_error(&error, subject));
    }
    // A result carries credentials, so its id must match the request we sent. A crossed or
    // mismatched response must never sign with another credential's material.
    if response.id != Some(REQUEST_ID) {
        return Err(refused(format!(
            "credsd returned a response with an unexpected id for {subject}"
        )));
    }
    response.result.ok_or_else(|| {
        refused(format!(
            "credsd returned neither a result nor an error for {subject}"
        ))
    })
}

/// Whether a failed `credential/get` needs the operator to sign in again, which the refresh path
/// reports once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GetFailure {
    /// The daemon needs the operator to sign in to the credential again.
    ReauthRequired,
    /// Any other failure; its message says which.
    Other,
}

/// Parse one `system/health` line into the reported protocol version. Every failure is a
/// keystore-access error, because a daemon that cannot report its version is not usable.
fn parse_health(buffer: &[u8]) -> Result<u32> {
    let response: RpcResponse<HealthResult> =
        serde_json::from_slice(first_line(buffer)).map_err(|_source| {
            CredentialError::KeystoreAccess(
                "credsd returned a malformed system/health response".to_string(),
            )
        })?;
    if let Some(error) = response.error {
        return Err(CredentialError::KeystoreAccess(format!(
            "credsd rejected system/health (protocol code {code})",
            code = error.code
        )));
    }
    response
        .result
        .map(|health| health.protocol)
        .ok_or_else(|| {
            CredentialError::KeystoreAccess("credsd returned no system/health result".to_string())
        })
}

/// Map a JSON-RPC error to a keystore-access or credential failure by its `error.data.code`, naming
/// `subject` and never `error.message`. This is the one table of what each code means.
fn map_error(error: &RpcError, subject: Subject<'_>) -> (GetFailure, CredentialError) {
    let code = error.data.as_ref().and_then(|data| data.code.as_deref());
    let class = if code == Some("REAUTH_REQUIRED") {
        GetFailure::ReauthRequired
    } else {
        GetFailure::Other
    };
    let mapped = match (code, subject) {
        (Some("CREDENTIAL_NOT_FOUND"), Subject::Credential(name)) => CredentialError::Credential(
            format!("credsd has no credential {name:?}, or this box is not authorized for it"),
        ),
        (Some("CREDENTIAL_NOT_FOUND"), Subject::List) => CredentialError::Credential(
            "credsd refused credential/list: this box is not authorized to list credentials"
                .to_string(),
        ),
        (Some("REAUTH_REQUIRED"), Subject::Credential(name)) => {
            CredentialError::Credential(format!(
                "credsd needs re-authentication for credential {name:?}; run \
                 `creds login --credential {name}`"
            ))
        }
        (Some("REAUTH_REQUIRED"), Subject::List) => {
            CredentialError::Credential(format!("credsd needs re-authentication for {subject}"))
        }
        (Some("WRONG_CREDENTIAL_TYPE"), _) => CredentialError::Credential(format!(
            "the credsd material for {subject} does not project to session credentials"
        )),
        (Some("CONFIG_DRIFTED"), _) => CredentialError::KeystoreAccess(format!(
            "credsd refused {subject}: its configuration changed after it was sealed; read the \
             change, then run `creds revalidate`"
        )),
        (Some("CONFIG_INVALID"), _) => CredentialError::KeystoreAccess(format!(
            "credsd refused {subject}: its configuration does not validate; correct the file, \
             then run `creds revalidate`"
        )),
        (Some("INTEGRITY_UNVERIFIABLE"), _) => CredentialError::KeystoreAccess(format!(
            "credsd refused {subject}: it cannot verify its configuration; run `creds revalidate`"
        )),
        (Some("CUSTODY_BROKEN"), _) => CredentialError::KeystoreAccess(format!(
            "credsd refused {subject}: the ownership or mode of its integrity record is wrong; \
             an operator must repair it and restart the daemon"
        )),
        (Some("PROVIDER_UNAVAILABLE"), _) => CredentialError::KeystoreAccess(format!(
            "the credsd provider is unavailable for {subject}"
        )),
        (Some("INTERNAL"), _) => CredentialError::KeystoreAccess(format!(
            "credsd reported an internal error for {subject}"
        )),
        (Some(_), _) => CredentialError::KeystoreAccess(format!(
            "credsd reported an unrecognised failure for {subject}"
        )),
        (None, _) => CredentialError::Credential(format!(
            "credsd rejected the request for {subject} (protocol code {code})",
            code = error.code
        )),
    };
    (class, mapped)
}

/// One `credential/get` result. The material and its expiry are read here; `credential` and
/// `provenance` are audit-only and ignored.
#[derive(Deserialize)]
pub(crate) struct CredentialResult {
    /// The credential material, tagged on `type`.
    pub(crate) material: Material,
    /// When the material stops working, as the daemon wrote it, or `None` for one that never expires.
    #[serde(default)]
    pub(crate) expires_at: Option<String>,
}

impl std::fmt::Debug for CredentialResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialResult")
            .field("material", &self.material)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// A credsd access token and the expiry of this acquisition.
pub(crate) struct AccessToken {
    /// The token, validated as an attachable secret.
    pub(crate) token: Secret,
    /// When the token stops working, as the daemon wrote it, or `None` for one that never expires.
    pub(crate) expires_at: Option<String>,
}

impl std::fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessToken")
            .field("token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Fetch the access token of one `credsd` credential for an opaque route.
///
/// The token delivery adapter, beside the AWS one in [`super::aws`]. A material tag other than
/// `access_token`, a `token_type` other than `Bearer` in any case, or an empty or unusable token is a hard
/// credential failure that names the credential and never the material.
pub(crate) fn credsd_access_token(client: &CredsdClient, credential: &str) -> Result<AccessToken> {
    access_token_from(client.get(credential)?, credential)
}

/// [`credsd_access_token`] for a refresh: a failure keeps its [`GetFailure`] class and message, except
/// that an unusable reply gets fixed text, because its message names daemon-supplied labels.
pub(crate) fn credsd_access_token_class(
    client: &CredsdClient,
    credential: &str,
) -> std::result::Result<AccessToken, (GetFailure, CredentialError)> {
    let result = client.get_classified(credential)?;
    access_token_from(result, credential).map_err(|_| {
        (
            GetFailure::Other,
            CredentialError::Credential(format!(
                "credsd returned no usable bearer token for credential {credential:?}"
            )),
        )
    })
}

/// Map a `credsd` result onto an [`AccessToken`], asserting the material tag and the token type.
fn access_token_from(result: CredentialResult, credential: &str) -> Result<AccessToken> {
    let CredentialResult {
        mut material,
        expires_at,
    } = result;
    if material.kind != ACCESS_TOKEN_TYPE {
        return Err(CredentialError::Credential(format!(
            "credsd credential {credential:?} returned {kind:?} material, but a token route \
             needs {ACCESS_TOKEN_TYPE}",
            kind = material.kind
        )));
    }
    // A DPoP-bound token needs a proof the box cannot make, so attaching it as a bearer token would
    // send a request the API refuses.
    if !material.token_type.eq_ignore_ascii_case(BEARER_TOKEN_TYPE) {
        return Err(CredentialError::Credential(format!(
            "credsd credential {credential:?} returned a {token_type:?} token, and the box \
             attaches only {BEARER_TOKEN_TYPE} tokens",
            token_type = material.token_type
        )));
    }
    let raw = Zeroizing::new(std::mem::take(&mut material.token.0));
    let token = Secret::new(raw, &format!("{CREDSD_SCHEME}://{credential}"))?;
    Ok(AccessToken { token, expires_at })
}

/// The tagged credential material. The AWS delivery adapter branches on [`kind`](Self::kind),
/// never on which fields are present. The credential fields are wiped on drop, so no parsed
/// copy survives an error path.
#[derive(Deserialize)]
pub(crate) struct Material {
    /// The material tag, e.g. `session_credentials`.
    #[serde(rename = "type")]
    pub(crate) kind: String,
    /// AWS access key id, present for `session_credentials`.
    #[serde(default)]
    pub(crate) access_key_id: String,
    /// AWS secret access key, present for `session_credentials`.
    #[serde(default)]
    pub(crate) secret_access_key: String,
    /// AWS session token, present for `session_credentials`.
    #[serde(default)]
    pub(crate) session_token: String,
    /// The bearer token, present for `access_token`. Wiped on drop by its own type, so a result
    /// whose later fields fail to parse leaves no unwiped copy.
    #[serde(default)]
    pub(crate) token: WipedString,
    /// The OAuth2 token type, such as `Bearer`, present for `access_token`. Not secret.
    #[serde(default)]
    pub(crate) token_type: String,
}

impl zeroize::Zeroize for Material {
    fn zeroize(&mut self) {
        // The tag and the token type are non-secret routing data; every credential field is wiped.
        self.access_key_id.zeroize();
        self.secret_access_key.zeroize();
        self.session_token.zeroize();
        self.token.0.zeroize();
    }
}

/// A deserialized secret field that is wiped on drop, also when the object around it fails to
/// parse before the object exists.
#[derive(Default)]
pub(crate) struct WipedString(pub(crate) String);

impl<'de> Deserialize<'de> for WipedString {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self)
    }
}

impl Drop for WipedString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for Material {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl std::fmt::Debug for Material {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The tag is non-secret routing data; every credential field renders `[REDACTED]`.
        f.debug_struct("Material")
            .field("type", &self.kind)
            .field("access_key_id", &"[REDACTED]")
            .field("secret_access_key", &"[REDACTED]")
            .field("session_token", &"[REDACTED]")
            .field("token", &"[REDACTED]")
            .field("token_type", &self.token_type)
            .finish()
    }
}

/// The response envelope: exactly one of `result` or `error` is present. A missing `Option` field
/// deserializes to `None`, so these need no `#[serde(default)]` — and a field-level default would
/// force a spurious `R: Default` bound on the generic result.
#[derive(Deserialize)]
struct RpcResponse<R> {
    id: Option<u64>,
    result: Option<R>,
    error: Option<RpcError>,
}

/// The `system/health` result. The daemon reports the wire protocol version in `protocol` (an
/// integer) and its own software version in a separate `version` string, which is ignored. A
/// daemon that omits `protocol` fails the parse, which refuses the run — fail-closed.
#[derive(Deserialize)]
struct HealthResult {
    protocol: u32,
}

/// The `credential/list` result. Each entry's name and kind are read; source, status, and tags
/// are ignored.
#[derive(Debug, Deserialize)]
struct ListResult {
    #[serde(default)]
    credentials: Vec<ListEntry>,
}

/// One `credential/list` entry, read for its name and kind.
#[derive(Debug, Deserialize)]
struct ListEntry {
    credential: String,
    /// The credential's kind, such as `session_credentials` or `access_token`.
    #[serde(default)]
    kind: String,
}

/// A JSON-RPC error object.
#[derive(Deserialize)]
struct RpcError {
    #[serde(default)]
    code: i64,
    #[serde(default)]
    data: Option<RpcErrorData>,
}

/// The domain-code carrier: `error.data.code` says what went wrong.
#[derive(Deserialize)]
struct RpcErrorData {
    #[serde(default)]
    code: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A signal that interrupts a read before any byte arrives is retried, not reported as a
    /// daemon that did not answer.
    #[test]
    fn an_interrupted_read_is_retried() {
        struct InterruptedOnce(bool, &'static [u8]);
        impl Read for InterruptedOnce {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                if std::mem::replace(&mut self.0, false) {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                let n = self.1.len().min(out.len());
                out[..n].copy_from_slice(&self.1[..n]);
                self.1 = &self.1[n..];
                Ok(n)
            }
        }
        let line = read_line(InterruptedOnce(true, b"{}\n"), "credential \"t\"")
            .expect("the interrupted read is retried");
        assert_eq!(line.as_slice(), b"{}\n");
    }
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicU32, Ordering};

    // --- request shape -------------------------------------------------------

    /// The request names the credential in the `credential` field, sends no `environment`, and
    /// calls `credential/get`.
    #[test]
    fn the_request_names_the_credential_and_the_get_method() {
        let request = build_credential_request(GET_METHOD, "prod-inference");
        let value: serde_json::Value = serde_json::from_str(request.trim_end()).unwrap();
        assert_eq!(value["method"], "credential/get");
        assert_eq!(value["params"]["credential"], "prod-inference");
        assert!(
            value["params"].get("environment").is_none(),
            "the request sends no environment member"
        );
        assert_eq!(value["jsonrpc"], "2.0");
        assert!(request.ends_with('\n'), "the transport is line-delimited");
    }

    /// The request sends no `profile`, `scope`, or `claim`.
    #[test]
    fn the_request_omits_profile_scope_and_claim() {
        let request = build_credential_request(GET_METHOD, "dev");
        let value: serde_json::Value = serde_json::from_str(request.trim_end()).unwrap();
        let params = &value["params"];
        assert!(params.get("profile").is_none(), "no legacy profile field");
        assert!(params.get("scope").is_none(), "scope is reserved, not sent");
        assert!(params.get("claim").is_none(), "no claim field");
    }

    /// A special-character credential name is JSON-escaped rather than breaking the line.
    #[test]
    fn the_request_escapes_the_credential() {
        let request = build_credential_request(GET_METHOD, "a\"b\nc");
        assert_eq!(
            request.matches('\n').count(),
            1,
            "only the terminator is a raw newline"
        );
        let value: serde_json::Value = serde_json::from_str(request.trim_end()).unwrap();
        assert_eq!(value["params"]["credential"], "a\"b\nc");
    }

    // --- response parsing ----------------------------------------------------

    fn ok_response() -> Vec<u8> {
        br#"{"jsonrpc":"2.0","id":1,"result":{"credential":"login","material":{"type":"session_credentials","access_key_id":"ASIAEXAMPLE","secret_access_key":"secretkey","session_token":"token"},"expires_at":"2027-01-01T00:00:00Z","provenance":"minted_for_request"}}"#.to_vec()
    }

    /// A `session_credentials` result parses to its three material fields.
    #[test]
    fn a_session_credentials_result_parses() {
        let result = parse_response::<CredentialResult>(&ok_response(), Subject::Credential("dev"))
            .expect("a well-formed result parses");
        assert_eq!(result.material.kind, "session_credentials");
        assert_eq!(result.material.access_key_id.as_str(), "ASIAEXAMPLE");
        assert_eq!(result.material.secret_access_key.as_str(), "secretkey");
        assert_eq!(result.material.session_token.as_str(), "token");
    }

    /// A `credential/get` result carrying `access_token` material of `token_type`.
    fn token_result(token: &str, token_type: &str, expires_at: &str) -> CredentialResult {
        let line = format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":{{"credential":"gh","material":{{"type":"access_token","token":"{token}","token_type":"{token_type}"}},"expires_at":{expires_at}}}}}"#
        );
        parse_response::<CredentialResult>(line.as_bytes(), Subject::Credential("github"))
            .expect("the result parses")
    }

    /// An `access_token` result maps to its token, and keeps the expiry the daemon wrote.
    #[test]
    fn an_access_token_result_maps_to_its_token_and_expiry() {
        let token = access_token_from(
            token_result("ghp_example", "Bearer", r#""2027-01-01T00:00:00Z""#),
            "github",
        )
        .expect("a bearer access token maps");
        assert_eq!(token.token.as_str(), "ghp_example");
        assert_eq!(token.expires_at.as_deref(), Some("2027-01-01T00:00:00Z"));

        let never = access_token_from(token_result("ghp_example", "Bearer", "null"), "github")
            .expect("a token with no expiry maps");
        assert_eq!(never.expires_at, None, "null means the token never expires");
    }

    /// Neither the parsed material nor the token the adapter returns prints the token in `Debug`.
    #[test]
    fn token_material_prints_no_token() {
        let result = token_result("ghp_debug_example", "Bearer", "null");
        let printed = format!("{result:?}");
        assert!(!printed.contains("ghp_debug_example"), "{printed}");
        assert!(
            printed.contains("Bearer"),
            "the token type is not secret: {printed}"
        );
        let token = access_token_from(result, "github").expect("a bearer token maps");
        let printed = format!("{token:?}");
        assert!(!printed.contains("ghp_debug_example"), "{printed}");
    }

    /// The token adapter refuses AWS material, naming the environment and both kinds.
    #[test]
    fn the_token_adapter_refuses_session_credentials() {
        let result =
            parse_response::<CredentialResult>(&ok_response(), Subject::Credential("github"))
                .unwrap();
        let error = access_token_from(result, "github").expect_err("AWS material is no token");
        let message = error.to_string();
        assert!(matches!(error, CredentialError::Credential(_)));
        assert!(
            message.contains("\"github\"")
                && message.contains("session_credentials")
                && message.contains("access_token"),
            "{message}"
        );
        assert!(!message.contains("secretkey"), "no material: {message}");
    }

    /// A `token_type` of `Bearer` in any case maps, because RFC 6749 makes the value
    /// case-insensitive and credsd passes an issuer's spelling through.
    #[test]
    fn a_bearer_token_type_matches_in_any_case() {
        for token_type in ["bearer", "BEARER", "bEaReR"] {
            let token =
                access_token_from(token_result("ghp_example", token_type, "null"), "github")
                    .unwrap_or_else(|error| panic!("{token_type:?} is a bearer token: {error}"));
            assert_eq!(token.token.as_str(), "ghp_example");
        }
    }

    /// A token that is not a plain bearer token, such as a DPoP-bound one, is refused: the box makes
    /// no per-request proof.
    #[test]
    fn a_token_that_is_not_bearer_is_refused() {
        let error = access_token_from(token_result("ghp_example", "DPoP", "null"), "github")
            .expect_err("a DPoP token cannot be attached");
        let message = error.to_string();
        assert!(
            message.contains("DPoP") && message.contains("Bearer"),
            "{message}"
        );
        assert!(!message.contains("ghp_example"), "no material: {message}");
    }

    /// An empty token is refused as unusable rather than attached.
    #[test]
    fn an_empty_access_token_is_refused() {
        access_token_from(token_result("", "Bearer", "null"), "github")
            .expect_err("an empty token is unusable");
    }

    /// Bytes after the first newline (a second framed line, or padding) are ignored: only the first
    /// line is parsed, so a valid response is not misread as malformed trailing input.
    #[test]
    fn trailing_bytes_after_the_first_line_are_ignored() {
        let mut buffer = ok_response();
        buffer.push(b'\n');
        buffer.extend_from_slice(br#"{"jsonrpc":"2.0","id":2,"result":{}}"#);
        let result = parse_response::<CredentialResult>(&buffer, Subject::Credential("dev"))
            .expect("the first line parses");
        assert_eq!(result.material.access_key_id.as_str(), "ASIAEXAMPLE");
    }

    /// A result whose JSON-RPC id does not match the request is refused, so a crossed response never
    /// signs with another credential's material.
    #[test]
    fn a_mismatched_response_id_is_refused() {
        let line = br#"{"jsonrpc":"2.0","id":99,"result":{"material":{"type":"session_credentials","access_key_id":"AKIAOTHER","secret_access_key":"other","session_token":"tok"}}}"#;
        let error = parse_response::<CredentialResult>(line, Subject::Credential("prod-inference"))
            .expect_err("a mismatched id must fail");
        assert!(matches!(error, CredentialError::Credential(_)));
        assert!(
            error.to_string().contains("prod-inference"),
            "names the credential: {error}"
        );
    }

    /// Each domain code maps to its class, and the message names the credential but no material.
    #[test]
    fn domain_codes_map_to_their_classes() {
        let case = |code: &str| {
            let line = format!(
                r#"{{"jsonrpc":"2.0","id":1,"error":{{"code":-32000,"message":"x","data":{{"code":"{code}"}}}}}}"#
            );
            parse_response::<CredentialResult>(
                line.as_bytes(),
                Subject::Credential("prod-inference"),
            )
            .expect_err("an error result fails")
        };
        for code in [
            "CREDENTIAL_NOT_FOUND",
            "REAUTH_REQUIRED",
            "WRONG_CREDENTIAL_TYPE",
        ] {
            let error = case(code);
            assert!(
                matches!(error, CredentialError::Credential(_)),
                "{code} is a credential error"
            );
            assert!(
                error.to_string().contains("prod-inference"),
                "{code} names the credential"
            );
        }
        for code in ["PROVIDER_UNAVAILABLE", "INTERNAL"] {
            assert!(
                matches!(case(code), CredentialError::KeystoreAccess(_)),
                "{code} is a keystore-access error"
            );
        }
        for (code, remedy) in [
            ("CONFIG_DRIFTED", "run `creds revalidate`"),
            (
                "CONFIG_INVALID",
                "correct the file, then run `creds revalidate`",
            ),
            ("INTEGRITY_UNVERIFIABLE", "run `creds revalidate`"),
            (
                "CUSTODY_BROKEN",
                "an operator must repair it and restart the daemon",
            ),
        ] {
            let error = case(code);
            assert!(
                matches!(error, CredentialError::KeystoreAccess(_)),
                "{code} is a keystore-access error"
            );
            let message = error.to_string();
            assert!(
                message.contains("prod-inference") && message.contains(remedy),
                "{code} names the credential and its remedy: {message}"
            );
            assert!(!message.contains("unrecognised"), "{code} is recognised");
        }
        assert!(
            case("REAUTH_REQUIRED")
                .to_string()
                .contains("run `creds login --credential prod-inference`"),
            "the login hint names the credential"
        );
        // An unrecognised domain code is treated like INTERNAL.
        assert!(matches!(
            case("SOMETHING_NEW"),
            CredentialError::KeystoreAccess(_)
        ));
    }

    /// An envelope error with no domain code (e.g. an older daemon rejecting the request) is a hard
    /// credential failure that names the credential.
    #[test]
    fn an_envelope_error_is_a_hard_credential_failure() {
        let line =
            br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"unknown member"}}"#;
        let error = parse_response::<CredentialResult>(line, Subject::Credential("dev"))
            .expect_err("an envelope error fails");
        assert!(matches!(error, CredentialError::Credential(_)));
        assert!(error.to_string().contains("dev"));
    }

    /// Malformed JSON is a credential error naming the credential, never echoing the bytes.
    #[test]
    fn malformed_json_is_a_credential_error() {
        let error = parse_response::<CredentialResult>(b"{not json", Subject::Credential("dev"))
            .expect_err("malformed json fails");
        assert!(matches!(error, CredentialError::Credential(_)));
        assert!(error.to_string().contains("dev"));
        assert!(
            !error.to_string().contains("not json"),
            "the bytes are never echoed"
        );
    }

    // --- socket resolution ---------------------------------------------------

    /// A caller-supplied absolute path wins over the default.
    #[test]
    fn a_configured_absolute_socket_wins() {
        let path = resolve_credsd_socket(Some(Path::new("/tmp/custom.sock"))).unwrap();
        assert_eq!(path, PathBuf::from("/tmp/custom.sock"));
    }

    /// A relative configured path is refused at open, naming the path.
    #[test]
    fn a_relative_configured_socket_is_refused() {
        let error =
            resolve_credsd_socket(Some(Path::new("relative/credsd.sock"))).expect_err("relative");
        assert!(
            matches!(error, CredentialError::Credential(_)),
            "a config error, not KeystoreAccess"
        );
        assert!(
            error.to_string().contains("relative/credsd.sock"),
            "the refusal names the path"
        );
    }

    /// With no configured path and `CREDSD_SOCKET` unset, the non-macOS default is absolute.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn the_default_socket_is_absolute() {
        let _guard = crate::sources::test_env::lock_env();
        let path = default_socket().expect("the platform default");
        assert!(path.is_absolute(), "the platform default must be absolute");
    }

    /// A lookup answering `XDG_DATA_HOME` and `HOME` with the given values, and no other name.
    #[cfg(not(target_os = "macos"))]
    fn linux_variables(
        xdg_data_home: Option<&'static str>,
        home: Option<&'static str>,
    ) -> impl Fn(&str) -> Option<std::ffi::OsString> {
        move |name| {
            match name {
                "XDG_DATA_HOME" => xdg_data_home,
                "HOME" => home,
                _ => None,
            }
            .map(std::ffi::OsString::from)
        }
    }

    /// On Linux a set `XDG_DATA_HOME` holds the user socket, whatever `HOME` is.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn the_linux_user_socket_sits_beneath_xdg_data_home() {
        for home in [Some("/home/example"), None, Some(""), Some("home")] {
            let path = linux_user_socket(linux_variables(Some("/data"), home));
            assert_eq!(path, Some(PathBuf::from("/data/credsd/credsd.sock")));
        }
    }

    /// On Linux an absent, empty, or relative `XDG_DATA_HOME` puts the user socket beneath
    /// `HOME/.local/share`.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn the_linux_user_socket_falls_back_to_home() {
        for xdg_data_home in [None, Some(""), Some("data")] {
            let path = linux_user_socket(linux_variables(xdg_data_home, Some("/home/example")));
            assert_eq!(
                path,
                Some(PathBuf::from(
                    "/home/example/.local/share/credsd/credsd.sock"
                )),
            );
        }
    }

    /// On Linux there is no user socket path when `XDG_DATA_HOME` and `HOME` are absent, empty, or
    /// relative.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn the_linux_user_socket_needs_xdg_data_home_or_home() {
        for home in [None, Some(""), Some("home")] {
            for xdg_data_home in [None, Some(""), Some("data")] {
                let path = linux_user_socket(linux_variables(xdg_data_home, home));
                assert_eq!(path, None);
            }
        }
    }

    /// On Linux the default read from the process environment is the user socket only when a
    /// socket exists there, and the system socket for a missing path or a regular file, while
    /// `CREDSD_SOCKET` wins over a present user socket.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn the_linux_default_dials_the_user_socket_only_when_a_socket_exists_there() {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let _guard = crate::sources::test_env::lock_env();
        let _restore =
            crate::sources::test_env::EnvRestore::capture(&["XDG_DATA_HOME", "CREDSD_SOCKET"]);
        let nonce = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("cd-{}-{nonce}", std::process::id()));
        let socket = dir.join("credsd/credsd.sock");
        std::fs::create_dir_all(socket.parent().unwrap()).expect("create the socket directory");
        // SAFETY: `_guard` holds `ENV_LOCK` and `_restore` restores the value on drop.
        unsafe { std::env::set_var("XDG_DATA_HOME", &dir) };

        let missing = default_socket();
        std::fs::write(&socket, b"not a socket").expect("write a regular file");
        let regular = default_socket();
        std::fs::remove_file(&socket).expect("remove the regular file");
        let listener = UnixListener::bind(&socket).expect("bind a socket");
        let bound = default_socket();
        // SAFETY: `_guard` holds `ENV_LOCK` and `_restore` restores the value on drop.
        unsafe { std::env::set_var("CREDSD_SOCKET", "/elsewhere/credsd.sock") };
        let named = resolve_credsd_socket(None);

        drop(listener);
        let _ = std::fs::remove_dir_all(&dir);
        let system = PathBuf::from("/run/credsd/credsd.sock");
        assert_eq!(missing.expect("the platform default"), system);
        assert_eq!(regular.expect("the platform default"), system);
        assert_eq!(bound.expect("the platform default"), socket);
        assert_eq!(
            named.expect("the named socket"),
            PathBuf::from("/elsewhere/credsd.sock")
        );
    }

    /// On macOS a present per-user socket wins, resolving beneath `HOME`.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_macos_default_prefers_a_present_user_socket() {
        let path = default_socket_from_home(Some(std::ffi::OsStr::new("/Users/example")), true);
        assert_eq!(
            path,
            PathBuf::from("/Users/example/Library/Application Support/credsd/credsd.sock"),
        );
        assert!(path.is_absolute(), "the user socket is an absolute path");
    }

    /// On macOS an absent per-user socket falls back to the shared system socket.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_macos_default_falls_back_to_the_system_socket() {
        let path = default_socket_from_home(Some(std::ffi::OsStr::new("/Users/example")), false);
        assert_eq!(path, PathBuf::from("/var/run/credsd/credsd.sock"));
    }

    /// On macOS an absent or empty `HOME` falls back to the system socket, which needs no `HOME`,
    /// even when a user socket is claimed present.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_macos_default_without_home_uses_the_system_socket() {
        for home in [None, Some(std::ffi::OsStr::new(""))] {
            let path = default_socket_from_home(home, true);
            assert_eq!(path, PathBuf::from("/var/run/credsd/credsd.sock"));
        }
    }

    /// The probe recognises a bound socket and a symlink to one, and rejects a regular file and a
    /// missing path, so a stray file at the user path cannot be mistaken for a live user install.
    #[test]
    fn path_is_socket_recognises_only_a_bound_socket() {
        let socket = socket_path();
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).expect("bind a socket");
        assert!(path_is_socket(&socket), "a bound socket is a socket");
        let link = socket_path().with_extension("link");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&socket, &link).expect("link to the socket");
        assert!(
            path_is_socket(&link),
            "a symlink to a bound socket is a socket"
        );

        let regular = socket_path().with_extension("file");
        std::fs::write(&regular, b"not a socket").expect("write a regular file");
        assert!(!path_is_socket(&regular), "a regular file is not a socket");

        let missing = socket_path().with_extension("missing");
        assert!(!path_is_socket(&missing), "a missing path is not a socket");

        drop(listener);
        let _ = std::fs::remove_file(&socket);
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&regular);
    }

    // --- the socket round trip -----------------------------------------------

    /// A per-test socket path under the temp dir, unique across concurrent tests.
    fn socket_path() -> PathBuf {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let nonce = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("credsd-test-{}-{nonce}.sock", std::process::id()))
    }

    /// A fake daemon that accepts one connection, records the request, and replies `response`.
    fn fake_daemon(
        path: &Path,
        response: Vec<u8>,
    ) -> (
        std::sync::mpsc::Receiver<Vec<u8>>,
        std::thread::JoinHandle<()>,
    ) {
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path).expect("bind the fake credsd socket");
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept one connection");
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request = Vec::new();
            reader
                .read_until(b'\n', &mut request)
                .expect("read the request line");
            let _ = tx.send(request);
            // A client that stops at the byte cap drops its end mid-write, so a large response
            // ends in a broken pipe here; that is the client refusing, not a test failure.
            let _ = stream.write_all(&response);
            let _ = stream.flush();
        });
        (rx, handle)
    }

    /// A daemon that never accepts, with its accept queue already full, makes a request fail at the
    /// connect bound rather than hang. On Linux such a connect waits for room in the queue, so this
    /// pins the `SO_SNDTIMEO` bound on the client's own path; macOS refuses it at once. The request
    /// runs on its own thread so that a missing bound fails the test instead of hanging it.
    #[test]
    fn a_connect_to_a_full_accept_queue_fails_within_the_bound() {
        let path = socket_path();
        let _ = std::fs::remove_file(&path);
        let listener =
            socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
        listener
            .bind(&socket2::SockAddr::unix(&path).unwrap())
            .expect("bind the listener");
        // A backlog of 0 holds one pending connection on Linux; fill the queue and never accept.
        listener.listen(0).expect("listen");
        let fill: Vec<UnixStream> = (0..2)
            .map_while(|_| {
                let filler =
                    socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)
                        .ok()?;
                filler.set_nonblocking(true).ok()?;
                filler.connect(&socket2::SockAddr::unix(&path).ok()?).ok()?;
                Some(UnixStream::from(filler))
            })
            .collect();
        assert!(!fill.is_empty(), "at least one connection fills the queue");

        let (tx, rx) = std::sync::mpsc::channel();
        let client = CredsdClient::new(path.clone());
        std::thread::spawn(move || {
            let started = Instant::now();
            let result = client.health();
            let _ = tx.send((result, started.elapsed()));
        });
        let (result, elapsed) = rx
            .recv_timeout(CONNECT_TIMEOUT + Duration::from_secs(10))
            .expect("the request returns instead of hanging on a full accept queue");
        let error = result.expect_err("a connect to a full queue is refused");
        assert!(
            elapsed < CONNECT_TIMEOUT + Duration::from_secs(3),
            "the connect gives up near its bound: {elapsed:?}"
        );
        if cfg!(target_os = "linux") {
            let message = error.to_string();
            assert!(
                message.contains(&format!(
                    "did not accept a connection within {CONNECT_TIMEOUT:?}"
                )) && message.contains(HEALTH_METHOD)
                    && message.contains(&path.display().to_string()),
                "the refusal names the bound, the operation, and the socket: {message}"
            );
            assert!(
                elapsed >= CONNECT_TIMEOUT,
                "the connect waits out its bound: {elapsed:?}"
            );
        }
        drop((fill, listener));
        let _ = std::fs::remove_file(&path);
    }

    /// A socket path with a NUL byte is refused before the connect, which would otherwise dial the
    /// shorter path before the NUL while every error named the full one.
    #[test]
    fn a_socket_path_with_a_nul_byte_is_refused() {
        let listener_path = socket_path();
        let _ = std::fs::remove_file(&listener_path);
        let listener = UnixListener::bind(&listener_path).expect("bind the prefix socket");
        let mut named = listener_path.clone().into_os_string();
        named.push("\0suffix");
        let named = PathBuf::from(named);
        let error = connect(&named, Duration::from_secs(1), HEALTH_METHOD)
            .expect_err("a path with a NUL byte is refused");
        assert!(
            error.to_string().contains("must not contain a NUL byte"),
            "the refusal names the NUL byte: {error}"
        );
        drop(listener);
        let _ = std::fs::remove_file(&listener_path);
    }

    /// A connect a signal interrupts is tried again with only the time left, and interruptions up to
    /// the deadline end in a timeout rather than an unbounded retry.
    #[test]
    fn an_interrupted_connect_is_retried_within_the_deadline() {
        let spent = Duration::from_millis(50);
        let deadline = Instant::now() + Duration::from_millis(200);
        let mut budgets = Vec::new();
        let error = connect_retrying(deadline, |remaining| {
            budgets.push(remaining);
            assert!(budgets.len() < 1000, "the retries stop at the deadline");
            // The first attempt spends a known slice of the budget; the rest spend all they get.
            std::thread::sleep(if budgets.len() == 1 { spent } else { remaining });
            Err(std::io::ErrorKind::Interrupted.into())
        })
        .expect_err("interruptions until the deadline end in a timeout");
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(
            budgets.len() >= 2,
            "an interrupted connect is tried again: {budgets:?}"
        );
        assert!(
            budgets[1] <= budgets[0] - spent,
            "a retry gets only the time left: {budgets:?}"
        );

        let (left, right) = UnixStream::pair().expect("a connected pair");
        let mut tries = 0;
        let stream = connect_retrying(Instant::now() + Duration::from_secs(1), |_| {
            tries += 1;
            if tries == 1 {
                Err(std::io::ErrorKind::Interrupted.into())
            } else {
                left.try_clone()
            }
        })
        .expect("a retry after an interruption connects");
        assert_eq!(tries, 2, "one interruption costs one retry");
        drop((stream, right));
    }

    /// Too little time left is no attempt at all, because `SO_SNDTIMEO` truncates to whole
    /// microseconds and a zero means no bound: a sub-microsecond budget would connect unbounded.
    #[test]
    fn a_budget_too_small_to_bound_a_connect_is_a_timeout() {
        let now = Instant::now();
        for left in [
            Duration::ZERO,
            Duration::from_nanos(500),
            Duration::from_micros(999),
        ] {
            assert_eq!(
                attempt_budget(now + left, now),
                None,
                "{left:?} left is a timeout"
            );
        }
        assert_eq!(
            attempt_budget(now, now + Duration::from_secs(1)),
            None,
            "a passed deadline"
        );
        let left = Duration::from_millis(2);
        assert_eq!(attempt_budget(now + left, now), Some(left));
    }

    /// The client connects, sends `credential/get` with the credential, and returns the material.
    #[test]
    fn a_round_trip_sends_the_request_and_returns_the_material() {
        let path = socket_path();
        let mut response = ok_response();
        response.push(b'\n'); // credsd newline-terminates every response line (protocol v1).
        let (rx, handle) = fake_daemon(path.as_path(), response);

        let client = CredsdClient::new(path.clone());
        let result = client.get("dev").expect("the fake daemon answers");
        assert_eq!(result.material.access_key_id.as_str(), "ASIAEXAMPLE");

        let request = rx.recv().expect("the daemon recorded the request");
        let value: serde_json::Value =
            serde_json::from_slice(request.trim_ascii_end()).expect("the request is one JSON line");
        assert_eq!(value["method"], "credential/get");
        assert_eq!(value["params"]["credential"], "dev");

        handle.join().expect("the daemon thread joins");
        let _ = std::fs::remove_file(&path);
    }

    /// A newline-terminated response is read to the newline and returned, so the read stops at the
    /// line boundary rather than waiting for the peer to close.
    #[test]
    fn a_newline_terminated_response_is_read() {
        let path = socket_path();
        let mut response = ok_response();
        response.push(b'\n');
        let (_rx, handle) = fake_daemon(path.as_path(), response);

        let result = CredsdClient::new(path.clone())
            .get("dev")
            .expect("a newline-terminated response is read");
        assert_eq!(result.material.access_key_id.as_str(), "ASIAEXAMPLE");

        handle.join().expect("the daemon thread joins");
        let _ = std::fs::remove_file(&path);
    }

    /// A response that fills the byte cap with no newline is refused as truncated, rather than
    /// parsed as a partial line: the over-cap answer fails closed with a keystore-access error.
    #[test]
    fn a_response_exceeding_the_byte_cap_is_refused() {
        let path = socket_path();
        let oversized = vec![b'x'; MAX_RESPONSE_BYTES as usize + READ_CHUNK_BYTES];
        let (_rx, handle) = fake_daemon(path.as_path(), oversized);

        let error = CredsdClient::new(path.clone())
            .get("prod-inference")
            .expect_err("an over-cap response with no line must be refused");
        assert!(matches!(error, CredentialError::KeystoreAccess(_)));
        assert!(
            error.to_string().contains("prod-inference") && error.to_string().contains("limit"),
            "the refusal names the credential and the cap: {error}"
        );

        let _ = handle.join();
        let _ = std::fs::remove_file(&path);
    }

    /// A response the daemon drops before its terminating newline is refused, not parsed as a
    /// partial line: credsd newline-terminates every line (protocol v1), so an EOF with bytes
    /// buffered is a dropped connection and a hard keystore-access failure.
    #[test]
    fn a_connection_dropped_mid_response_is_refused() {
        let path = socket_path();
        // A well-formed JSON object with no terminating newline, then the daemon closes.
        let (_rx, handle) = fake_daemon(path.as_path(), ok_response());

        let error = CredsdClient::new(path.clone())
            .get("prod-inference")
            .expect_err("a response with no terminating newline is a dropped line");
        assert!(matches!(error, CredentialError::KeystoreAccess(_)));
        assert!(
            error.to_string().contains("prod-inference")
                && error.to_string().contains("mid-response"),
            "the refusal names the credential and the dropped connection: {error}"
        );

        let _ = handle.join();
        let _ = std::fs::remove_file(&path);
    }

    /// An absent socket is a keystore-access failure naming the credential.
    #[test]
    fn an_unreachable_socket_is_a_keystore_access_error() {
        let path = socket_path(); // never bound
        let error = CredsdClient::new(path)
            .get("prod-inference")
            .expect_err("nothing is listening");
        assert!(matches!(error, CredentialError::KeystoreAccess(_)));
        assert!(error.to_string().contains("prod-inference"));
    }

    // --- system/health -------------------------------------------------------

    /// `health` sends `system/health` with no params and returns the reported protocol version,
    /// using the daemon's real response shape (`protocol` int plus a `version` software string).
    #[test]
    fn health_sends_the_probe_and_returns_the_protocol_version() {
        let path = socket_path();
        let (rx, handle) = fake_daemon(
            path.as_path(),
            br#"{"jsonrpc":"2.0","id":1,"result":{"protocol":1,"version":"0.1.0"}}
"#
            .to_vec(),
        );

        let version = CredsdClient::new(path.clone())
            .health()
            .expect("the fake daemon answers system/health");
        assert_eq!(version, 1);

        let request = rx.recv().expect("the daemon recorded the request");
        let value: serde_json::Value =
            serde_json::from_slice(request.trim_ascii_end()).expect("one JSON line");
        assert_eq!(value["method"], "system/health");
        assert_eq!(
            value["params"],
            serde_json::json!({}),
            "system/health sends no params"
        );

        handle.join().expect("the daemon thread joins");
        let _ = std::fs::remove_file(&path);
    }

    /// The protocol version is read from `protocol`, and the daemon's separate `version` software
    /// string is ignored. A response missing `protocol` fails the parse rather than binding the
    /// software `version`, so the compatibility gate is fail-closed.
    #[test]
    fn health_reads_protocol_and_ignores_the_software_version() {
        assert_eq!(
            parse_health(br#"{"jsonrpc":"2.0","id":1,"result":{"protocol":1,"version":"0.1.0"}}"#)
                .expect("the real daemon shape parses"),
            1
        );
        // The software version alone (no `protocol`) is not a protocol version, and its string value
        // must never bind: the parse fails closed.
        let error = parse_health(br#"{"jsonrpc":"2.0","id":1,"result":{"version":"0.1.0"}}"#)
            .expect_err("a response without `protocol` must fail closed");
        assert!(matches!(error, CredentialError::KeystoreAccess(_)));
    }

    /// A daemon that answers no health result is a keystore-access failure, never a silent pass.
    #[test]
    fn health_without_a_result_is_a_keystore_access_error() {
        let error = parse_health(br#"{"jsonrpc":"2.0","id":1}"#).expect_err("no result must fail");
        assert!(matches!(error, CredentialError::KeystoreAccess(_)));
    }

    // --- credential/list -----------------------------------------------------

    /// `list` sends one `credential/list` with empty params and returns each entry's name and kind,
    /// in the daemon's real entry shape, ignoring source, status, and tags.
    #[test]
    fn list_sends_no_filter_and_returns_the_names_and_kinds() {
        let path = socket_path();
        let (rx, handle) = fake_daemon(
            path.as_path(),
            br#"{"jsonrpc":"2.0","id":1,"result":{"credentials":[{"credential":"dev","kind":"session_credentials","source":"aws_idc_sso","status":"no_session","tags":{}},{"credential":"prod","kind":"access_token","source":"oauth","status":"active","tags":{"team":"a"}}]}}
"#
            .to_vec(),
        );

        let listed = CredsdClient::new(path.clone())
            .list()
            .expect("the fake daemon answers credential/list");
        assert_eq!(
            listed,
            [
                ("dev".to_string(), "session_credentials".to_string()),
                ("prod".to_string(), "access_token".to_string()),
            ]
        );

        let request = rx.recv().expect("the daemon recorded the request");
        let value: serde_json::Value =
            serde_json::from_slice(request.trim_ascii_end()).expect("one JSON line");
        assert_eq!(value["method"], "credential/list");
        assert_eq!(value["params"], serde_json::json!({}));

        handle.join().expect("the daemon thread joins");
        let _ = std::fs::remove_file(&path);
    }

    /// `CREDENTIAL_NOT_FOUND` on a list, which credsd sends to an unauthorized caller, is a
    /// credential failure.
    #[test]
    fn list_maps_credential_not_found_to_a_credential_error() {
        let line = br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"x","data":{"code":"CREDENTIAL_NOT_FOUND"}}}"#;
        let error =
            parse_response::<ListResult>(line, Subject::List).expect_err("not found must fail");
        assert!(matches!(error, CredentialError::Credential(_)));
        assert_eq!(
            error.to_string(),
            CredentialError::Credential(
                "credsd refused credential/list: this box is not authorized to list credentials"
                    .to_string()
            )
            .to_string(),
            "a list refusal names the list, not a credential"
        );
    }

    /// An empty list parses to no names.
    #[test]
    fn an_empty_list_has_no_names() {
        let result = parse_response::<ListResult>(
            br#"{"jsonrpc":"2.0","id":1,"result":{"credentials":[]}}"#,
            Subject::List,
        )
        .expect("an empty result parses");
        assert!(result.credentials.is_empty());
    }
}
