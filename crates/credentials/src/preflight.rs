//! The `credsd` reads a box makes outside a vault: the startup preflight, which confirms the daemon
//! and each declared credential before a box starts its workload, and one access-token read.

use std::path::Path;

use zeroize::Zeroizing;

use crate::rotating::{Clock, token_lifetime};
use crate::sources::{
    ACCESS_TOKEN_TYPE, CredsdClient, SESSION_CREDENTIALS_TYPE, credsd_access_token,
    resolve_credsd_socket,
};
use crate::{CredentialError, Result};

/// The credsd wire protocol this box speaks.
const REQUIRED_PROTOCOL_VERSION: u32 = 1;

/// Validate every declared `credsd` credential before the workload starts.
///
/// `signed` names each credential a signed AWS route reads, and `tokens` each credential a token
/// route reads. With neither, this is a no-op and never contacts the daemon. Otherwise it sends one
/// `system/health` and one `credential/list`, and confirms each named credential exists and has the
/// kind its routes read. It reads no session state. The socket resolves exactly as the per-request
/// fetch resolves it. Every failure is hard, and the message names the credential or the socket and
/// never any credential material.
pub fn credsd_preflight(socket: Option<&Path>, signed: &[&str], tokens: &[&str]) -> Result<()> {
    if signed.is_empty() && tokens.is_empty() {
        return Ok(());
    }

    let socket = resolve_credsd_socket(socket)?;
    let client = CredsdClient::new(socket);

    let version = client.health()?;
    if version != REQUIRED_PROTOCOL_VERSION {
        return Err(CredentialError::KeystoreAccess(format!(
            "credsd speaks protocol version {version}, but this box requires version \
             {REQUIRED_PROTOCOL_VERSION}; upgrade the box or the daemon so the two agree"
        )));
    }

    let listed = client.list()?;
    let uses = signed
        .iter()
        .map(|credential| (*credential, SESSION_CREDENTIALS_TYPE))
        .chain(
            tokens
                .iter()
                .map(|credential| (*credential, ACCESS_TOKEN_TYPE)),
        );
    for (credential, expected) in uses {
        check_credential(&listed, credential, expected)?;
    }
    Ok(())
}

/// Read the access token of one `credsd` credential, for a caller that holds no vault.
///
/// The socket resolves as the vault's resolves, and the read refuses what the vault's token read
/// refuses: material other than `access_token`, a `token_type` other than `Bearer`, a token that
/// is not an attachable secret, and an `expires_at` that is not RFC 3339 or has passed. The token
/// is wiped on drop; its expiry is not returned, so the caller never refreshes it.
pub fn credsd_token(socket: Option<&Path>, credential: &str) -> Result<Zeroizing<String>> {
    let socket = resolve_credsd_socket(socket)?;
    let token = credsd_access_token(&CredsdClient::new(socket), credential)?;
    if let Some(expires_at) = &token.expires_at {
        token_lifetime(expires_at, Clock::current().now())
            .map_err(|failure| CredentialError::Credential(failure.message(credential)))?;
    }
    Ok(token.token.into_inner())
}

/// Confirm that `listed` holds `credential` with the `expected` kind.
///
/// It reads no session state: `credsd` serves valid cached credentials while the login session
/// reads spent, so a session check would refuse a run whose per-request `credential/get` would in
/// fact succeed.
fn check_credential(listed: &[(String, String)], credential: &str, expected: &str) -> Result<()> {
    let Some((_, kind)) = listed.iter().find(|(name, _)| name == credential) else {
        return Err(CredentialError::Credential(format!(
            "credsd has no credential {credential:?}, or this box is not authorized for it"
        )));
    };
    if kind != expected {
        let fix = if expected == SESSION_CREDENTIALS_TYPE {
            "set secret.type = \"token\" on an egress or MCP route that reads it, or give a \
             telemetry target, which always signs with AWS credentials, a session_credentials \
             credential"
        } else {
            "set secret.type = \"aws\" on a route that signs with AWS credentials"
        };
        return Err(CredentialError::Credential(format!(
            "credsd credential {credential:?} is {kind:?}, but a route that reads it expects \
             {expected:?}; {fix}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A per-test socket path, unique across concurrent tests.
    fn socket_path() -> PathBuf {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let nonce = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "credsd-preflight-{}-{nonce}.sock",
            std::process::id()
        ))
    }

    /// A fake daemon that serves every connection: it reads one request line and replies with the
    /// line the `reply` closure returns for that method. Runs on a detached thread until the process
    /// exits, so a test that stops connecting mid-flow does not hang on a join.
    fn spawn_daemon(path: &Path, reply: impl Fn(&str) -> String + Send + 'static) {
        spawn_request_daemon(path, move |request| {
            reply(request["method"].as_str().unwrap_or_default())
        });
    }

    /// [`spawn_daemon`] with the whole request passed to `reply`, so a test can read its params.
    fn spawn_request_daemon(
        path: &Path,
        reply: impl Fn(&serde_json::Value) -> String + Send + 'static,
    ) {
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path).expect("bind the fake credsd socket");
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request = String::new();
                if reader.read_line(&mut request).is_err() {
                    continue;
                }
                let value: serde_json::Value = match serde_json::from_str(request.trim_end()) {
                    Ok(value) => value,
                    Err(_) => continue,
                };
                let _ = stream.write_all(reply(&value).as_bytes());
                let _ = stream.flush();
            }
        });
    }

    /// A `system/health` reply carrying protocol `version`, in the daemon's real shape.
    fn health_reply(version: u32) -> String {
        format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"protocol\":{version},\"version\":\"0.1.0\"}}}}\n"
        )
    }

    /// A `credential/list` reply carrying the credentials `dev` and `staging`, in the daemon's real
    /// entry shape. Each status is `no_session`: the check ignores session state.
    fn list_reply() -> String {
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"credentials\":[{\"credential\":\"dev\",\"kind\":\"session_credentials\",\"source\":\"aws_idc_sso\",\"status\":\"no_session\",\"tags\":{}},{\"credential\":\"staging\",\"kind\":\"session_credentials\",\"source\":\"aws_login\",\"status\":\"no_session\",\"tags\":{}}]}}\n".to_string()
    }

    /// A `credential/list` reply with an empty credential set.
    fn empty_list_reply() -> String {
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"credentials\":[]}}\n".to_string()
    }

    /// A `CREDENTIAL_NOT_FOUND` error reply, which credsd sends to an unauthorized caller.
    fn not_found_reply() -> String {
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32000,\"message\":\"x\",\"data\":{\"code\":\"CREDENTIAL_NOT_FOUND\"}}}\n".to_string()
    }

    /// A fake daemon that records each `credential/list` request's params.
    fn spawn_recording_daemon(path: &Path) -> std::sync::mpsc::Receiver<serde_json::Value> {
        let (sender, receiver) = std::sync::mpsc::channel();
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path).expect("bind the fake credsd socket");
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request = String::new();
                if reader.read_line(&mut request).is_err() {
                    continue;
                }
                let value: serde_json::Value = match serde_json::from_str(request.trim_end()) {
                    Ok(value) => value,
                    Err(_) => continue,
                };
                let reply = if value["method"] == "system/health" {
                    health_reply(1)
                } else {
                    let _ = sender.send(value["params"].clone());
                    list_reply()
                };
                let _ = stream.write_all(reply.as_bytes());
                let _ = stream.flush();
            }
        });
        receiver
    }

    /// With no declared credential the preflight never contacts the daemon. The socket is
    /// never bound, so a contact attempt would fail — Ok proves it made none.
    #[test]
    fn no_credentials_never_contacts_the_daemon() {
        let unbound = socket_path();
        credsd_preflight(Some(&unbound), &[], &[]).expect("no credentials is a no-op");
    }

    /// An unreachable daemon fails, and the message names the socket path.
    #[test]
    fn an_unreachable_daemon_fails_naming_the_socket() {
        let unbound = socket_path();
        let error = credsd_preflight(Some(&unbound), &["dev"], &[])
            .expect_err("nothing is listening on the socket");
        assert!(matches!(error, CredentialError::KeystoreAccess(_)));
        assert!(
            error.to_string().contains(&unbound.display().to_string()),
            "the error names the socket: {error}"
        );
    }

    /// A protocol version other than 1 fails, naming both versions.
    #[test]
    fn a_protocol_mismatch_fails_naming_both_versions() {
        let path = socket_path();
        spawn_daemon(path.as_path(), |method| match method {
            "system/health" => health_reply(2),
            _ => list_reply(),
        });
        let error =
            credsd_preflight(Some(&path), &["dev"], &[]).expect_err("version 2 is incompatible");
        assert!(matches!(error, CredentialError::KeystoreAccess(_)));
        let message = error.to_string();
        assert!(
            message.contains("version 2") && message.contains("version 1"),
            "{message}"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// A credential the daemon does not list fails with a credential error naming it.
    #[test]
    fn an_unlisted_credential_fails_naming_it() {
        let path = socket_path();
        spawn_daemon(path.as_path(), |method| match method {
            "system/health" => health_reply(1),
            _ => list_reply(),
        });
        let error = credsd_preflight(Some(&path), &["dev", "prod-inference"], &[])
            .expect_err("prod-inference is not listed");
        assert!(matches!(error, CredentialError::Credential(_)));
        assert!(error.to_string().contains("prod-inference"), "{error}");
        let _ = std::fs::remove_file(&path);
    }

    /// An unauthorized caller's `CREDENTIAL_NOT_FOUND` is a credential error.
    #[test]
    fn an_unauthorized_list_fails() {
        let path = socket_path();
        spawn_daemon(path.as_path(), |method| match method {
            "system/health" => health_reply(1),
            _ => not_found_reply(),
        });
        let error =
            credsd_preflight(Some(&path), &["dev"], &[]).expect_err("the caller is refused");
        assert!(matches!(error, CredentialError::Credential(_)));
        assert!(
            error
                .to_string()
                .contains("credsd refused credential/list: this box is not authorized to list"),
            "{error}"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// The preflight sends one unfiltered `credential/list`.
    #[test]
    fn the_list_request_is_one_and_unfiltered() {
        let path = socket_path();
        let requests = spawn_recording_daemon(path.as_path());
        credsd_preflight(Some(&path), &["dev", "staging", "dev"], &[]).expect("both are listed");
        let params = requests.try_recv().expect("one list request");
        assert_eq!(params, serde_json::json!({}));
        assert!(requests.try_recv().is_err(), "the list is sent once");
        let _ = std::fs::remove_file(&path);
    }

    /// A caller with no credentials, which credsd answers with an empty list, fails.
    #[test]
    fn an_empty_credential_set_fails() {
        let path = socket_path();
        spawn_daemon(path.as_path(), |method| match method {
            "system/health" => health_reply(1),
            _ => empty_list_reply(),
        });
        let error = credsd_preflight(Some(&path), &["dev"], &[])
            .expect_err("an empty set is not available");
        assert!(matches!(error, CredentialError::Credential(_)));
        assert!(error.to_string().contains("dev"), "{error}");
        let _ = std::fs::remove_file(&path);
    }

    /// A live daemon and a listed credential pass, and the session state is not consulted — the
    /// `credential/list` entry reads `no_session`, yet the credential passes, because `credsd`
    /// still serves valid cached credentials while the login session reads spent.
    #[test]
    fn a_listed_credential_passes_whatever_its_session_state() {
        let path = socket_path();
        spawn_daemon(path.as_path(), |method| match method {
            "system/health" => health_reply(1),
            _ => list_reply(),
        });
        credsd_preflight(Some(&path), &["dev", "dev"], &[]).expect("a listed credential passes");
        let _ = std::fs::remove_file(&path);
    }

    /// A `credential/list` reply whose one credential is an access token.
    fn token_list_reply() -> String {
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"credentials\":[{\"credential\":\"github\",\"kind\":\"access_token\",\"source\":\"static_secret\",\"status\":\"active\",\"tags\":{}}]}}\n".to_string()
    }

    /// A token route's credential passes when the daemon lists it as an access token.
    #[test]
    fn a_token_credential_that_is_a_token_passes() {
        let path = socket_path();
        let lists = std::sync::Arc::new(AtomicU32::new(0));
        let counted = lists.clone();
        spawn_daemon(path.as_path(), move |method| match method {
            "system/health" => health_reply(1),
            _ => {
                counted.fetch_add(1, Ordering::SeqCst);
                token_list_reply()
            }
        });
        credsd_preflight(Some(&path), &[], &["github"]).expect("the kinds agree");
        assert_eq!(
            lists.load(Ordering::SeqCst),
            1,
            "a token credential alone is still listed and checked"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// A token route's credential that is AWS credentials stops the run, naming the credential,
    /// both kinds, and the key to fix.
    #[test]
    fn a_token_credential_that_is_aws_credentials_fails() {
        let path = socket_path();
        spawn_daemon(path.as_path(), |method| match method {
            "system/health" => health_reply(1),
            _ => list_reply(),
        });
        let error = credsd_preflight(Some(&path), &[], &["dev"]).expect_err("the kinds disagree");
        let message = error.to_string();
        assert!(matches!(error, CredentialError::Credential(_)));
        assert!(
            message.contains("\"dev\"")
                && message.contains("session_credentials")
                && message.contains("access_token")
                && message.contains("secret.type = \"aws\""),
            "{message}"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// A signed route's credential that is a token stops the run and names `secret.type =
    /// "token"`, which is what an operator who left the key out needs.
    #[test]
    fn a_signed_credential_that_is_a_token_names_the_token_type() {
        let path = socket_path();
        spawn_daemon(path.as_path(), |method| match method {
            "system/health" => health_reply(1),
            _ => token_list_reply(),
        });
        let error =
            credsd_preflight(Some(&path), &["github"], &[]).expect_err("the kinds disagree");
        assert!(
            error.to_string().contains("secret.type = \"token\""),
            "{error}"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// A `credential/get` reply carrying `material`, with no expiry.
    fn get_reply(material: &str) -> String {
        get_reply_expiring(material, "null")
    }

    /// A `credential/get` reply carrying `material` and the JSON `expires_at`.
    fn get_reply_expiring(material: &str, expires_at: &str) -> String {
        format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"credential\":\"github\",\"material\":{material},\"expires_at\":{expires_at}}}}}\n"
        )
    }

    /// The `access_token` material the expiry tests serve.
    const TOKEN_MATERIAL: &str =
        "{\"type\":\"access_token\",\"token\":\"ghp_preflightToken\",\"token_type\":\"Bearer\"}";

    /// A token read refuses an expired token and an unreadable expiry, as the vault's read does,
    /// and keeps a token whose expiry is still ahead.
    #[test]
    fn a_token_read_judges_the_expiry() {
        for (expires_at, refusal) in [
            (
                "\"2000-01-01T00:00:00Z\"",
                Some("credsd returned an expired token for credential \"github\""),
            ),
            (
                "\"not-a-time\"",
                Some("credsd credential \"github\" has an invalid expires_at"),
            ),
            ("\"2999-01-01T00:00:00Z\"", None),
        ] {
            let path = socket_path();
            spawn_daemon(path.as_path(), move |_| {
                get_reply_expiring(TOKEN_MATERIAL, expires_at)
            });
            let read = credsd_token(Some(&path), "github");
            match refusal {
                Some(refusal) => {
                    let error = read.expect_err(expires_at);
                    assert!(matches!(error, CredentialError::Credential(_)), "{error}");
                    assert!(error.to_string().contains(refusal), "{error}");
                    assert!(!error.to_string().contains("ghp_preflightToken"), "{error}");
                }
                None => assert_eq!(read.expect(expires_at).as_str(), "ghp_preflightToken"),
            }
            let _ = std::fs::remove_file(&path);
        }
    }

    /// A token read sends one `credential/get` for the credential and returns its bearer token.
    #[test]
    fn a_token_read_returns_the_bearer_token() {
        let path = socket_path();
        let methods = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = methods.clone();
        spawn_request_daemon(path.as_path(), move |request| {
            seen.lock().unwrap().push(format!(
                "{} {}",
                request["method"].as_str().unwrap_or_default(),
                request["params"]["credential"].as_str().unwrap_or_default()
            ));
            get_reply(
                "{\"type\":\"access_token\",\"token\":\"ghp_preflightToken\",\"token_type\":\"bearer\"}",
            )
        });
        let token = credsd_token(Some(&path), "github").expect("the daemon serves a token");
        assert_eq!(token.as_str(), "ghp_preflightToken");
        assert_eq!(*methods.lock().unwrap(), ["credential/get github"]);
        let _ = std::fs::remove_file(&path);
    }

    /// A token read refuses AWS session credentials, which have no single token to attach.
    #[test]
    fn a_token_read_refuses_session_credentials() {
        let path = socket_path();
        spawn_daemon(path.as_path(), |_| {
            get_reply(
                "{\"type\":\"session_credentials\",\"access_key_id\":\"ASIAEXAMPLE\",\"secret_access_key\":\"wJalrPreflightKey\",\"session_token\":\"sessionPreflight\"}",
            )
        });
        let error = credsd_token(Some(&path), "github").expect_err("no token to read");
        let message = error.to_string();
        assert!(message.contains("\"session_credentials\""), "{message}");
        assert!(!message.contains("wJalrPreflightKey"), "{message}");
        let _ = std::fs::remove_file(&path);
    }
}
