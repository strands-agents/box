//! A note for the operator when a workload's TLS handshake with the gateway fails, which the
//! gateway otherwise drops in silence while the workload's client retries.

use std::collections::HashSet;
use std::io::{self, Write};
use std::sync::Mutex;

use rustls::AlertDescription;

/// The most notes one gateway writes, so a workload that dials many hosts cannot grow the set.
const NOTE_LIMIT: usize = 64;

/// How a workload's handshake with the gateway failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    /// The client refused the gateway's certificate with this alert.
    RefusedCertificate(AlertDescription),
    /// The client closed the connection before the handshake finished, without an alert.
    ClosedEarly,
    /// The client sent bytes that are not TLS, such as plain HTTP through its CONNECT tunnel.
    NotTls,
    /// The client ended the handshake with an alert about something other than the certificate.
    Alert(AlertDescription),
    /// The handshake failed some other way.
    Other,
}

impl Failure {
    /// The kind of failure the gateway's side of a handshake returned as `error`.
    pub(crate) fn of(error: &io::Error) -> Self {
        let Some(tls) = error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        else {
            return match error.kind() {
                io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::BrokenPipe => Self::ClosedEarly,
                _ => Self::Other,
            };
        };
        match tls {
            rustls::Error::AlertReceived(
                alert @ (AlertDescription::UnknownCA
                | AlertDescription::BadCertificate
                | AlertDescription::CertificateUnknown
                | AlertDescription::UnsupportedCertificate
                | AlertDescription::CertificateExpired
                | AlertDescription::CertificateRevoked),
            ) => Self::RefusedCertificate(*alert),
            rustls::Error::AlertReceived(alert) => Self::Alert(*alert),
            rustls::Error::InvalidMessage(rustls::InvalidMessage::InvalidContentType) => {
                Self::NotTls
            }
            _ => Self::Other,
        }
    }

    /// The kind and alert, as a key that a set of noted failures can hold.
    fn key(self) -> (u8, u8) {
        match self {
            Self::RefusedCertificate(alert) => (0, u8::from(alert)),
            Self::ClosedEarly => (1, 0),
            Self::NotTls => (2, 0),
            Self::Alert(alert) => (3, u8::from(alert)),
            Self::Other => (4, 0),
        }
    }

    /// The likely cause, for the note's second line.
    fn cause(self) -> &'static str {
        match self {
            Self::RefusedCertificate(_) => {
                "the program may not read SSL_CERT_FILE or the other CA settings Box gives it; on \
                 macOS, some programs check certificates only against the system keychain"
            }
            Self::ClosedEarly => {
                "the program may distrust the box's certificate and hang up without saying so, or \
                 it gave up before the handshake finished"
            }
            Self::NotTls => {
                "the gateway expects TLS inside every CONNECT tunnel, and the program may have sent \
                 a plain http:// request through one; send it as an ordinary proxy request instead, \
                 or use https://"
            }
            Self::Alert(_) => {
                "the program and the gateway may share no TLS version or cipher suite the program \
                 accepts"
            }
            Self::Other => "the reason above is all the gateway knows",
        }
    }
}

/// The hosts and kinds already named in a note, so a client that retries does not repeat it.
#[derive(Default)]
pub(crate) struct NotedFailures(Mutex<HashSet<(String, (u8, u8))>>);

impl NotedFailures {
    /// Whether `failure` at `host` is new to the set and fits in it, adding it if so.
    pub(crate) fn first(&self, host: &str, failure: Failure) -> bool {
        let mut noted = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // `connect::parse_authority` has already folded the host's case and trailing dot.
        let key = (host.to_string(), failure.key());
        if noted.len() >= NOTE_LIMIT {
            return false;
        }
        noted.insert(key)
    }

    /// Whether `failure` at `host` has been noted.
    #[cfg(test)]
    pub(crate) fn contains(&self, host: &str, failure: Failure) -> bool {
        let key = (host.to_string(), failure.key());
        self.0.lock().unwrap().contains(&key)
    }

    /// How many host and kind pairs have been noted.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}

/// Write the note for a workload whose handshake for `host`:`port` failed as `error`.
pub(crate) fn write_note(
    writer: &mut impl Write,
    host: &str,
    port: u16,
    failure: Failure,
    error: &io::Error,
) -> io::Result<()> {
    let what = match failure {
        Failure::RefusedCertificate(alert) => {
            format!("refused the box's certificate (TLS alert {alert:?})")
        }
        Failure::ClosedEarly => "closed the connection during the TLS handshake".to_string(),
        Failure::NotTls => "sent something other than TLS".to_string(),
        Failure::Alert(alert) => format!("ended the TLS handshake (TLS alert {alert:?})"),
        Failure::Other => format!("failed the TLS handshake: {error}"),
    };
    diagnostics::diag!(
        into * writer,
        B0504,
        "a program in the box {what} for {host}:{port}, so its HTTPS requests to that host fail \
         before the gateway sees them\n{}\n\
         see docs/user/egress.md#failed-tls-handshakes-with-the-gateway",
        failure.cause()
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, RootCertStore};
    use tokio::io::{AsyncWriteExt, DuplexStream, duplex};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    use super::*;
    use crate::intercept::mitm::ca::EphemeralCa;
    use crate::intercept::mitm::tls;

    /// The gateway's side of one handshake, accepted as `intercept_tls` accepts it, against a
    /// workload that `client` drives.
    async fn accept_against<F, Fut>(client: F) -> io::Error
    where
        F: FnOnce(DuplexStream) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let ca = EphemeralCa::generate(None, None).unwrap();
        let server = TlsAcceptor::from(Arc::new(
            tls::server_config_for_host(&ca, "example.com").unwrap(),
        ));
        let (gateway, workload) = duplex(64 * 1024);
        let (accepted, ()) = tokio::join!(server.accept(gateway), client(workload));
        match accepted {
            Ok(_) => panic!("the handshake succeeded"),
            Err(error) => error,
        }
    }

    fn run<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    async fn untrusting_client(workload: DuplexStream) {
        let config = ClientConfig::builder()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        let name = ServerName::try_from("example.com").unwrap();
        let _ = TlsConnector::from(Arc::new(config))
            .connect(name, workload)
            .await;
    }

    /// A client whose roots lack the box's CA is read as refusing the certificate, from the
    /// gateway's real handshake error. hf-xet and rustup fail this way on macOS.
    #[test]
    fn a_client_that_does_not_trust_the_box_ca_is_read_as_refusing_its_certificate() {
        let error = run(accept_against(untrusting_client));
        assert_eq!(
            Failure::of(&error),
            Failure::RefusedCertificate(AlertDescription::UnknownCA),
            "{error}"
        );
    }

    /// Plain HTTP sent into the tunnel is read as not TLS, so the note does not blame the CA.
    #[test]
    fn plain_http_in_the_tunnel_is_read_as_not_tls() {
        let error = run(accept_against(|mut workload| async move {
            let _ = workload.write_all(b"GET / HTTP/1.1\r\n\r\n").await;
            let _ = workload.shutdown().await;
        }));
        assert_eq!(Failure::of(&error), Failure::NotTls, "{error}");
    }

    /// A client that hangs up before sending anything is read as closing early, which is how some
    /// clients that distrust a certificate fail.
    #[test]
    fn a_client_that_hangs_up_is_read_as_closing_early() {
        let error = run(accept_against(|workload| async move { drop(workload) }));
        assert_eq!(Failure::of(&error), Failure::ClosedEarly, "{error}");
    }

    /// A fatal alert record with `code`, as a client sends it to end a handshake.
    fn alert_record(code: u8) -> [u8; 7] {
        [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, code]
    }

    /// Each alert a client sends about the certificate is read as a refusal, not only
    /// `unknown_ca`: Go's crypto/tls, for one, refuses an unknown issuer with `bad_certificate`.
    #[test]
    fn every_certificate_alert_from_the_client_is_read_as_refusing_its_certificate() {
        for alert in [
            AlertDescription::UnknownCA,
            AlertDescription::BadCertificate,
            AlertDescription::CertificateUnknown,
            AlertDescription::UnsupportedCertificate,
            AlertDescription::CertificateExpired,
            AlertDescription::CertificateRevoked,
        ] {
            let error = run(accept_against(|mut workload| async move {
                let _ = workload.write_all(&alert_record(u8::from(alert))).await;
            }));
            assert_eq!(
                Failure::of(&error),
                Failure::RefusedCertificate(alert),
                "{error}"
            );
        }
    }

    /// An alert about something other than the certificate keeps its own kind, so its note names
    /// a version or cipher mismatch rather than the CA.
    #[test]
    fn a_non_certificate_alert_is_read_as_a_handshake_alert() {
        let error = run(accept_against(|mut workload| async move {
            let _ = workload
                .write_all(&alert_record(u8::from(AlertDescription::ProtocolVersion)))
                .await;
        }));
        assert_eq!(
            Failure::of(&error),
            Failure::Alert(AlertDescription::ProtocolVersion),
            "{error}"
        );
    }

    /// A reset or a broken pipe reads as closing early, as over real TCP a client that hangs up
    /// often resets, and an unrelated error reads as other.
    #[test]
    fn a_reset_or_broken_pipe_is_read_as_closing_early() {
        for kind in [io::ErrorKind::ConnectionReset, io::ErrorKind::BrokenPipe] {
            assert_eq!(Failure::of(&io::Error::from(kind)), Failure::ClosedEarly);
        }
        assert_eq!(Failure::of(&io::Error::other("x")), Failure::Other);
    }

    /// A client that retries the same host gets one note per kind.
    #[test]
    fn a_failure_is_named_once_per_host_and_kind_however_often_the_client_retries() {
        let noted = NotedFailures::default();
        let refused = Failure::RefusedCertificate(AlertDescription::UnknownCA);
        assert!(noted.first("cas-server.xethub.hf.co", refused));
        assert!(!noted.first("cas-server.xethub.hf.co", refused));
        assert!(noted.first("cas-server.xethub.hf.co", Failure::ClosedEarly));
        assert!(noted.first("static.rust-lang.org", refused));
    }

    /// The set stops growing at its limit, so a workload that dials many hosts cannot use it to
    /// hold the gateway's memory.
    #[test]
    fn the_noted_failures_stop_growing_at_their_limit() {
        let noted = NotedFailures::default();
        for index in 0..NOTE_LIMIT {
            assert!(noted.first(&format!("host{index}.example"), Failure::Other));
        }
        assert!(!noted.first("one-more.example", Failure::Other));
    }

    /// Each kind's note names the host, the port, what the client did, its likely cause, and
    /// where to read more.
    #[test]
    fn each_note_names_the_host_what_the_client_did_and_the_likely_cause() {
        let error = io::Error::other("handshake went wrong");
        for (failure, did, cause) in [
            (
                Failure::RefusedCertificate(AlertDescription::UnknownCA),
                "refused the box's certificate (TLS alert UnknownCA)",
                "system keychain",
            ),
            (
                Failure::ClosedEarly,
                "closed the connection during the TLS handshake",
                "distrust the box's certificate",
            ),
            (
                Failure::NotTls,
                "sent something other than TLS",
                "ordinary proxy request",
            ),
            (
                Failure::Alert(AlertDescription::ProtocolVersion),
                "TLS alert ProtocolVersion",
                "cipher suite",
            ),
            (
                Failure::Other,
                "handshake went wrong",
                "all the gateway knows",
            ),
        ] {
            let mut written = Vec::new();
            write_note(&mut written, "a.example", 443, failure, &error).unwrap();
            let text = String::from_utf8(written).unwrap();
            assert!(text.starts_with("strands-box: warning[B0504]: "), "{text}");
            for part in [
                "a.example:443",
                did,
                cause,
                "egress.md#failed-tls-handshakes-with-the-gateway",
            ] {
                assert!(text.contains(part), "{part} missing from {text}");
            }
        }
    }
}
