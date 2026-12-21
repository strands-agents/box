//! A note for the operator when a workload's TLS handshake with the gateway fails, which the
//! gateway otherwise drops in silence while the workload's client retries.

use std::collections::HashSet;
use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use rustls::server::Acceptor;
use rustls::{AlertDescription, ServerConfig};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::LazyConfigAcceptor;
use tokio_rustls::server::TlsStream;

/// The most notes one gateway writes, so a workload that dials many hosts cannot grow the set.
const NOTE_LIMIT: usize = 64;

/// How far a workload's handshake with the gateway got before it failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    /// The gateway had not yet read the client's ClientHello, so the client saw no certificate.
    BeforeClientHello,
    /// The gateway had read the ClientHello and answered with its certificate.
    AfterClientHello,
}

/// Accept a workload's TLS on `io` with `config`, reading its ClientHello first so a failure says
/// how far the handshake got.
pub(crate) async fn accept<IO>(
    io: IO,
    config: Arc<ServerConfig>,
) -> Result<TlsStream<IO>, (Stage, io::Error)>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let start = LazyConfigAcceptor::new(Acceptor::default(), io)
        .await
        .map_err(|error| (Stage::BeforeClientHello, error))?;
    start
        .into_stream(config)
        .await
        .map_err(|error| (Stage::AfterClientHello, error))
}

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

    /// Whether a failure at `stage` says something about the program, rather than a client that
    /// gave up before it saw the certificate.
    pub(crate) fn worth_noting(self, stage: Stage) -> bool {
        !(self == Self::ClosedEarly && stage == Stage::BeforeClientHello)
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
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, RootCertStore};
    use tokio::io::{AsyncWriteExt, DuplexStream, duplex};
    use tokio_rustls::TlsConnector;

    use super::*;
    use crate::intercept::mitm::ca::EphemeralCa;
    use crate::intercept::mitm::tls;

    /// The gateway's side of one handshake, through the `accept` that `intercept_tls` uses,
    /// against a workload that `client` drives.
    async fn accept_against<F, Fut>(client: F) -> (Stage, io::Error)
    where
        F: FnOnce(DuplexStream) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let ca = EphemeralCa::generate(None, None).unwrap();
        let config = Arc::new(tls::server_config_for_host(&ca, "example.com").unwrap());
        let (gateway, workload) = duplex(64 * 1024);
        let (accepted, ()) = tokio::join!(accept(gateway, config), client(workload));
        match accepted {
            Ok(_) => panic!("the handshake succeeded"),
            Err(failed) => failed,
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
        let (stage, error) = run(accept_against(untrusting_client));
        let failure = Failure::of(&error);
        assert_eq!(
            (stage, failure),
            (
                Stage::AfterClientHello,
                Failure::RefusedCertificate(AlertDescription::UnknownCA)
            ),
            "{error}"
        );
        assert!(failure.worth_noting(stage));
    }

    /// Plain HTTP sent into the tunnel is read as not TLS, so the note does not blame the CA.
    #[test]
    fn plain_http_in_the_tunnel_is_read_as_not_tls() {
        let (stage, error) = run(accept_against(|mut workload| async move {
            let _ = workload.write_all(b"GET / HTTP/1.1\r\n\r\n").await;
            let _ = workload.shutdown().await;
        }));
        let failure = Failure::of(&error);
        assert_eq!(failure, Failure::NotTls, "{error}");
        assert!(failure.worth_noting(stage));
    }

    /// A client that hangs up before its ClientHello, such as one that cancels right after the
    /// CONNECT's `200`, never saw the certificate, so it is not noted as distrusting it.
    #[test]
    fn a_client_that_hangs_up_before_its_client_hello_is_not_noted() {
        let (stage, error) = run(accept_against(|workload| async move { drop(workload) }));
        let failure = Failure::of(&error);
        assert_eq!(
            (stage, failure),
            (Stage::BeforeClientHello, Failure::ClosedEarly),
            "{error}"
        );
        assert!(!failure.worth_noting(stage));
    }

    /// A client that hangs up after its ClientHello saw the certificate, so it is noted as
    /// closing early, which is how some clients that distrust a certificate fail.
    #[test]
    fn a_client_that_hangs_up_after_its_client_hello_is_noted_as_closing_early() {
        let (stage, error) = run(accept_against(|mut workload| async move {
            let config = ClientConfig::builder()
                .with_root_certificates(RootCertStore::empty())
                .with_no_client_auth();
            let name = ServerName::try_from("example.com").unwrap();
            let mut client = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
            let mut hello = Vec::new();
            client.write_tls(&mut hello).unwrap();
            let _ = workload.write_all(&hello).await;
            // Read the server's reply, then hang up without answering it.
            let mut reply = [0; 1];
            let _ = tokio::io::AsyncReadExt::read(&mut workload, &mut reply).await;
        }));
        let failure = Failure::of(&error);
        assert_eq!(
            (stage, failure),
            (Stage::AfterClientHello, Failure::ClosedEarly),
            "{error}"
        );
        assert!(failure.worth_noting(stage));
    }

    /// A certificate verifier that refuses every certificate with `CertificateError`, so the
    /// client sends rustls's alert for that error after it sees the gateway's certificate.
    #[derive(Debug)]
    struct Refuses(
        rustls::CertificateError,
        Arc<rustls::crypto::CryptoProvider>,
    );

    impl rustls::client::danger::ServerCertVerifier for Refuses {
        fn verify_server_cert(
            &self,
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &[rustls::pki_types::CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Err(rustls::Error::InvalidCertificate(self.0.clone()))
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &self.1.signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.1.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.1.signature_verification_algorithms.supported_schemes()
        }
    }

    /// The gateway's failure against a client that refuses its certificate with `error`.
    fn refused_with(error: rustls::CertificateError) -> (Stage, io::Error) {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Refuses(error, provider)))
            .with_no_client_auth();
        run(accept_against(|workload| async move {
            let name = ServerName::try_from("example.com").unwrap();
            let _ = TlsConnector::from(Arc::new(config))
                .connect(name, workload)
                .await;
        }))
    }

    /// Each alert a client sends about the certificate is read as a refusal, not only
    /// `unknown_ca`: Go's crypto/tls, for one, refuses an unknown issuer with `bad_certificate`.
    #[test]
    fn every_certificate_alert_from_the_client_is_read_as_refusing_its_certificate() {
        use rustls::CertificateError as Refusal;
        for (refusal, alert) in [
            (Refusal::UnknownIssuer, AlertDescription::UnknownCA),
            (Refusal::NotValidForName, AlertDescription::BadCertificate),
            (
                Refusal::Other(rustls::OtherError(Arc::new(io::Error::other("no")))),
                AlertDescription::CertificateUnknown,
            ),
            (
                Refusal::InvalidPurpose,
                AlertDescription::UnsupportedCertificate,
            ),
            (Refusal::Expired, AlertDescription::CertificateExpired),
            (Refusal::Revoked, AlertDescription::CertificateRevoked),
        ] {
            let (stage, error) = refused_with(refusal);
            assert_eq!(
                (stage, Failure::of(&error)),
                (Stage::AfterClientHello, Failure::RefusedCertificate(alert)),
                "{error}"
            );
        }
    }

    /// An alert about something other than the certificate keeps its own kind, so its note names
    /// a version or cipher mismatch rather than the CA.
    #[test]
    fn a_non_certificate_alert_is_read_as_a_handshake_alert() {
        let (_, error) = refused_with(rustls::CertificateError::BadSignature);
        assert_eq!(
            Failure::of(&error),
            Failure::Alert(AlertDescription::DecryptError),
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
