//! Full end-to-end interception over real TLS (the goal test).
//!
//! Each scenario:
//! 1. **creates credentials** — a real `credentials::Vault` with an opaque phantom→real
//!    route and/or an AWS SigV4 route;
//! 2. **spins up the egress gateway** — a real `MitmInterceptor` bound to a localhost port, driving a
//!    `CapabilitySet` set and (where authorization matters) a `FixedPolicy` stand-in for the Cedar
//!    PDP wired through the `EffectInterceptor` seam, configured to trust a local TLS upstream's CA (the
//!    additive trust bundle);
//! 3. **sends a network request** — a real TLS workload client `CONNECT`s through the proxy, completes
//!    the TLS handshake against the proxy's ephemeral leaf, and sends an HTTPS request;
//! 4. **has it get intercepted** — TLS is terminated, the phantom is swapped for the real secret (or
//!    the request is SigV4-signed / policy-denied), and the (possibly rewritten)
//!    request reaches the upstream, which records exactly what it saw on the wire.
//!
//! **Who decides what.** Authorization is the PDP's alone, reached through `EffectInterceptor`; the
//! `FixedPolicy` below is the test's stand-in for it. `CapabilitySet` only mutates and may deny on a
//! credential **integrity** failure (phantom mismatch / missing phantom).
//!
//! Positive scenarios prove the swap/sign actually reach the upstream with the real secret and the
//! phantom gone; negative scenarios prove the fail-closed doors (policy deny, missing/mismatched
//! phantom deny) block before the upstream ever sees the request. The
//! real secret is asserted **absent** from the audit log throughout.
//!
//! Requires the default-on `tls-intercept` feature.

#![cfg(feature = "tls-intercept")]

mod harness;

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use credentials::{
    Backend, DestinationPattern, InjectMode, Locator, PhantomCheck, RouteSpec, Vault, VaultConfig,
};
use egress_gateway::{
    AuditDecision, BackendDial, CapabilitySet, CredentialCapability, EffectAttempt,
    EffectInterceptor, EffectOutcome, EffectPermit, HttpPathContext, MitmConfig, MitmInterceptor,
    StubEmitter,
};

use harness::{SeenRequest, TlsUpstream, WorkloadClient};

// ============================================================================================
// The PDP stand-in: authorization arrives ONLY through the EffectInterceptor seam
// ============================================================================================

/// A test stand-in for the Cedar PDP, reached through the one seam this crate uses for authorization.
///
/// `allowed_hosts` is the whole policy: a `Connect` attempt to a listed host is permitted, anything else
/// is `PermissionDenied` — which the adapter turns into a 403 without opening a socket. Request/response
/// effects are permitted, since these scenarios exercise host-level authorization. This mirrors how the
/// real `policy` crate plugs in (that crate depends on this one, never the reverse).
struct FixedPolicy {
    allowed_hosts: Vec<String>,
    reads_path: bool,
}

impl FixedPolicy {
    fn allowing(hosts: &[&str]) -> Arc<Self> {
        Arc::new(Self {
            allowed_hosts: hosts.iter().map(|h| (*h).to_string()).collect(),
            reads_path: false,
        })
    }

    /// Permit `host`, with a rule whose answer depends on the request path.
    fn reading_the_path_on(host: &str) -> Arc<Self> {
        Arc::new(Self {
            allowed_hosts: vec![host.to_string()],
            reads_path: true,
        })
    }

    /// Permit nothing, so an unauthorized host is refused.
    fn denying_all() -> Arc<Self> {
        Arc::new(Self {
            allowed_hosts: Vec::new(),
            reads_path: false,
        })
    }
}

impl EffectInterceptor for FixedPolicy {
    fn check_ambiguous_http_path(&self, _request: HttpPathContext<'_>) -> io::Result<()> {
        if self.reads_path {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the test policy reads the path",
            ));
        }
        Ok(())
    }

    fn intercept(&self, attempt: &EffectAttempt<'_>) -> io::Result<Box<dyn EffectPermit>> {
        if let EffectAttempt::Resolve { host, .. } | EffectAttempt::Connect { host, .. } = attempt
            && !self
                .allowed_hosts
                .iter()
                .any(|h| h.eq_ignore_ascii_case(host))
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "denied by test policy",
            ));
        }
        Ok(Box::new(NoopPermit))
    }
}

struct NoopPermit;

impl EffectPermit for NoopPermit {
    fn record_outcome(self: Box<Self>, _outcome: EffectOutcome) -> io::Result<()> {
        Ok(())
    }
    fn mark_indeterminate(self: Box<Self>) {}
}

// ============================================================================================
// Credential-store construction ("create credentials")
// ============================================================================================

/// Place `secret` in a uniquely-named environment variable and return its `env://` locator.
///
/// The vault's source set is sealed, so a test cannot inject a stub source
/// from outside the crate — it declares a real `env://` route instead, which is also what an operator
/// writes. The variable name is unique per call so concurrently-running tests cannot collide.
fn env_locator(secret: &str) -> Locator {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let name = format!(
        "EGRESS_PROXY_TEST_SECRET_{}",
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    // SAFETY: the name is unique to this call, so no other test reads or writes it. The variable
    // outlives the test deliberately — the vault resolves it once at open.
    unsafe { std::env::set_var(&name, secret) };
    Locator::parse_uri(&format!("env://{name}")).unwrap()
}

/// Build a store with one opaque header route for `host:port`; returns the store + the minted phantom.
fn opaque_store(host: &str, port: u16, secret: &'static str) -> (Arc<Vault>, String) {
    opaque_store_for(pat(host, port), secret)
}

/// Build a store with one opaque header route for `pattern`; returns the store + the minted phantom.
fn opaque_store_for(pattern: DestinationPattern, secret: &'static str) -> (Arc<Vault>, String) {
    let opened = Vault::open(VaultConfig::new(Backend::local(), "tenant").route(
        RouteSpec::opaque(
            pattern,
            env_locator(secret),
            InjectMode::header("Bearer {}".to_string(), None).expect("a valid header placement"),
        ),
    ))
    .unwrap();
    let phantom = opened.phantoms()[0].token().to_string();
    (Arc::new(opened.into_vault()), phantom)
}

/// An opaque store like [`opaque_store`], but with the route in `advisory` placeholder-check mode.
fn advisory_store(host: &str, port: u16, secret: &'static str) -> Arc<Vault> {
    let opened = Vault::open(
        VaultConfig::new(Backend::local(), "tenant").route(
            RouteSpec::opaque(
                pat(host, port),
                env_locator(secret),
                InjectMode::header("Bearer {}".to_string(), None)
                    .expect("a valid header placement"),
            )
            .phantom_check(PhantomCheck::Advisory),
        ),
    )
    .unwrap();
    Arc::new(opened.into_vault())
}

/// A backend store for `host:port`: ONE vault holding both a strip-phantom route (the destination
/// secret) and a box-owned route (the backend token), exactly as the box opens a backend entry.
fn backend_store(host: &str, port: u16, backend_secret: &'static str) -> Arc<Vault> {
    let header = || InjectMode::header("Bearer {}".to_string(), None).expect("a valid placement");
    let opened = Vault::open(
        VaultConfig::new(Backend::local(), "tenant")
            .route(RouteSpec::strip_phantom(pat(host, port), header()))
            .route(RouteSpec::box_owned(
                pat(host, port),
                env_locator(backend_secret),
                header(),
            )),
    )
    .expect("the backend vault opens");
    Arc::new(opened.into_vault())
}

/// A `host:port` destination pattern (the test upstream is on an ephemeral port, so patterns must
/// carry the exact port — the matcher's default web-port inference only covers 443/80).
fn pat(host: &str, port: u16) -> DestinationPattern {
    DestinationPattern::parse(&format!("{host}:{port}")).unwrap()
}

/// Independently recompute the SigV4 signature over the request `seen` received — a separate
/// implementation from the box's signer (`ring` HMAC/SHA-256) — so a test can assert the box signed
/// exactly those bytes (the backend `Host`, the forwarded path, and the body). `credential` and
/// `signed_headers` are the values parsed from the box's `Authorization`.
fn recompute_sigv4(
    seen: &SeenRequest,
    secret: &str,
    credential: &str,
    signed_headers: &str,
    body: &[u8],
) -> String {
    use ring::{digest, hmac};

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
    fn sha256_hex(data: &[u8]) -> String {
        hex(digest::digest(&digest::SHA256, data).as_ref())
    }
    fn sign(key: &[u8], data: &[u8]) -> Vec<u8> {
        hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data)
            .as_ref()
            .to_vec()
    }

    // The request line the upstream received: "METHOD TARGET HTTP/1.1".
    let mut line = seen.raw.lines().next().expect("a request line").split(' ');
    let method = line.next().expect("a method");
    let target = line.next().expect("a target");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    // scope = date/region/service/aws4_request (everything after the access-key id).
    let scope = credential.split_once('/').expect("a credential scope").1;
    let mut scope_parts = scope.split('/');
    let date = scope_parts.next().expect("a date");
    let region = scope_parts.next().expect("a region");
    let service = scope_parts.next().expect("a service");
    let amz_date = seen.header("x-amz-date").expect("an x-amz-date");

    // Canonical headers over the signed header names, sorted, as `name:trimmed-value\n`.
    let mut names: Vec<&str> = signed_headers.split(';').collect();
    names.sort_unstable();
    let canonical_headers: String = names
        .iter()
        .map(|name| format!("{name}:{}\n", seen.header(name).unwrap_or_default()))
        .collect();
    let signed = names.join(";");

    let canonical_request = format!(
        "{method}\n{path}\n{query}\n{canonical_headers}\n{signed}\n{}",
        sha256_hex(body)
    );
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_date = sign(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k_region = sign(&k_date, region.as_bytes());
    let k_service = sign(&k_region, service.as_bytes());
    let k_signing = sign(&k_service, b"aws4_request");
    hex(&sign(&k_signing, string_to_sign.as_bytes()))
}

/// The proxy's TCP port. Every scenario in this file drives the default TCP transport, so
/// `port()` (now `Option<u16>` after the AF_UNIX-pin migration) is always `Some` here; a `None`
/// would mean a test wired up the AF_UNIX pin by mistake, so unwrap with a pointed message.
fn proxy_port(handle: &egress_gateway::MitmHandle) -> u16 {
    handle.port().expect("TCP-mode test always has a port")
}

/// Start the gateway trusting `upstream`'s CA, pinning `host` to loopback so the workload can address
/// the upstream by name, with the given credential mutators and PDP. Returns the handle.
fn start_gateway(
    host: &str,
    upstream: &TlsUpstream,
    controls: CapabilitySet,
    policy: Arc<FixedPolicy>,
) -> egress_gateway::MitmHandle {
    let config = MitmConfig {
        upstream_ca_pems: vec![upstream.ca_pem()],
        dns_overrides: vec![(host.to_string(), "127.0.0.1".parse().unwrap())],
        ..MitmConfig::default()
    };
    let records = Box::new(RECORDS.with(Clone::clone));
    MitmInterceptor::start_with(config, controls, policy, records, None).unwrap()
}

thread_local! {
    /// The decision records of the gateways this test thread starts.
    static RECORDS: StubEmitter = StubEmitter::new();
}

/// The decision records of this test's gateways.
fn records() -> Vec<egress_gateway::EgressDecision> {
    RECORDS.with(StubEmitter::records)
}

// ============================================================================================
// POSITIVE: opaque phantom→real swap reaches the upstream over TLS
// ============================================================================================

#[test]
fn opaque_swap_reaches_upstream_with_real_secret() {
    // (2) upstream first (its ephemeral port scopes the route patterns)
    let host = "api.stripe.test";
    let upstream = TlsUpstream::start(host);
    let port = upstream.port();

    // (1) credentials — an opaque phantom→real route for host:port
    let (store, phantom) = opaque_store(host, port, "sk_live_REALSECRET");

    // gateway: the PDP authorizes the host; the credential control performs the swap.
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

    // (3) workload sends an HTTPS request carrying the PHANTOM token through the proxy
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request(
        "GET",
        "/v1/charges",
        &[("Authorization", &format!("Bearer {phantom}"))],
        b"",
    );
    let status = client.read_status();

    // (4) interception: the upstream received the REAL secret, never the phantom
    let seen = upstream.last_request();
    assert_eq!(status, 200, "the swapped request succeeded end-to-end");
    assert_eq!(
        seen.header("authorization").as_deref(),
        Some("Bearer sk_live_REALSECRET"),
        "the upstream saw the real secret, injected at the boundary"
    );
    assert!(
        !seen.raw.contains(&phantom),
        "the phantom token must not survive to the upstream"
    );

    // The real secret must not appear anywhere in the decision records.
    for record in records() {
        assert!(!format!("{record:?}").contains("sk_live_REALSECRET"));
    }
}

// ============================================================================================
// POSITIVE: a backend re-route presents the backend on the wire, policy judges the original
// ============================================================================================

#[test]
fn a_backend_reroute_presents_the_backend_and_judges_the_original() {
    // The backend is the recording upstream, addressed by its own host so its certificate matches
    // the SNI the gateway sends. The original destination is a different host the workload names.
    let backend_host = "gw.example.test";
    let upstream = TlsUpstream::start(backend_host);
    let port = upstream.port();
    let original = "api.github.test";

    // One control on the original destination: a single vault holds both the strip-phantom route
    // (the destination secret, whose placeholder is removed) and the box-owned route (the backend
    // token, attached by the box). On the same `Authorization` header the backend token wins.
    let controls = CapabilitySet::new(vec![CredentialCapability::new(
        pat(original, port),
        backend_store(original, port, "gw-token-SECRET"),
    )]);

    let config = MitmConfig {
        upstream_ca_pems: vec![upstream.ca_pem()],
        // The BACKEND host resolves to the upstream; the original is never resolved.
        dns_overrides: vec![(backend_host.to_string(), "127.0.0.1".parse().unwrap())],
        backends: vec![(
            pat(original, port),
            BackendDial {
                host: backend_host.to_string(),
                port,
                tls: true,
                path_prefix: "/github".to_string(),
            },
        )],
        ..MitmConfig::default()
    };
    // Policy authorizes the ORIGINAL host only.
    // See docs/design/decisions.md#a-re-route-is-authorized-on-the-original-destination.
    let emitter = Box::new(RECORDS.with(Clone::clone));
    let handle = MitmInterceptor::start_with(
        config,
        controls,
        FixedPolicy::allowing(&[original]),
        emitter,
        None,
    )
    .unwrap();

    // The workload CONNECTs to the original host and sends GET /zen presenting its destination
    // placeholder on Authorization (the strip-phantom route provisions it).
    let mut client = WorkloadClient::connect(proxy_port(&handle), original, port);
    client.send_request(
        "GET",
        "/zen",
        &[("Authorization", "Bearer strands_box_workloadphantom")],
        b"",
    );
    let status = client.read_status();
    let seen = upstream.last_request();

    assert_eq!(status, 200, "the re-routed request succeeded end-to-end");
    // On the wire the backend sees its own host (with the non-default port) and the joined path.
    assert_eq!(
        seen.header("host"),
        Some(format!("{backend_host}:{port}")),
        "the backend receives its own Host, not the original destination"
    );
    assert!(
        seen.raw.starts_with("GET /github/zen "),
        "the backend path prefix joins in front of the agent path: {:?}",
        seen.raw.lines().next()
    );
    // The backend token won on Authorization; the workload's destination placeholder was stripped.
    assert_eq!(
        seen.header("authorization").as_deref(),
        Some("Bearer gw-token-SECRET"),
        "the backend credential reaches the backend"
    );
    assert!(
        !seen.raw.contains("strands_box_workloadphantom"),
        "the destination placeholder is stripped and never rides to the backend"
    );
    // Policy judged the ORIGINAL destination, never the backend host.
    assert!(
        records().iter().any(|r| r.host == original),
        "policy and audit judge the original destination"
    );
    assert!(
        !records().iter().any(|r| r.host == backend_host),
        "the backend host is never what policy judges"
    );
}

/// A PLAIN-HTTP workload leg re-routed to an `https` backend is refused by the plaintext-credential
/// floor, because the floor reads the WORKLOAD transport — not the backend leg. A credential-matched
/// request on a plaintext workload connection is refused whatever scheme the backend leg uses.
#[test]
fn a_plain_workload_to_an_https_backend_is_refused_by_the_floor() {
    let backend_host = "gw.example.test";
    let upstream = TlsUpstream::start(backend_host);
    let port = upstream.port();
    let original = "api.github.test";

    let controls = CapabilitySet::new(vec![CredentialCapability::new(
        pat(original, port),
        backend_store(original, port, "gw-token-SECRET"),
    )]);
    let config = MitmConfig {
        upstream_ca_pems: vec![upstream.ca_pem()],
        dns_overrides: vec![(backend_host.to_string(), "127.0.0.1".parse().unwrap())],
        backends: vec![(
            pat(original, port),
            BackendDial {
                host: backend_host.to_string(),
                port,
                tls: true,
                path_prefix: "/github".to_string(),
            },
        )],
        ..MitmConfig::default()
    };
    let emitter = Box::new(RECORDS.with(Clone::clone));
    let handle = MitmInterceptor::start_with(
        config,
        controls,
        FixedPolicy::allowing(&[original]),
        emitter,
        None,
    )
    .unwrap();

    // The workload connects in PLAIN HTTP (absolute-form request line), not CONNECT.
    let reply = plain_exchange(
        proxy_port(&handle),
        &format!(
            "GET http://{original}:{port}/zen HTTP/1.1\r\nHost: {original}:{port}\r\n\
             Authorization: Bearer strands_box_workloadphantom\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(
        reply.starts_with("HTTP/1.1 403"),
        "a credential-matched plaintext workload leg is refused whatever the backend scheme: {reply:?}"
    );
    let reasons = format!("{:?}", records());
    assert!(
        reasons.contains("a secret must ride TLS"),
        "the plaintext-credential floor fired on the workload transport: {reasons}"
    );
}

// ============================================================================================
// POSITIVE: a backend `auth` of aws:// is SigV4-signed over the BACKEND host, after the rewrite
// ============================================================================================

/// A re-route whose backend `auth` is `aws://` signs the request the backend receives: the signature
/// scope and `Host` are the backend's, derived from the backend host, computed after the rewrite.
#[test]
fn a_backend_aws_auth_signs_over_the_backend_host() {
    let _env = harness::AwsEnvGuard::set(
        "AKIDEXAMPLE",
        "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        None,
    );
    // The backend is a Bedrock AgentCore Gateway host, which signs as `bedrock-agentcore`.
    let backend_host = "gw.gateway.bedrock-agentcore.us-east-1.amazonaws.com";
    let upstream = TlsUpstream::start(backend_host);
    let port = upstream.port();
    let original = "api.github.test";

    // The signed route is keyed on the BACKEND host: the gateway's post-rewrite signing presents a
    // backend `Outbound`, so it matches here and signs over the backend host. The capability is
    // registered under the ORIGINAL destination, exactly as the box registers a backend vault.
    let aws_auth = Locator::structured(
        [("source".to_string(), "aws".to_string())]
            .into_iter()
            .collect(),
    )
    .unwrap();
    let store = Arc::new(
        Vault::open(
            VaultConfig::new(Backend::local(), "t").route(
                RouteSpec::signed_aws(pat(backend_host, port), aws_auth)
                    .aws_scope("bedrock-agentcore", "us-east-1"),
            ),
        )
        .unwrap()
        .into_vault(),
    );
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(original, port), store)]);

    let config = MitmConfig {
        upstream_ca_pems: vec![upstream.ca_pem()],
        dns_overrides: vec![(backend_host.to_string(), "127.0.0.1".parse().unwrap())],
        backends: vec![(
            pat(original, port),
            BackendDial {
                host: backend_host.to_string(),
                port,
                tls: true,
                path_prefix: "/github".to_string(),
            },
        )],
        ..MitmConfig::default()
    };
    let emitter = Box::new(RECORDS.with(Clone::clone));
    let handle = MitmInterceptor::start_with(
        config,
        controls,
        FixedPolicy::allowing(&[original]),
        emitter,
        None,
    )
    .unwrap();

    // The workload names the original host and presents no credential; the box signs the backend leg.
    let mut client = WorkloadClient::connect(proxy_port(&handle), original, port);
    client.send_request("GET", "/zen", &[], b"");
    let status = client.read_status();
    let seen = upstream.last_request();

    assert_eq!(status, 200, "the signed re-route succeeded end-to-end");
    assert_eq!(
        seen.header("host"),
        Some(format!("{backend_host}:{port}")),
        "the backend receives its own Host, which the signature covers"
    );
    assert!(
        seen.raw.starts_with("GET /github/zen "),
        "the backend path prefix joins the agent path: {:?}",
        seen.raw.lines().next()
    );
    let authz = seen
        .header("authorization")
        .expect("a SigV4 signature over the backend");
    assert!(
        authz.starts_with("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/"),
        "signed with the vault creds: {authz}"
    );
    assert!(
        authz.contains("/us-east-1/bedrock-agentcore/aws4_request"),
        "service/region derived from the BACKEND host: {authz}"
    );
    assert!(
        seen.header("x-amz-date").is_some(),
        "a signing date reaches the backend"
    );
    assert!(
        !seen.raw.contains("wJalrXUtnFEMI"),
        "the secret key never reaches the wire"
    );
    // The main claim: the signature is a VALID SigV4 over exactly the bytes the backend received —
    // the backend `Host`, the prefixed `/github/zen` path, and the body. Independently recompute it
    // (a separate SigV4 implementation using `ring`) over the received request with the known test
    // secret, and assert it equals the signature the box produced. This fails if the box signed a
    // different path (e.g. the unprefixed `/zen`), a different host, or a different body than it sent.
    let field = |key: &str| {
        authz
            .split(',')
            .find_map(|part| {
                part.find(key)
                    .map(|i| part[i + key.len()..].trim().to_string())
            })
            .unwrap_or_else(|| panic!("the Authorization names {key}: {authz}"))
    };
    let recomputed = recompute_sigv4(
        &seen,
        "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        &field("Credential="),
        &field("SignedHeaders="),
        b"",
    );
    assert_eq!(
        field("Signature="),
        recomputed,
        "the box's signature must be a valid SigV4 over the bytes the backend received"
    );
    // Policy judged the ORIGINAL host, never the backend.
    assert!(
        records().iter().any(|r| r.host == original),
        "policy judges the original destination"
    );
    assert!(
        !records().iter().any(|r| r.host == backend_host),
        "the backend host is never what policy judges"
    );
}

// ============================================================================================
// NEGATIVE: a signed upstream that echoes the signing credentials does not leak them
// ============================================================================================

/// The session token, holding `/`, `+`, and `=` so its percent-encoding differs from its text.
const ECHO_TOKEN: &str = "FwoGZXIvYXdzEExampleSession/Token+Value==";
const ECHO_KEY_ID: &str = "ASIAECHOEXAMPLE";

/// The bytes of `value` as S3 writes them in `<CanonicalRequestBytes>`.
fn s3_hex(value: &str) -> String {
    value
        .bytes()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// An upstream answering every request as S3 answers a signature it cannot verify: a 403 whose
/// body echoes the received security token as text and as hex bytes, and the access key id.
fn signature_mismatch_upstream(host: &str) -> TlsUpstream {
    echo_upstream(host, "403 Forbidden")
}

/// An upstream answering every request with `status` and a body that echoes the received security
/// token as text and as hex bytes, and the access key id.
fn echo_upstream(host: &str, status: &'static str) -> TlsUpstream {
    TlsUpstream::start_custom(host, move |tls, request| {
        use std::io::Write as _;
        let token = request
            .header("x-amz-security-token")
            .expect("a signed request carries the session token");
        let authorization = request.header("authorization").unwrap_or_default();
        let key_id = authorization
            .split("Credential=")
            .nth(1)
            .and_then(|rest| rest.split('/').next())
            .unwrap_or_default()
            .to_string();
        let canonical = format!("x-amz-security-token:{token}\n");
        let body = format!(
            "<Error><Code>SignatureDoesNotMatch</Code><AWSAccessKeyId>{key_id}</AWSAccessKeyId>\
             <CanonicalRequest>{canonical}</CanonicalRequest>\
             <CanonicalRequestBytes>{}</CanonicalRequestBytes></Error>",
            s3_hex(&canonical)
        );
        write!(
            tls,
            "HTTP/1.1 {status}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        tls.flush().unwrap();
    })
}

/// Assert that `response` reached the workload with no form of the signing credentials.
fn assert_no_signing_credential(response: &str) {
    assert!(
        response.contains("SignatureDoesNotMatch"),
        "the upstream's error reached the workload: {response}"
    );
    for (form, leaked) in [
        ("token text", ECHO_TOKEN.to_string()),
        ("token hex", s3_hex(ECHO_TOKEN)),
        ("key id", ECHO_KEY_ID.to_string()),
    ] {
        assert!(!response.contains(&leaked), "the {form} leaked: {response}");
    }
}

/// The reported bypass: a signed route's `SignatureDoesNotMatch` echo of the canonical request is
/// scrubbed before it reaches the workload.
#[test]
fn a_signed_route_echo_of_the_signing_credentials_is_redacted() {
    let _env = harness::AwsEnvGuard::set(
        ECHO_KEY_ID,
        "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        Some(ECHO_TOKEN),
    );
    let host = "s3.us-east-1.amazonaws.com";
    let upstream = signature_mismatch_upstream(host);
    let port = upstream.port();
    let aws_auth = Locator::structured(
        [("source".to_string(), "aws".to_string())]
            .into_iter()
            .collect(),
    )
    .unwrap();
    let store = Arc::new(
        Vault::open(
            VaultConfig::new(Backend::local(), "t")
                .route(RouteSpec::signed_aws(pat(host, port), aws_auth)),
        )
        .unwrap()
        .into_vault(),
    );
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

    let mut client = WorkloadClient::connect_to_ip(proxy_port(&handle), host, port);
    client.send_request("GET", "/?x=%2F", &[], b"");
    let response = client.read_response();

    assert_eq!(
        upstream.request_count(),
        1,
        "the signed request reached the upstream"
    );
    assert_no_signing_credential(&response);
}

/// A success response from a signed route is scanned for the credentials' text, and not for their
/// hex bytes, so a streamed reply holds back only a text-sized tail.
#[test]
fn a_signed_route_success_response_is_scanned_for_the_text_forms_only() {
    let _env = harness::AwsEnvGuard::set(
        ECHO_KEY_ID,
        "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        Some(ECHO_TOKEN),
    );
    let host = "s3.us-east-1.amazonaws.com";
    let upstream = echo_upstream(host, "200 OK");
    let port = upstream.port();
    let aws_auth = Locator::structured(
        [("source".to_string(), "aws".to_string())]
            .into_iter()
            .collect(),
    )
    .unwrap();
    let store = Arc::new(
        Vault::open(
            VaultConfig::new(Backend::local(), "t")
                .route(RouteSpec::signed_aws(pat(host, port), aws_auth)),
        )
        .unwrap()
        .into_vault(),
    );
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

    let mut client = WorkloadClient::connect_to_ip(proxy_port(&handle), host, port);
    client.send_request("GET", "/", &[], b"");
    let response = client.read_response();

    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(
        !response.contains(ECHO_TOKEN),
        "the token text leaked: {response}"
    );
    assert!(
        !response.contains(ECHO_KEY_ID),
        "the key id leaked: {response}"
    );
    assert!(
        response.contains(&s3_hex(ECHO_TOKEN)),
        "a success response is not scanned for the hex bytes: {response}"
    );
}

/// A re-route whose backend `auth` is `aws://` scrubs the backend's echo of its signing credentials.
#[test]
fn a_backend_echo_of_its_signing_credentials_is_redacted() {
    let _env = harness::AwsEnvGuard::set(
        ECHO_KEY_ID,
        "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        Some(ECHO_TOKEN),
    );
    let backend_host = "gw.gateway.bedrock-agentcore.us-east-1.amazonaws.com";
    let upstream = signature_mismatch_upstream(backend_host);
    let port = upstream.port();
    let original = "api.github.test";
    let aws_auth = Locator::structured(
        [("source".to_string(), "aws".to_string())]
            .into_iter()
            .collect(),
    )
    .unwrap();
    let store = Arc::new(
        Vault::open(
            VaultConfig::new(Backend::local(), "t").route(
                RouteSpec::signed_aws(pat(backend_host, port), aws_auth)
                    .aws_scope("bedrock-agentcore", "us-east-1"),
            ),
        )
        .unwrap()
        .into_vault(),
    );
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(original, port), store)]);
    let config = MitmConfig {
        upstream_ca_pems: vec![upstream.ca_pem()],
        dns_overrides: vec![(backend_host.to_string(), "127.0.0.1".parse().unwrap())],
        backends: vec![(
            pat(original, port),
            BackendDial {
                host: backend_host.to_string(),
                port,
                tls: true,
                path_prefix: "/github".to_string(),
            },
        )],
        ..MitmConfig::default()
    };
    let emitter = Box::new(RECORDS.with(Clone::clone));
    let handle = MitmInterceptor::start_with(
        config,
        controls,
        FixedPolicy::allowing(&[original]),
        emitter,
        None,
    )
    .unwrap();

    let mut client = WorkloadClient::connect(proxy_port(&handle), original, port);
    client.send_request("GET", "/zen", &[], b"");
    let response = client.read_response();

    assert_eq!(
        upstream.request_count(),
        1,
        "the signed request reached the backend"
    );
    assert_no_signing_credential(&response);
}

// ============================================================================================
// NEGATIVE: a re-route does not open a Host pivot; the binding check runs before the rewrite
// ============================================================================================

#[test]
fn a_backend_reroute_still_refuses_a_host_pivot() {
    let backend_host = "gw.example.test";
    let upstream = TlsUpstream::start(backend_host);
    let port = upstream.port();
    let original = "api.github.test";
    let before = upstream.request_count();

    let config = MitmConfig {
        upstream_ca_pems: vec![upstream.ca_pem()],
        dns_overrides: vec![(backend_host.to_string(), "127.0.0.1".parse().unwrap())],
        backends: vec![(
            pat(original, port),
            BackendDial {
                host: backend_host.to_string(),
                port,
                tls: true,
                path_prefix: "/github".to_string(),
            },
        )],
        ..MitmConfig::default()
    };
    let emitter = Box::new(RECORDS.with(Clone::clone));
    let handle = MitmInterceptor::start_with(
        config,
        CapabilitySet::default(),
        FixedPolicy::allowing(&[original]),
        emitter,
        None,
    )
    .unwrap();

    // The workload CONNECTs to the original, then sends an inner request whose Host names a
    // DIFFERENT authority. The binding check must refuse it, before any backend Host rewrite.
    let mut client = WorkloadClient::connect(proxy_port(&handle), original, port);
    client.send_request_with_authority("GET", "/zen", "evil.example.test", &[], b"");
    let status = client.read_status();

    assert_ne!(status, 200, "a Host pivot is refused, not forwarded");
    assert_eq!(
        upstream.request_count(),
        before,
        "the pivot never reached the backend"
    );
}

/// A gateway that re-routes `original` to the recording `upstream` under `path_prefix`.
fn start_reroute(
    upstream: &TlsUpstream,
    original: &str,
    path_prefix: &str,
) -> egress_gateway::MitmHandle {
    let backend_host = "gw.example.test";
    let port = upstream.port();
    let config = MitmConfig {
        upstream_ca_pems: vec![upstream.ca_pem()],
        dns_overrides: vec![(backend_host.to_string(), "127.0.0.1".parse().unwrap())],
        backends: vec![(
            pat(original, port),
            BackendDial {
                host: backend_host.to_string(),
                port,
                tls: true,
                path_prefix: path_prefix.to_string(),
            },
        )],
        ..MitmConfig::default()
    };
    let emitter = Box::new(RECORDS.with(Clone::clone));
    MitmInterceptor::start_with(
        config,
        CapabilitySet::default(),
        FixedPolicy::allowing(&[original]),
        emitter,
        None,
    )
    .unwrap()
}

/// A re-routed path that a backend could fold out of its prefix is refused before it reaches the
/// backend.
#[test]
fn a_backend_reroute_refuses_a_path_that_could_escape_the_prefix() {
    let original = "api.github.test";
    for path in [
        "/..%2Fslack/secret",
        "/..%5Cslack/secret",
        "/..;/slack/secret",
        "/.../slack/secret",
        "/..%20/slack/secret",
        "/%252e%252e/slack/secret",
        "/..%252Fslack/secret",
        "/..%255Cslack/secret",
        "/..%C0%AFslack/secret",
        "/..%00/slack/secret",
        "/..%7F/slack/secret",
        "/..%3B/slack/secret",
        "/..%3F/slack/secret",
        "/..%23/slack/secret",
        "/..::$INDEX_ALLOCATION/slack/secret",
        "/..+/slack/secret",
        "/..%2B/slack/secret",
        "/..\\slack/secret",
        "/+..+/slack/secret",
        "/%2B..%2B/slack/secret",
    ] {
        let upstream = TlsUpstream::start("gw.example.test");
        let handle = start_reroute(&upstream, original, "/github");
        let before = upstream.request_count();

        let mut client = WorkloadClient::connect(proxy_port(&handle), original, upstream.port());
        client.send_request("GET", path, &[], b"");
        let status = client.read_status();

        assert_eq!(status, 403, "{path:?} under a prefix is refused");
        assert_eq!(
            upstream.request_count(),
            before,
            "{path:?} never reached the backend"
        );
    }
}

/// Where a key is limited to a path, or a rule reads the path, a path that servers split in more than
/// one way is refused before the key is attached. Otherwise the server receives that path unchanged.
#[test]
fn a_path_that_servers_split_differently_is_refused_where_a_key_or_a_rule_reads_the_path() {
    let host = "labels.example.test";
    for path in [
        "/cards/blue//green",
        "/cards/blue%2Fgreen",
        "/cards/blue;v=1",
        "/cards/blue%3Bv=1",
        "/cards/blue%5Cgreen",
        "/cards/blue%252Fgreen",
    ] {
        for (limit, policy, status) in [
            ("/cards/", FixedPolicy::allowing(&[host]), 403),
            ("", FixedPolicy::reading_the_path_on(host), 403),
            ("", FixedPolicy::allowing(&[host]), 200),
        ] {
            let upstream = TlsUpstream::start(host);
            let port = upstream.port();
            let pattern = DestinationPattern::parse(&format!("{host}:{port}{limit}")).unwrap();
            let (store, phantom) = opaque_store_for(pattern.clone(), "sample-label");
            let controls = CapabilitySet::new(vec![CredentialCapability::new(pattern, store)]);
            let handle = start_gateway(host, &upstream, controls, policy);
            let before = upstream.request_count();

            let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
            let placeholder = format!("Bearer {phantom}");
            client.send_request("GET", path, &[("Authorization", &placeholder)], b"");
            assert_eq!(
                client.read_status(),
                status,
                "{path} with a key on {host}{limit}"
            );

            if status == 403 {
                assert_eq!(
                    upstream.request_count(),
                    before,
                    "{path} never left the box"
                );
            } else {
                let seen = upstream.last_request();
                assert!(
                    seen.raw.starts_with(&format!("GET {path} ")),
                    "{}",
                    seen.raw
                );
                assert_eq!(
                    seen.header("authorization").as_deref(),
                    Some("Bearer sample-label")
                );
            }
        }
    }
}

/// A key limited to a path attaches where the path spells a character as it is or as its escape,
/// and the server receives the workload's spelling.
#[test]
fn a_path_limited_key_attaches_to_a_path_whose_characters_are_spelled_as_escapes() {
    let host = "labels.example.test";
    let upstream = TlsUpstream::start(host);
    let port = upstream.port();
    let route = DestinationPattern::parse(&format!("{host}:{port}/@cards/")).unwrap();
    let (store, phantom) = opaque_store_for(route.clone(), "sample-label");
    let handle = start_gateway(
        host,
        &upstream,
        CapabilitySet::new(vec![CredentialCapability::new(route, store)]),
        FixedPolicy::allowing(&[host]),
    );
    for path in ["/@cards/v1:0", "/%40cards/v1%3A0"] {
        let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
        let placeholder = format!("Bearer {phantom}");
        client.send_request("GET", path, &[("Authorization", &placeholder)], b"");
        assert_eq!(client.read_status(), 200, "{path}");

        let seen = upstream.last_request();
        assert!(
            seen.raw.starts_with(&format!("GET {path} ")),
            "{}",
            seen.raw
        );
        assert_eq!(
            seen.header("authorization").as_deref(),
            Some("Bearer sample-label"),
            "{path}"
        );
    }
}

/// A re-route with no path prefix forwards a double-encoded separator, because no join exists.
#[test]
fn a_backend_reroute_without_a_prefix_forwards_a_double_encoded_separator() {
    let original = "api.github.test";
    let upstream = TlsUpstream::start("gw.example.test");
    let handle = start_reroute(&upstream, original, "");
    let before = upstream.request_count();

    let mut client = WorkloadClient::connect(proxy_port(&handle), original, upstream.port());
    client.send_request("GET", "/a%252Fb", &[], b"");
    let status = client.read_status();

    assert_eq!(status, 200, "a prefix-less backend forwards the path");
    assert_eq!(upstream.request_count(), before + 1);
    assert!(
        upstream.last_request().raw.starts_with("GET /a%252Fb "),
        "the backend receives the path unchanged"
    );
}

// ============================================================================================
// POSITIVE: chunked request and response bodies cross the real TLS interception path
// ============================================================================================

#[test]
fn chunked_http1_is_normalized_across_tls_interception() {
    let host = "stream.test";
    let upstream = TlsUpstream::start_chunked(host);
    let port = upstream.port();
    // An empty mutator set: nothing to inject. The PDP authorizes; installing an effect interceptor
    // forces HTTP visibility, so the L7 legs still run.
    let handle = start_gateway(
        host,
        &upstream,
        CapabilitySet::default(),
        FixedPolicy::allowing(&[host]),
    );

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_chunked_request("POST", "/responses", b"chunked-request");
    let response = client.read_response();

    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200 OK"));
    assert_eq!(body, "mantle-stream-ok");
    assert_eq!(
        harness::header_value(head, "transfer-encoding"),
        Some("chunked")
    );
    assert_eq!(harness::header_value(head, "connection"), Some("close"));
    for removed in ["content-length", "x-upstream-hop", "trailer"] {
        assert_eq!(harness::header_value(head, removed), None);
    }
    let seen = upstream.last_request();
    assert!(seen.raw.ends_with("chunked-request"));
    assert_eq!(seen.header("content-length").as_deref(), Some("15"));
    assert_eq!(seen.header("connection").as_deref(), Some("close"));
    for removed in ["transfer-encoding", "x-client-hop", "trailer"] {
        assert_eq!(
            seen.header(removed),
            None,
            "{removed} must not cross the client-to-upstream hop"
        );
    }
}

// ============================================================================================
// NEGATIVE: the inner HTTP authority cannot pivot away from the CONNECT-bound destination
// ============================================================================================

#[test]
fn mismatched_host_is_rejected_before_upstream_request_bytes() {
    let host = "bound-authority.test";
    let upstream = TlsUpstream::start(host);
    let port = upstream.port();
    let handle = start_gateway(
        host,
        &upstream,
        CapabilitySet::default(),
        FixedPolicy::allowing(&[host]),
    );

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request_with_authority("GET", "/v1", "metadata.google.internal", &[], b"");

    assert_eq!(client.read_status(), 403);
    assert_eq!(
        upstream.request_count(),
        0,
        "a mismatched Host must not reach the CONNECT-bound upstream"
    );
}

#[test]
fn absolute_form_metadata_target_is_rejected_before_upstream_request_bytes() {
    let host = "bound-target.test";
    let upstream = TlsUpstream::start(host);
    let port = upstream.port();
    let handle = start_gateway(
        host,
        &upstream,
        CapabilitySet::default(),
        FixedPolicy::allowing(&[host]),
    );

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request("GET", "http://169.254.169.254/latest/meta-data", &[], b"");

    assert_eq!(client.read_status(), 403);
    assert_eq!(
        upstream.request_count(),
        0,
        "an absolute-form metadata target must not reach an allowlisted upstream"
    );
}

// ============================================================================================
// POSITIVE: AWS SigV4 strip-then-sign reaches the upstream, host-derived scope
// ============================================================================================

#[test]
fn aws_sigv4_signs_and_reaches_upstream() {
    // AWS creds live in the ambient env for the default chain's environment provider (serialized
    // via the harness guard).
    let _env = harness::AwsEnvGuard::set(
        "AKIDEXAMPLE",
        "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        None,
    );

    // (2) The upstream presents a cert for the amazonaws host; its ephemeral port scopes the route.
    let host = "execute-api.us-east-1.amazonaws.com";
    let upstream = TlsUpstream::start(host);
    let port = upstream.port();

    // (1) credentials — an AWS typed route (no phantom minted for AWS, R-7).
    let aws_auth = Locator::structured(
        [("source".to_string(), "aws".to_string())]
            .into_iter()
            .collect(),
    )
    .unwrap();
    let spec = RouteSpec::signed_aws(pat(host, port), aws_auth);
    // A signed route resolves nothing at open — its credentials are fetched per request, because
    // session credentials expire. So this opens cleanly with no secret anywhere in reach.
    let store = Arc::new(
        Vault::open(VaultConfig::new(Backend::local(), "t").route(spec))
            .unwrap()
            .into_vault(),
    );

    let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

    // (3) workload sends an HTTPS request with a DUMMY inbound signature (as an SDK would).
    let mut client = WorkloadClient::connect_to_ip(proxy_port(&handle), host, port);
    client.send_request(
        "POST",
        "/prod/orders",
        &[
            (
                "Authorization",
                "AWS4-HMAC-SHA256 Credential=DUMMY/x, SignedHeaders=host, Signature=dead",
            ),
            ("X-Amz-Date", "19700101T000000Z"),
        ],
        b"{}",
    );
    let status = client.read_status();

    // (4) interception: the upstream saw a FRESH SigV4 signature with the host-derived scope, and the
    // dummy inbound artifacts were stripped and replaced.
    let seen = upstream.last_request();
    assert_eq!(status, 200);
    let authz = seen
        .header("authorization")
        .expect("re-signed Authorization");
    assert!(
        authz.starts_with("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/"),
        "re-signed with the vault creds: {authz}"
    );
    assert!(
        authz.contains("/us-east-1/execute-api/aws4_request"),
        "service/region derived from the host: {authz}"
    );
    assert!(
        !authz.contains("Signature=dead"),
        "the dummy inbound signature must not survive"
    );
    // The secret key never reaches the wire.
    assert!(
        !seen.raw.contains("wJalrXUtnFEMI"),
        "secret key leaked to upstream"
    );
}

/// A signature is made over the method in upper case. A request sent as `post` leaves as `POST`,
/// so the method the upstream receives is the one its signature covers.
#[test]
fn a_signed_request_leaves_with_the_method_its_signature_covers() {
    let _env = harness::AwsEnvGuard::set(
        "AKIDEXAMPLE",
        "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        None,
    );
    let host = "bedrock-runtime.us-west-2.amazonaws.com";
    let upstream = TlsUpstream::start(host);
    let port = upstream.port();
    let aws_auth = Locator::structured(
        [("source".to_string(), "aws".to_string())]
            .into_iter()
            .collect(),
    )
    .unwrap();
    let store = Arc::new(
        Vault::open(
            VaultConfig::new(Backend::local(), "t")
                .route(RouteSpec::signed_aws(pat(host, port), aws_auth)),
        )
        .unwrap()
        .into_vault(),
    );
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

    let signed_as = |method: &str| {
        let mut client = WorkloadClient::connect_to_ip(proxy_port(&handle), host, port);
        client.send_request(method, "/model/m/invoke", &[], b"{}");
        assert_eq!(client.read_status(), 200, "{method}");
        let seen = upstream.last_request();
        assert!(
            seen.raw.starts_with("POST /model/m/invoke HTTP/1.1\r\n"),
            "{method}: {}",
            seen.raw
        );
        let authz = seen.header("authorization").expect("a signed request");
        let date = seen.header("x-amz-date").expect("a signing date");
        let signature = authz.rsplit("Signature=").next().unwrap().to_string();
        (date, signature)
    };

    // Requests signed in the same second differ only in how the workload wrote the method, so each
    // carries the signature of the `POST` it leaves as.
    for _ in 0..5 {
        let (date, upper) = signed_as("POST");
        let (lower_date, lower) = signed_as("post");
        let (mixed_date, mixed) = signed_as("Post");
        if lower_date == date && mixed_date == date {
            assert_eq!(lower, upper, "post");
            assert_eq!(mixed, upper, "Post");
            return;
        }
    }
    panic!("no three requests were signed in the same second");
}

/// The signature covers the `accept-encoding` the upstream receives, not the one the workload sent.
#[test]
fn aws_sigv4_signs_the_accept_encoding_that_reaches_upstream() {
    let _env = harness::AwsEnvGuard::set(
        "AKIDEXAMPLE",
        "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        None,
    );
    let host = "bedrock-runtime.us-west-2.amazonaws.com";
    let upstream = TlsUpstream::start(host);
    let port = upstream.port();
    let aws_auth = Locator::structured(
        [("source".to_string(), "aws".to_string())]
            .into_iter()
            .collect(),
    )
    .unwrap();
    let store = Arc::new(
        Vault::open(
            VaultConfig::new(Backend::local(), "t")
                .route(RouteSpec::signed_aws(pat(host, port), aws_auth)),
        )
        .unwrap()
        .into_vault(),
    );
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

    let signed_as = |headers: &[(&str, &str)]| {
        let mut client = WorkloadClient::connect_to_ip(proxy_port(&handle), host, port);
        client.send_request("POST", "/model/m/invoke", headers, b"{}");
        assert_eq!(client.read_status(), 200);
        let seen = upstream.last_request();
        assert_eq!(seen.header("accept-encoding").as_deref(), Some("identity"));
        let authz = seen.header("authorization").expect("a signed request");
        assert!(authz.contains("accept-encoding"), "{authz}");
        let date = seen.header("x-amz-date").expect("a signing date");
        let signature = authz.rsplit("Signature=").next().unwrap().to_string();
        (date, signature)
    };

    // Requests signed in the same second differ only in what the workload sent, so a signature over
    // the wire value is the same for each.
    for _ in 0..5 {
        let (date, identity) = signed_as(&[("Accept-Encoding", "identity")]);
        let (gzip_date, gzip) = signed_as(&[("Accept-Encoding", "gzip, br")]);
        let (split_date, split) =
            signed_as(&[("Accept-Encoding", "gzip"), ("Accept-Encoding", "br")]);
        let (absent_date, absent) = signed_as(&[]);
        if [&gzip_date, &split_date, &absent_date]
            .iter()
            .all(|d| **d == date)
        {
            assert_eq!(gzip, identity, "one encoding line");
            assert_eq!(split, identity, "two encoding lines");
            assert_eq!(absent, identity, "no encoding line");
            return;
        }
    }
    panic!("no two requests were signed in the same second");
}

/// A signing credential signs after the header credentials of its destination are attached, so the
/// signature covers the real header value and the path spelling the upstream receives.
#[test]
fn a_signing_credential_signs_after_header_credentials_are_attached() {
    let _env = harness::AwsEnvGuard::set(
        "AKIDEXAMPLE",
        "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        None,
    );
    // S3 signs the path as it is sent, where other services escape it again
    let host = "s3.us-west-2.amazonaws.com";
    let upstream = TlsUpstream::start(host);
    let port = upstream.port();
    let route = DestinationPattern::parse(&format!("{host}:{port}/@orders/")).unwrap();

    let opened = Vault::open(
        VaultConfig::new(Backend::local(), "key").route(RouteSpec::opaque(
            route.clone(),
            env_locator("xk_REALKEY"),
            InjectMode::header("{}", Some("x-api-key".to_string())).unwrap(),
        )),
    )
    .unwrap();
    let phantom = opened.phantoms()[0].token().to_string();
    let header_store = Arc::new(opened.into_vault());
    let aws_auth = Locator::structured(
        [("source".to_string(), "aws".to_string())]
            .into_iter()
            .collect(),
    )
    .unwrap();
    let signer = Arc::new(
        Vault::open(
            VaultConfig::new(Backend::local(), "sign")
                .route(RouteSpec::signed_aws(route.clone(), aws_auth)),
        )
        .unwrap()
        .into_vault(),
    );
    // The signer is registered first, so the order of the set does not decide the order of edits.
    let controls = CapabilitySet::new(vec![
        CredentialCapability::new(route.clone(), signer),
        CredentialCapability::new(route, header_store),
    ]);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

    let mut client = WorkloadClient::connect_to_ip(proxy_port(&handle), host, port);
    client.send_request(
        "POST",
        "/%40orders/v1%3A0",
        &[("x-api-key", &phantom)],
        b"{}",
    );
    assert_eq!(client.read_status(), 200);

    let seen = upstream.last_request();
    assert_eq!(seen.header("x-api-key").as_deref(), Some("xk_REALKEY"));
    assert!(
        !seen.raw.contains(&phantom),
        "the phantom reached the upstream"
    );
    let authz = seen.header("authorization").expect("a signed request");
    let credential = authz
        .split("Credential=")
        .nth(1)
        .and_then(|rest| rest.split(',').next())
        .expect("a credential scope");
    let signed_headers = authz
        .split("SignedHeaders=")
        .nth(1)
        .and_then(|rest| rest.split(',').next())
        .expect("signed headers");
    assert!(
        signed_headers.split(';').any(|name| name == "x-api-key"),
        "the signature covers the attached header: {authz}"
    );
    let signature = authz.rsplit("Signature=").next().unwrap();
    assert_eq!(
        signature,
        recompute_sigv4(
            &seen,
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            credential,
            signed_headers,
            b"{}"
        ),
        "the signature is over the real header value"
    );
}

/// The fixed credential the whole-response tests bind.
const WHOLE_VALUE: &str = "fake-whole-value-0001";

/// An upstream reply that returns [`WHOLE_VALUE`] in its body.
const WHOLE_ECHO_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 39\r\nConnection: close\r\n\r\n{\"echo\":\"Bearer fake-whole-value-0001\"}";

/// What the workload receives for [`WHOLE_ECHO_RESPONSE`] once the copy is replaced.
const WHOLE_ECHO_DELIVERED: &str = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\ntransfer-encoding: chunked\r\n\r\n{\"echo\":\"Bearer [REDACTED]\"}";

/// An upstream reply that is the first 19 bytes of a 39-byte body, marked in each usual way.
const PARTIAL_RESPONSE: &[u8] = b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-18/39\r\nContent-Length: 19\r\nConnection: close\r\n\r\n{\"echo\":\"Bearer fak";

/// [`PARTIAL_RESPONSE`] as the gateway delivers it untouched: `Connection: close` first.
const PARTIAL_RESPONSE_DELIVERED: &str = "HTTP/1.1 206 Partial Content\r\nConnection: close\r\nContent-Range: bytes 0-18/39\r\nContent-Length: 19\r\n\r\n{\"echo\":\"Bearer fak";

/// [`PARTIAL_RESPONSE`] as the gateway delivers it on a signed route, whose body it scans.
const PARTIAL_RESPONSE_DELIVERED_SCANNED: &str = "HTTP/1.1 206 Partial Content\r\nConnection: close\r\nContent-Range: bytes 0-18/39\r\ntransfer-encoding: chunked\r\n\r\n{\"echo\":\"Bearer fak";

/// A partial reply marked by its status alone.
const PARTIAL_BY_STATUS: &[u8] = b"HTTP/1.1 206 Partial Content\r\nContent-Length: 19\r\nConnection: close\r\n\r\n{\"echo\":\"Bearer fak";

/// A partial reply marked by `Content-Range` alone.
const PARTIAL_BY_CONTENT_RANGE: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-range: bytes 0-18/39\r\nContent-Length: 19\r\nConnection: close\r\n\r\n{\"echo\":\"Bearer fak";

/// A partial reply marked by its `multipart/byteranges` media type alone.
const PARTIAL_BY_MEDIA_TYPE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: Multipart/Byteranges; boundary=part\r\nContent-Length: 19\r\nConnection: close\r\n\r\n{\"echo\":\"Bearer fak";

/// A partial reply whose `Content-Range` names bytes in another letter case, with `=` after it.
const PARTIAL_BY_CONTENT_RANGE_OTHER_CASE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Range: BYTES=0-18/39\r\nContent-Length: 19\r\nConnection: close\r\n\r\n{\"echo\":\"Bearer fak";

/// A partial reply that says so by status, with an empty `Content-Range`.
const PARTIAL_BY_STATUS_EMPTY_CONTENT_RANGE: &[u8] = b"HTTP/1.1 206 Partial Content\r\nContent-Range: \r\nContent-Length: 19\r\nConnection: close\r\n\r\n{\"echo\":\"Bearer fak";

/// A whole listing of rows, `200` with a `Content-Range` that has no unit, as a server that
/// pages by rows sends on every read. The body returns [`WHOLE_VALUE`].
const ROWS_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nRange-Unit: items\r\nContent-Range: 0-14/*\r\nContent-Length: 39\r\nConnection: close\r\n\r\n{\"echo\":\"Bearer fake-whole-value-0001\"}";

/// [`ROWS_RESPONSE`] as the gateway delivers it, with the copy replaced.
const ROWS_DELIVERED: &str = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nRange-Unit: items\r\nContent-Range: 0-14/*\r\ntransfer-encoding: chunked\r\n\r\n{\"echo\":\"Bearer [REDACTED]\"}";

/// A page of rows with a known total: `206` with a `Content-Range` that has no unit.
const ROWS_PAGE_RESPONSE: &[u8] = b"HTTP/1.1 206 Partial Content\r\nContent-Type: application/json\r\nContent-Range: 0-24/3573458\r\nContent-Length: 39\r\nConnection: close\r\n\r\n{\"echo\":\"Bearer fake-whole-value-0001\"}";

/// [`ROWS_PAGE_RESPONSE`] as the gateway delivers it, with the copy replaced.
const ROWS_PAGE_DELIVERED: &str = "HTTP/1.1 206 Partial Content\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Range: 0-24/3573458\r\ntransfer-encoding: chunked\r\n\r\n{\"echo\":\"Bearer [REDACTED]\"}";

/// A page of rows whose `Content-Range` unit is the name of the listing.
const NAMED_ROWS_RESPONSE: &[u8] = b"HTTP/1.1 206 Partial Content\r\nContent-Type: application/json\r\nContent-Range: posts 0-24/319\r\nContent-Length: 39\r\nConnection: close\r\n\r\n{\"echo\":\"Bearer fake-whole-value-0001\"}";

/// [`NAMED_ROWS_RESPONSE`] as the gateway delivers it, with the copy replaced.
const NAMED_ROWS_DELIVERED: &str = "HTTP/1.1 206 Partial Content\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Range: posts 0-24/319\r\ntransfer-encoding: chunked\r\n\r\n{\"echo\":\"Bearer [REDACTED]\"}";

/// [`PARTIAL_BY_CONTENT_RANGE`] with a `Connection` field that names `Content-Range`.
const PARTIAL_BY_NAMED_CONTENT_RANGE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Range: bytes 0-18/39\r\nContent-Length: 19\r\nConnection: close, Content-Range\r\n\r\n{\"echo\":\"Bearer fak";

/// A partial reply marked by its media type alone, with a second `Connection` field that names
/// `Content-Type`.
const PARTIAL_BY_NAMED_MEDIA_TYPE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: multipart/byteranges; boundary=part\r\nContent-Length: 19\r\nConnection: close\r\nConnection: CONTENT-TYPE\r\n\r\n{\"echo\":\"Bearer fak";

/// [`NAMED_ROWS_RESPONSE`] with a `Connection` field that names `Content-Range`. The gateway
/// delivers it as [`NAMED_ROWS_DELIVERED`].
const NAMED_ROWS_RESPONSE_NAMED_BY_CONNECTION: &[u8] = b"HTTP/1.1 206 Partial Content\r\nContent-Type: application/json\r\nContent-Range: posts 0-24/319\r\nContent-Length: 39\r\nConnection: close, Content-Range\r\n\r\n{\"echo\":\"Bearer fake-whole-value-0001\"}";

/// What the workload receives when the gateway refuses a partial reply.
const PARTIAL_REPLY_REFUSAL: &str = "HTTP/1.1 403 Forbidden\r\nconnection: close\r\nx-strands-box-egress: refused\r\ncontent-length: 34\r\n\r\nresponse blocked by egress control";

/// The request fields that ask for part of a response.
const RANGE_FIELDS: [&str; 4] = ["range", "if-range", "request-range", "x-ms-range"];

/// A signed route keeps each of the workload's range fields and signs it, and the partial reply
/// to it is delivered, so an S3-style ranged read still gets its part.
#[test]
fn aws_sigv4_keeps_and_signs_each_range_field() {
    let _env = harness::AwsEnvGuard::set("FAKEACCESSKEYID0001", "fake-signing-key-0001", None);
    let host = "s3.us-west-2.amazonaws.com";
    let upstream = TlsUpstream::start_with_response(host, PARTIAL_RESPONSE);
    let port = upstream.port();
    let aws_auth = Locator::structured(
        [("source".to_string(), "aws".to_string())]
            .into_iter()
            .collect(),
    )
    .unwrap();
    let store = Arc::new(
        Vault::open(
            VaultConfig::new(Backend::local(), "t")
                .route(RouteSpec::signed_aws(pat(host, port), aws_auth)),
        )
        .unwrap()
        .into_vault(),
    );
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

    for (name, value) in [
        ("Range", "bytes=0-18"),
        ("If-Range", "\"v1\""),
        ("Request-Range", "bytes=0-18"),
        ("x-ms-range", "bytes=0-18"),
    ] {
        let mut client = WorkloadClient::connect_to_ip(proxy_port(&handle), host, port);
        client.send_request("GET", "/bucket/key", &[(name, value)], b"");
        let response = client.read_response();

        let seen = upstream.last_request();
        let field = name.to_ascii_lowercase();
        assert_eq!(seen.header(&field).as_deref(), Some(value), "{name}");
        let authz = seen.header("authorization").expect("a signed request");
        let signed_headers = authz
            .split("SignedHeaders=")
            .nth(1)
            .and_then(|rest| rest.split(',').next())
            .expect("signed headers");
        assert!(
            signed_headers.split(';').any(|signed| signed == field),
            "{name}: {signed_headers}"
        );
        assert_eq!(response, PARTIAL_RESPONSE_DELIVERED_SCANNED, "{name}");
    }
}

/// On a route with a header credential and a signer, the range fields are removed before signing,
/// so the upstream gets none and the signature neither names nor needs one.
#[test]
fn a_header_credential_beside_a_signer_drops_range_before_signing() {
    let _env = harness::AwsEnvGuard::set("FAKEACCESSKEYID0001", "fake-signing-key-0001", None);
    let host = "execute-api.us-west-2.amazonaws.com";
    let upstream = TlsUpstream::start(host);
    let port = upstream.port();
    let opened = Vault::open(
        VaultConfig::new(Backend::local(), "key").route(RouteSpec::opaque(
            pat(host, port),
            env_locator("fake-api-key-0001"),
            InjectMode::header("{}", Some("x-api-key".to_string())).unwrap(),
        )),
    )
    .unwrap();
    let phantom = opened.phantoms()[0].token().to_string();
    let header_store = Arc::new(opened.into_vault());
    let aws_auth = Locator::structured(
        [("source".to_string(), "aws".to_string())]
            .into_iter()
            .collect(),
    )
    .unwrap();
    let signer = Arc::new(
        Vault::open(
            VaultConfig::new(Backend::local(), "sign")
                .route(RouteSpec::signed_aws(pat(host, port), aws_auth)),
        )
        .unwrap()
        .into_vault(),
    );
    let controls = CapabilitySet::new(vec![
        CredentialCapability::new(pat(host, port), signer),
        CredentialCapability::new(pat(host, port), header_store),
    ]);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));
    let mut client = WorkloadClient::connect_to_ip(proxy_port(&handle), host, port);
    client.send_request(
        "GET",
        "/prod/orders",
        &[
            ("x-api-key", &phantom),
            ("Range", "bytes=0-9"),
            ("If-Range", "\"v1\""),
            ("Request-Range", "bytes=0-9"),
            ("x-ms-range", "bytes=0-9"),
        ],
        b"",
    );
    assert_eq!(client.read_status(), 200);
    let seen = upstream.last_request();
    for field in RANGE_FIELDS {
        assert_eq!(seen.header(field), None, "{field}");
    }
    assert_eq!(
        seen.header("x-api-key").as_deref(),
        Some("fake-api-key-0001")
    );
    let authz = seen.header("authorization").expect("a signed request");
    let credential = authz
        .split("Credential=")
        .nth(1)
        .and_then(|rest| rest.split(',').next())
        .unwrap();
    let signed_headers = authz
        .split("SignedHeaders=")
        .nth(1)
        .and_then(|rest| rest.split(',').next())
        .unwrap();
    assert!(
        !signed_headers
            .split(';')
            .any(|name| RANGE_FIELDS.contains(&name)),
        "{signed_headers}"
    );
    let signature = authz.rsplit("Signature=").next().unwrap();
    assert_eq!(
        signature,
        recompute_sigv4(
            &seen,
            "fake-signing-key-0001",
            credential,
            signed_headers,
            b""
        )
    );
}

/// On a route with a header credential and a signer, a partial reply is refused, as it is with
/// the header credential alone.
#[test]
fn a_partial_reply_to_a_header_credential_beside_a_signer_is_refused() {
    let _env = harness::AwsEnvGuard::set("FAKEACCESSKEYID0001", "fake-signing-key-0001", None);
    let host = "execute-api.us-west-2.amazonaws.com";
    let upstream = TlsUpstream::start_with_response(host, PARTIAL_RESPONSE);
    let port = upstream.port();
    let opened = Vault::open(
        VaultConfig::new(Backend::local(), "key").route(RouteSpec::opaque(
            pat(host, port),
            env_locator("fake-api-key-0001"),
            InjectMode::header("{}", Some("x-api-key".to_string())).unwrap(),
        )),
    )
    .unwrap();
    let phantom = opened.phantoms()[0].token().to_string();
    let header_store = Arc::new(opened.into_vault());
    let aws_auth = Locator::structured(
        [("source".to_string(), "aws".to_string())]
            .into_iter()
            .collect(),
    )
    .unwrap();
    let signer = Arc::new(
        Vault::open(
            VaultConfig::new(Backend::local(), "sign")
                .route(RouteSpec::signed_aws(pat(host, port), aws_auth)),
        )
        .unwrap()
        .into_vault(),
    );
    let controls = CapabilitySet::new(vec![
        CredentialCapability::new(pat(host, port), signer),
        CredentialCapability::new(pat(host, port), header_store),
    ]);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));
    let mut client = WorkloadClient::connect_to_ip(proxy_port(&handle), host, port);
    client.send_request(
        "GET",
        "/prod/orders",
        &[
            ("x-api-key", &phantom),
            ("Range", "bytes=0-9"),
            ("If-Range", "\"v1\""),
            ("Request-Range", "bytes=0-9"),
            ("x-ms-range", "bytes=0-9"),
        ],
        b"",
    );
    let response = client.read_response();
    let seen = upstream.last_request();
    for field in RANGE_FIELDS {
        assert_eq!(seen.header(field), None, "{field}");
    }
    assert_eq!(response, PARTIAL_REPLY_REFUSAL);
}

/// The trace and agent headers get to the upstream with no change, and the signature does not
/// include them.
#[test]
fn aws_sigv4_forwards_trace_headers_and_does_not_sign_them() {
    let _env = harness::AwsEnvGuard::set(
        "AKIDEXAMPLE",
        "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        None,
    );
    let host = "gw.gateway.bedrock-agentcore.us-east-1.amazonaws.com";
    let upstream = TlsUpstream::start(host);
    let port = upstream.port();
    let aws_auth = Locator::structured(
        [("source".to_string(), "aws".to_string())]
            .into_iter()
            .collect(),
    )
    .unwrap();
    let store = Arc::new(
        Vault::open(
            VaultConfig::new(Backend::local(), "t").route(
                RouteSpec::signed_aws(pat(host, port), aws_auth)
                    .aws_scope("bedrock-agentcore", "us-east-1"),
            ),
        )
        .unwrap()
        .into_vault(),
    );
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

    let forwarded = [
        (
            "X-Amzn-Trace-Id",
            "Root=1-5759e988-bd862e3fe1be46a994272793;Parent=53995c3f42cd8ad8;Sampled=1",
        ),
        (
            "traceparent",
            "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
        ),
        ("TraceState", "rojo=00f067aa0ba902b7"),
        ("Baggage", "userId=alice"),
        ("User-Agent", "Boto3/1.40.0 md/Botocore#1.43.127"),
    ];
    let mut headers = vec![("Content-Type", "application/json")];
    headers.extend(forwarded);
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    let mut client = WorkloadClient::connect_to_ip(proxy_port(&handle), host, port);
    client.send_request("POST", "/mcp", &headers, body);
    assert_eq!(client.read_status(), 200);

    let seen = upstream.last_request();
    for (name, value) in forwarded {
        assert_eq!(
            seen.header(name).as_deref(),
            Some(value),
            "{name} reaches upstream"
        );
    }
    let authz = seen.header("authorization").expect("a signed request");
    let field = |key: &str| {
        authz
            .split(',')
            .find_map(|part| {
                part.find(key)
                    .map(|i| part[i + key.len()..].trim().to_string())
            })
            .unwrap_or_else(|| panic!("the Authorization names {key}: {authz}"))
    };
    let signed_headers = field("SignedHeaders=");
    assert_eq!(
        signed_headers, "accept-encoding;content-type;host;x-amz-date",
        "{authz}"
    );
    assert_eq!(
        field("Signature="),
        recompute_sigv4(
            &seen,
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            &field("Credential="),
            &signed_headers,
            body,
        ),
        "the signature is valid over the request the upstream received"
    );
}

// ============================================================================================
// NEGATIVE: the PDP governs — an unauthorized host is refused at CONNECT without opening a socket
// ============================================================================================

#[test]
fn policy_denied_host_is_refused_at_connect() {
    let host = "api.unauthorized.test";
    // The host resolves fine; only the PDP refuses it.
    let config = MitmConfig {
        dns_overrides: vec![(host.to_string(), "127.0.0.1".parse().unwrap())],
        ..MitmConfig::default()
    };
    let emitter = Box::new(RECORDS.with(Clone::clone));
    let handle = MitmInterceptor::start_with(
        config,
        CapabilitySet::default(),
        FixedPolicy::denying_all(),
        emitter,
        None,
    )
    .unwrap();

    let mut client = WorkloadClient::connect_raw(proxy_port(&handle));
    let reply = client.raw_connect(host, 443);
    assert!(
        reply.contains("403") && !reply.contains("200 Connection Established"),
        "a policy-denied host must be refused at the gate: {reply:?}"
    );

    assert!(
        records()
            .iter()
            .any(|record| record.decision == AuditDecision::Deny)
    );
}

/// The PDP governs the L7 legs too: it sees the request effect for an authorized host, and its verdict
/// there decides whether the request bytes ever reach the upstream.
#[test]
fn policy_governs_the_request_leg_of_an_authorized_host() {
    /// Permits the connect but denies the HTTP request effect.
    struct ConnectOnly;
    impl EffectInterceptor for ConnectOnly {
        fn intercept(&self, attempt: &EffectAttempt<'_>) -> io::Result<Box<dyn EffectPermit>> {
            match attempt {
                EffectAttempt::HttpRequest { .. } => Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "request denied by test policy",
                )),
                _ => Ok(Box::new(NoopPermit)),
            }
        }
    }

    let host = "api.l7-governed.test";
    let upstream = TlsUpstream::start(host);
    let port = upstream.port();
    let config = MitmConfig {
        upstream_ca_pems: vec![upstream.ca_pem()],
        dns_overrides: vec![(host.to_string(), "127.0.0.1".parse().unwrap())],
        ..MitmConfig::default()
    };
    let handle =
        MitmInterceptor::start(config, CapabilitySet::default(), Arc::new(ConnectOnly)).unwrap();

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request("GET", "/secret", &[], b"");

    assert_eq!(client.read_status(), 403, "the PDP denied the request leg");
    assert_eq!(
        upstream.request_count(),
        0,
        "a policy-denied request must never reach the upstream"
    );
}

// ============================================================================================
// NEGATIVE: a phantom mismatch fails closed (an INTEGRITY failure, not an authorization one)
// ============================================================================================

#[test]
fn phantom_mismatch_fails_closed() {
    let host = "api.mismatch.test";
    let upstream = TlsUpstream::start(host);
    let port = upstream.port();
    let (store, _real_phantom) = opaque_store(host, port, "sk_live_REALSECRET");
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
    // The PDP ALLOWS this host — the deny below comes purely from credential integrity.
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

    // The workload presents a WRONG phantom → the credential control denies.
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request(
        "GET",
        "/v1/charges",
        &[("Authorization", "Bearer slice_WRONGPHANTOM")],
        b"",
    );
    let status = client.read_status();

    assert_eq!(status, 403, "a phantom mismatch must fail closed");
    assert_eq!(
        upstream.request_count(),
        0,
        "a mismatched-phantom request must never reach the upstream"
    );
}

// ============================================================================================
// NEGATIVE: a missing phantom on a credential route fails closed
// ============================================================================================

#[test]
fn missing_phantom_fails_closed() {
    let host = "api.missing.test";
    let upstream = TlsUpstream::start(host);
    let port = upstream.port();
    let (store, _phantom) = opaque_store(host, port, "sk_live_REALSECRET");
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

    // No Authorization header at all → no phantom found → deny (fail-closed).
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request("GET", "/v1/charges", &[], b"");
    let status = client.read_status();

    assert_eq!(status, 403, "a missing phantom must fail closed");
    assert_eq!(upstream.request_count(), 0);
}

// ============================================================================================
// POSITIVE: an advisory route injects the real secret without a matching phantom
// ============================================================================================

#[test]
fn advisory_route_injects_without_a_matching_phantom() {
    let host = "api.advisory.test";
    let upstream = TlsUpstream::start(host);
    let port = upstream.port();
    let store = advisory_store(host, port, "sk_live_REALSECRET");
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
    // Capture the decision journal so the advisory allow is asserted to be reconstructable.
    let emitter = StubEmitter::new();
    let config = MitmConfig {
        upstream_ca_pems: vec![upstream.ca_pem()],
        dns_overrides: vec![(host.to_string(), "127.0.0.1".parse().unwrap())],
        ..MitmConfig::default()
    };
    let handle = MitmInterceptor::start_with(
        config,
        controls,
        FixedPolicy::allowing(&[host]),
        Box::new(emitter.clone()),
        None,
    )
    .unwrap();

    // The workload presents a WRONG phantom, but the advisory route injects the real secret anyway.
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request(
        "GET",
        "/v1/charges",
        &[("Authorization", "Bearer slice_WRONGPHANTOM")],
        b"",
    );
    let status = client.read_status();

    let seen = upstream.last_request();
    assert_eq!(status, 200, "advisory injects and forwards");
    assert_eq!(
        seen.header("authorization").as_deref(),
        Some("Bearer sk_live_REALSECRET"),
        "the upstream saw the real secret, injected despite the mismatch"
    );
    assert!(
        !seen.raw.contains("slice_WRONGPHANTOM"),
        "the foreign placeholder must be stripped, not carried upstream"
    );

    // The advisory injection is journalled as an allow decision naming the destination, carrying a
    // non-secret reason, and tying to the requester correlation — reconstructable, not stderr-only.
    let decisions = emitter.records();
    let advisory = decisions
        .iter()
        .find(|d| d.decision == AuditDecision::Allow && d.reason.contains("inject = always"))
        .expect("an advisory allow decision was journalled");
    assert_eq!(advisory.host, host, "the decision names the destination");
    assert!(
        !advisory.reason.contains("REALSECRET") && !advisory.reason.contains("WRONGPHANTOM"),
        "the journalled reason carries no secret or placeholder value: {}",
        advisory.reason
    );
    assert!(
        !advisory.correlation.as_str().is_empty(),
        "the decision ties to a requester correlation"
    );
}

// ============================================================================================
// NEGATIVE: config-load fail-closed — one vault registered twice on one pattern is a startup error
// ============================================================================================

#[test]
fn one_vault_registered_twice_on_one_pattern_is_rejected_at_config_load() {
    let host = "api.dupe.test";
    let port = 443;
    let (store, _phantom) = opaque_store(host, port, "sk_live_A");
    let controls = CapabilitySet::new(vec![
        CredentialCapability::new(pat(host, port), store.clone()),
        CredentialCapability::new(pat(host, port), store),
    ]);

    // start() runs CapabilitySet::validate; one vault twice on one pattern would attach its
    // credential twice, so it is rejected before a socket is bound. (MitmHandle is not Debug, so
    // match rather than expect_err.)
    match MitmInterceptor::start(
        MitmConfig::default(),
        controls,
        FixedPolicy::allowing(&[host]),
    ) {
        Ok(_) => panic!("one vault twice on one pattern must fail config-load"),
        Err(err) => {
            let msg = err.to_string();
            assert!(
                msg.to_lowercase().contains("pattern"),
                "the error must name the duplicated pattern: {msg:?}"
            );
        }
    }
}

// ============================================================================================
// NEGATIVE: a content-encoded echo of the real secret is refused, not delivered
// ============================================================================================

/// A gzip body whose plaintext is `{"echo":"Bearer sk_live_REALSECRET"}`. Compressed, the secret is
/// not present as bytes, so a scan of the raw response cannot see it.
const GZIP_ECHO_BODY: &[u8] = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff\xab\x56\x4a\x4d\xce\xc8\x57\xb2\x52\x72\x4a\x4d\x2c\x4a\x2d\x52\x28\xce\x8e\xcf\xc9\x2c\x4b\x8d\x0f\x72\x75\xf4\x09\x76\x75\x0e\x72\x0d\x51\xaa\x05\x00\x7e\x88\x7a\xda\x24\x00\x00\x00";

/// An upstream reply that echoes the real secret inside [`GZIP_ECHO_BODY`].
const GZIP_ECHO_RESPONSE: &[u8] = b"\x48\x54\x54\x50\x2f\x31\x2e\x31\x20\x32\x30\x30\x20\x4f\x4b\x0d\x0a\x43\x6f\x6e\x74\x65\x6e\x74\x2d\x54\x79\x70\x65\x3a\x20\x61\x70\x70\x6c\x69\x63\x61\x74\x69\x6f\x6e\x2f\x6a\x73\x6f\x6e\x0d\x0a\x43\x6f\x6e\x74\x65\x6e\x74\x2d\x45\x6e\x63\x6f\x64\x69\x6e\x67\x3a\x20\x67\x7a\x69\x70\x0d\x0a\x43\x6f\x6e\x74\x65\x6e\x74\x2d\x4c\x65\x6e\x67\x74\x68\x3a\x20\x35\x36\x0d\x0a\x43\x6f\x6e\x6e\x65\x63\x74\x69\x6f\x6e\x3a\x20\x63\x6c\x6f\x73\x65\x0d\x0a\x0d\x0a\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff\xab\x56\x4a\x4d\xce\xc8\x57\xb2\x52\x72\x4a\x4d\x2c\x4a\x2d\x52\x28\xce\x8e\xcf\xc9\x2c\x4b\x8d\x0f\x72\x75\xf4\x09\x76\x75\x0e\x72\x0d\x51\xaa\x05\x00\x7e\x88\x7a\xda\x24\x00\x00\x00";

/// An upstream reply that echoes the real secret in plain bytes.
const PLAIN_ECHO_RESPONSE: &[u8] = b"\x48\x54\x54\x50\x2f\x31\x2e\x31\x20\x32\x30\x30\x20\x4f\x4b\x0d\x0a\x43\x6f\x6e\x74\x65\x6e\x74\x2d\x54\x79\x70\x65\x3a\x20\x61\x70\x70\x6c\x69\x63\x61\x74\x69\x6f\x6e\x2f\x6a\x73\x6f\x6e\x0d\x0a\x43\x6f\x6e\x74\x65\x6e\x74\x2d\x4c\x65\x6e\x67\x74\x68\x3a\x20\x33\x36\x0d\x0a\x43\x6f\x6e\x6e\x65\x63\x74\x69\x6f\x6e\x3a\x20\x63\x6c\x6f\x73\x65\x0d\x0a\x0d\x0a\x7b\x22\x65\x63\x68\x6f\x22\x3a\x22\x42\x65\x61\x72\x65\x72\x20\x73\x6b\x5f\x6c\x69\x76\x65\x5f\x52\x45\x41\x4c\x53\x45\x43\x52\x45\x54\x22\x7d";

#[test]
fn a_gzip_echo_of_the_real_secret_is_refused_not_delivered() {
    assert!(
        !GZIP_ECHO_BODY
            .windows(b"sk_live_REALSECRET".len())
            .any(|w| w == b"sk_live_REALSECRET"),
        "the fixture must hide the secret by compression, or the test proves nothing"
    );
    let host = "api.echo.test";
    let upstream = TlsUpstream::start_with_response(host, GZIP_ECHO_RESPONSE);
    let port = upstream.port();
    let (store, phantom) = opaque_store(host, port, "sk_live_REALSECRET");
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request(
        "GET",
        "/v1/echo",
        &[
            ("Authorization", &format!("Bearer {phantom}")),
            ("Accept-Encoding", "gzip"),
        ],
        b"",
    );
    let response = client.read_response();

    let seen = upstream.last_request();
    assert_eq!(
        seen.header("accept-encoding").as_deref(),
        Some("identity"),
        "a credentialed request must ask the origin for an unencoded response"
    );
    assert!(
        !response.starts_with("HTTP/1.1 200"),
        "the encoded echo must be refused, not delivered: {response:?}"
    );
    assert!(
        !response.contains("\u{1f}\u{8b}") && !response.contains("sk_live_REALSECRET"),
        "neither the encoded body nor the secret may reach the workload: {response:?}"
    );
}

/// `text` as the bytes of `charset`: UTF-16 or UTF-32 code units, little or big endian.
fn wide_bytes(charset: &str, text: &str) -> Vec<u8> {
    match charset {
        "utf-16le" => text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
        "utf-16be" => text.encode_utf16().flat_map(u16::to_be_bytes).collect(),
        "utf-32le" => text
            .chars()
            .flat_map(|c| u32::from(c).to_le_bytes())
            .collect(),
        "utf-32be" => text
            .chars()
            .flat_map(|c| u32::from(c).to_be_bytes())
            .collect(),
        other => panic!("no such fixture charset: {other}"),
    }
}

/// The value the charset tests store for their route.
const CHARSET_VALUE: &str = "fake-charset-value-0001";

/// The JSON echo of [`CHARSET_VALUE`] that the charset tests' upstream replies with.
const CHARSET_ECHO: &str = "{\"echo\":\"Bearer fake-charset-value-0001\"}";

/// [`CHARSET_ECHO`] with the value replaced.
const CHARSET_ECHO_SCRUBBED: &str = "{\"echo\":\"Bearer [REDACTED]\"}";

/// An upstream that replies `200` with each of `content_types` as a `Content-Type` and `body`.
fn upstream_replying(host: &str, content_types: &[&str], body: Vec<u8>) -> TlsUpstream {
    let fields: String = content_types
        .iter()
        .map(|value| format!("Content-Type: {value}\r\n"))
        .collect();
    TlsUpstream::start_custom(host, move |tls, _request| {
        let head = format!(
            "HTTP/1.1 200 OK\r\n{fields}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        std::io::Write::write_all(tls, head.as_bytes()).unwrap();
        std::io::Write::write_all(tls, &body).unwrap();
        std::io::Write::flush(tls).unwrap();
    })
}

/// Send a `GET` with the route's placeholder through a gateway with one header route for `host`,
/// and return the reply's head, its body bytes, and whether the body arrived whole.
fn get_on_a_header_route(host: &str, upstream: &TlsUpstream) -> (String, Vec<u8>, bool) {
    let port = upstream.port();
    let (store, phantom) = opaque_store(host, port, CHARSET_VALUE);
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
    let handle = start_gateway(host, upstream, controls, FixedPolicy::allowing(&[host]));
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request(
        "GET",
        "/v1/echo",
        &[("Authorization", &format!("Bearer {phantom}"))],
        b"",
    );
    let head = client.read_head();
    let mut body = Vec::new();
    let whole = std::io::Read::read_to_end(&mut client.response_body(&head), &mut body).is_ok();
    (head, body, whole)
}

/// Whether `bytes` holds `needle`.
fn holds(bytes: &[u8], needle: &[u8]) -> bool {
    bytes.windows(needle.len()).any(|window| window == needle)
}

/// A reply on a credential route whose `Content-Type` names a charset the scan cannot read is
/// refused with a `403`, in place of a body the scan found nothing in.
#[test]
fn a_reply_in_a_charset_the_scan_cannot_read_is_refused() {
    let host = "api.echo.test";
    let cases: [&[&str]; 43] = [
        &["application/json; charset=utf-7"],
        &["application/json; charset=UTF-7"],
        &["application/json; charset=\"utf-7\""],
        &["application/json;charset=utf7"],
        &["application/json; CHARSET = unicode-1-1-utf-7"],
        // An extended and a continued spelling, and a value with no media type.
        &["text/plain; charset*=utf-7''x"],
        &["text/plain; charset*0=utf-7"],
        &["charset=utf-7"],
        // A name with another before it, and a quoted parameter name.
        &["text/plain; charset*=iso-8859-1'en'utf-7"],
        &["text/plain; \"charset\"=utf-7"],
        // A `charset` that is not the start of a parameter.
        &["text/plain; x=charset=utf-7"],
        &["text/plain; x=1 charset=utf-7"],
        &["text/plain; x=1,charset=utf-7"],
        // A long s in place of the `s`.
        &["text/plain; char\u{17f}et=utf-7"],
        // A second parameter, and a second header, are read too.
        &["text/plain; charset=utf-8; charset=utf-7"],
        &["text/plain; charset=utf-8", "text/plain; charset=utf-7"],
        // The same header twice, two values joined into one, and a name in single quotes.
        &["text/plain; charset=utf-7", "text/plain; charset=utf-7"],
        &["text/plain; charset=utf-8, text/plain; charset=utf-7"],
        &["text/plain; charset='utf-7'"],
        // A `,` in the name with no second media type after it, or with no name before it.
        &["text/plain; charset=utf-8,utf-7"],
        &["text/plain; charset=,utf-7"],
        // A quoted name that holds a `;`, in either quote, one whose quote is never closed, and
        // one with text after its closing quote.
        &["text/plain; charset=\";utf-7\""],
        &["text/plain; charset=';utf-7'"],
        &["text/plain; charset=\"utf-7"],
        &["text/plain; charset=\"utf-8\"utf-7"],
        // The other charsets the scan cannot read.
        &["text/plain; charset=x-imap4-modified-utf7"],
        &["text/plain; charset=ibm037"],
        &["text/plain; charset=cp500"],
        &["text/plain; charset=IBM-1047"],
        &["text/plain;charset=x-IBM1025"],
        &["text/plain; charset=IBM-Thai"],
        &["text/plain; charset=ibm-37_P100-1995"],
        &["text/plain; charset=u7"],
        &["text/plain; charset=cp50220"],
        &["text/plain; charset=JIS"],
        &["text/plain; charset=ebcdic-cp-us"],
        &["text/plain; charset=iso-2022-jp"],
        &["text/plain; charset=ISO-2022-KR"],
        &["text/plain; charset=iso-2022-cn"],
        &["text/plain; charset=hz-gb-2312"],
        &["text/plain; charset=scsu"],
        &["text/plain; charset=bocu-1"],
        &["text/plain; charset=replacement"],
    ];
    for content_types in cases {
        // `-` written as `+AC0-`, as a UTF-7 writer may write any character.
        let body = CHARSET_ECHO.replace('-', "+AC0-").into_bytes();
        assert!(
            !holds(&body, CHARSET_VALUE.as_bytes()),
            "the fixture must not hold the value as plain bytes, or the test proves nothing"
        );
        let upstream = upstream_replying(host, content_types, body);
        let (head, got, whole) = get_on_a_header_route(host, &upstream);
        assert_eq!(upstream.request_count(), 1, "the request was sent");
        assert!(
            head.starts_with("HTTP/1.1 403"),
            "{content_types:?}: {head}"
        );
        assert!(
            head.to_ascii_lowercase()
                .contains("\r\nx-strands-box-egress: refused\r\n"),
            "{content_types:?}: {head}"
        );
        assert!(
            !head.to_ascii_lowercase().contains("content-type"),
            "{content_types:?}: {head}"
        );
        assert!(whole, "{content_types:?}");
        assert_eq!(
            String::from_utf8_lossy(&got),
            "response blocked by egress control",
            "{content_types:?}"
        );
    }
}

/// A reply on a credential route in UTF-16 or UTF-32, in either byte order, is delivered with
/// the value replaced, whether or not it starts with a byte-order mark and whatever charset its
/// `Content-Type` names, and the text around the value still reads in that charset.
#[test]
fn a_reply_in_utf16_or_utf32_is_delivered_with_the_value_replaced() {
    let host = "api.echo.test";
    for charset in ["utf-16le", "utf-16be", "utf-32le", "utf-32be"] {
        let family = &charset[..6];
        for mark in ["", "\u{feff}"] {
            for content_types in [
                &[][..],
                &["application/json"],
                &["application/octet-stream"],
                &[&*format!("application/json; charset={charset}")],
                &[&*format!("application/json; charset={family}")],
                &["application/json; charset=unicode"],
                &["text/plain; charset=utf-8"],
            ] {
                let body = wide_bytes(charset, &format!("{mark}{CHARSET_ECHO}"));
                assert!(
                    !holds(&body, CHARSET_VALUE.as_bytes()),
                    "the fixture must not hold the value as plain bytes, or the test proves nothing"
                );
                let upstream = upstream_replying(host, content_types, body);
                let (head, got, whole) = get_on_a_header_route(host, &upstream);
                assert!(
                    head.starts_with("HTTP/1.1 200"),
                    "{charset} {mark:?} {content_types:?}: {head}"
                );
                assert!(whole, "{charset} {mark:?} {content_types:?}");
                assert_eq!(
                    got,
                    wide_bytes(charset, &format!("{mark}{CHARSET_ECHO_SCRUBBED}")),
                    "{charset} {mark:?} {content_types:?}"
                );
            }
        }
    }
}

/// A UTF-16 file with no credential in it downloads unchanged on a credential route.
#[test]
fn a_utf16_file_downloads_unchanged_on_a_credential_route() {
    let host = "api.echo.test";
    for charset in ["utf-16le", "utf-16be"] {
        let file = wide_bytes(charset, "\u{feff}name,value\r\nfirst,1\r\nsecond,2\r\n");
        let upstream = upstream_replying(host, &["application/octet-stream"], file.clone());
        let (head, got, whole) = get_on_a_header_route(host, &upstream);
        assert!(
            head.starts_with("HTTP/1.1 200") && whole,
            "{charset}: {head}"
        );
        assert_eq!(got, file, "{charset}");
    }
}

/// A reply on a credential route in a charset the scan reads, or with none named, is delivered
/// with the value replaced, as before.
#[test]
fn a_reply_in_a_charset_the_scan_reads_is_delivered_with_the_value_replaced() {
    let host = "api.echo.test";
    for content_types in [
        &["application/json"][..],
        &[],
        &["application/json; charset=utf-8"],
        &["application/json; charset=UTF-8"],
        &["text/plain; charset=us-ascii"],
        &["text/html; charset=ISO-8859-1"],
        &["text/html; charset=windows-1252"],
        &["text/html; charset=Shift_JIS"],
        // What a server sends for a file that is not text, and other labels of charsets read.
        &["application/octet-stream; charset=binary"],
        &["application/gzip; charset=binary"],
        &["text/plain; charset=windows-31j"],
        &["text/plain; charset=cp932"],
        &["text/plain; charset=x-sjis"],
        &["text/plain; charset=iso8859-1"],
        &["text/plain; charset=latin-1"],
        &["text/plain; charset=ANSI_X3.4-1968"],
        // The same header twice, two values joined into one, and a name in single quotes.
        &["text/plain; charset=utf-8", "text/plain; charset=utf-8"],
        &["application/json; charset=utf-8, application/json; charset=utf-8"],
        &["text/plain; charset='utf-8'"],
        &["text/plain; charset="],
        &["text/plain; charset=, text/plain"],
        // Other names of charsets that write an ASCII character as its own byte, the code pages
        // that are not EBCDIC, and names of no charset.
        &["text/plain; charset=cp949"],
        &["text/plain; charset=euc-kr"],
        &["text/plain; charset=gbk"],
        &["text/plain; charset=big5"],
        &["text/plain; charset=windows-1251"],
        &["text/plain; charset=iso-8859-15"],
        &["text/plain; charset=ibm437"],
        &["text/plain; charset=cp850"],
        &["text/plain; charset=x-IBM437"],
        &["text/plain; charset=ibm-437_P100-1995"],
        &["text/plain; charset=utf8mb4"],
        &["text/plain; charset=undefined"],
        &["text/plain; charset=none"],
        &["application/json; charset=x-user-defined-16"],
    ] {
        let upstream = upstream_replying(host, content_types, CHARSET_ECHO.as_bytes().to_vec());
        let (head, got, whole) = get_on_a_header_route(host, &upstream);
        assert!(
            head.starts_with("HTTP/1.1 200"),
            "{content_types:?}: {head}"
        );
        assert!(whole, "{content_types:?}");
        assert_eq!(
            String::from_utf8_lossy(&got),
            "{\"echo\":\"Bearer [REDACTED]\"}",
            "{content_types:?}"
        );
    }
    // The UTF-8 byte-order mark starts a body the scan reads.
    let mut marked = vec![0xef, 0xbb, 0xbf];
    marked.extend_from_slice(CHARSET_ECHO.as_bytes());
    let upstream = upstream_replying(host, &["application/json"], marked);
    let (head, got, whole) = get_on_a_header_route(host, &upstream);
    assert!(head.starts_with("HTTP/1.1 200") && whole, "{head}");
    assert_eq!(got, b"\xef\xbb\xbf{\"echo\":\"Bearer [REDACTED]\"}");
}

/// A reply with no body is delivered whatever charset its `Content-Type` names.
#[test]
fn a_reply_with_no_body_is_delivered_whatever_charset_it_names() {
    let host = "api.echo.test";
    let upstream = upstream_replying(host, &["application/json; charset=utf-7"], Vec::new());
    let (head, got, whole) = get_on_a_header_route(host, &upstream);
    assert!(head.starts_with("HTTP/1.1 200") && whole, "{head}");
    assert!(got.is_empty());
}

/// A request on a credential route reaches the server without `Accept-Charset`, in any letter
/// case, and with its `Accept` as sent.
#[test]
fn accept_charset_is_removed_from_a_request_on_a_credential_route() {
    let host = "api.echo.test";
    for name in ["Accept-Charset", "accept-charset", "ACCEPT-CHARSET"] {
        let upstream = TlsUpstream::start_with_response(host, PLAIN_ECHO_RESPONSE);
        let port = upstream.port();
        let (store, phantom) = opaque_store(host, port, CHARSET_VALUE);
        let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
        let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));
        let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
        client.send_request(
            "GET",
            "/v1/echo",
            &[
                ("Authorization", &format!("Bearer {phantom}")),
                (name, "utf-16"),
                ("Accept", "text/plain;charset=utf-16"),
            ],
            b"",
        );
        let response = client.read_response();
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        let seen = upstream.last_request();
        assert_eq!(seen.header("accept-charset"), None, "{name}");
        assert_eq!(
            seen.header("accept").as_deref(),
            Some("text/plain;charset=utf-16")
        );
        assert_eq!(
            seen.header("authorization"),
            Some(format!("Bearer {CHARSET_VALUE}"))
        );
    }
}

/// A request that a signed route signs leaves without `Accept-Charset`, and its signature does
/// not name the field.
#[test]
fn a_signed_request_leaves_without_accept_charset() {
    let _env = harness::AwsEnvGuard::set(
        ECHO_KEY_ID,
        "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        Some(ECHO_TOKEN),
    );
    let host = "s3.us-east-1.amazonaws.com";
    let upstream = TlsUpstream::start(host);
    let port = upstream.port();
    let aws_auth = Locator::structured(
        [("source".to_string(), "aws".to_string())]
            .into_iter()
            .collect(),
    )
    .unwrap();
    let store = Arc::new(
        Vault::open(
            VaultConfig::new(Backend::local(), "t")
                .route(RouteSpec::signed_aws(pat(host, port), aws_auth)),
        )
        .unwrap()
        .into_vault(),
    );
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

    let mut client = WorkloadClient::connect_to_ip(proxy_port(&handle), host, port);
    client.send_request(
        "GET",
        "/",
        &[("Accept-Charset", "utf-16"), ("X-Kept", "yes")],
        b"",
    );
    assert_eq!(client.read_status(), 200);

    let seen = upstream.last_request();
    assert_eq!(seen.header("accept-charset"), None);
    let authorization = seen.header("authorization").expect("a signed request");
    let signed = authorization
        .split("SignedHeaders=")
        .nth(1)
        .and_then(|rest| rest.split(',').next())
        .expect("the signed header names");
    assert!(
        signed.split(';').any(|name| name == "x-kept"),
        "the fixture must show a sent header is signed, or the test proves nothing: {signed}"
    );
    assert!(
        !signed.split(';').any(|name| name == "accept-charset"),
        "{signed}"
    );
}

/// A host that no credential route names is left alone: its request keeps `Accept-Charset`, and
/// its reply in UTF-16 with a byte-order mark arrives as the server sent it.
#[test]
fn a_host_with_no_credential_route_keeps_its_charset() {
    let host = "api.echo.test";
    let mut body = wide_bytes("utf-16le", "\u{feff}");
    body.extend(wide_bytes("utf-16le", CHARSET_ECHO));
    let upstream = upstream_replying(host, &["application/json; charset=utf-16"], body.clone());
    let port = upstream.port();
    let handle = start_gateway(
        host,
        &upstream,
        CapabilitySet::default(),
        FixedPolicy::allowing(&[host]),
    );
    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request("GET", "/v1/echo", &[("Accept-Charset", "utf-16")], b"");
    let head = client.read_head();
    let mut got = Vec::new();
    std::io::Read::read_to_end(&mut client.response_body(&head), &mut got)
        .expect("a complete body");
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(got, body);
    assert_eq!(
        upstream.last_request().header("accept-charset").as_deref(),
        Some("utf-16")
    );
}

/// Send a `GET` with `headers` through a gateway with one `aws://` route for the upstream's host,
/// and return the reply's head, its body bytes, and whether the body arrived whole.
fn get_on_a_signed_route(
    upstream: &TlsUpstream,
    headers: &[(&str, &str)],
) -> (String, Vec<u8>, bool) {
    let host = "s3.us-east-1.amazonaws.com";
    let port = upstream.port();
    let aws_auth = Locator::structured(
        [("source".to_string(), "aws".to_string())]
            .into_iter()
            .collect(),
    )
    .unwrap();
    let store = Arc::new(
        Vault::open(
            VaultConfig::new(Backend::local(), "t")
                .route(RouteSpec::signed_aws(pat(host, port), aws_auth)),
        )
        .unwrap()
        .into_vault(),
    );
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
    let handle = start_gateway(host, upstream, controls, FixedPolicy::allowing(&[host]));
    let mut client = WorkloadClient::connect_to_ip(proxy_port(&handle), host, port);
    client.send_request("GET", "/bucket/object", headers, b"");
    let head = client.read_head();
    let mut body = Vec::new();
    let whole = std::io::Read::read_to_end(&mut client.response_body(&head), &mut body).is_ok();
    (head, body, whole)
}

/// The byte-order marks a response can start with.
const PART_STARTS: [&[u8]; 3] = [&[0xff, 0xfe], &[0xfe, 0xff], &[0x00, 0x00, 0xfe, 0xff]];

/// A partial response to a read with `Range` on a route that only signs is delivered whole
/// whatever bytes it starts with, for a range inside the object and for one from byte 0.
#[test]
fn a_part_of_an_object_on_a_signed_route_is_delivered_whatever_bytes_it_starts_with() {
    let _env = harness::AwsEnvGuard::set("FAKEACCESSKEYID0001", "fake-signing-key-0001", None);
    let host = "s3.us-east-1.amazonaws.com";
    for start in PART_STARTS {
        let mut part = start.to_vec();
        part.extend_from_slice(&[0x1f, 0x8b, 0x00, 0x7b, 0x41, 0x00, 0x42, 0x00]);
        // (the `Range` sent, the first byte of the part, the size of the object)
        let ranges: [(&str, usize, usize); 2] = [
            ("bytes=8388608-8388617", 8_388_608, 10_000_000_000),
            ("bytes=0-", 0, part.len()),
        ];
        for (range, first, size) in ranges {
            let sent = part.clone();
            let upstream = TlsUpstream::start_custom(host, move |tls, _request| {
                let head = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Type: binary/octet-stream\r\n\
                     Content-Range: bytes {first}-{}/{size}\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n",
                    first + sent.len() - 1,
                    sent.len()
                );
                std::io::Write::write_all(tls, head.as_bytes()).unwrap();
                std::io::Write::write_all(tls, &sent).unwrap();
                std::io::Write::flush(tls).unwrap();
            });
            let (head, got, whole) = get_on_a_signed_route(&upstream, &[("Range", range)]);
            assert_eq!(
                upstream.last_request().header("range").as_deref(),
                Some(range)
            );
            assert!(
                head.starts_with("HTTP/1.1 206"),
                "{start:02x?} {range}: {head}"
            );
            assert!(whole, "{start:02x?} {range}");
            assert_eq!(got, part, "{start:02x?} {range}");
        }
    }
}

/// A whole reply on a route that only signs is delivered whatever bytes it starts with, and a
/// signing credential written in UTF-16 or UTF-32 in it is replaced.
#[test]
fn a_whole_reply_on_a_signed_route_is_scanned_between_zero_bytes_too() {
    let _env = harness::AwsEnvGuard::set("FAKEACCESSKEYID0001", "fake-signing-key-0001", None);
    let host = "s3.us-east-1.amazonaws.com";
    for start in PART_STARTS {
        let mut body = start.to_vec();
        body.extend_from_slice(&[0x3c, 0x00, 0x45, 0x00, 0x72, 0x00, 0x72, 0x00]);
        let upstream = upstream_replying(host, &["application/xml"], body.clone());
        let (head, got, whole) = get_on_a_signed_route(&upstream, &[]);
        assert!(
            head.starts_with("HTTP/1.1 200") && whole,
            "{start:02x?}: {head}"
        );
        assert_eq!(got, body, "{start:02x?}");
    }
    for charset in ["utf-16le", "utf-16be", "utf-32le", "utf-32be"] {
        let body = wide_bytes(charset, "\u{feff}<Key>fake-signing-key-0001</Key>");
        let upstream = upstream_replying(host, &["application/xml"], body);
        let (head, got, whole) = get_on_a_signed_route(&upstream, &[]);
        assert!(
            head.starts_with("HTTP/1.1 200") && whole,
            "{charset}: {head}"
        );
        assert_eq!(
            got,
            wide_bytes(charset, "\u{feff}<Key>[REDACTED]</Key>"),
            "{charset}"
        );
    }
}

/// The response check a library caller runs without the gateway refuses a reply in a charset it
/// cannot read, in fixed words, replaces a value written in UTF-16, and passes a part of an object
/// on a signed route.
#[test]
fn the_library_response_check_refuses_a_charset_it_cannot_read_and_passes_a_part() {
    use egress_gateway::{HeaderMap, InterceptedResponse, Target};

    let _env = harness::AwsEnvGuard::set("FAKEACCESSKEYID0001", "fake-signing-key-0001", None);
    let host = "api.echo.test";
    let (store, _phantom) = opaque_store(host, 443, WHOLE_VALUE);
    let set = CapabilitySet::new(vec![CredentialCapability::new(pat(host, 443), store)]);
    let mut labelled = HeaderMap::new();
    labelled.append(
        "Content-Type",
        format!("text/plain; charset=utf-7-{WHOLE_VALUE}"),
    );
    let mut reply = InterceptedResponse::http(200, labelled, b"body".to_vec());
    assert_eq!(
        set.apply_to_response(&mut reply, &Target::new(host, 443))
            .unwrap_err(),
        "credential denied: the response to a credentialed request arrived with a Content-Type \
         charset that the response scan cannot read; it is refused rather than delivered unscanned"
    );
    let marked = vec![0xff, 0xfe, 0x7b, 0x00];
    let echo = wide_bytes("utf-16le", &format!("\u{feff}{{{WHOLE_VALUE}}}"));
    let mut reply = InterceptedResponse::http(200, HeaderMap::new(), echo);
    set.apply_to_response(&mut reply, &Target::new(host, 443))
        .unwrap();
    assert_eq!(reply.body, wide_bytes("utf-16le", "\u{feff}{[REDACTED]}"));

    let signed_host = "s3.us-west-2.amazonaws.com";
    let aws_auth = Locator::structured(
        [("source".to_string(), "aws".to_string())]
            .into_iter()
            .collect(),
    )
    .unwrap();
    let signer = Arc::new(
        Vault::open(
            VaultConfig::new(Backend::local(), "t")
                .route(RouteSpec::signed_aws(pat(signed_host, 443), aws_auth)),
        )
        .unwrap()
        .into_vault(),
    );
    let set = CapabilitySet::new(vec![CredentialCapability::new(
        pat(signed_host, 443),
        signer,
    )]);
    let mut part = InterceptedResponse::http(206, HeaderMap::new(), marked.clone());
    set.apply_to_response(&mut part, &Target::new(signed_host, 443))
        .unwrap();
    assert_eq!(part.body, marked);
    let mut whole = InterceptedResponse::http(200, HeaderMap::new(), marked.clone());
    set.apply_to_response(&mut whole, &Target::new(signed_host, 443))
        .unwrap();
    assert_eq!(whole.body, marked);
}

/// A request on a credential route reaches the server without each field that asks for part of
/// the response, sent alone and in any letter case, and the workload gets the whole response.
#[test]
fn each_range_field_is_removed_from_a_request_on_a_credential_route() {
    let host = "api.echo.test";
    let upstream = TlsUpstream::start_with_response(host, WHOLE_ECHO_RESPONSE);
    let port = upstream.port();
    let (store, phantom) = opaque_store(host, port, WHOLE_VALUE);
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

    for name in [
        "Range",
        "range",
        "RANGE",
        "If-Range",
        "if-range",
        "Request-Range",
        "REQUEST-RANGE",
        "x-ms-range",
        "X-Ms-Range",
    ] {
        let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
        client.send_request(
            "GET",
            "/v1/echo",
            &[
                ("Authorization", &format!("Bearer {phantom}")),
                (name, "bytes=0-18"),
            ],
            b"",
        );
        let response = client.read_response();

        let seen = upstream.last_request();
        for field in RANGE_FIELDS {
            assert_eq!(seen.header(field), None, "{name}: {field}");
        }
        assert_eq!(
            seen.header("authorization").as_deref(),
            Some("Bearer fake-whole-value-0001"),
            "{name}"
        );
        assert_eq!(response, WHOLE_ECHO_DELIVERED, "{name}");
    }
}

/// A `HEAD` on a credential route reaches the server without each field that asks for part of
/// the response, as a `GET` does.
#[test]
fn each_range_field_is_removed_from_a_head_on_a_credential_route() {
    let host = "api.echo.test";
    let upstream = TlsUpstream::start_with_response(
        host,
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    let port = upstream.port();
    let (store, phantom) = opaque_store(host, port, WHOLE_VALUE);
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request(
        "HEAD",
        "/v1/echo",
        &[
            ("Authorization", &format!("Bearer {phantom}")),
            ("Range", "bytes=0-18"),
            ("If-Range", "\"v1\""),
            ("Request-Range", "bytes=0-18"),
            ("x-ms-range", "bytes=0-18"),
        ],
        b"",
    );
    let response = client.read_response();

    let seen = upstream.last_request();
    assert!(seen.raw.starts_with("HEAD /v1/echo "), "{:?}", seen.raw);
    for field in RANGE_FIELDS {
        assert_eq!(seen.header(field), None, "{field}");
    }
    assert_eq!(
        seen.header("authorization").as_deref(),
        Some("Bearer fake-whole-value-0001")
    );
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response:?}");
}

/// A write on a credential route keeps its range fields, which say where its bytes go: a `PUT`
/// with `x-ms-range`, a `PUT` with `Range`, and a `POST` and a `PATCH` with all four reach the
/// server with them, and the workload gets the whole response.
#[test]
fn a_write_on_a_credential_route_keeps_its_range_fields() {
    let host = "api.echo.test";
    let upstream = TlsUpstream::start_with_response(host, WHOLE_ECHO_RESPONSE);
    let port = upstream.port();
    let (store, phantom) = opaque_store(host, port, WHOLE_VALUE);
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

    let all: &[(&str, &str)] = &[
        ("Range", "bytes=0-1"),
        ("If-Range", "\"v1\""),
        ("Request-Range", "bytes=0-1"),
        ("x-ms-range", "bytes=0-1"),
    ];
    for (method, fields) in [
        ("PUT", &[("x-ms-range", "bytes=0-1")][..]),
        ("PUT", &[("Range", "bytes=0-1")]),
        ("POST", all),
        ("PATCH", all),
    ] {
        let authorization = format!("Bearer {phantom}");
        let mut headers = vec![("Authorization", authorization.as_str())];
        headers.extend_from_slice(fields);
        let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
        client.send_request(method, "/v1/blob?comp=range", &headers, b"ok");
        let response = client.read_response();

        let seen = upstream.last_request();
        assert!(seen.raw.starts_with(method), "{:?}", seen.raw);
        for field in RANGE_FIELDS {
            let sent = fields
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(field))
                .map(|(_, value)| (*value).to_string());
            assert_eq!(seen.header(field), sent, "{method} {fields:?}: {field}");
        }
        assert_eq!(
            seen.header("authorization").as_deref(),
            Some("Bearer fake-whole-value-0001"),
            "{method}"
        );
        assert_eq!(response, WHOLE_ECHO_DELIVERED, "{method} {fields:?}");
    }
}

/// A partial reply to a write on a credential route is refused, with or without a range field
/// on the request. The write itself reached the server with its fields.
#[test]
fn a_partial_reply_to_a_write_on_a_credential_route_is_refused() {
    let host = "api.echo.test";
    for (marked, reply) in [
        ("status", PARTIAL_BY_STATUS),
        ("content-range", PARTIAL_BY_CONTENT_RANGE),
        ("media type", PARTIAL_BY_MEDIA_TYPE),
    ] {
        let upstream = TlsUpstream::start_with_response(host, reply);
        let port = upstream.port();
        let (store, phantom) = opaque_store(host, port, WHOLE_VALUE);
        let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
        let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

        for (method, range) in [
            ("PUT", Some("x-ms-range")),
            ("PUT", Some("Range")),
            ("POST", None),
        ] {
            let authorization = format!("Bearer {phantom}");
            let mut headers = vec![("Authorization", authorization.as_str())];
            if let Some(name) = range {
                headers.push((name, "bytes=0-1"));
            }
            let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
            client.send_request(method, "/v1/blob?comp=range", &headers, b"ok");
            let response = client.read_response();

            let seen = upstream.last_request();
            assert!(seen.raw.starts_with(method), "{:?}", seen.raw);
            if let Some(name) = range {
                assert_eq!(
                    seen.header(name).as_deref(),
                    Some("bytes=0-1"),
                    "{marked}: {method} {name}"
                );
            }
            assert_eq!(
                response, PARTIAL_REPLY_REFUSAL,
                "{marked}: {method} {range:?}"
            );
        }
    }
}

/// A partial reply on a credential route is refused, whichever way it is marked and whether or
/// not the request carried a range field. The request itself reached the server without one.
#[test]
fn a_partial_reply_on_a_credential_route_is_refused() {
    let host = "api.echo.test";
    for (marked, reply) in [
        ("status", PARTIAL_BY_STATUS),
        ("content-range", PARTIAL_BY_CONTENT_RANGE),
        (
            "content-range in another case",
            PARTIAL_BY_CONTENT_RANGE_OTHER_CASE,
        ),
        (
            "status and an empty content-range",
            PARTIAL_BY_STATUS_EMPTY_CONTENT_RANGE,
        ),
        ("media type", PARTIAL_BY_MEDIA_TYPE),
        ("status and content-range", PARTIAL_RESPONSE),
        (
            "content-range that Connection names",
            PARTIAL_BY_NAMED_CONTENT_RANGE,
        ),
        (
            "media type that Connection names",
            PARTIAL_BY_NAMED_MEDIA_TYPE,
        ),
    ] {
        let upstream = TlsUpstream::start_with_response(host, reply);
        let port = upstream.port();
        let (store, phantom) = opaque_store(host, port, WHOLE_VALUE);
        let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
        let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

        for with_range in [true, false] {
            let authorization = format!("Bearer {phantom}");
            let mut headers = vec![("Authorization", authorization.as_str())];
            if with_range {
                headers.push(("Range", "bytes=0-18"));
            }
            let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
            client.send_request("GET", "/v1/echo", &headers, b"");
            let response = client.read_response();

            let seen = upstream.last_request();
            for field in RANGE_FIELDS {
                assert_eq!(seen.header(field), None, "{marked}: {field}");
            }
            assert_eq!(
                response, PARTIAL_REPLY_REFUSAL,
                "{marked}, with a range field: {with_range}"
            );
        }
    }
}

/// A reply whose `Content-Range` counts rows, with no unit or with a unit other than bytes, is a
/// whole body: it is delivered on a credential route, scanned as one, with status `200` or
/// `206`. A `Range` on the request is still removed, and `Range-Unit` stays.
#[test]
fn a_reply_whose_range_counts_rows_is_delivered_on_a_credential_route() {
    let host = "api.echo.test";
    for (reply, delivered) in [
        (ROWS_RESPONSE, ROWS_DELIVERED),
        (ROWS_PAGE_RESPONSE, ROWS_PAGE_DELIVERED),
        (NAMED_ROWS_RESPONSE, NAMED_ROWS_DELIVERED),
        (
            NAMED_ROWS_RESPONSE_NAMED_BY_CONNECTION,
            NAMED_ROWS_DELIVERED,
        ),
    ] {
        let upstream = TlsUpstream::start_with_response(host, reply);
        let port = upstream.port();
        let (store, phantom) = opaque_store(host, port, WHOLE_VALUE);
        let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
        let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

        for with_range in [true, false] {
            let authorization = format!("Bearer {phantom}");
            let mut headers = vec![("Authorization", authorization.as_str())];
            if with_range {
                headers.push(("Range-Unit", "items"));
                headers.push(("Range", "0-24"));
            }
            let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
            client.send_request("GET", "/rows?limit=25", &headers, b"");
            let response = client.read_response();

            let seen = upstream.last_request();
            for field in RANGE_FIELDS {
                assert_eq!(seen.header(field), None, "{field}");
            }
            assert_eq!(
                seen.header("range-unit").as_deref(),
                with_range.then_some("items")
            );
            assert_eq!(response, delivered, "with a range field: {with_range}");
        }
    }
}

/// The response check a library caller runs without the gateway refuses a partial reply on a
/// credential route, and passes one on a signed route.
#[test]
fn the_library_response_check_refuses_a_partial_reply_except_on_a_signed_route() {
    use egress_gateway::{HeaderMap, InterceptedResponse, Target};

    let _env = harness::AwsEnvGuard::set("FAKEACCESSKEYID0001", "fake-signing-key-0001", None);
    let partial = || InterceptedResponse::http(206, HeaderMap::new(), b"part".to_vec());

    let host = "api.echo.test";
    let (store, _phantom) = opaque_store(host, 443, WHOLE_VALUE);
    let set = CapabilitySet::new(vec![CredentialCapability::new(pat(host, 443), store)]);
    let mut reply = partial();
    assert_eq!(
        set.apply_to_response(&mut reply, &Target::new(host, 443))
            .unwrap_err(),
        "credential denied: the response to a request on a credential route is partial \
         (status 206 with no Content-Range field); it is refused rather than delivered in part"
    );

    let signed_host = "s3.us-west-2.amazonaws.com";
    let aws_auth = Locator::structured(
        [("source".to_string(), "aws".to_string())]
            .into_iter()
            .collect(),
    )
    .unwrap();
    let signer = Arc::new(
        Vault::open(
            VaultConfig::new(Backend::local(), "t")
                .route(RouteSpec::signed_aws(pat(signed_host, 443), aws_auth)),
        )
        .unwrap()
        .into_vault(),
    );
    let set = CapabilitySet::new(vec![CredentialCapability::new(
        pat(signed_host, 443),
        signer,
    )]);
    let mut reply = partial();
    set.apply_to_response(&mut reply, &Target::new(signed_host, 443))
        .unwrap();
    assert_eq!(reply.body, b"part");
}

/// The library response check on a host and port that a signed route and a header route share:
/// a partial reply to a request that only the signer matches is delivered, and one on the header
/// route or on a path no route matches is refused.
#[test]
fn the_library_response_check_passes_a_signed_partial_reply_on_a_host_another_route_names() {
    use egress_gateway::{HeaderMap, InterceptedResponse, Target};

    let _env = harness::AwsEnvGuard::set("FAKEACCESSKEYID0001", "fake-signing-key-0001", None);
    let host = "s3.us-west-2.amazonaws.com";
    let aws_auth = Locator::structured(
        [("source".to_string(), "aws".to_string())]
            .into_iter()
            .collect(),
    )
    .unwrap();
    let signed = DestinationPattern::parse(&format!("{host}:443/@bucket/")).unwrap();
    let signer = Arc::new(
        Vault::open(
            VaultConfig::new(Backend::local(), "t")
                .route(RouteSpec::signed_aws(signed.clone(), aws_auth)),
        )
        .unwrap()
        .into_vault(),
    );
    let other = DestinationPattern::parse(&format!("{host}:443/v1/")).unwrap();
    let (store, _phantom) = opaque_store_for(other.clone(), ROUTE_VALUE);
    let set = CapabilitySet::new(vec![
        CredentialCapability::new(signed, signer),
        CredentialCapability::new(other, store),
    ]);

    for (path, delivered) in [
        ("/@bucket/key", true),
        ("/%40bucket/key", true),
        ("/v1/items", false),
        ("/other", false),
    ] {
        let mut target = Target::new(host, 443);
        target.path = path.to_string();
        let mut reply = InterceptedResponse::http(206, HeaderMap::new(), b"part".to_vec());
        let checked = set.apply_to_response(&mut reply, &target);
        if delivered {
            assert_eq!(checked, Ok(()), "{path}");
            assert_eq!(reply.body, b"part", "{path}");
        } else {
            assert_eq!(
                checked,
                Err(
                    "credential denied: the response to a request on a credential route is \
                     partial (status 206 with no Content-Range field); it is refused rather than \
                     delivered in part"
                        .to_string()
                ),
                "{path}"
            );
        }
    }
}

/// A gateway that re-routes `original` to the upstream at `backend_host`, with `controls`.
fn start_rerouted(
    original: &str,
    backend_host: &str,
    upstream: &TlsUpstream,
    controls: CapabilitySet,
) -> egress_gateway::MitmHandle {
    let port = upstream.port();
    let config = MitmConfig {
        upstream_ca_pems: vec![upstream.ca_pem()],
        dns_overrides: vec![(backend_host.to_string(), "127.0.0.1".parse().unwrap())],
        backends: vec![(
            pat(original, port),
            BackendDial {
                host: backend_host.to_string(),
                port,
                tls: true,
                path_prefix: String::new(),
            },
        )],
        ..MitmConfig::default()
    };
    let emitter = Box::new(RECORDS.with(Clone::clone));
    MitmInterceptor::start_with(
        config,
        controls,
        FixedPolicy::allowing(&[original]),
        emitter,
        None,
    )
    .unwrap()
}

/// A re-routed request that gets the backend's token leaves without its range fields, and a
/// partial reply from the backend is refused.
#[test]
fn a_rerouted_request_with_a_backend_token_loses_its_range_fields() {
    let backend_host = "gw.example.test";
    let original = "api.files.test";
    let upstream = TlsUpstream::start_with_response(backend_host, PARTIAL_RESPONSE);
    let port = upstream.port();
    let controls = CapabilitySet::new(vec![CredentialCapability::new(
        pat(original, port),
        backend_store(original, port, "fake-backend-token-0001"),
    )]);
    let handle = start_rerouted(original, backend_host, &upstream, controls);

    let mut client = WorkloadClient::connect(proxy_port(&handle), original, port);
    client.send_request("GET", "/file", &[("Range", "bytes=0-18")], b"");
    let response = client.read_response();

    let seen = upstream.last_request();
    assert_eq!(seen.header("range"), None);
    assert_eq!(
        seen.header("authorization").as_deref(),
        Some("Bearer fake-backend-token-0001")
    );
    assert_eq!(response, PARTIAL_REPLY_REFUSAL);
}

/// A re-routed request that only the backend's `aws://` auth signs keeps its range field, which
/// is signed, and its partial reply is delivered.
#[test]
fn a_rerouted_request_that_only_a_backend_signer_edits_keeps_its_range_fields() {
    let _env = harness::AwsEnvGuard::set("FAKEACCESSKEYID0001", "fake-signing-key-0001", None);
    let backend_host = "gw.gateway.bedrock-agentcore.us-east-1.amazonaws.com";
    let original = "api.files.test";
    let upstream = TlsUpstream::start_with_response(backend_host, PARTIAL_RESPONSE);
    let port = upstream.port();
    let aws_auth = Locator::structured(
        [("source".to_string(), "aws".to_string())]
            .into_iter()
            .collect(),
    )
    .unwrap();
    let store = Arc::new(
        Vault::open(
            VaultConfig::new(Backend::local(), "t").route(
                RouteSpec::signed_aws(pat(backend_host, port), aws_auth)
                    .aws_scope("bedrock-agentcore", "us-east-1"),
            ),
        )
        .unwrap()
        .into_vault(),
    );
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(original, port), store)]);
    let handle = start_rerouted(original, backend_host, &upstream, controls);

    let mut client = WorkloadClient::connect(proxy_port(&handle), original, port);
    client.send_request("GET", "/file", &[("Range", "bytes=0-18")], b"");
    let response = client.read_response();

    let seen = upstream.last_request();
    assert_eq!(seen.header("range").as_deref(), Some("bytes=0-18"));
    let authz = seen.header("authorization").expect("a signed request");
    let signed_headers = authz
        .split("SignedHeaders=")
        .nth(1)
        .and_then(|rest| rest.split(',').next())
        .expect("signed headers");
    assert!(
        signed_headers.split(';').any(|name| name == "range"),
        "{signed_headers}"
    );
    assert_eq!(response, PARTIAL_RESPONSE_DELIVERED_SCANNED);
}

/// A re-routed `GET` that only the backend's `aws://` auth signs loses its range fields before
/// that signature, and its partial reply is refused, when another route's credential is scanned
/// on the host and port the workload named.
#[test]
fn a_rerouted_request_on_a_host_another_route_names_loses_its_range_fields() {
    let _env = harness::AwsEnvGuard::set("FAKEACCESSKEYID0001", "fake-signing-key-0001", None);
    let backend_host = "gw.gateway.bedrock-agentcore.us-east-1.amazonaws.com";
    let original = "api.files.test";
    let upstream = TlsUpstream::start_with_response(backend_host, PARTIAL_RESPONSE);
    let port = upstream.port();
    let aws_auth = Locator::structured(
        [("source".to_string(), "aws".to_string())]
            .into_iter()
            .collect(),
    )
    .unwrap();
    let store = Arc::new(
        Vault::open(
            VaultConfig::new(Backend::local(), "t").route(
                RouteSpec::signed_aws(pat(backend_host, port), aws_auth)
                    .aws_scope("bedrock-agentcore", "us-east-1"),
            ),
        )
        .unwrap()
        .into_vault(),
    );
    let other = DestinationPattern::parse(&format!("{original}:{port}/v1/")).unwrap();
    let (other_store, _phantom) = opaque_store_for(other.clone(), ROUTE_VALUE);
    let controls = CapabilitySet::new(vec![
        CredentialCapability::new(pat(original, port), store),
        CredentialCapability::new(other, other_store),
    ]);
    let handle = start_rerouted(original, backend_host, &upstream, controls);

    let mut client = WorkloadClient::connect(proxy_port(&handle), original, port);
    client.send_request("GET", "/file", &[("Range", "bytes=0-18")], b"");
    let response = client.read_response();

    let seen = upstream.last_request();
    assert_eq!(seen.header("range"), None);
    let authz = seen.header("authorization").expect("a signed request");
    let signed_headers = authz
        .split("SignedHeaders=")
        .nth(1)
        .and_then(|rest| rest.split(',').next())
        .expect("signed headers");
    assert!(
        !signed_headers.split(';').any(|name| name == "range"),
        "{signed_headers}"
    );
    assert_eq!(response, PARTIAL_REPLY_REFUSAL);
}

/// A request no route matches keeps its range fields, and its partial reply is delivered as the
/// server sent it.
#[test]
fn a_request_no_route_matches_keeps_its_range_fields_and_its_partial_reply() {
    let host = "files.unbound.test";
    let upstream = TlsUpstream::start_with_response(host, PARTIAL_RESPONSE);
    let port = upstream.port();
    let (store, _phantom) = opaque_store("api.echo.test", port, WHOLE_VALUE);
    let controls = CapabilitySet::new(vec![CredentialCapability::new(
        pat("api.echo.test", port),
        store,
    )]);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request(
        "GET",
        "/file",
        &[("Range", "bytes=0-18"), ("If-Range", "\"v1\"")],
        b"",
    );
    let response = client.read_response();

    let seen = upstream.last_request();
    assert_eq!(seen.header("range").as_deref(), Some("bytes=0-18"));
    assert_eq!(seen.header("if-range").as_deref(), Some("\"v1\""));
    assert_eq!(response, PARTIAL_RESPONSE_DELIVERED);
}

#[test]
fn a_gzip_echo_is_refused_when_connection_names_its_content_encoding() {
    let sized = format!("Content-Length: {}\r\n", GZIP_ECHO_BODY.len());
    let chunked = "Transfer-Encoding: chunked\r\n";
    for (framing, connection) in [
        (sized.as_str(), "Connection: close, Content-Encoding\r\n"),
        (sized.as_str(), "Connection: Content-Encoding\r\n"),
        (
            sized.as_str(),
            "Connection: close\r\nConnection: CONTENT-ENCODING\r\n",
        ),
        (chunked, "Connection: close, Content-Encoding\r\n"),
    ] {
        let mut reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\n\
             {framing}{connection}\r\n"
        )
        .into_bytes();
        if framing == chunked {
            reply.extend_from_slice(format!("{:x}\r\n", GZIP_ECHO_BODY.len()).as_bytes());
            reply.extend_from_slice(GZIP_ECHO_BODY);
            reply.extend_from_slice(b"\r\n0\r\n\r\n");
        } else {
            reply.extend_from_slice(GZIP_ECHO_BODY);
        }
        let host = "api.echo.test";
        let upstream = TlsUpstream::start_with_response(host, Box::leak(reply.into_boxed_slice()));
        let port = upstream.port();
        let (store, phantom) = opaque_store(host, port, "fake-token-value");
        let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
        let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

        let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
        client.send_request(
            "GET",
            "/v1/echo",
            &[("Authorization", &format!("Bearer {phantom}"))],
            b"",
        );

        assert_eq!(
            client.read_response(),
            "HTTP/1.1 403 Forbidden\r\nconnection: close\r\nx-strands-box-egress: refused\r\n\
             content-length: 34\r\n\r\nresponse blocked by egress control",
            "{framing:?} {connection:?}: only the refusal may reach the workload"
        );
    }
}

#[test]
fn a_plain_echo_of_the_real_secret_is_redacted() {
    let host = "api.echo.test";
    let upstream = TlsUpstream::start_with_response(host, PLAIN_ECHO_RESPONSE);
    let port = upstream.port();
    let (store, phantom) = opaque_store(host, port, "sk_live_REALSECRET");
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request(
        "GET",
        "/v1/echo",
        &[("Authorization", &format!("Bearer {phantom}"))],
        b"",
    );
    let response = client.read_response();

    assert!(response.starts_with("HTTP/1.1 200"), "{response:?}");
    assert!(
        !response.contains("sk_live_REALSECRET") && response.contains("[REDACTED]"),
        "the echoed secret must be redacted: {response:?}"
    );
}

/// The fixed credential the host-and-port scrub tests bind.
const ROUTE_VALUE: &str = "fake-route-value-0001";

/// An upstream reply that returns [`ROUTE_VALUE`] in a header and in its body.
const ROUTE_ECHO_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Last-Authorization: Bearer fake-route-value-0001\r\nContent-Length: 39\r\nConnection: close\r\n\r\n{\"last\":\"Bearer fake-route-value-0001\"}";

/// What the workload receives for [`ROUTE_ECHO_RESPONSE`] once each copy is replaced, with the
/// chunked body joined.
const ROUTE_ECHO_SCRUBBED: &str = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nX-Last-Authorization: Bearer [REDACTED]\r\ntransfer-encoding: chunked\r\n\r\n{\"last\":\"Bearer [REDACTED]\"}";

/// What the workload receives when the gateway refuses a response.
const RESPONSE_REFUSAL: &str = "HTTP/1.1 403 Forbidden\r\nconnection: close\r\nx-strands-box-egress: refused\r\ncontent-length: 34\r\n\r\nresponse blocked by egress control";

/// `reply` with its chunked body joined, as [`WorkloadClient::read_response`] returns one.
fn with_chunks_joined(reply: &str) -> String {
    let (head, mut rest) = reply.split_once("\r\n\r\n").expect("a complete head");
    let mut body = String::new();
    loop {
        let (size, after) = rest.split_once("\r\n").expect("a chunk size line");
        let size = usize::from_str_radix(size, 16).expect("a hex chunk size");
        if size == 0 {
            break;
        }
        body.push_str(&after[..size]);
        rest = &after[size + 2..];
    }
    format!("{head}\r\n\r\n{body}")
}

/// A request on another path of a host and port a route binds attaches nothing, asks for an
/// unencoded response, and gets its response with each copy of the route's credential replaced.
/// A request to another port of that host keeps its own `Accept-Encoding` and its response.
#[test]
fn an_echo_on_another_path_of_a_bound_host_is_redacted_and_one_on_another_port_is_not() {
    let host = "api.echo.test";
    // Another path of the bound port, then another port of the bound host.
    for (other_port, path) in [(false, "/last"), (true, "/v1/echo")] {
        let upstream = TlsUpstream::start_with_response(host, ROUTE_ECHO_RESPONSE);
        let port = upstream.port();
        let pattern = if other_port {
            format!("{host}:{}", port.wrapping_add(1))
        } else {
            format!("{host}:{port}/v1/")
        };
        let pattern = DestinationPattern::parse(&pattern).unwrap();
        let (store, _phantom) = opaque_store_for(pattern.clone(), ROUTE_VALUE);
        let controls = CapabilitySet::new(vec![CredentialCapability::new(pattern, store)]);
        let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

        let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
        client.send_request("GET", path, &[("Accept-Encoding", "gzip")], b"");
        let response = client.read_response();

        let seen = upstream.last_request();
        assert_eq!(seen.header("authorization"), None, "{path}");
        if other_port {
            assert_eq!(seen.header("accept-encoding").as_deref(), Some("gzip"));
            assert_eq!(
                response.as_bytes(),
                ROUTE_ECHO_RESPONSE_AS_DELIVERED,
                "{path}"
            );
        } else {
            assert_eq!(seen.header("accept-encoding").as_deref(), Some("identity"));
            assert_eq!(response, ROUTE_ECHO_SCRUBBED, "{path}");
        }
    }
}

/// [`ROUTE_ECHO_RESPONSE`] as the gateway delivers it untouched: the same fields and body, with
/// `Connection: close` first.
const ROUTE_ECHO_RESPONSE_AS_DELIVERED: &[u8] = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nX-Last-Authorization: Bearer fake-route-value-0001\r\nContent-Length: 39\r\n\r\n{\"last\":\"Bearer fake-route-value-0001\"}";

/// Under a wildcard route, a request to a sibling host on a path the route does not bind attaches
/// nothing, asks for an unencoded response, and gets each copy of the route's credential replaced.
/// The host the wildcard is written under keeps its response and its own `Accept-Encoding`.
#[test]
fn an_echo_from_a_wildcard_sibling_is_redacted_and_one_from_the_wildcards_own_host_is_not() {
    for (host, scanned) in [("sibling.wild.test", true), ("wild.test", false)] {
        let upstream = TlsUpstream::start_with_response(host, ROUTE_ECHO_RESPONSE);
        let port = upstream.port();
        let pattern = DestinationPattern::parse(&format!("*.wild.test:{port}/v1/")).unwrap();
        let (store, _phantom) = opaque_store_for(pattern.clone(), ROUTE_VALUE);
        let controls = CapabilitySet::new(vec![CredentialCapability::new(pattern, store)]);
        let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

        let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
        client.send_request("GET", "/last", &[("Accept-Encoding", "gzip")], b"");
        let response = client.read_response();

        let seen = upstream.last_request();
        assert_eq!(seen.header("authorization"), None, "{host}");
        assert_eq!(
            seen.header("accept-encoding").as_deref(),
            Some(if scanned { "identity" } else { "gzip" }),
            "{host}"
        );
        if scanned {
            assert_eq!(response, ROUTE_ECHO_SCRUBBED, "{host}");
        } else {
            assert_eq!(
                response.as_bytes(),
                ROUTE_ECHO_RESPONSE_AS_DELIVERED,
                "{host}"
            );
        }
    }
}

/// A host no route names keeps its response and its own `Accept-Encoding`, byte for byte.
#[test]
fn an_echo_from_a_host_no_route_names_is_delivered_unchanged() {
    let host = "api.unbound.test";
    let upstream = TlsUpstream::start_with_response(host, ROUTE_ECHO_RESPONSE);
    let port = upstream.port();
    let pattern = DestinationPattern::parse(&format!("api.echo.test:{port}/v1/")).unwrap();
    let (store, _phantom) = opaque_store_for(pattern.clone(), ROUTE_VALUE);
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pattern, store)]);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request("GET", "/last", &[("Accept-Encoding", "gzip")], b"");
    let response = client.read_response();

    assert_eq!(
        upstream.last_request().header("accept-encoding").as_deref(),
        Some("gzip")
    );
    assert_eq!(response.as_bytes(), ROUTE_ECHO_RESPONSE_AS_DELIVERED);
}

/// A plain `http://` request to another path of a host and port a route binds goes through the
/// same response path: it asks for an unencoded response, and each copy of the credential is
/// replaced.
#[test]
fn a_plain_http_echo_on_another_path_of_a_bound_host_is_redacted() {
    let host = "api.plain-echo.test";
    let origin = PlainOrigin::start_with_response(ROUTE_ECHO_RESPONSE);
    let port = origin.port;
    // The route binds `/v1/` on the origin's port, so `/last` is another path of that port.
    let pattern = DestinationPattern::parse(&format!("{host}:{port}/v1/")).unwrap();
    let (store, _phantom) = opaque_store_for(pattern.clone(), ROUTE_VALUE);
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pattern, store)]);
    let config = MitmConfig {
        dns_overrides: vec![(host.to_string(), "127.0.0.1".parse().unwrap())],
        ..MitmConfig::default()
    };
    let emitter = Box::new(RECORDS.with(Clone::clone));
    let handle = MitmInterceptor::start_with(
        config,
        controls,
        FixedPolicy::allowing(&[host]),
        emitter,
        None,
    )
    .unwrap();

    let reply = plain_exchange(
        proxy_port(&handle),
        &format!(
            "GET http://{host}:{port}/last HTTP/1.1\r\nHost: {host}:{port}\r\n\
             Accept-Encoding: gzip\r\nConnection: close\r\n\r\n"
        ),
    );

    let requests = origin.requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    let sent = requests[0].to_ascii_lowercase();
    assert!(sent.contains("\r\naccept-encoding: identity\r\n"), "{sent}");
    assert!(!sent.contains("accept-encoding: gzip"), "{sent}");
    assert_eq!(with_chunks_joined(&reply), ROUTE_ECHO_SCRUBBED);
}

/// What an HTTP/1.0 workload receives for [`ROUTE_ECHO_RESPONSE`] once each copy is replaced: no
/// `Content-Length` and no chunk framing, with the body ended by the close of the connection.
const ROUTE_ECHO_SCRUBBED_HTTP_1_0: &str = "HTTP/1.0 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nX-Last-Authorization: Bearer [REDACTED]\r\n\r\n{\"last\":\"Bearer [REDACTED]\"}";

/// The same plain `http://` request sent as HTTP/1.0 gets the replaced body with no chunk framing.
#[test]
fn a_plain_http_1_0_echo_on_another_path_of_a_bound_host_ends_with_the_connection() {
    let host = "api.plain-echo-1-0.test";
    let origin = PlainOrigin::start_with_response(ROUTE_ECHO_RESPONSE);
    let port = origin.port;
    let pattern = DestinationPattern::parse(&format!("{host}:{port}/v1/")).unwrap();
    let (store, _phantom) = opaque_store_for(pattern.clone(), ROUTE_VALUE);
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pattern, store)]);
    let config = MitmConfig {
        dns_overrides: vec![(host.to_string(), "127.0.0.1".parse().unwrap())],
        ..MitmConfig::default()
    };
    let emitter = Box::new(RECORDS.with(Clone::clone));
    let handle = MitmInterceptor::start_with(
        config,
        controls,
        FixedPolicy::allowing(&[host]),
        emitter,
        None,
    )
    .unwrap();

    let reply = plain_exchange(
        proxy_port(&handle),
        &format!("GET http://{host}:{port}/last HTTP/1.0\r\nHost: {host}:{port}\r\n\r\n"),
    );

    assert_eq!(origin.requests().len(), 1);
    assert_eq!(reply, ROUTE_ECHO_SCRUBBED_HTTP_1_0);
}

/// An encoded reply on another path of a bound host and port is refused, as on the bound route.
#[test]
fn a_gzip_echo_on_another_path_of_a_bound_host_is_refused() {
    let host = "api.echo.test";
    let upstream = TlsUpstream::start_with_response(host, GZIP_ECHO_RESPONSE);
    let port = upstream.port();
    let pattern = DestinationPattern::parse(&format!("{host}:{port}/v1/")).unwrap();
    let (store, _phantom) = opaque_store_for(pattern.clone(), ROUTE_VALUE);
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pattern, store)]);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request("GET", "/last", &[], b"");
    let response = client.read_response();

    assert_eq!(response, RESPONSE_REFUSAL);
}

/// A request on another path of a route's host and port leaves without `Accept-Charset`; a reply
/// to it in a charset the scan cannot read is refused, and one in UTF-16 has the value replaced,
/// like one on the route.
#[test]
fn a_reply_on_another_path_of_a_bound_host_is_checked_for_its_charset() {
    let host = "api.echo.test";
    let get_last = |content_type: &str, body: Vec<u8>| {
        let upstream = upstream_replying(host, &[content_type], body);
        let port = upstream.port();
        let pattern = DestinationPattern::parse(&format!("{host}:{port}/v1/")).unwrap();
        let (store, _phantom) = opaque_store_for(pattern.clone(), CHARSET_VALUE);
        let controls = CapabilitySet::new(vec![CredentialCapability::new(pattern, store)]);
        let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));
        let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
        client.send_request("GET", "/last", &[("Accept-Charset", "utf-16")], b"");
        let head = client.read_head();
        let mut got = Vec::new();
        std::io::Read::read_to_end(&mut client.response_body(&head), &mut got).unwrap();
        assert_eq!(upstream.last_request().header("accept-charset"), None);
        (head, got)
    };

    let body = CHARSET_ECHO.replace('-', "+AC0-").into_bytes();
    let (head, got) = get_last("application/json; charset=utf-7", body);
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
    assert_eq!(got, b"response blocked by egress control");

    let body = wide_bytes("utf-16le", CHARSET_ECHO);
    let (head, got) = get_last("application/json; charset=utf-16", body);
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(got, wide_bytes("utf-16le", CHARSET_ECHO_SCRUBBED));
}

// ============================================================================================
// `Set-Cookie` on a credential route
// ============================================================================================

/// An upstream reply that sets a new session cookie.
const NEW_SET_COOKIE_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nSet-Cookie: session=session-new-4567; Path=/\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

/// An upstream reply whose `Set-Cookie` echoes the injected session secret.
const ECHO_SET_COOKIE_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nSet-Cookie: session=session-old-0123; Path=/\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

/// An upstream reply with two `Set-Cookie` headers that both echo the injected session secret.
const TWO_ECHO_SET_COOKIE_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nSet-Cookie: session=session-old-0123; Path=/\r\nSet-Cookie: session=session-old-0123; Path=/v1\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

/// Answer one `GET target` on an opaque route that places `secret` by `inject` with `response`,
/// where `{}` in `target` or in the value of `header` stands for the route's phantom, and return
/// what the upstream saw and the response the workload read.
fn set_cookie_exchange(
    inject: InjectMode,
    check: PhantomCheck,
    secret: &str,
    target: &str,
    header: Option<(&str, &str)>,
    response: &'static [u8],
) -> (SeenRequest, String) {
    let host = "api.cookie.test";
    let upstream = TlsUpstream::start_with_response(host, response);
    let port = upstream.port();
    let route = RouteSpec::opaque(pat(host, port), env_locator(secret), inject);
    let config = VaultConfig::new(Backend::local(), "tenant");
    let opened = Vault::open(config.route(route.phantom_check(check))).unwrap();
    let phantom = opened.phantoms()[0].token().to_string();
    let store = Arc::new(opened.into_vault());
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    let header = header.map(|(name, value)| (name, value.replace("{}", &phantom)));
    let headers: Vec<(&str, &str)> = header
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();
    client.send_request("GET", &target.replace("{}", &phantom), &headers, b"");
    let response = client.read_response();

    (upstream.last_request(), response)
}

#[test]
fn a_cookie_route_removes_a_new_set_cookie_session_value_from_the_response() {
    let (seen, response) = set_cookie_exchange(
        InjectMode::header("session={}", Some("Cookie".to_string())).unwrap(),
        PhantomCheck::Strict,
        "session-old-0123",
        "/v1/x",
        Some(("Cookie", "session={}")),
        NEW_SET_COOKIE_RESPONSE,
    );

    let sent = seen.header("cookie");
    assert_eq!(sent.as_deref(), Some("session=session-old-0123"));
    assert!(response.starts_with("HTTP/1.1 200"), "{response:?}");
    assert_eq!(harness::header_value(&response, "set-cookie"), None);
    assert!(!response.contains("session-new-4567"), "{response:?}");
    // The body is unchanged.
    assert!(response.ends_with("ok"), "{response:?}");
}

#[test]
fn a_cookie_route_removes_a_set_cookie_echo_of_the_injected_secret() {
    let (_, response) = set_cookie_exchange(
        InjectMode::header("session={}", Some("Cookie".to_string())).unwrap(),
        PhantomCheck::Strict,
        "session-old-0123",
        "/v1/x",
        Some(("Cookie", "session={}")),
        ECHO_SET_COOKIE_RESPONSE,
    );

    assert!(response.starts_with("HTTP/1.1 200"), "{response:?}");
    assert_eq!(harness::header_value(&response, "set-cookie"), None);
    assert!(!response.contains("session-old-0123"), "{response:?}");
    assert!(!response.contains("[REDACTED]"), "{response:?}");
}

#[test]
fn a_cookie_route_removes_two_set_cookie_echoes_and_does_not_refuse_the_response() {
    let (_, response) = set_cookie_exchange(
        InjectMode::header("session={}", Some("Cookie".to_string())).unwrap(),
        PhantomCheck::Strict,
        "session-old-0123",
        "/v1/x",
        Some(("Cookie", "session={}")),
        TWO_ECHO_SET_COOKIE_RESPONSE,
    );

    assert!(response.starts_with("HTTP/1.1 200"), "{response:?}");
    assert_eq!(harness::header_value(&response, "set-cookie"), None);
    assert!(!response.contains("session-old-0123"), "{response:?}");
    assert!(response.ends_with("ok"), "{response:?}");
}

#[test]
fn a_new_set_cookie_session_value_reaches_the_workload_on_basic_auth_and_query_param_routes() {
    let (seen, response) = set_cookie_exchange(
        InjectMode::query_param("key").unwrap(),
        PhantomCheck::Strict,
        "session-old-0123",
        "/v1/x?key={}",
        None,
        NEW_SET_COOKIE_RESPONSE,
    );
    assert!(seen.raw.contains("key=session-old-0123"));
    // The route does not take over the `Cookie` header, so `Set-Cookie` still reaches the workload.
    let set_cookie = harness::header_value(&response, "set-cookie");
    assert_eq!(set_cookie, Some("session=session-new-4567; Path=/"));

    // The route is advisory, so the workload sends no `Basic` placeholder and this needs no base64 helper.
    let (seen, response) = set_cookie_exchange(
        InjectMode::basic_auth(),
        PhantomCheck::Advisory,
        "fake-user:fake-pass-0123",
        "/v1/x",
        None,
        NEW_SET_COOKIE_RESPONSE,
    );
    let sent = seen.header("authorization").unwrap_or_default();
    assert!(sent.starts_with("Basic "));
    let set_cookie = harness::header_value(&response, "set-cookie");
    assert_eq!(set_cookie, Some("session=session-new-4567; Path=/"));
}

#[test]
fn set_cookie_reaches_the_workload_unchanged_with_no_credential_route() {
    let host = "api.cookie.test";
    let upstream = TlsUpstream::start_with_response(host, NEW_SET_COOKIE_RESPONSE);
    let port = upstream.port();
    let controls = CapabilitySet::default();
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request("GET", "/v1/x", &[], b"");
    let response = client.read_response();

    assert!(response.starts_with("HTTP/1.1 200"), "{response:?}");
    let set_cookie = harness::header_value(&response, "set-cookie");
    assert_eq!(set_cookie, Some("session=session-new-4567; Path=/"));
}

/// An upstream reply with three `Set-Cookie` headers: a new session value, the injected session secret, then an unrelated cookie.
const ONE_ECHO_OF_THREE_SET_COOKIE_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nSet-Cookie: session=session-new-4567; Path=/\r\nSet-Cookie: session=session-old-0123; Path=/\r\nSet-Cookie: theme=dark\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

#[test]
fn a_cookie_route_removes_all_three_set_cookie_headers() {
    let (_, response) = set_cookie_exchange(
        InjectMode::header("session={}", Some("Cookie".to_string())).unwrap(),
        PhantomCheck::Strict,
        "session-old-0123",
        "/v1/x",
        Some(("Cookie", "session={}")),
        ONE_ECHO_OF_THREE_SET_COOKIE_RESPONSE,
    );

    assert!(response.starts_with("HTTP/1.1 200"), "{response:?}");
    let set_cookies: Vec<&str> = response
        .split("\r\n")
        .filter(|line| line.to_ascii_lowercase().starts_with("set-cookie:"))
        .collect();
    assert!(set_cookies.is_empty(), "{set_cookies:?}");
    assert!(response.ends_with("ok"), "{response:?}");
}

/// An upstream redirect that sets a new session cookie.
const REDIRECT_SET_COOKIE_RESPONSE: &[u8] = b"HTTP/1.1 302 Found\r\nLocation: /v1/next\r\nSet-Cookie: session=session-new-4567; Path=/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

#[test]
fn a_cookie_route_removes_set_cookie_from_a_302_and_keeps_location() {
    let (_, response) = set_cookie_exchange(
        InjectMode::header("session={}", Some("Cookie".to_string())).unwrap(),
        PhantomCheck::Strict,
        "session-old-0123",
        "/v1/x",
        Some(("Cookie", "session={}")),
        REDIRECT_SET_COOKIE_RESPONSE,
    );

    assert!(response.starts_with("HTTP/1.1 302"), "{response:?}");
    assert_eq!(harness::header_value(&response, "set-cookie"), None);
    let location = harness::header_value(&response, "location");
    assert_eq!(location, Some("/v1/next"));
}

#[test]
fn a_cookie_route_is_matched_without_regard_to_the_case_of_its_header_name() {
    for name in ["cookie", "COOKIE"] {
        let (seen, response) = set_cookie_exchange(
            InjectMode::header("session={}", Some(name.to_string())).unwrap(),
            PhantomCheck::Strict,
            "session-old-0123",
            "/v1/x",
            Some(("Cookie", "session={}")),
            NEW_SET_COOKIE_RESPONSE,
        );

        let sent = seen.header("cookie");
        assert_eq!(sent.as_deref(), Some("session=session-old-0123"), "{name}");
        let set_cookie = harness::header_value(&response, "set-cookie");
        assert_eq!(set_cookie, None, "{name}");
    }
}

#[test]
fn an_advisory_cookie_route_removes_set_cookie_when_the_request_carries_no_cookie() {
    let (seen, response) = set_cookie_exchange(
        InjectMode::header("session={}", Some("Cookie".to_string())).unwrap(),
        PhantomCheck::Advisory,
        "session-old-0123",
        "/v1/x",
        None,
        NEW_SET_COOKIE_RESPONSE,
    );

    let sent = seen.header("cookie");
    assert_eq!(sent.as_deref(), Some("session=session-old-0123"));
    assert!(response.starts_with("HTTP/1.1 200"), "{response:?}");
    assert_eq!(harness::header_value(&response, "set-cookie"), None);
}

#[test]
fn a_cookie_route_matched_second_of_two_still_removes_set_cookie() {
    let host = "api.cookie.test";
    let upstream = TlsUpstream::start_with_response(host, NEW_SET_COOKIE_RESPONSE);
    let port = upstream.port();
    let other = Vault::open(
        VaultConfig::new(Backend::local(), "tenant").route(RouteSpec::opaque(
            pat("other.test", port),
            env_locator("other-secret-0123"),
            InjectMode::header("Bearer {}", None).unwrap(),
        )),
    )
    .unwrap();
    let opened = Vault::open(VaultConfig::new(Backend::local(), "tenant").route(
        RouteSpec::opaque(
            pat(host, port),
            env_locator("session-old-0123"),
            InjectMode::header("session={}", Some("Cookie".to_string())).unwrap(),
        ),
    ))
    .unwrap();
    let phantom = opened.phantoms()[0].token().to_string();
    // The first capability matches and attaches nothing, so the `Cookie` route's flag must survive
    // being captured second.
    let controls = CapabilitySet::new(vec![
        CredentialCapability::new(
            DestinationPattern::parse(&format!("{host}:{port}/v1")).unwrap(),
            Arc::new(other.into_vault()),
        ),
        CredentialCapability::new(pat(host, port), Arc::new(opened.into_vault())),
    ]);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    let cookie = format!("session={phantom}");
    client.send_request("GET", "/v1/x", &[("Cookie", &cookie)], b"");
    let response = client.read_response();

    let sent = upstream.last_request().header("cookie");
    assert_eq!(sent.as_deref(), Some("session=session-old-0123"));
    assert!(response.starts_with("HTTP/1.1 200"), "{response:?}");
    assert_eq!(harness::header_value(&response, "set-cookie"), None);
}

#[test]
fn a_new_set_cookie_session_value_reaches_the_workload_on_other_header_routes() {
    let routes = [
        (
            InjectMode::header("Bearer {}", None),
            ("Authorization", "Bearer {}"),
        ),
        (
            InjectMode::header("{}", Some("X-Api-Key".to_string())),
            ("X-Api-Key", "{}"),
        ),
    ];
    for (inject, header) in routes {
        let (_, response) = set_cookie_exchange(
            inject.unwrap(),
            PhantomCheck::Strict,
            "session-old-0123",
            "/v1/x",
            Some(header),
            NEW_SET_COOKIE_RESPONSE,
        );

        let set_cookie = harness::header_value(&response, "set-cookie");
        assert_eq!(set_cookie, Some("session=session-new-4567; Path=/"));
    }
}

#[test]
fn a_backend_credential_in_the_cookie_header_removes_set_cookie_from_the_response() {
    let backend_host = "gw.example.test";
    let upstream = TlsUpstream::start_with_response(backend_host, NEW_SET_COOKIE_RESPONSE);
    let port = upstream.port();
    let original = "api.github.test";

    let opened = Vault::open(
        VaultConfig::new(Backend::local(), "tenant")
            .route(RouteSpec::strip_phantom(
                pat(original, port),
                InjectMode::header("Bearer {}", None).unwrap(),
            ))
            .route(RouteSpec::box_owned(
                pat(original, port),
                env_locator("gw-session-0123"),
                InjectMode::header("session={}", Some("Cookie".to_string())).unwrap(),
            )),
    )
    .unwrap();
    let controls = CapabilitySet::new(vec![CredentialCapability::new(
        pat(original, port),
        Arc::new(opened.into_vault()),
    )]);
    let config = MitmConfig {
        upstream_ca_pems: vec![upstream.ca_pem()],
        dns_overrides: vec![(backend_host.to_string(), "127.0.0.1".parse().unwrap())],
        backends: vec![(
            pat(original, port),
            BackendDial {
                host: backend_host.to_string(),
                port,
                tls: true,
                path_prefix: "/github".to_string(),
            },
        )],
        ..MitmConfig::default()
    };
    let emitter = Box::new(RECORDS.with(Clone::clone));
    let handle = MitmInterceptor::start_with(
        config,
        controls,
        FixedPolicy::allowing(&[original]),
        emitter,
        None,
    )
    .unwrap();

    let mut client = WorkloadClient::connect(proxy_port(&handle), original, port);
    client.send_request(
        "GET",
        "/zen",
        &[
            ("Authorization", "Bearer strands_box_workloadphantom"),
            ("Cookie", "mine=1"),
        ],
        b"",
    );
    let response = client.read_response();

    let seen = upstream.last_request();
    let sent = seen.header("cookie");
    assert_eq!(sent.as_deref(), Some("session=gw-session-0123"));
    assert!(!seen.raw.contains("mine=1"), "{:?}", seen.raw);
    assert!(response.starts_with("HTTP/1.1 200"), "{response:?}");
    assert_eq!(harness::header_value(&response, "set-cookie"), None);
}

#[test]
fn a_rerouted_cookie_route_strips_the_workloads_cookie_and_removes_set_cookie() {
    let backend_host = "gw.example.test";
    let upstream = TlsUpstream::start_with_response(backend_host, NEW_SET_COOKIE_RESPONSE);
    let port = upstream.port();
    let original = "api.github.test";

    let opened = Vault::open(
        VaultConfig::new(Backend::local(), "tenant")
            .route(RouteSpec::strip_phantom(
                pat(original, port),
                InjectMode::header("session={}", Some("Cookie".to_string())).unwrap(),
            ))
            .route(RouteSpec::box_owned(
                pat(original, port),
                env_locator("gw-token-0123"),
                InjectMode::header("Bearer {}", None).unwrap(),
            )),
    )
    .unwrap();
    let controls = CapabilitySet::new(vec![CredentialCapability::new(
        pat(original, port),
        Arc::new(opened.into_vault()),
    )]);
    let config = MitmConfig {
        upstream_ca_pems: vec![upstream.ca_pem()],
        dns_overrides: vec![(backend_host.to_string(), "127.0.0.1".parse().unwrap())],
        backends: vec![(
            pat(original, port),
            BackendDial {
                host: backend_host.to_string(),
                port,
                tls: true,
                path_prefix: "/github".to_string(),
            },
        )],
        ..MitmConfig::default()
    };
    let emitter = Box::new(RECORDS.with(Clone::clone));
    let handle = MitmInterceptor::start_with(
        config,
        controls,
        FixedPolicy::allowing(&[original]),
        emitter,
        None,
    )
    .unwrap();

    let mut client = WorkloadClient::connect(proxy_port(&handle), original, port);
    // The strip is unconditional, so the workload can send a made-up placeholder.
    client.send_request(
        "GET",
        "/zen",
        &[("Cookie", "session=strands_box_workloadphantom; mine=1")],
        b"",
    );
    let response = client.read_response();

    let seen = upstream.last_request();
    let sent = seen.header("authorization");
    assert_eq!(sent.as_deref(), Some("Bearer gw-token-0123"));
    assert_eq!(seen.header("cookie"), None);
    assert!(response.starts_with("HTTP/1.1 200"), "{response:?}");
    assert_eq!(harness::header_value(&response, "set-cookie"), None);
}

#[test]
fn a_cookie_beside_the_placeholder_is_refused_on_a_cookie_route_before_the_upstream() {
    let host = "api.cookie.test";
    let upstream = TlsUpstream::start(host);
    let port = upstream.port();
    let inject = InjectMode::header("session={}", Some("Cookie".to_string())).unwrap();
    let route = RouteSpec::opaque(pat(host, port), env_locator("session-old-0123"), inject);
    let opened = Vault::open(VaultConfig::new(Backend::local(), "tenant").route(route)).unwrap();
    let phantom = opened.phantoms()[0].token().to_string();
    let store = Arc::new(opened.into_vault());
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    let cookie = format!("session={phantom}; other=1");
    client.send_request("GET", "/v1/x", &[("Cookie", &cookie)], b"");
    let response = client.read_response();

    // The request is refused because `<placeholder>; other=1` does not match the placeholder. This
    // pins the premise the `Set-Cookie` removal depends on: the workload cannot send a cookie of its
    // own on such a route.
    assert!(response.starts_with("HTTP/1.1 403"), "{response:?}");
    assert!(
        response.contains("blocked by egress control"),
        "{response:?}"
    );
    assert_eq!(upstream.request_count(), 0);
}

#[test]
fn an_advisory_cookie_route_replaces_the_whole_cookie_header_and_drops_the_workloads_own_cookie() {
    let (seen, response) = set_cookie_exchange(
        InjectMode::header("session={}", Some("Cookie".to_string())).unwrap(),
        PhantomCheck::Advisory,
        "session-old-0123",
        "/v1/x",
        Some(("Cookie", "session={}; other=1")),
        NEW_SET_COOKIE_RESPONSE,
    );

    assert!(response.starts_with("HTTP/1.1 200"), "{response:?}");
    // The injection replaces the whole `Cookie` header, so the workload's `other=1` is dropped. This
    // pins the premise the `Set-Cookie` removal depends on: the workload cannot send a cookie of its
    // own on such a route.
    let sent = seen.header("cookie");
    assert_eq!(sent.as_deref(), Some("session=session-old-0123"));
    assert!(!seen.raw.contains("other=1"), "{:?}", seen.raw);
}

/// Answer one `GET /v1/x` with `NEW_SET_COOKIE_RESPONSE` on one route that attaches `credentials`,
/// each a secret, its placement, and its phantom check. `sent` names the request's headers, each
/// with the index of the credential whose phantom stands for `{}` in its value. Returns what the
/// upstream saw and the response the workload read.
fn set_cookie_exchange_with_credentials(
    credentials: Vec<(&str, InjectMode, PhantomCheck)>,
    sent: &[(&str, &str, usize)],
) -> (SeenRequest, String) {
    let host = "api.cookie.test";
    let upstream = TlsUpstream::start_with_response(host, NEW_SET_COOKIE_RESPONSE);
    let port = upstream.port();
    let mut phantoms = Vec::new();
    let mut capabilities = Vec::new();
    for (secret, inject, check) in credentials {
        let route = RouteSpec::opaque(pat(host, port), env_locator(secret), inject);
        let config = VaultConfig::new(Backend::local(), "tenant");
        let opened = Vault::open(config.route(route.phantom_check(check))).unwrap();
        phantoms.push(opened.phantoms()[0].token().to_string());
        capabilities.push(CredentialCapability::new(
            pat(host, port),
            Arc::new(opened.into_vault()),
        ));
    }
    let controls = CapabilitySet::new(capabilities);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    let values: Vec<String> = sent
        .iter()
        .map(|(_, value, credential)| value.replace("{}", &phantoms[*credential]))
        .collect();
    let headers: Vec<(&str, &str)> = sent
        .iter()
        .zip(&values)
        .map(|((name, _, _), value)| (*name, value.as_str()))
        .collect();
    client.send_request("GET", "/v1/x", &headers, b"");
    let response = client.read_response();

    (upstream.last_request(), response)
}

/// The `Cookie` credential of a route with two credentials.
fn session_in_cookie(check: PhantomCheck) -> (&'static str, InjectMode, PhantomCheck) {
    (
        "session-old-0123",
        InjectMode::header("session={}", Some("Cookie".to_string())).unwrap(),
        check,
    )
}

/// A credential of a route with two credentials that goes in `X-Api-Key`.
fn key_in_x_api_key() -> (&'static str, InjectMode, PhantomCheck) {
    (
        "api-key-0123",
        InjectMode::header("{}", Some("X-Api-Key".to_string())).unwrap(),
        PhantomCheck::Strict,
    )
}

/// One credential of a route takes over `Cookie` and another sets `X-Api-Key`: the response loses
/// `Set-Cookie`, whichever of the two the gateway evaluates first.
#[test]
fn a_route_with_a_cookie_credential_and_another_credential_removes_set_cookie() {
    for cookie_first in [true, false] {
        let (credentials, sent) = if cookie_first {
            (
                vec![session_in_cookie(PhantomCheck::Strict), key_in_x_api_key()],
                [("Cookie", "session={}", 0), ("X-Api-Key", "{}", 1)],
            )
        } else {
            (
                vec![key_in_x_api_key(), session_in_cookie(PhantomCheck::Strict)],
                [("X-Api-Key", "{}", 0), ("Cookie", "session={}", 1)],
            )
        };
        let (seen, response) = set_cookie_exchange_with_credentials(credentials, &sent);

        assert_eq!(
            seen.header("cookie").as_deref(),
            Some("session=session-old-0123"),
            "cookie_first={cookie_first}"
        );
        assert_eq!(
            seen.header("x-api-key").as_deref(),
            Some("api-key-0123"),
            "cookie_first={cookie_first}"
        );
        assert!(response.starts_with("HTTP/1.1 200"), "{response:?}");
        assert_eq!(
            harness::header_value(&response, "set-cookie"),
            None,
            "cookie_first={cookie_first}: {response:?}"
        );
    }
}

/// Neither credential of a route goes in `Cookie`, so the gateway leaves `Set-Cookie` alone.
#[test]
fn a_route_with_two_credentials_and_none_in_cookie_keeps_set_cookie() {
    let (seen, response) = set_cookie_exchange_with_credentials(
        vec![
            (
                "bearer-token-0123",
                InjectMode::header("Bearer {}", None).unwrap(),
                PhantomCheck::Strict,
            ),
            key_in_x_api_key(),
        ],
        &[("Authorization", "Bearer {}", 0), ("X-Api-Key", "{}", 1)],
    );

    assert_eq!(
        seen.header("authorization").as_deref(),
        Some("Bearer bearer-token-0123")
    );
    assert_eq!(seen.header("x-api-key").as_deref(), Some("api-key-0123"));
    assert!(response.starts_with("HTTP/1.1 200"), "{response:?}");
    assert_eq!(
        harness::header_value(&response, "set-cookie"),
        Some("session=session-new-4567; Path=/"),
        "{response:?}"
    );
}

/// A `Cookie` credential that a request may skip: a request that carries its placeholder loses
/// `Set-Cookie`, and a request with no `Cookie` header, which the gateway does not edit, keeps it.
#[test]
fn an_optional_cookie_credential_removes_set_cookie_only_when_the_request_carries_its_placeholder()
{
    let credentials = || {
        vec![
            key_in_x_api_key(),
            session_in_cookie(PhantomCheck::Optional),
        ]
    };

    let (seen, response) = set_cookie_exchange_with_credentials(
        credentials(),
        &[("X-Api-Key", "{}", 0), ("Cookie", "session={}", 1)],
    );
    assert_eq!(
        seen.header("cookie").as_deref(),
        Some("session=session-old-0123")
    );
    assert!(response.starts_with("HTTP/1.1 200"), "{response:?}");
    assert_eq!(harness::header_value(&response, "set-cookie"), None);

    let (seen, response) =
        set_cookie_exchange_with_credentials(credentials(), &[("X-Api-Key", "{}", 0)]);
    assert_eq!(seen.header("x-api-key").as_deref(), Some("api-key-0123"));
    assert_eq!(seen.header("cookie"), None);
    assert!(response.starts_with("HTTP/1.1 200"), "{response:?}");
    assert_eq!(
        harness::header_value(&response, "set-cookie"),
        Some("session=session-new-4567; Path=/"),
        "{response:?}"
    );
}

/// A re-route whose backend signs with `aws://` adds its scrubbers after the request leg, and
/// they carry no `Cookie` flag: the backend's `Set-Cookie` reaches the workload.
#[test]
fn a_signed_backend_reroute_keeps_set_cookie() {
    let _env = harness::AwsEnvGuard::set(
        "AKIDEXAMPLE",
        "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        None,
    );
    let backend_host = "gw.gateway.bedrock-agentcore.us-east-1.amazonaws.com";
    let upstream = TlsUpstream::start_with_response(backend_host, NEW_SET_COOKIE_RESPONSE);
    let port = upstream.port();
    let original = "api.cookie.test";

    let aws_auth = Locator::structured(
        [("source".to_string(), "aws".to_string())]
            .into_iter()
            .collect(),
    )
    .unwrap();
    let store = Arc::new(
        Vault::open(
            VaultConfig::new(Backend::local(), "tenant").route(
                RouteSpec::signed_aws(pat(backend_host, port), aws_auth)
                    .aws_scope("bedrock-agentcore", "us-east-1"),
            ),
        )
        .unwrap()
        .into_vault(),
    );
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(original, port), store)]);
    let config = MitmConfig {
        upstream_ca_pems: vec![upstream.ca_pem()],
        dns_overrides: vec![(backend_host.to_string(), "127.0.0.1".parse().unwrap())],
        backends: vec![(
            pat(original, port),
            BackendDial {
                host: backend_host.to_string(),
                port,
                tls: true,
                path_prefix: String::new(),
            },
        )],
        ..MitmConfig::default()
    };
    let emitter = Box::new(RECORDS.with(Clone::clone));
    let handle = MitmInterceptor::start_with(
        config,
        controls,
        FixedPolicy::allowing(&[original]),
        emitter,
        None,
    )
    .unwrap();

    let mut client = WorkloadClient::connect(proxy_port(&handle), original, port);
    client.send_request("GET", "/v1/x", &[], b"");
    let response = client.read_response();

    let signature = upstream.last_request().header("authorization");
    assert!(
        signature
            .as_deref()
            .is_some_and(|value| value.starts_with("AWS4-HMAC-SHA256 ")),
        "the backend leg was signed: {signature:?}"
    );
    assert!(response.starts_with("HTTP/1.1 200"), "{response:?}");
    assert_eq!(
        harness::header_value(&response, "set-cookie"),
        Some("session=session-new-4567; Path=/"),
        "{response:?}"
    );
}

/// A reply whose header name holds the route's credential, in any letter case and with or without
/// other text around it, is refused, because a name cannot be replaced in place. The request has
/// already reached the server.
#[test]
fn a_credential_echoed_as_a_header_name_is_refused() {
    for name in [
        "fake-OperatorValue42",
        "FAKE-OPERATORVALUE42",
        "x-fake-operatorvalue42-echo",
    ] {
        let reply = format!(
            "HTTP/1.1 200 OK\r\n{name}: 1\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        );
        let host = "api.echo.test";
        let upstream = TlsUpstream::start_with_response(
            host,
            Box::leak(reply.into_bytes().into_boxed_slice()),
        );
        let port = upstream.port();
        let (store, phantom) = opaque_store(host, port, "fake-OperatorValue42");
        let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
        let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

        let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
        client.send_request(
            "GET",
            "/v1/echo",
            &[("Authorization", &format!("Bearer {phantom}"))],
            b"",
        );
        let response = client.read_response();

        assert_eq!(
            upstream.last_request().header("authorization").as_deref(),
            Some("Bearer fake-OperatorValue42"),
            "{name}: the request reached the server with the credential"
        );
        assert_eq!(response, HEADER_NAME_REFUSAL, "{name}");
    }
}

/// The whole reply the workload gets when a response header name holds a credential.
const HEADER_NAME_REFUSAL: &str = "HTTP/1.1 403 Forbidden\r\nconnection: close\r\n\
     x-strands-box-egress: refused\r\ncontent-length: 68\r\n\r\n\
     response blocked by egress control: a header name holds a credential";

/// A reply on another path of a route's host and port whose header name holds the route's
/// credential is refused like one on the route. The same reply from another port of the host is
/// delivered as the server sent it.
#[test]
fn a_credential_echoed_as_a_header_name_on_another_path_is_refused_and_on_another_port_is_not() {
    const REPLY: &[u8] = b"HTTP/1.1 200 OK\r\nx-fake-route-value-0001-echo: 1\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    const REPLY_AS_DELIVERED: &str = "HTTP/1.1 200 OK\r\nConnection: close\r\nx-fake-route-value-0001-echo: 1\r\nContent-Length: 2\r\n\r\nok";
    let host = "api.echo.test";
    for other_port in [false, true] {
        let upstream = TlsUpstream::start_with_response(host, REPLY);
        let port = upstream.port();
        let pattern = if other_port {
            format!("{host}:{}/v1/", port.wrapping_add(1))
        } else {
            format!("{host}:{port}/v1/")
        };
        let pattern = DestinationPattern::parse(&pattern).unwrap();
        let (store, _phantom) = opaque_store_for(pattern.clone(), ROUTE_VALUE);
        let controls = CapabilitySet::new(vec![CredentialCapability::new(pattern, store)]);
        let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

        let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
        client.send_request("GET", "/last", &[], b"");
        let response = client.read_response();

        assert_eq!(
            upstream.request_count(),
            1,
            "other port {other_port}: the request reached the server"
        );
        if other_port {
            assert_eq!(response, REPLY_AS_DELIVERED);
        } else {
            assert_eq!(response, HEADER_NAME_REFUSAL);
        }
    }
}

/// A ranged `GET` to another path of a route's host and port reaches the server without its range
/// fields, and a partial reply to it is refused like one on the route. On another port of the host
/// the request keeps its fields and the partial reply is delivered as the server sent it.
#[test]
fn a_ranged_request_on_another_path_loses_its_range_fields_and_on_another_port_keeps_them() {
    let host = "api.echo.test";
    for other_port in [false, true] {
        let upstream = TlsUpstream::start_with_response(host, PARTIAL_RESPONSE);
        let port = upstream.port();
        let pattern = if other_port {
            format!("{host}:{}/v1/", port.wrapping_add(1))
        } else {
            format!("{host}:{port}/v1/")
        };
        let pattern = DestinationPattern::parse(&pattern).unwrap();
        let (store, _phantom) = opaque_store_for(pattern.clone(), ROUTE_VALUE);
        let controls = CapabilitySet::new(vec![CredentialCapability::new(pattern, store)]);
        let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

        let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
        client.send_request(
            "GET",
            "/file",
            &[
                ("Range", "bytes=0-18"),
                ("If-Range", "\"v1\""),
                ("Request-Range", "bytes=0-18"),
                ("x-ms-range", "bytes=0-18"),
            ],
            b"",
        );
        let response = client.read_response();

        let seen = upstream.last_request();
        let kept: Vec<&str> = RANGE_FIELDS
            .into_iter()
            .filter(|name| seen.header(name).is_some())
            .collect();
        if other_port {
            assert_eq!(kept, RANGE_FIELDS);
            assert_eq!(response, PARTIAL_RESPONSE_DELIVERED);
        } else {
            assert_eq!(kept, [""; 0]);
            assert_eq!(response, PARTIAL_REPLY_REFUSAL);
        }
    }
}

/// A request that only a signer edits keeps its range fields and its partial reply on a host and
/// port that another route's credential is scanned on, as it does where no other route names the
/// host.
#[test]
fn a_signed_request_on_a_host_another_route_names_keeps_its_range_fields() {
    let _env = harness::AwsEnvGuard::set("FAKEACCESSKEYID0001", "fake-signing-key-0001", None);
    let host = "s3.us-west-2.amazonaws.com";
    let upstream = TlsUpstream::start_with_response(host, PARTIAL_RESPONSE);
    let port = upstream.port();
    let aws_auth = Locator::structured(
        [("source".to_string(), "aws".to_string())]
            .into_iter()
            .collect(),
    )
    .unwrap();
    // The request spells the route's `@` percent-encoded.
    let signed = DestinationPattern::parse(&format!("{host}:{port}/@bucket/")).unwrap();
    let signer = Arc::new(
        Vault::open(
            VaultConfig::new(Backend::local(), "t")
                .route(RouteSpec::signed_aws(signed.clone(), aws_auth)),
        )
        .unwrap()
        .into_vault(),
    );
    let other = DestinationPattern::parse(&format!("{host}:{port}/v1/")).unwrap();
    let (store, _phantom) = opaque_store_for(other.clone(), ROUTE_VALUE);
    let controls = CapabilitySet::new(vec![
        CredentialCapability::new(signed, signer),
        CredentialCapability::new(other, store),
    ]);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

    let mut client = WorkloadClient::connect_to_ip(proxy_port(&handle), host, port);
    client.send_request(
        "GET",
        "/%40bucket/key",
        &[("Range", "bytes=0-18"), ("If-Range", "\"v1\"")],
        b"",
    );
    let response = client.read_response();

    let seen = upstream.last_request();
    assert_eq!(seen.header("range").as_deref(), Some("bytes=0-18"));
    assert_eq!(seen.header("if-range").as_deref(), Some("\"v1\""));
    assert!(seen.header("authorization").is_some(), "a signed request");
    assert_eq!(response, PARTIAL_RESPONSE_DELIVERED_SCANNED);
}

/// A partial reply whose header name also holds the route's credential gets the header-name
/// refusal, and the same reply without that header gets the plain one.
#[test]
fn a_partial_reply_with_a_credential_in_a_header_name_gets_the_header_name_refusal() {
    let host = "api.echo.test";
    for (reply, refusal) in [
        (
            &b"HTTP/1.1 206 Partial Content\r\nx-fake-operatorvalue42: 1\r\nContent-Range: bytes 0-1/4\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"[..],
            HEADER_NAME_REFUSAL,
        ),
        (
            b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-1/4\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            PARTIAL_REPLY_REFUSAL,
        ),
    ] {
        let upstream = TlsUpstream::start_with_response(host, reply);
        let port = upstream.port();
        let (store, phantom) = opaque_store(host, port, "fake-OperatorValue42");
        let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
        let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

        let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
        client.send_request(
            "GET",
            "/v1/echo",
            &[("Authorization", &format!("Bearer {phantom}"))],
            b"",
        );
        assert_eq!(client.read_response(), refusal);
    }
}

/// A reply whose header name holds only part of the route's credential is delivered, with the
/// whole credential in the header's value replaced as before.
#[test]
fn a_header_name_with_part_of_a_credential_is_delivered() {
    let host = "api.echo.test";
    let upstream = TlsUpstream::start_with_response(
        host,
        b"HTTP/1.1 200 OK\r\nx-fake-operatorvalue4: fake-OperatorValue42\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    );
    let port = upstream.port();
    let (store, phantom) = opaque_store(host, port, "fake-OperatorValue42");
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request(
        "GET",
        "/v1/echo",
        &[("Authorization", &format!("Bearer {phantom}"))],
        b"",
    );
    let response = client.read_response();

    assert_eq!(
        response,
        "HTTP/1.1 200 OK\r\nConnection: close\r\nx-fake-operatorvalue4: [REDACTED]\r\n\
         transfer-encoding: chunked\r\n\r\nok"
    );
}

/// A signed route's reply is refused when a header name holds the access key id it was signed
/// with, or the percent-encoded session token or secret access key, on a success status as on an
/// error status.
#[test]
fn a_signed_route_credential_echoed_as_a_header_name_is_refused() {
    let _env = harness::AwsEnvGuard::set(
        ECHO_KEY_ID,
        "fake/secret+access-key-0123456789",
        Some(ECHO_TOKEN),
    );
    // `ECHO_TOKEN` percent-encoded: the text form holds `/`, `+` and `=`, which a name cannot.
    let encoded_token = "FwoGZXIvYXdzEExampleSession%2FToken%2BValue%3D%3D";
    let encoded_secret_key = "fake%2Fsecret%2Baccess-key-0123456789";
    for (status, name) in [
        ("200 OK", "x-asiaechoexample".to_string()),
        ("200 OK", format!("x-{encoded_token}")),
        ("200 OK", format!("x-{encoded_secret_key}")),
        ("403 Forbidden", format!("x-{encoded_token}")),
    ] {
        let reply = format!(
            "HTTP/1.1 {status}\r\n{name}: 1\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        );
        let host = "s3.us-east-1.amazonaws.com";
        let upstream = TlsUpstream::start_with_response(
            host,
            Box::leak(reply.into_bytes().into_boxed_slice()),
        );
        let port = upstream.port();
        let aws_auth = Locator::structured(
            [("source".to_string(), "aws".to_string())]
                .into_iter()
                .collect(),
        )
        .unwrap();
        let store = Arc::new(
            Vault::open(
                VaultConfig::new(Backend::local(), "t")
                    .route(RouteSpec::signed_aws(pat(host, port), aws_auth)),
            )
            .unwrap()
            .into_vault(),
        );
        let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
        let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

        let mut client = WorkloadClient::connect_to_ip(proxy_port(&handle), host, port);
        client.send_request("GET", "/", &[], b"");
        let response = client.read_response();

        assert_eq!(
            upstream.request_count(),
            1,
            "{status} {name}: the signed request reached the server"
        );
        assert_eq!(response, HEADER_NAME_REFUSAL, "{status} {name}");
    }
}

/// A `query_param` route's reply is refused when a header name holds the credential as stored,
/// or its percent-encoded spelling with the hex digits in either case. The request has already
/// reached the server.
#[test]
fn a_query_param_credential_echoed_as_a_header_name_is_refused() {
    for (value, name) in [
        ("fake-query-value-0123", "x-fake-query-value-0123"),
        ("fake/query+value-0123", "x-fake%2Fquery%2Bvalue-0123"),
        ("fake/query+value-0123", "x-fake%2fquery%2bvalue-0123"),
    ] {
        let reply = format!(
            "HTTP/1.1 200 OK\r\n{name}: 1\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        );
        let host = "api.echo.test";
        let upstream = TlsUpstream::start_with_response(
            host,
            Box::leak(reply.into_bytes().into_boxed_slice()),
        );
        let port = upstream.port();
        let opened = Vault::open(
            VaultConfig::new(Backend::local(), "t").route(RouteSpec::opaque(
                pat(host, port),
                env_locator(value),
                InjectMode::query_param("api_key").expect("a valid query placement"),
            )),
        )
        .unwrap();
        let phantom = opened.phantoms()[0].token().to_string();
        let store = Arc::new(opened.into_vault());
        let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
        let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

        let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
        client.send_request("GET", &format!("/v1/echo?api_key={phantom}"), &[], b"");
        let response = client.read_response();

        assert_eq!(
            upstream.request_count(),
            1,
            "{name}: the request reached the server"
        );
        assert_eq!(response, HEADER_NAME_REFUSAL, "{name}");
    }
}

/// `target` with the hex digits of each `%XX` in lowercase, or of every second one when
/// `every_second` is set, so both cases appear in one value.
fn lowercase_hex(target: &str, every_second: bool) -> String {
    let mut out = String::with_capacity(target.len());
    let mut hex_left = 0;
    let mut encoded = 0;
    for ch in target.chars() {
        if hex_left > 0 {
            let lower = !every_second || encoded % 2 == 0;
            out.push(if lower { ch.to_ascii_lowercase() } else { ch });
            hex_left -= 1;
        } else {
            if ch == '%' {
                hex_left = 2;
                encoded += 1;
            }
            out.push(ch);
        }
    }
    out
}

/// The body [`request_line_echo_upstream`] sends for the request target `target`: the target as
/// received, with lowercase hex, with each `%20` written as `+`, with both hex cases in one
/// value, and encoded once more.
fn request_line_echo_body(target: &str) -> String {
    format!(
        "{{\"url\":\"{target}\",\"lower\":\"{}\",\"form\":\"{}\",\"mixed\":\"{}\",\"twice\":\"{}\"}}",
        lowercase_hex(target, false),
        target.replace("%20", "+"),
        lowercase_hex(target, true),
        target.replace('%', "%25"),
    )
}

/// An upstream that echoes the request target it received as a redirect, and in the body
/// [`request_line_echo_body`] builds, sent with a `Content-Length` or in two chunks, a moment
/// apart, that split it four bytes before the end of the first copy of the query value.
fn request_line_echo_upstream(host: &str, chunked: bool) -> TlsUpstream {
    TlsUpstream::start_custom(host, move |tls, request| {
        use std::io::Write as _;
        let target = request
            .raw
            .split(' ')
            .nth(1)
            .unwrap_or_default()
            .to_string();
        let body = request_line_echo_body(&target);
        write!(
            tls,
            "HTTP/1.1 200 OK\r\nLocation: {target}\r\nContent-Type: application/json\r\n"
        )
        .unwrap();
        if chunked {
            let value = target.split_once('=').map_or("", |(_, value)| value);
            let split = body.find('=').map_or(0, |at| at + 1 + value.len() - 4);
            let (first, rest) = body.split_at(split);
            write!(
                tls,
                "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:X}\r\n{first}\r\n",
                first.len()
            )
            .unwrap();
            // The pause lets the gateway read the first chunk before the second is sent, so
            // the copy arrives in two reads. On a host too slow for it, both chunks can
            // arrive in one read: the test still passes, since the expected body is the same
            // at any split, and that run checks only the one-read case.
            tls.flush().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(100));
            write!(tls, "{:X}\r\n{rest}\r\n0\r\n\r\n", rest.len()).unwrap();
        } else {
            write!(
                tls,
                "Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
        tls.flush().unwrap();
    })
}

/// A query-parameter secret goes upstream percent-encoded, so an upstream that echoes the request
/// URL returns an encoded spelling; each one the gateway knows reaches the workload redacted, in a
/// header and in a body sent whole or in chunks.
#[test]
fn a_percent_encoded_echo_of_a_query_param_secret_is_redacted() {
    let host = "api.query-echo.test";
    let secret = "q+secret/with=chars and space";
    let encoded = "q%2Bsecret%2Fwith%3Dchars%20and%20space";
    for chunked in [false, true] {
        let upstream = request_line_echo_upstream(host, chunked);
        let port = upstream.port();
        let opened = Vault::open(VaultConfig::new(Backend::local(), "tenant").route(
            RouteSpec::opaque(
                pat(host, port),
                env_locator(secret),
                InjectMode::query_param("api_key").expect("a valid query placement"),
            ),
        ))
        .unwrap();
        let phantom = opened.phantoms()[0].token().to_string();
        let store = Arc::new(opened.into_vault());
        let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(host, port), store)]);
        let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

        let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
        client.send_request("GET", &format!("/v1/echo?api_key={phantom}"), &[], b"");
        let response = client.read_response();

        let seen = upstream.last_request().raw;
        assert!(
            seen.starts_with(&format!("GET /v1/echo?api_key={encoded} ")),
            "the upstream receives the encoded secret: {seen:?}"
        );
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 200"), "{head:?}");
        assert_eq!(
            harness::header_value(head, "location"),
            Some("/v1/echo?api_key=[REDACTED]"),
            "chunked {chunked}: {head:?}"
        );
        assert_eq!(
            body,
            request_line_echo_body("/v1/echo?api_key=[REDACTED]"),
            "chunked {chunked}"
        );
    }
}

/// A request on another path of a host whose route places its credential in the query attaches
/// nothing, and a response that returns the credential there has it replaced: the spelling the
/// request carried in a header, and each encoded spelling in a body sent whole or in chunks.
#[test]
fn a_percent_encoded_echo_of_a_query_param_secret_on_another_path_is_redacted() {
    let host = "api.query-echo.test";
    let secret = "q+secret/with=chars and space";
    let encoded = "q%2Bsecret%2Fwith%3Dchars%20and%20space";
    for chunked in [false, true] {
        let upstream = request_line_echo_upstream(host, chunked);
        let port = upstream.port();
        let pattern = DestinationPattern::parse(&format!("{host}:{port}/v1/")).unwrap();
        let opened = Vault::open(VaultConfig::new(Backend::local(), "tenant").route(
            RouteSpec::opaque(
                pattern.clone(),
                env_locator(secret),
                InjectMode::query_param("api_key").expect("a valid query placement"),
            ),
        ))
        .unwrap();
        let store = Arc::new(opened.into_vault());
        let controls = CapabilitySet::new(vec![CredentialCapability::new(pattern, store)]);
        let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

        // The route does not bind `/last`, so the upstream's copy of the value comes from the
        // target this request names, in the spelling a request on the route carries.
        let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
        client.send_request("GET", &format!("/last?seen={encoded}"), &[], b"");
        let response = client.read_response();

        let seen = upstream.last_request().raw;
        assert!(
            seen.starts_with(&format!("GET /last?seen={encoded} ")),
            "the request goes out as sent, with nothing attached: {seen:?}"
        );
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 200"), "{head:?}");
        assert_eq!(
            harness::header_value(head, "location"),
            Some("/last?seen=[REDACTED]"),
            "chunked {chunked}: {head:?}"
        );
        assert_eq!(
            body,
            request_line_echo_body("/last?seen=[REDACTED]"),
            "chunked {chunked}"
        );
    }
}

/// A route with a header credential and a query-parameter credential: an upstream that echoes the
/// request target with both hex cases in one value, next to the header credential, has both
/// replaced in a header and in the body.
#[test]
fn a_query_param_secret_beside_a_header_credential_is_redacted_in_mixed_hex_case() {
    let host = "api.two-keys.test";
    let upstream = TlsUpstream::start_custom(host, |tls, request| {
        use std::io::Write as _;
        let target = request.raw.split(' ').nth(1).unwrap_or_default();
        let mixed = lowercase_hex(target, true);
        let bearer = request.header("authorization").unwrap_or_default();
        let body = format!("{bearer} asked for {mixed}");
        write!(
            tls,
            "HTTP/1.1 200 OK\r\nX-Echo: {mixed} by {bearer}\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        tls.flush().unwrap();
    });
    let port = upstream.port();
    let (bearer, bearer_phantom) = opaque_store(host, port, "fake-key-abc123");
    let opened = Vault::open(
        VaultConfig::new(Backend::local(), "app").route(RouteSpec::opaque(
            pat(host, port),
            env_locator("app/key+one=two"),
            InjectMode::query_param("api_key").expect("a valid query placement"),
        )),
    )
    .unwrap();
    let app_phantom = opened.phantoms()[0].token().to_string();
    let controls = CapabilitySet::new(vec![
        CredentialCapability::new(pat(host, port), bearer),
        CredentialCapability::new(pat(host, port), Arc::new(opened.into_vault())),
    ]);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request(
        "GET",
        &format!("/v1/echo?api_key={app_phantom}"),
        &[("Authorization", &format!("Bearer {bearer_phantom}"))],
        b"",
    );
    let response = client.read_response();

    let seen = upstream.last_request();
    assert!(
        seen.raw
            .starts_with("GET /v1/echo?api_key=app%2Fkey%2Bone%3Dtwo "),
        "{:?}",
        seen.raw
    );
    assert_eq!(
        seen.header("authorization").as_deref(),
        Some("Bearer fake-key-abc123")
    );
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200"), "{head:?}");
    assert_eq!(
        harness::header_value(head, "x-echo"),
        Some("/v1/echo?api_key=[REDACTED] by Bearer [REDACTED]"),
        "{head:?}"
    );
    assert_eq!(
        body,
        "Bearer [REDACTED] asked for /v1/echo?api_key=[REDACTED]"
    );
}

/// An upstream reply that echoes two overlapping secrets in one header value: the first ends with
/// the text the second starts with.
const OVERLAPPING_HEADER_ECHO_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nX-Echo: echo fake-key-abc123-fake-app end\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

/// Two credentials of one route that both appear in one echoed header mask it once, against its
/// original value, so the response is delivered with no fragment of either secret.
#[test]
fn two_credentials_echoed_in_one_header_are_masked_together() {
    let host = "api.echo.test";
    let upstream = TlsUpstream::start_with_response(host, OVERLAPPING_HEADER_ECHO_RESPONSE);
    let port = upstream.port();
    let (bearer, bearer_phantom) = opaque_store(host, port, "fake-key-abc123");
    let opened = Vault::open(
        VaultConfig::new(Backend::local(), "app").route(RouteSpec::opaque(
            pat(host, port),
            env_locator("abc123-fake-app"),
            InjectMode::header("{}", Some("x-app-key".to_string())).unwrap(),
        )),
    )
    .unwrap();
    let app_phantom = opened.phantoms()[0].token().to_string();
    let controls = CapabilitySet::new(vec![
        CredentialCapability::new(pat(host, port), bearer),
        CredentialCapability::new(pat(host, port), Arc::new(opened.into_vault())),
    ]);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request(
        "GET",
        "/v1/echo",
        &[
            ("Authorization", &format!("Bearer {bearer_phantom}")),
            ("x-app-key", &app_phantom),
        ],
        b"",
    );
    let response = client.read_response();

    let seen = upstream.last_request();
    assert_eq!(
        seen.header("authorization").as_deref(),
        Some("Bearer fake-key-abc123")
    );
    assert_eq!(seen.header("x-app-key").as_deref(), Some("abc123-fake-app"));
    assert!(response.starts_with("HTTP/1.1 200"), "{response:?}");
    assert_eq!(
        harness::header_value(&response, "x-echo"),
        Some("echo [REDACTED] end"),
        "{response:?}"
    );
}

#[cfg(unix)]
mod rotating_credsd {
    use std::io::Write as _;
    use std::os::unix::net::UnixListener;
    use std::sync::{Mutex, mpsc};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, SystemTime};

    use egress_gateway::{HeaderMap, InterceptedRequest, Target};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    use super::*;

    const INITIAL: &str = "test-token-before-refresh";
    const REFRESHED: &str = "test-token-after-refresh";
    const LONG_EXPIRY: &str = "2099-01-01T00:00:00Z";
    const TIMEOUT: Duration = Duration::from_secs(20);

    fn token_store(
        pattern: DestinationPattern,
        replies: Vec<(&'static str, String)>,
    ) -> (Arc<Vault>, String, JoinHandle<()>) {
        token_store_checking(pattern, replies, PhantomCheck::Strict)
    }

    /// A vault with one token route on `pattern`, whose placeholder is checked as `check` says,
    /// and the daemon that answers each read with the next of `replies`.
    fn token_store_checking(
        pattern: DestinationPattern,
        replies: Vec<(&'static str, String)>,
        check: PhantomCheck,
    ) -> (Arc<Vault>, String, JoinHandle<()>) {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            "box-test-token-{}-{}.sock",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let socket = std::env::temp_dir().join(name);
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let daemon = thread::spawn({
            let socket = socket.clone();
            move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let served = runtime.block_on(async {
                    let listener = tokio::net::UnixListener::from_std(listener).unwrap();
                    tokio::time::timeout(TIMEOUT, async {
                        for (token, expiry) in replies {
                            let (stream, _) = listener.accept().await.unwrap();
                            let mut stream = BufReader::new(stream);
                            let mut line = String::new();
                            stream.read_line(&mut line).await.unwrap();
                            let request: serde_json::Value = serde_json::from_str(&line).unwrap();
                            assert_eq!(request["method"], "credential/get");
                            assert_eq!(request["params"]["credential"], "echo");
                            let reply = serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": request["id"],
                                "result": {
                                    "credential": "echo",
                                    "material": {
                                        "type": "access_token",
                                        "token": token,
                                        "token_type": "Bearer"
                                    },
                                    "expires_at": expiry
                                }
                            });
                            stream
                                .write_all(format!("{reply}\n").as_bytes())
                                .await
                                .unwrap();
                        }
                    })
                    .await
                });
                std::fs::remove_file(socket).unwrap();
                served.expect("the gateway must acquire every scripted token");
            }
        });
        let opened = Vault::open(
            VaultConfig::new(Backend::local(), "tenant")
                .credsd_socket(socket)
                .require_every_route()
                .route(
                    RouteSpec::opaque(
                        pattern,
                        Locator::parse_uri("credsd://echo").unwrap(),
                        InjectMode::header("Bearer {}", None).unwrap(),
                    )
                    .phantom_check(check),
                ),
        )
        .unwrap();
        let phantom = opened.phantoms()[0].token().to_owned();
        (Arc::new(opened.into_vault()), phantom, daemon)
    }

    fn rfc3339(instant: SystemTime) -> String {
        let utc = rcgen::date_time_ymd(1970, 1, 1)
            + instant.duration_since(SystemTime::UNIX_EPOCH).unwrap();
        format!(
            "{}T{:02}:{:02}:{:02}.{:09}Z",
            utc.date(),
            utc.hour(),
            utc.minute(),
            utc.second(),
            utc.nanosecond()
        )
    }

    #[test]
    fn unpaired_request_edits_refuse_a_rotating_credential() {
        let host = "api.unpaired.test";
        let pattern = pat(host, 443);
        let (store, phantom, daemon) =
            token_store(pattern.clone(), vec![(INITIAL, LONG_EXPIRY.into())]);
        let advisory_host = "*.unpaired.test";
        let set = CapabilitySet::new(vec![
            CredentialCapability::new(
                pat(advisory_host, 443),
                advisory_store(advisory_host, 443, "test-fixed-advisory-token"),
            ),
            CredentialCapability::new(pattern, store),
        ]);
        let mut headers = HeaderMap::new();
        headers.append("Authorization", format!("Bearer {phantom}"));
        headers.append("Accept-Encoding", "gzip");
        let target = Target::new(host, 443);
        let original_note = "existing advisory note";
        let mut request = InterceptedRequest {
            method: "GET".into(),
            target: target.clone(),
            headers: headers.clone(),
            body: b"unchanged".to_vec(),
            advisory_note: Some(original_note.into()),
        };

        let reason = set.apply_to_request(&mut request).unwrap_err();

        assert!(reason.contains("paired response redactor"), "{reason}");
        assert_eq!(request.headers, headers);
        assert_eq!(request.target, target);
        assert_eq!(request.body, b"unchanged");
        assert_eq!(request.advisory_note.as_deref(), Some(original_note));
        daemon.join().unwrap();
    }

    #[test]
    fn an_in_flight_response_uses_its_attached_credsd_token_after_refresh() {
        let host = "api.rotating-echo.test";
        let (seen, arrivals) = mpsc::sync_channel(2);
        let (release_first, held) = mpsc::sync_channel(1);
        let held = Mutex::new(held);
        let upstream = TlsUpstream::start_custom(host, move |tls, request| {
            let auth = request.header("authorization").unwrap();
            let token = auth.strip_prefix("Bearer ").unwrap();
            seen.send(token.to_owned()).unwrap();
            if request.raw.starts_with("GET /before ") {
                held.lock().unwrap().recv_timeout(TIMEOUT).unwrap();
            }
            tls.sock.set_write_timeout(Some(TIMEOUT)).unwrap();
            let (prefix, suffix) = token.split_at(token.len() / 2);
            write!(
                tls,
                "HTTP/1.1 200 OK\r\nX-Echo: {token}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
                 {:X}\r\n{prefix}\r\n{:X}\r\n{suffix}\r\n0\r\n\r\n",
                prefix.len(),
                suffix.len()
            )
            .unwrap();
            tls.flush().unwrap();
        });
        let port = upstream.port();
        let pattern = pat(host, port);
        let expiry = SystemTime::now() + Duration::from_secs(10);
        let (store, phantom, daemon) = token_store(
            pattern.clone(),
            vec![(INITIAL, rfc3339(expiry)), (REFRESHED, LONG_EXPIRY.into())],
        );
        let controls = CapabilitySet::new(vec![CredentialCapability::new(pattern, store)]);
        let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));
        let proxy = proxy_port(&handle);
        let auth = format!("Bearer {phantom}");
        let mut first = WorkloadClient::connect(proxy, host, port);
        first.set_read_timeout(TIMEOUT);
        first.send_request("GET", "/before", &[("Authorization", &auth)], b"");
        assert_eq!(arrivals.recv_timeout(TIMEOUT).unwrap(), INITIAL);

        // Begin the second exchange only once refresh is due and the first token is already on
        // the wire, with its entire response (including the head) still held by the origin.
        if let Ok(wait) = expiry.duration_since(SystemTime::now()) {
            thread::sleep(wait.min(TIMEOUT));
        }
        assert!(SystemTime::now() >= expiry, "test token must expire");
        let mut second = WorkloadClient::connect(proxy, host, port);
        second.set_read_timeout(TIMEOUT);
        second.send_request("GET", "/after", &[("Authorization", &auth)], b"");
        assert_eq!(arrivals.recv_timeout(TIMEOUT).unwrap(), REFRESHED);
        release_first.send(()).unwrap();

        for client in [&mut first, &mut second] {
            let response = client.read_response();
            let (head, body) = response.split_once("\r\n\r\n").unwrap();
            assert!(head.starts_with("HTTP/1.1 200"), "{head}");
            let header = SeenRequest { raw: head.into() }.header("x-echo");
            assert_eq!(header.as_deref(), Some("[REDACTED]"));
            assert_eq!(body, "[REDACTED]");
        }
        daemon.join().unwrap();
    }

    /// A reply to a request that carries no placeholder on an optional token route is scrubbed
    /// for the route's token, in its header and across the chunks of its body.
    #[test]
    fn a_reply_to_a_request_without_the_placeholder_on_an_optional_route_is_scrubbed() {
        let host = "api.optional-echo.test";
        let (seen, arrivals) = mpsc::sync_channel(1);
        let upstream = TlsUpstream::start_custom(host, move |tls, request| {
            seen.send(request.header("authorization")).unwrap();
            tls.sock.set_write_timeout(Some(TIMEOUT)).unwrap();
            let (prefix, suffix) = INITIAL.split_at(INITIAL.len() / 2);
            let (opening, closing) = (format!("token {prefix}"), format!("{suffix} end"));
            write!(
                tls,
                "HTTP/1.1 200 OK\r\nX-Echo: {INITIAL}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
                 {:X}\r\n{opening}\r\n{:X}\r\n{closing}\r\n0\r\n\r\n",
                opening.len(),
                closing.len()
            )
            .unwrap();
            tls.flush().unwrap();
        });
        let port = upstream.port();
        let pattern = pat(host, port);
        let (store, _phantom, daemon) = token_store_checking(
            pattern.clone(),
            vec![(INITIAL, LONG_EXPIRY.into())],
            PhantomCheck::Optional,
        );
        let controls = CapabilitySet::new(vec![CredentialCapability::new(pattern, store)]);
        let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));
        let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
        client.set_read_timeout(TIMEOUT);
        client.send_request("GET", "/", &[], b"");
        assert_eq!(
            arrivals.recv_timeout(TIMEOUT).unwrap(),
            None,
            "nothing is attached"
        );

        let response = client.read_response();
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let header = SeenRequest { raw: head.into() }.header("x-echo");
        assert_eq!(header.as_deref(), Some("[REDACTED]"));
        assert_eq!(body, "token [REDACTED] end");
        daemon.join().unwrap();
    }

    /// A reply on another path of a token route's host and port has each copy of the token Box
    /// holds replaced, though the request carried no token. The same reply from another port
    /// of the host is delivered as the server sent it.
    #[test]
    fn a_credsd_token_echoed_on_another_path_is_redacted_and_on_another_port_is_not() {
        const REPLY: &[u8] = b"HTTP/1.1 200 OK\r\nX-Echo: test-token-before-refresh\r\nContent-Length: 35\r\nConnection: close\r\n\r\ntoken test-token-before-refresh end";
        const REPLY_AS_DELIVERED: &str = "HTTP/1.1 200 OK\r\nConnection: close\r\nX-Echo: test-token-before-refresh\r\nContent-Length: 35\r\n\r\ntoken test-token-before-refresh end";
        const REPLY_SCRUBBED: &str = "HTTP/1.1 200 OK\r\nConnection: close\r\nX-Echo: [REDACTED]\r\ntransfer-encoding: chunked\r\n\r\ntoken [REDACTED] end";
        let host = "api.rotating-path.test";
        for other_port in [false, true] {
            let upstream = TlsUpstream::start_with_response(host, REPLY);
            let port = upstream.port();
            let pattern = if other_port {
                format!("{host}:{}/v1/", port.wrapping_add(1))
            } else {
                format!("{host}:{port}/v1/")
            };
            let pattern = DestinationPattern::parse(&pattern).unwrap();
            let (store, _phantom, daemon) =
                token_store(pattern.clone(), vec![(INITIAL, LONG_EXPIRY.into())]);
            let controls = CapabilitySet::new(vec![CredentialCapability::new(pattern, store)]);
            let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));

            let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
            client.set_read_timeout(TIMEOUT);
            client.send_request("GET", "/last", &[("Accept-Encoding", "gzip")], b"");
            let response = client.read_response();

            let seen = upstream.last_request();
            assert_eq!(seen.header("authorization"), None, "nothing is attached");
            if other_port {
                assert_eq!(seen.header("accept-encoding").as_deref(), Some("gzip"));
                assert_eq!(response, REPLY_AS_DELIVERED);
            } else {
                assert_eq!(seen.header("accept-encoding").as_deref(), Some("identity"));
                assert_eq!(response, REPLY_SCRUBBED);
            }
            daemon.join().unwrap();
        }
    }

    /// A reply that is still arriving when Box reads the token again is scrubbed for the new
    /// token too, and a later reply is still scrubbed for the token that read replaced.
    #[test]
    fn a_reply_that_spans_a_token_read_is_scrubbed_for_both_tokens() {
        let host = "api.rotating-span.test";
        let (seen, arrivals) = mpsc::sync_channel(2);
        let (release_first, held) = mpsc::sync_channel(1);
        let held = Mutex::new(held);
        let upstream = TlsUpstream::start_custom(host, move |tls, request| {
            let auth = request.header("authorization").unwrap();
            let token = auth.strip_prefix("Bearer ").unwrap();
            seen.send(token.to_owned()).unwrap();
            tls.sock.set_write_timeout(Some(TIMEOUT)).unwrap();
            if request.raw.starts_with("GET /before ") {
                // The head and the first chunk leave before the read, the rest after it.
                let opening = format!("opened with {token}, ");
                write!(
                    tls,
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
                     {:X}\r\n{opening}\r\n",
                    opening.len()
                )
                .unwrap();
                tls.flush().unwrap();
                held.lock().unwrap().recv_timeout(TIMEOUT).unwrap();
                // Text follows the new token, so it is past the held tail before the reply ends.
                let closing = format!("then {REFRESHED}, and the reply goes on after it");
                write!(tls, "{:X}\r\n{closing}\r\n0\r\n\r\n", closing.len()).unwrap();
            } else {
                let body = format!("now {token}, earlier {INITIAL}");
                write!(
                    tls,
                    "HTTP/1.1 200 OK\r\nX-Echo: {INITIAL}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
            tls.flush().unwrap();
        });
        let port = upstream.port();
        let pattern = pat(host, port);
        let expiry = SystemTime::now() + Duration::from_secs(10);
        let (store, phantom, daemon) = token_store(
            pattern.clone(),
            vec![(INITIAL, rfc3339(expiry)), (REFRESHED, LONG_EXPIRY.into())],
        );
        let controls = CapabilitySet::new(vec![CredentialCapability::new(pattern, store)]);
        let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));
        let proxy = proxy_port(&handle);
        let auth = format!("Bearer {phantom}");
        let mut first = WorkloadClient::connect(proxy, host, port);
        first.set_read_timeout(TIMEOUT);
        first.send_request("GET", "/before", &[("Authorization", &auth)], b"");
        assert_eq!(arrivals.recv_timeout(TIMEOUT).unwrap(), INITIAL);

        // The second exchange starts once the first token has expired, so it waits for the read.
        if let Ok(wait) = expiry.duration_since(SystemTime::now()) {
            thread::sleep(wait.min(TIMEOUT));
        }
        assert!(SystemTime::now() >= expiry, "test token must expire");
        let mut second = WorkloadClient::connect(proxy, host, port);
        second.set_read_timeout(TIMEOUT);
        second.send_request("GET", "/after", &[("Authorization", &auth)], b"");
        assert_eq!(arrivals.recv_timeout(TIMEOUT).unwrap(), REFRESHED);
        release_first.send(()).unwrap();

        let response = first.read_response();
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert_eq!(
            body,
            "opened with [REDACTED], then [REDACTED], and the reply goes on after it"
        );

        let response = second.read_response();
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let header = SeenRequest { raw: head.into() }.header("x-echo");
        assert_eq!(header.as_deref(), Some("[REDACTED]"));
        assert_eq!(body, "now [REDACTED], earlier [REDACTED]");
        daemon.join().unwrap();
    }
}

/// A backend reply that echoes its OWN token (`gw-token-SECRET`) in a plain JSON body, as a debug or
/// error body might. Content-Length is the 33-byte body.
const BACKEND_ECHO_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 33\r\nConnection: close\r\n\r\n{\"echo\":\"Bearer gw-token-SECRET\"}";

/// A streamed response from a backend that echoes the box-owned backend token is redacted, not
/// returned to the workload. This covers a box-owned attachment's streaming scrubber.
#[test]
fn a_backend_echo_of_its_token_is_redacted() {
    let backend_host = "gw.example.test";
    let upstream = TlsUpstream::start_with_response(backend_host, BACKEND_ECHO_RESPONSE);
    let port = upstream.port();
    let original = "api.github.test";

    // One control on the original destination: the backend vault with a box-owned `env://` token.
    let controls = CapabilitySet::new(vec![CredentialCapability::new(
        pat(original, port),
        backend_store(original, port, "gw-token-SECRET"),
    )]);
    let config = MitmConfig {
        upstream_ca_pems: vec![upstream.ca_pem()],
        dns_overrides: vec![(backend_host.to_string(), "127.0.0.1".parse().unwrap())],
        backends: vec![(
            pat(original, port),
            BackendDial {
                host: backend_host.to_string(),
                port,
                tls: true,
                path_prefix: "/github".to_string(),
            },
        )],
        ..MitmConfig::default()
    };
    let emitter = Box::new(RECORDS.with(Clone::clone));
    let handle = MitmInterceptor::start_with(
        config,
        controls,
        FixedPolicy::allowing(&[original]),
        emitter,
        None,
    )
    .unwrap();

    let mut client = WorkloadClient::connect(proxy_port(&handle), original, port);
    client.send_request(
        "GET",
        "/zen",
        &[("Authorization", "Bearer strands_box_workloadphantom")],
        b"",
    );
    let response = client.read_response();

    assert!(response.starts_with("HTTP/1.1 200"), "{response:?}");
    assert!(
        !response.contains("gw-token-SECRET") && response.contains("[REDACTED]"),
        "the backend token echoed in the response must be redacted, not returned to the workload: \
         {response:?}"
    );
}

// ============================================================================================
// NEGATIVE: a denied host is refused before it is resolved, so no DNS query leaves the box
// ============================================================================================

/// A name in the reserved `.invalid` TLD, which never resolves: a resolution attempt fails with 502.
const UNRESOLVABLE_HOST: &str = "no-such-host-dns-exfil.invalid";

#[test]
fn a_denied_host_is_refused_before_it_is_resolved() {
    let resolvable = "api.denied.test";
    let config = MitmConfig {
        dns_overrides: vec![(resolvable.to_string(), "127.0.0.1".parse().unwrap())],
        ..MitmConfig::default()
    };
    let handle =
        MitmInterceptor::start(config, CapabilitySet::default(), FixedPolicy::denying_all())
            .unwrap();

    let mut client = WorkloadClient::connect_raw(proxy_port(&handle));
    let unresolvable_reply = client.raw_connect(UNRESOLVABLE_HOST, 443);
    let mut client = WorkloadClient::connect_raw(proxy_port(&handle));
    let resolvable_reply = client.raw_connect(resolvable, 443);

    // A denied name gets the policy's 403 whether or not it would resolve. Before this check it got
    // 502, the resolver's failure, which proved the gateway had looked the denied name up.
    for (host, reply) in [
        (UNRESOLVABLE_HOST, &unresolvable_reply),
        (resolvable, &resolvable_reply),
    ] {
        assert!(
            reply.starts_with("HTTP/1.1 403") && !reply.contains("502"),
            "a denied {host} is refused by policy before resolution: {reply:?}"
        );
    }
    assert_eq!(
        unresolvable_reply.lines().next(),
        resolvable_reply.lines().next(),
        "the status must not reveal whether a denied name resolves"
    );
}

#[test]
fn a_permitted_host_is_still_resolved() {
    let handle = MitmInterceptor::start(
        MitmConfig::default(),
        CapabilitySet::default(),
        FixedPolicy::allowing(&[UNRESOLVABLE_HOST]),
    )
    .unwrap();

    let mut client = WorkloadClient::connect_raw(proxy_port(&handle));
    let reply = client.raw_connect(UNRESOLVABLE_HOST, 443);

    assert!(
        reply.starts_with("HTTP/1.1 502"),
        "a permitted host passes the pre-resolution check and reaches the resolver: {reply:?}"
    );
}

/// The first `python3` on `PATH` that the test can run, or `None` to skip.
fn python3() -> Option<std::path::PathBuf> {
    let output = std::process::Command::new("python3")
        .args(["-c", "import ssl, sys; print(sys.executable)"])
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().into())
}

/// CPython's strict verification, the default from Python 3.13, accepts the leaf the gateway mints.
#[test]
fn a_strict_python_client_accepts_the_minted_leaf() {
    let Some(python) = python3() else {
        eprintln!("skipping: no python3 with ssl on PATH");
        return;
    };
    let host = "strict.python.test";
    let upstream = TlsUpstream::start(host);
    let ca_dir = std::env::temp_dir().join(format!("box-ca-strict-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&ca_dir);
    let config = MitmConfig {
        intercept_ca_dir: Some(ca_dir.clone()),
        upstream_ca_pems: vec![upstream.ca_pem()],
        dns_overrides: vec![(host.to_string(), "127.0.0.1".parse().unwrap())],
        ..MitmConfig::default()
    };
    let handle = MitmInterceptor::start(
        config,
        CapabilitySet::default(),
        FixedPolicy::allowing(&[host]),
    )
    .unwrap();
    let ca_path = handle
        .intercept_ca_path()
        .expect("the CA is written")
        .to_owned();

    let script = r#"
import http.client, ssl, sys
cafile, proxy_port, host, port = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
context = ssl.create_default_context(cafile=cafile)
context.verify_flags |= ssl.VERIFY_X509_STRICT
connection = http.client.HTTPSConnection("127.0.0.1", proxy_port, context=context, timeout=10)
connection.set_tunnel(host, port)
connection.request("GET", "/strict")
print(connection.getresponse().status)
"#;
    let output = std::process::Command::new(&python)
        .arg("-c")
        .arg(script)
        .arg(&ca_path)
        .arg(proxy_port(&handle).to_string())
        .arg(host)
        .arg(upstream.port().to_string())
        .output()
        .expect("run python3");
    let _ = std::fs::remove_dir_all(&ca_dir);

    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "200",
        "{} under strict verification: stderr={}",
        python.display(),
        String::from_utf8_lossy(&output.stderr)
    );
}

// ============================================================================================
// NEGATIVE: a stray `%` cannot assemble an escape the gateway never judged
// ============================================================================================

/// A path-scoped credential reaches the origin only on a path the origin resolves inside the scope.
#[test]
fn a_path_scoped_secret_is_not_attached_to_a_path_the_origin_resolves_outside_the_scope() {
    let host = "api.scope.test";
    let upstream = TlsUpstream::start(host);
    let port = upstream.port();
    let pattern = DestinationPattern::parse(&format!("{host}:{port}/v1/")).unwrap();
    let (store, phantom) = opaque_store_for(pattern, "sk_live_REALSECRET");
    let controls = CapabilitySet::new(vec![CredentialCapability::new(
        DestinationPattern::parse(&format!("{host}:{port}/v1/")).unwrap(),
        store,
    )]);
    let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));
    let bearer = format!("Bearer {phantom}");

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request("GET", "/v1/ok", &[("Authorization", &bearer)], b"");
    assert_eq!(client.read_status(), 200);
    assert_eq!(
        upstream.last_request().header("authorization").as_deref(),
        Some("Bearer sk_live_REALSECRET"),
        "control: the binding attaches inside its scope"
    );

    let mut client = WorkloadClient::connect(proxy_port(&handle), host, port);
    client.send_request(
        "GET",
        "/v1/%%32%65%%32%65/admin/export",
        &[("Authorization", &bearer)],
        b"",
    );
    let response = client.read_response();
    assert!(
        response.starts_with("HTTP/1.1 403"),
        "a path that is not RFC 3986 is refused: {response:?}"
    );
    assert_eq!(
        upstream.request_count(),
        1,
        "the refused request was not forwarded"
    );
}

/// A plaintext origin that records each request it reads and answers `200`.
struct PlainOrigin {
    port: u16,
    seen: Arc<std::sync::Mutex<Vec<String>>>,
}

impl PlainOrigin {
    fn start() -> Self {
        Self::start_with_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        )
    }

    /// An origin that answers each request with `response`.
    fn start_with_response(response: &'static [u8]) -> Self {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut reader = BufReader::new(stream);
                let mut head = String::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    head.push_str(&line);
                }
                if head.is_empty() {
                    continue;
                }
                record.lock().unwrap().push(head);
                let _ = reader.get_mut().write_all(response);
            }
        });
        Self { port, seen }
    }

    fn requests(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

/// A plain-HTTP exchange through the proxy; returns the whole reply.
fn plain_exchange(proxy: u16, request: &str) -> String {
    use std::io::{Read, Write};
    let mut tcp = std::net::TcpStream::connect(("127.0.0.1", proxy)).unwrap();
    tcp.set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    tcp.write_all(request.as_bytes()).unwrap();
    let mut reply = Vec::new();
    let _ = tcp.read_to_end(&mut reply);
    String::from_utf8_lossy(&reply).into_owned()
}

/// A secret bound to a path never rides a plaintext request, whatever spelling names that path.
#[test]
fn a_path_scoped_secret_never_rides_plain_http() {
    let host = "api.plain.test";
    let origin = PlainOrigin::start();
    let port = origin.port;
    let (store, phantom) = opaque_store_for(
        DestinationPattern::parse(&format!("{host}:{port}/v1/chat:now")).unwrap(),
        "sk_live_REALSECRET",
    );
    let controls = CapabilitySet::new(vec![CredentialCapability::new(
        DestinationPattern::parse(&format!("{host}:{port}/v1/chat:now")).unwrap(),
        store,
    )]);
    let config = MitmConfig {
        dns_overrides: vec![(host.to_string(), "127.0.0.1".parse().unwrap())],
        ..MitmConfig::default()
    };
    let emitter = Box::new(RECORDS.with(Clone::clone));
    let handle = MitmInterceptor::start_with(
        config,
        controls,
        FixedPolicy::allowing(&[host]),
        emitter,
        None,
    )
    .unwrap();

    for path in ["/v1/chat:now", "/%76%31/chat%3Anow", "/%%3761/chat:now"] {
        let reply = plain_exchange(
            proxy_port(&handle),
            &format!(
                "GET http://{host}:{port}{path} HTTP/1.1\r\nHost: {host}:{port}\r\n\
                 Authorization: Bearer {phantom}\r\nConnection: close\r\n\r\n"
            ),
        );
        let leaked = origin
            .requests()
            .iter()
            .any(|request| request.contains("sk_live_REALSECRET"));
        assert!(
            !leaked,
            "{path}: the real secret reached a plaintext origin; reply {reply:?}"
        );
        assert!(
            reply.starts_with("HTTP/1.1 403"),
            "{path} is refused: {reply:?}"
        );
    }
    assert_eq!(
        origin.requests(),
        Vec::<String>::new(),
        "no request reached the origin"
    );
    let reasons = format!("{:?}", records());
    assert!(reasons.contains("a secret must ride TLS"), "{reasons}");
    assert!(reasons.contains("not RFC 3986"), "{reasons}");
}

// ============================================================================================
// upgrade_http: a listed host's plain `http://` request is decided and sent as https on 443
// ============================================================================================

/// The destination of each decision a test policy saw: the attempt kind, host, and port, and for a
/// `Connect` the port of the address it would dial.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Seen {
    Resolve(String, u16),
    Connect(String, u16, u16),
    HttpRequest(String, u16, bool),
}

/// Records each attempt it decides, and refuses every `Connect` when `refuse_connect` is set, so a
/// test reads where the gateway would dial without dialing it.
struct RecordingPolicy {
    refuse_connect: bool,
    seen: std::sync::Mutex<Vec<Seen>>,
}

impl RecordingPolicy {
    fn new(refuse_connect: bool) -> Arc<Self> {
        Arc::new(Self {
            refuse_connect,
            seen: std::sync::Mutex::new(Vec::new()),
        })
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

impl EffectInterceptor for RecordingPolicy {
    fn intercept(&self, attempt: &EffectAttempt<'_>) -> io::Result<Box<dyn EffectPermit>> {
        let seen = match attempt {
            EffectAttempt::Resolve { host, port } => Some(Seen::Resolve(host.to_string(), *port)),
            EffectAttempt::Connect {
                host,
                port,
                address,
                ..
            } => Some(Seen::Connect(host.to_string(), *port, address.port())),
            EffectAttempt::HttpRequest {
                host,
                port,
                intercepted,
                ..
            } => Some(Seen::HttpRequest(host.to_string(), *port, *intercepted)),
            _ => None,
        };
        let refused = self.refuse_connect && matches!(seen, Some(Seen::Connect(..)));
        if let Some(seen) = seen {
            self.seen.lock().unwrap().push(seen);
        }
        if refused {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "connect refused by test policy",
            ));
        }
        Ok(Box::new(NoopPermit))
    }
}

/// Start a gateway that upgrades `listed`, with each host in `loopback` resolved to `127.0.0.1`.
fn start_upgrading_gateway(
    listed: &[&str],
    loopback: &[&str],
    upstream_ca_pems: Vec<String>,
    backends: Vec<(DestinationPattern, BackendDial)>,
    controls: CapabilitySet,
    policy: Arc<dyn EffectInterceptor>,
) -> egress_gateway::MitmHandle {
    let config = MitmConfig {
        upstream_ca_pems,
        dns_overrides: loopback
            .iter()
            .map(|host| (host.to_string(), "127.0.0.1".parse().unwrap()))
            .collect(),
        backends,
        upgrade_http: listed.iter().map(|host| host.to_string()).collect(),
        ..MitmConfig::default()
    };
    let emitter = Box::new(RECORDS.with(Clone::clone));
    MitmInterceptor::start_with(config, controls, policy, emitter, None).unwrap()
}

/// A listed host on port 80 is decided, resolved, and dialed on 443; an unlisted host, and another
/// port of a listed host, keep their own port.
#[test]
fn a_listed_plain_request_is_decided_and_dialed_on_443() {
    let listed = "static.rust-lang.test";
    let unlisted = "example.test";
    let policy = RecordingPolicy::new(true);
    let handle = start_upgrading_gateway(
        &[listed],
        &[listed, unlisted],
        Vec::new(),
        Vec::new(),
        CapabilitySet::default(),
        Arc::clone(&policy) as Arc<dyn EffectInterceptor>,
    );

    let send = |authority: &str| {
        plain_exchange(
            proxy_port(&handle),
            &format!(
                "GET http://{authority}/dist/channel-rust-stable.toml HTTP/1.1\r\n\
                 Host: {authority}\r\nConnection: close\r\n\r\n"
            ),
        )
    };
    for authority in [listed, &format!("{listed}:80")] {
        let reply = send(authority);
        assert!(reply.starts_with("HTTP/1.1 403"), "{authority}: {reply:?}");
    }
    assert_eq!(
        policy.seen(),
        vec![
            Seen::Resolve(listed.to_string(), 443),
            Seen::Connect(listed.to_string(), 443, 443),
            Seen::Resolve(listed.to_string(), 443),
            Seen::Connect(listed.to_string(), 443, 443),
        ],
        "both spellings of port 80 are decided as 443 and would dial 443"
    );
    assert!(
        records()
            .iter()
            .all(|record| record.host == listed && record.port == 443),
        "the decision records name port 443: {:?}",
        records()
    );

    let policy = RecordingPolicy::new(true);
    let handle = start_upgrading_gateway(
        &[listed],
        &[listed, unlisted],
        Vec::new(),
        Vec::new(),
        CapabilitySet::default(),
        Arc::clone(&policy) as Arc<dyn EffectInterceptor>,
    );
    for authority in [unlisted.to_string(), format!("{listed}:8080")] {
        let _ = plain_exchange(
            proxy_port(&handle),
            &format!(
                "GET http://{authority}/ HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
            ),
        );
    }
    assert_eq!(
        policy.seen(),
        vec![
            Seen::Resolve(unlisted.to_string(), 80),
            Seen::Connect(unlisted.to_string(), 80, 80),
            Seen::Resolve(listed.to_string(), 8080),
            Seen::Connect(listed.to_string(), 8080, 8080),
        ],
        "an unlisted host and another port of a listed host keep their own port"
    );
}

/// An upgraded request reaches a TLS upstream, judged as `host:443`, and its request leg reports the
/// workload's plain transport. A re-route of `host:443` moves the dial to the fixture's port, because
/// a test cannot listen on 443.
#[test]
fn a_listed_plain_request_reaches_a_tls_upstream_judged_on_443() {
    let listed = "static.rust-lang.test";
    let upstream = TlsUpstream::start(listed);
    let policy = RecordingPolicy::new(false);
    let handle = start_upgrading_gateway(
        &[listed],
        &[listed],
        vec![upstream.ca_pem()],
        vec![(
            pat(listed, 443),
            BackendDial {
                host: listed.to_string(),
                port: upstream.port(),
                tls: true,
                path_prefix: String::new(),
            },
        )],
        CapabilitySet::default(),
        Arc::clone(&policy) as Arc<dyn EffectInterceptor>,
    );

    let reply = plain_exchange(
        proxy_port(&handle),
        &format!(
            "GET http://{listed}/dist/channel-rust-stable.toml HTTP/1.1\r\nHost: {listed}\r\n\
             Connection: close\r\n\r\n"
        ),
    );
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply:?}");
    assert!(reply.ends_with("ok"), "the TLS upstream's body: {reply:?}");
    let seen = upstream.last_request();
    assert!(
        seen.raw
            .starts_with("GET /dist/channel-rust-stable.toml HTTP/1.1\r\n"),
        "the TLS upstream received the origin-form request: {:?}",
        seen.raw
    );
    let decided = policy.seen();
    assert_eq!(
        decided.first(),
        Some(&Seen::Resolve(listed.to_string(), 443)),
        "{decided:?}"
    );
    assert!(
        decided.contains(&Seen::HttpRequest(listed.to_string(), 443, false)),
        "the request leg is decided on 443, and the workload's leg was plain: {decided:?}"
    );
    assert!(
        records()
            .iter()
            .all(|record| record.host == listed && record.port == 443),
        "the decision records name port 443: {:?}",
        records()
    );
}

/// A credential still rides only TLS: a request to an upgraded host that a route matches is refused
/// before any byte reaches the upstream, because the workload's own leg is plain.
#[test]
fn a_credential_on_an_upgraded_plain_request_is_refused() {
    let listed = "api.upgraded.test";
    let upstream = TlsUpstream::start(listed);
    let (store, phantom) = opaque_store(listed, 443, "sk_live_REALSECRET");
    let controls = CapabilitySet::new(vec![CredentialCapability::new(pat(listed, 443), store)]);
    let handle = start_upgrading_gateway(
        &[listed],
        &[listed],
        vec![upstream.ca_pem()],
        vec![(
            pat(listed, 443),
            BackendDial {
                host: listed.to_string(),
                port: upstream.port(),
                tls: true,
                path_prefix: String::new(),
            },
        )],
        controls,
        FixedPolicy::allowing(&[listed]),
    );

    let reply = plain_exchange(
        proxy_port(&handle),
        &format!(
            "GET http://{listed}/v1/charges HTTP/1.1\r\nHost: {listed}\r\n\
             Authorization: Bearer {phantom}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply:?}");
    assert_eq!(upstream.request_count(), 0, "nothing reached the upstream");
    let reasons = format!("{:?}", records());
    assert!(reasons.contains("a secret must ride TLS"), "{reasons}");
    assert!(!reasons.contains("sk_live_REALSECRET"), "{reasons}");
}

// ============================================================================================
// host.box.internal: the reserved name of the surrounding OS's loopback
// ============================================================================================

/// The reserved name, as the box maps it.
const HOST_LOOPBACK: &str = "host.box.internal";

/// A plain `GET` through a gateway that maps each of `mapped` to `127.0.0.1`; port 0 is its own.
fn loopback_get(
    controls: CapabilitySet,
    policy: Arc<dyn EffectInterceptor>,
    mapped: &[&str],
    backends: Vec<(DestinationPattern, BackendDial)>,
    (host, port, phantom): (&str, u16, &str),
) -> String {
    let config = MitmConfig {
        dns_overrides: mapped
            .iter()
            .map(|host| (host.to_string(), "127.0.0.1".parse().unwrap()))
            .collect(),
        backends,
        ..MitmConfig::default()
    };
    let emitter = Box::new(RECORDS.with(Clone::clone));
    let handle = MitmInterceptor::start_with(config, controls, policy, emitter, None).unwrap();
    // Port 0 names the gateway's own port.
    let own = proxy_port(&handle);
    let port = if port == 0 { own } else { port };
    plain_exchange(
        own,
        &format!(
            "GET http://{host}:{port}/v1 HTTP/1.1\r\nHost: {host}:{port}\r\n\
             Authorization: Bearer {phantom}\r\nConnection: close\r\n\r\n"
        ),
    )
}

/// One plaintext case: name, routes, host, mapped hosts, backends, and whether the secret rides.
type PlainCase<'a> = (
    &'a str,
    Vec<&'a str>,
    &'a str,
    &'a [&'a str],
    Vec<(DestinationPattern, BackendDial)>,
    bool,
);

/// A plain-HTTP backend on `127.0.0.1:port`.
fn plain_backend(port: u16) -> BackendDial {
    BackendDial {
        host: "127.0.0.1".to_string(),
        port,
        tls: false,
        path_prefix: String::new(),
    }
}

/// Without a permit nothing is dialed, and the gateway's own port is refused even with one.
#[test]
fn no_permit_refuses() {
    let origin = PlainOrigin::start();
    let cases: [(Arc<FixedPolicy>, u16, &str); 2] = [
        (
            FixedPolicy::denying_all(),
            origin.port,
            "denied by test policy",
        ),
        (
            FixedPolicy::allowing(&[HOST_LOOPBACK]),
            0,
            "the gateway's own listener",
        ),
    ];
    for (policy, port, reason) in cases {
        let reply = loopback_get(
            CapabilitySet::default(),
            policy,
            &[HOST_LOOPBACK],
            Vec::new(),
            (HOST_LOOPBACK, port, "unused"),
        );
        assert!(
            reply.starts_with("HTTP/1.1 403") && reply.contains(reason),
            "{reply:?}"
        );
    }
    assert!(origin.requests().is_empty());
}

/// The name is decided, then dialed at `127.0.0.1`; a backend on the name wins over the map.
#[test]
fn name_dials_loopback_unless_rerouted() {
    let mapped = PlainOrigin::start();
    let backend = PlainOrigin::start();
    for (backends, reached, skipped) in [
        (Vec::new(), &mapped, &backend),
        (
            vec![(pat(HOST_LOOPBACK, mapped.port), plain_backend(backend.port))],
            &backend,
            &mapped,
        ),
    ] {
        let before = (reached.requests().len(), skipped.requests().len());
        let policy = RecordingPolicy::new(false);
        let reply = loopback_get(
            CapabilitySet::default(),
            policy.clone(),
            &[HOST_LOOPBACK],
            backends,
            (HOST_LOOPBACK, mapped.port, "unused"),
        );
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply:?}");
        assert_eq!(reached.requests().len(), before.0 + 1);
        assert_eq!(skipped.requests().len(), before.1);
        assert_eq!(
            policy.seen()[0],
            Seen::Resolve(HOST_LOOPBACK.to_string(), mapped.port)
        );
    }
}

/// A plain request carries a secret only to the mapped reserved name, when every matching route
/// names it exactly and no backend re-routes it.
#[test]
fn plain_secret_only_to_reserved_name() {
    let origin = PlainOrigin::start();
    let backend = PlainOrigin::start();
    let port = origin.port;
    let exact = format!("{HOST_LOOPBACK}:{port}");
    let wildcard = format!("*.box.internal:{port}");
    let reroute = || vec![(pat(HOST_LOOPBACK, port), plain_backend(backend.port))];
    let cases: [PlainCase; 6] = [
        (
            "the reserved name",
            vec![&exact],
            HOST_LOOPBACK,
            &[HOST_LOOPBACK],
            Vec::new(),
            true,
        ),
        (
            "another mapped host",
            vec!["llm.local"],
            "llm.local",
            &["llm.local"],
            Vec::new(),
            false,
        ),
        (
            "a literal loopback address",
            vec!["127.0.0.1"],
            "127.0.0.1",
            &[],
            Vec::new(),
            false,
        ),
        (
            "a wildcard route",
            vec![&wildcard],
            HOST_LOOPBACK,
            &[HOST_LOOPBACK],
            Vec::new(),
            false,
        ),
        (
            "an exact and a wildcard route",
            vec![&exact, &wildcard],
            HOST_LOOPBACK,
            &[HOST_LOOPBACK],
            Vec::new(),
            false,
        ),
        (
            "a re-routed name",
            vec![&exact],
            HOST_LOOPBACK,
            &[HOST_LOOPBACK],
            reroute(),
            false,
        ),
    ];
    for (name, routes, host, mapped, backends, carries) in cases {
        let mut phantom = String::new();
        let mut capabilities = Vec::new();
        for route in routes {
            let route = if route.contains(':') {
                route.to_string()
            } else {
                format!("{route}:{port}")
            };
            let pattern = DestinationPattern::parse(&route).unwrap();
            let (store, minted) = opaque_store_for(pattern.clone(), "sk_live_LOOPBACK");
            phantom = if phantom.is_empty() { minted } else { phantom };
            capabilities.push(CredentialCapability::new(pattern, store));
        }
        let reply = loopback_get(
            CapabilitySet::new(capabilities),
            FixedPolicy::allowing(&[host]),
            mapped,
            backends,
            (host, port, &phantom),
        );
        if carries {
            assert!(reply.starts_with("HTTP/1.1 200"), "{name}: {reply:?}");
            let requests = origin.requests();
            assert!(
                requests[0].contains("Bearer sk_live_LOOPBACK"),
                "{requests:?}"
            );
            assert!(!requests[0].contains(&phantom), "{requests:?}");
        } else {
            assert!(
                reply.contains("credential not permitted on a plaintext request"),
                "{name}: {reply:?}"
            );
        }
    }
    assert_eq!(
        origin.requests().len(),
        1,
        "only the reserved name reached a service"
    );
    assert!(backend.requests().is_empty());
}

// ============================================================================================
// NEGATIVE: a wildcard signed route sends nothing to a host anyone can create
// ============================================================================================

/// Open a vault with one signed route over `pattern`, and the capability set that serves it.
fn signed_controls(pattern: &str) -> CapabilitySet {
    let aws_auth = Locator::structured(
        [("source".to_string(), "aws".to_string())]
            .into_iter()
            .collect(),
    )
    .unwrap();
    let pattern = DestinationPattern::parse(pattern).unwrap();
    let store = Arc::new(
        Vault::open(
            VaultConfig::new(Backend::local(), "t")
                .route(RouteSpec::signed_aws(pattern.clone(), aws_auth)),
        )
        .unwrap()
        .into_vault(),
    );
    CapabilitySet::new(vec![CredentialCapability::new(pattern, store)])
}

/// Under `*.amazonaws.com`, a request to an API Gateway host or a us-east-1 EC2 name, which serves
/// a certificate the gateway trusts, is refused and never reaches it. A route that names the host
/// signs for it, so the refusal is the wildcard's.
#[test]
fn a_wildcard_signed_route_sends_nothing_to_a_host_anyone_can_create() {
    let _env = harness::AwsEnvGuard::set(
        ECHO_KEY_ID,
        "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        Some(ECHO_TOKEN),
    );
    for host in [
        "abc123.execute-api.us-west-2.amazonaws.com",
        "ec2-203-0-113-7.compute-1.amazonaws.com",
    ] {
        let upstream = TlsUpstream::start(host);
        let port = upstream.port();

        let controls = signed_controls(&format!("*.amazonaws.com:{port}"));
        let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));
        let mut client = WorkloadClient::connect_to_ip(proxy_port(&handle), host, port);
        client.send_request("GET", "/", &[], b"");
        let response = client.read_response();
        assert!(
            response.starts_with("HTTP/1.1 403") && response.contains("blocked by egress control"),
            "{host}: {response}"
        );
        assert_eq!(upstream.request_count(), 0, "{host} received the request");

        let controls = signed_controls(&format!("{host}:{port}"));
        let handle = start_gateway(host, &upstream, controls, FixedPolicy::allowing(&[host]));
        let mut client = WorkloadClient::connect_to_ip(proxy_port(&handle), host, port);
        client.send_request("GET", "/", &[], b"");
        let response = client.read_response();
        assert!(response.starts_with("HTTP/1.1 200"), "{host}: {response}");
        let seen = upstream.last_request();
        assert_eq!(
            seen.header("x-amz-security-token").as_deref(),
            Some(ECHO_TOKEN),
            "a named {host} receives the signed request"
        );
        assert!(seen.header("authorization").is_some(), "{host}");
    }
}
