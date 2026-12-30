//! The SDK-backed AWS credential provider, driven on a dedicated worker thread.
//!
//! Both `aws://` forms resolve through the AWS SDK
//! (docs/design/decisions.md#a-provider-refuses-an-identity-it-cannot-honour): a bare `aws://`
//! resolves the default credential provider chain, and `aws://PROFILE` resolves only the named
//! profile through a profile-only provider.

use std::collections::HashMap;
use std::sync::OnceLock;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use zeroize::Zeroizing;

use super::credential_process::profile_provider;
use crate::{AwsSessionCredentials, CredentialError, Result};

/// When a resolved credential stops being valid. `None` is a credential the SDK gave no expiry for.
type Expiry = Option<SystemTime>;

/// A resolved credential and its expiry.
type Resolved = (AwsSessionCredentials, Expiry);

/// The cache key: the scoped profile name, or `None` for the bare default chain. One slot per
/// identity, so a bare route and a named profile (or two named profiles) never evict each other.
type ProfileKey = Option<String>;

/// How long before expiry a resolve is retried, so a request never signs with an expired token.
const EXPIRY_BUFFER: Duration = Duration::from_secs(5 * 60);

/// How far the wall clock may run ahead of the monotonic clock before the cache treats the host as
/// restored from a snapshot.
const CLOCK_JUMP_TOLERANCE: Duration = Duration::from_secs(2);

/// How long a caller waits for the worker before the resolve is a hard error.
const CALLER_DEADLINE: Duration = Duration::from_secs(10);

/// How long one resolve, and one `credential_process` helper in it, may run on the worker before it
/// is a hard error, shorter than [`CALLER_DEADLINE`] so the worker thread recovers.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

// ===================================================================================================
// The refresh cache
// ===================================================================================================

/// A reading of the wall clock and of a monotonic clock that stops while the host is suspended.
#[derive(Clone, Copy, Debug)]
struct Moment {
    wall: SystemTime,
    monotonic: Duration,
}

impl Moment {
    /// The current moment, with `monotonic` measured from the first reading in this process.
    fn now() -> Self {
        static START: OnceLock<Instant> = OnceLock::new();
        let start = *START.get_or_init(Instant::now);
        Self {
            wall: SystemTime::now(),
            monotonic: start.elapsed(),
        }
    }
}

/// The host state a credential was resolved in.
#[derive(Clone, Copy, Debug)]
struct Resolution {
    at: Moment,
    generation: Option<u32>,
}

/// A cached credential, its expiry, and the host state it was resolved in.
struct Cached {
    credentials: Zeroizing<AwsSessionCredentials>,
    expiry: SystemTime,
    resolution: Resolution,
}

/// Holds the resolved credentials and their expiry, and refreshes near expiry or after a restore.
///
/// `resolve` resolves the chain, `now` reads the clocks, and `generation` reads the virtual machine
/// generation counter. All three are injectable so the refresh logic tests offline. The cached
/// credential is wiped on drop.
struct RefreshCache<R, N, G> {
    resolve: R,
    now: N,
    generation: G,
    cached: HashMap<ProfileKey, Cached>,
}

impl<R, N, G> RefreshCache<R, N, G>
where
    R: FnMut(Option<&str>) -> Result<Resolved>,
    N: Fn() -> Moment,
    G: Fn() -> Option<u32>,
{
    /// A cache that resolves through `resolve`, reads the clocks through `now`, and reads the
    /// generation counter through `generation`.
    fn new(resolve: R, now: N, generation: G) -> Self {
        Self {
            resolve,
            now,
            generation,
            cached: HashMap::new(),
        }
    }

    /// Serve the cached credentials for `profile` while valid, and refresh inside the expiry buffer.
    /// A failed refresh, or a fresh resolve that is already expired, falls back to a still-valid
    /// cached credential; with none, a failed refresh returns the hard error and an expired fresh
    /// resolve is served as-is. A credential with no expiry empties the slot instead of filling it, and
    /// one resolved before the host was restored is dropped, so neither is ever a fallback. Each
    /// `profile` key has its own slot.
    fn provide(&mut self, profile: Option<&str>) -> Result<AwsSessionCredentials> {
        let key: ProfileKey = profile.map(str::to_string);
        let resolution = Resolution {
            at: (self.now)(),
            generation: (self.generation)(),
        };
        if let Some(cached) = self.cached.get(&key) {
            if restored_since(cached.resolution, resolution) {
                self.cached.remove(&key);
            } else if !should_refresh(resolution.at.wall, cached.expiry, cached.resolution) {
                return Ok((*cached.credentials).clone());
            }
        }
        match (self.resolve)(profile) {
            Ok((credentials, None)) => {
                self.cached.remove(&key);
                Ok(credentials)
            }
            // A resolve can take real time (a `credential_process` helper, an STS round trip), so
            // read the clock again rather than reusing the pre-resolve instant. A freshly resolved
            // credential that is already expired must not displace a still-valid cached one.
            Ok((credentials, Some(expiry))) if still_valid((self.now)().wall, expiry) => {
                self.cached.insert(
                    key,
                    Cached {
                        credentials: Zeroizing::new(credentials.clone()),
                        expiry,
                        resolution,
                    },
                );
                Ok(credentials)
            }
            Ok((credentials, _expired)) => match self.cached.get(&key) {
                Some(cached) if still_valid((self.now)().wall, cached.expiry) => {
                    Ok((*cached.credentials).clone())
                }
                // No valid cache to prefer: serve the resolved credential and let the upstream
                // reject it, rather than inventing a failure from a successful resolve.
                _ => Ok(credentials),
            },
            // On a failed refresh, serve the cached credential only if it is still valid *now* — one
            // that expired while the refresh ran is no longer a safe fallback.
            Err(error) => match self.cached.get(&key) {
                Some(cached) if still_valid((self.now)().wall, cached.expiry) => {
                    Ok((*cached.credentials).clone())
                }
                _ => Err(error),
            },
        }
    }
}

/// Whether a credential is still valid at `now`.
fn still_valid(now: SystemTime, expiry: SystemTime) -> bool {
    now < expiry
}

/// Whether the host was restored from a snapshot or cloned between `then` and `now`: the generation
/// counter changed or, with no counter, the wall clock ran ahead of the monotonic clock.
fn restored_since(then: Resolution, now: Resolution) -> bool {
    if then.generation.is_some() || now.generation.is_some() {
        return then.generation != now.generation;
    }
    let Ok(wall) = now.at.wall.duration_since(then.at.wall) else {
        return false;
    };
    let monotonic = now.at.monotonic.saturating_sub(then.at.monotonic);
    wall.saturating_sub(monotonic) > CLOCK_JUMP_TOLERANCE
}

/// Whether a resolve is due at `now`: the cached credential was resolved at a later wall time than
/// `now`, or is inside its expiry buffer or expired.
fn should_refresh(now: SystemTime, expiry: SystemTime, resolution: Resolution) -> bool {
    if now < resolution.at.wall {
        return true;
    }
    now.checked_add(EXPIRY_BUFFER)
        .is_none_or(|deadline| deadline >= expiry)
}

// ===================================================================================================
// The SDK-backed provider
// ===================================================================================================

/// One resolve request to the worker: the profile to resolve (`None` is the bare default chain), the
/// channel the worker replies on, and the instant the caller stops waiting, so the worker can skip a
/// resolve for a caller that already left.
struct Request {
    profile: ProfileKey,
    reply: Sender<Result<AwsSessionCredentials>>,
    deadline: Instant,
}

/// Resolves AWS credentials through the SDK on a dedicated worker thread, bare or named-profile.
pub(in crate::sources) struct SdkChainProvider {
    sender: Sender<Request>,
}

impl SdkChainProvider {
    /// The process-wide provider, started on first use.
    pub(in crate::sources) fn shared() -> &'static SdkChainProvider {
        static PROVIDER: OnceLock<SdkChainProvider> = OnceLock::new();
        PROVIDER.get_or_init(|| SdkChainProvider::spawn(Box::new(|| real_setup(RESOLVE_TIMEOUT))))
    }

    /// Resolve `profile` (or the bare default chain when `None`), waiting up to [`CALLER_DEADLINE`]
    /// for the worker.
    pub(in crate::sources) fn provide(
        &self,
        profile: Option<&str>,
    ) -> Result<AwsSessionCredentials> {
        self.provide_within(profile, CALLER_DEADLINE)
    }

    /// Spawn the worker.
    ///
    /// A thread that cannot start drops the closure with `receiver`, so every send then fails and
    /// `provide` returns a hard error rather than panicking in the trusted process.
    fn spawn(setup: SetupFn) -> Self {
        let (sender, receiver) = mpsc::channel::<Request>();
        let _ = thread::Builder::new()
            .name("aws-default-chain".to_string())
            .spawn(move || worker(receiver, setup));
        Self { sender }
    }

    /// Send a request for `profile` and wait up to `deadline` for the worker's reply.
    fn provide_within(
        &self,
        profile: Option<&str>,
        deadline: Duration,
    ) -> Result<AwsSessionCredentials> {
        let (reply, reply_rx) = mpsc::channel();
        self.sender
            .send(Request {
                profile: profile.map(str::to_string),
                reply,
                deadline: Instant::now() + deadline,
            })
            .map_err(|_| {
                CredentialError::Credential(
                    "the AWS default-chain worker is not running".to_string(),
                )
            })?;
        match reply_rx.recv_timeout(deadline) {
            Ok(result) => result,
            Err(RecvTimeoutError::Timeout) => Err(CredentialError::Credential(
                "the AWS default credential chain did not resolve within the deadline".to_string(),
            )),
            Err(RecvTimeoutError::Disconnected) => Err(CredentialError::Credential(
                "the AWS default-chain worker stopped before replying".to_string(),
            )),
        }
    }

    /// A provider whose worker resolves through `resolve` rather than the real SDK chain — the test
    /// seam that exercises the worker, the runtime bridge, and the cache offline. `resolve` receives
    /// the requested profile.
    #[cfg(test)]
    fn with_resolver(
        resolve: impl FnMut(Option<&str>) -> Result<Resolved> + Send + 'static,
    ) -> Self {
        Self::spawn(Box::new(move || Ok(Box::new(resolve) as ResolveFn)))
    }
}

/// The resolve closure the worker drives each request, given the requested profile.
type ResolveFn = Box<dyn FnMut(Option<&str>) -> Result<Resolved> + Send>;

/// Runs once on the worker thread to build the resolve closure, or fails if the runtime cannot
/// start.
type SetupFn = Box<dyn FnOnce() -> Result<ResolveFn> + Send>;

/// The worker loop: set up once, then serve each request from the cache. A setup failure replies a
/// hard error to every request, so the failure surfaces on the first resolve and stays fail-closed.
fn worker(receiver: Receiver<Request>, setup: SetupFn) {
    match setup() {
        Err(error) => {
            let message = error.to_string();
            for request in receiver {
                let _ = request
                    .reply
                    .send(Err(CredentialError::Credential(message.clone())));
            }
        }
        Ok(resolve) => {
            let mut cache = RefreshCache::new(resolve, Moment::now, super::vm_generation::current);
            for request in receiver {
                // Skip a resolve for a caller that already timed out, so a slow or failing chain
                // does not run work for callers that have left and stack behind them.
                if Instant::now() >= request.deadline {
                    continue;
                }
                let _ = request
                    .reply
                    .send(cache.provide(request.profile.as_deref()));
            }
        }
    }
}

/// Build the runtime, the shared HTTP client, and the region once, and return a closure that
/// rebuilds the chain on each resolve. See the crate AGENTS.md for why the chain is rebuilt and why
/// the client keeps no idle connection. One resolve takes at most `timeout`.
fn real_setup(timeout: Duration) -> Result<ResolveFn> {
    use aws_smithy_http_client::{Builder, tls};

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| {
            CredentialError::Credential(format!(
                "could not start the AWS default-chain runtime: {error}"
            ))
        })?;
    let http_client = Builder::new()
        .pool_max_idle_per_host(0)
        .tls_provider(tls::Provider::Rustls(
            tls::rustls_provider::CryptoMode::Ring,
        ))
        .build_https();
    // The region is read once from the environment, then the profile, then `us-east-1`. Both
    // providers read only variables and files, so the per-resolve rebuild never reaches instance
    // metadata. See the crate AGENTS.md.
    let region = runtime
        .block_on(
            aws_config::meta::region::RegionProviderChain::first_try(
                aws_config::environment::EnvironmentVariableRegionProvider::new(),
            )
            .or_else(aws_config::profile::ProfileFileRegionProvider::new())
            .region(),
        )
        .unwrap_or_else(|| aws_config::Region::from_static("us-east-1"));
    Ok(Box::new(move |profile: Option<&str>| {
        let http_client = http_client.clone();
        match profile {
            // A bare `aws://` resolves the providers of the SDK's `DefaultCredentialsChain`, in its
            // order. Box builds the chain because that type takes no profile files. `without_region`
            // carries the Tokio sleep implementation (rt-tokio); a fresh config re-reads the profile
            // files each resolve; and `with_region` pins the region so the rebuild never re-runs the
            // region chain, which reaches instance metadata.
            None => {
                let config = aws_config::provider_config::ProviderConfig::without_region()
                    .with_region(Some(region.clone()))
                    .with_http_client(http_client.clone());
                resolve_once(&runtime, timeout, || async move {
                    let profiles = profile_provider(&config, None, timeout).await;
                    let web_identity =
                        aws_config::web_identity_token::WebIdentityTokenCredentialsProvider::builder()
                            .configure(&config)
                            .build();
                    let container = aws_config::ecs::EcsCredentialsProvider::builder()
                        .configure(&config)
                        .build();
                    let instance =
                        aws_config::imds::credentials::ImdsCredentialsProvider::builder()
                            .configure(&config)
                            .build();
                    aws_config::meta::credentials::CredentialsProviderChain::first_try(
                        "Environment",
                        aws_config::environment::EnvironmentVariableCredentialsProvider::new(),
                    )
                    .or_else("Profile", profiles)
                    .or_else("WebIdentityToken", web_identity)
                    .or_else("EcsContainer", container)
                    .or_else("Ec2InstanceMetadata", instance)
                })
            }
            // `aws://PROFILE` resolves only that profile through a `ProfileFileCredentialsProvider`:
            // static keys, `credential_process`, assume-role, or web identity. It never reads the
            // ambient `AWS_*` keys or instance metadata, unless the profile, or a source profile
            // of its role, names one of them or the container endpoint as its `credential_source`,
            // and a missing profile is a hard error, so a named route signs as the profile it names
            // or refuses, and the audit's `Profile(_)` is true. The region is the profile's own (env
            // first, then the named profile, then the shared fallback), so an assume-role or
            // web-identity STS call for a GovCloud, China, or VPC-endpoint profile reaches the right
            // endpoint. Both region providers read only env and files, so this never reaches IMDS.
            Some(profile) => {
                let named_region = runtime
                    .block_on(
                        aws_config::meta::region::RegionProviderChain::first_try(
                            aws_config::environment::EnvironmentVariableRegionProvider::new(),
                        )
                        .or_else(
                            aws_config::profile::ProfileFileRegionProvider::builder()
                                .profile_name(profile)
                                .build(),
                        )
                        .region(),
                    )
                    .unwrap_or_else(|| region.clone());
                let config = aws_config::provider_config::ProviderConfig::without_region()
                    .with_region(Some(named_region))
                    .with_http_client(http_client.clone());
                resolve_once(&runtime, timeout, || async move {
                    profile_provider(&config, Some(profile), timeout).await
                })
            }
        }
    }))
}

/// Build a provider with `build_provider` and resolve it once under `timeout`, mapping an
/// unreachable, empty, or timed-out provider to [`CredentialError::KeystoreAccess`]. The provider is
/// generic over `ProvideCredentials`, so a bare `aws://` resolves a `CredentialsProviderChain` and a
/// named `aws://PROFILE` resolves a profile-only `ProfileFileCredentialsProvider`.
fn resolve_once<F, C, P>(
    runtime: &tokio::runtime::Runtime,
    timeout: Duration,
    build_provider: F,
) -> Result<Resolved>
where
    F: FnOnce() -> C,
    C: std::future::Future<Output = P>,
    P: aws_credential_types::provider::ProvideCredentials,
{
    resolve_within(runtime, timeout, async move {
        let provider = build_provider().await;
        provider.provide_credentials().await
    })
}

/// Drive `resolve` on `runtime`, bounded by `timeout`. An elapsed timeout, or a provider error,
/// maps to a hard [`CredentialError::KeystoreAccess`]. The timeout is what frees the single worker
/// thread from a request that never completes. Split from [`resolve_once`] so a test drives the
/// bound with a never-completing future, without the SDK or a real chain.
fn resolve_within(
    runtime: &tokio::runtime::Runtime,
    timeout: Duration,
    resolve: impl std::future::Future<
        Output = std::result::Result<
            aws_credential_types::Credentials,
            aws_credential_types::provider::error::CredentialsError,
        >,
    >,
) -> Result<Resolved> {
    let credentials = runtime
        .block_on(async { tokio::time::timeout(timeout, resolve).await })
        .map_err(|_elapsed| {
            CredentialError::KeystoreAccess(format!(
                "AWS credential resolution did not complete within {}s",
                timeout.as_secs().max(1)
            ))
        })?
        .map_err(|error| {
            CredentialError::KeystoreAccess(format!(
                "AWS default credential chain resolved no credentials: {}",
                // Walk the error's source chain, because the top-level `CredentialsError` message
                // hides the real cause. An incomplete SSO sign-in in the default profile
                // reads only as "not properly configured" at the top; the source names what is
                // missing.
                error_chain(&error)
            ))
        })?;
    let expiry = credentials.expiry();
    Ok((
        AwsSessionCredentials {
            access_key_id: credentials.access_key_id().to_string(),
            secret_access_key: credentials.secret_access_key().to_string(),
            session_token: credentials.session_token().map(str::to_string),
            // The signing region comes from the route host, never from the chain.
            region: None,
        },
        expiry,
    ))
}

/// How the SDK refuses a profile with a sign-in, which this build leaves to the AWS CLI.
const NO_SIGN_IN: &str = "This behavior requires following cargo feature(s) enabled: ";

/// The full `: `-joined message chain of `error`, so a wrapped cause is not lost.
fn error_chain(error: &dyn std::error::Error) -> String {
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(inner) = source {
        message.push_str(": ");
        message.push_str(&inner.to_string());
        source = inner.source();
    }
    match message.split_once(NO_SIGN_IN) {
        Some((before, feature)) if !feature.starts_with("credentials-process") => format!(
            "{before}the profile signs in with SSO or `aws login`, and Box does not ask the AWS CLI for \
             its credentials, because the sign-in lacks a key, stands beside another source of \
             credentials or a `role_arn`, or is one that the CLI can read in another way: a section that is there \
             twice, a `[DEFAULT]` or `[plugins]` section, or a variable that names an AWS file by a path that holds a \
             `$` or starts with neither `/` nor `~/`"
        ),
        _ => message,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn creds(id: &str) -> AwsSessionCredentials {
        AwsSessionCredentials {
            access_key_id: id.to_string(),
            secret_access_key: "secret".to_string(),
            session_token: Some("token".to_string()),
            region: None,
        }
    }

    /// A moment where the monotonic clock has run as long as the wall clock since the epoch.
    fn at(wall: SystemTime) -> Moment {
        Moment {
            wall,
            monotonic: wall.duration_since(SystemTime::UNIX_EPOCH).unwrap(),
        }
    }

    // --- RefreshCache (fake clock, fake resolve; no SDK, no network) ---------

    /// While the cached credentials are valid and outside the buffer, `provide` serves the cache
    /// without resolving again.
    #[test]
    fn cache_serves_valid_without_resolving() {
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let calls = Cell::new(0u32);
        let clock = Cell::new(base);
        let expiry = Some(base + Duration::from_secs(3600));
        let mut cache = RefreshCache::new(
            |_profile| {
                calls.set(calls.get() + 1);
                Ok((creds("AKIA1"), expiry))
            },
            || at(clock.get()),
            || None,
        );

        assert_eq!(cache.provide(None).unwrap().access_key_id, "AKIA1");
        // A second call, still well before expiry, is served from the cache.
        assert_eq!(cache.provide(None).unwrap().access_key_id, "AKIA1");
        assert_eq!(calls.get(), 1, "the chain was resolved only once");
    }

    /// Inside the expiry buffer, `provide` resolves the chain again.
    #[test]
    fn cache_refreshes_within_expiry_buffer() {
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let calls = Cell::new(0u32);
        let clock = Cell::new(base);
        // The first resolve expires one hour out; the second returns a fresh id.
        let mut cache = RefreshCache::new(
            |_profile| {
                calls.set(calls.get() + 1);
                let id = format!("AKIA{}", calls.get());
                Ok((creds(&id), Some(clock.get() + Duration::from_secs(3600))))
            },
            || at(clock.get()),
            || None,
        );

        assert_eq!(cache.provide(None).unwrap().access_key_id, "AKIA1");
        // Advance to within the buffer of the first expiry (3600 - 60 < 3600 - 300 window).
        clock.set(base + Duration::from_secs(3600) - Duration::from_secs(60));
        assert_eq!(
            cache.provide(None).unwrap().access_key_id,
            "AKIA2",
            "a provide inside the buffer resolves again"
        );
        assert_eq!(calls.get(), 2);
    }

    /// A non-expiring credential (no `Expiration`) re-resolves on every call, so a rotated file or
    /// environment credential is picked up rather than pinned for the life of the run.
    #[test]
    fn cache_reresolves_when_expiry_is_none() {
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let calls = Cell::new(0u32);
        let clock = Cell::new(base);
        let mut cache = RefreshCache::new(
            |_profile| {
                calls.set(calls.get() + 1);
                let id = format!("AKIA{}", calls.get());
                // No expiry, as a rotated static/session key in `~/.aws/credentials` carries.
                Ok((creds(&id), None))
            },
            || at(clock.get()),
            || None,
        );

        assert_eq!(cache.provide(None).unwrap().access_key_id, "AKIA1");
        // The clock does not move, yet the next provide resolves again and sees the rotated value.
        assert_eq!(
            cache.provide(None).unwrap().access_key_id,
            "AKIA2",
            "a non-expiring credential is re-resolved, not served forever"
        );
        assert_eq!(calls.get(), 2);
    }

    /// Each profile key has its own cache slot: a bare resolve and a named profile do not evict
    /// each other, so one is served from cache while the other keeps its own value.
    #[test]
    fn cache_keys_by_profile() {
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let calls = Cell::new(0u32);
        let clock = Cell::new(base);
        let expiry = Some(base + Duration::from_secs(3600));
        // The resolved id echoes the requested profile, so the slot it lands in is visible.
        let mut cache = RefreshCache::new(
            |profile: Option<&str>| {
                calls.set(calls.get() + 1);
                Ok((creds(profile.unwrap_or("bare")), expiry))
            },
            || at(clock.get()),
            || None,
        );

        assert_eq!(cache.provide(None).unwrap().access_key_id, "bare");
        assert_eq!(cache.provide(Some("prod")).unwrap().access_key_id, "prod");
        assert_eq!(calls.get(), 2, "two distinct profiles resolved once each");
        // Both are now cached independently; neither re-resolves and neither evicted the other.
        assert_eq!(cache.provide(None).unwrap().access_key_id, "bare");
        assert_eq!(cache.provide(Some("prod")).unwrap().access_key_id, "prod");
        assert_eq!(calls.get(), 2, "both served from their own slot");
    }

    /// A failed refresh while the cache is still valid serves the still-valid cached credentials.
    #[test]
    fn cache_serves_stale_valid_on_refresh_failure() {
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let calls = Cell::new(0u32);
        let clock = Cell::new(base);
        let expiry = Some(base + Duration::from_secs(3600));
        let mut cache = RefreshCache::new(
            |_profile| {
                calls.set(calls.get() + 1);
                if calls.get() == 1 {
                    Ok((creds("AKIA1"), expiry))
                } else {
                    Err(CredentialError::KeystoreAccess("metadata blip".to_string()))
                }
            },
            || at(clock.get()),
            || None,
        );

        assert_eq!(cache.provide(None).unwrap().access_key_id, "AKIA1");
        // Move into the buffer but before expiry, so the refresh is attempted and fails.
        clock.set(base + Duration::from_secs(3600) - Duration::from_secs(60));
        assert_eq!(
            cache.provide(None).unwrap().access_key_id,
            "AKIA1",
            "a failed refresh serves the still-valid cached credentials"
        );
        assert_eq!(calls.get(), 2, "the refresh was attempted");
    }

    /// A failed refresh with an expired cache is a hard error.
    #[test]
    fn cache_errors_hard_when_expired_and_refresh_fails() {
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let calls = Cell::new(0u32);
        let clock = Cell::new(base);
        let expiry = Some(base + Duration::from_secs(3600));
        let mut cache = RefreshCache::new(
            |_profile| {
                calls.set(calls.get() + 1);
                if calls.get() == 1 {
                    Ok((creds("AKIA1"), expiry))
                } else {
                    Err(CredentialError::KeystoreAccess("chain down".to_string()))
                }
            },
            || at(clock.get()),
            || None,
        );

        assert_eq!(cache.provide(None).unwrap().access_key_id, "AKIA1");
        // Past expiry: the cached credential is no longer valid, so a failed refresh is hard.
        clock.set(base + Duration::from_secs(7200));
        let error = cache.provide(None).unwrap_err();
        assert!(
            !error.is_soft(),
            "an expired cache with a failed refresh is hard"
        );
    }

    /// A refresh that fails *after* the cached credential expired during the resolve is a hard
    /// error, not a stale serve. The validity of the fallback is judged on the clock read after the
    /// resolve, not before it, so a resolve that runs past the expiry cannot revive the old value.
    #[test]
    fn cache_does_not_serve_a_cached_credential_that_expired_during_a_failed_refresh() {
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let calls = Cell::new(0u32);
        let clock = Cell::new(base);
        // The first resolve expires three seconds out; the second advances the clock four seconds
        // (the resolve "took" that long) and then fails.
        let mut cache = RefreshCache::new(
            |_profile| {
                calls.set(calls.get() + 1);
                if calls.get() == 1 {
                    Ok((creds("AKIA1"), Some(base + Duration::from_secs(3))))
                } else {
                    clock.set(clock.get() + Duration::from_secs(4));
                    Err(CredentialError::KeystoreAccess(
                        "refresh failed".to_string(),
                    ))
                }
            },
            || at(clock.get()),
            || None,
        );

        assert_eq!(cache.provide(None).unwrap().access_key_id, "AKIA1");
        // The cached credential is still valid now (base), so the refresh is attempted; it fails
        // after moving the clock past the expiry, so the fallback must refuse rather than serve it.
        let error = cache.provide(None).unwrap_err();
        assert!(
            !error.is_soft(),
            "a credential that expired during the failed refresh is not a valid fallback: {error:?}"
        );
    }

    /// A freshly resolved credential that is already expired does not displace a still-valid cached
    /// one: the cache keeps serving the valid value rather than caching the expired resolve.
    #[test]
    fn cache_keeps_a_valid_credential_over_an_expired_fresh_resolve() {
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let calls = Cell::new(0u32);
        let clock = Cell::new(base);
        let mut cache = RefreshCache::new(
            |_profile| {
                calls.set(calls.get() + 1);
                if calls.get() == 1 {
                    // Valid for a long time, so it stays a valid fallback.
                    Ok((creds("AKIA1"), Some(base + Duration::from_secs(3600))))
                } else {
                    // A fresh resolve that is already expired.
                    Ok((creds("STALE"), Some(base - Duration::from_secs(1))))
                }
            },
            || at(clock.get()),
            || None,
        );

        assert_eq!(cache.provide(None).unwrap().access_key_id, "AKIA1");
        // Inside the buffer, so a refresh is attempted; it returns an already-expired credential,
        // which must not replace the still-valid cached one.
        clock.set(base + Duration::from_secs(3600) - Duration::from_secs(60));
        assert_eq!(
            cache.provide(None).unwrap().access_key_id,
            "AKIA1",
            "an expired fresh resolve does not displace the valid cached credential"
        );
    }

    /// A fresh resolve that is already expired, with no cached predecessor, is served as-is: the SDK
    /// produced a credential, so the cache returns it (the upstream rejects it) rather than inventing
    /// a failure from a successful resolve.
    #[test]
    fn cache_serves_an_expired_fresh_resolve_when_there_is_no_cache() {
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let clock = Cell::new(base);
        let mut cache = RefreshCache::new(
            |_profile| Ok((creds("EXPIRED"), Some(base - Duration::from_secs(1)))),
            || at(clock.get()),
            || None,
        );
        assert_eq!(
            cache.provide(None).unwrap().access_key_id,
            "EXPIRED",
            "an expired fresh resolve with no cache is served, not turned into an error"
        );
    }

    type TestCache<'a> = RefreshCache<
        Box<dyn FnMut(Option<&str>) -> Result<Resolved> + 'a>,
        Box<dyn Fn() -> Moment + 'a>,
        Box<dyn Fn() -> Option<u32> + 'a>,
    >;

    /// A cache whose resolve returns `AKIA<n>` on call `n`, valid for one hour from the fake clock.
    fn counting_cache<'a>(
        calls: &'a Cell<u32>,
        clock: &'a Cell<Moment>,
        generation: &'a Cell<Option<u32>>,
    ) -> TestCache<'a> {
        RefreshCache::new(
            Box::new(move |_profile| {
                calls.set(calls.get() + 1);
                let id = format!("AKIA{}", calls.get());
                Ok((
                    creds(&id),
                    Some(clock.get().wall + Duration::from_secs(3600)),
                ))
            }),
            Box::new(move || clock.get()),
            Box::new(move || generation.get()),
        )
    }

    /// `moment` with the wall clock moved `wall` ahead and the monotonic clock `monotonic` ahead.
    fn advanced(moment: Moment, wall: Duration, monotonic: Duration) -> Moment {
        Moment {
            wall: moment.wall + wall,
            monotonic: moment.monotonic + monotonic,
        }
    }

    #[test]
    fn cache_serves_the_cached_credential_while_the_generation_is_unchanged() {
        let base = at(SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000));
        let (calls, clock, generation) = (Cell::new(0), Cell::new(base), Cell::new(Some(1)));
        let mut cache = counting_cache(&calls, &clock, &generation);

        assert_eq!(cache.provide(None).unwrap().access_key_id, "AKIA1");
        // With a counter, a clock jump alone is not a restore.
        clock.set(advanced(base, Duration::from_secs(600), Duration::ZERO));
        assert_eq!(cache.provide(None).unwrap().access_key_id, "AKIA1");
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn cache_resolves_once_again_when_the_generation_changes() {
        let base = at(SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000));
        let (calls, clock, generation) = (Cell::new(0), Cell::new(base), Cell::new(Some(1)));
        let mut cache = counting_cache(&calls, &clock, &generation);

        assert_eq!(cache.provide(None).unwrap().access_key_id, "AKIA1");
        generation.set(Some(2));
        assert_eq!(
            cache.provide(None).unwrap().access_key_id,
            "AKIA2",
            "a credential resolved before the restore is not served after it"
        );
        assert_eq!(cache.provide(None).unwrap().access_key_id, "AKIA2");
        assert_eq!(
            calls.get(),
            2,
            "the restore causes one resolve, not one per request"
        );
    }

    #[test]
    fn cache_does_not_fall_back_to_a_credential_resolved_before_a_restore() {
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let calls = Cell::new(0u32);
        let generation = Cell::new(Some(1));
        let mut cache = RefreshCache::new(
            |_profile| {
                calls.set(calls.get() + 1);
                if calls.get() == 1 {
                    Ok((creds("AKIA1"), Some(base + Duration::from_secs(3600))))
                } else {
                    Err(CredentialError::KeystoreAccess("metadata down".to_string()))
                }
            },
            || at(base),
            || generation.get(),
        );

        assert_eq!(cache.provide(None).unwrap().access_key_id, "AKIA1");
        generation.set(Some(2));
        let error = cache.provide(None).unwrap_err();
        assert!(!error.is_soft(), "the dropped credential is not a fallback");
    }

    #[test]
    fn cache_resolves_again_when_the_wall_clock_jumps_ahead_of_the_monotonic_clock() {
        let base = at(SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000));
        let (calls, clock, generation) = (Cell::new(0), Cell::new(base), Cell::new(None));
        let mut cache = counting_cache(&calls, &clock, &generation);

        assert_eq!(cache.provide(None).unwrap().access_key_id, "AKIA1");
        let restored = advanced(
            base,
            Duration::from_secs(10) + CLOCK_JUMP_TOLERANCE + Duration::from_millis(1),
            Duration::from_secs(10),
        );
        clock.set(restored);
        assert_eq!(cache.provide(None).unwrap().access_key_id, "AKIA2");
        clock.set(advanced(
            restored,
            Duration::from_secs(5),
            Duration::from_secs(5),
        ));
        assert_eq!(cache.provide(None).unwrap().access_key_id, "AKIA2");
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn cache_serves_the_cached_credential_within_the_clock_jump_tolerance() {
        let base = at(SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000));
        let (calls, clock, generation) = (Cell::new(0), Cell::new(base), Cell::new(None));
        let mut cache = counting_cache(&calls, &clock, &generation);

        assert_eq!(cache.provide(None).unwrap().access_key_id, "AKIA1");
        clock.set(advanced(
            base,
            Duration::from_secs(10) + CLOCK_JUMP_TOLERANCE,
            Duration::from_secs(10),
        ));
        assert_eq!(cache.provide(None).unwrap().access_key_id, "AKIA1");
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn cache_resolves_once_for_slow_traffic_outside_the_expiry_buffer() {
        let base = at(SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000));
        let (calls, clock, generation) = (Cell::new(0), Cell::new(base), Cell::new(Some(1)));
        let mut cache = counting_cache(&calls, &clock, &generation);

        for minutes in [0, 10, 20, 30, 40, 50] {
            let elapsed = Duration::from_secs(minutes * 60);
            clock.set(advanced(base, elapsed, elapsed));
            assert_eq!(cache.provide(None).unwrap().access_key_id, "AKIA1");
        }
        assert_eq!(
            calls.get(),
            1,
            "one request every ten minutes is served from the cache"
        );
    }

    #[test]
    fn cache_keeps_the_cached_credential_as_a_fallback_when_the_wall_clock_moves_back() {
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let calls = Cell::new(0u32);
        let clock = Cell::new(at(base));
        let mut cache = RefreshCache::new(
            |_profile| {
                calls.set(calls.get() + 1);
                if calls.get() == 1 {
                    Ok((creds("AKIA1"), Some(base + Duration::from_secs(3600))))
                } else {
                    Err(CredentialError::KeystoreAccess("metadata blip".to_string()))
                }
            },
            || clock.get(),
            || None,
        );

        assert_eq!(cache.provide(None).unwrap().access_key_id, "AKIA1");
        clock.set(Moment {
            wall: base - Duration::from_secs(1),
            monotonic: clock.get().monotonic + Duration::from_secs(1),
        });
        assert_eq!(cache.provide(None).unwrap().access_key_id, "AKIA1");
        assert_eq!(calls.get(), 2, "the resolve was attempted");
    }

    #[test]
    fn the_host_moment_measures_the_monotonic_clock_within_this_process() {
        let first = Moment::now();
        let second = Moment::now();
        assert!(second.monotonic >= first.monotonic);
        let since_epoch = second.wall.duration_since(SystemTime::UNIX_EPOCH).unwrap();
        assert!(
            second.monotonic < since_epoch / 2,
            "the monotonic reading is not derived from the wall clock"
        );
    }

    #[test]
    fn cache_resolves_again_when_the_wall_clock_moves_back() {
        let base = at(SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000));
        let (calls, clock, generation) = (Cell::new(0), Cell::new(base), Cell::new(None));
        let mut cache = counting_cache(&calls, &clock, &generation);

        assert_eq!(cache.provide(None).unwrap().access_key_id, "AKIA1");
        clock.set(Moment {
            wall: base.wall - Duration::from_secs(1),
            monotonic: base.monotonic + Duration::from_secs(1),
        });
        assert_eq!(cache.provide(None).unwrap().access_key_id, "AKIA2");
        assert_eq!(calls.get(), 2);
    }

    /// A cache whose lookups return `results` in order, reading the wall clock from `clock`.
    fn scripted_cache<'a, const N: usize>(
        clock: &'a Cell<SystemTime>,
        results: [Result<Resolved>; N],
    ) -> TestCache<'a> {
        let mut results = results.into_iter();
        RefreshCache::new(
            Box::new(move |_profile| results.next().expect("an unscripted lookup")),
            Box::new(move || at(clock.get())),
            Box::new(|| None),
        )
    }

    fn lookup_failed() -> CredentialError {
        CredentialError::KeystoreAccess("lookup failed".to_string())
    }

    #[test]
    fn cache_refuses_after_a_credential_without_expiry_when_the_lookup_fails() {
        let clock = Cell::new(SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000));
        let mut cache = scripted_cache(&clock, [Ok((creds("AKIA1"), None)), Err(lookup_failed())]);

        assert_eq!(cache.provide(None).unwrap().access_key_id, "AKIA1");
        assert_eq!(
            cache.provide(None).unwrap_err().to_string(),
            lookup_failed().to_string()
        );
    }

    #[test]
    fn cache_serves_the_new_credential_without_expiry_once_the_lookup_works_again() {
        let clock = Cell::new(SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000));
        let mut cache = scripted_cache(
            &clock,
            [
                Ok((creds("AKIA1"), None)),
                Err(lookup_failed()),
                Ok((creds("AKIA2"), None)),
            ],
        );

        assert_eq!(cache.provide(None).unwrap().access_key_id, "AKIA1");
        assert_eq!(
            cache.provide(None).unwrap_err().to_string(),
            lookup_failed().to_string()
        );
        assert_eq!(cache.provide(None).unwrap().access_key_id, "AKIA2");
    }

    #[test]
    fn cache_serves_an_expired_fresh_resolve_over_an_earlier_credential_without_expiry() {
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let clock = Cell::new(base);
        let mut cache = scripted_cache(
            &clock,
            [
                Ok((creds("AKIA1"), None)),
                Ok((creds("EXPIRED"), Some(base - Duration::from_secs(1)))),
            ],
        );

        assert_eq!(cache.provide(None).unwrap().access_key_id, "AKIA1");
        assert_eq!(cache.provide(None).unwrap().access_key_id, "EXPIRED");
    }

    #[test]
    fn cache_drops_an_expiring_credential_when_a_lookup_returns_one_without_expiry() {
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let clock = Cell::new(base);
        let mut cache = scripted_cache(
            &clock,
            [
                Ok((creds("AKIA1"), Some(base + Duration::from_secs(3600)))),
                Ok((creds("AKIA2"), None)),
                Err(lookup_failed()),
            ],
        );

        assert_eq!(cache.provide(Some("prod")).unwrap().access_key_id, "AKIA1");
        // Inside the buffer, and before `AKIA1` expires.
        clock.set(base + Duration::from_secs(3600) - Duration::from_secs(60));
        assert_eq!(cache.provide(Some("prod")).unwrap().access_key_id, "AKIA2");
        assert_eq!(
            cache.provide(Some("prod")).unwrap_err().to_string(),
            lookup_failed().to_string()
        );
    }

    #[test]
    fn cache_refuses_the_bare_slot_without_expiry_and_serves_a_named_slot_with_one() {
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let clock = Cell::new(base);
        let mut cache = scripted_cache(
            &clock,
            [
                Ok((creds("PROD"), Some(base + Duration::from_secs(3600)))),
                Ok((creds("BARE"), None)),
                Err(lookup_failed()),
                Err(lookup_failed()),
            ],
        );

        assert_eq!(cache.provide(Some("prod")).unwrap().access_key_id, "PROD");
        assert_eq!(cache.provide(None).unwrap().access_key_id, "BARE");
        // Inside the named credential's buffer, so both slots look up again and fail.
        clock.set(base + Duration::from_secs(3600) - Duration::from_secs(60));
        assert_eq!(
            cache.provide(None).unwrap_err().to_string(),
            lookup_failed().to_string()
        );
        assert_eq!(cache.provide(Some("prod")).unwrap().access_key_id, "PROD");
    }

    // --- SdkChainProvider (worker + channel; fake resolver, no SDK) ----------

    /// A resolve closure that blocks past the caller deadline yields a hard error rather than an
    /// unsigned request.
    #[test]
    fn sdk_provider_deadline_is_hard() {
        let provider = SdkChainProvider::with_resolver(|_profile| {
            // Block past the caller's (short, injected) deadline so the caller times out first.
            thread::sleep(Duration::from_secs(2));
            Ok((creds("AKIA"), None))
        });
        let error = provider
            .provide_within(None, Duration::from_millis(100))
            .unwrap_err();
        assert!(!error.is_soft(), "a deadline overrun is a hard error");
        assert!(
            error.to_string().contains("deadline"),
            "the error names the deadline: {error}"
        );
    }

    /// The worker skips the resolve for a caller whose deadline has already passed, so a slow or
    /// failing chain does not run work for callers that have left.
    #[test]
    fn sdk_provider_skips_a_caller_that_already_timed_out() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let resolves = Arc::new(AtomicUsize::new(0));
        let counter = resolves.clone();
        let provider = SdkChainProvider::with_resolver(move |_profile| {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok((creds("AKIA"), None))
        });
        // A zero deadline is already in the past when the worker dequeues the request.
        let error = provider
            .provide_within(None, Duration::ZERO)
            .expect_err("a timed-out caller gets a hard error, not credentials");
        assert!(!error.is_soft());
        // Give the worker a moment; it must not have run the resolve for the departed caller.
        thread::sleep(Duration::from_millis(50));
        assert_eq!(
            resolves.load(Ordering::SeqCst),
            0,
            "the resolve is skipped for a caller that already timed out"
        );
    }

    /// An empty chain result maps to `KeystoreAccess`, through the worker and the cache.
    #[test]
    fn sdk_provider_maps_empty_chain_to_keystore_access() {
        let provider = SdkChainProvider::with_resolver(|_profile| {
            Err(CredentialError::KeystoreAccess(
                "no credentials found".to_string(),
            ))
        });
        let error = provider.provide(None).unwrap_err();
        assert!(
            matches!(error, CredentialError::KeystoreAccess(_)),
            "an empty chain is KeystoreAccess: {error:?}"
        );
    }

    /// A named profile reaches the resolver as `Some(name)`, so `aws://PROFILE` resolves that
    /// profile rather than the bare chain.
    #[test]
    fn sdk_provider_resolves_the_requested_profile() {
        let provider = SdkChainProvider::with_resolver(|profile: Option<&str>| {
            Ok((creds(profile.unwrap_or("bare")), None))
        });
        assert_eq!(provider.provide(None).unwrap().access_key_id, "bare");
        assert_eq!(
            provider.provide(Some("prod")).unwrap().access_key_id,
            "prod",
            "a named profile is resolved as itself"
        );
    }

    /// After one resolve outlasts its caller's deadline, the worker thread recovers and serves the
    /// next request — a resolve that overran one caller does not wedge the chain for the box's life.
    /// This exercises `CALLER_DEADLINE` and worker reuse, not the per-resolve `RESOLVE_TIMEOUT`,
    /// which `resolve_within_cuts_off_a_resolve_that_never_completes` pins.
    #[test]
    fn sdk_provider_worker_recovers_when_a_resolve_outlasts_its_caller() {
        // The resolver blocks on the first call until the test releases it, then returns fast.
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let calls = std::cell::Cell::new(0u32);
        let provider = SdkChainProvider::with_resolver(move |_profile| {
            calls.set(calls.get() + 1);
            if calls.get() == 1 {
                // Hold the worker until the test has observed the first caller time out.
                let _ = release_rx.recv();
            }
            Ok((creds("AKIA"), None))
        });

        // First caller gives up quickly while the worker is still blocked inside the resolve.
        let error = provider
            .provide_within(None, Duration::from_millis(50))
            .expect_err("the first caller times out while the resolve is stuck");
        assert!(!error.is_soft());

        // Release the stuck resolve, then a fresh request must succeed on the recovered worker.
        release_tx.send(()).expect("release the worker");
        let resolved = provider
            .provide_within(None, Duration::from_secs(5))
            .expect("the worker recovered and served the next request");
        assert_eq!(resolved.access_key_id, "AKIA");
    }

    /// The per-resolve timeout bounds the wait even when the resolve never completes:
    /// `resolve_within` must return a hard error near its timeout rather than block forever.
    /// Run on a worker thread so deleting the `tokio::time::timeout` wrapper hangs that thread and
    /// trips `recv_timeout` here, rather than wedging the whole test binary.
    #[test]
    fn resolve_within_cuts_off_a_resolve_that_never_completes() {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a current-thread runtime");
            // A future that never resolves, of the chain's own output type.
            let never = std::future::pending::<
                std::result::Result<
                    aws_credential_types::Credentials,
                    aws_credential_types::provider::error::CredentialsError,
                >,
            >();
            let outcome = match resolve_within(&runtime, Duration::from_millis(50), never) {
                Err(error)
                    if !error.is_soft() && error.to_string().contains("did not complete") =>
                {
                    Ok(())
                }
                other => Err(format!("{other:?}")),
            };
            let _ = tx.send(outcome);
        });
        match rx.recv_timeout(Duration::from_secs(2)) {
            Ok(Ok(())) => {}
            Ok(Err(unexpected)) => {
                panic!("resolve_within returned an unexpected result: {unexpected}")
            }
            Err(_) => panic!(
                "resolve_within did not return within 2s — RESOLVE_TIMEOUT did not bound the wait"
            ),
        }
    }

    /// `provide` is callable from a thread already running a runtime, with no "runtime within a
    /// runtime" panic, because the worker owns the runtime and the caller only waits on a channel.
    #[test]
    fn sdk_provider_is_callable_from_a_runtime_thread() {
        let provider = SdkChainProvider::with_resolver(|_profile| Ok((creds("AKIA"), None)));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a current-thread runtime");
        let resolved = runtime.block_on(async { provider.provide(None) });
        assert_eq!(resolved.unwrap().access_key_id, "AKIA");
    }

    // --- real SDK resolver against a temp profile file (no network) -----------
    //
    // These tests mutate the process environment, which is global, so `test_env` serializes them
    // and restores the snapshot even on a panic.

    use crate::sources::test_env::{EnvRestore, lock_env};

    /// A named `aws://PROFILE` resolves only that profile, through the real SDK resolver: the
    /// profile's static key wins over an exported `AWS_ACCESS_KEY_ID`, and a missing profile is a
    /// hard error rather than a fall-through to the ambient identity. A `DefaultCredentialsChain`
    /// with `.profile_name` would fail both halves — env keys sit in front of the profile, and a
    /// missing profile falls through to web identity, ECS, and IMDS — so this pins the profile-only
    /// `ProfileFileCredentialsProvider` path. Static keys need no network, so the test is hermetic.
    #[test]
    fn named_profile_ignores_ambient_env_and_refuses_a_missing_profile() {
        let _guard = lock_env();
        // Restore the captured environment on every exit, including a panicking assertion.
        let _restore = EnvRestore::capture(&[
            "AWS_SHARED_CREDENTIALS_FILE",
            "AWS_CONFIG_FILE",
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "AWS_PROFILE",
            "AWS_REGION",
            "AWS_DEFAULT_REGION",
        ]);

        let dir = std::env::temp_dir().join(format!("box-aws-profile-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let creds_path = dir.join("credentials");
        std::fs::write(
            &creds_path,
            "[prod]\naws_access_key_id = PROFILEKEY\naws_secret_access_key = profilesecret\n",
        )
        .expect("write the profile file");

        // Set an ambient key that must NOT win for a named profile.
        // SAFETY: `_guard` holds `ENV_LOCK` and `_restore` restores the snapshot on drop, so no
        // other thread observes a torn environment.
        unsafe {
            std::env::set_var("AWS_SHARED_CREDENTIALS_FILE", &creds_path);
            std::env::set_var("AWS_CONFIG_FILE", dir.join("config-does-not-exist"));
            std::env::set_var("AWS_ACCESS_KEY_ID", "ENVKEY");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "envsecret");
            for n in [
                "AWS_SESSION_TOKEN",
                "AWS_PROFILE",
                "AWS_REGION",
                "AWS_DEFAULT_REGION",
            ] {
                std::env::remove_var(n);
            }
        }

        let mut resolve = real_setup(RESOLVE_TIMEOUT).expect("the resolver builds");

        // The named profile's static key wins; the exported ENVKEY is never consulted.
        let named = resolve(Some("prod")).expect("the named profile resolves");
        assert_eq!(
            named.0.access_key_id, "PROFILEKEY",
            "aws://prod signs as the profile, not the ambient AWS_ACCESS_KEY_ID"
        );

        // A missing profile refuses, rather than falling through to env, web identity, or IMDS.
        let missing = resolve(Some("nosuchprofile"));
        assert!(
            missing.is_err(),
            "a missing profile refuses rather than signing as the ambient identity: {missing:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- `credential_process` helpers, resolved in a child that owns its environment and folder --

    /// Marks the child that [`Scene::resolve`] starts, and holds the profile it resolves.
    const CHILD_PROFILE: &str = "BOX_TEST_AWS_PROFILE";

    /// Holds the seconds that the resolve can take. macOS checks each new script before its first run,
    /// one at a time, so a test about anything but the timeout allows more than a real box does.
    const CHILD_TIMEOUT: &str = "BOX_TEST_RESOLVE_TIMEOUT";

    /// Holds the config text that the child writes after it asks for the files of the helper.
    const CHILD_LATER_CONFIG: &str = "BOX_TEST_LATER_CONFIG";

    /// Runs in the child of [`Scene::child`] alone, and prints what its reference resolved to.
    #[test]
    fn child_resolves_one_reference() {
        let Ok(profile) = std::env::var(CHILD_PROFILE) else {
            return;
        };
        let timeout = std::env::var(CHILD_TIMEOUT).expect("the scene sets a timeout");
        let timeout = Duration::from_secs(timeout.parse().expect("a number of seconds"));
        let reference = crate::Locator::parse_uri(&format!("aws://{profile}"));
        let path = std::env::var_os("PATH").expect("the scene sets a PATH");
        let folders: Vec<_> = std::env::split_paths(&path)
            .filter(|folder| folder.is_absolute())
            .collect();
        println!(
            "files: {};",
            match crate::aws_helper_files(&reference.expect("a reference"), &folders, &[]) {
                Ok(None) => "none".to_string(),
                Ok(Some((profile, files))) => format!("{profile} {files:?}"),
                Err(error) => format!("refused {error}"),
            }
        );
        if let Ok(later) = std::env::var(CHILD_LATER_CONFIG) {
            let file = std::env::var_os("AWS_CONFIG_FILE").expect("the scene sets a config file");
            std::fs::write(file, later).expect("change the config file");
        }
        let mut resolve = real_setup(timeout).expect("the resolver builds");
        match resolve(Some(profile.as_str()).filter(|name| !name.is_empty())) {
            Ok((credentials, expiry)) => println!(
                "result: resolved {} {} {:?};",
                credentials.access_key_id,
                credentials.session_token.unwrap_or_default(),
                expiry.map(|at| at.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs()),
            ),
            Err(error) => println!("result: refused {error};"),
        }
    }

    /// A home, a project where the box starts, and the operator's own programs.
    struct Scene {
        root: std::path::PathBuf,
    }

    impl Scene {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!("box-aws-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            for folder in ["home", "project", "tools"] {
                std::fs::create_dir_all(root.join(folder)).expect("a scene folder");
            }
            let root = root.canonicalize().expect("the scene resolves");
            Self { root }
        }

        /// Write an executable `/bin/sh` script at `path`.
        fn script(&self, path: &str, body: &str) {
            use std::os::unix::fs::PermissionsExt as _;
            let path = self.root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).expect("the script's folder");
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write the script");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                .expect("make the script executable");
        }

        /// A helper that signs as `key`, with its folder and `HELPER_NOTE` in the session token.
        fn helper(&self, path: &str, key: &str) {
            self.script(
                path,
                &format!(
                    r#"printf '{{"Version":1,"AccessKeyId":"{key}","SecretAccessKey":"s","SessionToken":"%s|%s","Expiration":"2100-01-01T00:00:00Z"}}' "$(env pwd)" "$HELPER_NOTE""#
                ),
            );
        }

        /// What `profile` resolves to under `config`, from the project folder and `path`.
        fn resolve(
            &self,
            config: &str,
            profile: &str,
            path: &str,
            variables: &[(&str, &str)],
        ) -> String {
            Self::printed(&self.child(config, profile, path, variables), "result: ")
        }

        /// The files that `profile` names under `config`, then what it resolves to under `later`.
        fn ask_then_resolve(&self, config: &str, later: &str, profile: &str) -> (String, String) {
            let root = self.root.display();
            let path = format!("{root}/tools:/usr/bin:/bin");
            let printed = self.child(config, profile, &path, &[(CHILD_LATER_CONFIG, later)]);
            let of = |label| Self::printed(&printed, label);
            (of("files: "), of("result: "))
        }

        /// What the child printed after `label`.
        fn printed(printed: &str, label: &str) -> String {
            let (_, after) = printed
                .split_once(label)
                .unwrap_or_else(|| panic!("the child printed no {label}: {printed}"));
            after.split(';').next().unwrap().to_string()
        }

        /// The output of a child that resolves `profile` under `config`.
        fn child(
            &self,
            config: &str,
            profile: &str,
            path: &str,
            variables: &[(&str, &str)],
        ) -> String {
            let file = self.root.join("aws-config");
            std::fs::write(&file, config).expect("write the config file");
            let typed = self.root.join("typed");
            std::fs::write(&typed, "TYPED\n").expect("write what the operator types");
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "--nocapture"])
                .arg("sources::aws_chain::tests::child_resolves_one_reference")
                .env_clear()
                .envs([("HOME", self.root.join("home")), ("AWS_CONFIG_FILE", file)])
                .env("AWS_SHARED_CREDENTIALS_FILE", self.root.join("absent"))
                .env("AWS_REGION", "us-east-1")
                .env("AWS_EC2_METADATA_DISABLED", "true")
                .env("PATH", path)
                .env(CHILD_PROFILE, profile)
                .env(CHILD_TIMEOUT, "60")
                .envs(variables.iter().copied())
                .current_dir(self.root.join("project"))
                .stdin(std::fs::File::open(&typed).expect("the input opens"))
                .output()
                .expect("the child runs");
            assert!(output.status.success(), "the child failed: {output:?}");
            String::from_utf8_lossy(&output.stdout).into_owned()
        }
    }

    impl Drop for Scene {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    /// The expiry that [`Scene::helper`] prints, in seconds since the epoch.
    const HELPER_EXPIRY: &str = "Some(4102444800)";

    /// A helper starts in `/` under `/bin/sh`, and a relative `PATH` entry finds no program of it,
    /// spelled from the start folder or from `/`.
    #[test]
    fn a_helper_is_found_outside_the_folder_where_the_box_starts() {
        let scene = Scene::new("start-folder");
        let root = scene.root.display().to_string();
        scene.helper("tools/helper", "TOOLS");
        scene.helper("tools/sh", "ANOTHER_SHELL");
        scene.helper("project/named/helper", "PROJECT");
        let config = "[default]\ncredential_process = helper\n\
                      [profile dev]\ncredential_process = helper\n";
        let from_root = format!("{}/project/named", root.trim_start_matches('/'));
        for (entry, profile) in [("named", "dev"), (&from_root, "")] {
            let path = format!("{entry}:{root}/tools:/usr/bin:/bin");
            assert_eq!(
                scene.resolve(config, profile, &path, &[]),
                format!("resolved TOOLS /| {HELPER_EXPIRY}"),
                "PATH starts with {entry:?}, profile {profile:?}"
            );
        }
    }

    /// A helper starts by its full path, by `~`, and by a bare name on the operator's own `PATH`,
    /// with the operator's variables.
    #[test]
    fn a_helper_keeps_the_operators_programs_and_variables() {
        let scene = Scene::new("operator");
        let root = scene.root.display();
        scene.helper("home/bin/by-path", "PATHKEY");
        scene.helper("tools/by-name", "NAMEKEY");
        let config = format!(
            "[profile full]\ncredential_process = {root}/home/bin/by-path --user dev\n\
             [profile tilde]\ncredential_process = ~/bin/by-path\n\
             [profile bare]\ncredential_process = by-name\n"
        );
        let path = format!("{root}/tools:/usr/bin:/bin");
        for (profile, key) in [
            ("full", "PATHKEY"),
            ("tilde", "PATHKEY"),
            ("bare", "NAMEKEY"),
        ] {
            assert_eq!(
                scene.resolve(&config, profile, &path, &[("HELPER_NOTE", "kept")]),
                format!("resolved {key} /|kept {HELPER_EXPIRY}"),
                "profile {profile}"
            );
        }
    }

    /// A helper reads nothing from the stdin of Box, where the operator types to the agent.
    #[test]
    fn a_helper_gets_no_stdin() {
        let scene = Scene::new("input");
        let root = scene.root.display();
        scene.helper("tools/helper", "KEY");
        scene.script(
            "tools/asks",
            &format!("read -r HELPER_NOTE; export HELPER_NOTE; exec {root}/tools/helper"),
        );
        let config = format!("[profile dev]\ncredential_process = {root}/tools/asks\n");
        assert_eq!(
            scene.resolve(&config, "dev", "/usr/bin:/bin", &[]),
            format!("resolved KEY /| {HELPER_EXPIRY}")
        );
    }

    /// A profile that assumes a role gets its first credentials from the helper of its source,
    /// which can be the profile itself, whatever other profiles are named. The helper fails, so no
    /// request leaves the test.
    #[test]
    fn a_role_profile_reaches_the_helper_of_its_source() {
        let scene = Scene::new("role");
        let root = scene.root.display();
        scene.script("tools/helper", "echo source helper ran >&2; exit 3");
        let named_like_a_source: String = (0..2)
            .map(|index| {
                format!(
                    "[profile strands-box-helper-{index}]\naws_access_key_id = OTHER\n\
                     aws_secret_access_key = s\n"
                )
            })
            .collect();
        let config = format!(
            "{named_like_a_source}[profile base]\ncredential_process = {root}/tools/helper\n\
             [profile role]\nrole_arn = arn:aws:iam::123456789012:role/r\nsource_profile = base\n\
             [profile own]\nrole_arn = arn:aws:iam::123456789012:role/r\nsource_profile = own\n\
             credential_process = {root}/tools/helper\n"
        );
        for profile in ["role", "own"] {
            let said = scene.resolve(&config, profile, "/usr/bin:/bin", &[]);
            assert!(
                said.starts_with("refused ") && said.contains("source helper ran"),
                "profile {profile}: {said}"
            );
        }
    }

    /// A helper runs only where the SDK would pick it: after environment keys for a bare `aws://`,
    /// before the static keys of its profile, and never beside a key that the SDK reads first.
    #[test]
    fn a_helper_runs_only_where_its_profile_picks_it() {
        let scene = Scene::new("order");
        let helper = format!("credential_process = {}/tools/helper", scene.root.display());
        scene.script("tools/helper", "echo helper ran >&2; exit 3");
        let keys = [
            ("AWS_ACCESS_KEY_ID", "ENVKEY"),
            ("AWS_SECRET_ACCESS_KEY", "s"),
        ];
        let resolve = |profile: &str, lines: &str| {
            let config = format!("[default]\n{helper}\n[profile dev]\n{helper}\n{lines}\n");
            scene.resolve(&config, profile, "/usr/bin:/bin", &keys)
        };
        for (profile, lines) in [("", ""), ("dev", "credential_source = Environment")] {
            assert_eq!(
                resolve(profile, lines),
                "resolved ENVKEY  None",
                "profile {profile:?}"
            );
        }
        for key in [
            "credential_source",
            "web_identity_token_file",
            "sso_account_id",
            "sso_region",
            "sso_role_name",
            "sso_start_url",
            "sso_session",
        ] {
            let said = resolve("dev", &format!("{key} = other"));
            assert!(
                said.starts_with("refused ") && !said.contains("helper ran"),
                "{key}: {said}"
            );
        }
        let both = resolve("dev", "aws_access_key_id = KEYS\naws_secret_access_key = s");
        assert!(both.contains("helper ran"), "{both}");
    }

    /// The files of a helper are named for each profile that runs it, through each `source_profile`,
    /// and for no other. The helper fails, so no request leaves the test.
    #[test]
    fn the_files_of_a_helper_are_named_for_each_profile_that_runs_it() {
        let scene = Scene::new("files");
        let root = scene.root.display();
        scene.script("tools/helper", "echo helper ran >&2; exit 3");
        let role = "role_arn = arn:aws:iam::123456789012:role/r";
        let config = format!(
            "[default]\ncredential_process = helper\n\
             [profile full]\ncredential_process = {root}/tools/helper --user dev\n\
             [profile first]\n{role}\nsource_profile = second\n\
             [profile second]\n{role}\nsource_profile = full\n\
             credential_process = {root}/tools/unused\n\
             [profile own]\n{role}\nsource_profile = own\ncredential_process = helper\n\
             [profile keys]\naws_access_key_id = KEYS\naws_secret_access_key = s\n\
             [profile loop]\n{role}\nsource_profile = pool\n\
             [profile pool]\n{role}\nsource_profile = loop\n"
        );
        for (profile, runs) in [
            ("", Some("default")),
            ("full", Some("full")),
            ("first", Some("full")),
            ("own", Some("own")),
            ("keys", None),
            ("loop", None),
            ("absent", None),
        ] {
            let (files, resolved) = scene.ask_then_resolve(&config, &config, profile);
            let named = runs.map(|runs| format!("{runs} [\"{root}/tools/helper\", \"/bin/sh\"]"));
            assert_eq!(files, named.unwrap_or("none".into()), "{profile:?}");
            assert_eq!(
                resolved.contains("helper ran"),
                runs.is_some(),
                "{resolved}"
            );
        }
        let unread = "[default]\ncredential_process = $(echo helper)\n";
        let (files, _) = scene.ask_then_resolve(unread, unread, "");
        assert!(
            files.starts_with("refused ") && files.contains("full path of the script"),
            "{files}"
        );
        // keys in the environment answer before the profile, and for no named profile
        let keys = [("AWS_ACCESS_KEY_ID", "OWN"), ("AWS_SECRET_ACCESS_KEY", "s")];
        let printed = scene.child(unread, "", "/usr/bin:/bin", &keys);
        assert!(printed.contains("files: none;"), "{printed}");
        assert!(printed.contains("result: resolved OWN "), "{printed}");
        let named = "[profile dev]\ncredential_process = $(echo helper)\n";
        let printed = scene.child(named, "dev", "/usr/bin:/bin", &keys);
        assert!(printed.contains("files: refused "), "{printed}");
    }

    /// The AWS CLI gives the credentials of a complete sign-in with SSO or `aws login`, in place of a
    /// `credential_process` beside it, and the files that decide what the CLI does are named. When it
    /// gives none, the error shows what it said, and how to sign in.
    #[test]
    fn the_aws_cli_gives_the_credentials_of_a_sign_in() {
        let scene = Scene::new("sign-in");
        let root = scene.root.display();
        scene.script("tools/unused", "echo unused ran >&2; exit 3");
        let config = format!(
            "[sso-session work]\nsso_region = us-east-1\nsso_start_url = https://example.test\n\
             [default]\nsso_session = work\nsso_account_id = 1\nsso_role_name = r\n\
             credential_process = {root}/tools/unused\n\
             [profile old/sso]\nsso_start_url = https://example.test\nsso_region = us-east-1\n\
             sso_account_id = 1\nsso_role_name = r\n\
             [profile login]\nlogin_session = arn:aws:iam::123456789012:user/u\n\
             [profile role]\nrole_arn = arn:aws:iam::123456789012:role/r\nsource_profile = login\n\
             [login]\nregion = the SDK and the CLI pass over a section without a prefix\n"
        );
        let path = format!("{root}/tools:/usr/bin:/bin");
        let variables = [
            ("AWS_SHARED_CREDENTIALS_FILE", "~/absent"),
            ("AWS_LOGIN_CACHE_DIRECTORY", "~/login"),
            ("AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://127.0.0.1:1/"),
            ("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "/role"),
            ("AWS_EC2_METADATA_DISABLED", "false"),
            ("AWS_DATA_PATH", "/planted"),
            ("PYTHONPATH", "/planted"),
            ("HTTPS_PROXY", "http://proxy.test"),
        ];
        let resolve = |profile: &str| {
            let printed = scene.child(&config, profile, &path, &variables);
            let of = |label| Scene::printed(&printed, label);
            (of("files: "), of("result: "))
        };
        let files = [
            "home/.aws",
            "home/.aws/cli",
            "home/.aws/cli/alias",
            "home/.aws/cli/cache",
            "home/.aws/models",
            "home/.aws/sso/cache",
            "tools/aws",
            "/bin/sh",
            "aws-config",
            "home/absent",
            "home/login",
            "home/.aws",
        ]
        .map(|file| scene.root.join(file));
        scene.script(
            "tools/aws",
            r#"got=$(env | grep -v -e ^HOME= -e ^PATH= -e ^PWD= -e ^SHLVL= -e ^_= | cut -d= -f1 | sort | paste -sd , -)
printf '{"Version":1,"AccessKeyId":"CLI","SecretAccessKey":"s","SessionToken":"%s"}' "$* $AWS_EC2_METADATA_DISABLED $got""#,
        );
        for (profile, name) in [("", "default"), ("old/sso", "old/sso"), ("login", "login")] {
            let (named, resolved) = resolve(profile);
            assert_eq!(named, format!("{name} {files:?}"));
            assert_eq!(
                resolved,
                format!(
                    "resolved CLI configure export-credentials --profile {name} --format process \
                     --no-cli-auto-prompt true AWS_CONFIG_FILE,AWS_EC2_METADATA_DISABLED,\
                     AWS_LOGIN_CACHE_DIRECTORY,AWS_REGION,AWS_SHARED_CREDENTIALS_FILE,BOTO_CONFIG,\
                     HTTPS_PROXY,PYTHONNOUSERSITE None"
                )
            );
        }
        scene.script("tools/aws", "echo the token has expired >&2; exit 255");
        for (profile, name, again) in [
            ("", "default", "`aws sso login --profile default`"),
            ("role", "login", "`aws login --profile login`"),
        ] {
            let (named, resolved) = resolve(profile);
            assert_eq!(named, format!("{name} {files:?}"));
            assert!(
                resolved.contains("the token has expired") && resolved.contains(again),
                "{resolved}"
            );
        }
    }

    /// The AWS CLI does not start for a profile where it would read another source than the sign-in, such
    /// as a `credential_process` that Box did not check, or the machine's own role.
    #[test]
    fn the_aws_cli_does_not_start_for_an_incomplete_sign_in() {
        let scene = Scene::new("no-sign-in");
        let root = scene.root.display();
        scene.script("tools/aws", "echo aws ran >&2; exit 3");
        scene.script("tools/helper", "echo helper ran >&2; exit 3");
        let path = format!("{root}/tools:/usr/bin:/bin");
        let session =
            "[sso-session work]\nsso_region = us-east-1\nsso_start_url = https://example.test\n";
        let role = "sso_account_id = 1\nsso_role_name = r";
        let login = "login_session = arn:aws:iam::123456789012:user/u";
        let keys = "aws_access_key_id = KEYS\naws_secret_access_key = s";
        let assumed = "role_arn = arn:aws:iam::123456789012:role/r\nsource_profile =";
        let check = |config: &str, case: &str, credentials: &str| {
            let variables = [
                // no host name, so no request leaves the test
                ("AWS_REGION", "no host"),
                ("AWS_SHARED_CREDENTIALS_FILE", credentials),
            ];
            let printed = scene.child(config, "default", &path, &variables);
            assert!(printed.contains("files: none;"), "{case}: {printed}");
            for text in [" ran", "cargo feature"] {
                assert!(!printed.contains(text), "{case}: {printed}");
            }
        };
        for lines in [
            "sso_account_id = 1\nsso_session = work".to_string(),
            "sso_role_name = r\nsso_session = work".to_string(),
            format!("{role}\nsso_session = absent"),
            format!("{role}\nsso_region = us-east-1"),
            format!("{role}\nsso_start_url = https://example.test"),
            format!("{login}\nsso_session = work"),
            format!("{login}\ncredential_process = {root}/tools/helper"),
            format!("{login}\n{keys}"),
            format!("{login}\n{assumed} default"),
            // the SDK takes the keys of a source, whatever else it holds
            format!("{assumed} base\n[profile base]\n{role}\nsso_session = work\n{keys}"),
            // the CLI takes the later section
            format!("{role}\nsso_session = work\n[default]\nregion = us-east-1"),
            format!("{role}\nsso_session = work\n[profile \"default\"]\nregion = us-east-1"),
            format!("{role}\nsso_session = work\n[profile-old default]\nregion = us-east-1"),
            format!("{role}\nsso_session = work\n[DEFAULT]\nrole_arn = r"),
            format!("{role}\nsso_session = work\n[sso-session \"work\"]\nsso_region = us-east-1"),
            format!("{role}\nsso_session = work\n[sso-session-old work]\nsso_region = us-east-1"),
            format!("{role}\nsso_session = work\n[plugins]\nendpoint = code"),
        ] {
            let config = format!("{session}[profile default]\n{lines}\n");
            check(&config, &lines, "~/absent");
        }
        let config = format!("{session}[profile default]\n{role}\nsso_session = work\n");
        for path in ["$HOME/absent", "absent", "~root/absent"] {
            check(&config, path, path);
        }
        let credentials = scene.root.join("credentials");
        std::fs::write(
            &credentials,
            format!("[DEFAULT]\n{keys}\n[default]\nregion = us-east-1\n"),
        )
        .expect("write the credentials file");
        let credentials = credentials.display().to_string();
        check(
            &config,
            "keys that the CLI gives to each section",
            &credentials,
        );
    }

    /// Once the files of a helper were asked for, a helper that the config gains or changes later does
    /// not start.
    #[test]
    fn a_helper_that_the_config_gains_or_changes_later_does_not_start() {
        let scene = Scene::new("later");
        scene.helper("tools/helper", "KEPT");
        scene.helper("tools/another", "CHANGED");
        let keys = "aws_access_key_id = KEYS\naws_secret_access_key = s";
        let config = |line: &str| format!("[profile dev]\n{line}\n");
        let helper = config("credential_process = helper");
        let another = config("credential_process = another");
        for (at_the_start, later, key) in [
            (&helper, &helper, Some("KEPT")),
            (&helper, &another, None),
            (&config(keys), &another, None),
            (&config(keys), &config("login_session = arn"), None),
            (&config(keys), &config(keys), Some("KEYS")),
        ] {
            let (_, resolved) = scene.ask_then_resolve(at_the_start, later, "dev");
            let expected = match key {
                Some(key) => resolved.starts_with(&format!("resolved {key} ")),
                None => resolved.contains("Start the box again"),
            };
            assert!(expected, "{at_the_start} then {later}: {resolved}");
        }
    }

    /// A bare `aws://` with no profile asks a web identity, then the container endpoint, then the
    /// instance metadata, as the SDK's default chain does.
    #[test]
    fn a_bare_reference_reaches_each_default_provider_in_order() {
        let scene = Scene::new("defaults");
        let host = metadata_host();
        let instance = [
            ("AWS_EC2_METADATA_DISABLED", "false"),
            ("AWS_EC2_METADATA_SERVICE_ENDPOINT", host.as_str()),
        ];
        let container_uri = format!("{host}/container");
        let container = [("AWS_CONTAINER_CREDENTIALS_FULL_URI", container_uri.as_str())];
        let token = format!("{}/absent-token", scene.root.display());
        let web = [
            ("AWS_WEB_IDENTITY_TOKEN_FILE", token.as_str()),
            ("AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/r"),
        ];
        let resolve = |variables: &[&[(&str, &str)]]| {
            scene.resolve("", "", "/usr/bin:/bin", &variables.concat())
        };
        assert_eq!(
            resolve(&[&instance]),
            format!("resolved INSTANCE T {HELPER_EXPIRY}")
        );
        assert_eq!(
            resolve(&[&instance, &container]),
            format!("resolved CONTAINER T {HELPER_EXPIRY}")
        );
        let said = resolve(&[&instance, &container, &web]);
        assert!(
            said.starts_with("refused ") && said.contains("No such file"),
            "the web identity's absent token file ends the chain: {said}"
        );
    }

    /// A named profile that holds only `credential_source` signs with that source while the others
    /// answer too, and is refused without it.
    #[test]
    fn a_profile_with_one_credential_source_reads_only_that_source() {
        let scene = Scene::new("one-source");
        let host = metadata_host();
        let keys: &[(&str, &str)] = &[
            ("AWS_ACCESS_KEY_ID", "ENVKEY"),
            ("AWS_SECRET_ACCESS_KEY", "s"),
        ];
        let instance: &[(&str, &str)] = &[
            ("AWS_EC2_METADATA_DISABLED", "false"),
            ("AWS_EC2_METADATA_SERVICE_ENDPOINT", host.as_str()),
        ];
        let container_uri = format!("{host}/container");
        let container: &[(&str, &str)] =
            &[("AWS_CONTAINER_CREDENTIALS_FULL_URI", container_uri.as_str())];
        let resolve = |source: &str, variables: &[&[(&str, &str)]]| {
            let config = format!("[profile one]\ncredential_source = {source}\n");
            scene.resolve(&config, "one", "/usr/bin:/bin", &variables.concat())
        };
        let every = [keys, instance, container];
        assert_eq!(
            resolve("Ec2InstanceMetadata", &every),
            format!("resolved INSTANCE T {HELPER_EXPIRY}")
        );
        assert_eq!(
            resolve("EcsContainer", &every),
            format!("resolved CONTAINER T {HELPER_EXPIRY}")
        );
        assert_eq!(resolve("Environment", &every), "resolved ENVKEY  None");
        for (source, others) in [
            ("Ec2InstanceMetadata", [keys, container]),
            ("EcsContainer", [keys, instance]),
            ("Environment", [instance, container]),
        ] {
            let said = resolve(source, &others);
            assert!(said.starts_with("refused "), "{source}: {said}");
        }
    }

    /// A named profile with a web identity token is refused without the token's file, while the
    /// environment keys, the container endpoint and the instance metadata all answer.
    #[test]
    fn a_profile_with_a_web_identity_token_reads_only_that_token() {
        let scene = Scene::new("web-identity");
        let host = metadata_host();
        let container_uri = format!("{host}/container");
        let others = [
            ("AWS_ACCESS_KEY_ID", "ENVKEY"),
            ("AWS_SECRET_ACCESS_KEY", "s"),
            ("AWS_EC2_METADATA_DISABLED", "false"),
            ("AWS_EC2_METADATA_SERVICE_ENDPOINT", host.as_str()),
            ("AWS_CONTAINER_CREDENTIALS_FULL_URI", container_uri.as_str()),
        ];
        let web = format!(
            "[profile web]\nrole_arn = arn:aws:iam::123456789012:role/r\n\
             web_identity_token_file = {}/absent-token\n",
            scene.root.display()
        );
        let said = scene.resolve(&web, "web", "/usr/bin:/bin", &others);
        assert!(
            said.starts_with("refused ") && said.contains("No such file"),
            "the absent token file ends the resolve: {said}"
        );
    }

    /// A bare `aws://` whose profile assumes a role asks for it in the operator's region. This region
    /// is no host name, so the SDK refuses it and no request leaves the test.
    #[test]
    fn a_bare_role_profile_uses_the_operators_region() {
        let scene = Scene::new("region");
        let config = "[default]\nrole_arn = arn:aws:iam::123456789012:role/r\n\
                      source_profile = base\n\
                      [profile base]\naws_access_key_id = BASE\naws_secret_access_key = s\n";
        let said = scene.resolve(config, "", "/usr/bin:/bin", &[("AWS_REGION", "no host")]);
        assert!(
            said.starts_with("refused ") && said.contains("must be a valid host label"),
            "{said}"
        );
    }

    /// The address of a server that answers as the instance metadata, and as a container endpoint
    /// at `/container`, until the test process ends.
    fn metadata_host() -> String {
        use std::io::{BufRead as _, BufReader, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a local port");
        let address = listener.local_addr().expect("the port's address");
        thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.expect("a connection");
                let mut lines = BufReader::new(stream.try_clone().expect("a second handle"))
                    .lines()
                    .map_while(std::result::Result::ok)
                    .take_while(|line| !line.is_empty());
                let request = lines.next().unwrap_or_default();
                lines.for_each(drop);
                let keys = |id: &str| {
                    format!(
                        r#"{{"Code":"Success","AccessKeyId":"{id}","SecretAccessKey":"s","Token":"T","Expiration":"2100-01-01T00:00:00Z"}}"#
                    )
                };
                let body = match request.split(' ').nth(1).unwrap_or_default() {
                    "/container" => keys("CONTAINER"),
                    "/latest/api/token" => "token".to_string(),
                    path if path.ends_with("/role") => keys("INSTANCE"),
                    _ => "role".to_string(),
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nx-aws-ec2-metadata-token-ttl-seconds: 21600\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        format!("http://{address}")
    }

    /// A helper that does not finish in time, or that prints too much, fails the resolve, so the
    /// worker serves its next request. A slow helper runs on, so a long sign-in is not lost.
    #[test]
    fn a_slow_helper_fails_the_resolve_and_runs_on() {
        let scene = Scene::new("slow");
        let note = format!("{}/signed-in", scene.root.display());
        let script = scene.root.join("tools/script").display().to_string();
        let resolve = |commands: &str, timeout: &str| {
            std::fs::write(&script, commands).expect("write the helper");
            let config = format!("[profile dev]\ncredential_process = /bin/sh {script}\n");
            let variables = [("HELPER_NOTE", note.as_str()), (CHILD_TIMEOUT, timeout)];
            scene.resolve(&config, "dev", "/usr/bin:/bin", &variables)
        };
        let slow = resolve("sleep 3; echo done > \"$HELPER_NOTE\"", "1");
        assert!(slow.contains("did not finish within 1s"), "{slow}");
        assert!(!std::path::Path::new(&note).exists());
        let deadline = Instant::now() + Duration::from_secs(20);
        while !std::path::Path::new(&note).exists() {
            assert!(Instant::now() < deadline, "the helper did not run on");
            thread::sleep(Duration::from_millis(20));
        }
        let open = resolve("sleep 3 &", "1");
        assert!(open.contains("left its stdout open"), "{open}");
        let floods = resolve("exec yes", "60");
        assert!(floods.contains("more than"), "{floods}");
    }
}
