//! A credsd access token that the vault reads again near its expiry, off the request path while the
//! held token is still valid.
//!
//! | Held token | A request |
//! | --- | --- |
//! | Valid, before its refresh deadline | Attaches it. |
//! | Valid, past its refresh deadline | Attaches it, and starts one background read when no read is running or waiting to retry. |
//! | Expired, or none | Waits for the running read, or starts one; refused while a failed read waits to retry. |

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use crate::sources::{
    CREDSD_SCHEME, CredsdClient, GetFailure, LONGEST_READ, credsd_access_token_class,
};
use crate::{CredentialError, RequestId, Secret};

/// The wait after a first failed read before the next one; each further failure doubles it.
const REFRESH_RETRY: Duration = Duration::from_secs(1);

/// The longest wait between two failed reads.
const REFRESH_RETRY_MAX: Duration = Duration::from_secs(10);

/// The latest a refresh deadline falls before expiry.
const REFRESH_MARGIN_MAX: Duration = Duration::from_secs(60);

/// How long past its expiry a replaced or expired token is still redacted from responses, for an
/// issuer whose clock runs behind the daemon's.
pub(crate) const RETIRED_GRACE: Duration = Duration::from_secs(30);

/// How many replaced tokens are kept for redaction before Box warns that it holds more; none is
/// dropped before its grace ends.
const RETIRED_EXPECTED: usize = 4;

/// The token lifetime in seconds below which more than [`RETIRED_EXPECTED`] tokens are kept: a
/// token is replaced after four fifths of its lifetime and kept for the last fifth plus
/// [`RETIRED_GRACE`], which spans more than four replacements only under this lifetime.
const CROWDED_LIFETIME_SECS: u64 = 10;

/// The correlation id a refresh read uses for its audit record.
const REFRESH_CORRELATION: &str = "credential-store-refresh";

/// One instant on both the monotonic and the wall clock.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Moment {
    monotonic: Instant,
    wall: SystemTime,
}

impl Moment {
    fn after(self, wait: Duration) -> Deadline {
        Deadline {
            monotonic: self.monotonic + wait,
            wall: self.wall + wait,
        }
    }
}

/// A deadline that passes when either clock reaches it: the monotonic clock ignores a wall-clock
/// step, and the wall clock keeps counting while the host sleeps.
#[derive(Clone, Copy, Debug)]
struct Deadline {
    monotonic: Instant,
    wall: SystemTime,
}

impl Deadline {
    fn passed(&self, now: Moment) -> bool {
        now.monotonic >= self.monotonic || now.wall >= self.wall
    }

    /// Whether both clocks have reached the deadline, for a deadline where passing late is safe.
    fn passed_on_both(&self, now: Moment) -> bool {
        now.monotonic >= self.monotonic && now.wall >= self.wall
    }

    fn earlier(self, other: Self) -> Self {
        Self {
            monotonic: self.monotonic.min(other.monotonic),
            wall: self.wall.min(other.wall),
        }
    }

    fn later(self, other: Self) -> Self {
        Self {
            monotonic: self.monotonic.max(other.monotonic),
            wall: self.wall.max(other.wall),
        }
    }
}

/// The time source a token reads its deadlines against.
#[derive(Clone, Debug)]
pub(crate) enum Clock {
    System,
    #[cfg(test)]
    Manual(Arc<Mutex<Moment>>),
}

impl Clock {
    /// The system clock, or the test clock installed on this thread.
    pub(crate) fn current() -> Self {
        #[cfg(test)]
        if let Some(clock) = tests::TEST_CLOCK.with(|clock| clock.borrow().clone()) {
            return Self::Manual(clock);
        }
        Self::System
    }

    pub(crate) fn now(&self) -> Moment {
        match self {
            Self::System => Moment {
                monotonic: Instant::now(),
                wall: SystemTime::now(),
            },
            #[cfg(test)]
            Self::Manual(moment) => *moment.lock().unwrap(),
        }
    }
}

/// Why a token read failed, carrying no daemon-supplied text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TokenFailure {
    /// The daemon read failed, with its class and its operator-facing reason.
    Get(GetFailure, String),
    NoExpiry,
    InvalidExpiry,
    Expired,
}

impl TokenFailure {
    fn get(class: GetFailure, error: &CredentialError) -> Self {
        Self::Get(class, error.detail().to_owned())
    }

    /// The operator-facing reason, which names the credential and nothing the daemon wrote.
    pub(crate) fn message(&self, credential: &str) -> String {
        match self {
            Self::Get(_, message) => message.clone(),
            Self::NoExpiry => {
                format!("credsd returned no expires_at for credential {credential:?}")
            }
            Self::InvalidExpiry => {
                format!("credsd credential {credential:?} has an invalid expires_at")
            }
            Self::Expired => {
                format!("credsd returned an expired token for credential {credential:?}")
            }
        }
    }
}

/// One token read: the secret and the deadlines it carries.
pub(crate) struct CachedToken {
    secret: Arc<Secret>,
    refresh: Deadline,
    expiry: Deadline,
    /// When a replaced copy of this token stops being redacted: its expiry plus [`RETIRED_GRACE`].
    forget: Deadline,
}

impl CachedToken {
    /// Fix the daemon's RFC 3339 `expires_at` on both clocks at `now`, the moment of the read.
    pub(crate) fn new(secret: Secret, expires_at: &str, now: Moment) -> Result<Self, TokenFailure> {
        let expiry: SystemTime = chrono::DateTime::parse_from_rfc3339(expires_at)
            .map_err(|_| TokenFailure::InvalidExpiry)?
            .into();
        let remaining = expiry
            .duration_since(now.wall)
            .ok()
            .filter(|remaining| !remaining.is_zero())
            .ok_or(TokenFailure::Expired)?;
        Ok(Self {
            secret: Arc::new(secret),
            refresh: now.after(remaining - refresh_margin(remaining)),
            expiry: now.after(remaining),
            forget: now.after(remaining + RETIRED_GRACE),
        })
    }
}

/// How long before expiry a token is read again: the last fifth of its lifetime, at most a minute.
fn refresh_margin(remaining: Duration) -> Duration {
    (remaining / 5).min(REFRESH_MARGIN_MAX)
}

/// Where a token is read from, and where each read is audited and reported.
pub(crate) struct TokenSource {
    pub(crate) credential: String,
    pub(crate) socket: PathBuf,
    pub(crate) tenant: String,
    pub(crate) emitter: Arc<dyn crate::Emitter>,
    pub(crate) clock: Clock,
    /// How long a request with no valid token waits for a running read before it is refused.
    pub(crate) read_wait: Duration,
}

/// How long a request waits for a running read: as long as one read can take, connect included, so
/// a slow daemon that still answers is never refused.
pub(crate) fn read_wait_limit() -> Duration {
    #[cfg(test)]
    if let Some(limit) = tests::TEST_READ_WAIT.get() {
        return limit;
    }
    LONGEST_READ
}

impl TokenSource {
    /// Read the current token from the daemon, auditing the attempt.
    fn read(&self) -> Result<CachedToken, TokenFailure> {
        let mut failure = None;
        let read = crate::audit_resolve(
            self.emitter.as_ref(),
            &self.tenant,
            CREDSD_SCHEME,
            &format!("{CREDSD_SCHEME}://{}", self.credential),
            &RequestId::new(REFRESH_CORRELATION),
            || {
                let client = CredsdClient::new(self.socket.clone());
                credsd_access_token_class(&client, &self.credential)
                    .map_err(|(class, error)| TokenFailure::get(class, &error))
                    .and_then(|token| {
                        let expiry = token.expires_at.ok_or(TokenFailure::NoExpiry)?;
                        CachedToken::new(token.token, &expiry, self.clock.now())
                    })
                    .map_err(|cause| {
                        let error = CredentialError::Credential(cause.message(&self.credential));
                        failure = Some(cause);
                        error
                    })
            },
        );
        read.map_err(|error| {
            failure.unwrap_or_else(|| TokenFailure::get(GetFailure::Other, &error))
        })
    }

    fn stopped(&self, what: &str) -> TokenFailure {
        TokenFailure::Get(
            GetFailure::Other,
            format!("{what} for credsd credential {:?}", self.credential),
        )
    }

    /// [`read`](Self::read), with a panic counted as a failed read so no read stays running.
    fn read_guarded(&self) -> Result<CachedToken, TokenFailure> {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.read()))
            .unwrap_or_else(|_| Err(self.stopped("the token read stopped unexpectedly")))
    }

    fn report(&self, message: &str) {
        #[cfg(test)]
        {
            let hook = tests::BEFORE_REPORT
                .lock()
                .unwrap()
                .take_if(|(tenant, _)| *tenant == self.tenant);
            if let Some((_, before)) = hook {
                before();
            }
        }
        crate::vault::warn_operator(&self.tenant, message);
    }
}

/// A credsd token that every route naming it shares, with at most one read running.
pub(crate) struct RotatingToken {
    source: TokenSource,
    state: Mutex<TokenState>,
    settled: Condvar,
    /// Counts each change to the held tokens, so a running scrubber knows when to look again.
    generation: AtomicU64,
}

struct TokenState {
    current: Option<CachedToken>,
    /// Tokens a read replaced or that expired, still redacted until each one's `forget` deadline.
    retired: Vec<CachedToken>,
    refreshing: bool,
    /// Completed reads, so a waiter knows when the read it waited on settles.
    attempts: u64,
    failure: Option<TokenFailure>,
    retry: Option<Deadline>,
    backoff: Duration,
    reauth_reported: bool,
    /// Whether the warning for more than [`RETIRED_EXPECTED`] kept tokens was already given.
    crowded_reported: bool,
    /// Whether a settled read is still writing its operator report, outside the lock.
    reporting: bool,
}

impl TokenState {
    fn may_read(&self, now: Moment) -> bool {
        !self.refreshing && self.retry.is_none_or(|retry| retry.passed(now))
    }

    fn valid(&self, now: Moment) -> Option<&CachedToken> {
        self.current
            .as_ref()
            .filter(|token| !token.expiry.passed(now))
    }

    /// Keep `token` for redaction until its `forget` deadline, and say whether the kept tokens
    /// now number more than [`RETIRED_EXPECTED`] for the first time.
    fn retire(&mut self, token: CachedToken, now: Moment) -> bool {
        let same = |kept: &CachedToken| kept.secret.as_str() == token.secret.as_str();
        if let Some(kept) = self.retired.iter_mut().find(|kept| same(kept)) {
            // The daemon issued this token again, so it is kept until the later of its two graces.
            kept.forget = kept.forget.later(token.forget);
        } else if !self.current.iter().any(same) {
            self.retired.push(token);
        }
        self.prune(now);
        self.retired.len() > RETIRED_EXPECTED
            && !std::mem::replace(&mut self.crowded_reported, true)
    }

    fn prune(&mut self, now: Moment) {
        // A token is forgotten only once both clocks pass its deadline: a wall-clock step forward
        // alone must not stop redacting a token its issuer still accepts.
        self.retired
            .retain(|token| !token.forget.passed_on_both(now));
    }
}

impl RotatingToken {
    pub(crate) fn new(source: TokenSource, first: CachedToken) -> Arc<Self> {
        Arc::new(Self {
            source,
            state: Mutex::new(TokenState {
                current: Some(first),
                retired: Vec::new(),
                refreshing: false,
                attempts: 0,
                failure: None,
                retry: None,
                backoff: REFRESH_RETRY,
                reauth_reported: false,
                crowded_reported: false,
                reporting: false,
            }),
            settled: Condvar::new(),
            generation: AtomicU64::new(0),
        })
    }

    /// Every token a response may still carry: the held one and each retired one, until its expiry
    /// plus [`RETIRED_GRACE`]. Reads nothing from the daemon.
    pub(crate) fn redactable(&self) -> Vec<Arc<Secret>> {
        let mut state = self.lock();
        let now = self.source.clock.now();
        state.prune(now);
        state
            .current
            .iter()
            .filter(|token| !token.forget.passed_on_both(now))
            .chain(&state.retired)
            .map(|token| Arc::clone(&token.secret))
            .collect()
    }

    /// Changes each time a read succeeds, so a scrubber can add the token it read.
    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// The token to attach, refused only when no valid token is held and none can be read now.
    pub(crate) fn acquire(self: &Arc<Self>) -> crate::Result<Arc<Secret>> {
        let mut state = self.lock();
        let now = self.source.clock.now();
        if let Some(token) = state.valid(now) {
            let secret = Arc::clone(&token.secret);
            if token.refresh.passed(now) && state.may_read(now) {
                state.refreshing = true;
                drop(state);
                self.refresh_in_background();
            }
            return Ok(secret);
        }
        // With no valid token, every request waits for one background read, up to the same limit,
        // so no request outlives the read's own bounds.
        let attempt = state.attempts;
        if !state.refreshing && state.may_read(now) {
            state.refreshing = true;
            drop(state);
            self.refresh_in_background();
            state = self.lock();
        }
        if state.refreshing || state.attempts != attempt {
            let (waited, timeout) = self
                .settled
                .wait_timeout_while(state, self.source.read_wait, |state| {
                    state.attempts == attempt
                })
                .unwrap_or_else(PoisonError::into_inner);
            state = waited;
            if timeout.timed_out() {
                return Err(CredentialError::Credential(format!(
                    "credsd did not answer within {seconds}s for credential {credential:?}",
                    seconds = self.source.read_wait.as_secs(),
                    credential = self.source.credential
                )));
            }
        }
        match state.valid(self.source.clock.now()) {
            Some(token) => Ok(Arc::clone(&token.secret)),
            None => Err(self.refusal(&state)),
        }
    }

    fn refresh_in_background(self: &Arc<Self>) {
        let token = Arc::clone(self);
        let spawned = std::thread::Builder::new()
            .name("credsd-refresh".into())
            .spawn(move || {
                let read = token.source.read_guarded();
                drop(token.settle(read));
            });
        if spawned.is_err() {
            drop(self.settle(Err(self.source.stopped("Box could not start a token read"))));
        }
    }

    /// Record a read's outcome, wake every request waiting on it, and report a new re-authentication
    /// failure or a crowded kept set after releasing the lock, so a blocked stderr cannot stall requests.
    fn settle(&self, read: Result<CachedToken, TokenFailure>) -> MutexGuard<'_, TokenState> {
        let mut state = self.lock();
        let mut reports = Vec::new();
        let mut crowded = false;
        state.refreshing = false;
        state.attempts += 1;
        let now = self.source.clock.now();
        match read {
            Ok(next) => {
                if let Some(replaced) = state.current.replace(next) {
                    crowded = state.retire(replaced, now);
                }
                self.generation.fetch_add(1, Ordering::AcqRel);
                state.failure = None;
                state.retry = None;
                state.backoff = REFRESH_RETRY;
                state.reauth_reported = false;
            }
            Err(failure) => {
                let mut retry = now.after(state.backoff);
                match state.valid(now) {
                    // The next read is due no later than expiry, when the request path needs it.
                    Some(token) => retry = retry.earlier(token.expiry),
                    None => {
                        if let Some(expired) = state.current.take() {
                            crowded = state.retire(expired, now);
                        }
                    }
                }
                state.retry = Some(retry);
                state.backoff = (state.backoff * 2).min(REFRESH_RETRY_MAX);
                if matches!(failure, TokenFailure::Get(GetFailure::ReauthRequired, _))
                    && !state.reauth_reported
                {
                    state.reauth_reported = true;
                    reports.push(format!(
                        "{}; once the held token expires, requests that need it are refused until a \
                         read succeeds",
                        failure.message(&self.source.credential)
                    ));
                }
                state.failure = Some(failure);
            }
        }
        if crowded {
            reports.push(format!(
                "Box holds more than {RETIRED_EXPECTED} earlier tokens of credsd credential \
                 {credential:?}, each until {grace}s past its expiry; it scans responses on the \
                 credential's routes for every one of them. This happens when the daemon gives \
                 tokens that live under about {CROWDED_LIFETIME_SECS} seconds; have it give \
                 tokens that live longer",
                credential = self.source.credential,
                grace = RETIRED_GRACE.as_secs()
            ));
        }
        if reports.is_empty() {
            self.settled.notify_all();
            return state;
        }
        state.reporting = true;
        self.settled.notify_all();
        drop(state);
        for message in &reports {
            self.source.report(message);
        }
        let mut state = self.lock();
        state.reporting = false;
        self.settled.notify_all();
        state
    }

    fn refusal(&self, state: &TokenState) -> CredentialError {
        let credential = &self.source.credential;
        CredentialError::Credential(match &state.failure {
            Some(failure) => format!("credsd refresh failed: {}", failure.message(credential)),
            None => format!("credsd holds no valid token for credential {credential:?}"),
        })
    }

    fn lock(&self) -> MutexGuard<'_, TokenState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wait until no read is running and no settled read is still reporting.
    #[cfg(test)]
    pub(crate) fn wait_settled(&self) {
        drop(
            self.settled
                .wait_while(self.lock(), |state| state.refreshing || state.reporting)
                .unwrap_or_else(PoisonError::into_inner),
        );
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::RefCell;

    use super::*;

    thread_local! {
        pub(super) static TEST_CLOCK: RefCell<Option<Arc<Mutex<Moment>>>> =
            const { RefCell::new(None) };
        /// The read wait for every token opened on this thread.
        pub(crate) static TEST_READ_WAIT: std::cell::Cell<Option<Duration>> =
            const { std::cell::Cell::new(None) };
    }

    /// A hook that runs before a token of the named tenant reports to the operator.
    type ReportHook = (String, Box<dyn FnOnce() + Send>);

    /// The hook for the next report, run on whichever thread reports.
    pub(crate) static BEFORE_REPORT: Mutex<Option<ReportHook>> = Mutex::new(None);

    /// A clock a test moves by hand, installed for every token opened on this thread.
    pub(crate) struct ManualClock {
        moment: Arc<Mutex<Moment>>,
        base: Instant,
    }

    impl ManualClock {
        /// Install a clock that reads the Unix epoch on both clocks.
        pub(crate) fn install() -> Self {
            let base = Instant::now();
            let moment = Arc::new(Mutex::new(Moment {
                monotonic: base,
                wall: SystemTime::UNIX_EPOCH,
            }));
            TEST_CLOCK.with(|clock| *clock.borrow_mut() = Some(Arc::clone(&moment)));
            Self { moment, base }
        }

        /// Move both clocks to `seconds` after the epoch.
        pub(crate) fn set(&self, seconds: u64) {
            self.set_split(seconds, seconds);
        }

        /// Move the monotonic clock and the wall clock to two different offsets from the epoch.
        pub(crate) fn set_split(&self, monotonic: u64, wall: u64) {
            *self.moment.lock().unwrap() = Moment {
                monotonic: self.base + Duration::from_secs(monotonic),
                wall: SystemTime::UNIX_EPOCH + Duration::from_secs(wall),
            };
        }
    }

    impl Drop for ManualClock {
        fn drop(&mut self) {
            TEST_CLOCK.with(|clock| *clock.borrow_mut() = None);
        }
    }

    /// The lifetime the kept-token warning names is where the kept time, a fifth of the lifetime
    /// plus the grace, equals four replacements, each four fifths of the lifetime apart.
    #[test]
    fn the_kept_token_warning_names_the_lifetime_that_keeps_more_than_four() {
        let replacements = u64::try_from(RETIRED_EXPECTED).unwrap();
        assert_eq!(
            CROWDED_LIFETIME_SECS + 5 * RETIRED_GRACE.as_secs(),
            replacements * 4 * CROWDED_LIFETIME_SECS
        );
        let lifetime = Duration::from_secs(CROWDED_LIFETIME_SECS);
        assert_eq!(refresh_margin(lifetime), lifetime / 5);
    }

    fn epoch(seconds: u64) -> Moment {
        Moment {
            monotonic: Instant::now(),
            wall: SystemTime::UNIX_EPOCH + Duration::from_secs(seconds),
        }
    }

    fn secret() -> Secret {
        Secret::new(zeroize::Zeroizing::new("token".into()), "credsd://t").unwrap()
    }

    #[test]
    fn refresh_window_scales_with_lifetime_and_does_not_extend_expiry() {
        let refresh_wall = |now: u64, expires_at: &str| {
            CachedToken::new(secret(), expires_at, epoch(now)).map(|token| token.refresh.wall)
        };
        let at = |seconds| SystemTime::UNIX_EPOCH + Duration::from_secs(seconds);
        let expiry = "1970-01-01T01:00:00Z";
        for seconds in [0, 3540] {
            let now = epoch(seconds);
            let token = CachedToken::new(secret(), expiry, now).unwrap();
            assert_eq!(
                token.expiry.wall,
                at(3600),
                "expiry stays where the daemon put it"
            );
            assert_eq!(
                token.expiry.monotonic,
                now.monotonic + Duration::from_secs(3600 - seconds),
                "the monotonic expiry matches the wall expiry"
            );
        }
        assert_eq!(refresh_wall(0, expiry).unwrap(), at(3540));
        // A daemon may still return the same credential in the early refresh window.
        assert_eq!(refresh_wall(3540, expiry).unwrap(), at(3588));
        assert_eq!(
            refresh_wall(3600, expiry).err(),
            Some(TokenFailure::Expired)
        );
        assert_eq!(
            refresh_wall(3601, expiry).err(),
            Some(TokenFailure::Expired)
        );
        assert_eq!(
            refresh_wall(0, "1970-01-01T01:00:00.500+01:00").unwrap(),
            at(0) + Duration::from_millis(400)
        );
        assert_eq!(
            refresh_wall(0, "not-a-time").err(),
            Some(TokenFailure::InvalidExpiry)
        );
    }

    fn no_token() -> TokenState {
        TokenState {
            current: None,
            retired: Vec::new(),
            refreshing: false,
            attempts: 0,
            failure: None,
            retry: None,
            backoff: REFRESH_RETRY,
            reauth_reported: false,
            crowded_reported: false,
            reporting: false,
        }
    }

    /// A token the daemon issues again is kept once, until the later of its graces; the held
    /// token is not kept beside itself; and tokens past their grace do not count as kept.
    #[test]
    fn a_token_issued_again_is_kept_once_until_its_later_grace() {
        let base = Instant::now();
        let at = |seconds: u64| Moment {
            monotonic: base + Duration::from_secs(seconds),
            wall: SystemTime::UNIX_EPOCH + Duration::from_secs(seconds),
        };
        let token = |value: &str, expires: u64| {
            let secret = Secret::new(zeroize::Zeroizing::new(value.into()), "credsd://t").unwrap();
            let expires_at = format!("1970-01-01T00:{:02}:{:02}Z", expires / 60, expires % 60);
            CachedToken::new(secret, &expires_at, at(0)).unwrap()
        };
        let kept = |state: &TokenState| -> Vec<String> {
            let kept = state.retired.iter();
            kept.map(|token| token.secret.as_str().to_owned()).collect()
        };
        let mut state = no_token();
        state.current = Some(token("held", 900));
        assert!(!state.retire(token("held", 900), at(0)));
        assert!(kept(&state).is_empty(), "the held token is not kept again");

        state.retire(token("again", 100), at(0));
        state.retire(token("again", 500), at(0));
        assert_eq!(kept(&state), ["again"]);
        state.prune(at(100 + RETIRED_GRACE.as_secs()));
        assert_eq!(kept(&state), ["again"], "kept past its first grace");
        state.prune(at(500 + RETIRED_GRACE.as_secs()));
        assert!(kept(&state).is_empty());

        // Four tokens past their grace are dropped before the fifth is counted.
        for (index, expires) in [100, 110, 120, 130].into_iter().enumerate() {
            state.retire(token(&format!("early-{index}"), expires), at(0));
        }
        assert!(!state.retire(token("late", 1500), at(1000)));
        assert_eq!(kept(&state), ["late"]);
    }

    /// Every replaced token is kept until its grace ends, however many there are, and going past
    /// `RETIRED_EXPECTED` of them is reported once.
    #[test]
    fn replaced_tokens_are_all_kept_until_their_grace_and_reported_once_past_four() {
        let base = Instant::now();
        let at = |seconds: u64| Moment {
            monotonic: base + Duration::from_secs(seconds),
            wall: SystemTime::UNIX_EPOCH + Duration::from_secs(seconds),
        };
        let token = |value: &str, expires: u64| {
            let secret = Secret::new(zeroize::Zeroizing::new(value.into()), "credsd://t").unwrap();
            let expires_at = format!("1970-01-01T00:{:02}:{:02}Z", expires / 60, expires % 60);
            CachedToken::new(secret, &expires_at, at(0)).unwrap()
        };
        let mut state = no_token();
        let mut reported = Vec::new();
        for (index, expires) in [100, 200, 300, 400, 500, 600].into_iter().enumerate() {
            reported.push(state.retire(token(&format!("t{index}"), expires), at(0)));
            reported.push(state.retire(token(&format!("t{index}"), expires), at(0)));
        }
        // The fifth kept token is the first past the expected number, and the only one reported.
        let fifth = 2 * RETIRED_EXPECTED;
        assert_eq!(
            reported
                .iter()
                .enumerate()
                .filter_map(|(index, &said)| said.then_some(index))
                .collect::<Vec<_>>(),
            [fifth]
        );
        let kept = |state: &TokenState| {
            let mut kept: Vec<String> = state
                .retired
                .iter()
                .map(|token| token.secret.as_str().to_owned())
                .collect();
            kept.sort();
            kept
        };
        assert_eq!(
            kept(&state),
            ["t0", "t1", "t2", "t3", "t4", "t5"],
            "a repeat is kept once and none is dropped"
        );
        state.prune(at(100 + RETIRED_GRACE.as_secs() - 1));
        assert_eq!(kept(&state), ["t0", "t1", "t2", "t3", "t4", "t5"]);
        // The wall clock alone stepping past the grace keeps the token; both clocks drop it.
        let grace_end = 100 + RETIRED_GRACE.as_secs();
        state.prune(Moment {
            monotonic: base + Duration::from_secs(grace_end - 1),
            wall: SystemTime::UNIX_EPOCH + Duration::from_secs(grace_end + 3600),
        });
        assert_eq!(kept(&state), ["t0", "t1", "t2", "t3", "t4", "t5"]);
        // So does the monotonic clock alone running past it, as after a wall-clock step back.
        state.prune(Moment {
            monotonic: base + Duration::from_secs(grace_end + 3600),
            wall: SystemTime::UNIX_EPOCH + Duration::from_secs(grace_end - 1),
        });
        assert_eq!(kept(&state), ["t0", "t1", "t2", "t3", "t4", "t5"]);
        state.prune(at(grace_end));
        assert_eq!(kept(&state), ["t1", "t2", "t3", "t4", "t5"]);
        // A later token past the expected number is not reported again.
        assert!(!state.retire(token("t6", 700), at(grace_end)));
        assert_eq!(kept(&state).len(), 6);
    }

    /// Each deadline passes on whichever clock reaches it first, so neither a wall-clock step back
    /// nor a host sleep that stops the monotonic clock keeps an expired token in use.
    #[test]
    fn a_deadline_passes_on_either_clock() {
        let start = Moment {
            monotonic: Instant::now(),
            wall: SystemTime::UNIX_EPOCH,
        };
        let deadline = start.after(Duration::from_secs(60));
        let at = |monotonic: u64, wall: u64| Moment {
            monotonic: start.monotonic + Duration::from_secs(monotonic),
            wall: SystemTime::UNIX_EPOCH + Duration::from_secs(wall),
        };
        assert!(!deadline.passed(at(59, 59)));
        assert!(deadline.passed(at(60, 0)), "the wall clock stepped back");
        assert!(deadline.passed(at(0, 60)), "the host slept");
    }
}
