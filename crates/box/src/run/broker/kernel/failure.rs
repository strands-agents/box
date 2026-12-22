//! The message a failed Shell request gives the workload: a fixed template, never an error's text.

use std::fmt;
use std::io;

use egress_gateway::FailureCategory;

/// The step of a Shell request through the gateway that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Step {
    /// Connecting to the gateway's listener.
    Connect,
    /// Asking the gateway to open a `CONNECT` tunnel.
    Tunnel,
    /// The TLS handshake with the gateway inside the tunnel.
    Tls,
    /// Sending the request and receiving the response head.
    Request,
    /// Reading the response body.
    Body,
    /// The gateway itself, reporting a failure it marked.
    Gateway,
}

impl Step {
    fn describe(self, authority: &str) -> String {
        match self {
            Self::Connect => format!("could not connect to the egress gateway for {authority}"),
            Self::Tunnel => format!("the egress gateway did not open a tunnel to {authority}"),
            Self::Tls => {
                format!("the TLS handshake with the egress gateway for {authority} failed")
            }
            Self::Request => {
                format!("the request to {authority} through the egress gateway failed")
            }
            Self::Body => format!("reading the response from {authority} failed"),
            Self::Gateway => {
                format!("the egress gateway could not complete the request to {authority}")
            }
        }
    }
}

/// The workload's message for `category` at `step`, built from fixed text and `authority` alone.
pub(super) fn message(step: Step, category: FailureCategory, authority: &str) -> String {
    format!("{}: {}", step.describe(authority), category.phrase())
}

/// A failure the gateway marked, naming the category its body states: `could-not-complete` for a
/// body that names none.
pub(super) fn reported(step: Step, body: &str, authority: &str) -> io::Error {
    let category = body
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .and_then(FailureCategory::from_word)
        .unwrap_or(FailureCategory::CouldNotComplete);
    io::Error::other(message(step, category, authority))
}

/// A transport failure at `step`, as a template for the workload and with every cause on stderr,
/// since nothing else records it.
pub(super) fn transport<E>(
    step: Step,
    authority: &str,
    category: FailureCategory,
    error: E,
) -> io::Error
where
    E: std::error::Error + 'static,
{
    ::diagnostics::diag!(
        B0501,
        "shell request to {authority} failed at {step:?}: {}",
        Causes(&error)
    );
    io::Error::new(
        io::ErrorKind::ConnectionRefused,
        message(step, category, authority),
    )
}

/// The category of a transport `error` whose step gives no finer one, from the first source in its
/// chain that names one.
pub(super) fn category_of(error: &(dyn std::error::Error + 'static)) -> FailureCategory {
    let mut source = Some(error);
    while let Some(error) = source {
        if let Some(error) = error.downcast_ref::<hyper::Error>() {
            if error.is_incomplete_message() {
                return FailureCategory::ClosedWithoutReply;
            }
            if error.is_timeout() {
                return FailureCategory::TimedOut;
            }
        }
        if let Some(error) = error.downcast_ref::<reqwest::Error>()
            && error.is_timeout()
        {
            return FailureCategory::TimedOut;
        }
        if let Some(error) = error.downcast_ref::<io::Error>() {
            return FailureCategory::of_kind(error.kind());
        }
        source = error.source();
    }
    FailureCategory::CouldNotComplete
}

/// The category of a body that stopped part way: timed out, or dropped.
pub(super) fn body_category(error: &(dyn std::error::Error + 'static)) -> FailureCategory {
    match category_of(error) {
        FailureCategory::TimedOut => FailureCategory::TimedOut,
        _ => FailureCategory::DroppedMidResponse,
    }
}

/// An error and each of its sources, joined for the operator.
struct Causes<'a>(&'a (dyn std::error::Error + 'static));

impl fmt::Display for Causes<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)?;
        let mut source = self.0.source();
        while let Some(error) = source {
            write!(f, ": {error}")?;
            source = error.source();
        }
        Ok(())
    }
}
