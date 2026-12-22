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

#[cfg(test)]
mod tests {
    use super::*;

    const STEPS: [Step; 6] = [
        Step::Connect,
        Step::Tunnel,
        Step::Tls,
        Step::Request,
        Step::Body,
        Step::Gateway,
    ];

    /// Every step and category builds a message of fixed text and the authority alone, so no
    /// placeholder, line break, or other input reaches the workload.
    #[test]
    fn every_step_and_category_builds_a_fixed_message() {
        let mut seen = std::collections::HashSet::new();
        for step in STEPS {
            for &category in FailureCategory::ALL {
                let message = message(step, category, "a.example:443");
                assert!(message.contains("a.example:443"), "{message}");
                assert!(message.ends_with(category.phrase()), "{message}");
                assert!(!message.contains(['{', '}', '\n', '\r']), "{message}");
                assert!(seen.insert(message.clone()), "{message} repeats");
            }
        }
    }

    /// The gateway's word is read from its body's first non-empty line, trimmed; anything else,
    /// including a word on a later line or in another case, is `could-not-complete`.
    #[test]
    fn a_reported_body_names_its_category_only_by_its_first_line() {
        let read = |body: &str| reported(Step::Gateway, body, "a.example:80").to_string();
        for &category in FailureCategory::ALL {
            let expected = message(Step::Gateway, category, "a.example:80");
            for body in [
                category.word().to_string(),
                format!("{}\r\n", category.word()),
                format!("\n\n  {}  \n", category.word()),
            ] {
                assert_eq!(read(&body), expected, "{body:?}");
            }
        }
        let unknown = message(
            Step::Gateway,
            FailureCategory::CouldNotComplete,
            "a.example:80",
        );
        for body in [
            "",
            "\n\n",
            "TIMED-OUT",
            "refused",
            "the upstream said: timed-out",
            "something else\ntimed-out",
        ] {
            assert_eq!(read(body), unknown, "{body:?}");
        }
    }

    /// A reported failure is not a refusal or a timeout to the Shell, so `curl` exits 6 for it.
    #[test]
    fn a_reported_failure_is_neither_a_refusal_nor_a_timeout() {
        let kind = reported(Step::Gateway, "timed-out", "a.example:80").kind();
        assert_ne!(kind, io::ErrorKind::PermissionDenied);
        assert_ne!(kind, io::ErrorKind::TimedOut);
    }

    /// A transport failure keeps its category in the message, leaves its cause's text out, and
    /// is never a refusal or a timeout to the Shell.
    #[test]
    fn a_transport_failure_names_its_category_and_drops_its_cause() {
        let cause = io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "127.0.0.1:41234 token=secret \u{1b}[2J",
        );
        let error = transport(
            Step::Connect,
            "a.example:80",
            FailureCategory::Refused,
            cause,
        );
        assert_eq!(
            error.to_string(),
            "could not connect to the egress gateway for a.example:80: the connection was refused"
        );
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
    }

    /// The category of an error is the first I/O kind in its source chain, however deep, and
    /// `could-not-complete` when the chain has none.
    #[test]
    fn a_category_comes_from_the_first_io_error_in_the_chain() {
        #[derive(Debug)]
        struct Wrap(Box<dyn std::error::Error + 'static>);
        impl fmt::Display for Wrap {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("wrapped")
            }
        }
        impl std::error::Error for Wrap {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(self.0.as_ref())
            }
        }
        let deep = Wrap(Box::new(Wrap(Box::new(io::Error::from(
            io::ErrorKind::ConnectionReset,
        )))));
        assert_eq!(category_of(&deep), FailureCategory::ClosedWithoutReply);
        let none = Wrap(Box::new(fmt::Error));
        assert_eq!(category_of(&none), FailureCategory::CouldNotComplete);
        assert_eq!(
            category_of(&io::Error::from(io::ErrorKind::TimedOut)),
            FailureCategory::TimedOut
        );
    }

    /// A body that stops part way is `dropped-mid-response` unless it ran out of time, whatever
    /// the I/O kind; a closed connection mid-body is a drop, not a missing reply.
    #[test]
    fn a_body_failure_is_a_drop_unless_it_timed_out() {
        for (kind, category) in [
            (io::ErrorKind::TimedOut, FailureCategory::TimedOut),
            (
                io::ErrorKind::ConnectionReset,
                FailureCategory::DroppedMidResponse,
            ),
            (
                io::ErrorKind::UnexpectedEof,
                FailureCategory::DroppedMidResponse,
            ),
            (
                io::ErrorKind::ConnectionRefused,
                FailureCategory::DroppedMidResponse,
            ),
            (io::ErrorKind::Other, FailureCategory::DroppedMidResponse),
        ] {
            assert_eq!(body_category(&io::Error::from(kind)), category, "{kind:?}");
        }
    }

    /// The operator's line joins an error and every source, so the cause the workload is not
    /// told is still on stderr.
    #[test]
    fn the_operators_causes_join_every_source() {
        let error = io::Error::other(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "reset by peer",
        ));
        let joined = Causes(&error).to_string();
        assert!(joined.contains("reset by peer"), "{joined}");
    }
}
