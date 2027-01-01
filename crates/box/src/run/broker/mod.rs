//! The broker: one socket, one protocol, one interpreter per Program.
//!
//! | | Lifetime | Runs in |
//! |---|---|---|
//! | [`aliases`] | box — placed by `configure` | — (files on disk) |
//! | [`host`] | daemon — [`BrokerHost`] | the daemon, own thread |
//! | [`program`] | per Program | a Call's own task |
//! | [`reach`] | daemon — one per box | both interpreters, per effect |
//! | [`shell`] | per Program | a Call's own task; built per Program |
//! | [`python`] | per Call | inline; the interpreter is stateless |
//! | [`protocol`] | — | both ends |
//!
//! The split is by *lifetime and trust*, not by topic. An alias is an execute-only file the
//! **contained workload** runs; the host is trusted code holding the box's one `PolicyEngine`. They share
//! only [`protocol`], which is why that module carries the framing rules rather than either side.
//!
//! The interpreters share one boundary, so `Open` names the interpreter and the rest is shared.
//! See [`host`] for why the interpreters run in the daemon and what bounds them there.
//!
//! [`shell`] and [`python`] are siblings holding what each interpreter needs, so a third costs an
//! `Interpreter` variant and a constructor. Their confinement is checked at different moments and
//! that is deliberate — the Shell's bind is verified once at construction, Python's path floor per
//! effect, because a Monty VM is built per Call and has no standing configuration to verify.

pub(crate) mod aliases;
pub(crate) mod complete;
mod held;
pub(crate) mod host;
pub(crate) mod kernel;
pub(crate) mod mcp;
pub(crate) mod mcp_remote;
pub(crate) mod program;
pub(crate) mod protocol;
pub(crate) mod python;
pub(crate) mod reach;
pub(crate) mod shell;

/// A refusal an operator reads, for input a broker module will not serve.
fn invalid_input(message: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, message.into())
}

/// Wait for `send` up to `limit`, and return `None` after it. A stop of this process, as between Ctrl+Z and
/// `fg`, uses up one tenth of the limit at most, so a client that stopped too still gets its time to read.
async fn send_within<T>(limit: std::time::Duration, send: impl Future<Output = T>) -> Option<T> {
    const STEPS: u32 = 10;
    tokio::pin!(send);
    for _ in 0..STEPS {
        if let Ok(sent) = tokio::time::timeout(limit / STEPS, &mut send).await {
            return Some(sent);
        }
    }
    None
}

pub(crate) use host::BrokerHost;

/// What `send` gives when this process stops in the middle of it, and `read` comes only after the stop.
#[cfg(test)]
async fn across_a_stop<T: std::fmt::Debug>(send: impl Future<Output = T>, read: impl Future) -> T {
    tokio::pin!(send);
    for stop in [
        std::time::Duration::ZERO,
        std::time::Duration::from_secs(60),
    ] {
        tokio::time::advance(stop).await;
        tokio::select! {
            biased;
            sent = &mut send => panic!("the send did not wait for the read: {sent:?}"),
            () = tokio::task::yield_now() => {}
        }
    }
    tokio::join!(send, read).0
}
