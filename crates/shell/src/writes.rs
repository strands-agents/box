//! Write descriptors whose outcome is recorded when their last copy closes, and the ordering that
//! lands a closed writer's outcome before the next decision.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex};

use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::{mpsc, watch};

use crate::effect::{EffectAttempt, EffectInterceptor, EffectPermit};

/// A write descriptor's drain, which ends when every copy of the descriptor has closed.
pub(crate) struct Writer {
    /// Ends with the bytes written when every byte landed, or `Err` when the drain stopped partway.
    pub(crate) drain: Pin<Box<dyn Future<Output = io::Result<u64>> + Send>>,
    /// Whether the open discarded the file's content, so the write changed content with no bytes.
    pub(crate) truncated: bool,
    /// The descriptor's channel, which has no strong sender once every copy has closed.
    pub(crate) sender: mpsc::WeakSender<Bytes>,
}

/// One writer whose outcome is not yet known to be recorded.
struct Pending {
    sender: mpsc::WeakSender<Bytes>,
    recorded: watch::Receiver<bool>,
}

/// The writers issued on one Program's filesystem, shared by every Call's kernel.
#[derive(Default)]
pub(crate) struct Writes(StdMutex<Vec<Pending>>);

impl Writes {
    /// Track a writer; the returned sender reports that its outcome is recorded.
    pub(crate) fn track(&self, sender: mpsc::WeakSender<Bytes>) -> watch::Sender<bool> {
        let (recorded_tx, recorded) = watch::channel(false);
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(Pending { sender, recorded });
        recorded_tx
    }

    /// Wait until no writer whose descriptors have all closed is left unrecorded, including one
    /// that closes while this waits.
    pub(crate) async fn closed_recorded(&self) {
        while self.closed_once().await {}
    }

    /// Wait for the writers closed now, never one still open; whether there were any.
    async fn closed_once(&self) -> bool {
        let closed: Vec<watch::Receiver<bool>> = {
            let mut pending = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // A dropped reporter means the drain task ended or was cancelled; its permit has
            // recorded on drop.
            pending
                .retain(|write| !*write.recorded.borrow() && write.recorded.has_changed().is_ok());
            pending
                .iter()
                .filter(|write| write.sender.strong_count() == 0)
                .map(|write| write.recorded.clone())
                .collect()
        };
        let waited = !closed.is_empty();
        for mut recorded in closed {
            let _ = recorded.wait_for(|recorded| *recorded).await;
        }
        waited
    }
}

/// An interceptor that lands each closed writer's outcome before it decides.
pub(crate) struct Ordered {
    pub(crate) inner: Arc<dyn EffectInterceptor>,
    pub(crate) writes: Arc<Writes>,
}

#[async_trait]
impl EffectInterceptor for Ordered {
    async fn intercept(&self, effect: &EffectAttempt<'_>) -> io::Result<Box<dyn EffectPermit>> {
        self.writes.closed_recorded().await;
        self.inner.intercept(effect).await
    }
}
