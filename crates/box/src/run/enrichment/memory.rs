//! A source that answers from a table and counts each question, for unit tests.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::Duration;

use super::{Classification, Question, Source, Unanswered};
use crate::record::config::enrichment::Confidence;

/// A source that answers from a table: a listed name with its labels, a listed name with an
/// error, and any other name with no label.
pub(crate) struct InMemorySource {
    answers: BTreeMap<String, Option<Vec<(String, Confidence)>>>,
    ttl: Duration,
    calls: AtomicUsize,
    /// The names whose question waits until the source is released, at most its timeout.
    stalled: BTreeSet<String>,
    released: (Mutex<bool>, Condvar),
}

impl InMemorySource {
    /// A source that answers every name with no label, each answer holding for `ttl`.
    pub(crate) fn new(ttl: Duration) -> Self {
        Self {
            answers: BTreeMap::new(),
            ttl,
            calls: AtomicUsize::new(0),
            stalled: BTreeSet::new(),
            released: (Mutex::new(false), Condvar::new()),
        }
    }

    /// This source, answering `host` with `label` at `confidence` too.
    #[must_use]
    pub(crate) fn labelling(mut self, host: &str, label: &str, confidence: Confidence) -> Self {
        if let Some(labels) = self
            .answers
            .entry(host.to_string())
            .or_insert_with(|| Some(Vec::new()))
        {
            labels.push((label.to_string(), confidence));
        }
        self
    }

    /// This source, answering each question about `host` with an error.
    #[must_use]
    pub(crate) fn failing(mut self, host: &str) -> Self {
        self.answers.insert(host.to_string(), None);
        self
    }

    /// This source, holding each question about `host` until [`Self::release`] or its timeout.
    #[must_use]
    pub(crate) fn stalling(mut self, host: &str) -> Self {
        self.stalled.insert(host.to_string());
        self
    }

    /// Let every held question go.
    pub(crate) fn release(&self) {
        let (released, wake) = &self.released;
        if let Ok(mut released) = released.lock() {
            *released = true;
        }
        wake.notify_all();
    }

    /// How many times Box asked this source.
    pub(crate) fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Source for InMemorySource {
    /// A host question reads its name in the table, and a body question its body as text.
    fn classify(
        &self,
        question: Question<'_>,
        timeout: Duration,
    ) -> Result<Classification, Unanswered> {
        let key = match question {
            Question::Host(host) => host.to_string(),
            Question::Body { body, .. } => String::from_utf8_lossy(body).into_owned(),
        };
        let host = key.as_str();
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.stalled.contains(host) {
            let (released, wake) = &self.released;
            let held = released.lock().map_err(|_| Unanswered::Down)?;
            let (released, _) = wake
                .wait_timeout_while(held, timeout, |released| !*released)
                .map_err(|_| Unanswered::Down)?;
            if !*released {
                return Err(Unanswered::Timeout);
            }
        }
        let labels = match self.answers.get(host) {
            Some(None) => return Err(Unanswered::Error),
            Some(Some(labels)) => labels.clone(),
            None => Vec::new(),
        };
        Ok(Classification {
            labels,
            ttl: self.ttl,
        })
    }
}
