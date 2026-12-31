//! Enrichment: the helper program of each `[enrichment.<name>]` table, the cache in front of
//! each host entry, and the enricher the policy engine asks before it decides a `net:connect` or
//! an `http:request`.
//!
//! | Module | Owns |
//! |---|---|
//! | [`helper`] | starting a helper and speaking `box.enrichment.v1` to it |
//! | `memory` | a source that answers from a table, for unit tests |

pub(crate) mod helper;
#[cfg(test)]
pub(crate) mod memory;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use policy::{
    BodyContent, BodyRequest, EnrichmentAnswer, EnrichmentFacts, EnrichmentHow, RequestEnricher,
};

use crate::error::{BoxError, ConfigError};
use crate::record::config::enrichment::{Confidence, EnrichmentEntry, Subject, names_host};
use crate::record::config::{AuthoritySource, Record};
use crate::run::commands::ConfiguredCommands;
use crate::run::contain::boundary::{judge_lists, require_helper_root_absent};

/// What a helper answered about one subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Classification {
    /// Each label the helper gave, with how sure it is.
    pub(crate) labels: Vec<(String, Confidence)>,
    /// How long the helper says its answer holds.
    pub(crate) ttl: Duration,
}

/// Why a question got no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unanswered {
    /// No answer arrived within the entry's timeout.
    Timeout,
    /// The helper answered with an error.
    Error,
    /// The helper is not running and was not started again.
    Down,
    /// Every question slot was waiting.
    Busy,
}

impl From<Unanswered> for EnrichmentHow {
    fn from(why: Unanswered) -> Self {
        match why {
            Unanswered::Timeout => Self::Timeout,
            Unanswered::Error => Self::Error,
            Unanswered::Down => Self::Down,
            Unanswered::Busy => Self::Busy,
        }
    }
}

/// One question Box asks a source.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Question<'a> {
    /// The DNS name of a host the workload connects to.
    Host(&'a str),
    /// The body of an HTTP request the workload sends, or of a response before it receives it,
    /// with nothing of where it goes or comes from.
    Body(&'a [u8]),
}

/// What Box asks about one subject.
pub(crate) trait Source: Send + Sync {
    /// What the source says about `question`, waiting at most `timeout` for it.
    fn classify(
        &self,
        question: Question<'_>,
        timeout: Duration,
    ) -> Result<Classification, Unanswered>;
}

/// Check the program of each `[enrichment.<name>]` table of `record`, and refuse each process table
/// that lets a workload change one, before the record is committed and before any helper starts.
pub(crate) fn check_helpers(
    record: &Record,
    protected_sources: &[AuthoritySource],
) -> Result<(), BoxError> {
    if record.enrichment.is_empty() {
        return Ok(());
    }
    let root = crate::record::config::enrichment::host_root(&record.enrichment, &record.box_dir)?;
    let commands = ConfiguredCommands::of_enrichment_helpers(&record.enrichment)?;
    let tables = record.process_tables();
    for table in &tables.tables {
        let reach = judge_lists(&table.spec, &table.name, &tables, protected_sources)?;
        commands.validate_reach(&table.name, &reach)?;
        if let Some(root) = &root {
            // As written too, so a grant that names a link in the root is refused, wherever the
            // link leads.
            for grant in &reach.grants {
                for path in [&grant.resolved, &grant.lexical] {
                    require_helper_root_absent(path, grant.operation, grant.scope, root).map_err(
                        |error| ConfigError::Process {
                            table: table.name.clone(),
                            reason: error.to_string(),
                        },
                    )?;
                }
            }
        }
    }
    Ok(())
}

/// How many names one entry keeps, because the workload chooses the names.
const CACHE_CAPACITY: usize = 4096;

/// How many questions to one entry's source may wait at once, so a stalled helper holds at most
/// this many decisions.
const IN_FLIGHT_CAPACITY: usize = 64;

/// The most dropped labels one entry notes in a run.
const MAXIMUM_DROP_NOTES: usize = 16;

/// The enricher of one box: each declared entry, in name order.
pub(crate) struct Enricher {
    entries: Vec<Entry>,
}

impl Enricher {
    /// Start the helper of each entry in `declared` that a rule names in `read`, at the program
    /// file `commands` checked, asking about responses only for the entries named in `responses`,
    /// and say on Box's stderr which one did not start.
    pub(crate) fn open(
        declared: &BTreeMap<String, EnrichmentEntry>,
        read: &BTreeSet<String>,
        responses: &BTreeSet<String>,
        commands: &ConfiguredCommands,
    ) -> Result<Self, ConfigError> {
        Self::opening(declared, read, responses, |name, entry| {
            let program = commands
                .helper(name)
                .ok_or_else(|| "its program was not checked".to_string())?;
            let helper = helper::Helper::new(name, entry, Arc::clone(program));
            if let Err(reason) = helper.start() {
                let _ = ::diagnostics::diag!(
                    into::diagnostics::stderr(),
                    B0217,
                    "[enrichment.{name}] helper did not start: {reason}. Its entry reads \
                     unanswered until a start succeeds, at most {} starts in this run",
                    helper::MAXIMUM_STARTS
                );
            }
            Ok(Arc::new(helper) as Arc<dyn Source>)
        })
    }

    /// [`Self::open`], with `open` opening each read entry's source.
    pub(crate) fn opening(
        declared: &BTreeMap<String, EnrichmentEntry>,
        read: &BTreeSet<String>,
        responses: &BTreeSet<String>,
        open: impl Fn(&str, &EnrichmentEntry) -> Result<Arc<dyn Source>, String>,
    ) -> Result<Self, ConfigError> {
        let entries = declared
            .iter()
            .map(|(name, entry)| {
                let source = if read.contains(name) {
                    Some(open(name, entry).map_err(|reason| ConfigError::Enrichment {
                        name: name.clone(),
                        reason,
                    })?)
                } else {
                    None
                };
                Ok(Entry::new(name, entry, source, responses.contains(name)))
            })
            .collect::<Result<_, ConfigError>>()?;
        Ok(Self { entries })
    }
}

impl RequestEnricher for Enricher {
    /// Each host entry's answer about `host`, asking its helper on a cache miss. A box that
    /// declares no entry does no work.
    fn enrich(&self, host: &str) -> EnrichmentFacts {
        if self.entries.is_empty() {
            return EnrichmentFacts::NONE;
        }
        let name = dns_name(host);
        let now = Instant::now();
        returned(
            self.entries
                .iter()
                .filter(|entry| entry.subjects.contains(&Subject::Host))
                .map(|entry| (entry.name.clone(), entry.answer(name.as_deref(), now)))
                .collect(),
        )
    }

    /// Each body entry's answer about `request`'s body, asking its helper each time: a body is
    /// not a name the next request repeats, so no answer about one is kept.
    fn enrich_body(&self, request: &BodyRequest<'_>) -> EnrichmentFacts {
        self.bodies(Subject::Body, request.host, request.content)
    }

    /// Each response entry's answer about one response body from `host`, asking its helper each
    /// time.
    fn enrich_response(&self, host: &str, content: BodyContent<'_>) -> EnrichmentFacts {
        self.bodies(Subject::Response, host, content)
    }

    /// The longest response body from `host` that a read response entry asks about, or none when
    /// every such entry skips `host`, so its responses are not held.
    fn response_limit(&self, host: &str) -> Option<usize> {
        self.entries
            .iter()
            .filter(|entry| {
                entry.responds && entry.source.is_some() && !names_host(&entry.skip_hosts, host)
            })
            .map(|entry| entry.body_limit)
            .max()
    }

    /// Keep `facts`, which the policy engine read without asking, for this decision's record.
    fn skipped(&self, facts: EnrichmentFacts) -> EnrichmentFacts {
        returned(facts)
    }
}

impl Enricher {
    /// Each `subject` entry's answer about one body `content` to or from `host`.
    fn bodies(&self, subject: Subject, host: &str, content: BodyContent<'_>) -> EnrichmentFacts {
        if self.entries.is_empty() {
            return EnrichmentFacts::NONE;
        }
        returned(
            self.entries
                .iter()
                .filter(|entry| entry.subjects.contains(&subject))
                .map(|entry| {
                    let answer = if subject == Subject::Response && !entry.responds {
                        EnrichmentAnswer::unanswered()
                    } else if names_host(&entry.skip_hosts, host) {
                        EnrichmentAnswer::unanswered_because(EnrichmentHow::Skipped)
                    } else {
                        entry.body_answer(content)
                    };
                    (entry.name.clone(), answer)
                })
                .collect(),
        )
    }
}

/// One declared entry, with its source when a rule reads it.
struct Entry {
    name: String,
    subjects: Vec<Subject>,
    /// The longest body a body entry's helper is asked about.
    body_limit: usize,
    /// The hosts whose bodies a body entry is never asked about.
    skip_hosts: Vec<String>,
    /// Whether a response entry is asked about responses, because a temporal rule reads its
    /// labels from response history.
    responds: bool,
    source: Option<Arc<dyn Source>>,
    labels: Vec<String>,
    min_confidence: Confidence,
    timeout: Duration,
    max_age: Duration,
    cache: Mutex<Cache>,
    /// How many questions to the source wait for an answer now.
    in_flight: Arc<AtomicUsize>,
    /// The dropped labels already noted, each with whether it was undeclared.
    noted: Mutex<BTreeSet<(String, bool)>>,
}

impl Entry {
    fn new(
        name: &str,
        entry: &EnrichmentEntry,
        source: Option<Arc<dyn Source>>,
        responses: bool,
    ) -> Self {
        Self {
            name: name.to_string(),
            subjects: entry.subjects.clone(),
            body_limit: entry.body_limit(),
            skip_hosts: entry.skip_hosts.clone(),
            responds: responses && entry.subjects.contains(&Subject::Response),
            source,
            labels: entry.labels.clone(),
            min_confidence: entry.min_confidence,
            timeout: entry.timeout,
            max_age: entry.max_age,
            cache: Mutex::new(Cache::new(CACHE_CAPACITY)),
            in_flight: Arc::new(AtomicUsize::new(0)),
            noted: Mutex::new(BTreeSet::new()),
        }
    }

    /// This entry's answer about the DNS name `name`: the cached one while it holds, else the
    /// source's. A missing answer is not kept, so the next host decision asks again.
    fn answer(&self, name: Option<&str>, now: Instant) -> EnrichmentAnswer {
        let Some(source) = &self.source else {
            return EnrichmentAnswer::unanswered();
        };
        let Some(name) = name else {
            return EnrichmentAnswer::unanswered_because(EnrichmentHow::Address);
        };
        if let Some(answer) = self
            .cache
            .lock()
            .ok()
            .and_then(|cache| cache.get(name, now))
        {
            return answer.came(EnrichmentHow::Cached);
        }
        let Some(slot) = Slot::claim(&self.in_flight) else {
            return EnrichmentAnswer::unanswered_because(EnrichmentHow::Busy);
        };
        let asked = Instant::now();
        let said = source.classify(Question::Host(name), self.timeout);
        drop(slot);
        let took = asked.elapsed();
        let classification = match said {
            Ok(classification) => classification,
            Err(why) => return EnrichmentAnswer::unanswered_because(why.into()).took(took),
        };
        let answer = EnrichmentAnswer::answered(self.kept(classification.labels));
        let holds = classification.ttl.min(self.max_age);
        if !holds.is_zero()
            && let Ok(mut cache) = self.cache.lock()
        {
            cache.insert(name, answer.clone(), now + holds, now);
        }
        answer.took(took)
    }

    /// This body entry's answer about a request or response body `content`: unanswered with no
    /// question for a body Box does not hold whole, over the entry's `max-body-bytes`, with a
    /// content coding, or a range of a larger body, so no helper judges part of a body.
    fn body_answer(&self, content: BodyContent<'_>) -> EnrichmentAnswer {
        let Some(source) = &self.source else {
            return EnrichmentAnswer::unanswered();
        };
        let body = match content {
            BodyContent::Held(body) if body.len() <= self.body_limit => body,
            BodyContent::Encoded => {
                return EnrichmentAnswer::unanswered_because(EnrichmentHow::Encoded);
            }
            BodyContent::Streamed => {
                return EnrichmentAnswer::unanswered_because(EnrichmentHow::Streamed);
            }
            BodyContent::Partial => {
                return EnrichmentAnswer::unanswered_because(EnrichmentHow::Partial);
            }
            _ => return EnrichmentAnswer::unanswered_because(EnrichmentHow::Large),
        };
        let Some(slot) = Slot::claim(&self.in_flight) else {
            return EnrichmentAnswer::unanswered_because(EnrichmentHow::Busy);
        };
        let asked = Instant::now();
        let said = source.classify(Question::Body(body), self.timeout);
        drop(slot);
        let took = asked.elapsed();
        match said {
            Ok(classification) => {
                EnrichmentAnswer::answered(self.kept(classification.labels)).took(took)
            }
            Err(why) => EnrichmentAnswer::unanswered_because(why.into()).took(took),
        }
    }

    /// The labels that reach policy: those the entry declares, at `min_confidence` or above.
    /// Each label dropped for the first time in this run is noted once.
    fn kept(&self, labels: Vec<(String, Confidence)>) -> BTreeSet<String> {
        labels
            .into_iter()
            .filter(|(label, confidence)| {
                let declared = self.labels.contains(label);
                let kept = declared && *confidence >= self.min_confidence;
                if !kept {
                    self.note_dropped(label, declared);
                }
                kept
            })
            .map(|(label, _)| label)
            .collect()
    }

    /// Say once that the helper gave `label`, which Box dropped, for at most
    /// [`MAXIMUM_DROP_NOTES`] labels in one run.
    fn note_dropped(&self, label: &str, declared: bool) {
        let Ok(mut noted) = self.noted.lock() else {
            return;
        };
        if noted.len() >= MAXIMUM_DROP_NOTES || !noted.insert((label.to_string(), declared)) {
            return;
        }
        let shown: String = label
            .chars()
            .take(64)
            .collect::<String>()
            .escape_debug()
            .to_string();
        let why = if declared {
            "below the entry's min-confidence"
        } else {
            "which the entry's labels do not name"
        };
        ::diagnostics::diag!(
            B0217,
            "[enrichment.{}] dropped the label \"{shown}\" that its helper gave, {why}; Box \
             notes each dropped label once",
            self.name
        );
    }
}

/// One question waiting on a source, counted against [`IN_FLIGHT_CAPACITY`] until it drops.
struct Slot(Arc<AtomicUsize>);

impl Slot {
    /// A slot of `in_flight`, or none when [`IN_FLIGHT_CAPACITY`] questions already wait.
    fn claim(in_flight: &Arc<AtomicUsize>) -> Option<Self> {
        in_flight
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |waiting| {
                (waiting < IN_FLIGHT_CAPACITY).then_some(waiting + 1)
            })
            .ok()?;
        Some(Self(Arc::clone(in_flight)))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The answers of one entry by DNS name, each with when it expires.
struct Cache {
    capacity: usize,
    answers: BTreeMap<String, (EnrichmentAnswer, Instant)>,
}

impl Cache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            answers: BTreeMap::new(),
        }
    }

    fn get(&self, name: &str, now: Instant) -> Option<EnrichmentAnswer> {
        self.answers
            .get(name)
            .filter(|(_, expires)| *expires > now)
            .map(|(answer, _)| answer.clone())
    }

    /// Keep `answer` until `expires`; when full, drop the expired names, then the one that
    /// expires first.
    fn insert(&mut self, name: &str, answer: EnrichmentAnswer, expires: Instant, now: Instant) {
        if !self.answers.contains_key(name) && self.answers.len() >= self.capacity {
            self.answers.retain(|_, (_, at)| *at > now);
            if self.answers.len() >= self.capacity
                && let Some(first) = self
                    .answers
                    .iter()
                    .min_by_key(|(_, (_, at))| *at)
                    .map(|(kept, _)| kept.clone())
            {
                self.answers.remove(&first);
            }
        }
        self.answers.insert(name.to_string(), (answer, expires));
    }
}

/// The DNS name Box asks about for `host`: ASCII lowercase with one trailing `.` removed, or
/// `None` for an address, which is not a DNS name.
pub(crate) fn dns_name(host: &str) -> Option<String> {
    let bare = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    if bare.parse::<IpAddr>().is_ok() {
        return None;
    }
    let name = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    (!name.is_empty() && !crate::record::config::ends_in_a_number(&name)).then_some(name)
}

thread_local! {
    /// The facts this thread's enricher last returned, while a [`FactsCapture`] is open.
    static RETURNED: RefCell<Option<EnrichmentFacts>> = const { RefCell::new(None) };
}

/// Keep `facts` for this thread's open [`FactsCapture`], and return them.
fn returned(facts: EnrichmentFacts) -> EnrichmentFacts {
    RETURNED.with(|returned| {
        if let Some(slot) = returned.borrow_mut().as_mut() {
            slot.clone_from(&facts);
        }
    });
    facts
}

/// Keep the facts the enricher returns on this thread until they are read.
pub(crate) struct FactsCapture(());

impl FactsCapture {
    pub(crate) fn begin() -> Self {
        RETURNED.with(|returned| *returned.borrow_mut() = Some(EnrichmentFacts::NONE));
        Self(())
    }

    /// The facts the enricher last returned since `begin`, or none.
    pub(crate) fn finish(self) -> EnrichmentFacts {
        RETURNED.with(|returned| returned.borrow_mut().take().unwrap_or_default())
    }
}

impl Drop for FactsCapture {
    fn drop(&mut self) {
        RETURNED.with(|returned| *returned.borrow_mut() = None);
    }
}

#[cfg(test)]
mod tests {
    use super::memory::InMemorySource;
    use super::*;
    use crate::test_support::{enrichment_entry as entry, enrichment_interceptor as interceptor};

    /// An enricher whose one `threat` entry asks `source` when `read`.
    fn enricher(declared: EnrichmentEntry, source: &Arc<InMemorySource>, read: bool) -> Enricher {
        let declared = BTreeMap::from([("threat".to_string(), declared)]);
        let read = if read {
            BTreeSet::from(["threat".to_string()])
        } else {
            BTreeSet::new()
        };
        Enricher::opening(&declared, &read, &read, |_, _| {
            Ok(Arc::clone(source) as Arc<dyn Source>)
        })
        .expect("the enricher opens")
    }

    fn threat(enricher: &Enricher, host: &str) -> EnrichmentAnswer {
        entry_of(&enricher.enrich(host))
    }

    fn entry_of(facts: &EnrichmentFacts) -> EnrichmentAnswer {
        facts
            .iter()
            .find(|(name, _)| *name == "threat")
            .map(|(_, answer)| answer.clone())
            .expect("the threat entry answers")
    }

    /// The body request to `api.example` that holds `content`.
    fn body_request(content: BodyContent<'_>) -> BodyRequest<'_> {
        BodyRequest {
            host: "api.example",
            method: "POST",
            path: "/v1/upload",
            content,
        }
    }

    /// A body entry's helper is asked about each whole body at most `max-body-bytes` long, every
    /// time, since no body answer is kept. A longer body, a body the gateway did not read, and an
    /// encoded body read unanswered with no question, so no helper judges part of a body; and a
    /// host question asks no body entry.
    #[test]
    fn a_body_entry_is_asked_about_each_whole_body_within_its_limit() {
        let source = Arc::new(InMemorySource::new(Duration::from_secs(300)).labelling(
            "ssn 078-05-1120",
            "government_id",
            Confidence::High,
        ));
        let declared = EnrichmentEntry {
            subjects: vec![Subject::Body],
            max_body_bytes: Some(16),
            ..entry(&["government_id"], Confidence::Low)
        };
        let enricher = enricher(declared, &source, true);
        let body = |content| entry_of(&enricher.enrich_body(&body_request(content)));

        for _ in 0..2 {
            let answer = body(BodyContent::Held(b"ssn 078-05-1120"));
            assert_eq!(answer.how(), EnrichmentHow::Asked);
            assert_eq!(
                answer.labels().iter().collect::<Vec<_>>(),
                ["government_id"]
            );
        }
        assert_eq!(source.calls(), 2, "no body answer is kept");
        let empty = body(BodyContent::Held(b""));
        assert_eq!(
            empty.how(),
            EnrichmentHow::Asked,
            "an empty body is asked about"
        );
        assert!(empty.is_answered() && empty.labels().is_empty());
        assert_eq!(source.calls(), 3);
        for (content, how) in [
            (
                BodyContent::Held(b"ssn 078-05-1120 again"),
                EnrichmentHow::Large,
            ),
            (BodyContent::Unread, EnrichmentHow::Large),
            (BodyContent::Encoded, EnrichmentHow::Encoded),
        ] {
            let answer = body(content);
            assert!(!answer.is_answered(), "{content:?}");
            assert_eq!(answer.how(), how, "{content:?}");
        }
        assert_eq!(source.calls(), 3, "no partial body is asked about");
        assert!(
            enricher.enrich("api.example").is_empty(),
            "a host question asks no body entry"
        );
        assert!(
            enricher
                .enrich_response("api.example", BodyContent::Held(b"ssn 078-05-1120"))
                .is_empty(),
            "a response asks no request body entry"
        );
        assert_eq!(enricher.response_limit("api.example"), None);
    }

    /// A body entry asks nothing about a body to or from a host its `skip-hosts` names, in any
    /// case or with a trailing dot, and holds none of its responses; other hosts are still asked.
    #[test]
    fn a_skipped_host_is_never_asked_about_nor_has_its_responses_held() {
        let source = Arc::new(InMemorySource::new(Duration::from_secs(300)).labelling(
            "ssn 078-05-1120",
            "government_id",
            Confidence::High,
        ));
        let declared = EnrichmentEntry {
            subjects: vec![Subject::Body, Subject::Response],
            max_body_bytes: Some(16),
            skip_hosts: vec!["model.example".to_string()],
            ..entry(&["government_id"], Confidence::Low)
        };
        let enricher = enricher(declared, &source, true);
        let held = BodyContent::Held(b"ssn 078-05-1120");
        for host in ["model.example", "MODEL.example."] {
            let request = BodyRequest {
                host,
                ..body_request(held)
            };
            assert_eq!(
                entry_of(&enricher.enrich_body(&request)).how(),
                EnrichmentHow::Skipped,
                "{host}"
            );
            assert_eq!(
                entry_of(&enricher.enrich_response(host, held)).how(),
                EnrichmentHow::Skipped,
                "{host}"
            );
            assert_eq!(enricher.response_limit(host), None, "{host}");
        }
        assert_eq!(source.calls(), 0, "a skipped host asks nothing");
        assert_eq!(enricher.response_limit("api.example"), Some(16));
        assert!(
            entry_of(&enricher.enrich_response("api.example", held))
                .labels()
                .contains("government_id")
        );
        assert_eq!(source.calls(), 1);
    }

    /// An entry of both bodies that only a request rule reads is asked about requests and never
    /// about a response, so no response is held for it.
    #[test]
    fn an_entry_no_temporal_rule_reads_is_never_asked_about_a_response() {
        let source = Arc::new(InMemorySource::new(Duration::from_secs(300)).labelling(
            "ssn 078-05-1120",
            "government_id",
            Confidence::High,
        ));
        let declared = BTreeMap::from([(
            "threat".to_string(),
            EnrichmentEntry {
                subjects: vec![Subject::Body, Subject::Response],
                max_body_bytes: Some(16),
                ..entry(&["government_id"], Confidence::Low)
            },
        )]);
        let read = BTreeSet::from(["threat".to_string()]);
        let enricher = Enricher::opening(&declared, &read, &BTreeSet::new(), |_, _| {
            Ok(Arc::clone(&source) as Arc<dyn Source>)
        })
        .expect("the enricher opens");
        let held = BodyContent::Held(b"ssn 078-05-1120");
        assert_eq!(enricher.response_limit("api.example"), None);
        let response = entry_of(&enricher.enrich_response("api.example", held));
        assert_eq!(response.how(), EnrichmentHow::Unread);
        assert_eq!(source.calls(), 0, "no response question");
        assert!(
            entry_of(&enricher.enrich_body(&body_request(held)))
                .labels()
                .contains("government_id")
        );
        assert_eq!(source.calls(), 1);
    }

    /// One entry of both bodies is asked about a response as about a request, up to its limit,
    /// and an event stream reads unanswered as streamed, with no question.
    #[test]
    fn a_response_entry_is_asked_about_each_whole_response_within_its_limit() {
        let source = Arc::new(InMemorySource::new(Duration::from_secs(300)).labelling(
            "ssn 078-05-1120",
            "government_id",
            Confidence::High,
        ));
        let declared = EnrichmentEntry {
            subjects: vec![Subject::Body, Subject::Response],
            max_body_bytes: Some(16),
            ..entry(&["government_id"], Confidence::Low)
        };
        let enricher = enricher(declared, &source, true);
        assert_eq!(enricher.response_limit("api.example"), Some(16));
        let answer = entry_of(
            &enricher.enrich_response("api.example", BodyContent::Held(b"ssn 078-05-1120")),
        );
        assert_eq!(answer.how(), EnrichmentHow::Asked);
        assert!(answer.labels().contains("government_id"));
        let request =
            entry_of(&enricher.enrich_body(&body_request(BodyContent::Held(b"ssn 078-05-1120"))));
        assert!(request.labels().contains("government_id"));
        assert_eq!(source.calls(), 2);
        for (content, how) in [
            (BodyContent::Streamed, EnrichmentHow::Streamed),
            (BodyContent::Unread, EnrichmentHow::Large),
            (BodyContent::Encoded, EnrichmentHow::Encoded),
            (BodyContent::Partial, EnrichmentHow::Partial),
        ] {
            let answer = entry_of(&enricher.enrich_response("api.example", content));
            assert!(!answer.is_answered(), "{content:?}");
            assert_eq!(answer.how(), how, "{content:?}");
        }
        assert_eq!(source.calls(), 2, "no unheld response is asked about");
    }

    /// Only a declared label at `min_confidence` or above reaches policy, whatever spelling of the
    /// name the workload dials, and a second connection to one name reads the cache.
    #[test]
    fn the_source_is_asked_once_per_name_and_only_declared_confident_labels_pass() {
        let source = Arc::new(
            InMemorySource::new(Duration::from_secs(300))
                .labelling("evil.example", "malware", Confidence::High)
                .labelling("evil.example", "phishing", Confidence::Low)
                .labelling("evil.example", "undeclared", Confidence::High),
        );
        let enricher = enricher(
            entry(&["malware", "phishing"], Confidence::Medium),
            &source,
            true,
        );

        let answer = threat(&enricher, "evil.example");
        assert!(answer.is_answered());
        assert_eq!(answer.how(), EnrichmentHow::Asked);
        assert!(
            answer.latency().is_some(),
            "an asked answer says how long it took"
        );
        assert_eq!(
            answer.labels().iter().collect::<Vec<_>>(),
            ["malware"],
            "a low-confidence and an undeclared label are dropped"
        );
        for spelling in ["EVIL.example", "evil.example."] {
            let cached = threat(&enricher, spelling);
            assert_eq!(cached.labels(), answer.labels(), "{spelling}");
            assert_eq!(cached.how(), EnrichmentHow::Cached, "{spelling}");
            assert_eq!(cached.latency(), None, "{spelling}");
        }
        assert_eq!(source.calls(), 1, "every spelling is one cached name");
    }

    /// An error answer is not kept, so the next host decision asks again, and says why.
    #[test]
    fn an_error_is_asked_again() {
        let source =
            Arc::new(InMemorySource::new(Duration::from_secs(300)).failing("slow.invalid"));
        let enricher = enricher(entry(&["malware"], Confidence::Low), &source, true);

        let first = threat(&enricher, "slow.invalid");
        assert!(!first.is_answered());
        assert_eq!(first.how(), EnrichmentHow::Error);
        assert_eq!(source.calls(), 1);
        assert!(!threat(&enricher, "slow.invalid").is_answered());
        assert_eq!(source.calls(), 2, "the next host decision asks again");
    }

    /// An answer whose ttl is zero is used once and not kept.
    #[test]
    fn a_zero_ttl_answer_is_not_kept() {
        let source = Arc::new(InMemorySource::new(Duration::ZERO));
        let enricher = enricher(entry(&["malware"], Confidence::Low), &source, true);
        for _ in 0..2 {
            let answer = threat(&enricher, "clean.example");
            assert!(answer.is_answered());
            assert_eq!(
                answer.how(),
                EnrichmentHow::Asked,
                "the cache holds nothing"
            );
        }
        assert!(
            enricher.entries[0]
                .cache
                .lock()
                .expect("the cache")
                .answers
                .is_empty(),
            "an answer that expires at once is not stored"
        );
        assert_eq!(source.calls(), 2);
    }

    /// An entry no rule reads opens no source, so Box sends it no name and its fact is unanswered.
    #[test]
    fn an_unread_entry_asks_nothing() {
        let source = Arc::new(InMemorySource::new(Duration::from_secs(300)).labelling(
            "evil.example",
            "malware",
            Confidence::High,
        ));
        let enricher = enricher(entry(&["malware"], Confidence::Low), &source, false);

        let answer = threat(&enricher, "evil.example");
        assert!(!answer.is_answered());
        assert_eq!(answer.how(), EnrichmentHow::Unread);
        assert_eq!(source.calls(), 0);
    }

    /// An IP-literal host is not a DNS name: through the egress adapter no source is asked, the
    /// entry reads unanswered, and only a rule that names the address lets it through.
    #[test]
    fn an_address_is_never_asked_and_only_a_named_one_passes() {
        let source = Arc::new(InMemorySource::new(Duration::from_secs(300)));
        let (interceptor, _history) = interceptor(
            r#"
permit (principal, action == Box::Action::"net:connect", resource);
forbid (principal, action == Box::Action::"net:connect", resource)
unless { context.input.enrichment.threat.answered || context.input.host == "203.0.113.7" };
"#,
            &source,
        );
        let resolve = |host| egress_gateway::EffectAttempt::Resolve { host, port: 443 };

        interceptor
            .intercept(&resolve("203.0.113.7"))
            .expect("the address a rule names goes ahead");
        interceptor
            .intercept(&egress_gateway::EffectAttempt::Connect {
                host: "203.0.113.7",
                port: 443,
                address: "203.0.113.7:443".parse().expect("an address"),
                http_visibility: false,
            })
            .expect("and so does its pinned address");
        // `127.1` and `2130706433` end in a number, which a resolver can read as an address.
        for refused in [
            "198.51.100.9",
            "2001:db8::1",
            "[2001:db8::1]",
            "127.1",
            "2130706433",
        ] {
            assert!(
                interceptor.intercept(&resolve(refused)).is_err(),
                "{refused} reads unanswered and is refused"
            );
        }
        assert_eq!(source.calls(), 0, "no source is asked about an address");
    }

    /// An entry whose questions wait `timeout` on `source`.
    fn waiting(timeout: Duration, source: &Arc<InMemorySource>) -> Enricher {
        let mut declared = entry(&["malware"], Confidence::Low);
        declared.timeout = timeout;
        enricher(declared, source, true)
    }

    /// Box waits for an answer that arrives within an entry's `timeout`, and at most that long for
    /// one that does not, which then reads unanswered as a timeout.
    #[test]
    fn a_decision_waits_for_its_source_at_most_the_timeout() {
        let late = Arc::new(InMemorySource::new(Duration::from_secs(300)).stalling("late.example"));
        let enricher = waiting(Duration::from_secs(5), &late);
        let releasing = Arc::clone(&late);
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            releasing.release();
        });
        assert!(
            threat(&enricher, "late.example").is_answered(),
            "an answer within the timeout counts"
        );
        release.join().expect("the release runs");

        let stalled =
            Arc::new(InMemorySource::new(Duration::from_secs(300)).stalling("slow.example"));
        let enricher = waiting(Duration::from_millis(20), &stalled);
        let started = Instant::now();
        let answer = threat(&enricher, "slow.example");
        assert!(!answer.is_answered());
        assert_eq!(answer.how(), EnrichmentHow::Timeout);
        let waited = started.elapsed();
        assert!(
            waited < Duration::from_secs(2),
            "the decision waited {waited:?}"
        );
    }

    /// A stalled source holds at most `IN_FLIGHT_CAPACITY` questions; past them Box asks nothing
    /// and the entry reads unanswered as busy.
    #[test]
    fn a_stalled_source_holds_at_most_its_in_flight_questions() {
        let source =
            Arc::new(InMemorySource::new(Duration::from_secs(300)).stalling("slow.example"));
        let enricher = Arc::new(waiting(Duration::from_secs(30), &source));
        let held: Vec<_> = (0..IN_FLIGHT_CAPACITY)
            .map(|_| {
                let enricher = Arc::clone(&enricher);
                std::thread::spawn(move || threat(&enricher, "slow.example"))
            })
            .collect();
        let reached = Instant::now() + Duration::from_secs(10);
        while source.calls() < IN_FLIGHT_CAPACITY && Instant::now() < reached {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(source.calls(), IN_FLIGHT_CAPACITY);

        let refused = threat(&enricher, "slow.example");
        assert!(!refused.is_answered());
        assert_eq!(refused.how(), EnrichmentHow::Busy);
        assert_eq!(
            source.calls(),
            IN_FLIGHT_CAPACITY,
            "with every slot held, Box asks nothing"
        );
        source.release();
        for question in held {
            assert!(question.join().expect("the question returns").is_answered());
        }
    }

    /// An answer holds for the source's ttl, capped at `max_age`; after that the next host
    /// decision asks again.
    #[test]
    fn max_age_caps_how_long_an_answer_holds() {
        let source = Arc::new(InMemorySource::new(Duration::from_secs(300)));
        let mut declared = entry(&["malware"], Confidence::Low);
        declared.max_age = Duration::from_secs(1);
        let enricher = enricher(declared, &source, true);
        let [only] = enricher.entries.as_slice() else {
            panic!("one entry");
        };
        let now = Instant::now();

        assert!(only.answer(Some("clean.example"), now).is_answered());
        assert!(
            only.answer(Some("clean.example"), now + Duration::from_millis(999))
                .is_answered()
        );
        assert_eq!(source.calls(), 1, "the answer holds within max_age");
        assert!(
            only.answer(Some("clean.example"), now + Duration::from_secs(1))
                .is_answered()
        );
        assert_eq!(source.calls(), 2, "max_age caps the source's ttl of 300s");
    }

    /// After more distinct names than it holds, a cache holds at most its capacity and still serves
    /// the newest answer.
    #[test]
    fn a_full_cache_stays_within_its_capacity_and_keeps_the_newest_answer() {
        let now = Instant::now();
        let mut cache = Cache::new(4);
        let answer = EnrichmentAnswer::answered([]);
        for (seconds, lasts) in (0..).zip([9, 1, 5, 1, 7, 3, 8, 2, 6, 4]) {
            let later = now + Duration::from_secs(seconds);
            let name = format!("host{seconds}.example");
            cache.insert(
                &name,
                answer.clone(),
                later + Duration::from_secs(lasts),
                later,
            );
            assert!(cache.answers.len() <= 4, "after {name}");
            assert_eq!(cache.get(&name, later), Some(answer.clone()), "{name}");
        }
    }
}
