//! The enrichment facts a `net:connect` or `http:request` carries, and which entries the rules read.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use dogwood_language::PolicySchema;
use serde_json::Value;

use crate::check::{Finding, Refused, RuleRef, annotated_id};
use crate::error::PolicyError;
use crate::schema::{SchemaBase, action};

/// The longest name an enrichment entry takes.
const MAXIMUM_NAME: usize = 32;

/// Cedar's reserved words that the name pattern admits, which a rule could not read unquoted.
const RESERVED_WORDS: &[&str] = &[
    "true", "false", "if", "then", "else", "in", "is", "like", "has",
];

/// The `context.input` attribute that holds every entry's answer.
pub(crate) const ENRICHMENT: &str = "enrichment";
/// The attribute of one entry that says whether its helper answered.
pub(crate) const ANSWERED: &str = "answered";

/// What Box asks one entry's helper about, which names the action whose input holds the entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum EnrichmentSubject {
    /// The DNS name of each destination host, on `net:connect`.
    Host,
    /// The body of each request, on `http:request`.
    Body,
    /// The body of each response, on `http:request::response`, where only history reads it.
    Response,
}

impl EnrichmentSubject {
    /// The action whose input holds an entry of this subject.
    pub(crate) const fn action(self) -> &'static str {
        match self {
            Self::Host => action::NET_CONNECT,
            Self::Body | Self::Response => action::HTTP_REQUEST,
        }
    }
}

/// One declared entry: its subjects and the labels its helper may give.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Declared {
    subjects: BTreeSet<EnrichmentSubject>,
    labels: BTreeSet<String>,
}

/// The validated names of the enrichment entries one box declares, each with its subject and the
/// labels its helper may give.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnrichmentNames(BTreeMap<String, Declared>);

impl EnrichmentNames {
    /// Validate each entry's name as one a rule reads as `context.input.enrichment.<name>` with no
    /// quoting, keeping its subject and the labels its helper may give. An entry asked about more
    /// than one subject comes once per subject, with the same labels each time.
    pub fn new(
        entries: impl IntoIterator<Item = (String, EnrichmentSubject, Vec<String>)>,
    ) -> Result<Self, EnrichmentNameError> {
        let mut declared = BTreeMap::new();
        for (name, subject, labels) in entries {
            if let Some(reserved) = unreadable(&name) {
                return Err(EnrichmentNameError {
                    name,
                    entry: None,
                    reserved,
                });
            }
            for label in &labels {
                if let Some(reserved) = unreadable(label).or((label == ANSWERED).then_some(true)) {
                    return Err(EnrichmentNameError {
                        name: label.clone(),
                        entry: Some(name),
                        reserved,
                    });
                }
            }
            let labels: BTreeSet<String> = labels.into_iter().collect();
            let entry = declared.entry(name).or_insert_with(|| Declared {
                subjects: BTreeSet::new(),
                labels: labels.clone(),
            });
            entry.subjects.insert(subject);
            entry.labels.extend(labels);
        }
        Ok(Self(declared))
    }

    /// Whether the box declares no entry.
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Each declared name, in order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }

    /// Each declared name of `subject`, in order.
    pub(crate) fn of(&self, subject: EnrichmentSubject) -> impl Iterator<Item = &str> {
        self.0
            .iter()
            .filter(move |(_, declared)| declared.subjects.contains(&subject))
            .map(|(name, _)| name.as_str())
    }

    /// Whether Box asks the entry `name` about `subject`.
    pub(crate) fn asks(&self, name: &str, subject: EnrichmentSubject) -> bool {
        self.0
            .get(name)
            .is_some_and(|declared| declared.subjects.contains(&subject))
    }

    /// The labels the entry `name` declares.
    pub(crate) fn labels(&self, name: &str) -> Option<&BTreeSet<String>> {
        self.0.get(name).map(|declared| &declared.labels)
    }
}

/// `None` when a rule can read `name` as an attribute with no quoting, or whether it is refused
/// for being a Cedar reserved word rather than for its spelling.
fn unreadable(name: &str) -> Option<bool> {
    let mut characters = name.chars();
    let spelled = characters
        .next()
        .is_some_and(|first| first.is_ascii_lowercase())
        && characters.all(|character| {
            character.is_ascii_lowercase() || character.is_ascii_digit() || character == '_'
        })
        && name.len() <= MAXIMUM_NAME;
    if !spelled {
        return Some(false);
    }
    RESERVED_WORDS.contains(&name).then_some(true)
}

/// Why a name cannot name an enrichment entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrichmentNameError {
    name: String,
    /// The entry whose label `name` is, or `None` when `name` names the entry.
    entry: Option<String>,
    reserved: bool,
}

impl EnrichmentNameError {
    /// The refused name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl std::fmt::Display for EnrichmentNameError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.entry {
            Some(entry) => write!(
                formatter,
                "has a label {:?} a rule cannot read as enrichment.{entry}.<label>: ",
                self.name
            )?,
            None => formatter
                .write_str("is not a name a rule can read as context.input.enrichment.<name>: ")?,
        }
        if self.reserved && self.name == ANSWERED {
            formatter.write_str("\"answered\" says whether the helper answered")
        } else if self.reserved {
            write!(formatter, "{:?} is a Cedar reserved word", self.name)
        } else {
            write!(
                formatter,
                "use a lowercase letter, then at most {} lowercase letters, digits, or '_'",
                MAXIMUM_NAME - 1
            )
        }
    }
}

impl std::error::Error for EnrichmentNameError {}

/// The labels an unanswered entry carries.
static NO_LABELS: BTreeSet<String> = BTreeSet::new();

/// How Box came by one entry's answer about one host or body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EnrichmentHow {
    /// The helper answered the question Box asked.
    Asked,
    /// An earlier answer that still held.
    Cached,
    /// Box did not ask, because the installed rules decide the request alike whatever the entry
    /// answers, or because the entry skips the host.
    Skipped,
    /// Box did not ask, because the host is an address rather than a DNS name.
    Address,
    /// Box did not ask, because no rule reads the entry.
    Unread,
    /// The helper gave no answer within the entry's timeout.
    Timeout,
    /// The helper answered with an error.
    Error,
    /// The helper is not running and could not be started again.
    Down,
    /// Every question slot of the helper was waiting, so Box did not ask.
    Busy,
    /// Box did not ask, because the body is longer than the entry reads.
    Large,
    /// Box did not ask, because the response is an event stream, which holding would stall.
    Streamed,
    /// Box did not ask, because the body declares a content coding, so its bytes are not its
    /// content.
    Encoded,
    /// Box did not ask, because the response is a range of a larger body.
    Partial,
}

impl EnrichmentHow {
    /// The spelling of this value in a decision record.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Asked => "asked",
            Self::Cached => "cache",
            Self::Skipped => "skipped",
            Self::Address => "address",
            Self::Unread => "unread",
            Self::Timeout => "timeout",
            Self::Error => "error",
            Self::Down => "down",
            Self::Busy => "busy",
            Self::Large => "large",
            Self::Streamed => "streamed",
            Self::Encoded => "encoded",
            Self::Partial => "partial",
        }
    }
}

/// One entry's answer about one host or body, as `context.input.enrichment.<name>` carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrichmentAnswer {
    /// The labels of an answer, or `None` when the helper gave none, so no label rides no answer.
    labels: Option<BTreeSet<String>>,
    /// The labels the entry declares, each of which a decision reads as one `Bool`.
    declared: BTreeSet<String>,
    how: EnrichmentHow,
    /// How long the question took, when Box asked one.
    latency: Option<Duration>,
}

impl EnrichmentAnswer {
    /// An answer the helper gave to a question, which carries `labels`, which may be empty.
    pub fn answered(labels: impl IntoIterator<Item = String>) -> Self {
        Self {
            labels: Some(labels.into_iter().collect()),
            declared: BTreeSet::new(),
            how: EnrichmentHow::Asked,
            latency: None,
        }
    }

    /// No answer, which carries no label, for an entry no rule reads.
    #[must_use]
    pub fn unanswered() -> Self {
        Self::unanswered_because(EnrichmentHow::Unread)
    }

    /// No answer, which carries no label, for the reason `how`.
    #[must_use]
    pub fn unanswered_because(how: EnrichmentHow) -> Self {
        Self {
            labels: None,
            declared: BTreeSet::new(),
            how,
            latency: None,
        }
    }

    /// This answer, come by as `how`.
    #[must_use]
    pub fn came(mut self, how: EnrichmentHow) -> Self {
        self.how = how;
        self
    }

    /// This answer, whose question took `latency`.
    #[must_use]
    pub fn took(mut self, latency: Duration) -> Self {
        self.latency = Some(latency);
        self
    }

    /// Whether the helper answered.
    #[must_use]
    pub fn is_answered(&self) -> bool {
        self.labels.is_some()
    }

    /// The labels the answer carries, and none when the helper did not answer.
    #[must_use]
    pub fn labels(&self) -> &BTreeSet<String> {
        self.labels.as_ref().unwrap_or(&NO_LABELS)
    }

    /// Each label the entry declares, with whether this answer gave it, in order.
    pub fn flags(&self) -> impl Iterator<Item = (&str, bool)> {
        let given = self.labels();
        self.declared
            .iter()
            .map(move |label| (label.as_str(), given.contains(label)))
    }

    /// How Box came by this answer.
    #[must_use]
    pub fn how(&self) -> EnrichmentHow {
        self.how
    }

    /// How long the question took, when Box asked one.
    #[must_use]
    pub fn latency(&self) -> Option<Duration> {
        self.latency
    }
}

/// The answers one `net:connect` or `http:request` carries, by entry name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnrichmentFacts(BTreeMap<String, EnrichmentAnswer>);

impl EnrichmentFacts {
    /// The facts of a box that declares no entry.
    pub const NONE: Self = Self(BTreeMap::new());

    /// [`Self::NONE`], borrowed for as long as a request needs it.
    #[must_use]
    pub fn none() -> &'static Self {
        static NONE: EnrichmentFacts = EnrichmentFacts::NONE;
        &NONE
    }

    /// Each entry's answer, by name.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &EnrichmentAnswer)> {
        self.0.iter().map(|(name, answer)| (name.as_str(), answer))
    }

    /// Whether the facts carry no entry.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// These facts with the labels each entry declares in `names`, which a decision reads one
    /// `Bool` of each, dropping every label an entry does not declare.
    #[must_use]
    pub(crate) fn declared(mut self, names: &EnrichmentNames) -> Self {
        for (name, answer) in &mut self.0 {
            let declared = names.labels(name).cloned().unwrap_or_default();
            if let Some(labels) = &mut answer.labels {
                labels.retain(|label| declared.contains(label));
            }
            answer.declared = declared;
        }
        self
    }

    /// Every entry of `subject` in `names` unanswered for the reason `how`.
    #[cfg(feature = "egress-adapter")]
    pub(crate) fn unanswered(
        names: &EnrichmentNames,
        subject: EnrichmentSubject,
        how: EnrichmentHow,
    ) -> Self {
        names
            .of(subject)
            .map(|name| (name.to_string(), EnrichmentAnswer::unanswered_because(how)))
            .collect::<Self>()
            .declared(names)
    }
}

impl FromIterator<(String, EnrichmentAnswer)> for EnrichmentFacts {
    fn from_iter<I: IntoIterator<Item = (String, EnrichmentAnswer)>>(answers: I) -> Self {
        Self(answers.into_iter().collect())
    }
}

/// What the gateway holds of a request body when policy decides the request, or of a response
/// body before the workload receives it.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BodyContent<'a> {
    /// The whole body, as the gateway forwards it or as the workload would receive it.
    Held(&'a [u8]),
    /// The body declares a content coding, so its bytes are not its content.
    Encoded,
    /// The body is over the gateway's read limit, so it streams unread after the decision.
    Unread,
    /// The response is an event stream, which holding would stall; it streams unread.
    Streamed,
    /// The response is a range of a larger body, so its bytes are not the whole content.
    Partial,
}

impl std::fmt::Debug for BodyContent<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Held(body) => write!(formatter, "Held(<{} bytes>)", body.len()),
            Self::Encoded => formatter.write_str("Encoded"),
            Self::Unread => formatter.write_str("Unread"),
            Self::Streamed => formatter.write_str("Streamed"),
            Self::Partial => formatter.write_str("Partial"),
        }
    }
}

/// One `http:request` a body entry's helper may be asked about.
#[derive(Debug, Clone, Copy)]
pub struct BodyRequest<'a> {
    /// The destination host.
    pub host: &'a str,
    /// The request method.
    pub method: &'a str,
    /// The request path, without its query.
    pub path: &'a str,
    /// What the gateway holds of the body.
    pub content: BodyContent<'a>,
}

/// What the policy engine asks about a destination host before it decides a `net:connect`, about a
/// request body before it decides an `http:request`, and about a response body before the workload
/// receives it.
pub trait RequestEnricher: Send + Sync {
    /// The answer of every declared host entry about `host`, which may ask each entry's helper.
    fn enrich(&self, host: &str) -> EnrichmentFacts;

    /// The answer of every declared body entry about `request`, which may ask each entry's helper.
    fn enrich_body(&self, request: &BodyRequest<'_>) -> EnrichmentFacts {
        let _ = request;
        EnrichmentFacts::NONE
    }

    /// The answer of every declared response entry about one response body from `host`, which may
    /// ask each entry's helper, before the workload receives the response.
    fn enrich_response(&self, host: &str, content: BodyContent<'_>) -> EnrichmentFacts {
        let _ = (host, content);
        EnrichmentFacts::NONE
    }

    /// The longest response body from `host` any response entry reads, or `None` when none asks
    /// about a response from `host`.
    fn response_limit(&self, host: &str) -> Option<usize> {
        let _ = host;
        None
    }

    /// Note `facts`, which the policy engine decides with when it asks no helper, and return them,
    /// so each decision reports what it read whether or not a helper was asked.
    fn skipped(&self, facts: EnrichmentFacts) -> EnrichmentFacts {
        facts
    }
}

/// The most answer sets the exact screen lists for one request: every value each read entry of
/// its subject can take, combined, so a request with more asks. One entry with the most labels
/// gives 257; each set is one evaluation under the box's one policy lock.
#[cfg(feature = "egress-adapter")]
const MAXIMUM_ANSWER_SETS: usize = 512;

/// What the installed rules decide about a `net:connect` or `http:request` before any entry
/// answers, so the policy engine asks a helper only when its answer can change the decision.
///
/// Two checks, either of which spares the question. The stateless rules that read no entry, and
/// each `||` branch of a stateless `forbid` that reads none, can refuse the request whatever an
/// entry answers. Or, when no rule with a temporal clause reads an entry, the stateless `forbid`s
/// and `permit`s can decide every answer the entries can give alike, so the rules that are left,
/// which read no entry, decide each alike too.
#[derive(Default)]
#[cfg_attr(
    not(feature = "egress-adapter"),
    expect(dead_code, reason = "only an egress decision screens a request")
)]
pub(crate) struct AnswerScreen {
    /// The stateless rules and `forbid` branches that read no entry, with the entities a decision
    /// reads, or `None` when the installed rules could not be sorted, so that every answer can
    /// matter.
    fixed: Option<(cedar_policy::PolicySet, cedar_policy::Entities)>,
    /// The subjects whose action a rule left out of `fixed`, such as one with a temporal clause,
    /// may permit.
    other_permit: BTreeSet<EnrichmentSubject>,
    /// Every stateless `forbid`, then every stateless `permit`, or `None` when a rule with a
    /// temporal clause reads an entry, so that its verdict can follow an answer.
    exact: Option<(cedar_policy::PolicySet, cedar_policy::PolicySet)>,
    /// Each installed rule's text by position, and whether it reads an entry, or empty when the
    /// installed texts are not one rule each.
    rules: Vec<(String, bool)>,
    /// The position of the installed rule that each policy of `fixed` comes from, by its id.
    fixed_rules: BTreeMap<String, usize>,
}

impl AnswerScreen {
    /// Sort the installed rules `installed`, lowered against `installed_schema` as the engine
    /// installs them, with the action entities of the `served` schema, and tell `output` when they
    /// cannot be sorted, because every request then reaches each read entry's helper.
    pub(crate) fn of(
        installed: &[String],
        installed_schema: &str,
        served: &cedar_policy::Schema,
        mut output: impl std::io::Write,
    ) -> Self {
        Self::sorted(installed, installed_schema, served).unwrap_or_else(|| {
            let _ = diagnostics::diag!(
                into output,
                B0217,
                "Box cannot tell which requests the installed rules decide alike whatever an \
                 enrichment helper answers, so it asks each helper a rule reads about every \
                 DNS name the workload connects to and every body it sends."
            );
            Self::default()
        })
    }

    fn sorted(
        installed: &[String],
        installed_schema: &str,
        served: &cedar_policy::Schema,
    ) -> Option<Self> {
        let service = crate::dogwood::service_schema().ok()?;
        let parsed =
            dogwood_language::ParsedPolicySet::parse(&installed.join("\n"), &service).ok()?;
        let temporal: Vec<bool> = parsed
            .policies()
            .map(|policy| policy.uses_temporal())
            .collect();
        // A temporal clause can read the current request's entries, which the lowered rule hides.
        let temporal_reads: Vec<bool> = parsed
            .policies()
            .map(|policy| {
                let mut paths = Vec::new();
                for condition in policy.temporal_conditions() {
                    crate::dogwood::context_reads(condition, &mut paths);
                }
                paths.iter().any(|path| reaches_enrichment(path))
            })
            .collect();
        let lowered = parsed
            .lower(&PolicySchema::from_cedarschema_str(installed_schema).ok()?)
            .ok()?;
        let mut fixed = cedar_policy::PolicySet::new();
        let mut other_permit = BTreeSet::new();
        let mut forbids = cedar_policy::PolicySet::new();
        let mut permits = cedar_policy::PolicySet::new();
        let mut exact = true;
        let mut rules: Vec<(String, bool)> = if temporal.len() == installed.len() {
            installed.iter().map(|rule| (rule.clone(), false)).collect()
        } else {
            Vec::new()
        };
        let mut fixed_rules = BTreeMap::new();
        for policy in lowered.as_cedar().policies() {
            let position = lowered
                .rule_ref(policy.id().as_ref())
                .map(|rule| rule.rule_index);
            let stateless = position
                .and_then(|position| temporal.get(position))
                .is_some_and(|uses_temporal| !uses_temporal);
            let est = policy.to_json().ok()?;
            let reads = reads_enrichment(&est["conditions"])
                || position
                    .and_then(|position| temporal_reads.get(position))
                    .is_some_and(|reads| *reads);
            if reads && let Some(rule) = position.and_then(|position| rules.get_mut(position)) {
                rule.1 = true;
            }
            let permit = policy.effect() == cedar_policy::Effect::Permit;
            if stateless {
                if permit {
                    permits.add(policy.clone()).ok()?;
                } else {
                    forbids.add(policy.clone()).ok()?;
                }
            } else if reads {
                exact = false;
            }
            if stateless && !reads {
                fixed.add(policy.clone()).ok()?;
                fixed_rules.extend(position.map(|position| (policy.id().to_string(), position)));
            } else if permit {
                other_permit.extend(
                    [EnrichmentSubject::Host, EnrichmentSubject::Body]
                        .into_iter()
                        .filter(|subject| decides(policy, subject.action())),
                );
            } else if stateless {
                for (ordinal, branch) in unread_branches(&est).into_iter().enumerate() {
                    let id = cedar_policy::PolicyId::new(format!("{}#{ordinal}", policy.id()));
                    fixed_rules.extend(position.map(|position| (id.to_string(), position)));
                    fixed
                        .add(cedar_policy::Policy::from_json(Some(id), branch).ok()?)
                        .ok()?;
                }
            }
        }
        let entities = served
            .action_entities()
            .ok()?
            .add_entities(crate::schema::scope_entities().ok()?, None)
            .ok()?;
        Some(Self {
            fixed: Some((fixed, entities)),
            other_permit,
            exact: exact.then_some((forbids, permits)),
            rules,
            fixed_rules,
        })
    }

    /// What the rules that read no entry decide about `request`, of `subject`, whatever an entry
    /// answers: whether they permit it, and the text of each installed rule they hold through, or
    /// `None` when they leave the decision to a rule that reads an entry or cannot be evaluated.
    #[cfg(feature = "egress-adapter")]
    pub(crate) fn decided_unread(
        &self,
        request: &cedar_policy::Request,
        subject: EnrichmentSubject,
    ) -> Option<(bool, BTreeSet<&str>)> {
        let (policies, entities) = self.fixed.as_ref()?;
        if self.rules.is_empty() {
            return None;
        }
        let response = cedar_policy::Authorizer::new().is_authorized(request, policies, entities);
        if response.diagnostics().errors().next().is_some() {
            return None;
        }
        let held = response
            .diagnostics()
            .reason()
            .map(|id| {
                let position = self.fixed_rules.get(&id.to_string())?;
                self.rules.get(*position).map(|(rule, _)| rule.as_str())
            })
            .collect::<Option<BTreeSet<&str>>>()?;
        let permitted = response.decision() == cedar_policy::Decision::Allow;
        // A refusal no `permit` of theirs stands behind is theirs only when no other rule can
        // permit the action.
        (permitted || !held.is_empty() || !self.other_permit.contains(&subject))
            .then_some((permitted, held))
    }

    /// Whether the installed rule `rule` reads an entry, or `None` when it is not installed.
    #[cfg(feature = "egress-adapter")]
    pub(crate) fn reads(&self, rule: &str) -> Option<bool> {
        self.rules
            .iter()
            .find(|(installed, _)| installed == rule)
            .map(|(_, reads)| *reads)
    }

    /// Whether the fixed rules refuse `request`, of `subject`, whatever an entry answers: one of
    /// their `forbid`s holds, or none of their `permit`s does and no other rule may permit its
    /// action.
    #[cfg(feature = "egress-adapter")]
    pub(crate) fn refuses(
        &self,
        request: &cedar_policy::Request,
        subject: EnrichmentSubject,
    ) -> bool {
        let Some((policies, entities)) = &self.fixed else {
            return false;
        };
        let response = cedar_policy::Authorizer::new().is_authorized(request, policies, entities);
        response.decision() == cedar_policy::Decision::Deny
            && (response.diagnostics().reason().next().is_some()
                || !self.other_permit.contains(&subject))
    }

    /// Whether the stateless rules decide each of `requests`, one request with each answer its
    /// entries can give, or `None` where one could not be built, alike: the same `forbid`s hold or
    /// not, and the same `permit`s, with no rule that cannot be evaluated. It stops at the first
    /// request decided otherwise.
    #[cfg(feature = "egress-adapter")]
    pub(crate) fn alike(
        &self,
        requests: impl IntoIterator<Item = Option<cedar_policy::Request>>,
    ) -> bool {
        let (Some((forbids, permits)), Some((_, entities))) = (&self.exact, &self.fixed) else {
            return false;
        };
        let authorizer = cedar_policy::Authorizer::new();
        let verdicts = requests.into_iter().map(|request| {
            let request = request?;
            let forbidden = authorizer.is_authorized(&request, forbids, entities);
            let permitted = authorizer.is_authorized(&request, permits, entities);
            let faulted = forbidden.diagnostics().errors().next().is_some()
                || permitted.diagnostics().errors().next().is_some();
            (!faulted).then(|| {
                (
                    forbidden.diagnostics().reason().next().is_some(),
                    permitted.decision() == cedar_policy::Decision::Allow,
                )
            })
        });
        all_alike(verdicts)
    }
}

/// Whether every one of `verdicts` is present and equal to the first, read only up to the first
/// that is not.
#[cfg(feature = "egress-adapter")]
fn all_alike<T: PartialEq>(mut verdicts: impl Iterator<Item = Option<T>>) -> bool {
    let Some(Some(first)) = verdicts.next() else {
        return false;
    };
    verdicts.all(|verdict| verdict.as_ref() == Some(&first))
}

/// Every set of answers the entries of `subject` that a rule names in `read` can give, with each
/// other entry of `subject` unanswered, or `None` when there are none, or more than
/// [`MAXIMUM_ANSWER_SETS`].
///
/// An entry answers `answered: false` with no label, or `answered: true` with any subset of the
/// labels it declares, and Box drops every other label, so these are all its values.
#[cfg(feature = "egress-adapter")]
pub(crate) fn answer_sets(
    names: &EnrichmentNames,
    subject: EnrichmentSubject,
    read: &BTreeSet<String>,
) -> Option<Vec<EnrichmentFacts>> {
    let mut sets: Vec<Vec<(String, EnrichmentAnswer)>> = vec![Vec::new()];
    let mut any_read = false;
    for name in names.of(subject) {
        let values: Vec<EnrichmentAnswer> = if read.contains(name) {
            any_read = true;
            let labels: Vec<&String> = names.labels(name)?.iter().collect();
            let subsets = 1usize.checked_shl(u32::try_from(labels.len()).ok()?)?;
            if subsets >= MAXIMUM_ANSWER_SETS {
                return None;
            }
            std::iter::once(EnrichmentAnswer::unanswered_because(EnrichmentHow::Skipped))
                .chain((0..subsets).map(|subset| {
                    EnrichmentAnswer::answered(
                        labels
                            .iter()
                            .enumerate()
                            .filter(|(bit, _)| subset & (1 << bit) != 0)
                            .map(|(_, label)| (*label).clone()),
                    )
                }))
                .collect()
        } else {
            vec![EnrichmentAnswer::unanswered()]
        };
        if sets.len().checked_mul(values.len())? > MAXIMUM_ANSWER_SETS {
            return None;
        }
        sets = sets
            .into_iter()
            .flat_map(|set| {
                values.iter().map(move |value| {
                    let mut set = set.clone();
                    set.push((name.to_string(), value.clone()));
                    set
                })
            })
            .collect();
    }
    any_read.then(|| {
        sets.into_iter()
            .map(|set| set.into_iter().collect::<EnrichmentFacts>().declared(names))
            .collect()
    })
}

/// Each top-level `||` branch that reads no entry of the lone `when` condition of the lowered
/// `forbid` `est`, as a `forbid` of its own, which holds only where `est` holds whatever any entry
/// answers.
fn unread_branches(est: &Value) -> Vec<Value> {
    fn branches<'a>(node: &'a Value, out: &mut Vec<&'a Value>) {
        match node.get("||") {
            Some(either) => {
                branches(&either["left"], out);
                branches(&either["right"], out);
            }
            None => out.push(node),
        }
    }
    let Some([condition]) = est["conditions"].as_array().map(Vec::as_slice) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    if condition["kind"] == "when" {
        branches(&condition["body"], &mut found);
    }
    found
        .into_iter()
        .filter(|branch| !reads_enrichment(branch))
        .map(|branch| {
            let mut own = est.clone();
            own["conditions"] = serde_json::json!([{ "kind": "when", "body": branch }]);
            own
        })
        .collect()
}

/// Whether a read of `path` from `context` sees an entry: `input.enrichment…`, or a prefix of it.
fn reaches_enrichment(path: &[String]) -> bool {
    path.iter()
        .zip(["input", ENRICHMENT])
        .all(|(read, entry)| read == entry)
}

/// Whether a Cedar condition could see an entry: it reads `context`, `context.input`, or a path
/// under `context.input.enrichment`, or tests one of them with `has`.
fn reads_enrichment(node: &Value) -> bool {
    match node {
        Value::Array(items) => items.iter().any(reads_enrichment),
        Value::Object(fields) => {
            if let Some(path) = context_path(node) {
                return reaches_enrichment(&path);
            }
            // A `has` test on a path from `context` sees only the attribute it tests, so
            // `context.input has ip4` sees no entry and `context.input has enrichment` does.
            if let Some(test) = fields.get("has")
                && let Some(mut path) = test.get("left").and_then(context_path)
            {
                path.extend(test.get("attr").and_then(Value::as_str).map(str::to_string));
                return reaches_enrichment(&path);
            }
            fields.values().any(reads_enrichment)
        }
        _ => false,
    }
}

/// Each `net:connect` and `http:request` field path that the temporal predicates of each rule of
/// `expanded` read from history, by the rule's position.
fn temporal_paths(
    expanded: &[String],
    service: &dogwood_language::ServiceSchema,
) -> Vec<Vec<Vec<String>>> {
    let mut paths: Vec<Vec<Vec<String>>> = vec![Vec::new(); expanded.len()];
    for (ordinal, rule) in expanded.iter().enumerate() {
        if let Ok(parsed) = dogwood_language::ParsedPolicySet::parse(rule, service) {
            for policy in parsed.policies() {
                let mut predicates = Vec::new();
                for condition in policy.temporal_conditions() {
                    crate::dogwood::predicate_events(condition, &mut predicates);
                }
                paths[ordinal].extend(
                    predicates
                        .into_iter()
                        .filter(|predicate| {
                            predicate.namespace == ["Box", "Action"]
                                && (predicate.action == action::NET_CONNECT
                                    || predicate.action == action::HTTP_REQUEST)
                        })
                        .flat_map(|predicate| &predicate.args)
                        .map(|argument| argument.field_path()),
                );
            }
        }
    }
    paths
}

/// Each path from `context` that the temporal clauses of each rule of `expanded` read of the
/// current request, by the rule's position.
fn temporal_context_paths(
    expanded: &[String],
    service: &dogwood_language::ServiceSchema,
) -> Vec<Vec<Vec<String>>> {
    expanded
        .iter()
        .map(|rule| {
            let mut paths = Vec::new();
            if let Ok(parsed) = dogwood_language::ParsedPolicySet::parse(rule, service) {
                for policy in parsed.policies() {
                    for condition in policy.temporal_conditions() {
                        crate::dogwood::context_reads(condition, &mut paths);
                    }
                }
            }
            paths
        })
        .collect()
}

/// What the temporal predicates of a policy read of enrichment history.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct HistoryReads {
    /// Whether a predicate reads an entry of an earlier request, which Box must then ask about
    /// every host and body, because a skipped question would leave its answer out of the history
    /// that a later decision reads.
    pub(crate) request: bool,
    /// The entries a predicate reads from the output of an earlier response, which Box asks
    /// about each response before the workload receives it.
    pub(crate) response: BTreeSet<String>,
}

/// What the temporal predicates of `expanded` read from the history of earlier `net:connect` and
/// `http:request` events.
pub(crate) fn history_entries(
    expanded: &[String],
    base: &SchemaBase,
) -> Result<HistoryReads, PolicyError> {
    let mut reads = HistoryReads::default();
    if base.enrichment.is_empty() {
        return Ok(reads);
    }
    let service = crate::dogwood::service_schema()?;
    for path in temporal_paths(expanded, &service).iter().flatten() {
        let Ok(names) = parts_read(path, &base.enrichment) else {
            continue;
        };
        if path.first().map(String::as_str) == Some("output") {
            reads.response.extend(names);
        } else {
            reads.request |= !names.is_empty();
        }
    }
    Ok(reads)
}

/// Refuse `expanded` when a rule reads an entry no table declares, and return the declared entries
/// that some rule reads.
pub(crate) fn read_entries(
    expanded: &[String],
    base: &SchemaBase,
) -> Result<BTreeSet<String>, Refused> {
    // A rule names an entry only by spelling `enrichment`, and with no entry declared a read of the
    // whole input reaches none, so such a policy reads nothing here.
    if base.enrichment.is_empty() && !expanded.iter().any(|rule| rule.contains(ENRICHMENT)) {
        return Ok(BTreeSet::new());
    }
    let policy_schema = PolicySchema::from_cedarschema_str(&base.source()?)
        .map_err(|error| PolicyError::Schema(format!("dogwood action schema: {error}")))?;
    let service = crate::dogwood::service_schema()?;
    let mut paths = temporal_paths(expanded, &service);
    for (rule_paths, current) in paths
        .iter_mut()
        .zip(temporal_context_paths(expanded, &service))
    {
        rule_paths.extend(current);
    }
    for (ordinal, policy) in enriched_policies(expanded, &service, &policy_schema) {
        let est = policy.to_json().map_err(|error| {
            PolicyError::Schema(format!(
                "rule {} cannot be inspected at load: {error}",
                ordinal + 1
            ))
        })?;
        context_paths(&est["conditions"], &mut paths[ordinal]);
    }
    let mut undeclared: BTreeMap<Option<String>, Vec<usize>> = BTreeMap::new();
    let mut read: BTreeSet<String> = BTreeSet::new();
    for (ordinal, rule_paths) in paths.iter().enumerate() {
        for path in rule_paths {
            match parts_read(path, &base.enrichment) {
                Ok(names) => read.extend(names),
                Err(name) => note(undeclared.entry(name).or_default(), ordinal),
            }
        }
    }
    let findings: Vec<Finding> = undeclared
        .iter()
        .map(|(name, rules)| undeclared_entry(name.as_deref(), rules, expanded))
        .collect();
    if !findings.is_empty() {
        let text = findings
            .iter()
            .map(Finding::message)
            .collect::<Vec<_>>()
            .join("; ");
        return Err(Refused::new(PolicyError::Schema(text), findings));
    }
    Ok(read)
}

/// Each stateless policy of `expanded` that decides `net:connect` or `http:request`, with its
/// rule's position: lowered together, since one lowering costs far more than the rules it lowers,
/// or one rule at a time when one of them does not lower, as a rule waiting for a tool schema does.
fn enriched_policies(
    expanded: &[String],
    service: &dogwood_language::ServiceSchema,
    policy_schema: &PolicySchema,
) -> Vec<(usize, cedar_policy::Policy)> {
    let stateless: Vec<String> = expanded
        .iter()
        .map(|rule| crate::dogwood::without_temporal(rule))
        .collect();
    let lower = |text: &str| {
        dogwood_language::ParsedPolicySet::parse(text, service)
            .ok()
            .and_then(|parsed| parsed.lower(policy_schema).ok())
    };
    let together = lower(&stateless.join("\n")).and_then(|lowered| {
        lowered
            .as_cedar()
            .policies()
            .filter(decides_enriched)
            .map(|policy| {
                let rule = lowered.rule_ref(policy.id().as_ref())?;
                Some((rule.rule_index, policy.clone()))
            })
            .collect::<Option<Vec<_>>>()
    });
    together.unwrap_or_else(|| {
        stateless
            .iter()
            .enumerate()
            .flat_map(|(ordinal, rule)| {
                lower(rule).into_iter().flat_map(move |lowered| {
                    lowered
                        .as_cedar()
                        .policies()
                        .filter(decides_enriched)
                        .map(|policy| (ordinal, policy.clone()))
                        .collect::<Vec<_>>()
                })
            })
            .collect()
    })
}

/// Add the rule `ordinal` to `rules` once.
fn note(rules: &mut Vec<usize>, ordinal: usize) {
    if !rules.contains(&ordinal) {
        rules.push(ordinal);
    }
}

/// Whether a lowered rule's head admits the action `action`.
fn decides(policy: &cedar_policy::Policy, action: &str) -> bool {
    let named = |uid: &cedar_policy::EntityUid| {
        uid.type_name().to_string() == "Box::Action" && uid.id().unescaped() == action
    };
    match policy.action_constraint() {
        cedar_policy::ActionConstraint::Any => true,
        cedar_policy::ActionConstraint::Eq(uid) => named(&uid),
        cedar_policy::ActionConstraint::In(uids) => uids.iter().any(named),
    }
}

/// Whether a lowered rule's head admits `net:connect` or `http:request`, the actions whose input
/// holds `enrichment`, so that a tool input of that name is not read as an entry.
fn decides_enriched(policy: &&cedar_policy::Policy) -> bool {
    [action::NET_CONNECT, action::HTTP_REQUEST]
        .into_iter()
        .any(|action| decides(policy, action))
}

/// Refuse a reload whose rules read other entries than the running policy's, because the box asks
/// only the helpers of the entries its rules read at open, and disclosed which.
pub(crate) fn refuse_changed_reads(
    running: &BTreeSet<String>,
    reloaded: &BTreeSet<String>,
) -> Result<(), PolicyError> {
    if running == reloaded {
        return Ok(());
    }
    let tables = |names: &BTreeSet<String>| {
        if names.is_empty() {
            return "none".to_string();
        }
        names
            .iter()
            .map(|name| format!("[{ENRICHMENT}.{name}]"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    Err(PolicyError::Schema(format!(
        "a reload cannot change which [{ENRICHMENT}.<name>] tables a rule reads: the running \
         policy reads {}, and this one reads {}; restart the box to apply it",
        tables(running),
        tables(reloaded)
    )))
}

/// The rules at `rules`, as findings reference them and as their message names them.
fn named_rules(rules: &[usize], expanded: &[String]) -> (Vec<RuleRef>, String) {
    let refs = rules
        .iter()
        .map(|ordinal| {
            RuleRef::new(
                *ordinal,
                expanded
                    .get(*ordinal)
                    .and_then(|source| annotated_id(source)),
            )
        })
        .collect();
    let named = rules
        .iter()
        .map(|ordinal| {
            let source = expanded.get(*ordinal).map_or("", String::as_str);
            format!(
                "{} (rule {})",
                crate::dogwood::parsed_rule_name(source, annotated_id(source).as_deref()),
                ordinal + 1
            )
        })
        .collect::<Vec<_>>()
        .join(" and ");
    (refs, named)
}

/// The finding for an entry, or with `None` the whole record, that `rules` read and no table
/// declares.
fn undeclared_entry(name: Option<&str>, rules: &[usize], expanded: &[String]) -> Finding {
    let (refs, named) = named_rules(rules, expanded);
    let verb = if rules.len() == 1 { "reads" } else { "read" };
    let text = match name {
        Some(name) => format!(
            "{named} {verb} context.input.{ENRICHMENT}.{name}, but the box declares no \
             [{ENRICHMENT}.{name}] table; declare the table, or read an entry the box declares"
        ),
        None => format!(
            "{named} {verb} context.input.{ENRICHMENT}, but the box declares no \
             [{ENRICHMENT}.<name>] table"
        ),
    };
    Finding::new(text).with_rules(refs)
}

/// The entries that one read of `context.<path>` reaches, or the entry it names that no table
/// declares, which is `None` for the whole record of a box that declares none.
///
/// A request's `input` holds the host and body entries, and a response's `output` holds the
/// response entries, which only a temporal pattern reads.
fn parts_read(path: &[String], names: &EnrichmentNames) -> Result<Vec<String>, Option<String>> {
    let segments: Vec<&str> = path.iter().map(String::as_str).collect();
    let (group, rest) = match segments.as_slice() {
        [] => return Ok(names.iter().map(str::to_string).collect()),
        [group @ ("input" | "output"), rest @ ..] => (*group, rest),
        _ => return Ok(Vec::new()),
    };
    let holds = |name: &str| {
        if group == "output" {
            names.asks(name, EnrichmentSubject::Response)
        } else {
            names.asks(name, EnrichmentSubject::Host) || names.asks(name, EnrichmentSubject::Body)
        }
    };
    match rest {
        [ENRICHMENT] if names.is_empty() => Err(None),
        [] | [ENRICHMENT] => Ok(names
            .iter()
            .filter(|name| holds(name))
            .map(str::to_string)
            .collect()),
        [ENRICHMENT, name, ..] if !holds(name) => Err(Some((*name).to_string())),
        [ENRICHMENT, name, ..] => Ok(vec![(*name).to_string()]),
        _ => Ok(Vec::new()),
    }
}

/// The path a node reads from `context`, when it is an attribute chain that starts there.
fn context_path(node: &Value) -> Option<Vec<String>> {
    if node.get("Var").and_then(Value::as_str) == Some("context") {
        return Some(Vec::new());
    }
    let access = node.get(".")?;
    let mut path = context_path(access.get("left")?)?;
    path.push(access.get("attr")?.as_str()?.to_string());
    Some(path)
}

/// Every read of a value from `context` in a Cedar condition, each the longest chain that reads
/// it; a `has` test reads none.
fn context_paths(node: &Value, out: &mut Vec<Vec<String>>) {
    match node {
        Value::Array(items) => items.iter().for_each(|item| context_paths(item, out)),
        Value::Object(fields) => {
            if let Some(path) = context_path(node) {
                out.push(path);
                return;
            }
            // A `has` test reads no value, so only a read inside its left side counts.
            if let Some(test) = fields.get("has") {
                if let Some(left) = test.get("left").filter(|left| context_path(left).is_none()) {
                    context_paths(left, out);
                }
                return;
            }
            fields.values().for_each(|value| context_paths(value, out));
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::{AnswerScreen, EnrichmentHow};
    use crate::schema::{SchemaBase, composed_action_schema};

    /// Each way Box comes by an answer is spelled in a record as the telemetry page documents.
    #[test]
    fn each_how_is_spelled_as_documented() {
        let spelled = [
            (EnrichmentHow::Asked, "asked"),
            (EnrichmentHow::Cached, "cache"),
            (EnrichmentHow::Skipped, "skipped"),
            (EnrichmentHow::Address, "address"),
            (EnrichmentHow::Unread, "unread"),
            (EnrichmentHow::Timeout, "timeout"),
            (EnrichmentHow::Error, "error"),
            (EnrichmentHow::Down, "down"),
            (EnrichmentHow::Busy, "busy"),
            (EnrichmentHow::Large, "large"),
            (EnrichmentHow::Streamed, "streamed"),
            (EnrichmentHow::Encoded, "encoded"),
            (EnrichmentHow::Partial, "partial"),
        ];
        for (how, spelling) in spelled {
            assert_eq!(how.as_str(), spelling);
        }
    }

    /// The exact screen lists at most 512 answer sets: an entry with eight labels gives 257, and
    /// one with nine, or two with eight, give too many, so the screen falls back to the branch check.
    #[cfg(feature = "egress-adapter")]
    #[test]
    fn answer_sets_stop_at_the_cap() {
        use super::{EnrichmentNames, EnrichmentSubject, answer_sets};
        let labels = |count: usize| (0..count).map(|label| format!("l{label}")).collect();
        let entries = |declared: &[(&str, usize)]| {
            EnrichmentNames::new(declared.iter().map(|(name, count)| {
                ((*name).to_string(), EnrichmentSubject::Body, labels(*count))
            }))
            .expect("the names are valid")
        };
        let read = |names: &[&str]| names.iter().map(|name| (*name).to_string()).collect();
        let sets = |declared: &[(&str, usize)], names: &[&str]| {
            answer_sets(&entries(declared), EnrichmentSubject::Body, &read(names))
                .map(|sets| sets.len())
        };
        assert_eq!(sets(&[("a", 8)], &["a"]), Some(257));
        assert_eq!(sets(&[("a", 9)], &["a"]), None);
        assert_eq!(sets(&[("a", 8), ("b", 8)], &["a", "b"]), None);
        assert_eq!(sets(&[("a", 8), ("b", 8)], &["a"]), Some(257));
    }

    /// The exact screen stops reading verdicts at the first one that differs or is missing, so an
    /// answer that matters is not followed by an evaluation of every remaining answer set.
    #[cfg(feature = "egress-adapter")]
    #[test]
    fn the_exact_screen_stops_at_the_first_differing_verdict() {
        use super::all_alike;
        let unread = || std::iter::from_fn(|| -> Option<Option<u8>> { panic!("read past") });
        assert!(!all_alike(
            [Some(1), Some(1), Some(2)].into_iter().chain(unread())
        ));
        assert!(!all_alike([Some(1), None].into_iter().chain(unread())));
        assert!(!all_alike([None].into_iter().chain(unread())));
        assert!(all_alike([Some(1), Some(1)].into_iter()));
        assert!(!all_alike(std::iter::empty::<Option<u8>>()));
    }

    /// Rules the screen cannot sort leave every name to the helpers, and the box says so.
    #[test]
    fn rules_the_screen_cannot_sort_are_disclosed() {
        let served = composed_action_schema(&SchemaBase::default(), &[])
            .expect("the schema composes")
            .cedar;
        let mut output = Vec::new();
        AnswerScreen::of(
            &["permit (principal, action, resource);".to_string()],
            "not a schema",
            &served,
            &mut output,
        );
        let text = String::from_utf8(output).expect("UTF-8");
        assert!(
            text.starts_with("strands-box: note[B0217]: Box cannot tell which requests")
                && text.contains("connects to and every body it sends."),
            "{text}"
        );
    }
}
