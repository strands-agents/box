//! `[enrichment.<name>]`: the helper program Box asks about what the workload is about to do, so
//! that policy can decide on its answer as `context.input.enrichment.<name>`.
//!
//! | Type | Is |
//! |---|---|
//! | [`EnrichmentEntry`] | one `[enrichment.<name>]` table, as the operator writes it |
//! | [`Subject`] | what Box asks the helper about |
//! | [`Confidence`] | how sure a helper is of one label |

use std::collections::{BTreeMap, BTreeSet};
use std::ops::RangeInclusive;
use std::path::Path;
use std::time::Duration;

use policy::EnrichmentNames;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::secret_source::{ProtectedPath, ProtectionOwner};
use crate::error::ConfigError;

/// The one protocol a helper speaks.
pub(crate) const PROTOCOL: &str = "box.enrichment.v1";

/// The most labels one entry may declare, so that every answer an entry can give stays few enough
/// to list.
pub(crate) const MAXIMUM_LABELS: usize = 8;

/// The longest label.
const MAXIMUM_LABEL: usize = 32;

/// The longest body Box asks a body entry's helper about when its table names no
/// `max-body-bytes`.
const DEFAULT_BODY_BYTES: usize = 64 * 1024;

/// The longest body a table may name, the most the egress gateway holds before policy decides.
const MAXIMUM_BODY_BYTES: usize = 16 * 1024 * 1024;

/// What Box asks a helper about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Subject {
    /// The DNS name of each host the workload connects to, before `net:connect` is decided.
    Host,
    /// The body of each HTTP request the workload sends, before `http:request` is decided.
    Body,
    /// The body of each HTTP response, before the workload receives it and after `http:request`
    /// is decided, which only a temporal rule reads.
    Response,
}

impl Subject {
    /// The subject as `box.toml` and the protocol spell it.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Body => "body",
            Self::Response => "response",
        }
    }

    /// The subject as the policy engine names it.
    pub(crate) fn of_policy(self) -> policy::EnrichmentSubject {
        match self {
            Self::Host => policy::EnrichmentSubject::Host,
            Self::Body => policy::EnrichmentSubject::Body,
            Self::Response => policy::EnrichmentSubject::Response,
        }
    }

    /// Whether this subject is a body, of a request or a response.
    pub(crate) fn is_body(self) -> bool {
        matches!(self, Self::Body | Self::Response)
    }
}

/// `subject` as one subject or a list of them.
#[derive(Deserialize)]
#[serde(untagged)]
enum Subjects {
    One(Subject),
    Many(Vec<Subject>),
}

fn subjects<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<Subject>, D::Error> {
    Ok(match Subjects::deserialize(deserializer)? {
        Subjects::One(subject) => vec![subject],
        Subjects::Many(subjects) => subjects,
    })
}

fn spell_subjects<S: Serializer>(subjects: &[Subject], serializer: S) -> Result<S::Ok, S::Error> {
    match subjects {
        [one] => one.serialize(serializer),
        many => many.serialize(serializer),
    }
}

/// How sure a helper is of one label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    /// The confidence a helper's answer names, spelled `HIGH`, `MEDIUM`, or `LOW`.
    pub(crate) fn of_answer(text: &str) -> Option<Self> {
        match text {
            "HIGH" => Some(Self::High),
            "MEDIUM" => Some(Self::Medium),
            "LOW" => Some(Self::Low),
            _ => None,
        }
    }
}

/// One `[enrichment.<name>]` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub(crate) struct EnrichmentEntry {
    /// The version of the contract between Box and the helper, which must be [`PROTOCOL`].
    pub(crate) protocol: String,
    /// The helper, as an absolute path, then its arguments.
    pub(crate) command: Vec<String>,
    /// What Box asks the helper about: one subject, or `body` and `response` together, so one
    /// helper labels both directions.
    #[serde(
        rename = "subject",
        deserialize_with = "subjects",
        serialize_with = "spell_subjects"
    )]
    pub(crate) subjects: Vec<Subject>,
    /// The labels the helper may give; no other label reaches policy.
    pub(crate) labels: Vec<String>,
    /// The least confidence of a label that reaches policy.
    #[serde(default = "default_confidence")]
    pub(crate) min_confidence: Confidence,
    /// How long Box waits for one answer.
    #[serde(
        default = "default_timeout",
        deserialize_with = "timeout",
        serialize_with = "spell"
    )]
    pub(crate) timeout: Duration,
    /// How long Box waits for the helper to say it is ready.
    #[serde(
        default = "default_start_timeout",
        deserialize_with = "start_timeout",
        serialize_with = "spell"
    )]
    pub(crate) start_timeout: Duration,
    /// How long Box keeps an answer at most, whatever the helper says it holds.
    #[serde(
        default = "default_max_age",
        deserialize_with = "max_age",
        serialize_with = "spell"
    )]
    pub(crate) max_age: Duration,
    /// The operator's variables that the helper receives.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) pass_env: Vec<String>,
    /// The paths that the helper reads, which no grant may reach.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) reads: Vec<String>,
    /// The longest body Box asks a body entry's helper about; a longer one reads unanswered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) max_body_bytes: Option<usize>,
    /// The hosts whose request and response bodies Box never asks this entry about, nor holds,
    /// such as the model's own endpoint.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) skip_hosts: Vec<String>,
}

/// Whether `hosts`, such as an entry's `skip-hosts`, names `host`, ignoring case and a trailing
/// dot.
pub(crate) fn names_host(hosts: &[String], host: &str) -> bool {
    let host = host.trim_end_matches('.');
    hosts.iter().any(|named| named.eq_ignore_ascii_case(host))
}

impl EnrichmentEntry {
    /// Whether Box asks this entry's helper about `subject`.
    pub(crate) fn asks(&self, subject: Subject) -> bool {
        self.subjects.contains(&subject)
    }

    /// Whether Box asks this entry's helper about a request or response body.
    pub(crate) fn reads_bodies(&self) -> bool {
        self.subjects.iter().any(|subject| subject.is_body())
    }

    /// The longest body Box asks this entry's helper about.
    pub(crate) fn body_limit(&self) -> usize {
        self.max_body_bytes.unwrap_or(DEFAULT_BODY_BYTES)
    }
}

fn default_confidence() -> Confidence {
    Confidence::Low
}

fn default_timeout() -> Duration {
    Duration::from_millis(500)
}

fn default_start_timeout() -> Duration {
    Duration::from_secs(10)
}

fn default_max_age() -> Duration {
    Duration::from_secs(3600)
}

fn timeout<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Duration, D::Error> {
    bounded(
        deserializer,
        "timeout",
        Duration::from_millis(1)..=Duration::from_secs(30),
        "500ms",
    )
}

fn start_timeout<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Duration, D::Error> {
    bounded(
        deserializer,
        "start-timeout",
        Duration::from_millis(1)..=Duration::from_secs(600),
        "10s",
    )
}

fn max_age<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Duration, D::Error> {
    bounded(
        deserializer,
        "max-age",
        Duration::from_secs(1)..=Duration::from_secs(3600),
        "1h",
    )
}

/// The duration key `key`: a whole number and `ms`, `s`, `m`, or `h` within `bounds`, or a refusal
/// that names the key.
fn bounded<'de, D: Deserializer<'de>>(
    deserializer: D,
    key: &str,
    bounds: RangeInclusive<Duration>,
    example: &str,
) -> Result<Duration, D::Error> {
    let found = match toml::Value::deserialize(deserializer)? {
        toml::Value::String(text) => match duration(&text) {
            Some(duration) if bounds.contains(&duration) => return Ok(duration),
            _ => format!("{text:?}"),
        },
        number @ (toml::Value::Integer(_) | toml::Value::Float(_)) => {
            format!("the bare number {number}")
        }
        other => other.to_string(),
    };
    Err(D::Error::custom(format!(
        "{key} must be a whole number followed by ms, s, m, or h, from {} to {}, such as \
         {example:?}; found {found}",
        spelled(*bounds.start()),
        spelled(*bounds.end())
    )))
}

/// `text` as a whole number followed by `ms`, `s`, `m`, or `h`.
pub(crate) fn duration(text: &str) -> Option<Duration> {
    let digits = text.trim_end_matches(|character: char| character.is_ascii_alphabetic());
    let count = digits
        .bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| digits.parse::<u64>().ok())??;
    match &text[digits.len()..] {
        "ms" => Some(Duration::from_millis(count)),
        "s" => Some(Duration::from_secs(count)),
        "m" => count.checked_mul(60).map(Duration::from_secs),
        "h" => count.checked_mul(3600).map(Duration::from_secs),
        _ => None,
    }
}

/// `duration` in the largest unit that spells it whole.
pub(crate) fn spelled(duration: Duration) -> String {
    let milliseconds = duration.as_millis();
    if milliseconds.is_multiple_of(3_600_000) {
        format!("{}h", milliseconds / 3_600_000)
    } else if milliseconds.is_multiple_of(60_000) {
        format!("{}m", milliseconds / 60_000)
    } else if milliseconds.is_multiple_of(1_000) {
        format!("{}s", milliseconds / 1_000)
    } else {
        format!("{milliseconds}ms")
    }
}

fn spell<S: Serializer>(duration: &Duration, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&spelled(*duration))
}

/// The validated names of `entries`.
pub(crate) fn names(
    entries: &BTreeMap<String, EnrichmentEntry>,
) -> Result<EnrichmentNames, ConfigError> {
    EnrichmentNames::new(entries.iter().flat_map(|(name, entry)| {
        entry
            .subjects
            .iter()
            .map(|subject| (name.clone(), subject.of_policy(), entry.labels.clone()))
    }))
    .map_err(|error| ConfigError::Enrichment {
        name: refused_entry(entries, error.name()).to_string(),
        reason: error.to_string(),
    })
}

/// The entry that `refused` names or, for a refused label, the first entry in validation order that
/// declares it, so the refusal names a table the configuration has.
fn refused_entry<'a>(entries: &'a BTreeMap<String, EnrichmentEntry>, refused: &'a str) -> &'a str {
    if entries.contains_key(refused) {
        return refused;
    }
    entries
        .iter()
        .find(|(_, entry)| entry.labels.iter().any(|label| label == refused))
        .map_or(refused, |(name, _)| name.as_str())
}

/// Whether `label` is a lowercase identifier: a letter, then letters, digits, or `_`.
fn is_label(label: &str) -> bool {
    let mut characters = label.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_lowercase())
        && characters.all(|character| {
            character.is_ascii_lowercase() || character.is_ascii_digit() || character == '_'
        })
        && label.len() <= MAXIMUM_LABEL
}

/// Whether `host` is a DNS name of letters, digits, `-`, and `.`, which a `skip-hosts` entry is.
fn is_host_name(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric() || character == '-')
        })
}

/// Refuse an entry no run could honor, and return the validated names.
pub(super) fn validate(
    entries: &BTreeMap<String, EnrichmentEntry>,
) -> Result<EnrichmentNames, ConfigError> {
    let names = names(entries)?;
    for (name, entry) in entries {
        refuse_command(entry)
            .and_then(|()| refuse_labels(entry))
            .and_then(|()| refuse_pass_env(entry))
            .and_then(|()| refuse_subjects(entry))
            .and_then(|()| refuse_body_keys(entry))
            .and_then(|()| refuse_reads(entry))
            .map_err(|reason| ConfigError::Enrichment {
                name: name.clone(),
                reason,
            })?;
    }
    Ok(names)
}

/// Refuse a protocol other than [`PROTOCOL`], and a command that is empty, names a relative
/// program, or holds a control character.
fn refuse_command(entry: &EnrichmentEntry) -> Result<(), String> {
    if entry.protocol != PROTOCOL {
        return Err(format!(
            "names protocol {:?}; write `protocol = {PROTOCOL:?}`",
            entry.protocol
        ));
    }
    match entry.command.first() {
        None => return Err("has an empty command".to_string()),
        Some(program) if !Path::new(program).is_absolute() => {
            return Err(format!(
                "names the program {program:?}; write its absolute path, because Box searches no \
                 PATH for a helper"
            ));
        }
        Some(_) => {}
    }
    if entry
        .command
        .iter()
        .any(|word| word.chars().any(char::is_control))
    {
        return Err(
            "has a control character in its command; write the command without one".to_string(),
        );
    }
    Ok(())
}

/// Refuse no labels, more than [`MAXIMUM_LABELS`], and a label named twice or not spelled as one.
fn refuse_labels(entry: &EnrichmentEntry) -> Result<(), String> {
    if entry.labels.is_empty() || entry.labels.len() > MAXIMUM_LABELS {
        return Err(format!(
            "labels names {} labels; name from 1 to {MAXIMUM_LABELS}, the labels a rule reads",
            entry.labels.len()
        ));
    }
    let mut seen = BTreeSet::new();
    match entry
        .labels
        .iter()
        .find(|label| !is_label(label) || !seen.insert(label.as_str()))
    {
        Some(label) => Err(format!(
            "labels names {label:?} more than once, or it is not a lowercase letter then at most \
             {} lowercase letters, digits, or '_'",
            MAXIMUM_LABEL - 1
        )),
        None => Ok(()),
    }
}

/// The loader variables Box refuses in `pass-env` beyond those it refuses a workload.
const LOADER_VARIABLES: [&str; 2] = ["NODE_PATH", "RUBYLIB"];

/// Refuse a `pass-env` entry that is not a variable name, that names `PATH`, `HOME`, or
/// `PYTHONNOUSERSITE`, or that names a loader variable.
fn refuse_pass_env(entry: &EnrichmentEntry) -> Result<(), String> {
    for variable in &entry.pass_env {
        if variable.is_empty()
            || !variable
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '_')
        {
            return Err(format!(
                "pass-env names {variable:?}, which is not a variable name"
            ));
        }
        if matches!(variable.as_str(), "PATH" | "HOME" | "PYTHONNOUSERSITE") {
            return Err(format!(
                "pass-env names {variable}, which every helper receives from Box"
            ));
        }
        if super::env::loader_hook(variable) || LOADER_VARIABLES.contains(&variable.as_str()) {
            return Err(format!(
                "pass-env names {variable}, which makes a program load code; name the program, \
                 or a wrapper that sets it, in `command`"
            ));
        }
    }
    Ok(())
}

/// Refuse subjects that are empty, name one twice, or name `host` with another.
fn refuse_subjects(entry: &EnrichmentEntry) -> Result<(), String> {
    let mut subjects = BTreeSet::new();
    if entry.subjects.is_empty()
        || !entry
            .subjects
            .iter()
            .all(|subject| subjects.insert(subject.as_str()))
        || (entry.asks(Subject::Host) && entry.subjects.len() > 1)
    {
        return Err(
            "names its subjects empty, twice, or `host` with another; write `subject = \
             \"host\"`, `\"body\"`, `\"response\"`, or `[\"body\", \"response\"]`"
                .to_string(),
        );
    }
    Ok(())
}

/// Refuse `max-body-bytes` and `skip-hosts` on a table that reads no body, a `max-body-bytes`
/// beyond [`MAXIMUM_BODY_BYTES`], and a `skip-hosts` entry named twice or not a DNS name.
fn refuse_body_keys(entry: &EnrichmentEntry) -> Result<(), String> {
    match (entry.reads_bodies(), entry.max_body_bytes) {
        (false, Some(_)) => {
            return Err(
                "names max-body-bytes, which only a table whose subject is `body` or `response` \
                 reads"
                    .to_string(),
            );
        }
        (true, Some(bytes)) if !(1..=MAXIMUM_BODY_BYTES).contains(&bytes) => {
            return Err(format!(
                "names max-body-bytes = {bytes}; name from 1 to {MAXIMUM_BODY_BYTES}, the most \
                 the egress gateway holds of a body before policy decides"
            ));
        }
        _ => {}
    }
    if !entry.skip_hosts.is_empty() && !entry.reads_bodies() {
        return Err(
            "names skip-hosts, which only a table whose subject is `body` or `response` reads"
                .to_string(),
        );
    }
    let mut skipped = BTreeSet::new();
    match entry
        .skip_hosts
        .iter()
        .find(|host| !is_host_name(host) || !skipped.insert(host.to_ascii_lowercase()))
    {
        Some(host) => Err(format!(
            "names skip-hosts entry {host:?}, which is not a DNS name such as \
             \"model.example.com\", or names it twice"
        )),
        None => Ok(()),
    }
}

/// Refuse a `reads` entry that Box cannot protect.
fn refuse_reads(entry: &EnrichmentEntry) -> Result<(), String> {
    match entry
        .reads
        .iter()
        .find_map(|path| super::secret_source::unprotectable(path).map(|advice| (path, advice)))
    {
        Some((path, advice)) => Err(format!(
            "`reads` entry {path:?} is not a path that Box can protect; {advice}"
        )),
        None => Ok(()),
    }
}

/// Each `reads` entry of `entries`, which no grant may reach.
pub(crate) fn protected_paths(entries: &BTreeMap<String, EnrichmentEntry>) -> Vec<ProtectedPath> {
    entries
        .iter()
        .flat_map(|(name, entry)| {
            entry.reads.iter().map(move |path| ProtectedPath {
                scheme: name.clone(),
                owner: ProtectionOwner::EnrichmentHelper,
                list: "reads",
                entry: path.clone(),
            })
        })
        .collect()
}

/// The tables each `[enrichment.<name>]` test loads.
#[cfg(test)]
pub(crate) mod tests {
    use std::path::Path;

    use super::super::ConfigFile;
    use super::Subject;
    use crate::error::ConfigError;

    /// One table whose helper is `/bin/cat`, which a parse never runs.
    pub(crate) const TABLE: &str = "[enrichment.threat]\nprotocol = \"box.enrichment.v1\"\n\
                         command = [\"/bin/cat\"]\nsubject = \"host\"\nlabels = [\"malware\"]\n\
                         min-confidence = \"high\"\n";

    fn parsed(extra: &str) -> Result<ConfigFile, ConfigError> {
        ConfigFile::parse(
            &format!("name = \"test\"\nbox_dir = \"/var/lib/box\"\n{extra}"),
            Path::new("box.toml"),
        )
    }

    #[test]
    fn an_unknown_key_in_the_table_is_refused() {
        parsed(TABLE).expect("the table loads");
        assert!(matches!(
            parsed(&format!("{TABLE}colour = \"red\"\n")),
            Err(ConfigError::Parse { .. })
        ));
    }

    /// A duration is a whole number and a unit within its key's bounds; anything else is refused
    /// by the key's name.
    #[test]
    fn a_duration_is_a_whole_number_and_a_unit_within_its_bounds() {
        let entry = |extra: &str| -> Result<super::EnrichmentEntry, ConfigError> {
            parsed(&format!("{TABLE}{extra}")).map(|config| config.enrichment["threat"].clone())
        };
        let defaults = entry("").expect("the defaults load");
        assert_eq!(defaults.timeout, std::time::Duration::from_millis(500));
        assert_eq!(defaults.start_timeout, std::time::Duration::from_secs(10));
        assert_eq!(defaults.max_age, std::time::Duration::from_secs(3600));
        let spelled = entry("timeout = \"30s\"\nmax-age = \"1h\"\nstart-timeout = \"10m\"\n")
            .expect("the bounds load");
        assert_eq!(spelled.timeout, std::time::Duration::from_secs(30));
        assert_eq!(spelled.start_timeout, std::time::Duration::from_secs(600));
        for (extra, key) in [
            ("timeout = \"1.5s\"\n", "timeout"),
            ("timeout = \"+5s\"\n", "timeout"),
            ("timeout = \"0ms\"\n", "timeout"),
            ("timeout = \"500\"\n", "timeout"),
            ("timeout = 500\n", "timeout"),
            ("timeout = \"31s\"\n", "timeout"),
            ("max-age = \"500ms\"\n", "max-age"),
            ("max-age = \"2h\"\n", "max-age"),
            ("start-timeout = \"11m\"\n", "start-timeout"),
        ] {
            let error = entry(extra).expect_err("the duration is refused");
            assert!(
                error.to_string().contains(&format!(
                    "{key} must be a whole number followed by ms, s, m, or h"
                )),
                "{extra}: {error}"
            );
        }
    }

    /// The least confidence is spelled in lowercase in `box.toml`.
    #[test]
    fn min_confidence_is_lowercase() {
        assert!(parsed(&TABLE.replace("\"high\"", "\"low\"")).is_ok());
        assert!(matches!(
            parsed(&TABLE.replace("\"high\"", "\"HIGH\"")),
            Err(ConfigError::Parse { .. })
        ));
    }

    #[test]
    fn a_table_no_run_could_honor_is_refused() {
        let labels = |count: usize| {
            let labels: Vec<String> = (0..count).map(|label| format!("\"l{label}\"")).collect();
            TABLE.replace("[\"malware\"]", &format!("[{}]", labels.join(", ")))
        };
        parsed(&labels(super::MAXIMUM_LABELS)).expect("8 labels load");
        for (extra, says) in [
            (TABLE.replace("threat", "Threat"), "[enrichment.Threat]"),
            (
                TABLE.replace("[\"malware\"]", "[]"),
                "labels names 0 labels",
            ),
            (labels(super::MAXIMUM_LABELS + 1), "labels names 9 labels"),
            (
                TABLE.replace("[\"malware\"]", "[\"malware\", \"malware\"]"),
                "more than once",
            ),
            (TABLE.replace("[\"malware\"]", "[\"Malware\"]"), "lowercase"),
            (TABLE.replace("[\"malware\"]", "[\"\"]"), "lowercase"),
            (TABLE.replace("box.enrichment.v1", "v2"), "protocol"),
            (TABLE.replace("[\"/bin/cat\"]", "[]"), "an empty command"),
            (TABLE.replace("/bin/cat", "cat"), "absolute path"),
            (
                TABLE.replace("/bin/cat", "/bin/cat\\u0007"),
                "control character",
            ),
            (
                TABLE.replace("[\"malware\"]", &format!("[\"l{}\"]", "a".repeat(32))),
                "lowercase",
            ),
            (
                format!("{TABLE}pass-env = [\"HOME\"]\n"),
                "pass-env names HOME",
            ),
            (
                format!("{TABLE}pass-env = [\"PATH\"]\n"),
                "pass-env names PATH",
            ),
            (
                format!("{TABLE}pass-env = [\"PYTHONNOUSERSITE\"]\n"),
                "pass-env names PYTHONNOUSERSITE",
            ),
            (
                format!("{TABLE}pass-env = [\"PYTHONPATH\"]\n"),
                "pass-env names PYTHONPATH, which makes a program load code",
            ),
            (
                format!("{TABLE}pass-env = [\"LD_PRELOAD\"]\n"),
                "pass-env names LD_PRELOAD, which makes a program load code",
            ),
            (
                format!("{TABLE}pass-env = [\"DYLD_INSERT_LIBRARIES\"]\n"),
                "pass-env names DYLD_INSERT_LIBRARIES, which makes a program load code",
            ),
            (
                format!("{TABLE}pass-env = [\"NODE_OPTIONS\"]\n"),
                "pass-env names NODE_OPTIONS, which makes a program load code",
            ),
            (
                format!("{TABLE}pass-env = [\"BASH_ENV\"]\n"),
                "pass-env names BASH_ENV, which makes a program load code",
            ),
            (
                format!("{TABLE}pass-env = [\"RUBYLIB\"]\n"),
                "pass-env names RUBYLIB, which makes a program load code",
            ),
            (
                format!("{TABLE}pass-env = [\"NODE_PATH\"]\n"),
                "pass-env names NODE_PATH, which makes a program load code",
            ),
            (
                format!("{TABLE}pass-env = [\"A-B\"]\n"),
                "not a variable name",
            ),
            (format!("{TABLE}reads = [\"relative\"]\n"), "`reads` entry"),
            (
                TABLE.replace("[\"malware\"]", "[\"answered\"]"),
                "says whether the helper answered",
            ),
            (TABLE.replace("[\"malware\"]", "[\"if\"]"), "reserved word"),
            (
                TABLE.replace("subject = \"host\"", "subject = [\"host\", \"body\"]"),
                "`host` with another",
            ),
            (
                TABLE.replace("subject = \"host\"", "subject = [\"body\", \"body\"]"),
                "twice",
            ),
            (TABLE.replace("subject = \"host\"", "subject = []"), "empty"),
        ] {
            let error = parsed(&extra).expect_err("the table is refused");
            assert!(
                matches!(error, ConfigError::Enrichment { .. }) && error.to_string().contains(says),
                "{extra}: {error}"
            );
        }
    }

    /// A refused label names the table that declares it, never a table named after the label.
    #[test]
    fn a_refused_label_names_its_table() {
        for label in ["if", "answered", "Malware"] {
            let error = parsed(&format!(
                "[enrichment.alpha]\nprotocol = \"box.enrichment.v1\"\ncommand = [\"/bin/cat\"]\n\
                 subject = \"host\"\nlabels = [\"dga\"]\n{}",
                TABLE.replace("[\"malware\"]", &format!("[\"{label}\"]"))
            ))
            .expect_err("the label is refused");
            match &error {
                ConfigError::Enrichment { name, .. } => assert_eq!(name, "threat", "{error}"),
                other => panic!("{label}: an enrichment refusal, not {other}"),
            }
            assert!(error.to_string().contains("[enrichment.threat]"), "{error}");
        }
    }

    /// One table asks one helper about request and response bodies, and its record spells the
    /// subjects as it was written.
    #[test]
    fn one_table_labels_request_and_response_bodies() {
        let both = TABLE.replace("subject = \"host\"", "subject = [\"body\", \"response\"]");
        let config = parsed(&both).expect("a table of both bodies loads");
        let entry = &config.enrichment["threat"];
        assert!(entry.asks(Subject::Body) && entry.asks(Subject::Response));
        assert!(!entry.asks(Subject::Host));
        let spelled = serde_json::to_value(entry).expect("the entry serializes");
        assert_eq!(spelled["subject"], serde_json::json!(["body", "response"]));
        let one = serde_json::to_value(&parsed(TABLE).expect("loads").enrichment["threat"])
            .expect("the entry serializes");
        assert_eq!(one["subject"], serde_json::json!("host"));
    }

    /// A body table asks about bodies of at most `max-body-bytes`, 64 KiB unless it names one, up
    /// to the gateway's 16 MiB; a host table names no `max-body-bytes`.
    #[test]
    fn max_body_bytes_bounds_a_body_table_alone() {
        let body = TABLE.replace("subject = \"host\"", "subject = \"body\"");
        let entry = |text: &str| parsed(text).map(|config| config.enrichment["threat"].clone());
        assert_eq!(
            entry(&body).expect("a body table loads").body_limit(),
            64 * 1024
        );
        assert_eq!(
            entry(&format!("{body}max-body-bytes = 16777216\n"))
                .expect("the gateway's limit loads")
                .body_limit(),
            16 * 1024 * 1024
        );
        for (text, says) in [
            (format!("{body}max-body-bytes = 0\n"), "max-body-bytes = 0"),
            (
                format!("{body}max-body-bytes = 16777217\n"),
                "max-body-bytes = 16777217",
            ),
            (
                format!("{TABLE}max-body-bytes = 1024\n"),
                "whose subject is `body` or",
            ),
        ] {
            let error = entry(&text).expect_err("the table is refused");
            assert!(error.to_string().contains(says), "{text}: {error}");
        }
    }

    /// A body or response table may name hosts it never asks about; a host table names none, and
    /// each entry is a DNS name named once.
    #[test]
    fn skip_hosts_spares_named_hosts_of_a_body_table_alone() {
        let body = TABLE.replace("subject = \"host\"", "subject = [\"body\", \"response\"]");
        let entry = |text: &str| parsed(text).map(|config| config.enrichment["threat"].clone());
        let loaded = entry(&format!("{body}skip-hosts = [\"Model.Example.com\"]\n"))
            .expect("a body table that skips the model loads");
        assert!(super::names_host(&loaded.skip_hosts, "model.example.com"));
        assert!(super::names_host(&loaded.skip_hosts, "MODEL.example.com."));
        assert!(!super::names_host(&loaded.skip_hosts, "api.example.com"));
        for (text, says) in [
            (
                format!("{TABLE}skip-hosts = [\"model.example.com\"]\n"),
                "only a table whose subject",
            ),
            (
                format!("{body}skip-hosts = [\"*.example.com\"]\n"),
                "not a DNS name",
            ),
            (format!("{body}skip-hosts = [\"\"]\n"), "not a DNS name"),
            (
                format!("{body}skip-hosts = [\"a.example\", \"A.example\"]\n"),
                "names it twice",
            ),
        ] {
            let error = entry(&text).expect_err("the table is refused");
            assert!(error.to_string().contains(says), "{text}: {error}");
        }
    }

    /// An unknown subject is a parse refusal, because no build asks about it.
    #[test]
    fn an_unknown_subject_is_refused() {
        for subject in ["file", "Body"] {
            assert!(matches!(
                parsed(&TABLE.replace("subject = \"host\"", &format!("subject = \"{subject}\""))),
                Err(ConfigError::Parse { .. })
            ));
        }
    }
}
