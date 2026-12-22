//! The enrichment facts a `net:connect` request carries, and which entries the rules read.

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
/// The attribute of one entry that holds the labels its helper gave.
pub(crate) const LABELS: &str = "labels";

/// The validated names of the enrichment entries one box declares.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnrichmentNames(BTreeSet<String>);

impl EnrichmentNames {
    /// Validate each name as one a rule reads as `context.input.enrichment.<name>` with no quoting.
    pub fn new(names: impl IntoIterator<Item = String>) -> Result<Self, EnrichmentNameError> {
        let mut declared = BTreeSet::new();
        for name in names {
            let mut characters = name.chars();
            let spelled = characters
                .next()
                .is_some_and(|first| first.is_ascii_lowercase())
                && characters.all(|character| {
                    character.is_ascii_lowercase() || character.is_ascii_digit() || character == '_'
                })
                && name.len() <= MAXIMUM_NAME;
            if !spelled {
                return Err(EnrichmentNameError {
                    name,
                    reserved: false,
                });
            }
            if RESERVED_WORDS.contains(&name.as_str()) {
                return Err(EnrichmentNameError {
                    name,
                    reserved: true,
                });
            }
            declared.insert(name);
        }
        Ok(Self(declared))
    }

    /// Whether the box declares no entry.
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Each declared name, in order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(String::as_str)
    }

    fn contains(&self, name: &str) -> bool {
        self.0.contains(name)
    }
}

/// Why a name cannot name an enrichment entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrichmentNameError {
    name: String,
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
        formatter
            .write_str("is not a name a rule can read as context.input.enrichment.<name>: ")?;
        if self.reserved {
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

/// How Box came by one entry's answer about one host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EnrichmentHow {
    /// The helper answered the question Box asked.
    Asked,
    /// An earlier answer that still held.
    Cached,
    /// Box did not ask, because the installed rules refuse the request whatever the entry answers.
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
        }
    }
}

/// One entry's answer about one host, as `context.input.enrichment.<name>` carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrichmentAnswer {
    /// The labels of an answer, or `None` when the helper gave none, so no label rides no answer.
    labels: Option<BTreeSet<String>>,
    how: EnrichmentHow,
    /// How long the question took, when Box asked one.
    latency: Option<Duration>,
}

impl EnrichmentAnswer {
    /// An answer the helper gave to a question, which carries `labels`, which may be empty.
    pub fn answered(labels: impl IntoIterator<Item = String>) -> Self {
        Self {
            labels: Some(labels.into_iter().collect()),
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

/// The answers one `net:connect` request carries, by entry name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnrichmentFacts(BTreeMap<String, EnrichmentAnswer>);

impl EnrichmentFacts {
    /// The facts of a box that declares no entry.
    pub const NONE: Self = Self(BTreeMap::new());

    /// Each entry's answer, by name.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &EnrichmentAnswer)> {
        self.0.iter().map(|(name, answer)| (name.as_str(), answer))
    }

    /// Whether the facts carry no entry.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl FromIterator<(String, EnrichmentAnswer)> for EnrichmentFacts {
    fn from_iter<I: IntoIterator<Item = (String, EnrichmentAnswer)>>(answers: I) -> Self {
        Self(answers.into_iter().collect())
    }
}

/// What the egress adapter asks about a destination host before policy decides its `net:connect`.
pub trait HostEnricher: Send + Sync {
    /// The answer of every declared entry about `host`, which may ask each entry's helper.
    fn enrich(&self, host: &str) -> EnrichmentFacts;

    /// Note `facts`, which the egress adapter decides with when it asks no helper about a host,
    /// and return them, so each decision reports what it read whether or not a helper was asked.
    fn skipped(&self, facts: EnrichmentFacts) -> EnrichmentFacts {
        facts
    }
}

/// What the stateless rules that read no entry, and each `||` branch of a stateless `forbid` that
/// reads none, decide about a `net:connect` before any entry answers, so the egress adapter asks a
/// helper only when its answer can change the decision.
#[derive(Default)]
#[cfg_attr(
    not(feature = "egress-adapter"),
    expect(dead_code, reason = "only the egress adapter screens a connect")
)]
pub(crate) struct ConnectScreen {
    /// The stateless rules and `forbid` branches that read no entry, with the entities a decision
    /// reads, or `None` when the installed rules could not be sorted, so that every answer can
    /// matter.
    fixed: Option<(cedar_policy::PolicySet, cedar_policy::Entities)>,
    /// Whether a rule left out of `fixed`, such as one with a temporal clause, may permit
    /// `net:connect`.
    other_permit: bool,
}

impl ConnectScreen {
    /// Sort the installed rules `installed`, lowered against `installed_schema` as the engine
    /// installs them, with the action entities of the `served` schema, and tell `output` when they
    /// cannot be sorted, because every name then reaches each read entry's helper.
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
                "Box cannot tell which hosts the installed rules refuse whatever an enrichment \
                 helper answers, so it asks each helper a rule reads about every DNS name the \
                 workload connects to."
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
        let lowered = parsed
            .lower(&PolicySchema::from_cedarschema_str(installed_schema).ok()?)
            .ok()?;
        let mut fixed = cedar_policy::PolicySet::new();
        let mut other_permit = false;
        for policy in lowered.as_cedar().policies() {
            let stateless = lowered
                .rule_ref(policy.id().as_ref())
                .and_then(|rule| temporal.get(rule.rule_index))
                .is_some_and(|uses_temporal| !uses_temporal);
            let est = policy.to_json().ok()?;
            if stateless && !reads_enrichment(&est["conditions"]) {
                fixed.add(policy.clone()).ok()?;
            } else if policy.effect() == cedar_policy::Effect::Permit {
                other_permit |= decides_connect(&policy);
            } else if stateless {
                for (ordinal, branch) in unread_branches(&est).into_iter().enumerate() {
                    let id = cedar_policy::PolicyId::new(format!("{}#{ordinal}", policy.id()));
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
        })
    }

    /// Whether the fixed rules refuse `request` whatever an entry answers: one of their `forbid`s
    /// holds, or none of their `permit`s does and no other rule may permit `net:connect`.
    #[cfg(feature = "egress-adapter")]
    pub(crate) fn refuses(&self, request: &cedar_policy::Request) -> bool {
        let Some((policies, entities)) = &self.fixed else {
            return false;
        };
        let response = cedar_policy::Authorizer::new().is_authorized(request, policies, entities);
        response.decision() == cedar_policy::Decision::Deny
            && (response.diagnostics().reason().next().is_some() || !self.other_permit)
    }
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

/// Whether a Cedar condition could see an entry: it reads `context`, `context.input`, or a path
/// under `context.input.enrichment`, or tests one of them with `has`.
fn reads_enrichment(node: &Value) -> bool {
    let reaches = |path: &[String]| {
        path.iter()
            .zip(["input", ENRICHMENT])
            .all(|(read, entry)| read == entry)
    };
    match node {
        Value::Array(items) => items.iter().any(reads_enrichment),
        Value::Object(fields) => {
            if let Some(path) = context_path(node) {
                return reaches(&path);
            }
            // A `has` test on a path from `context` sees only the attribute it tests, so
            // `context.input has ip4` sees no entry and `context.input has enrichment` does.
            if let Some(test) = fields.get("has")
                && let Some(mut path) = test.get("left").and_then(context_path)
            {
                path.extend(test.get("attr").and_then(Value::as_str).map(str::to_string));
                return reaches(&path);
            }
            fields.values().any(reads_enrichment)
        }
        _ => false,
    }
}

/// Each `net:connect` field path that the temporal predicates of each rule of `expanded` read
/// from history, by the rule's position.
fn temporal_paths(
    expanded: &[String],
    service: &dogwood_language::ServiceSchema,
) -> Vec<Vec<Vec<String>>> {
    let mut paths: Vec<Vec<Vec<String>>> = vec![Vec::new(); expanded.len()];
    for (ordinal, rule) in expanded.iter().enumerate() {
        if let Ok(parsed) = dogwood_language::ParsedPolicySet::parse(rule, service) {
            for policy in parsed.policies() {
                for condition in policy.temporal_conditions() {
                    crate::dogwood::visit_predicates(condition, &mut |predicate| {
                        if predicate.namespace == ["Box", "Action"]
                            && predicate.action == action::NET_CONNECT
                        {
                            paths[ordinal].extend(
                                predicate.args.iter().map(|argument| argument.field_path()),
                            );
                        }
                    });
                }
            }
        }
    }
    paths
}

/// The declared entries that a temporal predicate of `expanded` reads from the history of earlier
/// `net:connect` requests, which Box must ask about every host, because a skipped question would
/// leave its answer out of the history that a later decision reads.
pub(crate) fn history_entries(
    expanded: &[String],
    base: &SchemaBase,
) -> Result<BTreeSet<String>, PolicyError> {
    if base.enrichment.is_empty() {
        return Ok(BTreeSet::new());
    }
    let service = crate::dogwood::service_schema()?;
    Ok(temporal_paths(expanded, &service)
        .iter()
        .flatten()
        .filter_map(|path| parts_read(path, &base.enrichment).ok())
        .flatten()
        .collect())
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
    for (ordinal, policy) in connect_policies(expanded, &service, &policy_schema) {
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

/// Each stateless policy of `expanded` that decides `net:connect`, with its rule's position: lowered
/// together, since one lowering costs far more than the rules it lowers, or one rule at a time when
/// one of them does not lower, as a rule waiting for a tool schema does.
fn connect_policies(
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
            .filter(decides_connect)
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
                        .filter(decides_connect)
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

/// Whether a lowered rule's head admits `net:connect`, the one action whose input holds
/// `enrichment`, so that a tool input of that name is not read as an entry.
fn decides_connect(policy: &&cedar_policy::Policy) -> bool {
    let connect = |uid: &cedar_policy::EntityUid| {
        uid.type_name().to_string() == "Box::Action" && uid.id().unescaped() == action::NET_CONNECT
    };
    match policy.action_constraint() {
        cedar_policy::ActionConstraint::Any => true,
        cedar_policy::ActionConstraint::Eq(uid) => connect(&uid),
        cedar_policy::ActionConstraint::In(uids) => uids.iter().any(connect),
    }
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
fn parts_read(path: &[String], names: &EnrichmentNames) -> Result<Vec<String>, Option<String>> {
    let segments: Vec<&str> = path.iter().map(String::as_str).collect();
    match segments.as_slice() {
        ["input", ENRICHMENT] if names.is_empty() => Err(None),
        [] | ["input"] | ["input", ENRICHMENT] => Ok(names.iter().map(str::to_string).collect()),
        ["input", ENRICHMENT, name, ..] if !names.contains(name) => Err(Some((*name).to_string())),
        ["input", ENRICHMENT, name, rest @ ..] => Ok(match rest.first() {
            None | Some(&LABELS | &ANSWERED) => vec![(*name).to_string()],
            Some(_) => Vec::new(),
        }),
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
    use super::ConnectScreen;
    use crate::schema::{SchemaBase, composed_action_schema};

    /// Rules the screen cannot sort leave every name to the helpers, and the box says so.
    #[test]
    fn rules_the_screen_cannot_sort_are_disclosed() {
        let served = composed_action_schema(&SchemaBase::default(), &[])
            .expect("the schema composes")
            .cedar;
        let mut output = Vec::new();
        ConnectScreen::of(
            &["permit (principal, action, resource);".to_string()],
            "not a schema",
            &served,
            &mut output,
        );
        let text = String::from_utf8(output).expect("UTF-8");
        assert!(
            text.starts_with("strands-box: note[B0217]: Box cannot tell which hosts")
                && text.contains("about every DNS name the workload connects to."),
            "{text}"
        );
    }
}
