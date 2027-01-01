//! Load-time judgement of the path, program, host, address, request path, request method, and resource uri literals a rule compares.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use cedar_policy::{ActionConstraint, EntityUid, Policy, PolicySet};
use egress_gateway::{
    HttpPathContext, canonicalize_resource_uri, is_bindable_host, normalize_host,
};
use serde_json::Value;

use crate::PolicyError;
use crate::check::{Refused, RuleRef};
use crate::path::{FIRMLINK_ALIAS, home_names_with};
use crate::schema::action::{FS_OTHER, SHELL_SPAWN};
use crate::schema::attr::{
    CWD, HOST, IP4, IP6, METHOD, PATH, PROGRAM, PROGRAM_PATH, REMOVED_IP, URI,
};

const BOX_ACTION_TYPE: &str = "Box::Action";

/// The operator a policy loads for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Operator {
    home: Option<PathBuf>,
    locations: BTreeMap<String, Vec<PathBuf>>,
    /// Whether the macOS data-volume firmlink names the home too. Fixed by the platform; a field
    /// only so a test can judge both arms on one host.
    firmlink_alias: bool,
}

impl Default for Operator {
    fn default() -> Self {
        Self::unanchored()
    }
}

impl Operator {
    /// An operator with no stated home, so no literal is judged against one.
    #[must_use]
    pub fn unanchored() -> Self {
        Self {
            home: None,
            locations: BTreeMap::new(),
            firmlink_alias: FIRMLINK_ALIAS,
        }
    }

    /// State the home a rule's path literal is spelled `~/…` under.
    #[must_use]
    pub fn anchored_at(mut self, home: impl Into<PathBuf>) -> Self {
        self.home = Some(home.into());
        self
    }

    /// Name the roots a filesystem rule matches as `context.input.locations.<name>`, each spelled as
    /// a path is reported, or refuse a root that no reported path can match.
    pub fn with_locations(
        mut self,
        locations: impl IntoIterator<Item = (String, Vec<PathBuf>)>,
    ) -> Result<Self, PolicyError> {
        let declared: BTreeMap<String, Vec<PathBuf>> = locations.into_iter().collect();
        if declared.is_empty() {
            self.locations = declared;
            return Ok(self);
        }
        let Some(home) = self.home.clone() else {
            return Err(PolicyError::Schema(
                "locations are declared for an operator with no home; a path under the home is \
                 reported as `~/…`, so state the home with `Operator::anchored_at` first"
                    .to_string(),
            ));
        };
        // `~/` names the whole home, as `~` does.
        let declared: BTreeMap<String, Vec<PathBuf>> = declared
            .into_iter()
            .map(|(name, roots)| {
                let roots = roots
                    .into_iter()
                    .map(|root| {
                        if root.as_os_str() == "~/" {
                            PathBuf::from("~")
                        } else {
                            root
                        }
                    })
                    .collect();
                (name, roots)
            })
            .collect();
        crate::schema::refuse_bad_locations(&declared)?;
        let mut written_locations = BTreeMap::new();
        for (name, roots) in declared {
            let lists_home = roots.iter().any(|root| root.as_os_str() == "~");
            let mut written: Vec<PathBuf> = Vec::new();
            for root in roots {
                judge_location_root(&name, &root, &home, lists_home)?;
                if !written.contains(&root) {
                    written.push(root);
                }
            }
            written_locations.insert(name, written);
        }
        self.locations = written_locations;
        Ok(self)
    }

    /// The declared locations by name, each root as written, which is the text a rule matches.
    #[must_use]
    pub fn locations(&self) -> &BTreeMap<String, Vec<PathBuf>> {
        &self.locations
    }

    /// Every spelling of the home a literal is judged against: as stated, and canonical.
    /// State whether the data-volume firmlink names the home, whatever the platform.
    #[cfg(test)]
    fn with_firmlink_alias(mut self, firmlink_alias: bool) -> Self {
        self.firmlink_alias = firmlink_alias;
        self
    }

    /// Every spelling of the home a literal is judged against: as stated, as canonical, and, on
    /// macOS, each of those through the `/System/Volumes/Data` firmlink.
    fn homes(&self) -> Vec<String> {
        self.homes_through(self.firmlink_alias)
    }

    /// The homes a pattern above the home is judged against: as stated and as canonical, never
    /// through the firmlink. A literal that spells the firmlink form is refused on its own, so the
    /// alias adds nothing here, and it would make `/System/*` look like a pattern that reaches the
    /// home.
    fn homes_for_patterns(&self) -> Vec<String> {
        self.homes_through(false)
    }

    fn homes_through(&self, firmlink_alias: bool) -> Vec<String> {
        let Some(home) = &self.home else {
            return Vec::new();
        };
        let mut homes: Vec<String> = Vec::new();
        for candidate in [Some(home.clone()), home.canonicalize().ok()]
            .into_iter()
            .flatten()
        {
            let Some(text) = candidate.to_str() else {
                continue;
            };
            let trimmed = text.trim_end_matches('/');
            let spelling = if trimmed.is_empty() { "/" } else { trimmed };
            for name in home_names_with(Path::new(spelling), firmlink_alias) {
                let Some(name) = name.to_str() else {
                    continue;
                };
                if !homes.iter().any(|known| known == name) {
                    homes.push(name.to_string());
                }
            }
        }
        homes
    }
}

/// A load-time finding that does not refuse the policy.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PolicyWarning {
    /// A `like` pattern names the operator home after a wildcard, so its reach cannot be judged.
    HomeAfterWildcard {
        /// The rule, by `@id` when it has one.
        rule: String,
        /// The attribute the rule compares.
        attribute: String,
        /// The pattern as written.
        pattern: String,
    },
    /// A `like` pattern starts with `/` and can match the operator home only in its absolute
    /// spelling, which a decision never reports, so the rule may leave the home out.
    PatternAboveHome {
        /// The rule, by `@id` when it has one.
        rule: String,
        /// The attribute the rule compares.
        attribute: String,
        /// The pattern as written.
        pattern: String,
        /// The home-relative patterns that compare what the pattern reaches under the home, such as
        /// `~/.ssh/*` and `~/*/.ssh/*` for `/*/.ssh/*`. Empty when the pattern reaches the whole home, which `~` and `~/*` cover.
        counterparts: Vec<String>,
    },
    /// A `program` literal holds a path separator, so it matches only that spelling of the first word.
    ProgramSpelledAsPath {
        /// The rule, by `@id` when it has one.
        rule: String,
        /// The literal or pattern as written.
        literal: String,
    },
    /// A permit's temporal clause sits beside another permit for the same principal and action.
    InertTemporalPermit {
        /// Both rules, by `@id` when each has one, and why the budget may be inert.
        finding: String,
    },
    /// A `forbid` on `shell:spawn` compares `program`, the first word after expansion, and neither
    /// a pattern such as `*/git` nor `program_path`, so another spelling of the same program
    /// compares differently.
    SpawnForbidOnProgramAlone {
        /// The rule, by `@id` when it has one.
        rule: String,
    },
}

impl PolicyWarning {
    /// The message code a printed warning of this kind carries.
    pub fn code(&self) -> diagnostics::Code {
        match self {
            Self::HomeAfterWildcard { .. } => diagnostics::Code::P0101,
            Self::ProgramSpelledAsPath { .. } => diagnostics::Code::P0102,
            Self::InertTemporalPermit { .. } => diagnostics::Code::P0103,
            Self::PatternAboveHome { .. } => diagnostics::Code::P0104,
            Self::SpawnForbidOnProgramAlone { .. } => diagnostics::Code::P0105,
        }
    }
}

impl std::fmt::Display for PolicyWarning {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HomeAfterWildcard {
                rule,
                attribute,
                pattern,
            } => write!(
                formatter,
                "{rule} compares context.input.{attribute} with the pattern \"{pattern}\", which \
                 names the operator home after a wildcard; a path under the operator home is \
                 spelled ~/…, so the pattern may match nothing"
            ),
            Self::PatternAboveHome {
                rule,
                attribute,
                pattern,
                counterparts,
            } => {
                write!(
                    formatter,
                    "{rule} compares context.input.{attribute} with the pattern \"{pattern}\", which \
                     can match the operator home only in its absolute spelling; a path under the \
                     operator home is spelled ~/…, so the pattern may leave the home out. "
                )?;
                if counterparts.is_empty() {
                    write!(
                        formatter,
                        "To cover the home, also compare with \"~\" and like \"~/*\" in the same rule"
                    )
                } else {
                    let forms: Vec<String> = counterparts
                        .iter()
                        .map(|counterpart| {
                            if counterpart == "~" {
                                format!("\"{counterpart}\"")
                            } else {
                                format!("like \"{counterpart}\"")
                            }
                        })
                        .collect();
                    write!(
                        formatter,
                        "To cover what the pattern reaches under the home, also compare with {} in \
                         the same rule",
                        forms.join(" and ")
                    )
                }
            }
            Self::ProgramSpelledAsPath { rule, literal } => write!(
                formatter,
                "{rule} compares context.input.program with \"{literal}\", which matches only a \
                 first word spelled that way; compare context.input.{PROGRAM_PATH} to match the \
                 resolved binary"
            ),
            Self::InertTemporalPermit { finding } => formatter.write_str(finding),
            // The advised comparison reads `program_path` behind a `has` guard, so it loads under
            // a scope that also names `shell:exec`, which carries no `program_path`.
            Self::SpawnForbidOnProgramAlone { rule } => write!(
                formatter,
                "{rule} forbids a shell:spawn by context.input.{PROGRAM} and not \
                 context.input.{PROGRAM_PATH}; {PROGRAM} holds the first word after expansion, so \
                 another spelling of the same program compares differently; add comparisons of a \
                 typed path and of context.input.{PROGRAM_PATH}, the resolved file, beside it, as \
                 in context.input.{PROGRAM} == \"git\" || context.input.{PROGRAM} like \"*/git\" \
                 || (context.input has {PROGRAM_PATH} && context.input.{PROGRAM_PATH} like \
                 \"*/git\")"
            ),
        }
    }
}

/// One literal a rule compares an input attribute with.
#[derive(Debug, Clone)]
enum Comparison {
    Equals(String),
    Like(Vec<PatternElement>),
}

impl Comparison {
    /// Whether the literal is `~` or starts the home-relative spelling, `~/…`.
    fn names_operator_home(&self) -> bool {
        match self {
            Self::Equals(literal) => is_home_relative(literal),
            Self::Like(elements) => matches!(
                elements.first(),
                Some(PatternElement::Literal(first)) if is_home_relative(first)
            ),
        }
    }
}

/// Whether a literal is `~` or begins `~/`.
fn is_home_relative(literal: &str) -> bool {
    literal == "~" || literal.starts_with("~/")
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PatternElement {
    Wildcard,
    Literal(String),
}

enum Finding {
    Sound,
    Inert(String),
    Uncertain(String),
    /// The pattern as written, and the home-relative forms (`~` and the rest of the pattern after
    /// the home) that compare what the pattern reaches under the home.
    AboveHome(String, Vec<Vec<Option<char>>>),
    ProgramPath(String),
}

/// `judge_naming` with no rule names, for the tests that read only the refusal text.
#[cfg(test)]
pub(crate) fn judge(
    policies: &PolicySet,
    operator: &Operator,
) -> Result<Vec<PolicyWarning>, PolicyError> {
    judge_naming(policies, operator, &|_| None).map_err(Refused::into_error)
}

/// Refuse every literal that no reported spelling can match; return the uncertain ones.
pub(crate) fn judge_naming(
    policies: &PolicySet,
    operator: &Operator,
    rule_of: &dyn Fn(&str) -> Option<RuleRef>,
) -> Result<Vec<PolicyWarning>, Refused> {
    let homes = operator.homes();
    let pattern_homes = operator.homes_for_patterns();
    let mut warnings = Vec::new();
    for policy in policies.policies() {
        let Some(scope) = Scope::of(policy) else {
            continue;
        };
        let rule = rule_name(policy);
        let est = policy.to_json().map_err(|error| {
            PolicyError::Schema(format!("{rule} cannot be inspected at load: {error}"))
        })?;
        let mut found = Collected::default();
        collect(&est["conditions"], &mut found);
        let names_home: Vec<(String, Comparison)> = found
            .comparisons
            .iter()
            .filter(|(_, comparison)| comparison.names_operator_home())
            .cloned()
            .collect();
        let mut unless = Collected::default();
        for condition in est["conditions"].as_array().into_iter().flatten() {
            if condition["kind"] == "unless" {
                collect(&condition["body"], &mut unless);
            }
        }
        let excluded = unless.comparisons;
        // A comparison the rule negates only narrows what it exempts, and a pattern that starts
        // with a wildcard already reaches a path spelling. A second negation restores the
        // comparison. The load lowers an `unless` body and a `!=` to a negated `when`.
        let mut negated = Collected::default();
        for condition in est["conditions"].as_array().into_iter().flatten() {
            collect_negated(
                &condition["body"],
                condition["kind"] == "unless",
                &mut negated,
            );
        }
        let compares_program = |from_wildcard: bool| {
            let count = |comparisons: &[(String, Comparison)]| {
                comparisons
                    .iter()
                    .filter(|(name, comparison)| {
                        name == PROGRAM
                            && from_wildcard
                                == matches!(comparison, Comparison::Like(elements)
                                    if elements.first() == Some(&PatternElement::Wildcard))
                    })
                    .count()
            };
            count(&found.comparisons) > count(&negated.comparisons)
        };
        let forbids_name = policy.effect() == cedar_policy::Effect::Forbid
            && names_spawn(policy)
            && compares_program(false);
        let forbids_name_and_path = forbids_name && compares_program(true);
        if forbids_name
            && !forbids_name_and_path
            && !found
                .comparisons
                .iter()
                .any(|(name, _)| name == PROGRAM_PATH)
        {
            warnings.push(PolicyWarning::SpawnForbidOnProgramAlone { rule: rule.clone() });
        }
        for (attribute, comparison) in found.comparisons {
            let finding = match (scope.checks(&attribute), comparison) {
                (Some(checks), Comparison::Equals(literal)) => {
                    judge_literal(&attribute, &literal, &homes, checks)
                }
                // Beside a comparison of the name, the pattern adds the path spellings on purpose.
                (Some(_), Comparison::Like(elements))
                    if forbids_name_and_path
                        && attribute == PROGRAM
                        && elements.first() == Some(&PatternElement::Wildcard) =>
                {
                    Finding::Sound
                }
                (Some(checks), Comparison::Like(elements)) => {
                    judge_pattern(&attribute, &elements, &homes, &pattern_homes, checks)
                }
                (None, comparison) if scope == Scope::Network && attribute == PATH => {
                    judge_request_path(&comparison)
                }
                // `mcp:call` also carries a `method`, the JSON-RPC one, which is written in lower
                // case, so only a network rule is held to the request spelling.
                (None, comparison) if scope == Scope::Network && attribute == METHOD => {
                    judge_request_method(&comparison)
                }
                (None, _) => continue,
            };
            match finding {
                Finding::Sound => {}
                Finding::Inert(reason) => {
                    let text = format!("{rule} {reason}");
                    let rules = rule_of(policy.id().as_ref()).into_iter().collect();
                    return Err(Refused::new(
                        PolicyError::Spelling(text.clone()),
                        vec![crate::check::Finding::new(text).with_rules(rules)],
                    ));
                }
                Finding::Uncertain(pattern) => warnings.push(PolicyWarning::HomeAfterWildcard {
                    rule: rule.clone(),
                    attribute,
                    pattern,
                }),
                Finding::AboveHome(pattern, counterparts) => {
                    // A rule that also covers the home, or leaves it out on purpose, has already
                    // said how it treats the home.
                    if !covers_home(&attribute, &names_home, &excluded, &counterparts) {
                        warnings.push(PolicyWarning::PatternAboveHome {
                            rule: rule.clone(),
                            attribute,
                            pattern,
                            counterparts: spelled(&counterparts),
                        });
                    }
                }
                Finding::ProgramPath(literal) => {
                    warnings.push(PolicyWarning::ProgramSpelledAsPath {
                        rule: rule.clone(),
                        literal,
                    });
                }
            }
        }
        if let Some(attribute) = unjudged_read(&scope, &est["conditions"], &found.judged) {
            let text = format!(
                "{rule} reads context.input.{attribute} in a condition whose spelling cannot be \
                 judged, so a literal no decision can equal would load unnoticed; compare it \
                 with a string literal using ==, !=, or like, or a set of literals using \
                 .contains, .containsAny, or .containsAll"
            );
            let rules = rule_of(policy.id().as_ref()).into_iter().collect();
            return Err(Refused::new(
                PolicyError::UnsupportedClause(text.clone()),
                vec![crate::check::Finding::new(text).with_rules(rules)],
            ));
        }
    }
    Ok(warnings)
}

/// Whether the rule's scope names `shell:spawn`.
fn names_spawn(policy: &Policy) -> bool {
    let uids = match policy.action_constraint() {
        ActionConstraint::Any => return false,
        ActionConstraint::Eq(uid) => vec![uid],
        ActionConstraint::In(uids) => uids,
    };
    uids.iter().any(|uid| {
        uid.type_name().to_string() == BOX_ACTION_TYPE && uid.id().escaped() == SHELL_SPAWN
    })
}

/// Whether every action in the rule's scope is `fs:other`.
pub(crate) fn names_only_reserved_action(policy: &Policy) -> bool {
    let uids = match policy.action_constraint() {
        ActionConstraint::Any => return false,
        ActionConstraint::Eq(uid) => vec![uid],
        ActionConstraint::In(uids) => uids,
    };
    !uids.is_empty()
        && uids.iter().all(|uid| {
            uid.type_name().to_string() == BOX_ACTION_TYPE && uid.id().escaped() == FS_OTHER
        })
}

/// Refuse a network rule that names `context.input.ip`, which no action carries.
pub(crate) fn refuse_removed_address_attribute(
    policies: &PolicySet,
    rule_of: &dyn Fn(&str) -> Option<RuleRef>,
) -> Result<(), Refused> {
    for policy in policies.policies() {
        if Scope::of(policy) != Some(Scope::Network) {
            continue;
        }
        let rule = rule_name(policy);
        let est = policy.to_json().map_err(|error| {
            PolicyError::Schema(format!("{rule} cannot be inspected at load: {error}"))
        })?;
        if !names_removed_address(&est["conditions"]) {
            continue;
        }
        let text = format!(
            "{rule} reads context.input.{REMOVED_IP}, which no action carries; a destination \
             address reads as context.input.{IP4} for the IPv4 address it is or carries, and as \
             context.input.{IP6} for the IPv6 wire form, each behind its own \"has\" guard"
        );
        let rules = rule_of(policy.id().as_ref()).into_iter().collect();
        return Err(Refused::new(
            PolicyError::Schema(text.clone()),
            vec![crate::check::Finding::new(text).with_rules(rules)],
        ));
    }
    Ok(())
}

/// Whether `node` reads or guards `context.input.ip` anywhere.
fn names_removed_address(node: &Value) -> bool {
    match node {
        Value::Array(items) => items.iter().any(names_removed_address),
        Value::Object(fields) => {
            for operator in [".", "has"] {
                if let Some(access) = fields.get(operator)
                    && access.get("attr").and_then(Value::as_str) == Some(REMOVED_IP)
                    && access.get("left").is_some_and(is_context_input)
                {
                    return true;
                }
            }
            fields.values().any(names_removed_address)
        }
        _ => false,
    }
}

/// Refuse a rule that reads `context.input` and does not constrain its action to one family
/// (docs/design/decisions.md#a-rule-that-reads-the-input-names-one-action-family).
pub(crate) fn refuse_input_across_families(
    policies: &PolicySet,
    rule_of: &dyn Fn(&str) -> Option<RuleRef>,
) -> Result<(), Refused> {
    for policy in policies.policies() {
        let rule = rule_name(policy);
        let est = policy.to_json().map_err(|error| {
            PolicyError::Schema(format!("{rule} cannot be inspected at load: {error}"))
        })?;
        if let Some(text) = input_across_families(policy, &rule, &est["conditions"]) {
            let rules = rule_of(policy.id().as_ref()).into_iter().collect();
            return Err(Refused::new(
                PolicyError::InputAcrossFamilies(text.clone()),
                vec![crate::check::Finding::new(text).with_rules(rules)],
            ));
        }
    }
    Ok(())
}

/// Refuse a rule whose action list names actions of more than one action type.
///
/// Cedar refuses a set of mixed types ("elements of a set must have compatible types"), so a list
/// that names a `Box::Action` beside an MCP tool's action, or the actions of two servers, never
/// validates, whether or not a tool's schema has staged. A rule that names a tool action then stays
/// pending, and a pending rule is dropped when discovery finishes: the rest of its arms would
/// silently stop being enforced.
pub(crate) fn refuse_mixed_action_namespaces(
    policies: &PolicySet,
    rule_of: &dyn Fn(&str) -> Option<RuleRef>,
) -> Result<(), Refused> {
    for policy in policies.policies() {
        let ActionConstraint::In(uids) = policy.action_constraint() else {
            continue;
        };
        let mut types: Vec<(String, Vec<&EntityUid>)> = Vec::new();
        for uid in &uids {
            let type_name = uid.type_name().to_string();
            match types.iter_mut().find(|(known, _)| *known == type_name) {
                Some((_, actions)) => actions.push(uid),
                None => types.push((type_name, vec![uid])),
            }
        }
        if types.len() < 2 {
            continue;
        }
        let rule = rule_name(policy);
        let groups: Vec<String> = types
            .iter()
            .map(|(_, actions)| join_actions(actions))
            .collect();
        let text = format!(
            "{rule} lists {}, and an action list of more than one namespace never takes effect; \
             write one rule for each namespace",
            groups.join(" beside ")
        );
        let rules = rule_of(policy.id().as_ref()).into_iter().collect();
        return Err(Refused::new(
            PolicyError::MixedActionNamespaces(text.clone()),
            vec![crate::check::Finding::new(text).with_rules(rules)],
        ));
    }
    Ok(())
}

fn join_actions(uids: &[&EntityUid]) -> String {
    let named: Vec<String> = uids.iter().map(|uid| uid.to_string()).collect();
    format!("[{}]", named.join(", "))
}

fn input_across_families(policy: &Policy, rule: &str, conditions: &Value) -> Option<String> {
    let read = input_read(conditions)?;
    let uids = match policy.action_constraint() {
        ActionConstraint::Any => {
            return Some(format!(
                "{rule} reads {read} and constrains no action, and an input attribute means what \
                 the action makes it mean; name the action the rule is for, or actions of one \
                 family, which share the prefix before \":\" as fs:read and fs:write do"
            ));
        }
        ActionConstraint::Eq(uid) => vec![uid],
        ActionConstraint::In(uids) => uids,
    };
    let mut families: Vec<(String, Vec<String>)> = Vec::new();
    for uid in &uids {
        let family = input_family(uid);
        match families.iter_mut().find(|(known, _)| *known == family) {
            Some((_, actions)) => actions.push(uid.to_string()),
            None => families.push((family, vec![uid.to_string()])),
        }
    }
    if families.len() < 2 {
        return None;
    }
    let scopes: Vec<String> = families
        .iter()
        .map(|(_, actions)| format!("[{}]", actions.join(", ")))
        .collect();
    Some(format!(
        "{rule} reads {read} under actions of more than one family, and an input attribute \
         means what the action makes it mean; write one rule for each family: {}",
        scopes.join(" and ")
    ))
}

/// The prefix before `:` of a `Box::Action`, the action type of a tool grammar action, or the whole
/// action for any other.
fn input_family(uid: &EntityUid) -> String {
    let mut namespace = uid.type_name().namespace_components();
    if namespace.next() == Some(crate::grammar::TOOL_NAMESPACE) && namespace.next().is_some() {
        return uid.type_name().to_string();
    }
    let id = uid.id().escaped();
    if uid.type_name().to_string() == BOX_ACTION_TYPE
        && let Some((prefix, _)) = id.split_once(':')
    {
        return prefix.to_string();
    }
    uid.to_string()
}

/// The judged family a rule's scope names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    Filesystem,
    Shell,
    Network,
    Mcp,
}

/// Which judgements apply to one attribute under one scope.
#[derive(Debug, Clone, Copy)]
struct Checks {
    path: bool,
}

impl Scope {
    /// The scope of `policy`, or `None` when it constrains no action, or names an action outside
    /// `Box::Action` or of no judged family.
    fn of(policy: &Policy) -> Option<Self> {
        let uids = match policy.action_constraint() {
            ActionConstraint::Any => return None,
            ActionConstraint::Eq(uid) => vec![uid],
            ActionConstraint::In(uids) => uids,
        };
        if uids
            .iter()
            .any(|uid| uid.type_name().to_string() != BOX_ACTION_TYPE)
        {
            return None;
        }
        let first = Self::family(uids.first()?)?;
        uids.iter()
            .all(|uid| Self::family(uid) == Some(first))
            .then_some(first)
    }

    fn family(uid: &EntityUid) -> Option<Self> {
        let id = uid.id().escaped();
        if id.starts_with("fs:") {
            Some(Self::Filesystem)
        } else if id.starts_with("shell:") {
            Some(Self::Shell)
        } else if id.starts_with("net:") || id.starts_with("http:") || id.starts_with("websocket:")
        {
            Some(Self::Network)
        } else if id.starts_with("mcp:") {
            Some(Self::Mcp)
        } else {
            None
        }
    }

    fn checks(self, attribute: &str) -> Option<Checks> {
        match (self, attribute) {
            (Self::Filesystem, PATH) | (Self::Shell, PROGRAM | PROGRAM_PATH | CWD) => {
                Some(Checks { path: true })
            }
            (Self::Network, HOST | IP4 | IP6) | (Self::Mcp, URI) => Some(Checks { path: false }),
            _ => None,
        }
    }
}

fn judge_literal(attribute: &str, literal: &str, homes: &[String], checks: Checks) -> Finding {
    if attribute == HOST {
        return judge_host_literal(literal);
    }
    if attribute == IP4 || attribute == IP6 {
        return judge_address(attribute, &format!("\"{literal}\""), literal);
    }
    if attribute == URI {
        return judge_uri_literal(&format!("\"{literal}\""), literal, str::to_string);
    }
    if attribute == PROGRAM {
        return if literal.contains('/') {
            Finding::ProgramPath(literal.to_string())
        } else {
            Finding::Sound
        };
    }
    if checks.path && !is_anchored(literal) {
        return Finding::Inert(format!(
            "compares context.input.{attribute} with \"{literal}\", and a path is spelled from \
             the root as /… or from the operator home as ~/…; {}",
            relative_advice(literal)
        ));
    }
    if checks.path && has_dot_segment(literal, true, true) {
        return Finding::Inert(format!(
            "compares context.input.{attribute} with \"{literal}\", and a path is spelled \
             without \"//\", \".\", or \"..\" segments; {}",
            canonical_advice(literal, homes)
        ));
    }
    if let Some(home) = home_prefix(literal, homes) {
        let corrected = home_relative(literal, home, false);
        return Finding::Inert(format!(
            "compares context.input.{attribute} with \"{literal}\", and a path under the \
             operator home is spelled ~/…; write \"{corrected}\""
        ));
    }
    if checks.path && has_trailing_slash(literal) {
        let corrected = literal.trim_end_matches('/');
        return Finding::Inert(format!(
            "compares context.input.{attribute} with \"{literal}\", and a directory is spelled \
             without a trailing slash; write \"{corrected}\""
        ));
    }
    Finding::Sound
}

fn judge_pattern(
    attribute: &str,
    elements: &[PatternElement],
    homes: &[String],
    pattern_homes: &[String],
    checks: Checks,
) -> Finding {
    let pattern = render(elements);
    if attribute == HOST {
        return judge_host_pattern(elements, &pattern);
    }
    if attribute == IP4 || attribute == IP6 {
        return match elements {
            [PatternElement::Literal(text)] => {
                judge_address(attribute, &format!("the pattern \"{pattern}\""), text)
            }
            _ => judge_address_pattern(attribute, elements, &pattern),
        };
    }
    if attribute == URI {
        return judge_uri_pattern(elements, &pattern);
    }
    if attribute == PROGRAM {
        let names_a_path = elements
            .iter()
            .any(|element| matches!(element, PatternElement::Literal(text) if text.contains('/')));
        return if names_a_path {
            Finding::ProgramPath(pattern)
        } else {
            Finding::Sound
        };
    }
    if checks.path
        && let Some(PatternElement::Literal(first)) = elements.first()
        && !is_anchored_prefix(first)
    {
        return Finding::Inert(format!(
            "compares context.input.{attribute} with the pattern \"{pattern}\", and a path is \
             spelled from the root as /… or from the operator home as ~/…; start the pattern \
             with / or ~/, or with */ to match it in any directory"
        ));
    }
    if checks.path
        && elements.iter().enumerate().any(|(index, element)| {
            matches!(element, PatternElement::Literal(text) if has_dot_segment(
                text,
                index == 0,
                index + 1 == elements.len(),
            ))
        })
    {
        return Finding::Inert(format!(
            "compares context.input.{attribute} with the pattern \"{pattern}\", and a path is \
             spelled without \"//\", \".\", or \"..\" segments; {}",
            pattern_advice(elements)
        ));
    }
    if let Some(PatternElement::Literal(first)) = elements.first()
        && let Some(home) = home_prefix(first, homes)
    {
        let corrected = format!(
            "{}{}",
            home_relative(first, home, elements.len() > 1),
            render(&elements[1..])
        );
        return Finding::Inert(format!(
            "compares context.input.{attribute} with the pattern \"{pattern}\", and a path under \
             the operator home is spelled ~/…; write \"{corrected}\""
        ));
    }
    if checks.path
        && let Some(PatternElement::Literal(last)) = elements.last()
        && last.ends_with('/')
        && pattern != "/"
    {
        let corrected = pattern.trim_end_matches('/');
        return Finding::Inert(format!(
            "compares context.input.{attribute} with the pattern \"{pattern}\", and a directory \
             is spelled without a trailing slash; write \"{corrected}\""
        ));
    }
    // Every refusal runs before this warning, so a rule that is provably inert never loads.
    if checks.path
        && let Some(PatternElement::Literal(first)) = elements.first()
        && first.starts_with('/')
        && pattern_homes
            .iter()
            .any(|home| home != "/" && reaches_under(elements, home))
    {
        return Finding::AboveHome(pattern, home_counterparts(elements, pattern_homes));
    }
    let names_home = |element: &PatternElement| matches!(element, PatternElement::Literal(text) if homes.iter().any(|home| home != "/" && contains_home_component(text, home)));
    if elements.iter().skip(1).any(names_home) {
        return Finding::Uncertain(pattern);
    }
    Finding::Sound
}

/// A host literal the gateway can bind, which it can only when the literal is its own
/// [`normalize_host`] form and [`is_bindable_host`] accepts it.
fn judge_host_literal(literal: &str) -> Finding {
    let canonical = normalize_host(literal);
    if !is_bindable_host(&canonical) {
        return Finding::Inert(format!(
            "compares context.input.{HOST} with \"{literal}\", which no destination host can \
             equal; {}",
            unbindable_advice(&canonical)
        ));
    }
    if canonical != literal {
        return Finding::Inert(format!(
            "compares context.input.{HOST} with \"{literal}\", and a host is spelled in lowercase \
             and without a trailing dot; write \"{canonical}\""
        ));
    }
    Finding::Sound
}

/// A request method literal or pattern a decision can match, which it can only when it holds no
/// lower-case letter.
fn judge_request_method(comparison: &Comparison) -> Finding {
    let (subject, written) = match comparison {
        Comparison::Equals(literal) => (format!("\"{literal}\""), literal.clone()),
        Comparison::Like(elements) => {
            let pattern = render(elements);
            (format!("the pattern \"{pattern}\""), pattern)
        }
    };
    match request_method_fault(&written) {
        Some(fault) => Finding::Inert(format!(
            "compares context.input.{METHOD} with {subject}, {fault}"
        )),
        None => Finding::Sound,
    }
}

/// Why no request method equals `written`, and what to write, or `None` when one can: the gateway
/// reports a method in upper case.
pub(crate) fn request_method_fault(written: &str) -> Option<String> {
    let upper = written.to_ascii_uppercase();
    (upper != written).then(|| format!("and a method is spelled in upper case; write \"{upper}\""))
}

/// A resource uri literal a decision can bind, which it can only when the literal is its own
/// [`canonicalize_resource_uri`] form; `spelled` writes that form as the comparison spells a literal.
fn judge_uri_literal(subject: &str, literal: &str, spelled: fn(&str) -> String) -> Finding {
    match canonicalize_resource_uri(literal) {
        Ok(canonical) if canonical == literal => Finding::Sound,
        Ok(canonical) => Finding::Inert(format!(
            "compares context.input.{URI} with {subject}, and a decision reads a resource uri in \
             its canonical spelling; write \"{}\"",
            spelled(&canonical)
        )),
        Err(reason) => Finding::Inert(format!(
            "compares context.input.{URI} with {subject}, which no resource read can equal: \
             {reason}"
        )),
    }
}

/// A literal run as a `like` pattern spells it, with each `*` escaped.
fn pattern_literal(text: &str) -> String {
    render(&[PatternElement::Literal(text.to_string())])
}

/// A uri pattern some canonical uri can match, judged by the leading literal up to its last `/`.
fn judge_uri_pattern(elements: &[PatternElement], pattern: &str) -> Finding {
    let [PatternElement::Literal(first), rest @ ..] = elements else {
        return Finding::Sound;
    };
    if rest.is_empty() {
        return judge_uri_literal(
            &format!("the pattern \"{pattern}\""),
            first,
            pattern_literal,
        );
    }
    // The gateway reads no uri that holds a space, a control character, or a backslash, and it
    // checks that first. Every literal run stays in every uri the pattern could match, and the
    // first run fixes the scheme once it holds the `:`, so no wildcard completes such a pattern.
    let later = rest.iter().filter_map(|element| match element {
        PatternElement::Literal(text) if first.contains(':') => Some(format!("{first}{text}")),
        _ => None,
    });
    for probe in std::iter::once(first.clone()).chain(later) {
        if probe.contains(|ch: char| ch <= ' ' || ch == '\\')
            && let Err(reason) = canonicalize_resource_uri(&probe)
        {
            return Finding::Inert(format!(
                "compares context.input.{URI} with the pattern \"{pattern}\", which no resource \
                 read can match: {reason}"
            ));
        }
    }
    let Some(cut) = first.rfind('/') else {
        return Finding::Sound;
    };
    let (leading, tail) = first.split_at(cut + 1);
    // A cut the gateway cannot read proves nothing: the wildcard may complete what the cut removed.
    match canonicalize_resource_uri(leading) {
        Ok(canonical) if !canonical.starts_with(leading) => {
            let reason = format!(
                "compares context.input.{URI} with the pattern \"{pattern}\", and a decision reads \
                 a resource uri in its canonical spelling, which never starts \"{leading}\""
            );
            // The pattern to write must reach what the rule as written names. A dropped fragment
            // would widen it, and a wildcard that may still complete the authority would be
            // narrowed to the local one.
            let faithful =
                !leading.contains('#') && !leading.ends_with(":/") && !leading.ends_with("://");
            Finding::Inert(if faithful {
                format!(
                    "{reason}; write \"{}{}\"",
                    pattern_literal(&format!("{canonical}{tail}")),
                    render(rest)
                )
            } else {
                reason
            })
        }
        _ => Finding::Sound,
    }
}

/// A request path literal or pattern some canonical request path can match.
fn judge_request_path(comparison: &Comparison) -> Finding {
    let (subject, fault) = match comparison {
        Comparison::Equals(literal) => (format!("\"{literal}\""), request_path_fault(literal)),
        Comparison::Like(elements) => (
            format!("the pattern \"{}\"", render(elements)),
            request_pattern_fault(elements, render),
        ),
    };
    match fault {
        Some(fault) => Finding::Inert(format!(
            "compares context.input.{PATH} with {subject}, {fault}"
        )),
        None => Finding::Sound,
    }
}

/// Why no request path equals `literal`, and what to write, or `None` when one can.
pub(crate) fn request_path_fault(literal: &str) -> Option<String> {
    let spelled = |elements: &[PatternElement]| match elements {
        [PatternElement::Literal(text)] => text.clone(),
        _ => render(elements),
    };
    request_pattern_fault(&[PatternElement::Literal(literal.to_string())], spelled)
}

/// Why no request path matches a pattern, and what to write as `spelled` writes it, or `None` when
/// one can.
fn request_pattern_fault(
    elements: &[PatternElement],
    spelled: impl Fn(&[PatternElement]) -> String,
) -> Option<String> {
    match elements {
        [PatternElement::Wildcard, ..] => {}
        [PatternElement::Literal(first), ..] if first.starts_with('/') => {}
        // the target of `OPTIONS *`
        [PatternElement::Literal(first), rest @ ..]
            if first == "*" && rest.iter().all(|next| *next == PatternElement::Wildcard) =>
        {
            return None;
        }
        _ => {
            return Some(
                "and a request path starts with \"/\"; write the path from the root, without a \
                 scheme or a host"
                    .to_string(),
            );
        }
    }
    let holds_query = |element: &PatternElement| matches!(element, PatternElement::Literal(text) if text.contains(['?', '#']));
    if elements.iter().any(holds_query) {
        return Some(
            "and a request path holds no query or fragment; write the path alone, which covers \
             every query"
                .to_string(),
        );
    }

    // one path the pattern matches, so the pattern is live when the gateway keeps its segments
    let mut sample = String::new();
    let mut canonical = Vec::new();
    for (index, element) in elements.iter().enumerate() {
        let PatternElement::Literal(text) = element else {
            sample.push_str(if index == 0 { "/x" } else { "x" });
            canonical.push(PatternElement::Wildcard);
            continue;
        };
        let last = index + 1 == elements.len();
        let end = if last { text.len() } else { cut_escape(text) };
        let spelling = canonical_request_text(&text[..end]);
        sample.push_str(&spelling);
        canonical.push(PatternElement::Literal(spelling + &text[end..]));
    }
    let resolved = canonical_request_path(&sample)?;
    let segments = |path: &str| -> Vec<String> {
        let named = path.split('/').filter(|segment| !segment.is_empty());
        named.map(str::to_string).collect()
    };
    if segments(&resolved) != segments(&sample) {
        let advice = match elements {
            [_] if !sample.contains("//") => {
                format!(
                    "write \"{}\"",
                    spelled(&[PatternElement::Literal(resolved)])
                )
            }
            _ => "write the path they resolve to".to_string(),
        };
        return Some(format!(
            "and a request path holds no \".\" or \"..\" segment; {advice}"
        ));
    }
    (canonical != elements).then(|| {
        format!(
            "and a request path is reported in its canonical spelling; write \"{}\"",
            spelled(&canonical)
        )
    })
}

/// Where the escape starts that the end of `text` cuts, which a wildcard after it can complete.
fn cut_escape(text: &str) -> usize {
    let start = text.rfind('%').filter(|start| {
        let digits = &text[start + 1..];
        digits.len() < 2 && digits.bytes().all(|digit| digit.is_ascii_hexdigit())
    });
    start.unwrap_or(text.len())
}

/// `text` as a request path spells it: each escape and each other character in the form a decision
/// reads.
fn canonical_request_text(text: &str) -> String {
    let ambiguous = |text: &str| HttpPathContext::ambiguous_spelling(&format!("/{text}")).is_some();
    let mut canonical = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(first) = rest.chars().next() {
        let octet = rest
            .get(1..3)
            .filter(|digits| first == '%' && digits.bytes().all(|digit| digit.is_ascii_hexdigit()))
            .and_then(|digits| u8::from_str_radix(digits, 16).ok());
        let (unit, next) = rest.split_at(match octet {
            Some(_) => 3,
            None => first.len_utf8(),
        });
        rest = next;
        // the gateway reads the escape as ambiguous only because the character can stand there
        let plain = octet
            .map(|octet| char::from(octet).to_string())
            .filter(|plain| ambiguous(unit) && !ambiguous(plain));
        let spelled = plain.or_else(|| {
            let path = canonical_request_path(&format!("/x{unit}"))?;
            path.strip_prefix("/x").map(str::to_string)
        });
        match spelled {
            Some(spelled) => canonical.push_str(&spelled),
            None => canonical.extend(unit.bytes().map(|byte| format!("%{byte:02X}"))),
        }
    }
    canonical
}

/// `path` in the gateway's normal form, with each repeated slash merged, or `None` when the
/// gateway refuses it.
fn canonical_request_path(path: &str) -> Option<String> {
    let uri = canonicalize_resource_uri(&format!("http://h{path}")).ok()?;
    uri.strip_prefix("http://h").map(str::to_string)
}

/// An address literal a pinned destination can equal under `attribute`, which it can only when
/// the literal is of that attribute's family and is already that family's own spelling.
fn judge_address(attribute: &str, subject: &str, literal: &str) -> Finding {
    let inert = |advice: String| {
        Finding::Inert(format!("compares context.input.{attribute} with {advice}"))
    };
    let Ok(address) = literal.parse::<IpAddr>() else {
        return inert(format!(
            "{subject}, which no pinned destination address can equal; {}",
            unpinnable_advice(attribute, literal)
        ));
    };
    let Some(canonical) = canonical_under(attribute, address) else {
        return inert(format!(
            "{subject}, and {}",
            other_family_advice(attribute, address)
        ));
    };
    if canonical != literal {
        return inert(format!(
            "{subject}, and {}; write \"{canonical}\"",
            spelling_rule(attribute)
        ));
    }
    Finding::Sound
}

/// An address pattern whose every literal element holds only characters that attribute's own
/// spelling holds, as [`judge_host_pattern`] does for a host.
///
/// The addresses a wildcard admits cannot be listed, so nothing else about the pattern is judged.
fn judge_address_pattern(attribute: &str, elements: &[PatternElement], pattern: &str) -> Finding {
    let literals: Vec<&str> = elements
        .iter()
        .filter_map(|element| match element {
            PatternElement::Literal(text) => Some(text.as_str()),
            PatternElement::Wildcard => None,
        })
        .collect();
    let inert = |advice: String| {
        Finding::Inert(format!(
            "compares context.input.{attribute} with the pattern \"{pattern}\", which no pinned \
             destination address can match; {advice}"
        ))
    };
    // A ":" names the other family, whatever else the pattern holds, so it decides the advice.
    if attribute == IP4 && literals.iter().any(|text| text.contains(':')) {
        return inert(format!(
            "an IPv4 address holds no \":\"; compare context.input.{IP6} to name an IPv6 address"
        ));
    }
    if literals
        .iter()
        .any(|text| text.chars().any(char::is_uppercase))
    {
        let lowercase = render(&lowercased(elements));
        return inert(format!(
            "an address is spelled in lowercase; write \"{lowercase}\""
        ));
    }
    if attribute == IP6 && literals.iter().any(|text| text.contains('.')) && !mapped_quad(elements)
    {
        return inert(format!(
            "an IPv6 address holds a dotted quad in \"::ffff:\" and the quad alone; write the \
             hexadecimal groups, or compare context.input.{IP4} to name the IPv4 address it carries"
        ));
    }
    for text in literals {
        if let Some(character) = text
            .chars()
            .find(|character| !is_address_char(attribute, *character))
        {
            return inert(format!(
                "an address holds no \"{}\"; context.input.{attribute} holds only {}",
                character.escape_debug(),
                address_characters(attribute)
            ));
        }
    }
    Finding::Sound
}

/// Whether an IPv6 pattern can reach the one wire form that holds a dotted quad, which is
/// `::ffff:` and a dotted quad and nothing else.
fn mapped_quad(elements: &[PatternElement]) -> bool {
    let quad = |text: &str| text.chars().all(|c| c.is_ascii_digit() || c == '.');
    let (head, rest) = match elements.split_first() {
        Some((PatternElement::Wildcard, _)) => return true,
        Some((PatternElement::Literal(text), rest)) => (text, rest),
        None => return false,
    };
    // A head that stops inside "::ffff:" leaves the rest of it to the wildcard that follows.
    if "::ffff:".starts_with(head.as_str())
        && matches!(rest.first(), Some(PatternElement::Wildcard))
    {
        return true;
    }
    head.strip_prefix("::ffff:").is_some_and(quad)
        && rest.iter().all(|element| match element {
            PatternElement::Literal(text) => quad(text),
            PatternElement::Wildcard => true,
        })
}

/// Whether a pinned address under `attribute` ever holds `character`.
fn is_address_char(attribute: &str, character: char) -> bool {
    if attribute == IP4 {
        character.is_ascii_digit() || character == '.'
    } else {
        character.is_ascii_digit() || matches!(character, 'a'..='f' | ':' | '.')
    }
}

/// Every character a pinned address under `attribute` holds.
fn address_characters(attribute: &str) -> &'static str {
    if attribute == IP4 {
        "digits and \".\""
    } else {
        "digits, \"a\" to \"f\", \":\", and \".\""
    }
}

/// What `attribute` holds, and what to compare for an address of the other family.
///
/// An IPv6 form that carries an IPv4 address reaches `ip4` as that address, so a literal of that
/// shape names both choices: the carried address, or this one wire form.
fn other_family_advice(attribute: &str, address: IpAddr) -> String {
    if attribute == IP4 {
        if let Some(carried) = crate::address::ip4(address) {
            return format!(
                "context.input.{IP4} holds an IPv4 address; write \"{carried}\" to reach every \
                 encoding that carries it, or compare context.input.{IP6} to reach this one wire \
                 form"
            );
        }
        return format!(
            "context.input.{IP4} holds an IPv4 address; compare context.input.{IP6} instead"
        );
    }
    format!("context.input.{IP6} holds an IPv6 address; compare context.input.{IP4} instead")
}

/// `address` as `attribute` spells it, or `None` when the address is of the other family.
fn canonical_under(attribute: &str, address: IpAddr) -> Option<String> {
    if attribute == IP4 {
        crate::address::ip4(address).filter(|_| address.is_ipv4())
    } else {
        crate::address::ip6(address)
    }
}

/// How `attribute` spells the address it holds.
fn spelling_rule(attribute: &str) -> &'static str {
    if attribute == IP4 {
        "an IPv4 address is spelled as a dotted quad"
    } else {
        "an IPv6 address is spelled compressed and in lowercase, and keeps the dotted quad of an \
         IPv4-mapped form"
    }
}

/// Why no pinned address equals `literal`, which parses as no [`IpAddr`].
fn unpinnable_advice(attribute: &str, literal: &str) -> String {
    if literal.is_empty() {
        return "an address is never empty".to_string();
    }
    if let Some(within) = address_before_port(literal) {
        return match canonical_under(attribute, within) {
            Some(canonical) => format!(
                "an address carries no port; write \"{canonical}\" and compare context.input.port"
            ),
            None => other_family_advice(attribute, within),
        };
    }
    if let Some(within) = bracketed(literal).and_then(|inner| inner.parse().ok()) {
        return match canonical_under(attribute, within) {
            Some(canonical) => format!("an address carries no brackets; write \"{canonical}\""),
            None => other_family_advice(attribute, within),
        };
    }
    let family = if attribute == IP4 { "IPv4" } else { "IPv6" };
    format!(
        "context.input.{attribute} holds the {family} address the gateway pinned; compare \
         context.input.{HOST} to pin a name"
    )
}

/// The address `literal` holds before a numeric port suffix, as `[v6]:port` or `v4:port`; a bare
/// IPv6 prefix with one group too many reads as neither.
fn address_before_port(literal: &str) -> Option<IpAddr> {
    let (address, port) = literal.rsplit_once(':')?;
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    match bracketed(address) {
        Some(inner) => inner.parse().ok(),
        None => address.parse::<Ipv4Addr>().ok().map(IpAddr::V4),
    }
}

/// What `literal` holds inside `[…]`.
fn bracketed(literal: &str) -> Option<&str> {
    literal.strip_prefix('[')?.strip_suffix(']')
}

/// A host pattern whose every literal element holds only bytes a bound host holds.
fn judge_host_pattern(elements: &[PatternElement], pattern: &str) -> Finding {
    let refuse = |advice: String| {
        Finding::Inert(format!(
            "compares context.input.{HOST} with the pattern \"{pattern}\", which no destination \
             host can match; {advice}"
        ))
    };
    for element in elements {
        let PatternElement::Literal(text) = element else {
            continue;
        };
        if !text.is_ascii() {
            return refuse(punycode_advice());
        }
        let lowercase = text.to_ascii_lowercase();
        if let Some(byte) = lowercase.bytes().find(|byte| !is_host_byte(*byte)) {
            return refuse(format!(
                "a host holds no \"{}\"; it holds only letters, digits, \".\", \"-\", and \"_\", \
                 or an IP address",
                char::from(byte).escape_debug()
            ));
        }
        if *text != lowercase {
            let corrected = render(&lowercased(elements));
            return refuse(format!(
                "a host is spelled in lowercase; write \"{corrected}\""
            ));
        }
    }
    if let Some(PatternElement::Literal(last)) = elements.last()
        && last.ends_with('.')
    {
        let corrected = pattern.trim_end_matches('.');
        return refuse(if corrected.is_empty() {
            "a host is never empty".to_string()
        } else {
            format!("a host carries no trailing dot; write \"{corrected}\"")
        });
    }
    Finding::Sound
}

/// Why no bound host equals `canonical`, which is already in [`normalize_host`] form.
fn unbindable_advice(canonical: &str) -> String {
    if !canonical.is_ascii() {
        return punycode_advice();
    }
    if canonical.is_empty() {
        return "a host is never empty".to_string();
    }
    if let Some(host) = host_before_port(canonical) {
        return format!("a host carries no port; write \"{host}\" and compare context.input.port");
    }
    "a host holds only letters, digits, \".\", \"-\", and \"_\", or an IP address".to_string()
}

fn punycode_advice() -> String {
    "an internationalized host reaches the gateway in its punycode form, so write the \"xn--…\" \
     spelling"
        .to_string()
}

/// The bindable host `canonical` holds before a numeric port suffix.
fn host_before_port(canonical: &str) -> Option<&str> {
    let (host, port) = canonical.rsplit_once(':')?;
    (!port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) && is_bindable_host(host))
        .then_some(host)
}

/// Whether a bound host ever holds `byte`, which it does for a lowercase name and for an IP.
fn is_host_byte(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-' | b'_' | b':')
}

fn lowercased(elements: &[PatternElement]) -> Vec<PatternElement> {
    elements
        .iter()
        .map(|element| match element {
            PatternElement::Wildcard => PatternElement::Wildcard,
            PatternElement::Literal(text) => PatternElement::Literal(text.to_ascii_lowercase()),
        })
        .collect()
}

/// Whether `text` holds `home` as a whole run of path components, bounded by `/` on both sides.
fn contains_home_component(text: &str, home: &str) -> bool {
    text.match_indices(home).any(|(index, _)| {
        let before = text[..index].chars().next_back();
        let after = text[index + home.len()..].chars().next();
        matches!(before, None | Some('/')) && matches!(after, None | Some('/'))
    })
}

/// Refuse a location root that no reported path can match, with the spelling to write instead.
fn judge_location_root(
    name: &str,
    root: &Path,
    home: &Path,
    lists_home: bool,
) -> Result<(), PolicyError> {
    let unmatchable = |reason: String| PolicyError::UnmatchableLocation {
        name: name.to_string(),
        directory: root.to_path_buf(),
        reason,
    };
    let text = root.to_string_lossy();
    if has_trailing_slash(&text) {
        return Err(unmatchable(format!(
            "a reported path has no trailing slash; write \"{}\"",
            text.trim_end_matches('/')
        )));
    }
    if text.contains("//") {
        return Err(unmatchable(format!(
            "a reported path has no empty component; write \"{}\"",
            collapse_slashes(&text)
        )));
    }
    let homes = home_spellings(home);
    let on_disk = if text == "~" {
        home.to_path_buf()
    } else if let Some(rest) = text.strip_prefix("~/") {
        home.join(rest)
    } else {
        root.to_path_buf()
    };
    let resolved = crate::path::resolve_host_directory(&on_disk).map_err(|reason| {
        PolicyError::UnresolvableLocation {
            name: name.to_string(),
            directory: root.to_path_buf(),
            reason,
        }
    })?;
    let reported = home_relative_spelling(&resolved, &homes)
        .unwrap_or_else(|| resolved.to_string_lossy().into_owned());
    if reported != text {
        return Err(unmatchable(format!(
            "a path here is reported as \"{reported}\"; write \"{reported}\""
        )));
    }
    if !lists_home
        && !reported.starts_with('~')
        && homes.iter().any(|spelling| spelling.starts_with(&resolved))
    {
        let example = folder_beside_the_home(&resolved, &homes)
            .map(|folder| format!(", such as \"{}\"", folder.display()))
            .unwrap_or_default();
        return Err(PolicyError::LocationHoldsHome {
            name: name.to_string(),
            directory: root.to_path_buf(),
            advice: format!("add \"~\" to include the home, or list the folders you mean{example}"),
        });
    }
    Ok(())
}

/// A folder directly in `root` that holds no spelling of the home, for the advice on a root that
/// holds the home.
fn folder_beside_the_home(root: &Path, homes: &[PathBuf]) -> Option<PathBuf> {
    let mut folders: Vec<PathBuf> = std::fs::read_dir(root)
        .ok()?
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .map(|entry| entry.path())
        .filter(|folder| !homes.iter().any(|home| home.starts_with(folder)))
        .collect();
    folders.sort();
    folders.into_iter().next()
}

/// The operator home as stated and, when it differs, as canonical.
fn home_spellings(home: &Path) -> Vec<PathBuf> {
    let mut homes = vec![home.to_path_buf()];
    if let Ok(canonical) = home.canonicalize()
        && canonical != home
    {
        homes.push(canonical);
    }
    homes
}

/// `path` spelled `~` or `~/…` under one of `homes`, as a request reports it, or `None`.
fn home_relative_spelling(path: &Path, homes: &[PathBuf]) -> Option<String> {
    homes.iter().find_map(|home| {
        let rest = path.strip_prefix(home).ok()?;
        Some(if rest.as_os_str().is_empty() {
            "~".to_string()
        } else {
            format!("~/{}", rest.to_string_lossy())
        })
    })
}

/// `text` with each run of `/` collapsed to one.
fn collapse_slashes(text: &str) -> String {
    let mut collapsed = String::with_capacity(text.len());
    for character in text.chars() {
        if !(character == '/' && collapsed.ends_with('/')) {
            collapsed.push(character);
        }
    }
    collapsed
}

/// The home `literal` names or sits under, when there is one.
fn home_prefix<'h>(literal: &str, homes: &'h [String]) -> Option<&'h str> {
    homes
        .iter()
        .find(|home| {
            literal == home.as_str()
                || (home.as_str() == "/" && literal.starts_with('/'))
                || literal
                    .strip_prefix(home.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        })
        .map(String::as_str)
}

/// `literal` respelled `~/…` under `home`; a pattern prefix keeps its trailing slash.
fn home_relative(literal: &str, home: &str, keep_trailing_slash: bool) -> String {
    let rest = if home == "/" {
        literal.strip_prefix('/').unwrap_or(literal)
    } else {
        literal[home.len()..].trim_start_matches('/')
    };
    let rest = if keep_trailing_slash {
        rest
    } else {
        rest.trim_end_matches('/')
    };
    if rest.is_empty() {
        if keep_trailing_slash && literal.ends_with('/') {
            "~/".to_string()
        } else {
            "~".to_string()
        }
    } else {
        format!("~/{rest}")
    }
}

/// One token for each character of a pattern, and `None` for a wildcard.
fn tokens_of(elements: &[PatternElement]) -> Vec<Option<char>> {
    elements
        .iter()
        .flat_map(|element| match element {
            PatternElement::Wildcard => vec![None],
            PatternElement::Literal(text) => text.chars().map(Some).collect(),
        })
        .collect()
}

/// The home-relative forms of a `/`-rooted pattern: one for each place the pattern can be when it
/// has matched a whole home, written as the pattern's remainder under `~`.
///
/// A state at a `/` token gives `~/` and what follows it, so `/*/.ssh/*` gives `~/.ssh/*`. A state
/// at a wildcard, which the pattern's wildcard ran past the end of the home to reach, gives `~/*`
/// and what follows it, so `/*.pem` gives `~/*.pem`. That holds when a `/` follows the wildcard
/// too: `*` matches across `/`, so `/*/.ssh/*` also reaches `~/project/.ssh/id`, and it gives
/// `~/*/.ssh/*` beside `~/.ssh/*`. A state at the end of the
/// pattern gives `~`. The pattern's own wildcards are kept, so a counterpart never widens the rule
/// past what the pattern reaches, and none starts with a wildcard.
fn home_counterparts(elements: &[PatternElement], homes: &[String]) -> Vec<Vec<Option<char>>> {
    let tokens = tokens_of(elements);
    let mut counterparts: Vec<Vec<Option<char>>> = Vec::new();
    for home in homes.iter().filter(|home| home.as_str() != "/") {
        for index in home_states(&tokens, home) {
            let counterpart = match tokens.get(index) {
                None => vec![Some('~')],
                Some(Some('/')) => {
                    let mut form = vec![Some('~'), Some('/')];
                    form.extend_from_slice(&tokens[index + 1..]);
                    form
                }
                Some(None) => {
                    let mut form = vec![Some('~'), Some('/'), None];
                    form.extend_from_slice(&tokens[index + 1..]);
                    form
                }
                Some(_) => continue,
            };
            if !counterparts.contains(&counterpart) {
                counterparts.push(counterpart);
            }
        }
    }
    let whole = vec![Some('~'), Some('/'), None];
    // A pattern that reaches the home itself and everything under it is told to compare with the
    // whole home, which is what those two forms are together.
    if counterparts.contains(&vec![Some('~')]) && counterparts.contains(&whole) {
        counterparts.clear();
    }
    counterparts
}

/// The patterns `counterparts` write, each once, as a `like` pattern spells them.
fn spelled(counterparts: &[Vec<Option<char>>]) -> Vec<String> {
    let mut forms: Vec<String> = Vec::new();
    for counterpart in counterparts {
        let form: String = counterpart
            .iter()
            .map(|token| match token {
                None => "*".to_string(),
                Some('*') => "\\*".to_string(),
                Some('\\') => "\\\\".to_string(),
                Some('"') => "\\\"".to_string(),
                Some(character) => character.to_string(),
            })
            .collect();
        if !forms.contains(&form) {
            forms.push(form);
        }
    }
    forms
}

/// Whether the rule's other comparisons of `attribute` reach what a pattern above the home reaches
/// under it, or leave the home out on purpose in an `unless` clause.
///
/// What covers the home: `like "~*"`; `like "~/*"` with `== "~"` beside it; or every one of the
/// `counterparts`, the message asks for all of them. A partial comparison such as
/// `like "~/project/*"` or `== "~"` alone covers no more than it names. What leaves the home out on purpose: `like "~*"` or `like "~/*"` in an
/// `unless` clause.
fn covers_home(
    attribute: &str,
    names_home: &[(String, Comparison)],
    excluded: &[(String, Comparison)],
    counterparts: &[Vec<Option<char>>],
) -> bool {
    let tilde = vec![Some('~')];
    let tilde_any = vec![Some('~'), None];
    let tilde_slash_any = vec![Some('~'), Some('/'), None];
    let patterns = |comparisons: &[(String, Comparison)]| -> Vec<Vec<Option<char>>> {
        comparisons
            .iter()
            .filter(|(name, _)| name == attribute)
            .filter_map(|(_, comparison)| match comparison {
                Comparison::Like(elements) => Some(tokens_of(elements)),
                Comparison::Equals(_) => None,
            })
            .collect()
    };
    let likes = patterns(names_home);
    let names_the_home_itself = likes.contains(&tilde)
        || names_home.iter().any(|(name, comparison)| {
            name == attribute && matches!(comparison, Comparison::Equals(literal) if literal == "~")
        });
    likes.contains(&tilde_any)
        || (likes.contains(&tilde_slash_any) && names_the_home_itself)
        || (!counterparts.is_empty()
            && counterparts.iter().all(|counterpart| {
                (*counterpart == tilde && names_the_home_itself) || likes.contains(counterpart)
            }))
        || patterns(excluded)
            .iter()
            .any(|like| *like == tilde_any || *like == tilde_slash_any)
}

/// Whether `elements` match some path that is `home` or sits under it, in its absolute spelling.
fn reaches_under(elements: &[PatternElement], home: &str) -> bool {
    !home_states(&tokens_of(elements), home).is_empty()
}

/// Where the pattern can stand, as an index into `tokens`, once it has matched all of `home`, and
/// what it has left matches what follows a path under the home: nothing, or a separator and
/// anything after it. Empty when the pattern reaches no path that is `home` or sits under it.
///
/// The pattern is run over the characters of `home`.
fn home_states(tokens: &[Option<char>], home: &str) -> BTreeSet<usize> {
    // A wildcard may match nothing, so a state at one is also a state past it.
    let widen = |states: &mut BTreeSet<usize>| {
        let mut pending: Vec<usize> = states.iter().copied().collect();
        while let Some(index) = pending.pop() {
            if tokens.get(index) == Some(&None) && states.insert(index + 1) {
                pending.push(index + 1);
            }
        }
    };
    let mut states = BTreeSet::from([0]);
    widen(&mut states);
    for character in home.chars() {
        let mut next = BTreeSet::new();
        for &index in &states {
            match tokens.get(index) {
                Some(None) => {
                    next.insert(index);
                }
                Some(Some(literal)) if *literal == character => {
                    next.insert(index + 1);
                }
                _ => {}
            }
        }
        widen(&mut next);
        if next.is_empty() {
            return next;
        }
        states = next;
    }
    states.retain(|&index| matches!(tokens.get(index), None | Some(None | Some('/'))));
    states
}

/// Whether a path literal starts where every reported path starts: at `/`, or at the operator home.
fn is_anchored(literal: &str) -> bool {
    literal.starts_with('/') || literal == "~" || literal.starts_with("~/")
}

/// Whether a pattern's leading literal can begin a reported path.
fn is_anchored_prefix(first: &str) -> bool {
    first.starts_with('/')
        || (first.starts_with('~') && (first.len() == 1 || first[1..].starts_with('/')))
}

/// Whether `text` holds an empty, `.`, or `..` segment that no reported path holds.
fn has_dot_segment(text: &str, starts: bool, ends: bool) -> bool {
    // A segment counts only when `text` shows both of its ends: `starts` when nothing precedes
    // `text`, and `ends` when nothing follows it, so a wildcard beside it may still complete a name
    // such as `..config`. A trailing slash is left to its own refusal.
    let body = if ends {
        text.strip_suffix('/').unwrap_or(text)
    } else {
        text
    };
    let segments: Vec<&str> = body.split('/').collect();
    let last = segments.len() - 1;
    segments.iter().enumerate().any(|(index, segment)| {
        let whole = (index > 0 || starts) && (index < last || ends);
        let anchor = index == 0 && starts;
        whole && !anchor && matches!(*segment, "" | "." | "..")
    })
}

/// What to write in place of a relative path literal.
fn relative_advice(literal: &str) -> String {
    let named = !literal.is_empty()
        && literal
            .split('/')
            .all(|segment| !matches!(segment, "" | "." | ".."));
    if named {
        let escaped = literal.replace('*', "\\*");
        format!(
            "write \"/…\" or \"~/…\", or compare with like \"*/{escaped}\" to match it in any \
             directory"
        )
    } else {
        "write \"/…\" or \"~/…\"".to_string()
    }
}

/// What to write in place of a non-canonical path literal, resolved and then spelled `~/…` when it
/// falls under the operator home.
fn canonical_advice(literal: &str, homes: &[String]) -> String {
    if literal.starts_with('/') {
        let normalized = crate::path::normalize_virtual(literal);
        let normalized = normalized.to_string_lossy();
        let corrected = match home_prefix(&normalized, homes) {
            Some(home) => home_relative(&normalized, home, false),
            None => normalized.into_owned(),
        };
        return format!("write \"{corrected}\"");
    }
    let rest = literal.strip_prefix('~').unwrap_or(literal);
    match resolved_under_home(rest) {
        Some(resolved) if resolved.is_empty() => "write \"~\"".to_string(),
        Some(resolved) => format!("write \"~/{resolved}\""),
        None => RESOLVE_ADVICE.to_string(),
    }
}

/// What to write in place of a pattern whose literal holds a non-canonical segment.
fn pattern_advice(elements: &[PatternElement]) -> &'static str {
    let climbs = elements.iter().any(|element| {
        matches!(element, PatternElement::Literal(text) if text.split('/').any(|segment| segment == ".."))
    });
    if climbs {
        RESOLVE_ADVICE
    } else {
        "remove the empty and . segments"
    }
}

/// The advice for a `..` segment that names the parent of the directory before it.
const RESOLVE_ADVICE: &str =
    "resolve each .. against the directory before it, as /a/b/../c names /a/c";

/// The segments of a home-relative path after resolving `.` and `..`, or `None` when a `..` climbs
/// out of the operator home.
fn resolved_under_home(rest: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for segment in rest.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            named => parts.push(named),
        }
    }
    Some(parts.join("/"))
}

fn has_trailing_slash(literal: &str) -> bool {
    literal.len() > 1 && literal.ends_with('/')
}

fn render(elements: &[PatternElement]) -> String {
    elements
        .iter()
        .map(|element| match element {
            PatternElement::Wildcard => "*".to_string(),
            PatternElement::Literal(text) => text.replace('*', "\\*"),
        })
        .collect()
}

pub(crate) fn rule_name(policy: &Policy) -> String {
    match policy.annotation("id") {
        Some(id) => format!("rule @id(\"{id}\")"),
        None => format!(
            "the {} rule with no @id",
            match policy.effect() {
                cedar_policy::Effect::Permit => "permit",
                cedar_policy::Effect::Forbid => "forbid",
            }
        ),
    }
}

/// What [`collect`] read out of one rule's conditions.
#[derive(Default)]
struct Collected {
    comparisons: Vec<(String, Comparison)>,
    /// The reads of a checked attribute that a recognised shape accounts for, by node address.
    judged: HashSet<*const Value>,
}

/// Every comparison of `context.input.<attribute>` with a literal, anywhere in `node`.
///
/// A record or a set around both operands is the comparison it wraps: records compare field by
/// field, and a set holds the attribute when any of its members equals the literal. `contains`,
/// `containsAny`, and `containsAll` compare each member of the set they are called on with each
/// member they are given.
fn collect(node: &Value, out: &mut Collected) {
    match node {
        Value::Array(items) => items.iter().for_each(|item| collect(item, out)),
        Value::Object(fields) => {
            collect_here(fields, out);
            fields.values().for_each(|value| collect(value, out));
        }
        _ => {}
    }
}

/// The comparisons one expression makes itself, leaving out those of the expressions inside it.
fn collect_here(fields: &serde_json::Map<String, Value>, out: &mut Collected) {
    if let Some(operands) = fields.get("==") {
        compare(&operands["left"], &operands["right"], out);
    }
    if let Some(operands) = fields.get("like")
        && let Some(attribute) = input_attribute(&operands["left"])
        && let Some(elements) = pattern_elements(&operands["pattern"])
    {
        out.judged.insert(std::ptr::from_ref(&operands["left"]));
        out.comparisons
            .push((attribute, Comparison::Like(elements)));
    }
    if let Some(operands) = fields.get("contains") {
        for member in set_members(&operands["left"]) {
            compare(member, &operands["right"], out);
        }
    }
    for method in ["containsAny", "containsAll"] {
        if let Some(operands) = fields.get(method) {
            for member in set_members(&operands["left"]) {
                for other in set_members(&operands["right"]) {
                    compare(member, other, out);
                }
            }
        }
    }
}

/// Collect what equating `left` with `right` compares, looking through matching records and sets.
fn compare(left: &Value, right: &Value, out: &mut Collected) {
    for (side, other) in [(left, right), (right, left)] {
        if let Some(attribute) = input_attribute(side)
            && let Some(literal) = string_value(other)
        {
            out.judged.insert(std::ptr::from_ref(side));
            out.comparisons
                .push((attribute, Comparison::Equals(literal)));
        }
    }
    if let (Some(Value::Object(left_fields)), Some(Value::Object(right_fields))) =
        (left.get("Record"), right.get("Record"))
    {
        for (name, left_value) in left_fields {
            if let Some(right_value) = right_fields.get(name) {
                compare(left_value, right_value, out);
            }
        }
    }
    for left_member in set_members(left) {
        for right_member in set_members(right) {
            compare(left_member, right_member, out);
        }
    }
}

/// Every comparison under an odd number of `!`, counting `negated` as one, as [`collect`] reads it.
fn collect_negated(node: &Value, negated: bool, out: &mut Collected) {
    match node {
        Value::Array(items) => items
            .iter()
            .for_each(|item| collect_negated(item, negated, out)),
        Value::Object(fields) => {
            if negated {
                collect_here(fields, out);
            }
            let negated = negated != fields.contains_key("!");
            fields
                .values()
                .for_each(|value| collect_negated(value, negated, out));
        }
        _ => {}
    }
}

/// The members of a set literal, or none for any other expression.
fn set_members(node: &Value) -> &[Value] {
    node.get("Set")
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// The first checked attribute `scope` judges that `node` reads where no recognised shape accounts
/// for the read, or `None` when every read is accounted for.
fn unjudged_read(scope: &Scope, node: &Value, judged: &HashSet<*const Value>) -> Option<String> {
    match node {
        Value::Array(items) => items
            .iter()
            .find_map(|item| unjudged_read(scope, item, judged)),
        Value::Object(fields) => {
            if let Some(attribute) = input_attribute(node) {
                return (scope.checks(&attribute).is_some()
                    && !judged.contains(&std::ptr::from_ref(node)))
                .then_some(attribute);
            }
            fields
                .values()
                .find_map(|value| unjudged_read(scope, value, judged))
        }
        _ => None,
    }
}

/// The checked attribute when `node` reads a path, program, host, address, method, or resource uri
/// under `context.input`.
fn input_attribute(node: &Value) -> Option<String> {
    let access = node.get(".")?;
    let attribute = access.get("attr")?.as_str()?;
    if ![
        PATH,
        PROGRAM_PATH,
        PROGRAM,
        CWD,
        HOST,
        IP4,
        IP6,
        METHOD,
        URI,
    ]
    .contains(&attribute)
    {
        return None;
    }
    is_context_input(access.get("left")?).then(|| attribute.to_string())
}

/// The first read of `context.input` in `node`: `context.input.<attribute>` when it names one.
fn input_read(node: &Value) -> Option<String> {
    match node {
        Value::Array(items) => items.iter().find_map(input_read),
        Value::Object(fields) => {
            for operator in [".", "has"] {
                if let Some(access) = fields.get(operator)
                    && access.get("left").is_some_and(is_context_input)
                    && let Some(attribute) = access.get("attr").and_then(Value::as_str)
                {
                    return Some(format!("context.input.{attribute}"));
                }
            }
            if is_context_input(node) {
                return Some("context.input".to_string());
            }
            fields.values().find_map(input_read)
        }
        _ => None,
    }
}

fn is_context_input(node: &Value) -> bool {
    node.get(".").is_some_and(|access| {
        access.get("attr").and_then(Value::as_str) == Some("input")
            && access
                .get("left")
                .and_then(|left| left.get("Var"))
                .and_then(Value::as_str)
                == Some("context")
    })
}

fn string_value(node: &Value) -> Option<String> {
    node.get("Value")?.as_str().map(str::to_string)
}

/// The pattern with adjacent literal characters joined into one element.
fn pattern_elements(node: &Value) -> Option<Vec<PatternElement>> {
    let mut elements: Vec<PatternElement> = Vec::new();
    for element in node.as_array()? {
        match element {
            Value::String(wildcard) if wildcard == "Wildcard" => {
                elements.push(PatternElement::Wildcard);
            }
            Value::Object(fields) => {
                let text = fields.get("Literal")?.as_str()?;
                match elements.last_mut() {
                    Some(PatternElement::Literal(run)) => run.push_str(text),
                    _ => elements.push(PatternElement::Literal(text.to_string())),
                }
            }
            _ => return None,
        }
    }
    Some(elements)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A raw Cedar parse; `tests/path_spelling.rs` covers the Dogwood lowering.
    fn parsed(source: &str) -> PolicySet {
        source.parse().expect("the policy parses")
    }

    /// The removed-attribute refusal, the scope refusal, then the spelling judge, in load order.
    fn judge(policies: &PolicySet, operator: &Operator) -> Result<Vec<PolicyWarning>, PolicyError> {
        refuse_removed_address_attribute(policies, &|_| None).map_err(Refused::into_error)?;
        refuse_input_across_families(policies, &|_| None).map_err(Refused::into_error)?;
        super::judge(policies, operator)
    }

    fn anchored() -> Operator {
        Operator::unanchored().anchored_at("/Users/me")
    }

    #[test]
    fn an_absolute_path_under_the_home_is_refused_with_its_home_relative_form() {
        let policies = parsed(
            r#"@id("secrets")
            permit(principal, action == Box::Action::"fs:read", resource)
            when { context.input.path == "/Users/me/project/secrets.env" };"#,
        );
        let error = judge(&policies, &anchored()).unwrap_err().to_string();
        assert!(error.contains("rule @id(\"secrets\")"), "{error}");
        assert!(error.contains("\"~/project/secrets.env\""), "{error}");

        let directory = parsed(
            r#"permit(principal, action == Box::Action::"fs:read", resource)
            when { context.input.path == "/Users/me/project/" };"#,
        );
        let error = judge(&directory, &anchored()).unwrap_err().to_string();
        assert!(error.contains("write \"~/project\""), "{error}");
    }

    #[test]
    fn the_home_is_judged_by_path_component() {
        let policies = parsed(
            r#"permit(principal, action == Box::Action::"fs:read", resource)
            when { context.input.path == "/Users/meow/file" };"#,
        );
        assert!(judge(&policies, &anchored()).is_ok());
    }

    #[test]
    fn a_pattern_rooted_at_the_home_is_refused_and_a_pattern_naming_it_later_warns() {
        let rooted = parsed(
            r#"permit(principal, action == Box::Action::"fs:read", resource)
            when { context.input.path like "/Users/me/project/*" };"#,
        );
        let error = judge(&rooted, &anchored()).unwrap_err().to_string();
        assert!(error.contains("\"~/project/*\""), "{error}");

        let later = parsed(
            r#"permit(principal, action == Box::Action::"fs:read", resource)
            when { context.input.path like "*/Users/me/*" };"#,
        );
        let warnings = judge(&later, &anchored()).expect("a warning, not a refusal");
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].to_string().contains("*/Users/me/*"));

        let interior = parsed(
            r#"permit(principal, action == Box::Action::"fs:read", resource)
            when { context.input.path like "/opt/Users/me/*" || context.input.path like "*/opt/Users/meow/*" };"#,
        );
        assert!(
            judge(&interior, &anchored())
                .expect("distinct paths")
                .is_empty()
        );
    }

    #[test]
    fn a_trailing_slash_is_refused_in_a_literal_and_in_a_pattern() {
        let literal = parsed(
            r#"permit(principal, action == Box::Action::"fs:read", resource)
            when { context.input.path == "~/project/" };"#,
        );
        let error = judge(&literal, &Operator::unanchored())
            .unwrap_err()
            .to_string();
        assert!(error.contains("write \"~/project\""), "{error}");

        let pattern = parsed(
            r#"permit(principal, action == Box::Action::"fs:read", resource)
            when { context.input.path like "~/*/" };"#,
        );
        let error = judge(&pattern, &Operator::unanchored())
            .unwrap_err()
            .to_string();
        assert!(error.contains("write \"~/*\""), "{error}");
    }

    /// Every reported path starts at `/` or the operator home, so a relative literal or pattern
    /// guards nothing.
    #[test]
    fn a_relative_path_is_refused_in_a_literal_and_in_a_pattern() {
        for (rule, expected) in [
            (
                r#"context.input.path == "secret.env""#,
                "compares context.input.path with \"secret.env\", and a path is spelled from \
                 the root as /… or from the operator home as ~/…; write \"/…\" or \"~/…\", or \
                 compare with like \"*/secret.env\" to match it in any directory",
            ),
            (r#"context.input.path like ".ssh/*""#, "\".ssh/*\""),
            (r#"context.input.path == "~user/notes""#, "\"~user/notes\""),
            (
                r#"context.input.path == "build*.log""#,
                "like \"*/build\\*.log\"",
            ),
            (r#"context.input.path like "~user/*""#, "\"~user/*\""),
        ] {
            let policies = parsed(&format!(
                r#"forbid(principal, action == Box::Action::"fs:read", resource)
                when {{ {rule} }};"#
            ));
            let error = judge(&policies, &Operator::unanchored())
                .unwrap_err()
                .to_string();
            assert!(
                error.contains(expected) && error.contains("from the root as /…"),
                "{rule}: {error}"
            );
        }
        let shell = parsed(
            r#"forbid(principal, action == Box::Action::"shell:spawn", resource)
            when { context.input.program_path == "bin/tool" || context.input.cwd == "project" };"#,
        );
        assert!(judge(&shell, &Operator::unanchored()).is_err());
    }

    /// A reported path is canonical, so a literal with an empty, `.`, or `..` segment guards nothing.
    #[test]
    fn a_dot_segment_is_refused_in_a_literal_and_in_a_pattern() {
        for (rule, expected) in [
            (
                r#"context.input.path == "/tmp/../etc/passwd""#,
                "write \"/etc/passwd\"",
            ),
            (
                r#"context.input.path == "/etc//passwd""#,
                "write \"/etc/passwd\"",
            ),
            (r#"context.input.path == "~/./notes""#, "write \"~/notes\""),
            (
                r#"context.input.path == "~/project/../other/secrets.env""#,
                "write \"~/other/secrets.env\"",
            ),
            (r#"context.input.path == "~/../etc""#, "resolve each .."),
            (
                r#"context.input.path like "~/work/../*""#,
                "resolve each ..",
            ),
            (
                r#"context.input.path like "*/./secret""#,
                "remove the empty and . segments",
            ),
            (r#"context.input.path like "*/..""#, "resolve each .."),
        ] {
            let policies = parsed(&format!(
                r#"forbid(principal, action == Box::Action::"fs:read", resource)
                when {{ {rule} }};"#
            ));
            let error = judge(&policies, &Operator::unanchored())
                .unwrap_err()
                .to_string();
            assert!(
                error.contains(expected) && error.contains("segments"),
                "{rule}: {error}"
            );
        }
    }

    /// An absolute literal under the home with a `..` segment is resolved before it is spelled
    /// `~/…`, so the advice names a spelling that loads.
    #[test]
    fn a_dot_segment_under_the_home_is_resolved_before_it_is_spelled_from_the_home() {
        let operator = Operator::unanchored().anchored_at("/home/dev");
        for (rule, expected) in [
            (
                r#"context.input.path == "/home/dev/project/../secrets.env""#,
                "write \"~/secrets.env\"",
            ),
            (
                r#"context.input.path == "/home/dev/../other/x""#,
                "write \"/home/other/x\"",
            ),
        ] {
            let policies = parsed(&format!(
                r#"forbid(principal, action == Box::Action::"fs:read", resource)
                when {{ {rule} }};"#
            ));
            let error = judge(&policies, &operator).unwrap_err().to_string();
            assert!(error.contains(expected), "{rule}: {error}");
        }
        let pattern = parsed(
            r#"forbid(principal, action == Box::Action::"fs:read", resource)
            when { context.input.path like "/home/dev/a/../*" };"#,
        );
        let error = judge(&pattern, &operator).unwrap_err().to_string();
        assert!(error.contains("resolve each .."), "{error}");
    }

    /// A pattern over everything under the home keeps the separator after `~`, since `~*` also
    /// matches the home itself.
    #[test]
    fn a_pattern_over_the_whole_home_is_spelled_with_its_separator() {
        let policies = parsed(
            r#"forbid(principal, action == Box::Action::"fs:read", resource)
            when { context.input.path like "/home/dev/*" };"#,
        );
        let error = judge(&policies, &Operator::unanchored().anchored_at("/home/dev"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("write \"~/*\""), "{error}");

        for (pattern, expected) in [
            ("/home/dev/", "write \"~\""),
            ("/home/dev/project/", "write \"~/project\""),
        ] {
            let policies = parsed(&format!(
                r#"forbid(principal, action == Box::Action::"fs:read", resource)
                when {{ context.input.path like "{pattern}" }};"#
            ));
            let error = judge(&policies, &Operator::unanchored().anchored_at("/home/dev"))
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{pattern}: {error}");
        }
    }

    /// A wildcard may complete a name that starts or ends with dots, and a leading wildcard matches
    /// any prefix, so these patterns load.
    #[test]
    fn a_pattern_a_wildcard_completes_is_sound() {
        let policies = parsed(
            r#"forbid(principal, action == Box::Action::"fs:read", resource)
            when {
                context.input.path like "*secret*" ||
                context.input.path like "*..config" ||
                context.input.path like "*/.ssh/*" ||
                context.input.path like "*../x" ||
                context.input.path like "/tmp/..*" ||
                context.input.path like "~/.ssh/*" ||
                context.input.path like "~*" ||
                context.input.path == "~"
            };"#,
        );
        assert!(judge(&policies, &Operator::unanchored()).is_ok());
    }

    #[test]
    fn the_root_and_a_lone_slash_pattern_are_sound() {
        let policies = parsed(
            r#"permit(principal, action == Box::Action::"fs:read", resource)
            when { context.input.path == "/" || context.input.path like "/" };"#,
        );
        assert!(judge(&policies, &anchored()).is_ok());
    }

    #[test]
    fn a_home_at_the_root_puts_every_absolute_path_under_it() {
        let policies = parsed(
            r#"forbid(principal, action == Box::Action::"fs:read", resource)
            when { context.input.path == "/etc/hosts" };"#,
        );
        let error = judge(&policies, &Operator::unanchored().anchored_at("/"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("write \"~/etc/hosts\""), "{error}");

        let relative = parsed(
            r#"forbid(principal, action == Box::Action::"fs:read", resource)
            when { context.input.path == "~/etc/hosts" };"#,
        );
        assert!(judge(&relative, &Operator::unanchored().anchored_at("/")).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn the_home_is_judged_as_stated_and_as_canonical() {
        let directory = tempfile::tempdir().expect("a directory");
        let real = directory
            .path()
            .canonicalize()
            .expect("canonical")
            .join("real");
        std::fs::create_dir(&real).expect("the real home");
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&real, &link).expect("a symlinked home");

        let through_link = parsed(&format!(
            r#"forbid(principal, action == Box::Action::"fs:read", resource)
            when {{ context.input.path == "{}/.aws/credentials" }};"#,
            link.display()
        ));
        let through_real = parsed(&format!(
            r#"forbid(principal, action == Box::Action::"fs:read", resource)
            when {{ context.input.path == "{}/.aws/credentials" }};"#,
            real.display()
        ));
        let operator = Operator::unanchored().anchored_at(&link);
        for policies in [through_link, through_real] {
            let error = judge(&policies, &operator).unwrap_err().to_string();
            assert!(error.contains("write \"~/.aws/credentials\""), "{error}");
        }
    }

    #[test]
    fn a_program_spelled_as_a_path_warns_and_names_program_path() {
        let policies = parsed(
            r#"permit(principal, action == Box::Action::"shell:spawn", resource)
            when { context.input.program == "/usr/bin/curl" || context.input.program like "*/wget" };"#,
        );
        let warnings = judge(&policies, &Operator::unanchored()).expect("a warning, not a refusal");
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(
            warnings
                .iter()
                .all(|warning| matches!(warning, PolicyWarning::ProgramSpelledAsPath { .. })),
            "{warnings:?}"
        );
        assert!(
            warnings[0]
                .to_string()
                .contains("context.input.program_path")
        );
    }

    #[test]
    fn a_spawn_forbid_on_program_alone_warns_and_names_program_path() {
        for scope in [
            r#"action == Box::Action::"shell:spawn""#,
            r#"action in [Box::Action::"shell:exec", Box::Action::"shell:spawn"]"#,
        ] {
            for condition in [
                r#"context.input.program == "git""#,
                r#"context.input.program like "g*""#,
                r#"["git", "gh"].contains(context.input.program)"#,
                r#"context.input.program == "git" && context.input has arg1 && context.input.arg1 == "push""#,
                r#"!(!(context.input.program == "git"))"#,
            ] {
                let policies = parsed(&format!(
                    r#"@id("no_git")
                    forbid(principal, {scope}, resource)
                    when {{ {condition} }};"#
                ));
                let warnings = judge(&policies, &anchored()).expect("a warning, not a refusal");
                assert_eq!(
                    warnings,
                    vec![PolicyWarning::SpawnForbidOnProgramAlone {
                        rule: "rule @id(\"no_git\")".to_string()
                    }],
                    "{scope} {condition}"
                );
                assert_eq!(warnings[0].code(), diagnostics::Code::P0105);
                assert!(
                    warnings[0].to_string().ends_with(
                        "add comparisons of a typed path and of context.input.program_path, the \
                         resolved file, beside it, as in context.input.program == \"git\" || \
                         context.input.program like \"*/git\" || (context.input has program_path \
                         && context.input.program_path like \"*/git\")"
                    ),
                    "{}",
                    warnings[0]
                );
            }
        }
        // A comparison in `unless` does not hide one in `when`.
        let both = parsed(
            r#"@id("no_git")
            forbid(principal, action == Box::Action::"shell:spawn", resource)
            when { context.input.program like "g*" }
            unless { context.input.program == "gh" };"#,
        );
        assert_eq!(
            judge(&both, &anchored()).expect("a warning, not a refusal"),
            vec![PolicyWarning::SpawnForbidOnProgramAlone {
                rule: "rule @id(\"no_git\")".to_string()
            }]
        );
    }

    #[test]
    fn a_permit_a_forbid_that_compares_program_path_and_a_shell_exec_rule_have_no_spawn_warning() {
        for source in [
            r#"permit(principal, action == Box::Action::"shell:spawn", resource)
               when { context.input.program == "git" };"#,
            r#"forbid(principal, action == Box::Action::"shell:spawn", resource)
               when { context.input.program == "git" && context.input.program_path == "/usr/bin/git" };"#,
            r#"forbid(principal, action == Box::Action::"shell:spawn", resource)
               when { context.input.program == "git" || context.input.program_path like "*/git" };"#,
            r#"forbid(principal, action == Box::Action::"shell:spawn", resource)
               when { context.input.program_path == "/usr/bin/git" };"#,
            r#"forbid(principal, action == Box::Action::"shell:spawn", resource)
               when { context.input has arg1 && context.input.arg1 == "push" };"#,
            r#"forbid(principal, action == Box::Action::"shell:spawn", resource)
               unless { context.input.program == "git" };"#,
            r#"forbid(principal, action == Box::Action::"shell:spawn", resource)
               when { !(context.input.program == "git") };"#,
            r#"forbid(principal, action == Box::Action::"shell:spawn", resource)
               when { context.input.program like "*git" };"#,
            r#"forbid(principal, action == Box::Action::"shell:exec", resource)
               when { context.input.program == "rm" };"#,
        ] {
            assert_eq!(
                judge(&parsed(source), &anchored()).expect("the rule loads"),
                vec![],
                "{source}"
            );
        }
    }

    #[test]
    fn a_pattern_over_a_sibling_of_the_home_is_sound() {
        let policies = parsed(
            r#"forbid(principal, action == Box::Action::"fs:read", resource)
            when { context.input.path like "/Users/meow/*" || context.input.path like "*/Users/meow/*" };"#,
        );
        assert!(judge(&policies, &anchored()).is_ok());
    }

    #[test]
    fn program_path_is_judged_as_a_path_and_not_as_a_program() {
        let policies = parsed(
            r#"permit(principal, action == Box::Action::"shell:spawn", resource)
            when { context.input.program_path == "/usr/bin/curl" };"#,
        );
        assert!(judge(&policies, &anchored()).is_ok());
    }

    #[test]
    fn a_literal_on_either_side_and_in_a_set_is_judged() {
        let reversed = parsed(
            r#"permit(principal, action == Box::Action::"fs:read", resource)
            when { "/Users/me/x" == context.input.path };"#,
        );
        assert!(judge(&reversed, &anchored()).is_err());

        let set = parsed(
            r#"permit(principal, action in [Box::Action::"fs:read", Box::Action::"fs:write"], resource)
            when { ["~/a", "/Users/me/b"].contains(context.input.path) };"#,
        );
        assert!(judge(&set, &anchored()).is_err());
    }

    #[test]
    fn an_input_read_under_no_action_is_refused_and_names_the_actions_to_write() {
        for read in [
            r#"context.input.path == "/etc/hosts""#,
            r#"context.input.program == "git""#,
            r#"context.input.program_path == "/usr/bin/git""#,
            r#"context.input.host == "api.example.com""#,
            r#"context.input.server == "demo""#,
            r#"context.input.operation == Box::FsReadOperation::"read_content""#,
            "context has input && context.input has path",
        ] {
            let policies = parsed(&format!(
                r#"@id("broad") forbid(principal, action, resource) when {{ {read} }};"#
            ));
            let error = judge(&policies, &anchored()).unwrap_err().to_string();
            assert!(
                error.contains("rule @id(\"broad\") reads context.input."),
                "{read}: {error}"
            );
            assert!(error.contains("constrains no action"), "{read}: {error}");
            assert!(
                error.contains("name the action the rule is for"),
                "{read}: {error}"
            );
        }
    }

    #[test]
    fn an_input_read_across_families_is_refused_whatever_the_order() {
        for actions in [
            r#"Box::Action::"fs:read", Box::Action::"http:request""#,
            r#"Box::Action::"http:request", Box::Action::"fs:read""#,
            r#"Box::Action::"net:connect", Box::Action::"http:request""#,
            r#"Box::Action::"fs:read", Box::Action::"mcp:call""#,
            r#"Box::Action::"mcp:call", Box::Action::"fs:read""#,
            r#"Box::Action::"shell:spawn", Box::Action::"fs:read""#,
        ] {
            let policies = parsed(&format!(
                r#"permit(principal, action in [{actions}], resource)
                when {{ context.input has path }};"#
            ));
            let error = judge(&policies, &anchored()).unwrap_err().to_string();
            assert!(
                error.contains("reads context.input.path under actions of more than one family"),
                "{actions}: {error}"
            );
        }

        let grouped = parsed(
            r#"permit(principal, action in [Box::Action::"fs:read", Box::Action::"net:connect", Box::Action::"fs:write"], resource)
            when { context.input.path == "/v1/" };"#,
        );
        let error = judge(&grouped, &anchored()).unwrap_err().to_string();
        assert!(
            error.ends_with(
                r#"write one rule for each family: [Box::Action::"fs:read", Box::Action::"fs:write"] and [Box::Action::"net:connect"]"#
            ),
            "{error}"
        );
    }

    #[test]
    fn a_rule_that_reads_no_input_or_names_one_family_loads() {
        for source in [
            "permit(principal, action, resource);",
            "forbid(principal, action, resource);",
            r#"permit(principal, action in [Box::Action::"fs:read", Box::Action::"net:connect"], resource);"#,
            r#"forbid(principal, action, resource) when { context has input };"#,
            r#"permit(principal, action in [Box::Action::"fs:read", Box::Action::"fs:write", Box::Action::"fs:other"], resource)
               when { context.input.path == "/etc/hosts" };"#,
            r#"permit(principal, action in [Box::Action::"shell:exec", Box::Action::"shell:spawn"], resource)
               when { context.input.program == "git" };"#,
            r#"permit(principal, action == Box::Action::"mcp:call", resource)
               when { context.input.server == "demo" };"#,
        ] {
            assert!(judge(&parsed(source), &anchored()).is_ok(), "{source}");
        }
    }

    #[test]
    fn a_url_path_is_not_judged_as_a_file_path() {
        let url = parsed(
            r#"permit(principal, action == Box::Action::"http:request", resource)
            when { context.input.path == "/v1/models/" || context.input.path == "/Users/me/api" };"#,
        );
        assert!(judge(&url, &anchored()).is_ok());
    }

    #[test]
    fn a_rule_over_another_namespace_is_not_judged() {
        let policies = parsed(
            r#"permit(principal, action == alpha::Action::"read", resource)
            when { context.input.path == "/Users/me/tool-argument" };"#,
        );
        assert!(judge(&policies, &anchored()).is_ok());

        let mixed = parsed(
            r#"permit(principal, action in [Box::Action::"fs:read", alpha::Action::"read"], resource)
            when { context.input.path == "/Users/me/tool-argument" };"#,
        );
        let error = judge(&mixed, &anchored()).unwrap_err().to_string();
        assert!(error.contains("more than one family"), "{error}");
    }

    #[test]
    fn a_path_outside_the_home_is_sound() {
        let policies = parsed(
            r#"forbid(principal, action == Box::Action::"fs:read", resource)
            when { context.input.path == "/etc/hosts" };"#,
        );
        assert!(judge(&policies, &anchored()).is_ok());
    }

    #[test]
    fn a_cased_or_dotted_host_literal_is_refused_with_its_canonical_spelling() {
        for (literal, canonical) in [
            ("API.Example.com", "api.example.com"),
            ("api.example.com.", "api.example.com"),
            ("api.example.com..", "api.example.com"),
            ("XN--Bcher-Kva.example", "xn--bcher-kva.example"),
            ("2001:DB8::1", "2001:db8::1"),
        ] {
            for action in ["net:connect", "websocket:connect"] {
                let policies = parsed(&format!(
                    r#"@id("block_host")
                    forbid(principal, action == Box::Action::"{action}", resource)
                    when {{ context.input.host == "{literal}" }};"#
                ));
                let error = judge(&policies, &Operator::unanchored())
                    .unwrap_err()
                    .to_string();
                assert!(error.contains("rule @id(\"block_host\")"), "{error}");
                assert!(error.contains(&format!("write \"{canonical}\"")), "{error}");
            }
        }
    }

    /// The gateway reports a request method in upper case, so a literal with a lower-case letter
    /// can match no request, on either action that carries a request method.
    #[test]
    fn a_request_method_literal_with_a_lower_case_letter_is_refused_with_its_upper_case_spelling() {
        for (literal, upper) in [
            ("delete", "DELETE"),
            ("Delete", "DELETE"),
            ("dELETE", "DELETE"),
            ("m-search", "M-SEARCH"),
        ] {
            for action in ["http:request", "websocket:connect"] {
                for condition in [
                    format!(r#"context.input.method == "{literal}""#),
                    format!(r#""{literal}" == context.input.method"#),
                    format!(r#"!(context.input.method == "{literal}")"#),
                    format!(r#"["GET", "{literal}"].contains(context.input.method)"#),
                ] {
                    let policies = parsed(&format!(
                        r#"@id("no_delete")
                        forbid(principal, action == Box::Action::"{action}", resource)
                        when {{ {condition} }};"#
                    ));
                    let error = judge(&policies, &Operator::unanchored())
                        .unwrap_err()
                        .to_string();
                    assert!(
                        error.contains(&format!(
                            "rule @id(\"no_delete\") compares context.input.method with \
                             \"{literal}\", and a method is spelled in upper case; write \
                             \"{upper}\""
                        )),
                        "{action} {condition}: {error}"
                    );
                }
            }
        }
    }

    /// A `like` pattern over a request method is held to the same spelling, wildcards kept.
    #[test]
    fn a_request_method_pattern_with_a_lower_case_letter_is_refused() {
        for (pattern, upper) in [("del*", "DEL*"), ("*t", "*T"), ("P*ch", "P*CH")] {
            for action in ["http:request", "websocket:connect"] {
                let policies = parsed(&format!(
                    r#"@id("some")
                    forbid(principal, action == Box::Action::"{action}", resource)
                    when {{ context.input.method like "{pattern}" }};"#
                ));
                let error = judge(&policies, &Operator::unanchored())
                    .unwrap_err()
                    .to_string();
                assert!(
                    error.contains(&format!(
                        "compares context.input.method with the pattern \"{pattern}\", and a \
                         method is spelled in upper case; write \"{upper}\""
                    )),
                    "{action} {pattern}: {error}"
                );
            }
        }
    }

    /// A request method with no lower-case letter is sound in every shape the judge reads.
    #[test]
    fn a_request_method_in_upper_case_is_sound() {
        for condition in [
            r#"context.input.method == "DELETE""#,
            r#"!(context.input.method == "GET")"#,
            r#"context.input.method == "M-SEARCH""#,
            r#"["GET", "HEAD"].contains(context.input.method)"#,
            r#"context.input.method like "P*""#,
            r#"context.input.method like "*""#,
        ] {
            for action in ["http:request", "websocket:connect"] {
                let policies = parsed(&format!(
                    r#"forbid(principal, action == Box::Action::"{action}", resource)
                    when {{ {condition} }};"#
                ));
                let warnings = judge(&policies, &Operator::unanchored())
                    .unwrap_or_else(|error| panic!("{action} {condition}: {error}"));
                assert!(warnings.is_empty(), "{action} {condition}: {warnings:?}");
            }
        }
    }

    /// The `method` of an `mcp:call` is the JSON-RPC method, which is written in lower case, so a
    /// rule on it loads in every shape.
    #[test]
    fn an_mcp_call_rule_on_a_lower_case_method_loads() {
        for condition in [
            r#"context.input.method == "tools/call""#,
            r#"context.input.method like "tools/*""#,
            r#"["tools/list", "prompts/list"].contains(context.input.method)"#,
            r#"context.input.method == context.input.method"#,
        ] {
            let policies = parsed(&format!(
                r#"forbid(principal, action == Box::Action::"mcp:call", resource)
                when {{ {condition} }};"#
            ));
            let warnings = judge(&policies, &Operator::unanchored())
                .unwrap_or_else(|error| panic!("{condition}: {error}"));
            assert!(warnings.is_empty(), "{condition}: {warnings:?}");
        }
    }

    /// The gateway refuses a non-ASCII host, so no Unicode spelling of the literal can ever bind.
    #[test]
    fn an_internationalized_host_literal_is_refused_and_names_punycode() {
        for literal in ["bücher.example", "BÜCHER.example", "ＡＰＩ.example.com"] {
            let policies = parsed(&format!(
                r#"forbid(principal, action == Box::Action::"http:request", resource)
                when {{ context.input.host == "{literal}" }};"#
            ));
            let error = judge(&policies, &Operator::unanchored())
                .unwrap_err()
                .to_string();
            assert!(error.contains("punycode"), "{error}");
            assert!(error.contains("xn--"), "{error}");
        }
    }

    #[test]
    fn a_host_literal_that_carries_a_port_names_the_port_attribute() {
        let policies = parsed(
            r#"forbid(principal, action == Box::Action::"net:connect", resource)
            when { context.input.host == "api.example.com:443" };"#,
        );
        let error = judge(&policies, &Operator::unanchored())
            .unwrap_err()
            .to_string();
        assert!(error.contains("write \"api.example.com\""), "{error}");
        assert!(error.contains("context.input.port"), "{error}");
    }

    #[test]
    fn a_host_literal_no_authority_yields_is_refused() {
        for literal in [
            "",
            "https://api.example.com",
            "api.example.com/v1",
            "[2001:db8::1]",
        ] {
            let policies = parsed(&format!(
                r#"forbid(principal, action == Box::Action::"net:connect", resource)
                when {{ context.input.host == "{literal}" }};"#
            ));
            assert!(
                judge(&policies, &Operator::unanchored()).is_err(),
                "{literal:?} binds to no host and must be refused"
            );
        }
    }

    /// Every spelling the gateway binds must load, so the judge refuses nothing an operator needs.
    #[test]
    fn a_canonical_host_literal_is_sound() {
        for literal in [
            "api.example.com",
            ".api.example.com",
            "api_internal.example",
            "api-internal.example",
            "xn--bcher-kva.example",
            "localhost",
            "127.0.0.1",
            "2001:db8::1",
            "::ffff:1.2.3.4",
        ] {
            let policies = parsed(&format!(
                r#"forbid(principal, action == Box::Action::"net:connect", resource)
                when {{ context.input.host == "{literal}" }};"#
            ));
            assert!(
                judge(&policies, &Operator::unanchored()).is_ok(),
                "{literal:?} is a host the gateway binds and must load"
            );
        }
    }

    #[test]
    fn a_host_pattern_is_judged_for_case_a_trailing_dot_and_an_unreachable_byte() {
        let cased = parsed(
            r#"forbid(principal, action == Box::Action::"net:connect", resource)
            when { context.input.host like "*.Example.com" };"#,
        );
        let error = judge(&cased, &Operator::unanchored())
            .unwrap_err()
            .to_string();
        assert!(error.contains("write \"*.example.com\""), "{error}");

        let dotted = parsed(
            r#"forbid(principal, action == Box::Action::"net:connect", resource)
            when { context.input.host like "*.example.com." };"#,
        );
        let error = judge(&dotted, &Operator::unanchored())
            .unwrap_err()
            .to_string();
        assert!(error.contains("write \"*.example.com\""), "{error}");

        let scheme = parsed(
            r#"forbid(principal, action == Box::Action::"net:connect", resource)
            when { context.input.host like "https://*" };"#,
        );
        assert!(judge(&scheme, &Operator::unanchored()).is_err());

        let sound = parsed(
            r#"forbid(principal, action == Box::Action::"net:connect", resource)
            when { context.input.host like "*.example.com"
                || context.input.host like "*bedrock-agentcore.*.amazonaws.com" };"#,
        );
        assert!(judge(&sound, &Operator::unanchored()).is_ok());
    }

    /// The host arm reaches the reversed-operand and set-membership shapes, not only a plain `==`.
    #[test]
    fn a_reversed_operand_and_a_set_membership_judge_the_host() {
        let reversed = parsed(
            r#"forbid(principal, action == Box::Action::"net:connect", resource)
            when { "API.Example.com" == context.input.host };"#,
        );
        assert!(judge(&reversed, &Operator::unanchored()).is_err());

        let set = parsed(
            r#"forbid(principal, action == Box::Action::"http:request", resource)
            when { ["api.example.com", "API.Other.com"].contains(context.input.host) };"#,
        );
        assert!(judge(&set, &Operator::unanchored()).is_err());
    }

    /// A host literal is judged only as a destination, so a rule that does not name its action
    /// is refused for the scope and is never told to respell a tool argument.
    #[test]
    fn a_host_literal_under_no_action_is_refused_for_its_scope_and_not_its_spelling() {
        for literal in [
            "API.Example.com",
            "PROD",
            "api.example.com:443",
            "bücher.example",
        ] {
            let broad = parsed(&format!(
                r#"forbid(principal, action, resource)
                when {{ context has input && context.input has host
                    && context.input.host == "{literal}" }};"#
            ));
            let error = judge(&broad, &Operator::unanchored())
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("constrains no action"),
                "{literal:?}: {error}"
            );
            assert!(!error.contains("lowercase"), "{literal:?}: {error}");

            let tool = parsed(&format!(
                r#"forbid(principal, action == alpha::Action::"deploy", resource)
                when {{ context.input.host == "{literal}" }};"#
            ));
            assert!(
                judge(&tool, &Operator::unanchored()).is_ok(),
                "{literal:?} is a tool argument under a tool action"
            );
        }

        let mixed = parsed(
            r#"forbid(principal, action in [Box::Action::"net:connect", Box::Action::"fs:read"], resource)
            when { context.input.host == "API.Example.com" };"#,
        );
        let error = judge(&mixed, &Operator::unanchored())
            .unwrap_err()
            .to_string();
        assert!(error.contains("more than one family"), "{error}");
    }

    /// A refusal never names a spelling that is itself unreachable, so the unreachable byte is
    /// reported before the case.
    #[test]
    fn a_host_refusal_names_no_second_dead_spelling() {
        let both = parsed(
            r#"forbid(principal, action == Box::Action::"net:connect", resource)
            when { context.input.host like "API/path*" };"#,
        );
        let error = judge(&both, &Operator::unanchored())
            .unwrap_err()
            .to_string();
        assert!(error.contains("a host holds no \"/\""), "{error}");
        assert!(!error.contains("write"), "{error}");

        let cased_only = parsed(
            r#"forbid(principal, action == Box::Action::"net:connect", resource)
            when { context.input.host like "API.Example.com" };"#,
        );
        let error = judge(&cased_only, &Operator::unanchored())
            .unwrap_err()
            .to_string();
        assert!(error.contains("write \"api.example.com\""), "{error}");
    }

    /// A network rule that names the removed `ip` attribute is refused, in each shape a rule can
    /// name it, and the refusal names both replacements.
    #[test]
    fn a_network_rule_that_names_the_removed_address_attribute_is_refused() {
        for condition in [
            r#"context.input has ip"#,
            r#"context.input.ip == "169.254.169.254""#,
            r#"context.input has ip && context.input.ip like "169.254.*""#,
            r#""169.254.169.254" == context.input.ip"#,
            r#"["169.254.169.254"].contains(context.input.ip)"#,
            r#"context.input.ip.isInRange(ip("10.0.0.0/8"))"#,
        ] {
            let policies = parsed(&format!(
                r#"@id("block_address")
                forbid(principal, action == Box::Action::"net:connect", resource)
                when {{ {condition} }};"#
            ));
            let error = judge(&policies, &Operator::unanchored())
                .unwrap_err()
                .to_string();
            assert!(error.contains("rule @id(\"block_address\")"), "{error}");
            assert!(
                error.contains("reads context.input.ip, which no action carries"),
                "{condition}: {error}"
            );
            assert!(error.contains("context.input.ip4"), "{condition}: {error}");
            assert!(error.contains("context.input.ip6"), "{condition}: {error}");
        }
    }

    /// A tool's own schema may declare an `ip` argument, so only a network rule is judged.
    #[test]
    fn a_tool_rule_that_names_ip_is_a_tool_argument_and_loads() {
        let tool = parsed(
            r#"forbid(principal, action == alpha::Action::"deploy", resource)
            when { context.input.ip == "64:ff9b::a9fe:a9fe" };"#,
        );
        assert!(judge(&tool, &Operator::unanchored()).is_ok());
    }

    /// Each attribute holds one family, so a literal of the other family is refused with the
    /// attribute to compare instead.
    #[test]
    fn an_address_literal_of_the_other_family_is_refused_with_the_attribute_that_holds_it() {
        for (attribute, literal, advice) in [
            ("ip4", "fd00:ec2::254", "compare context.input.ip6 instead"),
            (
                "ip6",
                "169.254.169.254",
                "compare context.input.ip4 instead",
            ),
            // An IPv6 form that carries an IPv4 address names both choices, because the carried
            // address reaches every encoding and the wire form reaches only itself.
            (
                "ip4",
                "::ffff:169.254.169.254",
                "write \"169.254.169.254\" to reach every encoding that carries it, or compare \
                 context.input.ip6 to reach this one wire form",
            ),
            (
                "ip4",
                "64:ff9b::a9fe:a9fe",
                "write \"169.254.169.254\" to reach every encoding that carries it",
            ),
        ] {
            let policies = parsed(&format!(
                r#"@id("wrong_family")
                forbid(principal, action == Box::Action::"net:connect", resource)
                when {{ context.input has {attribute} && context.input.{attribute} == "{literal}" }};"#
            ));
            let error = judge(&policies, &Operator::unanchored())
                .unwrap_err()
                .to_string();
            assert!(error.contains("rule @id(\"wrong_family\")"), "{error}");
            assert!(error.contains(advice), "{attribute} {literal}: {error}");
        }
    }

    /// Each attribute carries one spelling, so every other spelling of its own family is refused
    /// with the one a decision reads.
    #[test]
    fn an_address_literal_is_refused_with_the_spelling_a_decision_reads() {
        for (attribute, literal, canonical) in [
            ("ip6", "::ffff:a9fe:a9fe", "::ffff:169.254.169.254"),
            ("ip6", "::169.254.169.254", "::a9fe:a9fe"),
            ("ip6", "2001:0:0:0:0:0:5601:5601", "2001::5601:5601"),
            ("ip6", "64:ff9b::169.254.169.254", "64:ff9b::a9fe:a9fe"),
            ("ip6", "64:FF9B::A9FE:A9FE", "64:ff9b::a9fe:a9fe"),
            ("ip6", "::ffff:0:169.254.169.254", "::ffff:0:a9fe:a9fe"),
            (
                "ip6",
                "FD00:00EC:0000:0000:0000:0000:0000:0254",
                "fd00:ec::254",
            ),
            ("ip6", "FE80::1", "fe80::1"),
        ] {
            let policies = parsed(&format!(
                r#"@id("block_address")
                forbid(principal, action == Box::Action::"net:connect", resource)
                when {{ context.input has {attribute} && context.input.{attribute} == "{literal}" }};"#
            ));
            let error = judge(&policies, &Operator::unanchored())
                .unwrap_err()
                .to_string();
            assert!(error.contains("rule @id(\"block_address\")"), "{error}");
            assert!(
                error.contains(&format!("write \"{canonical}\"")),
                "{attribute} {literal}: {error}"
            );
        }
    }

    /// Every spelling a pinned address reads as must load, so the judge refuses nothing an
    /// operator needs.
    #[test]
    fn a_canonical_address_literal_is_sound() {
        for (attribute, literal) in [
            ("ip4", "169.254.169.254"),
            ("ip4", "127.0.0.1"),
            ("ip4", "0.0.0.0"),
            ("ip6", "fd00:ec2::254"),
            ("ip6", "2001:db8::1"),
            ("ip6", "::"),
            ("ip6", "::1"),
            ("ip6", "::ffff:169.254.169.254"),
            ("ip6", "64:ff9b::a9fe:a9fe"),
            ("ip6", "64:ff9c::a9fe:a9fe"),
            ("ip6", "64:ff9b:1::a9fe:a9fe"),
            ("ip6", "64:ff9b::1:a9fe:a9fe"),
        ] {
            let policies = parsed(&format!(
                r#"forbid(principal, action == Box::Action::"net:connect", resource)
                when {{ context.input has {attribute} && context.input.{attribute} == "{literal}" }};"#
            ));
            assert!(
                judge(&policies, &Operator::unanchored()).is_ok(),
                "{attribute} {literal:?} is a spelling a decision reads and must load"
            );
        }
    }

    #[test]
    fn an_address_literal_that_no_pinned_address_can_equal_is_refused() {
        for (attribute, literal, advice) in [
            ("ip4", "169.254.169.254:80", "write \"169.254.169.254\""),
            ("ip6", "[2001:db8::1]:443", "write \"2001:db8::1\""),
            ("ip6", "[2001:db8::1]", "carries no brackets"),
            // A port or a bracket around an address of the other family names that family.
            ("ip4", "[2001:db8::1]", "compare context.input.ip6 instead"),
            (
                "ip6",
                "169.254.169.254:80",
                "compare context.input.ip4 instead",
            ),
            ("ip4", "", "an address is never empty"),
            (
                "ip4",
                "169.254.169.254/32",
                "holds the IPv4 address the gateway pinned",
            ),
            (
                "ip4",
                "metadata.example",
                "holds the IPv4 address the gateway pinned",
            ),
            // One group too many splits like a port, and names no port in the advice.
            (
                "ip6",
                "2001:db8::1:2:3:4:5:6",
                "holds the IPv6 address the gateway pinned",
            ),
            (
                "ip6",
                "fe80::1%eth0",
                "holds the IPv6 address the gateway pinned",
            ),
        ] {
            let policies = parsed(&format!(
                r#"forbid(principal, action == Box::Action::"net:connect", resource)
                when {{ context.input has {attribute} && context.input.{attribute} == "{literal}" }};"#
            ));
            let error = judge(&policies, &Operator::unanchored())
                .unwrap_err()
                .to_string();
            assert!(error.contains(advice), "{attribute} {literal:?}: {error}");
        }
    }

    /// A pattern with a wildcard is judged by nothing, because an address a wildcard admits
    /// cannot be enumerated; a pattern with none is judged as the literal it is.
    #[test]
    fn an_address_pattern_is_judged_only_when_it_holds_no_wildcard() {
        let wildcards = parsed(
            r#"forbid(principal, action == Box::Action::"net:connect", resource)
            when { (context.input has ip4 && context.input.ip4 like "169.254.*")
                   || (context.input has ip6 && (context.input.ip6 like "64:ff9b::*"
                   || context.input.ip6 like "fe8*")) };"#,
        );
        assert!(
            judge(&wildcards, &Operator::unanchored())
                .expect("a pattern loads")
                .is_empty()
        );

        let exact = parsed(
            r#"forbid(principal, action == Box::Action::"net:connect", resource)
            when { context.input has ip6 && context.input.ip6 like "64:FF9B::A9FE:A9FE" };"#,
        );
        let error = judge(&exact, &Operator::unanchored())
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("the pattern \"64:FF9B::A9FE:A9FE\""),
            "{error}"
        );
        assert!(error.contains("write \"64:ff9b::a9fe:a9fe\""), "{error}");
    }

    /// A wildcard leaves the addresses unlistable, but each literal element still holds only the
    /// characters that attribute's spelling holds. A case slip is the mistake this catches: `ip6`
    /// is always lowercase and `like` is case-sensitive.
    #[test]
    fn an_address_pattern_whose_literal_holds_a_character_no_address_holds_is_refused() {
        for (attribute, pattern, advice) in [
            ("ip6", "64:FF9B::*", "write \"64:ff9b::*\""),
            ("ip6", "FE8*", "write \"fe8*\""),
            (
                "ip4",
                "fd00:ec2:*",
                "an IPv4 address holds no \":\"; compare context.input.ip6",
            ),
            (
                "ip4",
                "169.254.*/*",
                "an address holds no \"/\"; context.input.ip4 holds only digits and \".\"",
            ),
            (
                "ip6",
                "fe80::1%*",
                "an address holds no \"%\"; context.input.ip6 holds only digits, \"a\" to \"f\"",
            ),
            (
                "ip6",
                "64:ff9b::169.254.*",
                "an IPv6 address holds a dotted quad in \"::ffff:\" and the quad alone",
            ),
            (
                "ip6",
                "::169.254.*",
                "compare context.input.ip4 to name the IPv4 address it carries",
            ),
            (
                "ip6",
                "::ffff:0:169.254.*",
                "an IPv6 address holds a dotted quad in \"::ffff:\" and the quad alone",
            ),
            (
                "ip6",
                "::ffff:a9fe:1.*",
                "an IPv6 address holds a dotted quad in \"::ffff:\" and the quad alone",
            ),
        ] {
            let policies = parsed(&format!(
                r#"@id("pattern")
                forbid(principal, action == Box::Action::"net:connect", resource)
                when {{ context.input has {attribute} && context.input.{attribute} like "{pattern}" }};"#
            ));
            let error = judge(&policies, &Operator::unanchored())
                .unwrap_err()
                .to_string();
            assert!(error.contains(advice), "{attribute} {pattern}: {error}");
        }
    }

    #[test]
    fn an_ipv6_pattern_that_can_reach_a_dotted_quad_loads() {
        for pattern in [
            "::ffff:169.254.*",
            "::ffff:*.254",
            "*169.254.*",
            "::*169.254.*",
            "::ff*169.254.*",
            "::ffff*.254",
            "::ffff:0*169.254.*",
        ] {
            let policies = parsed(&format!(
                r#"@id("pattern")
                forbid(principal, action == Box::Action::"net:connect", resource)
                when {{ context.input has ip6 && context.input.ip6 like "{pattern}" }};"#
            ));
            assert!(
                judge(&policies, &Operator::unanchored()).is_ok(),
                "{pattern} reaches the IPv4-mapped form, so the judge cannot prove it inert"
            );
        }
    }

    /// An address literal is judged only as a pinned destination, so a rule outside `net:*`
    /// keeps it and a rule that names no action is refused for its scope.
    #[test]
    fn an_address_literal_under_no_action_is_refused_for_its_scope_and_not_its_spelling() {
        let broad = parsed(
            r#"forbid(principal, action, resource)
            when { context has input && context.input has ip6
                && context.input.ip6 == "64:FF9B::A9FE:A9FE" };"#,
        );
        let error = judge(&broad, &Operator::unanchored())
            .unwrap_err()
            .to_string();
        assert!(error.contains("constrains no action"), "{error}");
        assert!(!error.contains("write \"64:ff9b::a9fe:a9fe\""), "{error}");

        let tool = parsed(
            r#"forbid(principal, action == alpha::Action::"deploy", resource)
            when { context.input.ip6 == "64:FF9B::A9FE:A9FE" };"#,
        );
        assert!(
            judge(&tool, &Operator::unanchored()).is_ok(),
            "an address under a tool action is a tool argument"
        );

        let pinned = parsed(
            r#"forbid(principal, action == Box::Action::"net:connect", resource)
            when { context.input.ip6 == "64:FF9B::A9FE:A9FE" };"#,
        );
        let error = judge(&pinned, &Operator::unanchored())
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("write \"64:ff9b::a9fe:a9fe\""),
            "the same literal under net:connect is a pinned address: {error}"
        );
    }

    /// The address arm reaches the reversed-operand and set-membership shapes.
    #[test]
    fn a_reversed_operand_and_a_set_membership_judge_the_address() {
        let reversed = parsed(
            r#"forbid(principal, action == Box::Action::"net:connect", resource)
            when { "::FFFF:A9FE:A9FE" == context.input.ip6 };"#,
        );
        assert!(judge(&reversed, &Operator::unanchored()).is_err());

        let set = parsed(
            r#"forbid(principal, action == Box::Action::"net:connect", resource)
            when { ["169.254.169.254", "64:ff9b::a9fe:a9fe"].contains(context.input.ip4) };"#,
        );
        assert!(judge(&set, &Operator::unanchored()).is_err());
    }

    /// A literal and a pattern give one reason for a host that normalizes to nothing.
    #[test]
    fn a_host_that_normalizes_to_nothing_is_never_empty_in_both_shapes() {
        for source in [
            r#"when { context.input.host == ".." }"#,
            r#"when { context.input.host == "" }"#,
            r#"when { context.input.host like ".." }"#,
        ] {
            let policies = parsed(&format!(
                r#"forbid(principal, action == Box::Action::"net:connect", resource)
                {source};"#
            ));
            let error = judge(&policies, &Operator::unanchored())
                .unwrap_err()
                .to_string();
            assert!(error.contains("a host is never empty"), "{source}: {error}");
        }
    }

    /// The operator on macOS, where the firmlink names the home. Stated, so the macOS arm is
    /// judged on every host.
    fn anchored_on_macos() -> Operator {
        anchored().with_firmlink_alias(true)
    }

    /// The macOS firmlink names the same file as the path without it, so a literal spelled through
    /// it is the home-relative path it names; a sibling or another path on the data volume is not.
    #[test]
    fn the_firmlink_spelling_of_the_home_is_refused_with_the_home_relative_form() {
        for (comparison, written) in [
            (
                r#"context.input.path == "/System/Volumes/Data/Users/me/.ssh/id""#,
                "~/.ssh/id",
            ),
            (
                r#"context.input.path == "/System/Volumes/Data/Users/me""#,
                "~",
            ),
            (
                r#"context.input.path == "/System/Volumes/Data/Users/me/./x""#,
                "~/x",
            ),
            (
                r#"context.input.path == "/System/Volumes/Data/Users//me/x""#,
                "~/x",
            ),
            (
                r#"context.input.path like "/System/Volumes/Data/Users/me/.ssh/*""#,
                "~/.ssh/*",
            ),
            (
                r#"context.input.path like "/System/Volumes/Data/Users/me/*""#,
                "~/*",
            ),
            (
                r#"["~/ok", "/System/Volumes/Data/Users/me/x"].contains(context.input.path)"#,
                "~/x",
            ),
        ] {
            let policies = parsed(&format!(
                r#"forbid(principal, action == Box::Action::"fs:read", resource)
                when {{ {comparison} }};"#
            ));
            let error = judge(&policies, &anchored_on_macos())
                .unwrap_err()
                .to_string();
            assert!(
                error.contains(&format!("write \"{written}\"")),
                "{comparison}: {error}"
            );
        }

        for (action, comparison) in [
            (
                "shell:spawn",
                r#"context.input.cwd == "/System/Volumes/Data/Users/me/project""#,
            ),
            (
                "shell:exec",
                r#"context.input.program_path == "/System/Volumes/Data/Users/me/bin/tool""#,
            ),
        ] {
            let policies = parsed(&format!(
                r#"forbid(principal, action == Box::Action::"{action}", resource)
                when {{ {comparison} }};"#
            ));
            let error = judge(&policies, &anchored_on_macos())
                .unwrap_err()
                .to_string();
            assert!(error.contains("write \"~/"), "{comparison}: {error}");
        }
    }

    /// A sibling of the home is not the home under either name.
    #[test]
    fn a_sibling_of_the_home_loads_under_the_firmlink_spelling() {
        for comparison in [
            r#"context.input.path == "/System/Volumes/Data/Users/meow/x""#,
            r#"context.input.path == "/System/Volumes/Data/opt/x""#,
            r#"context.input.path == "/System/Volumes/Data""#,
            r#"context.input.path like "/System/Volumes/Data/Users/meow/*""#,
            r#"context.input.path like "/System/Volumes/Data/opt/*""#,
            r#"context.input.path like "/System/Volumes/Data*""#,
        ] {
            let policies = parsed(&format!(
                r#"forbid(principal, action == Box::Action::"fs:read", resource)
                when {{ {comparison} }};"#
            ));
            assert!(
                judge(&policies, &anchored_on_macos()).is_ok(),
                "{comparison}"
            );
        }
    }

    /// The shapes that wrap the attribute or the literal reach the same judgement as a bare `==`.
    #[test]
    fn a_wrapped_comparison_and_each_set_method_judge_the_literal() {
        for condition in [
            r#"{p: context.input.path} == {p: "/Users/me/x"}"#,
            r#"{p: "/Users/me/x"} == {p: context.input.path}"#,
            r#"{p: context.input.path, q: 1} == {p: "/Users/me/x", q: 1}"#,
            r#"{outer: {p: context.input.path}} == {outer: {p: "/Users/me/x"}}"#,
            r#"[context.input.path] == ["/Users/me/x"]"#,
            r#"["/Users/me/x"] == [context.input.path]"#,
            r#"[context.input.path, "~/y"] == ["~/y", "/Users/me/x"]"#,
            r#"[{p: context.input.path}] == [{p: "/Users/me/x"}]"#,
            r#"[context.input.path].contains("/Users/me/x")"#,
            r#"[context.input.path].containsAny(["/Users/me/x"])"#,
            r#"[context.input.path].containsAny(["~/y", "/Users/me/x"])"#,
            r#"["/Users/me/x"].containsAny([context.input.path])"#,
            r#"[context.input.path].containsAll(["/Users/me/x"])"#,
            r#"["/Users/me/x"].containsAll([context.input.path])"#,
            r#"["/Users/me/x", "~/y"].contains(context.input.path)"#,
        ] {
            let policies = parsed(&format!(
                r#"forbid(principal, action == Box::Action::"fs:read", resource)
                when {{ {condition} }};"#
            ));
            let error = judge(&policies, &anchored()).unwrap_err().to_string();
            assert!(error.contains("write \"~/x\""), "{condition}: {error}");
        }
    }

    #[test]
    fn a_wrapped_comparison_of_a_sound_literal_loads() {
        for condition in [
            r#"{p: context.input.path} == {p: "~/x"}"#,
            r#"[context.input.path] == ["/etc/hosts"]"#,
            r#"[context.input.path].contains("~/x")"#,
            r#"[context.input.path].containsAny(["~/x", "/etc/hosts"])"#,
            r#"["~/x"].containsAll([context.input.path])"#,
            // Neither side names the attribute, so no literal is compared with a reported path.
            r#"{p: "/Users/me/x"} == {p: "/Users/me/x"}"#,
        ] {
            let policies = parsed(&format!(
                r#"forbid(principal, action == Box::Action::"fs:read", resource)
                when {{ {condition} }};"#
            ));
            assert!(
                judge(&policies, &anchored()).is_ok(),
                "{condition} compares a spelling a decision reads"
            );
        }
    }

    /// Off macOS `/System/Volumes/Data/…` is an ordinary directory beside the home, not the home,
    /// so a literal spelled through it is not refused and `~/…` never stands for it.
    #[test]
    fn off_macos_the_firmlink_spelling_is_not_the_home() {
        let off = anchored().with_firmlink_alias(false);
        for comparison in [
            r#"context.input.path == "/System/Volumes/Data/Users/me/.ssh/id""#,
            r#"context.input.path == "/System/Volumes/Data/Users/me""#,
            r#"context.input.path like "/System/Volumes/Data/Users/me/*""#,
        ] {
            let policies = parsed(&format!(
                r#"forbid(principal, action == Box::Action::"fs:read", resource)
                when {{ {comparison} }};"#
            ));
            assert!(judge(&policies, &off).is_ok(), "{comparison}");
        }
        assert_eq!(off.homes(), vec!["/Users/me".to_string()]);
    }

    #[test]
    fn the_homes_a_literal_is_judged_against_hold_the_firmlink_spelling_once() {
        let homes = anchored_on_macos().homes();
        assert_eq!(
            homes,
            vec![
                "/Users/me".to_string(),
                "/System/Volumes/Data/Users/me".to_string()
            ]
        );
        let root = Operator::unanchored()
            .anchored_at("/")
            .with_firmlink_alias(true)
            .homes();
        assert_eq!(root, vec!["/".to_string()]);
        let already = Operator::unanchored()
            .anchored_at("/System/Volumes/Data/Users/me")
            .with_firmlink_alias(true)
            .homes();
        assert_eq!(already, vec!["/System/Volumes/Data/Users/me".to_string()]);
        let lookalike = Operator::unanchored()
            .anchored_at("/System/Volumes/DataX/me")
            .with_firmlink_alias(true)
            .homes();
        assert_eq!(lookalike.len(), 2, "{lookalike:?}");
    }

    /// A rule that reads a judged attribute in a shape the judge does not model is refused, so a
    /// shape added to the language later is a startup refusal and not a silent dead rule.
    #[test]
    fn a_read_of_a_path_attribute_in_a_shape_the_judge_cannot_read_is_refused() {
        for condition in [
            r#"context.input.path == (if context.input has operation then "/Users/me/x" else "~/y")"#,
            r#"context.input.path == context.input.path"#,
            r#"[context.input.path, context.input.path].contains(context.input.path)"#,
            r#"[context.input.path] == [context.input.path]"#,
        ] {
            let policies = parsed(&format!(
                r#"@id("opaque")
                forbid(principal, action == Box::Action::"fs:read", resource)
                when {{ {condition} }};"#
            ));
            let error = judge(&policies, &anchored()).unwrap_err().to_string();
            assert!(
                error.contains("rule @id(\"opaque\") reads context.input.path"),
                "{condition}: {error}"
            );
            assert!(error.contains("cannot be judged"), "{condition}: {error}");
        }
    }

    /// The fail-closed refusal names the shapes the judge reads, so the operator can respell.
    #[test]
    fn the_fail_closed_refusal_names_the_attribute_the_rule_reads() {
        let policies = parsed(
            r#"permit(principal, action == Box::Action::"shell:spawn", resource)
            when { context.input.program_path == context.input.program };"#,
        );
        let error = judge(&policies, &anchored()).unwrap_err().to_string();
        assert!(
            error.contains("reads context.input.program_path"),
            "{error}"
        );
    }

    /// Every use of an attribute the judge accounts for, or that decides nothing about a spelling,
    /// still loads.
    #[test]
    fn a_read_the_judge_accounts_for_or_cannot_misjudge_loads() {
        for condition in [
            r#"context.input has path && context.input.path == "~/x""#,
            r#"!(context.input.path == "~/x")"#,
            r#"context.input.path like "~/*" && !(context.input.path like "~/.ssh/*")"#,
            r#"context.input.path == "~/x" || context.input.path == "~/y""#,
            r#"if context.input.operation == Box::FsReadOperation::"read_content" then context.input.path like "~/*" else false"#,
            r#"context.input.operation == Box::FsReadOperation::"read_content""#,
        ] {
            let policies = parsed(&format!(
                r#"forbid(principal, action == Box::Action::"fs:read", resource)
                when {{ {condition} }};"#
            ));
            assert!(
                judge(&policies, &anchored()).is_ok(),
                "{condition} must load"
            );
        }
    }

    /// The attribute of another family is not judged, so a read of it is not an unjudged read.
    #[test]
    fn a_network_rule_reading_a_url_path_is_not_an_unjudged_read() {
        let policies = parsed(
            r#"permit(principal, action == Box::Action::"http:request", resource)
            when { context.input.path == context.input.method };"#,
        );
        assert!(judge(&policies, &anchored()).is_ok());
    }

    /// A pattern rooted above the home matches the absolute spelling of a path under it, and a
    /// decision reports that path `~/…`, so the rule may leave the home out. That is a warning,
    /// for a permit as for a forbid, because the rule still matches the paths outside the home.
    #[test]
    fn a_pattern_rooted_at_an_ancestor_of_the_home_loads_with_a_warning() {
        for pattern in [
            "/*",
            "/Users/*",
            "/Users/m*",
            "/Us*",
            "/*/.ssh/*",
            "/Users/*/.ssh/*",
            "/*e",
            "/*/me/*",
            "/Users*",
            "/*/*",
            "/*.env",
            "/Users/*.env",
            "/Users/*/me2",
        ] {
            for effect in ["forbid", "permit"] {
                let policies = parsed(&format!(
                    r#"@id("deny_homes")
                    {effect}(principal, action == Box::Action::"fs:read", resource)
                    when {{ context.input.path like "{pattern}" }};"#
                ));
                let warnings = judge(&policies, &anchored())
                    .unwrap_or_else(|error| panic!("{effect} {pattern} must load: {error}"));
                let [warning] = warnings.as_slice() else {
                    panic!("{effect} {pattern}: expected one warning, got {warnings:?}");
                };
                assert!(
                    matches!(warning, PolicyWarning::PatternAboveHome { rule, attribute, pattern: written, .. }
                        if rule == "rule @id(\"deny_homes\")" && attribute == "path" && written == pattern),
                    "{effect} {pattern}: {warning:?}"
                );
                assert_eq!(warning.code(), diagnostics::Code::P0104);
                let text = warning.to_string();
                assert!(
                    text.contains("only in its absolute spelling"),
                    "{effect} {pattern}: {text}"
                );
            }
        }
    }

    /// The advice never suggests a leading wildcard, which would widen a permit to the home.
    #[test]
    fn the_warning_for_a_pattern_above_the_home_never_suggests_a_leading_wildcard() {
        let policies = parsed(
            r#"permit(principal, action == Box::Action::"fs:read", resource)
            when { context.input.path like "/*" };"#,
        );
        let text = judge(&policies, &anchored()).unwrap()[0].to_string();
        assert!(!text.contains("start the pattern"), "{text}");
        assert!(!text.contains("wildcard"), "{text}");
        assert!(text.contains("\"~\"") && text.contains("\"~/*\""), "{text}");
    }

    /// A rule that also compares the attribute with the home has said how it treats the home.
    #[test]
    fn a_rule_that_also_names_the_home_has_no_warning() {
        for condition in [
            r#"context.input.path like "/Users/*" || context.input.path == "~" || context.input.path like "~/*""#,
            r#"context.input.path like "/Users/*" || context.input.path like "~*""#,
        ] {
            let policies = parsed(&format!(
                r#"forbid(principal, action == Box::Action::"fs:read", resource)
                when {{ {condition} }};"#
            ));
            assert_eq!(
                judge(&policies, &anchored()).unwrap(),
                vec![],
                "{condition}"
            );
        }
        let other_attribute = parsed(
            r#"forbid(principal, action == Box::Action::"shell:spawn", resource)
            when { context.input.cwd like "/Users/*" || context.input.program_path like "~/*" };"#,
        );
        assert_eq!(judge(&other_attribute, &anchored()).unwrap().len(), 1);
    }

    /// Every refusal runs before the warning, so a pattern no reported path can match never loads,
    /// whatever else the rule compares.
    #[test]
    fn a_trailing_slash_pattern_above_the_home_is_still_refused() {
        for pattern in ["/*/.ssh/", "/Users/*/", "/*/"] {
            for effect in ["forbid", "permit"] {
                for alongside in [
                    "",
                    r#" || context.input.path like "~/*""#,
                    r#" || context.input.path == "~" || context.input.path like "~/*""#,
                    r#" || context.input.path like "~*""#,
                ] {
                    let policies = parsed(&format!(
                        r#"{effect}(principal, action == Box::Action::"fs:read", resource)
                        when {{ context.input.path like "{pattern}"{alongside} }};"#
                    ));
                    let error = judge(&policies, &anchored())
                        .expect_err(&format!("{effect} {pattern}{alongside} must be refused"))
                        .to_string();
                    assert!(
                        error.contains("without a trailing slash"),
                        "{effect} {pattern}{alongside}: {error}"
                    );
                }
            }
        }
    }

    /// Only a comparison that reaches what the pattern reaches under the home clears the warning.
    #[test]
    fn a_comparison_that_covers_only_part_of_the_home_does_not_clear_the_warning() {
        for condition in [
            r#"context.input.path like "/*/.ssh/*" || context.input.path like "~/project/*""#,
            r#"context.input.path like "/*/.ssh/*" || context.input.path == "~""#,
            r#"context.input.path like "/*/.ssh/*" || context.input.path like "~/.ssh/x""#,
            r#"context.input.path like "/*/.ssh/*" || context.input.path like "~/*""#,
            r#"context.input.path like "/*/.ssh/*" || context.input.path like "~/.gnupg/*""#,
            r#"context.input.path like "/*/.ssh/*" || context.input.path like "~/.ssh/*""#,
            r#"context.input.path like "/*/.ssh/*" || context.input.path like "~/*/.ssh/*""#,
            r#"context.input.path like "/Users/*" || context.input.path == "~""#,
        ] {
            let policies = parsed(&format!(
                r#"forbid(principal, action == Box::Action::"fs:read", resource)
                when {{ {condition} }};"#
            ));
            let warnings = judge(&policies, &anchored()).unwrap();
            let [PolicyWarning::PatternAboveHome { .. }] = warnings.as_slice() else {
                panic!("{condition}: expected the warning, got {warnings:?}");
            };
        }
        let other_attribute = parsed(
            r#"forbid(principal, action == Box::Action::"shell:spawn", resource)
            when { context.input.cwd like "/*/.ssh/*" || context.input.program_path like "~*" };"#,
        );
        assert_eq!(judge(&other_attribute, &anchored()).unwrap().len(), 1);
    }

    /// A comparison clears the warning when it reaches the home the pattern reaches, and a rule
    /// that leaves the home out in an `unless` clause has said so on purpose.
    #[test]
    fn a_comparison_that_reaches_what_the_pattern_reaches_clears_the_warning() {
        for condition in [
            r#"when { context.input.path like "/*/.ssh/*" || context.input.path like "~*" }"#,
            r#"when { context.input.path like "/*" || context.input.path == "~" || context.input.path like "~/*" }"#,
            r#"when { context.input.path like "/*/.ssh/*" || context.input.path == "~" || context.input.path like "~/*" }"#,
            r#"when { context.input.path like "/*/.ssh/*" || context.input.path like "~/.ssh/*" || context.input.path like "~/*/.ssh/*" }"#,
            r#"when { context.input.path like "/Users/*/.ssh/*" || context.input.path like "~/.ssh/*" || context.input.path like "~/*/.ssh/*" }"#,
            r#"when { context.input.path like "/Users/*/.ssh/*" || context.input.path like "~/.ssh/*" || context.input.path like "~/*/.ssh/*" || context.input.path like "~/project/*" }"#,
            r#"when { context.input.path like "/*" } unless { context.input.path == "~" || context.input.path like "~/*" }"#,
            r#"when { context.input.path like "/*" } unless { context.input.path like "~/*" }"#,
            r#"when { context.input.path like "/Users/*" } unless { context.input.path like "~*" }"#,
        ] {
            for effect in ["forbid", "permit"] {
                let policies = parsed(&format!(
                    r#"{effect}(principal, action == Box::Action::"fs:read", resource)
                    {condition};"#
                ));
                assert_eq!(
                    judge(&policies, &anchored()).unwrap(),
                    vec![],
                    "{effect} {condition}"
                );
            }
        }
        let leaves_part_out = parsed(
            r#"permit(principal, action == Box::Action::"fs:read", resource)
            when { context.input.path like "/*" }
            unless { context.input.path like "~/project/*" };"#,
        );
        assert_eq!(judge(&leaves_part_out, &anchored()).unwrap().len(), 1);
    }

    #[test]
    fn a_pattern_that_cannot_reach_the_home_loads() {
        for pattern in [
            "/",
            "/Users",
            "/Users/m",
            "/etc/*",
            "/opt/*",
            "/Usersx/*",
            "/Users/meow/*",
            "/Users/mo*",
            "/Users/me2*",
            "*",
            "*/.ssh/*",
            "*/Users/*",
            "~/*",
            "~*",
        ] {
            let policies = parsed(&format!(
                r#"forbid(principal, action == Box::Action::"fs:read", resource)
                when {{ context.input.path like "{pattern}" }};"#
            ));
            let warnings = judge(&policies, &anchored())
                .unwrap_or_else(|error| panic!("{pattern} must load: {error}"));
            assert!(
                !warnings
                    .iter()
                    .any(|warning| matches!(warning, PolicyWarning::PatternAboveHome { .. })),
                "{pattern}: {warnings:?}"
            );
        }
    }

    /// With no stated home there is nothing to be an ancestor of.
    #[test]
    fn an_unanchored_operator_has_no_ancestor_to_judge() {
        let policies = parsed(
            r#"forbid(principal, action == Box::Action::"fs:read", resource)
            when { context.input.path like "/*" || context.input.path like "/Users/*" };"#,
        );
        assert_eq!(judge(&policies, &Operator::unanchored()).unwrap(), vec![]);
    }

    /// With the home at the root every absolute pattern is under it already, and says so.
    #[test]
    fn a_home_at_the_root_is_refused_as_a_path_under_it_and_not_as_an_ancestor() {
        let policies = parsed(
            r#"forbid(principal, action == Box::Action::"fs:read", resource)
            when { context.input.path like "/*" };"#,
        );
        let error = judge(&policies, &Operator::unanchored().anchored_at("/"))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("a path under the operator home is spelled ~/…"),
            "{error}"
        );
        assert!(!error.contains("only in its absolute spelling"), "{error}");
    }

    /// The ancestor is judged in every path attribute a pattern can name, and in no other.
    #[test]
    fn an_ancestor_pattern_warns_for_a_working_directory_and_a_program_path() {
        for (action, comparison) in [
            ("shell:exec", r#"context.input.cwd like "/Users/*""#),
            ("shell:spawn", r#"context.input.cwd like "/*""#),
            (
                "shell:spawn",
                r#"context.input.program_path like "/Users/*""#,
            ),
        ] {
            let policies = parsed(&format!(
                r#"forbid(principal, action == Box::Action::"{action}", resource)
                when {{ {comparison} }};"#
            ));
            let warnings = judge(&policies, &anchored()).unwrap();
            assert!(
                matches!(
                    warnings.as_slice(),
                    [PolicyWarning::PatternAboveHome { .. }]
                ),
                "{comparison}: {warnings:?}"
            );
        }

        let url = parsed(
            r#"permit(principal, action == Box::Action::"http:request", resource)
            when { context.input.path like "/*" || context.input.path like "/Users/*" };"#,
        );
        assert_eq!(
            judge(&url, &anchored()).unwrap(),
            vec![],
            "a URL path is not a file path"
        );

        let program = parsed(
            r#"permit(principal, action == Box::Action::"shell:spawn", resource)
            when { context.input.program like "g*" || context.input.program like "/usr/*" };"#,
        );
        let warnings = judge(&program, &anchored()).expect("a program name is not a file path");
        assert!(
            warnings
                .iter()
                .all(|warning| matches!(warning, PolicyWarning::ProgramSpelledAsPath { .. })),
            "{warnings:?}"
        );
    }
    fn above_home_warning(effect: &str, condition: &str) -> PolicyWarning {
        let policies = parsed(&format!(
            r#"{effect}(principal, action == Box::Action::"fs:read", resource)
            when {{ {condition} }};"#
        ));
        let mut warnings = judge(&policies, &anchored())
            .unwrap_or_else(|error| panic!("{effect} {condition} must load: {error}"));
        assert_eq!(warnings.len(), 1, "{effect} {condition}: {warnings:?}");
        warnings.remove(0)
    }

    /// The advice names the home-relative form of what the pattern reaches, so following it keeps
    /// the scope the operator chose: a rule over `/Users/*/project/*` is not widened to `~/notes`.
    #[test]
    fn the_warning_suggests_the_narrowest_home_relative_pattern() {
        for (pattern, counterparts) in [
            ("/Users/*/project/*", vec!["~/*/project/*", "~/project/*"]),
            ("/*/.ssh/*", vec!["~/*/.ssh/*", "~/.ssh/*"]),
            ("/Users/*/.ssh/*", vec!["~/*/.ssh/*", "~/.ssh/*"]),
            ("/*/me/*", vec!["~/*/me/*", "~/me/*", "~/*"]),
            ("/*/*/x", vec!["~/*/*/x", "~/*/x", "~/x"]),
        ] {
            for effect in ["forbid", "permit"] {
                let warning =
                    above_home_warning(effect, &format!(r#"context.input.path like "{pattern}""#));
                let PolicyWarning::PatternAboveHome {
                    counterparts: suggested,
                    ..
                } = &warning
                else {
                    panic!("{effect} {pattern}: {warning:?}");
                };
                assert_eq!(suggested, &counterparts, "{effect} {pattern}");
                let text = warning.to_string();
                for counterpart in &counterparts {
                    assert!(
                        text.contains(&format!("like \"{counterpart}\"")),
                        "{effect} {pattern}: {text}"
                    );
                }
                assert!(
                    !text.contains("\"~\" and"),
                    "{effect} {pattern} must not suggest the whole home: {text}"
                );
            }
        }
        let alice = above_home_warning("permit", r#"context.input.path like "/Users/*/project/*""#)
            .to_string();
        assert!(
            alice.ends_with(
                "To cover what the pattern reaches under the home, also compare with like \
             \"~/*/project/*\" and like \"~/project/*\" in the same rule"
            ),
            "{alice}"
        );
        let ssh =
            above_home_warning("forbid", r#"context.input.path like "/*/.ssh/*""#).to_string();
        assert!(ssh.contains("like \"~/.ssh/*\""), "{ssh}");
        assert!(ssh.contains("like \"~/*/.ssh/*\""), "{ssh}");
    }

    /// A pattern that reaches the whole home is told to compare with the whole home.
    #[test]
    fn the_warning_suggests_the_whole_home_when_the_pattern_reaches_all_of_it() {
        for pattern in ["/*", "/Users/*", "/Users/m*", "/Us*"] {
            for effect in ["forbid", "permit"] {
                let warning =
                    above_home_warning(effect, &format!(r#"context.input.path like "{pattern}""#));
                assert!(
                    matches!(&warning, PolicyWarning::PatternAboveHome { counterparts, .. }
                        if counterparts.is_empty()),
                    "{effect} {pattern}: {warning:?}"
                );
                assert!(
                    warning.to_string().ends_with(
                        "To cover the home, also compare with \"~\" and like \"~/*\" in the same rule"
                    ),
                    "{effect} {pattern}: {warning}"
                );
            }
        }
    }

    /// Adding the suggested comparison is enough: the warning is gone.
    #[test]
    fn adding_the_suggested_comparison_clears_the_warning() {
        for pattern in [
            "/Users/*/project/*",
            "/*/.ssh/*",
            "/*/*/x",
            "/*",
            "/Users/*",
            "/*.pem",
            "/*secret*",
            "/*/me",
        ] {
            for effect in ["forbid", "permit"] {
                let warning =
                    above_home_warning(effect, &format!(r#"context.input.path like "{pattern}""#));
                let PolicyWarning::PatternAboveHome { counterparts, .. } = &warning else {
                    panic!("{effect} {pattern}: {warning:?}");
                };
                let suggested: Vec<String> = if counterparts.is_empty() {
                    vec![
                        r#"context.input.path == "~""#.to_string(),
                        r#"context.input.path like "~/*""#.to_string(),
                    ]
                } else {
                    counterparts
                        .iter()
                        .map(|counterpart| {
                            if counterpart == "~" {
                                r#"context.input.path == "~""#.to_string()
                            } else {
                                format!(r#"context.input.path like "{counterpart}""#)
                            }
                        })
                        .collect()
                };
                let condition = format!(
                    r#"context.input.path like "{pattern}" || {}"#,
                    suggested.join(" || ")
                );
                let policies = parsed(&format!(
                    r#"{effect}(principal, action == Box::Action::"fs:read", resource)
                    when {{ {condition} }};"#
                ));
                assert_eq!(
                    judge(&policies, &anchored()).unwrap(),
                    vec![],
                    "{effect} {condition}"
                );
            }
        }
    }

    /// A wildcard that runs past the end of the home is not a `/` the advice can split at, and the
    /// advice still names the narrow form, never the whole home.
    #[test]
    fn a_wildcard_that_runs_past_the_home_is_spelled_under_the_home() {
        for (pattern, counterparts) in [
            ("/*.pem", vec!["~/*.pem"]),
            ("/*secret*", vec!["~/*secret*"]),
            ("/*/me", vec!["~/*/me", "~/me", "~"]),
        ] {
            for effect in ["forbid", "permit"] {
                let warning =
                    above_home_warning(effect, &format!(r#"context.input.path like "{pattern}""#));
                let PolicyWarning::PatternAboveHome {
                    counterparts: suggested,
                    ..
                } = &warning
                else {
                    panic!("{effect} {pattern}: {warning:?}");
                };
                assert_eq!(suggested, &counterparts, "{effect} {pattern}");
                let text = warning.to_string();
                assert!(
                    !text.contains("like \"~/*\""),
                    "{effect} {pattern} must not suggest the whole home: {text}"
                );
                assert!(
                    counterparts
                        .iter()
                        .all(|counterpart| text.contains(&format!("\"{counterpart}\""))),
                    "{effect} {pattern}: {text}"
                );
            }
        }
        for condition in [
            r#"context.input.path like "/*.pem" || context.input.path like "~/*.pem""#,
            r#"context.input.path like "/*secret*" || context.input.path like "~/*secret*""#,
        ] {
            let policies = parsed(&format!(
                r#"permit(principal, action == Box::Action::"fs:read", resource)
                when {{ {condition} }};"#
            ));
            assert_eq!(
                judge(&policies, &anchored()).unwrap(),
                vec![],
                "{condition}"
            );
        }
        let pem = above_home_warning("permit", r#"context.input.path like "/*.pem""#).to_string();
        assert!(
            pem.ends_with(
                "To cover what the pattern reaches under the home, also compare with like \
                 \"~/*.pem\" in the same rule"
            ),
            "{pem}"
        );
    }

    /// Every counterpart the message names is needed: one of two leaves part of the home out.
    #[test]
    fn a_comparison_beside_the_pattern_must_cover_every_suggested_counterpart() {
        let loads = |condition: &str| {
            let policies = parsed(&format!(
                r#"permit(principal, action == Box::Action::"fs:read", resource)
                when {{ {condition} }};"#
            ));
            judge(&policies, &anchored()).unwrap()
        };
        for condition in [
            r#"context.input.path like "/*/*/x" || context.input.path like "~/x""#,
            r#"context.input.path like "/*/*/x" || context.input.path like "~/*/x""#,
            r#"context.input.path like "/*/.ssh/*" || context.input.path like "~/.ssh/*""#,
            r#"context.input.path like "/*/.ssh/*" || context.input.path like "~/*/.ssh/*""#,
        ] {
            assert!(
                matches!(
                    loads(condition).as_slice(),
                    [PolicyWarning::PatternAboveHome { .. }]
                ),
                "{condition}"
            );
        }
        let both = r#"context.input.path like "/*/*/x" || context.input.path like "~/x" || context.input.path like "~/*/x" || context.input.path like "~/*/*/x""#;
        assert_eq!(loads(both), vec![], "{both}");
        let ssh_both = r#"context.input.path like "/*/.ssh/*" || context.input.path like "~/.ssh/*" || context.input.path like "~/*/.ssh/*""#;
        assert_eq!(loads(ssh_both), vec![], "{ssh_both}");
    }

    /// `/*/*` reaches the home itself (`/Users/me`) as well as everything under it, so `~/*` alone
    /// leaves `~` out and keeps the warning; `~` beside it covers the pattern.
    #[test]
    fn a_pattern_that_can_end_at_the_home_needs_the_home_itself() {
        let loads = |condition: &str| {
            let policies = parsed(&format!(
                r#"forbid(principal, action == Box::Action::"fs:read", resource)
                when {{ {condition} }};"#
            ));
            judge(&policies, &anchored()).unwrap()
        };
        let only_children = r#"context.input.path like "/*/*" || context.input.path like "~/*""#;
        assert!(
            matches!(
                loads(only_children).as_slice(),
                [PolicyWarning::PatternAboveHome { .. }]
            ),
            "{only_children}"
        );
        let with_home = r#"context.input.path like "/*/*" || context.input.path == "~" || context.input.path like "~/*""#;
        assert_eq!(loads(with_home), vec![], "{with_home}");
    }

    /// A wildcard runs across `/`, so `/*/.ssh/*` and `/Users/*/project/*` reach a directory of
    /// that name one level down as well, and each form is needed to guard it.
    #[test]
    fn a_wildcard_before_a_slash_also_reaches_the_directory_one_level_down() {
        for (pattern, counterparts, deeper) in [
            (
                "/*/.ssh/*",
                vec!["~/*/.ssh/*", "~/.ssh/*"],
                "~/project/.ssh/id",
            ),
            (
                "/Users/*/project/*",
                vec!["~/*/project/*", "~/project/*"],
                "~/a/project/x",
            ),
        ] {
            let warning =
                above_home_warning("forbid", &format!(r#"context.input.path like "{pattern}""#));
            let PolicyWarning::PatternAboveHome {
                counterparts: suggested,
                ..
            } = &warning
            else {
                panic!("{pattern}: {warning:?}");
            };
            assert_eq!(suggested, &counterparts, "{pattern}");
            for only in &counterparts {
                let condition = format!(
                    r#"context.input.path like "{pattern}" || context.input.path like "{only}""#
                );
                let policies = parsed(&format!(
                    r#"forbid(principal, action == Box::Action::"fs:read", resource)
                    when {{ {condition} }};"#
                ));
                assert!(
                    matches!(
                        judge(&policies, &anchored()).unwrap().as_slice(),
                        [PolicyWarning::PatternAboveHome { .. }]
                    ),
                    "{condition} leaves {deeper} or the shallow form unguarded"
                );
            }
            let condition = format!(
                r#"context.input.path like "{pattern}" || context.input.path like "{}" || context.input.path like "{}""#,
                counterparts[0], counterparts[1]
            );
            let policies = parsed(&format!(
                r#"forbid(principal, action == Box::Action::"fs:read", resource)
                when {{ {condition} }};"#
            ));
            assert_eq!(
                judge(&policies, &anchored()).unwrap(),
                vec![],
                "{condition}"
            );
        }
    }

    /// The firmlink names the home too, but a pattern is judged against the stated and canonical
    /// homes only: a literal that spells the firmlink form is refused on its own, and running the
    /// pattern over the alias would make a rule about system files suggest the whole home.
    #[test]
    fn a_pattern_is_not_judged_against_the_firmlink_home() {
        let load = |pattern: &str, operator: &Operator| {
            let policies = parsed(&format!(
                r#"permit(principal, action == Box::Action::"fs:read", resource)
                when {{ context.input.path like "{pattern}" }};"#
            ));
            judge(&policies, operator).unwrap()
        };
        for pattern in ["/System/*", "/System/Library/*", "/System/*.pem"] {
            assert_eq!(
                load(pattern, &anchored_on_macos()),
                vec![],
                "{pattern} reaches no home but through the firmlink"
            );
            assert_eq!(load(pattern, &anchored()), vec![], "{pattern} off macOS");
        }
        let warnings = load("/*.pem", &anchored_on_macos());
        let [PolicyWarning::PatternAboveHome { counterparts, .. }] = warnings.as_slice() else {
            panic!("{warnings:?}");
        };
        assert_eq!(
            counterparts,
            &vec!["~/*.pem".to_string()],
            "the stated home still warns on macOS, with the same advice"
        );
    }

    const SECRET_URI: &str = "file:///data/secret.txt";

    fn uri_rule(operator: &str, literal: &str) -> PolicySet {
        parsed(&format!(
            r#"@id("no_secret")
            forbid(principal, action == Box::Action::"mcp:call", resource)
            when {{ context.input has uri && context.input.uri {operator} "{literal}" }};"#
        ))
    }

    /// A decision binds the canonical resource URI only, so each other spelling of it is refused.
    #[test]
    fn a_non_canonical_uri_literal_is_refused_with_its_canonical_spelling() {
        for (literal, canonical) in [
            ("file:/data/secret.txt", SECRET_URI),
            ("FILE:///data/secret.txt", SECRET_URI),
            ("file://localhost/data/secret.txt", SECRET_URI),
            ("file:///data/./secret.txt", SECRET_URI),
            ("file:///data/%73ecret.txt", SECRET_URI),
            ("file:///data/secret.txt#top", SECRET_URI),
            ("https://example.com:443/docs", "https://example.com/docs"),
            ("https://Example.com/docs", "https://example.com/docs"),
        ] {
            let error = judge(&uri_rule("==", literal), &Operator::unanchored())
                .unwrap_err()
                .to_string();
            assert!(error.contains("rule @id(\"no_secret\")"), "{error}");
            assert!(error.contains(&format!("write \"{canonical}\"")), "{error}");
        }
    }

    /// A scheme the gateway leaves alone and a literal with no scheme bind as they are written.
    #[test]
    fn a_uri_literal_a_decision_can_bind_is_sound() {
        for literal in [
            SECRET_URI,
            "https://example.com/docs?page=2",
            "notes://Team/Page",
            "secret.txt",
        ] {
            let loaded = judge(&uri_rule("==", literal), &Operator::unanchored());
            assert!(loaded.is_ok(), "{literal:?}: {loaded:?}");
        }
    }

    /// The gateway refuses a read of each of these, so no decision binds one and none is respelled.
    #[test]
    fn a_uri_literal_the_gateway_refuses_to_read_is_refused() {
        for literal in [
            "file:///data/secret.txt?raw",
            "file:data/secret.txt",
            "http:/data/secret.txt",
            "file:///data%2Fsecret.txt",
        ] {
            let error = judge(&uri_rule("==", literal), &Operator::unanchored())
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("no resource read can equal"),
                "{literal:?}: {error}"
            );
            assert!(!error.contains("write \""), "{literal:?}: {error}");
        }
    }

    #[test]
    fn a_uri_pattern_is_refused_when_no_canonical_uri_starts_with_its_leading_literal() {
        for (pattern, corrected) in [
            ("file:/data/*", "file:///data/*"),
            ("FILE:///data/*", "file:///data/*"),
            ("file://localhost/data/*.txt", "file:///data/*.txt"),
            ("file:///data/../etc/*", "file:///etc/*"),
            ("https://Example.com/docs/*", "https://example.com/docs/*"),
            ("FILE:///*", "file:///*"),
            ("file:/data/secret.txt", SECRET_URI),
        ] {
            let error = judge(&uri_rule("like", pattern), &Operator::unanchored())
                .unwrap_err()
                .to_string();
            assert!(error.contains("rule @id(\"no_secret\")"), "{error}");
            assert!(error.contains(&format!("write \"{corrected}\"")), "{error}");
        }
    }

    /// The pattern a refusal names reaches what the rule as written names: a dropped fragment would
    /// widen it and a wildcard that may still complete the authority would be narrowed to the local
    /// one, so neither refusal names a pattern to write.
    #[test]
    fn a_uri_pattern_refusal_names_no_pattern_wider_or_narrower_than_the_one_written() {
        for pattern in [
            "https://example.com/docs#top/*",
            "https://example.com/docs/#top/more*",
            "FILE:/*",
            "FILE://*",
        ] {
            let error = judge(&uri_rule("like", pattern), &Operator::unanchored())
                .unwrap_err()
                .to_string();
            assert!(error.contains("never starts \""), "{pattern:?}: {error}");
            assert!(!error.contains("write \""), "{pattern:?}: {error}");
        }
    }

    #[test]
    fn an_escaped_star_stays_escaped_in_the_uri_pattern_a_refusal_names() {
        for (pattern, corrected) in [
            (r"FILE:///data/a\*b/*", r"file:///data/a\*b/*"),
            (r"FILE:///data/a\*b", r"file:///data/a\*b"),
        ] {
            let error = judge(&uri_rule("like", pattern), &Operator::unanchored())
                .unwrap_err()
                .to_string();
            assert!(error.contains(&format!("write \"{corrected}\"")), "{error}");
        }
    }

    /// The text before the first wildcard stays in every uri a pattern could match, so a character
    /// the gateway reads in no uri makes the pattern one that no read can match.
    #[test]
    fn a_uri_pattern_holding_a_character_the_gateway_reads_in_no_uri_is_refused() {
        for pattern in [
            "file:///data/my notes/*",
            "file:///data/my notes*",
            "file:my notes*",
            r"https://example.com/a\\b/*",
            "file://*/data/my notes/secret.txt",
            "file:///data/*/my notes/*",
        ] {
            let error = judge(&uri_rule("like", pattern), &Operator::unanchored())
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("no resource read can match"),
                "{pattern:?}: {error}"
            );
            assert!(!error.contains("write \""), "{pattern:?}: {error}");
        }
    }

    /// A pattern is refused only on proof, so one whose leading literal a canonical URI can start
    /// with, or whose cut the gateway cannot read, loads.
    #[test]
    fn a_uri_pattern_a_canonical_uri_can_match_is_sound() {
        for pattern in [
            "file:///etc/*",
            "file:/*",
            "file://*",
            "file:*",
            "http://example.com*",
            "https://example.com:80*",
            "https://example.com/docs/*",
            "file:///data/.*",
            "*secret*",
            "*/../*",
            "file:///data/my%20notes/*",
            "notes://Team/my notes/*",
            "notes://*/my notes/*",
            "fi*le:///my notes/*",
            "my notes/*",
            "*my notes*",
        ] {
            let loaded = judge(&uri_rule("like", pattern), &Operator::unanchored());
            assert!(loaded.is_ok(), "{pattern:?}: {loaded:?}");
        }
    }

    /// The uri arm reaches the reversed-operand and set-membership shapes, not only a plain `==`.
    #[test]
    fn a_reversed_operand_and_a_set_membership_judge_the_uri() {
        let reversed = parsed(
            r#"forbid(principal, action == Box::Action::"mcp:call", resource)
            when { "file:/data/secret.txt" == context.input.uri };"#,
        );
        assert!(judge(&reversed, &Operator::unanchored()).is_err());

        let set = parsed(
            r#"forbid(principal, action == Box::Action::"mcp:call", resource)
            when { ["file:///data/a.txt", "file:/data/b.txt"].contains(context.input.uri) };"#,
        );
        assert!(judge(&set, &Operator::unanchored()).is_err());
    }

    /// Only a resource read carries a canonical uri, so a tool argument named `uri` is not judged.
    #[test]
    fn a_uri_literal_under_a_tool_action_is_a_tool_argument_and_loads() {
        let tool = parsed(
            r#"forbid(principal, action == alpha::Action::"fetch", resource)
            when { context.input.uri == "file:/data/secret.txt" };"#,
        );
        assert!(judge(&tool, &Operator::unanchored()).is_ok());
    }

    #[test]
    fn a_read_of_the_uri_in_a_shape_the_judge_cannot_read_is_refused() {
        let unreadable = parsed(
            r#"forbid(principal, action == Box::Action::"mcp:call", resource)
            when { context.input.uri == context.input.server };"#,
        );
        let error = judge(&unreadable, &Operator::unanchored())
            .unwrap_err()
            .to_string();
        assert!(error.contains("context.input.uri"), "{error}");
        assert!(error.contains("cannot be judged"), "{error}");

        let other_attributes = parsed(
            r#"forbid(principal, action == Box::Action::"mcp:call", resource)
            when { context.input has uri && context.input.server == context.input.method };"#,
        );
        assert!(judge(&other_attributes, &Operator::unanchored()).is_ok());
    }

    /// The judge refuses on proof only, so a canonical uri loads as a literal and as every pattern
    /// that keeps a prefix of it.
    #[test]
    fn no_uri_a_decision_binds_is_refused_as_a_literal_or_as_a_prefix_pattern() {
        for raw in [
            "file:/data/secret.txt",
            "FILE://LOCALHOST/a/b/../c/",
            "file:///",
            "file:////etc//passwd",
            "file:///data/a%20b/c.txt",
            "https://Example.COM:443/Docs/%7Euser/?q=a/b#frag",
            "https://example.com/a?",
            "http://example.com",
            "http://[::1]:8080/x/./y",
            "http://127.0.0.1:80/a%2Fb/c",
            "notes://Team/Page",
            "urn:isbn:0451450523",
            "/data/secret.txt",
            "secret.txt",
        ] {
            let canonical = canonicalize_resource_uri(raw).expect("a uri the gateway reads");
            let literal = judge(&uri_rule("==", &canonical), &Operator::unanchored());
            assert!(literal.is_ok(), "{canonical:?}: {literal:?}");
            for (cut, _) in canonical.char_indices().skip(1) {
                let pattern = format!("{}*", &canonical[..cut]);
                let loaded = judge(&uri_rule("like", &pattern), &Operator::unanchored());
                assert!(
                    loaded.is_ok(),
                    "{pattern:?} matches {canonical:?}: {loaded:?}"
                );
            }
        }
    }
}
