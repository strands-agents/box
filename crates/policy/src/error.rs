//! Load/compose-time error taxonomy.

/// A fallible policy-operation fault outside the hot decision path.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    /// A local policy source failed to parse as valid Cedar.
    #[error("failed to parse policy source: {0}")]
    Parse(String),

    /// Strict schema validation reported an undeclared or mistyped attribute.
    #[error("policy fails schema validation: {0}")]
    Schema(String),

    /// A declared location's directory cannot be resolved.
    #[error(
        "policy fails schema validation: location {name:?}: {} cannot be resolved: {reason}",
        directory.display()
    )]
    UnresolvableLocation {
        /// The location's name.
        name: String,
        /// The directory as the caller passed it.
        directory: std::path::PathBuf,
        /// Why it cannot be resolved.
        reason: String,
    },

    /// A declared location's root is spelled so that no reported path can match it.
    #[error(
        "policy fails schema validation: location {name:?}: {} can never match a reported path: \
         {reason}",
        directory.display()
    )]
    UnmatchableLocation {
        /// The location's name.
        name: String,
        /// The root as the caller passed it.
        directory: std::path::PathBuf,
        /// Why no reported path matches it, and the spelling to write instead.
        reason: String,
    },

    /// A declared location's root holds the operator home, whose paths are reported as `~/…`.
    #[error(
        "policy fails schema validation: location {name:?}: {} holds the operator home, and a \
         path in the home is reported as `~/…`, outside this root; {advice}",
        directory.display()
    )]
    LocationHoldsHome {
        /// The location's name.
        name: String,
        /// The root as the caller passed it.
        directory: std::path::PathBuf,
        /// What to write instead.
        advice: String,
    },

    /// Strict schema validation reported an unknown action — e.g. a typo like
    /// `Box::Action::"fs:raed"`. Failing loud at load forecloses the silent
    /// no-match class a typo would otherwise reach.
    #[error("policy references unknown action: {0}")]
    UnknownAction(String),

    /// A literal that no reported spelling can match, so the rule is inert.
    #[error("policy compares an inert literal: {0}")]
    Spelling(String),

    /// A rule reads `context.input` and does not name actions of one family.
    #[error("policy reads the input without one action family: {0}")]
    InputAcrossFamilies(String),

    /// A rule's action list names `Box::Action` beside an action of another namespace.
    #[error("policy lists actions of more than one namespace: {0}")]
    MixedActionNamespaces(String),

    /// Two rules carry one non-blank `@id`.
    #[error("policy gives one @id to more than one rule: {0}")]
    SharedRuleId(String),

    /// A rule's scope is only the reserved `fs:other`, which no operation raises.
    #[error("policy names only a reserved action: {0}")]
    ReservedAction(String),

    /// A rule carries an annotation other than `@id` or `@description`, which Box never reads.
    #[error("policy uses an unknown annotation: {0}")]
    UnknownAnnotation(String),

    /// A rule carries `@id` or `@description` more than once, and lowering would keep only the last.
    #[error("policy repeats an annotation on one rule: {0}")]
    RepeatedAnnotation(String),

    /// A permit's temporal clause sits beside an unconditioned permit for the same principal and action.
    #[error("policy writes a cap as a permit: {0}")]
    InertTemporalPermit(String),

    /// A temporal predicate names an action group, which no recorded event matches, or a rule reads
    /// a path, program, or host attribute in a shape the spelling check cannot read.
    #[error("policy uses an unsupported clause: {0}")]
    UnsupportedClause(String),

    /// The durable engine could not open or recover its store, install sources,
    /// submit an event, or flush history.
    #[error("policy history failure: {0}")]
    Evaluation(String),

    /// The history refused an outcome event for now, and the policy keeps it to append first.
    #[error("policy outcome kept until the history accepts it: {0}")]
    OutcomeKept(String),
}

/// One policy that remained unresolved after MCP discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDiagnostic {
    /// Zero-based position in the macro-expanded authored bundle.
    pub policy_ordinal: usize,
    /// The strict validator diagnostic.
    pub reason: String,
}

impl std::fmt::Display for PolicyDiagnostic {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "policy {}: {}",
            self.policy_ordinal.saturating_add(1),
            self.reason
        )
    }
}

/// A runtime policy-staging operation failed.
#[derive(Debug, thiserror::Error)]
pub enum PolicyStagingError {
    /// Policy parsing or validation failed before staging could continue.
    #[error(transparent)]
    Policy(#[from] PolicyError),

    /// The durable authority could not recover or commit.
    #[error("policy staging history failure: {0}")]
    Durable(String),

    /// MCP discovery ended before every policy became valid.
    #[error(
        "MCP discovery ended with unresolved policies{diagnostics}",
        diagnostics = policy_diagnostic_suffix(.0)
    )]
    UnresolvedPolicies(Vec<PolicyDiagnostic>),
}

fn policy_diagnostic_suffix(diagnostics: &[PolicyDiagnostic]) -> String {
    diagnostics
        .iter()
        .map(|diagnostic| format!("; {diagnostic}"))
        .collect()
}
