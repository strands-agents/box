//! Enrichment on `net:connect` and `http:request`, through the openers, checks, and adapter a box uses.

use std::fs::File;
use std::path::{Path, PathBuf};

use policy::{
    EnrichmentAnswer, EnrichmentFacts, EnrichmentNames, EnrichmentSubject, GovernedBox, Operator,
    Policy, PolicyEngine, PolicyError, Principal, Request, ToolGrammars,
};

/// A box that refuses a labelled host and a host its source did not answer about.
const THREAT_POLICY: &str = r#"
@id("allow_connect")
permit (principal, action == Box::Action::"net:connect", resource);
@id("block_malware")
forbid (principal, action == Box::Action::"net:connect", resource)
when { context.input.enrichment.threat.malware };
@id("require_answer")
forbid (principal, action == Box::Action::"net:connect", resource)
unless { context.input.enrichment.threat.answered };
"#;

/// A box that reads the labels and forgets the answer.
const LABELS_ONLY: &str = r#"
@id("allow_connect")
permit (principal, action == Box::Action::"net:connect", resource);
@id("block_malware")
forbid (principal, action == Box::Action::"net:connect", resource)
when { context.input.enrichment.threat.malware };
"#;

fn source(text: &str) -> Vec<Policy> {
    vec![Policy {
        origin: PathBuf::from("policy.dw"),
        text: text.to_string(),
    }]
}

/// Host entries named `declared`, each declaring the labels `malware`, `phishing`, and `trusted`.
fn names(declared: &[&str]) -> EnrichmentNames {
    EnrichmentNames::new(declared.iter().map(|name| host_entry(name))).expect("the names are valid")
}

fn host_entry(name: &str) -> (String, EnrichmentSubject, Vec<String>) {
    (
        name.to_string(),
        EnrichmentSubject::Host,
        vec![
            "malware".to_string(),
            "phishing".to_string(),
            "trusted".to_string(),
        ],
    )
}

fn history(directory: &Path) -> (File, PathBuf) {
    let path = directory.join("dogwood.redb");
    let file = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .expect("the history file opens");
    (file, path)
}

fn open(
    text: &str,
    enrichment: &EnrichmentNames,
    directory: &Path,
) -> Result<PolicyEngine, policy::PolicyStagingError> {
    let (file, path) = history(directory);
    PolicyEngine::open_staged_file_with_grammars(
        &Operator::unanchored(),
        source(text),
        ToolGrammars::default(),
        enrichment,
        file,
        path,
    )
}

fn threat(answer: EnrichmentAnswer) -> EnrichmentFacts {
    [("threat".to_string(), answer)].into_iter().collect()
}

fn decide(engine: &PolicyEngine, host: &str, facts: &EnrichmentFacts) -> policy::Decision {
    engine
        .decide(
            &GovernedBox::assigned("test-box"),
            &Principal::agent(),
            &Request::Connect {
                host,
                ip: None,
                port: 443,
                enrichment: facts,
            },
        )
        .0
}

#[test]
fn a_name_a_rule_cannot_read_unquoted_is_refused() {
    for refused in [
        "Threat",
        "1threat",
        "",
        "if",
        "has",
        &"a".repeat(33),
        "two-words",
    ] {
        let error = EnrichmentNames::new([host_entry(refused)]).expect_err("the name is refused");
        assert_eq!(error.name(), refused);
    }
    assert!(EnrichmentNames::new([host_entry("threat_2"), host_entry(&"a".repeat(32))]).is_ok());
}

/// A policy that reads an entry's labels and not its answer loads everywhere a box loads policy,
/// refuses a labelled host, and lets a host its helper did not answer about through: whether an
/// outage refuses a host is the operator's rule to write.
#[test]
fn a_policy_that_reads_only_labels_loads_and_fails_open() {
    let declared = names(&["threat"]);
    let operator = Operator::unanchored();

    PolicyEngine::validate_with_grammars(
        &operator,
        &source(LABELS_ONLY),
        &ToolGrammars::default(),
        &declared,
    )
    .expect("validation accepts labels without the answer");
    for complete in [true, false] {
        let check = PolicyEngine::check_with_grammars(
            &operator,
            &source(LABELS_ONLY),
            complete,
            &ToolGrammars::default(),
            &declared,
        );
        assert!(check.errors().is_empty(), "{check:?}");
    }
    PolicyEngine::validate_staged_with_grammars(
        &source(LABELS_ONLY),
        &ToolGrammars::default(),
        &declared,
    )
    .expect("staged validation accepts labels without the answer");

    let directory = tempfile::tempdir().expect("a temporary directory");
    let engine = open(LABELS_ONLY, &declared, directory.path()).expect("the policy opens");
    assert_eq!(
        engine.read_enrichment().iter().collect::<Vec<_>>(),
        ["threat"]
    );
    assert!(
        decide(
            &engine,
            "slow.invalid",
            &threat(EnrichmentAnswer::unanswered_because(
                policy::EnrichmentHow::Timeout
            ))
        )
        .is_allow(),
        "an unanswered host is let through"
    );
    let labelled = decide(
        &engine,
        "evil.example",
        &threat(EnrichmentAnswer::answered(["malware".to_string()])),
    );
    assert!(labelled.to_string().contains("block_malware"), "{labelled}");
}

/// A rule that reads an entry no table declares does not load, with no table or with another one.
#[test]
fn a_rule_reading_an_undeclared_entry_is_refused() {
    let reads_threat = r#"
permit (principal, action == Box::Action::"net:connect", resource)
when { context.input.enrichment.threat.answered };
"#;
    for declared in [names(&[]), names(&["reputation"])] {
        let error = PolicyEngine::validate_with_grammars(
            &Operator::unanchored(),
            &source(reads_threat),
            &ToolGrammars::default(),
            &declared,
        )
        .expect_err("the undeclared entry is refused");
        assert!(
            matches!(error, PolicyError::Schema(_)),
            "{declared:?}: {error}"
        );
        let staged = PolicyEngine::validate_staged_with_grammars(
            &source(reads_threat),
            &ToolGrammars::default(),
            &declared,
        )
        .expect_err("staged validation refuses the undeclared entry");
        assert!(
            staged.to_string().contains(
                "reads context.input.enrichment.threat, but the box declares no \
                 [enrichment.threat] table"
            ),
            "{declared:?}: {staged}"
        );
        let directory = tempfile::tempdir().expect("a temporary directory");
        assert!(
            open(reads_threat, &declared, directory.path()).is_err(),
            "{declared:?}: the opener refuses it too"
        );
    }
}

/// A `has` test reads no value, so a rule that only tests for the record or the entry reads no
/// entry, and Box asks no helper for it.
#[test]
fn a_has_test_alone_reads_no_entry() {
    for guard in [
        "context.input has enrichment",
        "context.input.enrichment has threat",
    ] {
        let text = format!(
            r#"
permit (principal, action == Box::Action::"net:connect", resource)
when {{ {guard} }};
"#
        );
        let directory = tempfile::tempdir().expect("a temporary directory");
        let engine = open(&text, &names(&["threat"]), directory.path()).expect("the policy opens");
        assert!(engine.read_enrichment().is_empty(), "{guard}");
    }
}

#[test]
fn the_engine_reads_only_the_entries_a_rule_names() {
    let directory = tempfile::tempdir().expect("a temporary directory");
    let engine = open(
        THREAT_POLICY,
        &names(&["threat", "unused"]),
        directory.path(),
    )
    .expect("the policy opens");

    assert_eq!(
        engine.read_enrichment().iter().collect::<Vec<_>>(),
        ["threat"]
    );
}

/// A reload keeps which entries the rules read, since the box asks only those entries' helpers and
/// disclosed them at startup, and keeps whether a temporal rule reads an answer from history.
#[test]
fn a_reload_cannot_change_which_entries_a_rule_reads() {
    let directory = tempfile::tempdir().expect("a temporary directory");
    let engine = open(
        THREAT_POLICY,
        &names(&["threat", "reputation"]),
        directory.path(),
    )
    .expect("the policy opens");
    let reads_reputation = r#"
@id("allow_connect")
permit (principal, action == Box::Action::"net:connect", resource);
@id("require_reputation")
forbid (principal, action == Box::Action::"net:connect", resource)
unless { context.input.enrichment.reputation.answered };
"#;
    let changed = "a reload cannot change which [enrichment.<name>] tables a rule reads: the \
                   running policy reads [enrichment.threat], and this one reads";

    for (text, refusal) in [
        (
            reads_reputation,
            format!("{changed} [enrichment.reputation]; restart the box to apply it"),
        ),
        (
            r#"permit (principal, action == Box::Action::"net:connect", resource);"#,
            format!("{changed} none; restart the box to apply it"),
        ),
        (
            &format!(
                r#"{THREAT_POLICY}
@id("one_unanswered_ends_egress")
forbid (principal, action == Box::Action::"net:connect", resource)
when temporal {{ formerly within 3600s (Box::Action::"net:connect"::request{{ input.enrichment.threat.answered: false }}) }};"#
            ),
            "a reload cannot change which [enrichment.<name>] answers a temporal rule reads from \
             history"
                .to_string(),
        ),
    ] {
        let error = engine
            .reload(&source(text))
            .expect_err("the reload is refused");
        assert!(error.to_string().contains(&refusal), "{error}");
    }

    engine
        .reload(&source(&THREAT_POLICY.replace("malware", "phishing")))
        .expect("a reload that reads the same entries installs");
    assert_eq!(
        engine.read_enrichment().iter().collect::<Vec<_>>(),
        ["threat"]
    );
}

/// The answer reaches both the stateless rules and the recorded history a temporal rule reads.
#[test]
fn an_unanswered_connect_is_recorded_for_a_temporal_rule() {
    let policy = r#"
@id("allow_connect")
permit (principal, action == Box::Action::"net:connect", resource);
@id("one_unanswered_ends_egress")
forbid (principal, action == Box::Action::"net:connect", resource)
when temporal { formerly within 3600s (Box::Action::"net:connect"::request{ input.enrichment.threat.answered: false }) };
"#;
    let directory = tempfile::tempdir().expect("a temporary directory");
    let engine = open(policy, &names(&["threat"]), directory.path()).expect("the policy opens");
    let clean = threat(EnrichmentAnswer::answered([]));

    assert!(decide(&engine, "first.example", &clean).is_allow());
    decide(
        &engine,
        "slow.invalid",
        &threat(EnrichmentAnswer::unanswered()),
    );
    let after = decide(&engine, "first.example", &clean);
    assert!(
        after.to_string().contains("one_unanswered_ends_egress"),
        "the recorded unanswered request ends egress: {after}"
    );
}

/// The design's DNS rules: a threat label refuses the host, and so does a host with no answer.
#[test]
fn the_documented_dns_rules_refuse_a_threat_and_an_unanswered_host() {
    let policy = r#"
@id("allow_connect")
permit (principal, action == Box::Action::"net:connect", resource);
@id("dns_threats")
forbid (principal, action == Box::Action::"net:connect", resource)
when { (context.input.enrichment.dns.malware || context.input.enrichment.dns.dns_tunneling || context.input.enrichment.dns.dga) };
@id("dns_unanswered")
forbid (principal, action == Box::Action::"net:connect", resource)
unless { context.input.enrichment.dns.answered };
"#;
    let directory = tempfile::tempdir().expect("a temporary directory");
    let declared = EnrichmentNames::new([(
        "dns".to_string(),
        EnrichmentSubject::Host,
        ["malware", "dns_tunneling", "dga"]
            .map(str::to_string)
            .to_vec(),
    )])
    .expect("the names are valid");
    let engine = open(policy, &declared, directory.path()).expect("the policy opens");
    let dns = |answer: EnrichmentAnswer| -> EnrichmentFacts {
        [("dns".to_string(), answer)].into_iter().collect()
    };

    assert!(decide(&engine, "example.com", &dns(EnrichmentAnswer::answered([]))).is_allow());
    let dga = decide(
        &engine,
        "xkqzjvbnwyptrlfh.com",
        &dns(EnrichmentAnswer::answered(["dga".to_string()])),
    );
    assert!(dga.to_string().contains("dns_threats"), "{dga}");
    let silent = decide(
        &engine,
        "slow.example",
        &dns(EnrichmentAnswer::unanswered()),
    );
    assert!(silent.to_string().contains("dns_unanswered"), "{silent}");
}

/// A temporal pattern matches one past label as a `Bool`, so a host once labelled ends later
/// egress, and a host with no label leaves it alone.
#[test]
fn a_temporal_rule_on_one_past_label_ends_later_egress() {
    let policy = r#"
@id("allow_connect")
permit (principal, action == Box::Action::"net:connect", resource);
@id("malware_ends_egress")
forbid (principal, action == Box::Action::"net:connect", resource)
when temporal { formerly within 3600s (Box::Action::"net:connect"::request{ input.enrichment.threat.malware: true }) };
"#;
    let directory = tempfile::tempdir().expect("a temporary directory");
    let engine = open(policy, &names(&["threat"]), directory.path()).expect("the policy loads");
    let clean = threat(EnrichmentAnswer::answered([]));
    assert!(decide(&engine, "clean.example", &clean).is_allow());
    assert!(
        decide(&engine, "clean.example", &clean).is_allow(),
        "no label ends nothing"
    );
    // The request is recorded before it is decided, so the labelled request itself matches.
    let labelled = threat(EnrichmentAnswer::answered(["malware".to_string()]));
    let evil = decide(&engine, "evil.example", &labelled);
    assert!(evil.to_string().contains("malware_ends_egress"), "{evil}");
    let after = decide(&engine, "clean.example", &clean);
    assert!(after.to_string().contains("malware_ends_egress"), "{after}");
}

/// A box whose temporal rule reads the current request's entry beside a past event.
const CURRENT_READ_IN_TEMPORAL: &str = r#"
@id("allow_connect")
permit (principal, action == Box::Action::"net:connect", resource);
@id("malware_after_a_connect")
forbid (principal, action == Box::Action::"net:connect", resource)
when temporal { formerly within 3600s (Box::Action::"net:connect"::request{ input.port: 443 } && context.input.enrichment.threat.malware == true) };
"#;

/// A temporal clause that reads the current request's entry counts as reading it, so the box asks
/// the entry's helper and the rule refuses a labelled host.
#[test]
fn a_temporal_rule_reading_the_current_entry_reads_it() {
    let directory = tempfile::tempdir().expect("a temporary directory");
    let engine = open(
        CURRENT_READ_IN_TEMPORAL,
        &names(&["threat"]),
        directory.path(),
    )
    .expect("the policy opens");
    assert_eq!(
        engine.read_enrichment().iter().collect::<Vec<_>>(),
        ["threat"]
    );
    assert!(
        decide(
            &engine,
            "clean.example",
            &threat(EnrichmentAnswer::answered([]))
        )
        .is_allow()
    );
    let labelled = decide(
        &engine,
        "evil.example",
        &threat(EnrichmentAnswer::answered(["malware".to_string()])),
    );
    assert!(
        labelled.to_string().contains("malware_after_a_connect"),
        "{labelled}"
    );
}

/// A box that declares no entry keeps the shipped schema, so its stored history is unchanged.
#[test]
fn a_box_with_no_entry_composes_the_shipped_schema() {
    assert_eq!(
        policy::compose_action_schema(&[]).expect("the schema composes"),
        include_str!("../schema/actions.cedarschema")
    );
}

#[cfg(feature = "egress-adapter")]
mod adapter {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use egress_gateway::{EffectAttempt, EffectInterceptor, EffectOutcome};
    use policy::{
        EgressPolicyInterceptor, EnrichmentAnswer, EnrichmentFacts, GovernedBox, McpServerKind,
        PolicyEngine, Principal, RequestEnricher, ToolCatalogs,
    };

    use super::{THREAT_POLICY, names, open, threat};

    /// An enricher that answers from a fixed table, and counts how often it is asked, which is how
    /// often a source would learn a name.
    struct Table {
        answers: BTreeMap<&'static str, EnrichmentAnswer>,
        asked: AtomicUsize,
        /// Whether it answers only its first question, as a source whose answer expires at once.
        once: bool,
    }

    impl Table {
        fn new(answers: BTreeMap<&'static str, EnrichmentAnswer>) -> Self {
            Self {
                answers,
                asked: AtomicUsize::new(0),
                once: false,
            }
        }

        fn asked(&self) -> usize {
            self.asked.load(Ordering::SeqCst)
        }
    }

    impl RequestEnricher for Table {
        fn enrich(&self, host: &str) -> EnrichmentFacts {
            let earlier = self.asked.fetch_add(1, Ordering::SeqCst);
            threat(
                self.answers
                    .get(host)
                    .filter(|_| !self.once || earlier == 0)
                    .cloned()
                    .unwrap_or_else(EnrichmentAnswer::unanswered),
            )
        }
    }

    /// The egress interceptor of a box whose policy is `policy` and whose entries `enricher` answers.
    fn interceptor(
        policy: &Arc<PolicyEngine>,
        enricher: Arc<dyn RequestEnricher>,
    ) -> Arc<dyn EffectInterceptor> {
        EgressPolicyInterceptor::into_handle_with_discovery(
            Arc::clone(policy),
            Principal::agent(),
            GovernedBox::assigned("test-box"),
            Vec::new(),
            Arc::new(ToolCatalogs::new(
                Arc::clone(policy),
                Vec::<(String, McpServerKind)>::new(),
            )),
            Arc::new(|| {}),
            enricher,
        )
    }

    /// A box whose policy is `text` and whose `threat` entry `enricher` answers: its engine, its
    /// egress interceptor, and the directory that holds its history.
    fn threat_box(
        text: &str,
        enricher: Arc<dyn RequestEnricher>,
    ) -> (
        Arc<PolicyEngine>,
        Arc<dyn EffectInterceptor>,
        tempfile::TempDir,
    ) {
        let directory = tempfile::tempdir().expect("a temporary directory");
        let policy =
            Arc::new(open(text, &names(&["threat"]), directory.path()).expect("the policy opens"));
        let interceptor = interceptor(&policy, enricher);
        (policy, interceptor, directory)
    }

    /// An enricher that answers from `answers`.
    fn table<const N: usize>(answers: [(&'static str, EnrichmentAnswer); N]) -> Arc<Table> {
        Arc::new(Table::new(BTreeMap::from(answers)))
    }

    fn refusal(interceptor: &dyn EffectInterceptor, attempt: &EffectAttempt<'_>) -> String {
        match interceptor.intercept(attempt) {
            Ok(_) => panic!("{attempt:?} was admitted"),
            Err(error) => error.to_string(),
        }
    }

    fn resolve(host: &str) -> EffectAttempt<'_> {
        EffectAttempt::Resolve { host, port: 443 }
    }

    fn connect(host: &str) -> EffectAttempt<'_> {
        connect_to(host, "192.0.2.10:443")
    }

    fn connect_to<'a>(host: &'a str, address: &str) -> EffectAttempt<'a> {
        EffectAttempt::Connect {
            host,
            port: 443,
            address: address.parse().expect("an address"),
            http_visibility: false,
        }
    }

    /// A box that admits two hosts by name, refuses one domain by name, and reads its source's
    /// answer.
    const SCREENED: &str = r#"
@id("allow_named")
permit (principal, action == Box::Action::"net:connect", resource)
when { context.input.host == "api.example" || context.input.host == "c2vjcmv0.exfil.example" };
@id("no_exfil")
forbid (principal, action == Box::Action::"net:connect", resource)
when { context.input.host like "*.exfil.example" };
@id("no_sinkhole")
forbid (principal, action == Box::Action::"net:connect", resource)
when { context.input has ip4 && context.input.ip4 == "192.0.2.66" };
@id("block_malware")
forbid (principal, action == Box::Action::"net:connect", resource)
when { context.input.enrichment.threat.malware };
@id("require_answer")
forbid (principal, action == Box::Action::"net:connect", resource)
unless { context.input.enrichment.threat.answered };
"#;

    /// No source learns a name that policy refuses whatever the source says: one a rule that reads
    /// no answer forbids, by name or by address, or one no permit could admit, on an address
    /// decision and on the host decision alike. The refusal is still the policy's, and a host the
    /// policy could admit is asked about.
    #[test]
    fn a_host_refused_whatever_the_source_says_is_never_asked_about() {
        let enricher = table([("api.example", EnrichmentAnswer::answered([]))]);
        let (_policy, interceptor, _history) = threat_box(SCREENED, enricher.clone());

        for (attempt, rule) in [
            (connect("c2vjcmv0.exfil.example"), "no_exfil"),
            (resolve("c2vjcmv0.exfil.example"), "no_exfil"),
            (connect_to("api.example", "192.0.2.66:443"), "no_sinkhole"),
        ] {
            let forbidden = refusal(interceptor.as_ref(), &attempt);
            assert!(forbidden.contains(rule), "{forbidden}");
        }
        for attempt in [connect("unlisted.example"), resolve("unlisted.example")] {
            let unmatched = refusal(interceptor.as_ref(), &attempt);
            assert!(!unmatched.contains("allow_named"), "{unmatched}");
        }
        assert_eq!(enricher.asked(), 0, "no refused name reaches the source");

        interceptor
            .intercept(&resolve("api.example"))
            .expect("a host the policy admits is asked about and admitted");
        assert_eq!(enricher.asked(), 1);
    }

    /// A `forbid` that joins a rule on the name and a rule on the answer with `||` refuses a host
    /// its name rule matches whatever the source says, so no source learns that name; a host the
    /// name rule does not match is still asked about.
    #[test]
    fn a_name_branch_of_a_forbid_on_the_answer_is_never_asked_about() {
        let enricher = table([("api.example", EnrichmentAnswer::answered([]))]);
        let (_policy, interceptor, _history) = threat_box(
            r#"
permit (principal, action == Box::Action::"net:connect", resource);
@id("no_exfil_or_malware")
forbid (principal, action == Box::Action::"net:connect", resource)
when { context.input.host like "*.exfil.example" || context.input.enrichment.threat.malware };
forbid (principal, action == Box::Action::"net:connect", resource)
unless { context.input.enrichment.threat.answered };
"#,
            enricher.clone(),
        );

        let forbidden = refusal(interceptor.as_ref(), &resolve("secret.exfil.example"));
        assert!(forbidden.contains("no_exfil_or_malware"), "{forbidden}");
        assert_eq!(enricher.asked(), 0, "the refused name reaches no source");
        interceptor
            .intercept(&resolve("api.example"))
            .expect("a host the name branch does not match is asked about and admitted");
        assert_eq!(enricher.asked(), 1);
    }

    /// A temporal clause that reads the current request's entry keeps the screen from skipping
    /// the helper, also beside a stateless rule on the same entry that cannot match the host, so a
    /// labelled host is refused.
    #[test]
    fn a_temporal_read_of_the_current_entry_is_asked_about() {
        for text in [
            super::CURRENT_READ_IN_TEMPORAL.to_string(),
            format!(
                "{}{}",
                super::CURRENT_READ_IN_TEMPORAL,
                r#"
@id("no_phishing_elsewhere")
forbid (principal, action == Box::Action::"net:connect", resource)
when { context.input.host == "other.example" && context.input.enrichment.threat.phishing };
"#
            ),
        ] {
            let enricher = table([(
                "evil.example",
                EnrichmentAnswer::answered(["malware".to_string()]),
            )]);
            let (_policy, interceptor, _history) = threat_box(&text, enricher.clone());
            let forbidden = refusal(interceptor.as_ref(), &connect("evil.example"));
            assert!(forbidden.contains("malware_after_a_connect"), "{forbidden}");
            assert_eq!(enricher.asked(), 1, "{text}");
        }
    }

    /// A reload changes which hosts are refused whatever the source says along with the rules.
    #[test]
    fn a_reload_changes_which_hosts_are_asked_about() {
        let enricher = table([("c2vjcmv0.exfil.example", EnrichmentAnswer::answered([]))]);
        let (policy, interceptor, _history) = threat_box(SCREENED, enricher.clone());

        refusal(interceptor.as_ref(), &resolve("c2vjcmv0.exfil.example"));
        assert_eq!(enricher.asked(), 0);
        policy
            .reload(&super::source(&SCREENED.replace(
                r#"when { context.input.host like "*.exfil.example" };"#,
                r#"when { context.input.host like "*.elsewhere.example" };"#,
            )))
            .expect("a reload that reads the same entries installs");
        interceptor
            .intercept(&resolve("c2vjcmv0.exfil.example"))
            .expect("the reloaded policy admits the host on its answer");
        assert_eq!(enricher.asked(), 1);
    }

    /// An enricher that counts every call the policy engine makes to it.
    #[derive(Default)]
    struct Calls(AtomicUsize);

    impl RequestEnricher for Calls {
        fn enrich(&self, _host: &str) -> EnrichmentFacts {
            self.0.fetch_add(1, Ordering::SeqCst);
            EnrichmentFacts::NONE
        }

        fn enrich_body(&self, _request: &policy::BodyRequest<'_>) -> EnrichmentFacts {
            self.0.fetch_add(1, Ordering::SeqCst);
            EnrichmentFacts::NONE
        }

        fn enrich_response(
            &self,
            _host: &str,
            _content: policy::BodyContent<'_>,
        ) -> EnrichmentFacts {
            self.0.fetch_add(1, Ordering::SeqCst);
            EnrichmentFacts::NONE
        }

        fn response_limit(&self, _host: &str) -> Option<usize> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Some(1024)
        }

        fn skipped(&self, facts: EnrichmentFacts) -> EnrichmentFacts {
            self.0.fetch_add(1, Ordering::SeqCst);
            facts
        }
    }

    /// A box that declares no entry decides each resolution, connection and request, and releases
    /// each response, without calling its enricher at all, not even to note a skip.
    #[test]
    fn a_box_with_no_entry_never_calls_its_enricher() {
        let directory = tempfile::tempdir().expect("a temporary directory");
        let policy = Arc::new(
            open(
                r#"
@id("allow_connects")
permit (principal, action == Box::Action::"net:connect", resource);
@id("allow_requests")
permit (principal, action == Box::Action::"http:request", resource);
"#,
                &names(&[]),
                directory.path(),
            )
            .expect("the policy opens"),
        );
        let calls = Arc::new(Calls::default());
        let interceptor = interceptor(&policy, calls.clone());

        for attempt in [resolve("api.example"), connect("api.example")] {
            assert!(interceptor.intercept(&attempt).is_ok(), "{attempt:?}");
        }
        let mut permit = interceptor
            .intercept(&post(
                "api.example",
                egress_gateway::BodyContent::Held(b"{}"),
            ))
            .expect("the request is admitted");
        assert_eq!(permit.response_limit(), None);
        permit.label_response(egress_gateway::BodyContent::Held(b"{}"));
        permit
            .record_outcome(EffectOutcome::Replied {
                accepted_bytes: 2,
                status: 200,
            })
            .expect("the outcome records");
        assert_eq!(calls.0.load(Ordering::SeqCst), 0);
    }

    /// An enricher that reloads its box's policy in the window between the screen's skip and the
    /// decision, and answers from a table when it is asked.
    struct ReloadOnSkip {
        answers: Arc<dyn RequestEnricher>,
        policy: std::sync::OnceLock<Arc<PolicyEngine>>,
        text: String,
    }

    impl RequestEnricher for ReloadOnSkip {
        fn enrich(&self, host: &str) -> EnrichmentFacts {
            self.answers.enrich(host)
        }

        fn enrich_body(&self, request: &policy::BodyRequest<'_>) -> EnrichmentFacts {
            self.answers.enrich_body(request)
        }

        fn skipped(&self, facts: EnrichmentFacts) -> EnrichmentFacts {
            if let Some(policy) = self.policy.get() {
                policy
                    .reload(&super::source(&self.text))
                    .expect("the reload installs");
            }
            facts
        }
    }

    /// A reload that lands between the screen's skip and the decision does not lend the old rules'
    /// skip to the new ones: the new rules could admit the host, so the source is asked, and its
    /// label refuses the host.
    #[test]
    fn a_reload_after_a_skip_asks_before_the_new_rules_decide() {
        let text = r#"
@id("allow_api")
permit (principal, action == Box::Action::"net:connect", resource)
when { context.input.host == "api.example" };
@id("block_malware")
forbid (principal, action == Box::Action::"net:connect", resource)
when { context.input.enrichment.threat.malware };
"#;
        let answers = table([(
            "evil.example",
            EnrichmentAnswer::answered(["malware".to_string()]),
        )]);
        let enricher = Arc::new(ReloadOnSkip {
            answers: answers.clone() as Arc<dyn RequestEnricher>,
            policy: std::sync::OnceLock::new(),
            text: format!(
                r#"{text}
@id("allow_evil")
permit (principal, action == Box::Action::"net:connect", resource)
when {{ context.input.host == "evil.example" }};
"#
            ),
        });
        let (policy, interceptor, _history) = threat_box(text, enricher.clone());
        let _ = enricher.policy.set(Arc::clone(&policy));

        let refused = refusal(interceptor.as_ref(), &resolve("evil.example"));
        assert!(refused.contains("block_malware"), "{refused}");
        assert_eq!(
            answers.asked(),
            1,
            "the source is asked under the new rules"
        );
    }

    /// A connect that reads the answer its name's resolution skipped re-checks the skip: after a
    /// reload that could admit the host, the source is asked and its label refuses the connect.
    #[test]
    fn a_reload_between_resolve_and_connect_asks_before_the_connect() {
        let text = r#"
@id("allow_api")
permit (principal, action == Box::Action::"net:connect", resource)
when { context.input.host == "api.example" };
@id("block_malware")
forbid (principal, action == Box::Action::"net:connect", resource)
when { context.input.enrichment.threat.malware };
"#;
        let enricher = table([(
            "evil.example",
            EnrichmentAnswer::answered(["malware".to_string()]),
        )]);
        let (policy, interceptor, _history) = threat_box(text, enricher.clone());
        refusal(interceptor.as_ref(), &resolve("evil.example"));
        assert_eq!(enricher.asked(), 0, "the resolution is refused unasked");
        policy
            .reload(&super::source(&format!(
                r#"{text}
@id("allow_evil")
permit (principal, action == Box::Action::"net:connect", resource)
when {{ context.input.host == "evil.example" }};
"#
            )))
            .expect("the reload installs");
        let refused = refusal(interceptor.as_ref(), &connect("evil.example"));
        assert!(refused.contains("block_malware"), "{refused}");
        assert_eq!(enricher.asked(), 1, "the connect asks under the new rules");
    }

    /// The source is asked whenever its answer could change the decision: a host that only a rule
    /// on the answer could admit, and a host a rule could refuse for the absence of the record,
    /// which no screen without the record can judge.
    #[test]
    fn a_host_whose_answer_could_change_the_decision_is_asked_about() {
        let enricher = table([
            (
                "trusted.example",
                EnrichmentAnswer::answered(["trusted".to_string()]),
            ),
            ("api.example", EnrichmentAnswer::answered([])),
        ]);
        let (_policy, interceptor, _history) = threat_box(
            &format!(
                r#"{SCREENED}
@id("allow_trusted")
permit (principal, action == Box::Action::"net:connect", resource)
when {{ context.input.enrichment.threat.trusted }};
@id("without_the_record")
forbid (principal, action == Box::Action::"net:connect", resource)
when {{ !(context.input has enrichment) || context.input.host == "blocked.example" }};
"#
            ),
            enricher.clone(),
        );

        interceptor
            .intercept(&resolve("trusted.example"))
            .expect("the label admits a host no other permit names");
        interceptor
            .intercept(&resolve("api.example"))
            .expect("a rule on the record's absence does not hide the answer");
        assert_eq!(enricher.asked(), 2);
    }

    /// A temporal rule that reads an entry from history makes Box ask about every host, even one
    /// the stateless rules refuse anyway: a skipped question would leave the refused request's
    /// answer out of the history that a later decision reads.
    #[test]
    fn a_history_read_of_an_entry_asks_about_every_host() {
        let enricher = table([(
            "c2vjcmv0.exfil.example",
            EnrichmentAnswer::answered(["malware".to_string()]),
        )]);
        let (_policy, interceptor, _history) = threat_box(
            &format!(
                r#"{SCREENED}
@id("after_malware")
forbid (principal, action == Box::Action::"net:connect", resource)
when temporal {{ formerly within 3600s (Box::Action::"net:connect"::request{{ input.enrichment.threat.answered: true }}) }};
"#
            ),
            enricher.clone(),
        );

        let refused = refusal(interceptor.as_ref(), &resolve("c2vjcmv0.exfil.example"));
        assert!(refused.contains("no_exfil"), "{refused}");
        assert_eq!(enricher.asked(), 1, "the refused host is asked about");
        let after = refusal(interceptor.as_ref(), &resolve("api.example"));
        assert!(
            after.contains("after_malware"),
            "the refused request's answer reaches the history: {after}"
        );
    }

    /// Every answer an entry can give, over the labels `labels`: no answer, and an answer with each
    /// subset of them.
    fn every_answer(labels: &[&str]) -> Vec<EnrichmentAnswer> {
        let subsets = (0..1usize << labels.len()).map(|mask| {
            EnrichmentAnswer::answered(
                labels
                    .iter()
                    .enumerate()
                    .filter(|(bit, _)| mask & (1 << bit) != 0)
                    .map(|(_, label)| (*label).to_string()),
            )
        });
        std::iter::once(EnrichmentAnswer::unanswered())
            .chain(subsets)
            .collect()
    }

    /// Whenever the adapter skips the question, the decision it reaches is the one every possible
    /// answer reaches: for each policy, host and address, a skipped connect is refused whatever the
    /// entry says.
    #[test]
    fn a_skipped_question_reaches_the_verdict_of_every_answer() {
        let policies = [
            SCREENED.to_string(),
            format!(
                r#"{SCREENED}
@id("allow_trusted")
permit (principal, action == Box::Action::"net:connect", resource)
when {{ context.input.enrichment.threat.trusted }};
"#
            ),
            r#"
@id("allow_internal")
permit (principal, action == Box::Action::"net:connect", resource)
when { context.input.host like "*.internal.example" };
@id("no_dev")
forbid (principal, action == Box::Action::"net:connect", resource)
when { context.input.host like "dev.*" || context.input.enrichment.threat.malware };
"#
            .to_string(),
        ];
        let hosts = [
            "api.example",
            "c2vjcmv0.exfil.example",
            "unlisted.example",
            "a.internal.example",
            "dev.internal.example",
        ];
        let addresses = ["192.0.2.10:443", "192.0.2.66:443"];
        let answers = every_answer(&["malware", "trusted", "phishing"]);
        let mut skipped = 0;
        for text in &policies {
            for host in hosts {
                let attempts = std::iter::once(resolve(host))
                    .chain(addresses.iter().map(|address| connect_to(host, address)));
                for attempt in attempts {
                    // A box of its own, so no earlier host decision lends this one its answer.
                    let enricher = table([]);
                    let (policy, interceptor, _history) = threat_box(text, enricher.clone());
                    let admitted = interceptor.intercept(&attempt).is_ok();
                    if enricher.asked() != 0 {
                        continue;
                    }
                    skipped += 1;
                    let ip = match &attempt {
                        EffectAttempt::Connect { address, .. } => Some(address.ip()),
                        _ => None,
                    };
                    for answer in &answers {
                        let decided = policy.decide(
                            &GovernedBox::assigned("test-box"),
                            &Principal::agent(),
                            &policy::Request::Connect {
                                host,
                                ip,
                                port: 443,
                                enrichment: &threat(answer.clone()),
                            },
                        );
                        assert_eq!(
                            decided.0.is_allow(),
                            admitted,
                            "{host} {attempt:?}: a skip decided {admitted}, and {answer:?} \
                             decides {}",
                            decided.0
                        );
                    }
                }
            }
        }
        assert!(skipped > 0, "some question is skipped");
    }

    /// In log-only mode a host that policy refuses whatever the source says is still not asked
    /// about, and the denial is recorded and let through, so the screen enforces nothing.
    #[test]
    fn log_only_mode_lets_an_unasked_refusal_through() {
        let directory = tempfile::tempdir().expect("a temporary directory");
        let policy = Arc::new(
            open(SCREENED, &names(&["threat"]), directory.path())
                .expect("the policy opens")
                .log_only(),
        );
        let enricher = table([]);
        let interceptor = interceptor(&policy, enricher.clone());

        for attempt in [
            resolve("c2vjcmv0.exfil.example"),
            connect("c2vjcmv0.exfil.example"),
        ] {
            interceptor
                .intercept(&attempt)
                .expect("log-only mode lets the denial through");
        }
        assert_eq!(enricher.asked(), 0);
    }

    /// Each address decision of a connection reads what its host decision read, even when the
    /// source would answer differently by then, and asks nothing more.
    #[test]
    fn each_address_decision_reads_the_answer_its_host_decision_read() {
        let enricher = Arc::new(Table {
            once: true,
            ..Table::new(BTreeMap::from([(
                "clean.example",
                EnrichmentAnswer::answered([]),
            )]))
        });
        let (_policy, interceptor, _history) = threat_box(THREAT_POLICY, enricher.clone());

        interceptor
            .intercept(&resolve("clean.example"))
            .expect("the answered host is admitted");
        for address in ["192.0.2.1:443", "[2001:db8::1]:443"] {
            interceptor
                .intercept(&connect_to("clean.example", address))
                .expect("each address reads the answer the host decision read");
        }
        assert_eq!(enricher.asked(), 1, "only the host decision asks");
    }

    /// An enricher whose source gives no answer to its first question and answers every later one.
    #[derive(Default)]
    struct Recovering(AtomicUsize);

    impl RequestEnricher for Recovering {
        fn enrich(&self, _host: &str) -> EnrichmentFacts {
            threat(if self.0.fetch_add(1, Ordering::SeqCst) == 0 {
                EnrichmentAnswer::unanswered()
            } else {
                EnrichmentAnswer::answered([])
            })
        }
    }

    /// An address decision reads the answer of its own connection's host decision, not the answer
    /// a later connection to the same host and port got in between.
    #[test]
    fn an_address_decision_reads_its_own_connections_answer() {
        let (_policy, interceptor, _history) = threat_box(
            r#"
permit (principal, action == Box::Action::"net:connect", resource);
@id("address_needs_answer")
forbid (principal, action == Box::Action::"net:connect", resource)
when { context.input has ip4 && !context.input.enrichment.threat.answered };
"#,
            Arc::new(Recovering::default()),
        );
        let (resolved, first_resolved) = std::sync::mpsc::channel();
        let (go, second_resolved) = std::sync::mpsc::channel();

        let refused = std::thread::scope(|scope| {
            let interceptor = &interceptor;
            let first = scope.spawn(move || {
                interceptor
                    .intercept(&resolve("flaky.example"))
                    .expect("the first host decision, unanswered, is admitted");
                resolved.send(()).expect("the test waits");
                second_resolved
                    .recv()
                    .expect("the second host decision runs");
                refusal(interceptor.as_ref(), &connect("flaky.example"))
            });
            first_resolved.recv().expect("the first host decision runs");
            interceptor
                .intercept(&resolve("flaky.example"))
                .expect("the second host decision, answered, is admitted");
            go.send(()).expect("the first connection waits");
            first.join().expect("the first connection finishes")
        });
        assert!(refused.contains("address_needs_answer"), "{refused}");
    }

    /// An enricher that labels `evil.example` malware and answers `clean.example` with no label.
    fn labelled_and_clean() -> Arc<Table> {
        table([
            (
                "evil.example",
                EnrichmentAnswer::answered(["malware".to_string()]),
            ),
            ("clean.example", EnrichmentAnswer::answered([])),
        ])
    }

    /// An address decision with no host decision before it asks, and decides on that answer.
    #[test]
    fn an_address_decision_with_no_host_decision_asks() {
        let enricher = labelled_and_clean();
        let (_policy, interceptor, _history) = threat_box(THREAT_POLICY, enricher.clone());

        interceptor
            .intercept(&connect("clean.example"))
            .expect("the clean answer admits the address");
        let labelled = refusal(interceptor.as_ref(), &connect("evil.example"));
        assert!(labelled.contains("block_malware"), "{labelled}");
        assert_eq!(enricher.asked(), 2);
    }

    /// A labelled host is refused at resolution, before any DNS query, and again at each pinned
    /// address, which reads the answer its host decision read rather than asking again; a clean
    /// host goes ahead; a host the source did not answer about is refused.
    #[test]
    fn the_adapter_decides_each_connect_on_what_the_source_answered() {
        let enricher = labelled_and_clean();
        let (_policy, interceptor, _history) = threat_box(THREAT_POLICY, enricher.clone());

        let labelled = refusal(interceptor.as_ref(), &resolve("evil.example"));
        assert!(labelled.contains("block_malware"), "{labelled}");
        let pinned = refusal(interceptor.as_ref(), &connect("evil.example"));
        assert!(pinned.contains("block_malware"), "{pinned}");
        assert_eq!(
            enricher.asked(),
            1,
            "only the host decision may ask a source"
        );
        interceptor
            .intercept(&resolve("clean.example"))
            .expect("a clean host is admitted");
        let unanswered = refusal(interceptor.as_ref(), &resolve("slow.invalid"));
        assert!(unanswered.contains("require_answer"), "{unanswered}");
    }

    /// A `net:connect` outcome carries the facts its decision read, so a temporal rule on its
    /// `::response` matches, whether the socket opened or not.
    #[test]
    fn a_connect_outcome_carries_the_facts_its_decision_read() {
        let address = "192.0.2.10:443".parse().expect("an address");
        for (kind, outcome) in [
            ("opened", EffectOutcome::Connected(address)),
            (
                "refused",
                EffectOutcome::ConnectFailed(std::io::ErrorKind::ConnectionRefused),
            ),
        ] {
            let text = r#"
@id("allow_connect")
permit (principal, action == Box::Action::"net:connect", resource);
@id("after_an_answered_connect")
forbid (principal, action == Box::Action::"net:connect", resource)
when temporal { formerly within 3600s (Box::Action::"net:connect"::response{ input.enrichment.threat.answered: true }) };
"#;
            let (_policy, interceptor, _history) = threat_box(
                text,
                table([("clean.example", EnrichmentAnswer::answered([]))]),
            );

            interceptor
                .intercept(&resolve("clean.example"))
                .expect("the first answered host is admitted");
            interceptor
                .intercept(&connect("clean.example"))
                .expect("and so is its address")
                .record_outcome(outcome)
                .expect("the outcome records");
            let after = refusal(interceptor.as_ref(), &connect("clean.example"));
            assert!(
                after.contains("after_an_answered_connect"),
                "the recorded {kind} carries the answer: {after}"
            );
        }
    }

    /// A host whose name does not resolve records the answer its host decision read, so a rule on
    /// past answers counts it.
    #[test]
    fn a_host_that_does_not_resolve_records_the_answer_its_decision_read() {
        let text = r#"
@id("allow_connect")
permit (principal, action == Box::Action::"net:connect", resource);
@id("after_an_answered_connect")
forbid (principal, action == Box::Action::"net:connect", resource)
when temporal { formerly within 3600s (Box::Action::"net:connect"::response{ input.enrichment.threat.answered: true }) };
"#;
        let (_policy, interceptor, _history) = threat_box(
            text,
            table([("gone.example", EnrichmentAnswer::answered([]))]),
        );
        interceptor
            .intercept(&resolve("gone.example"))
            .expect("the answered host is admitted")
            .record_outcome(EffectOutcome::ConnectFailed(std::io::ErrorKind::NotFound))
            .expect("the failed lookup records");
        let after = refusal(interceptor.as_ref(), &resolve("gone.example"));
        assert!(
            after.contains("after_an_answered_connect"),
            "the recorded failed lookup carries the answer: {after}"
        );
    }

    /// The body entry `pii`, declaring the labels `secret`, `government_id`, and `financial`.
    fn pii_names() -> policy::EnrichmentNames {
        policy::EnrichmentNames::new([(
            "pii".to_string(),
            policy::EnrichmentSubject::Body,
            vec![
                "secret".to_string(),
                "government_id".to_string(),
                "financial".to_string(),
            ],
        )])
        .expect("the names are valid")
    }

    fn pii(answer: EnrichmentAnswer) -> EnrichmentFacts {
        [("pii".to_string(), answer)].into_iter().collect()
    }

    /// What a body enricher saw of one body.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Seen {
        Held(Vec<u8>),
        Encoded,
        Unread,
    }

    /// A body enricher that labels a body holding a social security number `government_id`, and
    /// counts and keeps each body it is asked about.
    #[derive(Default)]
    struct Bodies {
        seen: std::sync::Mutex<Vec<(String, Seen)>>,
    }

    impl Bodies {
        fn asked(&self) -> usize {
            self.seen.lock().expect("the lock").len()
        }

        fn seen(&self) -> Vec<(String, Seen)> {
            self.seen.lock().expect("the lock").clone()
        }
    }

    impl RequestEnricher for Bodies {
        fn enrich(&self, _host: &str) -> EnrichmentFacts {
            EnrichmentFacts::NONE
        }

        fn enrich_body(&self, request: &policy::BodyRequest<'_>) -> EnrichmentFacts {
            let (seen, answer) = match request.content {
                policy::BodyContent::Held(body) => {
                    let labels = String::from_utf8_lossy(body)
                        .contains("078-05-1120")
                        .then(|| "government_id".to_string());
                    (
                        Seen::Held(body.to_vec()),
                        EnrichmentAnswer::answered(labels),
                    )
                }
                policy::BodyContent::Encoded => (Seen::Encoded, EnrichmentAnswer::unanswered()),
                _ => (Seen::Unread, EnrichmentAnswer::unanswered()),
            };
            self.seen
                .lock()
                .expect("the lock")
                .push((request.host.to_string(), seen));
            pii(answer)
        }
    }

    /// A box whose policy is `text` and whose `pii` body entry `enricher` answers.
    fn pii_box(
        text: &str,
        enricher: Arc<dyn RequestEnricher>,
    ) -> (
        Arc<PolicyEngine>,
        Arc<dyn EffectInterceptor>,
        tempfile::TempDir,
    ) {
        let directory = tempfile::tempdir().expect("a temporary directory");
        let policy =
            Arc::new(open(text, &pii_names(), directory.path()).expect("the policy opens"));
        let interceptor = interceptor(&policy, enricher);
        (policy, interceptor, directory)
    }

    fn post<'a>(host: &'a str, body: egress_gateway::BodyContent<'a>) -> EffectAttempt<'a> {
        post_to(host, "POST", body)
    }

    fn post_to<'a>(
        host: &'a str,
        method: &'a str,
        body: egress_gateway::BodyContent<'a>,
    ) -> EffectAttempt<'a> {
        EffectAttempt::HttpRequest {
            host,
            port: 443,
            method,
            path: "/v1/upload",
            body_bytes: match body {
                egress_gateway::BodyContent::Held(bytes) => bytes.len(),
                _ => 1 << 20,
            },
            body,
            intercepted: true,
            mcp_source: None,
            websocket: false,
            mcp: None,
        }
    }

    const SECRET_BODY: &[u8] = br#"{"note":"my SSN is 078-05-1120"}"#;
    const CLEAN_BODY: &[u8] = br#"{"note":"hello"}"#;

    /// The documented `pii_out` rule, with an exempt model host, and a request permit.
    const PII_OUT: &str = r#"
@id("allow_requests")
permit (principal, action == Box::Action::"http:request", resource);
@id("pii_out")
forbid (principal, action == Box::Action::"http:request", resource)
when { context.input.host != "model.example" && (context.input.enrichment.pii.secret || context.input.enrichment.pii.government_id) };
"#;

    /// A body entry decides its request: a body labelled `government_id` is refused by `pii_out`,
    /// and a clean body is admitted, each after its helper read the bytes the workload sent.
    #[test]
    fn a_body_answer_decides_its_request() {
        let enricher = Arc::new(Bodies::default());
        let (_policy, interceptor, _history) = pii_box(PII_OUT, enricher.clone());

        let refused = refusal(
            interceptor.as_ref(),
            &post(
                "api.example",
                egress_gateway::BodyContent::Held(SECRET_BODY),
            ),
        );
        assert!(refused.contains("pii_out"), "{refused}");
        interceptor
            .intercept(&post(
                "api.example",
                egress_gateway::BodyContent::Held(CLEAN_BODY),
            ))
            .expect("a clean body is admitted");
        assert_eq!(
            enricher.seen(),
            vec![
                ("api.example".to_string(), Seen::Held(SECRET_BODY.to_vec())),
                ("api.example".to_string(), Seen::Held(CLEAN_BODY.to_vec())),
            ]
        );

        // A rule on one label admits a body that carries only another.
        let only_secret = PII_OUT.replace(
            "(context.input.enrichment.pii.secret || context.input.enrichment.pii.government_id)",
            "context.input.enrichment.pii.secret",
        );
        let (_policy, other, _history) = pii_box(&only_secret, Arc::new(Bodies::default()));
        other
            .intercept(&post(
                "api.example",
                egress_gateway::BodyContent::Held(SECRET_BODY),
            ))
            .expect("a rule on another label admits the body");
    }

    /// A body enricher whose `pii` table answers and whose `model` table skips the host, as
    /// `skip-hosts` does, counting each time it is asked.
    #[derive(Default)]
    struct SkipsOneTable(AtomicUsize);

    impl RequestEnricher for SkipsOneTable {
        fn enrich(&self, _host: &str) -> EnrichmentFacts {
            EnrichmentFacts::NONE
        }

        fn enrich_body(&self, _request: &policy::BodyRequest<'_>) -> EnrichmentFacts {
            self.0.fetch_add(1, Ordering::SeqCst);
            [
                ("pii".to_string(), EnrichmentAnswer::answered([])),
                (
                    "model".to_string(),
                    EnrichmentAnswer::unanswered_because(policy::EnrichmentHow::Skipped),
                ),
            ]
            .into_iter()
            .collect()
        }
    }

    /// A body that one table skips by its host and another answers is asked about once, and
    /// decided on those answers.
    #[test]
    fn a_body_a_table_skips_by_host_is_asked_about_once() {
        let directory = tempfile::tempdir().expect("a temporary directory");
        let declared = policy::EnrichmentNames::new(["pii", "model"].map(|name| {
            (
                name.to_string(),
                policy::EnrichmentSubject::Body,
                vec!["secret".to_string()],
            )
        }))
        .expect("the names are valid");
        let policy = Arc::new(
            open(
                r#"
@id("allow_requests")
permit (principal, action == Box::Action::"http:request", resource);
@id("no_secret")
forbid (principal, action == Box::Action::"http:request", resource)
when { context.input.enrichment.pii.secret || context.input.enrichment.model.secret };
"#,
                &declared,
                directory.path(),
            )
            .expect("the policy opens"),
        );
        let enricher = Arc::new(SkipsOneTable::default());
        let interceptor = interceptor(&policy, enricher.clone());
        interceptor
            .intercept(&post(
                "model.example",
                egress_gateway::BodyContent::Held(CLEAN_BODY),
            ))
            .expect("the body is admitted on its answers");
        assert_eq!(enricher.0.load(Ordering::SeqCst), 1);
    }

    /// A body to the exempt host is decided alike whatever the helper says, so no helper reads
    /// it, and it is admitted even when it holds a secret.
    #[test]
    fn a_body_to_the_exempt_host_is_never_read() {
        let enricher = Arc::new(Bodies::default());
        let (_policy, interceptor, _history) = pii_box(PII_OUT, enricher.clone());
        interceptor
            .intercept(&post(
                "model.example",
                egress_gateway::BodyContent::Held(SECRET_BODY),
            ))
            .expect("the exempt host is admitted");
        assert_eq!(enricher.asked(), 0, "no helper read the exempt body");
    }

    /// A message to a remote MCP server is an `http:request` like any other: its body is asked
    /// about, so a labelled `tools/call` is refused at the request gate, and a clean one passes it.
    #[test]
    fn a_remote_mcp_message_body_is_asked_about() {
        let enricher = Arc::new(Bodies::default());
        let (_policy, interceptor, _history) = pii_box(PII_OUT, enricher.clone());
        let call = |arguments: &'static str| {
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"save","arguments":{arguments}}}}}"#
            )
        };
        let attempt = |body: &'static str, arguments: &'static str| EffectAttempt::HttpRequest {
            host: "mcp.example",
            port: 443,
            method: "POST",
            path: "/mcp",
            body_bytes: body.len(),
            body: egress_gateway::BodyContent::Held(body.as_bytes()),
            intercepted: true,
            mcp_source: None,
            websocket: false,
            mcp: Some(egress_gateway::McpFrame::ToolCall {
                server: "notes",
                tool: "save",
                arguments,
            }),
        };
        let secret: &'static str = call(r#"{"note":"my SSN is 078-05-1120"}"#).leak();
        let refused = refusal(
            interceptor.as_ref(),
            &attempt(secret, r#"{"note":"my SSN is 078-05-1120"}"#),
        );
        assert!(
            refused.contains("http:request gate") && refused.contains("pii_out"),
            "{refused}"
        );
        let clean: &'static str = call(r#"{"note":"hello"}"#).leak();
        if let Err(error) = interceptor.intercept(&attempt(clean, r#"{"note":"hello"}"#)) {
            assert!(
                !error.to_string().contains("http:request gate"),
                "a clean message passes the request gate: {error}"
            );
        }
        assert_eq!(enricher.asked(), 2);
    }

    /// The gateway's view of a body reaches the helper as it is: an encoded body and a body over
    /// the gateway's limit carry no bytes, and a fail-closed rule refuses both unanswered.
    #[test]
    fn an_encoded_or_unread_body_reaches_the_helper_without_its_bytes() {
        let text = format!(
            r#"{PII_OUT}
@id("require_answer")
forbid (principal, action == Box::Action::"http:request", resource)
unless {{ context.input.enrichment.pii.answered }};
"#
        );
        let enricher = Arc::new(Bodies::default());
        let (_policy, interceptor, _history) = pii_box(&text, enricher.clone());
        for body in [
            egress_gateway::BodyContent::Encoded,
            egress_gateway::BodyContent::Unread,
        ] {
            let refused = refusal(interceptor.as_ref(), &post("api.example", body));
            assert!(refused.contains("require_answer"), "{refused}");
        }
        assert_eq!(
            enricher.seen(),
            vec![
                ("api.example".to_string(), Seen::Encoded),
                ("api.example".to_string(), Seen::Unread),
            ]
        );
    }

    /// A temporal rule on past body answers needs every request's answer, so even the exempt host
    /// is asked about.
    #[test]
    fn a_history_read_of_a_body_entry_asks_about_every_body() {
        let text = format!(
            r#"{PII_OUT}
@id("after_an_answered_request")
forbid (principal, action == Box::Action::"http:request", resource)
when temporal {{ formerly within 3600s (Box::Action::"http:request"::response{{ input.enrichment.pii.answered: true }}) }};
"#
        );
        let enricher = Arc::new(Bodies::default());
        let (_policy, interceptor, _history) = pii_box(&text, enricher.clone());
        interceptor
            .intercept(&post(
                "model.example",
                egress_gateway::BodyContent::Held(SECRET_BODY),
            ))
            .expect("the exempt host is admitted");
        assert_eq!(enricher.asked(), 1, "the exempt body was read for history");
    }

    /// An `http:request` outcome carries the facts its decision read, so a temporal rule on its
    /// `::response` matches.
    #[test]
    fn a_request_outcome_carries_the_facts_its_decision_read() {
        let text = r#"
@id("allow_requests")
permit (principal, action == Box::Action::"http:request", resource);
@id("after_an_answered_request")
forbid (principal, action == Box::Action::"http:request", resource)
when temporal { formerly within 3600s (Box::Action::"http:request"::response{ input.enrichment.pii.answered: true }) };
"#;
        let (_policy, interceptor, _history) = pii_box(text, Arc::new(Bodies::default()));
        interceptor
            .intercept(&post(
                "api.example",
                egress_gateway::BodyContent::Held(CLEAN_BODY),
            ))
            .expect("the first answered request is admitted")
            .record_outcome(EffectOutcome::Completed(CLEAN_BODY.len()))
            .expect("the outcome records");
        let after = refusal(
            interceptor.as_ref(),
            &post("api.example", egress_gateway::BodyContent::Held(CLEAN_BODY)),
        );
        assert!(
            after.contains("after_an_answered_request"),
            "the recorded request carries the answer: {after}"
        );
    }

    /// Whenever the adapter reads no body, the decision it reaches is the one every possible
    /// answer reaches: for each policy, host, and method, a skipped request is decided alike
    /// whatever the entry says. Some requests are read too, so the screen is not trivially empty.
    #[test]
    fn a_skipped_body_reaches_the_verdict_of_every_answer() {
        let policies = [
            PII_OUT.to_string(),
            format!(
                r#"{PII_OUT}
@id("require_answer")
forbid (principal, action == Box::Action::"http:request", resource)
unless {{ context.input.host == "model.example" || context.input.enrichment.pii.answered }};
"#
            ),
            r#"
@id("allow_clean")
permit (principal, action == Box::Action::"http:request", resource)
when { context.input.method == "GET" || !context.input.enrichment.pii.financial };
@id("no_delete")
forbid (principal, action == Box::Action::"http:request", resource)
when { context.input.method == "DELETE" };
"#
            .to_string(),
            r#"
@id("allow_internal")
permit (principal, action == Box::Action::"http:request", resource)
when { context.input.host like "*.internal.example" };
@id("no_secret")
forbid (principal, action == Box::Action::"http:request", resource)
when { context.input.enrichment.pii.secret && context.input.method != "GET" };
"#
            .to_string(),
        ];
        let hosts = [
            "api.example",
            "model.example",
            "a.internal.example",
            "unlisted.example",
        ];
        let methods = ["GET", "POST", "DELETE"];
        let answers = every_answer(&["secret", "government_id", "financial"]);
        let (mut skipped, mut read) = (0, 0);
        for text in &policies {
            for host in hosts {
                for method in methods {
                    let enricher = Arc::new(Bodies::default());
                    let (policy, interceptor, _history) = pii_box(text, enricher.clone());
                    let admitted = interceptor
                        .intercept(&post_to(
                            host,
                            method,
                            egress_gateway::BodyContent::Held(CLEAN_BODY),
                        ))
                        .is_ok();
                    if enricher.asked() != 0 {
                        read += 1;
                        continue;
                    }
                    skipped += 1;
                    for answer in &answers {
                        let decided = policy.decide(
                            &GovernedBox::assigned("test-box"),
                            &Principal::agent(),
                            &policy::Request::Http {
                                host,
                                port: 443,
                                method,
                                path: "/v1/upload",
                                body_bytes: CLEAN_BODY.len(),
                                intercepted: true,
                                websocket: false,
                                body: policy::BodyContent::Unread,
                                enrichment: &pii(answer.clone()),
                            },
                        );
                        assert_eq!(
                            decided.0.is_allow(),
                            admitted,
                            "{host} {method}: a skip decided {admitted}, and {answer:?} decides \
                             {}",
                            decided.0
                        );
                    }
                }
            }
        }
        assert!(skipped > 0, "some body is not read");
        assert!(read > 0, "some body is read");
    }

    /// The screen counts an entry that does not answer among the answers it can give: a rule that
    /// refuses an unanswered body leaves each body to be read, so an answered body is admitted.
    #[test]
    fn a_rule_on_the_answer_alone_reads_each_body() {
        let enricher = Arc::new(Bodies::default());
        let (_policy, interceptor, _history) = pii_box(
            r#"
@id("allow_requests")
permit (principal, action == Box::Action::"http:request", resource);
@id("pii_unanswered")
forbid (principal, action == Box::Action::"http:request", resource)
unless { context.input.enrichment.pii.answered };
"#,
            enricher.clone(),
        );
        interceptor
            .intercept(&post(
                "api.example",
                egress_gateway::BodyContent::Held(CLEAN_BODY),
            ))
            .expect("an answered body is admitted");
        assert_eq!(enricher.asked(), 1);
    }

    /// A rule with a temporal clause that reads an entry in its condition keeps the screen from
    /// skipping on the stateless rules alone: once its clause holds, the answer refuses the body.
    #[test]
    fn a_temporal_rule_reading_a_label_reads_each_body() {
        let enricher = Arc::new(Bodies::default());
        let (_policy, interceptor, _history) = pii_box(
            r#"
@id("allow_requests")
permit (principal, action == Box::Action::"http:request", resource);
@id("pii_after_a_get")
forbid (principal, action == Box::Action::"http:request", resource)
when { context.input.enrichment.pii.government_id }
when temporal { formerly within 3600s (Box::Action::"http:request"::request{ input.method: "GET" }) };
"#,
            enricher.clone(),
        );
        interceptor
            .intercept(&post_to(
                "api.example",
                "GET",
                egress_gateway::BodyContent::Held(CLEAN_BODY),
            ))
            .expect("a clean GET is admitted");
        let refused = refusal(
            interceptor.as_ref(),
            &post(
                "api.example",
                egress_gateway::BodyContent::Held(SECRET_BODY),
            ),
        );
        assert!(refused.contains("pii_after_a_get"), "{refused}");
        assert_eq!(enricher.asked(), 2);
    }

    /// A rule that faults for some answers keeps the screen from skipping: the fault refuses the
    /// labelled body, which no unanswered decision would.
    #[test]
    fn a_rule_that_faults_on_an_answer_reads_each_body() {
        let enricher = Arc::new(Bodies::default());
        let (_policy, interceptor, _history) = pii_box(
            r#"
@id("allow_requests")
permit (principal, action == Box::Action::"http:request", resource);
@id("pii_overflow")
forbid (principal, action == Box::Action::"http:request", resource)
when { context.input.enrichment.pii.government_id && context.input.body_bytes * 4611686018427387904 > 0 };
"#,
            enricher.clone(),
        );
        refusal(
            interceptor.as_ref(),
            &post(
                "api.example",
                egress_gateway::BodyContent::Held(SECRET_BODY),
            ),
        );
        assert_eq!(enricher.asked(), 1);
    }

    /// A box with a host entry and a body entry: a permit that only the host screen cannot sort
    /// leaves a body request that no fixed rule permits refused unread, and a body refused unread
    /// is decided on its own entries.
    #[test]
    fn a_permit_on_one_subject_leaves_the_other_screened() {
        let enricher = Arc::new(Bodies::default());
        let directory = tempfile::tempdir().expect("a temporary directory");
        let entries = policy::EnrichmentNames::new([
            super::host_entry("threat"),
            (
                "pii".to_string(),
                policy::EnrichmentSubject::Body,
                vec!["government_id".to_string()],
            ),
        ])
        .expect("the names are valid");
        let policy = Arc::new(
            open(
                r#"
@id("allow_api")
permit (principal, action == Box::Action::"http:request", resource)
when { context.input.host == "api.example" };
@id("no_delete")
forbid (principal, action == Box::Action::"http:request", resource)
when { context.input.method == "DELETE" };
@id("pii_out")
forbid (principal, action == Box::Action::"http:request", resource)
when { context.input.enrichment.pii.government_id };
@id("connect_once_answered")
permit (principal, action == Box::Action::"net:connect", resource)
when { context.input.enrichment.threat.answered }
when temporal { formerly within 3600s (Box::Action::"net:connect"::request{ input.host: _ }) };
"#,
                &entries,
                directory.path(),
            )
            .expect("the policy opens"),
        );
        let interceptor = interceptor(&policy, enricher.clone());
        refusal(
            interceptor.as_ref(),
            &post(
                "unlisted.example",
                egress_gateway::BodyContent::Held(SECRET_BODY),
            ),
        );
        let deleted = refusal(
            interceptor.as_ref(),
            &post_to(
                "api.example",
                "DELETE",
                egress_gateway::BodyContent::Held(SECRET_BODY),
            ),
        );
        assert!(deleted.contains("no_delete"), "{deleted}");
        assert_eq!(enricher.asked(), 0, "{:?}", enricher.seen());
    }

    /// A WebSocket handshake is a `websocket:connect`, which carries no body entry, so its helper
    /// is never asked about it.
    #[test]
    fn a_websocket_handshake_is_never_sent_to_the_body_helper() {
        let enricher = Arc::new(Bodies::default());
        let (_policy, interceptor, _history) = pii_box(
            &format!(
                r#"{PII_OUT}
@id("allow_websockets")
permit (principal, action == Box::Action::"websocket:connect", resource);
"#
            ),
            enricher.clone(),
        );
        interceptor
            .intercept(&EffectAttempt::HttpRequest {
                host: "api.example",
                port: 443,
                method: "GET",
                path: "/v1/stream",
                body_bytes: SECRET_BODY.len(),
                body: egress_gateway::BodyContent::Held(SECRET_BODY),
                intercepted: true,
                mcp_source: None,
                websocket: true,
                mcp: None,
            })
            .expect("the handshake is admitted");
        assert_eq!(enricher.asked(), 0);
    }

    /// A reload that lands between the screen's skip of a body and the decision does not lend the
    /// old rules' skip to the new ones: the body is read, and its label refuses the request.
    #[test]
    fn a_reload_after_a_body_skip_reads_the_body() {
        let text = r#"
@id("allow_api")
permit (principal, action == Box::Action::"http:request", resource)
when { context.input.host == "api.example" };
@id("pii_out")
forbid (principal, action == Box::Action::"http:request", resource)
when { context.input.enrichment.pii.government_id };
"#;
        let bodies = Arc::new(Bodies::default());
        let enricher = Arc::new(ReloadOnSkip {
            answers: bodies.clone() as Arc<dyn RequestEnricher>,
            policy: std::sync::OnceLock::new(),
            text: format!(
                r#"{text}
@id("allow_upload")
permit (principal, action == Box::Action::"http:request", resource)
when {{ context.input.host == "upload.example" }};
"#
            ),
        });
        let (policy, interceptor, _history) = pii_box(text, enricher.clone());
        let _ = enricher.policy.set(Arc::clone(&policy));
        let refused = refusal(
            interceptor.as_ref(),
            &post(
                "upload.example",
                egress_gateway::BodyContent::Held(SECRET_BODY),
            ),
        );
        assert!(refused.contains("pii_out"), "{refused}");
        assert_eq!(bodies.asked(), 1, "the body is read under the new rules");
    }

    /// One `pii` entry asked about request and response bodies alike.
    fn pii_both_names() -> policy::EnrichmentNames {
        let labels = vec!["secret".to_string(), "government_id".to_string()];
        policy::EnrichmentNames::new([
            (
                "pii".to_string(),
                policy::EnrichmentSubject::Body,
                labels.clone(),
            ),
            (
                "pii".to_string(),
                policy::EnrichmentSubject::Response,
                labels,
            ),
        ])
        .expect("the names are valid")
    }

    /// A response enricher that labels a response holding a social security number
    /// `government_id`, and counts the responses it is asked about.
    #[derive(Default)]
    struct Responses {
        asked: AtomicUsize,
        seen: Mutex<Vec<&'static str>>,
    }

    impl RequestEnricher for Responses {
        fn enrich(&self, _host: &str) -> EnrichmentFacts {
            EnrichmentFacts::NONE
        }

        fn enrich_body(&self, _request: &policy::BodyRequest<'_>) -> EnrichmentFacts {
            pii(EnrichmentAnswer::answered([]))
        }

        fn enrich_response(
            &self,
            _host: &str,
            content: policy::BodyContent<'_>,
        ) -> EnrichmentFacts {
            self.asked.fetch_add(1, Ordering::SeqCst);
            self.seen
                .lock()
                .expect("the list is not poisoned")
                .push(match content {
                    policy::BodyContent::Held(_) => "held",
                    policy::BodyContent::Partial => "partial",
                    policy::BodyContent::Encoded => "encoded",
                    policy::BodyContent::Streamed => "streamed",
                    _ => "unread",
                });
            pii(match content {
                policy::BodyContent::Held(body) => {
                    let body = String::from_utf8_lossy(body);
                    EnrichmentAnswer::answered(
                        [("078-05-1120", "government_id"), ("sk_live_", "secret")]
                            .into_iter()
                            .filter(|(seen, _)| body.contains(seen))
                            .map(|(_, label)| label.to_string()),
                    )
                }
                _ => EnrichmentAnswer::unanswered(),
            })
        }

        fn response_limit(&self, host: &str) -> Option<usize> {
            (host != "model.example").then_some(1024)
        }
    }

    /// Read-side data flow: once a response the workload received was labelled, a later
    /// connection to any host but the allowed one is refused.
    const PII_READ: &str = r#"
@id("allow_requests")
permit (principal, action == Box::Action::"http:request", resource);
@id("allow_connect")
permit (principal, action == Box::Action::"net:connect", resource);
@id("pii_read_ends_egress")
forbid (principal, action == Box::Action::"net:connect", resource)
when { context.input.host != "allowed.example" }
when temporal { formerly within 3600s (Box::Action::"http:request"::response{ output.enrichment.pii.government_id: true }) };
"#;

    /// A response is labelled before its outcome records, so a temporal rule on its label refuses
    /// later egress; a response with no label, only another label, or no answer leaves egress
    /// alone, and a box whose rules read no response entry asks about no response.
    #[test]
    fn a_labelled_response_ends_later_egress_to_other_hosts() {
        for (row, (response, refused)) in [
            (
                egress_gateway::BodyContent::Held(br#"{"ssn":"078-05-1120"}"#),
                true,
            ),
            (
                egress_gateway::BodyContent::Held(br#"{"note":"hello"}"#),
                false,
            ),
            (
                egress_gateway::BodyContent::Held(br#"{"key":"sk_live_1"}"#),
                false,
            ),
            (egress_gateway::BodyContent::Partial, false),
        ]
        .into_iter()
        .enumerate()
        {
            let responses = Arc::new(Responses::default());
            let directory = tempfile::tempdir().expect("a temporary directory");
            let policy = Arc::new(
                open(PII_READ, &pii_both_names(), directory.path()).expect("the policy opens"),
            );
            let interceptor = interceptor(&policy, Arc::clone(&responses) as _);
            let mut permit = interceptor
                .intercept(&post(
                    "api.example",
                    egress_gateway::BodyContent::Held(CLEAN_BODY),
                ))
                .expect("the request is admitted");
            assert_eq!(permit.response_limit(), Some(1024));
            permit.label_response(response);
            permit
                .record_outcome(EffectOutcome::Replied {
                    accepted_bytes: CLEAN_BODY.len(),
                    status: 200,
                })
                .expect("the outcome records");
            assert_eq!(responses.asked.load(Ordering::SeqCst), 1);
            let other = interceptor.intercept(&resolve("other.example"));
            assert_eq!(other.is_err(), refused, "row {row}");
            if let Err(error) = other {
                assert!(
                    error.to_string().contains("pii_read_ends_egress"),
                    "{error}"
                );
            }
            interceptor
                .intercept(&resolve("allowed.example"))
                .expect("the allowed host stays reachable");
        }

        let responses = Arc::new(Responses::default());
        let directory = tempfile::tempdir().expect("a temporary directory");
        let unread = PII_READ.replace(
            "output.enrichment.pii.government_id: true",
            "output.status: 200",
        );
        let policy =
            Arc::new(open(&unread, &pii_both_names(), directory.path()).expect("the policy opens"));
        let permit = interceptor(&policy, responses as _)
            .intercept(&post(
                "api.example",
                egress_gateway::BodyContent::Held(CLEAN_BODY),
            ))
            .expect("the request is admitted");
        assert_eq!(
            permit.response_limit(),
            None,
            "no rule reads a response entry"
        );
    }

    /// The documented fail-closed rule: a response no helper could judge, such as a fragment or a
    /// compressed body, reads `answered: false` in history and ends later egress, while a response
    /// the helper judged clean leaves egress alone.
    #[test]
    fn an_unanswered_response_ends_later_egress_under_a_fail_closed_rule() {
        let fail_closed = PII_READ.replace(
            "output.enrichment.pii.government_id: true",
            "output.enrichment.pii.answered: false",
        );
        for (content, lent, refused) in [
            (
                egress_gateway::BodyContent::Held(br#"{"note":"hello"}"#),
                "held",
                false,
            ),
            (egress_gateway::BodyContent::Partial, "partial", true),
            (egress_gateway::BodyContent::Encoded, "encoded", true),
            (egress_gateway::BodyContent::Streamed, "streamed", true),
            (egress_gateway::BodyContent::Unread, "unread", true),
        ] {
            let responses = Arc::new(Responses::default());
            let directory = tempfile::tempdir().expect("a temporary directory");
            let policy = Arc::new(
                open(&fail_closed, &pii_both_names(), directory.path()).expect("the policy opens"),
            );
            let interceptor = interceptor(&policy, Arc::clone(&responses) as _);
            let mut permit = interceptor
                .intercept(&post(
                    "api.example",
                    egress_gateway::BodyContent::Held(CLEAN_BODY),
                ))
                .expect("the request is admitted");
            permit.label_response(content);
            assert_eq!(
                *responses.seen.lock().expect("the list is not poisoned"),
                [lent],
                "the enricher is told how the gateway holds the response: {content:?}"
            );
            permit
                .record_outcome(EffectOutcome::Replied {
                    accepted_bytes: CLEAN_BODY.len(),
                    status: 200,
                })
                .expect("the outcome records");
            let other = interceptor.intercept(&resolve("other.example"));
            assert_eq!(other.is_err(), refused, "{content:?}");
            if let Err(error) = other {
                assert!(
                    error.to_string().contains("pii_read_ends_egress"),
                    "{error}"
                );
            }
        }
    }

    /// A host whose responses the enricher asks about none, such as the model's, is never held
    /// and never asked for an uncompressed reply.
    #[test]
    fn a_host_the_enricher_skips_has_no_response_held() {
        let responses = Arc::new(Responses::default());
        let directory = tempfile::tempdir().expect("a temporary directory");
        let policy = Arc::new(
            open(PII_READ, &pii_both_names(), directory.path()).expect("the policy opens"),
        );
        let interceptor = interceptor(&policy, Arc::clone(&responses) as _);
        assert!(interceptor.labels_responses("api.example"));
        assert!(!interceptor.labels_responses("model.example"));
        let permit = interceptor
            .intercept(&post(
                "model.example",
                egress_gateway::BodyContent::Held(CLEAN_BODY),
            ))
            .expect("the request is admitted");
        assert_eq!(permit.response_limit(), None);
    }
}
