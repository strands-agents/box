//! `run`: one locked configuration snapshot and one contained agent.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use policy::{Policy, PolicyEngine, ToolGrammars};

use crate::error::{BoxError, ConfigError, DaemonError};
use crate::record::config::enrichment::Subject;
use crate::record::config::process::ProcessSpec;
use crate::record::config::telemetry::TelemetryKind;
use crate::record::config::{
    AuthoritySource, ConfigureRequest, Record, RunContract, trailing_arguments,
};
use crate::record::layout::BoxRoot;
use crate::run::aws_helpers::AwsHelpers;
use crate::run::commands::ConfiguredCommands;
use crate::run::contain::boundary::{
    Boundary, EgressMode, Launch, RuntimeReach, ShebangInterpreters, Site,
    file_watching_disclosure, incoming_mounts_disclosure, mach_disclosure,
};
use crate::run::contain::supervise::Contained;
use crate::run::hosted::HostedBox;
use crate::run::lock::Lock;
use crate::run::secret_sources::{SecretSources, TelemetrySecrets};
use crate::run::telemetry;

/// What one run opens its policy engine from.
struct PolicyInputs {
    /// Who the policy engine opens the history as.
    operator: policy::Operator,
    sources: Vec<Policy>,
    grammars: ToolGrammars,
    /// The enrichment entries the record declares.
    enrichment: policy::EnrichmentNames,
    enforcement: crate::record::config::Enforcement,
}

impl PolicyInputs {
    /// Open the one policy engine of the run over the history of `root`.
    fn open(self, root: &BoxRoot) -> Result<PolicyEngine, BoxError> {
        HostedBox::prepare_policy(
            root,
            &self.operator,
            self.sources,
            self.grammars,
            &self.enrichment,
            self.enforcement,
        )
    }
}

/// When one run opens its policy engine.
enum PolicyOpening {
    /// The first run of a box directory opened the history in the step that stored the record,
    /// and this is the engine or the refusal of that opening.
    Opened(Box<Result<PolicyEngine, BoxError>>),
    /// A box that has a history opens it in `hosted`, after the collector.
    AfterCollector(PolicyInputs),
}

/// Store the record of a new box directory or prepare one that has a record, take the run lock,
/// judge the directory, and on a first run open the policy history, with no other step between.
fn commit_record_and_open_history(
    root: &mut BoxRoot,
    written: &Record,
    existed: bool,
    inputs: PolicyInputs,
) -> Result<(Lock, PolicyOpening), BoxError> {
    if existed {
        root.initialize()?;
    } else {
        root.initialize_first_use(written)?;
    }
    let owned = acquire_run_lock(root)?;
    // The guard judges the directory before this run makes a history.
    root.verify_history_matches_record()?;
    // A first run opens the history here. So no later refusal leaves a record with no history,
    // which no later run accepts. A box that has a history opens it after the collector, so a
    // run that stops before then writes no policy into it.
    let opening = if existed {
        PolicyOpening::AfterCollector(inputs)
    } else {
        PolicyOpening::Opened(Box::new(inputs.open(root)))
    };
    Ok((owned, opening))
}

/// One locked box, before `HostedBox::open`.
struct LockedRun {
    root: BoxRoot,
    record: Record,
    /// The agent's effective working directory, canonical.
    workspace: PathBuf,
    /// The arguments `run` appends to `[agent] command`.
    trailing: Vec<String>,
    /// This box's one policy engine, or what `hosted` opens it from.
    policy: PolicyOpening,
    /// What the control-plane records of `policy` name.
    policy_identity: telemetry::PolicyIdentity,
    /// The program each tool grammar of the record decides, including a left-out tool's.
    grammar_programs: std::collections::BTreeSet<String>,
    sources: Vec<AuthoritySource>,
    aws_helpers: AwsHelpers,
    owned: Lock,
    /// The cgroup `[limits]` caps the workload in, created before any secret-source program runs.
    #[cfg(target_os = "linux")]
    workload_cgroup: Option<crate::run::resource_limits::WorkloadCgroup>,
}

impl LockedRun {
    fn announce_credential_stores(&self) -> Result<(), BoxError> {
        let operator_home = crate::record::layout::operator_home_directory()?;
        let mut stderr = ::diagnostics::stderr().lock();
        write_credential_stores(&self.record, &operator_home, &mut stderr)
            .map_err(|source| ConfigError::Disclosure { source })?;
        Ok(())
    }
}

/// Every credential store a process names exactly, announced before anything runs.
fn write_credential_stores(
    record: &Record,
    operator_home: &Path,
    mut output: impl std::io::Write,
) -> std::io::Result<()> {
    let tables = record
        .agent
        .iter()
        .map(|spec| ("[agent]".to_string(), spec))
        .chain(
            record
                .tool
                .iter()
                .map(|(label, spec)| (format!("[tool.{label}]"), spec)),
        );
    for (table, spec) in tables {
        for (kind, spelling) in spec.credential_store_entries(operator_home) {
            let spelling: String = spelling.chars().flat_map(char::escape_default).collect();
            ::diagnostics::diag!(
                into output,
                B0202,
                "{table}: exposes {spelling} ({})",
                kind.key()
            )?;
        }
    }
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "native-filesystem-policy"))]
pub(crate) struct NativeSetup {
    contract: Option<RunContract>,
    prepared_native: bool,
    guard: std::io::Result<Option<Arc<crate::run::native_enforcement::EntryGuard>>>,
}

#[cfg(all(target_os = "linux", feature = "native-filesystem-policy"))]
impl NativeSetup {
    fn guard_for(
        self,
        selected: bool,
    ) -> Result<Option<Arc<crate::run::native_enforcement::EntryGuard>>, BoxError> {
        if !selected {
            return Ok(None);
        }
        if !self.prepared_native {
            return Err(crate::error::SuperviseError::NativeSelectionChanged.into());
        }
        Ok(Some(
            self.guard
                .map_err(|source| crate::error::SuperviseError::Native {
                    reason: format!("native filesystem setup failed: {source}"),
                })?
                .ok_or_else(|| crate::error::SuperviseError::Native {
                    reason: "native filesystem interception requires CAP_BPF and CAP_PERFMON"
                        .to_string(),
                })?,
        ))
    }
}

#[cfg(all(target_os = "linux", feature = "native-filesystem-policy"))]
pub(super) fn prepare_native(config: &Path, has_callback: bool) -> Result<NativeSetup, BoxError> {
    let contract = if has_callback {
        None
    } else {
        Some(read_contract(config)?)
    };
    // A callback may create or repair the configuration. Keep errors deferred until it runs,
    // and read the authoritative contract afterward. A known opt-out needs no BPF programs.
    let enabled = match &contract {
        Some(contract) => contract.uses_native_filesystem(),
        None => RunContract::native_selection(config).unwrap_or(true),
    };
    let guard = crate::run::native_enforcement::EntryGuard::prepare(enabled);
    if guard.is_err() {
        crate::run::native_enforcement::EntryGuard::prepare(false).map_err(|source| {
            crate::error::SuperviseError::Native {
                reason: format!("native filesystem capability removal failed: {source}"),
            }
        })?;
    }
    Ok(NativeSetup {
        contract,
        prepared_native: enabled,
        guard,
    })
}

/// The program that each `[tool]` grammar in `record` decides.
fn grammar_programs(record: &Record) -> std::collections::BTreeSet<String> {
    record
        .tool
        .values()
        .filter(|spec| spec.grammar.is_some())
        .filter_map(crate::record::config::grammar::bound_name)
        .map(str::to_string)
        .collect()
}

/// One line for each `[tool]` and stdio `[mcp]` whose program a tool grammar of `programs` decides
/// in place of `shell:spawn`.
fn write_grammar_disclosures(
    record: &Record,
    programs: &std::collections::BTreeSet<String>,
    mut output: impl std::io::Write,
) -> std::io::Result<()> {
    use crate::record::config::grammar::{bound_name, called_name};
    let tables =
        record
            .tool
            .iter()
            .filter_map(|(label, spec)| Some((format!("[tool.{label}]"), bound_name(spec)?)))
            .chain(record.contained_mcp.iter().map(|(label, contained)| {
                (format!("[mcp.{label}]"), called_name(&contained.spec))
            }));
    for (table, program) in tables {
        if programs.contains(program) {
            ::diagnostics::diag!(
                into output,
                B0208,
                "{table}: a spawn of `{program}` is decided by its tool grammar, and \
                 no `shell:spawn` rule applies to it"
            )?;
        }
    }
    Ok(())
}

/// What a bare `python3` or `python` runs when the bare-name lines don't already say it: with
/// `monty = false`, each name no tool answers, which the host's `PATH` resolves; with Monty on,
/// each tool declared under either name, which Monty leaves unused.
fn write_monty_disclosures(
    record: &Record,
    names: &crate::run::commands::BareNames,
    search_path: &std::ffi::OsStr,
    mut output: impl std::io::Write,
) -> std::io::Result<()> {
    use crate::record::config::grammar::bound_name;
    let escaped = |text: &str| -> String { text.chars().flat_map(char::escape_default).collect() };
    for name in ["python3", "python"] {
        if !record.monty && !names.declared.contains_key(name) {
            match crate::run::contain::executable::find_on(name, search_path) {
                Some(path) => ::diagnostics::diag!(
                    into output,
                    B0208,
                    "monty = false and no [tool] answers `{name}`, so a bare \
                     `{name}` in the Shell runs {}, the file `PATH` finds",
                    escaped(&path.to_string_lossy())
                )?,
                None => ::diagnostics::diag!(
                    into output,
                    B0208,
                    "monty = false and neither a [tool] nor `PATH` has `{name}`, so \
                     a bare `{name}` in the Shell is not found"
                )?,
            }
        }
        if record.monty {
            for (label, spec) in &record.tool {
                if bound_name(spec) == Some(name) {
                    ::diagnostics::diag!(
                        into output,
                        B0208,
                        "[tool.{label}]: not used for a bare `{name}`, because Monty \
                         answers it; set monty = false at the top of box.toml to use the tool"
                    )?;
                }
            }
        }
    }
    Ok(())
}

/// One line for each `[tool]` whose bare name the Shell implements, which the tool then never answers.
fn write_shell_command_disclosures(
    record: &Record,
    mut output: impl std::io::Write,
) -> std::io::Result<()> {
    use crate::record::config::grammar::bound_name;
    let escaped = |text: &str| -> String { text.chars().flat_map(char::escape_default).collect() };
    for (label, spec) in &record.tool {
        // Monty's own lines cover `python3` and `python`, which `monty = false` gives back to tools.
        let Some(name) = bound_name(spec).filter(|name| !matches!(*name, "python" | "python3"))
        else {
            continue;
        };
        if box_shell::implements_program(name) {
            ::diagnostics::diag!(
                into output,
                B0208,
                "[tool.{label}]: not used for a bare `{}`, because the Shell implements it; name \
                 the program by its path to run the tool",
                escaped(name)
            )?;
        }
    }
    Ok(())
}

/// One line for each `[tool]` this run leaves out because its program is not installed.
fn write_left_out_tools(
    left_out: &[crate::run::commands::LeftOut],
    mut output: impl std::io::Write,
) -> std::io::Result<()> {
    for tool in left_out {
        let program: String = tool
            .program
            .chars()
            .flat_map(char::escape_default)
            .collect();
        ::diagnostics::diag!(
            into output,
            B0207,
            "{} left out: {program} not found",
            tool.table
        )?;
    }
    Ok(())
}

/// Disclose that a log-only box lets its policy's denials through, and what that exposes.
fn write_log_only_disclosure(
    enforcement: crate::record::config::Enforcement,
    mut output: impl std::io::Write,
) -> std::io::Result<()> {
    if enforcement.is_log_only() {
        ::diagnostics::diag!(
            into output,
            B0213,
            "the policy runs in log-only mode: each denial is recorded with \
             enforced = false and the action goes ahead. The policy protects nothing in this run: \
             the Shell and Monty can read the operator's home, credential files, and cloud \
             metadata, and the gateway attaches each bound credential to a request the policy \
             would deny. The sandbox, the reachable-paths floor, and credential isolation still \
             apply. Trial a policy only where that is acceptable."
        )?;
    }
    Ok(())
}

/// Disclose each declared enrichment entry: which helper Box sends the DNS name of each host or
/// the body of each request to, or that it sends none because no rule reads the entry.
fn write_enrichment_disclosures(
    record: &Record,
    read: &std::collections::BTreeSet<String>,
    responses: &std::collections::BTreeSet<String>,
    mut output: impl std::io::Write,
) -> std::io::Result<()> {
    for (name, entry) in record.enrichment.iter() {
        if read.contains(name) {
            let program = entry.command.first().map_or("", String::as_str);
            if entry.asks(Subject::Host) {
                ::diagnostics::diag!(
                    into output,
                    B0217,
                    "[enrichment.{name}] sends {} the DNS name of each host the workload \
                     connects to, before policy decides the connection; the helper runs outside \
                     every sandbox.",
                    program.escape_debug()
                )?;
            }
            let skipped = |direction: &str| match entry.skip_hosts.as_slice() {
                [] => String::new(),
                hosts => format!(" {direction} {}", hosts.join(", ").escape_debug()),
            };
            if entry.asks(Subject::Body) {
                ::diagnostics::diag!(
                    into output,
                    B0217,
                    "[enrichment.{name}] sends {} the body of each HTTP request the workload \
                     sends{}, of at most {} bytes, before policy decides the request; the helper \
                     runs outside every sandbox.",
                    program.escape_debug(),
                    skipped("except to"),
                    entry.body_limit()
                )?;
            }
            if entry.asks(Subject::Response) && !responses.contains(name) {
                ::diagnostics::diag!(
                    into output,
                    B0217,
                    "[enrichment.{name}] reads no response: no `when temporal` rule reads it from \
                     a response, so Box holds no response for it and sends it none."
                )?;
            } else if entry.asks(Subject::Response) {
                ::diagnostics::diag!(
                    into output,
                    B0217,
                    "[enrichment.{name}] sends {} the body of each HTTP response of at most {} \
                     bytes{}, before the workload receives it, holding the response until the \
                     helper answers; the helper runs outside every sandbox.",
                    program.escape_debug(),
                    entry.body_limit(),
                    skipped("except from")
                )?;
            }
        } else {
            ::diagnostics::diag!(
                into output,
                B0217,
                "[enrichment.{name}] is unused: no rule reads it, so Box starts no helper for it \
                 and sends it nothing."
            )?;
        }
    }
    Ok(())
}

/// Disclose each telemetry target that receives MCP tool-call values in clear text.
fn write_tool_call_disclosures(
    record: &Record,
    mut output: impl std::io::Write,
) -> std::io::Result<()> {
    for (label, entry) in &record.telemetry {
        if entry.takes_tool_calls() {
            ::diagnostics::diag!(
                into output,
                B0209,
                "[telemetry.{label}] names mcp_tool_calls, so {} receives each MCP tool \
                 call's arguments and output in clear text, including any secret a tool takes or \
                 returns",
                entry.shown_destination()
            )?;
        }
    }
    Ok(())
}

/// Disclose each telemetry endpoint that receives the workload's own spans, log records, or metrics.
fn write_workload_record_disclosures(
    record: &Record,
    mut output: impl std::io::Write,
) -> std::io::Result<()> {
    for (label, entry) in &record.telemetry {
        if entry.kind == TelemetryKind::File {
            continue;
        }
        let records = match entry.workload_records().as_slice() {
            [] => continue,
            [one] => (*one).to_string(),
            [first, second] => format!("{first} and {second}"),
            [first @ .., last] => format!("{}, and {last}", first.join(", ")),
        };
        ::diagnostics::diag!(
            into output,
            B0218,
            "[telemetry.{label}]: {} receives the workload's own {records}, as the workload \
             exports them; they can hold prompts and tool input and output",
            entry.shown_destination()
        )?;
    }
    Ok(())
}

/// One line for each bare name a `[tool]` answers to in the hosted Shell, and the file it runs.
fn write_bare_name_disclosures(
    names: &crate::run::commands::BareNames,
    mut output: impl std::io::Write,
) -> std::io::Result<()> {
    let escaped = |text: &str| -> String { text.chars().flat_map(char::escape_default).collect() };
    for (name, (path, tables)) in &names.declared {
        ::diagnostics::diag!(
            into output,
            B0208,
            "{}: a bare `{}` in the Shell runs {}",
            tables.join(", "),
            escaped(name),
            escaped(&path.to_string_lossy())
        )?;
    }
    for (name, tables) in &names.passed_over {
        ::diagnostics::diag!(
            into output,
            B0208,
            "{}: runs another program path, so a bare `{}` in the Shell runs \
             the file of `[tool.{}]`, whose label is that name",
            tables.join(", "),
            escaped(name),
            escaped(name)
        )?;
    }
    for (name, tables) in &names.shared {
        ::diagnostics::diag!(
            into output,
            B0208,
            "{}: these tables run different program paths, so a bare `{}` \
             in the Shell runs the file that `PATH` finds",
            tables.join(", "),
            escaped(name)
        )?;
    }
    Ok(())
}

/// Run one contained agent from one locked configuration snapshot.
pub(crate) async fn execute(
    config: &Path,
    argv: &[OsString],
    terminal: Option<std::fs::File>,
    signals: Option<crate::run::contain::supervise::Signals>,
    box_id: Option<&str>,
    policy_decisions: Option<crate::PolicyDecisionSender>,
    #[cfg(all(target_os = "linux", feature = "native-filesystem-policy"))]
    native_setup: NativeSetup,
) -> Result<ExitCode, BoxError> {
    #[cfg(all(target_os = "linux", feature = "native-filesystem-policy"))]
    let ((locked, secrets), entry_guard) = {
        let mut native_setup = native_setup;
        let contract = match native_setup.contract.take() {
            Some(contract) => contract,
            None => read_contract(config)?,
        };
        let guard = native_setup.guard_for(contract.uses_native_filesystem())?;
        (prepare_contract(contract, config, argv, box_id)?, guard)
    };
    #[cfg(not(all(target_os = "linux", feature = "native-filesystem-policy")))]
    let (locked, secrets) = prepare(config, argv, box_id)?;
    locked.announce_credential_stores()?;
    // Created before anything contained starts, so the agent, each tool, and each MCP server join
    // it, and before any secret-source program runs, since it needs no secret: no vault program
    // runs for a box whose cap the host cannot enforce. Secret-source programs do not join it;
    // only contained launches do.
    #[cfg(target_os = "linux")]
    let mut locked = locked;
    #[cfg(target_os = "linux")]
    if let Some(limits) = locked.record.limits.resources() {
        use crate::run::resource_limits::{Unenforceable, WorkloadCgroup, place};
        let refusal = |reason| {
            let keys = limits.keys();
            match reason {
                Unenforceable::LauncherLimit { .. } => {
                    crate::error::Internal::LauncherLimit { keys, reason }
                }
                reason => crate::error::Internal::ResourceLimits { keys, reason },
            }
        };
        // A login session outside the user's delegated subtree, as over SSH, can't move the
        // workload into a cgroup below it, so the trusted process asks the user's systemd to move
        // it first; any other launcher outside that subtree, such as a service, is refused. The
        // workload never reaches that bus. Only a move read back from `/proc/self/cgroup` counts,
        // and no cap is written before it is.
        let placement = place().await.map_err(refusal)?;
        let cgroup = WorkloadCgroup::create(limits, &placement).map_err(refusal)?;
        ::diagnostics::diag!(B0216, "{}", cgroup.disclosure());
        locked.workload_cgroup = Some(cgroup);
    }
    // No collector exists yet, so a read that fails here is stated on stderr alone.
    let (fetched, secrets) =
        off_the_worker(move || secrets.fetch_telemetry(::diagnostics::stderr())).await;
    let secrets = secrets?;
    let collector = telemetry::open(&locked.root, &locked.record, &secrets)?;
    let name = locked.root.name().to_string();
    collector.control(telemetry::ControlRecord::completed(
        telemetry::ControlOperation::BoxStarted,
        &name,
    ));
    for read in &fetched {
        collector.control(read.record());
    }

    let outcome = hosted(
        locked,
        secrets,
        Arc::clone(&collector),
        policy_decisions,
        terminal,
        signals,
        #[cfg(all(target_os = "linux", feature = "native-filesystem-policy"))]
        entry_guard,
    )
    .await;

    // The one teardown point, so every exit above records the stop and every queued record
    // reaches its target. `drained` is the only route out of the collector's queue, and the
    // `?`-returns above reach no `HostedBox` to drain from. A workload that exits non-zero is
    // still `Ok`, because the box did its work; only a `BoxError` is the box's own failure.
    collector.control(match &outcome {
        Ok(_) => {
            telemetry::ControlRecord::completed(telemetry::ControlOperation::BoxStopped, &name)
        }
        Err(refusal) => telemetry::ControlRecord::refused(
            telemetry::ControlOperation::BoxStopped,
            &name,
            &refusal.to_string(),
        ),
    });
    collector.drained().await;
    outcome
}

/// Run one read of the declared secrets off the async worker, because a program can take its
/// whole timeout.
async fn off_the_worker<Read: Send + 'static>(
    read: impl FnOnce() -> Read + Send + 'static,
) -> Read {
    tokio::task::spawn_blocking(read)
        .await
        .expect("the secret source task panicked")
}

/// Open this box's authority, translate every declared process, and supervise the agent.
async fn hosted(
    locked: LockedRun,
    secrets: TelemetrySecrets,
    collector: Arc<telemetry::Collector>,
    policy_decisions: Option<crate::PolicyDecisionSender>,
    terminal: Option<std::fs::File>,
    signals: Option<crate::run::contain::supervise::Signals>,
    #[cfg(all(target_os = "linux", feature = "native-filesystem-policy"))] entry_guard: Option<
        std::sync::Arc<crate::run::native_enforcement::EntryGuard>,
    >,
) -> Result<ExitCode, BoxError> {
    #[cfg(target_os = "linux")]
    let workload_cgroup = locked.workload_cgroup;
    let identity = locked.policy_identity;
    let enforcement = locked.record.enforcement;
    let opened = match locked.policy {
        PolicyOpening::Opened(outcome) => *outcome,
        PolicyOpening::AfterCollector(inputs) => inputs.open(&locked.root),
    };
    let policy = match opened {
        Ok(engine) => {
            for warning in engine.warnings() {
                ::diagnostics::diag!({ warning.code() }, "{warning}");
            }
            collector.control(identity.installed(enforcement.as_str()));
            engine
        }
        Err(refusal) => {
            collector.control(identity.refused(&refusal.to_string()));
            return Err(refusal);
        }
    };

    // Validate any declared credsd credential, and sign once with each telemetry `aws://` profile,
    // before the workload starts, so a missing daemon, an unlisted credential, or a profile that
    // cannot sign fails here rather than at the first signed request. The checks do blocking I/O
    // with a per-request deadline, so run them off the async worker: a slow or hung daemon then
    // delays this startup alone and never stalls the runtime.
    let egress = locked.record.egress.clone();
    let remote_mcp = locked.record.remote_mcp.clone();
    let telemetry_targets = locked.record.telemetry.clone();
    tokio::task::spawn_blocking(move || {
        crate::run::credential::preflight_credsd(&egress, &remote_mcp, &telemetry_targets)?;
        crate::record::config::telemetry::preflight_aws(&telemetry_targets)
    })
    .await
    .expect("the credential preflight task panicked")?;

    let agent = locked
        .record
        .agent
        .clone()
        .ok_or(ConfigError::EmptyWorkload)?;
    let home = agent_home(&agent)?;
    let mut commands = ConfiguredCommands::load(&locked.record)?;
    commands.add_aws_helpers(&locked.aws_helpers)?;
    let commands = Arc::new(commands);
    let policy = Arc::new(HostedBox::bind_tool_grammars(
        policy,
        &locked.record,
        &commands,
        &crate::run::contain::executable::host_search_path(),
    )?);
    write_grammar_disclosures(
        &locked.record,
        &locked.grammar_programs,
        ::diagnostics::stderr().lock(),
    )
    .map_err(|source| ConfigError::Disclosure { source })?;
    let search_path = crate::run::contain::executable::host_search_path();
    let names = commands.bare_names(&locked.record, &search_path);
    write_bare_name_disclosures(&names, ::diagnostics::stderr().lock())
        .map_err(|source| ConfigError::Disclosure { source })?;
    write_shell_command_disclosures(&locked.record, ::diagnostics::stderr().lock())
        .map_err(|source| ConfigError::Disclosure { source })?;
    write_monty_disclosures(
        &locked.record,
        &names,
        &search_path,
        ::diagnostics::stderr().lock(),
    )
    .map_err(|source| ConfigError::Disclosure { source })?;
    // Read each other secret that a declared source holds, after the checks above, which need
    // none, so no vault program runs for a box that one of them stops. The checks of
    // `HostedBox::open` come after this read.
    let (fetched, secrets) =
        off_the_worker(move || secrets.fetch_routes(::diagnostics::stderr())).await;
    for read in &fetched {
        collector.control(read.record());
    }
    let secrets = secrets?;

    write_tool_call_disclosures(&locked.record, ::diagnostics::stderr().lock())
        .map_err(|source| ConfigError::Disclosure { source })?;
    write_workload_record_disclosures(&locked.record, ::diagnostics::stderr().lock())
        .map_err(|source| ConfigError::Disclosure { source })?;
    write_log_only_disclosure(enforcement, ::diagnostics::stderr().lock())
        .map_err(|source| ConfigError::Disclosure { source })?;
    write_enrichment_disclosures(
        &locked.record,
        policy.read_enrichment(),
        policy.response_enrichment(),
        ::diagnostics::stderr().lock(),
    )
    .map_err(|source| ConfigError::Disclosure { source })?;
    // Each helper a rule reads starts before the workload, off the runtime's worker, as a secret
    // source runs.
    let enricher = {
        let declared = locked.record.enrichment.clone();
        let read = policy.read_enrichment().clone();
        let responses = policy.response_enrichment().clone();
        let commands = Arc::clone(&commands);
        off_the_worker(move || {
            crate::run::enrichment::Enricher::open(&declared, &read, &responses, &commands)
        })
        .await?
    };
    ::diagnostics::diag!(B0302, "starting workload");
    let control = Arc::clone(&collector);
    let hosted = HostedBox::open(
        &locked.root,
        &locked.record,
        policy,
        commands,
        Arc::new(enricher),
        collector,
        policy_decisions,
        secrets,
        &locked.sources,
        locked.owned,
        &locked.workspace,
        &home,
        #[cfg(all(target_os = "linux", feature = "native-filesystem-policy"))]
        entry_guard,
    )?;
    let site = Site {
        attachment: hosted.attachment(),
        layout: &locked.root,
        stored: &locked.record,
        protected_sources: &locked.sources,
    };
    // The cap's escape check needs the judged grants, so it follows `HostedBox::open`; it starts
    // nothing.
    #[cfg(target_os = "linux")]
    if workload_cgroup.is_some() {
        crate::run::resource_limits::refuse_escaping_grants(hosted.approved().grants())?;
    }
    for (label, spec) in &locked.record.tool {
        let table = format!("[tool.{label}]");
        let boundary = Boundary::translate(
            spec,
            Launch {
                table: &table,
                trailing: &[],
                fallback_workspace: &locked.workspace,
                shebang_interpreters: ShebangInterpreters::Granted,
                runtime_reach: RuntimeReach::Leaf,
                argument_zero: None,
                egress: EgressMode::for_spec(spec),
                approved: hosted.approved().table(&table),
            },
            &site,
        )?;
        boundary.disclose();
    }
    for (label, contained) in &locked.record.contained_mcp {
        let table = format!("[mcp.{label}]");
        let reach = hosted
            .approved()
            .table(&table)
            .ok_or_else(|| ConfigError::Contract {
                reason: format!("{table} has no reach judged for this run"),
            })?;
        let grants: String = reach
            .grants
            .iter()
            .map(|grant| format!("\n{}", grant.disclosure()))
            .collect();
        ::diagnostics::diag!(
            B0201,
            "{table} starts on demand; approved direct filesystem grants:{grants}"
        );
        if !contained.spec.filesystem.receive_mounts.is_empty() {
            ::diagnostics::diag!(
                B0201,
                "{}",
                incoming_mounts_disclosure(&table, &contained.spec.filesystem.receive_mounts,)
            );
        }
        if cfg!(target_os = "macos") && contained.spec.file_watching {
            ::diagnostics::diag!(B0206, "{}", file_watching_disclosure(&table));
        }
        if cfg!(target_os = "macos")
            && let Some(text) = mach_disclosure(&table, &contained.spec.mach)
        {
            ::diagnostics::diag!(B0215, "{text}");
        }
    }
    let boundary = Boundary::translate(
        &agent,
        Launch {
            table: "[agent]",
            trailing: &locked.trailing,
            fallback_workspace: &locked.workspace,
            shebang_interpreters: ShebangInterpreters::Granted,
            // A harness reads its own configuration and talks to a model. It compiles nothing, so it
            // receives no part of leaf containment — the frameworks and loader libraries belong to
            // a tool's leaf.
            runtime_reach: RuntimeReach::Agent,
            argument_zero: None,
            egress: EgressMode::Gateway,
            approved: hosted.approved().table("[agent]"),
        },
        &site,
    )
    // An agent whose program is not installed is its own kind, whichever check noticed: a bare
    // name off the PATH, or an absolute path that no longer exists. A program Box refuses to
    // expand is a config error, as `leave_out_absent` judges it for a tool.
    .map_err(|error| {
        if crate::run::contain::boundary::environment::program_refusal(&agent).is_none()
            && crate::run::contain::executable::is_absent(agent.program(), &agent.search_path())
        {
            error.agent_not_found()
        } else {
            error
        }
    })?;
    boundary.disclose();
    // The record waits for the trampoline's `exec` to succeed, so a containment or `exec` failure
    // after the spawn writes none.
    let name = locked.root.name().to_string();
    let contained = Contained::spawn(
        boundary,
        &locked.root,
        hosted,
        terminal,
        signals,
        move || {
            control.control(telemetry::ControlRecord::completed(
                telemetry::ControlOperation::WorkloadStarted,
                &name,
            ));
        },
    )
    .await?;
    let outcome = contained.wait().await;
    #[cfg(target_os = "linux")]
    if let Some(cgroup) = workload_cgroup {
        cgroup.report();
        // Removing the cgroup waits for its last members to leave, which blocks.
        let _ = tokio::task::spawn_blocking(move || drop(cgroup)).await;
    }
    outcome
}

/// The agent's `HOME`: its `env.HOME`, else the operator's own home.
fn agent_home(agent: &ProcessSpec) -> Result<PathBuf, BoxError> {
    match agent.env.get("HOME") {
        Some(home) => Ok(PathBuf::from(home)),
        None => crate::record::layout::operator_home_directory(),
    }
}

fn read_contract(config: &Path) -> Result<RunContract, BoxError> {
    let invocation = std::env::current_dir().map_err(|source| ConfigError::Read {
        path: PathBuf::from("."),
        source,
    })?;
    RunContract::read(config, &invocation)
}

#[cfg(not(all(target_os = "linux", feature = "native-filesystem-policy")))]
fn prepare(
    config: &Path,
    argv: &[OsString],
    box_id: Option<&str>,
) -> Result<(LockedRun, SecretSources), BoxError> {
    prepare_contract(read_contract(config)?, config, argv, box_id)
}

/// The tools of one run, chosen once.
#[derive(Debug)]
struct SettledTools {
    /// The stored record without each tool that the run leaves out.
    record: Record,
    /// Each tool that the run leaves out, or the refusal of that choice.
    left_out: Result<Vec<crate::run::commands::LeftOut>, BoxError>,
}

/// The tools that one run of `stored` keeps, and what `check` gives for the record with those tools
/// alone.
fn settle_tools<T>(
    stored: &Record,
    check: impl FnOnce(&Record) -> Result<T, BoxError>,
) -> Result<(SettledTools, T), BoxError> {
    let mut record = stored.clone();
    // A refusal of this choice removes no tool, so the check then judges each table as written.
    let left_out = crate::run::commands::leave_out_absent(&mut record);
    let checked = check(&record)?;
    Ok((SettledTools { record, left_out }, checked))
}

/// Lock the box directory of `contract`, check its secret sources, commit its record, and on its
/// first run open its policy history.
fn prepare_contract(
    contract: RunContract,
    config: &Path,
    argv: &[OsString],
    box_id: Option<&str>,
) -> Result<(LockedRun, SecretSources), BoxError> {
    #[cfg(all(target_os = "macos", feature = "native-filesystem-policy"))]
    if contract.experimental_features().native_filesystem_policy {
        crate::run::native_enforcement::preflight()?;
    }
    #[cfg(all(target_os = "linux", feature = "native-filesystem-policy"))]
    if contract.uses_native_filesystem() {
        crate::run::native_enforcement::preflight()?;
    }
    contract.validate_declared_directory()?;
    let (mut root, root_lock) = BoxRoot::lock_directory(contract.box_directory())?;
    contract.validate_directory(root.root())?;
    root.settle_identity(box_id)?;
    let workspace = contract.workspace().to_path_buf();
    let request = contract.into_request(&root)?;
    let existed = root.is_configured();
    request.verify_sources()?;
    // The one check of the declared sources: each program file, each table that lets a workload
    // go around a source, and one line for each source. Only the value that it returns reads a
    // secret, and only through its two read steps: it gives no backend to this module. It starts
    // no program and reads no box state, and it comes before the record is committed, so a
    // refusal stores nothing in a new box directory, as a refusal of the configuration does. The
    // tools that this run leaves out are chosen first, once, so the check judges each table that
    // this run starts and no other. The `left out` lines and a refusal of that choice come after
    // the record is stored. The AWS helpers come first, so none starts before its files are judged.
    // Each enrichment helper's program is checked the same way, and with the same tables.
    let (SettledTools { record, left_out }, (aws_helpers, secrets)) =
        settle_tools(&request.record, |record| {
            let aws_helpers = AwsHelpers::read(record, &request.sources)?;
            let secrets = SecretSources::check(
                record,
                &aws_helpers,
                &request.sources,
                ::diagnostics::stderr(),
            )?;
            crate::run::enrichment::check_helpers(record, &request.sources)?;
            Ok((aws_helpers, secrets))
        })?;
    // Before the record is stored, so no refusal sits between the record and the history of a
    // first run.
    let operator = crate::record::config::policy_operator()?;
    let sources: Vec<Policy> = request.policy.iter().cloned().collect();
    let policy_identity = telemetry::PolicyIdentity::of(&sources);
    let inputs = PolicyInputs {
        operator,
        sources,
        grammars: request.grammars.clone(),
        enrichment: request.record.enrichment_names()?,
        enforcement: record.enforcement,
    };
    // `hosted` records the outcome of the opening once the collector is open.
    let (owned, policy) =
        commit_record_and_open_history(&mut root, &request.record, existed, inputs)?;

    let aliased = request.record.mcp.clone();
    if let Some(state) = store_configuration(&root, &request, existed, &owned)? {
        ::diagnostics::diag!(
            B0301,
            "box {} {state} · config {}",
            root.box_id(),
            config.display()
        );
    } else if crate::run::broker::aliases::is_stale(&root, &aliased) {
        crate::run::broker::aliases::materialize(&root, &aliased, &owned)?;
        ::diagnostics::diag!(B0301, "box {} alias image refreshed", root.box_id());
    }

    request.verify_sources()?;
    drop(root_lock);
    // The grammars of the record as written decide a program by its name, for a left-out tool too.
    let grammar_programs = grammar_programs(&request.record);
    let left_out = left_out?;
    write_left_out_tools(&left_out, ::diagnostics::stderr().lock())
        .map_err(|source| ConfigError::Disclosure { source })?;
    let locked = LockedRun {
        root,
        record,
        workspace,
        trailing: trailing_arguments(argv)?,
        policy,
        policy_identity,
        grammar_programs,
        sources: request.sources,
        aws_helpers,
        owned,
        #[cfg(target_os = "linux")]
        workload_cgroup: None,
    };
    Ok((locked, secrets))
}

fn acquire_run_lock(root: &BoxRoot) -> Result<Lock, BoxError> {
    let path = root.lock();
    let file = root
        .open_lock_file(true)?
        .expect("creating the ownership lock returns one file");
    Lock::try_acquire_file(file, &path)?.ok_or_else(|| {
        DaemonError::AlreadyRunning {
            name: root.name().to_string(),
        }
        .into()
    })
}

/// Store this configuration unless the box already holds it, and say whether the box was
/// `created` or `updated`; `None` when the stored configuration already matches.
fn store_configuration(
    root: &BoxRoot,
    request: &ConfigureRequest,
    existed: bool,
    owned: &Lock,
) -> Result<Option<&'static str>, BoxError> {
    let state = store_record(root, request, existed)?;
    if state.is_some() {
        crate::run::configure::write(root, request, owned)?;
    }
    Ok(state)
}

/// Commit `request.record` when it differs from the box's committed record, and say whether the
/// configuration needs writing.
///
/// A new box's record is not committed again: its first use committed these same bytes, and the
/// history file it opened next made its own name durable (`BoxRoot::open_dogwood_database`).
/// A policy-only change leaves the committed record in place.
fn store_record(
    root: &BoxRoot,
    request: &ConfigureRequest,
    existed: bool,
) -> Result<Option<&'static str>, BoxError> {
    if !existed {
        return Ok(Some("created"));
    }
    let record_matches = root.read_record()? == request.record;
    if record_matches && policy_matches(request, root)? {
        return Ok(None);
    }
    if !record_matches {
        root.write_committed_record(&request.record.to_toml()?)?;
    }
    Ok(Some("updated"))
}

fn policy_matches(request: &ConfigureRequest, root: &BoxRoot) -> Result<bool, BoxError> {
    let stored_policy = root.read_policy()?;
    let authored_policy = request.policy.as_ref().map(|source| source.text.clone());
    Ok(stored_policy == authored_policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use crate::record::config::RECORD_VERSION;
    use crate::record::config::process::Filesystem;

    fn record_with(agent: Option<ProcessSpec>, tools: BTreeMap<String, ProcessSpec>) -> Record {
        Record {
            enforcement: Default::default(),
            version: RECORD_VERSION,
            experimental_features: Default::default(),
            file_attributes: false,
            monty: true,
            gateway: Default::default(),
            limits: Default::default(),
            box_id: "box-0123456789abcdef".to_string(),
            box_dir: PathBuf::from("/var/lib/boxes/probe"),
            name: "probe".to_string(),
            policy: None,
            agent,
            tool: tools,
            egress: BTreeMap::new(),
            remote_mcp: BTreeMap::new(),
            mcp: Vec::new(),
            contained_mcp: BTreeMap::new(),
            telemetry: BTreeMap::new(),
            enrichment: Default::default(),
            secret_source: Default::default(),
        }
    }

    /// A box directory after the first use that a run commits for `record`.
    fn first_used_box(name: &str) -> (tempfile::TempDir, BoxRoot, ConfigureRequest) {
        use std::os::unix::fs::PermissionsExt as _;

        let home = tempfile::tempdir().expect("operator home");
        let parent = home.path().join("boxes");
        std::fs::create_dir(&parent).expect("box parent");
        let path = parent
            .canonicalize()
            .expect("canonical parent")
            .join("probe");
        std::fs::create_dir(&path).expect("caller-owned box directory");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .expect("private root mode");
        let mut root = crate::test_support::with_operator_home(home.path(), || {
            BoxRoot::open_directory(&path).expect("empty box opens")
        });
        root.settle_identity(None).expect("box identity");
        let mut record = record_with(None, BTreeMap::new());
        record.box_id = root.box_id().to_string();
        record.box_dir = path.clone();
        record.name = name.to_string();
        root.initialize_first_use(&record)
            .expect("first use completes");
        let request = ConfigureRequest {
            policy: None,
            record,
            grammars: Default::default(),
            sources: Vec::new(),
        };
        (home, root, request)
    }

    /// Run `store_configuration` on `root` as a run holding its lock does; `None` when no alias
    /// image is installed beside the test binary to materialize.
    fn store(
        root: &BoxRoot,
        request: &ConfigureRequest,
        existed: bool,
    ) -> Option<Option<&'static str>> {
        if crate::run::installation::TrustedInstallation::load().is_err() {
            eprintln!("skipping: no alias image is installed beside the test binary");
            return None;
        }
        let owned = Lock::try_acquire(&root.lock())
            .expect("the lock file opens")
            .expect("nothing else holds the box");
        Some(
            store_configuration(root, request, existed, &owned)
                .expect("the configuration is stored"),
        )
    }

    fn record_inode(root: &BoxRoot) -> u64 {
        use std::os::unix::fs::MetadataExt as _;

        root.record()
            .metadata()
            .expect("the committed record")
            .ino()
    }

    #[test]
    fn a_new_box_keeps_the_record_its_first_use_committed() {
        let (_home, root, request) = first_used_box("probe");
        let committed = record_inode(&root);

        let Some(state) = store(&root, &request, false) else {
            return;
        };
        assert_eq!(state, Some("created"));
        assert_eq!(
            record_inode(&root),
            committed,
            "the first use's record stays installed: committing it again would rename a new \
             copy into place and repeat its disk syncs"
        );
        assert_eq!(
            root.read_record().expect("the record reads"),
            request.record
        );
    }

    #[test]
    fn an_existing_box_commits_only_a_changed_record() {
        let (_home, root, mut request) = first_used_box("probe");
        let committed = record_inode(&root);

        let Some(state) = store(&root, &request, true) else {
            return;
        };
        assert_eq!(state, None);
        assert_eq!(
            record_inode(&root),
            committed,
            "an unchanged record is not committed"
        );

        request.policy = Some(policy::Policy {
            origin: PathBuf::from("/box/policy.dw"),
            text: "permit(principal, action, resource);".to_string(),
        });
        assert_eq!(store(&root, &request, true), Some(Some("updated")));
        assert_eq!(
            record_inode(&root),
            committed,
            "a policy-only change is not committed to the record"
        );
        assert_eq!(
            root.read_policy().expect("the policy reads").as_deref(),
            Some("permit(principal, action, resource);")
        );

        request.record.name = "renamed".to_string();
        assert_eq!(store(&root, &request, true), Some(Some("updated")));
        assert_ne!(
            record_inode(&root),
            committed,
            "a changed record is committed"
        );
        assert_eq!(
            root.read_record().expect("the record reads").name,
            "renamed"
        );
    }

    fn spec(command: &str, read: &[&str], write: &[&str]) -> ProcessSpec {
        ProcessSpec {
            file_watching: false,
            mach: Default::default(),
            native_filesystem_policy: None,
            command: vec![command.to_string()],
            workspace: None,
            env: BTreeMap::new(),
            filesystem: Filesystem {
                read: read.iter().map(PathBuf::from).collect(),
                write: write.iter().map(PathBuf::from).collect(),
                ..Filesystem::default()
            },
            network: None,
            grammar: None,
            ingress: Vec::new(),
        }
    }

    #[test]
    fn startup_announces_each_credential_store_and_operation() {
        let record = record_with(
            Some(spec("claude", &["~/.gitconfig"], &[])),
            BTreeMap::from([(
                "aws-suite".to_string(),
                spec("aws", &["~/.aws", "~/.gitconfig"], &["~/.aws/sso/cache"]),
            )]),
        );
        let mut output = Vec::new();

        write_credential_stores(&record, Path::new("/Users/me"), &mut output)
            .expect("the announcement writes");

        assert_eq!(
            String::from_utf8(output).expect("the announcement is UTF-8"),
            "strands-box: note[B0202]: [tool.aws-suite]: exposes ~/.aws (read)\n\
             strands-box: note[B0202]: [tool.aws-suite]: exposes ~/.aws/sso/cache (write)\n"
        );
    }

    /// Only a log-only box is disclosed, and the line names what the trial exposes.
    #[test]
    fn startup_discloses_log_only_mode_and_what_it_exposes() {
        use crate::record::config::Enforcement;
        let mut enforcing = Vec::new();
        write_log_only_disclosure(Enforcement::Enforce, &mut enforcing).expect("writes");
        assert!(enforcing.is_empty());
        let mut trial = Vec::new();
        write_log_only_disclosure(Enforcement::LogOnly, &mut trial).expect("writes");
        let text = String::from_utf8(trial).expect("UTF-8");
        for named in [
            "log-only mode",
            "credential",
            "Shell and Monty",
            "goes ahead",
        ] {
            assert!(text.contains(named), "{named}: {text}");
        }
    }

    /// Each declared entry is disclosed: a read one names its kind and never its endpoint, and an
    /// unread one says it is unused and Box sends it nothing.
    #[test]
    fn each_enrichment_entry_is_disclosed() {
        let mut record = record_with(None, BTreeMap::new());
        let entry: crate::record::config::enrichment::EnrichmentEntry = toml::from_str(
            crate::record::config::enrichment::tests::TABLE
                .split_once("[enrichment.threat]\n")
                .map_or("", |(_, rest)| rest),
        )
        .expect("the entry parses");
        let mut entry = entry;
        entry.command.push("--list=/secret/blocklist".to_string());
        let body = crate::record::config::enrichment::EnrichmentEntry {
            subjects: vec![Subject::Body, Subject::Response],
            skip_hosts: vec!["model.example".to_string(), "chat.example".to_string()],
            ..entry.clone()
        };
        *record.enrichment = BTreeMap::from([
            ("threat".to_string(), entry.clone()),
            ("unused".to_string(), entry),
            ("pii".to_string(), body.clone()),
            ("requests".to_string(), body),
        ]);
        let mut output = Vec::new();
        let read = ["threat", "pii", "requests"].map(str::to_string);
        write_enrichment_disclosures(
            &record,
            &std::collections::BTreeSet::from(read),
            &std::collections::BTreeSet::from(["pii".to_string()]),
            &mut output,
        )
        .expect("writes");
        let text = String::from_utf8(output).expect("UTF-8");

        assert!(
            text.contains(
                "note[B0217]: [enrichment.threat] sends /bin/cat the DNS name of each host the \
                 workload connects to, before policy decides the connection; the helper runs \
                 outside every sandbox."
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "note[B0217]: [enrichment.unused] is unused: no rule reads it, so Box starts no \
                 helper for it and sends it nothing."
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "note[B0217]: [enrichment.pii] sends /bin/cat the body of each HTTP request the \
                 workload sends except to model.example, chat.example, of at most 65536 bytes, \
                 before policy decides the request; the helper runs outside every sandbox."
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "note[B0217]: [enrichment.pii] sends /bin/cat the body of each HTTP response of \
                 at most 65536 bytes except from model.example, chat.example, before the workload \
                 receives it, holding the response until the helper answers; the helper runs \
                 outside every sandbox."
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "note[B0217]: [enrichment.requests] reads no response: no `when temporal` rule \
                 reads it from a response, so Box holds no response for it and sends it none."
            ),
            "{text}"
        );
        assert!(
            !text.contains("[enrichment.requests] sends /bin/cat the body of each HTTP response"),
            "an entry no history rule reads is not said to receive responses: {text}"
        );
        assert!(
            !text.contains("/secret/blocklist"),
            "a helper's arguments are not printed: {text}"
        );
    }

    /// Only a target that names `mcp_tool_calls` is disclosed, because only it receives the values.
    #[test]
    fn startup_discloses_each_telemetry_target_that_takes_tool_calls() {
        use crate::record::config::telemetry::{SignalGroup, TelemetryEntry};
        let entry =
            |include: Option<Vec<SignalGroup>>| TelemetryEntry::file("/tmp/me@host.jsonl", include);
        let mut record = record_with(None, BTreeMap::new());
        record.telemetry = BTreeMap::from([
            (
                "local".to_string(),
                entry(Some(vec![SignalGroup::Deny, SignalGroup::McpToolCalls])),
            ),
            ("plain".to_string(), entry(None)),
            (
                "remote".to_string(),
                TelemetryEntry {
                    kind: TelemetryKind::Otlp,
                    ..TelemetryEntry::file(
                        "https://name:word@user.example/otel",
                        Some(vec![SignalGroup::McpToolCalls]),
                    )
                },
            ),
            ("verdicts".to_string(), entry(Some(vec![SignalGroup::Deny]))),
        ]);
        let mut output = Vec::new();

        write_tool_call_disclosures(&record, &mut output).expect("the disclosure writes");

        assert_eq!(
            String::from_utf8(output).expect("the disclosure is UTF-8"),
            "strands-box: note[B0209]: [telemetry.local] names mcp_tool_calls, so /tmp/me@host.jsonl receives each \
             MCP tool call's arguments and output in clear text, including any secret a tool takes \
             or returns\n\
             strands-box: note[B0209]: [telemetry.remote] names mcp_tool_calls, so https://user.example/otel receives each \
             MCP tool call's arguments and output in clear text, including any secret a tool takes \
             or returns\n"
        );
    }

    /// Each endpoint is disclosed with exactly the workload's records it receives, and a file or an
    /// endpoint that receives none of them is not.
    #[test]
    fn startup_discloses_the_workload_records_each_telemetry_endpoint_receives() {
        let authored: BTreeMap<String, crate::record::config::telemetry::TelemetryEntry> =
            toml::from_str(
                r#"
file_all = { kind = "file", destination = "/tmp/all.jsonl" }
file_deny = { kind = "file", destination = "/tmp/deny.jsonl", include = ["deny"] }
file_trace = { kind = "file", destination = "/tmp/trace.jsonl", include = ["trace"] }
otlp_all = { kind = "otlp", destination = "https://all.example" }
otlp_deny = { kind = "otlp", destination = "https://deny.example", include = ["deny"] }
otlp_logs = { kind = "otlp", destination = "https://logs.example", accepts = ["logs"] }
otlp_logs_metrics = { kind = "otlp", destination = "https://both.example", include = ["deny", "permit", "logs"] }
otlp_loopback = { kind = "otlp", destination = "http://127.0.0.1:4318" }
otlp_metrics = { kind = "otlp", destination = "https://metrics.example", accepts = ["metrics"] }
otlp_spans = { kind = "otlp", destination = "https://spans.example", accepts = ["traces"] }
otlp_spans_deny = { kind = "otlp", destination = "https://none.example", accepts = ["traces"], include = ["deny"] }
otlp_spans_logs = { kind = "otlp", destination = "https://two.example", accepts = ["traces", "logs"] }
otlp_spans_metrics = { kind = "otlp", destination = "https://pair.example", accepts = ["traces", "metrics"] }
otlp_spans_trace = { kind = "otlp", destination = "https://named.example", accepts = ["traces"], include = ["trace"] }
otlp_trace = { kind = "otlp", destination = "https://trace.example", include = ["trace"] }
otlp_user = { kind = "otlp", destination = "https://name:word@user.example/otel" }
otlp_user_bare = { kind = "otlp", destination = "name:word@bare.example:4318" }
otlp_user_broken = { kind = "otlp", destination = "https://name:word@" }
otlp_user_no_host = { kind = "otlp", destination = "name:word@host.example/?next=https://next.example" }
otlp_user_only = { kind = "otlp", destination = "https://name@only.example" }
otlp_trace_logs = { kind = "otlp", destination = "https://words.example", include = ["trace", "logs", "metrics"] }
vendor_cwlogs = { kind = "cloudwatch_logs", region = "us-west-2", log_group = "g", log_stream = "s", secret.ref = "aws://p", include = ["deny"] }
vendor_cwtraces = { kind = "cloudwatch_traces", region = "us-west-2", secret.ref = "aws://p" }
vendor_cwtraces_deny = { kind = "cloudwatch_traces", region = "us-west-2", secret.ref = "aws://p", include = ["deny"] }
vendor_langfuse = { kind = "langfuse", secret.ref = "env://KEY", include = ["trace"] }
vendor_langfuse_deny = { kind = "langfuse", secret.ref = "env://KEY", include = ["deny"] }
vendor_langsmith = { kind = "langsmith", secret.ref = "env://KEY" }
vendor_langsmith_deny = { kind = "langsmith", secret.ref = "env://KEY", include = ["deny"] }
"#,
            )
            .expect("the targets parse");
        let mut record = record_with(None, BTreeMap::new());
        record.telemetry = crate::record::config::telemetry::checked(
            &authored,
            &record.box_dir,
            &crate::record::config::secret_source::DeclaredSources::none(),
        )
        .expect("the targets are accepted");
        let mut output = Vec::new();

        write_workload_record_disclosures(&record, &mut output).expect("the disclosure writes");

        let expected: String = [
            (
                "otlp_all",
                "https://all.example",
                "spans, log records, and metrics",
            ),
            (
                "otlp_deny",
                "https://deny.example",
                "log records and metrics",
            ),
            ("otlp_logs", "https://logs.example", "log records"),
            (
                "otlp_logs_metrics",
                "https://both.example",
                "log records and metrics",
            ),
            (
                "otlp_loopback",
                "http://127.0.0.1:4318",
                "spans, log records, and metrics",
            ),
            ("otlp_metrics", "https://metrics.example", "metrics"),
            ("otlp_spans", "https://spans.example", "spans"),
            (
                "otlp_spans_logs",
                "https://two.example",
                "spans and log records",
            ),
            (
                "otlp_spans_metrics",
                "https://pair.example",
                "spans and metrics",
            ),
            ("otlp_spans_trace", "https://named.example", "spans"),
            (
                "otlp_trace",
                "https://trace.example",
                "spans, log records, and metrics",
            ),
            (
                "otlp_trace_logs",
                "https://words.example",
                "spans, log records, and metrics",
            ),
            (
                "otlp_user",
                "https://user.example/otel",
                "spans, log records, and metrics",
            ),
            (
                "otlp_user_bare",
                "http://bare.example:4318/",
                "spans, log records, and metrics",
            ),
            (
                "otlp_user_broken",
                "the otlp endpoint",
                "spans, log records, and metrics",
            ),
            (
                "otlp_user_no_host",
                "the otlp endpoint",
                "spans, log records, and metrics",
            ),
            (
                "otlp_user_only",
                "https://only.example/",
                "spans, log records, and metrics",
            ),
            (
                "vendor_cwlogs",
                "https://logs.us-west-2.amazonaws.com",
                "log records",
            ),
            (
                "vendor_cwtraces",
                "https://xray.us-west-2.amazonaws.com",
                "spans",
            ),
            (
                "vendor_langfuse",
                "https://cloud.langfuse.com/api/public/otel",
                "spans",
            ),
            (
                "vendor_langsmith",
                "https://api.smith.langchain.com/otel",
                "spans",
            ),
        ]
        .into_iter()
        .map(|(label, destination, records)| {
            format!(
                "strands-box: note[B0218]: [telemetry.{label}]: {destination} receives the \
                 workload's own {records}, as the workload exports them; they can hold prompts and \
                 tool input and output\n"
            )
        })
        .collect();
        assert_eq!(
            String::from_utf8(output).expect("the disclosure is UTF-8"),
            expected
        );
    }

    #[test]
    fn startup_discloses_each_tool_that_a_grammar_decides_under_its_bound_name() {
        let npm: ProcessSpec = toml::from_str(
            "command = [\"/usr/lib/node_modules/npm/bin/npm-cli.js\"]\n[grammar]\nformat = 1\n\
             program = \"npm\"\n",
        )
        .expect("the tool parses");
        let record = record_with(
            None,
            BTreeMap::from([
                ("npm".to_string(), npm),
                (
                    "brew_npm".to_string(),
                    spec("/opt/homebrew/bin/npm", &[], &[]),
                ),
                (
                    "npm_cli".to_string(),
                    spec("/opt/other/npm-cli.js", &[], &[]),
                ),
            ]),
        );
        let mut record = record;
        record.contained_mcp.insert(
            "wrapped".to_string(),
            crate::record::config::process::ContainedMcp {
                spec: spec("/opt/wrap/npm", &[], &[]),
            },
        );
        let mut output = Vec::new();

        write_grammar_disclosures(&record, &grammar_programs(&record), &mut output)
            .expect("the disclosure writes");

        assert_eq!(
            String::from_utf8(output).expect("the disclosure is UTF-8"),
            "strands-box: note[B0208]: [tool.brew_npm]: a spawn of `npm` is decided by its tool grammar, and \
             no `shell:spawn` rule applies to it\n\
             strands-box: note[B0208]: [tool.npm]: a spawn of `npm` is decided by its tool grammar, and no \
             `shell:spawn` rule applies to it\n\
             strands-box: note[B0208]: [mcp.wrapped]: a spawn of `npm` is decided by its tool grammar, and no \
             `shell:spawn` rule applies to it\n"
        );
    }

    /// **A left-out tool's grammar is still disclosed for each tool that it decides**: a spawn of
    /// an installed `git` reads as the grammar of the `git` tool that the run leaves out.
    #[test]
    fn startup_discloses_a_left_out_tools_grammar_for_each_tool_it_still_decides() {
        let optional: ProcessSpec = toml::from_str(
            "command = [\"/nonexistent/strands-box/missing/git\"]\n[grammar]\nformat = 1\n\
             program = \"git\"\n",
        )
        .expect("the tool parses");
        let mut record = record_with(
            None,
            BTreeMap::from([
                ("optional_git".to_string(), optional),
                ("system_git".to_string(), spec("/usr/bin/git", &[], &[])),
            ]),
        );
        let programs = grammar_programs(&record);
        record.tool.remove("optional_git");
        let mut output = Vec::new();

        write_grammar_disclosures(&record, &programs, &mut output).expect("the disclosure writes");

        assert_eq!(
            String::from_utf8(output).expect("the disclosure is UTF-8"),
            "strands-box: note[B0208]: [tool.system_git]: a spawn of `git` is decided by its tool grammar, \
             and no `shell:spawn` rule applies to it\n"
        );
    }

    /// **The startup notes say what a bare `python3` runs when the bare-name lines don't.** With
    /// Monty on, a tool declared under the name is reported unused; with `monty = false`, a name no
    /// tool answers is left to `PATH`; a name a tool answers gets only its bare-name line.
    #[test]
    fn startup_says_what_a_bare_python_runs() {
        let tools = BTreeMap::from([("python3".to_string(), spec("/venv/bin/python3", &[], &[]))]);
        let mut record = record_with(None, tools);
        let none = crate::run::commands::BareNames::default();
        let lines = |record: &Record,
                     names: &crate::run::commands::BareNames,
                     search_path: &std::ffi::OsStr| {
            let mut output = Vec::new();
            write_monty_disclosures(record, names, search_path, &mut output)
                .expect("the notes write");
            String::from_utf8(output).expect("UTF-8")
        };
        let empty = std::ffi::OsStr::new("");

        assert_eq!(
            lines(&record, &none, empty),
            "strands-box: note[B0208]: [tool.python3]: not used for a bare `python3`, because Monty answers \
             it; set monty = false at the top of box.toml to use the tool\n"
        );

        record.monty = false;
        let answered = crate::run::commands::BareNames {
            declared: BTreeMap::from([(
                "python3".to_string(),
                (
                    PathBuf::from("/venv/bin/python3"),
                    vec!["[tool.python3]".to_string()],
                ),
            )]),
            ..Default::default()
        };
        assert_eq!(
            lines(&record, &answered, empty),
            "strands-box: note[B0208]: monty = false and neither a [tool] nor `PATH` has `python`, so a bare \
             `python` in the Shell is not found\n"
        );

        let bin = tempfile::tempdir().expect("a PATH folder");
        let python = bin.path().join("python");
        std::fs::write(&python, "").expect("a python file");
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&python, std::fs::Permissions::from_mode(0o755))
            .expect("executable");
        assert_eq!(
            lines(&record, &answered, bin.path().as_os_str()),
            format!(
                "strands-box: note[B0208]: monty = false and no [tool] answers `python`, so a bare `python` in \
                 the Shell runs {}, the file `PATH` finds\n",
                python.display()
            )
        );
    }

    /// A tool whose file name the Shell implements is reported unused for that bare name, whatever
    /// its label; a tool under another name, and `python3` or `python`, which Monty's lines cover or
    /// `monty = false` gives back to tools, get no such line.
    #[test]
    fn startup_says_a_tool_under_a_shell_command_name_is_unused() {
        let tools = BTreeMap::from([
            ("stat".to_string(), spec("/usr/bin/stat", &[], &[])),
            ("reader".to_string(), spec("/usr/bin/cat", &[], &[])),
            ("git".to_string(), spec("/usr/bin/git", &[], &[])),
            ("python".to_string(), spec("/venv/bin/python", &[], &[])),
            ("python3".to_string(), spec("/venv/bin/python3", &[], &[])),
        ]);
        let mut record = record_with(None, tools);
        let lines = |record: &Record| {
            let mut output = Vec::new();
            write_shell_command_disclosures(record, &mut output).expect("the notes write");
            String::from_utf8(output).expect("UTF-8")
        };
        let expected = "strands-box: note[B0208]: [tool.reader]: not used for a bare `cat`, because \
                        the Shell implements it; name the program by its path to run the tool\n\
                        strands-box: note[B0208]: [tool.stat]: not used for a bare `stat`, because \
                        the Shell implements it; name the program by its path to run the tool\n";

        assert_eq!(lines(&record), expected);
        record.monty = false;
        assert_eq!(lines(&record), expected);
    }

    #[test]
    fn startup_names_the_file_each_bare_name_runs() {
        let names = crate::run::commands::BareNames {
            declared: BTreeMap::from([(
                "git".to_string(),
                (
                    PathBuf::from("/Dev/usr/bin/git"),
                    vec!["[tool.git]".to_string(), "[tool.git_status]".to_string()],
                ),
            )]),
            shared: BTreeMap::from([(
                "node".to_string(),
                vec!["[tool.brew_node]".to_string(), "[tool.node]".to_string()],
            )]),
            passed_over: BTreeMap::from([("git".to_string(), vec!["[tool.brew_git]".to_string()])]),
        };
        let mut output = Vec::new();

        write_bare_name_disclosures(&names, &mut output).expect("the disclosure writes");

        assert_eq!(
            String::from_utf8(output).expect("the disclosure is UTF-8"),
            "strands-box: note[B0208]: [tool.git], [tool.git_status]: a bare `git` in the Shell runs \
             /Dev/usr/bin/git\n\
             strands-box: note[B0208]: [tool.brew_git]: runs another program path, so a bare `git` in the Shell \
             runs the file of `[tool.git]`, whose label is that name\n\
             strands-box: note[B0208]: [tool.brew_node], [tool.node]: these tables run different program paths, \
             so a bare `node` in the Shell runs the file that `PATH` finds\n"
        );
    }

    #[test]
    fn startup_names_each_tool_it_leaves_out() {
        let left_out = [
            crate::run::commands::LeftOut {
                table: "[tool.tsx]".to_string(),
                program: "tsx".to_string(),
            },
            crate::run::commands::LeftOut {
                table: "[tool.node]".to_string(),
                program: "/opt/node/bin/node\u{1b}[2J".to_string(),
            },
        ];
        let mut output = Vec::new();

        write_left_out_tools(&left_out, &mut output).expect("the disclosure writes");

        assert_eq!(
            String::from_utf8(output).expect("the disclosure is UTF-8"),
            "strands-box: note[B0207]: [tool.tsx] left out: tsx not found\n\
             strands-box: note[B0207]: [tool.node] left out: /opt/node/bin/node\\u{1b}[2J not found\n"
        );
    }

    /// **The check of the secret sources judges the tables of the tools that the run keeps**: a
    /// left-out tool brings no table to it, the same table refuses the run when its program is
    /// installed, and a refusal to leave a tool out waits for the check.
    #[test]
    fn the_secret_source_check_judges_no_table_of_a_left_out_tool() {
        use crate::run::secret_sources::tests::{PRINTER, StandIn};

        let program = StandIn::new(PRINTER);
        let folder = tempfile::tempdir().expect("a directory");
        let bin = folder.path().canonicalize().expect("canonical").join("bin");
        std::fs::create_dir(&bin).expect("the folder is made");
        let link = bin.join("op");
        std::os::unix::fs::symlink("/bin/sh", &link).expect("the link is made");
        let folder_of_the_source = bin.to_str().expect("UTF-8");
        let absent = bin.join("absent").display().to_string();
        // The tool reads and writes the folder that holds the program path of the source.
        let stored = |command: &str, grants: &[&str]| {
            let mut record = record_with(
                Some(spec("/bin/sh", &[], &[])),
                BTreeMap::from([("gone".to_string(), spec(command, grants, grants))]),
            );
            record.secret_source =
                crate::record::config::secret_source::tests::entries(&program.table("op", &link));
            record
        };
        let check = |record: &Record| {
            SecretSources::check(record, &AwsHelpers::default(), &[], std::io::sink())
        };

        let (SettledTools { record, left_out }, _) =
            settle_tools(&stored(&absent, &[folder_of_the_source]), check)
                .expect("no table of a left-out tool is judged");
        let installed = settle_tools(&stored("/bin/sh", &[folder_of_the_source]), check)
            .expect_err("the table of a tool that the run keeps is judged")
            .to_string();
        let unexpandable = bin.join("${ABSENT}").display().to_string();
        let (as_written, _) = settle_tools(&stored(&unexpandable, &[]), check)
            .expect("the check judges each table as written");
        let judged_as_written =
            settle_tools(&stored(&unexpandable, &[folder_of_the_source]), check)
                .expect_err("the check judges the table of a tool that the choice refuses")
                .to_string();

        assert_eq!(
            left_out.expect("the tool is left out"),
            [crate::run::commands::LeftOut {
                table: "[tool.gone]".to_string(),
                program: absent,
            }]
        );
        assert!(record.tool.is_empty());
        assert!(
            installed.starts_with("`[tool.gone]` filesystem entry")
                && installed.contains("this write grant can change [secret-source.op] command"),
            "{installed}"
        );
        assert!(
            as_written
                .left_out
                .expect_err("a program is never expanded")
                .to_string()
                .contains("a program is never expanded")
        );
        assert_eq!(as_written.record.tool.len(), 1);
        assert!(
            judged_as_written.starts_with("`[tool.gone]` filesystem entry")
                && judged_as_written
                    .contains("this write grant can change [secret-source.op] command"),
            "{judged_as_written}"
        );
        assert_eq!(program.runs(), 0, "the check starts no program");
    }

    #[test]
    fn startup_escapes_control_characters_in_a_stored_path() {
        let record = record_with(
            None,
            BTreeMap::from([(
                "aws-suite".to_string(),
                spec("aws", &["~/.aws/\u{1b}[2J\u{202e}"], &[]),
            )]),
        );
        let mut output = Vec::new();

        write_credential_stores(&record, Path::new("/Users/me"), &mut output)
            .expect("the announcement writes");

        assert_eq!(
            String::from_utf8(output).expect("the announcement is UTF-8"),
            "strands-box: note[B0202]: [tool.aws-suite]: exposes ~/.aws/\\u{1b}[2J\\u{202e} (read)\n"
        );
    }

    #[cfg(all(target_os = "linux", feature = "native-filesystem-policy"))]
    mod native_setup {
        use super::*;

        #[test]
        fn existing_callback_opt_out_skips_native_preparation() {
            for selection in [
                "",
                "[experimental-features]\nnative-filesystem-policy = false\n",
            ] {
                let root = tempfile::tempdir().expect("configuration directory");
                let state = root.path().join("state");
                let config = root.path().join("box.toml");
                let quote = |path: &Path| toml::Value::String(path.display().to_string());
                std::fs::write(
                    &config,
                    format!(
                        "name = \"native-opt-out\"\nbox_dir = {}\n{selection}",
                        quote(&state)
                    ),
                )
                .expect("write the opted-out configuration");

                let setup = prepare_native(&config, true).expect("prepare the callback run");

                assert!(
                    !setup.prepared_native,
                    "an existing opt-out must not request native guard preparation"
                );
                assert!(
                    setup.contract.is_none(),
                    "the callback still precedes the contract read"
                );
                assert!(
                    matches!(setup.guard, Ok(None)),
                    "no guard is loaded for an opt-out"
                );
                assert!(!state.exists(), "selection inspection creates no Box state");
            }
        }

        #[cfg(target_arch = "aarch64")]
        #[tokio::test]
        async fn execute_refuses_callback_enabling_native_after_preparation() {
            let root = tempfile::tempdir_in("/var/tmp").expect("configuration directory");
            let config = root.path().join("box.toml");
            let quote = |path: &Path| toml::Value::String(path.display().to_string());
            let configuration = |enabled: bool| {
                format!(
                    "name = \"late-native\"\nbox_dir = {}\n\
                     [experimental-features]\nnative-filesystem-policy = {enabled}\n\
                     [agent]\ncommand = [\"/usr/bin/true\"]\nworkspace = {}\n",
                    quote(&root.path().join("state")),
                    quote(root.path()),
                )
            };
            std::fs::write(&config, configuration(false)).expect("write the initial configuration");
            let setup = prepare_native(&config, true).expect("prepare before the callback");
            std::fs::write(&config, configuration(true))
                .expect("the callback enables native policy");

            let error = execute(&config, &[], None, None, None, None, setup)
                .await
                .expect_err("late native selection refuses before preparing the workload");
            assert_eq!(error.code(), ::diagnostics::Code::B0112.into());
            assert_eq!(
                error.to_string(),
                "workload process control failed: native filesystem selection changed after capability preparation; restart with native filesystem policy already enabled",
                "execution must check the callback's final native selection"
            );
        }

        #[test]
        fn native_guard_setup_failure_keeps_host_diagnostic() {
            let setup = NativeSetup {
                contract: None,
                prepared_native: true,
                guard: Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "loader denied",
                )),
            };
            let error = setup
                .guard_for(true)
                .err()
                .expect("a native loader failure refuses startup");
            assert_eq!(error.code(), ::diagnostics::Code::B0108.into());
            assert_eq!(
                error.to_string(),
                "workload process control failed: native filesystem setup failed: loader denied"
            );
        }

        #[test]
        fn native_selection_requires_prior_preparation() {
            for prepared_native in [false, true] {
                for selected in [false, true] {
                    let setup = NativeSetup {
                        contract: None,
                        prepared_native,
                        guard: Ok(None),
                    };
                    let result = setup.guard_for(selected);
                    if !selected {
                        assert!(
                            matches!(result, Ok(None)),
                            "an opt-out needs no native guard"
                        );
                    } else {
                        let error = result
                            .err()
                            .expect("native selection without a guard refuses");
                        let expected_code = if prepared_native {
                            ::diagnostics::Code::B0108
                        } else {
                            ::diagnostics::Code::B0112
                        };
                        assert_eq!(error.code(), expected_code.into());
                        let expected = if prepared_native {
                            "native filesystem interception requires CAP_BPF and CAP_PERFMON"
                        } else {
                            "native filesystem selection changed after capability preparation; restart with native filesystem policy already enabled"
                        };
                        assert_eq!(
                            error.to_string(),
                            format!("workload process control failed: {expected}"),
                            "distinguish late activation from missing loader capabilities"
                        );
                    }
                }
            }
        }
    }
}
