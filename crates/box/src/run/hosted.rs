//! One box's trusted half, owned by the `run` process that started it.
//!
//! [`HostedBox`] holds everything that decides for one box: its `PolicyEngine` and temporal
//! history, its egress gateway and that gateway's ephemeral certificate authority, its broker
//! socket with both interpreters behind it, and only that box's resolved secrets. It is opened
//! before the workload is spawned and dropped when the workload exits.
//!
//! **There is no daemon.** The process that parents the workload is the process that decides for
//! it, so authority lives where the parent already is. Two properties follow:
//!
//! - **One compromise reaches one box.** A shared process would hold N boxes' plaintext secrets
//!   and N signing keys in one address space, reachable by a memory-safety failure in the least
//!   trustworthy code there.
//! - **One failure reaches one box.** A bind failure refuses this run and no other.
//!
//! **One `run` owns a box at a time** (docs/design/decisions.md#one-run-owns-one-box-directory).
//! The box lock is held for the whole run, so a second `run` refuses by name rather than starting
//! a second `PolicyEngine`. Two engines mean two temporal histories, and a rule spanning `fs:*` and
//! `net:*` would then load cleanly and enforce nothing.
//!
//! Drop order carries teardown: discovery joins, the broker unbinds, the gateway joins, the record
//! is withdrawn, and the lock releases last.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use egress_gateway::{
    BackendDial, CapabilitySet, CredentialCapability, MitmConfig, MitmHandle, MitmInterceptor,
};
use policy::{
    EgressPolicyInterceptor, GovernedBox, McpServerKind, PolicyEngine, Principal, ToolCatalogs,
};

use crate::error::{BoxError, ConfigError, DaemonError};
use crate::record::config::process::ProcessSpec;
use crate::record::config::{AuthoritySource, Record};
use crate::record::layout::BoxRoot;
use crate::run::broker::BrokerHost;
use crate::run::broker::complete::{DiscoveryCoordinator, DiscoveryDoor};
use crate::run::broker::mcp::DiscoveryRegistryHost;
use crate::run::broker::shell::EgressRouting;
use crate::run::caller::CallerToken;
use crate::run::commands::ConfiguredCommands;
use crate::run::contain::boundary::{
    ApprovedReach, Boundary, EgressMode, Launch, RuntimeReach, ShebangInterpreters, Site,
};
use crate::run::credential;
use crate::run::lock::{BoxLive, Lock};
use crate::run::secret_sources::RouteSecrets;
use crate::run::telemetry;

/// The running engine, its collector, and how its verdicts apply, which a reload keeps.
type RunningPolicy = (
    Arc<PolicyEngine>,
    Arc<telemetry::Collector>,
    crate::record::config::Enforcement,
);

static RUNNING_POLICY: Mutex<Option<RunningPolicy>> = Mutex::new(None);

pub(crate) fn reload(sources: &[policy::Policy]) -> Result<(), BoxError> {
    let running = RUNNING_POLICY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (policy, collector, enforcement) = running.as_ref().ok_or(DaemonError::NotRunning)?;
    let identity = telemetry::PolicyIdentity::of(sources);
    let result = policy.reload(sources).map_err(BoxError::from);
    collector.control(match &result {
        Ok(()) => identity.installed(enforcement.as_str()),
        Err(error) => identity.refused(&error.to_string()),
    });
    result
}

/// What the workload's boundary needs from the box hosting it.
#[derive(Debug, Clone)]
pub(crate) struct Attachment {
    /// The proxy's loopback port, which becomes the workload's only route out.
    pub(crate) proxy_port: u16,

    /// This run's caller token, which a gateway-routed process presents to the gateway.
    pub(crate) caller: CallerToken,

    /// This box's telemetry port, which the agent's own instrumentation exports to.
    pub(crate) telemetry_port: u16,

    /// The public CA certificate the workload must trust, when the proxy has one.
    pub(crate) trust_bundle: Option<TrustBundle>,

    /// Every variable a route provisions, placed in every process the box starts.
    pub(crate) phantoms: Vec<credential::ProvisionedVariable>,

    /// This run's mark, which the sandbox of the agent, each tool, and each stdio MCP server carries.
    #[cfg(target_os = "macos")]
    pub(crate) run_mark: containment::RunMark,
}

/// One opened public trust bundle and the bytes read from that identity.
#[derive(Debug, Clone)]
pub(crate) struct TrustBundle {
    pub(crate) path: std::path::PathBuf,
    pub(crate) opened: Arc<std::fs::File>,
    pub(crate) pem: Arc<Vec<u8>>,
}

/// The process the hosted Shell runs for one host-binary invocation: the `[tool.<name>]` whose
/// `command` prefix matched, or the caller itself for a program under one of its own `exec` entries.
pub(crate) struct SelectedTool {
    pub(crate) table: String,
    pub(crate) spec: ProcessSpec,
    /// The invocation's arguments after the spec's fixed ones.
    pub(crate) trailing: Vec<String>,
    /// Granted for a table's own command; a workload-built program must have its interpreters listed.
    pub(crate) shebang_interpreters: ShebangInterpreters,
}

/// Select the tool whose `command` prefix matches `program`, the identity the `shell:spawn`
/// decision named, and `args`, among every declared tool. The longest matching prefix wins.
/// A program no table names runs in the caller's own boundary when it lies under one of the
/// caller's `exec` entries.
///
/// The prefix is compared expanded, because the translator runs the expanded arguments. Among
/// prefixes of one length, a command with the file name of `called` wins. `called` is the path the
/// caller used, and `program` is the file it resolves to.
#[cfg(test)]
fn select_tool(
    record: &Record,
    attachment: &Attachment,
    program: &Path,
    called: &Path,
    args: &[String],
) -> Result<SelectedTool, BoxError> {
    let commands = crate::run::commands::ConfiguredCommands::load(record)?;
    select_tool_with_commands(record, attachment, program, called, args, &commands)
}

fn select_tool_with_commands(
    record: &Record,
    attachment: &Attachment,
    program: &Path,
    called: &Path,
    args: &[String],
    commands: &crate::run::commands::ConfiguredCommands,
) -> Result<SelectedTool, BoxError> {
    let refuse = |reason: String| {
        BoxError::from(ConfigError::ToolSelection {
            program: program.display().to_string(),
            reason,
        })
    };
    let caller = record
        .agent
        .as_ref()
        .ok_or_else(|| refuse("the configuration has no `[agent]` table".to_string()))?;
    let no_match = || {
        refuse(
            "no `[tool.<name>] command` matches this program and its leading arguments".to_string(),
        )
    };
    // The identity is compared as the decision named it: resolving it again here would judge a file
    // planted after the decision.
    let invoked = program;
    // The matched prefix length travels with the winner, so `trailing` never re-derives it from an
    // unexpanded count.
    let mut selected: Option<(&str, &ProcessSpec, usize, bool)> = None;
    let called_name = called.file_name();
    let mut unexpandable: Vec<String> = Vec::new();
    let mut named_by_a_table = false;
    for (label, spec) in &record.tool {
        let Some(command) = commands.get(label) else {
            continue;
        };
        if command.path() != invoked {
            continue;
        }
        command.verify()?;
        named_by_a_table = true;
        // A token this build cannot expand is the operator's error, so the refusal names it rather
        // than reporting a non-match. It is held until the loop ends, so a malformed table cannot
        // hide a sibling that matches.
        let fixed = match crate::run::contain::boundary::environment::expanded_arguments(
            spec, attachment,
        ) {
            Ok(fixed) => fixed,
            Err(reason) => {
                unexpandable.push(format!("`[tool.{label}]` {reason}"));
                continue;
            }
        };
        if args.len() < fixed.len() || args[..fixed.len()] != fixed[..] {
            continue;
        }
        let called_by_name =
            called_name.is_some() && Path::new(spec.program()).file_name() == called_name;
        if selected.is_none_or(|(_, current, _, current_by_name)| {
            (spec.command.len(), called_by_name) > (current.command.len(), current_by_name)
        }) {
            selected = Some((label, spec, fixed.len(), called_by_name));
        }
    }
    match selected {
        Some((label, spec, fixed, _)) => Ok(SelectedTool {
            table: format!("[tool.{label}]"),
            spec: spec.clone(),
            trailing: args[fixed..].to_vec(),
            shebang_interpreters: ShebangInterpreters::Granted,
        }),
        None if !unexpandable.is_empty() => Err(refuse(unexpandable[0].clone())),
        // A program some table names is that table's, whatever its arguments; it never runs as
        // the caller's own build output.
        None if named_by_a_table => Err(no_match()),
        None if caller_exec_covers(caller, invoked) => Ok(SelectedTool {
            table: "[agent]".to_string(),
            spec: ProcessSpec {
                command: vec![invoked.display().to_string()],
                network: None,
                grammar: None,
                ..caller.clone()
            },
            trailing: args.to_vec(),
            shebang_interpreters: ShebangInterpreters::MustBeListed,
        }),
        None => Err(refuse(
            "no `[tool.<name>] command` matches this program and its leading arguments. The \
             `[tool.<name>]` tables are fixed when the box starts, so a program created during \
             the run runs only under an `[agent.filesystem] exec` entry"
                .to_string(),
        )),
    }
}

/// Whether `program` lies under one of `caller`'s own `exec` entries and under none of its `deny`
/// entries, each judged by its identity.
fn caller_exec_covers(caller: &ProcessSpec, program: &Path) -> bool {
    let operator_home = crate::record::layout::operator_home_directory().ok();
    let expanded = |entry: &Path| -> Option<PathBuf> {
        let spelled = entry.to_string_lossy();
        // `~` and `~/…` are both home-relative, so neither reaches `canonicalize` as a literal.
        let relative = spelled
            .strip_prefix("~/")
            .or_else(|| spelled.strip_prefix('~').filter(|rest| rest.is_empty()));
        match (relative, &operator_home) {
            (Some(relative), Some(home)) => Some(home.join(relative)),
            (Some(_), None) => None,
            _ => Some(entry.to_path_buf()),
        }
    };
    let covers = |identity: &Path| {
        if identity.is_dir() {
            program.starts_with(identity)
        } else {
            identity == program
        }
    };
    let granted = caller.filesystem.exec.iter().any(|entry| {
        expanded(entry)
            .and_then(|path| path.canonicalize().ok())
            .is_some_and(|identity| covers(&identity))
    });
    if !granted {
        return false;
    }
    // An `exec` entry this run cannot resolve grants nothing, and a `deny` entry it cannot resolve
    // refuses, so each unresolved entry fails closed. An entry that names no file is the one
    // resolution failure that covers nothing.
    for entry in &caller.filesystem.deny {
        let Some(path) = expanded(entry) else {
            return false;
        };
        match path.canonicalize() {
            Ok(identity) if covers(&identity) => return false,
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return false,
        }
    }
    true
}

#[derive(Clone)]
pub(crate) struct ToolSpawner {
    spawn: box_shell::HostSpawner,
    selection: Arc<ToolSelection>,
}

struct ToolSelection {
    attachment: Attachment,
    record: Record,
    workspace: PathBuf,
    commands: Arc<crate::run::commands::ConfiguredCommands>,
}

impl ToolSelection {
    fn select(
        &self,
        program: &Path,
        called: &Path,
        args: &[String],
    ) -> Result<SelectedTool, BoxError> {
        select_tool_with_commands(
            &self.record,
            &self.attachment,
            program,
            called,
            args,
            &self.commands,
        )
    }

    fn working_directory(
        &self,
        program: &Path,
        called: &Path,
        args: &[String],
        requested: &Path,
    ) -> std::io::Result<PathBuf> {
        let selected = self
            .select(program, called, args)
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        let directory = selected
            .spec
            .workspace
            .clone()
            .unwrap_or_else(|| caller_directory(requested, &selected.spec, &self.workspace));
        let directory = directory.canonicalize()?;
        if !directory.is_absolute() || !directory.is_dir() || directory.to_str().is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "the tool working directory must be an absolute UTF-8 directory",
            ));
        }
        Ok(directory)
    }
}

impl ToolSpawner {
    pub(crate) fn spawn(&self) -> box_shell::HostSpawner {
        Arc::clone(&self.spawn)
    }

    pub(crate) fn working_directory(
        &self,
        program: &Path,
        called: &Path,
        args: &[String],
        requested: &Path,
    ) -> std::io::Result<PathBuf> {
        self.selection
            .working_directory(program, called, args, requested)
    }
}

/// Build the hook that runs a host binary in its own boundary
/// (docs/design/decisions.md#the-box-runs-a-host-binary-through-the-spawn-host-seam).
///
/// The box's kernel runs every host binary the Shell does not implement through this. Each
/// call selects the tool the invocation matches, translates that tool's `ProcessSpec` through the
/// same translator the agent used, runs it through the trampoline, and hands the captured output
/// back.
#[allow(clippy::too_many_arguments)]
fn tool_spawner(
    site: Site<'_>,
    approved: Arc<ApprovedReach>,
    workspace: PathBuf,
    recorder: Arc<telemetry::DecisionRecorder>,
    #[cfg(any(
        all(target_os = "macos", feature = "native-filesystem-policy"),
        all(target_os = "linux", feature = "native-filesystem-policy")
    ))]
    registration: Option<super::native_enforcement::Registration>,
) -> ToolSpawner {
    let attachment = site.attachment.clone();
    let layout = site.layout.clone();
    let record = site.stored.clone();
    let protected_sources = site.protected_sources.to_vec();
    let selection = Arc::new(ToolSelection {
        attachment,
        record,
        workspace,
        commands: Arc::clone(approved.commands()),
    });
    let spawn_selection = Arc::clone(&selection);
    let spawn: box_shell::HostSpawner = Arc::new(move |spawn: box_shell::HostSpawn| {
        let recorder = Arc::clone(&recorder);
        #[cfg(any(
            all(target_os = "macos", feature = "native-filesystem-policy"),
            all(target_os = "linux", feature = "native-filesystem-policy")
        ))]
        let registration = registration.clone();
        let selection = Arc::clone(&spawn_selection);
        let layout = layout.clone();
        let approved = Arc::clone(&approved);
        let protected_sources = protected_sources.clone();
        Box::pin(async move {
            let mut selected = selection
                .select(&spawn.program, &spawn.invoked, &spawn.args)
                .map_err(|error| std::io::Error::other(error.to_string()))?;
            let cwd = caller_directory(&spawn.cwd, &selected.spec, &selection.workspace);
            let table = selected.table.clone();
            // The reach this run judged for the table; every declared table was judged, so a miss
            // is refused.
            let reach = approved.table(&table).ok_or_else(|| {
                std::io::Error::other(format!("{table} has no reach judged for this run"))
            })?;
            if let Some(command) = reach.command.as_ref() {
                selected.spec.command[0] = command.invoked().display().to_string();
            }
            let site = Site {
                attachment: &selection.attachment,
                layout: &layout,
                stored: &selection.record,
                protected_sources: &protected_sources,
            };
            let boundary = Boundary::translate(
                &selected.spec,
                Launch {
                    table: &table,
                    trailing: &selected.trailing,
                    fallback_workspace: &cwd,
                    shebang_interpreters: selected.shebang_interpreters,
                    // A spawned host binary is the toolchain case: it loads frameworks and
                    // libraries the agent's own program never touches.
                    runtime_reach: RuntimeReach::Leaf,
                    argument_zero: Some(&spawn.invoked),
                    egress: EgressMode::for_spec(&selected.spec),
                    approved: Some(reach),
                },
                &site,
            )
            .map_err(|error| std::io::Error::other(error.to_string()))?;
            if boundary.working_directory() != spawn.cwd.as_path() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "the tool working directory does not match the policy-approved directory",
                ));
            }
            // Recorded before the run, so a call the agent cancels or outlasts still leaves it.
            if selected.spec.native_egress() {
                let label = table
                    .strip_prefix("[tool.")
                    .and_then(|rest| rest.strip_suffix(']'))
                    .unwrap_or(&table);
                recorder.record(telemetry::EffectiveDecision::enforcement_permit(
                    "egress:native",
                    label.to_string(),
                    "native-egress",
                ));
            }
            let captured = crate::run::contain::supervise::LeafBox::run(
                boundary,
                &layout,
                spawn.stdin,
                #[cfg(any(
                    all(target_os = "macos", feature = "native-filesystem-policy"),
                    all(target_os = "linux", feature = "native-filesystem-policy")
                ))]
                registration,
            )
            .await
            .map_err(|error| std::io::Error::other(error.to_string()))?;
            Ok(box_shell::HostSpawnOutcome {
                status: captured.status,
                stdout: captured.stdout,
                stderr: captured.stderr,
            })
        })
    });
    ToolSpawner { spawn, selection }
}

/// Builds and spawns the contained leaf for a stdio MCP server. Every stdio server is contained;
/// its `[mcp.<name>]` grants describe the leaf's reach.
///
/// It owns clones of the same launch inputs the tool-spawn hook closes over — the parent box's
/// `Attachment`, `BoxRoot`, `Record`, and protected sources — so the broker thread can contain a
/// server through the same [`Boundary::translate`] the agent and tools use, without the raw values
/// crossing the thread boundary. A contained MCP leaf reuses the parent's gateway and policy exactly
/// as a tool leaf does; it owns no second [`HostedBox`].
pub(crate) struct McpLeafLauncher {
    #[cfg(any(
        all(target_os = "macos", feature = "native-filesystem-policy"),
        all(target_os = "linux", feature = "native-filesystem-policy")
    ))]
    registration: Option<super::native_enforcement::Registration>,
    pub(super) attachment: Attachment,
    layout: BoxRoot,
    record: Record,
    approved: Arc<ApprovedReach>,
    protected_sources: Vec<AuthoritySource>,
    /// The agent's workspace — the contained MCP leaf's working directory. NOT the box's
    /// `private/mcp` (the no-launcher fallback start's cwd): that is private Box state and
    /// a leaf grant on it is refused ("would expose private Box state").
    workspace: PathBuf,
    /// The egress of every server, when it is not the one that the server's own table selects.
    egress: Option<EgressMode>,
}

impl McpLeafLauncher {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        attachment: Attachment,
        layout: BoxRoot,
        record: Record,
        approved: Arc<ApprovedReach>,
        protected_sources: Vec<AuthoritySource>,
        workspace: PathBuf,
        egress: Option<EgressMode>,
        #[cfg(any(
            all(target_os = "macos", feature = "native-filesystem-policy"),
            all(target_os = "linux", feature = "native-filesystem-policy")
        ))]
        registration: Option<super::native_enforcement::Registration>,
    ) -> Self {
        Self {
            #[cfg(any(
                all(target_os = "macos", feature = "native-filesystem-policy"),
                all(target_os = "linux", feature = "native-filesystem-policy")
            ))]
            registration,
            attachment,
            layout,
            record,
            approved,
            protected_sources,
            workspace,
            egress,
        }
    }

    /// Whether `server` has a contained leaf this launcher must start — true for every stdio
    /// server. A server absent here is remote (http), which has no leaf.
    pub(crate) fn contains(&self, server: &str) -> bool {
        self.record.contained_mcp.contains_key(server)
    }

    /// Whether `server` was granted native egress (`contain_egress = false`) — its leaf bypasses the
    /// gateway, so its outbound traffic is not mediated, credential-injected, or journaled. The
    /// broker records that downgrade explicitly when it starts such a server.
    pub(crate) fn is_native_egress(&self, server: &str) -> bool {
        self.record
            .contained_mcp
            .get(server)
            .is_some_and(|contained| contained.spec.native_egress())
    }

    /// The credential-store spellings `server`'s filesystem lists grant its leaf.
    pub(crate) fn credential_reads(&self, server: &str, operator_home: &Path) -> Vec<String> {
        self.record
            .contained_mcp
            .get(server)
            .map(|contained| {
                contained
                    .spec
                    .credential_store_entries(operator_home)
                    .into_iter()
                    .map(|(_, spelling)| spelling)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// `server`'s fixed arguments as its leaf starts them, or `None` when they do not expand.
    pub(crate) fn launched_arguments(&self, server: &str) -> Option<Vec<String>> {
        let contained = self.record.contained_mcp.get(server)?;
        crate::run::contain::boundary::environment::expanded_arguments(
            &contained.spec,
            &self.attachment,
        )
        .ok()
    }

    /// Prepare the server boundary with its effective launch arguments.
    pub(crate) fn prepare(
        &self,
        server: &crate::record::config::mcp::McpServer,
        received: &[String],
    ) -> Result<Boundary, BoxError> {
        let contained = self.record.contained_mcp.get(&server.name).ok_or_else(|| {
            BoxError::from(ConfigError::Contract {
                reason: format!("no contained MCP server named {:?}", server.name),
            })
        })?;
        let table = format!("[mcp.{}]", server.name);
        let reach = self.approved.table(&table).ok_or_else(|| {
            BoxError::from(ConfigError::Contract {
                reason: format!("{table} has no reach judged for this run"),
            })
        })?;
        let site = Site {
            attachment: &self.attachment,
            layout: &self.layout,
            stored: &self.record,
            protected_sources: &self.protected_sources,
        };
        let egress = self
            .egress
            .unwrap_or_else(|| EgressMode::for_spec(&contained.spec));
        let boundary = Boundary::translate(
            &contained.spec,
            Launch {
                table: &table,
                trailing: &[],
                fallback_workspace: &self.workspace,
                shebang_interpreters: ShebangInterpreters::Granted,
                argument_zero: None,
                runtime_reach: RuntimeReach::Leaf,
                egress,
                approved: Some(reach),
            },
            &site,
        )?;
        if !server.argument_wildcards {
            return Ok(boundary);
        }
        if received.len() != boundary.arguments().len() {
            return Err(ConfigError::Mcp {
                name: server.name.clone(),
                reason: "received argument count differs from the configured command".into(),
            }
            .into());
        }
        let arguments = contained
            .spec
            .fixed_arguments()
            .iter()
            .zip(boundary.arguments())
            .zip(received)
            .map(|((declared, expanded), received)| {
                if declared == "*" {
                    received.clone()
                } else {
                    expanded.clone()
                }
            })
            .collect();
        Ok(boundary.with_arguments(arguments))
    }

    /// Spawn the contained streaming leaf `boundary` describes.
    pub(crate) async fn spawn(
        &self,
        boundary: Boundary,
    ) -> Result<crate::run::contain::supervise::StreamingLeaf, BoxError> {
        boundary.disclose();
        crate::run::contain::supervise::LeafBox::spawn_streaming(
            boundary,
            &self.layout,
            #[cfg(any(
                all(target_os = "macos", feature = "native-filesystem-policy"),
                all(target_os = "linux", feature = "native-filesystem-policy")
            ))]
            self.registration.clone(),
        )
        .await
    }
}

/// The directory a tool starts in when its spec names none: the caller's, when it resolves inside
/// the agent's workspace or a tree the tool's own lists name; else the agent's workspace.
fn caller_directory(requested: &Path, tool: &ProcessSpec, agent_workspace: &Path) -> PathBuf {
    let Ok(resolved) = requested.canonicalize() else {
        return agent_workspace.to_path_buf();
    };
    let operator_home = crate::record::layout::operator_home_directory().ok();
    let lists = &tool.filesystem;
    let mut roots = lists
        .read
        .iter()
        .chain(&lists.write)
        .chain(&lists.list)
        .chain(&lists.metadata)
        .filter_map(|entry| {
            let spelled = entry.to_string_lossy();
            let expanded = match (spelled.strip_prefix("~/"), &operator_home) {
                (Some(relative), Some(home)) => home.join(relative),
                _ if spelled == "~" => operator_home.clone()?,
                _ => entry.clone(),
            };
            expanded.canonicalize().ok()
        })
        .chain(std::iter::once(agent_workspace.to_path_buf()));
    if roots.any(|root| resolved.starts_with(&root)) {
        resolved
    } else {
        agent_workspace.to_path_buf()
    }
}

/// The published live record, withdrawn when this value drops.
struct PublishedRecord(BoxRoot);

impl Drop for PublishedRecord {
    fn drop(&mut self) {
        BoxLive::withdraw(&self.0);
    }
}

/// One box's trusted half: its authority, its gateway, and its broker.
pub(crate) struct HostedBox {
    /// Run-scoped lazy MCP discovery and its finalization worker.
    discovery: Option<DiscoveryRegistryHost>,

    /// The broker serving this box's aliases.
    broker: Option<BrokerHost>,

    #[cfg(any(
        all(target_os = "macos", feature = "native-filesystem-policy"),
        all(target_os = "linux", feature = "native-filesystem-policy")
    ))]
    _file_monitor: Option<super::native_enforcement::FileMonitor>,

    /// A fatal cross-door completion verdict from the discovery coordinator,
    /// raced against the broker and the registry in [`stopped`](Self::stopped).
    coordinator_fatal: tokio::sync::mpsc::UnboundedReceiver<BoxError>,

    /// The egress gateway. Shutdown joins its listener and connection workers after the broker.
    _proxy: Option<MitmHandle>,

    /// Own the history timer until all event producers have stopped.
    _history_flusher: Option<policy::HistoryFlusher>,

    #[cfg(test)]
    history_test_failure: Option<(bool, &'static str)>,

    /// How long the broker, and then the run's programs, may each take to end.
    #[cfg(target_os = "macos")]
    end_limit: std::time::Duration,

    /// This box's collector. Dropped after the gateway, and the drain that precedes teardown is
    /// what exports; a verdict taken after it reaches no target.
    _collector: Arc<telemetry::Collector>,

    /// What this run's boundary reads. Plain data, so its position carries nothing.
    attachment: Attachment,

    /// Every process table's filesystem reach, judged once when this run started.
    approved: Arc<ApprovedReach>,

    /// The live record, withdrawn before the lock frees, so no reader finds a record whose lock is
    /// already available.
    _record: PublishedRecord,

    /// The box lock. Dropped LAST, so no second run starts before teardown ends.
    _owned: Lock,
}

impl HostedBox {
    #[cfg(any(
        all(target_os = "macos", feature = "native-filesystem-policy"),
        all(target_os = "linux", feature = "native-filesystem-policy")
    ))]
    pub(crate) fn native_registration(&self) -> Option<super::native_enforcement::Registration> {
        self._file_monitor
            .as_ref()
            .map(|monitor| monitor.registration())
    }

    /// Open this box's one policy engine, applying its verdicts as `enforcement` says from the
    /// first decision on.
    pub(crate) fn prepare_policy(
        root: &BoxRoot,
        operator: &policy::Operator,
        sources: Vec<policy::Policy>,
        grammars: policy::ToolGrammars,
        enforcement: crate::record::config::Enforcement,
    ) -> Result<PolicyEngine, BoxError> {
        let database_path = root.dogwood_database();
        let database = root.open_dogwood_database()?;
        let engine = PolicyEngine::open_staged_file_with_grammars(
            operator,
            sources,
            grammars,
            database,
            database_path,
        )?
        .observed_by(Arc::new(telemetry::PolicyDecisionObserver));
        Ok(if enforcement.is_log_only() {
            engine.log_only()
        } else {
            engine
        })
    }

    /// `policy`, bound to every `[tool.<name>]` in `record` at the program file `commands` opened
    /// for it, and to the program file of each stdio `[mcp.<name>]`. A grammar's `program` that is
    /// not the last component of its tool's `command` must find that tool's file on `search_path`
    /// (docs/design/decisions.md#a-tool-grammar-binds-on-the-program-file-and-the-called-name).
    pub(crate) fn bind_tool_grammars(
        policy: PolicyEngine,
        record: &Record,
        commands: &ConfiguredCommands,
        search_path: &std::ffi::OsStr,
    ) -> Result<PolicyEngine, BoxError> {
        let mut bindings = policy.grammar_bindings();
        if !record.experimental_features.tool_grammars {
            return Ok(policy);
        }
        for (label, spec) in &record.tool {
            let table = format!("[tool.{label}]");
            let command = commands.get(label).ok_or_else(|| ConfigError::Process {
                table: table.clone(),
                reason: "has no configured command for this run".to_string(),
            })?;
            let name = crate::record::config::grammar::bound_name(spec).ok_or_else(|| {
                ConfigError::Process {
                    table: table.clone(),
                    reason: format!(
                        "`{}.program` is not a string",
                        crate::record::config::grammar::grammar_key(label)
                    ),
                }
            })?;
            if spec.grammar.is_some() && name != crate::record::config::grammar::called_name(spec) {
                program_finds_command(label, name, command, search_path)?;
            }
            bindings.declare_tool(command.opened(), command.path(), command.invoked(), name)?;
        }
        for contained in record.contained_mcp.values() {
            let spec = &contained.spec;
            let Ok(program) =
                crate::run::contain::executable::resolve(spec.program(), &spec.search_path())
            else {
                continue;
            };
            let Ok(opened) = crate::record::layout::open_without_following(program.granted_path())
            else {
                continue;
            };
            bindings.declare_server(
                &opened,
                program.granted_path(),
                program.invoked(),
                crate::record::config::grammar::called_name(spec),
            )?;
        }
        Ok(policy.bound_by(bindings)?)
    }

    /// Open this box's trusted half, or refuse. `workspace` and `home` are the agent's effective
    /// working directory and `HOME`, which the interpreters share.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open(
        root: &BoxRoot,
        record: &Record,
        policy: Arc<PolicyEngine>,
        commands: Arc<ConfiguredCommands>,
        collector: Arc<telemetry::Collector>,
        policy_decisions: Option<crate::PolicyDecisionSender>,
        secrets: RouteSecrets,
        protected_sources: &[AuthoritySource],
        owned: Lock,
        workspace: &Path,
        home: &Path,
        #[cfg(all(target_os = "linux", feature = "native-filesystem-policy"))] entry_guard: Option<
            std::sync::Arc<crate::run::native_enforcement::EntryGuard>,
        >,
    ) -> Result<Self, BoxError> {
        let history_flusher = {
            let interval = std::time::Duration::from_secs(1);
            policy.set_periodic_history(1_000, interval)?;
            policy.start_history_flusher(interval)?
        };

        // Whatever a previous owner left is stale, because the lock above just proved nothing of
        // this box is running.
        BoxLive::withdraw(root);
        root.remove_file(&root.broker_socket())?;
        // Re-created rather than assumed, each singly, so its mode is explicit and a symlink at
        // either name is refused rather than followed.
        let trust = root.trust_directory();
        for directory in [root.run_directory(), trust.clone()] {
            root.create_child_directory(&directory)?;
        }
        // **Both directories are CLEARED, not merely re-created.** Every cached containment config
        // names a proxy port that is about to change, and every certificate in `trust/` was minted
        root.clear_directory(&root.containment_directory())?;
        root.clear_directory(&trust)?;
        let trust_certificate = Arc::new(root.open_trust_certificate()?);

        let telemetry_port = collector.port();
        let recorder = telemetry::DecisionRecorder::over(Arc::clone(&collector), policy_decisions);
        // A backend entry opens one vault holding its strip-phantom destination secret (a phantom is
        // provisioned to the workload and stripped at the gateway) and its box-owned backend token
        // (attached at the gateway, never placed in the workload environment). One control per
        // destination.
        let (
            projection,
            credential::Projection {
                capabilities: backend_capabilities,
                workload_environment: backend_environment,
            },
        ) = credential::project(record, secrets)?;
        let capabilities = CapabilitySet::new(
            projection
                .capabilities
                .into_iter()
                .chain(backend_capabilities)
                .map(|(destination, store)| CredentialCapability::new(destination, store))
                .collect(),
        );
        // Every phantom the workload receives: the destination-secret phantoms from the ordinary
        // routes, plus the strip-phantom placeholders from the backend entries, sharing one
        // placeholder for a variable named by both.
        let workload_environment = credential::merge_workload_environment(
            projection.workload_environment,
            backend_environment,
        );
        // The backend dial targets the gateway re-routes to, keyed by the original destination
        // pattern. The host decision still runs on the original; the address decision runs on the
        // backend address.
        let backend_dials: Vec<(credentials::DestinationPattern, BackendDial)> = record
            .backend_dials()?
            .into_iter()
            .map(|(pattern, target)| {
                let dial = BackendDial {
                    tls: target.is_tls(),
                    host: target.host,
                    port: target.port,
                    path_prefix: target.path_prefix,
                };
                (pattern, dial)
            })
            .collect();

        // The two-door discovery completion coordinator. It hears from the
        // stdio broker always, and from the egress gateway when the record declares a remote MCP
        // server; the door that drains last runs the one `finish_mcp_discovery` verdict. A fatal
        // verdict reaches this box's supervision through `stopped`.
        let remote_mcp_servers: Vec<(String, String)> = record.mcp_servers();
        let (coordinator_fatal_sender, coordinator_fatal) = tokio::sync::mpsc::unbounded_channel();
        let mut doors = BTreeSet::from([DiscoveryDoor::Stdio]);
        if !remote_mcp_servers.is_empty() {
            doors.insert(DiscoveryDoor::Egress);
        }
        let coordinator = DiscoveryCoordinator::new(
            doors,
            Arc::clone(&policy),
            coordinator_fatal_sender.clone(),
            Some(Arc::clone(&collector)),
        );

        // One catalog set for both kinds of MCP server, so each stages through the same rules.
        let catalogs = Arc::new(ToolCatalogs::new(
            Arc::clone(&policy),
            record
                .mcp
                .iter()
                .map(|server| (server.name.clone(), McpServerKind::Stdio))
                .chain(
                    remote_mcp_servers
                        .iter()
                        .map(|(_, name)| (name.clone(), McpServerKind::Http)),
                ),
        ));
        let egress_policy = EgressPolicyInterceptor::into_handle_with_discovery(
            Arc::clone(&policy),
            Principal::agent(),
            GovernedBox::assigned(root.name()),
            remote_mcp_servers.clone(),
            Arc::clone(&catalogs),
            {
                // The egress door reports itself finished once every remote server is terminal.
                let coordinator = Arc::clone(&coordinator);
                Arc::new(move || coordinator.report_finished(DiscoveryDoor::Egress))
            },
        );
        // Drawn before the limit is raised, so a failed draw leaves the process as it was.
        let caller = CallerToken::draw()?;
        // Here too: a macOS that cannot find a run's processes starts no box.
        #[cfg(target_os = "macos")]
        let run_mark = containment::RunMark::draw()?;
        // The gateway holds descriptors in this process for every connection in flight, so every
        // box raises its limit before the gateway accepts. The agent, each tool, and each stdio MCP
        // server start with the limit the box started with. The raise stays after the secret reads,
        // because the secret-source programs and `op` have no restore hook. A `credential_process`
        // helper that a resolve starts later has none either, and starts with the raised limit.
        crate::run::descriptor_limit::raise();
        let proxy = MitmInterceptor::start_with(
            MitmConfig {
                intercept_ca_dir: Some(trust.clone()),
                // The gateway serves only a caller that presents this run's token.
                expected_token: Some(caller.proxy_credentials()),
                // The servers the gateway frames are the servers the policy door tracks.
                mcp_servers: remote_mcp_servers,
                // The destinations that re-route to a backend.
                backends: backend_dials,
                // The hosts whose plain HTTP on port 80 is decided and sent as HTTPS on 443.
                upgrade_http: record.gateway.upgrade_http.clone(),
                // The host's own trusted roots, beside the built-in ones.
                upstream_host_roots: true,
                // The reserved name of the surrounding OS's loopback, dialed with no DNS lookup.
                dns_overrides: host_loopback_overrides(),
                ..MitmConfig::default()
            },
            capabilities,
            // The box every request is judged as, taken from the root this process opened.
            telemetry::EgressDecisionInterceptor::over_reporting(
                egress_policy,
                Arc::clone(&recorder),
                Arc::clone(&catalogs),
                Arc::clone(&coordinator),
            ),
            Box::new(telemetry::EgressDecisionRecorder::over(Arc::clone(
                &recorder,
            ))),
            Some(&trust_certificate),
        )
        .map_err(BoxError::from)?;
        if let Some(roots) = proxy.upstream_host_roots() {
            ::diagnostics::diag!(
                B0204,
                "the egress gateway also trusts {} root certificates from this \
                 host's trust store for upstream servers ({} ignored)",
                roots.added,
                roots.ignored
            );
            for error in &roots.errors {
                ::diagnostics::diag!(B0205, "reading the host's trust store: {error}");
            }
        }
        let proxy_port = proxy
            .port()
            .ok_or_else(|| BoxError::from(DaemonError::NoProxyPort))?;
        require_no_private_key(root, &trust)?;
        let trust_bundle = proxy
            .intercept_ca_path()
            .map(|path| -> Result<TrustBundle, BoxError> {
                Ok(TrustBundle {
                    path: path.to_path_buf(),
                    opened: Arc::clone(&trust_certificate),
                    pem: Arc::new(crate::run::contain::boundary::read_certificate_bundle(
                        path,
                        &trust_certificate,
                    )?),
                })
            })
            .transpose()?;

        // Route the hosted Shell's outbound HTTP through this box's own gateway, so a Shell
        // `curl` meets the same `net:connect`/`http:request` policy the workload's traffic does.
        // The gateway binds TCP loopback, so the target is a `127.0.0.1:{port}`
        // proxy the Shell's reqwest client reaches natively; the CA is the gateway's intercept
        // certificate. With no interception CA there is nothing to trust, so the Shell's network
        // stays off — a fail-closed refusal, never a direct dial around the gateway.
        let egress = trust_bundle.as_ref().map(|bundle| EgressRouting {
            // The target carries this run's caller token, which the gateway requires.
            proxy_target: caller.proxy_url(proxy_port),
            ca_pem: Arc::clone(&bundle.pem),
        });

        // The broker after the proxy, and both before the record is published: a reader that saw
        // the record before the broker bound would learn a port for a socket that does not exist,
        let discovery = DiscoveryRegistryHost::start_with_coordinator(
            &record.mcp,
            catalogs,
            Arc::clone(&coordinator),
        )
        .map_err(|source| crate::error::McpDiscoveryError::Thread { source })?;
        // Built before the broker starts, because the broker's host-binary seam runs a leaf box
        // from these exact inputs — the same attachment the agent workload uses.
        let attachment = Attachment {
            proxy_port,
            caller,
            telemetry_port,
            trust_bundle,
            phantoms: workload_environment,
            #[cfg(target_os = "macos")]
            run_mark,
        };
        let launched = |server: &crate::record::config::mcp::McpServer| match record
            .contained_mcp
            .get(&server.name)
        {
            Some(contained) => crate::run::contain::boundary::environment::expanded_arguments(
                &contained.spec,
                &attachment,
            )
            .ok(),
            None => Some(server.arguments().to_vec()),
        };
        crate::record::config::mcp::refuse_a_shared_command(&record.mcp, launched)?;
        crate::record::config::mcp::refuse_overlapping_wildcard_commands(&record.mcp, launched)?;
        // Every process table's lists, judged once, before any of them spawns.
        let approved = Arc::new(ApprovedReach::judge_with(
            record,
            protected_sources,
            commands,
        )?);
        let broker_listener = BrokerHost::bind(root)?;
        #[cfg(all(target_os = "macos", feature = "native-filesystem-policy"))]
        let monitor_required = record.experimental_features.native_filesystem_policy;
        #[cfg(all(target_os = "linux", feature = "native-filesystem-policy"))]
        let monitor_required = super::native_enforcement::selected(record);
        #[cfg(any(
            all(target_os = "macos", feature = "native-filesystem-policy"),
            all(target_os = "linux", feature = "native-filesystem-policy")
        ))]
        let file_monitor = if monitor_required {
            Some(super::native_enforcement::FileMonitor::start(
                Arc::clone(&policy),
                Arc::clone(&recorder),
                root.name(),
                root.operator_home()
                    .expect("the box records its operator home"),
                coordinator_fatal_sender.clone(),
                #[cfg(all(target_os = "linux", feature = "native-filesystem-policy"))]
                entry_guard,
            )?)
        } else {
            None
        };
        // The host-binary seam: a command the Shell does not implement runs in the
        // boundary of the tool the invocation selects, not as an uncontained child.
        let host_spawner = Some(tool_spawner(
            Site {
                attachment: &attachment,
                layout: root,
                stored: record,
                protected_sources,
            },
            Arc::clone(&approved),
            workspace.to_path_buf(),
            Arc::clone(&recorder),
            #[cfg(any(
                all(target_os = "macos", feature = "native-filesystem-policy"),
                all(target_os = "linux", feature = "native-filesystem-policy")
            ))]
            file_monitor.as_ref().map(|monitor| monitor.registration()),
        ));
        // Every stdio MCP server is started contained, as a streaming leaf, through the same inputs.
        // Built only when the box declares at least one stdio server, so a box with none carries no
        // launcher.
        let mcp_leaf_launcher = (!record.contained_mcp.is_empty()).then(|| {
            Arc::new(McpLeafLauncher::new(
                attachment.clone(),
                root.clone(),
                record.clone(),
                Arc::clone(&approved),
                protected_sources.to_vec(),
                workspace.to_path_buf(),
                None,
                #[cfg(any(
                    all(target_os = "macos", feature = "native-filesystem-policy"),
                    all(target_os = "linux", feature = "native-filesystem-policy")
                ))]
                file_monitor.as_ref().map(|monitor| monitor.registration()),
            ))
        });
        let broker = BrokerHost::start(
            broker_listener,
            root,
            record,
            workspace,
            home,
            Arc::clone(&policy),
            discovery.registry(),
            egress,
            &attachment.phantoms,
            Arc::clone(&recorder),
            host_spawner,
            mcp_leaf_launcher,
            protected_sources,
            std::sync::Arc::clone(approved.commands()),
            std::sync::Arc::clone(approved.installation()),
            approved.hosted_mount_roots(),
        )?;
        BoxLive::publish(root, proxy_port)?;
        let published = PublishedRecord(root.clone());
        *RUNNING_POLICY
            .lock()
            .unwrap_or_else(|error| error.into_inner()) =
            Some((policy, Arc::clone(&collector), record.enforcement));
        Ok(Self {
            discovery: Some(discovery),
            broker: Some(broker),
            #[cfg(any(
                all(target_os = "macos", feature = "native-filesystem-policy"),
                all(target_os = "linux", feature = "native-filesystem-policy")
            ))]
            _file_monitor: file_monitor,
            coordinator_fatal,
            _proxy: Some(proxy),
            _history_flusher: Some(history_flusher),
            #[cfg(test)]
            history_test_failure: None,
            #[cfg(target_os = "macos")]
            end_limit: END_LIMIT,
            _collector: collector,
            attachment,
            approved,
            _record: published,
            _owned: owned,
        })
    }

    /// Open the authority for this box, over its own stored text and nothing else.
    #[cfg(test)]
    fn open_authority(root: &BoxRoot) -> Result<Arc<PolicyEngine>, BoxError> {
        let mut sources = Vec::new();
        if let Some(text) = root.read_policy()? {
            sources.push(policy::Policy {
                origin: root.policy(),
                text,
            });
        }
        Self::prepare_policy(
            root,
            &policy::Operator::unanchored(),
            sources,
            policy::ToolGrammars::default(),
            crate::record::config::Enforcement::Enforce,
        )
        .map(Arc::new)
    }

    /// What this run's boundary reads.
    pub(crate) fn attachment(&self) -> &Attachment {
        &self.attachment
    }

    /// The filesystem reach this run judged for every process table.
    pub(crate) fn approved(&self) -> &ApprovedReach {
        &self.approved
    }

    /// End every program of this run, and call `ended` when a signal may end the box again.
    fn end_programs(&mut self, ended: impl FnOnce()) -> Result<(), BoxError> {
        // On Linux they end with their process namespaces.
        #[cfg(target_os = "macos")]
        if let Some(broker) = &mut self.broker {
            let (mark, limit) = (self.attachment.run_mark, self.end_limit);
            // The broker starts every tool and MCP server, and ends each with a grace of its own. One that
            // still runs a script at the limit starts nothing after this.
            if let Some(discovery) = &self.discovery {
                discovery.close();
            }
            let stopped = broker.stop_within(limit);
            let mut programs = end_outlived(mark, limit, ended);
            if !stopped {
                drop(self.broker.take());
                drop(self.discovery.take());
                programs = with_shutdown(programs, end_outlived(mark, limit, || {}));
            }
            return programs;
        }
        ended();
        Ok(())
    }

    /// End the run's programs, call `programs_ended`, before which a signal must not end the box, and stop
    /// every event producer before the final history flush.
    pub(crate) fn shutdown(&mut self, programs_ended: impl FnOnce()) -> Result<(), BoxError> {
        *RUNNING_POLICY
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = None;
        let programs = self.end_programs(programs_ended);
        if let Some(discovery) = &self.discovery {
            discovery.close();
        }
        drop(self.broker.take());
        drop(self.discovery.take());
        let native = self.stop_native();
        drop(self._proxy.take());
        let history = match self._history_flusher.take() {
            Some(flusher) if native.is_ok() && !std::thread::panicking() => flusher
                .shutdown()
                .map(|_| ())
                .map_err(|error| crate::error::Internal::HistoryFlush(error).into()),
            Some(flusher) => flusher
                .stop()
                .map(|_| ())
                .map_err(|error| crate::error::Internal::HistoryFlush(error).into()),
            None => Ok(()),
        };
        #[cfg(test)]
        let history = with_shutdown(
            history,
            match self.history_test_failure.take() {
                Some((_, reason)) => {
                    Err(policy::PolicyError::Evaluation(reason.to_string()).into())
                }
                None => Ok(()),
            },
        );
        with_shutdown(programs, with_shutdown(native, history))
    }

    /// `launched`, for the moment that the agent runs as process `agent`, after a check that the box finds
    /// the run's mark on it; a miss ends the run at once, because the end of the run could find nothing.
    #[cfg(target_os = "macos")]
    pub(crate) fn with_mark_check(
        &self,
        agent: u32,
        launched: impl FnOnce() + Send + 'static,
    ) -> impl FnOnce() + Send + 'static {
        let mark = self.attachment.run_mark;
        let registry = self.discovery.as_ref().map(|host| host.registry());
        move || {
            if let Err(source) = mark.require_on(agent)
                && let Some(registry) = registry
            {
                registry.fatal(crate::error::SuperviseError::Outlived { source }.into());
            }
            launched();
        }
    }

    fn stop_native(&mut self) -> Result<(), BoxError> {
        #[cfg(any(
            all(target_os = "macos", feature = "native-filesystem-policy"),
            all(target_os = "linux", feature = "native-filesystem-policy")
        ))]
        if let Some(mut monitor) = self._file_monitor.take() {
            monitor.stop()?;
        }
        Ok(())
    }

    /// Wait until this box's broker stops, and answer why.
    pub(crate) async fn stopped(&mut self) -> BoxError {
        let discovery = self
            .discovery
            .as_mut()
            .expect("the discovery registry exists while the box is hosted");
        let broker = self
            .broker
            .as_mut()
            .expect("the broker exists while the box is hosted");
        let history = self
            ._history_flusher
            .as_ref()
            .expect("the history worker exists while the box is hosted");
        let history_failure = history_failed(|| {
            #[cfg(test)]
            if let Some((true, reason)) = self.history_test_failure {
                return policy::HistoryFlushSnapshot {
                    failures: 1,
                    last_error: Some(reason.to_string()),
                    ..Default::default()
                };
            }
            history.snapshot()
        });
        tokio::select! {
            failure = discovery.stopped() => failure,
            failure = broker.stopped() => failure,
            failure = history_failure => failure,
            failure = self.coordinator_fatal.recv() =>
                failure.unwrap_or_else(|| crate::error::McpDiscoveryError::NoOutcome.into()),
        }
    }
}

/// How long the programs of one box may take to end.
#[cfg(target_os = "macos")]
pub(crate) const END_LIMIT: std::time::Duration = std::time::Duration::from_secs(2);

/// End each program whose sandbox carries `mark`, once the process groups of its box are gone, call `ended`,
/// and name the programs to the operator, which can wait for as long as nobody reads stderr.
#[cfg(target_os = "macos")]
pub(crate) fn end_outlived(
    mark: containment::RunMark,
    limit: std::time::Duration,
    ended: impl FnOnce(),
) -> Result<(), BoxError> {
    let programs = mark.end_processes(limit);
    ended();
    let programs = programs.map_err(|source| crate::error::SuperviseError::Outlived { source })?;
    if !programs.is_empty() {
        ::diagnostics::diag!(B1009, "{}", outlived_note(&programs));
    }
    Ok(())
}

/// The note for the programs in `ended`: how many of each name the box had to end.
#[cfg(target_os = "macos")]
fn outlived_note(ended: &std::collections::BTreeMap<String, usize>) -> String {
    /// How many program names one note states.
    const NAMES: usize = 5;

    let total: usize = ended.values().sum();
    // The workload chooses the names, so each is quoted, with its control characters escaped.
    let mut names: Vec<String> = ended
        .iter()
        .take(NAMES)
        .map(|(name, count)| match count {
            1 => format!("{name:?}"),
            count => format!("{name:?} ({count})"),
        })
        .collect();
    if ended.len() > NAMES {
        names.push(format!("and {} more", ended.len() - NAMES));
    }
    let programs = if total == 1 {
        "program that was"
    } else {
        "programs that were"
    };
    format!(
        "box stopped {total} {programs} still running when the run ended: {}. To keep a program \
         running, start it outside the box",
        names.join(", ")
    )
}

/// Refuse the grammar on `[tool.<label>]` unless its `program`, found on `search_path`, is the file
/// that `command` opened.
fn program_finds_command(
    label: &str,
    program: &str,
    command: &crate::run::commands::ConfiguredCommand,
    search_path: &std::ffi::OsStr,
) -> Result<(), ConfigError> {
    use std::os::unix::fs::MetadataExt as _;
    let identity = |metadata: std::fs::Metadata| (metadata.dev(), metadata.ino());
    let found = crate::run::contain::executable::find_on(program, search_path);
    let reached = found
        .as_deref()
        .and_then(|path| std::fs::metadata(path).ok())
        .map(identity);
    if reached.is_some() && reached == command.opened().metadata().ok().map(identity) {
        return Ok(());
    }
    let finds = match &found {
        Some(path) => format!(
            "finds {}",
            std::fs::canonicalize(path)
                .unwrap_or_else(|_| path.clone())
                .display()
        ),
        None => "finds no program by that name".to_string(),
    };
    Err(ConfigError::Process {
        table: format!("[tool.{label}]"),
        reason: format!(
            "`{}.program` is {program:?}, and `PATH` {finds}, but `command` runs {}; a grammar \
             reads only the program its own tool runs, so set `program` to the name that finds \
             that file on `PATH`, or move the grammar to the tool that runs {program:?}",
            crate::record::config::grammar::grammar_key(label),
            command.path().display(),
        ),
    })
}

impl Drop for HostedBox {
    fn drop(&mut self) {
        if let Err(error) = self.shutdown(|| {}) {
            ::diagnostics::diag!(B1001, "shutdown failed: {error}");
        }
    }
}

/// Preserve the run's failure and any additional shutdown failure.
pub(crate) fn with_shutdown<T>(
    outcome: Result<T, BoxError>,
    shutdown: Result<(), BoxError>,
) -> Result<T, BoxError> {
    match (outcome, shutdown) {
        (result, Ok(())) => result,
        (Ok(_), Err(error)) => Err(error),
        (Err(outcome), Err(shutdown)) => Err(crate::error::SuperviseError::AlsoShutdown {
            outcome: Box::new(outcome),
            shutdown: Box::new(shutdown),
        }
        .into()),
    }
}

async fn history_failed(snapshot: impl Fn() -> policy::HistoryFlushSnapshot) -> BoxError {
    loop {
        let state = snapshot();
        if let Some(error) = state.last_error {
            return crate::error::Internal::HistoryFlush(policy::PolicyError::Evaluation(format!(
                "history flush failed {} time(s): {error}",
                state.failures
            )))
            .into();
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// The gateway's fixed address map, which sends the reserved loopback name to `127.0.0.1` alone.
fn host_loopback_overrides() -> Vec<(String, std::net::IpAddr)> {
    // Policy decides the name before the map applies, and `127.0.0.1` after it
    // (docs/design/decisions.md#host-box-internal-names-the-surrounding-oss-loopback).
    vec![(
        crate::record::config::egress::HOST_LOOPBACK_NAME.to_string(),
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
    )]
}

/// The PEM label that marks key material, whatever the file is called.
const PRIVATE_KEY_LABEL: &[u8] = b"PRIVATE KEY";

/// Refuse to serve when the workload-readable trust directory holds key material.
fn require_no_private_key(root: &BoxRoot, trust: &Path) -> Result<(), BoxError> {
    let entries = root.directory_entry_names(trust)?;
    for entry in entries {
        let path = trust.join(entry);
        // **An unreadable entry is refused, not skipped.** This directory is a read grant for the
        // workload, so a file whose bytes the box cannot inspect is a file it cannot clear.
        let bytes = root.read_bytes(&path)?;
        // Searched as bytes. `from_utf8_lossy` allocates a full replacement copy of anything that
        // is not valid UTF-8, and a DER file costs up to three times its size that way.
        if bytes
            .windows(PRIVATE_KEY_LABEL.len())
            .any(|w| w == PRIVATE_KEY_LABEL)
        {
            return Err(DaemonError::Refused {
                reason: format!(
                    "{} holds a private key, and that directory is granted read to the \
                     workload; the ephemeral certificate authority's key must stay in memory",
                    path.display()
                ),
            }
            .into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_name_maps_to_ipv4_loopback() {
        assert_eq!(
            host_loopback_overrides(),
            vec![(
                "host.box.internal".to_string(),
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
            )]
        );
    }

    #[test]
    fn an_uninspectable_trust_directory_is_refused() {
        let home = tempfile::tempdir().expect("operator home");
        let root = crate::record::layout::testing::box_root(home.path(), "trust-inspection");
        let trust = root.trust_directory();
        require_no_private_key(&root, &trust).expect("empty trust directory is inspectable");
        std::fs::remove_dir(&trust).expect("remove trust directory");
        require_no_private_key(&root, &trust).expect_err("missing trust directory is refused");
    }

    /// A record declaring every server named, so each gets an alias.
    fn record_with_mcp(root: &BoxRoot, mcp: Vec<crate::record::config::mcp::McpServer>) -> Record {
        Record {
            enforcement: Default::default(),
            version: crate::record::config::RECORD_VERSION,
            experimental_features: Default::default(),
            file_attributes: false,
            monty: true,
            gateway: Default::default(),
            limits: Default::default(),
            box_id: root.name().to_string(),
            box_dir: root.root().to_path_buf(),
            name: "codex".to_string(),
            policy: None,
            agent: Some(ProcessSpec {
                file_watching: false,
                mach: Default::default(),
                native_filesystem_policy: None,
                command: vec!["/bin/sh".to_string()],
                workspace: None,
                env: Default::default(),
                filesystem: Default::default(),
                network: None,
                grammar: None,
                ingress: Vec::new(),
            }),
            tool: Default::default(),
            egress: Default::default(),
            remote_mcp: Default::default(),
            mcp,
            contained_mcp: Default::default(),
            telemetry: Default::default(),
            secret_source: Default::default(),
        }
    }

    /// A record whose one `[tool.git]` runs `program` and carries a grammar with `status` and `push`.
    fn grammar_record(root: &BoxRoot, program: &Path) -> Record {
        let mut record = record_with_mcp(root, Vec::new());
        record.experimental_features.tool_grammars = true;
        let spec: ProcessSpec = toml::from_str(&format!(
            "command = [{:?}]\n[grammar]\nformat = 1\nversion = 1\nname = \"git\"\n\
             program = \"git\"\n[grammar.shell.status]\nusage = \"git status\"\n\
             [grammar.shell.push]\nusage = \"git push [<remote>]\"\n",
            program.display().to_string()
        ))
        .expect("the tool parses");
        record.tool.insert("git".to_string(), spec);
        record
    }

    /// The engine a run opens over `record` and `text`, bound as `run` binds it, with each tool's
    /// directory on the search path.
    fn bound_engine(
        root: &BoxRoot,
        record: &Record,
        commands: &ConfiguredCommands,
        text: &str,
    ) -> Arc<PolicyEngine> {
        let search_path = std::env::join_paths(
            record
                .tool
                .values()
                .filter_map(|spec| Path::new(spec.program()).parent()),
        )
        .expect("the search path joins");
        Arc::new(bind_on(root, record, commands, text, &search_path).expect("the tools bind"))
    }

    /// The engine a run opens over `record` and `text`, bound against `search_path`.
    fn bind_on(
        root: &BoxRoot,
        record: &Record,
        commands: &ConfiguredCommands,
        text: &str,
        search_path: &std::ffi::OsStr,
    ) -> Result<PolicyEngine, BoxError> {
        let grammars =
            crate::record::config::grammar::tool_grammars(&record.tool).expect("the grammar loads");
        let engine = HostedBox::prepare_policy(
            root,
            &policy::Operator::unanchored(),
            vec![policy::Policy {
                origin: root.policy(),
                text: text.to_string(),
            }],
            grammars,
            crate::record::config::Enforcement::Enforce,
        )
        .expect("the policy opens");
        HostedBox::bind_tool_grammars(engine, record, commands, search_path)
    }

    /// `home/lib/npm-cli.js`, at its canonical path, with a link `home/bin/npm` to it.
    fn linked_npm(home: &Path) -> PathBuf {
        let library = home.join("lib");
        let bin = home.join("bin");
        std::fs::create_dir_all(&library).expect("a library directory");
        std::fs::create_dir_all(&bin).expect("a bin directory");
        let file = library.join("npm-cli.js");
        install_program(&file);
        std::os::unix::fs::symlink("../lib/npm-cli.js", bin.join("npm")).expect("the npm link");
        file.canonicalize().expect("the file resolves")
    }

    /// A record whose one `[tool.npm]` runs `program` and carries an npm grammar with `install`.
    fn npm_record(root: &BoxRoot, program: &Path) -> Record {
        let mut record = record_with_mcp(root, Vec::new());
        record.experimental_features.tool_grammars = true;
        let spec: ProcessSpec = toml::from_str(&format!(
            "command = [{:?}]\n[grammar]\nformat = 1\nversion = 1\nname = \"npm\"\n\
             program = \"npm\"\n[grammar.shell.install]\nusage = \"npm install\"\n",
            program.display().to_string()
        ))
        .expect("the tool parses");
        record.tool.insert("npm".to_string(), spec);
        record
    }

    #[tokio::test]
    async fn a_grammar_binds_under_its_program_when_the_command_names_the_linked_file() {
        let home = tempfile::tempdir().expect("operator home");
        let root = crate::record::layout::testing::box_root(home.path(), "grammar-linked");
        let file = linked_npm(home.path());
        let record = npm_record(&root, &file);
        let commands = ConfiguredCommands::load(&record).expect("the commands load");
        let engine = bind_on(
            &root,
            &record,
            &commands,
            r#"permit (principal, action == Box::Action::"shell:spawn", resource);"#,
            home.path().join("bin").as_os_str(),
        )
        .expect("`npm` on the search path finds the tool's file");
        let path = file.display().to_string();

        let capture = telemetry::ObservationCapture::begin();
        let refused = spawned_as(&Arc::new(engine), "npm", &path, &["install"])
            .await
            .expect_err("no rule permits the install, and `shell:spawn` does not decide it");
        let decided = capture.last().expect("the engine decided the spawn");
        assert_eq!(decided.action(), r#"Tool::npm::Action::"install""#);
        assert!(refused.contains("[default-deny]"), "{refused}");
    }

    #[test]
    fn a_grammar_whose_program_finds_another_file_is_refused() {
        let home = tempfile::tempdir().expect("operator home");
        let root = crate::record::layout::testing::box_root(home.path(), "grammar-other");
        let gh = home.path().join("gh");
        install_program(&gh);
        install_program(&home.path().join("git"));
        let gh = gh.canonicalize().expect("gh resolves");
        let mut record = grammar_record(&root, &gh);
        let spec = record.tool.remove("git").expect("the git tool");
        record.tool.insert("gh".to_string(), spec);
        let commands = ConfiguredCommands::load(&record).expect("the commands load");

        let refusal = bind_on(&root, &record, &commands, "", home.path().as_os_str())
            .expect_err("`git` finds another file than the tool runs")
            .to_string();

        let git = home
            .path()
            .join("git")
            .canonicalize()
            .expect("git resolves");
        assert_eq!(
            refusal,
            format!(
                "invalid `[tool.gh]` table: `tool.gh.grammar.program` is \"git\", and `PATH` \
                 finds {}, but `command` runs {}; a grammar reads only the program its own tool \
                 runs, so set `program` to the name that finds that file on `PATH`, or move the \
                 grammar to the tool that runs \"git\"",
                git.display(),
                gh.display()
            )
        );
    }

    #[test]
    fn a_grammar_whose_command_calls_its_program_binds_when_another_file_is_first_on_path() {
        let home = tempfile::tempdir().expect("operator home");
        let root = crate::record::layout::testing::box_root(home.path(), "grammar-shadowed");
        let brew = home.path().join("brew");
        let system = home.path().join("system");
        std::fs::create_dir(&brew).expect("a first directory");
        std::fs::create_dir(&system).expect("a second directory");
        install_program(&brew.join("git"));
        install_program(&system.join("git"));
        let git = system.join("git").canonicalize().expect("git resolves");
        let record = grammar_record(&root, &git);
        let commands = ConfiguredCommands::load(&record).expect("the commands load");
        let search_path = std::env::join_paths([&brew, &system]).expect("the search path joins");

        bind_on(&root, &record, &commands, "", &search_path)
            .expect("a command that calls `git` binds, whatever `PATH` finds first");
    }

    #[test]
    fn a_grammar_whose_program_finds_nothing_is_refused() {
        let home = tempfile::tempdir().expect("operator home");
        let root = crate::record::layout::testing::box_root(home.path(), "grammar-absent");
        let file = linked_npm(home.path());
        let record = npm_record(&root, &file);
        let commands = ConfiguredCommands::load(&record).expect("the commands load");

        let refusal = bind_on(
            &root,
            &record,
            &commands,
            "",
            home.path().join("lib").as_os_str(),
        )
        .expect_err("no `npm` is on the search path")
        .to_string();

        assert!(
            refusal.starts_with(
                "invalid `[tool.npm]` table: `tool.npm.grammar.program` is \"npm\", and `PATH` \
                 finds no program by that name, but `command` runs "
            ),
            "{refusal}"
        );
    }

    async fn spawned(
        engine: &Arc<PolicyEngine>,
        program_path: &str,
        args: &[&str],
    ) -> Result<(), String> {
        spawned_as(engine, "git", program_path, args).await
    }

    async fn spawned_as(
        engine: &Arc<PolicyEngine>,
        program: &str,
        program_path: &str,
        args: &[&str],
    ) -> Result<(), String> {
        let args: Vec<String> = args.iter().map(ToString::to_string).collect();
        policy::ShellPolicyInterceptor::into_handle(
            Arc::clone(engine),
            Principal::agent(),
            GovernedBox::assigned("codex"),
        )
        .intercept(&box_shell::EffectAttempt::ShellSpawn {
            command: program,
            program,
            program_path,
            args: &args,
            literal: &[],
            cwd: "/",
        })
        .await
        .map(drop)
        .map_err(|error| error.to_string())
    }

    #[tokio::test]
    async fn binding_decides_a_declared_tool_as_its_grammar_action() {
        let home = tempfile::tempdir().expect("operator home");
        let root = crate::record::layout::testing::box_root(home.path(), "grammar-binding");
        let program = home.path().join("git");
        install_program(&program);
        let program = program.canonicalize().expect("the program resolves");
        let path = program.display().to_string();
        let record = grammar_record(&root, &program);
        let commands = ConfiguredCommands::load(&record).expect("the commands load");
        let engine = bound_engine(
            &root,
            &record,
            &commands,
            r#"permit (principal, action == Tool::git::Action::"status", resource);
               permit (principal, action == Box::Action::"shell:spawn", resource);"#,
        );

        spawned(&engine, &path, &["status"])
            .await
            .expect("the grammar action permit admits the spawn");
        let capture = telemetry::ObservationCapture::begin();
        let refused = spawned(&engine, &path, &["push", "origin"])
            .await
            .expect_err("no rule permits the push, and `shell:spawn` does not decide it");
        let decided = capture.last().expect("the engine decided the spawn");
        assert_eq!(decided.action(), r#"Tool::git::Action::"push""#);
        assert!(
            refused.starts_with("policy denied this operation on 'git' [default-deny]"),
            "{refused}"
        );
    }

    #[tokio::test]
    async fn binding_uses_the_file_the_run_opened_and_not_what_its_path_holds_later() {
        let home = tempfile::tempdir().expect("operator home");
        let root = crate::record::layout::testing::box_root(home.path(), "grammar-identity");
        let program = home.path().join("git");
        install_program(&program);
        let program = program.canonicalize().expect("the program resolves");
        let record = grammar_record(&root, &program);
        let commands = ConfiguredCommands::load(&record).expect("the commands load");
        let kept = home.path().join("kept");
        std::fs::create_dir(&kept).expect("a directory for the opened file");
        std::fs::hard_link(&program, kept.join("git")).expect("the opened file keeps a name");
        let staged = home.path().join("git.new");
        install_program(&staged);
        std::fs::rename(&staged, &program)
            .expect("the program is replaced after the run opened it");

        let engine = Arc::new(
            bind_on(
                &root,
                &record,
                &commands,
                "permit (principal, action, resource);",
                kept.as_os_str(),
            )
            .expect("`git` on the search path finds the opened file"),
        );

        let refused = spawned(&engine, &program.display().to_string(), &["status"])
            .await
            .expect_err("the file at the path is not the file the run approved");
        assert!(refused.contains("[tool-grammar]"), "{refused}");
    }

    #[tokio::test]
    async fn an_mcp_server_that_shares_a_bound_file_is_declared_for_its_own_start_alone() {
        let home = tempfile::tempdir().expect("operator home");
        let root = crate::record::layout::testing::box_root(home.path(), "grammar-mcp");
        let program = home.path().join("git");
        install_program(&program);
        let program = program.canonicalize().expect("the program resolves");
        let server = home.path().join("git-mcp");
        std::os::unix::fs::symlink(&program, &server).expect("a second name for the file");
        let mut record = grammar_record(&root, &program);
        record.contained_mcp.insert(
            "git-mcp".to_string(),
            crate::record::config::process::ContainedMcp {
                spec: toml::from_str(&format!("command = [{:?}]\n", server.display().to_string()))
                    .expect("the server parses"),
            },
        );
        let commands = ConfiguredCommands::load(&record).expect("the commands load");
        let engine = bound_engine(
            &root,
            &record,
            &commands,
            r#"permit (principal, action == Box::Action::"shell:spawn", resource);"#,
        );

        let args: Vec<String> = Vec::new();
        let started = policy::ShellPolicyInterceptor::into_server_start_handle(
            Arc::clone(&engine),
            Principal::agent(),
            GovernedBox::assigned("codex"),
            None,
            Default::default(),
        )
        .intercept(&box_shell::EffectAttempt::ShellSpawn {
            command: "git-mcp",
            program: &server.display().to_string(),
            program_path: &program.display().to_string(),
            args: &args,
            literal: &[],
            cwd: "/",
        })
        .await
        .map(drop)
        .map_err(|error| error.to_string());

        assert_eq!(
            started,
            Ok(()),
            "no grammar binds the server's name, so `shell:spawn` decides the start"
        );
        let by_the_agent = policy::ShellPolicyInterceptor::into_handle(
            Arc::clone(&engine),
            Principal::agent(),
            GovernedBox::assigned("codex"),
        )
        .intercept(&box_shell::EffectAttempt::ShellSpawn {
            command: "git-mcp",
            program: &server.display().to_string(),
            program_path: &program.display().to_string(),
            args: &args,
            literal: &[],
            cwd: "/",
        })
        .await
        .map(drop)
        .map_err(|error| error.to_string());
        assert!(
            by_the_agent
                .as_ref()
                .is_err_and(|refused| refused.contains("[tool-grammar]")),
            "the agent cannot use the server's name to leave the grammar: {by_the_agent:?}"
        );
        assert!(
            spawned(&engine, &program.display().to_string(), &["push"])
                .await
                .is_err_and(|refused| refused.contains("[default-deny]")),
            "the declared name keeps its grammar, and `shell:spawn` does not decide it"
        );
    }

    #[tokio::test]
    async fn an_mcp_server_that_a_grammar_binds_starts_when_its_file_has_several_names() {
        let home = tempfile::tempdir().expect("operator home");
        let root = crate::record::layout::testing::box_root(home.path(), "grammar-mcp-names");
        let program = home.path().join("git");
        install_program(&program);
        let program = program.canonicalize().expect("the program resolves");
        let shared = home.path().join("shared");
        std::fs::create_dir(&shared).expect("a second directory");
        let server = shared.join("git");
        install_program(&server);
        let make = shared.join("make");
        std::fs::hard_link(&server, &make).expect("a second name");
        let mut record = grammar_record(&root, &program);
        record.contained_mcp.insert(
            "repo".to_string(),
            crate::record::config::process::ContainedMcp {
                spec: toml::from_str(&format!("command = [{:?}]\n", server.display().to_string()))
                    .expect("the server parses"),
            },
        );
        let commands = ConfiguredCommands::load(&record).expect("the commands load");
        let engine = bound_engine(
            &root,
            &record,
            &commands,
            r#"permit (principal, action == Box::Action::"shell:spawn", resource);"#,
        );

        assert!(
            spawned(&engine, &server.display().to_string(), &["push"])
                .await
                .is_err_and(|refused| refused.contains("[default-deny]")),
            "the server's file keeps the grammar under the name `git`"
        );
        assert_eq!(
            spawned_as(&engine, "make", &make.display().to_string(), &["all"]).await,
            Ok(()),
            "another name of the server's file is a `shell:spawn`"
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn hard_linked_tool_names_keep_separate_grammar_and_spawn_decisions() {
        let home = tempfile::tempdir().expect("operator home");
        let root = crate::record::layout::testing::box_root(home.path(), "grammar-linked-tool");
        let program = home.path().join("git");
        install_program(&program);
        let program = program.canonicalize().expect("the program resolves");
        let make = home.path().join("make");
        std::fs::hard_link(&program, &make).expect("a second name for the tool");
        let record = grammar_record(&root, &program);
        let commands = ConfiguredCommands::load(&record).expect("the hard-linked tool loads");
        let engine = bound_engine(
            &root,
            &record,
            &commands,
            r#"permit (principal, action == Tool::git::Action::"status", resource);
               permit (principal, action == Box::Action::"shell:spawn", resource)
               when { context.input.program == "make" };"#,
        );

        spawned(&engine, &program.display().to_string(), &["status"])
            .await
            .expect("the grammar permits git status");
        assert!(
            spawned(&engine, &program.display().to_string(), &["push"])
                .await
                .is_err_and(|refused| refused.contains("[default-deny]")),
            "the second name does not bypass the git grammar"
        );
        assert_eq!(
            spawned_as(&engine, "make", &make.display().to_string(), &["all"]).await,
            Ok(()),
            "the second name uses its shell:spawn permission"
        );
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn a_grammar_on_apples_git_binds_git_and_leaves_its_other_names_to_shell_spawn() {
        let home = tempfile::tempdir().expect("operator home");
        let root = crate::record::layout::testing::box_root(home.path(), "grammar-several");
        let record = grammar_record(&root, Path::new("/usr/bin/git"));
        let commands = ConfiguredCommands::load(&record).expect("/usr/bin/git loads");
        let engine = bound_engine(
            &root,
            &record,
            &commands,
            r#"permit (principal, action == Tool::git::Action::"status", resource);
               permit (principal, action == Box::Action::"shell:spawn", resource)
               when { context.input.program == "make" };"#,
        );

        spawned(&engine, "/usr/bin/git", &["status"])
            .await
            .expect("the grammar action permit admits `git status`");
        assert!(
            spawned(&engine, "/usr/bin/git", &["push"])
                .await
                .is_err_and(|refused| refused.contains("[default-deny]")),
            "no rule permits the push"
        );
        assert_eq!(
            spawned_as(&engine, "make", "/usr/bin/git", &["all"]).await,
            Ok(()),
            "another name of the launcher file is a `shell:spawn`"
        );
    }

    fn install_program(path: &Path) {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::write(path, "#!/bin/sh\nexit 0\n").expect("the program is written");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
            .expect("the program is executable");
    }

    mod missing_server_checks {
        use super::*;
        use std::os::unix::fs::PermissionsExt as _;

        const PERMITS: &str = r#"
            permit (principal, action == Box::Action::"shell:spawn", resource);
            permit (principal, action == Tool::git::Action::"status", resource);
        "#;

        fn fixture() -> (tempfile::TempDir, BoxRoot, Record, PathBuf) {
            let home = tempfile::tempdir().expect("operator home");
            let root = crate::record::layout::testing::box_root(home.path(), "missing-server");
            let trusted = home.path().join("trusted");
            let writable = home.path().join("writable");
            std::fs::create_dir(&trusted).expect("trusted directory");
            std::fs::create_dir(&writable).expect("writable directory");
            let program = trusted.join("git");
            install_program(&program);
            let mut record = grammar_record(&root, &program);
            record.contained_mcp.insert(
                "repo".to_string(),
                crate::record::config::process::ContainedMcp {
                    spec: toml::from_str(&format!(
                        "command = [\"git\"]\n[env]\nPATH = {:?}\n",
                        writable.display().to_string()
                    ))
                    .expect("server with a declared search directory"),
                },
            );
            (home, root, record, writable.join("git"))
        }

        fn bind(root: &BoxRoot, record: &Record, text: &str) -> Arc<PolicyEngine> {
            let commands = ConfiguredCommands::load(record).expect("tool command loads");
            bound_engine(root, record, &commands, text)
        }

        async fn start(
            engine: &Arc<PolicyEngine>,
            spec: &ProcessSpec,
            argument: &str,
        ) -> Result<(), String> {
            let program =
                crate::run::contain::executable::resolve(spec.program(), &spec.search_path())
                    .expect("the requested server resolves");
            let args = vec![argument.to_string()];
            policy::ShellPolicyInterceptor::into_server_start_handle(
                Arc::clone(engine),
                Principal::agent(),
                GovernedBox::assigned("codex"),
                None,
                Default::default(),
            )
            .intercept(&box_shell::EffectAttempt::ShellSpawn {
                command: spec.program(),
                program: spec.program(),
                program_path: &program.granted_path().display().to_string(),
                args: &args,
                literal: &[],
                cwd: "/",
            })
            .await
            .map(drop)
            .map_err(|error| error.to_string())
        }

        #[test]
        fn a_missing_matched_server_keeps_startup_lazy() {
            let (_home, root, record, server) = fixture();
            assert!(!server.exists(), "the server is absent at startup");
            bind(&root, &record, PERMITS);
        }

        #[tokio::test]
        async fn an_unreadable_server_cannot_later_claim_a_grammar_permit() {
            let (_home, root, record, server) = fixture();
            install_program(&server);
            std::fs::set_permissions(&server, std::fs::Permissions::from_mode(0o111))
                .expect("execute-only server");
            let spec = &record.contained_mcp["repo"].spec;
            assert!(
                crate::run::contain::executable::resolve(spec.program(), &spec.search_path())
                    .is_ok(),
                "the unreadable server remains executable"
            );
            assert!(
                crate::record::layout::open_without_following(&server).is_err(),
                "this control requires a server file the test user cannot read"
            );
            let engine = bind(&root, &record, PERMITS);
            std::fs::set_permissions(&server, std::fs::Permissions::from_mode(0o755))
                .expect("the server becomes readable after binding");

            let refused = start(&engine, spec, "status")
                .await
                .expect_err("the server file was never approved");
            assert!(
                refused.contains("tool grammar requires an approved program file"),
                "{refused}"
            );
        }

        #[tokio::test]
        async fn a_new_server_cannot_claim_spawn_or_grammar_permits() {
            let (_home, root, record, server) = fixture();
            assert!(!server.exists(), "the server is absent at startup");
            let engine = bind(&root, &record, PERMITS);
            install_program(&server);

            for argument in ["push", "status"] {
                let refused = start(&engine, &record.contained_mcp["repo"].spec, argument)
                    .await
                    .expect_err("a later file cannot claim either permit");
                assert!(
                    refused.contains("tool grammar requires an approved program file"),
                    "{argument}: {refused}"
                );
            }
        }

        #[tokio::test]
        async fn an_existing_server_keeps_its_grammar_denial() {
            let (_home, root, record, server) = fixture();
            install_program(&server);
            let engine = bind(&root, &record, PERMITS);
            let capture = telemetry::ObservationCapture::begin();

            let refused = start(&engine, &record.contained_mcp["repo"].spec, "push")
                .await
                .expect_err("the general spawn permit does not admit a grammar-denied command");
            assert!(refused.contains("[default-deny]"), "{refused}");
            assert_eq!(
                capture.last().expect("the start was decided").action(),
                r#"Tool::git::Action::"push""#
            );
        }

        #[tokio::test]
        async fn an_existing_server_keeps_its_grammar_permit() {
            let (_home, root, record, server) = fixture();
            install_program(&server);
            let engine = bind(
                &root,
                &record,
                r#"permit (principal, action == Tool::git::Action::"status", resource);"#,
            );
            let capture = telemetry::ObservationCapture::begin();

            start(&engine, &record.contained_mcp["repo"].spec, "status")
                .await
                .expect("the grammar permits status without a general spawn permit");
            assert_eq!(
                capture.last().expect("the start was decided").action(),
                r#"Tool::git::Action::"status""#
            );
        }

        #[tokio::test]
        async fn a_replaced_server_cannot_claim_the_grammar_permit() {
            let (_home, root, record, server) = fixture();
            install_program(&server);
            let engine = bind(&root, &record, PERMITS);
            let replacement = server.with_extension("replacement");
            install_program(&replacement);
            std::fs::rename(&replacement, &server).expect("replace with a different file");

            let refused = start(&engine, &record.contained_mcp["repo"].spec, "status")
                .await
                .expect_err("the replacement cannot claim the approved file's permit");
            assert!(refused.contains("[tool-grammar]"), "{refused}");
        }

        #[tokio::test]
        async fn an_unrelated_missing_server_keeps_lazy_start_and_spawn_permission() {
            let (_home, root, mut record, server) = fixture();
            let server = server.with_file_name("unrelated-server");
            record.contained_mcp.get_mut("repo").unwrap().spec.command[0] =
                "unrelated-server".to_string();
            assert!(
                !server.exists(),
                "the unrelated server is absent at startup"
            );
            let engine = bind(&root, &record, PERMITS);
            install_program(&server);
            let capture = telemetry::ObservationCapture::begin();

            start(&engine, &record.contained_mcp["repo"].spec, "status")
                .await
                .expect("the general spawn permit admits the unrelated server");
            assert_eq!(
                capture.last().expect("the start was decided").action(),
                r#"Box::Action::"shell:spawn""#
            );
        }

        #[tokio::test]
        async fn a_refused_late_server_can_retry_with_an_already_bound_program() {
            let (_home, root, record, server) = fixture();
            let engine = bind(&root, &record, PERMITS);
            install_program(&server);
            let spec = &record.contained_mcp["repo"].spec;
            let refused = start(&engine, spec, "status")
                .await
                .expect_err("the new file has no approved identity");
            assert!(
                refused.contains("tool grammar requires an approved program file"),
                "{refused}"
            );
            let approved = Path::new(record.tool["git"].program());
            let replacement = server.with_extension("approved");
            std::os::unix::fs::symlink(approved, &replacement)
                .expect("the replacement names the approved git file");
            std::fs::rename(&replacement, &server).expect("the server now names the approved file");
            let capture = telemetry::ObservationCapture::begin();

            start(&engine, spec, "status")
                .await
                .expect("the same engine admits a retry with the approved file and called name");
            assert_eq!(
                capture.last().expect("the retry was decided").action(),
                r#"Tool::git::Action::"status""#
            );
        }
    }

    /// The operator home a test root sits under, which is also the agent's workspace here.
    fn workspace_of(root: &BoxRoot) -> PathBuf {
        root.operator_home()
            .expect("the test root has an operator home")
            .to_path_buf()
    }

    fn record(root: &BoxRoot) -> Record {
        record_with_mcp(
            root,
            vec![crate::record::config::mcp::McpServer {
                argument_wildcards: false,
                name: "alpha".to_string(),
                command: vec!["alpha-mcp".to_string()],
            }],
        )
    }

    /// A collector with one file target, for a test that needs an authority rather than a record.
    fn collector(directory: &Path) -> Arc<telemetry::Collector> {
        Arc::new(
            ::telemetry::open(::telemetry::TelemetryConfig::for_box("codex").with_target(
                ::telemetry::Target::new(
                    ::telemetry::TargetKind::File,
                    directory.join("records.jsonl").to_string_lossy(),
                ),
            ))
            .expect("the collector opens"),
        )
    }

    fn open_hosted(operator: &tempfile::TempDir, root: &BoxRoot, record: &Record) -> HostedBox {
        open_hosted_recording(operator, root, record).0
    }

    /// The same box, with the collector handle kept, so a test can drain it and read the file.
    fn open_hosted_recording(
        operator: &tempfile::TempDir,
        root: &BoxRoot,
        record: &Record,
    ) -> (HostedBox, Arc<telemetry::Collector>) {
        let (hosted, collector, _) = open_hosted_with_sources(
            operator,
            root,
            record,
            vec![policy::Policy {
                origin: root.policy(),
                text: r#"permit (principal, action == Box::Action::"mcp:call", resource);
permit (principal, action == Box::Action::"shell:spawn", resource);
permit (principal, action == alpha::Action::"read", resource);"#
                    .to_string(),
            }],
        );
        (hosted, collector)
    }

    fn open_hosted_with_sources(
        operator: &tempfile::TempDir,
        root: &BoxRoot,
        record: &Record,
        sources: Vec<policy::Policy>,
    ) -> (HostedBox, Arc<telemetry::Collector>, Arc<PolicyEngine>) {
        let collector = collector(operator.path());
        let policy = HostedBox::prepare_policy(
            root,
            &policy::Operator::unanchored(),
            sources,
            policy::ToolGrammars::default(),
            crate::record::config::Enforcement::Enforce,
        )
        .map(Arc::new)
        .expect("the staged authority opens");
        let owned = Lock::try_acquire(&root.lock())
            .expect("the lock opens")
            .expect("the lock is free");
        let workspace = workspace_of(root);
        let commands = Arc::new(ConfiguredCommands::load(record).expect("the commands load"));
        let hosted = HostedBox::open(
            root,
            record,
            Arc::clone(&policy),
            commands,
            Arc::clone(&collector),
            None,
            RouteSecrets::none(),
            &[],
            owned,
            &workspace,
            &workspace,
            #[cfg(all(target_os = "linux", feature = "native-filesystem-policy"))]
            None,
        )
        .expect("the box is hosted");
        (hosted, collector, policy)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hosted_idle_timer_flushes_pending_history_without_shutdown() {
        const SOURCE: &str = r#"
permit(principal, action in [Box::Action::"fs:read", Box::Action::"fs:write"], resource);
forbid(principal, action == Box::Action::"fs:write", resource)
when temporal {
    formerly within 1h (Box::Action::"fs:read"::response{
        input.operation: Box::FsReadOperation::"read_content"
    })
};
"#;
        let operator = tempfile::tempdir_in(
            std::env::temp_dir()
                .canonicalize()
                .expect("canonical temporary directory"),
        )
        .expect("operator home");
        let root = crate::record::layout::testing::box_root(operator.path(), "codex");
        let record = record_with_mcp(&root, Vec::new());
        let sources = vec![policy::Policy {
            origin: root.policy(),
            text: SOURCE.to_string(),
        }];
        let file = operator.path().join("read-marker");
        std::fs::write(&file, b"read marker").expect("fixture file");
        let path = policy::PathResolver::over([operator.path().to_path_buf()])
            .expect("resolver")
            .approve_host(&file)
            .expect("read path");
        let governed = policy::GovernedBox::assigned("codex");
        let principal = policy::Principal::agent();
        let allows_write = |authority: &PolicyEngine| {
            authority
                .decide(
                    &governed,
                    &principal,
                    &policy::Request::Fs {
                        path: &path,
                        operation: policy::FsOperation::WriteContent,
                    },
                )
                .0
                .is_allow()
        };
        let recover_copy = |name: &str| {
            let copied = operator.path().join(name);
            std::fs::copy(root.dogwood_database(), &copied).expect("copy the persisted database");
            PolicyEngine::open(sources.clone(), &copied).expect("copied history recovers")
        };
        let (mut hosted, _collector, engine) =
            open_hosted_with_sources(&operator, &root, &record, sources.clone());
        assert!(
            allows_write(&recover_copy("without-read.redb")),
            "the control must allow writes without a recorded read"
        );
        let (verdict, request) = engine.decide(
            &governed,
            &principal,
            &policy::Request::Fs {
                path: &path,
                operation: policy::FsOperation::ReadContent,
            },
        );
        assert!(verdict.is_allow(), "{verdict:?}");
        assert_eq!(
            std::fs::read(&file).expect("permitted read"),
            b"read marker"
        );
        engine
            .record(
                &governed,
                &principal,
                &request.expect("read token"),
                &policy::Outcome::Fs {
                    path: &file,
                    operation: policy::FsOperation::ReadContent,
                    result: policy::FsResult::Completed,
                },
            )
            .expect("read outcome records");
        assert!(
            !allows_write(&engine),
            "the live history must contain the read"
        );

        // Use the worker and persistence settings installed by HostedBox::open.
        let flusher = hosted._history_flusher.as_ref().expect("worker exists");
        // One completion could be in flight. Two ensure a flush started after the read.
        let minimum_successes = flusher.snapshot().successes + 2;
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                let snapshot = flusher.snapshot();
                assert_eq!(snapshot.failures, 0, "{snapshot:?}");
                assert!(snapshot.last_error.is_none(), "{snapshot:?}");
                if snapshot.successes >= minimum_successes {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the hosted timer must complete a flush while submissions are idle");
        assert!(
            !allows_write(&recover_copy("after-idle-timer.redb")),
            "the timer must persist the read while the host and engine remain alive"
        );
        assert!(
            hosted._history_flusher.is_some(),
            "the hosted timer is still owned"
        );
        assert!(
            Arc::strong_count(&engine) > 1,
            "the hosted engine is still shared"
        );
        hosted
            .shutdown(|| {})
            .expect("explicit hosted shutdown succeeds");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hosted_shutdown_flushes_pending_history_without_dropping_the_engine() {
        const SOURCE: &str = r#"
permit(principal, action in [Box::Action::"fs:read", Box::Action::"fs:write"], resource);
forbid(principal, action == Box::Action::"fs:write", resource)
when temporal {
    formerly within 1h (Box::Action::"fs:read"::response{
        input.operation: Box::FsReadOperation::"read_content"
    })
};
"#;
        let operator = tempfile::tempdir_in(
            std::env::temp_dir()
                .canonicalize()
                .expect("canonical temporary directory"),
        )
        .expect("operator home");
        let root = crate::record::layout::testing::box_root(operator.path(), "codex");
        let record = record_with_mcp(&root, Vec::new());
        let sources = vec![policy::Policy {
            origin: root.policy(),
            text: SOURCE.to_string(),
        }];
        let (mut hosted, _collector, engine) =
            open_hosted_with_sources(&operator, &root, &record, sources.clone());
        drop(hosted.discovery.take());
        hosted
            ._history_flusher
            .take()
            .expect("worker exists")
            .shutdown()
            .expect("initial flush");
        let hour = std::time::Duration::from_secs(3600);
        // Delay only the timer. Keep the persistence thresholds selected by HostedBox::open.
        hosted._history_flusher = Some(
            engine
                .start_history_flusher(hour)
                .expect("idle timer starts"),
        );
        let file = operator.path().join("read-marker");
        std::fs::write(&file, b"read marker").expect("fixture file");
        let path = policy::PathResolver::over([operator.path().to_path_buf()])
            .expect("resolver")
            .approve_host(&file)
            .expect("read path");
        let governed = policy::GovernedBox::assigned("codex");
        let principal = policy::Principal::agent();
        let (verdict, request) = engine.decide(
            &governed,
            &principal,
            &policy::Request::Fs {
                path: &path,
                operation: policy::FsOperation::ReadContent,
            },
        );
        assert!(verdict.is_allow(), "{verdict:?}");
        assert_eq!(
            std::fs::read(&file).expect("permitted read"),
            b"read marker"
        );
        // The outcome will be the only pending event until shutdown, regardless of elapsed time.
        engine.flush_history().expect("persist the read request");
        engine
            .record(
                &governed,
                &principal,
                &request.expect("read token"),
                &policy::Outcome::Fs {
                    path: &file,
                    operation: policy::FsOperation::ReadContent,
                    result: policy::FsResult::Completed,
                },
            )
            .expect("read outcome records");
        let allows_write = |authority: &PolicyEngine| {
            authority
                .decide(
                    &governed,
                    &principal,
                    &policy::Request::Fs {
                        path: &path,
                        operation: policy::FsOperation::WriteContent,
                    },
                )
                .0
                .is_allow()
        };
        let recover_copy = |name: &str| {
            let copied = operator.path().join(name);
            std::fs::copy(root.dogwood_database(), &copied).expect("copy the persisted database");
            PolicyEngine::open(sources.clone(), &copied).expect("copied history recovers")
        };
        assert!(
            allows_write(&recover_copy("before.redb")),
            "the control must exclude unflushed history"
        );
        assert_eq!(
            hosted
                ._history_flusher
                .as_ref()
                .expect("worker exists")
                .snapshot()
                .attempts,
            0
        );
        hosted
            .shutdown(|| {})
            .expect("explicit hosted shutdown flushes");
        assert!(
            !allows_write(&recover_copy("after.redb")),
            "shutdown must persist the read before engine Drop"
        );
        assert!(
            !allows_write(&engine),
            "the live history must contain the read"
        );
        assert_eq!(
            Arc::strong_count(&engine),
            1,
            "shutdown must release every producer and timer reference"
        );
        hosted.shutdown(|| {}).expect("shutdown is idempotent");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_reported_history_failure_stops_the_supervised_workload() {
        let workload = supervised_workload_with(HELD_GROUP, 2, |hosted| {
            hosted.history_test_failure = Some((true, "injected periodic history failure"));
        })
        .await;
        let error = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            workload.contained.wait(),
        )
        .await
        .expect("history failure stops the run")
        .expect_err("the run cannot report success");
        assert!(
            error
                .to_string()
                .contains("injected periodic history failure"),
            "{error}"
        );
        assert!(
            processes_exit(&workload.pids).await,
            "history failure must reap all workload processes"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_final_history_failure_overrides_a_successful_workload_exit() {
        let workload = supervised_workload_with(
            r#"printf '%s' "$$" > "$1"; while [ ! -e "$1.finished" ]; do sleep 0.01; done; exit 0"#,
            1,
            |hosted| {
                hosted.history_test_failure = Some((false, "injected final history failure"));
            },
        )
        .await;
        std::fs::write(
            workload
                ._operator
                .path()
                .join("scratch/workload.pids.finished"),
            b"finish",
        )
        .expect("let the workload exit successfully");
        let error = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            workload.contained.wait(),
        )
        .await
        .expect("the run shuts down")
        .expect_err("final history failure must override exit zero");
        assert!(
            error.to_string().contains("injected final history failure"),
            "{error}"
        );
        assert!(
            processes_exit(&workload.pids).await,
            "the workload must be gone"
        );
    }

    /// **A box that does not find its run's mark on the running agent ends the run at once**: here the
    /// agent's sandbox carries another mark, so the end of the run could find no program of it.
    #[cfg(target_os = "macos")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_agent_without_the_runs_mark_ends_the_run_at_its_start() {
        let _supervising = SIGNALS.lock().await;
        let (_operator, root, mut hosted, boundary, _) = workload_boundary("sleep 30");
        hosted.attachment.run_mark = containment::RunMark::draw().expect("another mark");
        let contained = crate::run::contain::supervise::Contained::testing_spawn_contained(
            boundary, &root, hosted,
        )
        .await
        .expect("the agent starts");
        let error = tokio::time::timeout(std::time::Duration::from_secs(20), contained.wait())
            .await
            .expect("the run ends before its agent")
            .expect_err("the run fails");
        assert_eq!(error.code(), ::diagnostics::Code::B1010.into(), "{error}");
        assert!(
            error
                .to_string()
                .contains("which programs belong to the run"),
            "{error}"
        );
    }

    /// A program outside every process group of the run, in a sandbox that carries the run's mark.
    #[cfg(target_os = "macos")]
    fn program_of_the_run(mark: containment::RunMark) -> std::process::Child {
        use std::io::BufRead as _;

        let mark = serde_json::to_string(&mark).expect("the mark");
        let [first, second]: [u64; 2] = serde_json::from_str(&mark).expect("its bits");
        let profile = format!(
            "(version 1)(allow default)(deny mach-lookup)\
             (allow mach-lookup (global-name \"strands-box-{first:016x}{second:016x}\"))"
        );
        let mut program = std::process::Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &profile, "/bin/sh", "-c", "echo ready; exec sleep 20"])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("a program in the run's sandbox");
        let mut said = String::new();
        std::io::BufReader::new(program.stdout.take().expect("its output"))
            .read_line(&mut said)
            .expect("the program is in its sandbox");
        assert_eq!(said, "ready\n");
        program
    }

    /// **A broker that does not stop in time gets a second look after it**, which ends a program whose start
    /// was still under way at the first one, and the run fails when it has no time to see it gone.
    #[cfg(target_os = "macos")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_program_that_starts_late_under_a_slow_broker_ends_with_the_run() {
        let (_operator, _root, mut hosted, _boundary, _pids) = workload_boundary("exit 0");
        hosted.end_limit = std::time::Duration::ZERO;
        let mark = hosted.attachment.run_mark;
        let mut program = None;
        let error = hosted
            .shutdown(|| program = Some(program_of_the_run(mark)))
            .expect_err("the second look has no time either");
        assert_eq!(error.code(), ::diagnostics::Code::B1010.into(), "{error}");
        let mut program = program.expect("the first look is over");
        // A killed child can be collected only a moment after it is gone, and this one sleeps for 20 s.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut ended = None;
        while ended.is_none() && std::time::Instant::now() < deadline {
            ended = program.try_wait().expect("poll the program");
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let _ = program.kill();
        program.wait().expect("the program is collected");
        assert!(ended.is_some(), "the program outlived the shutdown");
    }

    /// **A script that outlasts its run starts no tool**, because a second signal can end the box before
    /// it looks for programs again.
    #[cfg(target_os = "macos")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_script_that_outlasts_its_run_starts_no_tool() {
        let (_operator, _root, mut hosted, _boundary, _pids) = workload_boundary("exit 0");
        let registry = hosted.discovery.as_ref().expect("discovery").registry();
        let tool = crate::run::broker::shell::within(
            telemetry::DecisionRecorder::discarding().request_context(),
            registry,
            Arc::new(|_| {
                Box::pin(async {
                    Ok(box_shell::HostSpawnOutcome {
                        status: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                    })
                })
            }),
        );
        let start = || {
            tool(box_shell::HostSpawn {
                program: PathBuf::from("/usr/bin/true"),
                invoked: PathBuf::from("true"),
                args: Vec::new(),
                cwd: PathBuf::from("/"),
                stdin: None,
            })
        };
        start().await.expect("the script of a live run starts one");
        let mut late = None;
        let shutdown = hosted.shutdown(|| {
            let runtime = tokio::runtime::Handle::current();
            late = Some(tokio::task::block_in_place(|| runtime.block_on(start())));
        });
        shutdown.expect("the run ends");
        let late = late.expect("the programs ended");
        assert!(late.is_err(), "a tool started after the run ended");
    }

    /// **A second signal can end the box again also when a program stays**, because the rest of the shutdown
    /// can wait for long.
    #[cfg(target_os = "macos")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_look_for_programs_still_gives_the_signals_back() {
        let (_operator, _root, mut hosted, _boundary, _pids) = workload_boundary("exit 0");
        hosted.end_limit = std::time::Duration::ZERO;
        let mut left = program_of_the_run(hosted.attachment.run_mark);
        let mut given_back = false;
        let shutdown = hosted.shutdown(|| given_back = true);
        let _ = left.kill();
        left.wait().expect("the program is collected");
        shutdown.expect_err("the look has no time to see it gone");
        assert!(given_back);
    }

    /// **A run that cannot end each program it started fails, although its agent succeeded**: with no
    /// time for a second look, one program in the run's sandbox is still there at the limit.
    #[cfg(target_os = "macos")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_program_left_at_the_end_overrides_a_successful_workload_exit() {
        let mut left = None;
        let workload = supervised_workload_with(
            r#"printf '%s' "$$" > "$1"; while [ ! -e "$1.finished" ]; do sleep 0.01; done; exit 0"#,
            1,
            |hosted| {
                hosted.end_limit = std::time::Duration::ZERO;
                left = Some(program_of_the_run(hosted.attachment.run_mark));
            },
        )
        .await;
        std::fs::write(
            workload
                ._operator
                .path()
                .join("scratch/workload.pids.finished"),
            b"finish",
        )
        .expect("let the workload exit successfully");
        let error = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            workload.contained.wait(),
        )
        .await
        .expect("the run shuts down")
        .expect_err("a program that is left must override exit zero");
        let mut left = left.expect("the program");
        let _ = left.kill();
        left.wait().expect("the program is collected");
        assert_eq!(error.code(), ::diagnostics::Code::B1010.into(), "{error}");
    }

    #[test]
    fn shutdown_keeps_the_original_failure_and_the_history_failure() {
        let error = with_shutdown::<()>(
            Err(policy::PolicyError::Evaluation("original failure".to_string()).into()),
            Err(policy::PolicyError::Evaluation("final history failure".to_string()).into()),
        )
        .expect_err("both failures remain visible");
        let message = error.to_string();
        assert!(
            message.contains("original failure") && message.contains("final history failure"),
            "{message}"
        );
    }

    /// Run in a child process, so the lowered and the raised limit stay out of the test binary.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "run by a_box_without_ingress_raises_its_descriptor_limit"]
    async fn raised_limit_without_ingress_child() {
        use crate::run::descriptor_limit::testing::{lower_soft_limit, soft_limit};

        lower_soft_limit(256);
        let inherited = soft_limit();
        let operator = tempfile::tempdir().expect("operator home");
        let root = crate::record::layout::testing::box_root(operator.path(), "codex");
        let record = record_with_mcp(&root, Vec::new());
        let agent = record.agent.as_ref().expect("the record has an agent");
        assert!(agent.ingress.is_empty(), "the box declares no ingress");

        let _hosted = open_hosted(&operator, &root, &record);
        let held = soft_limit();
        // What `raise` reaches on this host: a second call changes nothing once the box raised it.
        let reachable = crate::run::descriptor_limit::raise().expect("the limit is read");
        if reachable == inherited {
            println!("skipping: the hard limit is {inherited}, so nothing can be raised");
            return;
        }
        assert_eq!(
            held, reachable,
            "the box holds the raised limit once its gateway is up, not the {inherited} it \
             started with"
        );
    }

    /// **A box with no `[[agent.ingress]]` entry raises its open-file limit**, because the gateway
    /// holds descriptors for every connection in flight.
    #[test]
    fn a_box_without_ingress_raises_its_descriptor_limit() {
        crate::run::descriptor_limit::testing::run_child(
            "run::hosted::tests::raised_limit_without_ingress_child",
        );
    }

    /// **Opening the box judges every process table's reach once**, so a tool spawn acts on what
    /// this run approved and a grant that cannot be judged refuses the box before the agent starts.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn opening_the_box_judges_every_process_tables_reach_once() {
        let operator = tempfile::tempdir().expect("operator home");
        let root = crate::record::layout::testing::box_root(operator.path(), "codex");
        let home = operator.path().canonicalize().expect("a canonical home");
        let vendor = home.join("vendor");
        std::fs::create_dir(&vendor).expect("a readable tree");
        let tool = |read: PathBuf| ProcessSpec {
            file_watching: false,
            mach: Default::default(),
            native_filesystem_policy: None,
            command: vec!["/bin/sh".to_string()],
            workspace: None,
            env: Default::default(),
            filesystem: crate::record::config::process::Filesystem {
                read: vec![read],
                ..Default::default()
            },
            network: None,
            grammar: None,
            ingress: Vec::new(),
        };
        let mut record = record(&root);
        record.tool.insert("t".to_string(), tool(vendor.clone()));
        let hosted = crate::test_support::with_operator_home(operator.path(), || {
            open_hosted(&operator, &root, &record)
        });
        let approved = hosted.approved();
        assert!(approved.table("[agent]").is_some());
        let judged = approved.table("[tool.t]").expect("the tool is judged");
        assert_eq!(
            judged
                .grants
                .iter()
                .map(|grant| grant.resolved.clone())
                .collect::<Vec<_>>(),
            vec![vendor.clone()]
        );
        assert!(approved.table("[tool.absent]").is_none());
        drop(hosted);

        record
            .tool
            .insert("u".to_string(), tool(home.join("absent")));
        let collector = collector(operator.path());
        let policy = HostedBox::prepare_policy(
            &root,
            &policy::Operator::unanchored(),
            Vec::new(),
            policy::ToolGrammars::default(),
            crate::record::config::Enforcement::Enforce,
        )
        .map(Arc::new)
        .expect("an empty authority opens");
        let owned = Lock::try_acquire(&root.lock())
            .expect("the lock opens")
            .expect("the lock is free");
        let workspace = workspace_of(&root);
        let refusal = crate::test_support::with_operator_home(operator.path(), || {
            HostedBox::open(
                &root,
                &record,
                policy,
                Arc::new(ConfiguredCommands::load(&record).expect("the commands load")),
                collector,
                None,
                RouteSecrets::none(),
                &[],
                owned,
                &workspace,
                &workspace,
                #[cfg(all(target_os = "linux", feature = "native-filesystem-policy"))]
                None,
            )
        })
        .err()
        .expect("a tool grant that cannot be judged refuses the box")
        .to_string();
        assert!(refusal.contains("[tool.u]"), "{refusal}");
        assert!(refusal.contains("is not there"), "{refusal}");
    }

    /// **A left-out tool's lists are not judged**, so the box opens with no reach for that table,
    /// even when a list names a path that would refuse a tool that is installed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_left_out_tool_brings_no_reach() {
        let operator = tempfile::tempdir().expect("operator home");
        let root = crate::record::layout::testing::box_root(operator.path(), "codex");
        let home = operator.path().canonicalize().expect("a canonical home");
        let mut record = record(&root);
        record.tool.insert(
            "gone".to_string(),
            ProcessSpec {
                file_watching: false,
                mach: Default::default(),
                native_filesystem_policy: None,
                command: vec![home.join("bin/gone").display().to_string()],
                workspace: None,
                env: Default::default(),
                filesystem: crate::record::config::process::Filesystem {
                    read: vec![home.join("absent")],
                    write: vec![home.clone()],
                    ..Default::default()
                },
                network: None,
                grammar: None,
                ingress: Vec::new(),
            },
        );

        let left_out =
            crate::run::commands::leave_out_absent(&mut record).expect("the tool is left out");
        let hosted = crate::test_support::with_operator_home(operator.path(), || {
            open_hosted(&operator, &root, &record)
        });

        assert_eq!(left_out.len(), 1);
        assert!(hosted.approved().table("[agent]").is_some());
        assert!(hosted.approved().table("[tool.gone]").is_none());
        assert!(hosted.approved().commands().get("gone").is_none());
    }

    fn place_aliases(root: &BoxRoot, record: &Record) {
        use std::os::unix::fs::PermissionsExt as _;

        for alias in root.all_aliases(&record.mcp) {
            std::fs::write(&alias, []).expect("the alias placeholder is written");
            std::fs::set_permissions(&alias, std::fs::Permissions::from_mode(0o500))
                .expect("the alias placeholder is executable");
        }
    }

    async fn wait_for_file(path: &Path) -> bool {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !path.is_file() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .is_ok()
    }

    use crate::test_support::{HELD_GROUP, SIGNALS, process_exists, processes_exit, wait_for_pids};

    async fn send_mcp_frame(
        writer: &mut tokio::net::unix::OwnedWriteHalf,
        body: crate::run::broker::protocol::Body,
    ) {
        crate::run::broker::protocol::write_frame(
            writer,
            &crate::run::broker::protocol::Frame {
                version: crate::run::broker::protocol::PROTOCOL_VERSION,
                program: 1,
                body,
            },
        )
        .await
        .expect("the MCP transport frame is written");
    }

    async fn send_mcp_json(
        writer: &mut tokio::net::unix::OwnedWriteHalf,
        value: serde_json::Value,
    ) {
        let mut bytes = serde_json::to_vec(&value).expect("the MCP frame serializes");
        bytes.push(b'\n');
        send_mcp_frame(
            writer,
            crate::run::broker::protocol::Body::Input {
                data: crate::run::broker::protocol::encode_payload(&bytes),
            },
        )
        .await;
    }

    async fn initialized_mcp_client(
        root: &BoxRoot,
        program: &str,
        arguments: &[String],
    ) -> (
        tokio::net::unix::OwnedReadHalf,
        tokio::net::unix::OwnedWriteHalf,
    ) {
        let stream = tokio::net::UnixStream::connect(root.broker_socket())
            .await
            .expect("the MCP client connects");
        let (mut reader, mut writer) = stream.into_split();
        send_mcp_frame(
            &mut writer,
            crate::run::broker::protocol::Body::Open {
                mode: crate::run::broker::protocol::Interpreter::Mcp {
                    server: program.to_string(),
                    arguments: arguments.to_vec(),
                },
            },
        )
        .await;
        let ready = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            crate::run::broker::protocol::read_frame::<crate::run::broker::protocol::Frame, _>(
                &mut reader,
            ),
        )
        .await
        .expect("the MCP readiness response arrives")
        .expect("the MCP readiness response reads")
        .expect("the MCP readiness response is present");
        assert!(matches!(
            ready.body,
            crate::run::broker::protocol::Body::McpReady
        ));
        send_mcp_json(
            &mut writer,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {}
            }),
        )
        .await;
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            crate::run::broker::protocol::read_frame::<crate::run::broker::protocol::Frame, _>(
                &mut reader,
            ),
        )
        .await
        .expect("the initialize response arrives")
        .expect("the initialize response reads")
        .expect("the initialize response is present");
        assert!(
            matches!(
                response.body,
                crate::run::broker::protocol::Body::Output { .. }
            ),
            "the initialized MCP server must answer through the broker"
        );
        send_mcp_json(
            &mut writer,
            serde_json::json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized",
                "params": {}
            }),
        )
        .await;
        (reader, writer)
    }

    async fn connection_closes(reader: &mut tokio::net::unix::OwnedReadHalf) -> bool {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while let Ok(Some(_)) = crate::run::broker::protocol::read_frame::<
                crate::run::broker::protocol::Frame,
                _,
            >(reader)
            .await
            {}
        })
        .await
        .is_ok()
    }

    #[tokio::test]
    async fn authority_uses_the_box_private_dogwood_database() {
        let operator = tempfile::tempdir().expect("operator home");
        let root = crate::record::layout::testing::box_root(operator.path(), "codex");

        let _authority = HostedBox::open_authority(&root).expect("authority opens");

        assert!(
            root.dogwood_database().is_file(),
            "the authority must create its database below the box private directory"
        );
    }

    /// A raw policy verdict is not the box's canonical decision record.
    #[tokio::test]
    async fn a_raw_policy_refusal_reaches_no_box_telemetry_file() {
        use policy::{ApprovedPath, FsOperation, GovernedBox, PathResolver, Request};

        let operator = tempfile::tempdir().expect("operator home");
        let root = crate::record::layout::testing::box_root(operator.path(), "codex");
        let records = operator.path().join("records.jsonl");

        let collector = Arc::new(
            ::telemetry::open(::telemetry::TelemetryConfig::for_box("codex").with_target(
                ::telemetry::Target::new(::telemetry::TargetKind::File, records.to_string_lossy()),
            ))
            .expect("the collector opens"),
        );
        let authority = HostedBox::open_authority(&root).expect("authority opens");

        let canonical = operator.path().canonicalize().expect("a canonical root");
        let approved: ApprovedPath = PathResolver::over([canonical.clone()])
            .expect("a resolver")
            .approve_host(&canonical.join("secret.txt"))
            .expect("inside the root");
        let (decision, _) = authority.decide(
            &GovernedBox::assigned(root.name()),
            &Principal::agent(),
            &Request::Fs {
                path: &approved,
                operation: FsOperation::ReadContent,
            },
        );
        assert!(!decision.is_allow(), "an absent policy denies by default");

        collector.drained().await;

        assert!(
            !records.exists()
                || std::fs::read_to_string(&records)
                    .expect("the telemetry file is readable")
                    .is_empty(),
            "PolicyEngine::decide reports only a raw verdict; a policy enforcement point must \
             submit the final result"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn teardown_wakes_waiters_reaps_processes_and_joins_finalization_before_withdrawal() {
        let operator = tempfile::tempdir().expect("operator home");
        let root = crate::record::layout::testing::box_root(operator.path(), "codex");
        let pids_path = operator.path().join("mcp-pids");
        let lists_path = operator.path().join("mcp-lists");
        let script = r#"trap '' TERM
/bin/sh -c 'trap "" TERM; sleep 3600' &
printf '%s %s\n' "$$" "$!" >> "$1"
while IFS= read -r frame; do
    case "$frame" in
        *'"method":"initialize"'*)
            printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"alpha","version":"1"}}}'
            ;;
        *'"method":"tools/list"'*)
            printf x >> "$2"
            ;;
    esac
done
wait"#;
        let record = record_with_mcp(
            &root,
            vec![
                crate::record::config::mcp::McpServer {
                    argument_wildcards: false,
                    name: "alpha".to_string(),
                    command: vec![
                        "/bin/sh".to_string(),
                        "-c".to_string(),
                        script.to_string(),
                        "alpha-mcp".to_string(),
                        pids_path.to_string_lossy().into_owned(),
                        lists_path.to_string_lossy().into_owned(),
                    ],
                },
                crate::record::config::mcp::McpServer {
                    argument_wildcards: false,
                    name: "beta".to_string(),
                    command: vec!["/bin/false".to_string()],
                },
            ],
        );
        let hosted = open_hosted(&operator, &root, &record);
        let registry = hosted
            .discovery
            .as_ref()
            .expect("the discovery host exists")
            .registry();
        let arguments = record.mcp[0].arguments().to_vec();
        let (mut leader_reader, mut leader_writer) =
            initialized_mcp_client(&root, "sh", &arguments).await;
        let (mut follower_reader, mut follower_writer) =
            initialized_mcp_client(&root, "sh", &arguments).await;
        let pids = wait_for_pids(&pids_path, 4)
            .await
            .expect("both MCP process groups start");
        let mut unique_pids = pids.clone();
        unique_pids.sort_unstable();
        unique_pids.dedup();
        assert_eq!(
            unique_pids.len(),
            4,
            "two MCP process groups must each report a leader and a descendant"
        );
        send_mcp_json(
            &mut leader_writer,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list",
                "params": {}
            }),
        )
        .await;
        assert!(
            wait_for_file(&lists_path).await,
            "the leader must start catalog capture"
        );
        send_mcp_json(
            &mut follower_writer,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list",
                "params": {}
            }),
        )
        .await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let lists_before_teardown = std::fs::read(&lists_path).unwrap_or_default().len();

        let (entered, arrival) = std::sync::mpsc::channel();
        let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let hook_gate = Arc::clone(&gate);
        registry.set_staging_hook(Arc::new(move |_| {
            let _ = entered.send(());
            let (lock, wake) = &*hook_gate;
            let mut open = lock.lock().expect("staging gate");
            while !*open {
                open = wake.wait(open).expect("generation gate wait");
            }
        }));
        let finalizer_started = registry.testing_stage_catalog("beta", "read").is_ok();
        let finalizer_entered = arrival
            .recv_timeout(std::time::Duration::from_secs(2))
            .is_ok();

        let (dropped, drop_finished) = std::sync::mpsc::channel();
        let drop_thread = std::thread::spawn(move || {
            drop(hosted);
            let _ = dropped.send(());
        });
        let (leader_closed, follower_closed, processes_reaped) = tokio::join!(
            connection_closes(&mut leader_reader),
            connection_closes(&mut follower_reader),
            processes_exit(&pids),
        );
        let drop_waited = drop_finished.try_recv().is_err();
        let live_while_waiting = BoxLive::read(&root).is_some();
        let lock_held_while_waiting = Lock::is_held(&root.lock()).unwrap_or(false);

        let (lock, wake) = &*gate;
        *lock.lock().expect("generation gate") = true;
        wake.notify_all();
        let drop_completed = drop_finished
            .recv_timeout(std::time::Duration::from_secs(5))
            .is_ok();
        drop_thread.join().expect("host drop thread");

        assert!(finalizer_started, "the blocked finalizer must start");
        assert!(finalizer_entered, "the finalizer must reach the test gate");
        assert!(drop_waited, "host drop must wait for the finalizer");
        assert_eq!(
            lists_before_teardown, 2,
            "each connection's root list must reach its own server"
        );
        assert!(
            leader_closed && follower_closed,
            "teardown must wake the leader and follower exchanges"
        );
        assert!(
            processes_reaped,
            "teardown must reap both MCP process groups"
        );
        assert!(
            live_while_waiting,
            "live state must remain published after MCP cleanup and while finalization is blocked"
        );
        assert!(
            lock_held_while_waiting,
            "the box lock must remain held after MCP cleanup and while finalization is blocked"
        );
        assert!(drop_completed, "host drop must finish after the finalizer");
        assert!(
            BoxLive::read(&root).is_none(),
            "host drop must withdraw live state"
        );
        assert!(
            !Lock::is_held(&root.lock()).expect("the released lock state reads"),
            "host drop must release the lock last"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fatal_durable_staging_stops_the_supervised_workload_and_withdraws_live_state() {
        let _supervising = SIGNALS.lock().await;
        let operator = tempfile::tempdir().expect("operator home");
        let root = crate::record::layout::testing::box_root(operator.path(), "codex");
        let mut record = record(&root);
        place_aliases(&root, &record);
        let scratch = operator.path().join("scratch");
        std::fs::create_dir(&scratch).expect("a writable scratch tree");
        let scratch = scratch.canonicalize().expect("a canonical scratch tree");
        let workload_pid_path = scratch.join("workload.pid");
        // The agent is a shell script the test controls, run through `[agent] command`.
        let agent = record.agent.as_mut().expect("the record has an agent");
        agent.command = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            r#"printf '%s' "$$" > "$1"
trap '' TERM
while :; do :; done"#
                .to_string(),
            "hosted-v47-workload".to_string(),
            workload_pid_path.to_string_lossy().into_owned(),
        ];
        agent.filesystem.read = vec![scratch.clone()];
        agent.filesystem.write = vec![scratch.clone()];
        let hosted = open_hosted(&operator, &root, &record);
        let registry = hosted
            .discovery
            .as_ref()
            .expect("the discovery host exists")
            .registry();
        let boundary = crate::test_support::with_operator_home(operator.path(), || {
            // The scratch tree stands in for the invocation directory: the operator's home itself is
            // refused as a working directory.
            Boundary::translate(
                record.agent.as_ref().expect("the agent"),
                Launch {
                    table: "[agent]",
                    trailing: &[],
                    fallback_workspace: &scratch,
                    shebang_interpreters: ShebangInterpreters::Granted,
                    runtime_reach: RuntimeReach::Leaf,
                    argument_zero: None,
                    egress: EgressMode::Gateway,
                    approved: None,
                },
                &Site {
                    attachment: hosted.attachment(),
                    layout: &root,
                    stored: &record,
                    protected_sources: &[],
                },
            )
        })
        .expect("the workload boundary translates");
        let contained =
            crate::run::contain::supervise::Contained::testing_spawn_uncontained(boundary, hosted)
                .await
                .expect("the supervised workload starts");
        let workload_pid = wait_for_pids(&workload_pid_path, 1)
            .await
            .expect("the supervised workload writes its process id")[0];
        assert!(
            process_exists(workload_pid),
            "the supervised workload must be live before staging fails"
        );

        registry.testing_fail_next_staging_durably();
        registry
            .testing_stage_catalog("alpha", "read")
            .expect("the finalizer starts");

        let failure = tokio::time::timeout(std::time::Duration::from_secs(10), contained.wait())
            .await
            .expect("the fatal staging failure stops the supervised workload")
            .expect_err("the run must report the durable staging failure");
        assert!(
            failure
                .to_string()
                .contains("policy staging history failure"),
            "{failure}"
        );
        assert!(
            processes_exit(&[workload_pid]).await,
            "the fatal staging failure must reap the supervised workload"
        );
        assert!(
            BoxLive::read(&root).is_none(),
            "fatal teardown must withdraw live state"
        );
        assert!(
            !Lock::is_held(&root.lock()).expect("the released lock state reads"),
            "fatal teardown must release the lock after live-state withdrawal"
        );
    }

    /// A supervised workload run from `script` through `[agent] command`, with `"$1"` naming a
    /// writable file for its pids.
    struct SupervisedWorkload {
        _supervising: tokio::sync::MutexGuard<'static, ()>,
        _operator: tempfile::TempDir,
        contained: crate::run::contain::supervise::Contained,
        pids: Vec<libc::pid_t>,
    }

    async fn supervised_workload(script: &str, pid_count: usize) -> SupervisedWorkload {
        supervised_workload_with(script, pid_count, |_| {}).await
    }

    async fn supervised_workload_with(
        script: &str,
        pid_count: usize,
        configure: impl FnOnce(&mut HostedBox),
    ) -> SupervisedWorkload {
        let supervising = SIGNALS.lock().await;
        let (operator, _, mut hosted, boundary, pid_path) = workload_boundary(script);
        configure(&mut hosted);
        let contained =
            crate::run::contain::supervise::Contained::testing_spawn_uncontained(boundary, hosted)
                .await
                .expect("the supervised workload starts");
        let pids = wait_for_pids(&pid_path, pid_count)
            .await
            .expect("the supervised workload writes its process ids");
        assert!(
            pids.iter().copied().all(process_exists),
            "the workload's processes must be live before the check: {pids:?}"
        );
        SupervisedWorkload {
            _supervising: supervising,
            _operator: operator,
            contained,
            pids,
        }
    }

    /// A box whose agent runs `script`, the agent's boundary, and the file for the script's PIDs.
    #[cfg(unix)]
    fn workload_boundary(
        script: &str,
    ) -> (
        tempfile::TempDir,
        BoxRoot,
        HostedBox,
        Boundary,
        std::path::PathBuf,
    ) {
        let operator = tempfile::tempdir().expect("operator home");
        let root = crate::record::layout::testing::box_root(operator.path(), "codex");
        let mut record = record(&root);
        place_aliases(&root, &record);
        let scratch = operator.path().join("scratch");
        std::fs::create_dir(&scratch).expect("a writable scratch tree");
        let scratch = scratch.canonicalize().expect("a canonical scratch tree");
        let pid_path = scratch.join("workload.pids");
        let agent = record.agent.as_mut().expect("the record has an agent");
        agent.command = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            script.to_string(),
            "supervised-workload".to_string(),
            pid_path.to_string_lossy().into_owned(),
        ];
        agent.filesystem.read = vec![scratch.clone()];
        agent.filesystem.write = vec![scratch.clone()];
        let hosted = open_hosted(&operator, &root, &record);
        let boundary = crate::test_support::with_operator_home(operator.path(), || {
            Boundary::translate(
                record.agent.as_ref().expect("the agent"),
                Launch {
                    table: "[agent]",
                    trailing: &[],
                    fallback_workspace: &scratch,
                    shebang_interpreters: ShebangInterpreters::Granted,
                    runtime_reach: RuntimeReach::Leaf,
                    argument_zero: None,
                    egress: EgressMode::Gateway,
                    approved: None,
                },
                &Site {
                    attachment: hosted.attachment(),
                    layout: &root,
                    stored: &record,
                    protected_sources: &[],
                },
            )
        })
        .expect("the workload boundary translates");
        (operator, root, hosted, boundary, pid_path)
    }

    /// **A setup failure after spawn ends the whole workload process group.** Every post-spawn
    /// error in `run` leaves through a `?` that drops the `Contained`, and the drop is what ends the
    /// group: the leader and its descendant are both gone once the box has returned.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_setup_failure_after_spawn_ends_the_whole_workload_process_group() {
        let workload = supervised_workload(HELD_GROUP, 2).await;
        let pids = workload.pids.clone();

        drop(workload);

        assert!(
            processes_exit(&pids).await,
            "the leader and its descendant must be gone: {pids:?}"
        );
    }

    /// **A normal exit still ends the descendants the leader left behind.** The leader exits zero
    /// with a `SIGTERM`-ignoring child still running; `wait` reports the leader's own status and the
    /// child is gone when it returns.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_normal_exit_ends_the_descendants_the_leader_left_behind() {
        let workload = supervised_workload(
            r#"trap '' TERM; sleep 3600 & printf '%s %s' "$$" "$!" > "$1"; exit 0"#,
            2,
        )
        .await;
        let pids = workload.pids.clone();

        let code = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            workload.contained.wait(),
        )
        .await
        .expect("the run ends once the leader has exited")
        .expect("the run reports the leader's status");

        assert_eq!(
            format!("{code:?}"),
            format!("{:?}", std::process::ExitCode::SUCCESS)
        );
        assert!(
            processes_exit(&pids).await,
            "the descendant must be gone once the run has returned: {pids:?}"
        );
    }

    /// Raise `signal` at this process once the workload exists and before `wait` is called, and
    /// report the run's outcome with the group's pids. A listener is registered first, so the
    /// process never sees the default action. Each signal can be raised once per process: the box
    /// restores the default disposition after it handles `SIGTERM` or `SIGHUP`.
    async fn box_signalled_after_spawn(
        signal: libc::c_int,
        kind: tokio::signal::unix::SignalKind,
        script: &str,
    ) -> (Result<std::process::ExitCode, BoxError>, Vec<libc::pid_t>) {
        let mut observer = tokio::signal::unix::signal(kind).expect("the test observes the signal");
        let workload = supervised_workload(script, 2).await;
        let pids = workload.pids.clone();

        // SAFETY: signalling this process by its own pid.
        assert_eq!(unsafe { libc::kill(libc::getpid(), signal) }, 0);
        observer.recv().await.expect("the signal is delivered");

        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            workload.contained.wait(),
        )
        .await
        .expect("the run ends after the signal");
        (outcome, pids)
    }

    /// **`SIGTERM` to the box ends the workload before the box exits, from the moment the workload
    /// exists.** The signal lands after spawn and before `wait` is called; without a handler armed
    /// at spawn the box would die on the default action and leave the group behind, and a handler
    /// armed only by `wait` would never see this delivery.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_terminate_signal_to_the_box_ends_the_workload_before_the_box_exits() {
        let (outcome, pids) = box_signalled_after_spawn(
            libc::SIGTERM,
            tokio::signal::unix::SignalKind::terminate(),
            HELD_GROUP,
        )
        .await;

        assert!(
            outcome.is_ok(),
            "the run reports the workload's status: {outcome:?}"
        );
        assert!(
            processes_exit(&pids).await,
            "the leader and its descendant must be gone: {pids:?}"
        );
    }

    /// **`SIGHUP` to the box ends the workload the same way.** The run reports the workload's own
    /// death, which `stop` causes with `SIGTERM` and then `SIGKILL`, not the signal the box received.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_hangup_signal_to_the_box_ends_the_workload_before_the_box_exits() {
        let (outcome, pids) = box_signalled_after_spawn(
            libc::SIGHUP,
            tokio::signal::unix::SignalKind::hangup(),
            HELD_GROUP,
        )
        .await;

        let code = outcome.expect("the run reports the workload's status");
        assert_eq!(
            format!("{code:?}"),
            format!(
                "{:?}",
                std::process::ExitCode::from(128 + libc::SIGKILL as u8)
            ),
            "a group that ignores SIGTERM dies of SIGKILL"
        );
        assert!(
            processes_exit(&pids).await,
            "the leader and its descendant must be gone: {pids:?}"
        );
    }

    /// **`SIGINT` to the box is forwarded to the workload's group, and the box keeps waiting.** The
    /// leader traps `SIGINT` and exits zero on its own, and the run reports that zero. Its
    /// background child inherits `SIGINT` ignored, as `sh` gives every async command, so the sweep
    /// after the leader's exit is what ends it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_interrupt_to_the_box_reaches_the_workloads_group() {
        let (outcome, pids) = box_signalled_after_spawn(
            libc::SIGINT,
            tokio::signal::unix::SignalKind::interrupt(),
            r#"trap 'exit 0' INT; sleep 3600 & printf '%s %s' "$$" "$!" > "$1"; wait"#,
        )
        .await;

        let code = outcome.expect("the run reports the workload's status");
        assert_eq!(
            format!("{code:?}"),
            format!("{:?}", std::process::ExitCode::SUCCESS),
            "the workload left on its own trap"
        );
        assert!(
            processes_exit(&pids).await,
            "the leader and its descendant must be gone: {pids:?}"
        );
    }

    /// Every arm of a schema install states its outcome, including the arm that stops the box.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_fatal_schema_install_records_the_server_it_refused() {
        let operator = tempfile::tempdir().expect("operator home");
        let root = crate::record::layout::testing::box_root(operator.path(), "codex");
        let record = record(&root);
        let (mut hosted, collector) = open_hosted_recording(&operator, &root, &record);
        let registry = hosted
            .discovery
            .as_ref()
            .expect("the discovery host exists")
            .registry();

        registry.testing_fail_next_staging_durably();
        registry
            .testing_stage_catalog("alpha", "read")
            .expect("the finalizer starts");

        let failure = tokio::time::timeout(std::time::Duration::from_secs(10), hosted.stopped())
            .await
            .expect("the fatal staging failure reaches this box");
        assert!(
            failure
                .to_string()
                .contains("policy staging history failure"),
            "{failure}"
        );

        collector.drained().await;
        let control = control_records(&operator.path().join("records.jsonl"));
        assert!(
            control.contains(&(
                "schema_installed".to_string(),
                "refused".to_string(),
                "alpha".to_string()
            )),
            "a fatal staging failure must name the server on the control plane, or an operator \
             cannot attribute the stop to it: {control:?}"
        );
    }

    /// A remote server's accepted lists are on the control plane of the box that asked for them,
    /// and no record holds the session, the query, or a tool's name.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_hosted_box_records_each_accepted_list_of_a_remote_server() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("the server binds");
        let address = upstream.local_addr().expect("the server's address");
        tokio::spawn(async move {
            for tools in [
                r#"{"name":"tool-marker"}"#,
                r#"{"name":"tool-marker"},{"name":"b"}"#,
            ] {
                let (mut stream, _) = upstream.accept().await.expect("a request arrives");
                let mut request = Vec::new();
                while !request.ends_with(b"}") {
                    stream.read_buf(&mut request).await.expect("the request");
                }
                let tools = tools.replace('}', r#","inputSchema":{"type":"object"}}"#);
                let body = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{{"tools":[{tools}]}}}}"#);
                let reply = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
                     connection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(reply.as_bytes()).await.expect("the reply");
            }
        });

        let operator = tempfile::tempdir().expect("operator home");
        let root = crate::record::layout::testing::box_root(operator.path(), "codex");
        let mut record = record_with_mcp(&root, Vec::new());
        record.remote_mcp.insert(
            "docs".to_string(),
            toml::from_str("destinations = [\"127.0.0.1\"]\nprotocol = \"mcp\"")
                .expect("the entry parses"),
        );
        let (hosted, collector, _) = open_hosted_with_sources(
            &operator,
            &root,
            &record,
            vec![policy::Policy {
                origin: root.policy(),
                text: "permit (principal, action, resource);".to_string(),
            }],
        );
        let gateway = hosted
            .attachment
            .caller
            .proxy_url(hosted.attachment.proxy_port);
        let client = reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(gateway).expect("the gateway's address"))
            .build()
            .expect("the client builds");
        for _ in 0..2 {
            let reply = client
                .post(format!("http://{address}/mcp?key=query-marker"))
                .header("content-type", "application/json")
                .header("mcp-session-id", "session-marker")
                .body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
                .send()
                .await
                .expect("the gateway answers");
            assert_eq!(reply.status(), 200);
            assert!(
                reply
                    .text()
                    .await
                    .expect("the list")
                    .contains("tool-marker")
            );
        }
        collector.drained().await;

        let path = operator.path().join("records.jsonl");
        let installed: Vec<_> = control_records(&path)
            .into_iter()
            .filter(|(operation, ..)| operation == "schema_installed")
            .map(|(_, outcome, subject)| (outcome, subject))
            .collect();
        let accepted = ("ok".to_string(), "docs".to_string());
        assert_eq!(installed, [accepted.clone(), accepted]);
        let text = std::fs::read_to_string(&path).expect("the records file");
        for detail in [
            "http source 1, first list, 1 tools",
            "http source 1, replaced list, 2 tools",
        ] {
            assert!(text.contains(detail), "{detail}: {text}");
        }
        for marker in ["session-marker", "query-marker", "tool-marker"] {
            assert!(!text.contains(marker), "{marker}: {text}");
        }
    }

    /// Every control-plane record in `path`, as `(operation, outcome, subject)`.
    fn control_records(path: &Path) -> Vec<(String, String, String)> {
        let text = std::fs::read_to_string(path).expect("the telemetry file is readable");
        let mut found = Vec::new();
        for line in text.lines() {
            let parsed: serde_json::Value =
                serde_json::from_str(line).expect("each line is one OTLP request");
            for resource in parsed["resourceLogs"].as_array().into_iter().flatten() {
                for scope in resource["scopeLogs"].as_array().into_iter().flatten() {
                    if scope["scope"]["name"] != "strands-box.control" {
                        continue;
                    }
                    for entry in scope["logRecords"].as_array().into_iter().flatten() {
                        let read = |key: &str| {
                            entry["attributes"]
                                .as_array()
                                .into_iter()
                                .flatten()
                                .find(|attribute| attribute["key"] == key)
                                .and_then(|attribute| attribute["value"]["stringValue"].as_str())
                                .unwrap_or_default()
                                .to_string()
                        };
                        found.push((
                            read("strands.box.control.operation"),
                            read("strands.box.control.outcome"),
                            read("strands.box.control.subject"),
                        ));
                    }
                }
            }
        }
        found
    }

    /// **The note counts the programs, names each kind once, escapes what the workload could put in a
    /// name, and stays one short line** however many kinds there were.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_note_on_outlived_programs_names_each_kind_once_and_stays_short() {
        let note = |ended: &str| {
            let mut counted = std::collections::BTreeMap::new();
            for name in ended.split(' ') {
                *counted.entry(name.to_string()).or_default() += 1;
            }
            outlived_note(&counted)
        };
        assert_eq!(
            note("a\u{1b}[2Jb"),
            "box stopped 1 program that was still running when the run ended: \"a\\u{1b}[2Jb\". To keep a \
             program running, start it outside the box"
        );
        assert_eq!(
            note("a b b b c d e f g"),
            "box stopped 9 programs that were still running when the run ended: \"a\", \"b\" (3), \"c\", \
             \"d\", \"e\", and 2 more. To keep a program running, start it outside the box"
        );
    }

    /// A selection attachment: only its `telemetry_port` reaches tool selection.
    fn selection_attachment() -> Attachment {
        Attachment {
            proxy_port: 41080,
            caller: CallerToken::fixed("selection"),
            telemetry_port: 44318,
            trust_bundle: None,
            phantoms: Vec::new(),
            #[cfg(target_os = "macos")]
            run_mark: containment::RunMark::draw().expect("a mark"),
        }
    }

    #[test]
    fn a_local_server_refuses_a_grant_replaced_after_startup_approval() {
        let home = tempfile::tempdir().expect("operator home");
        let operator = home.path().canonicalize().expect("canonical operator home");
        let operator = operator.as_path();
        let root = crate::record::layout::testing::box_root(operator, "codex");
        crate::test_support::with_operator_home(operator, || {
            let granted = operator.join("granted");
            let workspace = operator.join("workspace");
            std::fs::write(&granted, "seed").expect("granted file");
            std::fs::create_dir(&workspace).expect("workspace directory");
            let mut record = record(&root);
            let mut spec = record.agent.clone().expect("agent spec");
            spec.filesystem.read = vec![granted.clone()];
            spec.filesystem.write = vec![granted.clone()];
            record.contained_mcp.insert(
                "alpha".to_string(),
                crate::record::config::process::ContainedMcp { spec },
            );
            let approved = Arc::new(ApprovedReach::judge(&record, &[]).expect("startup approval"));
            let launcher = McpLeafLauncher::new(
                selection_attachment(),
                root,
                record,
                approved,
                Vec::new(),
                workspace,
                None,
                #[cfg(any(
                    all(target_os = "macos", feature = "native-filesystem-policy"),
                    all(target_os = "linux", feature = "native-filesystem-policy")
                ))]
                None,
            );
            let server = crate::record::config::mcp::McpServer {
                name: "alpha".into(),
                command: Vec::new(),
                argument_wildcards: false,
            };
            launcher.prepare(&server, &[]).expect("unchanged grant");
            std::fs::rename(&granted, operator.join("moved")).expect("move granted file");
            std::fs::create_dir(&granted).expect("replace file grant with directory");
            let refusal = launcher
                .prepare(&server, &[])
                .err()
                .expect("changed grant refused");
            let message = refusal.to_string();
            assert!(message.contains("[mcp.alpha]"), "{message}");
            assert!(
                message.contains("changed between a file and a directory"),
                "{message}"
            );
        });
    }

    #[test]
    fn a_tool_refuses_a_workspace_retargeted_after_directory_admission() {
        let home = tempfile::tempdir().expect("operator home");
        let operator = home.path().canonicalize().expect("canonical operator home");
        let root = crate::record::layout::testing::box_root(&operator, "cwd-retarget");
        crate::test_support::with_operator_home(&operator, || {
            let projects = operator.join("projects");
            let admitted = projects.join("admitted");
            let replacement = projects.join("replacement");
            std::fs::create_dir_all(&admitted).expect("admitted workspace");
            std::fs::create_dir(&replacement).expect("replacement workspace");
            let workspace_alias = projects.join("workspace");
            std::os::unix::fs::symlink(&admitted, &workspace_alias).expect("workspace alias");
            let mut record = record_with_mcp(&root, Vec::new());
            let mut spec = record.agent.clone().expect("agent specification");
            spec.workspace = Some(workspace_alias.clone());
            spec.filesystem.read = vec![projects.clone()];
            spec.filesystem.write = vec![projects.clone()];
            record.tool.insert("probe".to_string(), spec);
            let approved = Arc::new(ApprovedReach::judge(&record, &[]).expect("startup approval"));
            let attachment = selection_attachment();
            let spawner = tool_spawner(
                Site {
                    attachment: &attachment,
                    layout: &root,
                    stored: &record,
                    protected_sources: &[],
                },
                approved,
                admitted.clone(),
                telemetry::DecisionRecorder::discarding(),
                #[cfg(any(
                    all(target_os = "macos", feature = "native-filesystem-policy"),
                    all(target_os = "linux", feature = "native-filesystem-policy")
                ))]
                None,
            );
            let program = Path::new("/bin/sh").canonicalize().expect("host shell");
            let args = vec![
                "-c".to_string(),
                "printf launched > launch-marker".to_string(),
            ];
            let checked = spawner
                .working_directory(&program, Path::new("sh"), &args, &admitted)
                .expect("the original directory passes preselection");
            assert_eq!(checked, admitted);
            let changed_alias = projects.join("workspace-next");
            std::os::unix::fs::symlink(&replacement, &changed_alias)
                .expect("changed workspace alias");
            std::fs::rename(&changed_alias, &workspace_alias).expect("retarget workspace alias");
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tool runtime");
            let refusal = runtime
                .block_on((spawner.spawn())(box_shell::HostSpawn {
                    program,
                    invoked: PathBuf::from("/bin/sh"),
                    args,
                    cwd: checked,
                    stdin: None,
                }))
                .err()
                .expect("the changed directory must refuse the launch");
            assert_eq!(refusal.kind(), std::io::ErrorKind::PermissionDenied);
            assert_eq!(
                refusal.to_string(),
                "the tool working directory does not match the policy-approved directory",
            );
            assert!(!admitted.join("launch-marker").exists());
            assert!(!replacement.join("launch-marker").exists());
        });
    }

    fn selection_record(tools: &[(&str, &[&str])]) -> Record {
        let spec = |command: &[&str]| ProcessSpec {
            file_watching: false,
            mach: Default::default(),
            native_filesystem_policy: None,
            command: command.iter().map(|part| (*part).to_string()).collect(),
            workspace: None,
            env: Default::default(),
            filesystem: Default::default(),
            network: None,
            grammar: None,
            ingress: Vec::new(),
        };
        let agent = spec(&["/bin/sh"]);
        Record {
            enforcement: Default::default(),
            version: crate::record::config::RECORD_VERSION,
            experimental_features: Default::default(),
            file_attributes: false,
            monty: true,
            gateway: Default::default(),
            limits: Default::default(),
            box_id: "box-0123456789abcdef".to_string(),
            box_dir: PathBuf::from("/var/lib/boxes/probe"),
            name: "probe".to_string(),
            policy: None,
            agent: Some(agent),
            tool: tools
                .iter()
                .map(|(label, command)| ((*label).to_string(), spec(command)))
                .collect(),
            egress: Default::default(),
            remote_mcp: Default::default(),
            mcp: Vec::new(),
            contained_mcp: Default::default(),
            telemetry: Default::default(),
            secret_source: Default::default(),
        }
    }

    fn directory_selection(record: Record, workspace: PathBuf) -> ToolSelection {
        ToolSelection {
            commands: Arc::new(
                crate::run::commands::ConfiguredCommands::load(&record)
                    .expect("configured commands"),
            ),
            attachment: selection_attachment(),
            record,
            workspace,
        }
    }

    #[test]
    fn spawn_directory_selection_uses_the_invoked_alias_and_longest_prefix() {
        let (_root, bin, mut record) = rustup_links();
        let mut longer = record.tool["cargo"].clone();
        longer.command.push("-c".to_string());
        record.tool.insert("cargo-c".to_string(), longer);
        for (label, spec) in &mut record.tool {
            let workspace = bin.join(format!("{label}-workspace"));
            std::fs::create_dir(&workspace).expect("a tool workspace");
            spec.workspace = Some(workspace);
        }
        let selection = directory_selection(record, bin.clone());
        for (called, args, label) in [
            ("cargo", Vec::new(), "cargo"),
            ("rustc", Vec::new(), "rustc"),
            (
                "rustc",
                vec!["-c".to_string(), "printf x".to_string()],
                "cargo-c",
            ),
        ] {
            assert_eq!(
                selection
                    .working_directory(&bin.join("rustup"), Path::new(called), &args, &bin)
                    .expect("the matching workspace"),
                bin.join(format!("{label}-workspace")),
                "called as {called} with {args:?}",
            );
        }
    }

    #[test]
    fn spawn_directory_selection_canonicalizes_the_declared_workspace() {
        let (_root, bin, mut record) = rustup_links();
        let workspace = bin.join("project");
        std::fs::create_dir(&workspace).expect("a workspace");
        let alias = bin.join("project-link");
        std::os::unix::fs::symlink(&workspace, &alias).expect("a workspace alias");
        record.tool.get_mut("cargo").expect("cargo").workspace = Some(alias);
        let selection = directory_selection(record, bin.clone());
        assert_eq!(
            selection
                .working_directory(&bin.join("rustup"), Path::new("cargo"), &[], &bin)
                .expect("the declared workspace"),
            workspace,
        );
    }

    #[test]
    fn spawn_directory_selection_applies_the_caller_workspace_rules() {
        let root = tempfile::tempdir().expect("a directory");
        let root = root.path().canonicalize().expect("canonical root");
        let workspace = root.join("project");
        let permitted = root.join("vendor");
        let outside = root.join("outside");
        std::fs::create_dir_all(workspace.join("src")).expect("a caller directory");
        std::fs::create_dir_all(permitted.join("src")).expect("a granted directory");
        std::fs::create_dir(&outside).expect("an outside directory");
        let mut record = selection_record(&[("sh", &["/bin/sh"])]);
        record.tool.get_mut("sh").expect("sh").filesystem.read = vec![permitted.clone()];
        let selection = directory_selection(record, workspace.clone());
        let program = Path::new("/bin/sh").canonicalize().expect("sh");
        for (requested, expected) in [
            (workspace.join("src"), workspace.join("src")),
            (permitted.join("src"), permitted.join("src")),
            (outside, workspace.clone()),
            (root.join("absent"), workspace.clone()),
        ] {
            assert_eq!(
                selection
                    .working_directory(&program, Path::new("sh"), &[], &requested)
                    .expect("the caller workspace selection"),
                expected,
            );
        }
    }

    #[test]
    fn spawn_directory_selection_honors_the_agent_spec_fallback() {
        let root = tempfile::tempdir().expect("a directory");
        let workspace = root.path().canonicalize().expect("canonical root");
        let requested = workspace.join("src");
        std::fs::create_dir(&requested).expect("a caller directory");
        let program = Path::new("/bin/sh").canonicalize().expect("sh");
        let mut record = selection_record(&[]);
        let agent = record.agent.as_mut().expect("agent");
        agent.workspace = Some(workspace.clone());
        agent.filesystem.exec = vec![program.clone()];
        let selection = directory_selection(record, workspace.clone());
        assert_eq!(
            selection
                .working_directory(&program, Path::new("sh"), &[], &requested)
                .expect("the agent specification supplies its declared workspace"),
            workspace,
        );
    }

    #[test]
    fn spawn_directory_preselection_reports_unavailable_commands_and_workspaces() {
        let root = tempfile::tempdir().expect("a directory");
        let workspace = root.path().canonicalize().expect("canonical root");
        let program = Path::new("/bin/sh").canonicalize().expect("sh");
        let mut record = selection_record(&[("sh", &["/bin/sh", "-c"])]);
        record.tool.get_mut("sh").expect("sh").workspace = Some(workspace.join("absent"));
        let selection = directory_selection(record, workspace.clone());
        assert!(
            selection
                .working_directory(&program, Path::new("sh"), &[], &workspace)
                .is_err()
        );
        assert!(
            selection
                .working_directory(&program, Path::new("sh"), &["-c".to_string()], &workspace)
                .is_err()
        );
        assert!(
            selection
                .working_directory(
                    &workspace.join("missing"),
                    Path::new("./missing"),
                    &[],
                    &workspace
                )
                .is_err()
        );
    }

    /// **The longest `command` prefix the invocation matches selects the tool**, and the arguments
    /// after that prefix are the tool's trailing ones.
    #[test]
    fn the_longest_matching_command_prefix_selects_the_tool() {
        let record = selection_record(&[("sh", &["/bin/sh"]), ("sh-c", &["/bin/sh", "-c"])]);

        let sh = Path::new("/bin/sh").canonicalize().expect("sh exists");

        let selected = select_tool(
            &record,
            &selection_attachment(),
            &sh,
            &sh,
            &["-c".to_string(), "printf x".to_string()],
        )
        .expect("the invocation matches two tools");
        assert_eq!(selected.table, "[tool.sh-c]");
        assert_eq!(selected.trailing, ["printf x"]);

        let selected = select_tool(
            &record,
            &selection_attachment(),
            &sh,
            &sh,
            &["-x".to_string()],
        )
        .expect("the shorter prefix still matches");
        assert_eq!(selected.table, "[tool.sh]");
        assert_eq!(selected.trailing, ["-x"]);
    }

    /// A directory holding one executable `rustup` and the `cargo` and `rustc` links to it.
    fn rustup_links() -> (tempfile::TempDir, PathBuf, Record) {
        let root = tempfile::tempdir().expect("a directory");
        let bin = root.path().canonicalize().expect("canonical");
        let rustup = bin.join("rustup");
        std::fs::copy(Path::new("/bin/sh").canonicalize().expect("sh"), &rustup)
            .expect("an executable");
        for name in ["cargo", "rustc"] {
            std::os::unix::fs::symlink(&rustup, bin.join(name)).expect("a link");
        }
        let cargo = bin.join("cargo").display().to_string();
        let rustc = bin.join("rustc").display().to_string();
        let record =
            selection_record(&[("cargo", &[cargo.as_str()]), ("rustc", &[rustc.as_str()])]);
        (root, bin, record)
    }

    /// **The name a program was called by selects among tables that resolve to one file**, so
    /// `rustc` runs under `[tool.rustc]` and not under the `[tool.cargo]` that shares its file.
    #[test]
    fn the_called_name_selects_among_tools_that_resolve_to_one_file() {
        let (_root, bin, record) = rustup_links();
        let program = bin.join("rustup");

        for (name, table) in [("rustc", "[tool.rustc]"), ("cargo", "[tool.cargo]")] {
            let selected = select_tool(
                &record,
                &selection_attachment(),
                &program,
                &bin.join(name),
                &["--version".to_string()],
            )
            .expect("the invocation matches both tools");
            assert_eq!(selected.table, table, "called as {name}");
            assert_eq!(selected.trailing, ["--version"]);
        }
    }

    /// **A called name no table's command has leaves selection unchanged**: the first table with the
    /// longest matching prefix, in name order, still wins.
    #[test]
    fn a_called_name_no_tool_has_leaves_selection_unchanged() {
        let (_root, bin, record) = rustup_links();
        let program = bin.join("rustup");

        let selected = select_tool(&record, &selection_attachment(), &program, &program, &[])
            .expect("the invocation matches both tools");

        assert_eq!(selected.table, "[tool.cargo]");
    }

    /// **A longer matching prefix still wins over the called name**: the name breaks a tie between
    /// prefixes of one length and nothing more.
    #[test]
    fn a_longer_prefix_still_wins_over_the_called_name() {
        let (_root, bin, mut record) = rustup_links();
        let mut longer = record.tool["cargo"].clone();
        longer.command.push("-c".to_string());
        record.tool.insert("cargo-c".to_string(), longer);
        let program = bin.join("rustup");

        let selected = select_tool(
            &record,
            &selection_attachment(),
            &program,
            &bin.join("rustc"),
            &["-c".to_string(), "x".to_string()],
        )
        .expect("the invocation matches every tool");

        assert_eq!(selected.table, "[tool.cargo-c]");
        assert_eq!(selected.trailing, ["x"]);
    }

    /// **A `${...}` in a tool's `command` is compared expanded**, so the invocation the operator
    /// intends selects the tool. The translator expands the same argument, so a literal comparison
    /// here would make such a tool unselectable by any real argv.
    #[test]
    fn a_tool_whose_command_holds_a_token_is_selected_by_the_expanded_argument() {
        let record = selection_record(&[(
            "probe",
            &[
                "/bin/sh",
                "--endpoint=${OTEL_EXPORTER_OTLP_TRACES_ENDPOINT}",
            ],
        )]);
        let sh = Path::new("/bin/sh").canonicalize().expect("sh exists");
        let attachment = selection_attachment();
        let expanded = format!(
            "--endpoint=http://127.0.0.1:{}/v1/traces",
            attachment.telemetry_port
        );

        let selected = select_tool(
            &record,
            &attachment,
            &sh,
            &sh,
            &[expanded, "tail".to_string()],
        )
        .expect("the expanded argument matches the tool");
        assert_eq!(selected.table, "[tool.probe]");
        assert_eq!(selected.trailing, ["tail"]);

        let literal = select_tool(
            &record,
            &attachment,
            &sh,
            &sh,
            &["--endpoint=${OTEL_EXPORTER_OTLP_TRACES_ENDPOINT}".to_string()],
        );
        assert!(
            literal.is_err(),
            "the unexpanded spelling is not what the tool runs"
        );
    }

    /// **A token no build expands refuses by name**, and a malformed table hides no sibling.
    #[test]
    fn a_tool_command_with_an_unexpandable_token_is_refused_by_name() {
        let record = selection_record(&[("probe", &["/bin/sh", "--endpoint=${NOT_A_CORE_NAME}"])]);
        let sh = Path::new("/bin/sh").canonicalize().expect("sh exists");

        let error = select_tool(&record, &selection_attachment(), &sh, &sh, &[])
            .err()
            .expect("an unexpandable token is refused");

        let message = error.to_string();
        assert!(message.contains("[tool.probe]"), "{message}");
        assert!(message.contains("NOT_A_CORE_NAME"), "{message}");
        assert!(
            !message.contains("no `[tool.<name>] command` matches"),
            "the refusal must name the token rather than report a non-match: {message}"
        );

        // A second table whose command expands still selects, so the malformed one is held rather
        // than fatal.
        let both = selection_record(&[
            ("probe", &["/bin/sh", "--endpoint=${NOT_A_CORE_NAME}"]),
            ("plain", &["/bin/sh"]),
        ]);
        let selected = select_tool(&both, &selection_attachment(), &sh, &sh, &[])
            .expect("the well-formed table still selects");
        assert_eq!(selected.table, "[tool.plain]");
    }

    /// **Every declared tool is selectable by the agent**: the file declaring a `[tool.<name>]` is
    /// what puts it in the agent's reach, with nothing else to name it.
    #[test]
    fn every_declared_tool_is_selectable_by_the_agent() {
        let record = selection_record(&[("sh", &["/bin/sh"])]);
        let sh = Path::new("/bin/sh").canonicalize().expect("sh exists");

        let selected = select_tool(&record, &selection_attachment(), &sh, &sh, &[])
            .expect("a declared tool is selected");

        assert_eq!(selected.table, "[tool.sh]");
    }

    /// **A file that appears at a left-out tool's path never runs with that tool's reach**: the run
    /// settled its tools before the file existed, so no table selects the file, and only an `exec`
    /// entry of the caller's own runs it, in the caller's boundary.
    #[test]
    fn a_file_planted_at_a_left_out_tools_path_never_runs_with_its_reach() {
        let root = tempfile::tempdir().expect("a directory");
        let root = root.path().canonicalize().expect("canonical");
        let bin = root.join("bin");
        let planted = bin.join("late");
        let mut record = selection_record(&[
            ("sh", &["/bin/sh"]),
            ("late", &[planted.to_str().expect("UTF-8")]),
        ]);
        let late = record.tool.get_mut("late").expect("the late tool");
        late.filesystem.read = vec![root.join("secrets")];
        late.filesystem.write = vec![root.clone()];
        let left_out =
            crate::run::commands::leave_out_absent(&mut record).expect("the tool is left out");
        std::fs::create_dir_all(&bin).expect("a bin tree");
        std::fs::copy(Path::new("/bin/sh").canonicalize().expect("sh"), &planted)
            .expect("a planted file");
        let planted = planted.canonicalize().expect("canonical");
        let commands = crate::run::commands::ConfiguredCommands::load(&record).expect("commands");

        let refusal = select_tool_with_commands(
            &record,
            &selection_attachment(),
            &planted,
            &planted,
            &[],
            &commands,
        )
        .err()
        .expect("no table selects the planted file")
        .to_string();
        record.agent.as_mut().expect("an agent").filesystem.exec = vec![bin.clone()];
        let caller = record.agent.clone().expect("an agent").filesystem;
        let selected = select_tool_with_commands(
            &record,
            &selection_attachment(),
            &planted,
            &planted,
            &[],
            &commands,
        )
        .expect("the caller's own exec entry runs it");

        assert_eq!(left_out.len(), 1);
        assert!(commands.get("late").is_none());
        assert!(
            refusal.contains("no `[tool.<name>] command` matches"),
            "{refusal}"
        );
        assert_eq!(selected.table, "[agent]");
        assert_eq!(selected.spec.filesystem, caller);
        assert_eq!(
            selected.shebang_interpreters,
            ShebangInterpreters::MustBeListed
        );
    }

    /// **A program under one of the caller's own `exec` entries runs in the caller's boundary** when
    /// no table names it: the caller's spec with the program as its command, the arguments trailing.
    #[test]
    fn a_program_under_the_callers_exec_grant_runs_in_the_callers_boundary() {
        let root = tempfile::tempdir().expect("a directory");
        let target = root.path().join("target/debug");
        std::fs::create_dir_all(&target).expect("a target tree");
        let demo = target.join("demo");
        std::fs::copy(Path::new("/bin/sh").canonicalize().expect("sh"), &demo)
            .expect("a built binary");
        let demo = demo.canonicalize().expect("canonical");
        let mut record = selection_record(&[("sh", &["/bin/sh"])]);
        record.experimental_features.native_filesystem_policy = true;
        let agent = record.agent.as_mut().expect("an agent");
        agent.filesystem.exec = vec![root.path().join("target")];
        agent.filesystem.write = vec![root.path().to_path_buf()];
        agent.native_filesystem_policy = Some(false);
        let expected = agent.filesystem.clone();

        let selected = select_tool(
            &record,
            &selection_attachment(),
            &demo,
            &demo,
            &["--flag".to_string()],
        )
        .expect("the caller runs its own build output");

        assert_eq!(selected.table, "[agent]");
        assert_eq!(selected.spec.command, vec![demo.display().to_string()]);
        assert_eq!(selected.trailing, ["--flag"]);
        assert_eq!(selected.spec.filesystem, expected);
        assert_eq!(selected.spec.native_filesystem_policy, Some(false));
        assert_eq!(selected.spec.network, None);
    }

    /// **A program run under an `exec` grant stays on the gateway**, whatever the caller's spec
    /// holds, because the fallback takes no `network` from it.
    #[test]
    fn a_program_under_an_exec_grant_never_takes_native_egress() {
        let root = tempfile::tempdir().expect("a directory");
        let target = root.path().join("target/debug");
        std::fs::create_dir_all(&target).expect("a target tree");
        let demo = target.join("demo");
        std::fs::copy(Path::new("/bin/sh").canonicalize().expect("sh"), &demo)
            .expect("a built binary");
        let demo = demo.canonicalize().expect("canonical");
        let mut record = selection_record(&[("sh", &["/bin/sh"])]);
        let agent = record.agent.as_mut().expect("an agent");
        agent.filesystem.exec = vec![root.path().join("target")];
        agent.network = Some(crate::record::config::process::NetworkConfig {
            contain_egress: false,
        });

        let selected = select_tool(&record, &selection_attachment(), &demo, &demo, &[])
            .expect("the caller runs its own build output");

        assert_eq!(selected.table, "[agent]");
        assert_eq!(
            EgressMode::for_spec(&selected.spec),
            EgressMode::Gateway,
            "an exec-grant program takes the gateway"
        );
    }

    /// **A native tool's `egress:native` record precedes its run**, so a call the agent cancels or
    /// outlasts still leaves the record.
    #[test]
    fn a_native_tool_records_egress_native_before_it_runs() {
        let src = include_str!("hosted.rs");
        let spawner = src
            .split_once("fn tool_spawner(")
            .expect("hosted.rs defines tool_spawner")
            .1;
        let spawner = spawner
            .split_once("\nfn ")
            .map_or(spawner, |(body, _)| body);
        let record = spawner
            .find("\"egress:native\"")
            .expect("tool_spawner records egress:native");
        let run = spawner
            .find("LeafBox::run(")
            .expect("tool_spawner runs the leaf");
        assert!(
            record < run,
            "the egress:native record must precede LeafBox::run"
        );
    }

    /// **A program some table names never falls back to the caller**: an argument prefix that no
    /// table matches is refused, even under a caller `exec` entry.
    #[test]
    fn a_program_a_table_names_never_falls_back_to_the_caller() {
        let root = tempfile::tempdir().expect("a directory");
        let tools = root.path().join("tools");
        std::fs::create_dir_all(&tools).expect("a tools tree");
        let sh = tools.join("sh");
        std::fs::copy(Path::new("/bin/sh").canonicalize().expect("sh"), &sh).expect("a binary");
        let sh = sh.canonicalize().expect("canonical");
        let spelled = sh.display().to_string();
        let mut record = selection_record(&[("sh-c", &[spelled.as_str(), "-c"])]);
        record.agent.as_mut().expect("an agent").filesystem.exec = vec![tools.clone()];

        let error = select_tool(
            &record,
            &selection_attachment(),
            &sh,
            &sh,
            &["-x".to_string()],
        )
        .err()
        .expect("a prefix no table matches is refused, not run as the caller");

        assert!(
            error
                .to_string()
                .contains("no `[tool.<name>] command` matches this program"),
            "{error}"
        );
        assert!(
            !error.to_string().contains("fixed when the box starts"),
            "a program a table names is a tool, so its refusal is about arguments: {error}"
        );
    }

    /// **A program under a caller `deny` entry is refused** even inside a caller `exec` entry.
    #[test]
    fn a_denied_program_under_an_exec_entry_is_refused() {
        let root = tempfile::tempdir().expect("a directory");
        let target = root.path().join("target/debug");
        std::fs::create_dir_all(&target).expect("a target tree");
        let demo = target.join("demo");
        std::fs::copy(Path::new("/bin/sh").canonicalize().expect("sh"), &demo).expect("a binary");
        let demo = demo.canonicalize().expect("canonical");
        let mut record = selection_record(&[("sh", &["/bin/sh"])]);
        let agent = record.agent.as_mut().expect("an agent");
        agent.filesystem.exec = vec![root.path().join("target")];
        agent.filesystem.deny = vec![root.path().join("target/debug")];

        assert!(
            select_tool(&record, &selection_attachment(), &demo, &demo, &[]).is_err(),
            "a denied program must not run"
        );
    }

    /// **A `deny` entry this run cannot resolve refuses the program**, and an entry that names no
    /// file covers nothing.
    #[test]
    fn an_unresolvable_deny_entry_refuses_and_an_absent_one_does_not() {
        let root = tempfile::tempdir().expect("a directory");
        let target = root.path().join("target/debug");
        std::fs::create_dir_all(&target).expect("a target tree");
        let demo = target.join("demo");
        std::fs::copy(Path::new("/bin/sh").canonicalize().expect("sh"), &demo).expect("a binary");
        let demo = demo.canonicalize().expect("canonical");
        let barrier = root.path().join("barrier");
        std::fs::write(&barrier, b"not a directory").expect("a regular file");
        let mut record = selection_record(&[("sh", &["/bin/sh"])]);
        let agent = record.agent.as_mut().expect("an agent");
        agent.filesystem.exec = vec![root.path().join("target")];
        agent.filesystem.deny = vec![root.path().join("absent")];

        assert!(
            select_tool(&record, &selection_attachment(), &demo, &demo, &[]).is_ok(),
            "a `deny` entry that names no file covers nothing"
        );

        record
            .agent
            .as_mut()
            .expect("an agent")
            .filesystem
            .deny
            .push(barrier.join("under"));

        assert!(
            select_tool(&record, &selection_attachment(), &demo, &demo, &[]).is_err(),
            "a `deny` entry this run cannot resolve must refuse the program"
        );
    }

    /// **A program outside every caller `exec` entry is still refused** when no table names it.
    #[test]
    fn a_program_outside_every_exec_grant_is_still_refused() {
        let root = tempfile::tempdir().expect("a directory");
        std::fs::create_dir_all(root.path().join("target")).expect("a target tree");
        let elsewhere = root.path().join("elsewhere");
        std::fs::copy(Path::new("/bin/sh").canonicalize().expect("sh"), &elsewhere)
            .expect("a binary");
        let mut record = selection_record(&[("sh", &["/bin/sh"])]);
        record.agent.as_mut().expect("an agent").filesystem.exec = vec![root.path().join("target")];

        let error = select_tool(
            &record,
            &selection_attachment(),
            &elsewhere.canonicalize().expect("canonical"),
            &elsewhere.canonicalize().expect("canonical"),
            &[],
        )
        .err()
        .expect("a program outside the exec entries is refused");

        assert!(
            error
                .to_string()
                .contains("no `[tool.<name>] command` matches this program"),
            "{error}"
        );
        assert!(
            error
                .to_string()
                .contains("runs only under an `[agent.filesystem] exec` entry"),
            "a program no table names says that tools are fixed at start: {error}"
        );
    }

    /// **The credential map is keyed by the identity the decision names**: a tool declared through a
    /// symbolic link is keyed by the file it resolves to, which is what the Shell canonicalizes a
    /// spelling or a bare name to.
    #[test]
    fn tool_credential_paths_are_keyed_by_the_programs_canonical_identity() {
        let elsewhere = tempfile::tempdir().expect("a directory");
        let link = elsewhere.path().join("aws-link");
        let target = Path::new("/bin/sh").canonicalize().expect("sh exists");
        std::os::unix::fs::symlink(&target, &link).expect("a link to the program");
        let spelled = link.display().to_string();
        let mut record = selection_record(&[("aws", &[spelled.as_str()])]);
        record
            .tool
            .get_mut("aws")
            .expect("the tool")
            .filesystem
            .read = vec![PathBuf::from("~/.aws")];

        let paths = crate::test_support::with_operator_home(elsewhere.path(), || {
            record.tool_credential_paths()
        });

        assert_eq!(
            paths.get(&target.display().to_string()),
            Some(&vec!["~/.aws".to_string()]),
            "{paths:?}"
        );
        assert!(
            !paths.contains_key("aws-link") && !paths.contains_key("aws"),
            "{paths:?}"
        );
    }

    /// **A tool starts in the caller's directory only inside its own reach**: the agent's workspace
    /// or a tree its lists name; anywhere else falls back to the agent's workspace.
    #[test]
    fn a_callers_directory_is_accepted_only_inside_the_tools_reach() {
        let root = tempfile::tempdir().expect("a directory");
        let root_path = root.path().canonicalize().expect("canonical");
        for relative in ["workspace/src", "vendor/sdk", "elsewhere"] {
            std::fs::create_dir_all(root_path.join(relative)).expect("a directory");
        }
        let workspace = root_path.join("workspace");
        let mut tool = ProcessSpec {
            file_watching: false,
            mach: Default::default(),
            native_filesystem_policy: None,
            command: vec!["/bin/sh".to_string()],
            workspace: None,
            env: Default::default(),
            filesystem: Default::default(),
            network: None,
            grammar: None,
            ingress: Vec::new(),
        };
        tool.filesystem.read = vec![root_path.join("vendor")];

        assert_eq!(
            caller_directory(&workspace.join("src"), &tool, &workspace),
            workspace.join("src"),
            "inside the agent's workspace"
        );
        assert_eq!(
            caller_directory(&root_path.join("vendor/sdk"), &tool, &workspace),
            root_path.join("vendor/sdk"),
            "inside a tree the tool lists"
        );
        assert_eq!(
            caller_directory(&root_path.join("elsewhere"), &tool, &workspace),
            workspace,
            "a directory outside every root falls back"
        );
        assert_eq!(
            caller_directory(&root_path.join("absent"), &tool, &workspace),
            workspace,
            "a directory that does not resolve falls back"
        );
    }

    /// **Selection is by the identity the decision named, compared as given**: a same-named binary
    /// elsewhere, a link to the tool that the decision did not resolve, and a program no `command`
    /// names are all refused.
    #[test]
    fn selection_is_by_resolved_path_and_a_stranger_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;

        let record = selection_record(&[("sh", &["/bin/sh"])]);
        let elsewhere = tempfile::tempdir().expect("a directory");
        let impostor = elsewhere.path().join("sh");
        std::fs::write(&impostor, "#!/bin/sh\n").expect("a same-named program");
        std::fs::set_permissions(&impostor, std::fs::Permissions::from_mode(0o755))
            .expect("it is executable");
        let link = elsewhere.path().join("link-to-sh");
        std::os::unix::fs::symlink(Path::new("/bin/sh").canonicalize().expect("sh"), &link)
            .expect("a link to the tool");

        for program in [impostor.as_path(), link.as_path(), Path::new("/bin/true")] {
            let error = select_tool(&record, &selection_attachment(), program, program, &[])
                .err()
                .unwrap_or_else(|| panic!("{} must not select a tool", program.display()));
            assert!(
                error
                    .to_string()
                    .contains("no `[tool.<name>] command` matches this program"),
                "{error}"
            );
        }
    }
}
