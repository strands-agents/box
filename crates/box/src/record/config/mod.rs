//! The complete configuration that a caller passes to Box.
//!
//! | Input | Kind | Arrives on | What it decides |
//! |---|---|---|---|
//! | `policy` | authority | the configured policy source | which effects are permitted |
//! | `credentials` | authority | the configuration's `[egress.a]` | which secret is attached |
//! | `name` and `box_dir` | state | the configuration | which box this is, and where it keeps private state |
//! | `workload` | selection | `[agent] command`, plus `run`'s trailing argv | which process runs |
//!
//! `run` reads one selected configuration path.
//!
//! | Module | Owns |
//! |---|---|
//! | [`process`] | `[agent]` and `[tool.<name>]`: one `ProcessSpec` each |
//! | [`egress`] | `[egress.a]`: which secret attaches to which request |
//! | [`filesystem`] | the translation of a `ProcessSpec`'s eight lists into containment cells |
//! | [`gateway`] | `[gateway]`: the hosts whose plain HTTP the egress gateway upgrades to HTTPS |
//! | [`grammar`] | `[tool.<name>.grammar]`: the tool grammars a box installs |
//! | [`ingress`] | `[[agent.ingress]]`: where callers reach the agent |
//! | [`limits`] | `[limits.shell]`: the execution timeout of one Shell submission |
//! | [`locations`] | `[locations]`: the names a filesystem rule reads for a path |
//! | `env` | which environment names a process may set, and which Core owns |
//! | [`mounts`] | the incoming mount declarations and their platform checks |
//! | [`mcp`] | `[mcp.<name>]`: which local MCP servers exist, and how each starts |
//! | [`secret_source`] | `[secret-source.<scheme>]`: which host program reads a secret for a scheme |
//! | [`telemetry`] | `[telemetry.<label>]`: where a box's decision records go |
//!
//! One module per key that carries a vocabulary. `mod.rs` keeps only the two wire records and the
//! reconciliation of the inputs.

pub(crate) mod egress;
pub(crate) mod env;
pub(crate) mod filesystem;
pub(crate) mod gateway;
pub(crate) mod grammar;
pub(crate) mod ingress;
pub(crate) mod limits;
pub(crate) mod locations;
pub(crate) mod mcp;
pub(crate) mod mounts;
pub(crate) mod process;
pub(crate) mod secret_source;
pub(crate) mod telemetry;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use policy::{Policy, PolicyEngine, ToolGrammars};
use serde::{Deserialize, Serialize};

use crate::error::{BoxError, ConfigError};
use crate::run::contain::boundary::RuntimeReach;

#[cfg(test)]
use self::egress::routes_for;
use self::egress::{
    BackendTarget, EgressEntry, EgressRoute, Protocol, host_of, routes_for_and_remote,
    validate_egress, validate_egress_and_remote, validate_host_loopback_secrets,
};
#[cfg(test)]
use self::env::{LOADER_HOOK_PREFIXES, LOADER_HOOKS};
#[cfg(test)]
use self::env::{reserved_workload_environment, valid_environment_name};
use self::gateway::Gateway;
use self::limits::Limits;
use self::locations::{LocationRoots, Locations};
use self::process::{ContainedMcp, ProcessSpec};
use self::secret_source::{DeclaredSources, ProtectedPath, SecretSourceEntry};
use credentials::DestinationPattern;

/// The default credential header, and the one whose convention carries a prefix.
pub(super) const DEFAULT_HEADER: &str = "Authorization";

/// The prefix `Authorization` conventionally carries.
pub(super) const BEARER_PREFIX: &str = "Bearer ";

/// The locator scheme that signs in-boundary rather than attaching at one location.
pub(super) const AWS_SCHEME: &str = "aws";

/// The locator scheme naming a credsd credential source, whose type the daemon reports per request.
pub(crate) const CREDSD_SCHEME: &str = "credsd";

/// The locator scheme that provisions a phantom into the workload's environment.
pub(super) const ENV_SCHEME: &str = "env://";

/// The `secret.placement` values an operator may write.
pub(super) const HEADER_PLACEMENT: &str = "header";
pub(super) const BASIC_AUTH_PLACEMENT: &str = "basic_auth";
pub(super) const QUERY_PARAM_PLACEMENT: &str = "query_param";

/// The placement that exists in the vault's vocabulary but has no config spelling.
pub(super) const URL_PATH_PLACEMENT: &str = "url_path";

/// The `secret.inject` values an operator may write. `phantom` is the default: the real secret goes
/// only on a request that carries the route's phantom. `always` attaches it to every request to the
/// destinations, and warns when the phantom is absent or mismatched.
pub(super) const INJECT_PHANTOM: &str = "phantom";
pub(super) const INJECT_ALWAYS: &str = "always";

/// Read the MCP servers declared in one workspace config.
pub(crate) fn read_mcp_servers(path: &Path) -> Result<Vec<mcp::McpServer>, BoxError> {
    let file = ConfigFile::read(path)?;
    let servers = mcp::from_entries(&file.mcp)?;
    if let Some(server) = servers
        .iter()
        .find(|server| server.has_argument_wildcards())
    {
        return Err(ConfigError::Mcp {
            name: server.name.clone(),
            reason: "offline schema generation cannot supply wildcard arguments; use a configuration with concrete arguments".into(),
        }.into());
    }
    Ok(servers)
}

/// The tool grammars that one workspace config installs, checked.
pub(crate) fn read_tool_grammars(path: &Path) -> Result<ToolGrammars, BoxError> {
    let file = ConfigFile::read(path)?;
    Ok(grammar::tool_grammars(&file.tool)?)
}

/// A remote MCP server: an `[egress.<name>]` entry speaking `mcp`, resolved to a discovery URL.
pub(crate) struct RemoteMcpServer {
    /// The entry key, which is the server name a rule reads as `context.input.server`.
    pub(crate) name: String,
    /// The Streamable-HTTP endpoint to discover, derived from the destination.
    pub(crate) url: String,
    /// Each credential to attach, in the order the entry names them.
    pub(crate) credentials: Vec<egress::EgressSecret>,
}

/// Read the remote MCP servers (egress entries speaking `mcp`) from one workspace config.
pub(crate) fn read_remote_mcp_servers(path: &Path) -> Result<Vec<RemoteMcpServer>, BoxError> {
    let file = ConfigFile::read(path)?;
    let (_, remote_mcp) = mcp::partition(&file.mcp)?;
    // Discovery attaches each server's credential itself, so each server's secret is judged here
    // as a run judges it.
    let remote_mcp = remote_mcp_entries(remote_mcp);
    validate_egress_and_remote(&file.egress, &remote_mcp, &file.declared_sources()?)?;
    // Discovery sends a credential to `host.box.internal` over plain HTTP, so the port it names is
    // judged as a run judges it too.
    validate_host_loopback_secrets(
        &file.egress,
        &remote_mcp,
        agent_ingress(file.agent.as_ref()),
    )?;
    let mut servers = Vec::new();
    for (name, remote) in remote_mcp {
        // A re-routed server is reachable only through the backend, and that re-route — with its
        // SigV4/`env://` backend auth — happens at `run` time in the egress gateway. Offline
        // `generate-schema` has no gateway, so it cannot discover a re-routed server; refuse by name
        // rather than silently discover the ORIGINAL host (wrong tools, and it would resolve the
        // phantom-only destination `secret` against that host).
        if !remote.backends.is_empty() {
            return Err(ConfigError::Mcp {
                name,
                reason: "re-routes to a backend, which generate-schema cannot discover (the \
                         re-route and its backend auth apply only at run time, in the egress \
                         gateway). This stops the whole run; generate a schema from a box.toml \
                         without this server for the others, then author this server's mcp:call \
                         rules by hand"
                    .to_string(),
            }
            .into());
        }
        let Some(destination) = remote.destinations.first() else {
            continue;
        };
        let keyed = remote.secret.is_some() || !remote.credential.is_empty();
        let url = remote_mcp_url(destination, keyed);
        // Refused here, by name, so the run stops before a stdio server starts or a secret is
        // read; the discovery client refuses the same URL again.
        if keyed && url.starts_with("http://") && !names_host_loopback(host_of(destination)) {
            return Err(ConfigError::Mcp {
                name,
                reason: format!(
                    "destination {destination:?} is reached over plain HTTP, and generate-schema \
                     sends a credential only over HTTPS, or over plain HTTP to `{loopback}`; \
                     write a server on this machine as \"{loopback}:<port>\"",
                    loopback = egress::HOST_LOOPBACK_NAME
                ),
            }
            .into());
        }
        servers.push(RemoteMcpServer {
            name,
            url,
            credentials: remote
                .secret
                .into_iter()
                .chain(remote.credential.into_values())
                .collect(),
        });
    }
    Ok(servers)
}

/// One process table, with its diagnostic name and typed containment role.
pub(crate) struct ProcessTable {
    pub(crate) name: String,
    pub(crate) spec: ProcessSpec,
    pub(crate) runtime_reach: RuntimeReach,
}

/// Each process table of one configuration, with what judges its filesystem lists.
pub(crate) struct ProcessTables {
    /// `[agent]`, each `[tool.<name>]`, and each stdio `[mcp.<name>]`, with their roles.
    pub(crate) tables: Vec<ProcessTable>,
    /// The policy file of the configuration.
    pub(crate) policy: Option<PathBuf>,
    /// Whether the configuration declares a stdio MCP server.
    pub(crate) declares_stdio_mcp: bool,
    /// Each path that a secret source of the configuration keeps from each workload.
    pub(crate) source_paths: Vec<ProtectedPath>,
}

impl ProcessTables {
    fn of<'a>(
        agent: Option<&'a ProcessSpec>,
        tool: &'a BTreeMap<String, ProcessSpec>,
        contained_mcp: &'a BTreeMap<String, ContainedMcp>,
        policy: Option<PathBuf>,
        declares_stdio_mcp: bool,
        secret_source: &BTreeMap<String, SecretSourceEntry>,
    ) -> Self {
        let agent = agent
            .into_iter()
            .map(|spec| ("[agent]".to_string(), spec, RuntimeReach::Agent));
        let tools = tool
            .iter()
            .map(|(label, spec)| (format!("[tool.{label}]"), spec, RuntimeReach::Leaf));
        let servers = contained_mcp
            .iter()
            .map(|(label, server)| (format!("[mcp.{label}]"), &server.spec, RuntimeReach::Leaf));
        Self {
            tables: agent
                .chain(tools)
                .chain(servers)
                .map(|(name, spec, runtime_reach)| ProcessTable {
                    name,
                    spec: spec.clone(),
                    runtime_reach,
                })
                .collect(),
            policy,
            declares_stdio_mcp,
            source_paths: secret_source::protected_paths(secret_source),
        }
    }
}

/// The secret sources of one workspace config: its `[secret-source.<scheme>]` tables and its
/// process tables.
pub(crate) fn read_secret_sources(
    path: &Path,
) -> Result<(BTreeMap<String, SecretSourceEntry>, ProcessTables), BoxError> {
    let file = ConfigFile::read(path)?;
    let contained = mcp::contained_specs(&file.mcp);
    let tables = ProcessTables::of(
        file.agent.as_ref(),
        &file.tool,
        &contained,
        file.policy_path(path),
        !contained.is_empty(),
        &file.secret_source,
    );
    Ok((file.secret_source, tables))
}

/// Each remote MCP server as the egress entry that routes it, keyed by the server's name.
fn remote_mcp_entries(servers: Vec<mcp::HttpMcp>) -> BTreeMap<String, EgressEntry> {
    servers
        .into_iter()
        .map(|remote| {
            (
                remote.name,
                EgressEntry {
                    destinations: remote.destinations,
                    protocol: Protocol::Mcp,
                    secret: remote.secret,
                    credential: remote.credential,
                    // A remote MCP server re-routes to its declared backend, exactly as an
                    // `[egress.<name>]` entry does; an empty list means no re-route.
                    backends: remote.backends,
                },
            )
        })
        .collect()
}

/// Derive the Streamable-HTTP endpoint from an egress destination: `scheme://host[:port]/mcp`.
/// No port or port 443 is HTTPS; port 80 or any other explicit port is plain HTTP, which is how a
/// local fixture on a custom port is reached. A server with a credential (`keyed`) on a host that
/// is not loopback is HTTPS on every port, as `box run` carries a credential only over TLS there;
/// on a loopback host it keeps plain HTTP, and discovery sends the credential only to
/// `host.box.internal`. `/mcp` is the de-facto endpoint for these servers.
pub(crate) fn remote_mcp_url(destination: &str, keyed: bool) -> String {
    let after_scheme = destination
        .split_once("://")
        .map_or(destination, |(_, rest)| rest);
    let authority = after_scheme.split('/').next().unwrap_or(after_scheme);
    let host = host_of(destination);
    let port = authority
        .strip_prefix(host)
        .and_then(|rest| rest.strip_prefix(':'))
        .and_then(|port| port.parse::<u16>().ok());
    let tls = keyed && !loopback_host(host);
    match port {
        None | Some(443) => format!("https://{host}/mcp"),
        Some(other) if tls => format!("https://{host}:{other}/mcp"),
        Some(80) => format!("http://{host}/mcp"),
        Some(other) => format!("http://{host}:{other}/mcp"),
    }
}

/// Whether `host` names this machine's loopback: a loopback address, `localhost`, or
/// `host.box.internal`, in any letter case and with or without a trailing dot.
fn loopback_host(host: &str) -> bool {
    let name = host.strip_suffix('.').unwrap_or(host);
    name.parse::<std::net::IpAddr>()
        .is_ok_and(|address| address.is_loopback())
        || name.eq_ignore_ascii_case("localhost")
        || names_host_loopback(host)
}

/// Whether `host` is `host.box.internal`, in any letter case and with or without a trailing dot.
fn names_host_loopback(host: &str) -> bool {
    host.strip_suffix('.')
        .unwrap_or(host)
        .eq_ignore_ascii_case(egress::HOST_LOOPBACK_NAME)
}

/// One loaded authority source and the filesystem identity that supplied its bytes.
#[derive(Debug, Clone)]
pub(crate) struct AuthoritySource {
    path: PathBuf,
    opened: Arc<std::fs::File>,
    device: u64,
    inode: u64,
}

impl AuthoritySource {
    pub(crate) fn read(path: &Path, kind: &'static str) -> Result<(Self, String), ConfigError> {
        let canonical = path
            .canonicalize()
            .map_err(|source| ConfigError::AuthorityRead {
                kind,
                path: path.to_path_buf(),
                source,
            })?;
        let mut file =
            crate::record::layout::open_without_following(&canonical).map_err(|source| {
                ConfigError::AuthorityRead {
                    kind,
                    path: canonical.clone(),
                    source,
                }
            })?;
        let metadata = file
            .metadata()
            .map_err(|source| ConfigError::AuthorityRead {
                kind,
                path: canonical.clone(),
                source,
            })?;
        if !metadata.is_file() {
            return Err(ConfigError::Contract {
                reason: format!(
                    "{kind} source {} is not a regular file",
                    canonical.display()
                ),
            });
        }
        use std::os::unix::fs::MetadataExt as _;
        if metadata.nlink() != 1 {
            return Err(ConfigError::Contract {
                reason: format!(
                    "{kind} source {} has more than one filesystem name",
                    canonical.display()
                ),
            });
        }
        let mut text = String::new();
        file.read_to_string(&mut text)
            .map_err(|source| ConfigError::AuthorityRead {
                kind,
                path: canonical.clone(),
                source,
            })?;
        let source = Self {
            path: canonical,
            opened: Arc::new(file),
            device: {
                use std::os::unix::fs::MetadataExt as _;
                metadata.dev()
            },
            inode: {
                use std::os::unix::fs::MetadataExt as _;
                metadata.ino()
            },
        };
        source.verify(kind)?;
        Ok((source, text))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn opened(&self) -> &std::fs::File {
        &self.opened
    }

    pub(crate) fn matches(&self, candidate: &Path) -> bool {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::metadata(candidate)
            .map(|metadata| metadata.dev() == self.device && metadata.ino() == self.inode)
            .unwrap_or(false)
    }

    pub(crate) fn verify(&self, kind: &'static str) -> Result<(), ConfigError> {
        let has_one_name = {
            use std::os::unix::fs::MetadataExt as _;
            self.opened
                .metadata()
                .map(|metadata| metadata.nlink() == 1)
                .unwrap_or(false)
        };
        if has_one_name && self.matches(&self.path) {
            return Ok(());
        }
        Err(ConfigError::AuthorityChanged {
            kind,
            path: self.path.clone(),
        })
    }
}

/// One complete run configuration, before the box directory supplies its identity.
pub(crate) struct RunContract {
    source: AuthoritySource,
    box_directory: PathBuf,
    workspace: PathBuf,
    file: ConfigFile,
    grammars: ToolGrammars,
}

impl RunContract {
    /// Inspect feature selection without creating Box state or accepting a run contract.
    #[cfg(all(target_os = "linux", feature = "native-filesystem-policy"))]
    pub(crate) fn native_selection(path: &Path) -> Result<bool, BoxError> {
        let (source, text) = AuthoritySource::read(path, "configuration")?;
        Ok(ConfigFile::parse(&text, source.path())?.uses_native_filesystem())
    }

    /// Read the selected configuration and settle the agent's workspace against `invocation`.
    pub(crate) fn read(path: &Path, invocation: &Path) -> Result<Self, BoxError> {
        Self::read_placed(path, invocation, |box_dir| {
            crate::record::layout::create_box_directory_if_absent(box_dir)?;
            Ok(box_dir.to_path_buf())
        })
    }

    /// As [`read`](Self::read), with the box in the directory that `place` gives for the declared
    /// `box_dir`.
    pub(crate) fn read_placed(
        path: &Path,
        invocation: &Path,
        place: impl FnOnce(&Path) -> Result<PathBuf, BoxError>,
    ) -> Result<Self, BoxError> {
        let (source, text) = AuthoritySource::read(path, "configuration")?;
        let file = ConfigFile::parse(&text, source.path())?;
        let grammars = grammar::tool_grammars(&file.tool)?;
        if !file.box_dir.is_absolute() {
            return Err(ConfigError::Contract {
                reason: format!("`box_dir` must be absolute: {}", file.box_dir.display()),
            }
            .into());
        }
        let box_directory = place(&file.box_dir)?;
        let workspace = file
            .agent
            .as_ref()
            .and_then(|agent| agent.workspace.as_deref())
            .unwrap_or(invocation);
        let workspace = workspace
            .canonicalize()
            .map_err(|source| ConfigError::Workspace {
                reason: format!("cannot resolve {}: {source}", workspace.display()),
            })?;
        if !workspace.is_dir() {
            return Err(ConfigError::Workspace {
                reason: format!("{} is not a directory", workspace.display()),
            }
            .into());
        }
        crate::record::workspace::refuse_operator_home(&workspace)?;
        // Every spec's declared home, before anything starts: the box directory holds no home, and a
        // home inside it would be state one box's own interpreters could name.
        for (table, spec) in file.declared_specs() {
            if let Some(home) = spec.env.get("HOME") {
                crate::record::layout::refuse_home_in_box_state(
                    Path::new(home),
                    &box_directory,
                    &table,
                )?;
            }
        }
        Ok(Self {
            source,
            box_directory,
            workspace,
            file,
            grammars,
        })
    }

    #[cfg(all(target_os = "macos", feature = "native-filesystem-policy"))]
    pub(crate) fn experimental_features(&self) -> &ExperimentalFeatures {
        &self.file.experimental_features
    }

    #[cfg(all(target_os = "linux", feature = "native-filesystem-policy"))]
    pub(crate) fn uses_native_filesystem(&self) -> bool {
        self.file.uses_native_filesystem()
    }

    pub(crate) fn box_directory(&self) -> &Path {
        &self.box_directory
    }

    /// The agent's effective working directory, canonical.
    pub(crate) fn workspace(&self) -> &Path {
        &self.workspace
    }

    pub(crate) fn validate_declared_directory(&self) -> Result<(), BoxError> {
        self.validate_directory(&self.box_directory)
    }

    pub(crate) fn validate_directory(&self, root: &Path) -> Result<(), BoxError> {
        let root = root
            .canonicalize()
            .map_err(|source| ConfigError::Contract {
                reason: format!("cannot resolve `box_dir` {}: {source}", root.display()),
            })?;
        if crate::record::layout::lies_within(&root, &self.workspace) {
            return Err(ConfigError::Contract {
                reason: format!(
                    "`box_dir` {} is equal to or below the agent's workspace {}",
                    root.display(),
                    self.workspace.display()
                ),
            }
            .into());
        }
        if crate::record::layout::lies_within(self.source.path(), &root) {
            return Err(ConfigError::Contract {
                reason: format!(
                    "configuration source {} is inside `box_dir` {}",
                    self.source.path().display(),
                    root.display()
                ),
            }
            .into());
        }
        if let Some(policy_path) = self.file.policy_path(self.source.path()) {
            let canonical =
                policy_path
                    .canonicalize()
                    .map_err(|source| ConfigError::AuthorityRead {
                        kind: "policy",
                        path: policy_path,
                        source,
                    })?;
            if crate::record::layout::lies_within(&canonical, &root) {
                return Err(ConfigError::Contract {
                    reason: format!(
                        "policy source {} is inside `box_dir` {}",
                        canonical.display(),
                        root.display()
                    ),
                }
                .into());
            }
        }
        Ok(())
    }

    /// The request behind `policy generate-schema`, whose policy can be absent or unfinished,
    /// because the schema helps to write it.
    pub(crate) fn into_schema_request(
        mut self,
        root: &crate::record::layout::BoxRoot,
    ) -> Result<ConfigureRequest, BoxError> {
        let policy = self.file.policy_path(self.source.path());
        self.file.policy = None;
        let mut request = self.into_request(root)?;
        // so no server can write the policy's place
        request.record.policy = policy;
        Ok(request)
    }

    pub(crate) fn into_request(
        self,
        root: &crate::record::layout::BoxRoot,
    ) -> Result<ConfigureRequest, BoxError> {
        let policy_path = self.file.policy_path(self.source.path());
        let (mcp_servers, http_mcp) = crate::record::config::mcp::partition(&self.file.mcp)?;
        mcp::refuse_overlapping_wildcard_commands(&mcp_servers, |server| {
            Some(server.arguments().to_vec())
        })?;
        let contained_mcp = crate::record::config::mcp::contained_specs(&self.file.mcp);
        let (policy, policy_source) = read_authored_policy(
            policy_path.as_deref(),
            mcp_servers.is_empty() && http_mcp.is_empty(),
            &policy_operator(&self.file.locations)?.0,
            &self.grammars,
        )?;
        if let Some(source) = &policy_source
            && crate::record::layout::lies_within(source.path(), root.root())
        {
            return Err(ConfigError::Contract {
                reason: format!(
                    "policy source {} is inside `box_dir` {}",
                    source.path().display(),
                    root.root().display()
                ),
            }
            .into());
        }
        // Remote MCP is now declared as `[mcp.<name>] type = "http"`; the retired
        // `[egress.<name>] protocol = "mcp"` spelling is refused so there is one way to name one.
        if let Some((name, _)) = self
            .file
            .egress
            .iter()
            .find(|(_, entry)| entry.protocol == Protocol::Mcp)
        {
            return Err(ConfigError::Contract {
                reason: format!(
                    "`[egress.{name}]` sets `protocol = \"mcp\"`, which is no longer supported; \
                     declare a remote MCP server as `[mcp.{name}]` with `type = \"http\"`"
                ),
            }
            .into());
        }
        // Remote MCP keeps its own collection, separate from the operator's `[egress.*]` entries.
        // A name shared between `[mcp.foo]` and `[egress.foo]` therefore cannot silently overwrite an
        // operator credential binding; the two are validated together so a shared HOST is still
        // refused. Internally each remote server is an egress entry with `protocol = "mcp"`.
        let egress = self.file.egress.clone();
        let remote_mcp = remote_mcp_entries(http_mcp);
        let declared = self.file.declared_sources()?;
        validate_egress_and_remote(&egress, &remote_mcp, &declared)?;
        validate_host_loopback_secrets(
            &egress,
            &remote_mcp,
            agent_ingress(self.file.agent.as_ref()),
        )?;
        let _ = routes_for_and_remote(&egress, &remote_mcp, &declared)?;
        let mut sources = vec![self.source];
        if let Some(source) = policy_source {
            sources.push(source);
        }
        let telemetry = telemetry::checked(&self.file.telemetry, root.root(), &declared)?;
        Ok(ConfigureRequest {
            record: Record {
                version: record_version(
                    root.box_id(),
                    &self.file.locations,
                    self.file.file_attributes,
                    self.file.monty,
                    &self.file.experimental_features,
                    &self.file.limits,
                    self.file
                        .agent
                        .iter()
                        .chain(self.file.tool.values())
                        .chain(contained_mcp.values().map(|m| &m.spec)),
                    &mcp_servers,
                    self.file.agent.as_ref(),
                    has_backend(&egress, &remote_mcp),
                    &self.file.gateway,
                    &telemetry,
                    holds_secret_source_keys(&self.file.secret_source, &egress, &remote_mcp),
                    self.file
                        .policy
                        .as_ref()
                        .map_or(Enforcement::Enforce, |key| key.enforcement),
                    egress::holds_secret_type(&egress, &remote_mcp),
                    holds_multi_credential_keys(&egress, &remote_mcp),
                ),
                experimental_features: self.file.experimental_features.in_record(
                    holds_secret_source_keys(&self.file.secret_source, &egress, &remote_mcp),
                ),
                file_attributes: self.file.file_attributes,
                monty: self.file.monty,
                gateway: self.file.gateway.clone(),
                limits: self.file.limits.clone(),
                locations: self.file.locations.clone(),
                box_id: root.box_id().to_string(),
                box_dir: root.root().to_path_buf(),
                name: self.file.name.clone(),
                policy: policy.as_ref().map(|source| source.origin.clone()),
                enforcement: self
                    .file
                    .policy
                    .as_ref()
                    .map_or(Enforcement::Enforce, |key| key.enforcement),
                agent: self.file.agent.clone(),
                tool: self.file.tool.clone(),
                secret_source: self.file.secret_source.clone(),
                egress,
                remote_mcp,
                mcp: mcp_servers,
                contained_mcp,
                telemetry,
            },
            policy,
            grammars: self.grammars,
            sources,
        })
    }
}

/// What `configure` was given, validated.
pub(crate) struct ConfigureRequest {
    /// The authored Dogwood text, or `None` for a box that grants nothing.
    pub(crate) policy: Option<Policy>,

    /// The record to store, from which every later verb rebuilds the above.
    pub(crate) record: Record,

    /// The tool grammars the record's `[tool.<name>.grammar]` tables hold, checked.
    pub(crate) grammars: ToolGrammars,

    /// The loaded source identities that the interpreters protect from mutation.
    pub(crate) sources: Vec<AuthoritySource>,
}

impl ConfigureRequest {
    pub(crate) fn verify_sources(&self) -> Result<(), BoxError> {
        for source in &self.sources {
            source.verify("authority")?;
        }
        Ok(())
    }
}

/// What `configure` stores, and every later verb reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    /// The record format's version.
    pub(crate) version: u32,

    /// The operator-selected experimental enforcement mechanisms.
    #[serde(
        default,
        rename = "experimental-features",
        skip_serializing_if = "ExperimentalFeatures::is_disabled"
    )]
    pub(crate) experimental_features: ExperimentalFeatures,

    /// Whether each macOS write grant may also set file attributes.
    #[serde(
        default,
        rename = "file-attributes",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub(crate) file_attributes: bool,
    /// Whether a bare `python3` or `python` in the Shell runs Monty. `false` leaves both names to
    /// resolve like any other program the Shell starts.
    #[serde(default = "monty_default", skip_serializing_if = "is_true")]
    pub(crate) monty: bool,
    /// The box-wide egress gateway settings.
    #[serde(default, skip_serializing_if = "Gateway::is_default")]
    pub(crate) gateway: Gateway,
    /// The operator-selected execution limits.
    #[serde(default, skip_serializing_if = "Limits::is_default")]
    pub(crate) limits: Limits,
    /// The directories each location names, as written.
    #[serde(default, skip_serializing_if = "Locations::is_empty")]
    pub(crate) locations: Locations,

    /// The immutable identity that Box generated for this directory.
    pub(crate) box_id: String,

    /// The caller-selected directory that holds this box's private state.
    pub(crate) box_dir: PathBuf,

    /// The operator's name for this box.
    pub(crate) name: String,

    /// Where the operator's policy came from. Diagnostics only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) policy: Option<PathBuf>,

    /// How the policy's verdicts apply; absent means they are enforced.
    #[serde(default, skip_serializing_if = "Enforcement::is_enforce")]
    pub(crate) enforcement: Enforcement,

    /// The agent this box runs, as `[agent]` declared it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) agent: Option<ProcessSpec>,

    /// The tools the hosted Shell may start, as `[tool.<name>]` declared them.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) tool: BTreeMap<String, ProcessSpec>,

    /// The host programs that read a secret for a scheme, as `[secret-source.<scheme>]` declared them.
    #[serde(
        default,
        rename = "secret-source",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub(crate) secret_source: BTreeMap<String, SecretSourceEntry>,

    /// The credential declarations, verbatim.
    #[serde(default, rename = "egress", skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) egress: BTreeMap<String, EgressEntry>,

    /// The remote (HTTP) MCP servers, from `box.toml`'s `[mcp.<name>] type = "http"` tables. Kept in
    /// its own collection rather than folded into `egress`: a name shared between `[mcp.foo]` and
    /// `[egress.foo]` must not let one silently overwrite the other's credential binding. Each entry
    /// is an egress entry with `protocol = "mcp"`, and the gateway routes it beside the plain-HTTP
    /// egress.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) remote_mcp: BTreeMap<String, EgressEntry>,

    /// The MCP servers declared by `box.toml`'s `[mcp.<name>]` tables, described in
    /// `crates/box/README.md#the-interface`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) mcp: Vec<crate::record::config::mcp::McpServer>,

    /// The local MCP servers that run contained, keyed by server name → the `ProcessSpec` their
    /// `[mcp.<name>]` grants describe. Every stdio server has one — containment is not optional —
    /// so this holds exactly the stdio servers in `mcp`. Kept beside `mcp` (which stays
    /// identity-only) so the broker can look up a server's containment at spawn without threading it
    /// through `McpServer`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) contained_mcp: BTreeMap<String, ContainedMcp>,

    /// The telemetry targets this box declares, each vendor kind stored as the `otlp` target it
    /// stands for.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) telemetry: BTreeMap<String, telemetry::TelemetryEntry>,
}

/// The ordinary record format; native enforcement uses version 22. Version 28 adds `backends` to an
/// `[egress.<name>]` entry (a destination re-routes to one backend), so a build that predates the
/// re-route is refused with a version mismatch rather than failing on the unknown `backends` field.
/// Versions 25 through 27 cover `file-attributes`, whole-argument MCP wildcards, and configured
/// execution limits, each documented on its constant below.
/// Version 21 adds `network` to each
/// `[tool.<name>]`, and stores a stdio MCP server's network in its spec's `network`, where version
/// 20 kept a separate `native_egress` flag on `ContainedMcp`. Version 20 names a secret's injection mode
/// `secret.inject`, taking `phantom` or `always`, where version 19 took `secret.phantom` with
/// `strict` or `advisory`. Version 18 names a telemetry target's records with `include`, taking
/// `deny`, `permit`, or `trace`, where version 17 took `signals`.
/// Version 17 adds the `contained_mcp` map (one `ContainedMcp` per stdio MCP server, since every
/// stdio server is now contained), so a v16 record that predates it is refused with a version
/// mismatch rather than silently losing containment. Version 16 dropped the credsd `secret.type`
/// key.
pub(crate) const RECORD_VERSION: u32 = 21;

/// Version 22 prevents older builds from resuming a box without each experimental feature it selects.
const EXPERIMENTAL_RECORD_VERSION: u32 = 22;
const PROCESS_POLICY_RECORD_VERSION: u32 = 23;
/// The record version of a record with two stdio MCP servers on one program.
const SHARED_PROGRAM_RECORD_VERSION: u32 = 24;
/// The record version of a record that selects `file-attributes`, so an older build refuses the box
/// rather than resuming it without the write grants it was configured with.
const FILE_ATTRIBUTES_RECORD_VERSION: u32 = 25;
const MCP_ARGUMENT_WILDCARDS_RECORD_VERSION: u32 = 26;
/// The record version that preserves configured execution limits.
const LIMITS_RECORD_VERSION: u32 = 27;
const MCP_ABSOLUTE_COMMAND_RECORD_VERSION: u32 = 28;
/// The record version of a record whose agent declares an ingress.
const INGRESS_RECORD_VERSION: u32 = 29;
/// The record version of a record whose egress re-routes a destination to a backend.
const BACKEND_RECORD_VERSION: u32 = 30;
const SHELL_SIZE_LIMITS_RECORD_VERSION: u32 = 31;
/// The record version of a record whose `[gateway]` upgrades a host's plain HTTP, so an older build
/// refuses the box rather than resuming it with those requests refused on port 80.
const UPGRADE_HTTP_RECORD_VERSION: u32 = 32;
/// The record version of a record that sets `limits.shell.max_stdin`, so an older build refuses the
/// box rather than resuming it with the default stdin limit.
const SHELL_STDIN_LIMIT_RECORD_VERSION: u32 = 33;
/// The record version of a record whose box identity a caller supplied, so an older build refuses
/// the box by its version rather than by its identity.
pub(crate) const SUPPLIED_IDENTITY_RECORD_VERSION: u32 = 34;
/// The record version of a record whose process selects `file-watching`, so an older build
/// refuses the box rather than resuming it with FSEvents refused.
const FILE_WATCHING_RECORD_VERSION: u32 = 35;
/// The record version of a record whose telemetry target uses `accepts`, `headers`,
/// `secret.prefix`, `secret.placement`, or a secret that is not read from the environment. A vendor
/// kind stores these, so an earlier build refuses the record instead of sending without them.
const TELEMETRY_EXPORT_RECORD_VERSION: u32 = 36;
/// The record version of a record with `monty = false`, so an older build refuses the box rather
/// than resuming it with a bare `python3` running Monty again.
const MONTY_OFF_RECORD_VERSION: u32 = 37;
/// The record version of a record whose process declares a `filesystem.deny_write` list.
const DENY_WRITE_RECORD_VERSION: u32 = 38;
/// The record version of a record that holds a `[secret-source.<scheme>]` table or a `secret.env`
/// key, so an older build refuses the box by its version.
const SECRET_SOURCE_RECORD_VERSION: u32 = 39;

/// Monty is on unless the operator turns it off.
fn monty_default() -> bool {
    true
}

/// A record leaves `monty` out while it holds the default.
fn is_true(value: &bool) -> bool {
    *value
}
/// The record version of a record whose telemetry targets name `mcp_tool_calls`, so an older build
/// refuses the box rather than resuming it with those records dropped.
const TOOL_CALLS_RECORD_VERSION: u32 = 40;
/// The record version of a record whose policy applies in log-only mode, so an older build refuses
/// the box rather than enforcing a policy the operator asked to trial.
const LOG_ONLY_RECORD_VERSION: u32 = 41;
/// The record version that preserves nonempty incoming mount declarations.
const MOUNTS_RECORD_VERSION: u32 = 42;
/// The record version of a record whose egress or remote MCP secret names a `secret.type`, so an
/// older build refuses the box rather than signing a token route's reference as AWS.
const SECRET_TYPE_RECORD_VERSION: u32 = 43;
/// The record version of a record whose process declares a `mach` table, so an older build refuses
/// the box rather than resuming it with those Mach services refused.
const MACH_RECORD_VERSION: u32 = 44;
/// The record version of a record that sets any resource key in `[limits]`, so an older build
/// refuses the box rather than resuming it with its workload uncapped.
const RESOURCE_LIMITS_RECORD_VERSION: u32 = 45;
/// The record version of a record whose egress or remote MCP route has a `credential` table, a
/// `secret.env` list, or `required`, so an older build refuses the box rather than attaching one
/// credential under one variable.
const MULTI_CREDENTIAL_RECORD_VERSION: u32 = 46;
/// The record version of a record that declares `[locations]`, so an older build refuses the box
/// rather than resuming it with rules on a location that match nothing.
const LOCATIONS_RECORD_VERSION: u32 = 47;

/// Experimental mechanisms require explicit operator selection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub(crate) struct ExperimentalFeatures {
    #[serde(default)]
    pub(crate) native_filesystem_policy: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) tool_grammars: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) ingress: bool,
    /// The former switch of `[secret-source.<scheme>]`, which a configuration or a stored record
    /// can still hold.
    #[serde(default, skip_serializing_if = "FormerSwitch::is_absent")]
    secret_sources: FormerSwitch,
}

/// A key of `[experimental-features]` whose feature needs no switch: `true` selects nothing,
/// `false` beside a table is refused, and a record holds `true` only so that a build that needed
/// the switch reads the record.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
struct FormerSwitch(Option<bool>);

impl FormerSwitch {
    fn is_absent(&self) -> bool {
        self.0.is_none()
    }

    /// Whether a configuration wrote `false`, which no build read as "load the table".
    fn is_off(&self) -> bool {
        self.0 == Some(false)
    }
}

impl ExperimentalFeatures {
    /// These features as a record holds them: the former `secret-sources` switch is `true` when
    /// the record holds a secret source or a `secret.env` key, and absent otherwise, whatever
    /// the configuration wrote.
    fn in_record(&self, holds_secret_source_keys: bool) -> Self {
        Self {
            secret_sources: FormerSwitch(holds_secret_source_keys.then_some(true)),
            ..self.clone()
        }
    }

    fn is_disabled(&self) -> bool {
        !self.native_filesystem_policy
            && !self.tool_grammars
            && !self.ingress
            && self.secret_sources.is_absent()
    }

    fn record_version(&self) -> u32 {
        if self.native_filesystem_policy {
            EXPERIMENTAL_RECORD_VERSION
        } else {
            RECORD_VERSION
        }
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if self.native_filesystem_policy
            && !cfg!(any(
                all(target_os = "macos", feature = "native-filesystem-policy"),
                all(
                    target_os = "linux",
                    any(target_arch = "aarch64", target_arch = "x86_64"),
                    target_pointer_width = "64",
                    feature = "native-filesystem-policy"
                )
            ))
        {
            return Err(ConfigError::ExperimentalFeatureUnavailable {
                feature: "native-filesystem-policy",
            });
        }
        Ok(())
    }
}

/// The highest record version required by the features a record holds.
#[allow(clippy::too_many_arguments)]
fn record_version<'a>(
    box_id: &str,
    locations: &Locations,
    file_attributes: bool,
    monty: bool,
    features: &ExperimentalFeatures,
    limits: &Limits,
    specs: impl Iterator<Item = &'a ProcessSpec> + Clone,
    mcp: &[crate::record::config::mcp::McpServer],
    agent: Option<&ProcessSpec>,
    has_backend: bool,
    gateway: &Gateway,
    targets: &BTreeMap<String, telemetry::TelemetryEntry>,
    secret_source_keys: bool,
    enforcement: Enforcement,
    secret_type: bool,
    multi_credential: bool,
) -> u32 {
    let ingress = agent.is_some_and(|agent| !agent.ingress.is_empty());
    if !locations.is_empty() {
        LOCATIONS_RECORD_VERSION
    } else if multi_credential {
        MULTI_CREDENTIAL_RECORD_VERSION
    } else if limits.has_resource_limits() {
        RESOURCE_LIMITS_RECORD_VERSION
    } else if specs.clone().any(|spec| !spec.mach.is_empty()) {
        MACH_RECORD_VERSION
    } else if secret_type {
        SECRET_TYPE_RECORD_VERSION
    } else if specs
        .clone()
        .any(|spec| !spec.filesystem.receive_mounts.is_empty())
    {
        MOUNTS_RECORD_VERSION
    } else if enforcement.is_log_only() {
        LOG_ONLY_RECORD_VERSION
    } else if telemetry::names_tool_calls(targets) {
        TOOL_CALLS_RECORD_VERSION
    } else if secret_source_keys {
        SECRET_SOURCE_RECORD_VERSION
    } else if specs
        .clone()
        .any(|spec| !spec.filesystem.deny_write.is_empty())
    {
        DENY_WRITE_RECORD_VERSION
    } else if !monty {
        MONTY_OFF_RECORD_VERSION
    } else if telemetry::needs_export_record(targets) {
        TELEMETRY_EXPORT_RECORD_VERSION
    } else if specs.clone().any(|spec| spec.file_watching) {
        FILE_WATCHING_RECORD_VERSION
    } else if !generated_box_identity(box_id) {
        SUPPLIED_IDENTITY_RECORD_VERSION
    } else if limits.shell.has_stdin_limit() {
        SHELL_STDIN_LIMIT_RECORD_VERSION
    } else if !gateway.is_default() {
        UPGRADE_HTTP_RECORD_VERSION
    } else if limits.shell.has_size_limits() {
        SHELL_SIZE_LIMITS_RECORD_VERSION
    } else if has_backend {
        BACKEND_RECORD_VERSION
    } else if ingress {
        INGRESS_RECORD_VERSION
    } else if mcp
        .iter()
        .any(|server| Path::new(server.executable()).is_absolute())
    {
        MCP_ABSOLUTE_COMMAND_RECORD_VERSION
    } else if !limits.is_default() {
        LIMITS_RECORD_VERSION
    } else if mcp.iter().any(|server| server.argument_wildcards) {
        MCP_ARGUMENT_WILDCARDS_RECORD_VERSION
    } else if file_attributes {
        FILE_ATTRIBUTES_RECORD_VERSION
    } else if crate::record::config::mcp::shares_a_program(mcp) {
        SHARED_PROGRAM_RECORD_VERSION
    } else {
        process_record_version(features, specs)
    }
}

/// Whether any egress or remote-MCP entry re-routes its destination to a backend.
fn has_backend(
    egress: &BTreeMap<String, EgressEntry>,
    remote_mcp: &BTreeMap<String, EgressEntry>,
) -> bool {
    egress
        .values()
        .chain(remote_mcp.values())
        .any(|entry| !entry.backends.is_empty())
}

/// Whether a record holds a key that only `SECRET_SOURCE_RECORD_VERSION` reads: a
/// `[secret-source.<scheme>]` table, or a `secret.env` key on a route or a remote MCP server.
fn holds_secret_source_keys(
    secret_source: &BTreeMap<String, SecretSourceEntry>,
    egress: &BTreeMap<String, EgressEntry>,
    remote_mcp: &BTreeMap<String, EgressEntry>,
) -> bool {
    !secret_source.is_empty()
        || egress
            .values()
            .chain(remote_mcp.values())
            .any(EgressEntry::names_a_placeholder_variable)
}

/// Whether an egress or remote-MCP route uses a key that only `MULTI_CREDENTIAL_RECORD_VERSION`
/// reads.
fn holds_multi_credential_keys(
    egress: &BTreeMap<String, EgressEntry>,
    remote_mcp: &BTreeMap<String, EgressEntry>,
) -> bool {
    egress
        .values()
        .chain(remote_mcp.values())
        .any(EgressEntry::holds_multi_credential_keys)
}

fn process_record_version<'a>(
    features: &ExperimentalFeatures,
    specs: impl Iterator<Item = &'a ProcessSpec>,
) -> u32 {
    if specs
        .into_iter()
        .any(|spec| spec.native_filesystem_policy.is_some())
    {
        PROCESS_POLICY_RECORD_VERSION
    } else {
        features.record_version()
    }
}

/// A key an earlier build read, and what replaced it.
struct RemovedKey {
    key: &'static str,
    replacement: &'static str,
}

/// The removed top-level keys, in the order they are reported.
const REMOVED_TOP_LEVEL_KEYS: [RemovedKey; 3] = [
    RemovedKey {
        key: "[filesystem]",
        replacement: "`[agent.filesystem]`, naming each path the agent's own syscalls reach",
    },
    RemovedKey {
        key: "workspace",
        replacement: "`[agent] workspace`, the agent's initial working directory",
    },
    RemovedKey {
        key: "[env]",
        replacement: "`[agent] env`, the agent's literal environment",
    },
];

/// The removed `[agent]` keys.
const REMOVED_AGENT_KEYS: [RemovedKey; 5] = [
    RemovedKey {
        key: "[agent] packs",
        replacement: "nothing: a box reaches its runtime minimum and what `[agent.filesystem]` \
                      names, and its environment is `[agent] env`",
    },
    RemovedKey {
        key: "[agent] code",
        replacement: "`[agent.filesystem] read`",
    },
    RemovedKey {
        key: "[agent] default_command",
        replacement: "`[agent] command`, which a trailing `run` argv appends to",
    },
    RemovedKey {
        key: "[agent] read",
        replacement: "`[agent.filesystem] read`",
    },
    RemovedKey {
        key: "[agent] write",
        replacement: "`[agent.filesystem] write`, which no longer implies read",
    },
];

/// The removed `[telemetry.<label>]` keys.
const REMOVED_TELEMETRY_KEYS: [RemovedKey; 1] = [RemovedKey {
    key: "[telemetry.<label>] signals",
    replacement: "`[telemetry.<label>] include`, naming `deny`, `permit`, or `trace`, where \
                  `trace` covers both the agent's spans and the control plane",
}];

/// The removed `[tool.<name>]` keys.
const REMOVED_TOOL_KEYS: [RemovedKey; 3] = [
    RemovedKey {
        key: "[tool.<name>] exec",
        replacement: "`[tool.<name>] command`, the invocation prefix that selects the tool",
    },
    RemovedKey {
        key: "[tool.<name>] read",
        replacement: "`[tool.<name>.filesystem] read`",
    },
    RemovedKey {
        key: "[tool.<name>] write",
        replacement: "`[tool.<name>.filesystem] write`",
    },
];

/// The one `[tool.<name>.filesystem]` list a tool no longer states. A tool tests existence and
/// reads metadata across the operator home by default, so a per-path `metadata` grant is redundant;
/// `[agent.filesystem]` keeps `metadata`, because the agent box denies existence.
const REMOVED_TOOL_FILESYSTEM_METADATA: RemovedKey = RemovedKey {
    key: "[tool.<name>.filesystem] metadata",
    replacement: "nothing — a tool tests existence and reads metadata across the operator home by \
                  default, so it states no `metadata` list; only `[agent.filesystem]` \
                  takes `metadata`",
};

/// The removed `secret` key of an `[egress.<name>]` or `[mcp.<name>]` entry.
const REMOVED_SECRET_PHANTOM: RemovedKey = RemovedKey {
    key: "secret.phantom",
    replacement: "`secret.inject`: `\"strict\"` is now `\"phantom\"`, and `\"advisory\"` is now \
                  `\"always\"`",
};

const REMOVED_TOOL_FILESYSTEM_EXEC: RemovedKey = RemovedKey {
    key: "[tool.<name>.filesystem] exec",
    replacement: "nothing — a tool runs its whole toolchain through broad exec on macOS, \
                  so it states no `exec` list; only `[agent.filesystem]` takes `exec`",
};

const REMOVED_MCP_FILESYSTEM_METADATA: RemovedKey = RemovedKey {
    key: "[mcp.<name>.filesystem] metadata",
    replacement: "nothing — a stdio MCP server tests existence and reads metadata across the \
                  operator home by default, so it states no `metadata` list; only \
                  `[agent.filesystem]` takes `metadata`",
};

const REMOVED_MCP_FILESYSTEM_EXEC: RemovedKey = RemovedKey {
    key: "[mcp.<name>.filesystem] exec",
    replacement: "nothing — a stdio MCP server runs its whole toolchain through broad exec on \
                  macOS, so it states no `exec` list; only `[agent.filesystem]` takes `exec`",
};

/// The unpublished protected-view prototype does not have an active replacement.
const REMOVED_LINUX_STORAGE_MOUNTS: RemovedKey = RemovedKey {
    key: "[experimental-features] linux-storage-mounts",
    replacement: "remove this key; select incoming mounts with filesystem.receive_mounts on Linux; no experimental feature flag is required",
};

/// The filesystem lists a leaf table no longer states, per `box.toml` section.
const REMOVED_LEAF_FILESYSTEM_LISTS: [(&str, [(&str, &RemovedKey); 2]); 2] = [
    (
        "tool",
        [
            ("metadata", &REMOVED_TOOL_FILESYSTEM_METADATA),
            ("exec", &REMOVED_TOOL_FILESYSTEM_EXEC),
        ],
    ),
    (
        "mcp",
        [
            ("metadata", &REMOVED_MCP_FILESYSTEM_METADATA),
            ("exec", &REMOVED_MCP_FILESYSTEM_EXEC),
        ],
    ),
];

/// Refuse a document that carries a key an earlier build read, naming the key and its replacement.
///
/// `deny_unknown_fields` would refuse them too, and this earlier check is what makes the refusal
/// name where each key went rather than an unknown field.
fn refuse_removed_keys(text: &str, path: &Path) -> Result<(), ConfigError> {
    // A document the probe cannot parse is answered by the caller's own parse, with its own error.
    let Ok(document) = toml::from_str::<toml::Value>(text) else {
        return Ok(());
    };
    let Some(table) = document.as_table() else {
        return Ok(());
    };
    let refuse = |removed: &RemovedKey| ConfigError::RemovedKey {
        path: path.to_path_buf(),
        key: removed.key,
        replacement: removed.replacement,
    };
    if table
        .get("experimental-features")
        .and_then(toml::Value::as_table)
        .is_some_and(|features| features.contains_key("linux-storage-mounts"))
    {
        return Err(refuse(&REMOVED_LINUX_STORAGE_MOUNTS));
    }
    for removed in &REMOVED_TOP_LEVEL_KEYS {
        if table.contains_key(removed.key.trim_matches(['[', ']'])) {
            return Err(refuse(removed));
        }
    }
    if let Some(agent) = table.get("agent").and_then(toml::Value::as_table) {
        for removed in &REMOVED_AGENT_KEYS {
            let key = removed.key.trim_start_matches("[agent] ");
            if agent.contains_key(key) {
                return Err(refuse(removed));
            }
        }
    }
    if let Some(tools) = table.get("tool").and_then(toml::Value::as_table) {
        for tool in tools.values().filter_map(toml::Value::as_table) {
            for removed in &REMOVED_TOOL_KEYS {
                let key = removed.key.trim_start_matches("[tool.<name>] ");
                if tool.contains_key(key) {
                    return Err(refuse(removed));
                }
            }
        }
    }
    for (section, lists) in REMOVED_LEAF_FILESYSTEM_LISTS {
        let Some(entries) = table.get(section).and_then(toml::Value::as_table) else {
            continue;
        };
        for entry in entries.values().filter_map(toml::Value::as_table) {
            let Some(filesystem) = entry.get("filesystem").and_then(toml::Value::as_table) else {
                continue;
            };
            for (key, removed) in lists {
                if filesystem.contains_key(key) {
                    return Err(refuse(removed));
                }
            }
        }
    }
    for section in ["egress", "mcp"] {
        let Some(entries) = table.get(section).and_then(toml::Value::as_table) else {
            continue;
        };
        for entry in entries.values().filter_map(toml::Value::as_table) {
            if entry
                .get("secret")
                .and_then(toml::Value::as_table)
                .is_some_and(|secret| secret.contains_key("phantom"))
            {
                return Err(refuse(&REMOVED_SECRET_PHANTOM));
            }
        }
    }
    if let Some(targets) = table.get("telemetry").and_then(toml::Value::as_table) {
        for target in targets.values().filter_map(toml::Value::as_table) {
            for removed in &REMOVED_TELEMETRY_KEYS {
                let key = removed.key.trim_start_matches("[telemetry.<label>] ");
                if target.contains_key(key) {
                    return Err(refuse(removed));
                }
            }
        }
    }
    Ok(())
}

impl Record {
    /// Parse a stored record, refusing a version this build does not know.
    pub(crate) fn parse(text: &str, path: &Path) -> Result<Self, ConfigError> {
        /// Just enough of the record to read its version, with every other key ignored.
        #[derive(Deserialize)]
        struct Versioned {
            version: u32,
        }

        let stamped: Versioned = toml::from_str(text).map_err(|source| ConfigError::Parse {
            path: path.to_path_buf(),
            source,
        })?;
        // The removed keys are judged first, so an older record that carries one names the key
        // rather than a bare version mismatch.
        refuse_removed_keys(text, path)?;
        if ![
            RECORD_VERSION,
            EXPERIMENTAL_RECORD_VERSION,
            PROCESS_POLICY_RECORD_VERSION,
            SHARED_PROGRAM_RECORD_VERSION,
            FILE_ATTRIBUTES_RECORD_VERSION,
            MCP_ARGUMENT_WILDCARDS_RECORD_VERSION,
            LIMITS_RECORD_VERSION,
            MCP_ABSOLUTE_COMMAND_RECORD_VERSION,
            INGRESS_RECORD_VERSION,
            BACKEND_RECORD_VERSION,
            SHELL_SIZE_LIMITS_RECORD_VERSION,
            UPGRADE_HTTP_RECORD_VERSION,
            SHELL_STDIN_LIMIT_RECORD_VERSION,
            SUPPLIED_IDENTITY_RECORD_VERSION,
            FILE_WATCHING_RECORD_VERSION,
            TELEMETRY_EXPORT_RECORD_VERSION,
            MONTY_OFF_RECORD_VERSION,
            DENY_WRITE_RECORD_VERSION,
            SECRET_SOURCE_RECORD_VERSION,
            TOOL_CALLS_RECORD_VERSION,
            LOG_ONLY_RECORD_VERSION,
            MOUNTS_RECORD_VERSION,
            SECRET_TYPE_RECORD_VERSION,
            MACH_RECORD_VERSION,
            RESOURCE_LIMITS_RECORD_VERSION,
            MULTI_CREDENTIAL_RECORD_VERSION,
            LOCATIONS_RECORD_VERSION,
        ]
        .contains(&stamped.version)
        {
            return Err(ConfigError::RecordVersion {
                found: stamped.version,
                expected: RECORD_VERSION,
            });
        }

        let mut record: Self = toml::from_str(text).map_err(|source| ConfigError::Parse {
            path: path.to_path_buf(),
            source,
        })?;
        // A record equals the record of its configuration with the former switch or without it.
        record.experimental_features =
            record
                .experimental_features
                .in_record(holds_secret_source_keys(
                    &record.secret_source,
                    &record.egress,
                    &record.remote_mcp,
                ));
        if !valid_box_identity(&record.box_id) {
            return Err(ConfigError::RecordIdentity {
                found: record.box_id,
            });
        }
        let expected = record_version(
            &record.box_id,
            &record.locations,
            record.file_attributes,
            record.monty,
            &record.experimental_features,
            &record.limits,
            record
                .agent
                .iter()
                .chain(record.tool.values())
                .chain(record.contained_mcp.values().map(|m| &m.spec)),
            &record.mcp,
            record.agent.as_ref(),
            has_backend(&record.egress, &record.remote_mcp),
            &record.gateway,
            &record.telemetry,
            holds_secret_source_keys(&record.secret_source, &record.egress, &record.remote_mcp),
            record.enforcement,
            egress::holds_secret_type(&record.egress, &record.remote_mcp),
            holds_multi_credential_keys(&record.egress, &record.remote_mcp),
        );
        if record.version != expected {
            return Err(ConfigError::RecordVersion {
                found: record.version,
                expected,
            });
        }
        BoxName::parse(&record.name)?;
        record.gateway.validate()?;
        record.limits.validate_platform()?;
        record.locations.validate()?;
        record.validate_processes()?;
        record.declared_sources()?;
        Ok(record)
    }

    /// Every process table, judged on its own shape.
    fn validate_processes(&self) -> Result<(), ConfigError> {
        if let Some(agent) = &self.agent {
            agent.validate("[agent]")?;
            mounts::validate_selection(agent, "[agent]", &self.experimental_features)?;
            agent.validate_native_policy(
                "[agent]",
                self.experimental_features.native_filesystem_policy,
            )?;
            agent.validate_ingress_selection("[agent]", self.experimental_features.ingress)?;
        }
        for (label, tool) in &self.tool {
            tool.validate(&format!("[tool.{label}]"))?;
            mounts::validate_selection(
                tool,
                &format!("[tool.{label}]"),
                &self.experimental_features,
            )?;
            tool.validate_native_policy(
                &format!("[tool.{label}]"),
                self.experimental_features.native_filesystem_policy,
            )?;
            tool.validate_grammar_selection(
                &format!("[tool.{label}]"),
                self.experimental_features.tool_grammars,
            )?;
        }
        for (name, contained) in &self.contained_mcp {
            contained.spec.validate(&format!("[mcp.{name}]"))?;
            mounts::validate_selection(
                &contained.spec,
                &format!("[mcp.{name}]"),
                &self.experimental_features,
            )?;
            contained.spec.validate_native_policy(
                &format!("[mcp.{name}]"),
                self.experimental_features.native_filesystem_policy,
            )?;
        }
        Ok(())
    }

    /// The stored `[egress.a]` entries and the remote MCP servers as validated routes, one per
    /// destination, so the gateway learns every plain-HTTP credential and every remote MCP host.
    pub(crate) fn egress_routes(&self) -> Result<Vec<EgressRoute>, BoxError> {
        routes_for_and_remote(&self.egress, &self.remote_mcp, &self.declared_sources()?)
    }

    /// Each stored process table, with what judges its filesystem lists.
    pub(crate) fn process_tables(&self) -> ProcessTables {
        ProcessTables::of(
            self.agent.as_ref(),
            &self.tool,
            &self.contained_mcp,
            self.policy.clone(),
            self.declares_stdio_mcp(),
            &self.secret_source,
        )
    }

    /// Each `aws://` reference of a route, a backend, or a telemetry target of this record, with its
    /// table.
    pub(crate) fn aws_references(&self) -> Vec<(String, String)> {
        let routes = [("egress", &self.egress), ("mcp", &self.remote_mcp)];
        let routes = routes.into_iter().flat_map(|(kind, entries)| {
            entries.iter().flat_map(move |(name, entry)| {
                let table = format!("[{kind}.{name}]");
                entry
                    .secrets()
                    .map(move |it| (table.clone(), &it.reference))
            })
        });
        let targets = self.telemetry.iter().filter_map(|(name, target)| {
            let secret = target.secret.as_ref()?;
            Some((format!("[telemetry.{name}]"), &secret.reference))
        });
        routes
            .chain(targets)
            .map(|(table, reference)| (table, reference.trim().to_string()))
            .filter(|(_, reference)| {
                secret_source::routed_scheme(reference).is_ok_and(|scheme| scheme == AWS_SCHEME)
            })
            .collect()
    }

    /// Whether this record declares a stdio MCP server.
    pub(crate) fn declares_stdio_mcp(&self) -> bool {
        !self.mcp.is_empty()
    }

    /// The stored `[secret-source.<scheme>]` tables, checked again.
    pub(crate) fn declared_sources(&self) -> Result<DeclaredSources, ConfigError> {
        DeclaredSources::check(&self.secret_source)
    }

    /// The credential routes for each backend entry, grouped per entry so each opens in one vault
    /// (one credential authority on one destination): the entry's strip-phantom destination secret
    /// and its box-owned backend token together. An entry with no credentials contributes no group.
    pub(crate) fn backend_credentials(
        &self,
    ) -> Result<Vec<(DestinationPattern, Vec<EgressRoute>)>, BoxError> {
        let mut groups = Vec::new();
        // A remote MCP server re-routes through the same backend path as an `[egress.<name>]` entry,
        // so both maps contribute here.
        for entry in self.egress.values().chain(self.remote_mcp.values()) {
            let routes = entry.backend_credential_routes()?;
            if routes.is_empty() {
                continue;
            }
            // The vault registers under the ORIGINAL destination, so the gateway finds it both for
            // the pre-rewrite strip (keyed on the original) and the post-rewrite backend signature
            // (whose signed route is keyed on the backend host). A backend entry has exactly one
            // destination, so `primary_destination` is `Some`.
            let Some(original) = entry.primary_destination()? else {
                continue;
            };
            groups.push((original, routes));
        }
        Ok(groups)
    }

    /// The backend dial target for every re-routed destination, keyed by the original destination
    /// pattern. The gateway dials these instead of the original destination.
    pub(crate) fn backend_dials(
        &self,
    ) -> Result<Vec<(DestinationPattern, BackendTarget)>, BoxError> {
        let mut dials = Vec::new();
        // Both the operator's egress entries and the remote MCP servers re-route through the same
        // backend dial path.
        for entry in self.egress.values().chain(self.remote_mcp.values()) {
            dials.extend(entry.backend_dials()?);
        }
        Ok(dials)
    }

    /// The remote MCP servers this box declares, as `(host, name)` pairs — one per destination of
    /// each `[mcp.<name>] type = "http"` entry. The gateway matches a connecting host against these
    /// to decide whether to parse the frame and raise `mcp:call`; the name is the table key.
    pub(crate) fn mcp_servers(&self) -> Vec<(String, String)> {
        self.remote_mcp
            .iter()
            .flat_map(|(name, entry)| {
                entry
                    .destinations
                    .iter()
                    .map(move |destination| (host_of(destination).to_string(), name.clone()))
            })
            .collect()
    }

    /// Credential path spellings keyed by the canonical identity of each tool's program, the
    /// identity a `shell:spawn` decision names; tools sharing one identity share one entry.
    pub(crate) fn tool_credential_paths(&self) -> BTreeMap<String, Vec<String>> {
        let Ok(operator_home) = crate::record::layout::operator_home_directory() else {
            return BTreeMap::new();
        };
        let mut paths: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for spec in self.tool.values() {
            let Ok(program) =
                crate::run::contain::executable::resolve(spec.program(), &spec.search_path())
            else {
                continue;
            };
            let identity = program.granted_path().to_string_lossy().into_owned();
            let spellings = paths.entry(identity).or_default();
            for (_, spelling) in spec.credential_store_entries(&operator_home) {
                if !spellings.contains(&spelling) {
                    spellings.push(spelling);
                }
            }
        }
        paths
    }

    /// The record as TOML, for `configure` to write.
    pub(crate) fn to_toml(&self) -> Result<String, BoxError> {
        toml::to_string_pretty(self).map_err(|source| ConfigError::RecordWrite { source }.into())
    }
}

/// The lowercase hexadecimal digits that end every box identity.
const BOX_IDENTITY_DIGITS: usize = 16;

/// The longest prefix a caller-supplied identity may carry before its digits.
pub(crate) const MAXIMUM_BOX_IDENTITY_PREFIX: usize = MAXIMUM_BOX_NAME - 1 - BOX_IDENTITY_DIGITS;

/// Whether `identity` is one Box generates or one a caller may supply.
pub(crate) fn valid_box_identity(identity: &str) -> bool {
    identity.rsplit_once('-').is_some_and(|(prefix, digits)| {
        identity_digits(digits)
            && !prefix.is_empty()
            && prefix.len() <= MAXIMUM_BOX_IDENTITY_PREFIX
            && !prefix.starts_with(['.', '-'])
            && prefix.chars().all(nameable)
    })
}

/// Whether `identity` has the form Box generates: `box-` and 16 lowercase hexadecimal digits.
fn generated_box_identity(identity: &str) -> bool {
    identity.strip_prefix("box-").is_some_and(identity_digits)
}

fn identity_digits(digits: &str) -> bool {
    digits.len() == BOX_IDENTITY_DIGITS
        && digits
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

/// The policy that the configuration at `path` selects, read as `run` reads it, whether `run`
/// validates it completely, the tool grammars it validates against, and its declared locations.
pub(crate) fn read_checked_policy(
    path: &Path,
) -> Result<(Option<Policy>, bool, ToolGrammars, Locations), BoxError> {
    let (source, text) = AuthoritySource::read(path, "configuration")?;
    let file = ConfigFile::parse(&text, source.path())?;
    let grammars = grammar::tool_grammars(&file.tool)?;
    let (mcp_servers, http_mcp) = crate::record::config::mcp::partition(&file.mcp)?;
    let policy = match file.policy_path(source.path()) {
        Some(policy_path) => {
            let (identity, text) = AuthoritySource::read(&policy_path, "policy")?;
            Some(Policy {
                origin: identity.path().to_path_buf(),
                text,
            })
        }
        None => None,
    };
    Ok((
        policy,
        mcp_servers.is_empty() && http_mcp.is_empty(),
        grammars,
        file.locations,
    ))
}

/// The operator a policy loads for, anchored at the operator's home as `$HOME` states it, with
/// the roots of `locations` as written, and those roots.
pub(crate) fn policy_operator(
    locations: &Locations,
) -> Result<(policy::Operator, LocationRoots), BoxError> {
    let home = crate::record::layout::operator_home_directory()?;
    let operator = locations.operator(&home)?;
    let roots = operator.locations().clone();
    Ok((operator, roots))
}

/// Read the authored policy text, keeping its origin for diagnostics and audit.
fn read_authored_policy(
    path: Option<&Path>,
    validate_complete_schema: bool,
    operator: &policy::Operator,
    grammars: &ToolGrammars,
) -> Result<(Option<Policy>, Option<AuthoritySource>), BoxError> {
    let Some(path) = path else {
        return Ok((None, None));
    };
    let (identity, text) = AuthoritySource::read(path, "policy")?;
    let source = Policy {
        origin: identity.path().to_path_buf(),
        text,
    };
    let validation = if validate_complete_schema {
        PolicyEngine::validate_with_grammars(operator, std::slice::from_ref(&source), grammars)
    } else {
        PolicyEngine::validate_staged(std::slice::from_ref(&source))
    };
    if let Err(source) = validation {
        return Err(ConfigError::PolicyInvalid {
            path: path.to_path_buf(),
            source,
        }
        .into());
    }
    Ok((Some(source), Some(identity)))
}

/// The name of one persistent box: a single safe path component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BoxName(String);

/// The longest box name, which also bounds a caller-supplied box identity.
pub(crate) const MAXIMUM_BOX_NAME: usize = 32;

/// Why `host` is not a name the egress gateway can bind, or `None` when it is one.
pub(crate) fn unbindable_host_name(host: &str) -> Option<&'static str> {
    let canonical = egress_gateway::normalize_host(host);
    if canonical.is_empty() {
        return Some("it is empty");
    }
    if !canonical.is_ascii() {
        return Some(
            "it holds a character other than a letter, a digit, '.', '-', or '_'; write a \
             non-ASCII name in its punycode (xn--) form",
        );
    }
    let named = canonical.parse::<std::net::IpAddr>().is_err()
        && canonical
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'));
    if named && (canonical.len() > 253 || canonical.split('.').any(|label| label.len() > 63)) {
        return Some("it is longer than DNS allows: 63 bytes in a label, 253 in a name");
    }
    if named && ends_in_a_number(&canonical) {
        return Some(
            "it ends in a number, so a resolver reads it as an IPv4 address; write the address \
             as four decimal numbers with no leading zero, such as 10.0.0.5",
        );
    }
    if !egress_gateway::is_bindable_host(&canonical) {
        return Some("it holds a character other than a letter, a digit, '.', '-', or '_'");
    }
    if canonical.split('.').any(str::is_empty) {
        return Some("it has an empty label");
    }
    None
}

/// Whether the last label of the lowercase `host` is decimal digits, or `0x` and hexadecimal digits.
fn ends_in_a_number(host: &str) -> bool {
    let last = host.rsplit('.').next().unwrap_or(host);
    !last.is_empty()
        && (last.bytes().all(|byte| byte.is_ascii_digit())
            || last
                .strip_prefix("0x")
                .is_some_and(|hex| hex.bytes().all(|byte| byte.is_ascii_hexdigit())))
}

/// Whether one character may appear in a box name, an MCP server name, or an alias filename.
pub(crate) fn nameable(character: char) -> bool {
    matches!(character, 'A'..='Z' | 'a'..='z' | '0'..='9' | '.' | '_' | '-')
}

impl BoxName {
    /// Validate `name` as one path component under the box root.
    pub(crate) fn parse(name: &str) -> Result<Self, ConfigError> {
        let invalid = |reason: &str| ConfigError::BoxName {
            name: name.to_string(),
            reason: reason.to_string(),
        };
        if name.is_empty() {
            return Err(invalid("it is empty"));
        }
        if name == "." || name == ".." {
            return Err(invalid("it names a relative directory"));
        }
        if name.len() > MAXIMUM_BOX_NAME {
            return Err(invalid(&format!(
                "it is {} bytes; a name may be at most {MAXIMUM_BOX_NAME}, so it stays one \
                 readable label in a record and in telemetry",
                name.len()
            )));
        }
        if let Some(character) = name.chars().find(|character| !nameable(*character)) {
            return Err(invalid(&format!("it contains {character:?}")));
        }
        Ok(Self(name.to_string()))
    }

    #[cfg(test)]
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// The arguments `run` appends to `[agent] command`, each one UTF-8.
pub(crate) fn trailing_arguments(argv: &[OsString]) -> Result<Vec<String>, ConfigError> {
    argv.iter()
        .map(|argument| {
            argument
                .to_str()
                .map(str::to_owned)
                .ok_or_else(|| ConfigError::NotUtf8 {
                    description: "workload argument",
                    value: argument.to_string_lossy().into_owned(),
                })
        })
        .collect()
}

/// How a box applies its policy's verdicts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Enforcement {
    /// A denial blocks the action.
    #[default]
    Enforce,
    /// A `forbid` or a missing `permit` is recorded as a would-deny and the action goes ahead.
    LogOnly,
}

impl Enforcement {
    /// Whether policy denials are recorded and let through.
    pub(crate) fn is_log_only(self) -> bool {
        self == Self::LogOnly
    }

    /// The `box.toml` spelling.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Enforce => "enforce",
            Self::LogOnly => "log_only",
        }
    }

    fn is_enforce(&self) -> bool {
        *self == Self::Enforce
    }
}

/// `box.toml`'s `policy` key: a path, or a `[policy]` table that also names how it applies.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PolicyKey {
    source: PathBuf,
    enforcement: Enforcement,
}

/// The `[policy]` table form of [`PolicyKey`].
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyTable {
    source: PathBuf,
    #[serde(default)]
    enforcement: Enforcement,
}

impl<'de> Deserialize<'de> for PolicyKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Key;
        impl<'de> serde::de::Visitor<'de> for Key {
            type Value = PolicyKey;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter
                    .write_str("a policy file path, or a table with `source` and `enforcement`")
            }

            fn visit_str<E: serde::de::Error>(self, path: &str) -> Result<PolicyKey, E> {
                Ok(PolicyKey {
                    source: PathBuf::from(path),
                    enforcement: Enforcement::Enforce,
                })
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                map: A,
            ) -> Result<PolicyKey, A::Error> {
                let table =
                    PolicyTable::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
                Ok(PolicyKey {
                    source: table.source,
                    enforcement: table.enforcement,
                })
            }
        }
        deserializer.deserialize_any(Key)
    }
}

// ── The wire record: the config file as the operator writes it ─────────────────

/// One config file, as written by the operator.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigFile {
    /// Experimental enforcement, disabled unless the operator selects it.
    #[serde(default, rename = "experimental-features")]
    experimental_features: ExperimentalFeatures,
    /// Whether each macOS write grant may also set file times, set-ID bits, the group, the owner,
    /// and ACLs. Linux accepts the key and renders nothing for it.
    #[serde(default, rename = "file-attributes")]
    file_attributes: bool,
    /// Whether a bare `python3` or `python` in the Shell runs Monty, Box's built-in Python subset.
    /// `false` turns Monty off, and both names then resolve like any other program.
    #[serde(default = "monty_default")]
    monty: bool,
    /// The box-wide egress gateway settings.
    #[serde(default)]
    gateway: Gateway,
    /// The execution limits for hosted interpreters.
    #[serde(default)]
    limits: Limits,
    /// The names a filesystem rule reads for the directories each one lists.
    #[serde(default)]
    locations: Locations,
    /// The operator's name for this box, which is one path component.
    name: String,

    /// The caller-selected absolute directory that holds Box state.
    box_dir: PathBuf,

    /// The Dogwood policy file, relative to the config file's directory unless absolute, and how
    /// its verdicts apply. Absent means no authored policy, and nothing is granted.
    #[serde(default)]
    policy: Option<PolicyKey>,

    /// The agent this box runs.
    #[serde(default)]
    agent: Option<ProcessSpec>,

    /// The tools the hosted Shell may start, keyed by operator label.
    #[serde(default)]
    tool: BTreeMap<String, ProcessSpec>,

    /// The host programs that read a secret for a scheme, keyed by that scheme.
    #[serde(default, rename = "secret-source")]
    secret_source: BTreeMap<String, SecretSourceEntry>,

    /// The credential declarations: what secret goes on which request.
    #[serde(default, rename = "egress")]
    egress: BTreeMap<String, EgressEntry>,

    /// The MCP servers this box declares, local and remote.
    #[serde(default)]
    mcp: BTreeMap<String, crate::record::config::mcp::McpEntry>,

    /// Where this box's decision records and its agent's own spans go.
    #[serde(default)]
    telemetry: BTreeMap<String, telemetry::TelemetryEntry>,
}

impl ConfigFile {
    #[cfg(all(target_os = "linux", feature = "native-filesystem-policy"))]
    fn uses_native_filesystem(&self) -> bool {
        let contained = crate::record::config::mcp::contained_specs(&self.mcp);
        process::uses_native_filesystem(
            self.agent
                .iter()
                .chain(self.tool.values())
                .chain(contained.values().map(|server| &server.spec)),
            self.experimental_features.native_filesystem_policy,
        )
    }

    fn read(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse(&text, path)
    }

    fn parse(text: &str, path: &Path) -> Result<Self, ConfigError> {
        refuse_removed_keys(text, path)?;
        let file: Self = toml::from_str(text).map_err(|source| ConfigError::Parse {
            path: path.to_path_buf(),
            source,
        })?;
        #[cfg(not(target_os = "linux"))]
        mounts::refuse_unsupported_config(text, path)?;
        file.validate()?;
        Ok(file)
    }

    /// The policy path, resolved against the config file's directory.
    fn policy_path(&self, config_path: &Path) -> Option<PathBuf> {
        let policy = &self.policy.as_ref()?.source;
        if policy.is_absolute() {
            return Some(policy.clone());
        }
        Some(
            config_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(policy),
        )
    }

    /// Every declared destination as a validated [`EgressRoute`], one per destination.
    #[cfg(test)]
    fn egress_routes(&self) -> Result<Vec<EgressRoute>, BoxError> {
        routes_for(&self.egress, &self.declared_sources()?)
    }

    /// The `[secret-source.<scheme>]` tables, checked, and refused beside
    /// `secret-sources = false`, which no build read as "load the table".
    fn declared_sources(&self) -> Result<DeclaredSources, ConfigError> {
        if let Some(scheme) = self.secret_source.keys().next()
            && self.experimental_features.secret_sources.is_off()
        {
            return Err(ConfigError::SecretSource {
                scheme: scheme.clone(),
                reason: "`secret-sources = false` in `[experimental-features]` does not stop a \
                         secret source: remove this table to stop the source, or remove the key"
                    .to_string(),
            });
        }
        DeclaredSources::check(&self.secret_source)
    }

    /// Reject a config no run could honor, before anything is stored.
    fn validate(&self) -> Result<(), ConfigError> {
        self.experimental_features.validate()?;
        BoxName::parse(&self.name)?;
        self.gateway.validate()?;
        self.limits.validate_platform()?;
        self.locations.validate()?;
        if let Some(agent) = &self.agent {
            agent.validate("[agent]")?;
            mounts::validate_selection(agent, "[agent]", &self.experimental_features)?;
            agent.validate_native_policy(
                "[agent]",
                self.experimental_features.native_filesystem_policy,
            )?;
            agent.validate_ingress_selection("[agent]", self.experimental_features.ingress)?;
        }
        for (label, tool) in &self.tool {
            validate_tool_label(label)?;
            tool.validate(&format!("[tool.{label}]"))?;
            mounts::validate_selection(
                tool,
                &format!("[tool.{label}]"),
                &self.experimental_features,
            )?;
            tool.validate_native_policy(
                &format!("[tool.{label}]"),
                self.experimental_features.native_filesystem_policy,
            )?;
            tool.validate_grammar_selection(
                &format!("[tool.{label}]"),
                self.experimental_features.tool_grammars,
            )?;
        }
        for (name, contained) in crate::record::config::mcp::contained_specs(&self.mcp) {
            contained.spec.validate(&format!("[mcp.{name}]"))?;
            mounts::validate_selection(
                &contained.spec,
                &format!("[mcp.{name}]"),
                &self.experimental_features,
            )?;
            contained.spec.validate_native_policy(
                &format!("[mcp.{name}]"),
                self.experimental_features.native_filesystem_policy,
            )?;
        }
        if self.experimental_features.tool_grammars
            && self.mcp.contains_key(grammar::TOOL_GRAMMAR_NAMESPACE)
        {
            return Err(ConfigError::Mcp {
                name: grammar::TOOL_GRAMMAR_NAMESPACE.to_string(),
                reason: format!(
                    "`{}` is the namespace of every tool grammar action \
                     while `tool-grammars` is on; give the server another name",
                    grammar::TOOL_GRAMMAR_NAMESPACE
                ),
            });
        }
        validate_host_loopback_secrets(
            &self.egress,
            &BTreeMap::new(),
            agent_ingress(self.agent.as_ref()),
        )?;
        validate_egress(&self.egress, &self.declared_sources()?)?;
        Ok(())
    }

    /// Every declared `ProcessSpec` beside the table that declared it.
    fn declared_specs(&self) -> impl Iterator<Item = (String, &ProcessSpec)> {
        self.agent
            .as_ref()
            .map(|agent| ("[agent]".to_string(), agent))
            .into_iter()
            .chain(
                self.tool
                    .iter()
                    .map(|(label, tool)| (format!("[tool.{label}]"), tool)),
            )
    }
}

/// The `[[agent.ingress]]` entries of `agent`, or none.
fn agent_ingress(agent: Option<&ProcessSpec>) -> &[ingress::Ingress] {
    agent.map_or(&[], |agent| agent.ingress.as_slice())
}

/// Refuse a `[tool.<name>]` label that is not one plain component.
fn validate_tool_label(label: &str) -> Result<(), ConfigError> {
    if label.is_empty()
        || matches!(label, "." | "..")
        || label.chars().any(|character| !nameable(character))
    {
        return Err(ConfigError::Process {
            table: format!("[tool.{label}]"),
            reason: "the label must be one component of letters, digits, '.', '_', or '-'"
                .to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **A remote MCP URL with no credential keeps the scheme it had, and one with a credential is
    /// HTTPS off this machine**: with no key, no port or port 443 is HTTPS and any other port plain
    /// HTTP, on every host; with a key, a host that is not loopback is HTTPS on every port, and a
    /// loopback host keeps plain HTTP, which discovery sends a key over only to `host.box.internal`.
    #[test]
    fn a_remote_mcp_url_is_https_for_a_key_off_this_machine_and_keeps_its_scheme_without_one() {
        for (destination, keyless, keyed) in [
            (
                "mcp.example.com",
                "https://mcp.example.com/mcp",
                "https://mcp.example.com/mcp",
            ),
            (
                "mcp.example.com:443",
                "https://mcp.example.com/mcp",
                "https://mcp.example.com/mcp",
            ),
            (
                "mcp.example.com:80",
                "http://mcp.example.com/mcp",
                "https://mcp.example.com:80/mcp",
            ),
            (
                "mcp.example.com:8443",
                "http://mcp.example.com:8443/mcp",
                "https://mcp.example.com:8443/mcp",
            ),
            (
                "10.0.0.5:8080",
                "http://10.0.0.5:8080/mcp",
                "https://10.0.0.5:8080/mcp",
            ),
            (
                "127.0.0.1.example.com:8080",
                "http://127.0.0.1.example.com:8080/mcp",
                "https://127.0.0.1.example.com:8080/mcp",
            ),
            (
                "127.0.0.1:8080",
                "http://127.0.0.1:8080/mcp",
                "http://127.0.0.1:8080/mcp",
            ),
            (
                "127.9.9.9:8080",
                "http://127.9.9.9:8080/mcp",
                "http://127.9.9.9:8080/mcp",
            ),
            (
                "localhost:8080",
                "http://localhost:8080/mcp",
                "http://localhost:8080/mcp",
            ),
            (
                "LocalHost.:8080",
                "http://LocalHost.:8080/mcp",
                "http://LocalHost.:8080/mcp",
            ),
            (
                "host.box.internal:4259",
                "http://host.box.internal:4259/mcp",
                "http://host.box.internal:4259/mcp",
            ),
        ] {
            assert_eq!(
                remote_mcp_url(destination, false),
                keyless,
                "{destination} with no key"
            );
            assert_eq!(
                remote_mcp_url(destination, true),
                keyed,
                "{destination} with a key"
            );
        }
    }

    #[test]
    fn absolute_mcp_commands_require_their_own_record_version() {
        let config = ConfigFile::parse(
            "name = \"test\"\nbox_dir = \"/var/lib/box\"\n\
             [mcp.test]\ntype = \"stdio\"\ncommand = [\"/opt/bin/server\", \"arg\"]",
            Path::new("box.toml"),
        )
        .unwrap();
        let mut stored = record(None, BTreeMap::new());
        stored.mcp = mcp::from_entries(&config.mcp).unwrap();
        stored.contained_mcp = mcp::contained_specs(&config.mcp);
        for file_attributes in [false, true] {
            for wildcard in [false, true] {
                for (limits, expected_version) in [
                    (Limits::default(), 28),
                    (toml::from_str("[shell]\ntimeout = 600").unwrap(), 28),
                    (toml::from_str("[shell]\nmax_input = 262144").unwrap(), 31),
                    (
                        toml::from_str("[shell]\nmax_output = 65536\ntimeout = false").unwrap(),
                        31,
                    ),
                ] {
                    stored.mcp[0].argument_wildcards = wildcard;
                    stored.file_attributes = file_attributes;
                    stored.limits = limits;
                    assert_eq!(
                        record_version(
                            "box-0123456789abcdef",
                            &Locations::default(),
                            stored.file_attributes,
                            true,
                            &stored.experimental_features,
                            &stored.limits,
                            std::iter::empty(),
                            &stored.mcp,
                            None,
                            false,
                            &Gateway::default(),
                            &stored.telemetry,
                            false,
                            Enforcement::Enforce,
                            false,
                            false,
                        ),
                        expected_version
                    );
                    for old in RECORD_VERSION..expected_version {
                        stored.version = old;
                        assert!(matches!(
                            Record::parse(&stored.to_toml().unwrap(), Path::new("record.toml")),
                            Err(ConfigError::RecordVersion { found, expected }) if found == old && expected == expected_version
                        ));
                    }
                    stored.version = expected_version;
                    assert_eq!(
                        Record::parse(&stored.to_toml().unwrap(), Path::new("record.toml"))
                            .unwrap(),
                        stored
                    );
                }
            }
        }
    }

    #[test]
    fn mcp_wildcards_require_per_server_opt_in_and_an_enabled_record_version() {
        let base = "name = \"test\"\nbox_dir = \"/var/lib/box\"\n\
            [mcp.test]\ntype = \"stdio\"\ncommand = [\"server\", \"*\"]\n";
        for flag in ["", "argument_wildcards = false\n"] {
            let config =
                ConfigFile::parse(&format!("{base}{flag}"), Path::new("box.toml")).unwrap();
            assert!(!mcp::from_entries(&config.mcp).unwrap()[0].argument_wildcards);
        }
        let config = ConfigFile::parse(
            &format!("{base}argument_wildcards = true\n"),
            Path::new("box.toml"),
        )
        .unwrap();
        let mut stored = record(None, BTreeMap::new());
        stored.mcp = mcp::from_entries(&config.mcp).unwrap();
        stored.contained_mcp = mcp::contained_specs(&config.mcp);
        stored.mcp[0].argument_wildcards = false;
        let original = toml::to_string(&stored).unwrap();
        assert!(!original.contains("argument_wildcards"));
        stored.mcp[0].argument_wildcards = true;
        assert_eq!(
            record_version(
                "box-0123456789abcdef",
                &Locations::default(),
                stored.file_attributes,
                true,
                &stored.experimental_features,
                &stored.limits,
                std::iter::empty(),
                &stored.mcp,
                None,
                has_backend(&stored.egress, &stored.remote_mcp),
                &Gateway::default(),
                &stored.telemetry,
                false,
                Enforcement::Enforce,
                false,
                false,
            ),
            MCP_ARGUMENT_WILDCARDS_RECORD_VERSION
        );
        assert!(
            Record::parse(&toml::to_string(&stored).unwrap(), Path::new("record.toml")).is_err()
        );
        stored.version = MCP_ARGUMENT_WILDCARDS_RECORD_VERSION;
        assert_eq!(
            Record::parse(&toml::to_string(&stored).unwrap(), Path::new("record.toml")).unwrap(),
            stored
        );
        stored.version = 25;
        assert!(matches!(
            Record::parse(&toml::to_string(&stored).unwrap(), Path::new("record.toml")),
            Err(ConfigError::RecordVersion { found: 25, .. })
        ));
        stored.mcp[0].argument_wildcards = false;
        stored.version = RECORD_VERSION;
        assert_eq!(toml::to_string(&stored).unwrap(), original);
    }

    #[test]
    fn argument_wildcards_are_only_a_stdio_mcp_setting() {
        for entry in [
            "[agent]\ncommand = [\"server\"]",
            "[tool.server]\ncommand = [\"server\"]",
            "[mcp.remote]\ntype = \"http\"\ndestinations = [\"example.com\"]",
        ] {
            let text = format!(
                "name = \"test\"\nbox_dir = \"/var/lib/box\"\n{entry}\nargument_wildcards = true\n"
            );
            assert!(
                ConfigFile::parse(&text, Path::new("box.toml")).is_err(),
                "{entry}"
            );
        }
        let old = "name = \"test\"\nbox_dir = \"/var/lib/box\"\n\
            [experimental-features]\nmcp-argument-wildcards = true\n";
        assert!(ConfigFile::parse(old, Path::new("box.toml")).is_err());
    }

    #[test]
    fn offline_schema_generation_refuses_enabled_wildcard_commands() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("box.toml");
        let config = "name = \"test\"\nbox_dir = \"/var/lib/box\"\n\
            [mcp.test]\ntype = \"stdio\"\nargument_wildcards = true\n\
            command = [\"server\", \"*\"]\n";
        std::fs::write(&path, config).unwrap();
        let error = read_mcp_servers(&path).unwrap_err().to_string();
        assert!(
            error.contains("offline schema generation cannot supply wildcard arguments"),
            "{error}"
        );
        std::fs::write(&path, config.replace("true", "false")).unwrap();
        assert_eq!(read_mcp_servers(&path).unwrap()[0].arguments(), &["*"]);
        std::fs::write(&path, config.replace("\"*\"", "\"concrete\"")).unwrap();
        assert_eq!(
            read_mcp_servers(&path).unwrap()[0].arguments(),
            &["concrete"]
        );
    }

    /// Offline `generate-schema` cannot discover a re-routed MCP server: the re-route and its backend
    /// auth apply only at run time, in the gateway. `read_remote_mcp_servers` refuses by name rather
    /// than silently discover the ORIGINAL host (wrong tools, and resolving the phantom-only secret
    /// against that host). Without a backend the same entry is read normally.
    #[test]
    fn offline_schema_generation_refuses_a_re_routed_remote_mcp_server() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("box.toml");
        let with_backend = "name = \"test\"\nbox_dir = \"/var/lib/box\"\n\
            [mcp.web]\ntype = \"http\"\ndestinations = [\"api.example.com\"]\n\
            [[mcp.web.backends]]\nurl = \"https://gw.example.com/mcp\"\n";
        std::fs::write(&path, with_backend).unwrap();
        let error = match read_remote_mcp_servers(&path) {
            Ok(_) => panic!("a re-routed server must be refused, not discovered"),
            Err(error) => error.to_string(),
        };
        assert!(
            error.contains("web") && error.contains("generate-schema cannot discover"),
            "a re-routed server is refused by name: {error}"
        );
        // The same entry without a backend is read normally, on its original host.
        std::fs::write(
            &path,
            "name = \"test\"\nbox_dir = \"/var/lib/box\"\n\
             [mcp.web]\ntype = \"http\"\ndestinations = [\"api.example.com\"]\n",
        )
        .unwrap();
        let servers = read_remote_mcp_servers(&path).unwrap();
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].url, "https://api.example.com/mcp");
    }
    /// The refusal `read_remote_mcp_servers` gives for a `box.toml` with `body`.
    fn remote_mcp_refusal(body: &str) -> String {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("box.toml");
        std::fs::write(
            &path,
            format!("name = \"test\"\nbox_dir = \"/var/lib/box\"\n{body}"),
        )
        .unwrap();
        match read_remote_mcp_servers(&path) {
            Ok(_) => panic!("{body:?} loads"),
            Err(error) => error.to_string(),
        }
    }

    #[test]
    fn a_remote_mcp_server_the_gateway_cannot_recognize_is_refused() {
        for (destination, reason) in [
            ("bücher.example", "punycode (xn--)"),
            ("*.example.com", "may not be a wildcard"),
            ("mcp.example.com/%40team", "write \"mcp.example.com/@team\""),
        ] {
            let error = remote_mcp_refusal(&format!(
                "[mcp.tools]\ntype = \"http\"\ndestinations = [{destination:?}]\n"
            ));
            assert!(error.contains(reason), "{destination:?}: {error}");
        }
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("box.toml");
        std::fs::write(
            &path,
            "name = \"test\"\nbox_dir = \"/var/lib/box\"\n\
             [mcp.tools]\ntype = \"http\"\ndestinations = [\"xn--bcher-kva.example\"]\n\
             [mcp.dotted]\ntype = \"http\"\ndestinations = [\"mcp.example.com.\"]\n",
        )
        .unwrap();
        let servers = read_remote_mcp_servers(&path).unwrap();
        let url = |name: &str| {
            servers
                .iter()
                .find(|server| server.name == name)
                .map(|server| server.url.clone())
        };
        assert_eq!(url("tools").unwrap(), "https://xn--bcher-kva.example/mcp");
        assert_eq!(
            url("dotted").unwrap(),
            "https://mcp.example.com/mcp",
            "a trailing dot is stripped at load"
        );
    }

    #[test]
    fn a_re_route_onto_a_remote_mcp_server_host_is_refused() {
        let error = remote_mcp_refusal(
            "[egress.api]\ndestinations = [\"api.github.com\"]\n\
             [[egress.api.backends]]\nurl = \"https://gw.example.com\"\n\
             [mcp.tools]\ntype = \"http\"\ndestinations = [\"gw.example.com\"]\n",
        );
        assert!(
            error.contains("which `tools` declares as a remote MCP server"),
            "{error}"
        );
    }

    // **The egress tests still live here.** They belong in `egress.rs` beside what they test;
    // moving them needs the `load` fixture below, which every other test also uses.

    use super::egress::EgressSecret;
    use super::process::ProcessSpec;
    use clap::Parser as _;

    use crate::command::cli::{Cli, Command, PolicyCommand};

    /// A variable this process has, unreserved and validly named, so an `env://` locator naming it
    /// satisfies [`checked_provisioned_name`]'s presence check.
    fn present_variable() -> String {
        std::env::vars()
            .find(|(name, value)| {
                !value.is_empty()
                    && valid_environment_name(name)
                    && !reserved_workload_environment(name)
            })
            .map(|(name, _)| name)
            .expect("the test process has at least one unreserved non-empty variable")
    }

    /// Parse and validate a body, with a box name supplied when the body carries none.
    /// The box directory every `load` supplies, so a case states only the keys it is about.
    const LOAD_BOX_DIR: &str = "/var/lib/boxes/codex";

    fn load(text: &str) -> Result<ConfigFile, ConfigError> {
        let mut document = String::new();
        if !text.contains("name = ") {
            document.push_str("name = \"codex\"\n");
        }
        if !text.contains("box_dir = ") {
            document.push_str(&format!("box_dir = {LOAD_BOX_DIR:?}\n"));
        }
        document.push_str(text);
        let file: ConfigFile = toml::from_str(&document).expect("test config parses");
        file.validate()?;
        Ok(file)
    }

    /// One `[agent]` with the given command and nothing else.
    fn agent(command: &[&str]) -> ProcessSpec {
        ProcessSpec {
            file_watching: false,
            mach: Default::default(),
            native_filesystem_policy: None,
            command: command.iter().map(|word| (*word).to_string()).collect(),
            workspace: None,
            env: Default::default(),
            filesystem: Default::default(),
            network: None,
            grammar: None,
            ingress: Vec::new(),
        }
    }

    /// A stored record with the given agent and egress entries, and nothing else.
    fn record(agent: Option<ProcessSpec>, egress: BTreeMap<String, EgressEntry>) -> Record {
        Record {
            enforcement: Default::default(),
            version: RECORD_VERSION,
            experimental_features: Default::default(),
            file_attributes: false,
            monty: true,
            gateway: Default::default(),
            limits: Default::default(),
            locations: Default::default(),
            box_id: "box-0123456789abcdef".to_string(),
            box_dir: PathBuf::from("/var/lib/boxes/codex"),
            name: "codex".to_string(),
            policy: None,
            agent,
            tool: Default::default(),
            egress,
            remote_mcp: BTreeMap::new(),
            mcp: Vec::new(),
            contained_mcp: BTreeMap::new(),
            telemetry: std::collections::BTreeMap::new(),
            secret_source: Default::default(),
        }
    }

    #[cfg(all(target_os = "linux", feature = "native-filesystem-policy"))]
    #[test]
    fn native_setup_includes_inherited_stdio_servers_and_respects_every_opt_out() {
        let base = r#"name = "selection"
box_dir = "/var/lib/box"
[experimental-features]
native-filesystem-policy = true
[agent]
command = ["/bin/true"]
native-filesystem-policy = false
"#;
        for (extra, expected) in [
            ("", false),
            (
                r#"[tool.reader]
command = ["/bin/true"]
"#,
                true,
            ),
            (
                r#"[tool.reader]
command = ["/bin/true"]
native-filesystem-policy = false
"#,
                false,
            ),
            (
                r#"[mcp.reader]
type = "stdio"
command = ["/bin/true"]
"#,
                true,
            ),
            (
                r#"[mcp.reader]
type = "stdio"
command = ["/bin/true"]
native-filesystem-policy = false
"#,
                false,
            ),
        ] {
            let text = format!("{base}{extra}");
            let parsed = ConfigFile::parse(&text, Path::new("box.toml"));
            let file = if cfg!(all(
                any(target_arch = "aarch64", target_arch = "x86_64"),
                target_pointer_width = "64"
            )) {
                parsed.unwrap()
            } else {
                assert!(matches!(
                    parsed,
                    Err(ConfigError::ExperimentalFeatureUnavailable { .. })
                ));
                // Test selection independently of this platform's activation refusal.
                toml::from_str::<ConfigFile>(&text).expect("decode the selection fixture")
            };
            assert_eq!(file.uses_native_filesystem(), expected, "{extra}");
            let contained_mcp = crate::record::config::mcp::contained_specs(&file.mcp);
            let mut normalized = record(file.agent, file.egress);
            normalized.experimental_features = file.experimental_features;
            normalized.tool = file.tool;
            normalized.contained_mcp = contained_mcp;
            assert_eq!(
                crate::run::native_enforcement::selected(&normalized),
                expected,
                "{extra}"
            );
        }
    }

    /// **File watching is selected per local process and needs its record version.** Each
    /// table stores only its own selection, a selected record refuses an older version, and a
    /// remote MCP server refuses the key.
    #[test]
    fn file_watching_is_versioned_and_selected_per_process() {
        for table in ["agent", "tool.watcher", "mcp.watcher"] {
            for enabled in [false, true] {
                let transport = if table.starts_with("mcp.") {
                    "type = \"stdio\"\n"
                } else {
                    ""
                };
                let body = format!(
                    "[{table}]\n{transport}command = [\"watcher\"]\n\
                     file-watching = {enabled}\n\
                     [tool.other]\ncommand = [\"other\"]\n"
                );
                let mut stored = pinned_record(&body);
                let selected = match table {
                    "agent" => stored.agent.as_ref().unwrap(),
                    "tool.watcher" => &stored.tool["watcher"],
                    _ => &stored.contained_mcp["watcher"].spec,
                };
                assert_eq!(selected.file_watching, enabled, "{table}");
                assert!(!stored.tool["other"].file_watching);
                let expected = if enabled { 35 } else { 21 };
                assert_eq!(stored.version, expected, "{body}");
                let text = stored.to_toml().unwrap();
                assert_eq!(text.contains("file-watching"), enabled);
                assert_eq!(
                    Record::parse(&text, Path::new("record.toml")).unwrap(),
                    stored
                );
                stored.version = if enabled { 34 } else { 35 };
                assert!(matches!(
                    Record::parse(&stored.to_toml().unwrap(), Path::new("record.toml")),
                    Err(ConfigError::RecordVersion { expected: version, .. }) if version == expected
                ));
            }
        }
        let remote = "name = \"watcher\"\nbox_dir = \"/var/lib/boxes/watcher\"\n\
                      [mcp.remote]\ntype = \"http\"\ndestinations = [\"example.com\"]\n\
                      file-watching = false\n";
        assert!(
            toml::from_str::<ConfigFile>(remote).is_err(),
            "a remote MCP server refuses the key"
        );
    }

    /// **A `mach` table is stored per leaf and needs its record version.** A tool or stdio MCP
    /// server stores only its own names, a record holding one refuses an older version, the agent
    /// refuses the table, and a remote MCP server refuses the key.
    #[test]
    fn a_mach_table_is_versioned_and_stored_per_leaf() {
        let mach = "register = [\"org.chromium.Chromium.MachPortRendezvousServer.*\"]\n\
                    lookup = [\"org.chromium.Chromium.MachPortRendezvousServer.*\"]\n";
        for table in ["tool.browser", "mcp.browser"] {
            let transport = if table.starts_with("mcp.") {
                "type = \"stdio\"\n"
            } else {
                ""
            };
            let body = format!(
                "[{table}]\n{transport}command = [\"browser\"]\n[{table}.mach]\n{mach}\
                 [tool.other]\ncommand = [\"other\"]\n"
            );
            let mut stored = pinned_record(&body);
            let selected = match table {
                "tool.browser" => &stored.tool["browser"],
                _ => &stored.contained_mcp["browser"].spec,
            };
            assert_eq!(
                selected.mach.register,
                ["org.chromium.Chromium.MachPortRendezvousServer.*"]
            );
            assert_eq!(selected.mach.lookup, selected.mach.register);
            assert!(stored.tool["other"].mach.is_empty());
            assert_eq!(stored.version, MACH_RECORD_VERSION, "{body}");
            let text = stored.to_toml().unwrap();
            assert_eq!(
                Record::parse(&text, Path::new("record.toml")).unwrap(),
                stored
            );
            stored.version = SECRET_TYPE_RECORD_VERSION;
            assert!(matches!(
                Record::parse(&stored.to_toml().unwrap(), Path::new("record.toml")),
                Err(ConfigError::RecordVersion {
                    expected: MACH_RECORD_VERSION,
                    ..
                })
            ));
        }
        let remote = "name = \"browser\"\nbox_dir = \"/var/lib/boxes/browser\"\n\
                      [mcp.remote]\ntype = \"http\"\ndestinations = [\"example.com\"]\n\
                      [mcp.remote.mach]\nlookup = [\"org.example.Service\"]\n";
        assert!(
            toml::from_str::<ConfigFile>(remote).is_err(),
            "a remote MCP server refuses the key"
        );
    }

    #[test]
    fn explicit_shell_sizes_require_their_record_version() {
        for limits in [
            "[limits]\nshell.max_input = 262144\n",
            "[limits.shell]\nmax_output = 65536\n",
            "[limits.shell]\nmax_input = 524288\nmax_output = 262144\ntimeout = false\n",
            "[limits.shell]\nmax_input = 0\n",
            "[limits.shell]\nmax_output = 0\n",
            "[limits.shell]\nmax_input = 0\nmax_output = 0\ntimeout = false\n",
        ] {
            let mut stored = pinned_record(limits);
            assert_eq!(stored.version, 31, "{limits}");
            let text = stored.to_toml().unwrap();
            assert_eq!(
                Record::parse(&text, Path::new("record.toml")).unwrap(),
                stored
            );
            for version in 21..=30 {
                stored.version = version;
                assert!(
                    matches!(
                        Record::parse(&stored.to_toml().unwrap(), Path::new("record.toml")),
                        Err(ConfigError::RecordVersion { found, expected: 31 }) if found == version
                    ),
                    "{limits}: version {version}"
                );
            }
        }
    }

    #[test]
    fn shell_limits_round_trip_in_the_required_record_version() {
        for (limits, timeout, explicit) in [
            ("", Some(30), false),
            ("[limits]\n", Some(30), false),
            ("[limits.shell]\n", Some(30), false),
            ("[limits]\nshell.timeout = 30\n", Some(30), true),
            ("[limits.shell]\ntimeout = 30\n", Some(30), true),
            ("[limits]\nshell.timeout = 600\n", Some(600), true),
            ("[limits.shell]\ntimeout = 600\n", Some(600), true),
            ("[limits]\nshell.timeout = false\n", None, true),
            ("[limits.shell]\ntimeout = false\n", None, true),
        ] {
            for file_attributes in [false, true] {
                let version = match (explicit, file_attributes) {
                    (true, _) => 27,
                    (false, true) => 25,
                    (false, false) => 21,
                };
                let body = format!("file-attributes = {file_attributes}\n{limits}");
                let configured = load(&body).unwrap();
                assert_eq!(
                    configured.limits.shell.timeout(),
                    timeout.map(std::time::Duration::from_secs),
                    "{body}"
                );
                let mut stored = pinned_record(&body);
                assert_eq!(stored.file_attributes, file_attributes);
                assert_eq!(stored.limits, configured.limits);
                assert_eq!(stored.version, version, "{body}");
                let text = stored.to_toml().unwrap();
                assert_eq!(text.contains("[limits"), explicit, "{body}");
                assert_eq!(
                    Record::parse(&text, Path::new("record.toml")).unwrap(),
                    stored,
                    "{body}"
                );
                for found in 21..=27 {
                    if found == version {
                        continue;
                    }
                    stored.version = found;
                    assert!(
                        matches!(
                            Record::parse(&stored.to_toml().unwrap(), Path::new("record.toml")),
                            Err(ConfigError::RecordVersion {
                                found: refused,
                                expected,
                            }) if refused == found && expected == version
                        ),
                        "{body}: version {found}"
                    );
                }
            }
        }
    }

    #[test]
    fn configured_limits_preserve_other_versioned_record_fields() {
        let mut spec = agent(&["/bin/true"]);
        for (timeout, argument_wildcards) in [
            ("600", false),
            ("600", true),
            ("false", false),
            ("false", true),
        ] {
            let shared_program = SHARED_PROGRAM.replace(
                "type = \"stdio\"\n",
                &format!("type = \"stdio\"\nargument_wildcards = {argument_wildcards}\n"),
            );
            let shared = pinned_record(&shared_program);
            let limits: Limits =
                toml::from_str(&format!("[shell]\ntimeout = {timeout}\n")).unwrap();
            for file_attributes in [false, true] {
                for native_filesystem_policy in [false, true] {
                    let features = ExperimentalFeatures {
                        native_filesystem_policy,
                        tool_grammars: true,
                        ingress: false,
                        ..ExperimentalFeatures::default()
                    };
                    for override_value in [None, Some(false)] {
                        spec.native_filesystem_policy = override_value;
                        for servers in [&[][..], shared.mcp.as_slice()] {
                            assert_eq!(
                                record_version(
                                    "box-0123456789abcdef",
                                    &Locations::default(),
                                    file_attributes,
                                    true,
                                    &features,
                                    &limits,
                                    std::iter::once(&spec),
                                    servers,
                                    None,
                                    false,
                                    &Gateway::default(),
                                    &BTreeMap::new(),
                                    false,
                                    Enforcement::Enforce,
                                    false,
                                    false,
                                ),
                                27
                            );
                        }
                    }
                }
                let body = format!(
                    "file-attributes = {file_attributes}\n\
                     {shared_program}\n[limits.shell]\ntimeout = {timeout}\n"
                );
                let mut stored = pinned_record(&body);
                stored.experimental_features.tool_grammars = true;
                stored.tool = grammar_record().tool;
                assert_eq!(stored.version, 27);
                assert_eq!(stored.file_attributes, file_attributes);
                assert_eq!(stored.mcp, shared.mcp);
                assert_eq!(stored.contained_mcp, shared.contained_mcp);
                assert_eq!(
                    Record::parse(&stored.to_toml().unwrap(), Path::new("record.toml")).unwrap(),
                    stored
                );
            }
        }
    }

    #[test]
    fn invalid_limits_are_refused_in_configuration_and_stored_records() {
        let body = "[limits.shell]\ntimeout = true\n";
        let config = format!("name = \"codex\"\nbox_dir = \"/var/lib/box\"\n{body}");
        let error = ConfigFile::parse(&config, Path::new("box.toml")).unwrap_err();
        assert!(matches!(error, ConfigError::Parse { .. }));
        let mut stored = record(None, BTreeMap::new());
        stored.version = LIMITS_RECORD_VERSION;
        let text = format!("{}\n{body}", stored.to_toml().unwrap());
        let error = Record::parse(&text, Path::new("record.toml")).unwrap_err();
        assert!(matches!(error, ConfigError::Parse { .. }));
    }

    #[test]
    fn process_policy_overrides_require_the_global_gate_and_a_new_record() {
        for table in ["agent", "tool.cargo", "mcp.files"] {
            let transport = if table.starts_with("mcp.") {
                "type = \"stdio\"\n"
            } else {
                ""
            };
            let text = format!(
                "name = \"codex\"\nbox_dir = \"/var/lib/box\"\n[{table}]\n{transport}command = [\"/bin/true\"]\nnative-filesystem-policy = true\n"
            );
            assert!(
                ConfigFile::parse(&text, Path::new("box.toml")).is_err(),
                "{table}"
            );
            let text = text.replace(
                "native-filesystem-policy = true",
                "native-filesystem-policy = false",
            );
            ConfigFile::parse(&text, Path::new("box.toml")).unwrap();
        }
        let mut spec = agent(&["/bin/true"]);
        spec.native_filesystem_policy = Some(false);
        let mut stored = record(Some(spec), BTreeMap::new());
        let legacy = toml::to_string(&stored).unwrap();
        assert!(Record::parse(&legacy, Path::new("record.toml")).is_err());
        stored.version = PROCESS_POLICY_RECORD_VERSION;
        let text = toml::to_string(&stored).unwrap();
        assert_eq!(
            Record::parse(&text, Path::new("record.toml")).unwrap(),
            stored
        );
    }

    #[test]
    fn remote_mcp_cannot_select_local_filesystem_interception() {
        let text = r#"name = "codex"
box_dir = "/var/lib/box"
[mcp.remote]
type = "http"
destinations = ["example.com"]
native-filesystem-policy = false
"#;
        assert!(ConfigFile::parse(text, Path::new("box.toml")).is_err());
    }

    #[test]
    fn experimental_selection_is_explicit_and_strict() {
        let required = "name = \"codex\"\nbox_dir = \"/var/lib/box\"\n";
        let absent = ConfigFile::parse(required, Path::new("box.toml")).unwrap();
        assert!(absent.experimental_features.is_disabled());
        let disabled = ConfigFile::parse(
            &format!("{required}[experimental-features]\nnative-filesystem-policy = false\n"),
            Path::new("box.toml"),
        )
        .unwrap();
        assert!(disabled.experimental_features.is_disabled());
        assert!(
            ConfigFile::parse(
                &format!("{required}[experimental-features]\nnative-filesystem-polic = true\n"),
                Path::new("box.toml"),
            )
            .is_err()
        );
        let enabled = ConfigFile::parse(
            &format!("{required}[experimental-features]\nnative-filesystem-policy = true\n"),
            Path::new("box.toml"),
        );
        if cfg!(any(
            all(target_os = "macos", feature = "native-filesystem-policy"),
            all(
                target_os = "linux",
                any(target_arch = "aarch64", target_arch = "x86_64"),
                target_pointer_width = "64",
                feature = "native-filesystem-policy"
            )
        )) {
            assert!(
                enabled
                    .unwrap()
                    .experimental_features
                    .native_filesystem_policy
            );
        } else {
            assert!(matches!(
                enabled,
                Err(ConfigError::ExperimentalFeatureUnavailable { .. })
            ));
        }
    }

    #[test]
    fn the_file_attributes_key_is_off_by_default_and_parses_on_every_operating_system() {
        let required = "name = \"codex\"\nbox_dir = \"/var/lib/box\"\n";
        let absent = ConfigFile::parse(required, Path::new("box.toml")).unwrap();
        assert!(!absent.file_attributes);
        let enabled = ConfigFile::parse(
            &format!("file-attributes = true\n{required}"),
            Path::new("box.toml"),
        )
        .unwrap();
        assert!(enabled.file_attributes);
        assert!(enabled.experimental_features.is_disabled());
        let disabled = ConfigFile::parse(
            &format!("file-attributes = false\n{required}"),
            Path::new("box.toml"),
        )
        .unwrap();
        assert!(!disabled.file_attributes);
    }

    #[test]
    fn file_attributes_is_refused_as_an_experimental_feature_and_when_misspelled() {
        let required = "name = \"codex\"\nbox_dir = \"/var/lib/box\"\n";
        for text in [
            format!("{required}[experimental-features]\nfile-attributes = true\n"),
            format!("file-attribute = true\n{required}"),
            format!("file_attributes = true\n{required}"),
            format!("file-attributes = \"yes\"\n{required}"),
        ] {
            assert!(
                ConfigFile::parse(&text, Path::new("box.toml")).is_err(),
                "{text} must be refused"
            );
        }
    }

    #[test]
    fn the_file_attributes_key_cannot_hide_in_a_legacy_record() {
        let mut stored = record(None, BTreeMap::new());
        stored.file_attributes = true;
        let forged = toml::to_string(&stored).unwrap();
        assert!(forged.contains("file-attributes = true"), "{forged}");
        for found in [
            RECORD_VERSION,
            EXPERIMENTAL_RECORD_VERSION,
            PROCESS_POLICY_RECORD_VERSION,
            SHARED_PROGRAM_RECORD_VERSION,
        ] {
            stored.version = found;
            assert!(
                matches!(
                    Record::parse(&toml::to_string(&stored).unwrap(), Path::new("record.toml")),
                    Err(ConfigError::RecordVersion {
                        found: refused,
                        expected: FILE_ATTRIBUTES_RECORD_VERSION
                    }) if refused == found
                ),
                "version {found}"
            );
        }
        stored.version = FILE_ATTRIBUTES_RECORD_VERSION;
        let encoded = toml::to_string(&stored).unwrap();
        assert_eq!(
            Record::parse(&encoded, Path::new("record.toml")).unwrap(),
            stored
        );
        let ordinary = toml::to_string(&record(None, BTreeMap::new())).unwrap();
        assert!(!ordinary.contains("file-attributes"), "{ordinary}");
    }

    #[test]
    fn the_gateway_upgrade_list_parses_and_is_empty_by_default() {
        let required = "name = \"codex\"\nbox_dir = \"/var/lib/box\"\n";
        let absent = ConfigFile::parse(required, Path::new("box.toml")).unwrap();
        assert!(absent.gateway.is_default());
        let listed = ConfigFile::parse(
            &format!("{required}[gateway]\nupgrade_http = [\"static.rust-lang.org\"]\n"),
            Path::new("box.toml"),
        )
        .unwrap();
        assert_eq!(listed.gateway.upgrade_http, ["static.rust-lang.org"]);
        let stored = record_from_config("[gateway]\nupgrade_http = [\"static.rust-lang.org\"]\n")
            .expect("the configuration loads");
        assert_eq!(stored.version, UPGRADE_HTTP_RECORD_VERSION);
        assert_eq!(stored.gateway.upgrade_http, ["static.rust-lang.org"]);
    }

    #[test]
    fn a_gateway_upgrade_entry_that_is_not_a_host_name_is_refused_at_load() {
        let required = "name = \"codex\"\nbox_dir = \"/var/lib/box\"\n";
        for (entry, reason) in [
            ("http://static.rust-lang.org", "it names a scheme"),
            ("static.rust-lang.org:80", "it names a port"),
            ("*.rust-lang.org", "it is a wildcard"),
            ("151.101.2.137", "it is an IP address"),
        ] {
            let text = format!("{required}[gateway]\nupgrade_http = [\"{entry}\"]\n");
            let error = ConfigFile::parse(&text, Path::new("box.toml"))
                .expect_err(entry)
                .to_string();
            assert!(error.contains(reason), "{entry}: {error}");
        }
        for text in [
            format!("{required}[gateway]\nupgrade-http = [\"static.rust-lang.org\"]\n"),
            format!("{required}[gateway]\nupgrade_http = \"static.rust-lang.org\"\n"),
            format!("{required}[gateway]\nupgrade_https = [\"static.rust-lang.org\"]\n"),
            format!("upgrade_http = [\"static.rust-lang.org\"]\n{required}"),
        ] {
            assert!(
                ConfigFile::parse(&text, Path::new("box.toml")).is_err(),
                "{text} must be refused"
            );
        }
    }

    #[test]
    fn the_gateway_upgrade_list_cannot_hide_in_a_legacy_record() {
        let mut stored = record(None, BTreeMap::new());
        stored.gateway.upgrade_http = vec!["static.rust-lang.org".to_string()];
        let forged = toml::to_string(&stored).unwrap();
        assert!(forged.contains("[gateway]"), "{forged}");
        for found in [
            RECORD_VERSION,
            FILE_ATTRIBUTES_RECORD_VERSION,
            BACKEND_RECORD_VERSION,
        ] {
            stored.version = found;
            assert!(
                matches!(
                    Record::parse(&toml::to_string(&stored).unwrap(), Path::new("record.toml")),
                    Err(ConfigError::RecordVersion {
                        found: refused,
                        expected: UPGRADE_HTTP_RECORD_VERSION
                    }) if refused == found
                ),
                "version {found}"
            );
        }
        stored.version = UPGRADE_HTTP_RECORD_VERSION;
        let encoded = toml::to_string(&stored).unwrap();
        assert_eq!(
            Record::parse(&encoded, Path::new("record.toml")).unwrap(),
            stored
        );
        stored.gateway.upgrade_http = vec!["static.rust-lang.org:80".to_string()];
        assert!(
            Record::parse(&toml::to_string(&stored).unwrap(), Path::new("record.toml")).is_err(),
            "a stored entry is checked again when the record is read"
        );
        let ordinary = toml::to_string(&record(None, BTreeMap::new())).unwrap();
        assert!(!ordinary.contains("gateway"), "{ordinary}");
    }

    #[test]
    fn a_box_without_locations_keeps_its_record_and_version() {
        let stored = record_from_config("").expect("the configuration loads");
        assert!(stored.locations.is_empty());
        assert_eq!(stored.version, RECORD_VERSION);
        let encoded = stored.to_toml().unwrap();
        assert!(!encoded.contains("locations"), "{encoded}");
        assert_eq!(
            Record::parse(&encoded, Path::new("record.toml")).unwrap(),
            stored
        );
    }

    #[test]
    fn a_box_with_locations_stores_them_at_the_locations_record_version() {
        let stored = record_from_config(
            "[locations]\nproject = [\"/work/app\", \"~/src/app\"]\ncaches = [\"~/.npm\"]\n",
        )
        .expect("the configuration loads");
        assert_eq!(stored.version, LOCATIONS_RECORD_VERSION);
        let encoded = stored.to_toml().unwrap();
        assert!(encoded.contains("[locations]"), "{encoded}");
        assert!(
            encoded.contains("\"~/src/app\""),
            "the record keeps each entry as written: {encoded}"
        );
        let parsed = Record::parse(&encoded, Path::new("record.toml")).unwrap();
        assert_eq!(parsed, stored);
        assert_eq!(
            parsed.locations.roots(),
            BTreeMap::from([
                ("caches".to_string(), vec![PathBuf::from("~/.npm")]),
                (
                    "project".to_string(),
                    vec![PathBuf::from("/work/app"), PathBuf::from("~/src/app")]
                ),
            ])
        );
    }

    #[test]
    fn locations_cannot_hide_in_an_older_record_version() {
        let mut stored = record(None, BTreeMap::new());
        stored.locations = toml::from_str("project = [\"/work/app\"]").unwrap();
        for found in [
            RECORD_VERSION,
            UPGRADE_HTTP_RECORD_VERSION,
            SUPPLIED_IDENTITY_RECORD_VERSION,
        ] {
            stored.version = found;
            assert!(
                matches!(
                    Record::parse(&stored.to_toml().unwrap(), Path::new("record.toml")),
                    Err(ConfigError::RecordVersion {
                        found: refused,
                        expected: LOCATIONS_RECORD_VERSION
                    }) if refused == found
                ),
                "version {found}"
            );
        }
        stored.version = LOCATIONS_RECORD_VERSION;
        assert_eq!(
            Record::parse(&stored.to_toml().unwrap(), Path::new("record.toml")).unwrap(),
            stored
        );
        stored.locations = toml::from_str("project = [\"work/app\"]").unwrap();
        assert!(
            Record::parse(&stored.to_toml().unwrap(), Path::new("record.toml")).is_err(),
            "a stored entry is checked again when the record is read"
        );
        let mut ordinary = record(None, BTreeMap::new());
        ordinary.version = LOCATIONS_RECORD_VERSION;
        assert!(matches!(
            Record::parse(&ordinary.to_toml().unwrap(), Path::new("record.toml")),
            Err(ConfigError::RecordVersion {
                found: LOCATIONS_RECORD_VERSION,
                expected: RECORD_VERSION
            })
        ));
    }

    #[test]
    fn a_locations_table_is_refused_at_load_by_its_key() {
        let required = "name = \"codex\"\nbox_dir = \"/var/lib/box\"\n";
        for (body, reason) in [
            ("1st = [\"/work\"]", "is not a location name"),
            ("project = []", "lists no directory"),
            ("project = [\"work\"]", "neither absolute nor `~/`-relative"),
            ("project = [\"/work/../etc\"]", "a `.` or `..` component"),
            ("project = [\"/work\", \"/work\"]", "twice"),
        ] {
            let text = format!("{required}[locations]\n{body}\n");
            let error = ConfigFile::parse(&text, Path::new("box.toml"))
                .expect_err(body)
                .to_string();
            assert!(error.contains("`[locations] "), "{body}: {error}");
            assert!(error.contains(reason), "{body}: {error}");
        }
        for text in [
            format!("{required}[locations]\nproject = \"/work\"\n"),
            format!("{required}[location]\nproject = [\"/work\"]\n"),
        ] {
            assert!(
                ConfigFile::parse(&text, Path::new("box.toml")).is_err(),
                "{text} must be refused"
            );
        }
        let absent = ConfigFile::parse(required, Path::new("box.toml")).unwrap();
        assert!(absent.locations.is_empty());
    }

    #[test]
    fn the_operator_a_policy_validates_against_carries_the_locations() {
        let home = tempfile::tempdir().expect("operator home");
        let home = home.path().canonicalize().expect("canonical home");
        std::fs::create_dir(home.join("project")).expect("project directory");
        let locations: Locations =
            toml::from_str("project = [\"~/project\", \"/absent/data\"]").unwrap();
        let (operator, roots) = crate::test_support::with_operator_home(&home, || {
            policy_operator(&locations).expect("the operator builds")
        });
        let expected = BTreeMap::from([(
            "project".to_string(),
            vec![PathBuf::from("~/project"), PathBuf::from("/absent/data")],
        )]);
        assert_eq!(roots, expected);
        assert_eq!(
            operator,
            policy::Operator::unanchored()
                .anchored_at(home.clone())
                .with_locations(expected)
                .expect("the locations are accepted")
        );
        let (bare, none) = crate::test_support::with_operator_home(&home, || {
            policy_operator(&Locations::default()).expect("the operator builds")
        });
        assert!(none.is_empty());
        assert_eq!(bare, policy::Operator::unanchored().anchored_at(home));
    }

    #[test]
    fn native_enforcement_cannot_hide_in_a_legacy_record() {
        let mut ordinary = record(None, BTreeMap::new());
        let original = toml::to_string(&ordinary).unwrap();
        assert!(!original.contains("experimental-features"));
        assert_eq!(
            Record::parse(&original, Path::new("record.toml")).unwrap(),
            ordinary
        );
        ordinary.experimental_features.native_filesystem_policy = true;
        let forged = toml::to_string(&ordinary).unwrap();
        assert!(matches!(
            Record::parse(&forged, Path::new("record.toml")),
            Err(ConfigError::RecordVersion {
                found: RECORD_VERSION,
                expected: EXPERIMENTAL_RECORD_VERSION
            })
        ));
        ordinary.version = EXPERIMENTAL_RECORD_VERSION;
        let encoded = toml::to_string(&ordinary).unwrap();
        let restored = Record::parse(&encoded, Path::new("record.toml"));
        assert_eq!(restored.unwrap(), ordinary);
    }

    #[test]
    fn a_grammar_given_as_a_path_is_refused() {
        let text = format!(
            "name = \"codex\"\nbox_dir = {LOAD_BOX_DIR:?}\n[experimental-features]\n\
             tool-grammars = true\n[tool.git]\ncommand = [\"/usr/bin/git\"]\n\
             grammar = \"git.grammar.toml\"\n"
        );

        let error = ConfigFile::parse(&text, Path::new("box.toml"))
            .expect_err("a grammar is a table in box.toml, never a file it names");

        assert!(
            error
                .to_string()
                .contains("invalid type: string \"git.grammar.toml\", expected a map"),
            "{error}"
        );
    }

    #[test]
    fn an_mcp_server_named_tool_is_refused_while_tool_grammars_is_on() {
        let server = "[mcp.Tool]\ntype = \"stdio\"\ncommand = [\"fake-tool-mcp\"]\n";

        let error = load(&format!(
            "[experimental-features]\ntool-grammars = true\n{server}"
        ))
        .expect_err("`Tool` is the grammar namespace");

        assert_eq!(
            error.to_string(),
            "invalid MCP server \"Tool\": `Tool` is the namespace of every tool grammar action \
             while `tool-grammars` is on; give the server another name"
        );
        load(server).expect("with the switch off, `Tool` is an ordinary server name");
    }

    const GIT_TOOL: &str = "name = \"codex\"\n[tool.git]\ncommand = [\"/usr/bin/git\"]\n\
        [tool.git.grammar]\nformat = 1\nversion = 1\nname = \"git\"\nprogram = \"git\"\n\
        [tool.git.grammar.shell.push]\nusage = \"git push [<remote>]\"\n";

    #[test]
    fn a_tool_grammar_needs_the_tool_grammars_switch() {
        let error = load(GIT_TOOL).expect_err("the switch is off");

        assert_eq!(
            error.to_string(),
            "invalid `[tool.git]` table: `grammar` is experimental: set `tool-grammars = true` in \
             `[experimental-features]` to load it"
        );
        let file = load(&format!(
            "{GIT_TOOL}[experimental-features]\ntool-grammars = true\n"
        ))
        .expect("the switch is on");
        assert!(file.tool["git"].grammar.is_some());
    }

    #[test]
    fn a_grammar_is_refused_on_the_agent() {
        let error = load(
            "[experimental-features]\ntool-grammars = true\n[agent]\ncommand = [\"/bin/true\"]\n\
             [agent.grammar]\nformat = 1\n",
        )
        .expect_err("only a tool takes a grammar");

        assert!(
            error
                .to_string()
                .starts_with("invalid `[agent]` table: `grammar` is refused on `[agent]`"),
            "{error}"
        );
    }

    #[test]
    fn a_record_without_tool_grammars_writes_no_tool_grammars_key() {
        let mut stored = record(None, BTreeMap::new());
        stored.experimental_features.native_filesystem_policy = true;
        stored.version = EXPERIMENTAL_RECORD_VERSION;

        let encoded = toml::to_string(&stored).expect("the record writes");

        assert!(
            encoded.contains("native-filesystem-policy = true"),
            "{encoded}"
        );
        assert!(!encoded.contains("tool-grammars"), "{encoded}");
    }

    #[test]
    fn a_grammar_is_refused_on_an_mcp_server() {
        let text = format!(
            "name = \"codex\"\nbox_dir = {LOAD_BOX_DIR:?}\n[experimental-features]\n\
             tool-grammars = true\n[mcp.alpha]\ntype = \"stdio\"\n\
             command = [\"fake-alpha-mcp\"]\n[mcp.alpha.grammar]\nformat = 1\n"
        );

        let error = ConfigFile::parse(&text, Path::new("box.toml"))
            .expect_err("an MCP server takes no grammar");

        assert!(
            error.to_string().contains("unknown field `grammar`"),
            "{error}"
        );
    }

    fn grammar_record() -> Record {
        let file = load(&format!(
            "{GIT_TOOL}[experimental-features]\ntool-grammars = true\n"
        ))
        .expect("the switch is on");
        let mut stored = record(None, BTreeMap::new());
        stored.experimental_features.tool_grammars = true;
        stored.tool = file.tool.clone();
        stored
    }

    #[test]
    fn a_record_that_selects_tool_grammars_keeps_its_ordinary_version() {
        let mut stored = grammar_record();
        let encoded = toml::to_string(&stored).expect("the record writes");
        assert_eq!(
            Record::parse(&encoded, Path::new("record.toml")).expect("the record reads"),
            stored
        );

        stored.experimental_features.tool_grammars = false;
        let hidden = toml::to_string(&stored).expect("the record writes");
        assert!(
            Record::parse(&hidden, Path::new("record.toml")).is_err(),
            "a stored grammar needs the switch"
        );
    }

    /// A build that has no `grammar` field or `tool-grammars` key reads each one as a key it does
    /// not know, and refuses the record.
    #[test]
    fn a_grammar_record_is_refused_where_its_keys_are_unknown() {
        let encoded = toml::to_string(&grammar_record()).expect("the record writes");
        assert!(encoded.contains("[tool.git.grammar]"), "{encoded}");
        assert!(encoded.contains("tool-grammars = true"), "{encoded}");

        for (known, unknown) in [
            ("[tool.git.grammar]", "[tool.git.unknown]"),
            ("tool-grammars = true", "unknown-feature = true"),
        ] {
            let older = encoded.replace(known, unknown);

            let error = Record::parse(&older, Path::new("record.toml"))
                .expect_err("an unknown record key is refused");

            assert!(
                error.to_string().contains("unknown field"),
                "{unknown}: {error}"
            );
        }
    }

    // ── The four inputs ────────────────────────────────────────────────────────

    #[test]
    fn box_names_outside_one_safe_component_are_refused() {
        // The name becomes a path component under a directory the profile grants read
        // and write on, so anything but one plain component is authority over wherever
        for name in [
            "",
            ".",
            "..",
            "../escape",
            "a/b",
            "with space",
            "tab\t",
            "n\0ul",
        ] {
            assert!(BoxName::parse(name).is_err(), "{name:?} must be refused");
        }
        for name in ["default", "codex", "my-box", "box_1", "v1.2"] {
            assert_eq!(BoxName::parse(name).unwrap().as_str(), name);
        }
    }

    #[test]
    fn a_name_longer_than_one_readable_label_is_refused() {
        let longest = "a".repeat(MAXIMUM_BOX_NAME);
        assert_eq!(BoxName::parse(&longest).unwrap().as_str(), longest);

        let error = BoxName::parse(&"a".repeat(MAXIMUM_BOX_NAME + 1))
            .expect_err("one byte over the cap must be refused");
        assert!(
            error.to_string().contains("readable label"),
            "the refusal must say why the cap exists: {error}"
        );
        // The cap no longer bounds a socket path. `box_dir` does, and
        // `layout.rs::a_box_directory_whose_socket_exceeds_the_platform_limit_is_refused` pins it.
        assert!(
            !error.to_string().contains("Unix-socket"),
            "the name sites no socket now, so the refusal must not claim it does: {error}"
        );
    }

    #[test]
    fn trailing_arguments_keep_their_order_and_refuse_non_utf8() {
        assert_eq!(
            trailing_arguments(&["exec", "--json"].map(OsString::from)).unwrap(),
            ["exec", "--json"]
        );
        assert!(trailing_arguments(&[]).unwrap().is_empty());
        use std::os::unix::ffi::OsStringExt as _;
        let error = trailing_arguments(&[OsString::from_vec(vec![0xff, 0xfe])])
            .expect_err("a non-UTF-8 argument is refused");
        assert!(matches!(error, ConfigError::NotUtf8 { .. }));
    }

    /// Unknown keys remain errors when experimental enforcement is available.
    #[test]
    fn the_config_accepts_the_nine_keys_and_refuses_unknown_keys() {
        // `name` and `box_dir` are the two required keys, so every accepted spelling carries both.
        let required = "name = \"codex\"\nbox_dir = \"/var/lib/box\"\n";
        for known in [
            format!("{required}[agent]\ncommand = [\"codex\"]"),
            format!("{required}policy = \"policy.dw\""),
            format!("{required}[tool.git]\ncommand = [\"git\"]"),
            format!(
                "{required}[agent]\ncommand = [\"codex\"]\n[[agent.ingress]]\nlisten = \"0.0.0.0:8080\"\nworkload_port = 8081"
            ),
        ] {
            assert!(
                toml::from_str::<ConfigFile>(&known).is_ok(),
                "{known:?} is a key set this build reads"
            );
        }
        for unknown in [
            format!("{required}workload = [\"codex\"]"),
            format!("{required}command = [\"codex\"]"),
            format!("{required}wat = 1"),
            format!("{required}[ingress]\nlisten = \"0.0.0.0:8080\"\nworkload_port = 8081"),
            format!(
                "{required}[agent]\ncommand = [\"codex\"]\n[[agent.ingress]]\nhost = \"0.0.0.0\"\nport = 8080"
            ),
            format!(
                "{required}[agent]\ncommand = [\"codex\"]\n[agent.ingress]\nlisten = \"0.0.0.0:8080\"\nworkload_port = 8081"
            ),
            "[agent]\ncommand = [\"codex\"]".to_string(),
            "name = \"codex\"\n".to_string(),
            "box_dir = \"/var/lib/box\"\n".to_string(),
        ] {
            assert!(
                toml::from_str::<ConfigFile>(&unknown).is_err(),
                "a config carrying {unknown:?} must fail loudly, not be ignored"
            );
        }
    }

    /// The switch that turns on `[[agent.ingress]]`.
    const INGRESS_ON: &str = "[experimental-features]\ningress = true\n";

    /// **`[[agent.ingress]]` needs the `ingress` switch**: it is refused while the switch is omitted
    /// or `false`, and loads once it is `true`.
    #[test]
    fn an_agent_ingress_needs_the_ingress_switch() {
        let agent = "[agent]\ncommand = [\"x\"]\n\
             [[agent.ingress]]\nlisten = \"127.0.0.1:8080\"\nworkload_port = 8081\n";
        let refusal = "invalid `[agent]` table: `ingress` is experimental: set `ingress = true` in \
             `[experimental-features]` to load it";
        for switch in ["", "[experimental-features]\ningress = false\n"] {
            let error = load(&format!("{agent}{switch}")).expect_err("the switch is off");
            assert_eq!(error.to_string(), refusal, "{switch:?}");
        }
        let file = load(&format!("{agent}{INGRESS_ON}")).expect("the switch is on");
        assert_eq!(file.agent.expect("the agent").ingress.len(), 1);
        assert!(
            load(&format!("[agent]\ncommand = [\"x\"]\n{INGRESS_ON}")).is_ok(),
            "the switch alone declares no listener"
        );
    }

    /// **`filesystem.deny_write` loads on the agent, a tool, and a local MCP server**, with no
    /// switch, and a `deny-write` key in `[experimental-features]` is refused as unknown.
    #[test]
    fn a_deny_write_list_loads_on_every_process() {
        let agent = "[agent]\ncommand = [\"x\"]\n[agent.filesystem]\n\
             write = [\"/work\"]\ndeny_write = [\"/work/.venv\"]\n";
        let file = load(agent).expect("the agent takes the list");
        assert_eq!(
            file.agent.expect("the agent").filesystem.deny_write,
            [PathBuf::from("/work/.venv")]
        );
        let tool = "[agent]\ncommand = [\"x\"]\n[tool.git]\ncommand = [\"/usr/bin/git\"]\n\
             [tool.git.filesystem]\nwrite = [\"/work\"]\ndeny_write = [\"/work/.venv\"]\n";
        let file = load(tool).expect("a tool takes the list");
        assert_eq!(
            file.tool["git"].filesystem.deny_write,
            [PathBuf::from("/work/.venv")]
        );
        let server = "[mcp.local]\ntype = \"stdio\"\ncommand = [\"/bin/sh\"]\n\
             [mcp.local.filesystem]\nwrite = [\"/work\"]\ndeny_write = [\"/work/.venv\"]\n";
        load(server).expect("a local MCP server takes the list");
        let error = toml::from_str::<ConfigFile>(&format!(
            "name = \"codex\"\nbox_dir = {LOAD_BOX_DIR:?}\n{agent}[experimental-features]\n\
             deny-write = true\n"
        ))
        .expect_err("the old switch is gone");
        assert!(error.to_string().contains("deny-write"), "{error}");
    }

    /// A stored `deny_write` list, on the agent or a tool, takes its record version, so an older
    /// build refuses the box.
    #[test]
    fn a_stored_deny_write_takes_its_record_version() {
        let tool = record_from_config(
            "[agent]\ncommand = [\"/bin/sh\"]\n[tool.git]\ncommand = [\"/usr/bin/git\"]\n\
             [tool.git.filesystem]\nwrite = [\"/work\"]\ndeny_write = [\"/work/.venv\"]\n",
        )
        .expect("a tool deny_write loads");
        assert_eq!(tool.version, DENY_WRITE_RECORD_VERSION);
        let stored = record_from_config(
            "[agent]\ncommand = [\"/bin/sh\"]\n[agent.filesystem]\n\
             write = [\"/work\"]\ndeny_write = [\"/work/.venv\"]\n",
        )
        .expect("an agent deny_write loads");
        assert_eq!(stored.version, DENY_WRITE_RECORD_VERSION);
        assert!(
            Record::parse(
                &toml::to_string(&stored).expect("the record serializes"),
                Path::new("record.toml")
            )
            .is_ok(),
            "the record round-trips"
        );
    }

    /// A stored ingress needs the stored switch, so a record cannot carry a listener the operator
    /// did not turn on.
    #[test]
    fn a_stored_ingress_needs_the_stored_switch() {
        let mut stored = record_from_config(&format!(
            "[agent]\ncommand = [\"/bin/sh\"]\n\
             [[agent.ingress]]\nlisten = \"127.0.0.1:8080\"\nworkload_port = 8081\n{INGRESS_ON}"
        ))
        .expect("an agent ingress loads");
        assert!(stored.experimental_features.ingress);
        stored.experimental_features.ingress = false;
        assert!(
            Record::parse(
                &toml::to_string(&stored).expect("the record serializes"),
                Path::new("record.toml")
            )
            .is_err(),
            "a stored ingress needs the switch"
        );
    }

    /// **`ingress` belongs to `[agent]`**: it fills the record's agent ingress in order, and a tool
    /// or a stdio MCP server refuses one.
    #[test]
    fn an_ingress_is_declared_on_the_agent() {
        let ingress = "listen = \"127.0.0.1:8080\"\nworkload_port = 8081";
        let file = load(&format!(
            "[agent]\ncommand = [\"x\"]\n[[agent.ingress]]\n{ingress}\n\
             [[agent.ingress]]\nlisten = \"127.0.0.1:8000\"\nworkload_port = 8001\n{INGRESS_ON}"
        ))
        .expect("an agent ingress list is accepted");
        let entries: Vec<_> = file
            .agent
            .as_ref()
            .expect("the agent is declared")
            .ingress
            .iter()
            .map(|entry| (entry.listen.as_str(), entry.workload_port))
            .collect();
        assert_eq!(
            entries,
            [("127.0.0.1:8080", 8081), ("127.0.0.1:8000", 8001)]
        );

        let tool = load(&format!(
            "[tool.dev]\ncommand = [\"y\"]\n[[tool.dev.ingress]]\n{ingress}"
        ))
        .expect_err("a tool's ingress is not built yet");
        assert!(
            tool.to_string().contains("supported on `[agent]` only"),
            "{tool}"
        );
        let mcp = toml::from_str::<ConfigFile>(&format!(
            "name = \"codex\"\nbox_dir = \"/var/lib/box\"\n[mcp.dev]\ntype = \"stdio\"\n\
             command = [\"y\"]\n[[mcp.dev.ingress]]\n{ingress}"
        ));
        assert!(mcp.is_err(), "a stdio MCP server has no `ingress` field");
    }

    #[test]
    fn a_tool_label_outside_one_component_is_refused() {
        for label in ["\"a b\"", "\"a/b\"", "\"..\""] {
            let refusal = load(&format!("[tool.{label}]\ncommand = [\"x\"]"))
                .expect_err("a label that is not one component is refused");
            assert!(refusal.to_string().contains("one component"), "{refusal}");
        }
    }

    /// **A tool and a stdio MCP server may declare a network table, and the agent may not**, so the
    /// agent's egress always goes through the gateway.
    #[test]
    fn a_tool_table_declares_network_and_the_agent_cannot() {
        for table in [
            "[tool.x]\ncommand = [\"x\"]\n[tool.x.network]\ncontain_egress = false",
            "[tool.x]\ncommand = [\"x\"]\nnetwork = { contain_egress = false }",
        ] {
            let file = load(table).expect("a tool states native egress");
            assert!(file.tool["x"].native_egress(), "{table}");
        }
        let refusal = load("[agent]\ncommand = [\"x\"]\n[agent.network]\ncontain_egress = false")
            .expect_err("an agent network table is refused");
        assert!(
            refusal
                .to_string()
                .contains("`network` is refused on `[agent]`"),
            "the refusal names the key: {refusal}"
        );
        let parsed: Result<ConfigFile, _> = toml::from_str(
            "name = \"b\"\nbox_dir = \"/b\"\n[mcp.x]\ntype = \"stdio\"\ncommand = [\"x\"]\n\
             [mcp.x.network]\ncontain_egress = false",
        );
        assert!(
            parsed.is_ok(),
            "an MCP server states native egress: {parsed:?}"
        );
    }

    #[test]
    fn an_authority_source_refuses_more_than_one_filesystem_name() {
        let directory = tempfile::tempdir().expect("authority directory");
        let source_path = directory.path().join("control.any");
        let hard_link = directory.path().join("control-link");
        std::fs::write(&source_path, "first").expect("source");
        std::fs::hard_link(&source_path, &hard_link).expect("hard link");

        assert!(
            matches!(
                AuthoritySource::read(&source_path, "configuration"),
                Err(ConfigError::Contract { reason })
                    if reason.contains("more than one filesystem name")
            ),
            "an unenumerable authority alias must be refused before the source loads"
        );
        assert_eq!(std::fs::read_to_string(hard_link).unwrap(), "first");
    }

    #[test]
    fn an_authority_source_refuses_a_hard_link_added_after_load() {
        let directory = tempfile::tempdir().expect("authority directory");
        let source_path = directory.path().join("control.any");
        let hard_link = directory.path().join("control-link");
        std::fs::write(&source_path, "first").expect("source");

        let (source, text) =
            AuthoritySource::read(&source_path, "configuration").expect("source loads");
        assert_eq!(text, "first");
        std::fs::hard_link(&source_path, &hard_link).expect("hard link");

        assert!(
            matches!(
                source.verify("configuration"),
                Err(ConfigError::AuthorityChanged { .. })
            ),
            "verification must refuse an alias added after the source loads"
        );
    }

    // ── The wire record ────────────────────────────────────────────────────────

    #[test]
    fn a_minimal_config_declares_a_policy_and_one_credential() {
        let config = load(
            r#"
            policy = "box.cedar"

            [egress.a]
            destinations = ["api.stripe.com"]
            secret.ref = "env://STRIPE_SECRET_KEY"
            "#,
        )
        .expect("valid");

        assert_eq!(
            config.policy.map(|key| key.source),
            Some(PathBuf::from("box.cedar"))
        );
        assert_eq!(config.egress.len(), 1);
    }

    /// **`name` and `box_dir` are the whole minimum**, and a file holding them declares nothing
    /// else. Every other key is absent rather than defaulted.
    #[test]
    fn a_config_holding_a_name_and_a_box_directory_declares_nothing_else() {
        let config = load("").expect("valid");
        assert!(config.policy.is_none());
        assert!(config.egress.is_empty());
        assert!(config.agent.is_none());
        assert_eq!(
            config.box_dir,
            Path::new(LOAD_BOX_DIR),
            "the box directory is the one the operator named, never a default"
        );
    }

    /// **An absent `box_dir` is a load error**, because Box sites no box for a caller who names
    /// no directory. Serde produces the refusal, the same way it does for an absent `name`.
    #[test]
    fn an_absent_box_dir_is_refused_by_name() {
        let error = toml::from_str::<ConfigFile>("name = \"codex\"\n")
            .expect_err("a config with no `box_dir` must be refused");
        assert!(
            error.to_string().contains("missing field `box_dir`"),
            "the refusal must name the missing key: {error}"
        );
    }

    /// A relative `box_dir` is refused, because no directory is its root.
    #[test]
    fn a_relative_box_dir_is_refused() {
        let directory = tempfile::tempdir().expect("a config directory");
        let config = directory.path().join("box.toml");
        std::fs::write(&config, "name = \"codex\"\nbox_dir = \"state\"\n").expect("write");

        let error = match RunContract::read(&config, directory.path()) {
            Err(error) => error,
            Ok(_) => panic!("a relative `box_dir` must be refused"),
        };
        assert!(
            error.to_string().contains("`box_dir` must be absolute"),
            "{error}"
        );
        assert!(
            !directory.path().join("state").exists(),
            "a refused `box_dir` must create nothing"
        );
    }

    #[test]
    fn a_relative_policy_path_resolves_beside_the_config() {
        let config = load(r#"policy = "box.cedar""#).expect("valid");
        assert_eq!(
            config.policy_path(Path::new("/etc/boxes/strands-box.toml")),
            Some(PathBuf::from("/etc/boxes/box.cedar")),
            "a relative policy path must not depend on the operator's working directory"
        );
        let absolute = load(r#"policy = "/opt/policies/box.cedar""#).expect("valid");
        assert_eq!(
            absolute.policy_path(Path::new("/etc/boxes/strands-box.toml")),
            Some(PathBuf::from("/opt/policies/box.cedar"))
        );
    }

    /// `type` is gone with remote MCP, so it is now a hard error rather than a dead key.
    #[test]
    fn a_type_key_is_refused() {
        for spelling in ["http", "mcp", "stdio"] {
            let parsed: Result<ConfigFile, _> = toml::from_str(&format!(
                "[egress.a]\ntype = {spelling:?}\ndestinations = [\"api.test\"]\n\
                 secret.ref = \"env://T\""
            ));
            assert!(
                parsed.is_err(),
                "`type` is not a key this build reads, so {spelling:?} must be refused"
            );
        }
    }

    #[test]
    fn an_unknown_field_is_a_load_error() {
        let parsed: Result<ConfigFile, _> = toml::from_str(
            "[egress.a]\ndestinations = [\"api.test\"]\nsecret.ref = \"env://T\"\ncredentail_header = \"x\"",
        );
        assert!(parsed.is_err(), "deny_unknown_fields must reject a typo");

        let top_level: Result<ConfigFile, _> =
            toml::from_str("name = \"codex\"\npolcy = \"box.cedar\"");
        assert!(top_level.is_err(), "a top-level typo must be refused too");
    }

    // ── Wire record → binding ──────────────────────────────────────────────────

    // ── The stored record ──────────────────────────────────────────────────────

    #[test]
    fn a_record_survives_the_gap_between_configure_and_start() {
        let variable = present_variable();
        let mut stored = record(
            None,
            BTreeMap::from([(
                "a".to_string(),
                EgressEntry {
                    credential: Default::default(),
                    backends: Vec::new(),
                    destinations: vec!["api.stripe.com".to_string()],
                    protocol: Protocol::Http,
                    secret: Some(EgressSecret {
                        required: None,
                        reference: format!("env://{variable}"),
                        env: None,
                        header: Some("x-api-key".to_string()),
                        prefix: None,
                        placement: None,
                        param: None,
                        inject: None,
                        phantom_prefix: None,
                        kind: None,
                        aws: None,
                    }),
                },
            )]),
        );
        stored.policy = Some(PathBuf::from("/etc/boxes/box.dw"));

        let parsed = Record::parse(&stored.to_toml().unwrap(), Path::new("box.toml")).unwrap();

        assert_eq!(parsed, stored);
        let bindings = parsed
            .egress_routes()
            .expect("the stored authority rebuilds");
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings[0].host(), "api.stripe.com");
    }

    #[test]
    fn a_record_without_box_identity_is_refused_even_without_tool_sections() {
        for version in [8, 9] {
            let error = parsed_record(&format!("version = {version}\nname = \"codex\""))
                .expect_err("a record without Box identity cannot load");
            assert!(matches!(
                error,
                ConfigError::RecordVersion { found, expected }
                    if found == version && expected == RECORD_VERSION
            ));
        }
    }

    #[test]
    fn an_old_record_carrying_a_removed_tool_key_is_refused_by_name() {
        let text = r#"
version = 8
name = "codex"

[tool.aws]
exec = ["aws"]
read = []
write = []
env = {}
"#;

        let error =
            parsed_record(text).expect_err("version 8 spells the tool keys this build removed");
        assert!(
            matches!(
                error,
                ConfigError::RemovedKey {
                    key: "[tool.<name>] exec",
                    ..
                }
            ),
            "the removed key is judged before the version: {error}"
        );
    }

    /// **Every key an earlier build read is refused by name, with its replacement**, on a stored
    /// record before the version gate and on an authored file before the unknown-field error.
    #[test]
    fn every_removed_key_is_refused_by_name_with_its_replacement() {
        let cases: [(&str, &str, &str); 17] = [
            (
                "[filesystem]\nworkspace = \"read-write\"\n",
                "[filesystem]",
                "[agent.filesystem]",
            ),
            ("workspace = \"/work\"\n", "workspace", "[agent] workspace"),
            ("[env]\nA = \"b\"\n", "[env]", "[agent] env"),
            (
                "[agent]\npacks = [\"claude\"]\n",
                "[agent] packs",
                "[agent] env",
            ),
            (
                "[agent]\ncode = [\"/a\"]\n",
                "[agent] code",
                "[agent.filesystem] read",
            ),
            (
                "[agent]\ndefault_command = [\"claude\"]\n",
                "[agent] default_command",
                "[agent] command",
            ),
            (
                "[agent]\nread = [\"/a\"]\n",
                "[agent] read",
                "[agent.filesystem] read",
            ),
            (
                "[agent]\nwrite = [\"/a\"]\n",
                "[agent] write",
                "[agent.filesystem] write",
            ),
            (
                "[tool.aws]\nexec = [\"aws\"]\n",
                "[tool.<name>] exec",
                "[tool.<name>] command",
            ),
            (
                "[tool.aws]\nread = [\"/a\"]\n",
                "[tool.<name>] read",
                "[tool.<name>.filesystem] read",
            ),
            (
                "[tool.aws]\nwrite = [\"/a\"]\n",
                "[tool.<name>] write",
                "[tool.<name>.filesystem] write",
            ),
            (
                "[tool.aws.filesystem]\nmetadata = [\"/a\"]\n",
                "[tool.<name>.filesystem] metadata",
                "only `[agent.filesystem]` takes `metadata`",
            ),
            (
                "[tool.aws.filesystem]\nexec = [\"/a\"]\n",
                "[tool.<name>.filesystem] exec",
                "only `[agent.filesystem]` takes `exec`",
            ),
            (
                "[mcp.fetch]\ntype = \"stdio\"\ncommand = [\"fetch\"]\n\
                 [mcp.fetch.filesystem]\nmetadata = [\"/a\"]\n",
                "[mcp.<name>.filesystem] metadata",
                "only `[agent.filesystem]` takes `metadata`",
            ),
            (
                "[mcp.fetch]\ntype = \"stdio\"\ncommand = [\"fetch\"]\n\
                 [mcp.fetch.filesystem]\nexec = [\"/a\"]\n",
                "[mcp.<name>.filesystem] exec",
                "only `[agent.filesystem]` takes `exec`",
            ),
            (
                "[egress.model]\ndestinations = [\"api.example.com\"]\n\
                 secret.ref = \"env://TOKEN\"\nsecret.phantom = \"advisory\"\n",
                "secret.phantom",
                "`\"advisory\"` is now `\"always\"`",
            ),
            (
                "[mcp.github]\ntype = \"http\"\ndestinations = [\"api.githubcopilot.com\"]\n\
                 secret.ref = \"env://TOKEN\"\nsecret.phantom = \"strict\"\n",
                "secret.phantom",
                "`\"strict\"` is now `\"phantom\"`",
            ),
        ];
        let directory = tempfile::tempdir().expect("a config directory");
        for (body, key, replacement) in cases {
            // A record the build before this one wrote, so the key is judged before the version.
            let stale = format!(
                "version = {}\nbox_id = \"box-0123456789abcdef\"\nbox_dir = \"/var/lib/box\"\n\
                 name = \"codex\"\n{body}",
                RECORD_VERSION - 1
            );
            let path = directory.path().join("box.toml");
            std::fs::write(&path, format!("name = \"codex\"\n{body}")).expect("a stale file");
            for message in [
                parsed_record(&stale)
                    .expect_err("a record carrying a removed key must be refused")
                    .to_string(),
                ConfigFile::read(&path)
                    .expect_err("a config carrying a removed key must be refused")
                    .to_string(),
            ] {
                assert!(
                    !message.contains("box record is version")
                        && !message.contains("unknown field"),
                    "{key}: the key is judged before the version and the field set: {message}"
                );
                assert!(
                    message.contains(&format!("`{key}`")) && message.contains(replacement),
                    "{key}: the refusal must name the key and its replacement: {message}"
                );
            }
        }
    }

    /// A v15 credsd record stored `secret.type = "aws"` (the key was required then). After the key's
    /// removal the version gate refuses that record with a version mismatch, so the operator gets a
    /// stale-state remedy rather than a bare `unknown field` serde error.
    #[test]
    fn a_prior_credsd_record_carrying_secret_type_is_refused_by_version() {
        let stale = format!(
            "version = {}\nbox_id = \"box-0123456789abcdef\"\nbox_dir = \"/var/lib/box\"\n\
             name = \"codex\"\n[egress.model]\n\
             destinations = [\"bedrock-runtime.us-east-1.amazonaws.com\"]\n\
             secret.ref = \"credsd://prod\"\nsecret.type = \"aws\"\n",
            RECORD_VERSION - 1
        );
        let message = parsed_record(&stale)
            .expect_err("a prior credsd record must be refused")
            .to_string();
        assert!(
            !message.contains("unknown field"),
            "the version is judged before the field set: {message}"
        );
        assert!(
            message.contains(&(RECORD_VERSION - 1).to_string())
                && message.contains(&RECORD_VERSION.to_string()),
            "the refusal names both versions: {message}"
        );
    }

    /// A record whose targets name `mcp_tool_calls` is stamped with its own version, so an older build
    /// refuses the box rather than resuming it without those records.
    #[test]
    fn a_target_naming_tool_calls_stamps_its_record_version() {
        let version = |tool_calls_target: bool| {
            let include = vec![telemetry::SignalGroup::Deny]
                .into_iter()
                .chain(tool_calls_target.then_some(telemetry::SignalGroup::McpToolCalls))
                .collect();
            record_version(
                "box-0123456789abcdef",
                &Locations::default(),
                false,
                true,
                &ExperimentalFeatures::default(),
                &Limits::default(),
                std::iter::empty(),
                &[],
                None,
                false,
                &Gateway::default(),
                &BTreeMap::from([(
                    "local".to_string(),
                    telemetry::TelemetryEntry::file("/tmp/records.jsonl", Some(include)),
                )]),
                false,
                Enforcement::Enforce,
                false,
                false,
            )
        };
        assert_eq!(version(true), TOOL_CALLS_RECORD_VERSION);
        assert_eq!(version(false), RECORD_VERSION);
    }

    /// A foreign version refuses, and the refusal names BOTH versions.
    #[test]
    fn a_record_from_another_format_is_refused() {
        for found in [RECORD_VERSION - 1, LOCATIONS_RECORD_VERSION + 1] {
            let text = format!("version = {found}\n");

            let error = parsed_record(&text).expect_err("a foreign version must be refused");

            let message = error.to_string();
            assert!(
                message.contains(&found.to_string())
                    && message.contains(&RECORD_VERSION.to_string()),
                "the refusal must name both the found version {found} and the expected \
                 {RECORD_VERSION}: {message}"
            );
            assert!(
                message.contains("empty `box_dir`") && message.contains("stale box state"),
                "the refusal must name a remedy that works for any configured directory: {message}"
            );
        }
    }

    #[test]
    fn the_longest_supplied_box_identity_is_also_a_valid_box_name() {
        let longest = format!("{}-0123456789abcdef", "a".repeat(15));
        assert_eq!(longest.len(), MAXIMUM_BOX_NAME);
        assert!(valid_box_identity(&longest));
        BoxName::parse(&longest).expect("a caller can use its box ID as the name");
        let too_long = format!("{}-0123456789abcdef", "a".repeat(16));
        assert!(!valid_box_identity(&too_long));
        let message = ConfigError::SuppliedIdentity { found: too_long }.to_string();
        assert!(
            message.contains(&format!("1 to {MAXIMUM_BOX_IDENTITY_PREFIX} letters")),
            "the refusal names the limit that applies: {message}"
        );
    }

    #[test]
    fn a_supplied_box_identity_requires_its_own_record_version() {
        let record = |version: u32, box_id: &str| {
            format!(
                "version = {version}\n\
                 box_id = {box_id:?}\n\
                 box_dir = \"/var/lib/box\"\n\
                 name = \"codex\"\n"
            )
        };
        let supplied = "claude-code-wit-0123456789abcdef";

        let parsed = parsed_record(&record(SUPPLIED_IDENTITY_RECORD_VERSION, supplied))
            .expect("a supplied identity at its version parses");
        assert_eq!(parsed.box_id, supplied);
        let error = parsed_record(&record(RECORD_VERSION, supplied))
            .expect_err("a supplied identity at the base version must be refused");
        assert!(
            matches!(
                error,
                ConfigError::RecordVersion { found, expected }
                    if found == RECORD_VERSION && expected == SUPPLIED_IDENTITY_RECORD_VERSION
            ),
            "{error}"
        );

        let generated = "box-0123456789abcdef";
        parsed_record(&record(RECORD_VERSION, generated))
            .expect("a generated identity keeps the base version");
        assert!(
            parsed_record(&record(SUPPLIED_IDENTITY_RECORD_VERSION, generated)).is_err(),
            "a generated identity must not take the supplied identity's version"
        );
    }

    #[test]
    fn a_record_with_an_invalid_box_identity_is_refused() {
        for found in [
            "",
            "box-0123456789abcde",
            "box-0123456789abcdeG",
            "name0123456789abcdef",
            "-name-0123456789abcdef",
            "claude-code-with-0123456789abcdef",
        ] {
            let text = format!(
                "version = {RECORD_VERSION}\n\
                 box_id = {found:?}\n\
                 box_dir = \"/var/lib/box\"\n\
                 name = \"codex\"\n"
            );

            let error = parsed_record(&text).expect_err("an invalid box identity must be refused");
            let message = error.to_string();
            assert!(
                message.contains("record identity") && message.contains("stale box state"),
                "the refusal must name the bad identity and its remedy: {message}"
            );
        }
    }

    // ── The pinned operator home ───────────────────────────────────────────────

    /// The operator home these tests pin, which the box home sits under.
    fn operator_home() -> PathBuf {
        PathBuf::from("/home/strands-box-config-tests")
    }

    /// Run `body` with `HOME` pinned to [`operator_home`].
    fn with_pinned_home<T>(body: impl FnOnce() -> T) -> T {
        crate::test_support::with_operator_home(&operator_home(), body)
    }

    /// Parse a stored record with the operator home pinned.
    fn parsed_record(text: &str) -> Result<Record, ConfigError> {
        with_pinned_home(|| Record::parse(text, Path::new("box.toml")))
    }

    /// **`[agent] env` may set `IS_SANDBOX`, `HOME`, `PATH`, and `TMPDIR`, and may not set a name
    /// Core owns.**
    #[test]
    fn an_agent_env_may_set_the_operators_names_and_not_a_core_owned_one() {
        let file = load(
            "[agent]\ncommand = [\"claude\"]\nenv = { IS_SANDBOX = \"true\", HOME = \"/h\", \
             PATH = \"/usr/bin\", TMPDIR = \"/t\" }\n",
        )
        .expect("the operator's names load");
        assert_eq!(
            file.agent.expect("the table loads").env["IS_SANDBOX"],
            "true"
        );
        for name in [
            "CLAUDE_CODE_TMPDIR",
            "IS_SANDBOX",
            "HOME",
            "PATH",
            "TMPDIR",
            "TERM",
        ] {
            assert!(
                !super::env::reserved_workload_environment(name),
                "{name} is an operator's to set"
            );
        }

        let refusal = load("[agent]\ncommand = [\"claude\"]\nenv = { HTTPS_PROXY = \"x\" }\n")
            .expect_err("proxy routing is Core's");
        assert!(refusal.to_string().contains("HTTPS_PROXY"), "{refusal}");
    }

    #[test]
    fn a_dynamic_loader_name_is_refused_as_loading_code_and_a_box_name_as_set_by_the_box() {
        use super::env::refused_name;
        use crate::EnvRefusal;
        for name in ["LD_ANY", "DYLD_ANY"] {
            assert_eq!(refused_name(name), Some(EnvRefusal::LoadsCode), "{name}");
        }
        for name in ["PYTHONANY", "NODE_OPTIONS", "BASH_ENV"] {
            assert_eq!(refused_name(name), None, "{name}");
        }
        for name in ["HTTPS_PROXY", "OTEL_EXPORTER_OTLP_ENDPOINT", "PWD", "USER"] {
            assert_eq!(refused_name(name), Some(EnvRefusal::SetByBox), "{name}");
        }
    }

    #[test]
    fn every_otlp_exporter_spelling_is_reserved() {
        for name in [
            "OTEL_EXPORTER_OTLP_ENDPOINT",
            "OTEL_EXPORTER_OTLP_PROTOCOL",
            "OTEL_EXPORTER_OTLP_HEADERS",
            "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
            "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
            "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
            "OTEL_EXPORTER_OTLP_TRACES_HEADERS",
            "OTEL_EXPORTER_OTLP_LOGS_HEADERS",
            "OTEL_EXPORTER_OTLP_METRICS_HEADERS",
            "OTEL_EXPORTER_OTLP_A_SIGNAL_NOT_INVENTED_YET",
        ] {
            assert!(
                super::env::reserved_workload_environment(name),
                "{name} must be refused: the box owns this family"
            );
        }
        // A name outside the family still works, or the prefix proves nothing.
        assert!(!super::env::reserved_workload_environment(
            "OTEL_SERVICE_NAME"
        ));
        assert!(!super::env::reserved_workload_environment(
            "OTEL_RESOURCE_ATTRIBUTES"
        ));
    }

    /// The loader hooks a phantom may never claim.
    const HOOKS: [&str; 16] = [
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONHOME",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "NODE_OPTIONS",
        "BASH_ENV",
        "ENV",
        "RUBYOPT",
        "PERL5LIB",
        "PERL5OPT",
        "GEM_PATH",
        "CLASSPATH",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
    ];

    /// An interpreter hook may not receive a phantom.
    #[test]
    fn an_interpreter_hook_cannot_receive_a_phantom() {
        // SAFETY: read back only through `bindings()`, and removed below.
        for hook in HOOKS {
            unsafe { std::env::set_var(hook, "/tmp/attacker") };
        }

        let outcome = std::panic::catch_unwind(|| {
            for hook in HOOKS {
                let config = load(&format!(
                    "[egress.a]\ndestinations = [\"api.test\"]\nsecret.ref = \"env://{hook}\""
                ))
                .expect("the target parses; the refusal is at binding time");
                let Err(error) = config.egress_routes() else {
                    panic!("{hook} loads code, so it must be refused");
                };
                assert!(
                    error.to_string().contains(hook),
                    "the refusal must name the variable: {error}"
                );
            }
        });

        // SAFETY: as above. Removed even when an assertion failed, so a hostile value cannot
        // leak into another test on this process.
        for hook in HOOKS {
            unsafe { std::env::remove_var(hook) };
        }
        if let Err(payload) = outcome {
            std::panic::resume_unwind(payload);
        }

        // Every entry in the production lists must appear in HOOKS, or a hook could be added
        // to the code and never covered here.
        for prefix in LOADER_HOOK_PREFIXES {
            assert!(
                HOOKS.iter().any(|hook| hook.starts_with(prefix)),
                "`{prefix}` is a refused family with no case in this test"
            );
        }
        for hook in LOADER_HOOKS {
            assert!(
                HOOKS.contains(&hook),
                "`{hook}` is refused in production with no case in this test"
            );
        }

        // And an ordinary credential name still works, or the guard proves nothing.
        unsafe { std::env::set_var("MY_API_KEY", "sk-test") };
        let ordinary =
            load("[egress.a]\ndestinations = [\"api.test\"]\nsecret.ref = \"env://MY_API_KEY\"")
                .expect("an ordinary target parses")
                .egress_routes();
        // SAFETY: as above.
        unsafe { std::env::remove_var("MY_API_KEY") };
        assert!(
            ordinary.is_ok(),
            "an ordinary credential name must still be accepted"
        );
    }

    /// The stored record is validated on READ, not merely on write.
    #[test]
    fn a_stored_record_is_revalidated_when_it_is_read() {
        let overlapping = record(
            None,
            BTreeMap::from([
                (
                    "wildcard".to_string(),
                    EgressEntry {
                        credential: Default::default(),
                        backends: Vec::new(),
                        destinations: vec!["*.stripe.com".to_string()],
                        protocol: Protocol::Http,
                        secret: Some(EgressSecret {
                            required: None,
                            reference: "env://ONE".to_string(),
                            env: None,
                            header: None,
                            prefix: None,
                            placement: None,
                            param: None,
                            inject: None,
                            phantom_prefix: None,
                            kind: None,
                            aws: None,
                        }),
                    },
                ),
                (
                    "exact".to_string(),
                    EgressEntry {
                        credential: Default::default(),
                        backends: Vec::new(),
                        destinations: vec!["api.stripe.com".to_string()],
                        protocol: Protocol::Http,
                        secret: Some(EgressSecret {
                            required: None,
                            reference: "env://TWO".to_string(),
                            env: None,
                            header: None,
                            prefix: None,
                            placement: None,
                            param: None,
                            inject: None,
                            phantom_prefix: None,
                            kind: None,
                            aws: None,
                        }),
                    },
                ),
            ]),
        );

        let error = match overlapping.egress_routes() {
            Ok(_) => panic!("an overlapping stored record must be refused on read"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("overlaps"), "{error}");
    }

    /// A stored record holding an all-hosts host is refused on read too.
    #[test]
    fn a_stored_all_hosts_record_is_refused_when_it_is_read() {
        let all_hosts = record(
            None,
            BTreeMap::from([(
                "a".to_string(),
                EgressEntry {
                    credential: Default::default(),
                    backends: Vec::new(),
                    destinations: vec!["*:443".to_string()],
                    protocol: Protocol::Http,
                    secret: Some(EgressSecret {
                        required: None,
                        reference: "env://ONE".to_string(),
                        env: None,
                        header: None,
                        prefix: None,
                        placement: None,
                        param: None,
                        inject: None,
                        phantom_prefix: None,
                        kind: None,
                        aws: None,
                    }),
                },
            )]),
        );

        let error = match all_hosts.egress_routes() {
            Ok(_) => panic!("an all-hosts stored record must be refused on read"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("matches every host"),
            "the refusal must name the reason: {error}"
        );
    }

    #[test]
    fn an_unknown_record_field_is_refused() {
        let text = format!(
            "version = {RECORD_VERSION}\n\
             box_id = \"box-0123456789abcdef\"\n\
             box_dir = \"/var/lib/boxes/codex\"\n\
             name = \"codex\"\n\
             wat = \"x\""
        );

        assert!(
            parsed_record(&text).is_err(),
            "a record carrying a key this build does not know must be refused"
        );
    }

    #[test]
    fn a_stored_identity_and_every_process_survive_the_record_round_trip() {
        let mut agent = agent(&["codex", "--full-auto", "exec"]);
        agent.workspace = Some(PathBuf::from("/workspace/service"));
        agent
            .env
            .insert("HOME".to_string(), "/home/agent".to_string());
        agent.filesystem.read = vec![PathBuf::from("/agents/triage")];
        agent.filesystem.deny = vec![PathBuf::from("/agents/triage/.env")];
        let mut stored = record(Some(agent.clone()), BTreeMap::new());
        stored.egress.insert(
            "model".to_string(),
            EgressEntry {
                credential: Default::default(),
                backends: Vec::new(),
                destinations: vec!["api.stripe.com".to_string()],
                protocol: Protocol::Http,
                secret: Some(EgressSecret {
                    required: None,
                    reference: "env://ONE".to_string(),
                    env: None,
                    header: None,
                    prefix: None,
                    placement: None,
                    param: None,
                    inject: None,
                    phantom_prefix: None,
                    kind: None,
                    aws: None,
                }),
            },
        );
        let mut git = self::agent(&["git"]);
        git.filesystem.write = vec![PathBuf::from("/workspace/service")];
        stored.tool.insert("git".to_string(), git.clone());

        let parsed = Record::parse(&stored.to_toml().unwrap(), Path::new("box.toml"))
            .expect("the record this build wrote must parse");

        assert_eq!(parsed.box_id, "box-0123456789abcdef");
        assert_eq!(parsed.box_dir, Path::new("/var/lib/boxes/codex"));
        assert_eq!(parsed.name, "codex");
        assert_eq!(
            parsed.agent.as_ref().expect("the agent survives"),
            &agent,
            "the command must survive element-for-element, in order, with its lists"
        );
        assert_eq!(parsed.tool["git"], git);
        assert_eq!(parsed, stored);
    }

    /// A record naming no `[agent]` parses: a box whose workload arrives on the command line every
    /// time is legitimate.
    #[test]
    fn a_record_with_no_agent_still_parses() {
        let text = format!(
            "version = {RECORD_VERSION}\n\
             box_id = \"box-0123456789abcdef\"\n\
             box_dir = \"/var/lib/boxes/codex\"\n\
             name = \"codex\""
        );

        let parsed = parsed_record(&text).expect("a record with no agent still parses");

        assert_eq!(parsed.box_id, "box-0123456789abcdef");
        assert!(
            parsed.agent.is_none(),
            "an absent `[agent]` is no stored program, not an empty one"
        );
        assert!(parsed.egress.is_empty());
        assert!(parsed.tool.is_empty());
    }

    // ── Which box a verb acts on ───────────────────────────────────────────────

    /// **`--config` is the whole selector, and there is no `--name`.** The configuration names
    /// `box_dir`, and `box_dir` is the box, so a name selector would be a second way to say which
    /// box a verb acts on — and the two could disagree.
    #[test]
    fn run_selects_a_box_by_its_configuration_alone() {
        assert!(
            Cli::try_parse_from(["strands-box", "run"]).is_err(),
            "`run` with no `--config` must refuse rather than search for one"
        );
        assert!(
            Cli::try_parse_from([
                "strands-box",
                "run",
                "--name",
                "codex",
                "--config",
                "box.toml",
            ])
            .is_err(),
            "`--name` is not a box argument"
        );

        let parsed = Cli::try_parse_from(["strands-box", "run", "--config", "box.toml"])
            .expect("run accepts one explicit config path");
        assert!(matches!(
            parsed.command,
            Command::Run { config, workload }
                if config == Path::new("box.toml") && workload.is_empty()
        ));
    }

    /// The top-level surface is `run` plus the approved policy-artifact group.
    #[test]
    fn the_command_surface_is_run_and_the_policy_group() {
        use clap::CommandFactory as _;

        let cli = Cli::command();
        let mut verbs: Vec<String> = cli
            .get_subcommands()
            .map(|command| command.get_name().to_string())
            .collect();
        verbs.sort_unstable();

        assert_eq!(
            verbs,
            ["policy", "run"],
            "`run` is the one verb that starts a box, from the complete configuration the \
             operator wrote and `--config` names; it writes no configuration of its own. `policy \
             generate-schema` writes schema artifacts from the workspace's declared MCP servers \
             and installs no authority. `ls`, `stop`, `rm`, and `reset` are withdrawn with the \
             `~/.strands-box/b/` namespace they enumerated: a caller supplies `box_dir`, so Box \
             cannot locate a box it was not handed, and the caller that created the directory \
             owns its lifecycle. `init`, `create`, `update`, `configure`, `inspect`, `exec`, \
             `ports`, `daemon`, and a box `start` are withdrawn too: a verb outside this list is \
             a surface a pentester or an operator was not handed"
        );

        assert!(
            cli.get_subcommands()
                .all(|command| command.get_name() != "daemon"),
            "there is no `daemon` group: the `run` process is the box's trusted half, so there is \
             no second lifecycle to start, stop, restart, or report on \
             (docs/design/decisions.md#one-trusted-process-per-box)"
        );

        let policy = cli
            .get_subcommands()
            .find(|command| command.get_name() == "policy")
            .expect("the approved policy group");
        let policy_commands: Vec<&str> = policy
            .get_subcommands()
            .map(clap::Command::get_name)
            .collect();
        assert_eq!(policy_commands, ["generate-schema"]);

        let parsed = Cli::try_parse_from([
            "strands-box",
            "policy",
            "generate-schema",
            "--config",
            "box.toml",
            "--output-dir",
            "schemas",
        ])
        .unwrap();
        assert!(matches!(
            parsed.command,
            Command::Policy {
                command: PolicyCommand::GenerateSchema { config, output_dir }
            } if config == Path::new("box.toml") && output_dir == Path::new("schemas")
        ));
        assert!(
            Cli::try_parse_from(["strands-box", "policy", "generate-schema"]).is_err(),
            "schema generation requires named configuration and output paths"
        );
        assert!(
            Cli::try_parse_from(["strands-box", "policy", "generate-schema", "schemas"]).is_err(),
            "schema generation takes no positional output directory"
        );
        assert!(
            Cli::try_parse_from(["strands-box", "policy", "generate-mcp-schemas"]).is_err(),
            "the replaced command must not remain as a hidden alias"
        );
    }

    #[test]
    fn mcp_configuration_defers_complete_schema_validation() {
        let directory = tempfile::tempdir().expect("configuration directory");
        crate::test_support::with_operator_home(directory.path(), || {
            let workspace = directory.path().join("workspace");
            let box_directory = directory.path().join("box");
            std::fs::create_dir(&workspace).expect("workspace");
            std::fs::create_dir(&box_directory).expect("box directory");
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&box_directory, std::fs::Permissions::from_mode(0o700))
                .expect("private box directory");
            let policy_path = directory.path().join("policy.dw");
            let config_path = directory.path().join("box.toml");
            std::fs::write(
                &policy_path,
                r#"permit(principal, action == Box::Action::"shell:exec", resource)
               when { context.input.not_in_the_canonical_schema == "value" };"#,
            )
            .expect("write policy");
            std::fs::write(
                &config_path,
                format!(
                    "name = \"codex\"\nbox_dir = {:?}\npolicy = \"policy.dw\"\n\
                 [mcp.alpha]\ntype = \"stdio\"\ncommand = [\"true\"]\n",
                    box_directory.display().to_string()
                ),
            )
            .expect("write MCP configuration");

            let mut root = crate::record::layout::BoxRoot::open_directory(&box_directory)
                .expect("box directory opens");
            root.initialize().expect("box layout initializes");
            let _lock = crate::run::lock::Lock::try_acquire(&root.lock())
                .expect("lock opens")
                .expect("box is free");
            root.settle_identity(None).expect("identity settles");
            RunContract::read(&config_path, &workspace)
                .expect("run contract loads")
                .into_request(&root)
                .expect("MCP configuration defers complete action-schema validation");

            std::fs::write(
                &policy_path,
                r#"forbid(principal, action in [Box::Action::"fs:read", alpha::Action::"read"], resource)
               when { context.input.path like "*/secret" };"#,
            )
            .expect("write cross-family policy");
            let refusal = RunContract::read(&config_path, &workspace)
                .expect("run contract loads")
                .into_request(&root)
                .map(|_| ())
                .expect_err("MCP configuration still refuses a read of the input across families")
                .to_string();
            assert!(
                refusal.contains("policy.dw")
                    && refusal.contains("reads the input without one action family"),
                "{refusal}"
            );
            std::fs::write(
                &policy_path,
                r#"permit(principal, action == Box::Action::"shell:exec", resource)
               when { context.input.not_in_the_canonical_schema == "value" };"#,
            )
            .expect("restore policy");
            std::fs::write(
                &config_path,
                format!(
                    "name = \"codex\"\nbox_dir = {:?}\npolicy = \"policy.dw\"\n",
                    box_directory.display().to_string()
                ),
            )
            .expect("write canonical configuration");
            assert!(
                RunContract::read(&config_path, &workspace)
                    .expect("run contract loads")
                    .into_request(&root)
                    .is_err(),
                "configuration without MCP servers must keep strict schema validation"
            );
        });
    }

    #[test]
    fn http_only_mcp_configuration_defers_complete_schema_validation() {
        let directory = tempfile::tempdir().expect("configuration directory");
        crate::test_support::with_operator_home(directory.path(), || {
            let workspace = directory.path().join("workspace");
            let box_directory = directory.path().join("box");
            std::fs::create_dir(&workspace).expect("workspace");
            std::fs::create_dir(&box_directory).expect("box directory");
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&box_directory, std::fs::Permissions::from_mode(0o700))
                .expect("private box directory");
            let policy_path = directory.path().join("policy.dw");
            let config_path = directory.path().join("box.toml");
            std::fs::write(
                &policy_path,
                r#"permit(principal, action == alpha::Action::"read", resource);"#,
            )
            .expect("write policy");
            std::fs::write(
                &config_path,
                format!(
                    "name = \"codex\"\nbox_dir = {:?}\npolicy = \"policy.dw\"\n\
                 [mcp.alpha]\ntype = \"http\"\ndestinations = [\"example.com\"]\n",
                    box_directory.display().to_string()
                ),
            )
            .expect("write MCP configuration");

            let mut root = crate::record::layout::BoxRoot::open_directory(&box_directory)
                .expect("box directory opens");
            root.initialize().expect("box layout initializes");
            let _lock = crate::run::lock::Lock::try_acquire(&root.lock())
                .expect("lock opens")
                .expect("box is free");
            root.settle_identity(None).expect("identity settles");
            RunContract::read(&config_path, &workspace)
                .expect("run contract loads")
                .into_request(&root)
                .expect("MCP configuration defers complete action-schema validation");

            std::fs::write(
                &policy_path,
                r#"forbid(principal, action in [Box::Action::"fs:read", alpha::Action::"read"], resource)
               when { context.input.path like "*/secret" };"#,
            )
            .expect("write cross-family policy");
            let refusal = RunContract::read(&config_path, &workspace)
                .expect("run contract loads")
                .into_request(&root)
                .map(|_| ())
                .expect_err("MCP configuration still refuses a read of the input across families")
                .to_string();
            assert!(
                refusal.contains("policy.dw")
                    && refusal.contains("reads the input without one action family"),
                "{refusal}"
            );
        });
    }

    /// The load judges a path literal against the operator's home, not the agent's `HOME`.
    #[test]
    fn a_path_literal_is_judged_against_the_operator_home_at_record_load() {
        let directory = tempfile::tempdir().expect("configuration directory");
        crate::test_support::with_operator_home(directory.path(), || {
            let workspace = directory.path().join("workspace");
            let box_directory = directory.path().join("box");
            let agent_home = directory.path().join("agent-home");
            std::fs::create_dir(&workspace).expect("workspace");
            std::fs::create_dir(&box_directory).expect("box directory");
            std::fs::create_dir(&agent_home).expect("agent home");
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&box_directory, std::fs::Permissions::from_mode(0o700))
                .expect("private box directory");
            let policy_path = directory.path().join("policy.dw");
            let config_path = directory.path().join("box.toml");
            std::fs::write(
                &config_path,
                format!(
                    "name = \"codex\"\nbox_dir = {:?}\npolicy = \"policy.dw\"\n\
                     [agent]\ncommand = [\"/usr/bin/true\"]\n[agent.env]\nHOME = {:?}\n",
                    box_directory.display().to_string(),
                    agent_home.display().to_string(),
                ),
            )
            .expect("write configuration");
            let mut root = crate::record::layout::BoxRoot::open_directory(&box_directory)
                .expect("box directory opens");
            root.initialize().expect("box layout initializes");
            let _lock = crate::run::lock::Lock::try_acquire(&root.lock())
                .expect("lock opens")
                .expect("box is free");
            root.settle_identity(None).expect("identity settles");
            let load = || {
                RunContract::read(&config_path, &workspace)
                    .expect("run contract loads")
                    .into_request(&root)
            };
            let forbid = |literal: &str| {
                std::fs::write(
                    &policy_path,
                    format!(
                        "forbid(principal, action == Box::Action::\"fs:read\", resource)\n\
                         when {{ context.input.path == \"{literal}\" }};\n"
                    ),
                )
                .expect("write policy");
            };

            forbid(&format!(
                "{}/workspace/secrets.env",
                directory.path().display()
            ));
            let refusal = load()
                .err()
                .expect("the absolute spelling is refused")
                .to_string();
            assert!(
                refusal.contains("write \"~/workspace/secrets.env\""),
                "{refusal}"
            );

            forbid(&format!("{}/secrets.env", agent_home.display()));
            let refusal = load()
                .err()
                .expect("the agent home is under the operator home too");
            assert!(
                refusal
                    .to_string()
                    .contains("write \"~/agent-home/secrets.env\""),
                "{refusal}"
            );

            forbid("~/workspace/secrets.env");
            load().expect("the ~ spelling loads");
        });
    }

    /// The load judges a path literal against the home as `$HOME` states it when that is a link,
    /// so a rule spelled through the link is refused rather than loading and matching nothing.
    #[cfg(unix)]
    #[test]
    fn a_path_literal_under_a_linked_home_is_refused_in_both_spellings() {
        let directory = tempfile::tempdir().expect("a temporary directory");
        let real = directory.path().join("real");
        std::fs::create_dir(&real).expect("the home");
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&real, &link).expect("the link");
        let policy_path = directory.path().join("policy.dw");
        crate::test_support::with_operator_home(&link, || {
            let (operator, _) =
                policy_operator(&Locations::default()).expect("the operator builds");
            let check = |literal: String| {
                std::fs::write(
                    &policy_path,
                    format!(
                        "forbid(principal, action == Box::Action::\"fs:read\", resource)\n\
                         when {{ context.input.path like \"{literal}\" }};\n"
                    ),
                )
                .expect("write policy");
                read_authored_policy(
                    Some(&policy_path),
                    true,
                    &operator,
                    &policy::ToolGrammars::default(),
                )
                .map(|_| ())
            };
            for home in [&link, &real.canonicalize().expect("canonical home")] {
                let refusal = check(format!("{}/.ssh/*", home.display()))
                    .err()
                    .unwrap_or_else(|| panic!("{} is a spelling of the home", home.display()))
                    .to_string();
                assert!(refusal.contains("write \"~/.ssh/*\""), "{refusal}");
            }
            check("~/.ssh/*".to_string()).expect("the ~ spelling loads");
        });
    }

    /// Write a box.toml whose body (the `[egress.*]`/`[mcp.*]` tables) is `body`, run it through
    /// `into_request`, and return the stored record or the configuration error.
    fn record_from_config(body: &str) -> Result<Record, crate::error::BoxError> {
        record_from_config_with("policy = \"policy.dw\"\n", body)
    }

    /// [`record_from_config`] with `policy` as the configuration's `policy` key.
    fn record_from_config_with(policy: &str, body: &str) -> Result<Record, crate::error::BoxError> {
        let directory = tempfile::tempdir().expect("configuration directory");
        crate::test_support::with_operator_home(directory.path(), || {
            let workspace = directory.path().join("workspace");
            let box_directory = directory.path().join("box");
            std::fs::create_dir(&workspace).expect("workspace");
            std::fs::create_dir(&box_directory).expect("box directory");
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&box_directory, std::fs::Permissions::from_mode(0o700))
                .expect("private box directory");
            let policy_path = directory.path().join("policy.dw");
            std::fs::write(
                &policy_path,
                "permit (principal, action == Box::Action::\"net:connect\", resource);\n",
            )
            .expect("write policy");
            let config_path = directory.path().join("box.toml");
            std::fs::write(
                &config_path,
                format!(
                    "name = \"codex\"\nbox_dir = {:?}\n{policy}{body}",
                    box_directory.display().to_string(),
                ),
            )
            .expect("write configuration");
            let mut root = crate::record::layout::BoxRoot::open_directory(&box_directory)
                .expect("box directory opens");
            root.initialize().expect("box layout initializes");
            let _lock = crate::run::lock::Lock::try_acquire(&root.lock())
                .expect("lock opens")
                .expect("box is free");
            root.settle_identity(None).expect("identity settles");
            RunContract::read(&config_path, &workspace)
                .expect("run contract loads")
                .into_request(&root)
                .map(|request| request.record)
        })
    }

    /// Two stdio servers on distinct programs, as `box.toml` tables.
    const DISTINCT_PROGRAMS: &str = "[mcp.fetch]\ntype = \"stdio\"\ncommand = [\"mcp-server-fetch\"]\n\
         [mcp.aws]\ntype = \"stdio\"\n\
         command = [\"uvx\", \"mcp-proxy-for-aws@latest\", \"https://aws-mcp.us-east-1.api.aws/mcp\"]\n";

    /// The stored record of `body`, with a pinned identity.
    fn pinned_record(body: &str) -> Record {
        let mut record = record_from_config(body).expect("the configuration loads");
        record.box_id = "box-0123456789abcdef".to_string();
        record.box_dir = PathBuf::from("/var/lib/boxes/codex");
        record.policy = Some(PathBuf::from("/etc/boxes/policy.dw"));
        record
    }

    /// **A `[policy]` table names the file and how its verdicts apply.** `enforcement = "log_only"`
    /// is stored, round trips, and needs its own record version, so a build that would enforce the
    /// trial refuses the box. The string form and `enforcement = "enforce"` store the same record, which
    /// leaves the key out.
    #[test]
    fn a_log_only_policy_is_stored_at_its_own_record_version() {
        let tool = "[tool.python3]\ncommand = [\"python3\"]\n";
        let pinned = |policy: &str| {
            let mut record =
                record_from_config_with(policy, tool).expect("the configuration loads");
            record.box_id = "box-0123456789abcdef".to_string();
            record.box_dir = PathBuf::from("/var/lib/boxes/codex");
            record.policy = Some(PathBuf::from("/etc/boxes/policy.dw"));
            record
        };
        let string = pinned("policy = \"policy.dw\"\n");
        assert_eq!(string.enforcement, Enforcement::Enforce);
        assert_eq!(string.version, RECORD_VERSION);
        assert!(!string.to_toml().unwrap().contains("enforcement"));
        assert_eq!(
            pinned("[policy]\nsource = \"policy.dw\"\nenforcement = \"enforce\"\n"),
            string
        );
        assert_eq!(pinned("[policy]\nsource = \"policy.dw\"\n"), string);

        let mut trial = pinned("[policy]\nsource = \"policy.dw\"\nenforcement = \"log_only\"\n");
        assert_eq!(trial.enforcement, Enforcement::LogOnly);
        assert_eq!(trial.version, LOG_ONLY_RECORD_VERSION);
        let text = trial.to_toml().unwrap();
        assert!(text.contains("enforcement = \"log_only\""), "{text}");
        assert_eq!(
            Record::parse(&text, Path::new("record.toml")).unwrap(),
            trial
        );

        trial.version = TOOL_CALLS_RECORD_VERSION;
        assert!(matches!(
            Record::parse(&trial.to_toml().unwrap(), Path::new("record.toml")),
            Err(ConfigError::RecordVersion {
                expected: LOG_ONLY_RECORD_VERSION,
                ..
            })
        ));
    }

    /// **A `[policy]` table without `source`, with an unknown `enforcement`, or with an unknown key
    /// is refused**, like any other bad key.
    #[test]
    fn a_bad_policy_table_is_refused() {
        for (table, says) in [
            ("[policy]\nenforcement = \"log_only\"\n", "source"),
            (
                "[policy]\nsource = \"policy.dw\"\nenforcement = \"log-only\"\n",
                "log_only",
            ),
            (
                "[policy]\nsource = \"policy.dw\"\nmode = \"log_only\"\n",
                "mode",
            ),
        ] {
            let document = format!("name = \"codex\"\nbox_dir = {LOAD_BOX_DIR:?}\n{table}");
            let refusal = toml::from_str::<ConfigFile>(&document)
                .expect_err("the table is refused")
                .to_string();
            assert!(refusal.contains(says), "{table}: {refusal}");
        }
    }

    /// **`monty` is on by default, and only `monty = false` changes the record.** An absent key and
    /// an explicit `true` store the same record, which leaves the key out. `false` is stored, round
    /// trips, and needs version 37, so a build that would run Monty refuses the box.
    #[test]
    fn monty_off_is_stored_at_its_own_record_version() {
        let tool = "[tool.python3]\ncommand = [\"python3\"]\n";
        let absent = pinned_record(tool);
        assert!(absent.monty);
        assert_eq!(absent.version, RECORD_VERSION);
        assert_eq!(pinned_record(&format!("monty = true\n{tool}")), absent);
        assert!(!absent.to_toml().unwrap().contains("monty"));

        let mut off = pinned_record(&format!("monty = false\n{tool}"));
        assert!(!off.monty);
        assert_eq!(off.version, MONTY_OFF_RECORD_VERSION);
        let text = off.to_toml().unwrap();
        assert!(text.contains("monty = false"), "{text}");
        assert_eq!(Record::parse(&text, Path::new("record.toml")).unwrap(), off);

        off.version = TELEMETRY_EXPORT_RECORD_VERSION;
        assert!(matches!(
            Record::parse(&off.to_toml().unwrap(), Path::new("record.toml")),
            Err(ConfigError::RecordVersion {
                expected: MONTY_OFF_RECORD_VERSION,
                ..
            })
        ));
    }

    /// An `aws://` secret counts wherever a configuration names one, and no other scheme does.
    #[test]
    fn a_configuration_signs_with_aws_wherever_it_names_an_aws_secret() {
        const ROUTE: &str = "[egress.r]\ndestinations = [\"sts.amazonaws.com\"]\n";
        const SERVER: &str = "[mcp.r]\ntype = \"http\"\ndestinations = [\"api.example.com\"]\n";
        const BACKEND: &str = ".r.backends]]\nurl = \"https://gateway.example.com\"\n\
             auth.ref = \"aws://\"\nauth.aws.service = \"sts\"\nauth.aws.region = \"us-east-1\"\n";
        const TARGET: &str = "[telemetry.t]\nkind = \"cloudwatch_logs\"\nregion = \"us-west-2\"\n\
             log_group = \"g\"\nlog_stream = \"s\"\n";
        let signs = |body: &str| -> Vec<String> {
            let references = pinned_record(body).aws_references().into_iter();
            references.map(|(table, _)| table).collect()
        };
        for (body, table) in [
            (format!("{ROUTE}secret.ref = \"aws://\"\n"), "[egress.r]"),
            (format!("{ROUTE}[[egress{BACKEND}"), "[egress.r]"),
            (format!("{SERVER}[[mcp{BACKEND}"), "[mcp.r]"),
            (
                format!("{TARGET}secret.ref = \" aws://dev\"\n"),
                "[telemetry.t]",
            ),
        ] {
            assert_eq!(signs(&body), [table], "{body}");
        }
        let other = format!("{ROUTE}secret.ref = \"credsd://dev\"\n");
        assert_eq!(signs(&other), [""; 0]);
    }

    /// **The process tables of a configuration are `[agent]`, each `[tool.<name>]`, and each
    /// stdio `[mcp.<name>]`**, with an agent or leaf role, for a stored record and for the file that
    /// offline schema generation reads.
    #[test]
    fn the_process_tables_are_the_agent_each_tool_and_each_stdio_mcp_server() {
        const BODY: &str = "[agent]\ncommand = [\"/bin/bash\"]\n\
             [tool.build]\ncommand = [\"/usr/bin/make\"]\n\
             [mcp.local]\ntype = \"stdio\"\ncommand = [\"mcp-server-fetch\"]\n\
             [mcp.remote]\ntype = \"http\"\ndestinations = [\"mcp.example.com\"]\n";
        let roles = |tables: &ProcessTables| {
            tables
                .tables
                .iter()
                .map(|table| (table.name.clone(), table.runtime_reach))
                .collect::<Vec<_>>()
        };
        let expected = [
            ("[agent]".to_string(), RuntimeReach::Agent),
            ("[tool.build]".to_string(), RuntimeReach::Leaf),
            ("[mcp.local]".to_string(), RuntimeReach::Leaf),
        ];
        let stored = pinned_record(BODY).process_tables();
        assert_eq!(roles(&stored), expected);
        assert!(stored.declares_stdio_mcp);
        assert_eq!(
            stored.policy.as_deref(),
            Some(Path::new("/etc/boxes/policy.dw"))
        );

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("box.toml");
        std::fs::write(
            &path,
            format!("name = \"test\"\nbox_dir = \"/var/lib/box\"\n{BODY}"),
        )
        .unwrap();
        let (_, read) = read_secret_sources(&path).unwrap();
        assert_eq!(roles(&read), expected);
        assert!(read.declares_stdio_mcp);
        assert_eq!(read.policy, None);
        // A configuration with no stdio server searches no program directory.
        let none = pinned_record("[agent]\ncommand = [\"/bin/bash\"]\n").process_tables();
        assert_eq!(roles(&none), [("[agent]".to_string(), RuntimeReach::Agent)]);
        assert!(!none.declares_stdio_mcp);

        // Each path that a secret source protects goes with the tables, so each judgement of a
        // list compares its grants with them.
        assert_eq!(stored.source_paths, []);
        assert_eq!(read.source_paths, []);
        let mut declaring = pinned_record(BODY);
        declaring.secret_source = secret_source::tests::entries(
            "[secret-source.op]\nprotocol = \"box.secret-source.v1\"\n\
             command = [\"/opt/op\", \"read\", \"op://{ref}\"]\n\
             reads = [\"~/.config/op\"]\ndeny = [\"/var/run/op\"]\n",
        );
        assert_eq!(
            declaring.process_tables().source_paths,
            [("reads", "~/.config/op"), ("deny", "/var/run/op")].map(|(list, entry)| {
                ProtectedPath {
                    scheme: "op".to_string(),
                    list,
                    entry: entry.to_string(),
                }
            })
        );
    }

    /// Servers on distinct programs store the record an earlier build stored.
    #[test]
    fn servers_on_distinct_programs_store_a_byte_identical_record() {
        let stored = pinned_record(DISTINCT_PROGRAMS).to_toml().unwrap();
        assert_eq!(
            stored,
            r#"version = 21
box_id = "box-0123456789abcdef"
box_dir = "/var/lib/boxes/codex"
name = "codex"
policy = "/etc/boxes/policy.dw"

[[mcp]]
name = "aws"
command = [
    "uvx",
    "mcp-proxy-for-aws@latest",
    "https://aws-mcp.us-east-1.api.aws/mcp",
]

[[mcp]]
name = "fetch"
command = ["mcp-server-fetch"]

[contained_mcp.aws.spec]
command = [
    "uvx",
    "mcp-proxy-for-aws@latest",
    "https://aws-mcp.us-east-1.api.aws/mcp",
]

[contained_mcp.fetch.spec]
command = ["mcp-server-fetch"]
"#
        );
    }

    /// Two stdio servers on one launcher, as `box.toml` tables.
    const SHARED_PROGRAM: &str = "[mcp.playwright]\ntype = \"stdio\"\n\
         command = [\"npx\", \"-y\", \"@playwright/mcp\"]\n\
         [mcp.github]\ntype = \"stdio\"\n\
         command = [\"npx\", \"-y\", \"@modelcontextprotocol/server-github\"]\n";

    /// Servers that share a program store the shared-program record version.
    #[test]
    fn servers_sharing_a_program_store_a_version_no_earlier_build_reads() {
        let stored = pinned_record(SHARED_PROGRAM);
        assert_eq!(stored.version, SHARED_PROGRAM_RECORD_VERSION);
        let text = stored.to_toml().unwrap();
        assert_eq!(
            Record::parse(&text, Path::new("record.toml"))
                .expect("this build reads its own record"),
            stored
        );
    }

    /// A record whose version differs from what it holds is refused.
    #[test]
    fn the_shared_program_version_states_what_the_record_holds() {
        let mut shared = pinned_record(SHARED_PROGRAM);
        for version in [
            RECORD_VERSION,
            EXPERIMENTAL_RECORD_VERSION,
            PROCESS_POLICY_RECORD_VERSION,
        ] {
            shared.version = version;
            assert!(
                matches!(
                    Record::parse(&shared.to_toml().unwrap(), Path::new("record.toml")),
                    Err(ConfigError::RecordVersion { found, expected: SHARED_PROGRAM_RECORD_VERSION })
                        if found == version
                ),
                "a shared program may not hide under version {version}"
            );
        }
        let mut distinct = pinned_record(DISTINCT_PROGRAMS);
        distinct.version = SHARED_PROGRAM_RECORD_VERSION;
        assert!(matches!(
            Record::parse(&distinct.to_toml().unwrap(), Path::new("record.toml")),
            Err(ConfigError::RecordVersion {
                found: SHARED_PROGRAM_RECORD_VERSION,
                expected: RECORD_VERSION
            })
        ));
    }

    /// An agent ingress determines the version beside servers that share a program.
    #[test]
    fn an_agent_ingress_beside_a_shared_program_stores_the_ingress_version() {
        let ingress = "[agent]\ncommand = [\"/bin/sh\"]\n\
             [[agent.ingress]]\nlisten = \"127.0.0.1:8080\"\nworkload_port = 8081\n";
        let stored = pinned_record(&format!("{SHARED_PROGRAM}{ingress}{INGRESS_ON}"));
        assert_eq!(stored.version, INGRESS_RECORD_VERSION);
        assert_eq!(
            Record::parse(&stored.to_toml().unwrap(), Path::new("record.toml"))
                .expect("this build reads its own record"),
            stored
        );
    }

    /// An agent ingress determines the version beside an absolute MCP command.
    #[test]
    fn an_agent_ingress_beside_an_absolute_mcp_command_stores_the_ingress_version() {
        let body = "[mcp.local]\ntype = \"stdio\"\ncommand = [\"/usr/bin/true\", \"--stdio\"]\n\
             [agent]\ncommand = [\"/bin/sh\"]\n\
             [[agent.ingress]]\nlisten = \"127.0.0.1:8080\"\nworkload_port = 8081\n";
        let stored = pinned_record(&format!("{body}{INGRESS_ON}"));
        assert_eq!(stored.version, INGRESS_RECORD_VERSION);
        assert_eq!(
            Record::parse(&stored.to_toml().unwrap(), Path::new("record.toml"))
                .expect("this build reads its own record"),
            stored
        );
    }

    /// A stdin limit stores its own record version, so an earlier build refuses the box.
    #[test]
    fn a_stdin_limit_stores_a_version_no_earlier_build_reads() {
        let mut stored = record_from_config("[limits.shell]\nmax_stdin = 1048576\n")
            .expect("a stdin limit loads");
        assert_eq!(stored.version, SHELL_STDIN_LIMIT_RECORD_VERSION);
        assert_eq!(stored.limits.shell.max_stdin(), 1048576);
        assert_eq!(
            Record::parse(&stored.to_toml().unwrap(), Path::new("record.toml")).unwrap(),
            stored
        );
        stored.version = UPGRADE_HTTP_RECORD_VERSION;
        assert!(matches!(
            Record::parse(&stored.to_toml().unwrap(), Path::new("record.toml")),
            Err(ConfigError::RecordVersion {
                found: UPGRADE_HTTP_RECORD_VERSION,
                expected: SHELL_STDIN_LIMIT_RECORD_VERSION
            })
        ));
    }

    #[test]
    fn shell_sizes_beside_an_agent_ingress_store_the_shell_size_version() {
        let body = "[agent]\ncommand = [\"/bin/sh\"]\n\
             [[agent.ingress]]\nlisten = \"127.0.0.1:8080\"\nworkload_port = 8081\n\
             [limits.shell]\nmax_output = 262144\n";
        let mut stored = pinned_record(&format!("{body}{INGRESS_ON}"));
        assert_eq!(stored.version, SHELL_SIZE_LIMITS_RECORD_VERSION);
        assert_eq!(
            Record::parse(&stored.to_toml().unwrap(), Path::new("record.toml")).unwrap(),
            stored
        );
        stored.version = INGRESS_RECORD_VERSION;
        assert!(matches!(
            Record::parse(&stored.to_toml().unwrap(), Path::new("record.toml")),
            Err(ConfigError::RecordVersion {
                found: INGRESS_RECORD_VERSION,
                expected: SHELL_SIZE_LIMITS_RECORD_VERSION
            })
        ));
    }

    /// An agent ingress stores its own record version, so an earlier build refuses the box, and a
    /// record without one keeps the version it had.
    #[test]
    fn an_agent_ingress_stores_a_version_no_earlier_build_reads() {
        let agent = "[agent]\ncommand = [\"/bin/sh\"]\n";
        let ingress = "[[agent.ingress]]\nlisten = \"127.0.0.1:8080\"\nworkload_port = 8081\n";
        let plain = record_from_config(agent).expect("an agent without ingress loads");
        assert_eq!(plain.version, RECORD_VERSION);
        let reached = record_from_config(&format!("{agent}{ingress}{INGRESS_ON}"))
            .expect("an agent ingress loads");
        assert_eq!(reached.version, INGRESS_RECORD_VERSION);
        let text = toml::to_string(&reached).expect("the record serializes");
        assert_eq!(
            Record::parse(&text, Path::new("record.toml"))
                .expect("this build reads its own record"),
            reached
        );
        let mut hidden = reached;
        hidden.version = RECORD_VERSION;
        assert!(matches!(
            Record::parse(
                &toml::to_string(&hidden).expect("the record serializes"),
                Path::new("record.toml")
            ),
            Err(ConfigError::RecordVersion {
                found: RECORD_VERSION,
                expected: INGRESS_RECORD_VERSION
            })
        ));
    }

    /// A `box.toml` whose egress re-routes a destination to a backend.
    const BACKEND_EGRESS: &str = "[egress.github]\ndestinations = [\"api.github.com\"]\n\
         [[egress.github.backends]]\nurl = \"https://gateway-1.example.com/github\"\n";

    /// A re-route stores the backend record version, which no earlier build reads.
    #[test]
    fn a_backend_reroute_stores_a_version_no_earlier_build_reads() {
        let stored = pinned_record(BACKEND_EGRESS);
        assert_eq!(stored.version, BACKEND_RECORD_VERSION);
        let text = stored.to_toml().unwrap();
        assert_eq!(
            Record::parse(&text, Path::new("record.toml"))
                .expect("this build reads its own record"),
            stored
        );
    }

    #[test]
    fn shell_sizes_beside_a_backend_store_the_shell_size_version() {
        for limits in [
            "[limits.shell]\nmax_input = 262144\n",
            "[limits.shell]\nmax_output = 65536\n",
            "[limits.shell]\nmax_input = 0\nmax_output = 0\n",
        ] {
            let mut stored = pinned_record(&format!("{BACKEND_EGRESS}{limits}"));
            assert_eq!(stored.version, 31, "{limits}");
            assert_eq!(
                Record::parse(&stored.to_toml().unwrap(), Path::new("record.toml")).unwrap(),
                stored
            );
            stored.version = BACKEND_RECORD_VERSION;
            assert!(matches!(
                Record::parse(&stored.to_toml().unwrap(), Path::new("record.toml")),
                Err(ConfigError::RecordVersion {
                    found: BACKEND_RECORD_VERSION,
                    expected: SHELL_SIZE_LIMITS_RECORD_VERSION
                })
            ));
        }
    }

    /// A re-routing record may not hide under an earlier version.
    #[test]
    fn the_backend_version_states_what_the_record_holds() {
        let mut reroute = pinned_record(BACKEND_EGRESS);
        for version in [
            RECORD_VERSION,
            EXPERIMENTAL_RECORD_VERSION,
            PROCESS_POLICY_RECORD_VERSION,
            SHARED_PROGRAM_RECORD_VERSION,
        ] {
            reroute.version = version;
            assert!(
                matches!(
                    Record::parse(&reroute.to_toml().unwrap(), Path::new("record.toml")),
                    Err(ConfigError::RecordVersion { found, expected: BACKEND_RECORD_VERSION })
                        if found == version
                ),
                "a re-route may not hide under version {version}"
            );
        }
        let mut plain = pinned_record(DISTINCT_PROGRAMS);
        plain.version = BACKEND_RECORD_VERSION;
        assert!(matches!(
            Record::parse(&plain.to_toml().unwrap(), Path::new("record.toml")),
            Err(ConfigError::RecordVersion {
                found: BACKEND_RECORD_VERSION,
                expected: RECORD_VERSION
            })
        ));
    }

    /// A bearer telemetry target, the only shape an earlier build sends.
    const BEARER_TELEMETRY: &str = "[telemetry.honeycomb]\nkind = \"otlp\"\n\
         destination = \"https://api.honeycomb.io\"\nsecret.ref = \"env://HONEYCOMB_KEY\"\n";

    /// A vendor target, which stores fixed headers and a payload list.
    const VENDOR_TELEMETRY: &str = "[telemetry.langsmith]\nkind = \"langsmith\"\n\
         project = \"box\"\nsecret.ref = \"env://LANGSMITH_API_KEY\"\n";

    /// **A bearer telemetry target keeps the ordinary record version**, so an earlier build still
    /// resumes the box. `secret://` is the `env://` alias, so it keeps the version too.
    #[test]
    fn a_bearer_telemetry_target_keeps_the_ordinary_version() {
        assert_eq!(pinned_record(BEARER_TELEMETRY).version, RECORD_VERSION);
        assert_eq!(
            pinned_record(&BEARER_TELEMETRY.replace("env://", "secret://")).version,
            RECORD_VERSION
        );
    }

    /// **A record an earlier build wrote with a `secret://` telemetry secret still parses**, at the
    /// version that build stamped.
    #[test]
    fn an_earlier_record_with_a_secret_alias_still_parses() {
        let mut earlier = pinned_record(BEARER_TELEMETRY);
        earlier
            .telemetry
            .get_mut("honeycomb")
            .and_then(|entry| entry.secret.as_mut())
            .expect("the bearer target has a secret")
            .reference = "secret://HONEYCOMB_KEY".to_string();
        let text = earlier.to_toml().unwrap();
        assert!(
            text.starts_with(&format!("version = {RECORD_VERSION}\n")),
            "{text}"
        );
        assert_eq!(
            Record::parse(&text, Path::new("record.toml")).expect("this build reads it"),
            earlier
        );
    }

    /// **A target that uses an export setting stores a version no earlier build reads**, so an
    /// earlier build refuses the record instead of sending without the vendor's headers.
    #[test]
    fn a_vendor_telemetry_target_stores_a_version_no_earlier_build_reads() {
        let stored = pinned_record(VENDOR_TELEMETRY);
        assert_eq!(stored.version, TELEMETRY_EXPORT_RECORD_VERSION);
        let text = stored.to_toml().unwrap();
        assert_eq!(
            Record::parse(&text, Path::new("record.toml"))
                .expect("this build reads its own record"),
            stored
        );

        let mut hidden = stored;
        for version in [
            RECORD_VERSION,
            EXPERIMENTAL_RECORD_VERSION,
            PROCESS_POLICY_RECORD_VERSION,
            SHARED_PROGRAM_RECORD_VERSION,
            FILE_ATTRIBUTES_RECORD_VERSION,
            MCP_ARGUMENT_WILDCARDS_RECORD_VERSION,
            LIMITS_RECORD_VERSION,
            MCP_ABSOLUTE_COMMAND_RECORD_VERSION,
            INGRESS_RECORD_VERSION,
            BACKEND_RECORD_VERSION,
            SHELL_SIZE_LIMITS_RECORD_VERSION,
            UPGRADE_HTTP_RECORD_VERSION,
            SHELL_STDIN_LIMIT_RECORD_VERSION,
            SUPPLIED_IDENTITY_RECORD_VERSION,
            FILE_WATCHING_RECORD_VERSION,
        ] {
            hidden.version = version;
            assert!(
                matches!(
                    Record::parse(&hidden.to_toml().unwrap(), Path::new("record.toml")),
                    Err(ConfigError::RecordVersion { found, expected: TELEMETRY_EXPORT_RECORD_VERSION })
                        if found == version
                ),
                "an export setting may not hide under version {version}"
            );
        }
    }

    /// A name shared between `[egress.foo]` and `[mcp.foo] type = "http"` is not a collision: the two
    /// live in separate collections, so the operator's credential binding is kept, not overwritten.
    #[test]
    fn c1_egress_and_mcp_sharing_a_name_are_both_kept() {
        let record = record_from_config(
            "[egress.foo]\ndestinations = [\"api.stripe.com\"]\nsecret.ref = \"aws://prod\"\n\
             [mcp.foo]\ntype = \"http\"\ndestinations = [\"api.githubcopilot.com\"]\n",
        )
        .expect("a name shared between [egress] and [mcp] is not a collision");

        let egress = record
            .egress
            .get("foo")
            .expect("the operator [egress.foo] entry survives");
        assert_eq!(egress.destinations, ["api.stripe.com"]);
        assert_eq!(egress.protocol, Protocol::Http);
        assert_eq!(
            egress
                .secret
                .as_ref()
                .expect("the operator credential binding is not dropped")
                .reference,
            "aws://prod"
        );

        let remote = record
            .remote_mcp
            .get("foo")
            .expect("the remote MCP server [mcp.foo] is stored");
        assert_eq!(remote.destinations, ["api.githubcopilot.com"]);
        assert_eq!(remote.protocol, Protocol::Mcp);
    }

    /// `[egress.*]` and a remote `[mcp.*]` pointing at the SAME host are refused: the gateway routes a
    /// remote MCP server by host alone, so a host that names one may name nothing else.
    #[test]
    fn c1_egress_and_mcp_on_the_same_host_are_refused() {
        let error = record_from_config(
            "[egress.billing]\ndestinations = [\"api.example.com\"]\nsecret.ref = \"aws://prod\"\n\
             [mcp.search]\ntype = \"http\"\ndestinations = [\"api.example.com\"]\n",
        )
        .expect_err("a host that names a remote MCP server may name nothing else");
        assert!(
            error.to_string().contains("name nothing else"),
            "the refusal must name the host-collision rule: {error}"
        );
    }

    /// A SHARED NAME across `[egress.foo]` and `[mcp.foo]` on the SAME host must still be refused:
    /// the host-collision guard keys on `(origin, name)`, not `name`, so two distinct entries that
    /// happen to share a name do not look like one entry that named its own host twice. Distinct
    /// PATHS do not save it — `mcp_server_for` routes by host alone, so the plain-HTTP path would be
    /// misclassified as this server's `mcp:call`.
    #[test]
    fn c1_egress_and_mcp_same_name_same_host_distinct_paths_are_refused() {
        let error = record_from_config(
            "[egress.foo]\ndestinations = [\"api.example.com/v1/\"]\nsecret.ref = \"aws://prod\"\n\
             [mcp.foo]\ntype = \"http\"\ndestinations = [\"api.example.com/mcp/\"]\n",
        )
        .expect_err("a shared name on the same host is refused even with distinct paths");
        assert!(
            error.to_string().contains("name nothing else"),
            "the refusal must name the host-collision rule: {error}"
        );
    }

    /// Same as above but with distinct explicit PORTS — the host normalizes identically, so the
    /// guard must still fire (the gateway's host match is port-blind).
    #[test]
    fn c1_egress_and_mcp_same_name_same_host_distinct_ports_are_refused() {
        let error = record_from_config(
            "[egress.foo]\ndestinations = [\"api.example.com:443\"]\nsecret.ref = \"aws://prod\"\n\
             [mcp.foo]\ntype = \"http\"\ndestinations = [\"api.example.com:8443\"]\n",
        )
        .expect_err("a shared name on the same host is refused even with distinct ports");
        assert!(
            error.to_string().contains("name nothing else"),
            "the refusal must name the host-collision rule: {error}"
        );
    }

    /// Regression guard for the egress/remote-MCP field split. A remote MCP server declared ONLY in
    /// `[mcp.<name>] type = "http"` lands in `record.remote_mcp`, not `record.egress`, so EVERY
    /// consumer of the split data must read both maps: the credsd preflight (`credsd_credentials`),
    /// the gateway host set (`mcp_servers`), and the routes/credentials (`egress_routes`). Each of
    /// these was — or could regress to — a `record.egress`-only reader that silently drops remote MCP,
    /// which a review of this change found twice. If any consumer goes egress-only again, this fails.
    #[test]
    fn c1_a_remote_mcp_only_source_reaches_every_consumer() {
        let host = "bedrock-runtime.us-west-2.amazonaws.com";
        let record = record_from_config(
            "[mcp.remote_bedrock]\ntype = \"http\"\n\
             destinations = [\"bedrock-runtime.us-west-2.amazonaws.com\"]\n\
             secret.ref = \"credsd://prod-inference\"\n",
        )
        .expect("a remote MCP server with a credsd credential is a valid box");

        // Storage: the server is in remote_mcp, and there is no operator [egress.*] entry.
        assert!(record.egress.is_empty(), "no [egress.*] entry was declared");
        assert!(
            record.remote_mcp.contains_key("remote_bedrock"),
            "the remote MCP server lands in record.remote_mcp"
        );

        // credsd preflight: the credsd source is visible over the union of both maps.
        assert_eq!(
            egress::credsd_credentials(&record.egress, &record.remote_mcp).signed,
            vec!["prod-inference"],
            "the preflight must see a credsd source declared only on a remote MCP server"
        );

        // Gateway host set: the remote server appears in mcp_servers() so the gateway gates its host.
        assert!(
            record
                .mcp_servers()
                .iter()
                .any(|(h, name)| h == host && name == "remote_bedrock"),
            "mcp_servers() must include the remote MCP server: {:?}",
            record.mcp_servers()
        );

        // Routes/credentials: the remote host gets an egress route so its credential attaches.
        let routes = record.egress_routes().expect("routes build");
        assert!(
            routes.iter().any(|route| route.host() == host),
            "egress_routes() must include the remote MCP host: {:?}",
            routes.iter().map(EgressRoute::host).collect::<Vec<_>>()
        );
    }

    /// A remote MCP server with a backend re-routes exactly as an egress entry does: the backend
    /// threads into `remote_mcp`, the gateway still classifies the server on the ORIGINAL host, and
    /// the dial targets the backend. One declaration proves the whole wiring.
    #[test]
    fn a_remote_mcp_backend_reroutes_through_the_egress_path() {
        let record = record_from_config(
            "[mcp.github]\ntype = \"http\"\ndestinations = [\"api.githubcopilot.com\"]\n\
             [[mcp.github.backends]]\n\
             url = \"https://abc.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp\"\n\
             auth.ref = \"aws://bedrock\"\n\
             auth.aws.service = \"bedrock-agentcore\"\nauth.aws.region = \"us-east-1\"\n",
        )
        .expect("a remote MCP server with an aws:// backend is a valid box");

        // The backend threads into the stored remote_mcp entry, not an empty list.
        let entry = record
            .remote_mcp
            .get("github")
            .expect("the remote MCP server is stored");
        assert_eq!(entry.backends.len(), 1, "the declared backend is carried");

        // The gateway classifies EXACTLY the ORIGINAL host and nothing else: the re-route changes
        // which bytes leave the box, not which `mcp:call`/`http:request` policy judges. Whole-value
        // equality so a regression that also classified the backend host would fail here. See
        // docs/design/decisions.md#a-re-route-is-authorized-on-the-original-destination.
        assert_eq!(
            record.mcp_servers(),
            vec![("api.githubcopilot.com".to_string(), "github".to_string())],
            "mcp_servers() names only the original host, never the backend"
        );

        // The dial targets the backend, keyed by the original destination. Whole-value equality so a
        // wrong port or scheme is caught, not just the host.
        assert_eq!(
            record.backend_dials().expect("dials build"),
            vec![(
                DestinationPattern::parse("api.githubcopilot.com").expect("pattern"),
                egress::BackendTarget {
                    scheme: egress::BackendScheme::Https,
                    host: "abc.gateway.bedrock-agentcore.us-east-1.amazonaws.com".to_string(),
                    port: 443,
                    path_prefix: "/mcp".to_string(),
                },
            )],
            "one dial, keyed by the original destination, to the exact backend target"
        );

        // The backend's aws:// auth opens one box-owned credential vault, keyed by the original
        // destination so the gateway finds it after the Host rewrite.
        let credentials = record.backend_credentials().expect("credentials build");
        assert_eq!(credentials.len(), 1, "one vault for the one re-route");
        assert_eq!(
            credentials[0].0,
            DestinationPattern::parse("api.githubcopilot.com").expect("pattern")
        );
    }

    /// A remote MCP server with no `backends` key keeps the direct behaviour: an empty backend list,
    /// no dial, and no backend credential vault.
    #[test]
    fn a_remote_mcp_server_with_no_backend_does_not_reroute() {
        let record = record_from_config(
            "[mcp.github]\ntype = \"http\"\ndestinations = [\"api.githubcopilot.com\"]\n",
        )
        .expect("a remote MCP server with no backend is a valid box");
        assert!(
            record.remote_mcp["github"].backends.is_empty(),
            "an absent backends key is an empty list"
        );
        assert!(
            record.backend_dials().expect("dials build").is_empty(),
            "no backend, no dial"
        );
        assert!(
            record
                .backend_credentials()
                .expect("credentials build")
                .is_empty(),
            "no backend, no vault"
        );
        assert_eq!(
            record.version, RECORD_VERSION,
            "no re-route keeps the ordinary record version"
        );
    }

    /// A remote MCP backend stores the existing `BACKEND_RECORD_VERSION`; no new version is minted.
    #[test]
    fn a_remote_mcp_backend_stores_the_backend_record_version() {
        let record = record_from_config(
            "[mcp.github]\ntype = \"http\"\ndestinations = [\"api.githubcopilot.com\"]\n\
             [[mcp.github.backends]]\nurl = \"https://gw.example.com/mcp\"\n",
        )
        .expect("a secretless remote MCP backend is complete");
        assert_eq!(record.version, BACKEND_RECORD_VERSION);
    }

    /// The egress backend validation reaches a remote MCP entry through the fan-out, so every backend
    /// refusal applies to `[mcp.<name>]` as it does to `[egress.<name>]`. One representative of each
    /// class, routed through the MCP path, proves the wiring (the classes themselves are pinned in
    /// `egress.rs`).
    #[test]
    fn a_remote_mcp_backend_inherits_every_egress_refusal() {
        let backend = |body: &str| {
            format!(
                "[mcp.github]\ntype = \"http\"\ndestinations = [\"api.githubcopilot.com\"]\n{body}"
            )
        };
        for (body, needle, why) in [
            (
                "[[mcp.github.backends]]\nurl = \"https://a.example.com/mcp\"\n\
                 [[mcp.github.backends]]\nurl = \"https://b.example.com/mcp\"\n",
                "at most one backend",
                "more than one backend",
            ),
            (
                "[[mcp.github.backends]]\nurl = \"https://gw.example.com/mcp?x=1\"\n",
                "query or fragment",
                "a url with a query",
            ),
            (
                "secret.ref = \"aws://profile\"\n\
                 [[mcp.github.backends]]\nurl = \"https://gw.example.com/mcp\"\n",
                "must be env://",
                "a signed entry secret beside a backend",
            ),
            (
                "[[mcp.github.backends]]\nurl = \"https://gw.example.com/mcp\"\n\
                 auth.ref = \"credsd://prod\"\n",
                "may not be credsd://",
                "a credsd backend auth",
            ),
            (
                "[[mcp.github.backends]]\nurl = \"http://gw.example.com/mcp\"\n\
                 auth.ref = \"env://TOKEN\"\n",
                "needs an https backend",
                "a backend auth on a plaintext backend",
            ),
            (
                "[[mcp.github.backends]]\nurl = \"https://gw.example.com/mcp\"\n\
                 auth.ref = \"aws://bedrock\"\n",
                "aws.service",
                "an aws:// backend auth with no explicit aws.service/region",
            ),
        ] {
            let error = record_from_config(&backend(body))
                .err()
                .unwrap_or_else(|| panic!("{why} must be refused through the MCP path"));
            assert!(
                error.to_string().contains(needle),
                "{why}: the refusal must name {needle:?}: {error}"
            );
        }
    }

    /// The backend-host-cover rule spans the `[egress.*]` + `[mcp.*]` union: an `[egress.<x>]`
    /// wildcard that covers an `[mcp.<y>]` backend's re-route host is refused, exactly as an
    /// egress-vs-egress cover is. The covering wildcard is on a NON-DEFAULT port, so the
    /// port-sensitive overlap check lets it through and the port-blind cross-collection cover loop —
    /// the one the re-route's host-alone match depends on — is what must catch it.
    #[test]
    fn an_egress_wildcard_covering_an_mcp_backend_host_is_refused() {
        let error = record_from_config(
            "[mcp.github]\ntype = \"http\"\ndestinations = [\"api.githubcopilot.com\"]\n\
             [[mcp.github.backends]]\nurl = \"https://gw.example.com/mcp\"\n\
             [egress.wild]\ndestinations = [\"*.githubcopilot.com:8443\"]\n\
             secret.ref = \"aws://prod\"\n",
        )
        .expect_err("an egress wildcard covering an MCP backend's re-route host is refused");
        assert!(
            error.to_string().contains("re-routes to a backend"),
            "the refusal must name the re-route host-cover rule: {error}"
        );
    }

    /// The switch that `[secret-source.<scheme>]` needed in an earlier build.
    const FORMER_SWITCH: &str = "[experimental-features]\nsecret-sources = true\n";

    /// One declared source, with each key that the table takes.
    const OP_SOURCE: &str = "[secret-source.op]\nprotocol = \"box.secret-source.v1\"\n\
         command = [\"/opt/homebrew/bin/op\", \"read\", \"op://{ref}\"]\noutput = \"text\"\n\
         pass-env = [\"OP_ACCOUNT\"]\npass-secret-env = [\"OP_SERVICE_ACCOUNT_TOKEN\"]\n\
         reads = [\"~/.config/op\"]\ndeny = [\"/var/run/op\"]\n";

    /// A route, a remote MCP server, a backend auth, and a telemetry target that each name `op://`.
    const OP_USE_SITES: &str = "[egress.github]\ndestinations = [\"api.github.com\"]\n\
         secret.ref = \"op://Personal/GitHub/token\"\nsecret.env = \"GH_TOKEN\"\n\
         [egress.internal]\ndestinations = [\"internal.example.com\"]\n\
         [[egress.internal.backends]]\nurl = \"https://gateway.example.com\"\n\
         auth.ref = \"op://Personal/Gateway/token\"\n\
         [mcp.tools]\ntype = \"http\"\ndestinations = [\"mcp.example.com\"]\n\
         secret.ref = \"op://Personal/Tools/token\"\nsecret.env = \"TOOLS_TOKEN\"\n\
         [telemetry.otlp]\nkind = \"otlp\"\ndestination = \"https://otlp.example.com\"\n\
         secret.ref = \"op://Personal/Otlp/key\"\nsecret.header = \"x-api-key\"\n";

    /// A route that names a secret of the declared `op://` source.
    const OP_ROUTE: &str = "[egress.github]\ndestinations = [\"api.github.com\"]\n\
         secret.ref = \"op://Personal/GitHub/token\"\nsecret.env = \"GH_TOKEN\"\n";

    /// **A `[secret-source.<scheme>]` table loads with no `[experimental-features]` entry**, and
    /// a route in its scheme builds.
    #[test]
    fn a_secret_source_table_loads_with_no_experimental_switch() {
        let file = load(&format!("{OP_SOURCE}{OP_ROUTE}")).expect("the table needs no switch");
        assert_eq!(
            file.secret_source.keys().collect::<Vec<_>>(),
            ["op"],
            "the table is kept under its scheme"
        );
        let routes = file.egress_routes().expect("the route builds");
        assert_eq!(routes[0].provisioned_name(), Some("GH_TOKEN"));
    }

    /// **`secret-sources` in `[experimental-features]` selects nothing**: beside a table at
    /// `true`, and with no table at each value, the configuration stores the record that it
    /// stores with no key.
    #[test]
    fn the_secret_sources_key_selects_nothing() {
        let body = format!("{OP_SOURCE}{OP_USE_SITES}");
        let plain = pinned_record(&body);
        let empty = pinned_record("");
        let stored = pinned_record(&format!("{FORMER_SWITCH}{body}"));
        assert_eq!(stored, plain, "secret-sources = true beside a table");
        assert_eq!(stored.to_toml().unwrap(), plain.to_toml().unwrap());
        // A `secret.env` key with no table loads beside each value, with one record.
        let variable = present_variable();
        let route = format!(
            "[egress.github]\ndestinations = [\"api.github.com\"]\n\
             secret.ref = \"env://{variable}\"\nsecret.env = {variable:?}\n"
        );
        let routed = pinned_record(&route);
        for value in [true, false] {
            let key = format!("[experimental-features]\nsecret-sources = {value}\n");
            let stored = pinned_record(&format!("{key}{route}"));
            assert_eq!(
                stored, routed,
                "secret-sources = {value} beside `secret.env`"
            );
            assert_eq!(stored.to_toml().unwrap(), routed.to_toml().unwrap());
            // The key alone declares nothing and stores nothing.
            let alone = pinned_record(&key);
            assert!(alone.secret_source.is_empty());
            assert_eq!(alone.version, RECORD_VERSION);
            assert_eq!(
                alone.to_toml().unwrap(),
                empty.to_toml().unwrap(),
                "secret-sources = {value} alone"
            );
        }
        let text = plain.to_toml().unwrap();
        assert!(
            text.contains(
                "[experimental-features]\nnative-filesystem-policy = false\n\
                 secret-sources = true\n\n[secret-source.op]\n"
            ),
            "the record of a box with a source holds the key: {text}"
        );
        assert!(
            !empty.to_toml().unwrap().contains("experimental-features"),
            "a record with no source holds no key"
        );
        // The key beside another experimental key stores the record of the other key alone.
        let ingress = "[agent]\ncommand = [\"/bin/true\"]\n\
             [[agent.ingress]]\nlisten = \"127.0.0.1:8080\"\nworkload_port = 8081\n";
        let other = pinned_record(&format!("{INGRESS_ON}{ingress}"));
        let beside = pinned_record(&format!("{INGRESS_ON}secret-sources = true\n{ingress}"));
        assert!(other.experimental_features.ingress);
        assert_eq!(beside, other);
        assert_eq!(beside.to_toml().unwrap(), other.to_toml().unwrap());
        assert!(!other.to_toml().unwrap().contains("secret-sources"));
        // The key still takes a boolean alone.
        let error = ConfigFile::parse(
            "name = \"codex\"\nbox_dir = \"/var/lib/box\"\n\
             [experimental-features]\nsecret-sources = \"on\"\n",
            Path::new("box.toml"),
        )
        .expect_err("the key takes `true` or `false`");
        assert!(matches!(error, ConfigError::Parse { .. }), "{error}");
        assert!(
            error.to_string().contains("invalid type: string \"on\""),
            "{error}"
        );
    }

    /// **`secret-sources = false` beside a table is refused**, as each build that needed the
    /// switch refused it, so the key never turns from a refusal into a start of the program.
    #[test]
    fn the_secret_sources_key_at_false_beside_a_table_is_refused() {
        let off = "[experimental-features]\nsecret-sources = false\n";
        assert_eq!(
            load(&format!("{off}{OP_SOURCE}{OP_ROUTE}"))
                .expect_err("`false` beside a table")
                .to_string(),
            "invalid `[secret-source.op]` table: `secret-sources = false` in \
             `[experimental-features]` does not stop a secret source: remove this table to stop \
             the source, or remove the key"
        );
        // A table that no route names is refused in the same way.
        assert!(load(&format!("{off}{OP_SOURCE}")).is_err());
        // The control: the same file with `true`, and with no key, loads.
        load(&format!("{FORMER_SWITCH}{OP_SOURCE}{OP_ROUTE}")).expect("`true` beside a table");
        load(&format!("{OP_SOURCE}{OP_ROUTE}")).expect("no key beside a table");
        load(off).expect("`false` with no table");
    }

    /// The record of `OP_SOURCE` and `OP_ROUTE` as a build that needed the switch stored it.
    const RECORD_STORED_WITH_THE_SWITCH: &str = "version = 39\n\
         box_id = \"box-0123456789abcdef\"\n\
         box_dir = \"/var/lib/boxes/codex\"\n\
         name = \"codex\"\n\
         policy = \"/etc/boxes/policy.dw\"\n\
         \n\
         [experimental-features]\n\
         native-filesystem-policy = false\n\
         secret-sources = true\n\
         \n\
         [secret-source.op]\n\
         protocol = \"box.secret-source.v1\"\n\
         command = [\n    \"/opt/homebrew/bin/op\",\n    \"read\",\n    \"op://{ref}\",\n]\n\
         output = \"text\"\n\
         pass-env = [\"OP_ACCOUNT\"]\n\
         pass-secret-env = [\"OP_SERVICE_ACCOUNT_TOKEN\"]\n\
         reads = [\"~/.config/op\"]\n\
         deny = [\"/var/run/op\"]\n\
         \n\
         [egress.github]\n\
         destinations = [\"api.github.com\"]\n\
         \n\
         [egress.github.secret]\n\
         ref = \"op://Personal/GitHub/token\"\n\
         env = \"GH_TOKEN\"\n";

    /// **A record that an earlier build stored with the switch still opens**, and this build
    /// stores the same text for the same configuration with the switch or without it. So the
    /// next run of that box rewrites nothing, and the earlier build reopens what this build
    /// stores.
    #[test]
    fn a_record_that_an_earlier_build_stored_with_the_switch_still_opens() {
        let opened = Record::parse(RECORD_STORED_WITH_THE_SWITCH, Path::new("record.toml"))
            .expect("the stored key is accepted");
        assert_eq!(opened.version, SECRET_SOURCE_RECORD_VERSION);
        assert_eq!(opened.secret_source.keys().collect::<Vec<_>>(), ["op"]);
        let body = format!("{OP_SOURCE}{OP_ROUTE}");
        assert_eq!(
            opened,
            pinned_record(&format!("{FORMER_SWITCH}{body}")),
            "the operator keeps the switch in `box.toml`"
        );
        assert_eq!(
            opened,
            pinned_record(&body),
            "the operator removes the switch from `box.toml`"
        );
        for switch in [FORMER_SWITCH, ""] {
            assert_eq!(
                pinned_record(&format!("{switch}{body}")).to_toml().unwrap(),
                RECORD_STORED_WITH_THE_SWITCH,
                "{switch:?}: this build stores the text that the earlier build stored"
            );
        }
        // The record of the switch alone, which held the key at the ordinary version.
        let alone = Record::parse(
            "version = 21\nbox_id = \"box-0123456789abcdef\"\n\
             box_dir = \"/var/lib/boxes/codex\"\nname = \"codex\"\n\
             policy = \"/etc/boxes/policy.dw\"\n\n\
             [experimental-features]\nnative-filesystem-policy = false\nsecret-sources = true\n",
            Path::new("record.toml"),
        )
        .expect("the stored key is accepted");
        assert_eq!(alone, pinned_record(""));
    }

    /// **A record of a declared source opens with the key and without it**: this build reads
    /// its own record, and it reads a record that holds the table and no key.
    #[test]
    fn a_record_with_a_declaration_and_no_switch_opens() {
        let stored = pinned_record(&format!("{OP_SOURCE}{OP_ROUTE}"));
        assert_eq!(stored.version, SECRET_SOURCE_RECORD_VERSION);
        let text = stored.to_toml().unwrap();
        assert_eq!(
            Record::parse(&text, Path::new("record.toml"))
                .expect("this build reads its own record"),
            stored
        );
        let table = "[experimental-features]\nnative-filesystem-policy = false\n\
             secret-sources = true\n\n";
        assert!(text.contains(table), "{text}");
        assert_eq!(
            Record::parse(&text.replace(table, ""), Path::new("record.toml"))
                .expect("a record with a table and no key opens"),
            stored
        );
        // An earlier build that knows no secret source still refuses the record by its version.
        let mut forged = stored.clone();
        forged.version = RECORD_VERSION;
        assert!(matches!(
            Record::parse(&forged.to_toml().unwrap(), Path::new("record.toml")),
            Err(ConfigError::RecordVersion {
                expected: SECRET_SOURCE_RECORD_VERSION,
                ..
            })
        ));
    }

    /// **Each other key of `[experimental-features]` still gates its feature and is still
    /// stored**: the change to `secret-sources` moves none of them.
    #[test]
    fn each_other_experimental_key_still_gates_its_feature_and_is_stored() {
        let ingress = "[agent]\ncommand = [\"/bin/true\"]\n\
             [[agent.ingress]]\nlisten = \"127.0.0.1:8080\"\nworkload_port = 8081\n";
        assert_eq!(
            load(ingress).expect_err("ingress is off").to_string(),
            "invalid `[agent]` table: `ingress` is experimental: set `ingress = true` in \
             `[experimental-features]` to load it"
        );
        assert_eq!(
            load(GIT_TOOL)
                .expect_err("tool grammars are off")
                .to_string(),
            "invalid `[tool.git]` table: `grammar` is experimental: set `tool-grammars = true` in \
             `[experimental-features]` to load it"
        );
        // A stored record keeps each key.
        let stored = pinned_record(&format!("{INGRESS_ON}{ingress}"));
        assert!(stored.experimental_features.ingress);
        assert_eq!(stored.version, INGRESS_RECORD_VERSION);
        let text = stored.to_toml().unwrap();
        assert!(
            text.contains(
                "[experimental-features]\nnative-filesystem-policy = false\ningress = true\n\n"
            ),
            "{text}"
        );
        let stored = pinned_record("[experimental-features]\ntool-grammars = true\n");
        assert!(stored.experimental_features.tool_grammars);
        assert_eq!(stored.version, RECORD_VERSION);
        let text = stored.to_toml().unwrap();
        assert!(
            text.ends_with(
                "[experimental-features]\nnative-filesystem-policy = false\n\
                 tool-grammars = true\n"
            ),
            "{text}"
        );
        // `native-filesystem-policy` alone selects the experimental record version.
        let features = |native_filesystem_policy| ExperimentalFeatures {
            native_filesystem_policy,
            ..ExperimentalFeatures::default()
        };
        assert_eq!(features(true).record_version(), EXPERIMENTAL_RECORD_VERSION);
        assert_eq!(features(false).record_version(), RECORD_VERSION);
        assert!(features(false).is_disabled() && !features(true).is_disabled());
    }

    /// An unknown key in a `[secret-source.<scheme>]` table is a parse error that names the key.
    #[test]
    fn a_secret_source_table_refuses_an_unknown_key() {
        let error = ConfigFile::parse(
            &format!("name = \"codex\"\nbox_dir = \"/var/lib/box\"\n{OP_SOURCE}timeout = 5\n"),
            Path::new("box.toml"),
        )
        .expect_err("the table takes seven keys");
        assert!(matches!(error, ConfigError::Parse { .. }), "{error}");
        assert!(
            error.to_string().contains(
                "unknown field `timeout`, expected one of `protocol`, `command`, `output`, \
                 `pass-env`, `pass-secret-env`, `reads`, `deny`"
            ),
            "{error}"
        );
    }

    /// **A route in a scheme that no table declares is refused when the configuration loads**,
    /// with or without the former switch.
    #[test]
    fn a_route_in_an_undeclared_scheme_is_refused_at_load() {
        for switch in ["", FORMER_SWITCH] {
            let error = load(&format!(
                "{switch}[egress.github]\ndestinations = [\"api.github.com\"]\n\
                 secret.ref = \"op://Personal/GitHub/token\"\nsecret.env = \"GH_TOKEN\"\n"
            ))
            .expect_err("no table declares `op`");
            assert!(
                error
                    .to_string()
                    .contains("secret scheme \"op\" has no `[secret-source.op]` table"),
                "{error}"
            );
        }
    }

    /// **The stored record holds each declaration and each use site, at the secret source record
    /// version**, and this build reads its own record.
    #[test]
    fn a_declaration_is_stored_at_a_version_no_earlier_build_reads() {
        let stored = pinned_record(&format!("{OP_SOURCE}{OP_USE_SITES}"));
        assert_eq!(stored.version, SECRET_SOURCE_RECORD_VERSION);
        assert_eq!(SECRET_SOURCE_RECORD_VERSION, 39);
        assert_eq!(
            toml::to_string(&stored.secret_source).expect("the declarations serialize"),
            "[op]\nprotocol = \"box.secret-source.v1\"\n\
             command = [\"/opt/homebrew/bin/op\", \"read\", \"op://{ref}\"]\noutput = \"text\"\n\
             pass-env = [\"OP_ACCOUNT\"]\npass-secret-env = [\"OP_SERVICE_ACCOUNT_TOKEN\"]\n\
             reads = [\"~/.config/op\"]\ndeny = [\"/var/run/op\"]\n"
        );
        assert_eq!(
            stored.egress["github"]
                .secret
                .as_ref()
                .and_then(|secret| secret.env.as_ref())
                .map(egress::EnvNames::names),
            Some(&["GH_TOKEN".to_string()][..])
        );
        assert_eq!(
            stored.remote_mcp["tools"]
                .secret
                .as_ref()
                .and_then(|secret| secret.env.as_ref())
                .map(egress::EnvNames::names),
            Some(&["TOOLS_TOKEN".to_string()][..])
        );
        assert_eq!(
            stored.telemetry["otlp"]
                .secret
                .as_ref()
                .map(|secret| secret.reference.as_str()),
            Some("op://Personal/Otlp/key")
        );
        let text = stored.to_toml().unwrap();
        assert!(text.contains("[secret-source.op]\n"), "{text}");
        assert_eq!(
            Record::parse(&text, Path::new("record.toml"))
                .expect("this build reads its own record"),
            stored
        );
        for older in [RECORD_VERSION, FILE_WATCHING_RECORD_VERSION] {
            let mut forged = stored.clone();
            forged.version = older;
            assert!(
                matches!(
                    Record::parse(&forged.to_toml().unwrap(), Path::new("record.toml")),
                    Err(ConfigError::RecordVersion {
                        expected: SECRET_SOURCE_RECORD_VERSION,
                        ..
                    })
                ),
                "a declaration cannot hide in a version {older} record"
            );
        }
        let routes = stored.egress_routes().expect("the stored routes build");
        let placeholders: Vec<Option<&str>> =
            routes.iter().map(EgressRoute::provisioned_name).collect();
        assert_eq!(placeholders, [Some("GH_TOKEN"), Some("TOOLS_TOKEN")]);
    }

    /// **A `secret.type` key beside log-only mode takes the higher version**, so a build that reads
    /// log-only records but not `secret.type` refuses the box.
    #[test]
    fn a_secret_type_beside_log_only_mode_stores_the_secret_type_version() {
        let record = record_from_config_with(
            "[policy]\nsource = \"policy.dw\"\nenforcement = \"log_only\"\n",
            "[egress.github]\ndestinations = [\"api.github.com\"]\n\
             secret.ref = \"credsd://github\"\nsecret.type = \"token\"\nsecret.inject = \"always\"\n",
        )
        .expect("the configuration loads");
        assert_eq!(record.enforcement, Enforcement::LogOnly);
        assert_eq!(record.version, SECRET_TYPE_RECORD_VERSION);
    }

    /// **A `secret.type` key needs its own record version**, above every other, so an older build
    /// refuses the box rather than signing a token route's reference as AWS. A credsd route with no
    /// type keeps the version an earlier build stored.
    #[test]
    fn a_secret_type_key_stores_its_own_record_version() {
        let route = |kind: &str| {
            format!(
                "monty = false\n[egress.github]\ndestinations = [\"api.github.com\"]\n\
                 secret.ref = \"credsd://github\"\nsecret.inject = \"always\"\n{kind}"
            )
        };
        let untyped = pinned_record(
            "[egress.bedrock]\ndestinations = [\"bedrock-runtime.us-west-2.amazonaws.com\"]\n\
             secret.ref = \"credsd://prod\"\n",
        );
        assert_eq!(untyped.version, RECORD_VERSION);
        let stored = pinned_record(&route("secret.type = \"token\"\n"));
        assert_eq!(stored.version, SECRET_TYPE_RECORD_VERSION);
        assert_eq!(SECRET_TYPE_RECORD_VERSION, 43);
        let text = stored.to_toml().unwrap();
        assert!(text.contains("type = \"token\""), "{text}");
        assert_eq!(
            Record::parse(&text, Path::new("record.toml"))
                .expect("this build reads its own record"),
            stored
        );
        let mut forged = stored.clone();
        forged.version = MONTY_OFF_RECORD_VERSION;
        assert!(matches!(
            Record::parse(&forged.to_toml().unwrap(), Path::new("record.toml")),
            Err(ConfigError::RecordVersion {
                expected: SECRET_TYPE_RECORD_VERSION,
                ..
            })
        ));
    }

    /// **A `credential` table, a `secret.env` list, or `required` needs its own record version**,
    /// on an egress route or a remote MCP server, so a build that knows one credential under one
    /// name refuses the box. A route with neither stores what an earlier build stored.
    #[test]
    fn a_multi_credential_key_stores_its_own_record_version() {
        let variable = present_variable();
        let old = pinned_record(&format!(
            "[egress.a]\ndestinations = [\"api.a.com\"]\nsecret.ref = \"env://{variable}\"\n"
        ));
        assert_eq!(old.version, RECORD_VERSION);
        let text = old.to_toml().unwrap();
        assert!(
            !text.contains("credential") && !text.contains("required"),
            "{text}"
        );
        let bodies = [
            format!(
                "[egress.a]\ndestinations = [\"api.a.com\"]\n\
                 [egress.a.credential.key]\nref = \"env://{variable}\"\nheader = \"x-key\"\n"
            ),
            format!(
                "[egress.a]\ndestinations = [\"api.a.com\"]\nsecret.ref = \"env://{variable}\"\n\
                 secret.env = [\"{variable}\", \"ALIAS\"]\n"
            ),
            format!(
                "[egress.a]\ndestinations = [\"api.a.com\"]\nsecret.ref = \"env://{variable}\"\n\
                 secret.required = false\n"
            ),
            format!(
                "[mcp.tools]\ntype = \"http\"\ndestinations = [\"mcp.example.com\"]\n\
                 [mcp.tools.credential.key]\nref = \"env://{variable}\"\nheader = \"x-key\"\n"
            ),
        ];
        for body in bodies {
            let stored = pinned_record(&body);
            assert_eq!(stored.version, MULTI_CREDENTIAL_RECORD_VERSION, "{body}");
            assert_eq!(MULTI_CREDENTIAL_RECORD_VERSION, 46);
            let text = stored.to_toml().unwrap();
            assert_eq!(
                Record::parse(&text, Path::new("record.toml"))
                    .expect("this build reads its own record"),
                stored,
                "{body}"
            );
            let mut forged = stored.clone();
            forged.version = RESOURCE_LIMITS_RECORD_VERSION;
            assert!(
                matches!(
                    Record::parse(&forged.to_toml().unwrap(), Path::new("record.toml")),
                    Err(ConfigError::RecordVersion {
                        expected: MULTI_CREDENTIAL_RECORD_VERSION,
                        ..
                    })
                ),
                "{body}"
            );
        }
    }

    /// **A resource cap needs record version 45**, so an older build refuses the box rather than
    /// resuming it with its workload uncapped.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_resource_limit_stores_its_own_record_version() {
        for limits in [
            "[limits]\nprocesses = 64\n",
            "[limits]\nmemory = \"1G\"\n",
            "[limits]\nprocesses = 64\nmemory = 1073741824\nshell.timeout = 60\n",
        ] {
            let stored = pinned_record(limits);
            assert_eq!(stored.version, RESOURCE_LIMITS_RECORD_VERSION, "{limits}");
            assert_eq!(RESOURCE_LIMITS_RECORD_VERSION, 45);
            let text = stored.to_toml().unwrap();
            assert_eq!(
                Record::parse(&text, Path::new("record.toml"))
                    .expect("this build reads its own record"),
                stored,
                "{limits}"
            );
            let mut forged = stored.clone();
            forged.version = SECRET_TYPE_RECORD_VERSION;
            assert!(
                matches!(
                    Record::parse(&forged.to_toml().unwrap(), Path::new("record.toml")),
                    Err(ConfigError::RecordVersion {
                        expected: RESOURCE_LIMITS_RECORD_VERSION,
                        ..
                    })
                ),
                "{limits}"
            );
        }
    }

    /// **A `secret.env` key alone needs the secret source record version**, and a configuration
    /// without one keeps the version that an earlier build stored.
    #[test]
    fn a_placeholder_variable_key_stores_the_secret_source_version() {
        let variable = present_variable();
        let route = |env: &str| {
            format!(
                "[egress.github]\ndestinations = [\"api.github.com\"]\n\
                 secret.ref = \"env://{variable}\"\n{env}"
            )
        };
        let plain = pinned_record(&route(""));
        assert_eq!(plain.version, RECORD_VERSION);
        assert!(!plain.to_toml().unwrap().contains("secret-sources"));
        // The key stores the version that an older build refuses, and the former switch, which
        // an earlier build needed for the key.
        let stored = pinned_record(&route(&format!("secret.env = {variable:?}\n")));
        assert_eq!(stored.version, SECRET_SOURCE_RECORD_VERSION);
        let text = stored.to_toml().unwrap();
        assert!(
            text.contains(
                "[experimental-features]\nnative-filesystem-policy = false\n\
                 secret-sources = true\n\n[egress.github]\n"
            ),
            "{text}"
        );
        assert_eq!(
            Record::parse(&text, Path::new("record.toml"))
                .expect("this build reads its own record"),
            stored
        );
        // A build that read `secret.env` with no switch stored the record with no key for it.
        let without = text.replace(
            "[experimental-features]\nnative-filesystem-policy = false\nsecret-sources = true\n\n",
            "",
        );
        assert!(!without.contains("experimental-features"), "{without}");
        assert_eq!(
            Record::parse(&without, Path::new("record.toml"))
                .expect("a record with a `secret.env` key and no stored switch opens"),
            stored
        );
        let mut forged = stored.clone();
        forged.version = RECORD_VERSION;
        assert!(matches!(
            Record::parse(&forged.to_toml().unwrap(), Path::new("record.toml")),
            Err(ConfigError::RecordVersion {
                expected: SECRET_SOURCE_RECORD_VERSION,
                ..
            })
        ));
        // The key beside `monty = false` takes the higher version of the two.
        let both = pinned_record(&format!(
            "monty = false\n{}",
            route(&format!("secret.env = {variable:?}\n"))
        ));
        assert!(!both.monty);
        assert_eq!(both.version, SECRET_SOURCE_RECORD_VERSION);
        // The key beside a `deny_write` list takes the higher version too, and the list alone
        // keeps its own version.
        let denied = "[agent]\ncommand = [\"/bin/sh\"]\n[agent.filesystem]\n\
                      write = [\"/work\"]\ndeny_write = [\"/work/.venv\"]\n";
        let list_alone = pinned_record(&format!("{}{denied}", route("")));
        assert_eq!(list_alone.version, DENY_WRITE_RECORD_VERSION);
        let list_and_key = pinned_record(&format!(
            "{}{denied}",
            route(&format!("secret.env = {variable:?}\n"))
        ));
        assert_eq!(
            list_and_key
                .agent
                .as_ref()
                .expect("the agent")
                .filesystem
                .deny_write,
            [PathBuf::from("/work/.venv")]
        );
        assert_eq!(list_and_key.version, SECRET_SOURCE_RECORD_VERSION);
        assert_eq!(
            Record::parse(&list_and_key.to_toml().unwrap(), Path::new("record.toml"))
                .expect("this build reads its own record"),
            list_and_key
        );
        let mut forged = list_and_key.clone();
        forged.version = DENY_WRITE_RECORD_VERSION;
        assert!(
            matches!(
                Record::parse(&forged.to_toml().unwrap(), Path::new("record.toml")),
                Err(ConfigError::RecordVersion {
                    expected: SECRET_SOURCE_RECORD_VERSION,
                    ..
                })
            ),
            "the key cannot hide in a record at the `deny_write` version"
        );
    }

    /// **A stored `secret.env` key builds its route in a record with no declared source.**
    #[test]
    fn a_stored_placeholder_variable_key_needs_no_stored_declaration() {
        let variable = present_variable();
        let mut stored = record(
            None,
            BTreeMap::from([(
                "github".to_string(),
                EgressEntry {
                    credential: Default::default(),
                    backends: Vec::new(),
                    destinations: vec!["api.github.com".to_string()],
                    protocol: Protocol::Http,
                    secret: Some(EgressSecret {
                        required: None,
                        reference: format!("env://{variable}"),
                        env: Some(egress::EnvNames::One(variable.clone())),
                        header: None,
                        prefix: None,
                        placement: None,
                        param: None,
                        inject: None,
                        phantom_prefix: None,
                        kind: None,
                        aws: None,
                    }),
                },
            )]),
        );
        stored.version = SECRET_SOURCE_RECORD_VERSION;
        let routes = stored
            .egress_routes()
            .expect("the record declares no source");
        assert_eq!(routes[0].provisioned_name(), Some(variable.as_str()));
    }

    /// A stored record with one declaration, written by hand.
    fn declared_record(command: &[&str]) -> Record {
        let mut stored = record(None, BTreeMap::new());
        stored.version = SECRET_SOURCE_RECORD_VERSION;
        stored.secret_source.insert(
            "op".to_string(),
            SecretSourceEntry {
                protocol: Some("box.secret-source.v1".to_string()),
                command: command.iter().map(|part| (*part).to_string()).collect(),
                ..SecretSourceEntry::default()
            },
        );
        stored.experimental_features = stored.experimental_features.in_record(true);
        stored
    }

    /// **A stored declaration is checked again when the record is read**, by the rules of the
    /// declaration.
    #[test]
    fn a_stored_declaration_is_checked_again_when_the_record_is_read() {
        let parse = |stored: Record| {
            Record::parse(&stored.to_toml().unwrap(), Path::new("record.toml"))
                .map_err(|error| error.to_string())
        };
        let valid = declared_record(&["/opt/op", "read", "op://{ref}"]);
        assert_eq!(parse(valid.clone()), Ok(valid));
        assert_eq!(
            parse(declared_record(&["op", "read", "op://{ref}"])),
            Err(
                "invalid `[secret-source.op]` table: credential error: the secret source \
                 \"op\" names the program \"op\", which is not an absolute path"
                    .to_string()
            )
        );
    }

    /// **A stored route is judged against the stored declarations when it is read**, so a record
    /// whose declaration is gone refuses its route.
    #[test]
    fn a_stored_route_in_an_undeclared_scheme_is_refused_when_it_is_read() {
        let stored = record(
            None,
            BTreeMap::from([(
                "github".to_string(),
                EgressEntry {
                    credential: Default::default(),
                    backends: Vec::new(),
                    destinations: vec!["api.github.com".to_string()],
                    protocol: Protocol::Http,
                    secret: Some(EgressSecret {
                        required: None,
                        reference: "op://Personal/GitHub/token".to_string(),
                        env: Some(egress::EnvNames::One("GH_TOKEN".to_string())),
                        header: None,
                        prefix: None,
                        placement: None,
                        param: None,
                        inject: None,
                        phantom_prefix: None,
                        kind: None,
                        aws: None,
                    }),
                },
            )]),
        );
        let error = match stored.egress_routes() {
            Ok(_) => panic!("no stored table declares `op`"),
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("secret scheme \"op\" has no `[secret-source.op]` table"),
            "{error}"
        );
    }

    /// **Offline schema generation judges a remote MCP server's secret as a run does**, so a
    /// scheme that no table declares stops it on each operating system.
    #[test]
    fn offline_schema_generation_refuses_an_undeclared_scheme() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("box.toml");
        std::fs::write(
            &path,
            "name = \"test\"\nbox_dir = \"/var/lib/box\"\n\
             [mcp.web]\ntype = \"http\"\ndestinations = [\"api.example.com\"]\n\
             secret.ref = \"op://Personal/Web/token\"\nsecret.env = \"WEB_TOKEN\"\n",
        )
        .unwrap();
        let error = match read_remote_mcp_servers(&path) {
            Ok(_) => panic!("no table declares `op`"),
            Err(error) => error.to_string(),
        };
        assert_eq!(
            error,
            "invalid credential entry for host \"api.example.com\": secret scheme \"op\" has \
             no `[secret-source.op]` table: declare the secret source that reads it, or use \
             env://NAME for a credential the workload presents as a placeholder, aws://profile \
             for one signed in the boundary, or credsd://<credential> for a credsd-vended \
             credential"
        );
    }

    /// **Offline schema generation gets a remote MCP server whose secret a declared source reads,
    /// with the declarations of that file**, and refuses the credential of the vault itself.
    #[test]
    fn offline_schema_generation_reads_a_server_whose_secret_names_a_declared_scheme() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("box.toml");
        let server = |secret: &str| {
            format!(
                "name = \"test\"\nbox_dir = \"/var/lib/box\"\n{OP_SOURCE}\
                 [mcp.web]\ntype = \"http\"\ndestinations = [\"api.example.com\"]\n{secret}"
            )
        };
        std::fs::write(
            &path,
            server("secret.ref = \"op://Personal/Web/token\"\nsecret.env = \"WEB_TOKEN\"\n"),
        )
        .unwrap();
        let read = read_remote_mcp_servers(&path).map(|servers| {
            servers
                .into_iter()
                .map(|server| {
                    (
                        server.name,
                        server
                            .credentials
                            .into_iter()
                            .next()
                            .map(|secret| secret.reference),
                    )
                })
                .collect::<Vec<_>>()
        });
        assert_eq!(
            read.map_err(|error| error.to_string()),
            Ok(vec![(
                "web".to_string(),
                Some("op://Personal/Web/token".to_string())
            )])
        );
        let (sources, tables) = read_secret_sources(&path).unwrap();
        assert!(tables.tables.is_empty() && !tables.declares_stdio_mcp);
        assert_eq!(sources.keys().collect::<Vec<_>>(), ["op"]);
        // The paths of the source go with the tables of the file, as they do for a record.
        assert_eq!(
            tables.source_paths,
            [("reads", "~/.config/op"), ("deny", "/var/run/op")].map(|(list, entry)| {
                ProtectedPath {
                    scheme: "op".to_string(),
                    list,
                    entry: entry.to_string(),
                }
            })
        );
        // A server that names no declared scheme is read beside the declaration.
        std::fs::write(&path, server("")).unwrap();
        assert_eq!(read_remote_mcp_servers(&path).unwrap().len(), 1);
        // Discovery sends the server's credential, so it cannot be the vault's own.
        std::fs::write(
            &path,
            server("secret.ref = \"env://OP_SERVICE_ACCOUNT_TOKEN\"\n"),
        )
        .unwrap();
        let error = match read_remote_mcp_servers(&path) {
            Ok(_) => panic!("the credential of the vault must not reach a server"),
            Err(error) => error.to_string(),
        };
        assert_eq!(
            error,
            "invalid credential entry for host \"api.example.com\": the variable \
             OP_SERVICE_ACCOUNT_TOKEN is a credential of the secret source `op` (its \
             `pass-secret-env` names it), so no env:// or secret:// reference can read it"
        );
    }
}
