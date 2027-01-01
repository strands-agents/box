//! `box.toml`'s `[agent]` and `[tool.<name>]` tables: one process each, in one shape.
//!
//! | Field | Meaning |
//! |---|---|
//! | `command` | the executable and its fixed leading arguments |
//! | `workspace` | the initial working directory; grants nothing |
//! | `env` | the literal environment, with no host inheritance |
//! | `filesystem` | the permission lists and incoming mount declarations |
//! | `grammar` | the tool grammar a `[tool.<name>]` carries, behind `tool-grammars` |
//! | `mach` | the macOS Mach services a tool or stdio MCP server may register and look up |

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;

use super::env::{refusal_reason, refused_name, refused_native_egress_name, refused_value};
use super::grammar::GrammarTable;

/// One process declaration, shared by `[agent]` and every `[tool.<name>]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProcessSpec {
    /// Permit macOS FSEvents, including possible disclosure of denied names, event metadata, the
    /// host-wide event count, and each volume's history identifier. A root process can also delete
    /// any volume's event history.
    #[serde(
        default,
        rename = "file-watching",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub(crate) file_watching: bool,

    /// Override the box-wide native filesystem policy selection for this process tree.
    #[serde(
        default,
        rename = "native-filesystem-policy",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) native_filesystem_policy: Option<bool>,

    /// The executable and its fixed leading arguments.
    pub(crate) command: Vec<String>,

    /// The initial working directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) workspace: Option<PathBuf>,

    /// Literal variables, applied beneath every name Core owns.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) env: BTreeMap<String, String>,

    /// What the process's own syscalls reach.
    #[serde(default, skip_serializing_if = "Filesystem::is_empty")]
    pub(crate) filesystem: Filesystem,

    /// How a leaf reaches the network, from `[tool.<name>.network]` or `[mcp.<name>.network]`.
    /// `[agent]` refuses it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) network: Option<NetworkConfig>,

    /// The macOS Mach services a leaf may register and look up, from `[tool.<name>.mach]` or
    /// `[mcp.<name>.mach]`. `[agent]` refuses it, and Linux ignores it.
    #[serde(default, skip_serializing_if = "MachTable::is_empty")]
    pub(crate) mach: MachTable,

    /// The tool grammar of a `[tool.<name>]`. Every other table refuses it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) grammar: Option<GrammarTable>,
    /// Where callers reach the agent's servers, from `[[agent.ingress]]`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) ingress: Vec<super::ingress::Ingress>,
    /// The loopback ports the agent binds and connects to itself, which no relay reaches.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) loopback_ports: Vec<u16>,
}

#[cfg(all(target_os = "linux", feature = "native-filesystem-policy",))]
pub(crate) fn uses_native_filesystem<'a>(
    processes: impl IntoIterator<Item = &'a ProcessSpec>,
    default: bool,
) -> bool {
    processes
        .into_iter()
        .any(|spec| spec.native_filesystem_policy.unwrap_or(default))
}

/// The nine permission lists and the separately declared incoming mount paths.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Filesystem {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) receive_mounts: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) read: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) write: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) read_file: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) write_file: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) list: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) metadata: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) exec: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) deny: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) deny_write: Vec<PathBuf>,
}

/// Which of the nine lists an entry came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Grant {
    Read,
    Write,
    ReadFile,
    WriteFile,
    List,
    Metadata,
    Exec,
    Deny,
    DenyWrite,
}

impl Grant {
    /// Every list, in the order the contract states them.
    pub(crate) const ALL: [Grant; 9] = [
        Grant::Read,
        Grant::Write,
        Grant::ReadFile,
        Grant::WriteFile,
        Grant::List,
        Grant::Metadata,
        Grant::Exec,
        Grant::Deny,
        Grant::DenyWrite,
    ];

    /// The `box.toml` key.
    pub(crate) fn key(self) -> &'static str {
        match self {
            Grant::Read => "read",
            Grant::Write => "write",
            Grant::ReadFile => "read_file",
            Grant::WriteFile => "write_file",
            Grant::List => "list",
            Grant::Metadata => "metadata",
            Grant::Exec => "exec",
            Grant::Deny => "deny",
            Grant::DenyWrite => "deny_write",
        }
    }

    /// Whether the list authorizes a write.
    pub(crate) fn writes(self) -> bool {
        matches!(self, Grant::Write | Grant::WriteFile)
    }
}

impl Filesystem {
    pub(crate) fn is_empty(&self) -> bool {
        self.receive_mounts.is_empty() && Grant::ALL.iter().all(|kind| self.list(*kind).is_empty())
    }

    /// One list, by kind.
    pub(crate) fn list(&self, kind: Grant) -> &[PathBuf] {
        match kind {
            Grant::Read => &self.read,
            Grant::Write => &self.write,
            Grant::ReadFile => &self.read_file,
            Grant::WriteFile => &self.write_file,
            Grant::List => &self.list,
            Grant::Metadata => &self.metadata,
            Grant::Exec => &self.exec,
            Grant::Deny => &self.deny,
            Grant::DenyWrite => &self.deny_write,
        }
    }

    /// Every entry with the list it came from, in list order.
    pub(crate) fn entries(&self) -> impl Iterator<Item = (Grant, &Path)> {
        Grant::ALL.into_iter().flat_map(|kind| {
            self.list(kind)
                .iter()
                .map(move |path| (kind, path.as_path()))
        })
    }
}

/// `[tool.<name>.mach]` and `[mcp.<name>.mach]`: Mach service names, each exact or a prefix with a
/// trailing `*`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MachTable {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) register: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) lookup: Vec<String>,
}

impl MachTable {
    pub(crate) fn is_empty(&self) -> bool {
        self.register.is_empty() && self.lookup.is_empty()
    }

    /// Add each name to `containment`, refusing any containment refuses.
    pub(crate) fn grant(
        &self,
        mut containment: containment::ContainmentConfig,
    ) -> Result<containment::ContainmentConfig, containment::ContainmentError> {
        for name in &self.register {
            containment = containment.allow_mach_register(name)?;
        }
        for name in &self.lookup {
            containment = containment.allow_mach_lookup(name)?;
        }
        Ok(containment)
    }
}

/// `[mcp.<name>.network]` and `[tool.<name>.network]`: how a leaf box reaches the network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NetworkConfig {
    /// Route egress through the box's egress gateway (`true`, the default and safe posture) or allow
    /// direct/native egress that bypasses it (`false`). Set `false` only for a trusted workload
    /// whose client cannot honor `HTTPS_PROXY` (e.g. a single sign-on client): it gives up gateway
    /// mediation, credential injection, and per-request `net:*` policy for this process.
    #[serde(default = "contain_egress_default")]
    pub(crate) contain_egress: bool,
}

fn contain_egress_default() -> bool {
    true
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            contain_egress: contain_egress_default(),
        }
    }
}

impl NetworkConfig {
    pub(crate) fn is_default(&self) -> bool {
        self.contain_egress
    }
}

/// One contained local MCP server, stored in `Record::contained_mcp`: the `ProcessSpec` its
/// `[mcp.<name>]` table describes, its `network` included. Every stdio server produces one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContainedMcp {
    /// The synthesized process shape (command, grants, and network).
    pub(crate) spec: ProcessSpec,
}

impl ProcessSpec {
    /// Refuse a `grammar` while `[experimental-features] tool-grammars` is off.
    pub(crate) fn validate_grammar_selection(
        &self,
        table: &str,
        enabled: bool,
    ) -> Result<(), ConfigError> {
        if self.grammar.is_some() && !enabled {
            return Err(ConfigError::Process {
                table: table.into(),
                reason: "`grammar` is experimental: set `tool-grammars = true` in \
                         `[experimental-features]` to load it"
                    .into(),
            });
        }
        Ok(())
    }

    pub(crate) fn validate_ingress_selection(
        &self,
        table: &str,
        enabled: bool,
    ) -> Result<(), ConfigError> {
        if !self.ingress.is_empty() && !enabled {
            return Err(ConfigError::Process {
                table: table.into(),
                reason: "`ingress` is experimental: set `ingress = true` in \
                         `[experimental-features]` to load it"
                    .into(),
            });
        }
        Ok(())
    }

    /// Each port that leads to a server of the agent's, and what names it.
    pub(super) fn agent_ports(&self) -> impl Iterator<Item = (u16, &'static str)> {
        let own = self.loopback_ports.iter().copied();
        let relayed = self.ingress.iter().flat_map(|entry| entry.ports());
        own.map(|port| (port, "`[agent] loopback_ports`"))
            .chain(relayed.map(|port| (port, "an `[[agent.ingress]]` entry")))
    }

    /// Refuse a `loopback_ports` list outside `[agent]`, a port below 1024 or one named twice, and
    /// a port that an `[[agent.ingress]]` entry relays or listens on.
    fn validate_loopback_ports(&self, table: &str) -> Result<(), ConfigError> {
        let refuse = |reason: String| ConfigError::Process {
            table: table.to_string(),
            reason,
        };
        if self.loopback_ports.is_empty() {
            return Ok(());
        }
        if table != "[agent]" {
            return Err(refuse("only `[agent]` takes `loopback_ports`".into()));
        }
        for (index, port) in self.loopback_ports.iter().enumerate() {
            if *port < 1024 {
                return Err(refuse(format!(
                    "`loopback_ports` port {port} must be 1024 or higher, because on macOS only \
                     root can bind 127.0.0.1 at a port below that"
                )));
            }
            if self.loopback_ports[..index].contains(port) {
                return Err(refuse(format!("`loopback_ports` names port {port} twice")));
            }
            let relays = |entry: &super::ingress::Ingress| entry.ports().any(|used| used == *port);
            if self.ingress.iter().any(relays) {
                return Err(refuse(format!(
                    "port {port} is in both `loopback_ports` and `[[agent.ingress]]`. Callers reach an \
                     ingress port, and a loopback port is for the agent alone. Use two ports"
                )));
            }
        }
        Ok(())
    }

    pub(crate) fn validate_native_policy(
        &self,
        table: &str,
        enabled: bool,
    ) -> Result<(), ConfigError> {
        if self.native_filesystem_policy == Some(true) && !enabled {
            return Err(ConfigError::Process {
                table: table.into(),
                reason: "native-filesystem-policy requires the global experimental feature".into(),
            });
        }
        Ok(())
    }

    /// Whether `[tool.<name>.network] contain_egress = false` gives this process direct egress.
    pub(crate) fn native_egress(&self) -> bool {
        self.network
            .as_ref()
            .is_some_and(|network| !network.contain_egress)
    }

    /// The executable, which is element 0 of `command`.
    pub(crate) fn program(&self) -> &str {
        self.command.first().map_or("", String::as_str)
    }

    /// The fixed arguments after the executable.
    pub(crate) fn fixed_arguments(&self) -> &[String] {
        self.command.get(1..).unwrap_or_default()
    }

    /// Refuse a table no run could honor, naming `table` in every refusal.
    pub(crate) fn validate(&self, table: &str) -> Result<(), ConfigError> {
        let refuse = |reason: String| ConfigError::Process {
            table: table.to_string(),
            reason,
        };
        if !self.ingress.is_empty() {
            if table != "[agent]" {
                return Err(refuse(
                    "`ingress` is supported on `[agent]` only; a tool's ingress is not built yet"
                        .into(),
                ));
            }
            super::ingress::validate_all(&self.ingress, table)?;
        }
        self.validate_loopback_ports(table)?;
        if table == "[agent]" && self.network.is_some() {
            return Err(refuse(
                "`network` is refused on `[agent]`: the agent always reaches the network through \
                 the egress gateway, and only a `[tool.<name>]` or a stdio `[mcp.<name>]` takes \
                 `network.contain_egress`"
                    .into(),
            ));
        }
        if table == "[agent]" && !self.mach.is_empty() {
            return Err(refuse(
                "`mach` is refused on `[agent]`: only a `[tool.<name>]` or a stdio \
                 `[mcp.<name>]` takes Mach service grants"
                    .into(),
            ));
        }
        if let Err(error) = self.mach.grant(containment::ContainmentConfig::new()) {
            return Err(refuse(format!("`mach`: {error}")));
        }
        if self.grammar.is_some() && !table.starts_with("[tool.") {
            return Err(refuse(format!(
                "`grammar` is refused on `{table}`: a tool grammar describes a program the hosted \
                 Shell starts, so only a `[tool.<name>]` takes one"
            )));
        }
        match self.command.first() {
            None => {
                return Err(refuse(
                    "`command` must name a program as its first entry".into(),
                ));
            }
            Some(program) if program.is_empty() => {
                return Err(refuse("`command` element 0 is empty".into()));
            }
            Some(program) => {
                let path = Path::new(program);
                if !path.is_absolute() && path.components().count() > 1 {
                    return Err(refuse(format!(
                        "`command` element 0 {program:?} is a relative path; write an absolute \
                         path, or a bare name that `env.PATH` resolves"
                    )));
                }
            }
        }
        if let Some(workspace) = &self.workspace
            && !workspace.is_absolute()
        {
            return Err(refuse(format!(
                "`workspace` must be absolute: {}",
                workspace.display()
            )));
        }
        // A native-egress table's proxy and CA names are the operator's: Core sets none of them.
        let refused = if self.native_egress() {
            refused_native_egress_name
        } else {
            refused_name
        };
        for name in self.env.keys() {
            if let Some(kind) = refused(name) {
                return Err(refuse(refusal_reason(kind, name, "")));
            }
        }
        for (name, value) in &self.env {
            if let Some(kind) = refused_value(name, value) {
                return Err(refuse(refusal_reason(kind, name, value)));
            }
        }
        super::mounts::validate_paths(&self.filesystem.receive_mounts, table)?;
        for kind in Grant::ALL {
            let mut seen = BTreeSet::new();
            for entry in self.filesystem.list(kind) {
                validate_spelling(kind, entry).map_err(refuse)?;
                if !seen.insert(entry.as_path()) {
                    return Err(refuse(format!(
                        "`filesystem.{}` path {} is duplicated",
                        kind.key(),
                        entry.display()
                    )));
                }
            }
        }
        Ok(())
    }

    /// The search path that resolves this process's program: its own `PATH`, else the operator's,
    /// else `/usr/bin:/bin`.
    pub(crate) fn search_path(&self) -> std::ffi::OsString {
        self.env
            .get("PATH")
            .map(std::ffi::OsString::from)
            .or_else(|| std::env::var_os("PATH"))
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| std::ffi::OsString::from("/usr/bin:/bin"))
    }

    /// The `filesystem` spellings that name a credential store, with their list.
    pub(crate) fn credential_store_entries(&self, operator_home: &Path) -> Vec<(Grant, String)> {
        self.filesystem
            .entries()
            .filter(|(kind, _)| !matches!(kind, Grant::Deny | Grant::DenyWrite))
            .filter_map(|(kind, entry)| {
                let spelling = entry.display().to_string();
                let relative = match spelling.strip_prefix("~/") {
                    Some(relative) => Some(format!("~/{relative}")),
                    None => entry
                        .strip_prefix(operator_home)
                        .ok()
                        .map(|rest| format!("~/{}", rest.display())),
                };
                relative
                    .filter(|home_relative| {
                        containment::home_relative_path_refusal(home_relative).is_some()
                    })
                    .map(|_| (kind, spelling))
            })
            .collect()
    }
}

/// Refuse a spelling no list may carry: empty, patterned, relative, or naming a box's own authority.
fn validate_spelling(kind: Grant, entry: &Path) -> Result<(), String> {
    validate_path_spelling(kind.key(), entry)
}

pub(super) fn validate_path_spelling(key: &str, entry: &Path) -> Result<(), String> {
    let spelling = entry.display().to_string();
    if spelling.is_empty()
        || spelling.chars().any(char::is_control)
        || spelling
            .chars()
            .any(|character| matches!(character, '*' | '?' | '[' | ']' | '{' | '}'))
    {
        return Err(format!(
            "`filesystem.{key}` path {spelling:?} must be exact and contain no pattern or control \
             character"
        ));
    }
    let home_relative = spelling == "~" || spelling.starts_with("~/");
    if !home_relative && !entry.is_absolute() {
        return Err(format!(
            "`filesystem.{key}` path {spelling:?} must be absolute or start with `~/`, so a \
             checked-in configuration holds in every clone"
        ));
    }
    if entry
        .components()
        .any(|component| component == Component::ParentDir)
    {
        return Err(format!(
            "`filesystem.{key}` path {spelling:?} carries `..`; name the path it means"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(text: &str) -> ProcessSpec {
        toml::from_str(text).expect("the table parses")
    }

    fn refusal(text: &str) -> String {
        let parsed: Result<ProcessSpec, _> = toml::from_str(text);
        match parsed {
            Err(error) => error.to_string(),
            Ok(parsed) => match parsed.validate("[agent]") {
                Ok(()) => panic!("{text:?} must be refused"),
                Err(error) => error.to_string(),
            },
        }
    }

    /// **A runtime's own option variables are the operator's to set in `env`.**
    #[test]
    fn env_accepts_a_runtime_option_variable() {
        for name in [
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
            "PYTHONPATH",
            "PYTHONUNBUFFERED",
        ] {
            for table in ["[agent]", "[tool.x]", "[mcp.x]"] {
                spec(&format!("command = [\"x\"]\nenv = {{ {name} = \"v\" }}"))
                    .validate(table)
                    .unwrap_or_else(|error| panic!("{table} env.{name} must load: {error}"));
            }
        }
    }

    /// **`loopback_ports` loads on `[agent]` only, and refuses a port below 1024, a repeat, and
    /// an ingress port.**
    /// A relay carries callers to an ingress port, so an ingress port the agent also calls its own
    /// would bring a caller to the agent's own server.
    #[test]
    fn loopback_ports_load_on_the_agent_and_refuse_a_port_a_relay_reaches() {
        let agent = spec("command = [\"x\"]\nloopback_ports = [50123, 50124]");
        agent.validate("[agent]").expect("two loopback ports load");
        for table in ["[tool.x]", "[mcp.x]"] {
            let refused = agent
                .validate(table)
                .expect_err("only the agent takes them");
            assert!(
                refused.to_string().contains("only `[agent]` takes"),
                "{table}: {refused}"
            );
        }
        for (ports, said) in [
            ("[0]", "must be 1024 or higher"),
            ("[1023]", "must be 1024 or higher"),
            ("[50123, 50123]", "port 50123 twice"),
            ("[8081]", "port 8081 is in both"),
            ("[8080]", "port 8080 is in both"),
        ] {
            let message = refusal(&format!(
                "command = [\"x\"]\nloopback_ports = {ports}\n\
                 [[ingress]]\nlisten = \"127.0.0.1:8080\"\nworkload_port = 8081"
            ));
            assert!(message.contains(said), "{ports}: {message}");
        }
    }

    /// **`LD_*` and `DYLD_*` stay refused in `env`, and the message names the dynamic loader.**
    #[test]
    fn env_refuses_a_dynamic_loader_variable_and_says_why() {
        for name in ["LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES"] {
            let message = refusal(&format!("command = [\"x\"]\nenv = {{ {name} = \"v\" }}"));
            assert!(
                message.contains(name) && message.contains("dynamic loader"),
                "{name} must be refused for the dynamic loader: {message}"
            );
            assert!(
                !message.contains("set by the box itself"),
                "the box does not set {name}: {message}"
            );
        }
    }

    /// **A `contain_egress = false` table may set the gateway's proxy and CA names, and a gateway
    /// table may not.** Core sets none of those names on a native-egress process, so the operator's
    /// own value is the only one it receives. Core's other names stay refused on both.
    #[test]
    fn only_a_native_egress_table_may_set_the_proxy_and_ca_names() {
        let table = |env: &str, native: bool| {
            let network = if native {
                "\n[network]\ncontain_egress = false"
            } else {
                ""
            };
            spec(&format!("command = [\"x\"]\nenv = {{ {env} }}{network}")).validate("[tool.x]")
        };
        for name in [
            "HTTPS_PROXY",
            "NO_PROXY",
            "NODE_USE_ENV_PROXY",
            "SSL_CERT_FILE",
            "AWS_CA_BUNDLE",
            "GIT_SSL_CAINFO",
        ] {
            let entry = format!("{name} = \"/etc/corp/ca.pem\"");
            assert!(
                table(&entry, true).is_ok(),
                "a native-egress table sets {name}"
            );
            let refused = table(&entry, false).expect_err("a gateway table refuses it");
            assert!(
                refused.to_string().contains("set by the box itself"),
                "{name}: {refused}"
            );
        }
        for name in ["PWD", "USER", "OTEL_EXPORTER_OTLP_ENDPOINT", "LD_PRELOAD"] {
            assert!(
                table(&format!("{name} = \"/x\""), true).is_err(),
                "a native-egress table still may not set {name}"
            );
        }
    }

    #[test]
    fn a_tool_network_table_selects_native_egress() {
        let native = spec("command = [\"sso-cli\"]\n[network]\ncontain_egress = false\n");
        assert!(
            native.native_egress(),
            "contain_egress = false gives the tool direct egress"
        );
        native
            .validate("[tool.sso-cli]")
            .expect("a tool takes a network table");

        let explicit = spec("command = [\"sso-cli\"]\n[network]\ncontain_egress = true\n");
        assert!(
            !explicit.native_egress(),
            "contain_egress = true stays on the gateway"
        );
        let empty = spec("command = [\"sso-cli\"]\n[network]\n");
        assert!(
            !empty.native_egress(),
            "an empty network table stays on the gateway"
        );
        let absent = spec("command = [\"sso-cli\"]\n");
        assert!(
            !absent.native_egress(),
            "no network table stays on the gateway"
        );
        assert_eq!(absent.network, None);
    }

    #[test]
    fn the_agent_refuses_a_mach_table_and_a_leaf_refuses_an_apple_name() {
        let spec = |mach: &str| -> ProcessSpec {
            toml::from_str(&format!("command = [\"x\"]\n[mach]\n{mach}")).expect("parses")
        };
        let granted = spec("lookup = [\"org.chromium.*\"]");
        granted
            .validate("[tool.x]")
            .expect("a leaf takes a mach table");
        granted
            .validate("[mcp.x]")
            .expect("an MCP leaf takes a mach table");
        let refused = granted
            .validate("[agent]")
            .expect_err("the agent refuses it");
        assert!(
            refused
                .to_string()
                .contains("`mach` is refused on `[agent]`"),
            "{refused}"
        );
        for entry in ["*", "org.*", "com.apple.pasteboard.1", "com.apple.*"] {
            for key in ["register", "lookup"] {
                let error = spec(&format!("{key} = [\"{entry}\"]"))
                    .validate("[tool.x]")
                    .expect_err("containment's refusal reaches box.toml");
                assert!(error.to_string().contains(entry), "{error}");
            }
        }
        assert!(
            toml::from_str::<ProcessSpec>("command = [\"x\"]\n[mach]\nsend = [\"a.b\"]").is_err(),
            "an unknown mach key is refused"
        );
    }

    #[test]
    fn the_agent_refuses_a_network_table_whatever_it_holds() {
        for table in [
            "[network]\ncontain_egress = false\n",
            "[network]\ncontain_egress = true\n",
            "[network]\n",
        ] {
            let refused = refusal(&format!("command = [\"claude\"]\n{table}"));
            assert!(
                refused.contains("`network` is refused on `[agent]`"),
                "{table:?}: {refused}"
            );
        }
    }

    #[test]
    fn a_network_table_refuses_an_unknown_key() {
        let parsed: Result<ProcessSpec, _> =
            toml::from_str("command = [\"sso-cli\"]\n[network]\nproxy = false\n");
        assert!(parsed.is_err(), "only contain_egress is a network key");
    }

    #[test]
    fn a_spec_carries_the_four_fields_and_the_eight_lists() {
        let parsed = spec(
            r#"
            command = ["claude", "--version"]
            workspace = "/work/project"
            env = { HOME = "/home/me", IS_SANDBOX = "true" }
            [filesystem]
            read = ["/work/project"]
            write = ["/work/project/src"]
            read_file = ["/etc/localtime"]
            write_file = ["/work/log"]
            list = ["/work"]
            metadata = ["/etc"]
            exec = ["/bin/sh"]
            deny = ["/work/project/.env"]
            "#,
        );
        assert_eq!(parsed.program(), "claude");
        assert_eq!(parsed.fixed_arguments(), ["--version"]);
        assert_eq!(parsed.workspace, Some(PathBuf::from("/work/project")));
        assert_eq!(parsed.env["HOME"], "/home/me");
        assert_eq!(parsed.filesystem.entries().count(), 8);
        parsed
            .validate("[agent]")
            .expect("a complete table validates");
    }

    #[test]
    fn every_removed_or_unknown_key_is_a_load_error() {
        for unknown in [
            "command = [\"x\"]\ndefault_command = [\"x\"]",
            "command = [\"x\"]\nread = [\"/a\"]",
            "command = [\"x\"]\nwrite = [\"/a\"]",
            "command = [\"x\"]\nexec = [\"x\"]",
            "command = [\"x\"]\n[filesystem]\nreadonly = [\"/a\"]",
            "command = [\"x\"]\n[filesystem]\nworkspace = \"read-write\"",
        ] {
            assert!(
                toml::from_str::<ProcessSpec>(unknown).is_err(),
                "{unknown:?} must be a load error on the production type"
            );
        }
    }

    /// **One case per refusal class, each asserting the message names the table and the cause.**
    #[test]
    fn every_shape_refusal_fires_and_names_its_cause() {
        let cases: [(&str, &str); 8] = [
            ("command = []", "first entry"),
            ("command = [\"\"]", "element 0 is empty"),
            ("command = [\"bin/tool\"]", "relative path"),
            (
                "command = [\"x\"]\nworkspace = \"relative\"",
                "`workspace` must be absolute",
            ),
            (
                "command = [\"x\"]\nenv = { \"1BAD\" = \"v\" }",
                "not a valid environment-variable",
            ),
            (
                "command = [\"x\"]\nenv = { HTTPS_PROXY = \"v\" }",
                "set by the box itself",
            ),
            (
                "command = [\"x\"]\nenv = { HOME = \"relative\" }",
                "`env.HOME` must be an absolute",
            ),
            (
                "command = [\"x\"]\n[filesystem]\nread = [\"relative/path\"]",
                "must be absolute or start with `~/`",
            ),
        ];
        for (text, expected) in cases {
            let message = refusal(text);
            assert!(
                message.contains(expected) && message.contains("[agent]"),
                "{text:?} must be refused for {expected:?} and name the table: {message}"
            );
        }
        for (text, expected) in [
            (
                "command = [\"x\"]\n[filesystem]\nwrite = [\"/a/*\"]",
                "no pattern",
            ),
            (
                "command = [\"x\"]\n[filesystem]\nread = [\"/a/../b\"]",
                "carries `..`",
            ),
            (
                "command = [\"x\"]\n[filesystem]\nread = [\"/a\", \"/a\"]",
                "is duplicated",
            ),
        ] {
            let message = refusal(text);
            assert!(message.contains(expected), "{text:?}: {message}");
        }
    }

    #[test]
    fn un_reserved_names_are_accepted_in_env() {
        let parsed = spec(
            "command = [\"x\"]\nenv = { HOME = \"/h\", PATH = \"/usr/bin\", TMPDIR = \"/t\", \
             TERM = \"xterm\", LANG = \"C\" }",
        );
        parsed
            .validate("[tool.x]")
            .expect("HOME, PATH, TMPDIR, and terminal names are the operator's to set");
    }

    #[test]
    fn credential_store_entries_are_classified_by_spelling() {
        let parsed = spec(
            "command = [\"aws\"]\n[filesystem]\nread = [\"~/.aws\", \"/Users/me/.ssh\", \
             \"~/.gitconfig\"]\nwrite = [\"~/.aws/sso/cache\"]\ndeny = [\"~/.aws/credentials\"]",
        );
        let stores = parsed.credential_store_entries(Path::new("/Users/me"));
        assert_eq!(
            stores,
            [
                (Grant::Read, "~/.aws".to_string()),
                (Grant::Read, "/Users/me/.ssh".to_string()),
                (Grant::Write, "~/.aws/sso/cache".to_string()),
            ],
            "a denial is not a punch-through, and an ordinary dotfile is not a store"
        );
    }
}
