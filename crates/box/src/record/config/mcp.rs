//! Declared MCP transports, executable commands, and agent-facing aliases.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{BoxError, ConfigError};
use crate::record::config::egress::{EgressBackend, EgressSecret};
use crate::record::config::process::{
    ContainedMcp, Filesystem, MachTable, NetworkConfig, ProcessSpec,
};

/// One `[mcp.<name>]` entry, as the operator writes it. The `type` field selects the transport:
/// a `stdio` server is a child process started behind the broker; an `http` server is a remote
/// endpoint reached — and gated — through the egress gateway.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub(crate) enum McpEntry {
    /// A local MCP server reached through an alias named for its executable's filename.
    ///
    /// Every stdio server is contained — that is not optional. The grant fields below are the
    /// server's reach; an entry that declares none runs on the leaf baseline alone (its command's
    /// own load closure plus the OS paths). Only the network posture is a knob: `[mcp.<name>.network]`
    /// `contain_egress = false` lets a client that cannot honor `HTTPS_PROXY` egress directly.
    Stdio {
        /// Permit macOS FSEvents for this server and its descendants.
        #[serde(
            default,
            rename = "file-watching",
            skip_serializing_if = "std::ops::Not::not"
        )]
        file_watching: bool,
        /// Override native filesystem policy for this local server and its descendants.
        #[serde(
            default,
            rename = "native-filesystem-policy",
            skip_serializing_if = "Option::is_none"
        )]
        native_filesystem_policy: Option<bool>,
        /// What to start.
        command: Vec<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        argument_wildcards: bool,
        /// The initial working directory.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workspace: Option<PathBuf>,
        /// Literal variables, applied beneath every name Core owns.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        env: BTreeMap<String, String>,
        /// What the server's own syscalls reach, from `[mcp.<name>.filesystem]`.
        #[serde(default, skip_serializing_if = "Filesystem::is_empty")]
        filesystem: Filesystem,
        /// How the server reaches the network, from `[mcp.<name>.network]`.
        #[serde(default, skip_serializing_if = "NetworkConfig::is_default")]
        network: NetworkConfig,
        /// The macOS Mach services the server may register and look up, from `[mcp.<name>.mach]`.
        #[serde(default, skip_serializing_if = "MachTable::is_empty")]
        mach: MachTable,
    },
    /// A remote MCP server reached over HTTP. `destinations` are its egress hosts; `secret` is the
    /// optional credential the gateway attaches; `backends` re-routes its requests to an
    /// operator-controlled backend (at most one, an empty list means no re-route).
    Http {
        /// The egress destinations that name this server's host(s).
        #[serde(deserialize_with = "super::egress::destinations_without_trailing_dot")]
        destinations: Vec<String>,
        /// The credential to attach, if the entry names one.
        #[serde(default)]
        secret: Option<EgressSecret>,
        /// Each credential of a server that attaches several, keyed by its id.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        credential: BTreeMap<String, EgressSecret>,
        /// The backends this server re-routes to. At most one at launch; an empty list means the box
        /// dials the server's own host. Reuses the egress backend shape, validation, and gateway path.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        backends: Vec<EgressBackend>,
    },
}

/// A remote (HTTP) MCP entry the operator declared under `[mcp.<name>] type = "http"`, carried until
/// the caller fans it out into the egress structures (the runtime still sees remote MCP as an
/// egress entry).
pub(crate) struct HttpMcp {
    /// The entry key: the server name a rule reads as `context.input.server`.
    pub(crate) name: String,
    /// The egress destinations that name this server's host(s).
    pub(crate) destinations: Vec<String>,
    /// The credential to attach, if the entry names one.
    pub(crate) secret: Option<EgressSecret>,
    /// Each credential of a server that attaches several, keyed by its id.
    pub(crate) credential: BTreeMap<String, EgressSecret>,
    /// The backends this server re-routes to, carried to the egress fan-out unchanged.
    pub(crate) backends: Vec<EgressBackend>,
}

/// One declared stdio server with its policy name and executable command.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct McpServer {
    /// What this server is called: the name a rule reads as `context.input.server`.
    pub(crate) name: String,

    /// The executable and arguments to start.
    pub(crate) command: Vec<String>,

    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) argument_wildcards: bool,
}

impl McpServer {
    /// The executable's filename, which names its alias in `bin/`.
    pub(crate) fn program(&self) -> &str {
        self.executable().rsplit('/').next().unwrap_or_default()
    }

    pub(crate) fn executable(&self) -> &str {
        self.command.first().map_or("", String::as_str)
    }

    /// Its arguments, fixed by the operator's file.
    pub(crate) fn arguments(&self) -> &[String] {
        self.command.get(1..).unwrap_or_default()
    }

    pub(crate) fn has_argument_wildcards(&self) -> bool {
        self.argument_wildcards && self.arguments().iter().any(|argument| argument == "*")
    }

    pub(crate) fn matches_arguments(&self, received: &[String], expanded: &[String]) -> bool {
        let matches = |expected: &[String]| {
            expected.len() == received.len()
                && self.arguments().len() == received.len()
                && self.arguments().iter().zip(expected).zip(received).all(
                    |((declared, expected), received)| {
                        (self.argument_wildcards && declared == "*") || expected == received
                    },
                )
        };
        matches(self.arguments()) || matches(expanded)
    }
}

/// Every local (stdio) MCP server an operator authored, as `(name, ContainedMcp)` pairs. Each spec
/// is the server's `command` combined with its `[mcp.<name>]` grants; containment is not optional,
/// so every stdio entry produces one. A remote (http) entry produces no pair. The command is the
/// one source of truth, carried once on the entry.
pub(crate) fn contained_specs(
    entries: &BTreeMap<String, McpEntry>,
) -> BTreeMap<String, ContainedMcp> {
    entries
        .iter()
        .filter_map(|(name, entry)| match entry {
            McpEntry::Stdio {
                file_watching,
                native_filesystem_policy,
                command,
                workspace,
                env,
                filesystem,
                network,
                mach,
                ..
            } => Some((
                name.clone(),
                ContainedMcp {
                    spec: ProcessSpec {
                        file_watching: *file_watching,
                        native_filesystem_policy: *native_filesystem_policy,
                        command: command.clone(),
                        workspace: workspace.clone(),
                        env: env.clone(),
                        filesystem: filesystem.clone(),
                        network: (!network.is_default()).then(|| network.clone()),
                        mach: mach.clone(),
                        grammar: None,
                        ingress: Vec::new(),
                        loopback_ports: Vec::new(),
                    },
                },
            )),
            McpEntry::Http { .. } => None,
        })
        .collect()
}

/// Split the authored `[mcp.<name>]` entries by transport: the local (stdio) servers, validated as
/// records; and the remote (http) specs, which the caller fans out into the egress structures.
pub(crate) fn partition(
    entries: &BTreeMap<String, McpEntry>,
) -> Result<(Vec<McpServer>, Vec<HttpMcp>), BoxError> {
    let mut stdio = Vec::new();
    let mut http = Vec::new();
    for (name, entry) in entries {
        match entry {
            McpEntry::Stdio {
                command,
                argument_wildcards,
                ..
            } => stdio.push(McpServer {
                argument_wildcards: *argument_wildcards,
                name: name.clone(),
                command: command.clone(),
            }),
            McpEntry::Http {
                destinations,
                secret,
                credential,
                backends,
            } => http.push(HttpMcp {
                name: name.clone(),
                destinations: destinations.clone(),
                secret: secret.clone(),
                credential: credential.clone(),
                backends: backends.clone(),
            }),
        }
    }
    validate_authored(&stdio)?;
    refuse_a_shared_namespace(entries.keys().map(String::as_str))?;
    Ok((stdio, http))
}

/// The local (stdio) MCP servers an operator authored, as records, refusing what no run could honor.
pub(crate) fn from_entries(
    entries: &BTreeMap<String, McpEntry>,
) -> Result<Vec<McpServer>, BoxError> {
    Ok(partition(entries)?.0)
}

/// The server whose `command` is `program` and `arguments`, word for word, with its arguments as
/// written or as `launched` gives them. A server whose command `launched` cannot give is never
/// selected, because it cannot start.
pub(crate) fn for_command<'a>(
    servers: &'a [McpServer],
    program: &str,
    arguments: &[String],
    launched: impl Fn(&McpServer) -> Option<Vec<String>>,
) -> Option<&'a McpServer> {
    servers.iter().find(|server| {
        !server.has_argument_wildcards()
            && server.program() == program
            && launched(server)
                .is_some_and(|launched| server.matches_arguments(arguments, &launched))
    })
}

/// Refuse two servers whose commands, with arguments as `launched` gives them, are the same.
pub(crate) fn refuse_a_shared_command(
    servers: &[McpServer],
    launched: impl Fn(&McpServer) -> Option<Vec<String>>,
) -> Result<(), ConfigError> {
    let mut commands = BTreeMap::new();
    for server in servers {
        let Some(arguments) = launched(server) else {
            continue;
        };
        let command = std::iter::once(server.program().to_string())
            .chain(arguments)
            .collect::<Vec<_>>();
        let spelling = spelled(&command);
        if let Some(first) = commands.insert(
            (command, server.has_argument_wildcards()),
            server.name.as_str(),
        ) {
            return Err(ConfigError::Mcp {
                name: server.name.clone(),
                reason: format!(
                    "`[mcp.{first}]` and `[mcp.{}]` declare the same command \"{spelling}\"; a \
                     launch selects a server by its full command, so only one of them could be \
                     reached",
                    server.name
                ),
            });
        }
    }
    Ok(())
}

/// Refuse wildcard commands that can match the same received arguments.
pub(crate) fn refuse_overlapping_wildcard_commands(
    servers: &[McpServer],
    launched: impl Fn(&McpServer) -> Option<Vec<String>>,
) -> Result<(), ConfigError> {
    for (index, left) in servers.iter().enumerate() {
        if !left.has_argument_wildcards() {
            continue;
        }
        let Some(left_expanded) = launched(left) else {
            continue;
        };
        for right in &servers[index + 1..] {
            if !right.has_argument_wildcards() || left.program() != right.program() {
                continue;
            }
            let Some(right_expanded) = launched(right) else {
                continue;
            };
            let overlaps = [left.arguments(), &left_expanded].into_iter().any(|a| {
                [right.arguments(), &right_expanded].into_iter().any(|b| {
                    a.len() == b.len()
                        && left
                            .arguments()
                            .iter()
                            .zip(right.arguments())
                            .zip(a.iter().zip(b))
                            .all(|((left, right), (a, b))| left == "*" || right == "*" || a == b)
                })
            });
            if overlaps {
                return Err(ConfigError::Mcp {
                    name: right.name.clone(),
                    reason: format!(
                        "`[mcp.{}]` and `[mcp.{}]` declare overlapping wildcard commands; \
                         use fixed arguments that distinguish the servers",
                        left.name, right.name,
                    ),
                });
            }
        }
    }
    Ok(())
}

/// Every server declared on `program`, in declaration order.
pub(crate) fn on_program<'a>(
    servers: &'a [McpServer],
    program: &'a str,
) -> impl Iterator<Item = &'a McpServer> {
    servers
        .iter()
        .filter(move |server| server.program() == program)
}

/// Whether two servers share one program.
pub(crate) fn shares_a_program(servers: &[McpServer]) -> bool {
    let mut programs = BTreeSet::new();
    !servers
        .iter()
        .all(|server| programs.insert(server.program()))
}

/// `command` as one line: each word escaped, and an empty word or one with whitespace quoted.
pub(crate) fn spelled(command: &[String]) -> String {
    command
        .iter()
        .map(|word| {
            let escaped = word
                .chars()
                .flat_map(char::escape_debug)
                .collect::<String>();
            if word.is_empty() || word.chars().any(char::is_whitespace) {
                format!("'{escaped}'")
            } else {
                escaped
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Refuse a declared server set no run could honor.
pub(crate) fn validate_authored(servers: &[McpServer]) -> Result<(), ConfigError> {
    // Two namespaces, two sets. One shared set would let a `name` collide with an unrelated
    // `command`.
    let mut names = BTreeSet::new();
    for server in servers {
        let refuse = |reason: String| {
            Err(ConfigError::Mcp {
                name: server.name.clone(),
                reason,
            })
        };
        if let Some(reason) = unrepresentable(server) {
            return refuse(reason);
        }
        if !names.insert(server.name.as_str()) {
            return refuse(SHARED_NAME.to_string());
        }
    }
    refuse_a_shared_command(servers, |server| Some(server.arguments().to_vec()))
}

/// Refuse two declared names, stdio or http, that the policy engine gives one Cedar namespace, and
/// any name it reserves or cannot generate a schema for.
///
/// The policy engine owns the rule. Each name gets the zero-tool schema the engine would generate
/// for it, and the engine's own composition check judges the set, so a collision (`a_b` and `a-b`),
/// a keyword or leading-digit fold (`if` and `if_`), and the reserved `Box` namespace are refused
/// here as they would be when the schema is installed, and the error names the servers.
fn refuse_a_shared_namespace<'a>(names: impl Iterator<Item = &'a str>) -> Result<(), ConfigError> {
    /// A `tools/list` reply with no tools: enough for the engine to name the server's namespace.
    const NO_TOOLS: &str = r#"{"result":{"tools":[]}}"#;
    let names: Vec<&str> = names.collect();
    if names.is_empty() {
        return Ok(());
    }
    let mut schemas = Vec::with_capacity(names.len());
    for name in &names {
        let schema =
            policy::generate_mcp_schema(name, NO_TOOLS).map_err(|error| ConfigError::Mcp {
                name: (*name).to_string(),
                reason: format!("the policy engine refuses this server name: {error}"),
            })?;
        schemas.push((*name, schema));
    }
    let generated: Vec<(&str, &str)> = schemas
        .iter()
        .map(|(name, schema)| (*name, schema.as_str()))
        .collect();
    policy::validate_mcp_schema_composition(&generated).map_err(|error| {
        let (name, advice) = match &error {
            policy::McpSchemaError::NamespaceCollision { second, .. } => (
                second.clone(),
                "; a rule or history for one would govern the other, so rename one so the names \
                 differ in a letter or digit",
            ),
            policy::McpSchemaError::GeneratedShape { server, .. } => (server.clone(), ""),
            _ => (names[0].to_string(), ""),
        };
        ConfigError::Mcp {
            name,
            reason: format!("{error}{advice}"),
        }
    })
}

/// Why two entries may not share one `name`.
const SHARED_NAME: &str = "two entries share this `name`; one name is one identity, and a rule \
                           naming it would reach both";

/// Why the box cannot represent `server` on its own terms, or `None` when it can.
fn unrepresentable(server: &McpServer) -> Option<String> {
    let reason = |text: &str| Some(text.to_string());
    if server.name.is_empty() {
        return reason("`name` is empty");
    }
    if server.executable().is_empty() {
        return reason("`program` is empty, so nothing would start");
    }
    if server.executable().contains('/') && !Path::new(server.executable()).is_absolute() {
        return reason(
            "`program` must be a bare name or an absolute path; relative paths are unsupported",
        );
    }
    if server.executable().contains("${") {
        return reason(
            "`program` does not expand tokens; use a bare name or a literal absolute path",
        );
    }
    if server.program().is_empty() {
        return reason("`program` ends with a directory separator, so its alias has no filename");
    }
    // `name` is an attribute a rule matches, so it takes the box-name character set.
    if let Some(character) = server
        .name
        .chars()
        .find(|character| !crate::record::config::nameable(*character))
    {
        return Some(format!(
            "`name` contains {character:?}; a server name is an attribute a rule matches, so it \
             may hold only letters, digits, '.', '_', and '-'"
        ));
    }
    // `program` becomes a filename in `bin/`, so the filename rules follow it rather than `name`.
    if let Some(character) = server
        .program()
        .chars()
        .find(|character| !crate::record::config::nameable(*character))
    {
        return Some(format!(
            "`program` contains {character:?}; it becomes a filename on the agent's PATH, so it \
             may hold only letters, digits, '.', '_', and '-'"
        ));
    }
    // `.` and `..` pass the character set and are not filenames. Each already exists in `bin/`, so
    // the failure used to arrive later as "link the Shell alias: File exists".
    if server.program() == "." || server.program() == ".." {
        return reason(
            "`program` is `.` or `..`, which names a directory rather than a program; the alias \
             for it could not be placed",
        );
    }
    // The alias image picks the interpreter from `argv[0]`, so a program called `zsh` gets
    // `bin/zsh` routed to the Shell.
    if crate::INTERPRETER_ALIASES.contains(&server.program()) {
        return reason(
            "`program` is one of the box's own interpreter aliases; the alias image selects the \
             interpreter from its own name, so this server would be routed to the shell or the \
             Python runtime and could never be reached",
        );
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parse `[[server]]` entries the way `box.toml`'s `[[mcp]]` array reaches `authored`.
    fn parse(text: &str) -> Result<Vec<McpServer>, BoxError> {
        #[derive(serde::Deserialize)]
        struct Fixture {
            #[serde(default, rename = "server")]
            servers: Vec<McpServer>,
        }
        let fixture: Fixture = toml::from_str(text).map_err(|source| ConfigError::Parse {
            path: std::path::PathBuf::from("box.toml"),
            source,
        })?;
        validate_authored(&fixture.servers)?;
        Ok(fixture.servers)
    }

    #[test]
    fn a_local_server_declares_a_name_a_program_and_its_argv() {
        let file = parse(
            r#"
            [[server]]
            name = "issues-mcp"
            command = ["issues-mcp"]

            [[server]]
            name = "aws-mcp"
            command = ["uvx", "mcp-proxy-for-aws@latest", "https://aws-mcp.us-east-1.api.aws/mcp"]
            "#,
        )
        .expect("valid");

        assert_eq!(file.len(), 2);
        let aws = for_command(
            &file,
            "uvx",
            &words(&[
                "mcp-proxy-for-aws@latest",
                "https://aws-mcp.us-east-1.api.aws/mcp",
            ]),
            as_declared,
        )
        .expect("the second server, reached by the full command its harness executes");
        assert_eq!(aws.name, "aws-mcp", "the policy identity is still the name");
        assert_eq!(aws.arguments().len(), 2, "the argv is fixed by the file");
        assert!(
            for_command(&file, "not-declared", &[], as_declared).is_none(),
            "a program the file does not declare selects nothing"
        );
    }

    fn as_declared(server: &McpServer) -> Option<Vec<String>> {
        Some(server.arguments().to_vec())
    }

    #[test]
    fn an_absolute_command_keeps_its_target_and_is_called_by_its_filename() {
        let command = "/opt/My tools/versions/uvx";
        let map = entries(&format!(
            "[mcp.fetch]\ntype = \"stdio\"\ncommand = [{command:?}, \"mcp-server-fetch\"]"
        ));
        let servers = from_entries(&map).expect("an absolute executable is supported");
        let server = for_command(&servers, "uvx", &words(&["mcp-server-fetch"]), as_declared)
            .expect("the filename is the agent-facing alias");
        assert_eq!(server.command, [command, "mcp-server-fetch"]);
        assert_eq!(contained_specs(&map)["fetch"].spec.command, server.command);
        assert!(
            for_command(
                &servers,
                command,
                &words(&["mcp-server-fetch"]),
                as_declared
            )
            .is_none()
        );
    }

    #[test]
    fn absolute_commands_share_an_alias_but_require_distinct_arguments() {
        for other in ["/other/bin/uvx", "uvx"] {
            let text = format!(
                "[[server]]\nname = \"first\"\ncommand = [\"/opt/bin/uvx\", \"fetch\"]\n\
                 [[server]]\nname = \"second\"\ncommand = [{other:?}, \"fetch\"]"
            );
            let error = parse(&text).expect_err("one invocation cannot select two targets");
            assert!(
                error.to_string().contains("same command \"uvx fetch\""),
                "{error}"
            );
            let distinct = text.replace(
                &format!("[{other:?}, \"fetch\"]"),
                &format!("[{other:?}, \"other\"]"),
            );
            let servers = parse(&distinct).expect("different arguments distinguish the targets");
            assert!(shares_a_program(&servers));
            for (argument, name) in [("fetch", "first"), ("other", "second")] {
                assert_eq!(
                    for_command(&servers, "uvx", &words(&[argument]), as_declared)
                        .unwrap()
                        .name,
                    name
                );
            }
        }
    }

    #[test]
    fn absolute_commands_keep_the_wildcard_overlap_rules() {
        let mut servers = parse(
            "[[server]]\nname = \"first\"\ncommand = [\"/opt/bin/uvx\", \"*\", \"fixed\"]\n\
             argument_wildcards = true\n\
             [[server]]\nname = \"second\"\ncommand = [\"/other/bin/uvx\", \"value\", \"*\"]\n\
             argument_wildcards = true",
        )
        .expect("the commands differ");
        assert!(refuse_overlapping_wildcard_commands(&servers, as_declared).is_err());
        servers[1].argument_wildcards = false;
        assert!(refuse_overlapping_wildcard_commands(&servers, as_declared).is_ok());
    }

    #[test]
    fn absolute_commands_require_a_representable_filename() {
        for program in ["/", "/opt/bin/", "/opt/bin/.", "/opt/bin/.."] {
            let error = parse(&format!(
                "[[server]]\nname = \"test\"\ncommand = [{program:?}]"
            ))
            .expect_err("a directory is not an alias");
            assert!(error.to_string().contains("directory"), "{error}");
        }
        for alias in crate::INTERPRETER_ALIASES {
            let error = parse(&format!(
                "[[server]]\nname = \"test\"\ncommand = [\"/opt/bin/{alias}\"]"
            ))
            .expect_err("the filename still selects an interpreter");
            assert!(error.to_string().contains("interpreter aliases"), "{error}");
        }
        for program in ["/opt/bin/has space", "/opt/bin/sémantic"] {
            let error = parse(&format!(
                "[[server]]\nname = \"test\"\ncommand = [{program:?}]"
            ))
            .expect_err("an alias must use the existing character set");
            assert!(error.to_string().contains("may hold only"), "{error}");
        }
    }

    #[test]
    fn executable_paths_are_absolute_and_do_not_expand_tokens() {
        for program in ["./uvx", "../bin/uvx", "bin/uvx", "~/bin/uvx"] {
            let error = parse(&format!(
                "[[server]]\nname = \"test\"\ncommand = [{program:?}]"
            ))
            .expect_err("relative executable paths are unsupported");
            assert!(error.to_string().contains("absolute"), "{error}");
        }
        let error = parse("[[server]]\nname = \"test\"\ncommand = [\"/opt/${VERSION}/uvx\"]")
            .expect_err("the executable does not expand tokens");
        assert!(error.to_string().contains("expand"), "{error}");
    }

    fn words(words: &[&str]) -> Vec<String> {
        words.iter().map(ToString::to_string).collect()
    }

    /// The lookup key is the full command, and the server's `name` selects nothing.
    #[test]
    fn a_server_is_reached_by_its_command_and_not_by_its_name() {
        let file = parse(
            r#"
            [[server]]
            name = "aws-mcp"
            command = ["uvx"]
            "#,
        )
        .expect("valid");

        assert!(
            for_command(&file, "uvx", &[], as_declared).is_some(),
            "the alias is named for the program, so the full command must select the server"
        );
        assert!(
            for_command(&file, "aws-mcp", &[], as_declared).is_none(),
            "the server's name places no alias, so it must select nothing"
        );
    }

    /// Two servers on one program each load and each is selected by its own full command.
    #[test]
    fn two_servers_sharing_one_program_load_and_each_command_selects_its_own() {
        let file = parse(
            r#"
            [[server]]
            name = "playwright"
            command = ["npx", "-y", "@playwright/mcp"]

            [[server]]
            name = "github"
            command = ["npx", "-y", "@modelcontextprotocol/server-github"]
            "#,
        )
        .expect("two servers whose full commands differ load");

        for (arguments, name) in [
            (["-y", "@playwright/mcp"], "playwright"),
            (["-y", "@modelcontextprotocol/server-github"], "github"),
        ] {
            let selected = for_command(&file, "npx", &words(&arguments), as_declared)
                .unwrap_or_else(|| panic!("{arguments:?} selects {name}"));
            assert_eq!(selected.name, name);
        }
        assert_eq!(
            on_program(&file, "npx").count(),
            2,
            "both servers are declared on the one program"
        );
    }

    /// A launch that differs from the declared command in any word selects nothing.
    #[test]
    fn a_launch_that_differs_from_the_declared_command_selects_nothing() {
        let file = parse(
            r#"
            [[server]]
            name = "playwright"
            command = ["npx", "-y", "@playwright/mcp"]
            "#,
        )
        .expect("valid");

        for arguments in [
            words(&[]),
            words(&["-y"]),
            words(&["-y", "@playwright/mcp", "--extra"]),
            words(&["@playwright/mcp", "-y"]),
            words(&["-y", "@modelcontextprotocol/server-github"]),
            words(&["-y", "@playwright/mcp "]),
        ] {
            assert!(
                for_command(&file, "npx", &arguments, as_declared).is_none(),
                "{arguments:?} is not the declared command, so it must select nothing"
            );
        }
    }

    /// A launch selects a server by its command as written or as Box expands it, because an
    /// endpoint token expands to a port that is new on each run.
    #[test]
    fn a_launch_selects_a_server_by_its_command_as_written_or_as_expanded() {
        let file = parse(
            r#"
            [[server]]
            name = "traced"
            command = ["traced-mcp", "--endpoint", "${OTEL_EXPORTER_OTLP_ENDPOINT}"]
            "#,
        )
        .expect("valid");
        let expanded = |server: &McpServer| {
            Some(
                server
                    .arguments()
                    .iter()
                    .map(|argument| {
                        argument.replace("${OTEL_EXPORTER_OTLP_ENDPOINT}", "http://127.0.0.1:43117")
                    })
                    .collect(),
            )
        };

        for arguments in [
            words(&["--endpoint", "${OTEL_EXPORTER_OTLP_ENDPOINT}"]),
            words(&["--endpoint", "http://127.0.0.1:43117"]),
        ] {
            assert_eq!(
                for_command(&file, "traced-mcp", &arguments, expanded)
                    .map(|server| server.name.as_str()),
                Some("traced"),
                "{arguments:?} is the command as written or as Box starts it"
            );
        }
        assert!(
            for_command(
                &file,
                "traced-mcp",
                &words(&["--endpoint", "http://127.0.0.1:1"]),
                expanded
            )
            .is_none(),
            "another port is neither the written nor the started command"
        );
        let unexpanded = |_: &McpServer| None;
        assert!(
            for_command(
                &file,
                "traced-mcp",
                &words(&["--endpoint", "${OTEL_EXPORTER_OTLP_ENDPOINT}"]),
                unexpanded
            )
            .is_none(),
            "a server whose command does not expand cannot start, so no launch selects it"
        );
    }

    #[test]
    fn wildcard_overlap_checks_allow_exact_entries_and_distinct_patterns() {
        let first = McpServer {
            argument_wildcards: true,
            name: "first".into(),
            command: words(&["server", "--token", "*"]),
        };
        for command in [
            words(&["server", "--token", "abc"]),
            words(&["server", "--other", "*"]),
            words(&["server", "--token", "*", "extra"]),
            words(&["other", "--token", "*"]),
            words(&["server", "--token=*", "*"]),
        ] {
            let second = McpServer {
                argument_wildcards: true,
                name: "second".into(),
                command,
            };
            assert!(
                refuse_overlapping_wildcard_commands(&[first.clone(), second], as_declared).is_ok()
            );
        }
        let second = McpServer {
            argument_wildcards: true,
            name: "second".into(),
            command: words(&["server", "*", "abc"]),
        };
        let error =
            refuse_overlapping_wildcard_commands(&[first, second], as_declared).unwrap_err();
        let message = error.to_string();
        assert!(message.contains("[mcp.first]") && message.contains("[mcp.second]"));
        assert!(message.contains("overlapping wildcard commands"));
    }

    /// Two entries with one full command are refused.
    #[test]
    fn two_servers_with_one_full_command_are_refused() {
        let refusal = parse(
            r#"
            [[server]]
            name = "aws-mcp"
            command = ["uvx", "mcp-proxy-for-aws@latest"]

            [[server]]
            name = "other-mcp"
            command = ["uvx", "mcp-proxy-for-aws@latest"]
            "#,
        )
        .expect_err("two entries with one command cannot both be selected");
        let text = refusal.to_string();
        assert!(
            text.contains("[mcp.aws-mcp]") && text.contains("[mcp.other-mcp]"),
            "the refusal must name both tables, got: {text}"
        );
        assert!(
            text.contains("uvx mcp-proxy-for-aws@latest"),
            "the refusal must name the shared command, got: {text}"
        );
    }

    /// Two servers whose launched commands are the same are refused.
    #[test]
    fn two_servers_with_one_launched_command_are_refused() {
        let file = parse(
            r#"
            [[server]]
            name = "token"
            command = ["srv", "--p=${OTEL_EXPORTER_OTLP_PROTOCOL}"]

            [[server]]
            name = "literal"
            command = ["srv", "--p=http/protobuf"]
            "#,
        )
        .expect("the declared commands differ");
        let expanded = |server: &McpServer| {
            Some(
                server
                    .arguments()
                    .iter()
                    .map(|argument| {
                        argument.replace("${OTEL_EXPORTER_OTLP_PROTOCOL}", "http/protobuf")
                    })
                    .collect(),
            )
        };
        let text = refuse_a_shared_command(&file, expanded)
            .expect_err("the launched commands are the same")
            .to_string();
        assert!(
            text.contains("`[mcp.token]` and `[mcp.literal]`")
                && text.contains("srv --p=http/protobuf"),
            "{text}"
        );
    }

    /// A shared program is detected.
    #[test]
    fn a_shared_program_is_detected() {
        let shared = parse(
            "[[server]]\nname = \"a\"\ncommand = [\"npx\", \"a\"]\n\
             [[server]]\nname = \"b\"\ncommand = [\"npx\", \"b\"]",
        )
        .expect("valid");
        assert!(shares_a_program(&shared));
        let distinct = parse(
            "[[server]]\nname = \"a\"\ncommand = [\"npx\", \"a\"]\n\
             [[server]]\nname = \"b\"\ncommand = [\"uvx\", \"a\"]",
        )
        .expect("valid");
        assert!(!shares_a_program(&distinct));
    }

    /// An absent `[[mcp]]` array is a box with no MCP servers, not an error.
    #[test]
    fn an_absent_array_is_no_servers() {
        let file = parse("").expect("a box.toml with no [[mcp]] entries");
        assert!(
            file.is_empty(),
            "a box with no MCP servers is the ordinary case, not a refusal"
        );
    }

    #[test]
    fn a_duplicate_name_is_refused() {
        let error = parse(
            r#"
            [[server]]
            name = "issues-mcp"
            command = ["one"]

            [[server]]
            name = "issues-mcp"
            command = ["two"]
            "#,
        )
        .expect_err("two entries may not share a name");
        assert!(error.to_string().contains("share this `name`"), "{error}");
    }

    /// A name that cannot be an attribute is refused rather than sanitized, because `a/b` and `a_b`
    /// becoming one name means a rule written for either reaches both.
    #[test]
    fn a_name_outside_the_character_set_is_refused() {
        for name in ["has space", "a/b", "tab\t", "sémantic"] {
            let error =
                parse(&format!("[[server]]\nname = {name:?}\ncommand = [\"x\"]")).unwrap_err();
            assert!(
                error.to_string().contains("may hold only"),
                "{name:?} must be refused: {error}"
            );
        }
    }

    /// A program the alias image would route to an interpreter is refused.
    #[test]
    fn a_program_that_collides_with_an_interpreter_alias_is_refused() {
        assert_eq!(
            crate::INTERPRETER_ALIASES,
            ["zsh", "bash", "sh", "python3", "python"]
        );
        for taken in crate::INTERPRETER_ALIASES {
            let error = parse(&format!(
                "[[server]]\nname = \"issues-mcp\"\ncommand = [{taken:?}]"
            ))
            .expect_err("an interpreter alias name must be refused");
            assert!(
                error.to_string().contains("interpreter aliases"),
                "{taken:?} must be refused for colliding with an alias: {error}"
            );
        }

        // A `name` is free to be any of them, because a name places no alias. Asserted so the check
        // is known to have moved rather than to have been copied to both fields.
        for free in crate::INTERPRETER_ALIASES {
            parse(&format!(
                "[[server]]\nname = {free:?}\ncommand = [\"issues-mcp\"]"
            ))
            .unwrap_or_else(|error| {
                panic!("a server NAMED {free:?} places no alias, so it must load: {error}")
            });
        }
    }

    /// `.` and `..` pass the character set and name a directory rather than a program.
    #[test]
    fn a_relative_directory_program_is_refused() {
        for program in [".", ".."] {
            let error = parse(&format!(
                "[[server]]\nname = \"x\"\ncommand = [{program:?}]"
            ))
            .expect_err("a directory name is not a program");
            assert!(
                error.to_string().contains("names a directory"),
                "{program:?} must be refused for what it is: {error}"
            );
        }
    }

    /// An entry naming no program would start nothing.
    #[test]
    fn an_empty_program_is_refused() {
        let error = parse("[[server]]\nname = \"x\"\ncommand = [\"\"]").unwrap_err();
        assert!(error.to_string().contains("`program` is empty"), "{error}");
    }

    /// An unknown key is a hard error, like every other config this box reads.
    #[test]
    fn an_unknown_key_is_refused() {
        assert!(
            parse("[[server]]\nname = \"x\"\ncommand = [\"y\"]\ndestination = \"z\"").is_err(),
            "a remote server's `destination` is not a key this build reads"
        );
    }

    /// Parse one `[mcp.<name>]` table into an entry, the way `box.toml` reaches it.
    fn entry(text: &str) -> Result<McpEntry, toml::de::Error> {
        #[derive(serde::Deserialize)]
        struct Fixture {
            mcp: BTreeMap<String, McpEntry>,
        }
        Ok(toml::from_str::<Fixture>(text)?
            .mcp
            .into_values()
            .next()
            .expect("one entry"))
    }

    /// A `type = "stdio"` entry carries a command.
    #[test]
    fn a_stdio_entry_carries_a_command() {
        let parsed = entry("[mcp.builder]\ntype = \"stdio\"\ncommand = [\"issues-mcp\"]")
            .expect("a stdio entry parses");
        assert_eq!(
            parsed,
            McpEntry::Stdio {
                argument_wildcards: false,
                file_watching: false,
                mach: Default::default(),
                native_filesystem_policy: None,
                command: vec!["issues-mcp".to_string()],
                workspace: None,
                env: BTreeMap::new(),
                filesystem: Filesystem::default(),
                network: NetworkConfig::default(),
            }
        );
    }

    /// A `type = "http"` entry carries destinations and an optional secret.
    #[test]
    fn an_http_entry_carries_destinations_and_a_secret() {
        let parsed = entry(
            "[mcp.github]\ntype = \"http\"\ndestinations = [\"api.githubcopilot.com\"]\n\
             secret.ref = \"env://GITHUB_MCP_TOKEN\"",
        )
        .expect("an http entry parses");
        match parsed {
            McpEntry::Http {
                destinations,
                secret,
                backends,
                ..
            } => {
                assert_eq!(destinations, ["api.githubcopilot.com"]);
                assert!(secret.is_some(), "the named credential is carried");
                assert!(
                    backends.is_empty(),
                    "an absent backends key is an empty list"
                );
            }
            other => panic!("expected an http entry, got {other:?}"),
        }
    }

    /// An http entry carries its declared `[[mcp.<name>.backends]]`, reusing the egress backend shape.
    #[test]
    fn an_http_entry_carries_a_backend() {
        let parsed = entry(
            "[mcp.github]\ntype = \"http\"\ndestinations = [\"api.githubcopilot.com\"]\n\
             [[mcp.github.backends]]\n\
             url = \"https://abc.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp\"\n\
             auth.ref = \"aws://bedrock\"\n",
        )
        .expect("an http entry with a backend parses");
        match parsed {
            McpEntry::Http { backends, .. } => {
                assert_eq!(backends.len(), 1, "the one declared backend is carried");
                assert_eq!(
                    backends[0].url,
                    "https://abc.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp"
                );
                assert_eq!(
                    backends[0]
                        .auth
                        .as_ref()
                        .expect("the backend auth")
                        .reference,
                    "aws://bedrock"
                );
            }
            other => panic!("expected an http entry, got {other:?}"),
        }
    }

    /// A `backends` key on a stdio entry is an unknown field: a local child has no remote endpoint to
    /// re-route, so the re-route vocabulary belongs only to an http entry.
    #[test]
    fn a_stdio_entry_refuses_a_backends_key() {
        let error = entry(
            "[mcp.local]\ntype = \"stdio\"\ncommand = [\"server\"]\n\
             [[mcp.local.backends]]\nurl = \"https://gw.example.com/mcp\"\n",
        )
        .expect_err("a stdio entry has no `backends`");
        assert!(
            error.to_string().contains("backends"),
            "the unknown-field error names `backends`: {error}"
        );
    }

    /// The transport tag is mandatory: an entry with no `type` cannot be resolved to either variant.
    #[test]
    fn a_missing_type_is_refused() {
        assert!(
            entry("[mcp.builder]\ncommand = [\"issues-mcp\"]").is_err(),
            "`type` selects the transport and has no default, so it must be required"
        );
    }

    /// A field belonging to the other transport is refused, so a stdio entry cannot smuggle
    /// destinations and an http entry cannot smuggle a command.
    #[test]
    fn a_field_for_the_wrong_transport_is_refused() {
        assert!(
            entry("[mcp.a]\ntype = \"stdio\"\ndestinations = [\"api.test\"]").is_err(),
            "a stdio entry has no `destinations`"
        );
        assert!(
            entry("[mcp.a]\ntype = \"http\"\ncommand = [\"x\"]").is_err(),
            "an http entry has no `command`"
        );
    }

    /// Parse a set of `[mcp.<name>]` tables the way `box.toml` reaches them.
    fn entries(text: &str) -> BTreeMap<String, McpEntry> {
        #[derive(serde::Deserialize)]
        struct Fixture {
            mcp: BTreeMap<String, McpEntry>,
        }
        toml::from_str::<Fixture>(text)
            .expect("the tables parse")
            .mcp
    }

    /// A stdio entry's grants live directly under `[mcp.<name>]`, and its synthesized `ProcessSpec`
    /// carries the entry's command plus those grants.
    #[test]
    fn a_stdio_entry_synthesizes_a_process_spec_from_its_command_and_grants() {
        let map = entries(
            "[mcp.builder]\ntype = \"stdio\"\ncommand = [\"issues-mcp\", \"--stdio\"]\n\
             [mcp.builder.filesystem]\nread = [\"~/.local/share/issues-mcp\"]\n\
             write = [\"~/.issues-mcp\"]",
        );
        let specs = contained_specs(&map);
        let entry = specs.get("builder").expect("every stdio server has a spec");
        assert!(
            !entry.spec.native_egress(),
            "default (no [network]) is gateway-routed egress"
        );
        assert_eq!(entry.spec.network, None);
        let spec = &entry.spec;
        assert_eq!(
            spec.command,
            ["issues-mcp", "--stdio"],
            "the command is carried from the entry, not restated among the grants"
        );
        assert_eq!(
            spec.filesystem.read,
            [std::path::PathBuf::from("~/.local/share/issues-mcp")]
        );
        assert_eq!(
            spec.filesystem.write,
            [std::path::PathBuf::from("~/.issues-mcp")]
        );
    }

    /// `[mcp.<name>.network] contain_egress = false` marks the server native-egress
    /// (Network::AllowAll); omitting the table, or `true`, keeps it gateway-routed.
    #[test]
    fn contain_egress_false_marks_native_egress() {
        let native = entries(
            "[mcp.builder]\ntype = \"stdio\"\ncommand = [\"issues-mcp\"]\n\
             [mcp.builder.network]\ncontain_egress = false",
        );
        let native = &contained_specs(&native)["builder"];
        assert!(native.spec.native_egress());
        assert_eq!(
            crate::run::contain::boundary::EgressMode::for_spec(&native.spec),
            crate::run::contain::boundary::EgressMode::Native,
            "an MCP spec selects its egress through the same function a tool's does"
        );

        let gateway = entries(
            "[mcp.builder]\ntype = \"stdio\"\ncommand = [\"issues-mcp\"]\n\
             [mcp.builder.network]\ncontain_egress = true",
        );
        let gateway = &contained_specs(&gateway)["builder"];
        assert!(!gateway.spec.native_egress());
        assert_eq!(
            crate::run::contain::boundary::EgressMode::for_spec(&gateway.spec),
            crate::run::contain::boundary::EgressMode::Gateway
        );
    }

    /// Containment is not optional: a stdio entry that declares no grants is still contained. It
    /// produces a spec carrying only its command, and runs on the leaf baseline alone.
    #[test]
    fn a_grantless_stdio_entry_is_still_contained() {
        let map = entries("[mcp.fetch]\ntype = \"stdio\"\ncommand = [\"mcp-server-fetch\"]");
        let specs = contained_specs(&map);
        let entry = specs
            .get("fetch")
            .expect("every stdio server is contained, even with no grants");
        assert!(
            !entry.spec.native_egress(),
            "the default posture is gateway-routed egress"
        );
        let spec = &entry.spec;
        assert_eq!(spec.command, ["mcp-server-fetch"]);
        assert!(
            spec.filesystem.entries().next().is_none(),
            "no extra grants"
        );
    }

    /// Only remote (http) servers produce no contained spec; every stdio server does.
    #[test]
    fn an_http_entry_produces_no_contained_spec() {
        let map =
            entries("[mcp.github]\ntype = \"http\"\ndestinations = [\"api.githubcopilot.com\"]");
        assert!(
            contained_specs(&map).is_empty(),
            "a remote server has no leaf to contain"
        );
    }

    /// A stdio entry carrying a key no build reads is a load error, like every other config.
    #[test]
    fn an_unknown_stdio_field_is_refused() {
        #[derive(serde::Deserialize)]
        struct Fixture {
            #[allow(dead_code)]
            mcp: BTreeMap<String, McpEntry>,
        }
        assert!(
            toml::from_str::<Fixture>(
                "[mcp.a]\ntype = \"stdio\"\ncommand = [\"x\"]\ncontain = true"
            )
            .is_err(),
            "the migration-era `contain = true` bool is not a key this build reads"
        );
        assert!(
            toml::from_str::<Fixture>(
                "[mcp.a]\ntype = \"stdio\"\ncommand = [\"x\"]\n[mcp.a.filesystem]\nreadonly = [\"/a\"]"
            )
            .is_err(),
            "a typo in the filesystem table must fail loudly"
        );
        assert!(
            toml::from_str::<Fixture>(
                "[mcp.a]\ntype = \"stdio\"\ncommand = [\"x\"]\n[mcp.a.contain]\nworkspace = \"/x\""
            )
            .is_err(),
            "the old `[mcp.<name>.contain]` wrapper is gone; grants live directly on the entry"
        );
    }

    /// An `[mcp.<name>.filesystem]` refuses `metadata` and `exec`, as a tool table does.
    #[test]
    fn mcp_filesystem_refuses_metadata_and_exec_like_a_tool() {
        let path = std::path::Path::new("box.toml");
        let head = "name = \"codex\"\nbox_dir = \"/var/lib/boxes/codex\"\n";
        for (table, list) in [
            ("[mcp.builder]\ntype = \"stdio\"\ncommand", "mcp.builder"),
            ("[tool.builder]\ncommand", "tool.builder"),
        ] {
            for key in ["metadata", "exec"] {
                let document = format!(
                    "{head}{table} = [\"issues-mcp\"]\n[{list}.filesystem]\n{key} = [\"/usr/bin\"]\n"
                );
                let error = super::super::ConfigFile::parse(&document, path)
                    .expect_err("the removed list is refused");
                assert!(
                    matches!(error, ConfigError::RemovedKey { .. }),
                    "{list} refuses `{key}`: {error}"
                );
            }
        }
    }

    /// Parse `[mcp.<name>]` tables the way `box.toml` reaches `partition`.
    fn partitioned(text: &str) -> Result<(Vec<McpServer>, Vec<HttpMcp>), BoxError> {
        #[derive(serde::Deserialize)]
        struct Fixture {
            mcp: BTreeMap<String, McpEntry>,
        }
        let fixture: Fixture = toml::from_str(text).expect("the fixture parses");
        partition(&fixture.mcp)
    }

    /// `a_b` and `a-b` are two names, but one Cedar namespace, so a rule or a history event for one
    /// would govern the other.
    #[test]
    fn two_names_that_fold_to_one_namespace_are_refused() {
        for (first, second) in [
            ("a_b", "a-b"),
            ("a.b", "a_b"),
            ("a-b", "a.b"),
            ("1a", "_1a"),
            ("if", "if_"),
        ] {
            let stdio =
                |name: &str| format!("[mcp.{name:?}]\ntype = \"stdio\"\ncommand = [\"x{name}\"]\n");
            let error = partitioned(&format!("{}{}", stdio(first), stdio(second)))
                .err()
                .expect("two names that fold together may not both load");
            let text = error.to_string();
            assert!(
                text.contains(first) && text.contains(second) && text.contains("namespace"),
                "{first:?} and {second:?} must be named in the refusal: {text}"
            );
        }
    }

    /// A remote server and a local one fold together too: one namespace holds both.
    #[test]
    fn a_remote_and_a_local_name_that_fold_together_are_refused() {
        let error = partitioned(
            r#"
            [mcp.a_b]
            type = "stdio"
            command = ["local-server"]

            [mcp."a-b"]
            type = "http"
            destinations = ["example.com"]
            "#,
        )
        .err()
        .expect("a remote and a local name may not fold together");
        let text = error.to_string();
        assert!(
            text.contains("a_b") && text.contains("a-b") && text.contains("namespace"),
            "{text}"
        );
    }

    /// Names that stay distinct after folding still load, and keep their transports.
    #[test]
    fn names_that_stay_distinct_after_folding_still_load() {
        let (stdio, http) = partitioned(
            r#"
            [mcp.a_b]
            type = "stdio"
            command = ["local-server"]

            [mcp.ab2]
            type = "stdio"
            command = ["other-server"]

            [mcp."a-c"]
            type = "http"
            destinations = ["example.com"]
            "#,
        )
        .expect("distinct folded names load");
        assert_eq!(stdio.len(), 2);
        assert_eq!(http.len(), 1);
    }

    /// The reserved `Box` namespace is the engine's, so a server named `Box` is refused at load.
    #[test]
    fn a_server_named_box_is_refused() {
        for kind in ["stdio", "http"] {
            let body = if kind == "stdio" {
                "command = [\"x\"]"
            } else {
                "destinations = [\"example.com\"]"
            };
            let error = partitioned(&format!("[mcp.Box]\ntype = \"{kind}\"\n{body}\n"))
                .err()
                .expect("the reserved namespace may not load");
            let text = error.to_string();
            assert!(text.contains("Box") && text.contains("reserved"), "{text}");
        }
    }

    /// An http server and a stdio server fold together in either order.
    #[test]
    fn an_http_and_a_stdio_pair_is_refused_in_either_order() {
        for (stdio, http) in [("a_b", "a-b"), ("a-b", "a_b"), ("if", "if_")] {
            let error = partitioned(&format!(
                "[mcp.{stdio:?}]\ntype = \"stdio\"\ncommand = [\"x\"]\n\
                 [mcp.{http:?}]\ntype = \"http\"\ndestinations = [\"example.com\"]\n"
            ))
            .err()
            .expect("the pair may not load");
            let text = error.to_string();
            assert!(
                text.contains(stdio) && text.contains(http) && text.contains("namespace"),
                "{text}"
            );
        }
    }
}
