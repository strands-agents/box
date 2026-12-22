//! `box.toml`'s `[[egress]]` array: which secret attaches to which request.
//!
//! An entry grants nothing. Naming a destination here makes it reachable by nothing; policy decides
//! that, and this decides only what rides along once it has.
//!
//! | Type | Is |
//! |---|---|
//! | [`EgressEntry`] | one `[[egress]]` table, as the operator writes it |
//! | [`EgressSecret`] | its `secret.*` sub-table, or one `credential.<id>` table |
//! | [`EnvNames`] | the variables that hold one credential's placeholder |
//! | [`EgressRoute`] | one destination of that entry, resolved |

use credentials::{DestinationPattern, InjectMode, Locator, PhantomCheck, RouteSpec};
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::env::{checked_provisioned_name, checked_provisioned_name_without_value};
use super::secret_source::{DeclaredSources, declarable, routed_scheme, vault_credential_refusal};
use super::{
    AWS_SCHEME, BASIC_AUTH_PLACEMENT, BEARER_PREFIX, CREDSD_SCHEME, DEFAULT_HEADER,
    HEADER_PLACEMENT, INJECT_ALWAYS, INJECT_PHANTOM, QUERY_PARAM_PLACEMENT, URL_PATH_PLACEMENT,
};
use crate::error::{BoxError, ConfigError};

/// The prefix a phantom carries when a route sets none; keep in step with
/// `credentials::DEFAULT_PHANTOM_PREFIX`.
const DEFAULT_PHANTOM_PREFIX: &str = "strands_box_";

/// The variables that hold the placeholder AWS credentials of a signed route.
pub(crate) const SIGNING_PLACEHOLDER_VARIABLES: [&str; 2] =
    ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"];

/// The `secret.type` of a `credsd://` reference whose AWS credentials sign in the boundary.
pub(crate) const SECRET_TYPE_AWS: &str = "aws";

/// The `secret.type` of a `credsd://` reference whose token the workload presents as a placeholder.
pub(crate) const SECRET_TYPE_TOKEN: &str = "token";

/// The longest a `secret.phantom_prefix` may be; keep in step with `credentials::check_phantom_prefix`.
const PHANTOM_PREFIX_MAX_LEN: usize = 64;

/// Whether `byte` is an RFC 3986 unreserved character; keep in step with
/// `credentials::check_phantom_prefix`.
fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~')
}

/// Which collection a pair came from. A NAME can be shared across the egress and remote-MCP maps
/// (`[egress.foo]` and `[mcp.foo]`), so identity in `validate_pairs` is `(origin, name)`, never the
/// name alone — otherwise two distinct entries sharing a name look like one entry to the guards.
#[derive(Copy, Clone, PartialEq, Eq)]
enum Origin {
    Egress,
    RemoteMcp,
}

impl Origin {
    /// The `box.toml` table that holds the entry `name`.
    fn table(self, name: &str) -> String {
        match self {
            Self::Egress => format!("[egress.{name}]"),
            Self::RemoteMcp => format!("[mcp.{name}]"),
        }
    }
}

/// Every `[egress.<name>]` credential entry as borrowed `(origin, name, entry)` triples, so a caller
/// can validate one map or the union of several without a shared keyspace collapsing two entries
/// that happen to share a name.
fn as_pairs(entries: &BTreeMap<String, EgressEntry>) -> Vec<(Origin, &str, &EgressEntry)> {
    entries
        .iter()
        .map(|(name, entry)| (Origin::Egress, name.as_str(), entry))
        .collect()
}

/// The operator egress entries and the remote-MCP entries as one triple list. They live in separate
/// maps, so a name shared between `[egress.foo]` and `[mcp.foo]` yields two distinct triples here
/// (distinguished by `Origin`) rather than one overwriting the other.
fn union_pairs<'a>(
    egress: &'a BTreeMap<String, EgressEntry>,
    remote_mcp: &'a BTreeMap<String, EgressEntry>,
) -> Vec<(Origin, &'a str, &'a EgressEntry)> {
    egress
        .iter()
        .map(|(name, entry)| (Origin::Egress, name.as_str(), entry))
        .chain(
            remote_mcp
                .iter()
                .map(|(name, entry)| (Origin::RemoteMcp, name.as_str(), entry)),
        )
        .collect()
}

fn routes_for_pairs(
    entries: &[(Origin, &str, &EgressEntry)],
    sources: &DeclaredSources,
) -> Result<Vec<EgressRoute>, BoxError> {
    validate_pairs(entries, sources)?;
    let mut bindings = Vec::new();
    for &(_, _, entry) in entries {
        bindings.extend(entry.to_bindings()?);
    }
    Ok(bindings)
}

/// The distinct `credsd://` credentials a box reads, by how its routes read them.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct CredsdCredentials<'a> {
    /// Each credential a signed route reads, in declaration order.
    pub(crate) signed: Vec<&'a str>,
    /// Each credential a token route reads, in declaration order.
    pub(crate) tokens: Vec<&'a str>,
}

/// Every distinct `credsd://` credential the given entries name, in declaration order.
fn credsd_credentials_of<'a>(
    entries: impl IntoIterator<Item = &'a EgressEntry>,
) -> CredsdCredentials<'a> {
    let mut credentials = CredsdCredentials::default();
    for (_, secret) in entries.into_iter().flat_map(EgressEntry::credentials) {
        let (list, credential) = match secret.deliverable() {
            Some((SecretScheme::Credsd, credential)) => (&mut credentials.signed, credential),
            Some((SecretScheme::CredsdToken, credential)) => (&mut credentials.tokens, credential),
            _ => continue,
        };
        if !credential.is_empty() && !list.contains(&credential) {
            list.push(credential);
        }
    }
    credentials
}

/// Every distinct `credsd://` credential a box names, across BOTH the operator's `[egress.*]`
/// entries and the remote-MCP entries — they live in separate maps (`record.egress` /
/// `record.remote_mcp`). Passing both is mandatory by construction, so a credsd source declared only
/// on a `[mcp.<name>] type = "http"` server cannot slip past the startup preflight. The preflight
/// validates these against the daemon before the workload runs; a box that names none needs no daemon.
pub(crate) fn credsd_credentials<'a>(
    egress: &'a BTreeMap<String, EgressEntry>,
    remote_mcp: &'a BTreeMap<String, EgressEntry>,
) -> CredsdCredentials<'a> {
    credsd_credentials_of(egress.values().chain(remote_mcp.values()))
}

/// The table of each `credsd://` route that declares no `secret.type`, in declaration order. Such a
/// route signs with AWS credentials, and the run warns that it should name the type.
pub(crate) fn untyped_credsd_routes(
    egress: &BTreeMap<String, EgressEntry>,
    remote_mcp: &BTreeMap<String, EgressEntry>,
) -> Vec<(String, String)> {
    union_pairs(egress, remote_mcp)
        .into_iter()
        .flat_map(|(origin, name, entry)| {
            entry.credentials().filter_map(move |(key, secret)| {
                let table = match key.as_str() {
                    "secret" => origin.table(name),
                    _ => format!("{} {key}", origin.table(name)),
                };
                (secret.kind.is_none()
                    && matches!(secret.deliverable(), Some((SecretScheme::Credsd, _))))
                .then(|| (table, secret.reference.clone()))
            })
        })
        .collect()
}

/// Whether any egress or remote-MCP secret carries a `secret.type` key.
pub(super) fn holds_secret_type(
    egress: &BTreeMap<String, EgressEntry>,
    remote_mcp: &BTreeMap<String, EgressEntry>,
) -> bool {
    egress
        .values()
        .chain(remote_mcp.values())
        .flat_map(EgressEntry::secrets)
        .any(|secret| secret.kind.is_some())
}

#[cfg(test)]
pub(super) fn routes_for(
    entries: &BTreeMap<String, EgressEntry>,
    sources: &DeclaredSources,
) -> Result<Vec<EgressRoute>, BoxError> {
    routes_for_pairs(&as_pairs(entries), sources)
}

/// Routes for the operator egress entries and the remote-MCP entries together, so the gateway learns
/// every remote MCP host and its credential alongside the plain-HTTP egress.
pub(super) fn routes_for_and_remote(
    egress: &BTreeMap<String, EgressEntry>,
    remote_mcp: &BTreeMap<String, EgressEntry>,
    sources: &DeclaredSources,
) -> Result<Vec<EgressRoute>, BoxError> {
    routes_for_pairs(&union_pairs(egress, remote_mcp), sources)
}

/// Validate the operator's `[egress.*]` entries alone.
pub(super) fn validate_egress(
    entries: &BTreeMap<String, EgressEntry>,
    sources: &DeclaredSources,
) -> Result<(), ConfigError> {
    validate_pairs(&as_pairs(entries), sources)
}

/// Validate the operator egress entries and the remote-MCP entries together, so a host that names a
/// remote MCP server may name nothing else even though the two are stored in separate collections. A
/// NAME shared between the two (`[egress.foo]` and `[mcp.foo]`) is not a collision: each is its own
/// entry in its own map, and the two are checked as distinct destinations.
pub(super) fn validate_egress_and_remote(
    egress: &BTreeMap<String, EgressEntry>,
    remote_mcp: &BTreeMap<String, EgressEntry>,
    sources: &DeclaredSources,
) -> Result<(), ConfigError> {
    validate_pairs(&union_pairs(egress, remote_mcp), sources)
}

/// The reserved name of the surrounding OS's loopback, which Box maps for the gateway and guards here.
pub(crate) const HOST_LOOPBACK_NAME: &str = "host.box.internal";

/// Refuse a secret on `host.box.internal` that names no port, or names a port that leads back to
/// the agent: an `[[agent.ingress]]` `listen` port or `workload_port`.
pub(super) fn validate_host_loopback_secrets(
    egress: &BTreeMap<String, EgressEntry>,
    remote_mcp: &BTreeMap<String, EgressEntry>,
    ingress: &[super::ingress::Ingress],
) -> Result<(), ConfigError> {
    // A plain request to this name carries the real secret to whatever process holds the port
    // (docs/design/decisions.md#a-secret-rides-only-tls), and an ingress port relays to the agent.
    let agent_ports: Vec<u16> = ingress
        .iter()
        .flat_map(|entry| {
            entry
                .listen_address()
                .map(|address| address.port())
                .into_iter()
                .chain([entry.workload_port])
        })
        .collect();
    for (origin, name, entry) in union_pairs(egress, remote_mcp) {
        if entry.credentials().next().is_none() || !entry.backends.is_empty() {
            continue;
        }
        for destination in &entry.destinations {
            let authority = destination.split('/').next().unwrap_or_default();
            let (host, port) = match authority.rsplit_once(':') {
                Some((host, port)) => (host, port.parse::<u16>().ok()),
                None => (authority, None),
            };
            if !host.eq_ignore_ascii_case(HOST_LOOPBACK_NAME) {
                continue;
            }
            let reason = match port {
                None => format!(
                    "destination {destination:?} carries a secret to `{HOST_LOOPBACK_NAME}` with no \
                     port; name the port of the service, such as \"{HOST_LOOPBACK_NAME}:4259\""
                ),
                Some(port) if agent_ports.contains(&port) => format!(
                    "destination {destination:?} carries a secret to port {port}, which an \
                     `[[agent.ingress]]` entry uses, so the secret would reach the agent; use the \
                     port of the service"
                ),
                Some(_) => continue,
            };
            return Err(ConfigError::Credential {
                host: origin.table(name),
                reason,
            });
        }
    }
    Ok(())
}

/// Refuse a secret reference that the declared sources do not allow: one in a scheme that no
/// `[secret-source.<scheme>]` table declares, or one that reads the credential of a source's vault.
fn validate_against_sources(
    secret: &EgressSecret,
    label: &str,
    sources: &DeclaredSources,
) -> Result<(), ConfigError> {
    let refuse = |reason: String| {
        Err(ConfigError::Credential {
            host: label.to_string(),
            reason,
        })
    };
    match secret.deliverable() {
        Some((SecretScheme::Declared, _)) => {
            let scheme = secret.routed_scheme()?;
            if !sources.declares(&scheme) {
                return refuse(format!(
                    "secret scheme {scheme:?} has no `[secret-source.{scheme}]` table: declare \
                     the secret source that reads it, or use env://NAME for a credential the \
                     workload presents as a placeholder, aws://profile for one signed in the \
                     boundary, or credsd://<credential> for a credsd-vended credential"
                ));
            }
        }
        Some((SecretScheme::Env, name)) => {
            if let Some(scheme) = sources.credential_owner(name) {
                return refuse(vault_credential_refusal(name, scheme));
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_pairs(
    entries: &[(Origin, &str, &EgressEntry)],
    sources: &DeclaredSources,
) -> Result<(), ConfigError> {
    // Each pattern remembers the entry it came from, so an overlap names both by the name the
    // operator keyed them under rather than quoting two patterns back at them.
    let mut patterns: Vec<(&str, String, DestinationPattern)> = Vec::new();
    // The entries that name each host, with each one's protocol, backend, and MCP path prefix. A
    // collision the gateway would misroute is refused here rather than mislabelled there. Keyed by
    // the normalized host so a case- or IP-form-only difference collides here as it does at run time.
    #[allow(clippy::type_complexity)]
    let mut hosts: BTreeMap<String, Vec<(Origin, &str, Protocol, bool, &str)>> = BTreeMap::new();
    // Which entry first placed a placeholder in each variable, with its reference and the phantom
    // prefix it asked for. Every route that names one variable shares one phantom, and one variable
    // holds one secret.
    let mut variables: BTreeMap<&str, (Origin, &str, &str, &str)> = BTreeMap::new();
    // The first signed route, which fills each signing variable with a placeholder.
    let signed = entries
        .iter()
        .find(|(_, _, entry)| {
            // A signed secret beside a backend is no signed route, and its own refusal names it.
            entry.backends.is_empty()
                && entry
                    .credentials()
                    .any(|(_, secret)| EgressEntry::signs_in_boundary(secret))
        })
        .map(|&(origin, name, _)| origin.table(name));
    for &(origin, name, entry) in entries {
        let label = entry.destinations.first().map_or("", String::as_str);
        // Before the entry's own rules, so an undeclared scheme is named first.
        for secret in entry.secrets() {
            validate_against_sources(secret, label, sources)?;
        }
        entry.validate()?;
        for (_, secret) in entry.credentials() {
            let Some((scheme, names)) = secret.placeholder_variables() else {
                continue;
            };
            for variable in names {
                // Box strips the own placeholder of a re-routed entry, and the workload keeps the
                // placeholder of the signed route, so that entry does not compete for the variable.
                if entry.backends.is_empty()
                    && let Some(signed) = &signed
                    && SIGNING_PLACEHOLDER_VARIABLES.contains(&variable)
                {
                    return Err(ConfigError::Credential {
                        host: label.to_string(),
                        reason: format!(
                            "`{}` holds a placeholder in the variable {variable}, and the signed \
                                 route `{signed}` fills that variable with a signing placeholder; one \
                                 placeholder variable holds one secret, so give `{}` another variable",
                            origin.table(name),
                            origin.table(name),
                        ),
                    });
                }
                let prefix = secret
                    .phantom_prefix
                    .as_deref()
                    .unwrap_or(DEFAULT_PHANTOM_PREFIX);
                if let Some(&(earlier_origin, earlier, earlier_reference, earlier_prefix)) =
                    variables.get(variable)
                {
                    if earlier_reference != secret.reference.as_str() {
                        return Err(ConfigError::Credential {
                            host: label.to_string(),
                            reason: format!(
                                "`{}` and `{}` both hold a placeholder in the variable {variable}, \
                                     and they name different secrets; one placeholder variable holds one \
                                     secret, so give one of them another variable",
                                origin.table(name),
                                earlier_origin.table(earlier),
                            ),
                        });
                    }
                    if earlier_prefix != prefix {
                        let both = match scheme {
                            SecretScheme::Env => format!("name env://{variable}"),
                            _ => format!("hold a placeholder in the variable {variable}"),
                        };
                        return Err(ConfigError::Credential {
                            host: label.to_string(),
                            reason: format!(
                                "`{name}` and `{earlier}` both {both} with a different \
                                     phantom_prefix; every route that names one variable shares one \
                                     phantom, so set the same phantom_prefix on both"
                            ),
                        });
                    }
                }
                variables.entry(variable).or_insert((
                    origin,
                    name,
                    secret.reference.as_str(),
                    prefix,
                ));
            }
        }
        // A remote MCP server's name is its `context.input.server`, which a rule reads to gate its
        // tool calls. It must be present and nameable: empty leaves it nameless, and a control
        // character (a newline) could break out of a policy comment and inject a rule.
        if entry.protocol == Protocol::Mcp {
            if name.is_empty() {
                return Err(ConfigError::Credential {
                    host: entry.destinations.first().cloned().unwrap_or_default(),
                    reason: "a remote MCP server needs a name: it becomes `context.input.server`, \
                             which a policy rule reads to gate its tool calls"
                        .to_string(),
                });
            }
            if let Some(bad) = name.chars().find(|c| !crate::record::config::nameable(*c)) {
                return Err(ConfigError::Credential {
                    host: entry.destinations.first().cloned().unwrap_or_default(),
                    reason: format!(
                        "a remote MCP server name is `context.input.server` and is rendered into \
                         the policy, so it may hold only letters, digits, '.', '_', and '-'; \
                         `{name}` contains {bad:?}"
                    ),
                });
            }
        }
        for destination in &entry.destinations {
            // The gateway identifies a remote MCP server by host and path prefix, on any port, and a
            // backend re-route by host alone on any port. So on one host, two MCP servers need
            // disjoint paths, an MCP server may share its host with no other kind of entry, and a
            // host that re-routes may name no other entry. Two non-MCP entries on one host are left
            // to the overlap check below, which is the credential-authority rule.
            let host = normalized_host(host_of(destination));
            let path = mcp_path_of(destination);
            let has_backend = !entry.backends.is_empty();
            let claims = hosts.entry(host.clone()).or_default();
            for &(earlier_origin, earlier, earlier_protocol, earlier_has_backend, earlier_path) in
                claims.iter()
            {
                if (earlier_origin, earlier) == (origin, name) {
                    continue;
                }
                if entry.protocol == Protocol::Mcp && earlier_protocol == Protocol::Mcp {
                    if mcp_paths_overlap(path, earlier_path) {
                        return Err(ConfigError::Credential {
                            host: host.clone(),
                            reason: format!(
                                "`{name}` and `{earlier}` both name host {host:?} on overlapping \
                                 paths {:?} and {:?}; the gateway identifies a remote MCP server \
                                 by host and path prefix, so two servers on one host need paths \
                                 where neither is a prefix of the other",
                                display_path(path),
                                display_path(earlier_path),
                            ),
                        });
                    }
                } else if entry.protocol == Protocol::Mcp || earlier_protocol == Protocol::Mcp {
                    return Err(ConfigError::Credential {
                        host: host.clone(),
                        reason: format!(
                            "`{name}` and `{earlier}` both name host {host:?}; a host that names a \
                             remote MCP server may name nothing else"
                        ),
                    });
                }
                if has_backend || earlier_has_backend {
                    return Err(ConfigError::Credential {
                        host: host.clone(),
                        reason: format!(
                            "`{name}` and `{earlier}` both name host {host:?}; a re-route is matched \
                             by host alone on every port, so a host that re-routes to a backend may \
                             name no other entry"
                        ),
                    });
                }
            }
            claims.push((origin, name, entry.protocol, has_backend, path));
            let pattern = entry.pattern(destination)?;
            if let Some((earlier, host, _)) = patterns
                .iter()
                .find(|(_, _, existing)| existing.overlaps(&pattern))
            {
                return Err(ConfigError::Credential {
                    host: destination.clone(),
                    reason: format!(
                        "`{name}` overlaps `{earlier}` at {host:?}; one destination is one \
                         authority, and a request matching both has no unambiguous secret or backend"
                    ),
                });
            }
            patterns.push((name, destination.clone(), pattern));
        }
    }
    // The gateway dials a backend directly, so a backend host that another entry re-routes or
    // declares as a remote MCP server would skip that entry's re-route or its `mcp:call` decisions.
    for &(origin, name, entry) in entries {
        for backend in &entry.backends {
            let Ok(target) = backend.target() else {
                continue;
            };
            for &(other_origin, other_name, other) in entries {
                if (other_origin, other_name) == (origin, name)
                    || (other.backends.is_empty() && other.protocol != Protocol::Mcp)
                {
                    continue;
                }
                if other
                    .destinations
                    .iter()
                    .any(|d| host_pattern_covers(d, &target.host))
                {
                    let what = if other.protocol == Protocol::Mcp {
                        "declares as a remote MCP server, so its tool calls would reach the \
                         backend with no `mcp:call` decision"
                    } else {
                        "re-routes to its own backend, so the dial would skip that re-route"
                    };
                    return Err(ConfigError::Credential {
                        host: backend.url.clone(),
                        reason: format!(
                            "`{name}` re-routes to backend host {:?}, which `{other_name}` {what}; \
                             a backend host may not be another entry's re-routed or MCP host",
                            target.host
                        ),
                    });
                }
            }
        }
    }
    // A host that re-routes to a backend may be covered by no other entry, on any port, because the
    // gateway matches a re-route by host alone (port-blind). The exact-host collision is caught in the
    // loop above; this also catches a `*` or `*.suffix` entry that covers the backend host on a
    // non-backend port, which the port-sensitive overlap check lets through. Without it the gateway
    // loads the config and then refuses the covering entry's requests to that host.
    for &(origin, name, entry) in entries {
        if entry.backends.is_empty() {
            continue;
        }
        let Some(backend_host) = entry.destinations.first().map(|d| host_of(d)) else {
            continue;
        };
        for &(other_origin, other_name, other) in entries {
            if (other_origin, other_name) == (origin, name) {
                continue;
            }
            if other
                .destinations
                .iter()
                .any(|d| host_pattern_covers(d, backend_host))
            {
                return Err(ConfigError::Credential {
                    host: normalized_host(backend_host),
                    reason: format!(
                        "`{other_name}` covers host {backend_host:?}, which `{name}` re-routes to a \
                         backend; a re-route is matched by host alone on every port, so a host that \
                         re-routes may be named by no other entry"
                    ),
                });
            }
        }
    }
    Ok(())
}

/// How an egress route attaches, which selects the vault route kind it builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RouteMode {
    /// The default: the workload presents a phantom and the gateway swaps in the real secret.
    Opaque,
    /// A re-routed destination's own secret: a phantom is provisioned to the workload and stripped
    /// from the request, with nothing attached (the real credential is never injected to the backend).
    StripPhantom,
    /// A re-route's backend token: the box attaches its own credential, with no phantom.
    BoxOwned,
}

/// One egress route: which secret attaches at which destination.
pub(crate) struct EgressRoute {
    /// The exact destination this binding governs, port included.
    destination: DestinationPattern,

    /// The host as the operator authored it, for diagnostics.
    host: String,

    /// The pointer to the host-side secret.
    locator: Locator,

    /// The environment variables a phantom is provisioned under, empty for a route that places
    /// none.
    provisioned_names: Vec<String>,

    /// Where the credential is attached.
    placement: Placement,

    /// How strictly the gateway checks the placeholder before it injects the real secret.
    phantom: PhantomCheck,

    /// The literal prefix the minted phantom carries, or `None` for the vault's default.
    phantom_prefix: Option<String>,

    /// Which vault route kind this builds: an ordinary opaque swap, a strip-phantom (a re-routed
    /// destination's own secret), or a box-owned attach (a re-route's backend token).
    mode: RouteMode,

    /// The explicit SigV4 `(service, region)` for an `aws://` backend auth signed over the backend
    /// host, which carries no derivable scope. `None` for every other route, which derives its scope
    /// from its host.
    aws_scope: Option<(String, String)>,
}

/// Where a credential lands on an outbound request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Placement {
    /// Attached at one location: `name: <prefix><secret>`.
    Header {
        /// The header name, as authored or defaulted to `Authorization`.
        name: String,
        /// The literal text prepended to the credential in the header value.
        prefix: String,
    },

    /// Attached as HTTP Basic auth, with the credential as the password half.
    BasicAuth,

    /// Attached as the query parameter `name`.
    QueryParam {
        /// The query-parameter name the credential is attached under.
        name: String,
    },

    /// Signed across several headers inside the boundary, so it has no single
    /// attach location and mints no phantom.
    SignedInBoundary,
}

impl EgressRoute {
    pub(crate) fn destination(&self) -> &DestinationPattern {
        &self.destination
    }

    pub(crate) fn host(&self) -> &str {
        &self.host
    }

    pub(crate) fn provisioned_names(&self) -> &[String] {
        &self.provisioned_names
    }

    /// The first variable this route provisions, for a test that names one.
    #[cfg(test)]
    pub(crate) fn provisioned_name(&self) -> Option<&str> {
        self.provisioned_names.first().map(String::as_str)
    }

    /// Whether this route signs in the boundary — an `aws://` or `credsd://` credential, which has no
    /// single attach location and mints no phantom. A box-owned backend token also has no provisioned
    /// name and mints no phantom, so projection asks this rather than inferring "signs" from the
    /// absence of a name.
    pub(crate) fn signs(&self) -> bool {
        matches!(self.placement, Placement::SignedInBoundary)
    }

    /// The credential of an opaque route that holds no placeholder in the workload, such as a credsd
    /// token with `secret.inject = "always"` and no `secret.env`, or `None` for every other route.
    /// Its phantom is minted and placed nowhere, and the routes that name one credential share one
    /// vault, so the box reads the credential once.
    pub(crate) fn credential_without_placeholder(&self) -> Option<&Locator> {
        (matches!(self.mode, RouteMode::Opaque)
            && self.provisioned_names.is_empty()
            && !self.signs())
        .then_some(&self.locator)
    }

    #[cfg(test)]
    pub(crate) fn phantom(&self) -> PhantomCheck {
        self.phantom
    }

    #[cfg(test)]
    pub(crate) fn phantom_prefix(&self) -> Option<&str> {
        self.phantom_prefix.as_deref()
    }

    pub(crate) fn to_route_spec(&self) -> Result<RouteSpec, ConfigError> {
        let with_prefix = |spec: RouteSpec| -> Result<RouteSpec, ConfigError> {
            match &self.phantom_prefix {
                // `validate` already refused an unsafe prefix.
                Some(prefix) => {
                    spec.phantom_prefix(prefix.clone())
                        .map_err(|source| ConfigError::Credential {
                            host: self.host.clone(),
                            reason: source.to_string(),
                        })
                }
                None => Ok(spec),
            }
        };
        // The inject location, `None` only for a signed route (which has no single location).
        let inject = self.placement.inject_mode(&self.host)?;
        match self.mode {
            // A box-owned token: the box attaches its own credential, with no phantom. Never signed,
            // so the inject location is always present.
            RouteMode::BoxOwned => {
                let inject = inject.ok_or_else(|| ConfigError::Credential {
                    host: self.host.clone(),
                    reason: "a backend auth is attached at one location, so it is never signed"
                        .to_string(),
                })?;
                Ok(RouteSpec::box_owned(
                    self.destination.clone(),
                    self.locator.clone(),
                    inject,
                ))
            }
            // A re-routed destination's own secret: provision a phantom and strip it, attach nothing.
            // Never signed (a signed secret mints no phantom to strip), so the harness is present.
            RouteMode::StripPhantom => {
                let harness = inject.ok_or_else(|| ConfigError::Credential {
                    host: self.host.clone(),
                    reason: "a re-routed destination secret mints a phantom, so it is never signed"
                        .to_string(),
                })?;
                with_prefix(RouteSpec::strip_phantom(self.destination.clone(), harness))
            }
            // The default: an opaque swap, or a signed route when there is no single inject location.
            RouteMode::Opaque => match inject {
                Some(mode) => with_prefix(
                    RouteSpec::opaque(self.destination.clone(), self.locator.clone(), mode)
                        .phantom_check(self.phantom),
                ),
                None => {
                    let spec =
                        RouteSpec::signed_aws(self.destination.clone(), self.locator.clone());
                    Ok(match &self.aws_scope {
                        Some((service, region)) => spec.aws_scope(service.clone(), region.clone()),
                        None => spec,
                    })
                }
            },
        }
    }
}

impl Placement {
    /// The inject mode this placement describes, or `None` when the credential
    /// is signed across several headers and so has no single location.
    pub(super) fn inject_mode(&self, host: &str) -> Result<Option<InjectMode>, ConfigError> {
        let mode = match self {
            Self::Header { name, prefix } => InjectMode::header(
                format!("{prefix}{{}}"),
                (!name.eq_ignore_ascii_case(DEFAULT_HEADER)).then(|| name.to_string()),
            )
            .map_err(|source| ConfigError::Credential {
                host: host.to_string(),
                reason: source.to_string(),
            })?,
            Self::BasicAuth => InjectMode::basic_auth(),
            Self::QueryParam { name } => {
                InjectMode::query_param(name).map_err(|source| ConfigError::Credential {
                    host: host.to_string(),
                    reason: source.to_string(),
                })?
            }
            Self::SignedInBoundary => return Ok(None),
        };
        Ok(Some(mode))
    }
}

/// One `[egress.<name>]`: an outbound target, what it speaks, and which secret rides its requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EgressEntry {
    /// The destinations this entry governs. Each is a host, `host:port`, a path prefix or `/*`
    /// suffix, or a `*.`/bare `*` wildcard, in any combination.
    #[serde(deserialize_with = "destinations_without_trailing_dot")]
    pub(crate) destinations: Vec<String>,

    /// What the destination speaks. `mcp` tells the gateway to parse JSON-RPC frames and raise
    /// `mcp:call`; `http` is an ordinary request.
    #[serde(default, skip_serializing_if = "Protocol::is_http")]
    pub(crate) protocol: Protocol,

    /// Which secret to attach, and where it lands. Absent for a target that needs none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) secret: Option<EgressSecret>,

    /// Each credential of a route that attaches several, keyed by its id. Exclusive with `secret`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) credential: BTreeMap<String, EgressSecret>,

    /// The backends this destination re-routes to. At most one at launch; an empty list means no
    /// re-route.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) backends: Vec<EgressBackend>,
}

/// One `[[egress.<name>.backends]]` table: a destination Box dials instead of the original.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EgressBackend {
    /// The backend to dial, as a `scheme://host[:port][/prefix]` URL. The path prefix joins in front
    /// of the agent's request path; a query or fragment is refused.
    #[serde(deserialize_with = "destination_without_trailing_dot")]
    pub(crate) url: String,

    /// The credential the backend connection presents. It takes the full `EgressSecret` vocabulary
    /// and defaults `inject` to `always`, because the workload presents no phantom for it. Absent for
    /// a backend that needs none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) auth: Option<EgressSecret>,
}

/// The scheme a backend dials on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BackendScheme {
    Http,
    Https,
}

impl BackendScheme {
    fn default_port(self) -> u16 {
        match self {
            BackendScheme::Http => 80,
            BackendScheme::Https => 443,
        }
    }
}

/// A backend `url` resolved to the parts Box dials on: scheme, host, port, and an optional path
/// prefix the gateway puts in front of the agent's own request path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BackendTarget {
    pub(crate) scheme: BackendScheme,
    pub(crate) host: String,
    pub(crate) port: u16,
    /// The path prefix, normalized to empty or `/segment...` with no trailing slash. The gateway
    /// prepends it to the agent's request path, so `api.github.com/zen` with a `/github` prefix
    /// leaves as `/github/zen`.
    pub(crate) path_prefix: String,
}

impl BackendTarget {
    /// Whether the upstream leg speaks TLS (the backend scheme is `https`).
    pub(crate) fn is_tls(&self) -> bool {
        matches!(self.scheme, BackendScheme::Https)
    }
}

/// The destination string a backend's signed route matches on: its host, with the port appended only
/// when it is not the scheme's default, so the gateway's post-rewrite backend `Outbound` (host and
/// port) matches the same pattern the box built.
fn backend_destination(target: &BackendTarget) -> String {
    if target.port == target.scheme.default_port() {
        target.host.clone()
    } else {
        format!("{}:{}", target.host, target.port)
    }
}

/// What an egress destination speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Protocol {
    /// An ordinary HTTP request.
    #[default]
    Http,
    /// A remote MCP server the gateway gates per tool call.
    Mcp,
}

impl Protocol {
    pub(crate) fn is_http(&self) -> bool {
        matches!(self, Protocol::Http)
    }
}

/// Which scheme a `[[egress]]` secret names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecretScheme {
    /// `env://NAME`: a variable the workload presents as a phantom.
    Env,
    /// `aws://profile`: signed in the boundary, so nothing is placed.
    Aws,
    /// `credsd://credential` with no `secret.type`, or `secret.type = "aws"`: credsd AWS
    /// credentials, signed in the boundary, so nothing is placed.
    Credsd,
    /// `credsd://credential` with `secret.type = "token"`: an access token behind a stable placeholder.
    /// Box reads it at startup and refreshes it near expiry.
    CredsdToken,
    /// A scheme that a `[secret-source.<scheme>]` table can declare: a host program reads the
    /// secret, and the workload presents a placeholder.
    Declared,
}

/// Which secret an entry attaches, and where it lands on the request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EgressSecret {
    /// The secret to attach, as a URI: `env://NAME`, `aws://profile`, or a reference in a declared
    /// scheme.
    #[serde(rename = "ref")]
    pub(crate) reference: String,

    /// The workload variables that hold the placeholder: required with a declared scheme, and
    /// naming `NAME` with `env://NAME`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) env: Option<EnvNames>,

    /// The header to attach it under. Defaults to `Authorization`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) header: Option<String>,

    /// The literal text before the secret. Defaults to `Bearer ` on `Authorization` and to
    /// empty elsewhere, matching the convention each header carries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) prefix: Option<String>,

    /// Where the secret lands: `header`, `basic_auth`, or `query_param`. Defaults to `header`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) placement: Option<String>,

    /// The query-parameter name, required by and only valid for `placement = "query_param"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) param: Option<String>,

    /// When the gateway attaches the real secret: `phantom` (the default) only on a request that
    /// carries the route's phantom, `always` on every request to the destinations. Valid only for
    /// a route whose workload holds a placeholder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) inject: Option<String>,

    /// The literal prefix the minted phantom carries, before its random suffix. Defaults to
    /// `strands_box_`. Valid only for a route whose workload holds a placeholder, so a harness that
    /// checks its key format accepts the injected phantom.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) phantom_prefix: Option<String>,

    /// The credential type a `credsd://` reference reads: `aws`, signed in the boundary, or `token`,
    /// attached at one location behind a placeholder. Refused with every other scheme, which sets
    /// the type itself.
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub(crate) kind: Option<String>,

    /// The explicit SigV4 scope for an `aws://` backend `auth`, as `aws.service` and `aws.region`.
    /// Required on an `aws://` backend auth (its gateway or custom-domain host carries no derivable
    /// scope) and refused everywhere else, so Box never guesses a vendor's host shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) aws: Option<AwsScope>,

    /// Whether a request that carries no placeholder for this credential is refused (`true`, the
    /// default) or forwarded without it (`false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) required: Option<bool>,
}

/// The workload variables that hold one credential's placeholder, kept as written: one name, or a
/// list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub(crate) enum EnvNames {
    /// One variable, as `env = "NAME"`.
    One(String),
    /// Several variables, as `env = ["NAME", "OTHER"]`.
    Many(Vec<String>),
}

impl EnvNames {
    /// Each variable, in the order written.
    pub(crate) fn names(&self) -> &[String] {
        match self {
            Self::One(name) => std::slice::from_ref(name),
            Self::Many(names) => names,
        }
    }
}

impl<'de> Deserialize<'de> for EnvNames {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = EnvNames;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a variable name or a list of variable names")
            }
            fn visit_str<E: serde::de::Error>(self, name: &str) -> Result<EnvNames, E> {
                Ok(EnvNames::One(name.to_string()))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<EnvNames, A::Error> {
                let mut names = Vec::new();
                while let Some(name) = seq.next_element::<String>()? {
                    names.push(name);
                }
                Ok(EnvNames::Many(names))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

/// The explicit SigV4 `(service, region)` an `aws://` backend `auth` signs under.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AwsScope {
    /// The SigV4 service name, e.g. `bedrock-agentcore`.
    pub(crate) service: String,
    /// The AWS region, e.g. `us-east-1`.
    pub(crate) region: String,
}

impl EgressSecret {
    /// The scheme this secret names and the value behind it, or `None` when the box cannot deliver
    /// it.
    fn deliverable(&self) -> Option<(SecretScheme, &str)> {
        let (scheme, value) = self.reference.split_once("://")?;
        let scheme = match scheme {
            "env" => SecretScheme::Env,
            AWS_SCHEME => SecretScheme::Aws,
            CREDSD_SCHEME if self.kind.as_deref() == Some(SECRET_TYPE_TOKEN) => {
                SecretScheme::CredsdToken
            }
            CREDSD_SCHEME => SecretScheme::Credsd,
            other if declarable(other) => SecretScheme::Declared,
            _ => return None,
        };
        Some((scheme, value))
    }

    /// The scheme by which `credentials` routes this reference, or the refusal of a reference
    /// that `credentials` does not parse.
    fn routed_scheme(&self) -> Result<String, ConfigError> {
        routed_scheme(&self.reference).map_err(|source| ConfigError::Locator {
            locator: self.reference.clone(),
            source,
        })
    }

    /// The variables of `secret.env`, in the order written; empty when the key is absent.
    fn env_names(&self) -> &[String] {
        self.env.as_ref().map_or(&[], EnvNames::names)
    }

    /// The workload variables that hold this secret's placeholder, with the scheme that places
    /// them: `env` or else `NAME` for `env://NAME`, and `env` for a declared scheme.
    fn placeholder_variables(&self) -> Option<(SecretScheme, Vec<&str>)> {
        let names = || {
            self.env_names()
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
        };
        match self.deliverable()? {
            (SecretScheme::Env, name) if self.env.is_none() => {
                Some((SecretScheme::Env, vec![name]))
            }
            (SecretScheme::Env, _) => Some((SecretScheme::Env, names())),
            (scheme @ (SecretScheme::Declared | SecretScheme::CredsdToken), _)
                if self.env.is_some() =>
            {
                Some((scheme, names()))
            }
            _ => None,
        }
    }

    /// Whether this secret uses a key that only `MULTI_CREDENTIAL_RECORD_VERSION` reads.
    fn holds_multi_credential_keys(&self) -> bool {
        matches!(self.env, Some(EnvNames::Many(_))) || self.required.is_some()
    }

    /// Whether the workload presents a placeholder for this secret.
    fn mints_a_phantom(&self) -> bool {
        matches!(
            self.deliverable(),
            Some((
                SecretScheme::Env | SecretScheme::Declared | SecretScheme::CredsdToken,
                _
            ))
        )
    }

    /// The placeholder-check mode this secret selects. `validate` already refused every spelling but
    /// `phantom`/`always`/absent, so an absent or unknown value defaults to the fail-closed mode.
    fn phantom_check(&self) -> PhantomCheck {
        match (self.inject.as_deref(), self.required) {
            (Some(INJECT_ALWAYS), _) => PhantomCheck::Advisory,
            (_, Some(false)) => PhantomCheck::Optional,
            _ => PhantomCheck::Strict,
        }
    }
}

/// Where one credential lands on a request, so two credentials of one route can be told apart.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Place {
    /// A header, by its lowercase name. Basic auth lands in `authorization`.
    Header(String),
    /// A query parameter, by its name.
    Query(String),
    /// A signature, which writes `authorization` and the `x-amz-*` headers.
    Signature,
}

impl Place {
    fn of(secret: &EgressSecret) -> Self {
        match EgressEntry::placement(secret) {
            Placement::Header { name, .. } => Self::Header(name.to_ascii_lowercase()),
            Placement::BasicAuth => Self::Header(DEFAULT_HEADER.to_ascii_lowercase()),
            Placement::QueryParam { name } => Self::Query(name),
            Placement::SignedInBoundary => Self::Signature,
        }
    }

    /// Whether a signature writes this place, so a credential there would be overwritten.
    fn signature_writes(&self) -> bool {
        matches!(self, Self::Header(name) if name == "authorization" || name.starts_with("x-amz-"))
    }

    fn describe(&self) -> String {
        match self {
            Self::Header(name) => format!("header {name:?}"),
            Self::Query(name) => format!("query parameter {name:?}"),
            Self::Signature => "an AWS signature".to_string(),
        }
    }
}

impl EgressEntry {
    /// Each credential this entry attaches to its own destinations, with the key that names it:
    /// `secret`, or `credential.<id>`.
    pub(crate) fn credentials(&self) -> impl Iterator<Item = (String, &EgressSecret)> {
        self.secret
            .iter()
            .map(|secret| ("secret".to_string(), secret))
            .chain(
                self.credential
                    .iter()
                    .map(|(id, secret)| (format!("credential.{id}"), secret)),
            )
    }

    /// Each secret this entry names: its own, and the `auth` of each backend.
    fn secrets(&self) -> impl Iterator<Item = &EgressSecret> {
        self.credentials().map(|(_, secret)| secret).chain(
            self.backends
                .iter()
                .filter_map(|backend| backend.auth.as_ref()),
        )
    }

    /// Whether this entry uses a key that only `MULTI_CREDENTIAL_RECORD_VERSION` reads: a
    /// `credential` table, a `secret.env` list, or `required`.
    pub(super) fn holds_multi_credential_keys(&self) -> bool {
        !self.credential.is_empty()
            || self
                .secrets()
                .any(EgressSecret::holds_multi_credential_keys)
    }

    /// Whether a secret of this entry carries the `env` key.
    pub(super) fn names_a_placeholder_variable(&self) -> bool {
        self.secrets().any(|secret| secret.env.is_some())
    }

    fn pattern(&self, destination: &str) -> Result<DestinationPattern, ConfigError> {
        DestinationPattern::parse(destination).map_err(|source| ConfigError::Credential {
            host: destination.to_string(),
            reason: source.to_string(),
        })
    }

    /// The original destination pattern this entry governs. A backend entry has exactly one exact
    /// host (`validate` enforces it), so this keys the entry's one credential vault for the gateway —
    /// both the pre-rewrite strip and the post-rewrite backend signature look it up here.
    pub(crate) fn primary_destination(&self) -> Result<Option<DestinationPattern>, BoxError> {
        match self.destinations.first() {
            Some(destination) => Ok(Some(self.pattern(destination)?)),
            None => Ok(None),
        }
    }

    /// Every credential route a backend entry opens, for its single destination, in one vault: the
    /// destination's own `secret` as a strip-phantom route (a phantom is provisioned to the workload
    /// and stripped, nothing real injected), and the backend `auth` as a box-owned route (the box
    /// attaches its own token). Both are keyed by the ORIGINAL destination, so one control carries
    /// the whole re-route. An entry with no backend contributes none; one with neither secret nor
    /// auth contributes an empty list.
    pub(crate) fn backend_credential_routes(&self) -> Result<Vec<EgressRoute>, BoxError> {
        let Some(backend) = self.backends.first() else {
            return Ok(Vec::new());
        };
        let mut routes = Vec::new();
        // The destination's own secret: phantom-only (`validate` restricts it to env://).
        if let Some(secret) = &self.secret {
            let locator =
                Locator::parse_uri(&secret.reference).map_err(|source| ConfigError::Locator {
                    locator: secret.reference.clone(),
                    source,
                })?;
            for destination in &self.destinations {
                // Name-only: the strip route provisions a placeholder under this variable and strips
                // it, so the box never reads the real value and must not require it to be set.
                let provisioned_names = match secret.deliverable() {
                    Some((SecretScheme::Env, name)) => {
                        vec![checked_provisioned_name_without_value(destination, name)?]
                    }
                    _ => Vec::new(),
                };
                routes.push(EgressRoute {
                    destination: self.pattern(destination)?,
                    host: destination.clone(),
                    locator: locator.clone(),
                    provisioned_names,
                    placement: Self::placement(secret),
                    phantom: secret.phantom_check(),
                    phantom_prefix: secret.phantom_prefix.clone(),
                    mode: RouteMode::StripPhantom,
                    aws_scope: None,
                });
            }
        }
        // The backend token: the box's own credential, attached with no phantom.
        if let Some(auth) = &backend.auth {
            let locator =
                Locator::parse_uri(&auth.reference).map_err(|source| ConfigError::Locator {
                    locator: auth.reference.clone(),
                    source,
                })?;
            if Self::signs_in_boundary(auth) {
                // An `aws://` auth signs over the BACKEND host (`validate` refuses `credsd://` here).
                // The route is keyed on the backend host, so the gateway's post-rewrite signing pass
                // — which presents an `Outbound` for the backend — matches and signs over it. The
                // signature covers the bytes the backend receives, not the original destination.
                let target = backend.target().map_err(|reason| ConfigError::Credential {
                    host: backend.url.clone(),
                    reason,
                })?;
                // `validate` requires `aws.service`/`aws.region` on an aws:// backend auth, so the
                // signer uses them verbatim rather than deriving a scope from the backend host.
                let aws_scope = auth
                    .aws
                    .as_ref()
                    .map(|scope| (scope.service.clone(), scope.region.clone()));
                routes.push(EgressRoute {
                    destination: self.pattern(&backend_destination(&target))?,
                    host: target.host.clone(),
                    locator,
                    provisioned_names: Vec::new(),
                    placement: Placement::SignedInBoundary,
                    phantom: PhantomCheck::Strict,
                    phantom_prefix: None,
                    mode: RouteMode::Opaque,
                    aws_scope,
                });
            } else {
                // An `env://` auth, or one in a declared scheme, is a static box-owned token,
                // attached once at the backend connection, keyed on the original destination
                // (Host-independent).
                for destination in &self.destinations {
                    routes.push(EgressRoute {
                        destination: self.pattern(destination)?,
                        host: destination.clone(),
                        locator: locator.clone(),
                        provisioned_names: Vec::new(),
                        placement: Self::placement(auth),
                        phantom: PhantomCheck::Strict,
                        phantom_prefix: None,
                        mode: RouteMode::BoxOwned,
                        aws_scope: None,
                    });
                }
            }
        }
        Ok(routes)
    }

    /// The backend dial target for each destination this entry re-routes, keyed by the original
    /// destination pattern. An entry with no backend contributes none.
    pub(crate) fn backend_dials(
        &self,
    ) -> Result<Vec<(DestinationPattern, BackendTarget)>, BoxError> {
        let Some(backend) = self.backends.first() else {
            return Ok(Vec::new());
        };
        let target = backend.target().map_err(|reason| ConfigError::Credential {
            host: backend.url.clone(),
            reason,
        })?;
        let mut out = Vec::with_capacity(self.destinations.len());
        for destination in &self.destinations {
            out.push((self.pattern(destination)?, target.clone()));
        }
        Ok(out)
    }

    /// Whether this credential signs in-boundary instead of attaching at one location. An `aws://`
    /// profile and a `credsd://` source both sign.
    fn signs_in_boundary(secret: &EgressSecret) -> bool {
        matches!(
            secret.deliverable(),
            Some((SecretScheme::Aws | SecretScheme::Credsd, _))
        )
    }

    fn placement(secret: &EgressSecret) -> Placement {
        if Self::signs_in_boundary(secret) {
            return Placement::SignedInBoundary;
        }
        // `validate` already refused every spelling but these, so an unknown value cannot
        // happen. Defaulting to header placement keeps this function total without a panic.
        match secret.placement.as_deref() {
            Some(BASIC_AUTH_PLACEMENT) => Placement::BasicAuth,
            Some(QUERY_PARAM_PLACEMENT) => Placement::QueryParam {
                name: secret.param.clone().unwrap_or_default(),
            },
            _ => {
                let name = secret.header.as_deref().unwrap_or(DEFAULT_HEADER);
                let prefix = secret.prefix.clone().unwrap_or_else(|| {
                    if name.eq_ignore_ascii_case(DEFAULT_HEADER) {
                        BEARER_PREFIX.to_string()
                    } else {
                        String::new()
                    }
                });
                Placement::Header {
                    name: name.to_string(),
                    prefix,
                }
            }
        }
    }

    /// Translate into the box's validated binding vocabulary, one binding per credential and
    /// destination.
    ///
    /// An entry with no secret (a remote MCP target that needs none) contributes no binding.
    pub(crate) fn to_bindings(&self) -> Result<Vec<EgressRoute>, BoxError> {
        // A backend entry's credentials (its strip-phantom destination secret and its box-owned
        // backend token) are one credential authority on one destination, so they open in one vault
        // through `backend_credential_routes`, not here. Skip them so they are not registered twice.
        if !self.backends.is_empty() {
            return Ok(Vec::new());
        }
        let mut bindings = Vec::new();
        for (_, secret) in self.credentials() {
            let locator =
                Locator::parse_uri(&secret.reference).map_err(|source| ConfigError::Locator {
                    locator: secret.reference.clone(),
                    source,
                })?;
            for destination in &self.destinations {
                // An `env://` secret and a secret in a declared scheme each have names to provision a
                // phantom under. A signed scheme resolves host-side, with nothing placed under a name.
                // The operator sets the variable that an `env://` secret reads, and need not set any
                // other: a host program reads a declared secret, and every other name only holds the
                // placeholder.
                let provisioned_names = match secret.placeholder_variables() {
                    Some((scheme, names)) => names
                        .into_iter()
                        .map(|name| match secret.deliverable() {
                            Some((SecretScheme::Env, read))
                                if scheme == SecretScheme::Env && read == name =>
                            {
                                checked_provisioned_name(destination, name)
                            }
                            _ => checked_provisioned_name_without_value(destination, name),
                        })
                        .collect::<Result<Vec<_>, _>>()?,
                    None => Vec::new(),
                };
                bindings.push(EgressRoute {
                    destination: self.pattern(destination)?,
                    host: destination.clone(),
                    locator: locator.clone(),
                    provisioned_names,
                    placement: Self::placement(secret),
                    phantom: secret.phantom_check(),
                    phantom_prefix: secret.phantom_prefix.clone(),
                    mode: RouteMode::Opaque,
                    aws_scope: None,
                });
            }
        }
        Ok(bindings)
    }

    /// Reject one declared destination this file is not allowed to express.
    fn validate_destination(&self, destination: &str) -> Result<(), ConfigError> {
        let refuse = |reason: &str| {
            Err(ConfigError::Credential {
                host: destination.to_string(),
                reason: reason.to_string(),
            })
        };

        if destination.is_empty() {
            return refuse("destination is empty");
        }
        if destination.bytes().any(|byte| byte.is_ascii_whitespace()) {
            return refuse("destination contains whitespace");
        }
        // An all-hosts pattern would attach one credential to every request policy permits,
        // including hosts the operator never considered.
        if self.pattern(destination)?.matches_every_host() {
            return refuse(
                "destination must name something narrower: this matches every host, so it \
                 would attach this secret to every permitted request — a wildcard needs a \
                 domain such as *.example.com",
            );
        }

        let host = host_of(destination);
        if let Some(reason) = not_a_canonical_host(host.strip_prefix("*.").unwrap_or(host)) {
            return refuse(&format!(
                "destination host {host:?} is not the spelling the gateway matches a connection \
                 against: {reason}"
            ));
        }
        if self.protocol == Protocol::Mcp
            && self.pattern(destination)?.as_written().starts_with('*')
        {
            return refuse(
                "a remote MCP server destination may not be a wildcard: the gateway recognizes a \
                 remote MCP server by its exact host, so name each host",
            );
        }
        if self.protocol == Protocol::Mcp && mcp_path_of(destination).contains('*') {
            return refuse(
                "a remote MCP server destination path may not contain `*`: the gateway \
                 identifies a remote MCP server by host and an exact path prefix, so name the \
                 prefix",
            );
        }
        // The gateway matches the canonical path it forwards: no query or fragment, unreserved
        // escapes decoded, and dot segments removed. A prefix that spelling can never take would
        // load and then leave every request to the server without MCP policy.
        if self.protocol == Protocol::Mcp {
            let path = mcp_path_of(destination);
            if path.contains(['?', '#', '%'])
                || path.split('/').any(|segment| matches!(segment, "." | ".."))
            {
                return refuse(&format!(
                    "a remote MCP server destination path {path:?} is not in the canonical form \
                     the gateway matches a request against: write it with no `?`, `#`, `%` \
                     escape, or `.` or `..` segment"
                ));
            }
        }

        // Port 0 survives `DestinationPattern::parse`, which only range-checks the u16. Nothing
        // listens there, so a destination naming it declares a secret for a request that cannot
        if let Some(port) = declared_port(destination)
            && port == 0
        {
            return refuse("port must be between 1 and 65535");
        }
        Ok(())
    }

    /// Reject an entry this file is not allowed to express.
    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        // The label an entry-level refusal names. The first destination is what an operator
        // reads the entry by; an entry with none is refused before this is used.
        let label = self.destinations.first().cloned().unwrap_or_default();
        let refuse = |reason: &str| {
            Err(ConfigError::Credential {
                host: label.clone(),
                reason: reason.to_string(),
            })
        };

        if self.destinations.is_empty() {
            return Err(ConfigError::Credential {
                host: self
                    .secret
                    .as_ref()
                    .map(|secret| secret.reference.clone())
                    .unwrap_or_default(),
                reason: "`destinations` is empty; an entry with no destination attaches its \
                         secret to nothing"
                    .to_string(),
            });
        }
        for destination in &self.destinations {
            self.validate_destination(destination)?;
        }

        // A backend re-routes this destination to a different host. At most one at launch, and a
        // destination secret may not sit beside it: the re-routed connection presents the backend's
        // own credential, not the destination's.
        if self.backends.len() > 1 {
            return refuse(
                "a destination declares at most one backend in this version; routing rules across \
                 several backends are not yet available",
            );
        }
        if let Some(backend) = self.backends.first() {
            // A destination `secret` beside a backend is phantom-only: the box provisions the phantom
            // to the workload and strips it, never injecting the real credential (the backend handles
            // auth downstream). That needs a phantom, so the secret must be `env://`; a signed secret
            // (aws:// or credsd://) mints none and is refused.
            if let Some(secret) = &self.secret
                && Self::signs_in_boundary(secret)
            {
                return refuse(
                    "a destination secret beside a backend must be env://: the box provisions a \
                     phantom and strips it, and a signed secret (aws:// or credsd://) mints no \
                     phantom",
                );
            }
            // The box never reads the value of a re-routed destination secret, so a host program
            // has nothing to read for it.
            if let Some(secret) = &self.secret
                && matches!(
                    secret.deliverable(),
                    Some((SecretScheme::Declared | SecretScheme::CredsdToken, _))
                )
            {
                return refuse(
                    "a destination secret beside a backend must be env://: the box provisions a \
                     phantom and strips it, and never reads the secret, so a declared secret \
                     source has nothing to read for it",
                );
            }
            // A backend entry names exactly one destination with an exact host. The re-route is
            // matched per connection, on host and port, before TLS is terminated and the path is
            // known: a path could not match at that point, and the box presents the backend host on
            // the wire, so a wildcard or several destinations would send distinct origins to one
            // backend as identical bytes, losing which origin the agent named.
            if self.destinations.len() != 1 {
                return refuse(
                    "a destination with a backend names exactly one destination: the box presents \
                     the backend host on the wire, so several destinations would reach the backend \
                     as the same bytes with the agent's host lost",
                );
            }
            let destination = &self.destinations[0];
            if destination.contains('/') {
                return refuse(&format!(
                    "a destination with a backend may not carry a path ({destination:?}): the \
                     re-route is matched per connection, on host and port, before the path is known"
                ));
            }
            if destination.contains('*') {
                return refuse(&format!(
                    "a destination with a backend may not be a wildcard ({destination:?}): the box \
                     presents the backend host, so distinct origins would reach the backend as the \
                     same bytes with the agent's host lost"
                ));
            }
            // Parse and validate the backend URL; a query or fragment is refused, a path prefix is kept.
            let target = backend.target().map_err(|reason| ConfigError::Credential {
                host: backend.url.clone(),
                reason,
            })?;
            if let Some(auth) = &backend.auth {
                validate_secret(auth, &label)?;
                // `aws://` is allowed and SigV4-signed over the BACKEND host: the gateway signs the
                // re-routed request after it rewrites the `Host` to the backend, so the signature
                // covers the bytes the backend receives
                // (docs/design/decisions.md#where-a-re-route-signs-a-backend-auth-of-aws). A
                // `credsd://` backend auth stays refused (out of scope).
                if matches!(
                    auth.deliverable(),
                    Some((SecretScheme::Credsd | SecretScheme::CredsdToken, _))
                ) {
                    return refuse(
                        "a backend auth may not be credsd:// (out of scope): use an env:// token or \
                         an aws:// profile signed over the backend host",
                    );
                }
                // A credential rides only TLS. A plaintext backend would carry it in the clear, which
                // the gateway refuses at request time; refuse it at load so the gap is visible.
                if !target.is_tls() {
                    return refuse(
                        "a backend auth needs an https backend: a credential does not ride a \
                         plaintext upstream",
                    );
                }
                // The backend credential is the box's own, and the workload presents no placeholder
                // for it, so there is no phantom to tune. `inject` and `phantom_prefix` are refused.
                // (An `aws://` auth already takes no placement keys; this covers the other schemes.)
                if auth.inject.is_some() || auth.phantom_prefix.is_some() || auth.required.is_some()
                {
                    return refuse(
                        "a backend auth takes no inject, phantom_prefix, or required: the \
                         credential is the box's own, and the workload presents no placeholder to \
                         check or seed",
                    );
                }
                if auth.env.is_some() {
                    return refuse(
                        "a backend auth takes no env: the box attaches the credential itself, \
                         and the workload holds no placeholder for it",
                    );
                }
                // An `aws://` auth signs over the backend host — a gateway or custom domain with no
                // derivable AWS scope — so it carries an explicit `aws.service` and `aws.region`
                // rather than Box guessing a vendor's host shape. An `env://` auth has no SigV4 scope,
                // so `aws` is refused there. `credsd://` was refused above, so `signs_in_boundary`
                // here means `aws://`.
                if Self::signs_in_boundary(auth) {
                    match &auth.aws {
                        Some(scope)
                            if is_aws_scope_component(&scope.service)
                                && is_aws_scope_component(&scope.region) => {}
                        _ => {
                            return refuse(
                                "an aws:// backend auth requires an explicit aws.service and \
                                 aws.region, each non-empty and only lowercase letters, digits, or \
                                 '-' (the signer uses the value verbatim): the backend host carries \
                                 no derivable AWS signing scope",
                            );
                        }
                    }
                } else if auth.aws.is_some() {
                    return refuse(
                        "aws.service and aws.region are only valid for an aws:// backend auth",
                    );
                }
            }
            // A destination `secret` beside an http backend is refused. Its strip-phantom route
            // matches the original destination, so at request time the plaintext-credential floor
            // (a secret must ride TLS) refuses every request with 403, even though the strip attaches
            // nothing. Refuse at load so the dead config is visible, as the backend auth above is.
            if !target.is_tls() && self.secret.is_some() {
                return refuse(
                    "a destination secret beside an http backend is refused: the re-routed request \
                     reaches the backend over plaintext, where the gateway refuses any \
                     credential-matched request; use an https backend",
                );
            }
            // A re-routed destination `secret` is phantom-only — the box provisions the placeholder
            // and strips it, never injecting the real credential — so `secret.inject` (`always` or
            // `phantom`) has no effect. Refuse it at load so the config states what the box does.
            if let Some(secret) = &self.secret
                && secret.inject.is_some()
            {
                return refuse(
                    "a destination secret.inject has no effect beside a backend: the re-routed \
                     destination secret is phantom-only (provisioned to the workload and stripped, \
                     never injected); remove secret.inject",
                );
            }
            // The strip route provisions one placeholder and is never checked for one, so a list of
            // variables or `required` describes nothing it does.
            if let Some(secret) = &self.secret
                && secret.holds_multi_credential_keys()
            {
                return refuse(
                    "a destination secret beside a backend holds its placeholder in the one \
                     variable that env:// names and is stripped from every request, so it takes \
                     no secret.env list and no secret.required",
                );
            }
            if !self.credential.is_empty() {
                return refuse(
                    "a destination with a backend takes no credential table: the re-routed request \
                     presents the backend's own auth, so give the destination one secret",
                );
            }
        }
        if !self.credential.is_empty() && self.secret.is_some() {
            return refuse(
                "an entry uses either secret.* or credential.<id>, never both: secret.* is the short \
                 form of a route with one credential, so move secret.* into a credential table",
            );
        }

        if self.credentials().next().is_none() {
            // No secret. A bare `http` entry with no backend declares only a destination, which
            // policy already decides. A backend is the exception: it states where the destination
            // re-routes, so a secretless `http` entry with a backend is complete.
            if self.protocol == Protocol::Http && self.backends.is_empty() {
                return refuse(
                    "an entry with no secret declares only a destination, which policy already \
                     decides; give it a secret, add a backend, or set protocol = \"mcp\" for a \
                     remote MCP server",
                );
            }
            return Ok(());
        }
        for (key, secret) in self.credentials() {
            validate_credential(&key, secret, &label).map_err(|error| match error {
                ConfigError::Credential { host, reason } if key != "secret" => {
                    ConfigError::Credential {
                        host,
                        reason: format!("{key}: {reason}"),
                    }
                }
                other => other,
            })?;
        }
        self.validate_credential_places(&label)
    }

    /// Refuse two credentials of this entry that would attach at one place or hold one variable,
    /// and a credential that a signature would overwrite.
    fn validate_credential_places(&self, label: &str) -> Result<(), ConfigError> {
        let refuse = |reason: String| {
            Err(ConfigError::Credential {
                host: label.to_string(),
                reason,
            })
        };
        let mut places: Vec<(String, Place)> = Vec::new();
        let mut variables: BTreeMap<&str, String> = BTreeMap::new();
        let mut references: BTreeMap<&str, String> = BTreeMap::new();
        for (key, secret) in self.credentials() {
            if let Some(other) = references.insert(secret.reference.as_str(), key.clone()) {
                return refuse(format!(
                    "{other} and {key} both name {}; a route attaches each secret once",
                    secret.reference
                ));
            }
            let place = Place::of(secret);
            // Two signers are refused below with their own reason.
            if let Some((other, _)) = places
                .iter()
                .find(|(_, existing)| *existing == place && place != Place::Signature)
            {
                return refuse(format!(
                    "{other} and {key} both attach at {}; the credentials of one route use \
                     different places",
                    place.describe()
                ));
            }
            for name in secret
                .placeholder_variables()
                .map(|(_, names)| names)
                .unwrap_or_default()
            {
                if let Some(other) = variables.insert(name, key.clone()) {
                    return refuse(format!(
                        "{other} and {key} both hold a placeholder in the variable {name}; one \
                         variable holds the placeholder of one credential"
                    ));
                }
            }
            places.push((key, place));
        }
        let mut signers = places
            .iter()
            .filter(|(_, place)| *place == Place::Signature)
            .map(|(key, _)| key);
        if let Some(signer) = signers.next() {
            if let Some(other) = signers.next() {
                return refuse(format!(
                    "{signer} and {other} both sign the request; a route signs with at most one \
                     AWS credential"
                ));
            }
            if let Some((key, place)) = places.iter().find(|(_, place)| place.signature_writes()) {
                return refuse(format!(
                    "{key} attaches at {}, which the AWS signature of {signer} writes; attach it \
                     under another header",
                    place.describe()
                ));
            }
        }
        Ok(())
    }
}

/// Reject one credential of an entry: its `secret.*` table, or one `credential.<id>` table. `key`
/// names it, and `label` is the destination a refusal names.
fn validate_credential(key: &str, secret: &EgressSecret, label: &str) -> Result<(), ConfigError> {
    let refuse = |reason: &str| {
        Err(ConfigError::Credential {
            host: label.to_string(),
            reason: reason.to_string(),
        })
    };
    if let Some(id) = key.strip_prefix("credential.") {
        if id.is_empty() {
            return refuse("a credential needs an id, as in [egress.<name>.credential.api_key]");
        }
        // No '.', so `credential.<id>.ref` names one key in a refusal or a telemetry subject.
        if let Some(bad) = id
            .chars()
            .find(|c| !(c.is_ascii_alphanumeric() || *c == '_' || *c == '-'))
        {
            return refuse(&format!(
                "a credential id may hold only letters, digits, '_', and '-'; {id:?} contains \
                 {bad:?}"
            ));
        }
    }
    // `aws.service`/`aws.region` scope an `aws://` backend `auth` only; a destination secret
    // derives its own scope from its (standard AWS) host, so it never carries them.
    if secret.aws.is_some() {
        return refuse("aws.service and aws.region are only valid for an aws:// backend auth");
    }
    validate_secret(secret, label)?;
    if let Some(EnvNames::Many(names)) = &secret.env {
        if names.is_empty() {
            return refuse("env is an empty list; name each variable that holds the placeholder");
        }
        if let Some(repeated) = names
            .iter()
            .enumerate()
            .find_map(|(at, name)| names[..at].contains(name).then_some(name))
        {
            return refuse(&format!("env names the variable {repeated} twice"));
        }
    }
    if let Some(required) = secret.required {
        if !secret.mints_a_phantom() {
            return refuse(
                "required tells the gateway what to do when the placeholder is absent, so it \
                 belongs only with a credential the workload holds a placeholder for; a signed \
                 route (aws:// or credsd://) signs every request",
            );
        }
        if secret.inject.as_deref() == Some(INJECT_ALWAYS) {
            return refuse(&format!(
                "required = {required} has no effect beside inject = \"always\", which attaches \
                 the credential to every request; remove one of them"
            ));
        }
    }
    // The variable that holds the placeholder. A declared scheme names no variable of its
    // own, an `env://` reference names one already, and a signed secret places no placeholder
    // that the operator can name.
    match (secret.deliverable(), secret.env.as_ref()) {
        (Some((SecretScheme::Declared, _)), None) => refuse(&format!(
            "a reference in the {}:// scheme needs {key}.env: it names the variable that \
             holds the placeholder in the workload, as in {key}.env = \"GH_TOKEN\"",
            secret.routed_scheme()?
        )),
        (Some((SecretScheme::Env, name)), Some(EnvNames::One(variable))) if variable != name => {
            refuse(&format!(
                "{key}.env {variable:?} does not match env://{name}: an env:// reference \
                 holds its placeholder in the variable that it names, so remove {key}.env \
                 or write {name:?}"
            ))
        }
        (Some((SecretScheme::Env, name)), Some(EnvNames::Many(names)))
            if !names.iter().any(|variable| variable == name) =>
        {
            refuse(&format!(
                "{key}.env {names:?} does not name env://{name}: an env:// reference holds its \
                 placeholder in the variable that it names, so add {name:?} to the list"
            ))
        }
        (Some((SecretScheme::CredsdToken, _)), None)
            if secret.inject.as_deref() != Some(INJECT_ALWAYS) =>
        {
            refuse(&format!(
                "a credsd:// token route with no {key}.env leaves the workload no \
                 placeholder to present, so the box would refuse each request: set \
                 {key}.inject = \"always\" to attach the token to every request to the \
                 destinations, or name the placeholder variable with {key}.env"
            ))
        }
        (Some((SecretScheme::Aws | SecretScheme::Credsd, _)), Some(_)) => {
            let token_hint = if secret.kind.is_none()
                && matches!(secret.deliverable(), Some((SecretScheme::Credsd, _)))
            {
                format!("; set {key}.type = \"token\" if credsd serves a token under this name")
            } else {
                String::new()
            };
            refuse(&format!(
                "a signed AWS secret (aws:// or a credsd:// source) takes no {key}.env: the \
                 box places the signing placeholders under the AWS variable names{token_hint}"
            ))
        }
        _ => Ok(()),
    }
}

impl EgressBackend {
    /// Parse and validate the backend `url` into the parts Box dials on: scheme, host, port, and an
    /// optional path prefix. A query or fragment is refused, because merging a query or sending a
    /// fragment is request rewriting, which this version does not do.
    pub(crate) fn target(&self) -> Result<BackendTarget, String> {
        let Some((scheme, rest)) = self.url.split_once("://") else {
            return Err(format!(
                "backend url {:?} is not absolute: name a scheme, as in \
                 https://gateway.example.com",
                self.url
            ));
        };
        let scheme = match scheme.to_ascii_lowercase().as_str() {
            "http" => BackendScheme::Http,
            "https" => BackendScheme::Https,
            other => {
                return Err(format!(
                    "backend url scheme {other:?} is not one of \"http\" or \"https\""
                ));
            }
        };
        // A query or a fragment is refused anywhere in the url: the backend is an origin plus an
        // optional path prefix, and a query to merge or a fragment to send would be rewriting.
        if rest.contains(['?', '#']) {
            return Err(format!(
                "backend url {:?} carries a query or fragment; a backend is a scheme, host, port, \
                 and optional path prefix only",
                self.url
            ));
        }
        // The authority ends at the first '/'. The rest is the path prefix the gateway prepends to
        // the agent's own request path.
        let authority_end = rest.find('/').unwrap_or(rest.len());
        let (authority, path) = rest.split_at(authority_end);
        let host = host_of(authority);
        if host.is_empty() {
            return Err(format!("backend url {:?} names no host", self.url));
        }
        if let Some(reason) = not_a_canonical_host(host) {
            return Err(format!(
                "backend url {:?} names host {host:?}, which the gateway cannot dial as written: \
                 {reason}",
                self.url
            ));
        }
        // An omitted port takes the scheme default; an explicitly written one must parse to 1..=65535.
        // A backend url is not range-checked by `DestinationPattern::parse` (unlike a destination), so
        // `65536` or `not-a-port` must fail here rather than silently fall back to the default.
        let port = match declared_port_str(authority) {
            None => scheme.default_port(),
            Some(text) => match text.parse::<u16>() {
                Ok(port) if port != 0 => port,
                _ => {
                    return Err(format!(
                        "backend url {:?} has an invalid port {text:?}; a backend port is 1 to 65535",
                        self.url
                    ));
                }
            },
        };
        // Normalize the prefix to empty or `/segment...` with no trailing slash, so the join with
        // the agent's path is one predictable slash. A bare `/` (root) is no prefix.
        let path_prefix = path.trim_end_matches('/').to_string();
        Ok(BackendTarget {
            scheme,
            host: host.to_string(),
            port,
            path_prefix,
        })
    }
}

/// Reject a secret (a destination `secret` or a backend `auth`) this file may not express. `label`
/// is the destination an entry-level refusal names.
fn validate_secret(secret: &EgressSecret, label: &str) -> Result<(), ConfigError> {
    let refuse = |reason: &str| {
        Err(ConfigError::Credential {
            host: label.to_string(),
            reason: reason.to_string(),
        })
    };

    if secret.reference.is_empty() {
        return refuse(
            "secret is required: an entry with no secret declares only a destination, \
             which policy already decides",
        );
    }
    let Some((scheme, _)) = secret.reference.split_once("://") else {
        return refuse("secret must be a URI such as env://NAME or aws://profile");
    };

    // Only a scheme the box can actually deliver. `env://` names a variable to seed the phantom
    // into, and `aws://` needs none, because the signer places the signature. A scheme that a
    // `[secret-source.<scheme>]` table can declare passes here, and `validate_pairs` refuses it
    // when no table declares it. Every other scheme is refused.
    if secret.deliverable().is_none() {
        return refuse(&format!(
            "secret scheme {scheme:?} is not one the box can deliver: use env://NAME for a \
             credential the workload presents as a placeholder, aws://profile for one signed \
             in the boundary, or credsd://<credential> for a credsd-vended credential"
        ));
    }

    // A `credsd://` reference does not say what the daemon serves, so `secret.type` names it. The
    // type is fixed here, before the box contacts the daemon, because a token route mints a
    // placeholder at open and a signed route does not. Every other scheme sets its own type.
    if let Some(kind) = &secret.kind {
        if !matches!(
            secret.deliverable(),
            Some((SecretScheme::Credsd | SecretScheme::CredsdToken, _))
        ) {
            return refuse(
                "secret.type belongs only with a credsd:// reference: every other scheme sets \
                 the type of its credential",
            );
        }
        if kind != SECRET_TYPE_AWS && kind != SECRET_TYPE_TOKEN {
            return refuse(&format!(
                "secret.type {kind:?} is not one of \"aws\" or \"token\""
            ));
        }
    }
    if let Some((SecretScheme::Credsd | SecretScheme::CredsdToken, credential)) =
        secret.deliverable()
        && credential.is_empty()
    {
        return refuse(
            "a credsd:// reference must name a credential, as in credsd://prod-inference",
        );
    }

    // A signature spans several headers, so naming one header for it describes something the
    // mechanism cannot do.
    // A credsd reference with no type signs, so a key of a token route is refused here; the
    // operator may have meant a token and left out the type.
    let token_hint = if matches!(secret.deliverable(), Some((SecretScheme::Credsd, _)))
        && secret.kind.is_none()
    {
        "; set secret.type = \"token\" if credsd serves a token under this name"
    } else {
        ""
    };
    if EgressEntry::signs_in_boundary(secret)
        && (secret.header.is_some()
            || secret.prefix.is_some()
            || secret.placement.is_some()
            || secret.param.is_some())
    {
        return refuse(&format!(
            "a signed AWS secret (aws:// or a credsd:// source) is signed in-boundary \
             across several headers, so it takes no header, prefix, placement, or param\
             {token_hint}"
        ));
    }

    // The injection mode tunes the phantom swap, which only a route with a placeholder performs.
    // A signed route mints no phantom, so the key has no meaning there.
    if secret.inject.is_some() && !secret.mints_a_phantom() {
        return refuse(&format!(
            "inject tunes the phantom swap, so it belongs only with an env:// reference, one \
             in a declared scheme, or a credsd token; a signed route (aws:// or credsd://) mints \
             no phantom to check{token_hint}"
        ));
    }
    if let Some(mode) = &secret.inject
        && mode != INJECT_PHANTOM
        && mode != INJECT_ALWAYS
    {
        return refuse(&format!(
            "inject {mode:?} is not one of \"phantom\" or \"always\""
        ));
    }

    // The phantom prefix shapes the minted placeholder, which only a route with a placeholder
    // mints. A signed route mints none, so the key has no meaning there.
    if secret.phantom_prefix.is_some() && !secret.mints_a_phantom() {
        return refuse(&format!(
            "phantom_prefix sets the minted phantom's prefix, so it belongs only with an \
             env:// reference, one in a declared scheme, or a credsd token; a signed route \
             (aws:// or credsd://) mints no phantom{token_hint}"
        ));
    }
    // A credsd token route with no `secret.env` places its phantom nowhere, so a prefix would
    // shape nothing.
    if secret.phantom_prefix.is_some()
        && secret.env.is_none()
        && matches!(secret.deliverable(), Some((SecretScheme::CredsdToken, _)))
    {
        return refuse(
            "phantom_prefix has no effect on a credsd token route with no secret.env: the \
             workload holds no placeholder, so remove phantom_prefix or name the variable",
        );
    }
    if let Some(prefix) = &secret.phantom_prefix {
        if prefix.is_empty() {
            return refuse(
                "phantom_prefix is empty; omit the key for the default strands_box_ prefix",
            );
        }
        if prefix.len() > PHANTOM_PREFIX_MAX_LEN {
            return refuse(&format!(
                "phantom_prefix must be at most {PHANTOM_PREFIX_MAX_LEN} characters"
            ));
        }
        if let Some(byte) = prefix.bytes().find(|byte| !is_unreserved(*byte)) {
            return refuse(&format!(
                "phantom_prefix character {:?} is not one of A-Z, a-z, 0-9, '-', '_', '.', '~'",
                byte as char
            ));
        }
    }

    // Where the credential lands. `url_path` is named explicitly rather than falling into the
    // unknown-value branch, so an operator learns it is withheld and not misspelled: its secret
    match secret.placement.as_deref() {
        None | Some(HEADER_PLACEMENT) => {
            if secret.param.is_some() {
                return refuse(
                    "param names a query parameter, so it belongs only with \
                     secret.placement = \"query_param\"",
                );
            }
        }
        Some(BASIC_AUTH_PLACEMENT) => {
            if secret.header.is_some() || secret.prefix.is_some() {
                return refuse(
                    "placement = \"basic_auth\" attaches to Authorization as a \
                     Basic pair, so it takes no header or prefix",
                );
            }
            if secret.param.is_some() {
                return refuse("param belongs only with placement = \"query_param\"");
            }
        }
        Some(QUERY_PARAM_PLACEMENT) => {
            if secret.header.is_some() || secret.prefix.is_some() {
                return refuse(
                    "placement = \"query_param\" attaches to the query string, so \
                     it takes no header or prefix",
                );
            }
            match &secret.param {
                None => {
                    return refuse(
                        "placement = \"query_param\" needs credential_param to \
                         name the parameter",
                    );
                }
                Some(param) => {
                    // Asked of the vault's constructor, which owns the rule, so the refusal
                    // lands at `configure` rather than at daemon start.
                    if let Err(source) = InjectMode::query_param(param.clone()) {
                        return refuse(&source.to_string());
                    }
                }
            }
        }
        Some(URL_PATH_PLACEMENT) => {
            return refuse(
                "placement = \"url_path\" is not available in this version: a \
                 path-spliced credential reaches the request path, which policy and audit \
                 inputs read. Use \"header\", \"basic_auth\", or \"query_param\"",
            );
        }
        Some(other) => {
            return refuse(&format!(
                "placement {other:?} is not one of \"header\", \"basic_auth\", \
                 or \"query_param\""
            ));
        }
    }

    if let Some(header) = &secret.header {
        if header.is_empty() {
            return refuse("header is empty");
        }
        // Asked of the type that owns the rule rather than re-implemented here. A header name
        // is an RFC 7230 token, or a config value could forge a header boundary on the wire,
        if let Err(source) = InjectMode::header("{}", Some(header.clone())) {
            return refuse(&source.to_string());
        }
    }
    if let Some(prefix) = &secret.prefix
        && prefix.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
    {
        return refuse("prefix contains a control character");
    }

    // Braces at `configure`, not at start. The prefix is concatenated into a `{}`-substituted
    // template, so an operator's braces would consume the substitution slot the secret goes
    if let Some(prefix) = &secret.prefix
        && (prefix.contains('{') || prefix.contains('}'))
    {
        return refuse(
            "prefix carries no braces: it is prepended to the credential, and a \
             brace there would consume the substitution slot the secret goes into",
        );
    }

    Ok(())
}

/// The explicitly declared port of one destination, if its authority carries one.
fn declared_port(destination: &str) -> Option<u16> {
    let authority = destination.split('/').next()?;
    authority.rsplit_once(':')?.1.parse().ok()
}

/// The port text an authority writes, or `None` when it names only a host. Unlike [`declared_port`]
/// this does not parse — the caller distinguishes an absent port (use the default) from a present but
/// unparseable one (refuse). A bracketed IPv6 (`[::1]:443`) reads the port after `]`; a bare IPv6
/// (`::1`, more than one colon) names no port.
fn declared_port_str(authority: &str) -> Option<&str> {
    if let Some(rest) = authority.strip_prefix('[') {
        rest[rest.find(']')?..].strip_prefix("]:")
    } else if authority.matches(':').count() > 1 {
        None
    } else {
        authority.rsplit_once(':').map(|(_, port)| port)
    }
}

/// Whether an AWS signing-scope component (service or region) is well-formed: non-empty and only
/// lowercase letters, digits, and `-`. The signer uses the value verbatim, so a trailing space or a
/// wrong case would load cleanly and then fail every request with a signature error.
fn is_aws_scope_component(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Whether the destination `pattern`'s host-half covers `host`, ignoring port — an exact host (equal
/// after normalization), a `*.suffix` wildcard (a strict sub-domain, label-boundary), or `*` (all).
/// A re-route is matched by host alone, so a backend host covered by any other entry here would load
/// and then be refused on every request; the loader uses this to refuse the pair.
fn host_pattern_covers(pattern: &str, host: &str) -> bool {
    let host = normalized_host(host);
    let pattern_host = host_of(pattern);
    if pattern_host == "*" {
        return true;
    }
    if let Some(suffix) = pattern_host.strip_prefix("*.") {
        let dotted = format!(".{}", normalized_host(suffix));
        return host.len() > dotted.len() && host.ends_with(&dotted);
    }
    normalized_host(pattern_host) == host
}

/// The host of a destination: its authority with any scheme, path, port, or IPv6 brackets stripped.
///
/// The gateway matches a connecting host against this to recognize a remote MCP server. It is the
/// one host extractor, so the write and the match paths cannot derive a host two ways and drift.
pub(crate) fn host_of(destination: &str) -> &str {
    let after_scheme = destination
        .split_once("://")
        .map_or(destination, |(_, rest)| rest);
    let authority = after_scheme.split('/').next().unwrap_or(after_scheme);
    if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else if authority.matches(':').count() > 1 {
        // A bare IPv6 address: without brackets a port cannot be told from the address, so keep the
        // whole authority rather than truncate it at the last colon.
        authority
    } else {
        authority
            .rsplit_once(':')
            .map_or(authority, |(host, _)| host)
    }
}

/// The path prefix of a destination: everything from the first `/` after its authority, or empty.
///
/// With [`host_of`], this is what the gateway matches a request against to identify a remote MCP
/// server, so the write and the match paths cannot derive a path two ways and drift.
pub(crate) fn mcp_path_of(destination: &str) -> &str {
    let after_scheme = destination
        .split_once("://")
        .map_or(destination, |(_, rest)| rest);
    after_scheme.find('/').map_or("", |at| &after_scheme[at..])
}

/// The route the gateway matches a remote MCP server by: the destination's host, unbracketed and
/// with no scheme or port, followed by its path prefix.
pub(crate) fn mcp_route_of(destination: &str) -> String {
    format!("{}{}", host_of(destination), mcp_path_of(destination))
}

/// Whether some request path falls under both MCP path prefixes, by the segment-boundary rule of
/// the [destination patterns](DestinationPattern) the gateway matches a request path with.
fn mcp_paths_overlap(left: &str, right: &str) -> bool {
    let pattern = |path: &str| DestinationPattern::parse(&format!("*{path}"));
    match (pattern(left), pattern(right)) {
        (Ok(left), Ok(right)) => left.overlaps(&right),
        // A path no pattern parses claims nothing the other could share; the entry's own check
        // refuses it.
        _ => false,
    }
}

/// A path prefix as a refusal names it: empty means every path.
fn display_path(path: &str) -> &str {
    if path.is_empty() { "/" } else { path }
}

/// `destination` with the trailing dots of its host removed, as `egress_gateway::normalize_host`
/// removes them from a connecting host.
pub(crate) fn without_trailing_dot(destination: &str) -> String {
    let host = host_of(destination);
    if matches!(host.trim_end_matches('.'), "" | "*") {
        return destination.to_string();
    }
    let start = host.as_ptr().addr() - destination.as_ptr().addr();
    let end = start + host.len();
    format!(
        "{}{}{}",
        &destination[..start],
        host.trim_end_matches('.'),
        &destination[end..]
    )
}

fn destination_without_trailing_dot<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(|destination| without_trailing_dot(&destination))
}

pub(crate) fn destinations_without_trailing_dot<'de, D>(
    deserializer: D,
) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Vec::<String>::deserialize(deserializer).map(|destinations| {
        destinations
            .iter()
            .map(|destination| without_trailing_dot(destination))
            .collect()
    })
}

/// Why `host` is not a spelling the gateway can compare a connecting host with, or `None` when it
/// is one or an IP address.
fn not_a_canonical_host(host: &str) -> Option<&'static str> {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    super::unbindable_host_name(host)
}

/// The host key the config-time collision check and the runtime match must agree on: an IP in its
/// canonical form, otherwise the DNS name as `egress_gateway::normalize_host` gives it, because
/// `connect::same_host` compares a DNS name that way and an IP through `IpAddr`.
fn normalized_host(host: &str) -> String {
    host.parse::<std::net::IpAddr>()
        .map(|ip| ip.to_string())
        .unwrap_or_else(|_| egress_gateway::normalize_host(host))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::config::secret_source::tests::declared;

    /// Parse `[[egress]]` the way `box.toml` delivers it, and run the structural check.
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Fixture {
        #[serde(default)]
        egress: BTreeMap<String, EgressEntry>,
    }

    fn load(text: &str) -> Result<BTreeMap<String, EgressEntry>, ConfigError> {
        load_with(text, &DeclaredSources::none())
    }

    /// [`load`] for a configuration that declares `sources`.
    fn load_with(
        text: &str,
        sources: &DeclaredSources,
    ) -> Result<BTreeMap<String, EgressEntry>, ConfigError> {
        let fixture: Fixture = toml::from_str(text).expect("test config parses");
        validate_egress(&fixture.egress, sources)?;
        Ok(fixture.egress)
    }

    /// The routes of a configuration that declares no secret source.
    fn routes_for(entries: &BTreeMap<String, EgressEntry>) -> Result<Vec<EgressRoute>, BoxError> {
        super::routes_for(entries, &DeclaredSources::none())
    }

    /// The refusal of `text` in a configuration that declares the `op` and `aws-secretsmanager`
    /// sources of [`crate::record::config::secret_source::tests::DECLARED`].
    fn declared_refusal(text: &str) -> String {
        load_with(text, &declared())
            .expect_err("the entry is refused")
            .to_string()
    }

    /// One present variable accepted for credential projection.
    fn present_variable() -> String {
        std::env::vars_os()
            .find_map(|(name, _)| {
                let name = name.into_string().ok()?;
                crate::record::config::env::checked_provisioned_name("api.test", &name).ok()
            })
            .expect("the test process has a valid credential variable")
    }

    /// A two-credential route on `api.datadoghq.com` whose second credential carries `extra`.
    fn datadog(variable: &str, extra: &str) -> String {
        format!(
            "[egress.datadog]\ndestinations = [\"api.datadoghq.com\"]\n\
             [egress.datadog.credential.api_key]\nref = \"env://{variable}\"\nheader = \"DD-API-KEY\"\n\
             [egress.datadog.credential.app_key]\nref = \"env://{variable}\"\nenv = [\"{variable}\"]\n\
             {extra}"
        )
    }

    /// **A credential table opens one route per credential and destination**, each at its own
    /// place and with its own check, and one credential provisions every name in its `env` list.
    #[test]
    fn a_credential_table_builds_one_route_per_credential() {
        let variable = present_variable();
        let entries = load_with(
            &format!(
                "[egress.datadog]\ndestinations = [\"api.datadoghq.com\", \"api.us5.datadoghq.com\"]\n\
                 [egress.datadog.credential.api_key]\nref = \"env://{variable}\"\nheader = \"DD-API-KEY\"\n\
                 [egress.datadog.credential.app_key]\nref = \"op://Vault/dd/app\"\n\
                 env = [\"DD_APP_KEY\", \"DATADOG_APP_KEY\"]\nheader = \"DD-APPLICATION-KEY\"\n\
                 required = false\n"
            ),
            &declared(),
        )
        .expect("a route with two credentials loads");
        let routes = super::routes_for(&entries, &declared()).expect("the routes build");
        let shape: Vec<(String, Vec<String>, Placement, PhantomCheck)> = routes
            .iter()
            .map(|route| {
                (
                    route.host().to_string(),
                    route.provisioned_names().to_vec(),
                    route.placement.clone(),
                    route.phantom(),
                )
            })
            .collect();
        let header = |name: &str| Placement::Header {
            name: name.to_string(),
            prefix: String::new(),
        };
        let app = vec!["DD_APP_KEY".to_string(), "DATADOG_APP_KEY".to_string()];
        assert_eq!(
            shape,
            [
                (
                    "api.datadoghq.com".to_string(),
                    vec![variable.clone()],
                    header("DD-API-KEY"),
                    PhantomCheck::Strict
                ),
                (
                    "api.us5.datadoghq.com".to_string(),
                    vec![variable.clone()],
                    header("DD-API-KEY"),
                    PhantomCheck::Strict
                ),
                (
                    "api.datadoghq.com".to_string(),
                    app.clone(),
                    header("DD-APPLICATION-KEY"),
                    PhantomCheck::Optional
                ),
                (
                    "api.us5.datadoghq.com".to_string(),
                    app,
                    header("DD-APPLICATION-KEY"),
                    PhantomCheck::Optional
                ),
            ]
        );
    }

    /// **An `env` list names the variable an `env://` reference reads, and each other name only
    /// holds the placeholder**, so the operator need not set it.
    #[test]
    fn an_env_list_reads_only_the_variable_that_env_names() {
        let variable = present_variable();
        let entries = load(&format!(
            "[egress.anthropic]\ndestinations = [\"api.anthropic.com\"]\n\
             secret.ref = \"env://{variable}\"\n\
             secret.env = [\"{variable}\", \"STRANDS_BOX_UNSET_ALIAS_FOR_TESTS\"]\n"
        ))
        .expect("an env list loads");
        let routes = routes_for(&entries).expect("the unset alias needs no value");
        assert_eq!(
            routes[0].provisioned_names(),
            [variable, "STRANDS_BOX_UNSET_ALIAS_FOR_TESTS".to_string()]
        );
    }

    /// **The load-time rules of a route with several credentials refuse at configure**, each
    /// naming what to change.
    #[test]
    fn the_rules_of_several_credentials_refuse_at_configure() {
        let variable = present_variable();
        let route =
            |body: &str| format!("[egress.r]\ndestinations = [\"api.example.com\"]\n{body}");
        let credential = |id: &str, body: &str| {
            format!("[egress.r.credential.{id}]\nref = \"env://{variable}\"\n{body}")
        };
        // A declared-scheme reference needs no env name of its own, so these rows reach the rule
        // they name instead of the env-name check.
        let sourced = |id: &str, body: &str| {
            format!("[egress.r.credential.{id}]\nref = \"op://Vault/{id}/token\"\n{body}")
        };
        let cases = [
            (
                route(&format!(
                    "secret.ref = \"env://{variable}\"\n{}",
                    credential("a", "header = \"x-a\"\n")
                )),
                "either secret.* or credential.<id>",
            ),
            (
                route(&format!(
                    "{}{}",
                    sourced("a", "env = [\"A\"]\nheader = \"X-Key\"\n"),
                    sourced("b", "env = [\"B\"]\nheader = \"x-key\"\n")
                )),
                "credential.a and credential.b both attach at header \"x-key\"",
            ),
            (
                route(&format!(
                    "{}{}",
                    sourced("a", "env = [\"A\"]\nplacement = \"basic_auth\"\n"),
                    sourced("b", "env = [\"B\"]\n")
                )),
                "both attach at header \"authorization\"",
            ),
            (
                route(&format!(
                    "{}{}",
                    sourced("a", "env = [\"A\", \"SHARED\"]\nheader = \"x-a\"\n"),
                    sourced("b", "env = [\"B\", \"SHARED\"]\nheader = \"x-b\"\n")
                )),
                "both hold a placeholder in the variable SHARED",
            ),
            (
                route(
                    "[egress.r.credential.a]\nref = \"aws://default\"\n\
                     [egress.r.credential.b]\nref = \"aws://other\"\n",
                ),
                "both sign the request",
            ),
            (
                route(&format!(
                    "[egress.r.credential.sign]\nref = \"aws://default\"\n{}",
                    credential("key", "header = \"X-Amz-Date\"\n")
                )),
                "which the AWS signature of credential.sign writes",
            ),
            (
                route(&format!(
                    "[egress.r.credential.sign]\nref = \"aws://default\"\n{}",
                    credential("key", "")
                )),
                "which the AWS signature of credential.sign writes",
            ),
            (
                route(&format!(
                    "{}{}",
                    sourced("a", "env = [\"A\"]\nheader = \"x-a\"\n"),
                    "[egress.r.credential.b]\nref = \"op://Vault/a/token\"\nenv = [\"B\"]\n\
                     header = \"x-b\"\n"
                )),
                "credential.a and credential.b both name op://Vault/a/token",
            ),
            (
                route(&credential("a", "env = []\n")),
                "credential.a: env is an empty list",
            ),
            (
                route(&credential(
                    "a",
                    &format!("env = [\"{variable}\", \"{variable}\"]\n"),
                )),
                "twice",
            ),
            (
                route(&credential("a", "env = [\"OTHER\"]\n")),
                "does not name env://",
            ),
            (
                route("[egress.r.credential.a]\nref = \"aws://default\"\nrequired = false\n"),
                "required tells the gateway",
            ),
            (
                route(&credential("a", "inject = \"always\"\nrequired = false\n")),
                "no effect beside inject = \"always\"",
            ),
            (
                route(&credential("\"bad id\"", "")),
                "a credential id may hold only",
            ),
            (
                route(&credential("\"app.key\"", "")),
                "\"app.key\" contains '.'",
            ),
            (
                "[egress.r]\ndestinations = [\"api.example.com\"]\n\
                 [egress.r.credential.a]\nref = \"env://STRANDS_BOX_UNSET_FOR_TESTS\"\n\
                 [[egress.r.backends]]\nurl = \"https://gateway.example.com\"\n"
                    .to_string(),
                "takes no credential table",
            ),
            (
                format!(
                    "[egress.r]\ndestinations = [\"api.example.com\"]\n\
                     [[egress.r.backends]]\nurl = \"https://gateway.example.com\"\n\
                     auth.ref = \"env://{variable}\"\nauth.required = true\n"
                ),
                "a backend auth takes no inject, phantom_prefix, or required",
            ),
        ];
        for (text, expected) in cases {
            let refusal = load_with(&text, &declared()).expect_err(&text).to_string();
            assert!(refusal.contains(expected), "{text}\n{refusal}");
        }
    }

    /// **A variable holds one credential's placeholder across the whole box**, so a name in one
    /// route's list may not hold another route's secret.
    #[test]
    fn a_variable_in_two_routes_lists_holds_one_secret() {
        let variable = present_variable();
        let text = format!(
            "[egress.a]\ndestinations = [\"api.a.com\"]\nsecret.ref = \"env://{variable}\"\n\
             secret.env = [\"{variable}\", \"SHARED\"]\n\
             [egress.b]\ndestinations = [\"api.b.com\"]\nsecret.ref = \"op://Vault/b/token\"\n\
             secret.env = [\"B\", \"SHARED\"]\n"
        );
        let refusal = declared_refusal(&text);
        assert!(
            refusal.contains("both hold a placeholder in the variable SHARED")
                && refusal.contains("different secrets"),
            "{refusal}"
        );
        // The same secret under one shared name is one credential, as it is with one name.
        load(&datadog(&variable, "header = \"x-app\"\n"))
            .expect_err("two credentials share a name");
        load(&format!(
            "[egress.a]\ndestinations = [\"api.a.com\"]\nsecret.ref = \"env://{variable}\"\n\
             [egress.b]\ndestinations = [\"api.b.com\"]\nsecret.ref = \"env://{variable}\"\n\
             secret.env = [\"{variable}\", \"ALIAS\"]\n"
        ))
        .expect("one secret may hold its placeholder in several routes");
    }

    /// **A reserved or invalid name in an `env` list is refused**, as for `secret.env` today.
    #[test]
    fn a_reserved_name_in_an_env_list_is_refused() {
        let variable = present_variable();
        for name in ["HTTPS_PROXY", "1BAD"] {
            let entries = load(&format!(
                "[egress.a]\ndestinations = [\"api.a.com\"]\nsecret.ref = \"env://{variable}\"\n\
                 secret.env = [\"{variable}\", \"{name}\"]\n"
            ))
            .expect("the name is judged when the routes build");
            let refusal = routes_for(&entries).err().expect(name).to_string();
            assert!(
                refusal.contains("invalid or reserved variable"),
                "{refusal}"
            );
        }
    }

    /// **A record keeps each key as written**, so an old-format route stores what `main` stores
    /// and a list stays a list.
    #[test]
    fn a_route_serializes_its_env_as_written() {
        let variable = present_variable();
        let one = load_with(
            "[egress.a]\ndestinations = [\"api.a.com\"]\nsecret.ref = \"op://V/a/t\"\nsecret.env = \"A\"\n",
            &declared(),
        )
        .expect("a declared secret loads");
        let text = toml::to_string(&one).expect("serializes");
        assert!(text.contains("env = \"A\""), "{text}");
        assert!(!one["a"].holds_multi_credential_keys());
        let many = load(&format!(
            "[egress.a]\ndestinations = [\"api.a.com\"]\nsecret.ref = \"env://{variable}\"\n\
             secret.env = [\"{variable}\"]\n"
        ))
        .expect("a list loads");
        let text = toml::to_string(&many).expect("serializes");
        assert!(text.contains(&format!("env = [\"{variable}\"]")), "{text}");
        assert!(many["a"].holds_multi_credential_keys());
    }

    #[test]
    fn the_default_placement_is_a_bearer_authorization_header() {
        let entries = load(
            r#"
            [egress.a]
            destinations = ["api.stripe.com"]
            secret.ref = "env://TOKEN"
            "#,
        )
        .expect("valid");
        assert_eq!(
            EgressEntry::placement(entries["a"].secret.as_ref().expect("secret")),
            Placement::Header {
                name: "Authorization".to_string(),
                prefix: "Bearer ".to_string(),
            }
        );
    }

    #[test]
    fn inject_defaults_to_phantom_and_always_threads_through() {
        let variable = present_variable();
        let strict = load(&format!(
            r#"
            [egress.a]
            destinations = ["api.stripe.com"]
            secret.ref = "env://{variable}"
            "#,
        ))
        .expect("valid");
        assert_eq!(
            routes_for(&strict).expect("bindings build")[0].phantom(),
            PhantomCheck::Strict,
            "an absent key defaults to the fail-closed check"
        );

        let always = load(&format!(
            r#"
            [egress.a]
            destinations = ["api.stripe.com"]
            secret.ref = "env://{variable}"
            secret.inject = "always"
            "#,
        ))
        .expect("valid");
        assert_eq!(
            routes_for(&always).expect("bindings build")[0].phantom(),
            PhantomCheck::Advisory,
            "always threads from box.toml to the route"
        );

        let phantom = load(&format!(
            r#"
            [egress.a]
            destinations = ["api.stripe.com"]
            secret.ref = "env://{variable}"
            secret.inject = "phantom"
            "#,
        ))
        .expect("valid");
        assert_eq!(
            routes_for(&phantom).expect("bindings build")[0].phantom(),
            PhantomCheck::Strict,
            "phantom is the fail-closed check, written out"
        );
    }

    #[test]
    fn an_unknown_inject_is_refused() {
        let error = load(
            r#"
            [egress.a]
            destinations = ["api.stripe.com"]
            secret.ref = "env://TOKEN"
            secret.inject = "loose"
            "#,
        )
        .expect_err("an unknown mode is refused");
        let message = error.to_string();
        assert!(
            message.contains("\"phantom\"") && message.contains("\"always\""),
            "the refusal names the two valid values: {message}"
        );
    }

    /// A signed route mints no placeholder, so it refuses `secret.inject` — for an `aws://`
    /// profile and for a `credsd://` source alike, since a credsd route always signs.
    #[test]
    fn inject_is_refused_beside_a_signed_route() {
        for reference in ["aws://default", "credsd://prod"] {
            let error = load(&format!(
                "[egress.a]\ndestinations = [\"bedrock.us-east-1.amazonaws.com\"]\nsecret.ref = {reference:?}\nsecret.inject = \"always\"\n"
            ))
            .expect_err("a signed route mints no placeholder to check");
            assert!(
                error.to_string().contains("env://"),
                "{reference}: the refusal explains the key belongs with an env:// route: {error}"
            );
        }
    }

    #[test]
    fn phantom_prefix_is_accepted_and_threads_through() {
        let variable = present_variable();
        let entries = load(&format!(
            r#"
            [egress.a]
            destinations = ["api.anthropic.com"]
            secret.ref = "env://{variable}"
            secret.phantom_prefix = "sk-ant-"
            "#,
        ))
        .expect("valid");
        assert_eq!(
            routes_for(&entries).expect("bindings build")[0].phantom_prefix(),
            Some("sk-ant-"),
            "the prefix threads from box.toml to the route"
        );
    }

    #[test]
    fn an_absent_phantom_prefix_leaves_the_route_default() {
        let variable = present_variable();
        let entries = load(&format!(
            r#"
            [egress.a]
            destinations = ["api.anthropic.com"]
            secret.ref = "env://{variable}"
            "#,
        ))
        .expect("valid");
        assert_eq!(
            routes_for(&entries).expect("bindings build")[0].phantom_prefix(),
            None,
            "an absent key leaves the vault's default prefix"
        );
    }

    #[test]
    fn an_unsafe_phantom_prefix_is_refused() {
        for prefix in ["", "sk ant", "sk/ant"] {
            let error = load(&format!(
                r#"
                [egress.a]
                destinations = ["api.anthropic.com"]
                secret.ref = "env://TOKEN"
                secret.phantom_prefix = "{prefix}"
                "#,
            ))
            .expect_err("an unsafe prefix is refused");
            assert!(
                error.to_string().contains("phantom_prefix"),
                "the refusal names the key: {error}"
            );
        }
    }

    /// Two routes that name one variable share one phantom, so they must ask for one prefix.
    #[test]
    fn one_variable_with_two_phantom_prefixes_is_refused() {
        let route = |name: &str, host: &str, prefix: &str| {
            format!(
                "[egress.{name}]\ndestinations = [\"{host}\"]\nsecret.ref = \"env://TOKEN\"\n{prefix}\n"
            )
        };
        let error = load(&format!(
            "{}{}",
            route(
                "a",
                "management.example.dev",
                "secret.phantom_prefix = \"ksk_\""
            ),
            route("b", "runtime.example.dev", ""),
        ))
        .expect_err("one variable holds one phantom");
        let message = error.to_string();
        assert!(
            message.contains("env://TOKEN") && message.contains("phantom_prefix"),
            "the refusal names the variable and the key: {message}"
        );

        load(&format!(
            "{}{}",
            route(
                "a",
                "management.example.dev",
                "secret.phantom_prefix = \"ksk_\""
            ),
            route(
                "b",
                "runtime.example.dev",
                "secret.phantom_prefix = \"ksk_\""
            ),
        ))
        .expect("one variable with one prefix is valid");

        load(&format!(
            "{}{}",
            route(
                "a",
                "management.example.dev",
                "secret.phantom_prefix = \"strands_box_\""
            ),
            route("b", "runtime.example.dev", ""),
        ))
        .expect("an omitted prefix is the default prefix");
    }

    #[test]
    fn phantom_prefix_is_refused_beside_a_signed_route() {
        let error = load(
            r#"
            [egress.a]
            destinations = ["bedrock.us-east-1.amazonaws.com"]
            secret.ref = "aws://default"
            secret.phantom_prefix = "sk-ant-"
            "#,
        )
        .expect_err("a signed route mints no phantom");
        assert!(
            error.to_string().contains("env://"),
            "the refusal explains the key belongs with an env:// route: {error}"
        );
    }

    #[test]
    fn a_named_header_defaults_to_a_raw_value() {
        // `x-api-key: <secret>` carries no `Bearer ` convention, so the prefix defaults
        // to empty.
        let entries = load(
            r#"
            [egress.a]
            destinations = ["api.anthropic.com"]
            secret.ref = "env://TOKEN"
            secret.header = "x-api-key"
            "#,
        )
        .expect("valid");
        assert_eq!(
            EgressEntry::placement(entries["a"].secret.as_ref().expect("secret")),
            Placement::Header {
                name: "x-api-key".to_string(),
                prefix: String::new(),
            }
        );
    }

    #[test]
    fn an_explicit_prefix_overrides_the_convention() {
        let entries = load(
            r#"
            [egress.a]
            destinations = ["api.example.com"]
            secret.ref = "env://TOKEN"
            secret.prefix = "Token "
            "#,
        )
        .expect("valid");
        assert_eq!(
            EgressEntry::placement(entries["a"].secret.as_ref().expect("secret")),
            Placement::Header {
                name: "Authorization".to_string(),
                prefix: "Token ".to_string(),
            }
        );
    }

    #[test]
    fn a_port_is_honored_and_zero_is_refused() {
        let entries = load(
            r#"
            [egress.a]
            destinations = ["api.internal.test:8443"]
            secret.ref = "env://TOKEN"
            "#,
        )
        .expect("valid");
        assert_eq!(
            entries["a"].pattern(&entries["a"].destinations[0]).unwrap(),
            DestinationPattern::parse("api.internal.test:8443").unwrap()
        );

        for host in ["api.test:0", "api.test:notaport", "api.test:99999"] {
            assert!(
                load(&format!(
                    "[egress.b]\ndestinations = [{host:?}]\nsecret.ref = \"env://T\""
                ))
                .is_err(),
                "host {host:?} must be refused"
            );
        }
    }

    #[test]
    fn a_target_the_mechanism_cannot_honor_is_refused() {
        // A host pattern is not refused any more: a target attaches a credential to
        // requests the policy already permitted, so a wildcard or path narrows what carries
        for (text, why) in [
            (
                "[egress.a]\ndestinations = [\"api.example.com\"]\nsecret.ref = \"\"",
                "empty credential",
            ),
            (
                "[egress.b]\ndestinations = [\"\"]\nsecret.ref = \"env://T\"",
                "empty host",
            ),
            (
                "[egress.c]\ndestinations = [\"*\"]\nsecret.ref = \"env://T\"",
                "bare wildcard attaches to every permitted request",
            ),
            (
                "[egress.d]\ndestinations = [\"api example.com\"]\nsecret.ref = \"env://T\"",
                "whitespace in host",
            ),
            (
                "[egress.e]\ndestinations = [\"*.*\"]\nsecret.ref = \"env://T\"",
                "misplaced wildcard",
            ),
        ] {
            assert!(load(text).is_err(), "{why} must be refused");
        }
    }

    #[test]
    fn a_host_may_be_a_pattern() {
        for host in [
            "*.anthropic.com",
            "api.example.com/v1/",
            "api.example.com:8443",
            "*.example.com/v1/",
        ] {
            let entries = load(&format!(
                "[egress.a]\ndestinations = [{host:?}]\nsecret.ref = \"env://T\""
            ))
            .unwrap_or_else(|error| panic!("{host} must be accepted: {error}"));
            assert_eq!(entries["a"].destinations[0], host);
        }
    }

    /// An all-hosts host is refused however it is spelled.
    #[test]
    fn an_all_hosts_host_is_refused_however_it_is_spelled() {
        for host in [
            "*", "*/", "*/v1/", // The family the text comparison missed.
            "*:443", "*:80", "*:8443", "*:443/v1",
        ] {
            let error = load(&format!(
                "[egress.a]\ndestinations = [{host:?}]\nsecret.ref = \"env://T\""
            ))
            .expect_err(&format!("{host} matches every host and must be refused"));

            let message = error.to_string();
            assert!(
                message.contains(host),
                "the refusal must name the host as written: {message}"
            );
        }
    }

    #[test]
    fn overlapping_hosts_are_refused() {
        for (a, b, why) in [
            ("api.stripe.com", "api.stripe.com", "identical"),
            (
                "api.stripe.com",
                "api.stripe.com:443",
                "implicit vs explicit :443",
            ),
            (
                "*.stripe.com",
                "api.stripe.com",
                "wildcard covers the exact host",
            ),
            (
                "*.stripe.com",
                "*.api.stripe.com",
                "one suffix inside the other",
            ),
        ] {
            let text = format!(
                "[egress.a]\ndestinations = [{a:?}]\nsecret.ref = \"env://ONE\"\n\n\
                 [egress.b]\ndestinations = [{b:?}]\nsecret.ref = \"env://TWO\""
            );
            let error = load(&text)
                .err()
                .unwrap_or_else(|| panic!("{why}: {a} and {b} must be refused as overlapping"));
            assert!(
                error.to_string().contains("overlaps"),
                "{why}: error should name the overlap: {error}"
            );
        }
    }

    /// An overlap is refused within one entry as well as across two.
    #[test]
    fn an_overlap_inside_one_entry_is_refused() {
        let error = load(
            r#"
            [egress.a]
            destinations = ["*.stripe.com", "api.stripe.com"]
            secret.ref = "env://ONE"
            "#,
        )
        .expect_err("two overlapping destinations in one entry must be refused");
        assert!(error.to_string().contains("overlaps"), "{error}");

        // And an entry with no destination attaches its secret to nothing.
        let empty = load(
            r#"
            [egress.b]
            destinations = []
            secret.ref = "env://ONE"
            "#,
        )
        .expect_err("an entry with no destination must be refused");
        assert!(empty.to_string().contains("empty"), "{empty}");
    }

    /// Two remote MCP servers on one host with no path are refused, even on distinct ports.
    ///
    /// The gateway matches a server by host and path on any port, so a second entry on the same host
    /// would tag its traffic with the first's `context.input.server`. The overlap check above misses
    /// this, because two distinct explicit ports do not overlap.
    #[test]
    fn two_mcp_servers_on_one_host_are_refused() {
        let error = load(
            r#"
            [egress.prod]
            protocol = "mcp"
            destinations = ["mcp.example.com:443"]

            [egress.staging]
            protocol = "mcp"
            destinations = ["mcp.example.com:8443"]
            "#,
        )
        .expect_err("two mcp servers on one host must be refused");
        assert!(
            error.to_string().contains("overlapping paths"),
            "the refusal must name the overlapping-path rule: {error}"
        );

        // Differing only in host case is the same collision at run time, because `same_host` is
        // case-insensitive. The normalized key must catch it.
        load(
            r#"
            [egress.prod]
            protocol = "mcp"
            destinations = ["mcp.EXAMPLE.com:443"]

            [egress.staging]
            protocol = "mcp"
            destinations = ["mcp.example.com:8443"]
            "#,
        )
        .expect_err("two mcp servers on one host differing only in case must be refused");

        // One server may name its own host on more than one port; that is one server, not two.
        load(
            r#"
            [egress.demo]
            protocol = "mcp"
            destinations = ["mcp.example.com:443", "mcp.example.com:8443"]
            "#,
        )
        .expect("one server may name its host more than once");

        // Two servers on distinct hosts are unambiguous.
        load(
            r#"
            [egress.one]
            protocol = "mcp"
            destinations = ["one.example.com"]

            [egress.two]
            protocol = "mcp"
            destinations = ["two.example.com"]
            "#,
        )
        .expect("two servers on distinct hosts are unambiguous");
    }

    /// Two remote MCP servers on one host load when their path prefixes are disjoint, on a
    /// segment boundary, and are refused when one prefix covers the other.
    #[test]
    fn two_mcp_servers_on_one_host_need_disjoint_paths() {
        let pair = |a: &str, b: &str| {
            load(&format!(
                "[egress.a]\nprotocol = \"mcp\"\ndestinations = [{a:?}]\n\
                 [egress.b]\nprotocol = \"mcp\"\ndestinations = [{b:?}]\n"
            ))
        };
        for (a, b) in [
            ("mcp.example.com/foo", "mcp.example.com/bar"),
            ("mcp.example.com/foo", "mcp.example.com/foobar"),
            ("mcp.example.com:443/foo", "MCP.example.com:8443/bar/"),
            ("mcp.example.com/v1/foo", "mcp.example.com/v1/bar"),
        ] {
            pair(a, b).unwrap_or_else(|error| panic!("{a} and {b} are disjoint: {error}"));
        }
        for (a, b, why) in [
            (
                "mcp.example.com",
                "mcp.example.com/foo",
                "host-only claims every path",
            ),
            (
                "mcp.example.com/foo",
                "mcp.example.com",
                "host-only claims every path",
            ),
            (
                "mcp.example.com/foo",
                "mcp.example.com/foo/bar",
                "a nested path",
            ),
            (
                "mcp.example.com/foo/",
                "mcp.example.com/foo",
                "a trailing slash",
            ),
            (
                "mcp.example.com/foo",
                "mcp.example.com.:8443/foo",
                "one path, two ports",
            ),
        ] {
            let error = pair(a, b)
                .err()
                .unwrap_or_else(|| panic!("{why}: {a} and {b} must be refused"))
                .to_string();
            assert!(
                error.contains("overlapping paths") && error.contains("`b` and `a`"),
                "{why}: {error}"
            );
        }
        // One server may name nested paths of its own host; that is one server, not two.
        load(
            "[egress.a]\nprotocol = \"mcp\"\n\
             destinations = [\"mcp.example.com:443/foo\", \"mcp.example.com:8443/foo/bar\"]\n",
        )
        .expect("one server may nest its own paths");
    }

    /// A remote MCP server destination path is an exact prefix, so any `*` in it is refused.
    #[test]
    fn a_remote_mcp_suffix_path_is_refused() {
        for destination in ["mcp.example.com/*/mcp", "mcp.example.com/foo/*"] {
            let error = load(&format!(
                "[egress.a]\nprotocol = \"mcp\"\ndestinations = [{destination:?}]\n"
            ))
            .expect_err(destination)
            .to_string();
            assert!(
                error.contains("may not contain `*`"),
                "{destination}: {error}"
            );
        }
    }

    /// A remote MCP path prefix that the gateway's canonical path can never start with is refused,
    /// because MCP policy would then never apply to the server.
    #[test]
    fn a_remote_mcp_path_that_is_not_canonical_is_refused() {
        for destination in [
            "mcp.example.com/mcp?x=1",
            "mcp.example.com/mcp#top",
            "mcp.example.com/%6Dcp",
            "mcp.example.com/a/../mcp",
            "mcp.example.com/./mcp",
            "mcp.example.com/mcp/..",
        ] {
            let error = load(&format!(
                "[egress.a]\nprotocol = \"mcp\"\ndestinations = [{destination:?}]\n"
            ))
            .expect_err(destination)
            .to_string();
            assert!(
                error.contains("not in the canonical form"),
                "{destination}: {error}"
            );
        }
        load("[egress.a]\nprotocol = \"mcp\"\ndestinations = [\"mcp.example.com/v1.2/mcp\"]\n")
            .expect("a dot inside a segment is canonical");
    }

    #[test]
    fn mcp_path_of_keeps_the_path_after_the_authority() {
        assert_eq!(mcp_path_of("mcp.example.com"), "");
        assert_eq!(mcp_path_of("mcp.example.com:8931"), "");
        assert_eq!(mcp_path_of("mcp.example.com/foo"), "/foo");
        assert_eq!(mcp_path_of("mcp.example.com:8931/foo/"), "/foo/");
        assert_eq!(mcp_path_of("[2001:db8::1]:8931/mcp"), "/mcp");
        assert_eq!(mcp_path_of("https://mcp.example.com/mcp"), "/mcp");
    }

    /// A host that names an MCP server may name nothing else — not a plain-HTTP target either.
    ///
    /// `mcp_server_for` is port-blind, so the HTTP target's traffic would be fed to the MCP
    /// classifier and fail closed. Two plain-HTTP entries on one host stay a matter for the overlap
    /// check, not this one.
    #[test]
    fn an_mcp_server_may_not_share_a_host_with_a_plain_http_entry() {
        let error = load(
            r#"
            [egress.http_svc]
            destinations = ["api.example.com:80"]
            secret.ref = "env://TOKEN"

            [egress.mcp_svc]
            protocol = "mcp"
            destinations = ["api.example.com:8443"]
            "#,
        )
        .expect_err("an mcp server must not share a host with a plain-http entry");
        assert!(
            error.to_string().contains("name nothing else"),
            "the refusal must name the one-host rule: {error}"
        );

        // But two plain-HTTP entries on one host, distinct ports, are not this rule's concern.
        load(
            r#"
            [egress.a]
            destinations = ["api.example.com:80"]
            secret.ref = "env://ONE"

            [egress.b]
            destinations = ["api.example.com:8443"]
            secret.ref = "env://TWO"
            "#,
        )
        .expect("two plain-http entries on one host with distinct ports are allowed");
    }

    /// A remote MCP server name is `context.input.server` and is rendered into the starter policy,
    /// so a control character in it is refused rather than written into a policy comment.
    #[test]
    fn a_remote_mcp_server_name_must_be_nameable() {
        let error = load(
            "[egress.\"ev\\nil\"]\nprotocol = \"mcp\"\ndestinations = [\"mcp.example.com\"]\n",
        )
        .expect_err("a control character in a remote MCP name must be refused");
        assert!(
            error.to_string().contains("letters, digits"),
            "the refusal must name the character rule: {error}"
        );
    }

    #[test]
    fn a_destination_host_the_gateway_cannot_connect_to_is_refused() {
        for (destination, reason) in [
            (".api.example.com", "an empty label"),
            ("api..example.com", "an empty label"),
            ("bücher.example", "punycode (xn--)"),
            ("*.bücher.example", "punycode (xn--)"),
            ("*..example.com", "an empty label"),
            ("user@api.example.com", "a character other than"),
            ("api%2eexample.com", "a character other than"),
            ("api\u{3002}example.com", "punycode (xn--)"),
            ("10.5", "ends in a number"),
            ("0x7f.1", "ends in a number"),
            ("0177.0.0.1", "ends in a number"),
            ("2130706433", "ends in a number"),
            ("10.5:8443/v1", "ends in a number"),
            (
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.com",
                "longer than DNS allows",
            ),
        ] {
            let plain =
                format!("[egress.a]\ndestinations = [{destination:?}]\nsecret.ref = \"env://A\"\n");
            let error = load(&plain).expect_err(destination).to_string();
            assert!(error.contains(reason), "{destination:?}: {error}");
            assert!(
                error.contains("not the spelling"),
                "{destination:?}: {error}"
            );
            if destination.starts_with('*') {
                continue;
            }
            let rerouted = format!(
                "[egress.a]\ndestinations = [{destination:?}]\n\
                 [[egress.a.backends]]\nurl = \"https://gw.example.com\"\n"
            );
            let error = load(&rerouted).expect_err(destination).to_string();
            assert!(error.contains(reason), "{destination:?} re-routed: {error}");
        }
    }

    #[test]
    fn a_canonical_destination_host_is_accepted() {
        for destination in [
            "xn--bcher-kva.example",
            "*.xn--bcher-kva.example",
            "API.Example.com",
            "api.example.com:8443/v1/",
            "my_host.internal",
            "10.0.0.1",
        ] {
            load(&format!(
                "[egress.a]\ndestinations = [{destination:?}]\nsecret.ref = \"env://A\"\n"
            ))
            .expect(destination);
        }
        load(
            "[egress.a]\ndestinations = [\"xn--bcher-kva.example\"]\n\
             [[egress.a.backends]]\nurl = \"https://xn--bcher-kva.example/github\"\n",
        )
        .expect("a punycode re-route loads");
    }

    #[test]
    fn a_remote_mcp_destination_the_gateway_cannot_match_is_refused() {
        for (destination, reason) in [
            ("bücher.example", "punycode (xn--)"),
            ("*.example.com", "may not be a wildcard"),
            ("*.example.com:8931", "may not be a wildcard"),
            ("10.5", "ends in a number"),
            ("0x7f.1:8931", "ends in a number"),
        ] {
            let error = load(&format!(
                "[egress.tools]\nprotocol = \"mcp\"\ndestinations = [{destination:?}]\n"
            ))
            .expect_err(destination)
            .to_string();
            assert!(error.contains(reason), "{destination:?}: {error}");
        }
        load("[egress.tools]\nprotocol = \"mcp\"\ndestinations = [\"MCP.Example.com:8931\"]\n")
            .expect("a mixed-case MCP host loads");
    }

    #[test]
    fn a_backend_url_host_the_gateway_cannot_dial_is_refused() {
        for (url, reason) in [
            ("https://bücher.example", "punycode (xn--)"),
            ("https://.gw.example.com", "an empty label"),
            ("https://gw..example.com:8443", "an empty label"),
            ("https://*.example.com", "a character other than"),
            ("https://10.5", "ends in a number"),
            ("https://0x7f.1/x", "ends in a number"),
            ("https://0177.0.0.1:8443", "ends in a number"),
            ("https://2130706433", "ends in a number"),
        ] {
            let error = load(&format!(
                "[egress.a]\ndestinations = [\"api.example.com\"]\n\
                 [[egress.a.backends]]\nurl = {url:?}\n"
            ))
            .expect_err(url)
            .to_string();
            assert!(error.contains(reason), "{url:?}: {error}");
            assert!(error.contains("cannot dial as written"), "{url:?}: {error}");
        }
    }

    #[test]
    fn a_trailing_dot_on_a_host_is_stripped_at_load() {
        for (written, loaded) in [
            ("api.github.com.", "api.github.com"),
            ("API.GitHub.com..", "API.GitHub.com"),
            ("api.github.com.:8443/v1", "api.github.com:8443/v1"),
            ("*.example.com.", "*.example.com"),
            ("10.0.0.1:8443", "10.0.0.1:8443"),
        ] {
            let entries = load(&format!(
                "[egress.a]\ndestinations = [{written:?}]\nsecret.ref = \"env://A\"\n"
            ))
            .expect(written);
            assert_eq!(entries["a"].destinations, [loaded], "{written:?}");
        }
        let entries = load(
            "[egress.tools]\nprotocol = \"mcp\"\ndestinations = [\"mcp.example.com.\"]\n\
             [egress.a]\ndestinations = [\"api.example.com.\"]\n\
             [[egress.a.backends]]\nurl = \"https://gw.example.com./github\"\n",
        )
        .expect("trailing-dot hosts load");
        assert_eq!(entries["tools"].destinations, ["mcp.example.com"]);
        assert_eq!(entries["a"].destinations, ["api.example.com"]);
        let backend = &entries["a"].backends[0];
        assert_eq!(backend.url, "https://gw.example.com/github");
        assert_eq!(backend.target().unwrap().host, "gw.example.com");
    }

    #[test]
    fn a_zone_id_destination_is_refused() {
        load("[egress.a]\ndestinations = [\"fe80::1%eth0\"]\nsecret.ref = \"env://A\"\n")
            .expect_err("a zone ID is not a destination host");
    }

    #[test]
    fn a_refusal_names_the_host_as_written() {
        for (destination, written) in [("*.", "\"*.\""), (".", "\".\""), ("..:443", "\"..\"")] {
            let error = load(&format!(
                "[egress.a]\ndestinations = [{destination:?}]\nsecret.ref = \"env://A\"\n"
            ))
            .expect_err(destination)
            .to_string();
            assert!(error.contains(written), "{destination:?}: {error}");
            assert!(!error.contains("every host"), "{destination:?}: {error}");
        }
        let error = load(
            "[egress.a]\ndestinations = [\"api.example.com\"]\n\
             [[egress.a.backends]]\nurl = \"https://./x\"\n",
        )
        .expect_err("an all-dot backend host")
        .to_string();
        assert!(error.contains("names host \".\""), "{error}");
    }

    #[test]
    fn a_trailing_dot_spelling_collides_with_the_bare_host() {
        let error = load(
            "[egress.a]\ndestinations = [\"api.example.com\"]\nsecret.ref = \"env://A\"\n\
             [egress.b]\ndestinations = [\"api.example.com.\"]\nsecret.ref = \"env://B\"\n",
        )
        .expect_err("the two spellings name one host")
        .to_string();
        assert!(error.contains("`b` overlaps `a`"), "{error}");
        let error = load(
            "[egress.a]\nprotocol = \"mcp\"\ndestinations = [\"mcp.example.com\"]\n\
             [egress.b]\nprotocol = \"mcp\"\ndestinations = [\"mcp.example.com.\"]\n",
        )
        .expect_err("two MCP servers on one host")
        .to_string();
        assert!(
            error.contains("both name host \"mcp.example.com\""),
            "{error}"
        );
        let error = load(
            "[egress.a]\ndestinations = [\"api.example.com\"]\n\
             [[egress.a.backends]]\nurl = \"https://gw1.example.com./a\"\n\
             [egress.b]\ndestinations = [\"gw1.example.com\"]\n\
             [[egress.b.backends]]\nurl = \"https://gw2.example.com\"\n",
        )
        .expect_err("a trailing-dot backend host is another entry's re-routed host")
        .to_string();
        assert!(
            error.contains("`a` re-routes to backend host \"gw1.example.com\""),
            "{error}"
        );
    }

    #[test]
    fn a_dotted_re_route_beside_a_bare_direct_entry_is_refused() {
        let error = load(
            "[egress.api]\ndestinations = [\".api.example.com\"]\n\
             [[egress.api.backends]]\nurl = \"https://gw.example.com\"\n\
             [egress.direct]\ndestinations = [\"api.example.com\"]\nsecret.ref = \"env://A\"\n",
        )
        .expect_err("the dotted re-route is refused")
        .to_string();
        assert!(error.contains("an empty label"), "{error}");
    }

    #[test]
    fn a_backend_host_another_entry_re_routes_is_refused() {
        let error = load(
            "[egress.a]\ndestinations = [\"api.example.com\"]\n\
             [[egress.a.backends]]\nurl = \"https://gw1.example.com/a\"\n\
             [egress.b]\ndestinations = [\"gw1.example.com\"]\n\
             [[egress.b.backends]]\nurl = \"https://gw2.example.com\"\n",
        )
        .expect_err("a backend chain is refused")
        .to_string();
        assert!(
            error
                .contains("`a` re-routes to backend host \"gw1.example.com\", which `b` re-routes"),
            "{error}"
        );
    }

    #[test]
    fn a_backend_host_that_is_a_remote_mcp_server_is_refused() {
        for mcp in ["mcp.example.com", "*.example.com"] {
            let protocol = if mcp.contains('*') { "http" } else { "mcp" };
            let text = format!(
                "[egress.a]\ndestinations = [\"api.github.com\"]\n\
                 [[egress.a.backends]]\nurl = \"https://mcp.example.com\"\n\
                 [egress.tools]\nprotocol = {protocol:?}\ndestinations = [{mcp:?}]\n\
                 secret.ref = \"env://T\"\n"
            );
            if protocol == "mcp" {
                let error = load(&text).expect_err(mcp).to_string();
                assert!(
                    error.contains("which `tools` declares as a remote MCP server"),
                    "{error}"
                );
            } else {
                load(&text).expect("a plain credential entry over the backend host still loads");
            }
        }
    }

    /// `host_of` keeps a bare IPv6 whole rather than truncating it at the last colon.
    #[test]
    fn host_of_keeps_a_bare_ipv6_whole() {
        assert_eq!(host_of("2001:db8::1"), "2001:db8::1");
        assert_eq!(host_of("[2001:db8::1]:8931"), "2001:db8::1");
        assert_eq!(host_of("https://[2001:db8::1]/mcp"), "2001:db8::1");
        assert_eq!(host_of("mcp.example.com:8931"), "mcp.example.com");
        assert_eq!(host_of("mcp.example.com"), "mcp.example.com");
    }

    #[test]
    fn disjoint_hosts_are_allowed() {
        let entries = load(
            r#"
            [egress.a]
            destinations = ["*.anthropic.com"]
            secret.ref = "env://ANTHROPIC"

            [egress.b]
            destinations = ["api.stripe.com"]
            secret.ref = "env://STRIPE"

            [egress.c]
            destinations = ["api.stripe.com:8443"]
            secret.ref = "env://STRIPE_STAGING"
            "#,
        )
        .expect("disjoint hosts are independent");
        assert_eq!(entries.len(), 3);
    }

    #[test]
    fn a_locator_must_be_a_uri() {
        assert!(
            load("[egress.a]\ndestinations = [\"api.test\"]\nsecret.ref = \"STRIPE_KEY\"").is_err(),
            "a bare variable name is not a locator"
        );
    }

    #[test]
    fn an_aws_locator_takes_no_header_or_prefix() {
        let ok = load(
            r#"
            [egress.a]
            destinations = ["bedrock-runtime.us-west-2.amazonaws.com"]
            secret.ref = "aws://prod"
            "#,
        )
        .expect("an aws route with no header is valid");
        assert!(EgressEntry::signs_in_boundary(
            ok["a"].secret.as_ref().expect("secret")
        ));

        for extra in [
            "secret.header = \"x-api-key\"",
            "secret.prefix = \"Bearer \"",
        ] {
            assert!(
                load(&format!(
                    "[egress.b]\ndestinations = [\"bedrock.amazonaws.com\"]\nsecret.ref = \"aws://prod\"\n{extra}"
                ))
                .is_err(),
                "an aws route must refuse {extra}"
            );
        }
    }

    #[test]
    fn two_entries_on_one_destination_are_refused() {
        let text = r#"
            [egress.a]
            destinations = ["api.stripe.com"]
            secret.ref = "env://ONE"

            [egress.b]
            destinations = ["api.stripe.com"]
            secret.ref = "env://TWO"
        "#;
        assert!(
            load(text).is_err(),
            "a destination is one credential authority"
        );

        // The same host written with and without its default port is one destination.
        let implicit_port = r#"
            [egress.c]
            destinations = ["api.stripe.com"]
            secret.ref = "env://ONE"

            [egress.d]
            destinations = ["api.stripe.com:443"]
            secret.ref = "env://TWO"
        "#;
        assert!(
            load(implicit_port).is_err(),
            "an implicit :443 must not evade the one-authority rule"
        );
    }

    #[test]
    fn distinct_destinations_are_allowed() {
        let entries = load(
            r#"
            [egress.a]
            destinations = ["api.stripe.com"]
            secret.ref = "env://STRIPE"

            [egress.b]
            destinations = ["api.anthropic.com"]
            secret.ref = "env://ANTHROPIC"
            secret.header = "x-api-key"

            [egress.c]
            destinations = ["api.stripe.com:8443"]
            secret.ref = "env://STRIPE_STAGING"
            "#,
        )
        .expect("distinct destinations are independent");
        assert_eq!(entries.len(), 3);
    }

    #[test]
    fn a_header_or_prefix_cannot_forge_a_wire_boundary() {
        for extra in [
            "secret.header = \"X-Bad: injected\"",
            "secret.header = \"X-Bad\\r\\nInjected\"",
            "secret.prefix = \"Bearer \\r\\nX-Injected: y\"",
        ] {
            assert!(
                load(&format!(
                    "[egress.a]\ndestinations = [\"api.test\"]\nsecret.ref = \"env://T\"\n{extra}"
                ))
                .is_err(),
                "must refuse {extra}"
            );
        }
    }

    /// `aws://` alone provisions nothing, and that is correct (it signs in-boundary).
    #[test]
    fn only_a_signed_locator_provisions_nothing() {
        let entries =
            load("[egress.a]\ndestinations = [\"api.test\"]\nsecret.ref = \"aws://prod\"")
                .expect("valid");
        assert_eq!(
            routes_for(&entries).expect("bindings build")[0].provisioned_name(),
            None,
            "a signed route places nothing in the workload environment: a signature spans \
             several headers, so there is no single location for a placeholder"
        );
    }

    /// A credential scheme the box cannot deliver is refused at `configure`: a scheme that the box
    /// reserves and does not deliver, and a scheme that no `[secret-source.<scheme>]` table declares.
    #[test]
    fn an_undeliverable_credential_scheme_is_refused() {
        let route = |locator: &str| {
            format!(
                "[egress.a]\ndestinations = [\"api.test\"]\nsecret.ref = {locator:?}\n\
                 secret.env = \"TOKEN\""
            )
        };
        for sources in [DeclaredSources::none(), declared()] {
            for (locator, scheme) in [
                ("file:///etc/tokens/gh", "file"),
                ("cmd://mint-a-token", "cmd"),
                ("oauth2://issuer/client", "oauth2"),
                ("strip-phantom://route", "strip-phantom"),
                ("Op://Private/GitHub/token", "Op"),
            ] {
                let error = load_with(&route(locator), &sources)
                    .expect_err("a reserved or malformed scheme has no source");
                assert_eq!(
                    error.to_string(),
                    format!(
                        "invalid credential entry for host \"api.test\": secret scheme \
                         {scheme:?} is not one the box can deliver: use env://NAME for a \
                         credential the workload presents as a placeholder, aws://profile for \
                         one signed in the boundary, or credsd://<credential> for a \
                         credsd-vended credential"
                    )
                );
            }
        }
        for (sources, locator, scheme) in [
            (DeclaredSources::none(), "op://Private/GitHub/token", "op"),
            (DeclaredSources::none(), "vault://kv/box/key", "vault"),
            (declared(), "vault://kv/box/key", "vault"),
        ] {
            let error = load_with(&route(locator), &sources)
                .expect_err("a provider route is valid only when its provider is declared");
            assert_eq!(
                error.to_string(),
                format!(
                    "invalid credential entry for host \"api.test\": secret scheme {scheme:?} \
                     has no `[secret-source.{scheme}]` table: declare the secret source that \
                     reads it, or use env://NAME for a credential the workload presents as a \
                     placeholder, aws://profile for one signed in the boundary, or \
                     credsd://<credential> for a credsd-vended credential"
                )
            );
        }
        // The undeclared scheme is named before the entry's own rules.
        let error = load("[egress.a]\ndestinations = [\"api.test\"]\nsecret.ref = \"op://a/b/c\"")
            .expect_err("no table declares `op`");
        assert!(
            error.to_string().contains("has no `[secret-source.op]`"),
            "{error}"
        );
        load_with(&route("op://Private/GitHub/token"), &declared())
            .expect("a declared provider makes the route valid");
    }

    /// **A reference that `credentials` does not parse has no scheme to look up**, so a declarable
    /// scheme with nothing after it is refused as a locator, with or without a declaration.
    #[test]
    fn a_reference_with_nothing_after_a_declarable_scheme_is_refused_as_a_locator() {
        for (scheme, extra) in [
            ("op", ""),
            ("op", "secret.env = \"TOKEN\"\n"),
            ("vault", ""),
            ("vault", "secret.env = \"TOKEN\"\n"),
        ] {
            let route = format!(
                "[egress.a]\ndestinations = [\"api.test\"]\nsecret.ref = \"{scheme}://\"\n{extra}"
            );
            assert_eq!(
                declared_refusal(&route),
                format!(
                    "credential locator \"{scheme}://\" is invalid: credential error: malformed \
                     credential reference (expected `scheme://locator`): \"{scheme}://[REDACTED]\""
                ),
                "for {scheme} with {extra:?}"
            );
        }
    }

    /// **A route in a declared scheme names its placeholder variable**, and the route places the
    /// placeholder there without a value in the operator's environment.
    #[test]
    fn a_declared_route_needs_a_placeholder_variable_and_provisions_it() {
        let route = "[egress.github]\ndestinations = [\"api.github.com\"]\n\
                     secret.ref = \"op://Personal/GitHub/token\"\n";
        assert_eq!(
            declared_refusal(route),
            "invalid credential entry for host \"api.github.com\": a reference in the op:// \
             scheme needs secret.env: it names the variable that holds the placeholder in the \
             workload, as in secret.env = \"GH_TOKEN\""
        );

        let variable = "STRANDS_BOX_UNSET_PLACEHOLDER_FOR_TESTS";
        assert!(std::env::var_os(variable).is_none());
        let entries = load_with(&format!("{route}secret.env = {variable:?}\n"), &declared())
            .expect("the route names its variable");
        let routes = super::routes_for(&entries, &declared()).expect("the route builds");
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].provisioned_name(), Some(variable));
        assert!(!routes[0].signs());
        routes[0]
            .to_route_spec()
            .expect("a declared route is an opaque swap");
    }

    /// A reserved or malformed `secret.env` is refused when the route is built.
    #[test]
    fn a_declared_route_may_not_claim_a_reserved_variable() {
        for (name, expected) in [
            ("PATH", "names invalid or reserved variable \"PATH\""),
            (
                "HTTPS_PROXY",
                "names invalid or reserved variable \"HTTPS_PROXY\"",
            ),
            (
                "LD_PRELOAD",
                "names invalid or reserved variable \"LD_PRELOAD\"",
            ),
            (
                "GH TOKEN",
                "names invalid or reserved variable \"GH TOKEN\"",
            ),
            ("", "has an empty environment variable name"),
        ] {
            let entries = load_with(
                &format!(
                    "[egress.a]\ndestinations = [\"api.test\"]\n\
                     secret.ref = \"op://a/b/c\"\nsecret.env = {name:?}\n"
                ),
                &declared(),
            )
            .expect("the entry's own shape is valid");
            let Err(error) = super::routes_for(&entries, &declared()) else {
                panic!("{name:?} cannot hold a placeholder");
            };
            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    /// **`secret.env` on an `env://NAME` route is optional and equals `NAME`**, and a signed
    /// route takes none.
    #[test]
    fn a_placeholder_variable_on_another_scheme_is_checked() {
        let variable = present_variable();
        let route = |reference: &str, env: &str| {
            format!(
                "[egress.a]\ndestinations = [\"api.test\"]\nsecret.ref = {reference:?}\n\
                 secret.env = {env:?}\n"
            )
        };
        let entries = load_with(
            &route(&format!("env://{variable}"), &variable),
            &DeclaredSources::none(),
        )
        .expect("the variable equals the name");
        assert_eq!(
            super::routes_for(&entries, &DeclaredSources::none()).expect("the route builds")[0]
                .provisioned_name(),
            Some(variable.as_str())
        );
        assert_eq!(
            load(&route("env://TOKEN", "OTHER"))
                .expect_err("one reference names one variable")
                .to_string(),
            "invalid credential entry for host \"api.test\": secret.env \"OTHER\" does not \
             match env://TOKEN: an env:// reference holds its placeholder in the variable that \
             it names, so remove secret.env or write \"TOKEN\""
        );
        for (reference, hint) in [
            ("aws://prod", ""),
            (
                "credsd://prod-inference",
                "; set secret.type = \"token\" if credsd serves a token under this name",
            ),
        ] {
            assert_eq!(
                load(&route(reference, "TOKEN"))
                    .expect_err("a signed route places no named placeholder")
                    .to_string(),
                format!(
                    "invalid credential entry for host \"api.test\": a signed AWS secret \
                     (aws:// or a credsd:// source) takes no secret.env: the box places the \
                     signing placeholders under the AWS variable names{hint}"
                )
            );
        }
    }

    /// **`secret.env` loads with no declared source**, on a route and on a remote MCP server: it
    /// names a placeholder variable and runs no host program.
    #[test]
    fn a_placeholder_variable_key_loads_with_no_declared_source() {
        let variable = present_variable();
        let route = format!(
            "[egress.a]\ndestinations = [\"api.test\"]\nsecret.ref = \"env://{variable}\"\n\
             secret.env = {variable:?}\n"
        );
        let entries = load(&route).expect("the key needs no declared source");
        assert_eq!(
            routes_for(&entries).expect("the route builds")[0].provisioned_name(),
            Some(variable.as_str())
        );
        let token = load(
            "[egress.a]\ndestinations = [\"api.github.com\"]\nsecret.ref = \"credsd://github\"\n\
             secret.type = \"token\"\nsecret.env = \"GH_TOKEN\"\n",
        )
        .expect("a credsd token takes a placeholder variable with no declared source");
        assert_eq!(
            routes_for(&token).expect("the route builds")[0].provisioned_name(),
            Some("GH_TOKEN")
        );

        // The same holds for a remote MCP server.
        let remote = BTreeMap::from([(
            "tools".to_string(),
            EgressEntry {
                credential: Default::default(),
                destinations: vec!["mcp.test".to_string()],
                protocol: Protocol::Mcp,
                secret: Some(EgressSecret {
                    required: None,
                    reference: format!("env://{variable}"),
                    env: Some(EnvNames::One(variable.clone())),
                    header: None,
                    prefix: None,
                    placement: None,
                    param: None,
                    inject: None,
                    phantom_prefix: None,
                    kind: None,
                    aws: None,
                }),
                backends: Vec::new(),
            },
        )]);
        validate_egress_and_remote(&BTreeMap::new(), &remote, &DeclaredSources::none())
            .expect("a remote MCP server takes the key with no declared source");

        // A signed route still refuses the key.
        assert_eq!(
            load(
                "[egress.a]\ndestinations = [\"api.test\"]\nsecret.ref = \"aws://prod\"\n\
                 secret.env = \"TOKEN\"\n"
            )
            .expect_err("a signed route takes no placeholder variable")
            .to_string(),
            "invalid credential entry for host \"api.test\": a signed AWS secret (aws:// or a \
             credsd:// source) takes no secret.env: the box places the signing placeholders \
             under the AWS variable names"
        );
    }

    /// **One placeholder variable holds one secret.** Two entries with one variable and different
    /// references are refused by the names of both tables, and an `env://NAME` entry counts under
    /// `NAME`.
    #[test]
    fn one_placeholder_variable_with_two_references_is_refused() {
        let route = |table: &str, host: &str, secret: &str| {
            format!("[{table}]\ndestinations = [\"{host}\"]\n{secret}\n")
        };
        let op = |item: &str, variable: &str| {
            format!("secret.ref = \"op://Personal/{item}/token\"\nsecret.env = \"{variable}\"")
        };
        let refusal = |first: String, second: String| declared_refusal(&format!("{first}{second}"));
        let expected = |host: &str, later: &str, earlier: &str, variable: &str| {
            format!(
                "invalid credential entry for host {host:?}: `[egress.{later}]` and \
                 `[egress.{earlier}]` both hold a placeholder in the variable {variable}, and \
                 they name different secrets; one placeholder variable holds one secret, so \
                 give one of them another variable"
            )
        };

        // Two declared references.
        assert_eq!(
            refusal(
                route("egress.a", "a.test", &op("GitHub", "TOKEN")),
                route("egress.b", "b.test", &op("GitLab", "TOKEN")),
            ),
            expected("b.test", "b", "a", "TOKEN")
        );
        // Two references that differ only in the field are two secrets.
        assert_eq!(
            refusal(
                route(
                    "egress.a",
                    "a.test",
                    "secret.ref = \"aws-secretsmanager://box/keys#ONE\"\nsecret.env = \"TOKEN\""
                ),
                route(
                    "egress.b",
                    "b.test",
                    "secret.ref = \"aws-secretsmanager://box/keys#TWO\"\nsecret.env = \"TOKEN\""
                ),
            ),
            expected("b.test", "b", "a", "TOKEN")
        );
        // An `env://NAME` entry counts under `NAME`, in either order.
        assert_eq!(
            refusal(
                route("egress.a", "a.test", "secret.ref = \"env://TOKEN\""),
                route("egress.b", "b.test", &op("GitHub", "TOKEN")),
            ),
            expected("b.test", "b", "a", "TOKEN")
        );
        assert_eq!(
            refusal(
                route("egress.a", "a.test", &op("GitHub", "TOKEN")),
                route("egress.b", "b.test", "secret.ref = \"env://TOKEN\""),
            ),
            expected("b.test", "b", "a", "TOKEN")
        );

        // One reference under one variable at two destinations is one secret.
        load_with(
            &format!(
                "{}{}",
                route("egress.a", "a.test", &op("GitHub", "TOKEN")),
                route("egress.b", "b.test", &op("GitHub", "TOKEN")),
            ),
            &declared(),
        )
        .expect("one variable holds one secret");
        // Two references under two variables are two secrets.
        load_with(
            &format!(
                "{}{}",
                route("egress.a", "a.test", &op("GitHub", "GH_TOKEN")),
                route("egress.b", "b.test", &op("GitLab", "GL_TOKEN")),
            ),
            &declared(),
        )
        .expect("each variable holds its own secret");
    }

    /// **A signed route fills the AWS signing variables**, so no other entry holds a placeholder
    /// in one of them beside a signed route.
    #[test]
    fn a_placeholder_in_a_signing_variable_beside_a_signed_route_is_refused() {
        let declared_route = |variable: &str| {
            format!(
                "[egress.keys]\ndestinations = [\"keys.test\"]\n\
                 secret.ref = \"op://Personal/Keys/id\"\nsecret.env = \"{variable}\"\n"
            )
        };
        let signed_route = |name: &str, reference: &str| {
            format!(
                "[egress.{name}]\ndestinations = [\"bedrock-runtime.us-west-2.amazonaws.com\"]\n\
                 secret.ref = \"{reference}\"\n"
            )
        };
        for (variable, name, reference) in [
            ("AWS_ACCESS_KEY_ID", "model", "aws://prod"),
            ("AWS_SECRET_ACCESS_KEY", "model", "aws://"),
            // The signed route sorts before the other entry here.
            ("AWS_SECRET_ACCESS_KEY", "a", "credsd://prod-inference"),
        ] {
            assert_eq!(
                declared_refusal(&format!(
                    "{}{}",
                    declared_route(variable),
                    signed_route(name, reference)
                )),
                format!(
                    "invalid credential entry for host \"keys.test\": `[egress.keys]` holds a \
                     placeholder in the variable {variable}, and the signed route \
                     `[egress.{name}]` fills that variable with a signing placeholder; one \
                     placeholder variable holds one secret, so give `[egress.keys]` another \
                     variable"
                )
            );
        }
        // An `env://` reference counts under its name here too.
        let error = load(&format!(
            "[egress.keys]\ndestinations = [\"keys.test\"]\n\
             secret.ref = \"env://AWS_ACCESS_KEY_ID\"\n{}",
            signed_route("model", "aws://prod")
        ))
        .expect_err("the signed route fills the variable");
        assert!(
            error
                .to_string()
                .contains("fills that variable with a signing placeholder"),
            "{error}"
        );
        // Box strips the own secret of a re-routed entry, and `merge_workload_environment` keeps
        // the placeholder of the signed route, so that entry still loads.
        load(&format!(
            "[egress.gw]\ndestinations = [\"gw.test\"]\nsecret.ref = \"env://AWS_ACCESS_KEY_ID\"\n\
             [[egress.gw.backends]]\nurl = \"https://gateway.example.com\"\n{}",
            signed_route("model", "aws://prod")
        ))
        .expect("a stripped placeholder does not compete with the signing placeholder");
        // A signed secret beside a backend is not a signed route, so its own refusal names it.
        let error = load(
            "[egress.keys]\ndestinations = [\"keys.test\"]\nsecret.ref = \"env://AWS_ACCESS_KEY_ID\"\n\
             [egress.model]\ndestinations = [\"gw.test\"]\nsecret.ref = \"aws://prod\"\n\
             [[egress.model.backends]]\nurl = \"https://gateway.example.com\"\n",
        )
        .expect_err("a signed secret beside a backend is refused");
        assert!(
            error
                .to_string()
                .contains("a destination secret beside a backend must be env://"),
            "{error}"
        );
        // With no signed route, and under another variable, the entry loads.
        load_with(&declared_route("AWS_ACCESS_KEY_ID"), &declared())
            .expect("no signed route fills the variable");
        load_with(
            &format!(
                "{}{}",
                declared_route("AWS_REGION_KEY"),
                signed_route("model", "aws://prod")
            ),
            &declared(),
        )
        .expect("another variable is free");
    }

    /// The same rule holds between an egress route and a remote MCP server, and the refusal names
    /// each table by its section.
    #[test]
    fn one_placeholder_variable_across_egress_and_remote_mcp_is_refused() {
        let secret = |item: &str| EgressSecret {
            required: None,
            reference: format!("op://Personal/{item}/token"),
            env: Some(EnvNames::One("TOKEN".to_string())),
            header: None,
            prefix: None,
            placement: None,
            param: None,
            inject: None,
            phantom_prefix: None,
            kind: None,
            aws: None,
        };
        let entry = |host: &str, protocol: Protocol, item: &str| EgressEntry {
            credential: Default::default(),
            destinations: vec![host.to_string()],
            protocol,
            secret: Some(secret(item)),
            backends: Vec::new(),
        };
        let egress = BTreeMap::from([(
            "github".to_string(),
            entry("api.github.com", Protocol::Http, "GitHub"),
        )]);
        let remote = |item: &str| {
            BTreeMap::from([(
                "github".to_string(),
                entry("mcp.github.com", Protocol::Mcp, item),
            )])
        };
        assert_eq!(
            validate_egress_and_remote(&egress, &remote("GitHubMcp"), &declared())
                .expect_err("one variable, two secrets")
                .to_string(),
            "invalid credential entry for host \"mcp.github.com\": `[mcp.github]` and \
             `[egress.github]` both hold a placeholder in the variable TOKEN, and they name \
             different secrets; one placeholder variable holds one secret, so give one of them \
             another variable"
        );
        validate_egress_and_remote(&egress, &remote("GitHub"), &declared())
            .expect("the server and the route share one secret");
    }

    /// **A declared route takes each other `secret.*` key that an `env://` route takes**: the
    /// phantom prefix, the injection mode, and the placement keys.
    #[test]
    fn a_declared_route_takes_the_other_secret_keys() {
        let route = |name: &str, host: &str, keys: &str| {
            format!(
                "[egress.{name}]\ndestinations = [\"{host}\"]\n\
                 secret.ref = \"op://Private/Anthropic/credential\"\n\
                 secret.env = \"ANTHROPIC_API_KEY\"\n{keys}\n"
            )
        };
        let entries = load_with(
            &route(
                "anthropic",
                "api.anthropic.com",
                "secret.phantom_prefix = \"sk-ant-\"\nsecret.inject = \"always\"\n\
                 secret.header = \"x-api-key\"\nsecret.prefix = \"\"",
            ),
            &declared(),
        )
        .expect("the keys load");
        let routes = super::routes_for(&entries, &declared()).expect("the route builds");
        assert_eq!(routes[0].phantom_prefix(), Some("sk-ant-"));
        assert_eq!(routes[0].phantom(), PhantomCheck::Advisory);
        assert_eq!(
            routes[0].placement,
            Placement::Header {
                name: "x-api-key".to_string(),
                prefix: String::new(),
            }
        );
        routes[0].to_route_spec().expect("the route spec builds");

        for keys in [
            "secret.placement = \"basic_auth\"",
            "secret.placement = \"query_param\"\nsecret.param = \"key\"",
        ] {
            load_with(&route("anthropic", "api.anthropic.com", keys), &declared())
                .unwrap_or_else(|error| panic!("{keys} must load: {error}"));
        }

        // One variable still shares one phantom prefix.
        assert_eq!(
            declared_refusal(&format!(
                "{}{}",
                route("a", "a.test", "secret.phantom_prefix = \"sk-ant-\""),
                route("b", "b.test", ""),
            )),
            "invalid credential entry for host \"b.test\": `b` and `a` both hold a placeholder \
             in the variable ANTHROPIC_API_KEY with a different phantom_prefix; every route \
             that names one variable shares one phantom, so set the same phantom_prefix on both"
        );

        // A signed route still takes neither key, and the refusal names both kinds of route.
        for (key, expected) in [
            (
                "secret.inject = \"always\"",
                "inject tunes the phantom swap, so it belongs only with an env:// reference, one \
                 in a declared scheme, or a credsd token; a signed route (aws:// or credsd://) \
                 mints no phantom to check",
            ),
            (
                "secret.phantom_prefix = \"sk-\"",
                "phantom_prefix sets the minted phantom's prefix, so it belongs only with an \
                 env:// reference, one in a declared scheme, or a credsd token; a signed route \
                 (aws:// or credsd://) mints no phantom",
            ),
        ] {
            assert_eq!(
                load(&format!(
                    "[egress.a]\ndestinations = [\"api.test\"]\nsecret.ref = \"aws://prod\"\n{key}"
                ))
                .expect_err("a signed route mints no phantom")
                .to_string(),
                format!("invalid credential entry for host \"api.test\": {expected}")
            );
        }
    }

    /// **A backend `auth.ref` takes a declared scheme and no placeholder variable**, and the
    /// re-routed entry's own secret stays `env://`.
    #[test]
    fn a_backend_auth_takes_a_declared_scheme_and_the_destination_secret_does_not() {
        let entry = |secret: &str, auth: &str| {
            format!(
                "[egress.github]\ndestinations = [\"api.github.com\"]\n{secret}\n\
                 [[egress.github.backends]]\nurl = \"https://gateway.example.com\"\n{auth}\n"
            )
        };
        let entries = load_with(
            &entry("", "auth.ref = \"op://Personal/Gateway/token\""),
            &declared(),
        )
        .expect("a backend auth names a declared scheme");
        let routes = entries["github"]
            .backend_credential_routes()
            .expect("the backend route builds");
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].mode, RouteMode::BoxOwned);
        assert_eq!(routes[0].provisioned_name(), None);
        routes[0].to_route_spec().expect("a box-owned route");

        assert_eq!(
            declared_refusal(&entry(
                "",
                "auth.ref = \"op://Personal/Gateway/token\"\nauth.env = \"GATEWAY_TOKEN\""
            )),
            "invalid credential entry for host \"api.github.com\": a backend auth takes no env: \
             the box attaches the credential itself, and the workload holds no placeholder for it"
        );
        assert_eq!(
            load(&entry("", "auth.ref = \"op://Personal/Gateway/token\""))
                .expect_err("no table declares `op`")
                .to_string(),
            "invalid credential entry for host \"api.github.com\": secret scheme \"op\" has no \
             `[secret-source.op]` table: declare the secret source that reads it, or use \
             env://NAME for a credential the workload presents as a placeholder, aws://profile \
             for one signed in the boundary, or credsd://<credential> for a credsd-vended \
             credential"
        );
        assert_eq!(
            declared_refusal(&entry(
                "secret.ref = \"op://Personal/GitHub/token\"\nsecret.env = \"GH_TOKEN\"",
                ""
            )),
            "invalid credential entry for host \"api.github.com\": a destination secret beside \
             a backend must be env://: the box provisions a phantom and strips it, and never \
             reads the secret, so a declared secret source has nothing to read for it"
        );
    }

    /// **No `env://` reference reads the credential of a declared source's vault**: an `env://NAME` whose
    /// `NAME` a `pass-secret-env` entry names is refused on a route, on a remote MCP server, and
    /// on a backend auth, by an exact entry or by a prefix entry.
    #[test]
    fn a_reference_to_the_credential_of_a_declared_source_is_refused() {
        let expected = |host: &str, name: &str| {
            format!(
                "invalid credential entry for host {host:?}: the variable {name} is a \
                 credential of the secret source `op` (its `pass-secret-env` names it), so no env:// or secret:// \
                 reference can read it"
            )
        };
        for name in ["OP_SERVICE_ACCOUNT_TOKEN", "OP_SESSION_abc"] {
            let route = format!(
                "[egress.a]\ndestinations = [\"api.test\"]\nsecret.ref = \"env://{name}\"\n"
            );
            assert_eq!(declared_refusal(&route), expected("api.test", name));
            // The re-routed entry's own secret, which the box never reads, is refused too.
            assert_eq!(
                declared_refusal(&format!(
                    "{route}[[egress.a.backends]]\nurl = \"https://gateway.example.com\"\n"
                )),
                expected("api.test", name)
            );
            assert_eq!(
                declared_refusal(&format!(
                    "[egress.a]\ndestinations = [\"api.test\"]\n\
                     [[egress.a.backends]]\nurl = \"https://gateway.example.com\"\n\
                     auth.ref = \"env://{name}\"\n"
                )),
                expected("api.test", name)
            );
            let remote = BTreeMap::from([(
                "tools".to_string(),
                EgressEntry {
                    credential: Default::default(),
                    destinations: vec!["mcp.test".to_string()],
                    protocol: Protocol::Mcp,
                    secret: Some(EgressSecret {
                        required: None,
                        reference: format!("env://{name}"),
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
                    backends: Vec::new(),
                },
            )]);
            assert_eq!(
                validate_egress_and_remote(&BTreeMap::new(), &remote, &declared())
                    .expect_err("a remote MCP server is covered")
                    .to_string(),
                expected("mcp.test", name)
            );
            validate_egress_and_remote(&BTreeMap::new(), &remote, &DeclaredSources::none())
                .expect("no declaration names the variable");
        }
        // A placeholder under the same name is allowed, and so is a `pass-env` name.
        load_with(
            "[egress.a]\ndestinations = [\"api.test\"]\nsecret.ref = \"op://a/b/c\"\n\
             secret.env = \"OP_SERVICE_ACCOUNT_TOKEN\"\n",
            &declared(),
        )
        .expect("a placeholder is not the operator's value");
        load_with(
            "[egress.a]\ndestinations = [\"api.test\"]\nsecret.ref = \"env://OP_ACCOUNT\"\n",
            &declared(),
        )
        .expect("a `pass-env` name is a plain setting");
    }

    #[test]
    fn a_credential_prefix_carrying_a_brace_is_refused_at_configure() {
        let variable = present_variable();
        for prefix in ["Bearer {}", "{}-", "Token {}=", "a{b", "a}b"] {
            let error = load(&format!(
                "[egress.a]\ndestinations = [\"api.test\"]\nsecret.ref = \"env://{variable}\"\nsecret.prefix = {prefix:?}"
            ))
            .expect_err("a brace in the prefix consumes the substitution slot");
            assert!(
                error.to_string().contains("brace"),
                "the refusal names the reason: {error}"
            );
        }
    }

    /// `credential_pattern` is not a key this record accepts.
    #[test]
    fn a_credential_pattern_key_is_not_accepted() {
        let variable = present_variable();
        let parsed: Result<Fixture, _> = toml::from_str(&format!(
            "[egress.a]\ndestinations = [\"api.test\"]\nsecret.ref = \"env://{variable}\"\ncredential_pattern = \"/v1/{{}}/models\""
        ));
        assert!(
            parsed.is_err(),
            "credential_pattern is not a key this version accepts"
        );
    }

    /// The placement key accepts the three available values and defaults to `header`.
    #[test]
    fn a_credential_placement_selects_where_the_credential_lands() {
        let variable = present_variable();
        for (placement, extra) in [
            (None, ""),
            (Some("header"), ""),
            (Some("basic_auth"), ""),
            (Some("query_param"), "secret.param = \"api_key\"\n"),
        ] {
            let key = placement
                .map(|p| format!("secret.placement = {p:?}\n"))
                .unwrap_or_default();
            let entries = load(&format!(
                "[egress.a]\ndestinations = [\"api.test\"]\nsecret.ref = \"env://{variable}\"\n{key}{extra}"
            ))
            .unwrap_or_else(|error| panic!("{placement:?} must be accepted: {error}"));

            // Every accepted placement builds a route spec through the vault's constructors.
            routes_for(&entries).expect("bindings build")[0]
                .to_route_spec()
                .expect("an accepted placement maps to an inject mode");
        }
    }

    /// `url_path` is refused by name, so its absence reads as withheld not misspelled.
    #[test]
    fn the_url_path_placement_is_refused_as_unavailable() {
        let variable = present_variable();
        let error = load(&format!(
            "[egress.a]\ndestinations = [\"api.test\"]\nsecret.ref = \"env://{variable}\"\nsecret.placement = \"url_path\"\n"
        ))
        .expect_err("url_path is not available in this version");

        let message = error.to_string();
        assert!(
            message.contains("not available"),
            "the refusal says it is withheld, not unknown: {message}"
        );
        assert!(
            message.contains("query_param"),
            "and names what to use instead: {message}"
        );
    }

    /// The invalid placement/argument combinations are refused.
    #[test]
    fn an_invalid_placement_combination_is_refused() {
        let variable = present_variable();
        for (extra, why) in [
            ("secret.placement = \"cookie\"\n", "an unknown placement"),
            (
                "secret.placement = \"query_param\"\n",
                "query_param without credential_param",
            ),
            (
                "secret.placement = \"query_param\"\nsecret.param = \"\"\n",
                "an empty parameter name",
            ),
            (
                "secret.placement = \"query_param\"\nsecret.param = \"a&b\"\n",
                "a parameter name that would split on the wire",
            ),
            (
                "secret.placement = \"query_param\"\nsecret.param = \"k\"\nsecret.header = \"x-api-key\"\n",
                "a header name beside a non-header placement",
            ),
            (
                "secret.placement = \"basic_auth\"\nsecret.prefix = \"Bearer \"\n",
                "a prefix beside a non-header placement",
            ),
            (
                "secret.param = \"api_key\"\n",
                "credential_param without the placement that uses it",
            ),
        ] {
            assert!(
                load(&format!(
                    "[egress.a]\ndestinations = [\"api.test\"]\nsecret.ref = \"env://{variable}\"\n{extra}"
                ))
                .is_err(),
                "{why} must be refused"
            );
        }
    }

    /// The two deliverable schemes still load.
    #[test]
    fn a_deliverable_credential_scheme_is_accepted() {
        let variable = present_variable();
        for locator in [format!("env://{variable}"), "aws://prod".to_string()] {
            load(&format!(
                "[egress.a]\ndestinations = [\"api.test\"]\nsecret.ref = {locator:?}"
            ))
            .unwrap_or_else(|error| panic!("{locator} must be accepted: {error}"));
        }
    }

    /// A bare `aws://` (no profile) loads and registers a signed route: the default credential
    /// provider chain signs in-boundary, so nothing is placed in the workload environment.
    #[test]
    fn a_bare_aws_secret_ref_loads() {
        let entries = load(
            r#"
            [egress.a]
            destinations = ["bedrock-runtime.us-west-2.amazonaws.com"]
            secret.ref = "aws://"
            "#,
        )
        .expect("a bare aws:// secret.ref loads");
        let routes = routes_for(&entries).expect("the bare aws route builds a binding");
        assert_eq!(routes.len(), 1);
        assert_eq!(
            routes[0].provisioned_name(),
            None,
            "a signed route places nothing in the workload environment"
        );
        routes[0]
            .to_route_spec()
            .expect("a bare aws route maps to a signed route");
    }

    /// A reserved or unset variable is refused when the binding is built, not when the
    /// file parses: the TOML is well-formed, but the box sets `PATH` itself and an unset
    /// variable would mint a phantom standing in for nothing.
    #[test]
    fn a_credential_may_not_claim_a_reserved_or_unset_variable() {
        for (name, expected) in [
            ("PATH", "reserved"),
            ("HTTPS_PROXY", "reserved"),
            ("LD_PRELOAD", "reserved"),
            ("1TOKEN", "invalid"),
            ("STRANDS_BOX_DEFINITELY_UNSET_VARIABLE", "is not set"),
        ] {
            let entries = load(&format!(
                "[egress.a]\ndestinations = [\"api.test\"]\nsecret.ref = \"env://{name}\""
            ))
            .expect("the file itself is valid");

            // `EgressRoute` holds a locator and implements no `Debug`; match rather
            // than `expect_err`.
            let error = match routes_for(&entries) {
                Ok(_) => panic!("{name} must be refused as a phantom target"),
                Err(error) => error,
            };
            assert!(
                error.to_string().contains(expected),
                "error for {name} must mention {expected:?}: {error}"
            );
        }
    }

    /// A variable holding only whitespace is refused too, not just an unset one.
    #[test]
    fn a_credential_variable_holding_only_whitespace_is_refused() {
        let name = "STRANDS_BOX_WHITESPACE_ONLY_CREDENTIAL";
        for spelling in [" ", "   ", "\n", "\t "] {
            // SAFETY (test): the name is scoped to this test, so nothing else reads or writes it.
            unsafe { std::env::set_var(name, spelling) };

            let entries = load(&format!(
                "[egress.a]\ndestinations = [\"api.test\"]\nsecret.ref = \"env://{name}\""
            ))
            .expect("the file itself is valid");

            let error = match routes_for(&entries) {
                Ok(_) => panic!("{spelling:?} must be refused as a phantom target"),
                Err(error) => error,
            };
            assert!(
                error.to_string().contains("whitespace"),
                "error for {spelling:?} must name the reason: {error}"
            );
        }

        // SAFETY (test): as above.
        unsafe { std::env::remove_var(name) };
    }

    // --- credsd source: secret.type names aws or token, and a missing one signs ---

    /// A credsd signed route provisions nothing in the workload environment.
    #[test]
    fn a_credsd_route_provisions_nothing() {
        let entries = load(
            r#"
            [egress.a]
            destinations = ["bedrock-runtime.us-west-2.amazonaws.com"]
            secret.ref = "credsd://prod-inference"
            "#,
        )
        .expect("valid");
        assert_eq!(
            routes_for(&entries).expect("bindings build")[0].provisioned_name(),
            None,
            "a credsd route signs in-boundary, so it places no phantom"
        );
    }

    /// A `credsd://` source with no declared type is accepted and opens a signed route, as it did
    /// before `secret.type` existed.
    #[test]
    fn a_credsd_source_is_inferred_and_signs() {
        let entries = load(
            r#"
            [egress.a]
            destinations = ["bedrock-runtime.us-west-2.amazonaws.com"]
            secret.ref = "credsd://prod"
            "#,
        )
        .expect("a credsd source infers its type at request time");
        let secret = entries["a"].secret.as_ref().expect("secret");
        assert!(
            EgressEntry::signs_in_boundary(secret),
            "a credsd route signs in-boundary"
        );
        routes_for(&entries).expect("bindings build")[0]
            .to_route_spec()
            .expect("a credsd entry maps to a signed route");
    }

    /// `secret.type = "aws"` is the untyped credsd route: it signs, and it still refuses placement.
    #[test]
    fn a_credsd_aws_type_signs_and_refuses_placement() {
        let entries = load(
            r#"
            [egress.a]
            destinations = ["bedrock-runtime.us-west-2.amazonaws.com"]
            secret.ref = "credsd://prod"
            secret.type = "aws"
            "#,
        )
        .expect("an aws credsd route is valid");
        assert!(routes_for(&entries).expect("bindings build")[0].signs());
        let error = load(
            r#"
            [egress.a]
            destinations = ["bedrock-runtime.us-west-2.amazonaws.com"]
            secret.ref = "credsd://prod"
            secret.type = "aws"
            secret.placement = "basic_auth"
            "#,
        )
        .expect_err("a signed route takes no placement");
        assert!(
            error
                .to_string()
                .contains("takes no header, prefix, placement"),
            "{error}"
        );
    }

    /// A credsd token is refused as a backend `auth` and as a re-routed destination secret, as an
    /// AWS credsd source is.
    #[test]
    fn a_credsd_token_is_refused_beside_a_backend() {
        let auth = load(
            r#"
            [egress.a]
            destinations = ["api.example.com"]
            [[egress.a.backends]]
            url = "https://gateway.example.com"
            auth.ref = "credsd://github"
            auth.type = "token"
            auth.inject = "always"
            "#,
        );
        assert!(
            auth.is_err_and(|error| error.to_string().contains("may not be credsd://")),
            "a backend auth stays out of scope"
        );
        let own = load(
            r#"
            [egress.a]
            destinations = ["api.example.com"]
            secret.ref = "credsd://github"
            secret.type = "token"
            secret.inject = "always"
            [[egress.a.backends]]
            url = "https://gateway.example.com"
            "#,
        )
        .expect_err("a re-routed destination secret is phantom-only");
        assert!(own.to_string().contains("must be env://"), "{own}");
    }

    /// A token route with `secret.env` provisions its placeholder there, and the operator need not
    /// set that variable, because the box reads the token from credsd.
    #[test]
    fn a_credsd_token_route_provisions_its_placeholder_variable() {
        let entries = load_with(
            r#"
            [egress.github]
            destinations = ["api.github.com"]
            secret.ref = "credsd://github"
            secret.type = "token"
            secret.env = "STRANDS_BOX_CREDSD_TOKEN_TEST_UNSET"
            "#,
            &declared(),
        )
        .expect("a token route with a placeholder variable is valid");
        let route = &super::routes_for(&entries, &declared()).expect("bindings build")[0];
        assert_eq!(
            route.provisioned_name(),
            Some("STRANDS_BOX_CREDSD_TOKEN_TEST_UNSET")
        );
        assert_eq!(route.phantom(), PhantomCheck::Strict);
    }

    /// A credsd token route takes `header`, `prefix`, `param` and `phantom_prefix` as an `env://`
    /// route does, and each lands in its route.
    #[test]
    fn a_credsd_token_route_takes_every_placement_key_of_an_env_route() {
        let entries = load_with(
            r#"
            [egress.header]
            destinations = ["api.example.com"]
            secret.ref = "credsd://github"
            secret.type = "token"
            secret.header = "x-api-key"
            secret.prefix = "token "
            secret.phantom_prefix = "ghp_"
            secret.env = "GH_TOKEN"

            [egress.query]
            destinations = ["query.example.com"]
            secret.ref = "credsd://other"
            secret.type = "token"
            secret.placement = "query_param"
            secret.param = "access_token"
            secret.inject = "always"
            "#,
            &declared(),
        )
        .expect("a token route takes the placement keys of an env:// route");
        let header = &entries["header"].secret.as_ref().expect("secret");
        assert_eq!(
            EgressEntry::placement(header),
            Placement::Header {
                name: "x-api-key".to_string(),
                prefix: "token ".to_string(),
            }
        );
        let query = &entries["query"].secret.as_ref().expect("secret");
        assert_eq!(
            EgressEntry::placement(query),
            Placement::QueryParam {
                name: "access_token".to_string(),
            }
        );
        let routes = super::routes_for(&entries, &declared()).expect("bindings build");
        let prefixed = routes
            .iter()
            .find(|route| route.host() == "api.example.com")
            .expect("the header route");
        assert_eq!(prefixed.phantom_prefix(), Some("ghp_"));
        for route in &routes {
            route.to_route_spec().expect("each maps to an opaque route");
        }
    }

    /// A credsd token route takes the placement keys of an `env://` route and maps to an opaque
    /// route with a phantom, not to a signed one.
    #[test]
    fn a_credsd_token_route_takes_placement_and_opens_an_opaque_route() {
        let entries = load(
            r#"
            [egress.github]
            destinations = ["github.com"]
            secret.ref = "credsd://github"
            secret.type = "token"
            secret.placement = "basic_auth"
            secret.inject = "always"
            "#,
        )
        .expect("a token route takes the placement keys");
        let route = &routes_for(&entries).expect("bindings build")[0];
        assert!(!route.signs(), "a token route is attached at one location");
        assert_eq!(
            route.provisioned_name(),
            None,
            "with no secret.env, the workload holds no placeholder"
        );
        assert_eq!(route.phantom(), PhantomCheck::Advisory);
        route
            .to_route_spec()
            .expect("a token route maps to an opaque route");
        assert_eq!(
            credsd_credentials(&entries, &BTreeMap::new()),
            CredsdCredentials {
                signed: Vec::new(),
                tokens: vec!["github"],
            }
        );
    }

    /// A token route with no `secret.env` gives the workload no placeholder, so it must attach on
    /// every request; the default phantom check would refuse each one.
    #[test]
    fn a_credsd_token_route_with_no_placeholder_needs_inject_always() {
        let error = load(
            r#"
            [egress.github]
            destinations = ["api.github.com"]
            secret.ref = "credsd://github"
            secret.type = "token"
            "#,
        )
        .expect_err("no placeholder and a phantom check refuses every request");
        let message = error.to_string();
        assert!(
            message.contains(r#"secret.inject = "always""#) && message.contains("secret.env"),
            "{message}"
        );
    }

    /// A remote MCP server takes a credsd token as an egress route does: the preflight lists its
    /// environment as a token one, and it opens an opaque route, not a signed one.
    #[test]
    fn a_remote_mcp_server_takes_a_credsd_token() {
        let remote_mcp = load(
            r#"
            [egress.tools]
            protocol = "mcp"
            destinations = ["mcp.example.com"]
            secret.ref = "credsd://tools"
            secret.type = "token"
            secret.inject = "always"
            "#,
        )
        .expect("a remote MCP server takes a token route");
        let egress = BTreeMap::new();
        let credentials = credsd_credentials(&egress, &remote_mcp);
        assert_eq!(credentials.tokens, ["tools"]);
        assert!(credentials.signed.is_empty());
        let routes = routes_for_and_remote(&BTreeMap::new(), &remote_mcp, &DeclaredSources::none())
            .expect("bindings build");
        assert!(
            !routes[0].signs(),
            "a token route is attached at one location"
        );
        assert!(untyped_credsd_routes(&BTreeMap::new(), &remote_mcp).is_empty());
    }

    /// `secret.type` takes `aws` or `token` and nothing else.
    #[test]
    fn a_secret_type_other_than_aws_or_token_is_refused() {
        let error = load(
            r#"
            [egress.a]
            destinations = ["api.test"]
            secret.ref = "credsd://prod"
            secret.type = "session_credentials"
            "#,
        )
        .expect_err("the daemon's own word is not a box type");
        assert!(
            error
                .to_string()
                .contains(r#"is not one of "aws" or "token""#),
            "{error}"
        );
    }

    /// A credsd reference with no type is a signed route, so a key of a token route is refused, and
    /// the refusal names `secret.type = "token"`, which the operator may have left out.
    #[test]
    fn an_untyped_credsd_route_with_a_token_key_names_the_token_type() {
        for extra in [
            "secret.placement = \"basic_auth\"",
            "secret.inject = \"always\"",
            "secret.phantom_prefix = \"ghp_\"",
        ] {
            let error = load(&format!(
                "[egress.a]\ndestinations = [\"github.com\"]\nsecret.ref = \"credsd://github\"\n{extra}\n"
            ))
            .expect_err("an untyped credsd route signs");
            assert!(
                error.to_string().contains(
                    r#"set secret.type = "token" if credsd serves a token under this name"#
                ),
                "{extra}: {error}"
            );
        }
        let typed = load(
            "[egress.a]\ndestinations = [\"github.com\"]\nsecret.ref = \"credsd://github\"\n\
             secret.type = \"aws\"\nsecret.inject = \"always\"\n",
        )
        .expect_err("an aws credsd route signs");
        assert!(
            !typed.to_string().contains("secret.type = \"token\""),
            "a typed route needs no hint: {typed}"
        );
    }

    /// A credsd token route with no `secret.env` refuses `phantom_prefix`, which would shape a
    /// placeholder that the workload never holds.
    #[test]
    fn a_credsd_token_route_with_no_placeholder_refuses_phantom_prefix() {
        let error = load(
            "[egress.a]\ndestinations = [\"api.github.com\"]\nsecret.ref = \"credsd://github\"\n\
             secret.type = \"token\"\nsecret.inject = \"always\"\nsecret.phantom_prefix = \"ghp_\"\n",
        )
        .expect_err("the prefix shapes nothing");
        assert!(
            error
                .to_string()
                .contains("phantom_prefix has no effect on a credsd token route"),
            "{error}"
        );
    }

    /// An untyped credsd route on a remote MCP server warns too, and a `secret.type` there counts.
    #[test]
    fn an_untyped_credsd_mcp_server_warns_and_a_typed_one_counts() {
        let untyped = load(
            "[egress.tools]\nprotocol = \"mcp\"\ndestinations = [\"mcp.example.com\"]\n\
             secret.ref = \"credsd://prod\"\n",
        )
        .expect("an untyped remote MCP credsd route is valid");
        assert_eq!(
            untyped_credsd_routes(&BTreeMap::new(), &untyped),
            [("[mcp.tools]".to_string(), "credsd://prod".to_string())]
        );
        assert!(!holds_secret_type(&BTreeMap::new(), &untyped));
        let typed = load(
            "[egress.tools]\nprotocol = \"mcp\"\ndestinations = [\"mcp.example.com\"]\n\
             secret.ref = \"credsd://tools\"\nsecret.type = \"token\"\nsecret.inject = \"always\"\n",
        )
        .expect("a typed remote MCP credsd route is valid");
        assert!(holds_secret_type(&BTreeMap::new(), &typed));
    }

    /// Only a credsd route that names no type warns, and each names its table and reference.
    #[test]
    fn only_an_untyped_credsd_route_warns() {
        let entries = load(
            r#"
            [egress.untyped]
            destinations = ["bedrock-runtime.us-west-2.amazonaws.com"]
            secret.ref = "credsd://prod"

            [egress.typed]
            destinations = ["bedrock-runtime.us-east-1.amazonaws.com"]
            secret.ref = "credsd://prod"
            secret.type = "aws"

            [egress.token]
            destinations = ["api.github.com"]
            secret.ref = "credsd://github"
            secret.type = "token"
            secret.inject = "always"
            "#,
        )
        .expect("valid");
        assert_eq!(
            untyped_credsd_routes(&entries, &BTreeMap::new()),
            [("[egress.untyped]".to_string(), "credsd://prod".to_string())]
        );
        assert!(holds_secret_type(&entries, &BTreeMap::new()));
    }

    /// `secret.type` belongs only with `credsd://`: every other scheme sets its own type.
    #[test]
    fn a_secret_type_is_refused_beside_every_other_scheme() {
        for reference in ["env://TOKEN", "aws://prod"] {
            let text = format!(
                "[egress.a]\ndestinations = [\"api.test\"]\nsecret.ref = {reference:?}\nsecret.type = \"aws\"\n"
            );
            let error = load(&text).expect_err("secret.type is refused here");
            assert!(
                error
                    .to_string()
                    .contains("secret.type belongs only with a credsd://"),
                "{reference}: {error}"
            );
        }
    }

    /// A `credsd://` reference with an empty credential name is refused.
    #[test]
    fn a_credsd_source_with_an_empty_credential_is_refused() {
        let error = load(
            r#"
            [egress.a]
            destinations = ["api.test"]
            secret.ref = "credsd://"
            "#,
        )
        .expect_err("an empty credential names nothing");
        assert!(
            error
                .to_string()
                .contains("a credsd:// reference must name a credential"),
            "{error}"
        );
    }

    /// An `env://` entry with no other keys defaults to a bearer `Authorization` header.
    #[test]
    fn an_env_entry_defaults_to_a_bearer_header() {
        let entries = load(
            r#"
            [egress.a]
            destinations = ["api.stripe.com"]
            secret.ref = "env://TOKEN"
            "#,
        )
        .expect("an env entry with only a ref is valid");
        let secret = entries["a"].secret.as_ref().expect("secret");
        assert_eq!(
            EgressEntry::placement(secret),
            Placement::Header {
                name: "Authorization".to_string(),
                prefix: "Bearer ".to_string(),
            }
        );
    }

    /// The preflight's credential set is every distinct `credsd://` credential, in order — and it
    /// ignores `env://` and `aws://` sources, which name no credsd credential.
    #[test]
    fn credsd_credentials_are_the_distinct_credsd_sources() {
        let entries = load(
            r#"
            [egress.bedrock]
            destinations = ["bedrock-runtime.us-west-2.amazonaws.com"]
            secret.ref = "credsd://prod-inference"

            [egress.also_prod]
            destinations = ["bedrock-runtime.us-east-1.amazonaws.com"]
            secret.ref = "credsd://prod-inference"

            [egress.staging]
            destinations = ["bedrock-runtime.eu-west-1.amazonaws.com"]
            secret.ref = "credsd://staging"

            [egress.stripe]
            destinations = ["api.stripe.com"]
            secret.ref = "env://STRIPE"
            "#,
        )
        .expect("valid");

        assert_eq!(
            credsd_credentials(&entries, &BTreeMap::new()).signed,
            vec!["prod-inference", "staging"],
            "each credsd credential appears once, in declaration order, and env:// is ignored"
        );
    }

    /// A credsd source declared only on a remote MCP server lands in `record.remote_mcp`, not
    /// `record.egress`. `credsd_credentials` takes both maps by construction, so the source is still
    /// covered — keying the preflight to egress alone (an earlier bug) deferred a down daemon to the
    /// first `mcp:call` instead of failing at box start.
    #[test]
    fn credsd_credentials_covers_the_remote_mcp_map() {
        let egress = load(
            r#"
            [egress.stripe]
            destinations = ["api.stripe.com"]
            secret.ref = "env://STRIPE"
            "#,
        )
        .expect("valid");
        let remote_mcp = load(
            r#"
            [egress.remote_bedrock]
            protocol = "mcp"
            destinations = ["bedrock-runtime.us-west-2.amazonaws.com"]
            secret.ref = "credsd://prod-inference"
            "#,
        )
        .expect("valid");

        assert!(
            credsd_credentials(&egress, &BTreeMap::new()) == CredsdCredentials::default(),
            "the credsd source is not in egress, so egress alone names no credential"
        );
        assert_eq!(
            credsd_credentials(&egress, &remote_mcp).signed,
            vec!["prod-inference"],
            "walking both maps covers a credsd source declared only on a remote MCP server"
        );
    }

    /// A box with no credsd source names no credential, so the preflight contacts no daemon.
    #[test]
    fn a_box_with_no_credsd_source_names_no_credential() {
        let entries = load(
            r#"
            [egress.stripe]
            destinations = ["api.stripe.com"]
            secret.ref = "env://STRIPE"
            "#,
        )
        .expect("valid");
        assert_eq!(
            credsd_credentials(&entries, &BTreeMap::new()),
            CredsdCredentials::default()
        );
    }

    /// A credsd credential signs in-boundary, so it refuses header/prefix/placement/param.
    #[test]
    fn a_credsd_source_refuses_placement_keys() {
        for extra in [
            "secret.header = \"x-api-key\"",
            "secret.prefix = \"Bearer \"",
            "secret.placement = \"basic_auth\"",
            "secret.param = \"key\"",
        ] {
            let error = load(&format!(
                "[egress.a]\ndestinations = [\"api.test\"]\nsecret.ref = \"credsd://prod\"\n{extra}"
            ))
            .expect_err(&format!("a credsd route must refuse {extra}"));
            assert!(
                error.to_string().contains("signed"),
                "the refusal says it signs in-boundary: {error}"
            );
        }
    }

    // --- Backend re-routing (request re-routing) ---------------------------------------------

    /// A parse that keeps the serde error, for the fields `load` would panic on.
    fn parse(text: &str) -> Result<BTreeMap<String, EgressEntry>, toml::de::Error> {
        toml::from_str::<Fixture>(text).map(|fixture| fixture.egress)
    }

    /// One backend loads, and its url resolves to scheme + host + port. A secretless `http` entry
    /// is complete when it carries a backend, where without one it is refused.
    #[test]
    fn a_single_backend_loads_and_resolves_its_target() {
        let entries = load(
            r#"
            [egress.github]
            destinations = ["api.github.com"]

            [[egress.github.backends]]
            url = "https://gateway-1.example.com"
            "#,
        )
        .expect("a secretless http entry with a backend is complete");
        let backends = &entries["github"].backends;
        assert_eq!(backends.len(), 1);
        assert_eq!(
            backends[0].target().expect("the url resolves"),
            BackendTarget {
                scheme: BackendScheme::Https,
                host: "gateway-1.example.com".to_string(),
                port: 443,
                path_prefix: String::new(),
            }
        );
    }

    /// Two backend entries whose destinations overlap are refused, like any other overlap: the
    /// overlap check runs on every entry's destinations, not only on entries that carry a secret, so
    /// a request cannot match two backends.
    #[test]
    fn two_backend_entries_on_overlapping_destinations_are_refused() {
        // Two backend entries on one host (implicit vs explicit `:443`): a re-route is matched by
        // host alone on every port, so the one-host-one-reroute rule refuses the pair before the
        // pattern-overlap check, with a message naming that rule.
        let error = load(
            r#"
            [egress.a]
            destinations = ["api.github.com"]
            [[egress.a.backends]]
            url = "https://gw-a.example.com"

            [egress.b]
            destinations = ["api.github.com:443"]
            [[egress.b.backends]]
            url = "https://gw-b.example.com"
            "#,
        )
        .expect_err("two backends on one host have no unambiguous re-route");
        assert!(
            error.to_string().contains("re-routes to a backend")
                && error.to_string().contains("no other entry"),
            "two backend entries on one host are refused by the one-host-one-reroute rule: {error}"
        );
    }

    /// A backend entry's destination may not carry a path: the re-route is matched per connection
    /// (host and port), before the path is known, so a path-scoped destination would silently dial
    /// the original and bypass the backend.
    #[test]
    fn a_backend_destination_may_not_carry_a_path() {
        for destination in ["api.github.com/v1", "api.github.com/*", "*.github.com/x"] {
            let error = load(&format!(
                "[egress.github]\ndestinations = [{destination:?}]\n\n\
                 [[egress.github.backends]]\nurl = \"https://gateway-1.example.com\"\n"
            ))
            .expect_err(&format!(
                "a path-scoped backend destination is refused: {destination}"
            ));
            assert!(
                error.to_string().contains("may not carry a path"),
                "the refusal explains the connection-level match: {error}"
            );
        }
        // Host-only and host:port destinations with a backend still load.
        for destination in ["api.github.com", "api.github.com:8443"] {
            load(&format!(
                "[egress.github]\ndestinations = [{destination:?}]\n\n\
                 [[egress.github.backends]]\nurl = \"https://gateway-1.example.com\"\n"
            ))
            .unwrap_or_else(|e| panic!("{destination} with a backend must load: {e}"));
        }
    }

    /// A backend url may carry a path prefix: the gateway prepends it to the agent's request path.
    /// A trailing slash is trimmed, and a bare `/` is no prefix.
    #[test]
    fn a_backend_url_may_carry_a_path_prefix() {
        for (url, prefix) in [
            ("https://gw.example.com/github", "/github"),
            ("https://gw.example.com/github/", "/github"),
            ("https://gw.example.com/a/b/c", "/a/b/c"),
            ("https://gw.example.com", ""),
            ("https://gw.example.com/", ""),
            ("https://gw.example.com:8443/github", "/github"),
        ] {
            let backend = EgressBackend {
                url: url.to_string(),
                auth: None,
            };
            let target = backend.target().unwrap_or_else(|e| panic!("{url}: {e}"));
            assert_eq!(target.path_prefix, prefix, "{url}");
            assert_eq!(target.host, "gw.example.com", "{url}");
        }
    }

    /// A secretless `http` entry with no backend is still refused: the regression guard for the
    /// relaxation above.
    #[test]
    fn a_secretless_http_entry_with_no_backend_is_still_refused() {
        let error = load(
            r#"
            [egress.a]
            destinations = ["api.github.com"]
            "#,
        )
        .expect_err("a bare http entry declares only a destination");
        assert!(
            error.to_string().contains("add a backend"),
            "the refusal names the backend as one way to complete the entry: {error}"
        );
    }

    /// The default port follows the scheme, and an explicit port is kept.
    #[test]
    fn a_backend_port_defaults_by_scheme_and_keeps_an_explicit_one() {
        for (url, scheme, port) in [
            ("https://gw.example.com", BackendScheme::Https, 443),
            ("http://gw.example.com", BackendScheme::Http, 80),
            ("https://gw.example.com:8443", BackendScheme::Https, 8443),
            ("http://gw.example.com:8080", BackendScheme::Http, 8080),
            // A trailing slash is an empty path, which is allowed.
            ("https://gw.example.com/", BackendScheme::Https, 443),
        ] {
            let backend = EgressBackend {
                url: url.to_string(),
                auth: None,
            };
            let target = backend.target().unwrap_or_else(|e| panic!("{url}: {e}"));
            assert_eq!(target.scheme, scheme, "{url}");
            assert_eq!(target.port, port, "{url}");
            assert_eq!(target.host, "gw.example.com", "{url}");
        }
    }

    /// More than one backend is refused, and the refusal names the one-backend limit.
    #[test]
    fn more_than_one_backend_is_refused() {
        let error = load(
            r#"
            [egress.github]
            destinations = ["api.github.com"]

            [[egress.github.backends]]
            url = "https://gateway-1.example.com"

            [[egress.github.backends]]
            url = "https://gateway-2.example.com"
            "#,
        )
        .expect_err("a second backend is refused at launch");
        assert!(
            error.to_string().contains("at most one backend"),
            "the refusal names the one-backend limit: {error}"
        );
    }

    /// A backend url that is not scheme + host + port + optional path prefix is refused. A query or
    /// fragment is refused; a path prefix is allowed (see `a_backend_url_may_carry_a_path_prefix`).
    #[test]
    fn a_backend_url_must_be_scheme_host_port_and_optional_prefix() {
        for (url, why) in [
            ("https://gw.example.com?x=1", "a query"),
            ("https://gw.example.com/github?x=1", "a query after a path"),
            ("https://gw.example.com#frag", "a fragment"),
            ("gateway-1.example.com", "no scheme"),
            ("https://", "no host"),
            ("ftp://gw.example.com", "a scheme the box cannot dial"),
            ("https://gw.example.com:0", "port zero"),
            ("https://gw.example.com:65536", "a port above the u16 range"),
            ("https://gw.example.com:not-a-port", "a non-numeric port"),
            (
                "https://gw.example.com:/github",
                "an empty port before a prefix",
            ),
        ] {
            let error = load(&format!(
                "[egress.github]\ndestinations = [\"api.github.com\"]\n\n\
                 [[egress.github.backends]]\nurl = {url:?}\n"
            ))
            .expect_err(&format!("{why} must be refused: {url}"));
            assert!(
                error.to_string().contains("backend url")
                    || error.to_string().contains("port must be"),
                "{why}: the refusal names the backend url: {error}"
            );
        }
    }

    /// A destination secret may sit beside a backend, as a phantom-only (strip) route: an `env://`
    /// secret loads and becomes a `StripPhantom` route, and a signed secret is refused (it mints no
    /// phantom to strip).
    #[test]
    fn a_destination_secret_beside_a_backend_is_phantom_only() {
        // SAFETY: namespaced to this test.
        unsafe { std::env::set_var("STRANDS_BOX_DEST_FOR_TESTS", "github-token") };
        let entries = load(
            r#"
            [egress.github]
            destinations = ["api.github.com"]
            secret.ref = "env://STRANDS_BOX_DEST_FOR_TESTS"

            [[egress.github.backends]]
            url = "https://gateway-1.example.com"
            "#,
        )
        .expect("an env:// destination secret beside a backend loads");
        // A backend entry's destination secret is NOT an ordinary binding; it opens with the backend.
        assert!(
            entries["github"]
                .to_bindings()
                .expect("no ordinary binding")
                .is_empty(),
            "a backend entry contributes no ordinary egress binding"
        );
        let routes = entries["github"]
            .backend_credential_routes()
            .expect("routes build");
        assert_eq!(routes.len(), 1, "the destination secret's strip route");
        assert!(
            routes[0].provisioned_name().is_some(),
            "the phantom is still provisioned to the workload"
        );
        // It builds a strip-phantom route spec (no real credential is injected).
        routes[0]
            .to_route_spec()
            .expect("the strip-phantom route builds");
        // SAFETY: as above.
        unsafe { std::env::remove_var("STRANDS_BOX_DEST_FOR_TESTS") };

        // A signed destination secret beside a backend is refused: it mints no phantom to strip.
        let error = load(
            r#"
            [egress.github]
            destinations = ["api.github.com"]
            secret.ref = "aws://prod"

            [[egress.github.backends]]
            url = "https://gateway-1.example.com"
            "#,
        )
        .expect_err("a signed destination secret beside a backend is refused");
        assert!(
            error.to_string().contains("must be env://"),
            "the refusal explains the phantom requirement: {error}"
        );
    }

    /// A backend `auth` is validated like a destination secret, and a valid one loads.
    #[test]
    fn a_backend_auth_is_validated() {
        // Valid: an env:// reference loads (the variable's presence is checked later, at projection).
        load(
            r#"
            [egress.github]
            destinations = ["api.github.com"]

            [[egress.github.backends]]
            url = "https://gateway-1.example.com"
            auth.ref = "env://BOX_GW_TOKEN"
            "#,
        )
        .expect("a backend with a valid env:// auth loads");

        // Invalid: a scheme the box cannot deliver is refused, through the shared secret validation.
        let error = load(
            r#"
            [egress.github]
            destinations = ["api.github.com"]

            [[egress.github.backends]]
            url = "https://gateway-1.example.com"
            auth.ref = "cmd://nope"
            "#,
        )
        .expect_err("a backend auth with an undeliverable scheme is refused");
        assert!(
            error.to_string().contains("deliver"),
            "the backend auth runs the shared secret validation: {error}"
        );
    }

    /// An `aws://` backend auth loads — it is SigV4-signed over the backend host. A `credsd://`
    /// backend auth stays refused (out of scope).
    #[test]
    fn a_credsd_backend_auth_is_refused() {
        // aws:// loads with an explicit scope, on any backend host (no host guessing).
        load(
            "[egress.github]\ndestinations = [\"api.github.com\"]\n\n\
             [[egress.github.backends]]\nurl = \"https://gw.example.com\"\n\
             auth.ref = \"aws://default\"\n\
             auth.aws.service = \"bedrock-agentcore\"\nauth.aws.region = \"us-east-1\"\n",
        )
        .expect("an aws:// backend auth with an explicit scope loads");

        // credsd:// stays refused.
        let error = load(
            "[egress.github]\ndestinations = [\"api.github.com\"]\n\n\
             [[egress.github.backends]]\nurl = \"https://gateway-1.example.com\"\n\
             auth.ref = \"credsd://prod\"\n",
        )
        .expect_err("a credsd:// backend auth is refused");
        assert!(
            error.to_string().contains("credsd"),
            "the refusal names credsd://: {error}"
        );
    }

    /// An `aws://` backend auth whose backend host yields no AWS service/region is refused at load,
    /// rather than loading and refusing every request when the signer cannot derive a scope.
    #[test]
    fn an_aws_backend_auth_without_an_explicit_scope_is_refused() {
        // No `aws.service`/`aws.region`: refused, because Box does not guess a backend's scope.
        let error = load(
            "[egress.github]\ndestinations = [\"api.github.com\"]\n\n\
             [[egress.github.backends]]\nurl = \"https://gw.example.com\"\n\
             auth.ref = \"aws://default\"\n",
        )
        .expect_err("an aws:// backend auth with no explicit scope is refused");
        assert!(
            error.to_string().contains("aws.service") && error.to_string().contains("aws.region"),
            "the refusal names the required scope keys: {error}"
        );

        // `aws.service`/`aws.region` are refused on an `env://` backend auth (no SigV4 scope).
        let on_env = load(
            "[egress.github]\ndestinations = [\"api.github.com\"]\n\n\
             [[egress.github.backends]]\nurl = \"https://gw.example.com\"\n\
             auth.ref = \"env://T\"\nauth.aws.service = \"s\"\nauth.aws.region = \"r\"\n",
        )
        .expect_err("aws scope on an env:// auth is refused");
        assert!(on_env.to_string().contains("aws.service"), "{on_env}");

        // The signer uses the scope verbatim, so a value that is non-empty but malformed — a trailing
        // space, uppercase, or a stray separator — must be refused at load, not accepted and then
        // failing every request with a signature error.
        for bad in ["us-east-1 ", "US-EAST-1", "us-east-1/x", ""] {
            load(&format!(
                "[egress.github]\ndestinations = [\"api.github.com\"]\n\n\
                 [[egress.github.backends]]\nurl = \"https://gw.example.com\"\n\
                 auth.ref = \"aws://default\"\nauth.aws.service = \"bedrock-agentcore\"\n\
                 auth.aws.region = \"{bad}\"\n"
            ))
            .expect_err(&format!(
                "a malformed aws.region {bad:?} is refused at load"
            ));
        }
    }

    /// A host that re-routes to a backend may name no other egress entry, on any port: the gateway
    /// matches a backend by host alone (port-blind), so a sibling entry on another port would load
    /// and then be refused on every request. The loader refuses it, as it does for an MCP host.
    #[test]
    fn a_backend_and_another_entry_on_one_host_are_refused() {
        let error = load(
            "[egress.gh]\ndestinations = [\"api.github.com\"]\nsecret.ref = \"env://GH\"\n\n\
             [egress.gh_alt]\ndestinations = [\"api.github.com:8443\"]\n\n\
             [[egress.gh_alt.backends]]\nurl = \"https://gw.example.com\"\n",
        )
        .expect_err("a backend host that also names a direct entry on another port is refused");
        assert!(
            error.to_string().contains("re-routes to a backend")
                && error.to_string().contains("no other entry"),
            "the refusal names the one-host-one-reroute rule: {error}"
        );

        // A wildcard entry that covers the backend host on another port escapes the exact-host and
        // the port-sensitive overlap checks, but is still refused: a re-route is host-level.
        let wild = load(
            "[egress.wild]\ndestinations = [\"*.github.com:8443\"]\nsecret.ref = \"env://GH\"\n\n\
             [egress.gh]\ndestinations = [\"api.github.com\"]\n\n\
             [[egress.gh.backends]]\nurl = \"https://gw.example.com\"\n",
        )
        .expect_err("a wildcard covering a backend host on another port is refused");
        assert!(
            wild.to_string().contains("covers host") && wild.to_string().contains("no other entry"),
            "the refusal names the host-coverage rule: {wild}"
        );

        // One backend entry alone on its host still loads.
        load(
            "[egress.gh]\ndestinations = [\"api.github.com\"]\n\n\
             [[egress.gh.backends]]\nurl = \"https://gw.example.com\"\n",
        )
        .expect("a lone backend entry loads");
    }

    /// A backend auth needs an https backend, because a credential does not ride a plaintext upstream.
    #[test]
    fn a_backend_auth_needs_an_https_backend() {
        let error = load(
            r#"
            [egress.github]
            destinations = ["api.github.com"]

            [[egress.github.backends]]
            url = "http://gateway-1.example.com"
            auth.ref = "env://BOX_GW_TOKEN"
            "#,
        )
        .expect_err("a credential on a plaintext backend is refused");
        assert!(
            error.to_string().contains("https backend"),
            "the refusal names the https requirement: {error}"
        );

        // An http backend with NO auth is fine.
        load(
            r#"
            [egress.github]
            destinations = ["api.github.com"]

            [[egress.github.backends]]
            url = "http://gateway-1.example.com"
            "#,
        )
        .expect("an http backend with no auth loads");
    }

    /// A destination secret beside an http backend is refused at load: its strip route would trip
    /// the plaintext-credential floor and 403 every request.
    #[test]
    fn a_destination_secret_beside_an_http_backend_is_refused() {
        let error = load(
            r#"
            [egress.github]
            destinations = ["api.github.com"]
            secret.ref = "env://GH"

            [[egress.github.backends]]
            url = "http://gateway-1.example.com"
            "#,
        )
        .expect_err("a destination secret on an http backend is refused");
        assert!(
            error.to_string().contains("http backend") && error.to_string().contains("plaintext"),
            "the refusal names the plaintext http backend: {error}"
        );
    }

    /// A re-routed destination secret is phantom-only, so `secret.inject` has no effect; both
    /// `always` and `phantom` are refused at load rather than silently ignored.
    #[test]
    fn a_destination_secret_inject_beside_a_backend_is_refused() {
        for mode in ["always", "phantom"] {
            let error = load(&format!(
                "[egress.github]\ndestinations = [\"api.github.com\"]\n\
                 secret.ref = \"env://GH\"\nsecret.inject = \"{mode}\"\n\n\
                 [[egress.github.backends]]\nurl = \"https://gw.example.com\"\n"
            ))
            .expect_err("secret.inject beside a backend is refused");
            assert!(
                error.to_string().contains("secret.inject has no effect"),
                "the refusal names the dead inject ({mode}): {error}"
            );
        }
        // Without `inject`, the same re-route loads: the destination secret is phantom-only.
        load(
            "[egress.github]\ndestinations = [\"api.github.com\"]\nsecret.ref = \"env://GH\"\n\n\
             [[egress.github.backends]]\nurl = \"https://gw.example.com\"\n",
        )
        .expect("a re-routed destination secret without inject loads");
    }

    /// `url` is required, and an unknown field inside a backend table is refused by serde.
    #[test]
    fn a_backend_table_is_strict_about_its_fields() {
        let missing_url = parse(
            "[egress.github]\ndestinations = [\"api.github.com\"]\n\n\
             [[egress.github.backends]]\nauth.ref = \"env://X\"\n",
        );
        assert!(missing_url.is_err(), "a backend with no url is refused");

        let unknown_field = parse(
            "[egress.github]\ndestinations = [\"api.github.com\"]\n\n\
             [[egress.github.backends]]\nurl = \"https://gw.example.com\"\nname = \"primary\"\n",
        );
        assert!(
            unknown_field.is_err(),
            "an unknown backend field (e.g. the removed `name`) is refused"
        );
    }

    /// A backend entry yields one dial, keyed by the original destination pattern, carrying the
    /// backend scheme/host/port.
    #[test]
    fn backend_dials_key_by_the_original_destination() {
        let entries = load(
            r#"
            [egress.github]
            destinations = ["api.github.com"]

            [[egress.github.backends]]
            url = "https://gateway-1.example.com:8443"
            "#,
        )
        .expect("valid");
        let dials = entries["github"].backend_dials().expect("dials build");
        assert_eq!(dials.len(), 1, "one dial for the one destination");
        let (_pattern, target) = &dials[0];
        assert_eq!(target.host, "gateway-1.example.com");
        assert_eq!(target.port, 8443);
        assert!(target.is_tls(), "https backend dials TLS");
    }

    /// A backend entry names exactly one destination with an exact host: a wildcard, several
    /// destinations, or a path is refused, because the box presents the backend host on the wire.
    #[test]
    fn a_backend_destination_is_one_exact_host() {
        // Several destinations.
        let several = load(
            r#"
            [egress.github]
            destinations = ["api.github.com", "uploads.github.com"]

            [[egress.github.backends]]
            url = "https://gateway-1.example.com"
            "#,
        )
        .expect_err("several destinations with a backend are refused");
        assert!(
            several.to_string().contains("exactly one destination"),
            "the refusal names the one-destination rule: {several}"
        );

        // A wildcard host.
        let wildcard = load(
            r#"
            [egress.github]
            destinations = ["*.github.com"]

            [[egress.github.backends]]
            url = "https://gateway-1.example.com"
            "#,
        )
        .expect_err("a wildcard destination with a backend is refused");
        assert!(
            wildcard.to_string().contains("may not be a wildcard"),
            "the refusal names the wildcard rule: {wildcard}"
        );
    }

    /// A backend `auth` yields one box-owned credential route, keyed by the ORIGINAL destination,
    /// provisioning no workload variable. An entry with no auth yields none.
    #[test]
    fn backend_auth_routes_are_box_owned_and_key_by_the_original_destination() {
        let with_auth = load(
            r#"
            [egress.github]
            destinations = ["api.github.com"]

            [[egress.github.backends]]
            url = "https://gateway-1.example.com"
            auth.ref = "env://BOX_GW_TOKEN"
            "#,
        )
        .expect("valid");
        let routes = with_auth["github"]
            .backend_credential_routes()
            .expect("routes build");
        assert_eq!(routes.len(), 1);
        assert_eq!(
            routes[0].host(),
            "api.github.com",
            "keyed by the original destination"
        );
        assert_eq!(
            routes[0].provisioned_name(),
            None,
            "the backend credential provisions no workload variable"
        );
        // It builds a box-owned route spec (attach the real token, no phantom).
        routes[0]
            .to_route_spec()
            .expect("the box-owned route builds");

        // `inject` is refused on a backend auth: the credential is the box's own, and the workload
        // presents no placeholder, so a phantom mode would only load a config that then fails.
        for key in [
            "auth.inject = \"phantom\"",
            "auth.inject = \"always\"",
            "auth.phantom_prefix = \"sk-\"",
        ] {
            let error = load(&format!(
                "[egress.github]\ndestinations = [\"api.github.com\"]\n\n\
                 [[egress.github.backends]]\nurl = \"https://gateway-1.example.com\"\n\
                 auth.ref = \"env://BOX_GW_TOKEN\"\n{key}\n"
            ))
            .expect_err(&format!("a backend auth refuses {key}"));
            assert!(
                error
                    .to_string()
                    .contains("no inject, phantom_prefix, or required"),
                "the refusal names the rule for {key}: {error}"
            );
        }

        // No auth: no routes.
        let no_auth = load(
            r#"
            [egress.github]
            destinations = ["api.github.com"]

            [[egress.github.backends]]
            url = "https://gateway-1.example.com"
            "#,
        )
        .expect("valid");
        assert!(
            no_auth["github"]
                .backend_credential_routes()
                .unwrap()
                .is_empty()
        );
    }

    /// A destination with no backend round-trips with an empty backends list (backward compat).
    #[test]
    fn an_entry_with_no_backend_has_an_empty_backends_list() {
        let entries = load(
            r#"
            [egress.a]
            destinations = ["api.stripe.com"]
            secret.ref = "env://TOKEN"
            "#,
        )
        .expect("a plain secret entry still loads");
        assert!(
            entries["a"].backends.is_empty(),
            "an absent backends key is an empty list"
        );
    }

    /// A secret on `host.box.internal` needs a port, and the port may not lead back to the agent
    /// through an `[[agent.ingress]]` entry; a route without a secret, or with a backend, is not
    /// checked.
    #[test]
    fn reserved_name_secret_port_not_ingress() {
        let ingress = vec![crate::record::config::ingress::Ingress {
            listen: "0.0.0.0:8080".to_string(),
            workload_port: 8081,
        }];
        let check = |destination: &str, rest: &str| {
            let fixture: Fixture = toml::from_str(&format!(
                "[egress.local]\ndestinations = [\"{destination}\"]\n{rest}"
            ))
            .expect("test config parses");
            validate_host_loopback_secrets(&fixture.egress, &BTreeMap::new(), &ingress)
        };
        let secret = "secret.ref = \"env://LOCAL_KEY\"\n";
        check("host.box.internal:4259", secret).expect("a service port is accepted");
        check("host.box.internal:4259/v1", secret).expect("a path keeps the port");
        check("llm.local", secret).expect("another host is not checked");
        check("host.box.internal", "").expect("a route with no secret is not checked");
        check(
            "host.box.internal",
            "secret.ref = \"env://LOCAL_KEY\"\n[[egress.local.backends]]\nurl = \"https://gw.example.com\"\n",
        )
        .expect("a re-routed entry is not checked");
        for (destination, expected) in [
            ("host.box.internal", "with no port"),
            ("HOST.box.internal", "with no port"),
            ("host.box.internal:8080", "port 8080"),
            ("host.box.internal:8081/v1", "port 8081"),
        ] {
            let refusal = check(destination, secret)
                .expect_err(destination)
                .to_string();
            assert!(refusal.contains(expected), "{destination}: {refusal}");
            assert!(refusal.contains("[egress.local]"), "{refusal}");
        }
    }
}
