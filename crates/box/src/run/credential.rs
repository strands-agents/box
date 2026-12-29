//! Turning stored locators into what the proxy needs, and a phantom for the
//! workload.

use std::collections::BTreeMap;
use std::sync::Arc;

use credentials::{Backend, Vault, VaultConfig};

use crate::error::{BoxError, Internal};
use crate::record::config::Record;
use crate::record::config::egress::{
    EgressEntry, EgressRoute, SIGNING_PLACEHOLDER_VARIABLES, credsd_credentials,
    untyped_credsd_routes,
};
use crate::record::config::telemetry::TelemetryEntry;
use crate::run::secret_sources::RouteSecrets;

/// Validate every declared `credsd` credential before the workload starts.
///
/// A box that names no `credsd` source contacts no daemon. Otherwise this confirms the daemon is
/// reachable and speaks the protocol, and that it lists each named credential with the kind its
/// routes read; any gap is a hard failure that stops the run before it spawns the workload. It also
/// warns once for each `credsd://` route that names no `secret.type`.
/// Every map is passed by construction: remote MCP is stored in its own map (`record.remote_mcp`),
/// and telemetry in another, so a credsd source declared only on a `[mcp.<name>] type = "http"`
/// server or a `[telemetry.<label>]` target is covered here rather than deferred to the first
/// request — the failure this preflight exists to prevent.
pub(crate) fn preflight_credsd(
    egress: &BTreeMap<String, EgressEntry>,
    remote_mcp: &BTreeMap<String, EgressEntry>,
    telemetry: &BTreeMap<String, TelemetryEntry>,
) -> Result<(), BoxError> {
    // A `credsd://` route with no `secret.type` signs as AWS, as it did before the key existed. A
    // later release requires the key, so each such route warns once per run.
    for (table, reference) in untyped_credsd_routes(egress, remote_mcp) {
        let line = ::diagnostics::diag!(
            text B0214,
            "{table} reads {reference} with no secret.type, so the box signs it with AWS \
             credentials; set secret.type = \"aws\", or \"token\" for a token. A later release \
             requires secret.type."
        );
        let _ = std::io::Write::write_all(&mut ::diagnostics::stderr().lock(), line.as_bytes());
    }
    let mut names = credsd_credentials(egress, remote_mcp);
    for name in crate::record::config::telemetry::credsd_credentials(telemetry) {
        if !names.signed.contains(&name) {
            names.signed.push(name);
        }
    }
    if names.signed.is_empty() && names.tokens.is_empty() {
        return Ok(());
    }
    // The socket resolves as the per-request fetch resolves it: no vault path is set at run
    // today, so both pass `None` and fall to `CREDSD_SOCKET`, else the platform default.
    credentials::credsd_preflight(None, &names.signed, &names.tokens)?;
    Ok(())
}

/// What projecting the credential bindings produced.
pub(crate) struct Projection {
    /// The credential capabilities the proxy drives.
    pub(crate) capabilities: Vec<(credentials::DestinationPattern, Arc<Vault>)>,

    /// What every process's environment receives: every phantom, plus the signing placeholders.
    pub(crate) workload_environment: Vec<ProvisionedVariable>,
}

/// One variable a route provisions, placed in every process the box starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProvisionedVariable {
    pub(crate) name: String,
    pub(crate) value: String,
}

/// Placeholder AWS credentials for a workload whose destination is a signed route.
const SIGNING_PLACEHOLDERS: [(&str, &str); 2] = [
    (SIGNING_PLACEHOLDER_VARIABLES[0], "AKIAIOSFODNN7EXAMPLE"),
    (
        SIGNING_PLACEHOLDER_VARIABLES[1],
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    ),
];

/// The bindings that share one vault: every binding provisioned under a variable that another of
/// them names, every binding of one credential that the workload holds no placeholder for, or one
/// binding that provisions none.
fn credential_groups(bindings: &[EgressRoute]) -> Vec<Vec<&EgressRoute>> {
    // Routes share a vault when they name one placeholder variable, or one credential that the
    // workload holds no placeholder for, so the box reads that credential once.
    let shares = |binding: &EgressRoute, member: &EgressRoute| {
        if binding.provisioned_names().is_empty() && member.provisioned_names().is_empty() {
            binding
                .credential_without_placeholder()
                .is_some_and(|locator| member.credential_without_placeholder() == Some(locator))
        } else {
            binding
                .provisioned_names()
                .iter()
                .any(|name| member.provisioned_names().contains(name))
        }
    };
    let mut groups: Vec<Vec<&EgressRoute>> = Vec::new();
    for binding in bindings {
        // A binding can join two groups through two of its names, which merges them.
        let (joined, rest): (Vec<_>, Vec<_>) = groups
            .into_iter()
            .partition(|group| group.iter().any(|member| shares(binding, member)));
        let mut merged: Vec<&EgressRoute> = joined.into_iter().flatten().collect();
        merged.push(binding);
        groups = rest;
        groups.push(merged);
    }
    groups
}

/// Each variable the routes of one group provision, once, in the order they name them.
fn group_names<'a>(group: &[&'a EgressRoute]) -> Vec<&'a str> {
    let mut names: Vec<&str> = Vec::new();
    for name in group.iter().flat_map(|route| route.provisioned_names()) {
        if !names.contains(&name.as_str()) {
            names.push(name);
        }
    }
    names
}

/// Open one vault over a group of routes that share one credential authority, failing closed if any
/// route does not resolve. `label` names the vault's tenant; `subject` names the host(s) for an
/// error. Both projection paths open through here, so the fail-closed stance has one home.
fn open_vault<'a>(
    label: &str,
    subject: &str,
    routes: impl IntoIterator<Item = &'a EgressRoute>,
    backend: &Backend,
) -> Result<credentials::Opened, BoxError> {
    let mut config = VaultConfig::new(backend.clone(), format!("{label}-{}", std::process::id()))
        .require_every_route();
    for route in routes {
        config = config.route(route.to_route_spec()?);
    }
    Vault::open(config).map_err(|source| {
        Internal::CredentialProjection(format!(
            "credential for {subject} did not resolve: {source}"
        ))
        .into()
    })
}

/// Open one vault per backend entry group, each holding that entry's strip-phantom destination
/// secret and box-owned backend token together (one credential authority on one destination). The
/// strip route provisions a phantom to the workload; the box-owned token and a signed `aws://` auth
/// are attached at the gateway and placed in no workload environment. An absent credential is hard
/// here. A backend entry keeps its routes in ONE vault, so this groups per entry rather than by
/// provisioned variable the way [`workspace`] does.
fn backend_capabilities(
    groups: &[(credentials::DestinationPattern, Vec<EgressRoute>)],
    backend: &Backend,
) -> Result<Projection, BoxError> {
    let mut capabilities = Vec::with_capacity(groups.len());
    let mut workload_environment = Vec::new();
    for (original, routes) in groups {
        let Some(first) = routes.first() else {
            continue;
        };
        let opened = open_vault("strands-box-backend", first.host(), routes, backend)?;
        // A strip-phantom destination secret mints one phantom, provisioned to the workload under the
        // destination secret's variable name. The box-owned token and a signed `aws://` auth mint none.
        let provisioned_name = routes
            .iter()
            .find_map(|route| route.provisioned_names().first());
        for phantom in opened.phantoms() {
            if let Some(name) = provisioned_name {
                workload_environment.push(ProvisionedVariable {
                    name: name.clone(),
                    value: phantom.token().to_string(),
                });
            }
        }
        capabilities.push((original.clone(), Arc::new(opened.into_vault())));
    }
    Ok(Projection {
        capabilities,
        workload_environment,
    })
}

/// Combine the ordinary routes' provisioned variables with the backend entries' strip-phantom
/// placeholders. A variable named by both an ordinary route and a backend entry's strip route keeps
/// the ORDINARY route's phantom: that route's swap is Strict and needs its own placeholder present,
/// while the backend strip is unconditional and removes whatever value the workload sent. So the two
/// share one placeholder, and the backend's duplicate is dropped.
pub(crate) fn merge_workload_environment(
    ordinary: Vec<ProvisionedVariable>,
    backend: Vec<ProvisionedVariable>,
) -> Vec<ProvisionedVariable> {
    let ordinary_names: std::collections::HashSet<String> = ordinary
        .iter()
        .map(|variable| variable.name.clone())
        .collect();
    let mut merged = ordinary;
    for variable in backend {
        if !ordinary_names.contains(&variable.name) {
            merged.push(variable);
        }
    }
    merged
}

/// Open each vault of `record` through the one backend of `secrets`, which this call consumes,
/// so the declared sources close when it returns.
pub(crate) fn project(
    record: &Record,
    secrets: RouteSecrets,
) -> Result<(Projection, Projection), BoxError> {
    let ordinary = workspace(&record.egress_routes()?, secrets.backend())?;
    let backends = backend_capabilities(&record.backend_credentials()?, secrets.backend())?;
    Ok((ordinary, backends))
}

/// Resolve every declared binding through `backend`, minting one phantom per provisioned variable.
fn workspace(bindings: &[EgressRoute], backend: &Backend) -> Result<Projection, BoxError> {
    let mut capabilities = Vec::with_capacity(bindings.len());
    let mut workload_environment: Vec<ProvisionedVariable> = Vec::new();
    for group in credential_groups(bindings) {
        let binding = group[0];
        let hosts = group
            .iter()
            .map(|binding| binding.host())
            .collect::<Vec<_>>()
            .join(", ");
        let opened = open_vault("strands-box", &hosts, group.iter().copied(), backend)?;

        // A signed binding mints no phantom (nothing is placed for the proxy to
        // match); the routes of one variable share exactly one, placed under each of its names.
        let names = group_names(&group);
        match (names.first(), opened.phantoms()) {
            (Some(_), [phantom, rest @ ..])
                if rest.len() + 1 == group.len()
                    && rest.iter().all(|other| other.token() == phantom.token()) =>
            {
                for name in &names {
                    workload_environment.push(ProvisionedVariable {
                        name: name.to_string(),
                        value: phantom.token().to_string(),
                    });
                }
            }
            // A signed route mints nothing to place. It does need the process to believe it holds
            // credentials, which `SIGNING_PLACEHOLDERS` supplies, once per signed route. `signs()` is
            // asked directly rather than inferred from the absent name: a box-owned route shares that
            // shape (no name, no phantom) yet must not get placeholders, so the distinction is
            // explicit even though only ordinary routes reach here (see the next arm).
            (None, []) if binding.signs() => {
                for (name, value) in SIGNING_PLACEHOLDERS {
                    workload_environment.push(ProvisionedVariable {
                        name: name.to_string(),
                        value: value.to_string(),
                    });
                }
            }
            // Exhaustiveness for a nameless, phantomless, non-signing route: place nothing. A backend
            // box-owned token has this shape, but it opens through `backend_capabilities`, not here
            // (`to_bindings` skips a backend entry), so no route reaches this arm in practice.
            (None, []) => {}
            // A credential the workload holds no placeholder for, such as a credsd token with
            // `secret.inject = "always"` and no `secret.env`: its phantom is placed nowhere, and the
            // gateway attaches the credential to every request to the destinations.
            (None, _) if binding.credential_without_placeholder().is_some() => {}
            // A minted phantom this crate cannot deliver. Unreachable today: `validate` admits
            // only a secret that names a variable (`env://`, or a declared scheme with
            // `secret.env`), a credsd token that the arm above places nowhere, and a signed secret
            // (which mints none), so the two
            (None, phantoms) => {
                return Err(Internal::CredentialProjection(format!(
                    "credential for {} minted {} phantom binding(s) the box cannot place: a \
                     credential with no provisioned variable can only be a signed route, which \
                     mints none",
                    binding.host(),
                    phantoms.len()
                ))
                .into());
            }
            (Some(_), phantoms) => {
                return Err(Internal::CredentialProjection(format!(
                    "credential for {hosts} produced {} phantom bindings for {} routes, expected \
                     one shared phantom",
                    phantoms.len(),
                    group.len()
                ))
                .into());
            }
        }
        // One vault serves every destination of the group; each destination is its own capability.
        let vault = Arc::new(opened.into_vault());
        for member in &group {
            capabilities.push((member.destination().clone(), Arc::clone(&vault)));
        }
    }

    Ok(Projection {
        workload_environment,
        capabilities,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::config::egress::EgressEntry;

    /// `HOME`-free fixture: the credential vault reads no layout, only the locator.
    fn target(toml: &str) -> EgressEntry {
        toml::from_str(toml).expect("the fixture must be a well-formed credential entry")
    }

    /// A credsd token that the workload holds no placeholder for opens one vault for all its
    /// destinations, so the box reads the token once, and a second credential gets its own.
    #[test]
    fn one_credential_without_a_placeholder_shares_one_vault() {
        let token = target(
            "destinations = [\"api.github.com\", \"uploads.github.com\"]\n\
             secret.ref = \"credsd://github\"\nsecret.type = \"token\"\nsecret.inject = \"always\"\n",
        );
        let other = target(
            "destinations = [\"api.example.com\"]\n\
             secret.ref = \"credsd://other\"\nsecret.type = \"token\"\nsecret.inject = \"always\"\n",
        );
        let mut routes = token.to_bindings().expect("bindings build");
        routes.extend(other.to_bindings().expect("bindings build"));
        let groups = credential_groups(&routes);
        let sizes: Vec<usize> = groups.iter().map(Vec::len).collect();
        assert_eq!(sizes, [2, 1], "one vault for each credential");
    }

    /// **One credential under two names places its one phantom in each**, and two credentials of
    /// one route open two vaults on its one destination.
    #[test]
    fn each_name_of_a_credential_holds_its_phantom_and_each_credential_has_a_vault() {
        // SAFETY: the variables are namespaced to this test, so no other test reads or writes them.
        unsafe {
            std::env::set_var("STRANDS_BOX_TWO_NAMES_FOR_TESTS", "sk-two-names");
            std::env::set_var("STRANDS_BOX_SECOND_FOR_TESTS", "sk-second");
        }
        let entry = target(
            r#"
            destinations = ["api.datadoghq.com"]
            [credential.api_key]
            ref = "env://STRANDS_BOX_TWO_NAMES_FOR_TESTS"
            env = ["STRANDS_BOX_TWO_NAMES_FOR_TESTS", "STRANDS_BOX_ALIAS_FOR_TESTS"]
            header = "DD-API-KEY"
            [credential.app_key]
            ref = "env://STRANDS_BOX_SECOND_FOR_TESTS"
            header = "DD-APPLICATION-KEY"
            "#,
        );
        let projection = workspace(
            &entry.to_bindings().expect("bindings build"),
            &Backend::local(),
        )
        .expect("the locators resolve");
        let value = |name: &str| {
            projection
                .workload_environment
                .iter()
                .find(|variable| variable.name == name)
                .map(|variable| variable.value.clone())
                .unwrap_or_else(|| panic!("{name} holds a placeholder"))
        };
        let first = value("STRANDS_BOX_TWO_NAMES_FOR_TESTS");
        assert_eq!(value("STRANDS_BOX_ALIAS_FOR_TESTS"), first);
        assert_ne!(value("STRANDS_BOX_SECOND_FOR_TESTS"), first);
        assert_eq!(projection.workload_environment.len(), 3);
        let [(one, a), (two, b)] = projection.capabilities.as_slice() else {
            panic!("one capability per credential");
        };
        assert_eq!(one, two, "both credentials govern the one destination");
        assert!(!Arc::ptr_eq(a, b), "each credential has its own vault");
    }

    /// Routes whose name lists overlap form one group, so they share one phantom and one vault, and
    /// a route that shares a later name with each of two groups merges them.
    #[test]
    fn routes_whose_names_overlap_form_one_group() {
        let route = |host: &str, names: &str| {
            target(&format!(
                "destinations = [\"{host}\"]\nsecret.ref = \"op://Vault/merge/token\"\n\
                 secret.env = [{names}]\n"
            ))
            .to_bindings()
            .expect("bindings build")
        };
        let mut routes = route("a.example.com", "\"MERGE_A\"");
        routes.extend(route("b.example.com", "\"MERGE_B\""));
        let sizes: Vec<usize> = credential_groups(&routes).iter().map(Vec::len).collect();
        assert_eq!(sizes, [1, 1], "routes with no name in common stay apart");
        // The bridging route's first name is its own, so only its later names join the groups.
        routes.extend(route(
            "c.example.com",
            "\"MERGE_C\", \"MERGE_A\", \"MERGE_B\"",
        ));
        let groups = credential_groups(&routes);
        let sizes: Vec<usize> = groups.iter().map(Vec::len).collect();
        assert_eq!(sizes, [3], "the bridging route merges both groups");
        assert_eq!(group_names(&groups[0]), ["MERGE_A", "MERGE_B", "MERGE_C"]);
    }

    /// A resolved binding mints exactly one phantom, and both copies agree.
    #[test]
    fn a_resolved_binding_mints_one_phantom_both_sides_agree_on() {
        // SAFETY: the variable is namespaced to this test, so no other test reads or
        // writes it, and it is removed before the test returns.
        unsafe { std::env::set_var("STRANDS_BOX_PRESENT_FOR_TESTS", "sk-real-secret") };
        let binding = target(
            r#"
            destinations = ["api.anthropic.com"]
            secret.ref = "env://STRANDS_BOX_PRESENT_FOR_TESTS"
            secret.header = "x-api-key"
            secret.prefix = ""
            "#,
        )
        .to_bindings()
        .expect("an env locator whose variable is set must bind");

        let projection = workspace(&binding, &Backend::local()).expect("the locator resolves");

        assert_eq!(projection.capabilities.len(), 1);
        let variable = &projection.workload_environment[0];
        let (name, value) = (&variable.name, &variable.value);
        assert_eq!(
            name, "STRANDS_BOX_PRESENT_FOR_TESTS",
            "the phantom is provisioned under the variable the locator named"
        );
        assert_ne!(
            value, "sk-real-secret",
            "the workload must receive a phantom, never the real secret"
        );
        assert!(
            !value.is_empty(),
            "an empty phantom would match every outbound request"
        );
        // SAFETY: as above.
        unsafe { std::env::remove_var("STRANDS_BOX_PRESENT_FOR_TESTS") };
    }

    /// Every binding produces a capability, phantom or not.
    #[test]
    fn every_binding_yields_a_capability() {
        // SAFETY: both variables are namespaced to this test.
        unsafe {
            std::env::set_var("STRANDS_BOX_FIRST_FOR_TESTS", "first");
            std::env::set_var("STRANDS_BOX_SECOND_FOR_TESTS", "second");
        }
        let bindings: Vec<_> = [
            r#"
            destinations = ["api.anthropic.com"]
            secret.ref = "env://STRANDS_BOX_FIRST_FOR_TESTS"
            "#,
            r#"
            destinations = ["api.openai.com"]
            secret.ref = "env://STRANDS_BOX_SECOND_FOR_TESTS"
            "#,
        ]
        .into_iter()
        .flat_map(|toml| target(toml).to_bindings().unwrap())
        .collect();

        let projection = workspace(&bindings, &Backend::local()).expect("both locators resolve");

        assert_eq!(
            projection.capabilities.len(),
            2,
            "a dropped capability is a destination reachable with no credential"
        );
        assert_eq!(projection.workload_environment.len(), 2);
        let phantoms: Vec<&str> = projection
            .workload_environment
            .iter()
            .map(|variable| variable.value.as_str())
            .collect();
        assert_ne!(
            phantoms[0], phantoms[1],
            "two secrets sharing one phantom would let either be swapped for the other"
        );
        // SAFETY: as above.
        unsafe {
            std::env::remove_var("STRANDS_BOX_FIRST_FOR_TESTS");
            std::env::remove_var("STRANDS_BOX_SECOND_FOR_TESTS");
        }
    }

    /// One key that serves two hosts gets one phantom, and a strict check accepts it at each host,
    /// whether one route lists both hosts or two routes name one variable.
    #[test]
    fn one_variable_for_two_hosts_provisions_one_phantom_accepted_at_both() {
        // SAFETY: the variable is namespaced to this test, so no other test reads or writes it,
        // and it is removed before the test returns.
        unsafe { std::env::set_var("STRANDS_BOX_SHARED_FOR_TESTS", "ksk-real-secret") };
        let one_route = vec![
            r#"
            destinations = ["management.example.dev", "runtime.example.dev"]
            secret.ref = "env://STRANDS_BOX_SHARED_FOR_TESTS"
            "#,
        ];
        let two_routes = vec![
            r#"
            destinations = ["management.example.dev"]
            secret.ref = "env://STRANDS_BOX_SHARED_FOR_TESTS"
            "#,
            r#"
            destinations = ["runtime.example.dev"]
            secret.ref = "env://STRANDS_BOX_SHARED_FOR_TESTS"
            secret.inject = "always"
            "#,
        ];
        for shape in [one_route, two_routes] {
            let bindings: Vec<_> = shape
                .into_iter()
                .flat_map(|toml| target(toml).to_bindings().unwrap())
                .collect();

            let projection = workspace(&bindings, &Backend::local()).expect("the locator resolves");

            let [variable] = projection.workload_environment.as_slice() else {
                panic!(
                    "one variable is provisioned once: {:?}",
                    projection.workload_environment
                );
            };
            assert_eq!(projection.capabilities.len(), 2, "one capability per host");
            let headers = vec![(
                "Authorization".to_string(),
                format!("Bearer {}", variable.value),
            )];
            for (pattern, vault) in &projection.capabilities {
                let host = pattern.as_written();
                let url = format!("https://{host}/");
                let attachment = vault
                    .attach_for(credentials::Outbound {
                        destination: credentials::Destination {
                            host: &host,
                            port: 443,
                            path: "/",
                        },
                        method: "GET",
                        url: &url,
                        query: "",
                        headers: &headers,
                        body: b"",
                    })
                    .unwrap_or_else(|error| panic!("{host} must accept the one phantom: {error}"));
                assert!(attachment.is_some(), "{host} attaches the credential");
            }
        }
        // SAFETY: as above.
        unsafe { std::env::remove_var("STRANDS_BOX_SHARED_FOR_TESTS") };
    }

    /// A backend entry's credentials open as ONE vault (one control on one destination): the
    /// box-owned backend token provisions no workload variable, and the strip-phantom destination
    /// secret provisions exactly one.
    #[test]
    fn a_backend_entry_opens_one_capability_and_provisions_only_its_strip_phantom() {
        // SAFETY: the variables are namespaced to this test.
        unsafe {
            std::env::set_var("STRANDS_BOX_BACKEND_FOR_TESTS", "gw-real-token");
            std::env::set_var("STRANDS_BOX_DESTSECRET_FOR_TESTS", "dest-token");
        }
        let entry = target(
            r#"
            destinations = ["api.github.com"]
            secret.ref = "env://STRANDS_BOX_DESTSECRET_FOR_TESTS"

            [[backends]]
            url = "https://gateway-1.example.com"
            auth.ref = "env://STRANDS_BOX_BACKEND_FOR_TESTS"
            "#,
        );
        let routes = entry
            .backend_credential_routes()
            .expect("the backend credential routes build");
        assert_eq!(routes.len(), 2, "a strip route and a box-owned route");
        let original = entry
            .primary_destination()
            .expect("pattern builds")
            .expect("a backend entry has one destination");
        let projection = backend_capabilities(&[(original, routes)], &Backend::local())
            .expect("the backend vault opens");
        assert_eq!(
            projection.capabilities.len(),
            1,
            "one control for the one destination"
        );
        assert_eq!(
            projection.workload_environment.len(),
            1,
            "only the strip-phantom destination secret provisions a workload variable"
        );
        let variable = &projection.workload_environment[0];
        assert_eq!(variable.name, "STRANDS_BOX_DESTSECRET_FOR_TESTS");
        assert_ne!(variable.value, "dest-token", "the workload gets a phantom");
        assert_ne!(variable.value, "gw-real-token", "never the backend token");
        // SAFETY: as above.
        unsafe {
            std::env::remove_var("STRANDS_BOX_BACKEND_FOR_TESTS");
            std::env::remove_var("STRANDS_BOX_DESTSECRET_FOR_TESTS");
        }
    }

    /// A backend box launches with its destination secret UNSET: the strip-phantom route mints a
    /// placeholder and strips it, so the box never reads the real value and does not require it. This
    /// is the case a backend exists for — the operator has no destination token.
    #[test]
    fn a_backend_strip_phantom_opens_without_the_destination_secret_set() {
        // SAFETY: the variable is namespaced to this test and is never set; remove it defensively so
        // a stray value from another run cannot mask the property under test.
        unsafe { std::env::remove_var("STRANDS_BOX_UNSET_DESTSECRET_FOR_TESTS") };
        let entry = target(
            r#"
            destinations = ["api.github.com"]
            secret.ref = "env://STRANDS_BOX_UNSET_DESTSECRET_FOR_TESTS"

            [[backends]]
            url = "https://gateway-1.example.com"
            "#,
        );
        let routes = entry
            .backend_credential_routes()
            .expect("the backend credential routes build");
        assert_eq!(routes.len(), 1, "only the strip-phantom destination secret");
        let original = entry
            .primary_destination()
            .expect("pattern builds")
            .expect("a backend entry has one destination");
        let projection = backend_capabilities(&[(original, routes)], &Backend::local())
            .expect("the backend vault opens with the var unset");
        assert_eq!(projection.capabilities.len(), 1);
        assert_eq!(
            projection.workload_environment.len(),
            1,
            "the strip-phantom route still provisions its placeholder"
        );
        let variable = &projection.workload_environment[0];
        assert_eq!(variable.name, "STRANDS_BOX_UNSET_DESTSECRET_FOR_TESTS");
        assert!(
            !variable.value.is_empty(),
            "the workload gets a minted phantom, not the unset real value"
        );
    }

    /// A variable named by both an ordinary route and a backend entry's strip route resolves to ONE
    /// placeholder — the ordinary route's, because its swap is Strict and the backend strip is
    /// unconditional. So the workload holds one value both the direct and the re-routed host handle.
    #[test]
    fn a_shared_variable_keeps_the_ordinary_phantom_and_drops_the_backend_duplicate() {
        let ordinary = vec![ProvisionedVariable {
            name: "GITHUB_TOKEN".to_string(),
            value: "ordinary-phantom".to_string(),
        }];
        let backend = vec![ProvisionedVariable {
            name: "GITHUB_TOKEN".to_string(),
            value: "backend-phantom".to_string(),
        }];
        let merged = merge_workload_environment(ordinary, backend);
        assert_eq!(merged.len(), 1, "one placeholder for the one variable");
        assert_eq!(
            merged[0].value, "ordinary-phantom",
            "the ordinary route's Strict-checked phantom survives; the backend strip is unconditional"
        );
    }

    /// A backend-only variable (no ordinary route names it) is still provisioned.
    #[test]
    fn a_backend_only_variable_is_provisioned() {
        let merged = merge_workload_environment(
            Vec::new(),
            vec![ProvisionedVariable {
                name: "GW_TOKEN".to_string(),
                value: "backend-phantom".to_string(),
            }],
        );
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].name, "GW_TOKEN");
    }

    /// A box that declares no egress resolves nothing.
    #[test]
    fn a_box_with_no_declared_egress_resolves_nothing() {
        let projection = workspace(&[], &Backend::local()).expect("no bindings is not a failure");

        assert!(projection.capabilities.is_empty());
        assert!(projection.workload_environment.is_empty());
    }

    /// **A signed route gives the workload placeholder AWS credentials.**
    ///
    /// The two sets differ here and are equal for an opaque route. That asymmetry is the whole
    #[test]
    fn a_signed_route_places_nothing_and_still_credentials_the_workload() {
        let bindings = target(
            r#"
            destinations = ["bedrock-runtime.us-east-2.amazonaws.com"]
            secret.ref = "aws://default"
            "#,
        )
        .to_bindings()
        .expect("an aws locator binds as a signed route");

        let Ok(projection) = workspace(&bindings, &Backend::local()) else {
            // Resolving the profile needs an ambient AWS identity, which CI may not have. The
            // shape below is what this test is about, so skip rather than assert on the host.
            eprintln!("skipping: no ambient AWS identity to open a signed route with");
            return;
        };

        let names: Vec<&str> = projection
            .workload_environment
            .iter()
            .map(|variable| variable.name.as_str())
            .collect();
        assert!(
            names.contains(&"AWS_ACCESS_KEY_ID") && names.contains(&"AWS_SECRET_ACCESS_KEY"),
            "the workload must receive placeholder credentials, or its own SDK refuses to send: \
             {names:?}"
        );
        assert!(
            !names.contains(&"AWS_SESSION_TOKEN"),
            "no session token is set, so nothing invents one an SDK may validate: {names:?}"
        );
    }

    /// A `credsd://` route with no declared `secret.type` opens as a signed route without contacting
    /// the daemon, and gives the workload placeholder credentials while the proxy gets none.
    ///
    /// Unlike the `aws://` case above, this needs no ambient AWS identity: a signed route resolves
    /// nothing at open, and credsd resolves per request, inferring the type from `material.type`.
    #[test]
    fn a_credsd_route_opens_signed_and_credentials_the_workload() {
        let bindings = target(
            r#"
            destinations = ["bedrock-runtime.us-east-2.amazonaws.com"]
            secret.ref = "credsd://prod-inference"
            "#,
        )
        .to_bindings()
        .expect("an untyped credsd locator binds as a signed route");

        let projection = workspace(&bindings, &Backend::local())
            .expect("a credsd route opens without contacting the daemon");

        let names: Vec<&str> = projection
            .workload_environment
            .iter()
            .map(|variable| variable.name.as_str())
            .collect();
        assert!(
            names.contains(&"AWS_ACCESS_KEY_ID") && names.contains(&"AWS_SECRET_ACCESS_KEY"),
            "the workload receives placeholder credentials: {names:?}"
        );
    }

    /// **A route in a declared scheme opens through the given backend**: its program supplies the
    /// secret, and the placeholder goes under `secret.env`, which the operator did not set.
    #[test]
    fn a_route_in_a_declared_scheme_opens_through_the_given_backend() {
        use crate::run::secret_sources::tests::{PRINTER, StandIn, printer_sources};
        // SAFETY: the variable is namespaced to this test, and no test sets it.
        unsafe { std::env::remove_var("STRANDS_BOX_DECLARED_FOR_TESTS") };
        let program = StandIn::new(PRINTER);
        let secrets = printer_sources(&program);
        let bindings = target(
            r#"
            destinations = ["api.github.com"]
            secret.ref = "op://Personal/GitHub/token"
            secret.env = "STRANDS_BOX_DECLARED_FOR_TESTS"
            "#,
        )
        .to_bindings()
        .expect("a route in a declared scheme binds with no operator value");

        let projection = workspace(&bindings, secrets.backend()).expect("the program runs");

        assert_eq!(program.runs(), 1);
        let [variable] = projection.workload_environment.as_slice() else {
            panic!(
                "one variable is provisioned: {:?}",
                projection.workload_environment
            );
        };
        assert_eq!(variable.name, "STRANDS_BOX_DECLARED_FOR_TESTS");
        assert!(variable.value.starts_with("strands_box_"), "{variable:?}");
        let [(_, vault)] = projection.capabilities.as_slice() else {
            panic!("one capability for the one host");
        };
        let headers = vec![(
            "Authorization".to_string(),
            format!("Bearer {}", variable.value),
        )];
        let attachment = vault
            .attach_for(credentials::Outbound {
                destination: credentials::Destination {
                    host: "api.github.com",
                    port: 443,
                    path: "/",
                },
                method: "GET",
                url: "https://api.github.com/",
                query: "",
                headers: &headers,
                body: b"",
            })
            .expect("the placeholder is accepted");
        assert!(attachment.is_some(), "the vault attaches the secret");
    }

    /// **Only `project` opens a route vault for another module**: no other visible function
    /// takes a backend.
    #[test]
    fn only_project_opens_a_route_vault_for_another_module() {
        let visible: Vec<&str> = include_str!("credential.rs")
            .lines()
            .filter(|line| line.starts_with("pub(crate) fn "))
            .collect();
        assert_eq!(
            visible,
            [
                "pub(crate) fn preflight_credsd(",
                "pub(crate) fn merge_workload_environment(",
                "pub(crate) fn project(",
            ]
        );
    }

    /// **Each vault of a record opens through the secrets that the run read, and takes them**:
    /// a route and a backend token share one run of the program, and no later read starts it.
    #[test]
    fn each_vault_opens_through_the_secrets_of_the_run_and_then_they_close() {
        use crate::record::config::secret_source::tests::entries;
        use crate::run::secret_sources::SecretSources;
        use crate::run::secret_sources::tests::{PRINTER, StandIn};
        let program = StandIn::new(PRINTER);
        let route = |name: &str, toml: &str| (name.to_string(), target(toml));
        let record = Record {
            enforcement: Default::default(),
            version: crate::record::config::RECORD_VERSION,
            experimental_features: Default::default(),
            file_attributes: false,
            gateway: Default::default(),
            limits: Default::default(),
            monty: true,
            box_id: "box-0123456789abcdef".to_string(),
            box_dir: std::path::PathBuf::from("/var/lib/boxes/probe"),
            name: "probe".to_string(),
            policy: None,
            agent: None,
            tool: BTreeMap::new(),
            egress: BTreeMap::from([
                route(
                    "github",
                    r#"
                    destinations = ["api.github.com"]
                    secret.ref = "op://object#A"
                    secret.env = "STRANDS_BOX_DECLARED_FOR_TESTS"
                    "#,
                ),
                route(
                    "rerouted",
                    r#"
                    destinations = ["api.internal.example.com"]
                    [[backends]]
                    url = "https://gateway.example.com"
                    auth.ref = "op://object#B"
                    "#,
                ),
            ]),
            remote_mcp: BTreeMap::new(),
            mcp: Vec::new(),
            contained_mcp: BTreeMap::new(),
            telemetry: BTreeMap::new(),
            enrichment: std::collections::BTreeMap::new(),
            secret_source: entries(&program.table("op", std::path::Path::new("/bin/sh"))),
        };
        let checked = SecretSources::check(&record, &Default::default(), &[], std::io::sink())
            .expect("the program is checked");
        // A clone that a later step kept shares the one set of sources.
        let kept = checked.backend().clone();
        let (_, telemetry) = checked.fetch_telemetry(std::io::sink());
        let (read, secrets) = telemetry
            .expect("no telemetry secret")
            .fetch_routes(std::io::sink());
        assert_eq!(read.len(), 2, "the route and the backend token");
        assert_eq!(program.runs(), 1, "the two entries share one run");

        let (ordinary, backends) =
            project(&record, secrets.expect("the program returns the secret"))
                .expect("each vault opens");

        assert_eq!(ordinary.capabilities.len(), 1);
        assert_eq!(backends.capabilities.len(), 1);
        assert_eq!(program.runs(), 1, "each vault takes the held secret");
        let locator = credentials::Locator::parse_uri("op://object#A").expect("the reference");
        let refusal = kept
            .resolve(&locator)
            .expect_err("the first read after the vaults open is refused")
            .to_string();
        assert!(refusal.contains("is closed"), "{refusal}");
        assert_eq!(program.runs(), 1);
    }
}
