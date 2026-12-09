//! Commands that produce workspace policy artifacts.

use std::io::Write as _;
use std::path::Path;
use std::process::ExitCode;

use policy::{event_schema_source, generate_mcp_schema_with_omissions};

use crate::error::{BoxError, McpSchemaError};
use crate::record::config::CREDSD_SCHEME;
use crate::record::config::RunContract;
use crate::record::config::egress::EgressSecret;
use crate::record::config::{
    read_mcp_servers, read_remote_mcp_servers, read_secret_sources, read_tool_grammars,
};
use crate::record::layout::BoxRoot;
use crate::run::contain::boundary::ApprovedReach;
use crate::run::hosted::{Attachment, McpLeafLauncher};
use crate::run::secret_sources::{SchemaSecrets, SecretSources};

const ACTION_SCHEMA_FILE: &str = "actions.cedarschema";
const EVENT_SCHEMA_FILE: &str = "events.dwschema";

pub(crate) async fn generate_schema(
    config: &Path,
    output_dir: &Path,
) -> Result<ExitCode, BoxError> {
    let working =
        std::env::current_dir().map_err(|source| McpSchemaError::WorkingDirectory { source })?;
    let config = working.join(config);
    let directory = working.join(output_dir);
    let grammars = read_tool_grammars(&config)?;
    let servers = read_mcp_servers(&config)?;
    // Read the remote servers first: a re-routed one is refused here, so the whole run fails before
    // the stdio loop below spawns any server, rather than spawning them and discarding the result.
    let remote_servers = read_remote_mcp_servers(&config)?;
    // Check each declared program and read each secret that it holds before a stdio server
    // starts, so a source that fails stops the run first, as it stops `run` before a workload.
    let (entries, enabled, tables) = read_secret_sources(&config)?;
    let references = remote_servers
        .iter()
        .filter_map(|server| server.secret.as_ref())
        .map(|secret| secret.reference.as_str());
    let secrets = SecretSources::check_for_references(
        &entries,
        enabled,
        &tables,
        references,
        ::diagnostics::stderr(),
    )?;
    for server in &remote_servers {
        if let Some(secret) = &server.secret
            && secrets.reads(&secret.reference)
        {
            // A placement that discovery cannot use is refused before a program starts for it.
            header_placement(&server.name, secret)?;
            with_secret(&server.name, secret, &secrets, |_| ())?;
        }
    }
    let mut generated = Vec::with_capacity(servers.len());
    if let Some(first) = servers.first() {
        let scratch = tempfile::tempdir().map_err(|source| McpSchemaError::Discover {
            server: first.name.clone(),
            source,
        })?;
        let launcher = offline_launcher(
            &config,
            &working,
            scratch.path(),
            &directory,
            &servers,
            &secrets,
        )
        .map_err(|error| McpSchemaError::Discover {
            server: first.name.clone(),
            source: std::io::Error::other(error),
        })?;
        for server in &servers {
            let response = crate::run::broker::mcp::list_tools(server, &launcher)
                .await
                .map_err(|source| McpSchemaError::Discover {
                    server: server.name.clone(),
                    source: std::io::Error::new(
                        source.kind(),
                        format!("offline listing (network blocked): {source}"),
                    ),
                })?;
            let schema = generate_left_out_warned(&server.name, &response.to_string())?;
            generated.push((server.name.clone(), schema));
        }
    }

    // Remote MCP servers (`[mcp.<name>] type = "http"`) are discovered over HTTP by a direct
    // client, not spawned. There is no gateway before `run`, so the credential is resolved and
    // attached here rather than injected as a phantom.
    for server in remote_servers {
        let auth = match &server.secret {
            Some(secret) => Some(resolve_auth(&server.name, secret, &secrets)?),
            None => None,
        };
        let response = crate::run::broker::mcp_remote::list_tools(&server.url, auth)
            .await
            .map_err(|source| McpSchemaError::Discover {
                server: server.name.clone(),
                source,
            })?;
        let schema = generate_left_out_warned(&server.name, &response.to_string())?;
        generated.push((server.name.clone(), schema));
    }

    let schemas = generated
        .iter()
        .map(|(server, schema)| (server.as_str(), schema.as_str()))
        .collect::<Vec<_>>();
    let actions = grammars
        .compose_action_schema(&schemas)
        .map_err(McpSchemaError::from)?;
    std::fs::create_dir_all(&directory).map_err(|source| McpSchemaError::Write {
        path: directory.clone(),
        source,
    })?;
    let action_path = directory.join(ACTION_SCHEMA_FILE);
    let event_path = directory.join(EVENT_SCHEMA_FILE);
    write_schemas(
        &directory,
        actions.as_bytes(),
        event_schema_source().as_bytes(),
    )?;

    println!("Generated {}", action_path.display());
    println!("Generated {}", event_path.display());
    Ok(ExitCode::SUCCESS)
}

/// Build the local server launcher from the selected config without opening the running box or starting a gateway.
fn offline_launcher(
    config: &Path,
    invocation: &Path,
    scratch: &Path,
    output: &Path,
    servers: &[crate::record::config::mcp::McpServer],
    secrets: &SchemaSecrets,
) -> Result<McpLeafLauncher, BoxError> {
    let contract = RunContract::for_discovery(config, invocation)?;
    let workspace = contract.workspace().to_path_buf();
    let layout = BoxRoot::create_at(scratch.join("box"), "discovery")?;
    let mut request = contract.discovery_request(&layout)?;
    if request.record.mcp != servers {
        return Err(crate::error::ConfigError::Contract {
            reason:
                "local MCP configuration changed while preparing discovery; run the command again"
                    .to_owned(),
        }
        .into());
    }
    crate::run::commands::leave_out_absent(&mut request.record)?;
    let commands = std::sync::Arc::new(secrets.commands().clone().with_tools(&request.record)?);
    let reach = ApprovedReach::judge_with(&request.record, &request.sources, commands)?;
    check_output_grants(&reach, servers, output)?;
    let attachment = Attachment {
        proxy_port: 0,
        telemetry_port: 0,
        trust_bundle: None,
        phantoms: Vec::new(),
    };
    Ok(McpLeafLauncher::new(
        attachment,
        layout,
        request.record,
        std::sync::Arc::new(reach),
        request.sources,
        workspace,
        #[cfg(all(
            any(target_os = "macos", target_os = "linux"),
            feature = "native-filesystem-policy"
        ))]
        None,
    ))
}

/// A server must not be able to edit an old schema or create one before its listing succeeds.
fn check_output_grants(
    reach: &ApprovedReach,
    servers: &[crate::record::config::mcp::McpServer],
    output: &Path,
) -> Result<(), BoxError> {
    use crate::record::layout::{lies_within, resolved_through_links};
    use containment::{Operation, Scope};
    use std::os::unix::fs::MetadataExt as _;
    for name in [ACTION_SCHEMA_FILE, EVENT_SCHEMA_FILE] {
        let authored = output.join(name);
        let (resolved, mut spellings) =
            resolved_through_links(&authored).map_err(|source| McpSchemaError::Write {
                path: authored.clone(),
                source,
            })?;
        spellings.push(authored.clone());
        spellings.push(resolved.clone());
        // A second mount name can refer to a single-link file or to its parent directory.
        // Protect existing ancestors even when the output file has not been created yet.
        let mut identities = std::collections::BTreeSet::new();
        for path in resolved.ancestors() {
            match std::fs::metadata(path) {
                Ok(metadata) => {
                    identities.insert((metadata.dev(), metadata.ino()));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(source) => {
                    return Err(McpSchemaError::Write {
                        path: path.to_owned(),
                        source,
                    }
                    .into());
                }
            }
        }
        for server in servers {
            let table = format!("[mcp.{}]", server.name);
            let checked =
                reach
                    .table(&table)
                    .ok_or_else(|| crate::error::ConfigError::Contract {
                        reason: format!("missing filesystem permissions for {table}"),
                    })?;
            for grant in checked
                .grants
                .iter()
                .filter(|grant| grant.operation == Operation::Write)
            {
                let writes_name = spellings.iter().any(|path| match grant.scope {
                    Scope::Root | Scope::Dir => lies_within(path, &grant.resolved),
                    Scope::File => path == &grant.resolved,
                });
                let writes_alias = match crate::run::commands::contains_protected_identity(
                    &grant.resolved,
                    &identities,
                ) {
                    Ok(found) => found,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
                    Err(source) => {
                        return Err(McpSchemaError::Write {
                            path: authored.clone(),
                            source,
                        }
                        .into());
                    }
                };
                if writes_name || writes_alias {
                    return Err(crate::error::ConfigError::Filesystem {
                        table,
                        entry: grant.authored.clone(),
                        reason: format!("this server could change schema output {}; select an output directory outside its writable paths", authored.display()),
                    }.into());
                }
            }
        }
    }
    Ok(())
}

/// The schema of `server`, after a warning for each tool it leaves out.
fn generate_left_out_warned(server: &str, tools_list: &str) -> Result<String, McpSchemaError> {
    let (schema, omitted) =
        generate_mcp_schema_with_omissions(server, tools_list).map_err(McpSchemaError::from)?;
    for tool in omitted {
        ::diagnostics::diag!(B0403, "{tool}");
    }
    Ok(schema)
}

/// What `used` makes of the secret of `server`, which is read through `secrets` and wiped after.
fn with_secret<T>(
    server: &str,
    secret: &EgressSecret,
    secrets: &SchemaSecrets,
    used: impl FnOnce(&str) -> T,
) -> Result<T, McpSchemaError> {
    let refused = |source: credentials::CredentialError| McpSchemaError::Credential {
        server: server.to_string(),
        reason: source.to_string(),
    };
    let locator = credentials::Locator::parse_uri(&secret.reference).map_err(refused)?;
    refuse_credsd(server, &locator)?;
    let token = secrets.backend().resolve(&locator).map_err(refused)?;
    Ok(used(token.as_str()))
}

/// Refuse a credsd secret of `server`: the schema backend has no credsd source, so this names the
/// limit rather than a missing scheme.
fn refuse_credsd(server: &str, locator: &credentials::Locator) -> Result<(), McpSchemaError> {
    if locator.scheme() == CREDSD_SCHEME {
        return Err(McpSchemaError::CredsdSecret {
            server: server.to_string(),
        });
    }
    Ok(())
}

/// Refuse a secret of `server` whose placement is not a header, which is the one placement that
/// discovery supports.
fn header_placement(server: &str, secret: &EgressSecret) -> Result<(), McpSchemaError> {
    if let Some(placement) = &secret.placement
        && !placement.eq_ignore_ascii_case("header")
    {
        return Err(McpSchemaError::UnsupportedPlacement {
            server: server.to_string(),
            placement: placement.clone(),
        });
    }
    Ok(())
}

/// The `(header, value)` that discovery attaches for `server`, with its secret read through
/// `secrets` and only header placement supported.
fn resolve_auth(
    server: &str,
    secret: &EgressSecret,
    secrets: &SchemaSecrets,
) -> Result<(String, String), McpSchemaError> {
    header_placement(server, secret)?;
    let header = secret
        .header
        .clone()
        .unwrap_or_else(|| "Authorization".to_string());
    let default_prefix = if header.eq_ignore_ascii_case("Authorization") {
        "Bearer "
    } else {
        ""
    };
    let prefix = secret
        .prefix
        .clone()
        .unwrap_or_else(|| default_prefix.to_string());
    let value = with_secret(server, secret, secrets, |token| format!("{prefix}{token}"))?;
    Ok((header, value))
}

/// Stage both outputs before replacing either file. Cooperating Box writers hold the directory
/// lock through both renames and any rollback. An external reader can see the individual renames.
fn write_schemas(directory: &Path, actions: &[u8], events: &[u8]) -> Result<(), McpSchemaError> {
    let at = |path: &Path, source| McpSchemaError::Write {
        path: path.to_owned(),
        source,
    };
    let staging = tempfile::tempdir_in(directory).map_err(|source| at(directory, source))?;
    let stage = |name, bytes: &[u8]| {
        let target = directory.join(name);
        let mut file = tempfile::NamedTempFile::new_in(staging.path())
            .map_err(|source| at(&target, source))?;
        file.write_all(bytes)
            .map_err(|source| at(&target, source))?;
        Ok::<_, McpSchemaError>(file.into_temp_path())
    };
    let new_actions = stage(ACTION_SCHEMA_FILE, actions)?;
    let new_events = stage(EVENT_SCHEMA_FILE, events)?;
    let action_path = directory.join(ACTION_SCHEMA_FILE);
    let event_path = directory.join(EVENT_SCHEMA_FILE);
    let directory_lock = std::fs::File::open(directory).map_err(|source| at(directory, source))?;
    directory_lock
        .lock()
        .map_err(|source| at(directory, source))?;
    let replaceable = |path: &Path| match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() || metadata.is_symlink() => Ok(true),
        Ok(_) => Err(at(
            path,
            std::io::Error::other("expected a regular file or a symlink"),
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(at(path, error)),
    };
    let had_actions = replaceable(&action_path)?;
    replaceable(&event_path)?;
    let backup = staging.path().join("previous-actions");
    if had_actions {
        std::fs::hard_link(&action_path, &backup).map_err(|source| at(&action_path, source))?;
    }
    std::fs::rename(new_actions, &action_path).map_err(|source| at(&action_path, source))?;
    if let Err(error) = std::fs::rename(new_events, &event_path) {
        let rollback = if had_actions {
            std::fs::rename(&backup, &action_path)
        } else {
            std::fs::remove_file(&action_path)
        };
        if let Err(restore) = rollback {
            let retained = staging.keep();
            return Err(at(
                &event_path,
                std::io::Error::other(format!(
                    "{error}; restoring {} failed: {restore}; staged files retained in {}",
                    action_path.display(),
                    retained.display()
                )),
            ));
        }
        return Err(at(&event_path, error));
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::MetadataExt as _;

    use super::*;

    /// A credsd secret on a remote MCP server is refused by name: schema discovery has no credsd
    /// source, so the refusal states the limit, not a missing scheme.
    #[test]
    fn a_credsd_secret_is_refused_by_name() {
        let credsd = credentials::Locator::parse_uri("credsd://github").expect("a locator");
        let error = refuse_credsd("gh", &credsd).expect_err("no credsd source");
        assert!(
            matches!(error, McpSchemaError::CredsdSecret { .. }),
            "{error}"
        );
        assert!(
            error.to_string().contains("reads its secret from credsd"),
            "{error}"
        );
        let env = credentials::Locator::parse_uri("env://GH_TOKEN").expect("a locator");
        refuse_credsd("gh", &env).expect("an env:// secret is read");
    }

    #[test]
    fn an_unwritable_event_destination_preserves_existing_actions() {
        let directory = tempfile::tempdir().unwrap();
        let actions = directory.path().join(ACTION_SCHEMA_FILE);
        std::fs::write(&actions, b"previous actions").unwrap();
        std::fs::create_dir(directory.path().join(EVENT_SCHEMA_FILE)).unwrap();
        assert!(write_schemas(directory.path(), b"new actions", b"events").is_err());
        assert_eq!(std::fs::read(actions).unwrap(), b"previous actions");
    }

    #[test]
    fn writing_a_schema_replaces_its_inode() {
        let directory = tempfile::tempdir().expect("schema directory");
        let path = directory.path().join(ACTION_SCHEMA_FILE);
        std::fs::write(&path, "old schema").expect("old schema");
        let old_inode = std::fs::metadata(&path).expect("old metadata").ino();

        write_schemas(directory.path(), b"new schema", b"events").expect("replace schema");

        let new_inode = std::fs::metadata(&path).expect("new metadata").ino();
        assert_ne!(
            new_inode, old_inode,
            "replacement must rename a separate temporary file over the target"
        );
        assert_eq!(std::fs::read(&path).expect("new schema"), b"new schema");
    }
}
