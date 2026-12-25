//! The temporary box in which `policy generate-schema` starts each stdio MCP server.
//!
//! | Step | Owner |
//! |---|---|
//! | Judge the configuration as a run does, except its policy | [`SchemaBox::open`] |
//! | Start one server in its own sandbox, with no network | [`SchemaBox::start`] |
//! | End the programs that the servers left behind | [`SchemaBox::end_programs`] |

use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::Arc;

use tempfile::TempDir;

use crate::error::{BoxError, ConfigError, LayoutError};
use crate::record::config::RunContract;
use crate::record::config::mcp::McpServer;
use crate::record::layout::{BROKER_SOCKET_PATH_LIMIT, BoxRoot, PRIVATE_DIRECTORY, RootLock};
use crate::run::aws_helpers::AwsHelpers;
use crate::run::broker::mcp::{RunningMcpServer, StartedMcpServer};
use crate::run::caller::CallerToken;
use crate::run::commands::{ConfiguredCommands, leave_out_absent};
use crate::run::contain::boundary::{ApprovedReach, EgressMode, GuardedBoxState};
use crate::run::hosted::{Attachment, McpLeafLauncher};
#[cfg(target_os = "macos")]
use crate::run::hosted::{OUTLIVED_LIMIT, end_outlived};

/// A box with no agent, no policy engine, and no gateway, whose folder goes away with it.
pub(crate) struct SchemaBox {
    launcher: McpLeafLauncher,
    #[cfg(target_os = "macos")]
    run_mark: containment::RunMark,
    _lock: RootLock,
    _directory: TempDir,
}

impl SchemaBox {
    /// Judge `config` as a run from `invocation` does, and start nothing.
    pub(crate) fn open(config: &Path, invocation: &Path) -> Result<Self, BoxError> {
        let mut placed = None;
        let contract = RunContract::read_placed(config, invocation, |box_dir| {
            let made = directory_beside(box_dir).map_err(|source| LayoutError::Create {
                path: box_dir.to_path_buf(),
                source,
            })?;
            let (made, _) = placed.insert((made, box_dir.canonicalize().ok()));
            Ok(made.path().to_path_buf())
        })?;
        let (directory, declared) = placed.expect("a read contract placed its box");
        let (mut root, lock) = BoxRoot::lock_directory(directory.path())?;
        root.settle_identity(None)?;
        let workspace = contract.workspace().to_path_buf();
        let request = contract.into_schema_request(&root)?;
        root.initialize_first_use(&request.record)?;
        let mut record = request.record;
        leave_out_absent(&mut record)?;
        let mut commands = ConfiguredCommands::load(&record)?;
        commands.add_aws_helpers(&AwsHelpers::read(&record, &request.sources)?)?;
        let approved = ApprovedReach::judge_with(&record, &request.sources, Arc::new(commands))?;
        if let Some(declared) = &declared {
            refuse_box_state(&approved, declared)?;
        }
        #[cfg(target_os = "macos")]
        let run_mark = containment::RunMark::draw()?;
        // no gateway and no collector listens, and no route gives a placeholder
        let attachment = Attachment {
            proxy_port: 0,
            caller: CallerToken::draw()?,
            telemetry_port: 0,
            trust_bundle: None,
            phantoms: Vec::new(),
            #[cfg(target_os = "macos")]
            run_mark: run_mark.clone(),
        };
        let launcher = McpLeafLauncher::new(
            attachment,
            root,
            record,
            Arc::new(approved),
            request.sources,
            workspace,
            Some(EgressMode::Closed),
            #[cfg(any(
                all(target_os = "macos", feature = "native-filesystem-policy"),
                all(target_os = "linux", feature = "native-filesystem-policy")
            ))]
            None,
        );
        Ok(Self {
            launcher,
            #[cfg(target_os = "macos")]
            run_mark,
            _lock: lock,
            _directory: directory,
        })
    }

    /// Start `server` in the sandbox that its table describes; an error that holds a [`BoxError`] is a
    /// refusal, before the server runs.
    pub(crate) async fn start(&self, server: &McpServer) -> io::Result<StartedMcpServer> {
        let boundary = self
            .launcher
            .prepare(server, server.arguments())
            .map_err(io::Error::other)?;
        let leaf = self.launcher.spawn(boundary).await;
        let leaf = leaf.map_err(io::Error::other)?;
        RunningMcpServer::from_leaf(server, leaf)
    }

    /// End each program that left the process group of its server, after the last server stopped; on
    /// Linux it ended with its server.
    pub(crate) fn end_programs(self) -> Result<(), BoxError> {
        #[cfg(target_os = "macos")]
        end_outlived(&self.run_mark, OUTLIVED_LIMIT)?.report();
        Ok(())
    }
}

/// Refuse a grant over `box_dir`, which holds the state of the box that `run` starts.
fn refuse_box_state(approved: &ApprovedReach, box_dir: &Path) -> Result<(), ConfigError> {
    let guard = GuardedBoxState {
        private: &box_dir.join(PRIVATE_DIRECTORY),
        box_directory: box_dir,
    };
    for (table, grant) in approved.grants() {
        guard
            .judge(&grant.resolved, grant.operation, grant.scope)
            .map_err(|error| ConfigError::Process {
                table: table.to_string(),
                reason: error.to_string(),
            })?;
    }
    Ok(())
}

/// A new folder beside `box_dir`, where no grant that a run accepts reaches it, or in the temporary
/// folder when Box can make none there or its socket would have a path that is too long.
fn directory_beside(box_dir: &Path) -> io::Result<TempDir> {
    let within = |parent: &Path| {
        tempfile::Builder::new()
            .prefix(".schema-")
            .rand_bytes(4)
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(parent)
    };
    let fits = |parent: &&Path| {
        let socket = parent.join(".schema-XXXX/run/box.sock");
        socket.as_os_str().len() <= BROKER_SOCKET_PATH_LIMIT
    };
    box_dir
        .parent()
        .filter(fits)
        .and_then(|parent| within(parent).ok())
        .map_or_else(|| within(&std::env::temp_dir()), Ok)
}
