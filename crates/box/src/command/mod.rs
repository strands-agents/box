//! One module per CLI verb: what each of `strands-box`'s commands does.
//!
//! | Lifetime | Verbs |
//! |---|---|
//! | workspace | [`policy`] |
//! | run | [`run`] |
//!
//! `run::configure` is not a verb. It is the creation mechanism `run` uses, and `run` is the only
//! caller.

pub(crate) mod cli;
pub(crate) mod policy;
pub(crate) mod run;

use std::process::ExitCode;

use crate::command::cli::{Cli, Command, PolicyCommand};
use crate::error::BoxError;
use crate::run::hardening::Hardening;

pub(crate) fn execute(cli: Cli, options: crate::RunOptions<'_>) -> ExitCode {
    let events = options.events;
    let refuse = |code| crate::refuse(events.as_ref(), code);
    // Disable core dumps and restrict process-memory inspection before Box starts its runtime or loads credentials.
    if matches!(cli.command, Command::Run { .. })
        && let Err(error) = Hardening::apply()
    {
        ::diagnostics::diag!(B0118, "refusing to run: {error}");
        refuse(::diagnostics::Code::B0118.into());
        return ExitCode::FAILURE;
    }

    #[cfg(unix)]
    if matches!(cli.command, Command::Run { .. }) && options.terminal.is_none() {
        // Before the configuration is read, which creates the box directory.
        if let Err(error) = crate::run::contain::streams::refuse_directories() {
            ::diagnostics::diag!({ error.code() }, "{error}");
            refuse(error.code());
            return ExitCode::FAILURE;
        }
        #[cfg(target_os = "linux")]
        crate::run::contain::streams::reserve_descriptors();
    }

    #[cfg(all(target_os = "linux", feature = "native-filesystem-policy"))]
    let native_setup = match &cli.command {
        Command::Run { config, .. } => {
            match run::prepare_native(config, options.on_ready.is_some()) {
                Ok(setup) => Some(setup),
                Err(error) => {
                    ::diagnostics::diag!({ error.code() }, "refusing to run: {error}");
                    refuse(error.code());
                    return ExitCode::FAILURE;
                }
            }
        }
        _ => None,
    };

    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(error) => {
            ::diagnostics::diag!(error, "failed to start async runtime: {error}");
            refuse(::diagnostics::Kind::Uncoded(::diagnostics::Severity::Error));
            return ExitCode::FAILURE;
        }
    };

    // A plain multi-threaded runtime. The Shell is `!Send` and needs a `LocalSet`, but it builds its
    // own runtime on its own thread, so a non-yielding Lua loop cannot pin a runtime thread.
    match runtime.block_on(async {
        let signals = if options.on_ready.is_some() {
            Some(crate::run::contain::supervise::Signals::listen()?)
        } else {
            None
        };
        if let Some(on_ready) = options.on_ready {
            on_ready().map_err(|source| crate::error::SuperviseError::Callback { source })?;
        }
        dispatch(
            cli,
            options.terminal,
            signals,
            options.box_id.as_deref(),
            options.policy_decisions,
            #[cfg(all(target_os = "linux", feature = "native-filesystem-policy"))]
            native_setup,
        )
        .await
    }) {
        Ok(code) => code,
        Err(error) => {
            ::diagnostics::diag!({ error.code() }, "{error}");
            refuse(error.code());
            ExitCode::FAILURE
        }
    }
}

/// Route one invocation to the verb it named.
async fn dispatch(
    cli: Cli,
    terminal: Option<std::fs::File>,
    signals: Option<crate::run::contain::supervise::Signals>,
    box_id: Option<&str>,
    policy_decisions: Option<crate::PolicyDecisionSender>,
    #[cfg(all(target_os = "linux", feature = "native-filesystem-policy"))] native_setup: Option<
        run::NativeSetup,
    >,
) -> Result<ExitCode, BoxError> {
    match &cli.command {
        Command::Run { config, workload } => {
            run::execute(
                config,
                workload,
                terminal,
                signals,
                box_id,
                policy_decisions,
                #[cfg(all(target_os = "linux", feature = "native-filesystem-policy"))]
                native_setup.expect("native capabilities prepared before runtime startup"),
            )
            .await
        }
        Command::Policy {
            command: PolicyCommand::GenerateSchema { config, output_dir },
        } => policy::generate_schema(config, output_dir).await,
    }
}
