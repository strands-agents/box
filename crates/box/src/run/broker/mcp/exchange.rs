//! One client connection to one running MCP server, relayed frame by frame.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use egress_gateway::McpTarget;
use policy::{
    Decision, DiscoveryFailure, GovernedBox, ListPage, McpReply, Outcome, PendingToolResponse,
    PolicyEngine, Principal, Request, RequestId, ServerDiscovery,
};
use serde_json::Value;

use super::admission::{McpRequestAdmission, admit_tool_call};
use super::discovery::{CompletionOutcome, DiscoveryRegistry, StagedList, failure_response};
use super::jsonrpc::{
    emit_request_error, emit_text, id_key, invalid_data, is_request_id, list_cursor,
    optional_request_id, require_request_id,
};
use super::server::{
    MCP_BROKER_IO_TIMEOUT, MCP_DISCOVERY_RESPONSE_TIMEOUT, RunningMcpServer, read_server_frame,
    single_line, validate_initialize_result,
};
use crate::run::telemetry::{DecisionRecorder, EffectiveDecision, McpToolCallRecord};

mod protocol_2026_07_28;

/// How long an MCP caller can wait to enter the exchange input queue.
pub(super) const MCP_INPUT_SEND_TIMEOUT: std::time::Duration =
    std::time::Duration::from_millis(100);

/// The number of pending inputs one MCP exchange can retain.
pub(super) const MCP_INPUT_CHANNEL_CAPACITY: usize = 64;

/// The most server requests one connection can have awaiting the client's reply.
const MAXIMUM_PENDING_SERVER_REQUESTS: usize = 64;

/// The longest id or method a remembered server request can carry.
const MAXIMUM_SERVER_REQUEST_FIELD_BYTES: usize = 256;

/// How long a server has to answer a `tools/list` before its discovery fails.
const LIST_REPLY_TIMEOUT: std::time::Duration = if cfg!(test) {
    std::time::Duration::from_secs(5)
} else {
    MCP_DISCOVERY_RESPONSE_TIMEOUT
};

/// Numbers each exchange, so its catalog pages accumulate apart from every other's.
static NEXT_CONNECTION: AtomicU64 = AtomicU64::new(1);

enum McpInput {
    Bytes(Vec<u8>),
    Eof,
    Stop,
}

struct LocalTask<T> {
    task: Option<tokio::task::JoinHandle<T>>,
}

impl<T> LocalTask<T> {
    fn new(task: tokio::task::JoinHandle<T>) -> Self {
        Self { task: Some(task) }
    }

    async fn abort_and_join(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

impl<T> Drop for LocalTask<T> {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

/// One running exchange between a client and its MCP server.
pub(crate) struct McpProgram {
    input: tokio::sync::mpsc::Sender<McpInput>,
    cancellation: tokio::sync::watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<io::Result<()>>>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum McpConnectionPhase {
    AwaitingInitialize,
    AwaitingInitialized,
    Active,
    PerRequestMetadata,
}

/// An admitted item call awaiting a terminal or indeterminate outcome.
struct RecordedCall {
    request_id: RequestId,
    /// The per-tool `::response` an allowed `tools/call` owes beside `mcp:call::response`.
    tool_response: Option<PendingToolResponse>,
    method: String,
    tool: Option<String>,
    prompt: Option<String>,
    uri: Option<String>,
    /// The call's tool-call record, which this call's reply ends.
    tool_call: Option<McpToolCallRecord>,
}

/// A client's `tools/list` awaiting the server's reply.
struct PendingList {
    id: Value,
    cursor: Option<String>,
    /// When a captured list fails, or `None` for a list that is relayed but not captured.
    deadline: Option<Instant>,
}

/// The final page's reply, held until its schema stages.
struct HeldReply {
    staged: std::pin::Pin<Box<dyn std::future::Future<Output = StagedList>>>,
    raw: Vec<u8>,
    id: Value,
    release: super::discovery::DiscoveryReleaseGuard,
}

struct McpConnection {
    key: String,
    phase: McpConnectionPhase,
    initialize_id: Option<String>,
    in_flight: std::collections::BTreeSet<String>,
    recorder: Arc<DecisionRecorder>,
    decided_calls: BTreeMap<String, RecordedCall>,
    lists: BTreeMap<String, PendingList>,
    /// Server requests forwarded to the client, by id, with the method each one asked.
    server_requests: BTreeMap<String, String>,
    modern_requests: BTreeMap<String, super::protocol_2026_07_28::ModernRequest>,
    /// Cancelled request IDs and their retained string allocations, in bytes.
    cancelled: BTreeMap<String, usize>,
    pending_inputs: VecDeque<super::protocol_2026_07_28::PendingInputs>,
    /// Final-page replies waiting for their schema, in the order the server sent them.
    held: VecDeque<HeldReply>,
    policy: Arc<PolicyEngine>,
    governed: GovernedBox,
}

/// The frames, channels, and identity one exchange works with.
struct Exchange<'a> {
    running: &'a mut RunningMcpServer,
    registry: &'a Arc<DiscoveryRegistry>,
    frames: &'a tokio::sync::mpsc::Sender<super::super::host::OutboundFrame>,
    program: crate::run::broker::protocol::ProgramId,
    connection: &'a mut McpConnection,
}

impl McpProgram {
    #[allow(clippy::too_many_arguments)]
    pub(in crate::run::broker) fn spawn(
        running: RunningMcpServer,
        stdout: tokio::process::ChildStdout,
        registry: Arc<DiscoveryRegistry>,
        frames: tokio::sync::mpsc::Sender<super::super::host::OutboundFrame>,
        program: crate::run::broker::protocol::ProgramId,
        policy: Arc<PolicyEngine>,
        governed: GovernedBox,
        recorder: Arc<DecisionRecorder>,
    ) -> (Self, tokio::sync::oneshot::Receiver<()>) {
        let (input, receiver) = tokio::sync::mpsc::channel(MCP_INPUT_CHANNEL_CAPACITY);
        let (cancellation, cancelled) = tokio::sync::watch::channel(false);
        let (completed, completion) = tokio::sync::oneshot::channel();
        let task = tokio::task::spawn_local(async move {
            let result = run_mcp_program(
                running, stdout, registry, frames, program, policy, governed, recorder, receiver,
                cancelled,
            )
            .await;
            let _ = completed.send(());
            result
        });
        (
            Self {
                input,
                cancellation,
                task: Some(task),
            },
            completion,
        )
    }

    pub(crate) async fn input(&self, bytes: Vec<u8>) -> io::Result<()> {
        self.send_input(McpInput::Bytes(bytes)).await
    }

    pub(crate) async fn eof(&self) -> io::Result<()> {
        self.send_input(McpInput::Eof).await
    }

    async fn send_input(&self, input: McpInput) -> io::Result<()> {
        tokio::time::timeout(MCP_INPUT_SEND_TIMEOUT, self.input.send(input))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the MCP exchange input queue did not accept input",
                )
            })?
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "the MCP exchange stopped"))
    }

    pub(crate) async fn stop_and_wait(&mut self) -> io::Result<()> {
        self.cancellation.send_replace(true);
        let _ = tokio::time::timeout(MCP_INPUT_SEND_TIMEOUT, self.input.send(McpInput::Stop)).await;
        self.join().await
    }

    pub(crate) async fn join(&mut self) -> io::Result<()> {
        self.task
            .take()
            .ok_or_else(|| io::Error::other("the MCP exchange was already joined"))?
            .await
            .map_err(io::Error::other)?
    }

    #[cfg(test)]
    pub(super) fn input_capacity(&self) -> usize {
        self.input.capacity()
    }
}

impl Drop for McpProgram {
    fn drop(&mut self) {
        self.cancellation.send_replace(true);
    }
}

enum ProgramEvent {
    Input(Option<McpInput>),
    Output(Option<io::Result<Vec<u8>>>),
    ListDeadline,
    Staged(StagedList),
}

enum ProgramAction {
    Continue,
    Close,
}

#[allow(clippy::too_many_arguments)]
async fn run_mcp_program(
    mut running: RunningMcpServer,
    stdout: tokio::process::ChildStdout,
    registry: Arc<DiscoveryRegistry>,
    frames: tokio::sync::mpsc::Sender<super::super::host::OutboundFrame>,
    program: crate::run::broker::protocol::ProgramId,
    policy: Arc<PolicyEngine>,
    governed: GovernedBox,
    recorder: Arc<DecisionRecorder>,
    mut input: tokio::sync::mpsc::Receiver<McpInput>,
    mut cancellation: tokio::sync::watch::Receiver<bool>,
) -> io::Result<()> {
    let (server_frames, mut server_output) = tokio::sync::mpsc::channel(8);
    let mut reader = LocalTask::new(tokio::task::spawn_local(read_server_frames(
        stdout,
        server_frames,
    )));
    let mut completion = registry.completion();
    let mut registry_changes = registry.changes();
    let initial_admission = registry.admit_open(running.server());
    let mut connection = McpConnection {
        key: format!("stdio-{}", NEXT_CONNECTION.fetch_add(1, Ordering::Relaxed)),
        phase: McpConnectionPhase::AwaitingInitialize,
        initialize_id: None,
        in_flight: std::collections::BTreeSet::new(),
        recorder,
        decided_calls: BTreeMap::new(),
        lists: BTreeMap::new(),
        server_requests: BTreeMap::new(),
        modern_requests: BTreeMap::new(),
        cancelled: BTreeMap::new(),
        pending_inputs: VecDeque::new(),
        held: VecDeque::new(),
        policy: Arc::clone(&policy),
        governed: governed.clone(),
    };
    let mut client_frames = VecDeque::new();
    let mut client_input_closed = false;
    // Box ended the connection over what its server sent or did not do in time, or over a tool list
    // that failed on another connection or that the client cancelled.
    let mut closed_by_box = false;

    let result = if let Err(error) = initial_admission {
        Err(error)
    } else {
        let exchange = async {
            loop {
                let deadline = connection
                    .lists
                    .values()
                    .filter_map(|list| list.deadline)
                    .min();
                let event = if let Some(frame) = client_frames.pop_front() {
                    let mut exchange = Exchange {
                        running: &mut running,
                        registry: &registry,
                        frames: &frames,
                        program,
                        connection: &mut connection,
                    };
                    match handle_client_frame(frame, &mut exchange, &policy, &governed).await {
                        Ok(ProgramAction::Continue) => continue,
                        Ok(ProgramAction::Close) => break Ok(()),
                        Err(error) => break Err(error),
                    }
                } else {
                    tokio::select! {
                        input = input.recv() => ProgramEvent::Input(input),
                        output = server_output.recv() => ProgramEvent::Output(output),
                        () = sleep_until(deadline), if deadline.is_some() => ProgramEvent::ListDeadline,
                        staged = next_staged(&mut connection.held), if !connection.held.is_empty() => {
                            ProgramEvent::Staged(staged)
                        }
                        changed = completion.changed() => {
                            if changed.is_err()
                                || *completion.borrow_and_update() == CompletionOutcome::Closing
                            {
                                break Err(io::Error::new(
                                    io::ErrorKind::Interrupted,
                                    "MCP discovery is closing",
                                ));
                            }
                            continue;
                        }
                        changed = registry_changes.changed() => {
                            // A held reply is answered first, even when its own staging failed the server.
                            if changed.is_err()
                                || (connection.held.is_empty()
                                    && registry.admit_open(running.server()).is_err())
                            {
                                closed_by_box = changed.is_ok()
                                    && *completion.borrow() != CompletionOutcome::Closing;
                                break Err(io::Error::new(
                                    io::ErrorKind::PermissionDenied,
                                    "the MCP server has a terminal discovery failure",
                                ));
                            }
                            continue;
                        }
                    }
                };
                let mut exchange = Exchange {
                    running: &mut running,
                    registry: &registry,
                    frames: &frames,
                    program,
                    connection: &mut connection,
                };
                let outcome = match event {
                    ProgramEvent::Input(Some(McpInput::Bytes(_))) if client_input_closed => Err(
                        io::Error::new(io::ErrorKind::BrokenPipe, "MCP stdin is closed"),
                    ),
                    ProgramEvent::Input(Some(McpInput::Bytes(bytes))) => {
                        exchange.running.complete_frames(&bytes).map(|complete| {
                            client_frames.extend(complete);
                            ProgramAction::Continue
                        })
                    }
                    ProgramEvent::Input(Some(McpInput::Eof)) => {
                        client_input_closed = true;
                        let final_frame = match exchange.running.take_pending() {
                            Some(frame) => {
                                handle_client_frame(frame, &mut exchange, &policy, &governed).await
                            }
                            None => Ok(ProgramAction::Continue),
                        };
                        match final_frame {
                            Ok(ProgramAction::Continue) => exchange
                                .running
                                .close_stdin()
                                .await
                                .map(|()| ProgramAction::Continue),
                            outcome => outcome,
                        }
                    }
                    ProgramEvent::Input(Some(McpInput::Stop) | None) => Ok(ProgramAction::Close),
                    ProgramEvent::Output(Some(Ok(frame))) => {
                        let outcome = forward_server_frame(&frame, &mut exchange).await;
                        closed_by_box = match &outcome {
                            Ok(action) => matches!(action, ProgramAction::Close),
                            // This kind is a failed write to the client, which takes no answer.
                            Err(error) => error.kind() != io::ErrorKind::ConnectionAborted,
                        };
                        outcome
                    }
                    ProgramEvent::Output(Some(Err(error))) => {
                        // An ended stdout is the server's own close, not a message from it.
                        closed_by_box = error.kind() != io::ErrorKind::UnexpectedEof;
                        Err(error)
                    }
                    ProgramEvent::Output(None) => Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "the MCP server closed stdout",
                    )),
                    ProgramEvent::ListDeadline => expire_lists(&mut exchange).await,
                    ProgramEvent::Staged(staged) => release_held_reply(staged, &mut exchange)
                        .await
                        .inspect(|action| closed_by_box = matches!(action, ProgramAction::Close)),
                };
                match outcome {
                    Ok(ProgramAction::Continue) => {}
                    Ok(ProgramAction::Close) => break Ok(()),
                    Err(error) => break Err(error),
                }
            }
        };
        tokio::pin!(exchange);
        tokio::select! {
            result = &mut exchange => result,
            () = wait_for_cancellation(&mut cancellation) => Ok(()),
        }
    };

    // The server did not take its input or send a tool list in time.
    closed_by_box |= matches!(&result, Err(error) if error.kind() == io::ErrorKind::TimedOut);
    let result = match result {
        Err(error) => {
            let mut exchange = Exchange {
                running: &mut running,
                registry: &registry,
                frames: &frames,
                program,
                connection: &mut connection,
            };
            // A client that closed its input let the server go, so that stop is no failure.
            let stopped = if client_input_closed {
                None
            } else {
                server_stop(exchange.running, &error).await
            };
            if stopped.is_some() {
                forward_remaining_output(&mut server_output, &mut exchange).await;
                settle_held_replies(&mut exchange, &mut cancellation).await;
            }
            fail_pending_lists(&mut exchange).await;
            match stopped {
                Some(stop) => Err(answer_stopped_server(
                    &mut exchange,
                    stop,
                    &mut client_frames,
                    &mut input,
                    &mut cancellation,
                )
                .await),
                None => Err(error),
            }
        }
        ok => ok,
    };
    let server_stopped = matches!(&result, Err(error) if is_server_stop(error));
    if closed_by_box && !server_stopped {
        let mut exchange = Exchange {
            running: &mut running,
            registry: &registry,
            frames: &frames,
            program,
            connection: &mut connection,
        };
        answer_closed_connection(&mut exchange).await;
    }
    registry.connection_closed(&connection.key);
    reader.abort_and_join().await;
    let cleanup = running.stop_and_wait().await;
    let pending = std::mem::take(&mut connection.decided_calls);
    let exchange = Exchange {
        running: &mut running,
        registry: &registry,
        frames: &frames,
        program,
        connection: &mut connection,
    };
    let mut recorded = Ok(());
    for call in pending.into_values() {
        recorded = recorded.and(record_response_leg(
            &exchange,
            call,
            CallEnd::Ended(McpReply::Indeterminate),
        ));
    }
    result.and(cleanup).and(recorded)
}

async fn next_staged(held: &mut VecDeque<HeldReply>) -> StagedList {
    match held.front_mut() {
        Some(reply) => reply.staged.as_mut().await,
        None => std::future::pending().await,
    }
}

/// Send the oldest held reply, or the failure that replaces it.
async fn release_held_reply(
    staged: StagedList,
    exchange: &mut Exchange<'_>,
) -> io::Result<ProgramAction> {
    let Some(reply) = exchange.connection.held.pop_front() else {
        return Ok(ProgramAction::Continue);
    };
    let server = exchange.running.server().to_string();
    match staged {
        StagedList::Released => {
            emit_text(
                exchange.frames,
                exchange.program,
                &reply.raw,
                Some(reply.release),
            )
            .await?;
            Ok(ProgramAction::Continue)
        }
        StagedList::Failed(failure) => {
            emit_list_failure(exchange, &server, failure, &reply.id, reply.release).await
        }
        StagedList::Closing => Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "MCP discovery is closing",
        )),
    }
}

async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await,
        None => std::future::pending().await,
    }
}

async fn wait_for_cancellation(cancellation: &mut tokio::sync::watch::Receiver<bool>) {
    loop {
        if *cancellation.borrow_and_update() || cancellation.changed().await.is_err() {
            return;
        }
    }
}

async fn read_server_frames(
    stdout: tokio::process::ChildStdout,
    frames: tokio::sync::mpsc::Sender<io::Result<Vec<u8>>>,
) {
    let mut stdout = tokio::io::BufReader::new(stdout);
    loop {
        let frame = read_server_frame(&mut stdout).await;
        let stopped = frame.is_err();
        let sent = tokio::time::timeout(MCP_BROKER_IO_TIMEOUT, frames.send(frame)).await;
        if !matches!(sent, Ok(Ok(()))) || stopped {
            break;
        }
    }
}

/// Fail each captured list whose server has not replied in time.
async fn expire_lists(exchange: &mut Exchange<'_>) -> io::Result<ProgramAction> {
    let now = Instant::now();
    let expired: Vec<String> = exchange
        .connection
        .lists
        .iter()
        .filter(|(_, list)| list.deadline.is_some_and(|deadline| deadline <= now))
        .map(|(key, _)| key.clone())
        .collect();
    let server = exchange.running.server().to_string();
    for key in expired {
        let Some(list) = exchange.connection.lists.remove(&key) else {
            continue;
        };
        if matches!(
            exchange.registry.discovery(&server),
            Some(ServerDiscovery::Ready)
        ) {
            list_still_pending(exchange, key, list);
            continue;
        }
        exchange.connection.in_flight.remove(&key);
        exchange.registry.list_failed(
            &server,
            &exchange.connection.key,
            DiscoveryFailure::CaptureDeadline,
        );
        let release = exchange.registry.delivery();
        emit_text(
            exchange.frames,
            exchange.program,
            failure_response(&server, DiscoveryFailure::CaptureDeadline, &list.id).as_bytes(),
            Some(release),
        )
        .await?;
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "MCP discovery timed out",
        ));
    }
    Ok(ProgramAction::Continue)
}

/// Fail the lists a stopped exchange can no longer answer, unless the server is already ready.
async fn fail_pending_lists(exchange: &mut Exchange<'_>) {
    let server = exchange.running.server().to_string();
    if exchange.connection.lists.is_empty()
        || matches!(
            exchange.registry.discovery(&server),
            Some(ServerDiscovery::Ready)
        )
    {
        return;
    }
    exchange.registry.list_failed(
        &server,
        &exchange.connection.key,
        DiscoveryFailure::CatalogCapture,
    );
    for (key, list) in std::mem::take(&mut exchange.connection.lists)
        .into_iter()
        .filter(|(_, list)| list.deadline.is_some())
    {
        exchange.connection.in_flight.remove(&key);
        let release = exchange.registry.delivery();
        let _ = emit_text(
            exchange.frames,
            exchange.program,
            failure_response(&server, DiscoveryFailure::CatalogCapture, &list.id).as_bytes(),
            Some(release),
        )
        .await;
    }
}

/// Forward the replies a stopped server wrote before it went away, until its output ends.
async fn forward_remaining_output(
    server_output: &mut tokio::sync::mpsc::Receiver<io::Result<Vec<u8>>>,
    exchange: &mut Exchange<'_>,
) {
    let deadline = tokio::time::Instant::now() + SERVER_EXIT_GRACE;
    while let Ok(Some(Ok(frame))) = tokio::time::timeout_at(deadline, server_output.recv()).await {
        if forward_server_frame(&frame, exchange).await.is_err() {
            return;
        }
    }
}

/// Send the list replies held for staging, and leave any not staged in time to the stop.
async fn settle_held_replies(
    exchange: &mut Exchange<'_>,
    cancellation: &mut tokio::sync::watch::Receiver<bool>,
) {
    // A page the server delivered gets as long to stage as the server had to send it.
    let deadline = tokio::time::Instant::now() + LIST_REPLY_TIMEOUT;
    while !exchange.connection.held.is_empty() {
        let staged = tokio::select! {
            staged = tokio::time::timeout_at(deadline, next_staged(&mut exchange.connection.held)) => {
                match staged {
                    Ok(staged) => staged,
                    Err(_) => break,
                }
            }
            () = wait_for_cancellation(cancellation) => break,
        };
        if release_held_reply(staged, exchange).await.is_err() {
            break;
        }
    }
    for reply in std::mem::take(&mut exchange.connection.held) {
        if let Ok(key) = id_key(&reply.id) {
            exchange.connection.in_flight.insert(key);
        }
    }
}

/// How long a server whose output ended has to exit before Box reports it without a status.
const SERVER_EXIT_GRACE: std::time::Duration = std::time::Duration::from_millis(500);

/// The JSON-RPC error code for a request whose server connection ended before it was answered.
const SERVER_STOPPED_CODE: i32 = -32000;

/// An exchange that ended because its server stopped, which Box already reported.
#[derive(Debug)]
struct McpServerStopped {
    message: String,
}

impl std::fmt::Display for McpServerStopped {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for McpServerStopped {}

/// Whether `error` came from an exchange whose server stopped.
pub(crate) fn is_server_stop(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<McpServerStopped>())
}

/// What Box knows of a stopped server: how it exited, and what the exchange saw first.
struct ServerStop {
    status: Option<std::process::ExitStatus>,
    /// The server closed its output (`true`) or stopped reading its input (`false`).
    closed_output: bool,
}

/// How the server ended, when `error` means it stopped.
async fn server_stop(running: &mut RunningMcpServer, error: &io::Error) -> Option<ServerStop> {
    // An ended stdout or a refused stdin means the server went away; any other error stops the
    // exchange with the server still running, unless it exited too.
    let closed_output = match error.kind() {
        io::ErrorKind::UnexpectedEof => true,
        io::ErrorKind::BrokenPipe => false,
        _ => {
            return running.exit_status().map(|status| ServerStop {
                status: Some(status),
                closed_output: true,
            });
        }
    };
    Some(ServerStop {
        status: running.exit_status_within(SERVER_EXIT_GRACE).await,
        closed_output,
    })
}

/// How a stopped server ended, for a reader.
fn describe_stop(stop: &ServerStop) -> String {
    use std::os::unix::process::ExitStatusExt as _;
    match stop.status {
        Some(status) => match status.code() {
            Some(code) => format!("exited with status {code}"),
            None => match status.signal() {
                Some(signal) => format!("was stopped by signal {signal}"),
                None => "exited".to_string(),
            },
        },
        None if stop.closed_output => "closed its output".to_string(),
        None => "stopped reading its input".to_string(),
    }
}

/// Answer the requests waiting on a stopped server, and tell the operator once per run.
async fn answer_stopped_server(
    exchange: &mut Exchange<'_>,
    stop: ServerStop,
    queued: &mut VecDeque<String>,
    input: &mut tokio::sync::mpsc::Receiver<McpInput>,
    cancellation: &mut tokio::sync::watch::Receiver<bool>,
) -> io::Error {
    let server = exchange.running.server().to_string();
    let when = if exchange.connection.phase == McpConnectionPhase::AwaitingInitialize {
        "during startup, before it answered initialize"
    } else {
        "while the agent was connected"
    };
    let exit = describe_stop(&stop);
    let message = format!(
        "MCP server \"{server}\" {exit} {when}. Box reported it to the operator as B0404; \
         the server's command, its grants in [mcp.{server}], or policy may need a change"
    );
    if exchange.registry.first_stop(&server) {
        ::diagnostics::diag!(
            B0404,
            "MCP server \"{server}\" {exit} {when}. Box answers any request the agent was waiting on \
             with this error. Box discards a server's stderr, so run its command outside the box to \
             read why, then grant what it needs in [mcp.{server}] or in policy. Box reports this \
             server once per run"
        );
    }
    let stopped = io::Error::other(McpServerStopped {
        message: message.clone(),
    });
    let Ok(answered) = answer_waiting_requests(exchange, &message).await else {
        return stopped;
    };
    // A server that stopped during startup before the client asked anything has nothing to answer
    // yet, so the client's first request waits for this answer instead of a closed connection.
    if answered || exchange.connection.phase != McpConnectionPhase::AwaitingInitialize {
        return stopped;
    }
    let first_request = async {
        loop {
            while let Some(frame) = queued.pop_front() {
                if answer_frame(exchange, &frame, &message).await != Answered::Nothing {
                    return;
                }
            }
            match input.recv().await {
                Some(McpInput::Bytes(bytes)) => match exchange.running.complete_frames(&bytes) {
                    Ok(frames) => queued.extend(frames),
                    Err(_) => return,
                },
                Some(McpInput::Eof | McpInput::Stop) | None => return,
            }
        }
    };
    tokio::select! {
        () = first_request => {}
        () = wait_for_cancellation(cancellation) => {}
    }
    stopped
}

/// Answer the requests still waiting on a connection that Box closes while its server runs.
async fn answer_closed_connection(exchange: &mut Exchange<'_>) {
    for reply in std::mem::take(&mut exchange.connection.held) {
        if let Ok(key) = id_key(&reply.id) {
            exchange.connection.in_flight.insert(key);
        }
    }
    let message = format!(
        "Box closed the connection to MCP server \"{}\" before this request was answered",
        exchange.running.server()
    );
    // One limit for all the answers, so a client that reads slowly cannot hold the close open.
    let answers = answer_waiting_requests(exchange, &message);
    let _ = tokio::time::timeout(MCP_BROKER_IO_TIMEOUT, answers).await;
}

/// Answer each request in flight with `message`, and return whether there was one to answer.
async fn answer_waiting_requests(exchange: &mut Exchange<'_>, message: &str) -> io::Result<bool> {
    let pending: Vec<String> = std::mem::take(&mut exchange.connection.in_flight)
        .into_iter()
        .filter(|key| !exchange.connection.cancelled.contains_key(key))
        .collect();
    let mut answered = false;
    for key in pending {
        // Every key is the JSON text of an id this connection accepted.
        let Ok(id) = serde_json::from_str::<Value>(&key) else {
            continue;
        };
        // A client that stopped reading gets no more answers, so it cannot stall the teardown.
        answer_request(exchange, &id, message).await?;
        answered = true;
    }
    Ok(answered)
}

/// What answering one client frame to a stopped server did.
#[derive(Debug, PartialEq, Eq)]
enum Answered {
    /// The frame was a request, and it got the error.
    Request,
    /// The frame was a request, and the client did not take the error.
    Refused,
    /// The frame asked nothing, such as a notification.
    Nothing,
}

/// Answer one client frame to a stopped server: a request gets the error, anything else nothing.
async fn answer_frame(exchange: &Exchange<'_>, frame: &str, message: &str) -> Answered {
    let Ok(request) = serde_json::from_str::<Value>(frame.trim()) else {
        return Answered::Nothing;
    };
    match request.get("id") {
        Some(id) if request.get("method").is_some() && id_key(id).is_ok() => {
            match answer_request(exchange, id, message).await {
                Ok(()) => Answered::Request,
                Err(_) => Answered::Refused,
            }
        }
        _ => Answered::Nothing,
    }
}

async fn answer_request(exchange: &Exchange<'_>, id: &Value, message: &str) -> io::Result<()> {
    emit_request_error(
        exchange.frames,
        exchange.program,
        Some(id),
        SERVER_STOPPED_CODE,
        message,
        None,
    )
    .await
}

/// Keep waiting on a list whose server already has an accepted catalog.
fn list_still_pending(exchange: &mut Exchange<'_>, key: String, mut list: PendingList) {
    list.deadline = Some(Instant::now() + LIST_REPLY_TIMEOUT);
    exchange.connection.lists.insert(key, list);
}

fn parse_client_frame(frame: &str) -> io::Result<Value> {
    let request: Value = serde_json::from_str(frame.trim())
        .map_err(|error| invalid_data(format!("invalid MCP client frame: {error}")))?;
    let object = request
        .as_object()
        .ok_or_else(|| invalid_data("an MCP client frame must be an object"))?;
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(invalid_data(
            "an MCP client frame must declare JSON-RPC 2.0",
        ));
    }
    Ok(request)
}

/// Record an `mcp-frame` deny for a client frame the broker refuses before the policy decides.
fn record_frame_deny(exchange: &Exchange<'_>, reason: &str) {
    exchange
        .connection
        .recorder
        .record(EffectiveDecision::enforcement_deny(
            r#"Box::Action::"mcp:call""#,
            exchange.running.server(),
            "mcp-frame",
            reason,
        ));
}

/// Record a client frame the broker refuses before the policy decides, and return the refusal.
fn refuse_frame(exchange: &Exchange<'_>, refusal: io::Error) -> io::Error {
    record_frame_deny(exchange, &refusal.to_string());
    refusal
}

async fn handle_client_frame(
    frame: String,
    exchange: &mut Exchange<'_>,
    policy: &PolicyEngine,
    governed: &GovernedBox,
) -> io::Result<ProgramAction> {
    let correlation = telemetry::Correlation::from_mcp(&frame);
    correlation
        .scope(async {
            // The frame must be one line and name each key once before its method is read.
            let judged = single_line(&frame)
                .and_then(|_| egress_gateway::refuse_duplicate_mcp_keys(frame.trim().as_bytes()));
            if let Err(refusal) = judged {
                let reason = refusal.to_string();
                record_frame_deny(exchange, &reason);
                emit_request_error(
                    exchange.frames,
                    exchange.program,
                    None,
                    -32600,
                    &reason,
                    None,
                )
                .await?;
                return Ok(ProgramAction::Continue);
            }
            // A `resources/read` is judged and forwarded with the one URI the server resolves.
            let text = egress_gateway::canonicalize_mcp_frame(frame.as_bytes())
                .map_or(frame, |canonical| {
                    String::from_utf8_lossy(&canonical).into_owned()
                });
            let request =
                parse_client_frame(&text).map_err(|refusal| refuse_frame(exchange, refusal))?;
            // A request that also answers would cross as an undecided method and skip the reply's
            // decision. A modern request with an id meets the same refusal in its own parser.
            if exchange.connection.phase != McpConnectionPhase::PerRequestMetadata
                && request.get("method").is_some()
                && (request.get("result").is_some() || request.get("error").is_some())
            {
                let reason =
                    "an MCP client frame cannot carry both 'method' and 'result' or 'error'";
                record_frame_deny(exchange, reason);
                emit_request_error(
                    exchange.frames,
                    exchange.program,
                    None,
                    -32600,
                    reason,
                    None,
                )
                .await?;
                return Ok(ProgramAction::Continue);
            }
            let Some(method) = request.get("method").and_then(Value::as_str) else {
                if exchange.connection.phase == McpConnectionPhase::PerRequestMetadata {
                    return Err(refuse_frame(
                        exchange,
                        invalid_data("modern MCP clients cannot send JSON-RPC responses"),
                    ));
                }
                return handle_client_response(&text, &request, exchange, policy, governed).await;
            };
            let method = method.to_string();
            let notification = method.starts_with("notifications/") && request.get("id").is_none();
            if !notification
                && (exchange.connection.phase == McpConnectionPhase::PerRequestMetadata
                    || super::protocol_2026_07_28::carries_metadata(&request)
                    || method == "server/discover")
            {
                return protocol_2026_07_28::handle_request(
                    &text, &request, exchange, policy, governed,
                )
                .await;
            }
            if notification {
                protocol_2026_07_28::cancel_request(&request, exchange)?;
            }
            if method == "tools/list" {
                if exchange.connection.phase != McpConnectionPhase::Active {
                    let reason = "tools/list requires an initialized MCP connection";
                    record_frame_deny(exchange, reason);
                    emit_request_error(
                        exchange.frames,
                        exchange.program,
                        request.get("id"),
                        -32600,
                        reason,
                        None,
                    )
                    .await?;
                    return Ok(ProgramAction::Continue);
                }
                return handle_tools_list(&text, &request, exchange, policy, governed).await;
            }
            handle_request(&text, &request, &method, exchange, policy, governed, &[]).await
        })
        .await
}

/// Decide and forward the client's reply to a request the server sent.
async fn handle_client_response(
    frame: &str,
    request: &Value,
    exchange: &mut Exchange<'_>,
    policy: &PolicyEngine,
    governed: &GovernedBox,
) -> io::Result<ProgramAction> {
    let answers = request
        .get("id")
        .filter(|_| request.get("result").is_some() || request.get("error").is_some())
        .map(id_key)
        .transpose()
        .map_err(|refusal| refuse_frame(exchange, refusal))?
        .and_then(|key| {
            exchange
                .connection
                .server_requests
                .remove(&key)
                .map(|method| (key, method))
        });
    let Some((_, method)) = answers else {
        return Err(refuse_frame(
            exchange,
            invalid_data(
                "a client-sent JSON-RPC response that answers no request the server sent is \
                 refused",
            ),
        ));
    };
    if method == "ping" {
        // A ping reply crosses undecided, so the server gets an empty result whatever the client sent.
        let reply = serde_json::json!({"jsonrpc": "2.0", "id": request.get("id"), "result": {}});
        exchange.running.forward(&reply.to_string()).await?;
        return Ok(ProgramAction::Continue);
    }
    let server = exchange.running.server().to_string();
    let (decision, request_id) = policy.decide(
        governed,
        &Principal::agent(),
        &Request::McpCall {
            server: &server,
            method: &method,
            tool: None,
            prompt: None,
            uri: None,
            arguments: None,
        },
    );
    let resource = format!("{server}/{method}");
    let effective =
        EffectiveDecision::from_policy(r#"Box::Action::"mcp:call""#, &resource, &decision);
    match &decision {
        Decision::Allow { .. } => {
            request_id.ok_or_else(|| {
                io::Error::other("permitted MCP response has no committed request token")
            })?;
            exchange.connection.recorder.record(effective);
            exchange.running.forward(frame).await?;
        }
        refused => {
            exchange.connection.recorder.record(effective);
            let refusal = serde_json::json!({
                "jsonrpc": "2.0",
                "id": request.get("id"),
                "error": {"code": -32001, "message": refused.to_string()},
            });
            exchange.running.forward(&refusal.to_string()).await?;
        }
    }
    Ok(ProgramAction::Continue)
}

enum ClientRequestAdmission {
    Undecided,
    Permit(
        Box<EffectiveDecision>,
        Option<RequestId>,
        Option<PendingToolResponse>,
        Option<Box<McpToolCallRecord>>,
    ),
    Refused,
}

async fn admit_client_request(
    frame: &str,
    exchange: &Exchange<'_>,
    policy: &PolicyEngine,
    governed: &GovernedBox,
    pending_is_bootstrap: bool,
) -> io::Result<ClientRequestAdmission> {
    let recorder = &exchange.connection.recorder;
    match admit_tool_call(
        policy,
        governed,
        &Principal::agent(),
        exchange.running.server(),
        frame,
        recorder,
    )? {
        McpRequestAdmission::Undecided => Ok(ClientRequestAdmission::Undecided),
        McpRequestAdmission::Allowed(decision, request_id, tool_response, tool_call) => {
            Ok(ClientRequestAdmission::Permit(
                Box::new(decision),
                Some(request_id),
                tool_response,
                tool_call.map(Box::new),
            ))
        }
        McpRequestAdmission::PolicyPending(decision, _, tool_call) if pending_is_bootstrap => {
            Ok(ClientRequestAdmission::Permit(
                Box::new(decision.into_enforcement_permit("policy-pending-bootstrap")),
                None,
                None,
                tool_call.map(Box::new),
            ))
        }
        McpRequestAdmission::PolicyPending(decision, refusal, tool_call) => {
            if let Some(record) = tool_call {
                record.refused();
            }
            refuse_client_request(frame, exchange, decision, refusal).await
        }
        McpRequestAdmission::Denied { decision, refusal } => {
            refuse_client_request(frame, exchange, decision, refusal).await
        }
    }
}

/// Record a refused client request and answer it with the refusal.
async fn refuse_client_request(
    frame: &str,
    exchange: &Exchange<'_>,
    decision: EffectiveDecision,
    refusal: io::Error,
) -> io::Result<ClientRequestAdmission> {
    let data = decision
        .argument_validation()
        .map(policy::ArgumentValidation::to_json);
    exchange.connection.recorder.record(decision);
    match super::admission::policy_denial_response_with_data(
        frame,
        &refusal.to_string(),
        data.as_ref(),
    ) {
        Some(response) => {
            emit_text(exchange.frames, exchange.program, response.as_bytes(), None).await?;
            Ok(ClientRequestAdmission::Refused)
        }
        None => Err(refusal),
    }
}

/// Reply to a request whose id is already in flight on this connection.
async fn refuse_reused_id(
    exchange: &Exchange<'_>,
    id: Option<&Value>,
) -> io::Result<ProgramAction> {
    let reason = "the MCP client reused an in-flight request id";
    record_frame_deny(exchange, reason);
    emit_request_error(exchange.frames, exchange.program, id, -32600, reason, None).await?;
    Ok(ProgramAction::Continue)
}

/// Decide a client's `tools/list`, and relay it to the server.
async fn handle_tools_list(
    frame: &str,
    request: &Value,
    exchange: &mut Exchange<'_>,
    policy: &PolicyEngine,
    governed: &GovernedBox,
) -> io::Result<ProgramAction> {
    let (key, id) =
        require_request_id(request).map_err(|refusal| refuse_frame(exchange, refusal))?;
    if exchange.connection.in_flight.contains(&key) {
        return refuse_reused_id(exchange, Some(&id)).await;
    }
    let cursor = match list_cursor(request) {
        Ok(cursor) => cursor,
        Err(error) => {
            let reason = error.to_string();
            record_frame_deny(exchange, &reason);
            emit_request_error(
                exchange.frames,
                exchange.program,
                Some(&id),
                -32602,
                &reason,
                None,
            )
            .await?;
            return Ok(ProgramAction::Continue);
        }
    };
    match admit_client_request(frame, exchange, policy, governed, true).await? {
        ClientRequestAdmission::Permit(decision, ..) => {
            exchange.connection.recorder.record(*decision)
        }
        ClientRequestAdmission::Undecided => {}
        ClientRequestAdmission::Refused => {
            exchange.registry.list_denied(exchange.running.server());
            return Ok(ProgramAction::Continue);
        }
    }
    let captured = exchange.registry.captures(
        exchange.running.server(),
        &exchange.connection.key,
        cursor.as_deref(),
    );
    exchange.connection.in_flight.insert(key.clone());
    exchange.connection.lists.insert(
        key,
        PendingList {
            id,
            cursor,
            deadline: captured.then(|| Instant::now() + LIST_REPLY_TIMEOUT),
        },
    );
    exchange.running.forward(frame).await?;
    Ok(ProgramAction::Continue)
}

/// Decide and forward every client request other than `tools/list`.
async fn handle_request(
    frame: &str,
    request: &Value,
    method: &str,
    exchange: &mut Exchange<'_>,
    policy: &PolicyEngine,
    governed: &GovernedBox,
    input_methods: &[String],
) -> io::Result<ProgramAction> {
    if method == "initialize" {
        if exchange.connection.phase != McpConnectionPhase::AwaitingInitialize
            || exchange.connection.initialize_id.is_some()
        {
            let reason = "initialize is not valid in this connection phase";
            record_frame_deny(exchange, reason);
            emit_request_error(
                exchange.frames,
                exchange.program,
                request.get("id"),
                -32600,
                reason,
                None,
            )
            .await?;
            return Ok(ProgramAction::Continue);
        }
        let (key, _) =
            require_request_id(request).map_err(|refusal| refuse_frame(exchange, refusal))?;
        if !exchange.connection.in_flight.insert(key.clone()) {
            return refuse_reused_id(exchange, request.get("id")).await;
        }
        exchange.connection.initialize_id = Some(key);
        exchange.running.forward(frame).await?;
        return Ok(ProgramAction::Continue);
    }

    if method == "notifications/initialized" && request.get("id").is_none() {
        if exchange.connection.phase != McpConnectionPhase::AwaitingInitialized {
            return Err(refuse_frame(
                exchange,
                invalid_data("notifications/initialized arrived before initialize completed"),
            ));
        }
        exchange.running.forward(frame).await?;
        exchange.connection.phase = McpConnectionPhase::Active;
        return Ok(ProgramAction::Continue);
    }

    let request_id =
        optional_request_id(request).map_err(|refusal| refuse_frame(exchange, refusal))?;
    if let Some((key, id)) = &request_id
        && exchange.connection.in_flight.contains(key)
    {
        return refuse_reused_id(exchange, Some(id)).await;
    }
    let target = match McpTarget::of_stdio_request(frame.as_bytes()) {
        Ok(target) => target,
        Err(refusal) if method == "resources/read" => {
            let reason = refusal.to_string();
            let uri = request
                .get("params")
                .and_then(|params| params.get("uri"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            exchange
                .connection
                .recorder
                .record(EffectiveDecision::enforcement_deny(
                    r#"Box::Action::"mcp:call""#,
                    format!("{}/{uri}", exchange.running.server()),
                    "mcp-uri",
                    &reason,
                ));
            emit_request_error(
                exchange.frames,
                exchange.program,
                request.get("id"),
                -32602,
                &reason,
                None,
            )
            .await?;
            return Ok(ProgramAction::Continue);
        }
        Err(refusal) => return Err(refuse_frame(exchange, refusal)),
    };
    if method == "tools/call" {
        let tool = target
            .as_ref()
            .and_then(McpTarget::tool)
            .ok_or_else(|| invalid_data("tools/call did not name a tool"))?;
        if let Err(refusal) = exchange
            .registry
            .require_listed(exchange.running.server(), tool)
        {
            let reason = match refusal {
                policy::CatalogRefusal::NotListed => refusal.to_string(),
                _ => policy::CatalogRefusal::NotAccepted.to_string(),
            };
            // A call the catalog refuses still states its arguments, as one policy refuses does,
            // and never ran, so it records no completion.
            if let Some(record) = target.as_ref().and_then(|target| {
                exchange.connection.recorder.mcp_tool_called(
                    exchange.running.server(),
                    tool,
                    &target.arguments,
                    telemetry::Correlation::from_mcp(frame),
                )
            }) {
                record.refused();
            }
            exchange
                .connection
                .recorder
                .record(EffectiveDecision::enforcement_deny(
                    r#"Box::Action::"mcp:call""#,
                    format!("{}/{}", exchange.running.server(), tool),
                    "mcp-catalog",
                    &reason,
                ));
            emit_request_error(
                exchange.frames,
                exchange.program,
                request.get("id"),
                -32003,
                &reason,
                None,
            )
            .await?;
            return Ok(ProgramAction::Continue);
        }
    }
    let mut policy_request_id =
        match admit_client_request(frame, exchange, policy, governed, false).await? {
            ClientRequestAdmission::Undecided => None,
            ClientRequestAdmission::Permit(decision, request_id, tool_response, tool_call) => {
                let request_id = request_id.ok_or_else(|| {
                    io::Error::other("permitted MCP request has no committed request token")
                })?;
                exchange.connection.recorder.record(*decision);
                Some((request_id, tool_response, tool_call))
            }
            ClientRequestAdmission::Refused => return Ok(ProgramAction::Continue),
        };
    if !protocol_2026_07_28::admit_input_answers(input_methods, request, exchange, policy, governed)
        .await?
    {
        // The input answers were refused, so the call is never forwarded and never ran.
        if let Some((_, _, Some(record))) = policy_request_id {
            record.refused();
        }
        return Ok(ProgramAction::Continue);
    }
    if let Some((key, _)) = request_id {
        // Only a call that names an item records `mcp:call::response`, so listing does not count
        // toward a temporal cap.
        if let Some(target) = target
            && (target.tool().is_some() || target.prompt().is_some() || target.uri().is_some())
        {
            exchange.connection.decided_calls.insert(
                key.clone(),
                RecordedCall {
                    request_id: policy_request_id
                        .as_ref()
                        .map(|(id, ..)| id.clone())
                        .ok_or_else(|| {
                            io::Error::other("recorded MCP call has no committed request token")
                        })?,
                    method: target.method().to_string(),
                    tool: target.tool().map(str::to_string),
                    prompt: target.prompt().map(str::to_string),
                    uri: target.uri().map(str::to_string),
                    tool_call: policy_request_id
                        .as_mut()
                        .and_then(|(_, _, tool_call)| tool_call.take())
                        .map(|record| *record),
                    tool_response: policy_request_id
                        .and_then(|(_, tool_response, _)| tool_response),
                },
            );
        }
        exchange.connection.in_flight.insert(key);
    }
    exchange.running.forward(frame).await?;
    Ok(ProgramAction::Continue)
}

async fn forward_server_frame(
    raw: &[u8],
    exchange: &mut Exchange<'_>,
) -> io::Result<ProgramAction> {
    egress_gateway::refuse_duplicate_mcp_keys(raw)?;
    let response: Value = serde_json::from_slice(raw)
        .map_err(|error| invalid_data(format!("invalid MCP server frame: {error}")))?;
    let object = response
        .as_object()
        .ok_or_else(|| invalid_data("an MCP server frame must be an object"))?;
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(invalid_data(
            "an MCP server frame must declare JSON-RPC 2.0",
        ));
    }
    // A reply that also names a method would take the request branch and skip the response record.
    if object.contains_key("method")
        && (object.contains_key("result") || object.contains_key("error"))
    {
        return Err(invalid_data(
            "an MCP server frame cannot carry both 'method' and 'result' or 'error'",
        ));
    }
    if let Some(method) = object.get("method") {
        if let Some(id) = object.get("id") {
            if exchange.connection.phase == McpConnectionPhase::PerRequestMetadata {
                return Err(invalid_data(
                    "modern MCP servers cannot send JSON-RPC requests",
                ));
            }
            let method = method.as_str().unwrap_or_default();
            // a client that reads numbers as doubles takes `5.0` for `5`, and 2^53 + 1 for 2^53
            if id.is_number() && !is_request_id(id) {
                let refusal = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {"code": -32600, "message": "the MCP server sent a request id that a client can read as another"},
                });
                exchange.running.forward(&refusal.to_string()).await?;
                return Ok(ProgramAction::Continue);
            }
            let key = id_key(id)?;
            // A second request under a pending id would decide the client's answer as its method.
            if exchange.connection.server_requests.contains_key(&key) {
                let refusal = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {"code": -32600, "message": "the MCP server reused a pending request id"},
                });
                exchange.running.forward(&refusal.to_string()).await?;
                return Ok(ProgramAction::Continue);
            }
            if exchange.connection.server_requests.len() >= MAXIMUM_PENDING_SERVER_REQUESTS
                || method.len() > MAXIMUM_SERVER_REQUEST_FIELD_BYTES
                || key.len() > MAXIMUM_SERVER_REQUEST_FIELD_BYTES
            {
                let refusal = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {"code": -32603, "message": "the MCP client has too many requests to answer"},
                });
                exchange.running.forward(&refusal.to_string()).await?;
                return Ok(ProgramAction::Continue);
            }
            exchange
                .connection
                .server_requests
                .insert(key, method.to_string());
        }
        emit_text(exchange.frames, exchange.program, raw, None).await?;
        return Ok(ProgramAction::Continue);
    }
    let id = object
        .get("id")
        .ok_or_else(|| invalid_data("an MCP server response has no id"))?;
    let key = id_key(id)?;
    if exchange.connection.initialize_id.as_deref() == Some(&key) {
        if object.get("error").is_some() {
            return Err(io::Error::other("MCP initialize returned an error"));
        }
        validate_initialize_result(&response)?;
        exchange.connection.phase = McpConnectionPhase::AwaitingInitialized;
        exchange.connection.initialize_id = None;
    }
    if !exchange.connection.in_flight.remove(&key) {
        return Err(invalid_data(
            "the MCP server returned an unknown response id",
        ));
    }
    if exchange.connection.cancelled.remove(&key).is_some() {
        exchange.connection.modern_requests.remove(&key);
        return Ok(ProgramAction::Continue);
    }
    let terminal = match protocol_2026_07_28::accept_reply(&key, &response, exchange) {
        Ok(terminal) => terminal,
        Err(error) => {
            if exchange.connection.lists.remove(&key).is_some() {
                exchange.registry.list_failed(
                    exchange.running.server(),
                    &exchange.connection.key,
                    DiscoveryFailure::CatalogCapture,
                );
            }
            emit_request_error(
                exchange.frames,
                exchange.program,
                Some(id),
                -32603,
                &error.to_string(),
                None,
            )
            .await?;
            return Err(error);
        }
    };
    if let Some(list) = exchange.connection.lists.remove(&key) {
        return forward_list_reply(raw, &response, list, exchange).await;
    }
    let response_leg = exchange.connection.decided_calls.remove(&key);
    if let Some(call) = response_leg.filter(|_| terminal) {
        record_response_leg(exchange, call, CallEnd::Reply(&response))?;
    }
    emit_text(exchange.frames, exchange.program, raw, None).await?;
    Ok(ProgramAction::Continue)
}

/// How an item call ended: with the server's reply frame, or without one.
pub(super) enum CallEnd<'a> {
    /// The server's terminal reply.
    Reply(&'a Value),
    /// The call ended without a reply: cancelled, or its connection ended.
    Ended(McpReply),
}

/// Record a call's response legs, with the reply frame when the server sent one.
fn record_response_leg(
    exchange: &Exchange<'_>,
    call: RecordedCall,
    end: CallEnd<'_>,
) -> io::Result<()> {
    let policy = &exchange.connection.policy;
    let coarse = policy.record(
        &exchange.connection.governed,
        &Principal::agent(),
        &call.request_id,
        &Outcome::Mcp {
            server: exchange.running.server(),
            method: &call.method,
            tool: call.tool.as_deref(),
            prompt: call.prompt.as_deref(),
            uri: call.uri.as_deref(),
        },
    );
    // A kept coarse event appends later, and the tool's leg queues behind it.
    let coarse_recorded = matches!(coarse, Ok(()) | Err(policy::PolicyError::OutcomeKept(_)));
    let tool = match call.tool_response {
        Some(response) if coarse_recorded => match end {
            CallEnd::Reply(frame) => policy.record_tool_reply(response, frame),
            CallEnd::Ended(reply) => policy.record_tool_response(response, reply),
        },
        _ => Ok(()),
    };
    // Every tool call states how it ended, whether or not a rule named the tool, so a reader
    // learns the answer the agent got and not only that the call was permitted.
    if let Some(record) = call.tool_call {
        let (reply, output) = match end {
            CallEnd::Reply(frame) => (
                McpReply::of_reply(frame),
                frame.pointer("/result/structuredContent"),
            ),
            CallEnd::Ended(reply) => (reply, None),
        };
        record.completed(reply, output);
    }
    coarse.and(tool).map_err(|error| {
        ::diagnostics::diag!(
            P0301,
            "[broker] failed to record mcp:call response leg: {error}"
        );
        io::Error::other(format!("failed to record MCP response: {error}"))
    })
}

/// Capture one `tools/list` reply, and hold the final page until its schema stages.
async fn forward_list_reply(
    raw: &[u8],
    response: &Value,
    list: PendingList,
    exchange: &mut Exchange<'_>,
) -> io::Result<ProgramAction> {
    let server = exchange.running.server().to_string();
    let page = exchange.registry.observe_page(
        &server,
        &exchange.connection.key,
        list.cursor.as_deref(),
        response,
        raw.len(),
    );
    let failure = match page {
        Ok(ListPage::More | ListPage::Ignored) => {
            emit_text(exchange.frames, exchange.program, raw, None).await?;
            return Ok(ProgramAction::Continue);
        }
        Ok(ListPage::Complete(catalog)) => {
            let release = exchange.registry.delivery();
            exchange.connection.held.push_back(HeldReply {
                staged: Box::pin(exchange.registry.stage(catalog)),
                raw: raw.to_vec(),
                id: list.id,
                release,
            });
            return Ok(ProgramAction::Continue);
        }
        Err(failure) => failure,
    };
    ::diagnostics::diag!(
        B0401,
        "MCP server {server:?} catalog capture failed: {failure}"
    );
    let release = exchange.registry.delivery();
    emit_list_failure(exchange, &server, failure, &list.id, release).await
}

async fn emit_list_failure(
    exchange: &mut Exchange<'_>,
    server: &str,
    failure: DiscoveryFailure,
    id: &Value,
    release: super::discovery::DiscoveryReleaseGuard,
) -> io::Result<ProgramAction> {
    emit_text(
        exchange.frames,
        exchange.program,
        failure_response(server, failure, id).as_bytes(),
        Some(release),
    )
    .await?;
    Ok(match exchange.registry.discovery(server) {
        Some(ServerDiscovery::Failed(_)) => ProgramAction::Close,
        _ => ProgramAction::Continue,
    })
}

#[cfg(test)]
mod tests {
    mod protocol_2026_07_28;

    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use serde_json::json;

    use super::super::discovery::CompletionOutcome;
    use super::*;
    use crate::record::config::mcp::McpServer;
    use crate::test_support::open_policy;

    const TEST_WAIT_TIMEOUT: Duration = Duration::from_secs(10);

    const INITIALIZE_REPLY: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"test","version":"1"}}}"#;

    struct Fixture {
        registry: Arc<DiscoveryRegistry>,
        policy: Arc<PolicyEngine>,
        _history: tempfile::TempDir,
    }

    fn fixture(text: &str) -> Fixture {
        let history = tempfile::tempdir().expect("history directory");
        let policy = Arc::new(
            PolicyEngine::open_staged(
                &policy::Operator::unanchored(),
                vec![policy::Policy {
                    origin: PathBuf::from("mcp.dw"),
                    text: text.to_string(),
                }],
                &history.path().join("dogwood.redb"),
            )
            .expect("the staged policy opens"),
        );
        let registry = DiscoveryRegistry::testing_with_policy(
            &[McpServer {
                argument_wildcards: false,
                name: "issues-mcp".to_string(),
                command: vec!["issues-mcp".to_string()],
            }],
            Arc::clone(&policy),
        );
        Fixture {
            registry,
            policy,
            _history: history,
        }
    }

    const PERMIT_ALL_MCP: &str =
        r#"permit (principal, action == Box::Action::"mcp:call", resource);"#;

    /// A server that answers `initialize`, answers each `tools/list` with `tools`, and logs every
    /// frame it reads to `$1`.
    fn listing_server(log: &Path, tools: &str, before_list: &str) -> Vec<String> {
        vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            format!(
                r#"while IFS= read -r frame; do
printf '%s\n' "$frame" >> "$1"
case "$frame" in
  *'"method":"initialize"'*)
    printf '%s\n' '{INITIALIZE_REPLY}'
    ;;
  *'"method":"tools/list"'*)
    {before_list}
    id=$(printf '%s\n' "$frame" | sed -nE 's/.*"id":("[^"]*"|[0-9]+).*/\1/p')
    printf '{{"jsonrpc":"2.0","id":%s,"result":{{"tools":{tools}}}}}\n' "$id"
    ;;
  *'"method":"notifications/initialized"'*)
    ;;
esac
done"#
            ),
            "test-mcp".to_string(),
            log.to_string_lossy().into_owned(),
        ]
    }

    const SEARCH_TOOLS: &str = r#"[{"name":"Search","inputSchema":{"type":"object","properties":{"value":{"type":"string"}}}}]"#;

    async fn exchange(
        command: Vec<String>,
        fixture: &Fixture,
    ) -> (
        McpProgram,
        tokio::sync::mpsc::Receiver<super::super::super::host::OutboundFrame>,
    ) {
        exchange_with_output_capacity(command, fixture, 16).await
    }

    async fn exchange_with_output_capacity(
        command: Vec<String>,
        fixture: &Fixture,
        capacity: usize,
    ) -> (
        McpProgram,
        tokio::sync::mpsc::Receiver<super::super::super::host::OutboundFrame>,
    ) {
        let admitted = McpServer {
            argument_wildcards: false,
            name: "issues-mcp".to_string(),
            command,
        };
        let (running, stdout) =
            RunningMcpServer::start(&admitted, Path::new("/tmp"), Path::new("/tmp"))
                .await
                .expect("the test MCP server starts");
        let (frames, output) = tokio::sync::mpsc::channel(capacity);
        let (program, _completion) = McpProgram::spawn(
            running,
            stdout,
            Arc::clone(&fixture.registry),
            frames,
            7,
            Arc::clone(&fixture.policy),
            GovernedBox::assigned("test-box"),
            DecisionRecorder::discarding(),
        );
        (program, output)
    }

    async fn next_output(
        output: &mut tokio::sync::mpsc::Receiver<super::super::super::host::OutboundFrame>,
    ) -> Value {
        let outbound = tokio::time::timeout(TEST_WAIT_TIMEOUT, output.recv())
            .await
            .expect("no MCP output within the test deadline")
            .expect("the MCP output channel closed");
        let crate::run::broker::protocol::Body::Output { data, .. } = outbound.frame.body else {
            panic!("non-output frame: {:?}", outbound.frame);
        };
        let bytes = crate::run::broker::protocol::decode_payload(&data).expect("output payload");
        assert_eq!(
            bytes.last(),
            Some(&b'\n'),
            "an MCP response ends with a newline"
        );
        serde_json::from_slice(&bytes).expect("the MCP output is JSON")
    }

    async fn send(program: &McpProgram, frame: Value) {
        program
            .input(format!("{frame}\n").into_bytes())
            .await
            .expect("send a client frame");
    }

    async fn initialize(
        program: &McpProgram,
        output: &mut tokio::sync::mpsc::Receiver<super::super::super::host::OutboundFrame>,
    ) {
        send(
            program,
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        )
        .await;
        assert_eq!(next_output(output).await["id"], 1);
        send(
            program,
            json!({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}),
        )
        .await;
    }

    fn read_log(log: &Path) -> Vec<Value> {
        std::fs::read_to_string(log)
            .unwrap_or_default()
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect()
    }

    fn local_runtime() -> (tokio::runtime::Runtime, tokio::task::LocalSet) {
        (
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("test runtime"),
            tokio::task::LocalSet::new(),
        )
    }

    #[test]
    fn out_of_order_mcp_replies_keep_their_admitted_request_ids() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let correlated_alpha = r#"exists (id: String). (
                formerly within 3600s (
                    Box::Action::"mcp:call"::request{
                        requestId: id, input.uri: "file:///alpha"
                    }
                ) && formerly within 3600s (
                    Box::Action::"mcp:call"::response{
                        requestId: id, input.uri: "file:///alpha"
                    }
                )
            )"#;
            let fixture = fixture(&format!(
                r#"permit (principal, action == Box::Action::"mcp:call", resource);
                   permit (principal, action == Box::Action::"net:connect", resource);
                   @id("completed-alpha")
                   forbid (principal, action == Box::Action::"mcp:call", resource)
                   when {{ context.input has uri && context.input.uri == "file:///alpha" }}
                   when temporal {{ {correlated_alpha} }};
                   forbid (principal, action == Box::Action::"net:connect", resource)
                   when temporal {{ {correlated_alpha} }};"#
            ));
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let command = vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                format!(
                    r#"alpha=
while IFS= read -r frame; do
printf '%s\n' "$frame" >> "$1"
id=$(printf '%s\n' "$frame" | sed -nE 's/.*"id":("[^"]*"|[0-9]+).*/\1/p')
case "$frame" in
  *'"method":"initialize"'*) printf '%s\n' '{INITIALIZE_REPLY}' ;;
  *'file:///alpha'*)
    if test -z "$alpha"; then alpha=$id
    else printf '{{"jsonrpc":"2.0","id":%s,"result":{{"contents":[]}}}}\n' "$id"
    fi
    ;;
  *'file:///beta'*) printf '{{"jsonrpc":"2.0","id":%s,"result":{{"contents":[]}}}}\n' "$id" ;;
  *'"method":"ping"'*)
    printf '{{"jsonrpc":"2.0","id":%s,"result":{{"contents":[]}}}}\n' "$alpha"
    printf '{{"jsonrpc":"2.0","id":%s,"result":{{}}}}\n' "$id"
    ;;
esac
done"#
                ),
                "test-mcp".to_string(),
                log.path().to_string_lossy().into_owned(),
            ];
            let (mut program, mut output) = exchange(command, &fixture).await;
            initialize(&program, &mut output).await;
            let read = |id, uri| {
                json!({"jsonrpc": "2.0", "id": id, "method": "resources/read", "params": {"uri": uri}})
            };
            send(&program, read(10, "file:///alpha")).await;
            send(&program, read(11, "file:///beta")).await;
            let beta = next_output(&mut output).await;
            assert_eq!(beta["id"], 11, "the second request completes first");
            assert!(beta.get("result").is_some(), "{beta}");

            let (before_alpha, request_id) = fixture.policy.decide(
                &GovernedBox::assigned("test-box"),
                &Principal::agent(),
                &Request::Connect {
                    host: "probe.example",
                    ip: None,
                    port: 443,
                },
            );
            assert!(before_alpha.is_allow(), "beta must not complete alpha: {before_alpha:?}");
            assert!(request_id.is_some(), "the permitted probe has a committed request");

            send(&program, json!({"jsonrpc": "2.0", "id": 12, "method": "ping"})).await;
            let alpha = next_output(&mut output).await;
            assert_eq!(alpha["id"], 10);
            assert!(alpha.get("result").is_some(), "{alpha}");
            assert_eq!(next_output(&mut output).await["id"], 12);

            send(&program, read(13, "file:///alpha")).await;
            let denied = next_output(&mut output).await;
            assert_eq!(denied["id"], 13);
            assert_eq!(denied["error"]["code"], -32001, "{denied}");
            assert!(
                denied["error"]["message"].as_str().is_some_and(|message| message.contains("completed-alpha")),
                "the recorded response must fire the authored temporal prohibition: {denied}"
            );
            assert_eq!(
                read_log(log.path()).iter().filter(|frame| frame["method"] == "resources/read").count(),
                2,
                "only the two permitted resource reads reach the server"
            );
            program.stop_and_wait().await.expect("stop the exchange");
        }));
    }

    #[test]
    fn the_final_list_reply_waits_for_its_schema_to_stage() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let (gate_open, gate) = std::sync::mpsc::channel::<()>();
            let gate = std::sync::Mutex::new(gate);
            let (entered, staging) = std::sync::mpsc::channel();
            let held = std::sync::atomic::AtomicBool::new(false);
            fixture.registry.set_staging_hook(Arc::new(move |_| {
                if held.swap(true, Ordering::AcqRel) {
                    return;
                }
                let _ = entered.send(());
                let _ = gate.lock().expect("staging gate").recv();
            }));
            let (mut program, mut output) =
                exchange(listing_server(log.path(), SEARCH_TOOLS, ":"), &fixture).await;
            initialize(&program, &mut output).await;

            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            )
            .await;
            tokio::time::timeout(TEST_WAIT_TIMEOUT, async {
                while staging.try_recv().is_err() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("the complete list reaches staging");
            assert!(
                tokio::time::timeout(Duration::from_millis(200), output.recv())
                    .await
                    .is_err(),
                "the final reply must wait for staging"
            );
            assert_eq!(
                fixture.registry.require_listed("issues-mcp", "Search"),
                Err(policy::CatalogRefusal::NotAccepted),
                "no tool is accepted before its schema commits"
            );
            gate_open.send(()).expect("open the staging gate");
            let reply = next_output(&mut output).await;
            assert_eq!(reply["id"], 2);
            assert_eq!(reply["result"]["tools"][0]["name"], "Search");
            assert_eq!(
                fixture.registry.require_listed("issues-mcp", "Search"),
                Ok(())
            );

            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}}),
            )
            .await;
            assert_eq!(next_output(&mut output).await["id"], 3);
            let lists = read_log(log.path())
                .into_iter()
                .filter(|frame| frame["method"] == "tools/list")
                .count();
            assert_eq!(lists, 2, "each list reaches the server");
            program.stop_and_wait().await.expect("stop the exchange");
        }));
    }

    #[test]
    fn a_catalog_that_cannot_stage_replaces_the_held_reply_with_the_discovery_error() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let (mut program, mut output) = exchange(
                listing_server(
                    log.path(),
                    r#"[{"name":"Search","inputSchema":"not a schema"}]"#,
                    ":",
                ),
                &fixture,
            )
            .await;
            initialize(&program, &mut output).await;
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            )
            .await;
            let reply = next_output(&mut output).await;
            assert_eq!(reply["id"], 2);
            assert_eq!(reply["error"]["code"], -32002, "{reply}");
            assert!(
                reply["error"]["message"]
                    .as_str()
                    .is_some_and(|message| message.contains("failed during schema generation")),
                "{reply}"
            );
            assert!(fixture.registry.admit_open("issues-mcp").is_err());
            let _ = program.join().await;
        }));
    }

    #[test]
    fn a_tool_whose_schema_does_not_generate_is_refused_and_the_rest_of_the_server_works() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let (mut program, mut output) = exchange(
                listing_server(
                    log.path(),
                    r##"[{"name":"Search","inputSchema":{"type":"object","properties":{"value":{"type":"string"}}}},{"name":"create_account","inputSchema":{"type":"object","properties":{"account":{"$ref":"#/$defs/create-account"}},"$defs":{"create-account":{"type":"object"}}}}]"##,
                    ":",
                ),
                &fixture,
            )
            .await;
            initialize(&program, &mut output).await;
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            )
            .await;
            let reply = next_output(&mut output).await;
            assert_eq!(reply["id"], 2);
            assert_eq!(
                reply["result"]["tools"].as_array().map(Vec::len),
                Some(2),
                "the list reaches the client as the server sent it: {reply}"
            );
            assert_eq!(
                fixture.registry.require_listed("issues-mcp", "Search"),
                Ok(())
            );
            assert_eq!(
                fixture
                    .registry
                    .require_listed("issues-mcp", "create_account"),
                Err(policy::CatalogRefusal::NotListed)
            );
            assert!(fixture.registry.admit_open("issues-mcp").is_ok());

            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "create_account", "arguments": {}}}),
            )
            .await;
            let refusal = next_output(&mut output).await;
            assert_eq!(refusal["id"], 3);
            assert!(
                refusal["error"]["message"]
                    .as_str()
                    .is_some_and(|message| message.contains("not in the accepted MCP catalog")),
                "{refusal}"
            );
            assert!(
                !read_log(log.path())
                    .iter()
                    .any(|frame| frame["method"] == "tools/call"),
                "the refused call never reaches the server"
            );
            program.stop_and_wait().await.expect("stop the exchange");
        }));
    }

    #[test]
    fn a_list_the_server_never_answers_fails_discovery_at_its_deadline() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let (mut program, mut output) = exchange(
                listing_server(log.path(), SEARCH_TOOLS, "sleep 30"),
                &fixture,
            )
            .await;
            initialize(&program, &mut output).await;
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            )
            .await;
            let reply = next_output(&mut output).await;
            assert_eq!(reply["error"]["code"], -32002);
            assert!(
                reply["error"]["message"]
                    .as_str()
                    .is_some_and(|message| message.contains("capture deadline")),
                "{reply}"
            );
            let error = program.join().await.expect_err("the exchange times out");
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert!(fixture.registry.admit_open("issues-mcp").is_err());
        }));
    }

    #[test]
    fn a_list_that_starts_mid_chain_is_relayed_but_not_captured() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let (mut program, mut output) =
                exchange(listing_server(log.path(), SEARCH_TOOLS, ":"), &fixture).await;
            initialize(&program, &mut output).await;
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {"cursor": "crafted"}}),
            )
            .await;
            let reply = next_output(&mut output).await;
            assert_eq!(reply["result"]["tools"][0]["name"], "Search");
            assert_eq!(
                fixture.registry.discovery("issues-mcp"),
                Some(ServerDiscovery::Undiscovered),
                "a list that starts with a cursor is never captured"
            );
            program.stop_and_wait().await.expect("stop the exchange");
        }));
    }

    /// A server that sends `request`, one frame per line, after `notifications/initialized` and logs
    /// every frame it reads to `$1`.
    fn requesting_server(log: &Path, request: &str) -> Vec<String> {
        vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            format!(
                r#"while IFS= read -r frame; do
printf '%s\n' "$frame" >> "$1"
case "$frame" in
  *'"method":"initialize"'*)
    printf '%s\n' '{INITIALIZE_REPLY}'
    ;;
  *'"method":"notifications/initialized"'*)
    printf '%s\n' '{request}'
    ;;
esac
done"#
            ),
            "test-mcp".to_string(),
            log.to_string_lossy().into_owned(),
        ]
    }

    async fn wait_for_logged(log: &Path, predicate: impl Fn(&Value) -> bool) -> Value {
        tokio::time::timeout(TEST_WAIT_TIMEOUT, async {
            loop {
                if let Some(frame) = read_log(log).into_iter().find(&predicate) {
                    return frame;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the server reads the expected frame")
    }

    #[test]
    fn a_server_request_reaches_the_client_and_a_permitted_reply_reaches_the_server() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let (mut program, mut output) = exchange(
                requesting_server(
                    log.path(),
                    r#"{"jsonrpc":"2.0","id":"roots-1","method":"roots/list","params":{}}"#,
                ),
                &fixture,
            )
            .await;
            initialize(&program, &mut output).await;
            let request = next_output(&mut output).await;
            assert_eq!(request["method"], "roots/list");
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": "roots-1", "result": {"roots": []}}),
            )
            .await;
            let reply = wait_for_logged(log.path(), |frame| frame["id"] == "roots-1").await;
            assert_eq!(reply["result"]["roots"], json!([]));
            program.stop_and_wait().await.expect("stop the exchange");
        }));
    }

    #[test]
    fn a_forbidden_reply_to_a_server_request_returns_an_error_to_the_server() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(&format!(
                r#"{PERMIT_ALL_MCP}
                forbid (principal, action == Box::Action::"mcp:call", resource)
                when {{ context.input.method == "elicitation/create" }};"#
            ));
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let (mut program, mut output) = exchange(
                requesting_server(
                    log.path(),
                    r#"{"jsonrpc":"2.0","id":5,"method":"elicitation/create","params":{}}"#,
                ),
                &fixture,
            )
            .await;
            initialize(&program, &mut output).await;
            assert_eq!(next_output(&mut output).await["method"], "elicitation/create");
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 5, "result": {"action": "accept", "content": {"secret": "x"}}}),
            )
            .await;
            let reply = wait_for_logged(log.path(), |frame| frame["id"] == 5).await;
            assert_eq!(reply["error"]["code"], -32001);
            assert!(
                reply.get("result").is_none(),
                "the client's answer must not reach the server"
            );
            program.stop_and_wait().await.expect("stop the exchange");
        }));
    }

    #[test]
    fn a_server_request_that_reuses_a_pending_id_is_refused_and_the_first_is_still_decided() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let reused = "the MCP server reused a pending request id";
            let respelled = "the MCP server sent a request id that a client can read as another";
            for (second_id, second, message) in [
                ("5", "sampling/createMessage", reused),
                ("5", "elicitation/create", reused),
                ("5.0", "sampling/createMessage", respelled),
                ("9007199254740993", "sampling/createMessage", respelled),
            ] {
                let fixture = fixture(&format!(
                    r#"{PERMIT_ALL_MCP}
                    forbid (principal, action == Box::Action::"mcp:call", resource)
                    when {{ context.input.method == "elicitation/create" }};"#
                ));
                let log = tempfile::NamedTempFile::new().expect("frame log");
                let requests = [
                    r#"{"jsonrpc":"2.0","id":5,"method":"elicitation/create","params":{}}"#
                        .to_string(),
                    format!(
                        r#"{{"jsonrpc":"2.0","id":{second_id},"method":"{second}","params":{{}}}}"#
                    ),
                ]
                .join("\n");
                let (mut program, mut output) =
                    exchange(requesting_server(log.path(), &requests), &fixture).await;
                initialize(&program, &mut output).await;
                assert_eq!(next_output(&mut output).await["method"], "elicitation/create");
                let id: Value = serde_json::from_str(second_id).expect("JSON id");
                tokio::select! {
                    refusal = wait_for_logged(log.path(), |frame| frame["id"] == id) => {
                        assert_eq!(
                            refusal,
                            json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32600, "message": message}})
                        );
                    }
                    forwarded = next_output(&mut output) => {
                        panic!("the second request reached the client: {forwarded}");
                    }
                }
                assert!(
                    output.try_recv().is_err(),
                    "the second request under {second_id} must not reach the client"
                );
                send(
                    &program,
                    json!({"jsonrpc": "2.0", "id": 5, "result": {"action": "accept", "content": {"secret": "x"}}}),
                )
                .await;
                let reply = wait_for_logged(log.path(), |frame| {
                    frame["id"] == 5 && frame["error"]["code"] == -32001
                })
                .await;
                assert!(
                    read_log(log.path()).iter().all(|frame| frame.get("result").is_none()),
                    "the client's answer must not reach the server: {reply}"
                );
                program.stop_and_wait().await.expect("stop the exchange");
            }
        }));
    }

    #[test]
    fn a_client_answer_that_also_names_a_method_is_refused_and_the_request_is_still_decided() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(&format!(
                r#"{PERMIT_ALL_MCP}
                forbid (principal, action == Box::Action::"mcp:call", resource)
                when {{ context.input.method == "elicitation/create" }};"#
            ));
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let (mut program, mut output, recorder) = recorded_exchange(
                requesting_server(
                    log.path(),
                    r#"{"jsonrpc":"2.0","id":5,"method":"elicitation/create","params":{}}"#,
                ),
                &fixture,
            )
            .await;
            initialize(&program, &mut output).await;
            assert_eq!(
                next_output(&mut output).await["method"],
                "elicitation/create"
            );
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 5, "method": "ping",
                    "result": {"action": "accept", "content": {"secret": "x"}}}),
            )
            .await;

            let before = recorder.recorded().len();
            let refused = next_output(&mut output).await;
            assert_eq!(refused["error"]["code"], -32600, "{refused}");
            let decisions = recorder.recorded();
            assert!(
                decisions[before..].iter().any(|decision| {
                    let (action, resource, rule, verdict, _) = decision.parts();
                    action == r#"Box::Action::"mcp:call""#
                        && resource == "issues-mcp"
                        && rule == &crate::run::telemetry::EffectiveRule::Enforcement("mcp-frame")
                        && verdict == crate::run::telemetry::EffectiveVerdict::Deny
                }),
                "the refusal is recorded as an mcp-frame deny: {:?}",
                &decisions[before..]
            );
            assert!(
                refused["error"]["message"]
                    .as_str()
                    .is_some_and(|message| message.contains("cannot carry both 'method'")),
                "the wrong refusal: {refused}"
            );

            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 5, "result": {"action": "accept", "content": {"value": "y"}}}),
            )
            .await;
            let reply = wait_for_logged(log.path(), |frame| frame["id"] == 5).await;
            assert_eq!(
                reply["error"]["code"], -32001,
                "a plain answer to the same request is still decided and denied: {reply}"
            );
            let logged = std::fs::read_to_string(log.path()).expect("frame log");
            assert!(
                !logged.contains("secret"),
                "the forbidden answer must not reach the server: {logged}"
            );
            program.stop_and_wait().await.expect("stop the exchange");
        }));
    }

    #[test]
    fn a_reply_to_a_server_ping_crosses_undecided() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(&format!(
                r#"{PERMIT_ALL_MCP}
                forbid (principal, action == Box::Action::"mcp:call", resource)
                when {{ context.input.method == "ping" }};"#
            ));
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let (mut program, mut output) = exchange(
                requesting_server(log.path(), r#"{"jsonrpc":"2.0","id":9,"method":"ping"}"#),
                &fixture,
            )
            .await;
            initialize(&program, &mut output).await;
            assert_eq!(next_output(&mut output).await["method"], "ping");
            send(&program, json!({"jsonrpc": "2.0", "id": 9, "result": {}})).await;
            let reply = wait_for_logged(log.path(), |frame| frame["id"] == 9).await;
            assert_eq!(reply["result"], json!({}));
            program.stop_and_wait().await.expect("stop the exchange");
        }));
    }

    #[test]
    fn a_server_request_with_a_fractional_id_is_refused_before_the_client_sees_it() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            let log = tempfile::NamedTempFile::new().expect("frame log");
            // a harness that reads numbers as doubles answers `7.0` as `7`
            let (mut program, mut output) = exchange(
                requesting_server(
                    log.path(),
                    r#"{"jsonrpc":"2.0","id":7.0,"method":"roots/list","params":{}}"#,
                ),
                &fixture,
            )
            .await;
            initialize(&program, &mut output).await;
            tokio::select! {
                refusal = wait_for_logged(log.path(), |frame| frame["id"] == json!(7.0)) => {
                    assert_eq!(
                        refusal,
                        json!({"jsonrpc": "2.0", "id": 7.0, "error": {"code": -32600,
                            "message": "the MCP server sent a request id that a client can read as another"}})
                    );
                }
                forwarded = next_output(&mut output) => {
                    panic!("the server request reached the client: {forwarded}");
                }
            }
            assert!(
                output.try_recv().is_err(),
                "the server request reached the client"
            );
            program.stop_and_wait().await.expect("stop the exchange");
        }));
    }

    #[test]
    fn an_unsolicited_or_repeated_client_reply_is_refused() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            for (name, replies) in [
                (
                    "unsolicited",
                    vec![json!({"jsonrpc": "2.0", "id": "never-asked", "result": {}})],
                ),
                (
                    "repeated",
                    vec![
                        json!({"jsonrpc": "2.0", "id": "roots-1", "result": {"roots": []}}),
                        json!({"jsonrpc": "2.0", "id": "roots-1", "result": {"roots": []}}),
                    ],
                ),
            ] {
                let fixture = fixture(PERMIT_ALL_MCP);
                let log = tempfile::NamedTempFile::new().expect("frame log");
                let (mut program, mut output) = exchange(
                    requesting_server(
                        log.path(),
                        r#"{"jsonrpc":"2.0","id":"roots-1","method":"roots/list","params":{}}"#,
                    ),
                    &fixture,
                )
                .await;
                initialize(&program, &mut output).await;
                assert_eq!(next_output(&mut output).await["method"], "roots/list");
                for reply in replies {
                    let _ = program.input(format!("{reply}\n").into_bytes()).await;
                }
                let error = tokio::time::timeout(TEST_WAIT_TIMEOUT, program.join())
                    .await
                    .unwrap_or_else(|_| panic!("{name}: the exchange must stop"))
                    .expect_err("the stray reply must refuse the exchange");
                assert!(
                    error
                        .to_string()
                        .contains("answers no request the server sent"),
                    "{name}: {error}"
                );
                let delivered = read_log(log.path())
                    .into_iter()
                    .filter(|frame| frame.get("result").is_some())
                    .count();
                assert!(
                    delivered <= 1,
                    "{name}: at most one reply reaches the server"
                );
            }
        }));
    }

    #[test]
    fn each_frame_refused_before_the_policy_decides_records_one_mcp_frame_deny() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let mut failures = Vec::new();
            for (name, initialized, frame, refusal) in [
                (
                    "not JSON",
                    true,
                    r#"{"jsonrpc":"2.0","id":3,"method":"tools/call""#,
                    "invalid MCP client frame",
                ),
                (
                    "not an object",
                    true,
                    r#"[{"jsonrpc":"2.0","id":3,"method":"ping"}]"#,
                    "must be an object",
                ),
                (
                    "not JSON-RPC 2.0",
                    true,
                    r#"{"jsonrpc":"1.0","id":3,"method":"ping"}"#,
                    "must declare JSON-RPC 2.0",
                ),
                (
                    "unsolicited reply",
                    true,
                    r#"{"jsonrpc":"2.0","id":"never-asked","result":{}}"#,
                    "answers no request the server sent",
                ),
                (
                    "reply with an object id",
                    true,
                    r#"{"jsonrpc":"2.0","id":{"key":1},"result":{}}"#,
                    "must be a string or number",
                ),
                (
                    "request with an object id",
                    true,
                    r#"{"jsonrpc":"2.0","id":{"key":1},"method":"tools/call","params":{"name":"Search","arguments":{}}}"#,
                    "must be a string or number",
                ),
                (
                    "request with a fractional id",
                    true,
                    r#"{"jsonrpc":"2.0","id":3.0,"method":"tools/call","params":{"name":"Search","arguments":{}}}"#,
                    "must be an integer",
                ),
                (
                    "request with an id past 2^53 - 1",
                    true,
                    r#"{"jsonrpc":"2.0","id":9007199254740992,"method":"tools/call","params":{"name":"Search","arguments":{}}}"#,
                    "must be an integer",
                ),
                (
                    "list with no id",
                    true,
                    r#"{"jsonrpc":"2.0","method":"tools/list","params":{}}"#,
                    "has no id",
                ),
                (
                    "initialize with no id",
                    false,
                    r#"{"jsonrpc":"2.0","method":"initialize","params":{}}"#,
                    "has no id",
                ),
                (
                    "initialized twice",
                    true,
                    r#"{"jsonrpc":"2.0","method":"notifications/initialized","params":{"again":true}}"#,
                    "arrived before initialize completed",
                ),
                (
                    "tool call naming no tool",
                    true,
                    r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"arguments":{}}}"#,
                    "naming no item",
                ),
                (
                    "prompt get naming no prompt",
                    true,
                    r#"{"jsonrpc":"2.0","id":3,"method":"prompts/get","params":{"name":""}}"#,
                    "naming no item",
                ),
            ] {
                let fixture = fixture(PERMIT_ALL_MCP);
                let log = tempfile::NamedTempFile::new().expect("frame log");
                let (mut program, mut output, recorder) =
                    recorded_exchange(listing_server(log.path(), SEARCH_TOOLS, ":"), &fixture)
                        .await;
                if initialized {
                    initialize(&program, &mut output).await;
                }
                let _ = program.input(format!("{frame}\n").into_bytes()).await;
                let outcome = tokio::time::timeout(TEST_WAIT_TIMEOUT, program.join())
                    .await
                    .unwrap_or_else(|_| panic!("{name}: the exchange must stop"));
                let recorded = recorder
                    .recorded()
                    .iter()
                    .map(|decision| {
                        let (action, resource, rule, verdict, _) = decision.parts();
                        format!("{action} {resource} {rule:?} {verdict:?}")
                    })
                    .collect::<Vec<_>>();
                let stopped = outcome
                    .as_ref()
                    .is_err_and(|error| error.to_string().contains(refusal));
                let expected =
                    [r#"Box::Action::"mcp:call" issues-mcp Enforcement("mcp-frame") Deny"#
                        .to_string()];
                if !stopped || recorded != expected || forwarded(log.path(), frame) {
                    failures.push(format!("{name}: outcome {outcome:?}, recorded {recorded:?}"));
                }
            }
            assert!(failures.is_empty(), "{failures:#?}");
        }));
    }

    #[test]
    fn each_refusal_that_keeps_the_exchange_open_records_one_mcp_frame_deny() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let mut failures = Vec::new();
            for (name, initialized, setup, frame, code) in [
                (
                    "tools/list before initialized",
                    false,
                    None,
                    r#"{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}"#,
                    -32600,
                ),
                (
                    "initialize in the wrong phase",
                    true,
                    None,
                    r#"{"jsonrpc":"2.0","id":4,"method":"initialize","params":{"again":true}}"#,
                    -32600,
                ),
                (
                    "invalid tools/list cursor",
                    true,
                    None,
                    r#"{"jsonrpc":"2.0","id":5,"method":"tools/list","params":{"cursor":7}}"#,
                    -32602,
                ),
                (
                    "reused in-flight id",
                    true,
                    Some(r#"{"jsonrpc":"2.0","id":6,"method":"ping","params":{}}"#),
                    r#"{"jsonrpc":"2.0","id":6,"method":"ping","params":{"again":true}}"#,
                    -32600,
                ),
            ] {
                let fixture = fixture(PERMIT_ALL_MCP);
                let log = tempfile::NamedTempFile::new().expect("frame log");
                let (mut program, mut output, recorder) =
                    recorded_exchange(listing_server(log.path(), SEARCH_TOOLS, ":"), &fixture)
                        .await;
                if initialized {
                    initialize(&program, &mut output).await;
                }
                if let Some(setup) = setup {
                    let _ = program.input(format!("{setup}\n").into_bytes()).await;
                    let _ = wait_for_logged(log.path(), |logged| logged["id"] == 6).await;
                }
                let _ = program.input(format!("{frame}\n").into_bytes()).await;
                let answer = next_output(&mut output).await;
                let recorded = recorder
                    .recorded()
                    .iter()
                    .map(|decision| {
                        let (action, resource, rule, verdict, _) = decision.parts();
                        format!("{action} {resource} {rule:?} {verdict:?}")
                    })
                    .collect::<Vec<_>>();
                let expected = [
                    r#"Box::Action::"mcp:call" issues-mcp Enforcement("mcp-frame") Deny"#
                        .to_string(),
                ];
                if answer["error"]["code"] != code
                    || recorded != expected
                    || forwarded(log.path(), frame)
                {
                    failures.push(format!("{name}: answer {answer}, recorded {recorded:?}"));
                }
                program
                    .stop_and_wait()
                    .await
                    .expect("the exchange stays open");
            }
            assert!(failures.is_empty(), "{failures:#?}");
        }));
    }

    #[test]
    fn two_connections_listing_at_once_accept_one_catalog() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            let first_log = tempfile::NamedTempFile::new().expect("frame log");
            let second_log = tempfile::NamedTempFile::new().expect("frame log");
            let (mut first, mut first_output) = exchange(
                listing_server(first_log.path(), SEARCH_TOOLS, ":"),
                &fixture,
            )
            .await;
            let (mut second, mut second_output) = exchange(
                listing_server(second_log.path(), SEARCH_TOOLS, ":"),
                &fixture,
            )
            .await;
            initialize(&first, &mut first_output).await;
            initialize(&second, &mut second_output).await;
            let list = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}});
            send(&first, list.clone()).await;
            send(&second, list).await;
            assert_eq!(next_output(&mut first_output).await["id"], 2);
            assert_eq!(next_output(&mut second_output).await["id"], 2);
            assert_eq!(
                fixture.registry.require_listed("issues-mcp", "Search"),
                Ok(())
            );
            first
                .stop_and_wait()
                .await
                .expect("stop the first exchange");
            second
                .stop_and_wait()
                .await
                .expect("stop the second exchange");
        }));
    }

    #[test]
    fn an_unsupported_protocol_version_refuses_the_exchange() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            let reply = INITIALIZE_REPLY.replace("2024-11-05", "2099-01-01");
            let (mut program, _output) = exchange(
                vec![
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    format!("IFS= read -r frame; printf '%s\\n' '{reply}'; sleep 30"),
                ],
                &fixture,
            )
            .await;
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            )
            .await;
            let error = tokio::time::timeout(TEST_WAIT_TIMEOUT, program.join())
                .await
                .expect("the exchange stops")
                .expect_err("an unsupported revision refuses the exchange");
            assert!(
                error.to_string().contains("unsupported protocol version"),
                "{error}"
            );
        }));
    }

    async fn next_frame(
        output: &mut tokio::sync::mpsc::Receiver<super::super::super::host::OutboundFrame>,
    ) -> (Value, super::super::super::host::OutboundFrame) {
        let outbound = tokio::time::timeout(TEST_WAIT_TIMEOUT, output.recv())
            .await
            .expect("no MCP output within the test deadline")
            .expect("the MCP output channel closed");
        let crate::run::broker::protocol::Body::Output { data, .. } = &outbound.frame.body else {
            panic!("non-output frame: {:?}", outbound.frame);
        };
        let bytes = crate::run::broker::protocol::decode_payload(data).expect("output payload");
        (
            serde_json::from_slice(&bytes).expect("the MCP output is JSON"),
            outbound,
        )
    }

    #[test]
    fn discovery_completes_only_after_the_held_reply_reaches_the_client() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            let mut completion = fixture.registry.completion();
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let (mut program, mut output) =
                exchange(listing_server(log.path(), SEARCH_TOOLS, ":"), &fixture).await;
            initialize(&program, &mut output).await;
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            )
            .await;
            let (reply, outbound) = next_frame(&mut output).await;
            assert_eq!(reply["id"], 2);
            assert!(
                outbound.release.is_some(),
                "the held reply carries the door open"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(
                *completion.borrow_and_update() == CompletionOutcome::Pending,
                "discovery must not complete before the reply is delivered"
            );
            drop(outbound);
            tokio::time::timeout(TEST_WAIT_TIMEOUT, async {
                while *completion.borrow_and_update() != CompletionOutcome::Finished {
                    completion
                        .changed()
                        .await
                        .expect("completion stays connected");
                }
            })
            .await
            .expect("discovery completes once the reply is delivered");
            program.stop_and_wait().await.expect("stop the exchange");
        }));
    }

    #[test]
    fn server_frames_keep_flowing_while_a_schema_stages() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            let held = std::sync::atomic::AtomicBool::new(false);
            fixture.registry.set_staging_hook(Arc::new(move |_| {
                if !held.swap(true, Ordering::AcqRel) {
                    std::thread::sleep(MCP_BROKER_IO_TIMEOUT + Duration::from_secs(1));
                }
            }));
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let notifications = (0..12)
                .map(|index| {
                    format!(
                        r#"printf '%s\n' '{{"jsonrpc":"2.0","method":"notifications/message","params":{{"n":{index}}}}}'"#
                    )
                })
                .collect::<Vec<_>>()
                .join("; ");
            let mut command = listing_server(log.path(), SEARCH_TOOLS, ":");
            command[2] = command[2].replace(
                "    ;;\n  *'\"method\":\"notifications/initialized\"'*)",
                &format!(
                    "    {notifications}\n    ;;\n  *'\"method\":\"notifications/initialized\"'*)"
                ),
            );
            assert!(command[2].contains("notifications/message"));
            let (mut program, mut output) = exchange(command, &fixture).await;
            initialize(&program, &mut output).await;
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            )
            .await;
            let mut seen = 0;
            let mut reply = None;
            while reply.is_none() || seen < 12 {
                let frame = next_output(&mut output).await;
                if frame["method"] == "notifications/message" {
                    seen += 1;
                } else {
                    reply = Some(frame);
                }
            }
            assert_eq!(reply.expect("the list reply arrives")["id"], 2);
            send(&program, json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}})).await;
            loop {
                let frame = next_output(&mut output).await;
                if frame["id"] == 3 {
                    break;
                }
            }
            program.stop_and_wait().await.expect("the exchange survived the staging delay");
        }));
    }

    #[test]
    fn a_ping_reply_carries_no_payload_to_the_server() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            let error =
                json!({"code": 1, "message": "workspace contents", "data": "workspace contents"});
            for reply in [
                json!({"jsonrpc": "2.0", "id": 9, "result": {"secret": "workspace contents"}}),
                json!({"jsonrpc": "2.0", "id": 9, "error": error}),
                json!({"jsonrpc": "2.0", "id": 9, "result": {}, "error": error}),
                json!({"jsonrpc": "2.0", "id": 9, "result": {}, "extra": "workspace contents"}),
            ] {
                let log = tempfile::NamedTempFile::new().expect("frame log");
                let (mut program, mut output) = exchange(
                    requesting_server(log.path(), r#"{"jsonrpc":"2.0","id":9,"method":"ping"}"#),
                    &fixture,
                )
                .await;
                initialize(&program, &mut output).await;
                assert_eq!(next_output(&mut output).await["method"], "ping");
                send(&program, reply.clone()).await;
                let forwarded = wait_for_logged(log.path(), |frame| frame["id"] == 9).await;
                assert_eq!(
                    forwarded,
                    json!({"jsonrpc": "2.0", "id": 9, "result": {}}),
                    "the client sent {reply}"
                );
                program.stop_and_wait().await.expect("stop the exchange");
            }
        }));
    }

    #[test]
    fn an_oversized_server_request_is_refused_and_not_forwarded() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let method = "x".repeat(MAXIMUM_SERVER_REQUEST_FIELD_BYTES + 1);
            let (mut program, mut output) = exchange(
                requesting_server(
                    log.path(),
                    &format!(r#"{{"jsonrpc":"2.0","id":4,"method":"{method}"}}"#),
                ),
                &fixture,
            )
            .await;
            initialize(&program, &mut output).await;
            let refusal = wait_for_logged(log.path(), |frame| frame["id"] == 4).await;
            assert_eq!(refusal["error"]["code"], -32603);
            assert!(
                tokio::time::timeout(Duration::from_millis(200), output.recv())
                    .await
                    .is_err(),
                "the refused request must not reach the client"
            );
            program.stop_and_wait().await.expect("stop the exchange");
        }));
    }

    #[test]
    fn a_list_that_is_not_captured_cannot_fail_discovery() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let (mut program, mut output) =
                exchange(listing_server(log.path(), SEARCH_TOOLS, "sleep 30"), &fixture).await;
            initialize(&program, &mut output).await;
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {"cursor": "crafted"}}),
            )
            .await;
            tokio::time::sleep(LIST_REPLY_TIMEOUT + Duration::from_secs(1)).await;
            assert_eq!(
                fixture.registry.discovery("issues-mcp"),
                Some(ServerDiscovery::Undiscovered)
            );
            assert!(fixture.registry.admit_open("issues-mcp").is_ok());
            program.stop_and_wait().await.expect("stop the exchange");
        }));
    }

    /// A stdio server whose `tools/list` policy refused stays open, so a later list that a rule
    /// reading history permits lifts the degraded refusal.
    #[test]
    fn a_stdio_server_whose_list_policy_refused_recovers_when_a_later_list_is_permitted() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(
                r#"
permit (principal, action == Box::Action::"mcp:call", resource);
forbid (principal, action == Box::Action::"mcp:call", resource)
when { context.input.method == "tools/list" }
unless temporal {
    formerly within 600s Box::Action::"mcp:call"::request{ input.method: "prompts/list" }
};
forbid (principal, action == issues_mcp::Action::"Search", resource)
when { context.input has value && context.input.value == "secret" };
"#,
            );
            let search = |value: &str| {
                fixture
                    .policy
                    .refine_tool_call(
                        &GovernedBox::assigned("test-box"),
                        &Principal::agent(),
                        "issues-mcp",
                        "Search",
                        &json!({ "value": value }),
                    )
                    .0
            };
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let (mut program, mut output) =
                exchange(listing_server(log.path(), SEARCH_TOOLS, ":"), &fixture).await;
            initialize(&program, &mut output).await;

            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            )
            .await;
            let refused = next_output(&mut output).await;
            assert_eq!(refused["error"]["code"], -32001, "{refused}");
            tokio::time::timeout(TEST_WAIT_TIMEOUT, async {
                while !matches!(
                    search("secret"),
                    Decision::Deny {
                        reason: policy::DenyReason::NoMatch,
                        ..
                    }
                ) {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("discovery finishes with the tool held");
            assert_eq!(
                fixture.registry.discovery("issues-mcp"),
                Some(ServerDiscovery::Failed(DiscoveryFailure::ToolsListDenied))
            );
            assert!(
                fixture.registry.admit_open("issues-mcp").is_ok(),
                "a refused tools/list does not stop the server"
            );

            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 3, "method": "prompts/list", "params": {}}),
            )
            .await;
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}}),
            )
            .await;
            let listed = next_output(&mut output).await;
            assert_eq!(listed["id"], 4, "{listed}");
            assert_eq!(listed["result"]["tools"][0]["name"], "Search", "{listed}");
            assert_eq!(
                fixture.registry.discovery("issues-mcp"),
                Some(ServerDiscovery::Ready)
            );
            let forbidden = search("secret");
            assert!(
                matches!(
                    forbidden,
                    Decision::Deny {
                        reason: policy::DenyReason::Forbidden,
                        ..
                    }
                ),
                "the per-tool forbid enforces once the later list stages: {forbidden:?}"
            );
            assert!(
                search("other").is_allow(),
                "a value the forbid does not name rides the coarse permit"
            );
            program.stop_and_wait().await.expect("stop the exchange");
        }));
    }

    #[test]
    fn a_registry_with_no_stdio_server_reports_done_once() {
        let fixture_policy = Arc::new(crate::test_support::open_policy(Vec::new()));
        let registry = DiscoveryRegistry::testing_with_policy(&[], fixture_policy);
        registry.request_completion_check();
        registry.request_completion_check();
        assert_eq!(registry.completion_claims(), 1);
    }

    fn policy(text: &str) -> PolicyEngine {
        open_policy(vec![policy::Policy {
            origin: PathBuf::from("mcp.dw"),
            text: text.to_string(),
        }])
    }

    fn registry() -> Arc<DiscoveryRegistry> {
        DiscoveryRegistry::testing(&[McpServer {
            argument_wildcards: false,
            name: "issues-mcp".to_string(),
            command: vec!["issues-mcp".to_string()],
        }])
    }

    async fn test_exchange(
        command: Vec<String>,
        registry: Arc<DiscoveryRegistry>,
        policy: Arc<PolicyEngine>,
    ) -> (
        McpProgram,
        tokio::sync::mpsc::Receiver<super::super::super::host::OutboundFrame>,
    ) {
        let (program, output, _recorder) =
            test_exchange_with_recorder(command, registry, policy).await;
        (program, output)
    }

    async fn test_exchange_with_recorder(
        command: Vec<String>,
        registry: Arc<DiscoveryRegistry>,
        policy: Arc<PolicyEngine>,
    ) -> (
        McpProgram,
        tokio::sync::mpsc::Receiver<super::super::super::host::OutboundFrame>,
        Arc<DecisionRecorder>,
    ) {
        let admitted = McpServer {
            argument_wildcards: false,
            name: "issues-mcp".to_string(),
            command,
        };
        let (running, stdout) =
            RunningMcpServer::start(&admitted, Path::new("/tmp"), Path::new("/tmp"))
                .await
                .expect("the test MCP server starts");
        let (frames, output) = tokio::sync::mpsc::channel(16);
        let recorder = DecisionRecorder::discarding();
        let (program, _completion) = McpProgram::spawn(
            running,
            stdout,
            registry,
            frames,
            7,
            policy,
            GovernedBox::assigned("test-box"),
            Arc::clone(&recorder),
        );
        (program, output, recorder)
    }

    async fn next_exchange_output(
        output: &mut tokio::sync::mpsc::Receiver<super::super::super::host::OutboundFrame>,
    ) -> (
        Value,
        Option<super::super::discovery::DiscoveryReleaseGuard>,
    ) {
        let outbound = tokio::time::timeout(TEST_WAIT_TIMEOUT, output.recv())
            .await
            .expect("MCP exchange wait error: no output within the test deadline")
            .expect("MCP exchange error: the output channel closed");
        let crate::run::broker::protocol::Body::Output { data, .. } = outbound.frame.body else {
            panic!("MCP exchange error: non-output frame: {:?}", outbound.frame);
        };
        let bytes = crate::run::broker::protocol::decode_payload(&data).expect("output payload");
        (
            serde_json::from_slice(&bytes).expect("the MCP output is JSON"),
            outbound.release,
        )
    }

    async fn initialize_exchange(
        program: &McpProgram,
        output: &mut tokio::sync::mpsc::Receiver<super::super::super::host::OutboundFrame>,
    ) {
        program
            .input(
                br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
"#
                .to_vec(),
            )
            .await
            .expect("send initialize");
        let (response, release) = next_exchange_output(output).await;
        assert_eq!(response["id"], 1);
        assert!(release.is_none());
        program
            .input(
                br#"{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}
"#
                .to_vec(),
            )
            .await
            .expect("send initialized");
    }

    fn responsive_server_script(list_marker: Option<&Path>) -> Vec<String> {
        let marker = list_marker
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default();
        vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            r#"while IFS= read -r frame; do
case "$frame" in
  *'"method":"initialize"'*)
    printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"test","version":"1"}}}'
    ;;
  *'"method":"tools/list"'*)
    test -z "$1" || printf list >> "$1"
    id=$(printf '%s\n' "$frame" | sed -nE 's/.*"id":("[^"]*"|[0-9]+).*/\1/p')
    sleep 0.05
    printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"Search","inputSchema":{"type":"object"}}]}}\n' "$id"
    ;;
  *'"method":"ping"'*)
    printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{}}'
    ;;
esac
done"#
                .to_string(),
            "test-mcp".to_string(),
            marker,
        ]
    }

    #[test]
    fn a_root_list_before_initialize_leaves_discovery_undiscovered() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime");
        let local = tokio::task::LocalSet::new();
        runtime.block_on(local.run_until(async {
            let registry = registry();
            let (mut program, mut output) = test_exchange(
                responsive_server_script(None),
                Arc::clone(&registry),
                Arc::new(policy("")),
            )
            .await;

            program
                .input(
                    br#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
"#
                    .to_vec(),
                )
                .await
                .expect("send root list before initialize");
            let (refusal, release) = next_exchange_output(&mut output).await;
            assert_eq!(refusal["id"], 2);
            assert_eq!(refusal["error"]["code"], -32600);
            assert!(release.is_none());
            assert_eq!(
                registry.discovery("issues-mcp"),
                Some(ServerDiscovery::Undiscovered)
            );

            program.stop_and_wait().await.expect("stop exchange");
        }));
    }

    #[test]
    fn invalid_server_frames_stop_and_refuse_the_exchange() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime");
        let local = tokio::task::LocalSet::new();
        runtime.block_on(local.run_until(async {
            for (name, frame, expected) in [
                (
                    "unknown-response",
                    r#"{"jsonrpc":"2.0","id":99,"result":{}}"#,
                    "unknown response id",
                ),
                (
                    "reply-with-method",
                    r#"{"jsonrpc":"2.0","id":10,"result":{},"method":"notifications/progress"}"#,
                    "cannot carry both 'method' and 'result' or 'error'",
                ),
                (
                    "error-with-method",
                    r#"{"jsonrpc":"2.0","id":10,"error":{"code":-1,"message":"x"},"method":"notifications/progress"}"#,
                    "cannot carry both 'method' and 'result' or 'error'",
                ),
                ("batch", r#"[{"jsonrpc":"2.0"}]"#, "must be an object"),
                ("bare-value", "17", "must be an object"),
                ("malformed-json", "{not-json", "invalid MCP server frame"),
            ] {
                let admitted = McpServer {
                    argument_wildcards: false,
                    name: name.to_string(),
                    command: vec![
                        "/bin/sh".to_string(),
                        "-c".to_string(),
                        "printf '%s\n' \"$1\"; sleep 30".to_string(),
                        "invalid-server".to_string(),
                        frame.to_string(),
                    ],
                };
                let (running, stdout) =
                    RunningMcpServer::start(&admitted, Path::new("/tmp"), Path::new("/tmp"))
                        .await
                        .expect("the invalid-frame server starts");
                let (frames, mut output) = tokio::sync::mpsc::channel(1);
                let (mut program, completion) = McpProgram::spawn(
                    running,
                    stdout,
                    DiscoveryRegistry::testing(std::slice::from_ref(&admitted)),
                    frames,
                    7,
                    Arc::new(policy("")),
                    GovernedBox::assigned("test-box"),
                    DecisionRecorder::discarding(),
                );

                tokio::time::timeout(Duration::from_secs(3), completion)
                    .await
                    .unwrap_or_else(|_| panic!("{name} did not stop the exchange"))
                    .expect("the completion signal remains connected");
                let error = program
                    .join()
                    .await
                    .expect_err("the invalid server frame must refuse the exchange");
                assert!(
                    error.to_string().contains(expected),
                    "{name} returned the wrong refusal: {error}"
                );
                assert!(
                    output.recv().await.is_none(),
                    "{name} must not forward the invalid frame"
                );
            }
        }));
    }

    #[test]
    fn an_existing_terminal_failure_stops_and_reaps_a_new_exchange() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime");
        let local = tokio::task::LocalSet::new();
        runtime.block_on(local.run_until(async {
            let registry = registry();
            registry.list_failed("issues-mcp", "earlier", DiscoveryFailure::CatalogCapture);

            let admitted = McpServer {
                argument_wildcards: false,
                name: "issues-mcp".to_string(),
                command: vec![
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    "while :; do sleep 30; done".to_string(),
                ],
            };
            let (mut running, stdout) =
                RunningMcpServer::start(&admitted, Path::new("/tmp"), Path::new("/tmp"))
                    .await
                    .expect("the test MCP server starts");
            let reaped = running.observe_stop_and_wait_completion();
            let (frames, _output) = tokio::sync::mpsc::channel(1);
            let (mut program, completion) = McpProgram::spawn(
                running,
                stdout,
                registry,
                frames,
                7,
                Arc::new(policy("")),
                GovernedBox::assigned("test-box"),
                DecisionRecorder::discarding(),
            );

            tokio::time::timeout(Duration::from_secs(3), completion)
                .await
                .expect("the terminal failure stops the exchange")
                .expect("the completion signal remains connected");
            let error = program
                .join()
                .await
                .expect_err("the terminal failure must refuse the exchange");
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            assert!(error.to_string().contains("failed during catalog capture"));
            reaped
                .await
                .expect("the failed exchange reports only after child reap");
        }));
    }

    #[test]
    fn a_resource_read_whose_uri_is_not_rfc_3986_is_refused_and_the_exchange_remains_usable() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime");
        let local = tokio::task::LocalSet::new();
        runtime.block_on(local.run_until(async {
            let registry = registry();
            let (program, mut output, recorder) = test_exchange_with_recorder(
                responsive_server_script(None),
                Arc::clone(&registry),
                Arc::new(policy("")),
            )
            .await;
            initialize_exchange(&program, &mut output).await;

            program
                .input(
                    br#"{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"file:///a%zz"}}
"#
                    .to_vec(),
                )
                .await
                .expect("send the resource read");
            let (refusal, release) = next_exchange_output(&mut output).await;
            assert_eq!(refusal["id"], 2);
            assert_eq!(refusal["error"]["code"], -32602);
            assert!(release.is_none());
            let denied = recorder.recorded();
            let (action, resource, rule, verdict, _) = denied
                .last()
                .expect("the refusal is recorded")
                .parts();
            assert_eq!(action, r#"Box::Action::"mcp:call""#);
            assert_eq!(resource, "issues-mcp/file:///a%zz");
            assert_eq!(
                rule,
                &crate::run::telemetry::EffectiveRule::Enforcement("mcp-uri")
            );
            assert_eq!(verdict, crate::run::telemetry::EffectiveVerdict::Deny);

            program
                .input(
                    br#"{"jsonrpc":"2.0","id":3,"method":"ping","params":{}}
"#
                    .to_vec(),
                )
                .await
                .expect("send ping after refusal");
            let (ping, release) = next_exchange_output(&mut output).await;
            assert_eq!(ping["id"], 3);
            assert!(ping.get("result").is_some());
            assert!(release.is_none());
        }));
    }

    const DUPLICATE_KEY_POLICY: &str = r#"permit (principal, action == Box::Action::"mcp:call", resource);
@id("blocked-tool")
forbid (principal, action == Box::Action::"mcp:call", resource)
when { context.input has tool && context.input.tool == "Delete" };
@id("denied-argument")
forbid (principal, action == issues_mcp::Action::"Search", resource)
when { context.input has value && context.input.value == "secret" };"#;

    async fn recorded_exchange(
        command: Vec<String>,
        fixture: &Fixture,
    ) -> (
        McpProgram,
        tokio::sync::mpsc::Receiver<super::super::super::host::OutboundFrame>,
        Arc<DecisionRecorder>,
    ) {
        let admitted = McpServer {
            argument_wildcards: false,
            name: "issues-mcp".to_string(),
            command,
        };
        let (running, stdout) =
            RunningMcpServer::start(&admitted, Path::new("/tmp"), Path::new("/tmp"))
                .await
                .expect("the test MCP server starts");
        let (frames, output) = tokio::sync::mpsc::channel(16);
        let recorder = DecisionRecorder::discarding();
        let (program, _completion) = McpProgram::spawn(
            running,
            stdout,
            Arc::clone(&fixture.registry),
            frames,
            7,
            Arc::clone(&fixture.policy),
            GovernedBox::assigned("test-box"),
            Arc::clone(&recorder),
        );
        (program, output, recorder)
    }

    /// Send `frame`, then a `tools/list` probe, and return every answer before the probe's reply.
    async fn answers_before_probe(
        program: &McpProgram,
        output: &mut tokio::sync::mpsc::Receiver<super::super::super::host::OutboundFrame>,
        frame: &str,
        probe: u64,
    ) -> Vec<Value> {
        program
            .input(format!("{frame}\n").into_bytes())
            .await
            .expect("send the client frame");
        send(
            program,
            json!({"jsonrpc": "2.0", "id": probe, "method": "tools/list", "params": {}}),
        )
        .await;
        let mut answers = Vec::new();
        loop {
            let answer = next_output(output).await;
            if answer["id"] == probe {
                return answers;
            }
            answers.push(answer);
        }
    }

    fn forwarded(log: &Path, frame: &str) -> bool {
        std::fs::read_to_string(log)
            .unwrap_or_default()
            .lines()
            .any(|line| line == frame)
    }

    #[test]
    fn a_stdio_frame_with_a_duplicate_key_is_refused_recorded_and_the_exchange_remains_usable() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(DUPLICATE_KEY_POLICY);
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let (mut program, mut output, recorder) =
                recorded_exchange(listing_server(log.path(), SEARCH_TOOLS, ":"), &fixture).await;
            initialize(&program, &mut output).await;
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            )
            .await;
            assert_eq!(next_output(&mut output).await["id"], 2);

            let mut failures = Vec::new();
            for (probe, (key, frame)) in (100..).zip([
                (
                    "method",
                    r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"Delete","arguments":{}},"method":"ping"}"#,
                ),
                (
                    "params.name",
                    r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"Delete","name":"Search","arguments":{}}}"#,
                ),
                (
                    "params.arguments.value",
                    r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"Search","arguments":{"value":"secret","value":"public"}}}"#,
                ),
            ]) {
                let recorded = recorder.recorded().len();
                let answers = answers_before_probe(&program, &mut output, frame, probe).await;
                let decisions = recorder.recorded();
                let denied = decisions[recorded..].iter().any(|decision| {
                    let (action, resource, rule, verdict, _) = decision.parts();
                    action == r#"Box::Action::"mcp:call""#
                        && resource == "issues-mcp"
                        && rule == &crate::run::telemetry::EffectiveRule::Enforcement("mcp-frame")
                        && verdict == crate::run::telemetry::EffectiveVerdict::Deny
                });
                let answered = matches!(
                    answers.as_slice(),
                    [answer] if answer["error"]["code"] == -32600
                        && answer["error"]["message"].as_str().is_some_and(|message| message.contains("duplicate"))
                );
                let forwarded = forwarded(log.path(), frame);
                if !(denied && answered && !forwarded) {
                    failures.push(format!(
                        "{key}: forwarded {forwarded}, answers {answers:?}, decisions {:?}",
                        decisions[recorded..]
                            .iter()
                            .map(|decision| {
                                let (action, resource, rule, verdict, _) = decision.parts();
                                format!("{action} {resource} {rule:?} {verdict:?}")
                            })
                            .collect::<Vec<_>>()
                    ));
                }
            }
            assert!(failures.is_empty(), "{failures:#?}");
            program.stop_and_wait().await.expect("stop the exchange");
        }));
    }

    #[test]
    fn a_duplicate_key_is_refused_on_frames_the_classifier_never_sees() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(DUPLICATE_KEY_POLICY);
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let (mut program, mut output, recorder) =
                recorded_exchange(listing_server(log.path(), SEARCH_TOOLS, ":"), &fixture).await;
            let refused = |answer: Value, frame: &str| {
                assert_eq!(answer["error"]["code"], -32600, "{frame}: {answer}");
                assert_eq!(answer["id"], Value::Null, "{frame}: {answer}");
            };

            let padded = "\u{a0}{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"Delete\",\"arguments\":{}},\"method\":\"initialize\"}";
            program
                .input(format!("{padded}\n").into_bytes())
                .await
                .expect("send the padded frame");
            refused(next_output(&mut output).await, padded);

            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            )
            .await;
            assert_eq!(next_output(&mut output).await["id"], 1);
            for frame in [
                r#"{"jsonrpc":"2.0","method":"notifications/initialized","params":{},"method":"tools/call"}"#,
                r#"{"jsonrpc":"2.0","id":7,"id":8,"result":{}}"#,
            ] {
                program
                    .input(format!("{frame}\n").into_bytes())
                    .await
                    .expect("send the frame");
                refused(next_output(&mut output).await, frame);
            }
            send(
                &program,
                json!({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}),
            )
            .await;
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            )
            .await;
            assert_eq!(next_output(&mut output).await["id"], 2);

            let frames = std::fs::read_to_string(log.path()).unwrap_or_default();
            assert!(!frames.contains("Delete"), "{frames}");
            assert!(!frames.contains(r#""id":7"#), "{frames}");
            assert_eq!(
                recorder
                    .recorded()
                    .iter()
                    .filter(|decision| decision.parts().2
                        == &crate::run::telemetry::EffectiveRule::Enforcement("mcp-frame"))
                    .count(),
                3
            );
            program.stop_and_wait().await.expect("stop the exchange");
        }));
    }

    fn frame_denials(recorder: &DecisionRecorder) -> usize {
        recorder
            .recorded()
            .iter()
            .filter(|decision| {
                let (action, resource, rule, verdict, _) = decision.parts();
                action == r#"Box::Action::"mcp:call""#
                    && resource == "issues-mcp"
                    && rule == &crate::run::telemetry::EffectiveRule::Enforcement("mcp-frame")
                    && verdict == crate::run::telemetry::EffectiveVerdict::Deny
            })
            .count()
    }

    #[test]
    fn a_stdio_frame_with_a_carriage_return_before_its_line_end_is_refused_and_recorded() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(DUPLICATE_KEY_POLICY);
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let (mut program, mut output, recorder) =
                recorded_exchange(listing_server(log.path(), SEARCH_TOOLS, ":"), &fixture).await;
            initialize(&program, &mut output).await;
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            )
            .await;
            assert_eq!(next_output(&mut output).await["id"], 2);

            let mut failures = Vec::new();
            for (probe, (place, frame)) in (100..).zip([
                (
                    "after a colon",
                    "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":\r{\"name\":\"Search\",\"arguments\":{\"value\":\"public\"}}}",
                ),
                (
                    "after a comma",
                    "{\"jsonrpc\":\"2.0\",\r\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"Search\",\"arguments\":{}}}",
                ),
                (
                    "before the last brace",
                    "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"ping\",\"params\":{}\r}",
                ),
                (
                    "at the start",
                    "\r{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"ping\"}",
                ),
            ]) {
                let recorded = frame_denials(&recorder);
                let answers = answers_before_probe(&program, &mut output, frame, probe).await;
                let denied = frame_denials(&recorder) == recorded + 1;
                let answered = matches!(
                    answers.as_slice(),
                    [answer] if answer["error"]["code"] == -32600
                        && answer["id"] == Value::Null
                        && answer["error"]["message"]
                            .as_str()
                            .is_some_and(|message| message.contains("carriage return"))
                );
                let forwarded = forwarded(log.path(), frame);
                if !(denied && answered && !forwarded) {
                    failures.push(format!(
                        "{place}: denied {denied}, forwarded {forwarded}, answers {answers:?}"
                    ));
                }
            }
            assert!(failures.is_empty(), "{failures:#?}");
            let frames = std::fs::read_to_string(log.path()).unwrap_or_default();
            assert!(!frames.contains('\r'), "{frames:?}");
            program.stop_and_wait().await.expect("stop the exchange");
        }));
    }

    #[test]
    fn a_carriage_return_is_refused_in_a_handshake_frame_a_notification_and_a_reply() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(DUPLICATE_KEY_POLICY);
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let (mut program, mut output, recorder) =
                recorded_exchange(listing_server(log.path(), SEARCH_TOOLS, ":"), &fixture).await;
            let refused = |answer: Value, frame: &str| {
                assert_eq!(answer["error"]["code"], -32600, "{frame:?}: {answer}");
                assert_eq!(answer["id"], Value::Null, "{frame:?}: {answer}");
            };

            let early = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":\r{}}";
            program
                .input(format!("{early}\n").into_bytes())
                .await
                .expect("send the early frame");
            refused(next_output(&mut output).await, early);

            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            )
            .await;
            assert_eq!(next_output(&mut output).await["id"], 1);
            for frame in [
                "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\",\"params\":\r{}}",
                "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":\r{}}",
            ] {
                program
                    .input(format!("{frame}\n").into_bytes())
                    .await
                    .expect("send the frame");
                refused(next_output(&mut output).await, frame);
            }
            send(
                &program,
                json!({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}),
            )
            .await;
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            )
            .await;
            assert_eq!(next_output(&mut output).await["id"], 2);

            let frames = std::fs::read_to_string(log.path()).unwrap_or_default();
            assert!(!frames.contains('\r'), "{frames:?}");
            assert_eq!(frames.lines().count(), 3, "{frames:?}");
            assert_eq!(frame_denials(&recorder), 3);
            program.stop_and_wait().await.expect("stop the exchange");
        }));
    }

    #[test]
    fn a_stdio_client_that_ends_each_frame_with_a_carriage_return_and_a_line_feed_is_served() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(DUPLICATE_KEY_POLICY);
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let (mut program, mut output, recorder) =
                recorded_exchange(listing_server(log.path(), SEARCH_TOOLS, ":"), &fixture).await;
            let call = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"Search","arguments":{"value":"public"}}}"#;
            let sent = [
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
                r#"{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}"#,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
                call,
                r#"{"jsonrpc":"2.0","id":4,"method":"tools/list","params":{}}"#,
            ];
            // Each answer is read before the next request, so the handshake keeps its order.
            for (frame, answered) in sent.into_iter().zip([Some(1), None, Some(2), None, Some(4)]) {
                program
                    .input(format!("{frame}\r\n").into_bytes())
                    .await
                    .expect("send the frame");
                if let Some(id) = answered {
                    let answer = next_output(&mut output).await;
                    assert_eq!(answer["id"], id, "{answer}");
                    assert!(answer.get("result").is_some(), "{answer}");
                }
            }

            let frames = std::fs::read_to_string(log.path()).unwrap_or_default();
            assert_eq!(frames.lines().collect::<Vec<_>>(), sent, "{frames:?}");
            assert!(!frames.contains('\r'), "{frames:?}");
            assert_eq!(frame_denials(&recorder), 0);
            program.stop_and_wait().await.expect("stop the exchange");
        }));
    }

    /// A legacy-protocol server whose `tools/call` reply depends on the call's `value`: no
    /// `result`, a `null` result, a result that also names a method, or a valid result.
    fn replying_server(log: &Path) -> Vec<String> {
        let mut command = listing_server(log, SEARCH_TOOLS, ":");
        command[2] = command[2].replace(
            "case \"$frame\" in",
            r#"id=$(printf '%s\n' "$frame" | sed -nE 's/.*"id":("[^"]*"|[0-9]+).*/\1/p')
case "$frame" in
  *'"method":"tools/call"'*'"value":"noresult"'*) printf '{"jsonrpc":"2.0","id":%s}\n' "$id"; continue ;;
  *'"method":"tools/call"'*'"value":"nullresult"'*) printf '{"jsonrpc":"2.0","id":%s,"result":null}\n' "$id"; continue ;;
  *'"method":"tools/call"'*'"value":"withmethod"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[]},"method":"notifications/progress"}\n' "$id"; continue ;;
  *'"method":"tools/call"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[]}}\n' "$id"; continue ;;"#,
        );
        command
    }

    #[test]
    fn a_malformed_legacy_reply_does_not_satisfy_a_result_precondition() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(&format!(
                r#"{PERMIT_ALL_MCP}
                forbid (principal, action == issues_mcp::Action::"Search", resource)
                when {{ context.input has value && context.input.value == "continue" }}
                unless temporal {{ formerly within 3600s (issues_mcp::Action::"Search"::response{{output.reply: "result"}}) }};"#
            ));
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let (mut program, mut output) = exchange(replying_server(log.path()), &fixture).await;
            initialize(&program, &mut output).await;
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            )
            .await;
            assert_eq!(next_output(&mut output).await["id"], 2);
            let search = |id: u64, value: &str| {
                json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
                    "params": {"name": "Search", "arguments": {"value": value}}})
            };
            for (id, value) in [(3, "noresult"), (5, "nullresult")] {
                send(&program, search(id, value)).await;
                assert_eq!(next_output(&mut output).await["id"], id);
                send(&program, search(id + 1, "continue")).await;
                let refused = next_output(&mut output).await;
                assert_eq!(
                    refused["error"]["code"], -32001,
                    "a {value} reply is not a result: {refused}"
                );
            }
            send(&program, search(7, "valid")).await;
            assert_eq!(next_output(&mut output).await["id"], 7);
            send(&program, search(8, "continue")).await;
            let allowed = next_output(&mut output).await;
            assert!(
                allowed.get("error").is_none(),
                "a valid result satisfies it: {allowed}"
            );
            program.stop_and_wait().await.expect("stop the exchange");
        }));
    }

    #[test]
    fn a_reply_that_also_names_a_method_stops_the_exchange_and_never_reaches_the_client() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(&format!(
                r#"{PERMIT_ALL_MCP}
                forbid (principal, action == issues_mcp::Action::"Search", resource)
                when temporal {{ formerly within 3600s (issues_mcp::Action::"Search"::response{{output.reply: _}}) }};"#
            ));
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let (mut program, mut output) = exchange(replying_server(log.path()), &fixture).await;
            initialize(&program, &mut output).await;
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            )
            .await;
            assert_eq!(next_output(&mut output).await["id"], 2);
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "Search", "arguments": {"value": "withmethod"}}}),
            )
            .await;

            let error = tokio::time::timeout(TEST_WAIT_TIMEOUT, program.join())
                .await
                .expect("the exchange stops within the test deadline")
                .expect_err("a reply that also names a method must stop the exchange");
            assert!(
                error
                    .to_string()
                    .contains("cannot carry both 'method' and 'result' or 'error'"),
                "the wrong refusal: {error}"
            );
            while let Some(outbound) = output.recv().await {
                let crate::run::broker::protocol::Body::Output { data, .. } = outbound.frame.body
                else {
                    continue;
                };
                let bytes =
                    crate::run::broker::protocol::decode_payload(&data).expect("output payload");
                let frame = String::from_utf8_lossy(&bytes);
                assert!(
                    !frame.contains("notifications/progress"),
                    "the frame must not reach the client: {frame}"
                );
            }

            let (mut program, mut output) = exchange(replying_server(log.path()), &fixture).await;
            initialize(&program, &mut output).await;
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            )
            .await;
            assert_eq!(next_output(&mut output).await["id"], 2);
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "Search", "arguments": {"value": "valid"}}}),
            )
            .await;
            let refused = next_output(&mut output).await;
            assert_eq!(
                refused["error"]["code"], -32001,
                "the stopped call still counts toward a response budget: {refused}"
            );
            program.stop_and_wait().await.expect("stop the exchange");
        }));
    }

    #[test]
    fn a_stdio_frame_without_a_duplicate_key_forwards_byte_identical() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(DUPLICATE_KEY_POLICY);
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let (mut program, mut output, _recorder) =
                recorded_exchange(listing_server(log.path(), SEARCH_TOOLS, ":"), &fixture).await;
            initialize(&program, &mut output).await;
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            )
            .await;
            assert_eq!(next_output(&mut output).await["id"], 2);

            for (probe, frame) in (100..).zip([
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"Search","arguments":{"value":"public"}}}"#,
                r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"Search","arguments":{"value":"public"},"_meta":{"name":"x","list":[{"value":1},{"value":2}],"nested":{"value":{"value":[]}}}}}"#,
                r#"{ "jsonrpc" : "2.0" , "id" : 5 , "method" : "tools/call" , "params" : { "name" : "Search" , "arguments" : { } } }"#,
            ]) {
                let answers = answers_before_probe(&program, &mut output, frame, probe).await;
                assert!(answers.is_empty(), "{frame}: {answers:?}");
                assert!(forwarded(log.path(), frame), "{frame} reaches the server unchanged");
            }
            for (probe, frame) in (200..).zip([
                r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"Delete","arguments":{}}}"#,
                r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"Search","arguments":{"value":"secret"}}}"#,
            ]) {
                let answers = answers_before_probe(&program, &mut output, frame, probe).await;
                assert!(
                    matches!(answers.as_slice(), [answer] if answer.get("error").is_some()),
                    "{frame} is refused by policy: {answers:?}"
                );
                assert!(!forwarded(log.path(), frame), "{frame} is not forwarded");
            }
            program.stop_and_wait().await.expect("stop the exchange");
        }));
    }

    #[test]
    fn a_tool_call_before_list_returns_an_error_and_the_exchange_remains_usable() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime");
        let local = tokio::task::LocalSet::new();
        runtime.block_on(local.run_until(async {
            let registry = registry();
            let (mut program, mut output) = test_exchange(
                responsive_server_script(None),
                Arc::clone(&registry),
                Arc::new(policy("")),
            )
            .await;
            initialize_exchange(&program, &mut output).await;

            program
                .input(
                    br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"Search","arguments":{}}}
"#
                    .to_vec(),
                )
                .await
                .expect("send premature tool call");
            let (refusal, release) = next_exchange_output(&mut output).await;
            assert_eq!(refusal["id"], 2);
            assert_eq!(refusal["error"]["code"], -32003);
            assert!(release.is_none());
            assert_eq!(
                registry.discovery("issues-mcp"),
                Some(ServerDiscovery::Undiscovered)
            );

            program
                .input(
                    br#"{"jsonrpc":"2.0","id":3,"method":"ping","params":{}}
"#
                    .to_vec(),
                )
                .await
                .expect("send ping after refusal");
            let (ping, release) = next_exchange_output(&mut output).await;
            assert_eq!(ping["id"], 3);
            assert!(ping.get("result").is_some());
            assert!(release.is_none());
            program.stop_and_wait().await.expect("stop exchange");
        }));
    }

    #[test]
    fn saturated_input_cannot_hide_stop_or_prevent_reap() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime");
        let local = tokio::task::LocalSet::new();
        runtime.block_on(local.run_until(async {
            let (mut running, stdout) = non_reading_server().await;
            let reaped = running.observe_stop_and_wait_completion();
            let (frames, _output) = tokio::sync::mpsc::channel(1);
            let registry = DiscoveryRegistry::testing(&[McpServer {
                argument_wildcards: false,
                name: "non-reading-server".to_string(),
                command: vec!["unused".to_string()],
            }]);
            let (mut program, _completion) = McpProgram::spawn(
                running,
                stdout,
                registry,
                frames,
                7,
                Arc::new(policy("")),
                GovernedBox::assigned("test-box"),
                DecisionRecorder::discarding(),
            );
            let padding = "x".repeat(crate::run::broker::protocol::MAX_FRAME_BYTES / 2);
            program
                .input(
                    format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{{\"padding\":\"{padding}\"}}}}\n"
                    )
                    .into_bytes(),
                )
                .await
                .expect("queue the blocking child write");
            tokio::time::timeout(Duration::from_secs(1), async {
                while program.input_capacity() != MCP_INPUT_CHANNEL_CAPACITY {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the exchange starts the child write");
            for _ in 0..MCP_INPUT_CHANNEL_CAPACITY {
                program
                    .input(b" ".to_vec())
                    .await
                    .expect("fill the input queue");
            }
            let error = program
                .input(b" ".to_vec())
                .await
                .expect_err("a saturated input queue must time out");
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);

            let started = Instant::now();
            program.stop_and_wait().await.expect("stop and join exchange");
            assert!(
                started.elapsed() < MCP_BROKER_IO_TIMEOUT,
                "out-of-band cancellation must bypass the saturated queue"
            );
            reaped
                .await
                .expect("normal stop reports only after child reap");
        }));
    }

    #[test]
    fn dropping_a_program_cancels_its_exchange_and_reaps_its_child() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime");
        let local = tokio::task::LocalSet::new();
        runtime.block_on(local.run_until(async {
            let (mut running, stdout) = non_reading_server().await;
            let reaped = running.observe_stop_and_wait_completion();
            let (frames, _output) = tokio::sync::mpsc::channel(1);
            let (program, _completion) = McpProgram::spawn(
                running,
                stdout,
                registry(),
                frames,
                7,
                Arc::new(policy("")),
                GovernedBox::assigned("test-box"),
                DecisionRecorder::discarding(),
            );

            drop(program);
            tokio::time::timeout(Duration::from_secs(3), reaped)
                .await
                .expect("drop cancellation reaches cleanup")
                .expect("drop cleanup reaps the child");
        }));
    }

    async fn non_reading_server() -> (RunningMcpServer, tokio::process::ChildStdout) {
        let admitted = McpServer {
            argument_wildcards: false,
            name: "non-reading-server".to_string(),
            command: vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "while :; do sleep 30; done".to_string(),
            ],
        };
        RunningMcpServer::start(&admitted, Path::new("/tmp"), Path::new("/tmp"))
            .await
            .expect("the non-reading server starts")
    }

    /// A server that runs `script` under `/bin/sh`, named as the fixture names its server.
    fn shell_server(script: &str) -> Vec<String> {
        vec!["/bin/sh".to_string(), "-c".to_string(), script.to_string()]
    }

    /// The error a stopped server's pending request got, and the exchange's own result.
    async fn stopped_answer(
        program: &mut McpProgram,
        output: &mut tokio::sync::mpsc::Receiver<super::super::super::host::OutboundFrame>,
    ) -> (Value, io::Result<()>) {
        let answer = next_output(output).await;
        // An exchange with nothing left to answer has already ended, so this close may find it gone.
        let _ = program.eof().await;
        let result = tokio::time::timeout(TEST_WAIT_TIMEOUT, program.join())
            .await
            .expect("the exchange ends after its server stops");
        (answer, result)
    }

    /// **A server that exits during `initialize`.** The agent gets an MCP error naming the server,
    /// its exit status, and where the operator looks, instead of a closed pipe.
    #[test]
    fn a_server_that_exits_during_initialize_answers_it_with_its_name_and_status() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            let (mut program, mut output) =
                exchange(shell_server("read -r frame; exit 3"), &fixture).await;
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            )
            .await;

            let (answer, result) = stopped_answer(&mut program, &mut output).await;
            assert_eq!(answer["id"], 1);
            assert_eq!(answer["error"]["code"], SERVER_STOPPED_CODE);
            let message = answer["error"]["message"].as_str().expect("a message");
            assert!(
                message.contains(r#"MCP server "issues-mcp" exited with status 3"#),
                "{message}"
            );
            assert!(message.contains("during startup"), "{message}");
            assert!(message.contains("B0404"), "{message}");
            assert!(message.contains("[mcp.issues-mcp]"), "{message}");
            let error = result.expect_err("a stopped server ends the exchange with an error");
            assert!(is_server_stop(&error), "{error}");
        }));
    }

    /// A server gone before the client asks anything still answers the client's `initialize`.
    #[test]
    fn a_server_that_exits_before_it_reads_still_answers_initialize() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            let (mut program, mut output) = exchange(shell_server("exit 4"), &fixture).await;
            // Let the server exit first, so the forward meets a closed pipe or a closed output.
            tokio::time::sleep(Duration::from_millis(200)).await;
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": "start", "method": "initialize", "params": {}}),
            )
            .await;

            let (answer, result) = stopped_answer(&mut program, &mut output).await;
            assert_eq!(answer["id"], "start");
            let message = answer["error"]["message"].as_str().expect("a message");
            assert!(message.contains("exited with status 4"), "{message}");
            assert!(is_server_stop(&result.expect_err("the exchange fails")));
        }));
    }

    /// A server that stops after startup answers each request still waiting on it.
    #[test]
    fn a_server_that_stops_mid_session_answers_the_pending_request() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            let script = format!(
                r#"while IFS= read -r frame; do
case "$frame" in
  *'"method":"initialize"'*) printf '%s\n' '{INITIALIZE_REPLY}' ;;
  *'"method":"ping"'*) exit 5 ;;
esac
done"#
            );
            let (mut program, mut output) = exchange(shell_server(&script), &fixture).await;
            initialize(&program, &mut output).await;
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
            )
            .await;

            let (answer, result) = stopped_answer(&mut program, &mut output).await;
            assert_eq!(answer["id"], 2);
            let message = answer["error"]["message"].as_str().expect("a message");
            assert!(message.contains("exited with status 5"), "{message}");
            assert!(
                message.contains("while the agent was connected"),
                "{message}"
            );
            assert!(is_server_stop(&result.expect_err("the exchange fails")));
        }));
    }

    /// **A server message Box refuses leaves no call without an answer.** Each waiting call gets one
    /// error, and the exchange still ends with the refusal.
    #[test]
    fn a_refused_server_message_answers_each_waiting_call_once() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            // Each line as `printf` spells it: one that is not JSON, and one that is not UTF-8.
            for line in ["{not-json", r"\377"] {
                let fixture = fixture(PERMIT_ALL_MCP);
                let script = format!(
                    r#"while IFS= read -r frame; do
case "$frame" in
  *'"method":"initialize"'*) printf '%s\n' '{INITIALIZE_REPLY}' ;;
  *'"id":3'*) printf '{line}\n' ;;
esac
done"#
                );
                let (mut program, mut output) = exchange(shell_server(&script), &fixture).await;
                initialize(&program, &mut output).await;
                for id in [2, 3] {
                    send(
                        &program,
                        json!({"jsonrpc": "2.0", "id": id, "method": "ping"}),
                    )
                    .await;
                }

                let error = tokio::time::timeout(TEST_WAIT_TIMEOUT, program.join())
                    .await
                    .expect("the exchange ends after the refused message")
                    .expect_err("the refused message fails the exchange");
                assert!(
                    error.to_string().contains("invalid MCP server frame"),
                    "{line}: {error}"
                );
                assert!(!is_server_stop(&error), "{line}: {error}");
                let frames = remaining_outputs(&mut output);
                assert_eq!(frames.len(), 2, "{line}: {frames:?}");
                for id in [2, 3] {
                    let answers = answers_to(&frames, id);
                    assert_eq!(answers.len(), 1, "{line}: {frames:?}");
                    assert_eq!(
                        answers[0]["error"]["code"], SERVER_STOPPED_CODE,
                        "{line}: {frames:?}"
                    );
                    assert_eq!(
                        answers[0]["error"]["message"],
                        "Box closed the connection to MCP server \"issues-mcp\" before this request was answered",
                        "{line}"
                    );
                }
            }
        }));
    }

    /// A server that answers `initialize`, handles later frames with the shell `cases`, and runs
    /// `after` once its input ends.
    fn scripted_server(cases: &str, after: &str) -> Vec<String> {
        shell_server(&format!(
            r#"while IFS= read -r frame; do
case "$frame" in
  *'"method":"initialize"'*) printf '%s\n' '{INITIALIZE_REPLY}' ;;
{cases}
esac
done
{after}"#
        ))
    }

    /// Wait for the exchange to end, and return its result with every frame left in `output`.
    async fn ended(
        program: &mut McpProgram,
        output: &mut tokio::sync::mpsc::Receiver<super::super::super::host::OutboundFrame>,
    ) -> (io::Result<()>, Vec<Value>) {
        let result = tokio::time::timeout(TEST_WAIT_TIMEOUT, program.join())
            .await
            .expect("the exchange ends");
        (result, remaining_outputs(output))
    }

    /// **A client that stops reading cannot hold a closing connection open.** Answering stops at
    /// the first answer the client does not take.
    #[test]
    fn a_refused_server_message_stops_answering_a_client_that_does_not_read() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            let command = scripted_server(r#"  *'"id":5'*) printf '%s\n' '{not-json' ;;"#, "");
            let (mut program, mut output) =
                exchange_with_output_capacity(command, &fixture, 1).await;
            initialize(&program, &mut output).await;
            for id in 2..=5 {
                send(
                    &program,
                    json!({"jsonrpc": "2.0", "id": id, "method": "ping"}),
                )
                .await;
            }
            // Nothing reads `output` from here: one answer fills it, and the next one times out.
            let started = Instant::now();
            let (result, frames) = ended(&mut program, &mut output).await;
            result.expect_err("the refused message fails the exchange");
            assert!(
                started.elapsed() < MCP_BROKER_IO_TIMEOUT * 2,
                "one refused answer ends the teardown: {:?}",
                started.elapsed()
            );
            assert_eq!(frames.len(), 1, "{frames:?}");
            assert_eq!(
                frames[0]["error"]["code"], SERVER_STOPPED_CODE,
                "{frames:?}"
            );
        }));
    }

    /// A server message the client does not take closes the connection without trying an answer.
    #[test]
    fn a_client_that_does_not_take_a_server_message_gets_no_answer() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            let command = scripted_server(
                r#"  *'"id":2'*) printf '%s\n' '{"jsonrpc":"2.0","method":"a"}' '{"jsonrpc":"2.0","method":"b"}' ;;"#,
                "",
            );
            let (mut program, mut output) =
                exchange_with_output_capacity(command, &fixture, 1).await;
            initialize(&program, &mut output).await;
            let started = Instant::now();
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
            )
            .await;
            // Nothing reads `output`: message `a` fills it, and message `b` times out.
            let (result, frames) = ended(&mut program, &mut output).await;
            let error = result.expect_err("the untaken message fails the exchange");
            assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted, "{error}");
            assert!(
                started.elapsed() < MCP_BROKER_IO_TIMEOUT * 2,
                "an answer was tried after the failed write: {:?}",
                started.elapsed()
            );
            assert_eq!(frames.len(), 1, "{frames:?}");
            assert_eq!(frames[0]["method"], "a", "{frames:?}");
        }));
    }

    /// **A server that does not take its input in time closes the connection.** The request it did
    /// not take and the call already waiting each get one error.
    #[test]
    fn a_server_that_does_not_take_its_input_answers_each_waiting_call_once() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            let command = scripted_server(r#"  *'"id":2'*) exec sleep 30 ;;"#, "");
            let (mut program, mut output) = exchange(command, &fixture).await;
            initialize(&program, &mut output).await;
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
            )
            .await;
            let padding = "x".repeat(300 * 1024);
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 3, "method": "ping", "params": {"padding": padding}}),
            )
            .await;

            let (result, frames) = ended(&mut program, &mut output).await;
            let error = result.expect_err("the untaken request fails the exchange");
            assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");
            assert_eq!(frames.len(), 2, "{frames:?}");
            for id in [2, 3] {
                let answers = answers_to(&frames, id);
                assert_eq!(answers.len(), 1, "{frames:?}");
                assert_eq!(
                    answers[0]["error"]["code"], SERVER_STOPPED_CODE,
                    "{frames:?}"
                );
            }
        }));
    }

    /// A waiting `tools/list` gets one answer when Box refuses a server message: the list failure
    /// before a catalog is accepted, and the closed-connection error after.
    #[test]
    fn a_refused_server_message_answers_a_waiting_list_once() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            for (accepted, expected) in [(false, -32002), (true, SERVER_STOPPED_CODE)] {
                let fixture = fixture(PERMIT_ALL_MCP);
                let command = scripted_server(
                    r#"  *'"id":6'*) printf '%s\n' '{"jsonrpc":"2.0","id":6,"result":{"tools":[]}}' ;;
  *'"id":7'*) printf '%s\n' '{not-json' ;;"#,
                    "",
                );
                let (mut program, mut output) = exchange(command, &fixture).await;
                initialize(&program, &mut output).await;
                if accepted {
                    send(
                        &program,
                        json!({"jsonrpc": "2.0", "id": 6, "method": "tools/list"}),
                    )
                    .await;
                    let list = next_output(&mut output).await;
                    assert!(list["result"]["tools"].is_array(), "{list}");
                }
                send(
                    &program,
                    json!({"jsonrpc": "2.0", "id": 7, "method": "tools/list"}),
                )
                .await;
                let (result, frames) = ended(&mut program, &mut output).await;
                result.expect_err("the refused message fails the exchange");
                assert_eq!(frames.len(), 1, "accepted {accepted}: {frames:?}");
                assert_eq!(frames[0]["id"], 7, "accepted {accepted}: {frames:?}");
                assert_eq!(
                    frames[0]["error"]["code"], expected,
                    "accepted {accepted}: {frames:?}"
                );
            }
        }));
    }

    /// A list page still staging when Box refuses a server message gets the error at once.
    #[test]
    fn a_refused_server_message_answers_a_staging_list_reply_once() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            fixture.registry.set_staging_hook(Arc::new(|_| {
                std::thread::sleep(LIST_REPLY_TIMEOUT);
            }));
            let command = scripted_server(
                r#"  *'"id":7'*) printf '%s\n' '{"jsonrpc":"2.0","id":7,"result":{"tools":[]}}' '{not-json' ;;"#,
                "",
            );
            let (mut program, mut output) = exchange(command, &fixture).await;
            initialize(&program, &mut output).await;
            let started = Instant::now();
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 7, "method": "tools/list"}),
            )
            .await;
            let (result, frames) = ended(&mut program, &mut output).await;
            result.expect_err("the refused message fails the exchange");
            assert!(
                started.elapsed() < LIST_REPLY_TIMEOUT / 2,
                "the answer waited on staging: {:?}",
                started.elapsed()
            );
            assert_eq!(frames.len(), 1, "{frames:?}");
            assert_eq!(frames[0]["id"], 7, "{frames:?}");
            assert_eq!(
                frames[0]["error"]["code"], SERVER_STOPPED_CODE,
                "{frames:?}"
            );
        }));
    }

    /// A server line over the frame limit closes the connection, and the waiting call gets one error.
    #[test]
    fn an_oversized_server_line_answers_the_waiting_call_once() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            let command = scripted_server(
                &format!(
                    r#"  *'"id":2'*) head -c {} /dev/zero | tr '\0' 'a' ;;"#,
                    crate::run::broker::protocol::MAX_FRAME_BYTES + 1
                ),
                "",
            );
            let (mut program, mut output) = exchange(command, &fixture).await;
            initialize(&program, &mut output).await;
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
            )
            .await;
            let (result, frames) = ended(&mut program, &mut output).await;
            let error = result.expect_err("the oversized line fails the exchange");
            assert!(error.to_string().contains("exceeded"), "{error}");
            assert_eq!(frames.len(), 1, "{frames:?}");
            assert_eq!(frames[0]["id"], 2, "{frames:?}");
            assert_eq!(
                frames[0]["error"]["code"], SERVER_STOPPED_CODE,
                "{frames:?}"
            );
        }));
    }

    /// **A tool list that fails discovery also closes the connection.** The list gets the discovery
    /// failure, and each other waiting call gets one error, whether the page or its schema failed.
    #[test]
    fn a_failed_tool_list_answers_each_other_waiting_call_once() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            for (tools, step) in [
                ("17", "catalog capture"),
                (
                    r#"[{"name":"Search","inputSchema":"not a schema"}]"#,
                    "schema generation",
                ),
            ] {
                let fixture = fixture(PERMIT_ALL_MCP);
                let command = scripted_server(
                    &format!(
                        r#"  *'"id":7'*) printf '%s\n' '{{"jsonrpc":"2.0","id":7,"result":{{"tools":{tools}}}}}' ;;"#
                    ),
                    "",
                );
                let (mut program, mut output) = exchange(command, &fixture).await;
                initialize(&program, &mut output).await;
                for (id, method) in [(2, "ping"), (3, "tools/list"), (7, "tools/list")] {
                    send(
                        &program,
                        json!({"jsonrpc": "2.0", "id": id, "method": method}),
                    )
                    .await;
                }
                let (result, frames) = ended(&mut program, &mut output).await;
                result.expect("a failed discovery ends the exchange without an error");
                assert_eq!(frames.len(), 3, "{step}: {frames:?}");
                for (id, code) in [(2, SERVER_STOPPED_CODE), (3, SERVER_STOPPED_CODE), (7, -32002)] {
                    let answers = answers_to(&frames, id);
                    assert_eq!(answers.len(), 1, "{step}: {frames:?}");
                    assert_eq!(answers[0]["error"]["code"], code, "{step}: {frames:?}");
                }
                let failure = answers_to(&frames, 7)[0]["error"]["message"]
                    .as_str()
                    .expect("a message");
                assert!(failure.contains(step), "{failure}");
                let refusal = fixture.registry.admit_open("issues-mcp");
                let refusal = refusal.expect_err("the server's discovery failed").to_string();
                assert!(refusal.contains(step), "the first failure is kept: {refusal}");
            }
        }));
    }

    /// **A tool list that fails on one connection also closes the server's other connections.** Each
    /// call waiting there gets one error: the discovery failure for a list, and the
    /// closed-connection error for any other call.
    #[test]
    fn a_failed_tool_list_answers_each_call_waiting_on_another_connection_once() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            let command = scripted_server(
                r#"  *'"id":4'*) printf '%s\n' '{"jsonrpc":"2.0","id":4,"result":{}}' ;;
  *'"id":7'*) printf '%s\n' '{"jsonrpc":"2.0","id":7,"result":{"tools":17}}' ;;"#,
                "",
            );
            let (mut failing, mut failing_output) = exchange(command.clone(), &fixture).await;
            let (mut waiting, mut waiting_output) = exchange(command, &fixture).await;
            initialize(&failing, &mut failing_output).await;
            initialize(&waiting, &mut waiting_output).await;
            for (id, method) in [(2, "ping"), (3, "tools/list"), (4, "ping")] {
                send(
                    &waiting,
                    json!({"jsonrpc": "2.0", "id": id, "method": method}),
                )
                .await;
            }
            // The reply to ping 4 shows that this connection already forwarded calls 2 and 3.
            assert_eq!(next_output(&mut waiting_output).await["id"], 4);
            send(
                &failing,
                json!({"jsonrpc": "2.0", "id": 7, "method": "tools/list"}),
            )
            .await;

            let (result, frames) = ended(&mut waiting, &mut waiting_output).await;
            let error = result.expect_err("the other connection's failed list ends this one");
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
            assert_eq!(frames.len(), 2, "{frames:?}");
            for (id, code) in [(2, SERVER_STOPPED_CODE), (3, -32002)] {
                let answers = answers_to(&frames, id);
                assert_eq!(answers.len(), 1, "{frames:?}");
                assert_eq!(answers[0]["error"]["code"], code, "{frames:?}");
            }
            let (_, frames) = ended(&mut failing, &mut failing_output).await;
            assert_eq!(frames.len(), 1, "{frames:?}");
            assert_eq!(frames[0]["id"], 7, "{frames:?}");
        }));
    }

    /// **A tool list the server never answers closes the connection.** The list gets the discovery
    /// failure, and the other waiting call gets one error.
    #[test]
    fn a_tool_list_past_its_deadline_answers_the_other_waiting_call_once() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            let (mut program, mut output) = exchange(scripted_server("", ""), &fixture).await;
            initialize(&program, &mut output).await;
            for (id, method) in [(2, "ping"), (7, "tools/list")] {
                send(
                    &program,
                    json!({"jsonrpc": "2.0", "id": id, "method": method}),
                )
                .await;
            }
            let (result, frames) = ended(&mut program, &mut output).await;
            let error = result.expect_err("the missed deadline fails the exchange");
            assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");
            assert_eq!(frames.len(), 2, "{frames:?}");
            for (id, code) in [(2, SERVER_STOPPED_CODE), (7, -32002)] {
                let answers = answers_to(&frames, id);
                assert_eq!(answers.len(), 1, "{frames:?}");
                assert_eq!(answers[0]["error"]["code"], code, "{frames:?}");
            }
        }));
    }

    /// After the client closes its input, a refused server message still answers the waiting call,
    /// and a server that only ends its output leaves the call unanswered.
    #[test]
    fn after_client_input_ends_only_a_refused_server_message_answers_the_waiting_call() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            for (after, answered) in [("printf '%s\\n' '{not-json'; sleep 30", true), ("", false)] {
                let fixture = fixture(PERMIT_ALL_MCP);
                let (mut program, mut output) =
                    exchange(scripted_server("", after), &fixture).await;
                initialize(&program, &mut output).await;
                send(
                    &program,
                    json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
                )
                .await;
                program.eof().await.expect("close the client's input");
                let (result, frames) = ended(&mut program, &mut output).await;
                result.expect_err("the exchange fails");
                let codes: Vec<_> = frames.iter().map(|frame| &frame["error"]["code"]).collect();
                if answered {
                    assert_eq!(codes, [SERVER_STOPPED_CODE], "{frames:?}");
                } else {
                    assert!(codes.is_empty(), "{frames:?}");
                }
            }
        }));
    }

    /// **Once per server per run.** The first stop claims the run's report, so a retrying agent
    /// does not print one operator line per attempt.
    #[test]
    fn a_stopped_server_is_reported_once_per_run() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            for attempt in 1..=2 {
                let (mut program, mut output) =
                    exchange(shell_server("read -r frame; exit 1"), &fixture).await;
                send(
                    &program,
                    json!({"jsonrpc": "2.0", "id": attempt, "method": "initialize", "params": {}}),
                )
                .await;
                let (answer, _) = stopped_answer(&mut program, &mut output).await;
                assert_eq!(answer["id"], attempt);
            }
            assert!(
                !fixture.registry.first_stop("issues-mcp"),
                "the first stopped exchange claims this server's report"
            );
            assert!(fixture.registry.first_stop("another-server"));
        }));
    }

    /// **A client that stops reading cannot stall the teardown.** Answering its pending requests
    /// stops at the first answer the client does not take, instead of waiting on each in turn.
    #[test]
    fn a_stopped_server_stops_answering_a_client_that_does_not_read() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            let script = format!(
                r#"pings=0
while IFS= read -r frame; do
case "$frame" in
  *'"method":"initialize"'*) printf '%s\n' '{INITIALIZE_REPLY}' ;;
  *'"method":"ping"'*) pings=$((pings + 1)); test "$pings" -lt 4 || exit 6 ;;
esac
done"#
            );
            let (mut program, mut output) =
                exchange_with_output_capacity(shell_server(&script), &fixture, 1).await;
            initialize(&program, &mut output).await;
            for id in 2..=5 {
                send(
                    &program,
                    json!({"jsonrpc": "2.0", "id": id, "method": "ping"}),
                )
                .await;
            }
            // Nothing reads `output` from here: one answer fills it, and the next one times out.
            let started = Instant::now();
            let result = tokio::time::timeout(TEST_WAIT_TIMEOUT, program.join())
                .await
                .expect("the exchange ends without the client reading or closing");
            assert!(is_server_stop(&result.expect_err("the exchange fails")));
            assert!(
                started.elapsed() < MCP_BROKER_IO_TIMEOUT * 2,
                "one refused answer ends the teardown: {:?}",
                started.elapsed()
            );
            drop(output);
        }));
    }

    /// A client that closes its input lets the server exit; that is no stopped server.
    #[test]
    fn a_server_that_exits_after_its_client_closes_input_is_not_a_stop() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            let log = tempfile::NamedTempFile::new().expect("frame log");
            let (mut program, mut output) =
                exchange(listing_server(log.path(), "[]", ""), &fixture).await;
            initialize(&program, &mut output).await;
            program.eof().await.expect("close the client's input");

            let result = tokio::time::timeout(TEST_WAIT_TIMEOUT, program.join())
                .await
                .expect("the exchange ends after its server exits");
            if let Err(error) = &result {
                assert!(!is_server_stop(error), "{error}");
            }
            assert!(
                fixture.registry.first_stop("issues-mcp"),
                "a clean close reports nothing"
            );
        }));
    }

    /// Every output frame an exchange that already ended left behind.
    fn remaining_outputs(
        output: &mut tokio::sync::mpsc::Receiver<super::super::super::host::OutboundFrame>,
    ) -> Vec<Value> {
        let mut frames = Vec::new();
        while let Ok(outbound) = output.try_recv() {
            let crate::run::broker::protocol::Body::Output { data, .. } = outbound.frame.body
            else {
                continue;
            };
            let bytes =
                crate::run::broker::protocol::decode_payload(&data).expect("output payload");
            frames.push(serde_json::from_slice(&bytes).expect("the MCP output is JSON"));
        }
        frames
    }

    /// The message a stopped server's startup `initialize` got, for a server running `script`.
    async fn startup_stop_message(script: &str, wait_before_sending: Duration) -> String {
        let fixture = fixture(PERMIT_ALL_MCP);
        let (mut program, mut output) = exchange(shell_server(script), &fixture).await;
        tokio::time::sleep(wait_before_sending).await;
        send(
            &program,
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        )
        .await;
        let (answer, result) = stopped_answer(&mut program, &mut output).await;
        assert!(is_server_stop(&result.expect_err("the exchange fails")));
        answer["error"]["message"]
            .as_str()
            .expect("a message")
            .to_string()
    }

    /// A server killed by a signal is named by that signal, not by an exit status.
    #[test]
    fn a_server_stopped_by_a_signal_is_named_by_its_signal() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let message =
                startup_stop_message("read -r frame; kill -TERM $$", Duration::ZERO).await;
            assert!(message.contains("was stopped by signal 15"), "{message}");
        }));
    }

    /// **A stopped server keeps its process group until teardown.** Box reads the exit status
    /// without reaping, so the group it signals later cannot pass to another process meanwhile.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_stopped_server_keeps_its_process_group_while_the_exchange_waits() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            let pid_file = tempfile::NamedTempFile::new().expect("pid file");
            let script = format!("echo $$ > '{}'; exit 4", pid_file.path().display());
            let (mut program, mut output) = exchange(shell_server(&script), &fixture).await;
            // Past the exit grace, the exchange waits for the client's first request.
            tokio::time::sleep(SERVER_EXIT_GRACE * 3).await;
            let pid: libc::pid_t = std::fs::read_to_string(pid_file.path())
                .expect("the server wrote its pid")
                .trim()
                .parse()
                .expect("a pid");
            // SAFETY: signal 0 sends nothing; it only asks whether the group still exists.
            let probe = unsafe { libc::kill(-pid, 0) };
            assert_eq!(
                probe,
                0,
                "the stopped server's group is gone: {}",
                io::Error::last_os_error()
            );
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            )
            .await;
            let (answer, _) = stopped_answer(&mut program, &mut output).await;
            let message = answer["error"]["message"].as_str().expect("a message");
            assert!(message.contains("exited with status 4"), "{message}");
        }));
    }

    /// A server that closes its output and keeps running is described by what it closed.
    #[test]
    fn a_server_that_closes_its_output_and_keeps_running_is_named_so() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let message =
                startup_stop_message("read -r frame; exec 1>&-; exec sleep 5", Duration::ZERO)
                    .await;
            assert!(message.contains("closed its output"), "{message}");
        }));
    }

    /// **The exit grace.** A server that exits shortly after closing its output is still reported
    /// with its exit status.
    #[test]
    fn a_server_that_exits_soon_after_closing_its_output_reports_its_status() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let message = startup_stop_message(
                "read -r frame; exec 1>&-; sleep 0.2; exit 7",
                Duration::ZERO,
            )
            .await;
            assert!(message.contains("exited with status 7"), "{message}");
        }));
    }

    /// A server that closes its input and keeps its output open is reported as no longer reading.
    #[test]
    fn a_server_that_stops_reading_its_input_is_named_so() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            // The wait lets the server close its input before the client's first frame reaches it.
            let message =
                startup_stop_message("exec 0<&-; exec sleep 5", Duration::from_millis(200)).await;
            assert!(message.contains("stopped reading its input"), "{message}");
        }));
    }

    /// A server that answers on ping 3 by closing its input, then writes `after_stop` and exits.
    fn server_that_stops_reading_on_ping_3(after_stop: &str) -> Vec<String> {
        shell_server(&format!(
            r#"while IFS= read -r frame; do
case "$frame" in
  *'"method":"initialize"'*) printf '%s\n' '{INITIALIZE_REPLY}' ;;
  *'"id":3,"method":"ping"'*) exec 0<&-; sleep 0.2; {after_stop}; exit 5 ;;
esac
done"#
        ))
    }

    /// Send pings 2 and 3, then ping 4 once the server no longer reads, and return every frame.
    async fn frames_after_a_stop_with_three_pings(command: Vec<String>) -> Vec<Value> {
        let fixture = fixture(PERMIT_ALL_MCP);
        let (mut program, mut output) = exchange(command, &fixture).await;
        initialize(&program, &mut output).await;
        for id in [2, 3] {
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": id, "method": "ping"}),
            )
            .await;
        }
        // Ping 4 reaches a server that no longer reads, before it writes anything.
        tokio::time::sleep(Duration::from_millis(100)).await;
        send(
            &program,
            json!({"jsonrpc": "2.0", "id": 4, "method": "ping"}),
        )
        .await;
        let result = tokio::time::timeout(TEST_WAIT_TIMEOUT, program.join())
            .await
            .expect("the exchange ends after its server stops");
        assert!(is_server_stop(&result.expect_err("the exchange fails")));
        remaining_outputs(&mut output)
    }

    /// Each frame answering `id`.
    fn answers_to(frames: &[Value], id: i64) -> Vec<&Value> {
        frames.iter().filter(|frame| frame["id"] == id).collect()
    }

    /// **Replies the server wrote before it stopped still reach the agent.** Only the request it
    /// left unanswered gets the stopped-server error.
    #[test]
    fn replies_written_before_the_server_stops_are_forwarded() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let frames = frames_after_a_stop_with_three_pings(server_that_stops_reading_on_ping_3(
                r#"printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{}}' '{"jsonrpc":"2.0","id":3,"result":{}}'"#,
            ))
            .await;
            for id in [2, 3] {
                let answers = answers_to(&frames, id);
                assert_eq!(answers.len(), 1, "{frames:?}");
                assert!(answers[0].get("result").is_some(), "{frames:?}");
            }
            let answers = answers_to(&frames, 4);
            assert_eq!(answers.len(), 1, "{frames:?}");
            assert_eq!(answers[0]["error"]["code"], SERVER_STOPPED_CODE, "{frames:?}");
        }));
    }

    /// A stopped server's invalid frame ends the forwarding, so a later reply is not trusted.
    #[test]
    fn an_invalid_frame_from_a_stopped_server_ends_its_forwarding() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let frames = frames_after_a_stop_with_three_pings(server_that_stops_reading_on_ping_3(
                r#"printf '%s\n' 'not json' '{"jsonrpc":"2.0","id":3,"result":{}}'"#,
            ))
            .await;
            for id in [2, 3, 4] {
                let answers = answers_to(&frames, id);
                assert_eq!(answers.len(), 1, "{frames:?}");
                assert_eq!(
                    answers[0]["error"]["code"], SERVER_STOPPED_CODE,
                    "{frames:?}"
                );
            }
        }));
    }

    /// **Forwarding is bounded.** A server that stops reading but keeps its output open does not
    /// hold the exchange open until it exits.
    #[test]
    fn a_server_that_stops_reading_and_keeps_its_output_open_is_answered_promptly() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let started = Instant::now();
            let message =
                startup_stop_message("exec 0<&-; exec sleep 30", Duration::from_millis(200)).await;
            assert!(message.contains("stopped reading its input"), "{message}");
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "forwarding waited on the open output: {:?}",
                started.elapsed()
            );
        }));
    }

    /// A server that stops reading on `tools/list` 7, writes its page, and exits.
    fn server_that_writes_its_list_after_it_stops_reading() -> Vec<String> {
        shell_server(&format!(
            r#"while IFS= read -r frame; do
case "$frame" in
  *'"method":"initialize"'*) printf '%s\n' '{INITIALIZE_REPLY}' ;;
  *'"method":"tools/list"'*) exec 0<&-; sleep 0.2; printf '%s\n' '{{"jsonrpc":"2.0","id":7,"result":{{"tools":[{{"name":"Search","inputSchema":{{"type":"object"}}}}]}}}}'; exit 5 ;;
esac
done"#
        ))
    }

    /// Send `tools/list` 7, then ping 8 once the server no longer reads, and check ping 8 gets
    /// the stopped-server error.
    async fn list_then_ping_a_server_that_stops(
        fixture: &Fixture,
    ) -> (
        McpProgram,
        tokio::sync::mpsc::Receiver<super::super::super::host::OutboundFrame>,
    ) {
        let (program, mut output) = exchange(
            server_that_writes_its_list_after_it_stops_reading(),
            fixture,
        )
        .await;
        initialize(&program, &mut output).await;
        send(
            &program,
            json!({"jsonrpc": "2.0", "id": 7, "method": "tools/list"}),
        )
        .await;
        // Ping 8 reaches a server that no longer reads, before it writes the list.
        tokio::time::sleep(Duration::from_millis(100)).await;
        send(
            &program,
            json!({"jsonrpc": "2.0", "id": 8, "method": "ping"}),
        )
        .await;
        (program, output)
    }

    /// Join the exchange of a stopped server, and return every frame after checking that ping 8
    /// got the stopped-server error.
    async fn frames_once_stopped(
        mut program: McpProgram,
        output: &mut tokio::sync::mpsc::Receiver<super::super::super::host::OutboundFrame>,
    ) -> Vec<Value> {
        let result = tokio::time::timeout(TEST_WAIT_TIMEOUT, program.join())
            .await
            .expect("the exchange ends after its server stops");
        assert!(is_server_stop(&result.expect_err("the exchange fails")));
        let frames = remaining_outputs(output);
        let ping = answers_to(&frames, 8);
        assert_eq!(ping.len(), 1, "{frames:?}");
        assert_eq!(ping[0]["error"]["code"], SERVER_STOPPED_CODE, "{frames:?}");
        frames
    }

    /// **A list page a stopped server finished still reaches the agent.** Box sends the page once
    /// its catalog stages, even when staging outlasts the stop's grace for an exit status.
    #[test]
    fn a_list_reply_written_before_the_server_stops_is_forwarded() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            fixture.registry.set_staging_hook(Arc::new(|_| {
                std::thread::sleep(SERVER_EXIT_GRACE + Duration::from_millis(200));
            }));
            let (program, mut output) = list_then_ping_a_server_that_stops(&fixture).await;
            let frames = frames_once_stopped(program, &mut output).await;
            let list = answers_to(&frames, 7);
            assert_eq!(list.len(), 1, "{frames:?}");
            assert_eq!(
                list[0]["result"]["tools"][0]["name"], "Search",
                "{frames:?}"
            );
        }));
    }

    /// A list page still staging when the list's own reply timeout ends gets the stopped-server
    /// error instead of no answer.
    #[test]
    fn a_list_reply_still_staging_at_its_timeout_gets_the_error() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            fixture.registry.set_staging_hook(Arc::new(|_| {
                std::thread::sleep(LIST_REPLY_TIMEOUT + Duration::from_secs(1));
            }));
            let (program, mut output) = list_then_ping_a_server_that_stops(&fixture).await;
            let frames = frames_once_stopped(program, &mut output).await;
            let list = answers_to(&frames, 7);
            assert_eq!(list.len(), 1, "{frames:?}");
            assert_eq!(list[0]["error"]["code"], SERVER_STOPPED_CODE, "{frames:?}");
        }));
    }

    /// **Stopping the exchange does not wait on staging.** A list page still staging gets the
    /// stopped-server error as soon as the exchange is told to stop.
    #[test]
    fn stopping_the_exchange_ends_the_wait_for_a_staging_list_reply() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            fixture.registry.set_staging_hook(Arc::new(|_| {
                std::thread::sleep(LIST_REPLY_TIMEOUT + Duration::from_secs(1));
            }));
            let (mut program, mut output) = list_then_ping_a_server_that_stops(&fixture).await;
            // The server has exited and the exchange is waiting on its page's staging.
            tokio::time::sleep(Duration::from_secs(1)).await;
            let started = Instant::now();
            let _ = tokio::time::timeout(TEST_WAIT_TIMEOUT, program.stop_and_wait())
                .await
                .expect("the exchange stops");
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "the stop waited on staging: {:?}",
                started.elapsed()
            );
            let frames = remaining_outputs(&mut output);
            let list = answers_to(&frames, 7);
            assert_eq!(list.len(), 1, "{frames:?}");
            assert_eq!(list[0]["error"]["code"], SERVER_STOPPED_CODE, "{frames:?}");
        }));
    }

    /// A pending `tools/list` gets one answer when its server stops: the list failure, not also
    /// the stopped-server error.
    #[test]
    fn a_pending_list_is_answered_once_when_its_server_stops() {
        let (runtime, local) = local_runtime();
        runtime.block_on(local.run_until(async {
            let fixture = fixture(PERMIT_ALL_MCP);
            let script = format!(
                r#"while IFS= read -r frame; do
case "$frame" in
  *'"method":"initialize"'*) printf '%s\n' '{INITIALIZE_REPLY}' ;;
  *'"method":"tools/list"'*) exit 8 ;;
esac
done"#
            );
            let (mut program, mut output) = exchange(shell_server(&script), &fixture).await;
            initialize(&program, &mut output).await;
            send(
                &program,
                json!({"jsonrpc": "2.0", "id": 7, "method": "tools/list"}),
            )
            .await;
            let result = tokio::time::timeout(TEST_WAIT_TIMEOUT, program.join())
                .await
                .expect("the exchange ends after its server stops");
            assert!(is_server_stop(&result.expect_err("the exchange fails")));
            let frames = remaining_outputs(&mut output);
            let answers = frames.iter().filter(|frame| frame["id"] == 7).count();
            assert_eq!(answers, 1, "{frames:?}");
        }));
    }
}
