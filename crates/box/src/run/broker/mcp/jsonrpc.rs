//! JSON-RPC ids, `tools/list` cursors, and the frames the broker writes to a client.

use std::io;

use serde_json::{Value, json};
use tokio::sync::mpsc::Sender;

use super::discovery::DiscoveryReleaseGuard;
use super::server::MCP_BROKER_IO_TIMEOUT;
use crate::run::broker::host::OutboundFrame;
use crate::run::broker::protocol::{
    Body, Frame, MAX_CHUNK_BYTES, PROTOCOL_VERSION, ProgramId, Stream, encode_payload,
};
use crate::run::broker::send_within;

/// The largest magnitude at which every JSON reader holds an integer exactly (RFC 8259, section 6).
const MAXIMUM_EXACT_INTEGER: u64 = (1 << 53) - 1;

pub(super) fn invalid_data(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// The `params.cursor` a `tools/list` names, or `None` for the first page.
pub(super) fn list_cursor(request: &Value) -> io::Result<Option<String>> {
    let params = match request.get("params") {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Object(params)) => params,
        Some(_) => return Err(invalid_data("tools/list params must be an object")),
    };
    match params.get("cursor") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(cursor)) => Ok(Some(cursor.clone())),
        Some(_) => Err(invalid_data("tools/list cursor must be a string or null")),
    }
}

pub(super) fn require_request_id(request: &Value) -> io::Result<(String, Value)> {
    optional_request_id(request)?.ok_or_else(|| invalid_data("the MCP request has no id"))
}

pub(super) fn optional_request_id(request: &Value) -> io::Result<Option<(String, Value)>> {
    request
        .get("id")
        .map(|id| Ok((id_key(id)?, id.clone())))
        .transpose()
}

pub(super) fn id_key(id: &Value) -> io::Result<String> {
    if !id.is_string() && !id.is_number() {
        return Err(invalid_data("an MCP request id must be a string or number"));
    }
    if !is_request_id(id) {
        return Err(invalid_data(
            "an MCP request id that is a number must be an integer of at most 2^53 - 1 in magnitude",
        ));
    }
    serde_json::to_string(id).map_err(|error| invalid_data(error.to_string()))
}

/// Whether every JSON reader reads `id` as the same request id: a string, or an integer it holds exactly.
pub(super) fn is_request_id(id: &Value) -> bool {
    // a reader that holds numbers as doubles reads `3.0` as `3`, `-0` as `0`, and 2^53 + 1 as 2^53
    id.is_string()
        || id
            .as_i64()
            .is_some_and(|number| number.unsigned_abs() <= MAXIMUM_EXACT_INTEGER)
}

pub(super) async fn emit_request_error(
    frames: &Sender<OutboundFrame>,
    program: ProgramId,
    id: Option<&Value>,
    code: i32,
    message: &str,
    release: Option<DiscoveryReleaseGuard>,
) -> io::Result<()> {
    let response = json!({
        "jsonrpc": "2.0",
        "id": id.cloned().unwrap_or(Value::Null),
        "error": {"code": code, "message": message}
    });
    let mut rendered =
        serde_json::to_vec(&response).map_err(|error| invalid_data(error.to_string()))?;
    rendered.push(b'\n');
    emit_text(frames, program, &rendered, release).await
}

pub(super) async fn emit_text(
    frames: &Sender<OutboundFrame>,
    program: ProgramId,
    bytes: &[u8],
    mut release: Option<DiscoveryReleaseGuard>,
) -> io::Result<()> {
    let mut chunks = bytes.chunks(MAX_CHUNK_BYTES).peekable();
    while let Some(chunk) = chunks.next() {
        let final_release = chunks.peek().is_none().then(|| release.take()).flatten();
        send_within(
            MCP_BROKER_IO_TIMEOUT,
            frames.send(OutboundFrame {
                frame: Frame {
                    version: PROTOCOL_VERSION,
                    program,
                    body: Body::Output {
                        stream: Stream::Stdout,
                        data: encode_payload(chunk),
                    },
                },
                release: final_release,
            }),
        )
        .await
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "the MCP client output timed out",
            )
        })?
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "the MCP client output stopped",
            )
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{emit_text, is_request_id};
    use crate::run::broker::across_a_stop;

    /// **A stop of the box costs a client no MCP reply** that waits behind other output.
    #[tokio::test(start_paused = true)]
    async fn a_stop_of_the_box_leaves_a_queued_reply_its_time() {
        let (frames, mut queue) = tokio::sync::mpsc::channel(1);
        let first = emit_text(&frames, 1, b"first", None).await;
        first.expect("the queue is empty");
        let sent = across_a_stop(emit_text(&frames, 1, b"second", None), queue.recv()).await;
        sent.expect("the queue takes the second reply");
    }

    #[test]
    fn a_request_id_is_a_string_or_an_integer_every_reader_holds_exactly() {
        let exact = 9_007_199_254_740_991_i64;
        for (id, accepted) in [
            (json!("7"), true),
            (json!(0), true),
            (json!(exact), true),
            (json!(-exact), true),
            (json!(exact + 1), false),
            (json!(-exact - 1), false),
            (json!(u64::MAX), false),
            (json!(7.0), false),
            (serde_json::from_str::<Value>("-0").expect("JSON"), false),
            (serde_json::from_str::<Value>("7e0").expect("JSON"), false),
        ] {
            assert_eq!(is_request_id(&id), accepted, "{id}");
        }
    }
}
