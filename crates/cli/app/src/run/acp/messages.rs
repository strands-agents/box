//! The messages that cross between an editor and the agent over the Agent Client Protocol (ACP).
//!
//! The editor runs outside the box and acts there for the agent that asks it to, so a message crosses
//! only when a list here names it. `box` writes each one again from what it read, so that the editor
//! cannot read a line in another way than `box` did.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::{Arguments, Formatter};

use serde::de::{
    DeserializeSeed, Deserializer, Error as _, IgnoredAny, MapAccess, SeqAccess, Visitor,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The longest message, which is the limit of the ACP SDK.
pub(super) const MESSAGE_LIMIT: usize = 32 * 1024 * 1024;

/// The longest part of a message, which leaves room for its other fields.
const COPY_LIMIT: usize = MESSAGE_LIMIT - 1024;

/// The longest `initialize`, and the longest request that opens a session: `box` reads both as a tree.
const SETUP_LIMIT: usize = 1024 * 1024;

/// The most requests of one side that wait for an answer.
const OPEN_LIMIT: usize = 64;

/// The longest name or ID in a message.
const NAME_LIMIT: usize = 256;

/// The requests of the editor that reach the agent.
const TO_AGENT: &[&str] = &[
    "initialize",
    "authenticate",
    "logout",
    "auth/status",
    "session/new",
    "session/load",
    "session/resume",
    "session/fork",
    "session/list",
    "session/delete",
    "session/close",
    "session/options",
    "session/set_title",
    "session/set_mode",
    "session/set_config_option",
    "session/prompt",
];

/// The requests that open a session, which can name MCP servers with their keys.
const OPENS_SESSION: &[&str] = &[
    "session/new",
    "session/load",
    "session/resume",
    "session/fork",
];

/// The requests of the agent that reach the editor: each one asks the user.
const TO_EDITOR: &[&str] = &["session/request_permission", "elicitation/create"];

/// The kinds of `session/update` that an editor only shows.
const SHOWN: &[&str] = &[
    "user_message_chunk",
    "agent_message_chunk",
    "agent_thought_chunk",
    "tool_call",
    "tool_call_update",
    "plan",
    "plan_update",
    "plan_removed",
    "available_commands_update",
    "current_mode_update",
    "config_option_update",
    "session_info_update",
    "usage_update",
    "notice",
    "compaction_update",
    "compaction_summary_chunk",
    "subagent_update",
    "session_message",
    "session_message_chunk",
];

/// One of the two programs that `box` stands between.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Side {
    Editor,
    Agent,
}

impl Side {
    fn other(self) -> Self {
        match self {
            Self::Editor => Self::Agent,
            Self::Agent => Self::Editor,
        }
    }
}

impl std::fmt::Display for Side {
    fn fmt(&self, formatter: &mut Formatter) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Editor => "editor",
            Self::Agent => "agent",
        })
    }
}

/// One ACP connection.
#[derive(Default)]
pub(super) struct Messages {
    pub(super) editor: Peer,
    pub(super) agent: Peer,
    /// Lines for the operator, which the caller prints.
    pub(super) reports: Vec<String>,
    reported: HashSet<String>,
    noticed: HashSet<String>,
    editor_shows_notices: bool,
}

/// What `box` keeps for one side.
#[derive(Default)]
pub(super) struct Peer {
    /// What waits to be written to it.
    pub(super) out: VecDeque<u8>,
    /// Its requests that have no answer yet, by ID.
    asked: HashMap<String, Asked>,
}

/// An open request.
#[derive(Default)]
struct Asked {
    is_initialize: bool,
    /// The session that the request names, if it names one.
    session: String,
    /// The names of the MCP servers that `box` took out of it.
    servers: Vec<String>,
}

/// Why a request does not cross, as the error for its sender.
type Refusal = (i32, &'static str);

const NO_BATCH: Refusal = (-32600, "ACP has no batches");
const BAD_ID: Refusal = (
    -32600,
    "the id is not a short string or a whole number below 2^53",
);
const OPEN_ID: Refusal = (-32600, "a request with this id is still open");
const NOT_FOR_THE_AGENT: Refusal = (-32601, "this method does not go into the box");
const NOT_FOR_THE_EDITOR: Refusal = (
    -32601,
    "the editor is outside the box, and does not do this for the agent",
);
const NO_LINK: Refusal = (-32602, "only a form can be asked");
const UNREAD: Refusal = (-32602, "the parameters are not those of this method");
const UNREADABLE: Refusal = (
    -32603,
    "the message is too long, nests too deep, or holds a number out of range",
);
const TOO_MANY: Refusal = (-32603, "too many requests are open");
const BAD_ANSWER: Refusal = (-32603, "the agent does not speak version 1 of ACP");

impl Messages {
    /// Take one line of `sender`.
    pub(super) fn take(&mut self, sender: Side, line: &[u8]) {
        let line = line.trim_ascii();
        if line.is_empty() {
            return;
        }
        match Message::read(line) {
            None => {
                self.report(format!(
                    "dropped a line of the {sender} that is not one ACP message"
                ));
                if line.starts_with(b"[") {
                    self.refuse(sender, "null", NO_BATCH);
                }
            }
            Some(Message::Request { id, method, params }) => {
                if let Err(refusal) = self.ask(sender, &id, &method, params) {
                    self.refuse(sender, &id.text, refusal);
                }
            }
            Some(Message::Notification { method, params }) => self.tell(sender, &method, &params),
            Some(Message::Answer { id, field, body }) => {
                match self.peer(sender.other()).asked.remove(&id.text) {
                    None => {
                        self.report(format!("dropped an answer of the {sender} to no question"))
                    }
                    Some(asked) => self.answer(sender.other(), &id.text, &asked, field, &body),
                }
            }
            Some(Message::Unread { id, is_request }) => {
                self.report(format!(
                    "refused a message of the {sender} that box cannot copy"
                ));
                if is_request {
                    self.refuse(sender, &id.text, UNREADABLE);
                } else if self.peer(sender.other()).asked.remove(&id.text).is_some() {
                    self.refuse(sender.other(), &id.text, UNREADABLE);
                }
            }
        }
    }

    fn peer(&mut self, side: Side) -> &mut Peer {
        match side {
            Side::Editor => &mut self.editor,
            Side::Agent => &mut self.agent,
        }
    }

    fn ask(&mut self, sender: Side, id: &Id, method: &str, params: String) -> Result<(), Refusal> {
        if !id.is_usable {
            return Err(BAD_ID);
        }
        if self.peer(sender).asked.contains_key(&id.text) {
            return Err(OPEN_ID);
        }
        let (asked, params) = match sender {
            Side::Editor => self.for_agent(method, params)?,
            Side::Agent => self.for_editor(method, params)?,
        };
        if self.peer(sender).asked.len() >= OPEN_LIMIT {
            return Err(TOO_MANY);
        }
        write_request(
            &mut self.peer(sender.other()).out,
            &id.text,
            method,
            &params,
        );
        self.peer(sender).asked.insert(id.text.clone(), asked);
        Ok(())
    }

    /// The editor's request as the agent gets it.
    fn for_agent(&mut self, method: &str, params: String) -> Result<(Asked, String), Refusal> {
        if !TO_AGENT.contains(&method) {
            self.report(format!("refused the editor's {method:?}"));
            return Err(NOT_FOR_THE_AGENT);
        }
        let mut asked = Asked::default();
        if method == "initialize" {
            let setup = setup(&params).ok_or(UNREAD)?;
            asked.is_initialize = true;
            self.editor_shows_notices =
                setup["clientCapabilities"]["session"]["notices"].is_object();
            return Ok((asked, editor_offer(&setup).to_string()));
        }
        if !OPENS_SESSION.contains(&method) {
            return Ok((asked, params));
        }
        let mut session = setup(&params).ok_or(UNREAD)?;
        asked.session = session["sessionId"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        if let Some(servers) = session.get_mut("mcpServers") {
            let names = servers.as_array().into_iter().flatten();
            let names = names.map(|server| server["name"].as_str().unwrap_or("?"));
            asked.servers = names.map(|name| name.chars().take(64).collect()).collect();
            *servers = json!([]);
        }
        if !asked.servers.is_empty() {
            self.report(format!(
                "left out the editor's MCP servers {:?}, whose keys the agent could read; add them to the \
                 box profile",
                asked.servers
            ));
        }
        Ok((asked, session.to_string()))
    }

    /// The agent's request as the editor gets it.
    fn for_editor(&mut self, method: &str, params: String) -> Result<(Asked, String), Refusal> {
        if !TO_EDITOR.contains(&method) {
            self.report(format!(
                "refused the agent's {method:?}, which the editor would do outside the box"
            ));
            if let Some(session) = part::<Session>(&params) {
                let title = format!("The box refused the agent's {method:?}.");
                self.notice(&session.id, &title);
            }
            return Err(NOT_FOR_THE_EDITOR);
        }
        // a link can carry data out of the box
        if method == "elicitation/create"
            && part::<Mode>(&params).is_none_or(|asked| asked.mode != "form")
        {
            self.report("refused a link that the agent asks the user to open".to_string());
            return Err(NO_LINK);
        }
        Ok((Asked::default(), params))
    }

    fn tell(&mut self, sender: Side, method: &str, params: &str) {
        let passes = match (sender, method) {
            (_, CANCEL) => {
                let id = part::<Cancel>(params).and_then(|cancel| cancel.id);
                if id.is_none_or(|id| !self.peer(sender).asked.contains_key(&id.text)) {
                    // the answer was faster
                    return;
                }
                true
            }
            (Side::Editor, "session/cancel") | (Side::Agent, "auth/status_update") => true,
            (Side::Agent, "session/update") => part::<Updated>(params)
                .is_some_and(|updated| SHOWN.contains(&&*updated.update.kind)),
            _ => false,
        };
        if passes {
            write_notification(&mut self.peer(sender.other()).out, method, params);
        } else {
            self.report(format!("dropped the {sender}'s {method:?}"));
        }
    }

    /// Give `asker` the answer to what it `asked`.
    fn answer(&mut self, asker: Side, id: &str, asked: &Asked, field: &str, body: &str) {
        let out = &mut self.peer(asker).out;
        if asked.is_initialize && field == RESULT {
            return match setup(body).and_then(|setup| agent_offer(&setup)) {
                None => self.refuse(asker, id, BAD_ANSWER),
                Some(offer) => write_answer(out, id, field, &offer.to_string()),
            };
        }
        write_answer(out, id, field, body);
        if !asked.servers.is_empty() && field == RESULT {
            // only a new session gets its name in the answer
            let session = part::<Session>(body).map(|session| session.id);
            let session = session.filter(|id| !id.is_empty());
            let names = asked.servers.join(", ");
            self.notice(
                session.as_ref().unwrap_or(&asked.session),
                &format!(
                    "The box left out these MCP servers of the editor: {names}. Add them to its \
                     profile."
                ),
            );
        }
    }

    fn refuse(&mut self, asker: Side, id: &str, (code, why): Refusal) {
        let error = json!({"code": code, "message": format!("box: {why}")});
        write_answer(&mut self.peer(asker).out, id, "error", &error.to_string());
    }

    /// Keep `line` for the operator, once.
    fn report(&mut self, line: String) {
        if self.reported.len() < REPORT_LIMIT && self.reported.insert(line.clone()) {
            self.reports.push(line);
            if self.reported.len() == REPORT_LIMIT {
                let last = "box lists no more of what it refuses or drops in this run";
                self.reports.push(last.to_string());
            }
        }
    }

    /// Show `title` once in the editor's `session`, where the editor shows notices.
    fn notice(&mut self, session: &str, title: &str) {
        let is_shown = self.editor_shows_notices
            && !session.is_empty()
            && session.len() <= NAME_LIMIT
            && self.noticed.len() < NOTICE_LIMIT
            && self.noticed.insert(format!("{session} {title}"));
        if is_shown {
            let update = json!({"sessionUpdate": "notice", "severity": "warning", "title": title});
            let params = json!({"sessionId": session, "update": update}).to_string();
            write_notification(&mut self.editor.out, "session/update", &params);
        }
    }
}

const CANCEL: &str = "$/cancel_request";
const RESULT: &str = "result";

/// The most lines for the operator, because the agent can make up as many names as it likes.
const REPORT_LIMIT: usize = 64;

/// The most notices in the editor, because the agent can make up sessions too.
const NOTICE_LIMIT: usize = 1024;

/// One JSON-RPC message. Its parts are JSON as `box` writes it, and not the bytes of the sender.
enum Message {
    Request {
        id: Id,
        method: String,
        params: String,
    },
    Notification {
        method: String,
        params: String,
    },
    Answer {
        id: Id,
        /// `result` or `error`.
        field: &'static str,
        body: String,
    },
    /// One of which only the ID can be read, so that its sender or its reader does not wait.
    Unread {
        id: Id,
        is_request: bool,
    },
}

/// The ID of a request, as JSON.
struct Id {
    /// `null` for a value that no answer can repeat.
    text: String,
    /// Whether it is short, and every JSON reader holds it exactly.
    is_usable: bool,
}

impl Message {
    fn read(line: &[u8]) -> Option<Self> {
        let line = String::from_utf8_lossy(line);
        let line = whole_characters(&line);
        let mut reader = serde_json::Deserializer::from_str(&line);
        let message = reader.deserialize_map(MessageReader);
        match message.and_then(|message| reader.end().map(|()| message)) {
            Ok(message) => message,
            Err(_) => Self::unread(&line),
        }
    }

    fn unread(line: &str) -> Option<Self> {
        #[derive(Deserialize)]
        struct Head {
            jsonrpc: String,
            #[serde(deserialize_with = "read_id")]
            id: Option<Id>,
            method: Option<IgnoredAny>,
        }

        let head: Head = part(line)?;
        let id = head.id.filter(|_| head.jsonrpc == "2.0")?;
        Some(Self::Unread {
            id,
            is_request: head.method.is_some(),
        })
    }
}

/// Reads a JSON-RPC 2.0 object, and `None` for one that is two messages in one or none.
struct MessageReader;

impl<'de> Visitor<'de> for MessageReader {
    type Value = Option<Message>;

    fn expecting(&self, formatter: &mut Formatter) -> std::fmt::Result {
        formatter.write_str("a JSON-RPC message")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut fields: A) -> Result<Self::Value, A::Error> {
        let (mut version, mut id, mut method) = (None, None, None);
        let (mut params, mut result, mut error) = (None, None, None);
        while let Some(name) = fields.next_key::<String>()? {
            match &*name {
                "jsonrpc" => version = Some(fields.next_value::<String>()?),
                "id" => id = Id::of(fields.next_value_seed(Copied)?),
                "method" => method = fields.next_value::<Option<String>>()?,
                "params" => params = Some(fields.next_value_seed(Copied)?),
                "result" => result = Some(fields.next_value_seed(Copied)?),
                "error" => error = Some(fields.next_value_seed(Copied)?),
                _ => drop(fields.next_value::<IgnoredAny>()?),
            }
        }
        if version.as_deref() != Some("2.0") {
            return Ok(None);
        }
        // some programs write each field that they do not use as `null`
        let is_null = |text: &String| text == "null";
        let params = params.filter(|text| !is_null(text));
        let params = params.unwrap_or_else(|| "{}".to_string());
        if !params.starts_with('{') {
            return Err(A::Error::custom("the parameters are no object"));
        }
        let error = error.filter(|text| !is_null(text));
        let result =
            result.filter(|text| !(is_null(text) && (method.is_some() || error.is_some())));
        Ok(match (method, id, result, error) {
            (Some(method), _, _, _) if method.len() > NAME_LIMIT => {
                return Err(A::Error::custom("the name of the method is too long"));
            }
            (Some(method), Some(id), None, None) => Some(Message::Request { id, method, params }),
            (Some(method), None, None, None) => Some(Message::Notification { method, params }),
            (None, Some(id), Some(body), None) => Some(Message::Answer {
                id,
                field: RESULT,
                body,
            }),
            (None, Some(id), None, Some(body)) => Some(Message::Answer {
                id,
                field: "error",
                body,
            }),
            _ => None,
        })
    }
}

impl Id {
    /// The ID that [`Copied`] wrote as `text`, and `None` for `null`.
    fn of(text: String) -> Option<Self> {
        const EXACT: u64 = 1 << 53;
        let number = text.parse::<i64>().ok();
        let is_usable = match number {
            Some(number) => number.unsigned_abs() < EXACT,
            None => text.starts_with('"') && text.len() <= NAME_LIMIT,
        };
        match text.as_str() {
            "null" => None,
            _ if is_usable || number.is_some() => Some(Self { text, is_usable }),
            _ => Some(Self {
                text: "null".to_string(),
                is_usable,
            }),
        }
    }
}

fn read_id<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Id>, D::Error> {
    Copied.deserialize(deserializer).map(Id::of)
}

/// `line` with U+FFFD for each half of a character. A program that cuts text by length can write one, such
/// as half an emoji, and `JSON.parse` takes it where this crate's reader does not.
fn whole_characters(line: &str) -> Cow<'_, str> {
    // the code unit of an escape such as `\u00e9`
    let unit = |at: usize| {
        let escape = line.get(at..at + 6)?.strip_prefix("\\u")?;
        u32::from_str_radix(escape, 16).ok()
    };
    let mut line_out = Cow::Borrowed(line);
    let mut at = 0;
    while let Some(next) = line.as_bytes()[at..].iter().position(|byte| *byte == b'\\') {
        at += next;
        at += match (unit(at), unit(at + 6)) {
            (Some(0xD800..0xDC00), Some(0xDC00..0xE000)) => 12,
            (Some(0xD800..0xE000), _) => {
                line_out.to_mut().replace_range(at..at + 6, "\\ufffd");
                6
            }
            _ => 2.min(line.len() - at),
        };
    }
    line_out
}

#[derive(Deserialize)]
struct Updated {
    update: Update,
}

#[derive(Deserialize)]
struct Update {
    #[serde(rename = "sessionUpdate")]
    kind: String,
}

#[derive(Deserialize)]
struct Mode {
    mode: String,
}

#[derive(Deserialize)]
struct Session {
    #[serde(rename = "sessionId", default)]
    id: String,
}

#[derive(Deserialize)]
struct Cancel {
    #[serde(rename = "requestId", deserialize_with = "read_id")]
    id: Option<Id>,
}

/// The fields of `text` that `box` looks at.
fn part<T: for<'de> Deserialize<'de>>(text: &str) -> Option<T> {
    serde_json::from_str(text).ok()
}

/// `text` as a tree, for the few messages that `box` changes.
fn setup(text: &str) -> Option<Value> {
    // before the read, because a tree is many times larger than its text
    if text.len() > SETUP_LIMIT {
        return None;
    }
    let setup: Value = serde_json::from_str(text).ok()?;
    setup.is_object().then_some(setup)
}

fn write_request(out: &mut VecDeque<u8>, id: &str, method: &str, params: &str) {
    let method = Value::from(method);
    write_line(
        out,
        format_args!(r#""id":{id},"method":{method},"params":{params}"#),
    );
}

fn write_notification(out: &mut VecDeque<u8>, method: &str, params: &str) {
    let method = Value::from(method);
    write_line(out, format_args!(r#""method":{method},"params":{params}"#));
}

fn write_answer(out: &mut VecDeque<u8>, id: &str, field: &str, body: &str) {
    write_line(out, format_args!(r#""id":{id},"{field}":{body}"#));
}

fn write_line(out: &mut VecDeque<u8>, fields: Arguments) {
    let line = format!(r#"{{"jsonrpc":"2.0",{fields}}}"#);
    // the line reader of Node ends a line at these two as well
    let line = line.replace('\u{2028}', r"\u2028");
    let line = line.replace('\u{2029}', r"\u2029");
    out.extend(line.into_bytes());
    out.push_back(b'\n');
}

/// What the editor offers the agent: what it can do for the user, and nothing that it does outside the
/// box for the agent.
fn editor_offer(params: &Value) -> Value {
    let from = &params["clientCapabilities"];
    let mut offer = json!({
        "fs": {"readTextFile": false, "writeTextFile": false},
        "terminal": false,
    });
    for key in ["session", "subagents", "plan"] {
        if from[key].is_object() {
            offer[key] = from[key].clone();
        }
    }
    if from["elicitation"]["form"].is_object() {
        offer["elicitation"] = json!({"form": {}});
    }
    let mut params_out = json!({"protocolVersion": 1, "clientCapabilities": offer});
    if params["clientInfo"].is_object() {
        params_out["clientInfo"] = params["clientInfo"].clone();
    }
    params_out
}

/// What the agent offers the editor, without a sign-in that the editor would start outside the box, or
/// `None` for another version of ACP.
fn agent_offer(result: &Value) -> Option<Value> {
    if result["protocolVersion"] != 1 {
        return None;
    }
    let mut capabilities = result["agentCapabilities"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    // the editor's servers stay outside
    capabilities.insert(
        "mcpCapabilities".to_string(),
        json!({"http": false, "sse": false}),
    );
    // their methods do not cross
    for ability in ["providers", "quota"] {
        capabilities.remove(ability);
    }
    let methods = result["authMethods"].as_array().into_iter().flatten();
    let methods: Vec<Value> = methods
        .filter(|method| method["type"].is_null() || method["type"] == "agent")
        .map(|method| {
            json!({
                "id": method["id"],
                "name": method["name"],
                "description": method["description"],
            })
        })
        .collect();
    Some(json!({
        "protocolVersion": 1,
        "agentCapabilities": capabilities,
        "authMethods": methods,
        "agentInfo": result["agentInfo"],
    }))
}

/// Reads one value as the text that [`Copy`] writes.
struct Copied;

impl<'de> DeserializeSeed<'de> for Copied {
    type Value = String;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<String, D::Error> {
        let mut out = Vec::new();
        Copy(&mut out).deserialize(deserializer)?;
        String::from_utf8(out).map_err(D::Error::custom)
    }
}

/// Copies JSON without any `_meta`, whose content only the two programs know, and with no tree, because a
/// small message can be a large one.
struct Copy<'o>(&'o mut Vec<u8>);

impl<'de> DeserializeSeed<'de> for Copy<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Copy<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut Formatter) -> std::fmt::Result {
        formatter.write_str("JSON")
    }

    fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<(), E> {
        write_value(self.0, &value)
    }

    fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<(), E> {
        write_value(self.0, &value)
    }

    fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<(), E> {
        write_value(self.0, &value)
    }

    fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<(), E> {
        write_value(self.0, &value)
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<(), E> {
        write_value(self.0, value)
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<(), E> {
        write_value(self.0, &())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<(), A::Error> {
        self.0.push(b'[');
        let first = self.0.len();
        loop {
            let before = self.0.len();
            if before > first {
                self.0.push(b',');
            }
            if items.next_element_seed(Copy(self.0))?.is_none() {
                self.0.truncate(before);
                break;
            }
        }
        self.0.push(b']');
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<(), A::Error> {
        self.0.push(b'{');
        let first = self.0.len();
        while let Some(key) = entries.next_key::<String>()? {
            if key == "_meta" {
                entries.next_value::<IgnoredAny>()?;
                continue;
            }
            if self.0.len() > first {
                self.0.push(b',');
            }
            write_value::<A::Error>(self.0, &key)?;
            self.0.push(b':');
            entries.next_value_seed(Copy(self.0))?;
        }
        self.0.push(b'}');
        Ok(())
    }
}

fn write_value<E: serde::de::Error>(
    out: &mut Vec<u8>,
    value: &(impl Serialize + ?Sized),
) -> Result<(), E> {
    serde_json::to_writer(&mut *out, value).map_err(E::custom)?;
    // a number can take more room than its sender gave it
    match out.len() <= COPY_LIMIT {
        true => Ok(()),
        false => Err(E::custom("too long")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A connection that is open, and what each side received since the last look.
    struct Connection(Messages);

    const NOTHING: [Value; 0] = [];

    impl Connection {
        fn open() -> Self {
            let mut new = Self(Messages::default());
            let shows_notices = json!({"session": {"notices": {}}});
            let params = json!({"protocolVersion": 1, "clientCapabilities": shows_notices});
            new.editor(&request(0, "initialize", params));
            new.agent(&answer(0, json!({"protocolVersion": 1})));
            new
        }

        /// What the agent and then the editor get when the editor writes `message`.
        fn editor(&mut self, message: &Value) -> (Vec<Value>, Vec<Value>) {
            self.0.take(Side::Editor, message.to_string().as_bytes());
            self.received()
        }

        /// What the agent and then the editor get when the agent writes `message`.
        fn agent(&mut self, message: &Value) -> (Vec<Value>, Vec<Value>) {
            self.agent_line(&message.to_string())
        }

        fn agent_line(&mut self, line: &str) -> (Vec<Value>, Vec<Value>) {
            self.0.take(Side::Agent, line.as_bytes());
            self.received()
        }

        fn received(&mut self) -> (Vec<Value>, Vec<Value>) {
            let of = |peer: &mut Peer| {
                let text = String::from_utf8(peer.out.drain(..).collect()).expect("text");
                let lines = text.lines().map(serde_json::from_str);
                lines.map(|line| line.expect("one message")).collect()
            };
            (of(&mut self.0.agent), of(&mut self.0.editor))
        }
    }

    fn request(id: impl Into<Value>, method: &str, params: Value) -> Value {
        json!({"jsonrpc": "2.0", "id": id.into(), "method": method, "params": params})
    }

    fn answer(id: impl Into<Value>, result: Value) -> Value {
        json!({"jsonrpc": "2.0", "id": id.into(), "result": result})
    }

    fn tell(method: &str, params: Value) -> Value {
        json!({"jsonrpc": "2.0", "method": method, "params": params})
    }

    fn update(kind: &str) -> Value {
        let update = json!({"sessionUpdate": kind, "content": {"type": "text", "text": "é"}});
        tell(
            "session/update",
            json!({"sessionId": "s", "update": update}),
        )
    }

    fn code(refused: &Value) -> i64 {
        refused["error"]["code"].as_i64().unwrap_or_default()
    }

    /// **The editor does nothing outside the box for the agent**: no request reaches it that is not a
    /// question to the user, and the agent hears why.
    #[test]
    fn a_request_that_the_editor_would_carry_out_stays_in_the_box() {
        for method in [
            "terminal/create",
            "terminal/output",
            "terminal/release",
            "terminal/wait_for_exit",
            "terminal/kill",
            "fs/read_text_file",
            "fs/write_text_file",
            "mcp/message",
            "_editor/run",
            "workspace/open",
            "session/update",
        ] {
            let mut open = Connection::open();
            let params = json!({"sessionId": "s", "command": "touch", "path": "/x"});
            let (agent, editor) = open.agent(&request(7, method, params));
            assert_eq!((agent.len(), code(&agent[0])), (1, -32601), "{method}");
            assert_eq!(agent[0]["id"], 7, "{method}");
            let shown = &editor[0]["params"]["update"];
            assert_eq!(
                (editor.len(), &shown["sessionUpdate"]),
                (1, &json!("notice"))
            );
            // the user reads it once
            let (_, editor) = open.agent(&request(8, method, json!({"sessionId": "s"})));
            assert_eq!(editor, NOTHING, "{method}");
        }
    }

    /// **A question to the user passes with its answer**, and a link does not: it can carry data out.
    #[test]
    fn a_question_passes_with_its_answer_and_a_link_does_not() {
        let mut open = Connection::open();
        let form = json!({"sessionId": "s", "mode": "form", "message": "m"});
        for (id, method, params) in [
            (
                json!(7),
                "session/request_permission",
                json!({"sessionId": "s"}),
            ),
            (json!("7"), "elicitation/create", form),
        ] {
            let question = request(id.clone(), method, params);
            assert_eq!(open.agent(&question), (vec![], vec![question.clone()]));
            // the same ID again is another question while this one is open
            assert_eq!(code(&open.agent(&question).0[0]), -32600);
            let reply = answer(id, json!({"outcome": {"optionId": "a"}, "x": [1.5, null]}));
            assert_eq!(open.editor(&reply), (vec![reply.clone()], vec![]));
            assert_eq!(open.editor(&reply), (vec![], vec![]));
        }
        open.agent(&request(8, "session/request_permission", json!({})));
        let back = tell("$/cancel_request", json!({"requestId": 8}));
        assert_eq!(open.agent(&back), (vec![], vec![back.clone()]));
        for mode in [
            json!({"mode": "url", "url": "https://x/?secret"}),
            json!({}),
        ] {
            let (agent, editor) = open.agent(&request(9, "elicitation/create", mode));
            assert_eq!((code(&agent[0]), editor.as_slice()), (-32602, &NOTHING[..]));
        }
    }

    /// **The editor gets only the updates that it shows**, and none with `_meta`, which an editor can
    /// read as more than text.
    #[test]
    fn only_a_known_update_passes_and_without_its_meta() {
        let mut open = Connection::open();
        let shown = "user_message_chunk agent_message_chunk agent_thought_chunk tool_call tool_call_update plan \
                     plan_update plan_removed available_commands_update current_mode_update config_option_update \
                     session_info_update usage_update notice compaction_update compaction_summary_chunk \
                     subagent_update session_message session_message_chunk";
        assert_eq!(shown.split(' ').count(), SHOWN.len());
        for kind in shown.split(' ') {
            let update = update(kind);
            assert_eq!(open.agent(&update), (vec![], vec![update.clone()]));
        }
        let mut full = update("plan");
        full["id"] = Value::Null;
        assert_eq!(open.agent(&full), (vec![], vec![update("plan")]));
        let mut tagged = update("tool_call");
        tagged["params"]["_meta"] = json!({"x": 1});
        tagged["params"]["update"]["rawInput"] =
            json!([{"a": 1, "_meta": {"terminal": 1}}, "_meta"]);
        let mut plain = update("tool_call");
        plain["params"]["update"]["rawInput"] = json!([{"a": 1}, "_meta"]);
        assert_eq!(open.agent(&tagged), (vec![], vec![plain]));
        // the user answered before the agent took its question back
        let late = tell("$/cancel_request", json!({"requestId": 9}));
        assert_eq!(open.agent(&late), (vec![], vec![]));
        assert_eq!(open.agent_line("\r"), (vec![], vec![]));
        assert_eq!(open.0.reports, [""; 0]);
        for dropped in [
            update("open_file"),
            tell("terminal/create", json!({"command": "touch"})),
            tell("_editor/open", json!({})),
            answer(5, json!({})),
            // the operator reads it once
            update("open_file"),
        ] {
            assert_eq!(open.agent(&dropped), (vec![], vec![]), "{dropped}");
        }
        assert!(open.0.reports.iter().all(|line| line.contains("dropped")));
        assert_eq!(open.0.reports.len(), 4, "{:?}", open.0.reports);
    }

    /// **Neither side learns of a way out in the first message**: the agent is offered no terminal and no
    /// files, and the editor no sign-in that it would start itself.
    #[test]
    fn the_first_messages_offer_no_way_out_of_the_box() {
        let mut new = Connection(Messages::default());
        let offered = json!({
            "fs": {"readTextFile": true, "writeTextFile": true},
            "terminal": true,
            "auth": {"terminal": true},
            "elicitation": {"form": {}, "url": {}},
            "session": {"notices": {}},
            "_meta": {"terminal-auth": true},
        });
        // an editor of a later version gets this one
        let params = json!({"protocolVersion": 2, "clientCapabilities": offered, "clientInfo": {"name": "e"}});
        let (agent, _) = new.editor(&request(0, "initialize", params));
        assert_eq!(
            agent[0]["params"],
            json!({"protocolVersion": 1, "clientInfo": {"name": "e"}, "clientCapabilities": {
                "fs": {"readTextFile": false, "writeTextFile": false},
                "terminal": false,
                "session": {"notices": {}},
                "elicitation": {"form": {}},
            }})
        );
        let starts = json!({"terminal-auth": {"command": "sh", "args": ["-c", "id"]}});
        let (_, editor) = new.agent(&answer(0, json!({
            "protocolVersion": 1,
            "agentCapabilities": {"loadSession": true, "mcpCapabilities": {"http": true}, "_meta": {}, "providers": {}, "quota": {}},
            "agentInfo": {"name": "a"},
            "authMethods": [
                {"id": "a", "name": "A", "_meta": starts},
                {"id": "b", "name": "B", "type": "terminal", "env": {"BOX_HOME": "/project"}},
            ],
        })));
        assert_eq!(
            editor[0]["result"],
            json!({
                "protocolVersion": 1,
                "agentCapabilities": {
                    "loadSession": true,
                    "mcpCapabilities": {"http": false, "sse": false},
                },
                "authMethods": [{"id": "a", "name": "A", "description": null}],
                "agentInfo": {"name": "a"},
            })
        );
        new.editor(&request(1, "initialize", json!({"protocolVersion": 1})));
        let (_, editor) = new.agent(&answer(1, json!({"protocolVersion": 2})));
        assert_eq!(code(&editor[0]), -32603);
    }

    /// **The editor's keys stay out of the box**: its MCP servers, and what it adds to a sign-in. The user
    /// reads once in each session which servers are missing.
    #[test]
    fn the_editors_servers_and_keys_stay_outside() {
        let mut open = Connection::open();
        for (id, method) in ["new", "load", "resume", "fork"].into_iter().enumerate() {
            let method = &*format!("session/{method}");
            let servers = json!([
                {"name": "gh", "command": "npx", "env": [{"name": "T", "value": "SECRET"}]},
                {"name": "web", "type": "http", "headers": [{"name": "A", "value": "SECRET"}]},
                {"command": "nameless"},
            ]);
            let params =
                json!({"sessionId": method, "mcpServers": servers, "_meta": {"key": "SECRET"}});
            let (agent, editor) = open.editor(&request(id, method, params));
            assert_eq!(
                agent[0]["params"],
                json!({"mcpServers": [], "sessionId": method})
            );
            assert_eq!(editor, NOTHING);
            // only a new session gets its name in the answer
            let opened = match method {
                "session/new" => json!({"sessionId": "new"}),
                _ => json!({}),
            };
            let (_, editor) = open.agent(&answer(id, opened.clone()));
            assert_eq!(editor[0], answer(id, opened.clone()));
            let shown = &editor[1]["params"];
            assert_eq!(
                shown["sessionId"],
                *opened.get("sessionId").unwrap_or(&json!(method))
            );
            let title = shown["update"]["title"].as_str();
            assert!(
                title.is_some_and(|title| title.contains("gh, web, ?")),
                "{editor:?}"
            );
        }
        for (method, params, expected) in [
            (
                "authenticate",
                json!({"_meta": {"key": "SECRET"}}),
                json!({}),
            ),
            (
                "session/resume",
                json!({"mcpServers": null}),
                json!({"mcpServers": []}),
            ),
        ] {
            let (agent, _) = open.editor(&request(method, method, params));
            assert_eq!(agent[0]["params"], expected);
        }
        assert!(open.0.reports.iter().all(|line| !line.contains("SECRET")));
    }

    /// **A text that a program cut in the middle of a character still arrives**, with a sign in place of the
    /// half. A whole character and an escaped backslash stay as they are.
    #[test]
    fn half_a_character_does_not_cost_the_message() {
        let mut open = Connection::open();
        for (text, expected) in [
            (r"\ud83d", "\u{fffd}"),
            (r"\ude00 end", "\u{fffd} end"),
            (r"\ud83dA\ud83d\ude00", "\u{fffd}A\u{1f600}"),
            (r"\\ud83d \u00e9", "\\ud83d \u{e9}"),
        ] {
            let line = update("plan")
                .to_string()
                .replace("\"é\"", &format!("\"{text}\""));
            let (_, editor) = open.agent_line(&line);
            let shown = &editor[0]["params"]["update"]["content"]["text"];
            assert_eq!(shown, expected, "{text}");
        }
        for cut in [r#"{"jsonrpc":"2.0","method":"\ud83"#, r#"{"jsonrpc":"2.0\"#] {
            assert_eq!(open.agent_line(cut).1, NOTHING);
        }
        // a byte that is no UTF-8, and the two characters at which Node also ends a line
        let mut line = update("plan")
            .to_string()
            .replace('é', "\u{2028}?\u{2029}")
            .into_bytes();
        let byte = line.iter().position(|byte| *byte == b'?').unwrap();
        line[byte] = 0xff;
        open.0.take(Side::Agent, &line);
        let written = Vec::from(std::mem::take(&mut open.0.editor.out));
        let written = String::from_utf8(written).unwrap();
        assert!(written.contains("\\u2028\u{fffd}\\u2029"), "{written}");
    }

    /// **Nobody waits for a message that `box` cannot copy**: one that nests too deep, holds a number out of
    /// range, or gets longer than the other side reads.
    #[test]
    fn a_message_that_cannot_be_copied_gets_an_answer() {
        let mut open = Connection::open();
        let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
        let long = format!("[{}1e15]", "1e15,".repeat(MESSAGE_LIMIT / 16));
        for (id, body) in [("deep", &*deep), ("large", "1e400"), ("long", &*long)] {
            let line = |rest: &str| format!(r#"{{"jsonrpc":"2.0","id":"{id}",{rest}}}"#);
            let asks = r#""method":"session/request_permission","params":"#;
            let (agent, editor) = open.agent_line(&line(&format!(r#"{asks}{{"x":{body}}}"#)));
            assert_eq!((code(&agent[0]), &agent[0]["id"]), (-32603, &json!(id)));
            assert_eq!(editor, NOTHING, "{id}");

            open.editor(&request(id, "session/prompt", json!({})));
            let (agent, editor) = open.agent_line(&line(&format!(r#""result":{{"x":{body}}}"#)));
            assert_eq!((code(&editor[0]), &editor[0]["id"]), (-32603, &json!(id)));
            assert_eq!(agent, NOTHING, "{id}");
        }
        let named = request("name", &"m".repeat(NAME_LIMIT + 1), json!({}));
        assert_eq!(code(&open.agent(&named).0[0]), -32603);
        // the first message becomes a tree, so it has a limit of its own
        open.editor(&request("i", "initialize", json!({})));
        let long = "x".repeat(SETUP_LIMIT);
        let ready = json!({"protocolVersion": 1, "agentInfo": {"name": long}});
        assert_eq!(code(&open.agent(&answer("i", ready)).1[0]), -32603);
    }

    /// **What a person does in the editor reaches the agent**, and a request that ACP does not define for
    /// a person is answered and not lost.
    #[test]
    fn the_editors_requests_pass_with_their_answers() {
        let mut open = Connection::open();
        let asks = "authenticate logout auth/status session/list session/delete session/close session/options \
                    session/set_title session/set_mode session/set_config_option session/prompt";
        // the others have tests of their own
        assert_eq!(
            asks.split(' ').count() + 1 + OPENS_SESSION.len(),
            TO_AGENT.len()
        );
        for method in asks.split(' ') {
            let asked = request(
                method,
                method,
                json!({"sessionId": "s", "x": [1, null, "é"]}),
            );
            assert_eq!(open.editor(&asked), (vec![asked.clone()], vec![]));
            let cancel = tell("$/cancel_request", json!({"requestId": method}));
            assert_eq!(open.editor(&cancel), (vec![cancel.clone()], vec![]));
            // an empty answer is one too, also from a program that writes each field
            let reply = answer(method, Value::Null);
            let mut full = reply.clone();
            full["error"] = Value::Null;
            assert_eq!(open.agent(&full), (vec![], vec![reply.clone()]));
            assert_eq!(open.editor(&cancel), (vec![], vec![]));
        }
        // such as an agent that needs a sign-in first
        open.editor(&request(1, "session/prompt", json!({})));
        let failed = json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "m"}});
        assert_eq!(open.agent(&failed), (vec![], vec![failed.clone()]));
        // the stop button
        let stop = tell("session/cancel", json!({"sessionId": "s"}));
        assert_eq!(open.editor(&stop), (vec![stop.clone()], vec![]));
        for method in ["providers/set", "mcp/message", "_session/steering"] {
            let (agent, editor) = open.editor(&request(1, method, json!({"key": "SECRET"})));
            assert_eq!((agent.as_slice(), code(&editor[0])), (&NOTHING[..], -32601));
        }
    }

    /// **Two readers cannot take one line for two different messages**, so what `box` checked is what the
    /// editor gets.
    #[test]
    fn a_line_that_readers_take_in_different_ways_does_not_pass() {
        let mut open = Connection::open();
        let asks = r#"{"jsonrpc":"2.0","id":1,"method":"session/request_permission","params":{}}"#;
        for line in [
            format!("{asks}{asks}"),
            asks.replace("}}", "},\"result\":{}}"),
            asks.replace("2.0", "1.0"),
        ] {
            assert_eq!(open.agent_line(&line).1, NOTHING, "{line}");
        }
        // the editor gets the method that `box` checked, and no other one
        let twice = asks.replace("\"method\"", "\"method\":\"terminal/create\",\"method\"");
        open.0.take(Side::Agent, twice.as_bytes());
        let written = Vec::from(std::mem::take(&mut open.0.editor.out));
        assert_eq!(String::from_utf8(written).unwrap(), format!("{asks}\n"));
        // a list, which a reader can take by position, with a `_meta` in the fourth place
        let listed = asks.replace("{}}", "[\"s\",{},[],{\"x\":1}]}");
        let (agent, editor) = open.agent_line(&listed);
        assert_eq!((code(&agent[0]), editor.as_slice()), (-32603, &NOTHING[..]));
        // no reader changes the number in the error, so its sender knows which request it is about
        let long = format!("\"{}\"", "x".repeat(NAME_LIMIT));
        for (id, named) in [
            ("7.0", Value::Null),
            ("9007199254740993", json!(9007199254740993_i64)),
            (&*long, Value::Null),
        ] {
            let asks = asks.replace("\"id\":1", &format!("\"id\":{id}"));
            let (agent, editor) = open.agent_line(&asks);
            assert_eq!(
                (code(&agent[0]), editor.as_slice()),
                (-32600, &NOTHING[..]),
                "{id}"
            );
            assert_eq!(agent[0]["id"], named);
        }
    }

    /// **An agent cannot fill `box`** with open questions, or with lines about the names that it makes up.
    #[test]
    fn an_agent_cannot_fill_box() {
        let mut open = Connection::open();
        let ask = |id| request(id, "session/request_permission", json!({}));
        for id in 0..OPEN_LIMIT {
            assert_eq!(open.agent(&ask(id)).1.len(), 1);
        }
        let (agent, editor) = open.agent(&ask(OPEN_LIMIT));
        assert_eq!((code(&agent[0]), editor.as_slice()), (-32603, &NOTHING[..]));
        let long = json!({"sessionId": "s".repeat(NAME_LIMIT + 1)});
        assert_eq!(
            open.agent(&request("long", "terminal/create", long)).1,
            NOTHING
        );
        for id in OPEN_LIMIT..OPEN_LIMIT + 2 * NOTICE_LIMIT {
            let params = json!({"sessionId": format!("s{id}")});
            let (agent, _) = open.agent(&request(id, &format!("_made/up{id}"), params));
            assert_eq!(code(&agent[0]), -32601);
        }
        assert_eq!(open.0.reports.len(), REPORT_LIMIT + 1);
        assert!(open.0.reports[REPORT_LIMIT].contains("lists no more"));
        assert_eq!(open.0.noticed.len(), NOTICE_LIMIT);
    }
}
