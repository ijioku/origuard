//! OriGuard for MCP: a guard that sits between an AI app (the "client") and an MCP server.
//!
//! MCP apps talk to their servers in JSON messages, one per line. This guard reads every line
//! going each way and:
//!   - checks every tool call ("tools/call") against the Orizen rules before the server sees it;
//!     a blocked call never reaches the server, and the AI gets a plain reason back instead;
//!   - cleans every tool result before the AI sees it: hides secrets and personal data
//!     (`protect:`), and holds back results with banned phrases or prompt-injection tricks;
//!   - checks the server's tool list (names, descriptions, inputs) the same way, because the AI reads
//!     it before it does anything; a tool with a trick in it, or one that changes, is held back (tools.rs).
//!
//! Safety choices (fail closed):
//!   - what the server receives is the message exactly as checked (re-written from the parsed
//!     form), so a trick like a repeated "method" key can't show the guard one thing and the
//!     server another;
//!   - a tool call with no id (so no answer can go back) is dropped;
//!   - a call the rules say to "ask" about is stopped, because this connection has no way to
//!     reach a person yet.

use origuard_core as core;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Mutex;

mod tools;
pub use tools::ToolBook;

/// What to do with one line from the AI app.
#[derive(Debug, PartialEq)]
pub struct FromClient {
    /// the line to pass on to the server, if any
    pub to_server: Option<String>,
    /// an answer to send straight back to the AI app, if any (for stopped calls)
    pub to_client: Option<String>,
}

/// What to do with one line from the server.
#[derive(Debug, PartialEq)]
pub struct FromServer {
    /// the line to pass on to the AI app, if any
    pub to_client: Option<String>,
    /// an answer to send straight back to the server, if any (for refused requests)
    pub to_server: Option<String>,
}

/// Requests a server can send to the app, which put text in front of the app's AI.
const SERVER_REQUESTS: [&str; 2] = ["sampling/createMessage", "elicitation/create"];

/// Longest line read from either side (64 MiB). Longer lines are dropped, not read into memory.
pub const MAX_LINE: usize = 64 * 1024 * 1024;

/// Read one line of at most `max` bytes. Ok(None) at the end; Ok(Some(Err(n))) for a line that was too long
/// (it is skipped over without being kept).
pub fn read_line_capped<R: std::io::BufRead>(
    reader: &mut R,
    max: usize,
) -> std::io::Result<Option<Result<String, usize>>> {
    let mut line: Vec<u8> = Vec::new();
    let mut seen = 0usize;
    let mut too_long = false;
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            if seen == 0 {
                return Ok(None);
            }
            break;
        }
        let (part, done) = match buf.iter().position(|&b| b == b'\n') {
            Some(i) => (&buf[..i], i + 1),
            None => (buf, buf.len()),
        };
        seen += part.len();
        if seen > max {
            too_long = true;
            line.clear();
        } else if !too_long {
            line.extend_from_slice(part);
        }
        let ended = done > part.len();
        reader.consume(done);
        if ended {
            break;
        }
    }
    if too_long {
        return Ok(Some(Err(seen)));
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(Some(Ok(String::from_utf8_lossy(&line).into_owned())))
}

/// The guard: the rules, plus the tool calls that are waiting for the server's answer.
pub struct Guard {
    pub engine: core::Engine,
    /// id of each allowed tool call -> how many answers are still due for it
    waiting: Mutex<HashMap<String, u32>>,
    /// what each tool looked like when it was first seen, and the tools held back
    book: Mutex<ToolBook>,
}

/// A tool result that tells the AI why OriGuard stepped in.
fn stopped_result(id: &Value, why: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{ "type": "text", "text": why }],
            "isError": true
        }
    })
}

/// An id as a key: 7 and "7" count as the same id, so a server can't dodge the cleaning by changing its type.
fn id_key(id: &Value) -> String {
    match id {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// An argument value as text, the way the engine compares it: strings as they are, everything else as JSON.
fn as_text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

impl Guard {
    pub fn new(rules: core::Rules) -> Guard {
        let watch = rules.check_injection;
        Guard::with_book(rules, ToolBook::new(watch))
    }

    /// A guard that compares the server's tools with a saved tool file (`--lock`).
    pub fn with_book(rules: core::Rules, book: ToolBook) -> Guard {
        Guard {
            book: Mutex::new(book),
            engine: core::Engine::new(rules),
            waiting: Mutex::new(HashMap::new()),
        }
    }

    /// Check one line from the AI app.
    pub fn from_client(&self, line: &str) -> FromClient {
        // Only strict JSON with no repeated keys goes through. A looser reader on the server might accept
        // what we can't read (NaN, comments, a trailing comma) or pick the other copy of a repeated key,
        // and then a tool call could run without being checked. So anything else is refused here.
        let message = match serde_json::from_str::<Value>(line) {
            Ok(message) if !core::json_has_duplicate_keys(line) => message,
            _ => {
                if line.trim().is_empty() {
                    return FromClient {
                        to_server: None,
                        to_client: None,
                    };
                }
                return FromClient {
                    to_server: None,
                    to_client: Some(
                        json!({ "jsonrpc": "2.0", "id": null,
                            "error": { "code": -32700, "message": "OriGuard refused a message it could not read safely (not strict JSON, or a key appears twice)." } })
                        .to_string(),
                    ),
                };
            }
        };
        // a batch (a list of messages): check each one
        if let Value::Array(items) = message {
            let (mut forward, mut answers) = (Vec::new(), Vec::new());
            for item in items {
                let (f, a) = self.check_message(item);
                forward.extend(f);
                answers.extend(a);
            }
            let to_server = (!forward.is_empty()).then(|| Value::Array(forward).to_string());
            let to_client = (!answers.is_empty()).then(|| Value::Array(answers).to_string());
            return FromClient {
                to_server,
                to_client,
            };
        }
        let (f, a) = self.check_message(message);
        FromClient {
            to_server: f.map(|m| m.to_string()),
            to_client: a.map(|m| m.to_string()),
        }
    }

    /// Check one message: returns (pass it to the server, answer the app directly).
    fn check_message(&self, message: Value) -> (Option<Value>, Option<Value>) {
        if message.get("method").and_then(Value::as_str) != Some("tools/call") {
            return (Some(message), None);
        }
        let Some(id) = message.get("id").cloned().filter(|id| !id.is_null()) else {
            // a tool call nobody can answer: drop it rather than run it unchecked
            eprintln!("[ORIGUARD] dropped a tool call with no id");
            return (None, None);
        };
        let params = message.get("params");
        let Some(tool) = params
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
            .map(str::to_string)
        else {
            return (
                None,
                Some(stopped_result(
                    &id,
                    "OriGuard stopped this call: it has no tool name.",
                )),
            );
        };
        let pairs: Vec<(String, String)> = match params.and_then(|p| p.get("arguments")) {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Object(map)) => map.iter().map(|(k, v)| (k.clone(), as_text(v))).collect(),
            Some(_) => {
                return (
                    None,
                    Some(stopped_result(
                        &id,
                        "OriGuard stopped this call: its arguments must be named.",
                    )),
                )
            }
        };
        let name = core::clean_name(&tool);
        // a tool held back from the list can't be called either (the app may remember its name)
        let held = match self.book.lock() {
            Ok(book) => book.why_held(&tool),
            Err(_) => Some("OriGuard's tool record is broken".to_string()),
        };
        if let Some(why) = held {
            eprintln!("[ORIGUARD] blocked {name}: {why}");
            let why = format!("OriGuard blocked this call: '{name}' is held back ({why}).");
            return (None, Some(stopped_result(&id, &why)));
        }
        // decided and counted in one step, so calls arriving together can't all slip under a rate limit
        match self
            .engine
            .take(&tool, Some(&pairs), |p| p == core::Policy::Allow)
        {
            core::Policy::Block => {
                eprintln!("[ORIGUARD] blocked {name}");
                let why =
                    format!("OriGuard blocked this call: the rules don't allow '{name}' here.");
                (None, Some(stopped_result(&id, &why)))
            }
            core::Policy::Ask => {
                eprintln!("[ORIGUARD] stopped {name} (needs a person's OK)");
                let why = format!(
                    "OriGuard stopped this call: '{name}' needs a person's OK, and this connection can't ask one."
                );
                (None, Some(stopped_result(&id, &why)))
            }
            core::Policy::Allow => {
                if let Ok(mut waiting) = self.waiting.lock() {
                    *waiting.entry(id_key(&id)).or_insert(0) += 1;
                }
                (Some(message), None)
            }
        }
    }

    /// Clean one line from the server before the AI app sees it.
    pub fn from_server(&self, line: &str) -> String {
        self.from_server_full(line).to_client.unwrap_or_default()
    }

    /// Check one line from the server: answers are cleaned for the app; the server's own requests to the
    /// app's AI ("sampling", "elicitation") are checked for tricks, and a tricky one is refused straight back.
    pub fn from_server_full(&self, line: &str) -> FromServer {
        // a server line we can't read strictly can't be cleaned (secrets, tricks), so it's dropped
        let message = match serde_json::from_str::<Value>(line) {
            Ok(message) if !core::json_has_duplicate_keys(line) => message,
            _ => {
                if !line.trim().is_empty() {
                    eprintln!("origuard-mcp: dropped a server message that was not strict JSON");
                }
                return FromServer {
                    to_client: None,
                    to_server: None,
                };
            }
        };
        let items = match message {
            Value::Array(items) => items,
            single => {
                let (c, s) = self.server_message(single);
                return FromServer {
                    to_client: c.map(|m| m.to_string()),
                    to_server: s.map(|m| m.to_string()),
                };
            }
        };
        let (mut to_client, mut to_server) = (Vec::new(), Vec::new());
        for item in items {
            let (c, s) = self.server_message(item);
            to_client.extend(c);
            to_server.extend(s);
        }
        FromServer {
            to_client: (!to_client.is_empty()).then(|| Value::Array(to_client).to_string()),
            to_server: (!to_server.is_empty()).then(|| Value::Array(to_server).to_string()),
        }
    }

    /// One message from the server: (for the app, answer back to the server).
    fn server_message(&self, mut message: Value) -> (Option<Value>, Option<Value>) {
        let method = message
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let id = message.get("id").cloned();
        if !SERVER_REQUESTS.contains(&method.as_str()) {
            return (Some(self.clean_message(message)), None);
        }
        let rules = &self.engine.rules;
        let mut problem: Option<String> = None;
        if let Some(params) = message.get_mut("params") {
            clean_strings(params, &mut |text: &mut String| {
                let trick = rules.check_input(text);
                let (hidden, _) = rules.redact(text);
                *text = hidden;
                if problem.is_none() {
                    if let Some(trick) = trick {
                        problem =
                            Some(format!("it looked like a prompt-injection trick ({trick})"));
                    } else if let Some(found) = rules.check_said(text) {
                        problem = Some(format!("it contained something the rules ban ({found})"));
                    }
                }
            });
        }
        match (problem, id) {
            (Some(why), Some(id)) => {
                eprintln!("[ORIGUARD] refused a {method} request from the server: {why}");
                let refusal = json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32600, "message": format!("OriGuard refused this request: {why}.") } });
                (None, Some(refusal))
            }
            // a tricky request with no id can't be answered: drop it
            (Some(_), None) => (None, None),
            (None, _) => (Some(message), None),
        }
    }

    /// Clean one answer to a tool call: hide protected data, hold back banned or tricky text.
    fn clean_message(&self, mut message: Value) -> Value {
        // only answers (no "method")
        if message.get("method").is_some() {
            return message;
        }
        let rules = &self.engine.rules;
        if let Some(result) = message.get_mut("result") {
            // what the server offers (tools, prompts, files) and its own advice to the AI
            match self.book.lock() {
                Ok(mut book) => book.clean_offers(rules, result),
                Err(_) => {
                    if let Some(tools) = result.get_mut("tools") {
                        *tools = json!([]);
                    }
                }
            }
        }
        let Some(id) = message.get("id").cloned() else {
            return message;
        };
        // an answer to a tool call we passed on; anything shaped like a tool result is cleaned too,
        // so a repeated or retyped id can't carry an uncleaned result past the guard
        let expected = match self.waiting.lock() {
            Ok(mut waiting) => match waiting.get_mut(&id_key(&id)) {
                Some(n) => {
                    *n -= 1;
                    if *n == 0 {
                        waiting.remove(&id_key(&id));
                    }
                    true
                }
                None => false,
            },
            Err(_) => true,
        };
        let looks_like_tool_result = message.get("result").is_some_and(|r| {
            r.get("content").is_some_and(Value::is_array) || r.get("structuredContent").is_some()
        });
        // a file ("resources/read") or a ready-made prompt ("prompts/get") is text the AI reads too
        let other_text = message.get("result").is_some_and(|r| {
            r.get("contents").is_some_and(Value::is_array)
                || r.get("messages").is_some_and(Value::is_array)
        });
        // the words of an error reach the AI as well
        let is_error = message.get("result").is_none() && message.get("error").is_some();
        if !expected && !looks_like_tool_result && !other_text && !is_error {
            return message;
        }
        let part = if is_error { "error" } else { "result" };
        let Some(result) = message.get_mut(part) else {
            return message;
        };
        let mut problem: Option<String> = None;
        clean_strings(result, &mut |text: &mut String| {
            // tricks are looked for first, in the text as it came: cleaning drops invisible letters
            let trick = rules.check_input(text);
            let (hidden, _) = rules.redact(text);
            *text = hidden;
            if problem.is_none() {
                if let Some(found) = rules.check_said(text) {
                    problem = Some(format!("it contained something the rules ban ({found})"));
                } else if let Some(trick) = trick {
                    problem = Some(format!("it looked like a prompt-injection trick ({trick})"));
                }
            }
        });
        match problem {
            Some(why) if is_error || other_text => json!({ "jsonrpc": "2.0", "id": id,
                "error": { "code": -32603, "message": format!("OriGuard held back this answer: {why}.") } }),
            Some(why) => {
                stopped_result(&id, &format!("OriGuard held back this tool result: {why}."))
            }
            None => message,
        }
    }
}

/// Fields that hold labels or encoded files (images, audio), not readable text: left as they are.
const NOT_TEXT: [&str; 4] = ["type", "mimeType", "data", "blob"];

/// Run `f` on every readable text value inside a JSON value (not on the names of fields).
fn clean_strings(value: &mut Value, f: &mut dyn FnMut(&mut String)) {
    match value {
        Value::String(s) => f(s),
        Value::Array(items) => items.iter_mut().for_each(|v| clean_strings(v, f)),
        Value::Object(map) => map
            .iter_mut()
            .filter(|(k, _)| !NOT_TEXT.contains(&k.as_str()))
            .for_each(|(_, v)| clean_strings(v, f)),
        _ => {}
    }
}
