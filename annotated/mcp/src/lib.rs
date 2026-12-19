// LEARNING COPY of mcp/src/lib.rs. Each "// ^" line explains the code line just above it.

//! OriGuard for MCP: a guard that sits between an AI app (the "client") and an MCP server.
//!
//! MCP apps talk to their servers in JSON messages, one per line. This guard reads every line
//! going each way and:
//!   - checks every tool call ("tools/call") against the Orizen rules before the server sees it;
//!     a blocked call never reaches the server, and the AI gets a plain reason back instead;
//!   - cleans every tool result before the AI sees it: hides secrets and personal data
//!     (`protect:`), and holds back results with banned phrases or prompt-injection tricks.
//!
//! Safety choices (fail closed):
//!   - what the server receives is the message exactly as checked (re-written from the parsed
//!     form), so a trick like a repeated "method" key can't show the guard one thing and the
//!     server another;
//!   - a tool call with no id (so no answer can go back) is dropped;
//!   - a call the rules say to "ask" about is stopped, because this connection has no way to
//!     reach a person yet.

use origuard_core as core;
// ^ Use the engine under the short name "core".
use serde_json::{json, Value};
// ^ serde_json: read and write JSON (json! builds it, Value is any JSON value).
use std::collections::HashMap;
// ^ A dictionary type.
use std::sync::Mutex;
// ^ A lock.

/// What to do with one line from the AI app.
#[derive(Debug, PartialEq)]
// ^ Free abilities: print and compare.
pub struct FromClient {
// ^ The guard's verdict on one line from the app:
    /// the line to pass on to the server, if any
    pub to_server: Option<String>,
    // ^ maybe a line for the server
    /// an answer to send straight back to the AI app, if any (for stopped calls)
    pub to_client: Option<String>,
    // ^ maybe a line straight back to the app
}
// ^ End of this block.

/// What to do with one line from the server.
#[derive(Debug, PartialEq)]
// ^ Free abilities: print and compare.
pub struct FromServer {
// ^ The guard's verdict on one line from the server:
    /// the line to pass on to the AI app, if any
    pub to_client: Option<String>,
    // ^ maybe a line for the app
    /// an answer to send straight back to the server, if any (for refused requests)
    pub to_server: Option<String>,
    // ^ maybe a line straight back to the server
}
// ^ End of this block.

/// Requests a server can send to the app, which put text in front of the app's AI.
const SERVER_REQUESTS: [&str; 2] = ["sampling/createMessage", "elicitation/create"];
// ^ Two kinds of requests a server can send to the app's AI. They put text in front of the AI, so they're checked for tricks.

/// Longest line read from either side (64 MiB). Longer lines are dropped, not read into memory.
pub const MAX_LINE: usize = 64 * 1024 * 1024;
// ^ 64 MB: the longest line accepted.

/// Read one line of at most `max` bytes. Ok(None) at the end; Ok(Some(Err(n))) for a line that was too long
/// (it is skipped over without being kept).
pub fn read_line_capped<R: std::io::BufRead>(
// ^ Read one line, but never keep more than "max" bytes (so a giant line can't use up memory).
    reader: &mut R,
    // ^ the reader
    max: usize,
    // ^ the limit
) -> std::io::Result<Option<Result<String, usize>>> {
// ^ gives back: an error, or None (the end), or Some(the line) or Some(Err(its size)) if too long
    let mut line: Vec<u8> = Vec::new();
    // ^ the line's bytes
    let mut seen = 0usize;
    // ^ how many bytes we've seen
    let mut too_long = false;
    // ^ was it too long?
    loop {
    // ^ repeat:
        let buf = reader.fill_buf()?;
        // ^ look at the next scoop of bytes (without taking them yet)
        if buf.is_empty() {
        // ^ nothing left?
            if seen == 0 {
            // ^ and nothing seen?
                return Ok(None);
                // ^ the end
            }
            // ^ End of this block.
            break;
            // ^ otherwise the last line has no line break: stop here
        }
        // ^ End of this block.
        let (part, done) = match buf.iter().position(|&b| b == b'\n') {
        // ^ is there a line break in this scoop?
            Some(i) => (&buf[..i], i + 1),
            // ^ yes: the part before it, and how much to take (including the break)
            None => (buf, buf.len()),
            // ^ no: the whole scoop
        };
        // ^ End of this block.
        seen += part.len();
        // ^ count the part
        if seen > max {
        // ^ over the limit?
            too_long = true;
            // ^ mark it too long
            line.clear();
            // ^ throw away what we kept
        } else if !too_long {
        // ^ otherwise, if not too long...
            line.extend_from_slice(part);
            // ^ ...keep the part
        }
        // ^ End of this block.
        let ended = done > part.len();
        // ^ did the line end in this scoop?
        reader.consume(done);
        // ^ take those bytes out of the reader
        if ended {
        // ^ if it ended...
            break;
            // ^ ...stop
        }
        // ^ End of this block.
    }
    // ^ End of this block.
    if too_long {
    // ^ too long?
        return Ok(Some(Err(seen)));
        // ^ report its size
    }
    // ^ End of this block.
    if line.last() == Some(&b'\r') {
    // ^ a Windows "\r" at the end?
        line.pop();
        // ^ remove it
    }
    // ^ End of this block.
    Ok(Some(Ok(String::from_utf8_lossy(&line).into_owned())))
    // ^ the line as text
}
// ^ End of this block.

/// The guard: the rules, plus the tool calls that are waiting for the server's answer.
pub struct Guard {
// ^ The Guard: the rules plus a list of tool calls waiting for answers.
    pub engine: core::Engine,
    // ^ the engine (rules + counters)
    /// id of each allowed tool call -> how many answers are still due for it
    waiting: Mutex<HashMap<String, u32>>,
    // ^ call id -> how many answers are still due (locked, because two threads use it)
}
// ^ End of this block.

/// A tool result that tells the AI why OriGuard stepped in.
fn stopped_result(id: &Value, why: &str) -> Value {
// ^ Build the message the AI sees when OriGuard stops a call.
    json!({
    // ^ a JSON message:
        "jsonrpc": "2.0",
        // ^ the protocol's version tag (JSON-RPC 2.0, the message format MCP uses)
        "id": id,
        // ^ the id of the call it answers
        "result": {
        // ^ a tool result:
            "content": [{ "type": "text", "text": why }],
            // ^ with one text part: the reason
            "isError": true
            // ^ marked as an error
        }
        // ^ End of this block.
    })
    // ^ End of this block.
}
// ^ End of this block.

/// An id as a key: 7 and "7" count as the same id, so a server can't dodge the cleaning by changing its type.
fn id_key(id: &Value) -> String {
// ^ An id as text, so 7 and "7" count as the same.
    match id {
    // ^ which kind?
        Value::String(s) => s.clone(),
        // ^ text: as it is
        other => other.to_string(),
        // ^ anything else: written as JSON
    }
    // ^ End of this block.
}
// ^ End of this block.

/// An argument value as text, the way the engine compares it: strings as they are, everything else as JSON.
fn as_text(value: &Value) -> String {
// ^ An argument value as text (same as in the gatekeeper).
    match value {
    // ^ which kind?
        Value::String(s) => s.clone(),
        // ^ text: as it is
        other => other.to_string(),
        // ^ anything else: as JSON
    }
    // ^ End of this block.
}
// ^ End of this block.

impl Guard {
// ^ The Guard's functions:
    pub fn new(rules: core::Rules) -> Guard {
    // ^ make a new Guard
        Guard {
        // ^ with:
            engine: core::Engine::new(rules),
            // ^ the engine
            waiting: Mutex::new(HashMap::new()),
            // ^ an empty waiting list
        }
        // ^ End of this block.
    }
    // ^ End of this block.

    /// Check one line from the AI app.
    pub fn from_client(&self, line: &str) -> FromClient {
    // ^ Check one line from the AI app.
        // Only strict JSON with no repeated keys goes through. A looser reader on the server might accept
        // what we can't read (NaN, comments, a trailing comma) or pick the other copy of a repeated key,
        // and then a tool call could run without being checked. So anything else is refused here.
        let message = match serde_json::from_str::<Value>(line) {
        // ^ read the line as JSON:
            Ok(message) if !core::json_has_duplicate_keys(line) => message,
            // ^ valid, and no repeated keys: use it
            _ => {
            // ^ otherwise:
                if line.trim().is_empty() {
                // ^ an empty line?
                    return FromClient {
                    // ^ ignore it quietly:
                        to_server: None,
                        // ^ (nothing for the server)
                        to_client: None,
                        // ^ (nothing for the app)
                    };
                    // ^ End of this block.
                }
                // ^ End of this block.
                return FromClient {
                // ^ refuse it:
                    to_server: None,
                    // ^ nothing for the server
                    to_client: Some(
                    // ^ tell the app why:
                        json!({ "jsonrpc": "2.0", "id": null,
                        // ^ a JSON-RPC error...
                            "error": { "code": -32700, "message": "OriGuard refused a message it could not read safely (not strict JSON, or a key appears twice)." } })
                            // ^ ...code -32700 ("can't read"), with an explanation
                        .to_string(),
                        // ^ (as text)
                    ),
                    // ^ End of this block.
                };
                // ^ End of this block.
            }
            // ^ End of this block.
        };
        // ^ End of this block.
        // a batch (a list of messages): check each one
        if let Value::Array(items) = message {
        // ^ a batch (a list of messages)?
            let (mut forward, mut answers) = (Vec::new(), Vec::new());
            // ^ two lists: to forward, and answers
            for item in items {
            // ^ for each message:
                let (f, a) = self.check_message(item);
                // ^ check it
                forward.extend(f);
                // ^ collect what to forward
                answers.extend(a);
                // ^ collect answers
            }
            // ^ End of this block.
            let to_server = (!forward.is_empty()).then(|| Value::Array(forward).to_string());
            // ^ forward the batch only if something is left
            let to_client = (!answers.is_empty()).then(|| Value::Array(answers).to_string());
            // ^ answer the app only if there are answers
            return FromClient {
            // ^ give back the verdict
                to_server,
                // ^ (for the server)
                to_client,
                // ^ (for the app)
            };
            // ^ End of this block.
        }
        // ^ End of this block.
        let (f, a) = self.check_message(message);
        // ^ one message: check it
        FromClient {
        // ^ the verdict:
            to_server: f.map(|m| m.to_string()),
            // ^ (for the server, as text)
            to_client: a.map(|m| m.to_string()),
            // ^ (for the app, as text)
        }
        // ^ End of this block.
    }
    // ^ End of this block.

    /// Check one message: returns (pass it to the server, answer the app directly).
    fn check_message(&self, message: Value) -> (Option<Value>, Option<Value>) {
    // ^ Check one message. Gives back (for the server, for the app).
        if message.get("method").and_then(Value::as_str) != Some("tools/call") {
        // ^ not a tool call ("tools/call")?
            return (Some(message), None);
            // ^ pass it on untouched
        }
        // ^ End of this block.
        let Some(id) = message.get("id").cloned().filter(|id| !id.is_null()) else {
        // ^ take the call's id, or else (no id)...
            // a tool call nobody can answer: drop it rather than run it unchecked
            eprintln!("[ORIGUARD] dropped a tool call with no id");
            // ^ ...say so
            return (None, None);
            // ^ ...and drop it (fail closed)
        };
        // ^ End of this block.
        let params = message.get("params");
        // ^ the call's details
        let Some(tool) = params
        // ^ the tool's name...
            .and_then(|p| p.get("name"))
            // ^ (from params.name)
            .and_then(Value::as_str)
            // ^ (as text)
            .map(str::to_string)
            // ^ (copied)
        else {
        // ^ or else:
            return (
            // ^ stop it:
                None,
                // ^ (nothing for the server)
                Some(stopped_result(
                // ^ answer the app:
                    &id,
                    // ^ (for this id)
                    "OriGuard stopped this call: it has no tool name.",
                    // ^ (with this reason)
                )),
                // ^ End of this block.
            );
            // ^ End of this block.
        };
        // ^ End of this block.
        let pairs: Vec<(String, String)> = match params.and_then(|p| p.get("arguments")) {
        // ^ the arguments as (name, text) pairs:
            None | Some(Value::Null) => Vec::new(),
            // ^ none: an empty list
            Some(Value::Object(map)) => map.iter().map(|(k, v)| (k.clone(), as_text(v))).collect(),
            // ^ named arguments: convert each
            Some(_) => {
            // ^ anything else (a plain list):
                return (
                // ^ stop it:
                    None,
                    // ^ (nothing for the server)
                    Some(stopped_result(
                    // ^ answer the app:
                        &id,
                        // ^ (for this id)
                        "OriGuard stopped this call: its arguments must be named.",
                        // ^ (with this reason)
                    )),
                    // ^ End of this block.
                )
                // ^ End of this block.
            }
            // ^ End of this block.
        };
        // ^ End of this block.
        let name = core::clean_name(&tool);
        // ^ the tidied name
        // decided and counted in one step, so calls arriving together can't all slip under a rate limit
        match self
        // ^ ask the engine:
            .engine
            // ^ (the engine)
            .take(&tool, Some(&pairs), |p| p == core::Policy::Allow)
            // ^ decide and count a use in one step (counted only if allowed)
        {
        // ^ The steps for the line above start here.
            core::Policy::Block => {
            // ^ block:
                eprintln!("[ORIGUARD] blocked {name}");
                // ^ say so on the error screen
                let why =
                // ^ the reason...
                    format!("OriGuard blocked this call: the rules don't allow '{name}' here.");
                    // ^ (the text)
                (None, Some(stopped_result(&id, &why)))
                // ^ nothing for the server; tell the app why
            }
            // ^ End of this block.
            core::Policy::Ask => {
            // ^ ask:
                eprintln!("[ORIGUARD] stopped {name} (needs a person's OK)");
                // ^ say so
                let why = format!(
                // ^ the reason: no person can be asked here...
                    "OriGuard stopped this call: '{name}' needs a person's OK, and this connection can't ask one."
                    // ^ (the message text)
                );
                // ^ End of this block.
                (None, Some(stopped_result(&id, &why)))
                // ^ nothing for the server; tell the app why (fail closed)
            }
            // ^ End of this block.
            core::Policy::Allow => {
            // ^ allow:
                if let Ok(mut waiting) = self.waiting.lock() {
                // ^ take the waiting-list lock:
                    *waiting.entry(id_key(&id)).or_insert(0) += 1;
                    // ^ add 1 answer due for this id
                }
                // ^ End of this block.
                (Some(message), None)
                // ^ pass the call to the server
            }
            // ^ End of this block.
        }
        // ^ End of this block.
    }
    // ^ End of this block.

    /// Clean one line from the server before the AI app sees it.
    pub fn from_server(&self, line: &str) -> String {
    // ^ Clean one line from the server (simple form).
        self.from_server_full(line).to_client.unwrap_or_default()
        // ^ use the full check, keep only the part for the app (or empty text)
    }
    // ^ End of this block.

    /// Check one line from the server: answers are cleaned for the app; the server's own requests to the
    /// app's AI ("sampling", "elicitation") are checked for tricks, and a tricky one is refused straight back.
    pub fn from_server_full(&self, line: &str) -> FromServer {
    // ^ Check one line from the server.
        // a server line we can't read strictly can't be cleaned (secrets, tricks), so it's dropped
        let message = match serde_json::from_str::<Value>(line) {
        // ^ read it as JSON:
            Ok(message) if !core::json_has_duplicate_keys(line) => message,
            // ^ valid with no repeated keys: use it
            _ => {
            // ^ otherwise:
                if !line.trim().is_empty() {
                // ^ not just empty?
                    eprintln!("origuard-mcp: dropped a server message that was not strict JSON");
                    // ^ say it was dropped
                }
                // ^ End of this block.
                return FromServer {
                // ^ drop it:
                    to_client: None,
                    // ^ (nothing for the app)
                    to_server: None,
                    // ^ (nothing back)
                };
                // ^ End of this block.
            }
            // ^ End of this block.
        };
        // ^ End of this block.
        let items = match message {
        // ^ is it a batch?
            Value::Array(items) => items,
            // ^ a list: check each below
            single => {
            // ^ one message:
                let (c, s) = self.server_message(single);
                // ^ check it
                return FromServer {
                // ^ give back the verdict:
                    to_client: c.map(|m| m.to_string()),
                    // ^ (for the app)
                    to_server: s.map(|m| m.to_string()),
                    // ^ (back to the server)
                };
                // ^ End of this block.
            }
            // ^ End of this block.
        };
        // ^ End of this block.
        let (mut to_client, mut to_server) = (Vec::new(), Vec::new());
        // ^ two lists
        for item in items {
        // ^ for each message:
            let (c, s) = self.server_message(item);
            // ^ check it
            to_client.extend(c);
            // ^ collect for the app
            to_server.extend(s);
            // ^ collect replies
        }
        // ^ End of this block.
        FromServer {
        // ^ give back the verdict:
            to_client: (!to_client.is_empty()).then(|| Value::Array(to_client).to_string()),
            // ^ (for the app, if any)
            to_server: (!to_server.is_empty()).then(|| Value::Array(to_server).to_string()),
            // ^ (back to the server, if any)
        }
        // ^ End of this block.
    }
    // ^ End of this block.

    /// One message from the server: (for the app, answer back to the server).
    fn server_message(&self, mut message: Value) -> (Option<Value>, Option<Value>) {
    // ^ Check one message from the server. Gives back (for the app, back to the server).
        let method = message
        // ^ its method name:
            .get("method")
            // ^ (look it up)
            .and_then(Value::as_str)
            // ^ (as text)
            .unwrap_or("")
            // ^ (or "" if none)
            .to_string();
            // ^ (copied)
        let id = message.get("id").cloned();
        // ^ its id, if any
        if !SERVER_REQUESTS.contains(&method.as_str()) {
        // ^ not one of the two risky server requests?
            return (Some(self.clean_message(message)), None);
            // ^ clean it (if it's a tool result) and pass it on
        }
        // ^ End of this block.
        let rules = &self.engine.rules;
        // ^ the rules
        let mut problem: Option<String> = None;
        // ^ any problem found (none yet)
        if let Some(params) = message.get_mut("params") {
        // ^ if it has params:
            clean_strings(params, &mut |text: &mut String| {
            // ^ for every text value inside:
                let (hidden, _) = rules.redact(text);
                // ^ hide protected data
                *text = hidden;
                // ^ (put the cleaned text back)
                if problem.is_none() {
                // ^ no problem found yet?
                    if let Some(trick) = rules.check_input(text) {
                    // ^ a prompt-injection trick?
                        problem =
                        // ^ note it...
                            Some(format!("it looked like a prompt-injection trick ({trick})"));
                            // ^ (the reason)
                    } else if let Some(found) = rules.check_said(text) {
                    // ^ or something banned?
                        problem = Some(format!("it contained something the rules ban ({found})"));
                        // ^ note it
                    }
                    // ^ End of this block.
                }
                // ^ End of this block.
            });
            // ^ End of this block.
        }
        // ^ End of this block.
        match (problem, id) {
        // ^ problem and id together:
            (Some(why), Some(id)) => {
            // ^ a problem, with an id:
                eprintln!("[ORIGUARD] refused a {method} request from the server: {why}");
                // ^ say so
                let refusal = json!({ "jsonrpc": "2.0", "id": id,
                // ^ refuse it back to the server...
                    "error": { "code": -32600, "message": format!("OriGuard refused this request: {why}.") } });
                    // ^ ...with error code -32600 and the reason
                (None, Some(refusal))
                // ^ nothing for the app; the refusal goes back
            }
            // ^ End of this block.
            // a tricky request with no id can't be answered: drop it
            (Some(_), None) => (None, None),
            // ^ a problem but no id: drop it
            (None, _) => (Some(message), None),
            // ^ no problem: pass it on (with the data hidden)
        }
        // ^ End of this block.
    }
    // ^ End of this block.

    /// Clean one answer to a tool call: hide protected data, hold back banned or tricky text.
    fn clean_message(&self, mut message: Value) -> Value {
    // ^ Clean one answer to a tool call.
        // only answers (no "method") to tool calls we let through
        if message.get("method").is_some() {
        // ^ it's a request, not an answer?
            return message;
            // ^ leave it
        }
        // ^ End of this block.
        let Some(id) = message.get("id").cloned() else {
        // ^ take its id, or else...
            return message;
            // ^ leave it
        };
        // ^ End of this block.
        // an answer to a tool call we passed on; anything shaped like a tool result is cleaned too,
        // so a repeated or retyped id can't carry an uncleaned result past the guard
        let expected = match self.waiting.lock() {
        // ^ was this answer expected (a call we let through)?
            Ok(mut waiting) => match waiting.get_mut(&id_key(&id)) {
            // ^ lock the list, find this id:
                Some(n) => {
                // ^ found:
                    *n -= 1;
                    // ^ one fewer answer due
                    if *n == 0 {
                    // ^ none left?
                        waiting.remove(&id_key(&id));
                        // ^ remove the id
                    }
                    // ^ End of this block.
                    true
                    // ^ yes, expected
                }
                // ^ End of this block.
                None => false,
                // ^ not found: not expected
            },
            // ^ End of this block.
            Err(_) => true,
            // ^ a broken lock: treat it as expected (so it gets cleaned: fail closed)
        };
        // ^ End of this block.
        let looks_like_tool_result = message.get("result").is_some_and(|r| {
        // ^ does it look like a tool result anyway?
            r.get("content").is_some_and(Value::is_array) || r.get("structuredContent").is_some()
            // ^ (it has a content list or structured content)
        });
        // ^ End of this block.
        if !expected && !looks_like_tool_result {
        // ^ neither expected nor tool-result-like?
            return message;
            // ^ leave it
        }
        // ^ End of this block.
        let Some(result) = message.get_mut("result") else {
        // ^ take its result part, or else...
            return message;
            // ^ leave it
        };
        // ^ End of this block.
        let rules = &self.engine.rules;
        // ^ the rules
        let mut problem: Option<String> = None;
        // ^ any problem (none yet)
        clean_strings(result, &mut |text: &mut String| {
        // ^ for every text value inside the result:
            let (hidden, _) = rules.redact(text);
            // ^ hide protected data
            *text = hidden;
            // ^ (put it back)
            if problem.is_none() {
            // ^ no problem yet?
                if let Some(found) = rules.check_said(text) {
                // ^ something banned?
                    problem = Some(format!("it contained something the rules ban ({found})"));
                    // ^ note it
                } else if let Some(trick) = rules.check_input(text) {
                // ^ or a trick?
                    problem = Some(format!("it looked like a prompt-injection trick ({trick})"));
                    // ^ note it
                }
                // ^ End of this block.
            }
            // ^ End of this block.
        });
        // ^ End of this block.
        match problem {
        // ^ was there a problem?
            Some(why) => {
            // ^ yes:
                stopped_result(&id, &format!("OriGuard held back this tool result: {why}."))
                // ^ replace the whole result with a "held back" message
            }
            // ^ End of this block.
            None => message,
            // ^ no: pass on the cleaned result
        }
        // ^ End of this block.
    }
    // ^ End of this block.
}
// ^ End of this block.

/// Fields that hold labels or encoded files (images, audio), not readable text: left as they are.
const NOT_TEXT: [&str; 4] = ["type", "mimeType", "data", "blob"];
// ^ Field names that hold labels or files (pictures, sound), not readable text: skip them.

/// Run `f` on every readable text value inside a JSON value (not on the names of fields).
fn clean_strings(value: &mut Value, f: &mut dyn FnMut(&mut String)) {
// ^ Run f on every text value inside a JSON value. It calls itself for nested values (recursion). "dyn FnMut" = any function that may change things.
    match value {
    // ^ which kind?
        Value::String(s) => f(s),
        // ^ text: run f on it
        Value::Array(items) => items.iter_mut().for_each(|v| clean_strings(v, f)),
        // ^ a list: do the same for each item
        Value::Object(map) => map
        // ^ an object:
            .iter_mut()
            // ^ (walk its fields, allowed to change them)
            .filter(|(k, _)| !NOT_TEXT.contains(&k.as_str()))
            // ^ (skip the NOT_TEXT fields)
            .for_each(|(_, v)| clean_strings(v, f)),
            // ^ (do the same for each value)
        _ => {}
        // ^ anything else (numbers, true/false, null): nothing to do
    }
    // ^ End of this block.
}
// ^ End of this block.
