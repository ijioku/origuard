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
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Mutex;

/// What to do with one line from the AI app.
#[derive(Debug, PartialEq)]
pub struct FromClient {
    /// the line to pass on to the server, if any
    pub to_server: Option<String>,
    /// an answer to send straight back to the AI app, if any (for stopped calls)
    pub to_client: Option<String>,
}

/// The guard: the rules, plus the tool calls that are waiting for the server's answer.
pub struct Guard {
    pub engine: core::Engine,
    /// id of each allowed tool call -> how many answers are still due for it
    waiting: Mutex<HashMap<String, u32>>,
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
        Guard {
            engine: core::Engine::new(rules),
            waiting: Mutex::new(HashMap::new()),
        }
    }

    /// Check one line from the AI app.
    pub fn from_client(&self, line: &str) -> FromClient {
        let Ok(message) = serde_json::from_str::<Value>(line) else {
            // not JSON: the server will reject it, and it can't be a tool call we could check
            return FromClient {
                to_server: Some(line.to_string()),
                to_client: None,
            };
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
        let Ok(message) = serde_json::from_str::<Value>(line) else {
            return line.to_string();
        };
        let out = match message {
            Value::Array(items) => {
                Value::Array(items.into_iter().map(|m| self.clean_message(m)).collect())
            }
            single => self.clean_message(single),
        };
        out.to_string()
    }

    /// Clean one answer to a tool call: hide protected data, hold back banned or tricky text.
    fn clean_message(&self, mut message: Value) -> Value {
        // only answers (no "method") to tool calls we let through
        if message.get("method").is_some() {
            return message;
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
        if !expected && !looks_like_tool_result {
            return message;
        }
        let Some(result) = message.get_mut("result") else {
            return message;
        };
        let rules = &self.engine.rules;
        let mut problem: Option<String> = None;
        clean_strings(result, &mut |text: &mut String| {
            let (hidden, _) = rules.redact(text);
            *text = hidden;
            if problem.is_none() {
                if let Some(found) = rules.check_said(text) {
                    problem = Some(format!("it contained something the rules ban ({found})"));
                } else if let Some(trick) = rules.check_input(text) {
                    problem = Some(format!("it looked like a prompt-injection trick ({trick})"));
                }
            }
        });
        match problem {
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
