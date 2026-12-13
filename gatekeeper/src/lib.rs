//! The gatekeeper: OriGuard's rule engine behind a small HTTP server.
//!
//! An app in any language sends the tool call it is about to make, and the gatekeeper answers
//! "allow", "ask" or "block". The app then asks a human (for "ask") and runs the tool itself.
//! The gatekeeper never runs tools.
//!
//! Requests and answers are JSON:
//!   GET  /health                                  -> {"ok": true}
//!   POST /check     {"tool": "send_money", "args": {"amount": 9000}} -> {"tool": "send_money", "policy": "block"}
//!   POST /text      {"text": "you are useless"}  -> {"ok": false, "phrase": "you are useless"}
//!   POST /reminders {"text": "I didn't eat"}      -> {"reminders": ["Please eat."]}
//! Any error answer (4xx/5xx) must be treated as "block" by the app.

use origuard_core as core;
use serde_json::{json, Map, Value};

/// Largest request body accepted, so a huge request can't use up memory.
pub const MAX_BODY: usize = 1024 * 1024;

/// One answer: an HTTP status code and a JSON body.
pub type Answer = (u16, Value);

fn error(status: u16, message: &str) -> Answer {
    (status, json!({ "error": message, "policy": "block" }))
}

/// An argument value as text, the way the engine compares it: strings as they are, everything else as JSON.
fn as_text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Read a required text field from a JSON body.
fn text_field<'a>(body: &'a Value, name: &str) -> Option<&'a str> {
    body.get(name).and_then(Value::as_str)
}

/// Answer one request. Kept apart from the network code so it can be tested directly.
pub fn handle(rules: &core::Rules, method: &str, path: &str, body: &[u8]) -> Answer {
    // drop any "?query" part of the address
    let path = path.split('?').next().unwrap_or("");
    match (method, path) {
        ("GET", "/health") => return (200, json!({ "ok": true })),
        ("POST", "/check" | "/text" | "/reminders") => {}
        (_, "/health" | "/check" | "/text" | "/reminders") => return error(405, "wrong method"),
        _ => {
            return error(
                404,
                "unknown address (use /check, /text, /reminders or /health)",
            )
        }
    }
    if body.len() > MAX_BODY {
        return error(413, "request too large");
    }
    let Ok(body) = serde_json::from_slice::<Value>(body) else {
        return error(400, "body must be JSON");
    };
    match path {
        "/check" => {
            let Some(tool) = text_field(&body, "tool") else {
                return error(400, "\"tool\" (text) is required");
            };
            // "args" is optional; when given it must be an object of named arguments
            let empty = Map::new();
            let args = match body.get("args") {
                None | Some(Value::Null) => &empty,
                Some(Value::Object(map)) => map,
                Some(_) => return error(400, "\"args\" must be an object of named arguments"),
            };
            let pairs: Vec<(String, String)> =
                args.iter().map(|(k, v)| (k.clone(), as_text(v))).collect();
            let policy = rules.policy_for_call(tool, &pairs);
            (
                200,
                json!({ "tool": core::clean_name(tool), "policy": policy.as_str() }),
            )
        }
        "/text" => match text_field(&body, "text") {
            Some(text) => match rules.check_text(text) {
                Some(phrase) => (200, json!({ "ok": false, "phrase": phrase })),
                None => (200, json!({ "ok": true, "phrase": "" })),
            },
            None => error(400, "\"text\" (text) is required"),
        },
        _ => match text_field(&body, "text") {
            Some(text) => (200, json!({ "reminders": rules.reminders(text) })),
            None => error(400, "\"text\" (text) is required"),
        },
    }
}
