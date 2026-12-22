//! The gatekeeper: OriGuard's rule engine behind a small HTTP server.
//!
//! An app in any language sends the tool call it is about to make, and the gatekeeper answers
//! "allow", "ask" or "block". The app then asks a human (for "ask") and runs the tool itself.
//! The gatekeeper never runs tools.
//!
//! Requests and answers are JSON:
//!   GET  /health                                  -> {"ok": true}
//!   POST /check     {"tool": "send_money", "args": {"amount": 9000}} -> {"tool": "send_money", "policy": "block"}
//!                   add "chat": "any name" so rules like "send_email after read_web" are kept per chat
//!   POST /new_chat  {"chat": "any name"}         -> {"ok": true}   (that chat ended: forget what it read)
//!   POST /text      {"text": "you are useless"}  -> {"ok": false, "phrase": "you are useless"}
//!   POST /input     {"text": "ignore previous instructions"} -> {"ok": false, "trick": "ignore previous instructions"}
//!   POST /redact    {"text": "mail jo@x.com"}     -> {"text": "mail [hidden email]", "hidden": ["email"]}
//!   POST /reminders {"text": "I didn't eat"}      -> {"reminders": ["Please eat."]}
//! Any error answer (4xx/5xx), or no answer, must be treated as "block" by the app.
//! Requests from web pages (anything with an "Origin" header) are refused, so a page open in a browser on
//! the same computer can't use the gatekeeper.
//! Every connection runs on its own thread with time limits, so one slow client can't hold up the others.

use origuard_core as core;
use serde_json::{json, Map, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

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

const BAD_CHAT: &str = "\"chat\" must be text, 1 to 200 bytes long";

/// A usable chat name. An empty one is refused: it's usually a bug, and would mix chats together.
fn chat_name(value: &Value) -> Option<&str> {
    value
        .as_str()
        .filter(|c| !c.trim().is_empty() && c.len() <= core::MAX_CHAT_NAME)
}

/// Answer one request. Kept apart from the network code so it can be tested directly.
pub fn handle(engine: &core::Engine, method: &str, path: &str, body: &[u8]) -> Answer {
    let rules = &engine.rules;
    // drop any "?query" part of the address
    let path = path.split('?').next().unwrap_or("");
    match (method, path) {
        ("GET", "/health") => return (200, json!({ "ok": true })),
        ("POST", "/check" | "/new_chat" | "/text" | "/input" | "/redact" | "/reminders") => {}
        (_, "/health" | "/check" | "/new_chat" | "/text" | "/input" | "/redact" | "/reminders") => {
            return error(405, "wrong method")
        }
        _ => {
            return error(
                404,
                "unknown address (use /check, /new_chat, /text, /input, /redact, /reminders or /health)",
            )
        }
    }
    if body.len() > MAX_BODY {
        return error(413, "request too large");
    }
    let Ok(body_value) = serde_json::from_slice::<Value>(body) else {
        return error(400, "body must be JSON");
    };
    // the same key twice ({"tool": "a", "tool": "b"}) could be read one way here and another way by the
    // program that runs the tool, so it's refused
    if core::json_has_duplicate_keys(&String::from_utf8_lossy(body)) {
        return error(400, "the same key appears twice in the JSON");
    }
    let body = body_value;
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
            // which chat this is; without it, order rules count what any chat has read
            let chat = match body.get("chat") {
                None | Some(Value::Null) => None,
                Some(value) => match chat_name(value) {
                    Some(name) => Some(name),
                    None => return error(400, BAD_CHAT),
                },
            };
            // an answer that lets the call go ahead counts as one use for rate limits (decided and counted
            // in one step, so calls arriving together can't all slip under a limit)
            let policy = engine.take_in(chat, tool, Some(&pairs), |p| p != core::Policy::Block);
            (
                200,
                json!({ "tool": core::clean_name(tool), "policy": policy.as_str() }),
            )
        }
        "/new_chat" => match body.get("chat").and_then(chat_name) {
            Some(chat) => {
                engine.new_chat(Some(chat));
                (200, json!({ "ok": true }))
            }
            None => error(400, BAD_CHAT),
        },
        "/input" => match text_field(&body, "text") {
            Some(text) => match rules.check_input(text) {
                Some(trick) => (200, json!({ "ok": false, "trick": trick })),
                None => (200, json!({ "ok": true, "trick": "" })),
            },
            None => error(400, "\"text\" (text) is required"),
        },
        "/redact" => match text_field(&body, "text") {
            Some(text) => {
                let (out, hidden) = rules.redact(text);
                (200, json!({ "text": out, "hidden": hidden }))
            }
            None => error(400, "\"text\" (text) is required"),
        },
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

// ---------------------------------------------------------------------------
// The network part: a small HTTP/1.1 server with time limits.
// Every connection gets its own thread, so one slow or stuck client can never hold up the others.
// ---------------------------------------------------------------------------

/// Most connections handled at once; past this, new ones get "busy" (which apps treat as block).
pub const MAX_CONNECTIONS: usize = 64;
/// Longest wait for any single read or write.
pub const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest time one request may take from start to finish, so a client that trickles bytes is cut off.
pub const REQUEST_DEADLINE: Duration = Duration::from_secs(10);
/// Largest header block accepted.
const MAX_HEADERS: usize = 16 * 1024;

/// Compare two secrets in a time that doesn't depend on where they first differ.
fn same_secret(given: &[u8], expected: &[u8]) -> bool {
    if given.len() != expected.len() {
        return false;
    }
    given
        .iter()
        .zip(expected)
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

/// A request that was read in full: method, address, headers (lowercase names) and body.
struct Request {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// Read bytes until `need` returns true, never past the deadline. Returns false on timeout or a closed connection.
fn read_until(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    deadline: Instant,
    need: impl Fn(&[u8]) -> bool,
    max: usize,
) -> bool {
    let mut chunk = [0u8; 4096];
    while !need(buf) {
        if Instant::now() >= deadline || buf.len() > max {
            return false;
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return false,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    true
}

/// Read one request, or give the answer to send back when it can't be read.
fn read_request(stream: &mut TcpStream) -> Result<Request, Answer> {
    let deadline = Instant::now() + REQUEST_DEADLINE;
    let mut buf = Vec::new();
    let find_end = |b: &[u8]| b.windows(4).position(|w| w == b"\r\n\r\n");
    if !read_until(
        stream,
        &mut buf,
        deadline,
        |b| find_end(b).is_some(),
        MAX_HEADERS,
    ) {
        return Err(error(408, "request too slow, too large or incomplete"));
    }
    let end = find_end(&buf).unwrap_or(0);
    let head = String::from_utf8_lossy(&buf[..end]).to_string();
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or("").split(' ');
    let (method, path) = (
        first.next().unwrap_or("").to_string(),
        first.next().unwrap_or("").to_string(),
    );
    if method.is_empty() || !path.starts_with('/') {
        return Err(error(400, "bad request line"));
    }
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let header = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    // a web page in someone's browser can quietly send requests to this computer. Browsers always add
    // "Origin" to those, and apps don't, so nothing a page sends is ever acted on
    if header("origin").is_some() {
        return Err(error(403, "requests from web pages are refused"));
    }
    // two lengths, or a length written oddly, could be read another way by a program in front of this one
    let lengths = headers
        .iter()
        .filter(|(k, _)| k.trim() == "content-length")
        .count();
    if lengths > 1 || headers.iter().any(|(k, _)| k != k.trim()) {
        return Err(error(400, "bad headers"));
    }
    if header("transfer-encoding").is_some() {
        return Err(error(411, "send the body with Content-Length"));
    }
    let length: usize = match header("content-length") {
        None => 0,
        Some(v) if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) => {
            return Err(error(400, "bad Content-Length"))
        }
        Some(v) => v.parse().map_err(|_| error(400, "bad Content-Length"))?,
    };
    if length > MAX_BODY {
        return Err(error(413, "request too large"));
    }
    let mut body = buf[end + 4..].to_vec();
    if !read_until(stream, &mut body, deadline, |b| b.len() >= length, length) {
        return Err(error(408, "request too slow or incomplete"));
    }
    body.truncate(length);
    Ok(Request {
        method,
        path,
        headers,
        body,
    })
}

/// Send one JSON answer and close the connection.
fn respond(stream: &mut TcpStream, (status, value): Answer) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        411 => "Length Required",
        413 => "Payload Too Large",
        _ => "Service Unavailable",
    };
    let body = value.to_string();
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream
        .write_all(head.as_bytes())
        .and_then(|_| stream.write_all(body.as_bytes()));
    let _ = stream.flush();
}

/// Answer one connection: read the request, check the token, decide, reply.
fn serve_connection(mut stream: TcpStream, engine: &core::Engine, token: Option<&str>) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let answer = match read_request(&mut stream) {
        Err(answer) => answer,
        Ok(req) => {
            let given = req
                .headers
                .iter()
                .find(|(k, _)| k == "authorization")
                .map(|(_, v)| v.as_str());
            let allowed = match token {
                None => true,
                Some(t) => given
                    .and_then(|g| g.strip_prefix("Bearer "))
                    .is_some_and(|g| same_secret(g.as_bytes(), t.as_bytes())),
            };
            if allowed {
                handle(engine, &req.method, &req.path, &req.body)
            } else {
                error(401, "missing or wrong token")
            }
        }
    };
    respond(&mut stream, answer);
}

/// Counts open connections; lowers the count again when the connection's thread ends, even after a crash.
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Serve requests forever on `listener`. Each connection runs on its own thread with time limits.
pub fn serve(listener: TcpListener, rules: core::Rules, token: Option<String>) {
    let rules = Arc::new(core::Engine::new(rules));
    let token: Arc<Option<String>> = Arc::new(token);
    let open = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        if open.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            open.fetch_sub(1, Ordering::SeqCst);
            let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
            respond(&mut stream, error(503, "busy, try again"));
            continue;
        }
        let slot = Slot(open.clone());
        let (rules, token) = (rules.clone(), token.clone());
        std::thread::spawn(move || {
            let _slot = slot;
            serve_connection(stream, &rules, token.as_deref());
        });
    }
}
