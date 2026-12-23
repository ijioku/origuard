// LEARNING COPY of gatekeeper/src/lib.rs. Each "// ^" line explains the code line just above it.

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
//!   POST /input     {"text": "ignore previous instructions"} -> {"ok": false, "trick": "ignore previous instructions"}
//!   POST /redact    {"text": "mail jo@x.com"}     -> {"text": "mail [hidden email]", "hidden": ["email"]}
//!   POST /reminders {"text": "I didn't eat"}      -> {"reminders": ["Please eat."]}
//! Any error answer (4xx/5xx), or no answer, must be treated as "block" by the app.
//! Every connection runs on its own thread with time limits, so one slow client can't hold up the others.

use origuard_core as core;
// ^ Use the engine under the short name "core".
use serde_json::{json, Map, Value};
// ^ serde_json = a popular toolkit for reading and writing JSON. json! builds JSON quickly; Map is a JSON object; Value is any JSON value.
use std::io::{Read, Write};
// ^ Read and Write = the abilities to read from and write to a connection.
use std::net::{TcpListener, TcpStream};
// ^ TcpListener (waits for connections) and TcpStream (one open connection, like one phone call).
use std::sync::atomic::{AtomicUsize, Ordering};
// ^ A counter that many threads can change safely at once ("atomic" = can't be half-done).
use std::sync::Arc;
// ^ Arc = a shared box many threads can hold at once (it counts its holders and is thrown away when the last one lets go).
use std::time::{Duration, Instant};
// ^ Duration (a length of time) and Instant (a moment in time).

/// Largest request body accepted, so a huge request can't use up memory.
pub const MAX_BODY: usize = 1024 * 1024;
// ^ 1 MB: the biggest request body accepted (1024 x 1024 bytes).

/// One answer: an HTTP status code and a JSON body.
pub type Answer = (u16, Value);
// ^ An Answer is a pair: (status number like 200 or 404, a JSON body).

fn error(status: u16, message: &str) -> Answer {
// ^ Build an error answer.
    (status, json!({ "error": message, "policy": "block" }))
    // ^ the status, and a JSON body that also says "block" (so a careless app still blocks)
}
// ^ End of this block.

/// An argument value as text, the way the engine compares it: strings as they are, everything else as JSON.
fn as_text(value: &Value) -> String {
// ^ Turn a JSON value into text for the engine.
    match value {
    // ^ Which kind of value?
        Value::String(s) => s.clone(),
        // ^ text stays as it is
        other => other.to_string(),
        // ^ anything else (numbers, lists, objects) is written as JSON text
    }
    // ^ End of this block.
}
// ^ End of this block.

/// Read a required text field from a JSON body.
fn text_field<'a>(body: &'a Value, name: &str) -> Option<&'a str> {
// ^ Get a text field from a JSON body, e.g. body["tool"].
    body.get(name).and_then(Value::as_str)
    // ^ look it up, and keep it only if it's text
}
// ^ End of this block.

/// Answer one request. Kept apart from the network code so it can be tested directly.
pub fn handle(engine: &core::Engine, method: &str, path: &str, body: &[u8]) -> Answer {
// ^ THE MAIN WORK: answer one request (method like GET/POST, path like /check, and the raw body).
    let rules = &engine.rules;
    // ^ a short name for the rules
    // drop any "?query" part of the address
    let path = path.split('?').next().unwrap_or("");
    // ^ cut off anything after "?"
    match (method, path) {
    // ^ which method and path?
        ("GET", "/health") => return (200, json!({ "ok": true })),
        // ^ GET /health: answer "ok" straight away (a quick "are you alive?" check)
        ("POST", "/check" | "/text" | "/input" | "/redact" | "/reminders") => {}
        // ^ POST to one of the five real addresses: carry on below
        (_, "/health" | "/check" | "/text" | "/input" | "/redact" | "/reminders") => {
        // ^ a real address but the wrong method:
            return error(405, "wrong method")
            // ^ error 405
        }
        // ^ End of this block.
        _ => {
        // ^ anything else:
            return error(
            // ^ error 404...
                404,
                // ^ (the status)
                "unknown address (use /check, /text, /input, /redact, /reminders or /health)",
                // ^ (the message)
            )
            // ^ End of this block.
        }
        // ^ End of this block.
    }
    // ^ End of this block.
    if body.len() > MAX_BODY {
    // ^ body too big?
        return error(413, "request too large");
        // ^ error 413
    }
    // ^ End of this block.
    let Ok(body_value) = serde_json::from_slice::<Value>(body) else {
    // ^ read the body as JSON, or else...
        return error(400, "body must be JSON");
        // ^ error 400
    };
    // ^ End of this block.
    // the same key twice ({"tool": "a", "tool": "b"}) could be read one way here and another way by the
    // program that runs the tool, so it's refused
    if core::json_has_duplicate_keys(&String::from_utf8_lossy(body)) {
    // ^ the same key written twice?
        return error(400, "the same key appears twice in the JSON");
        // ^ refuse (error 400)
    }
    // ^ End of this block.
    let body = body_value;
    // ^ use the JSON value from now on
    match path {
    // ^ which address?
        "/check" => {
        // ^ /check: may this tool run?
            let Some(tool) = text_field(&body, "tool") else {
            // ^ get "tool", or else...
                return error(400, "\"tool\" (text) is required");
                // ^ error 400
            };
            // ^ End of this block.
            // "args" is optional; when given it must be an object of named arguments
            let empty = Map::new();
            // ^ an empty object, in case no args were sent
            let args = match body.get("args") {
            // ^ look at "args":
                None | Some(Value::Null) => &empty,
                // ^ missing or null: use the empty object
                Some(Value::Object(map)) => map,
                // ^ an object: use it
                Some(_) => return error(400, "\"args\" must be an object of named arguments"),
                // ^ anything else: error
            };
            // ^ End of this block.
            let pairs: Vec<(String, String)> =
            // ^ turn each argument into a (name, text) pair...
                args.iter().map(|(k, v)| (k.clone(), as_text(v))).collect();
                // ^ (the conversion)
            // an answer that lets the call go ahead counts as one use for rate limits (decided and counted
            // in one step, so calls arriving together can't all slip under a limit)
            let policy = engine.take(tool, Some(&pairs), |p| p != core::Policy::Block);
            // ^ decide AND count a use in one step (counted unless blocked)
            (
            // ^ answer:
                200,
                // ^ status 200 (OK)
                json!({ "tool": core::clean_name(tool), "policy": policy.as_str() }),
                // ^ the tidied tool name and the policy
            )
            // ^ End of this block.
        }
        // ^ End of this block.
        "/input" => match text_field(&body, "text") {
        // ^ /input: is this incoming text a trick? (needs "text")
            Some(text) => match rules.check_input(text) {
            // ^ text given: check it
                Some(trick) => (200, json!({ "ok": false, "trick": trick })),
                // ^ a trick: say so
                None => (200, json!({ "ok": true, "trick": "" })),
                // ^ no trick: ok
            },
            // ^ End of this block.
            None => error(400, "\"text\" (text) is required"),
            // ^ no text: error
        },
        // ^ End of this block.
        "/redact" => match text_field(&body, "text") {
        // ^ /redact: hide private data
            Some(text) => {
            // ^ text given:
                let (out, hidden) = rules.redact(text);
                // ^ hide the data
                (200, json!({ "text": out, "hidden": hidden }))
                // ^ answer with the new text and what was hidden
            }
            // ^ End of this block.
            None => error(400, "\"text\" (text) is required"),
            // ^ no text: error
        },
        // ^ End of this block.
        "/text" => match text_field(&body, "text") {
        // ^ /text: may the AI send this reply?
            Some(text) => match rules.check_text(text) {
            // ^ text given: check it
                Some(phrase) => (200, json!({ "ok": false, "phrase": phrase })),
                // ^ banned: say what
                None => (200, json!({ "ok": true, "phrase": "" })),
                // ^ fine: ok
            },
            // ^ End of this block.
            None => error(400, "\"text\" (text) is required"),
            // ^ no text: error
        },
        // ^ End of this block.
        _ => match text_field(&body, "text") {
        // ^ the only one left: /reminders
            Some(text) => (200, json!({ "reminders": rules.reminders(text) })),
            // ^ text given: answer with the reminders
            None => error(400, "\"text\" (text) is required"),
            // ^ no text: error
        },
        // ^ End of this block.
    }
    // ^ End of this block.
}
// ^ End of this block.

// ---------------------------------------------------------------------------
// The network part: a small HTTP/1.1 server with time limits.
// Every connection gets its own thread, so one slow or stuck client can never hold up the others.
// ---------------------------------------------------------------------------

/// Most connections handled at once; past this, new ones get "busy" (which apps treat as block).
pub const MAX_CONNECTIONS: usize = 64;
// ^ At most 64 connections at once (like 64 seats in a waiting room).
/// Longest wait for any single read or write.
pub const IO_TIMEOUT: Duration = Duration::from_secs(5);
// ^ Wait at most 5 seconds for any single read or write.
/// Longest time one request may take from start to finish, so a client that trickles bytes is cut off.
pub const REQUEST_DEADLINE: Duration = Duration::from_secs(10);
// ^ One whole request may take at most 10 seconds.
/// Largest header block accepted.
const MAX_HEADERS: usize = 16 * 1024;
// ^ Headers may be at most 16 KB.

/// Compare two secrets in a time that doesn't depend on where they first differ.
fn same_secret(given: &[u8], expected: &[u8]) -> bool {
// ^ Compare a given password with the real one in a way that always takes the same time, so an attacker can't guess it letter by letter by timing.
    if given.len() != expected.len() {
    // ^ different lengths?
        return false;
        // ^ not the same
    }
    // ^ End of this block.
    given
    // ^ otherwise go through...
        .iter()
        // ^ (the given bytes)
        .zip(expected)
        // ^ (paired with the real ones)
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        // ^ combine every difference into one number (^ marks differences, | collects them), without stopping early
        == 0
        // ^ same only if no differences at all
}
// ^ End of this block.

/// A request that was read in full: method, address, headers (lowercase names) and body.
struct Request {
// ^ One request, once read: like a parcel unpacked into its parts.
    method: String,
    // ^ GET or POST
    path: String,
    // ^ the address, e.g. /check
    headers: Vec<(String, String)>,
    // ^ the headers (extra info lines), names in lowercase
    body: Vec<u8>,
    // ^ the body bytes
}
// ^ End of this block.

/// Read bytes until `need` returns true, never past the deadline. Returns false on timeout or a closed connection.
fn read_until(
// ^ Keep reading bytes until "need" says enough, or time runs out.
    stream: &mut TcpStream,
    // ^ the connection
    buf: &mut Vec<u8>,
    // ^ the bytes read so far
    deadline: Instant,
    // ^ the moment we must stop
    need: impl Fn(&[u8]) -> bool,
    // ^ a test: "do we have enough yet?"
    max: usize,
    // ^ the most bytes allowed
) -> bool {
// ^ gives back true if we got enough
    let mut chunk = [0u8; 4096];
    // ^ a 4 KB scoop for reading
    while !need(buf) {
    // ^ while we don't have enough:
        if Instant::now() >= deadline || buf.len() > max {
        // ^ out of time, or too much data?
            return false;
            // ^ give up
        }
        // ^ End of this block.
        match stream.read(&mut chunk) {
        // ^ read a scoop:
            Ok(0) | Err(_) => return false,
            // ^ nothing (connection closed) or an error: give up
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            // ^ got n bytes: add them
        }
        // ^ End of this block.
    }
    // ^ End of this block.
    true
    // ^ got enough
}
// ^ End of this block.

/// Read one request, or give the answer to send back when it can't be read.
fn read_request(stream: &mut TcpStream) -> Result<Request, Answer> {
// ^ Read one full request, or the error answer to send back.
    let deadline = Instant::now() + REQUEST_DEADLINE;
    // ^ The deadline: now + 10 seconds.
    let mut buf = Vec::new();
    // ^ The bytes read.
    let find_end = |b: &[u8]| b.windows(4).position(|w| w == b"\r\n\r\n");
    // ^ Helper: where is the blank line (\r\n\r\n) that ends the headers?
    if !read_until(
    // ^ read until the blank line appears...
        stream,
        // ^ (from the connection)
        &mut buf,
        // ^ (into buf)
        deadline,
        // ^ (before the deadline)
        |b| find_end(b).is_some(),
        // ^ (the test)
        MAX_HEADERS,
        // ^ (at most 16 KB)
    ) {
        return Err(error(408, "request too slow, too large or incomplete"));
        // ^ if that fails: error 408 (too slow)
    }
    // ^ End of this block.
    let end = find_end(&buf).unwrap_or(0);
    // ^ where the headers end
    let head = String::from_utf8_lossy(&buf[..end]).to_string();
    // ^ the headers as text
    let mut lines = head.split("\r\n");
    // ^ cut into lines
    let mut first = lines.next().unwrap_or("").split(' ');
    // ^ the first line, cut at spaces ("POST /check HTTP/1.1")
    let (method, path) = (
    // ^ take the method and the path:
        first.next().unwrap_or("").to_string(),
        // ^ (method)
        first.next().unwrap_or("").to_string(),
        // ^ (path)
    );
    // ^ End of this block.
    if method.is_empty() || !path.starts_with('/') {
    // ^ no method, or a path not starting with "/"?
        return Err(error(400, "bad request line"));
        // ^ error 400
    }
    // ^ End of this block.
    let headers: Vec<(String, String)> = lines
    // ^ the other lines as (name, value) headers:
        .filter_map(|l| l.split_once(':'))
        // ^ (cut each at the first ":")
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        // ^ (trim, lowercase the name)
        .collect();
        // ^ (gather)
    let header = |name: &str| {
    // ^ Helper: find a header's value by name.
        headers
        // ^ (walk the headers)
            .iter()
            // ^ (one by one)
            .find(|(k, _)| k == name)
            // ^ (find the name)
            .map(|(_, v)| v.as_str())
            // ^ (take its value)
    };
    // ^ End of this block.
    if header("transfer-encoding").is_some() {
    // ^ "chunked" sending (Transfer-Encoding)? Not supported: a classic place for tricks.
        return Err(error(411, "send the body with Content-Length"));
        // ^ error 411
    }
    // ^ End of this block.
    let length: usize = match header("content-length") {
    // ^ the body length from Content-Length:
        None => 0,
        // ^ none: 0
        Some(v) => v.parse().map_err(|_| error(400, "bad Content-Length"))?,
        // ^ a number, or error 400
    };
    // ^ End of this block.
    if length > MAX_BODY {
    // ^ too big?
        return Err(error(413, "request too large"));
        // ^ error 413
    }
    // ^ End of this block.
    let mut body = buf[end + 4..].to_vec();
    // ^ bytes after the headers that were already read
    if !read_until(stream, &mut body, deadline, |b| b.len() >= length, length) {
    // ^ read until the whole body is in, or else...
        return Err(error(408, "request too slow or incomplete"));
        // ^ error 408
    }
    // ^ End of this block.
    body.truncate(length);
    // ^ cut off anything extra
    Ok(Request {
    // ^ success: the unpacked request
        method,
        // ^ (method)
        path,
        // ^ (path)
        headers,
        // ^ (headers)
        body,
        // ^ (body)
    })
    // ^ End of this block.
}
// ^ End of this block.

/// Send one JSON answer and close the connection.
fn respond(stream: &mut TcpStream, (status, value): Answer) {
// ^ Send one answer and close.
    let reason = match status {
    // ^ the status's standard word:
        200 => "OK",
        // ^ (200)
        400 => "Bad Request",
        // ^ (400)
        401 => "Unauthorized",
        // ^ (401)
        404 => "Not Found",
        // ^ (404)
        405 => "Method Not Allowed",
        // ^ (405)
        408 => "Request Timeout",
        // ^ (408)
        411 => "Length Required",
        // ^ (411)
        413 => "Payload Too Large",
        // ^ (413)
        _ => "Service Unavailable",
        // ^ (anything else, e.g. 503)
    };
    // ^ End of this block.
    let body = value.to_string();
    // ^ the JSON body as text
    let head = format!(
    // ^ the HTTP header block:
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        // ^ status line, content type, length, "close after this"
        body.len()
        // ^ (the body's length)
    );
    // ^ End of this block.
    let _ = stream
    // ^ send the header... (let _ = "ignore any error": the client may be gone)
        .write_all(head.as_bytes())
        // ^ (as bytes)
        .and_then(|_| stream.write_all(body.as_bytes()));
        // ^ ...then the body
    let _ = stream.flush();
    // ^ push it out now
}
// ^ End of this block.

/// Answer one connection: read the request, check the token, decide, reply.
fn serve_connection(mut stream: TcpStream, engine: &core::Engine, token: Option<&str>) {
// ^ Handle one connection from start to end.
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    // ^ set the 5-second read limit
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    // ^ set the 5-second write limit
    let answer = match read_request(&mut stream) {
    // ^ try to read the request:
        Err(answer) => answer,
        // ^ couldn't: use the error answer
        Ok(req) => {
        // ^ read fine:
            let given = req
            // ^ the Authorization header, if any:
                .headers
                // ^ (the headers)
                .iter()
                // ^ (walked)
                .find(|(k, _)| k == "authorization")
                // ^ (find "authorization")
                .map(|(_, v)| v.as_str());
                // ^ (take its value)
            let allowed = match token {
            // ^ is the caller allowed?
                None => true,
                // ^ no password set: yes
                Some(t) => given
                // ^ a password set: the header must be "Bearer <token>"...
                    .and_then(|g| g.strip_prefix("Bearer "))
                    // ^ (cut "Bearer ")
                    .is_some_and(|g| same_secret(g.as_bytes(), t.as_bytes())),
                    // ^ ...and match the real one (timing-safe)
            };
            // ^ End of this block.
            if allowed {
            // ^ allowed?
                handle(engine, &req.method, &req.path, &req.body)
                // ^ answer the request
            } else {
            // ^ Otherwise (if the test above was false), do this instead:
                error(401, "missing or wrong token")
                // ^ error 401
            }
            // ^ End of this block.
        }
        // ^ End of this block.
    };
    // ^ End of this block.
    respond(&mut stream, answer);
    // ^ send the answer
}
// ^ End of this block.

/// Counts open connections; lowers the count again when the connection's thread ends, even after a crash.
struct Slot(Arc<AtomicUsize>);
// ^ Slot: a ticket for one seat in the waiting room. (A "tuple struct": one field, used as .0)

impl Drop for Slot {
// ^ Drop = what happens when a value is thrown away (here: when a connection's thread ends).
    fn drop(&mut self) {
    // ^ when the ticket is thrown away...
        self.0.fetch_sub(1, Ordering::SeqCst);
        // ^ ...free the seat (count down by 1)
    }
    // ^ End of this block.
}
// ^ End of this block.

/// Serve requests forever on `listener`. Each connection runs on its own thread with time limits.
pub fn serve(listener: TcpListener, rules: core::Rules, token: Option<String>) {
// ^ Serve forever.
    let rules = Arc::new(core::Engine::new(rules));
    // ^ the engine in a shared box (all threads read the same rules)
    let token: Arc<Option<String>> = Arc::new(token);
    // ^ the password in a shared box
    let open = Arc::new(AtomicUsize::new(0));
    // ^ the open-connection counter, starting at 0
    for stream in listener.incoming() {
    // ^ for each new connection:
        let Ok(mut stream) = stream else { continue };
        // ^ take it, or skip a failed one
        if open.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
        // ^ count it; were all 64 seats already taken?
            open.fetch_sub(1, Ordering::SeqCst);
            // ^ undo the count
            let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
            // ^ set a write time limit
            respond(&mut stream, error(503, "busy, try again"));
            // ^ answer "busy" (503)
            continue;
            // ^ next connection
        }
        // ^ End of this block.
        let slot = Slot(open.clone());
        // ^ give this connection a seat ticket
        let (rules, token) = (rules.clone(), token.clone());
        // ^ copies of the shared boxes for its thread
        std::thread::spawn(move || {
        // ^ start a new thread for it ("move" = the thread takes these values with it)
            let _slot = slot;
            // ^ hold the ticket for the thread's whole life
            serve_connection(stream, &rules, token.as_deref());
            // ^ answer the connection
        });
        // ^ End of this block.
    }
    // ^ End of this block.
}
// ^ End of this block.
