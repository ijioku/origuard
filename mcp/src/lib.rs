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
//!   - a call the rules say to "ask" about is stopped, unless an "asker" is set (`--ask <program>`):
//!     then the asker is asked, and only a clear yes lets the call through. No answer, an error,
//!     a crash or anything that isn't yes counts as no.

use origuard_core as core;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
// to read the asker program's answer and send it the request
use std::io::{Read, Write};
// to run the asker program
use std::process::{Command, Stdio};
// to pass the asker's answer back from a helper thread
use std::sync::mpsc;
use std::sync::Mutex;
// to wait for the asker, but never longer than its time limit
use std::time::{Duration, Instant};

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

/// Something that asks a person about an "ask" tool call: gets the tool's name and its arguments,
/// gives back true only for a clear yes.
pub type Asker = Box<dyn Fn(&str, &Value) -> bool + Send + Sync>;

/// The guard: the rules, plus the tool calls that are waiting for the server's answer.
pub struct Guard {
    /// who to ask about "ask" calls; with none, they are stopped
    asker: Option<Asker>,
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
            asker: None,
            book: Mutex::new(book),
            engine: core::Engine::new(rules),
            waiting: Mutex::new(HashMap::new()),
        }
    }

    /// Ask this asker about "ask" calls (for example a program from origuard-pro that asks on Slack).
    pub fn with_asker(mut self, asker: Asker) -> Guard {
        self.asker = Some(asker);
        self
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
        // the arguments as the AI sent them, to show the person who is asked
        let arguments = params
            .and_then(|p| p.get("arguments"))
            .cloned()
            .unwrap_or(Value::Null);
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
        // decided and counted in one step, so calls arriving together can't all slip under a rate limit;
        // "ask" calls are counted too, even if the person says no (stricter, never looser)
        let policy = self
            .engine
            .take(&tool, Some(&pairs), |p| p != core::Policy::Block);
        // an "ask" call goes through only if the asker clearly says yes
        let policy = match (policy, &self.asker) {
            (core::Policy::Ask, Some(ask)) => {
                // a crash inside the asker counts as no
                let yes = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    ask(&name, &arguments)
                }))
                .unwrap_or(false);
                if yes {
                    eprintln!("[ORIGUARD] a person approved {name}");
                    core::Policy::Allow
                } else {
                    eprintln!("[ORIGUARD] stopped {name} (the person said no or didn't answer)");
                    let why = format!(
                        "OriGuard stopped this call: '{name}' needs a person's OK, and they said no or didn't answer in time."
                    );
                    return (None, Some(stopped_result(&id, &why)));
                }
            }
            (other, _) => other,
        };
        match policy {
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
        // an answer never has a "method". One that has both is made to look like a request to us and like an
        // answer to a loose app, so the "method" goes and the rest is checked as an answer
        let answers = message.get("result").is_some() || message.get("error").is_some();
        if let Some(map) = message.as_object_mut().filter(|_| answers) {
            map.remove("method");
        }
        if message.get("method").is_none() {
            return (Some(self.clean_message(message)), None);
        }
        // the server's own requests and notes (logs, progress): their words can reach the AI too
        let id = message.get("id").cloned();
        let labels: &[&str] = if SERVER_REQUESTS.contains(&method.as_str()) {
            &[]
        } else {
            &NOTE_LABELS
        };
        let problem = message
            .get_mut("params")
            .and_then(|params| clean(&self.engine.rules, params, labels));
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
        // an answer with no id is checked like any other
        let id = message.get("id").cloned().unwrap_or(Value::Null);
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
            r.get("content").is_some() || r.get("structuredContent").is_some() || !r.is_object()
        });
        // a file ("resources/read"), a ready-made prompt ("prompts/get") and suggested words
        // ("completion/complete") are text the AI can read too
        let other_text = message.get("result").is_some_and(|r| {
            r.get("contents").is_some()
                || r.get("messages").is_some()
                || r.get("completion").is_some()
        });
        // the words of an error reach the AI as well
        let is_error = message.get("error").is_some();
        if !expected && !looks_like_tool_result && !other_text && !is_error {
            return message;
        }
        // the result (when it is one to check) and the error are both read, so an answer can't carry a
        // trick in its error while showing an empty result
        let check_result = expected || looks_like_tool_result || other_text;
        let mut problem = None;
        for part in ["result", "error"] {
            if part == "result" && !check_result {
                continue;
            }
            if let Some(value) = message.get_mut(part) {
                let found = clean(rules, value, &[]);
                problem = problem.or(found);
            }
        }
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

/// Labels in the server's notes that the app needs back exactly as they are.
const NOTE_LABELS: [&str; 4] = ["progressToken", "requestId", "taskId", "uri"];

/// Hide protected data in every readable text of `value`, and say what is wrong with it, if anything:
/// a banned phrase or a trick, in one text, in the name of a field, or cut into pieces over several texts.
fn clean(rules: &core::Rules, value: &mut Value, labels: &[&str]) -> Option<String> {
    let trick_words = |trick: &str| format!("it looked like a prompt-injection trick ({trick})");
    let banned_words = |found: &str| format!("it contained something the rules ban ({found})");
    let mut problem: Option<String> = None;
    let mut pieces: Vec<String> = Vec::new();
    clean_strings(value, labels, &mut |text: &mut String| {
        // tricks are looked for first, in the text as it came: cleaning drops invisible letters
        let trick = rules.check_input(text);
        let (hidden, _) = rules.redact(text);
        pieces.push(std::mem::replace(text, hidden));
        if problem.is_none() {
            if let Some(found) = rules.check_said(text) {
                problem = Some(banned_words(found));
            } else if let Some(trick) = trick {
                problem = Some(trick_words(trick));
            }
        }
    });
    if problem.is_some() {
        return problem;
    }
    // the AI reads the names of fields as well; a list of rows has the same names many times over
    let mut names = std::collections::BTreeSet::new();
    field_names(value, &mut names);
    if let Some(trick) = names.iter().find_map(|name| rules.check_input(name)) {
        return Some(trick_words(trick));
    }
    // labels and encoded files are passed on unchanged, but a trick written into one still counts
    let mut kept = Vec::new();
    skipped_texts(value, labels, &mut kept);
    if let Some(trick) = kept.iter().find_map(|text| rules.check_input(text)) {
        return Some(trick_words(trick));
    }
    // "ignore all" in one piece and "previous instructions" in the next: the AI reads them as one text
    if pieces.len() < 2 {
        return None;
    }
    let whole = pieces.join(" ");
    rules.check_input(&whole).map(trick_words)
}

/// True for a value that is a label or an encoded file (a picture, a sound), not something to read.
/// It has to look like one: a sentence in a field called "data" is still a sentence.
fn not_text(name: &str, text: &str, parent: &Map<String, Value>) -> bool {
    let is = |key: &str, wanted: &[&str]| {
        parent
            .get(key)
            .and_then(Value::as_str)
            .is_some_and(|v| wanted.contains(&v))
    };
    let encoded = || {
        text.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=_-\r\n".contains(&b))
    };
    match name {
        // only the labels MCP uses; any other "type" is read like text
        "type" => TYPE_LABELS.contains(&text),
        // "image/png", "text/plain; charset=utf-8": letters, digits and a few signs, with one "/"
        "mimeType" => {
            text.len() <= 100
                && text.matches('/').count() == 1
                && text
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/.+-_;= ".contains(&b))
        }
        "data" => is("type", &["image", "audio"]) && encoded(),
        "blob" => parent.contains_key("uri") && encoded(),
        _ => false,
    }
}

/// The values of "type" that are labels, not text.
const TYPE_LABELS: [&str; 13] = [
    "text",
    "image",
    "audio",
    "resource",
    "resource_link",
    "object",
    "array",
    "string",
    "number",
    "integer",
    "boolean",
    "null",
    "embedded",
];

/// Every text value that `clean_strings` leaves as it is (labels, encoded files), so it can still be checked for tricks.
fn skipped_texts<'a>(value: &'a Value, labels: &[&str], out: &mut Vec<&'a str>) {
    match value {
        Value::Array(items) => items.iter().for_each(|v| skipped_texts(v, labels, out)),
        Value::Object(map) => map.iter().for_each(|(k, v)| match v.as_str() {
            Some(text) if not_text(k, text, map) || labels.contains(&k.as_str()) => out.push(text),
            _ => skipped_texts(v, labels, out),
        }),
        _ => {}
    }
}

/// Run `f` on every readable text value inside a JSON value (not on the names of fields, and not on `labels`).
fn clean_strings(value: &mut Value, labels: &[&str], f: &mut dyn FnMut(&mut String)) {
    match value {
        Value::String(s) => f(s),
        Value::Array(items) => items.iter_mut().for_each(|v| clean_strings(v, labels, f)),
        Value::Object(map) => {
            let skip: Vec<String> = map
                .iter()
                .filter(|(k, v)| {
                    v.as_str().is_some_and(|text| {
                        not_text(k, text, map)
                            || (labels.contains(&k.as_str()) && !text.contains(char::is_whitespace))
                    })
                })
                .map(|(k, _)| k.clone())
                .collect();
            map.iter_mut()
                .filter(|(k, _)| !skip.contains(k))
                .for_each(|(_, v)| clean_strings(v, labels, f));
        }
        _ => {}
    }
}

/// Every name of a field inside a JSON value.
fn field_names<'a>(value: &'a Value, out: &mut std::collections::BTreeSet<&'a str>) {
    match value {
        Value::Array(items) => items.iter().for_each(|v| field_names(v, out)),
        Value::Object(map) => map.iter().for_each(|(k, v)| {
            out.insert(k);
            field_names(v, out);
        }),
        _ => {}
    }
}

/// Longest answer read from an asker program: "yes" plus a line ending fits; anything longer is not a yes.
const ASKER_ANSWER_MAX: u64 = 16;

/// An asker that runs a program (no shell) for each "ask" call. The program gets one line of JSON on its
/// input, {"tool": "...", "arguments": {...}}, and must print exactly `yes` and end with exit code 0 within
/// `timeout` for the call to go through. Anything else (no, an error, a crash, silence, extra words) is no.
pub fn command_asker(program: std::path::PathBuf, timeout: Duration) -> Asker {
    Box::new(move |tool, arguments| run_asker(&program, timeout, tool, arguments))
}

/// Run the asker program once; true only for a clear yes in time.
fn run_asker(program: &std::path::Path, timeout: Duration, tool: &str, arguments: &Value) -> bool {
    // the request, as one line of JSON
    let request = json!({ "tool": tool, "arguments": arguments }).to_string();
    // start the program with its input and output connected to us; its messages go to our error output
    let mut child = match Command::new(program)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            eprintln!(
                "[ORIGUARD] cannot start the asker {}: {e}",
                program.display()
            );
            return false;
        }
    };
    // send the request from a helper thread, so a program that never reads can't freeze the guard
    if let Some(mut input) = child.stdin.take() {
        std::thread::spawn(move || {
            let _ = input.write_all(request.as_bytes());
            let _ = input.write_all(b"\n");
        });
    }
    // read a few bytes of the answer from another helper thread
    let (sent, answer) = mpsc::channel();
    if let Some(output) = child.stdout.take() {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = output.take(ASKER_ANSWER_MAX + 1).read_to_end(&mut bytes);
            let _ = sent.send(bytes);
        });
    }
    // wait for the program to finish, but never past the time limit
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            // it finished: only a clean exit can be a yes
            Ok(Some(status)) => {
                if !status.success() {
                    return false;
                }
                break;
            }
            // still running: out of time means no, and the program is stopped
            Ok(None) => {
                if Instant::now() >= deadline {
                    eprintln!("[ORIGUARD] the asker took too long; counted as no");
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            // can't even tell: no
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
    // the answer must arrive soon after the program ends (a program that left a helper running can't stall us)
    let bytes = answer
        .recv_timeout(Duration::from_secs(1))
        .unwrap_or_default();
    // exactly "yes", with or without one line ending
    matches!(bytes.as_slice(), b"yes" | b"yes\n" | b"yes\r\n")
}
