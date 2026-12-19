// LEARNING COPY of gatekeeper/tests/server.rs. Each "// ^" line explains the code line just above it.

// Tests for the gatekeeper: the answers themselves, then the real server over the network.
// ^ A note: these tests check the gatekeeper web server. First its answers alone, then the real server over the network.
use origuard_gatekeeper::handle;
// ^ Bring in "handle", the function that answers one request.
use serde_json::{json, Value};
// ^ Bring in JSON tools.
use std::io::{BufRead, BufReader, Read, Write};
// ^ Bring in reading and writing tools.
use std::net::TcpStream;
// ^ TcpStream = a network connection (like a phone call to the server).
use std::process::{Child, Command, Stdio};
// ^ Child = a running program we started. Command = how to start one. Stdio = its input/output pipes.

const RULES: &str =
// ^ RULES = the test rules. Next: allow small payments, block over 5000 (the "\" at the line end carries the text on to the next line)...
    "never_do: send_money = allow\nnever_do: send_money where amount > 5000 = block\n\
never_do: send_email = ask\nnever_say: you are useless\nwhen: didn't eat = remind \"Please eat.\"\nprotect: emails\nprotect: injection";
// ^ ...ask before emails, ban a phrase, a reminder about eating, hide emails and catch tricks.

fn rules() -> origuard_core::Engine {
// ^ A helper: build a fresh engine from RULES.
    origuard_core::Engine::new(origuard_core::parse_rules(RULES, "t").unwrap())
    // ^ Read the rules (they must be fine) and wrap them in an Engine.
}
// ^ End of this block.

fn post(path: &str, body: Value) -> (u16, Value) {
// ^ A helper: send a POST request with a JSON body. Gives back (status number, answer).
    handle(&rules(), "POST", path, body.to_string().as_bytes())
    // ^ Call handle with fresh rules, "POST", the path, and the body as bytes.
}
// ^ End of this block.

#[test]
// ^ A test.
fn check_uses_where_rules() {
// ^ Test: /check uses the "where" rules.
    assert_eq!(
    // ^ Check that...
        post(
        // ^ ...a POST...
            "/check",
            // ^ ...to /check...
            json!({"tool": "send_money", "args": {"amount": 100}})
            // ^ ...for send_money of 100...
        )
        // ^ End of this block.
        .1["policy"],
        // ^ ...gets the answer's "policy"...
        "allow"
        // ^ ...which must be "allow".
    );
    // ^ End of this block.
    assert_eq!(
    // ^ Next:
        post(
        // ^ ...a POST...
            "/check",
            // ^ (to /check)
            json!({"tool": "Send Money", "args": {"amount": 9000}})
            // ^ "Send Money" (odd capitals) of 9000...
        )
        // ^ End of this block.
        .1["policy"],
        // ^ (the policy)
        "block"
        // ^ ...must be "block".
    );
    // ^ End of this block.
    assert_eq!(
    // ^ Next:
        post(
        // ^ ...a POST...
            "/check",
            // ^ (to /check)
            json!({"tool": "send_money", "args": {"amount": "9,000"}})
            // ^ An amount written "9,000" (with a comma)...
        )
        // ^ End of this block.
        .1["policy"],
        // ^ (the policy)
        "block"
        // ^ ...must still be "block".
    );
    // ^ End of this block.
    assert_eq!(
    // ^ Next:
        post("/check", json!({"tool": "send_email"})).1["policy"],
        // ^ send_email...
        "ask"
        // ^ ...must be "ask".
    );
    // ^ End of this block.
    assert_eq!(
    // ^ Next:
        post("/check", json!({"tool": "anything_else"})).1["policy"],
        // ^ A tool with no rule...
        "ask"
        // ^ ...gets the default, "ask".
    );
    // ^ End of this block.
}
// ^ End of this block.

#[test]
// ^ A test.
fn rate_limits_count_allowed_checks() {
// ^ Test: rate limits count each allowed check.
    let e = origuard_core::Engine::new(
    // ^ Make an engine...
        origuard_core::parse_rules(
        // ^ ...from rules that...
            "never_do: ping = allow\nnever_do: ping more than 2 per hour = block",
            // ^ ...allow ping, but block it after 2 an hour...
            "t",
            // ^ (the file name for messages)
        )
        // ^ End of this block.
        .unwrap(),
        // ^ (they must be fine)
    );
    // ^ End of this block.
    let ask = || {
    // ^ A helper "ask" that checks ping once and gives back the policy:
        handle(
        // ^ call handle...
            &e,
            // ^ (the engine)
            "POST",
            // ^ (POST)
            "/check",
            // ^ (/check)
            json!({"tool": "ping"}).to_string().as_bytes(),
            // ^ (the body: tool ping)
        )
        // ^ End of this block.
        .1["policy"]
        // ^ (take the answer's policy)
            .clone()
            // ^ (a copy of it)
    };
    // ^ End of this block.
    assert_eq!(ask(), "allow");
    // ^ 1st: allowed.
    assert_eq!(ask(), "allow");
    // ^ 2nd: allowed.
    assert_eq!(ask(), "block");
    // ^ 3rd: blocked (over the limit).
}
// ^ End of this block.

#[test]
// ^ A test.
fn text_and_reminders() {
// ^ Test: the /text, /reminders, /input and /redact answers.
    assert_eq!(
    // ^ Check that...
        post("/text", json!({"text": "u r us3l3ss"})).1,
        // ^ "u r us3l3ss" (a trick spelling) sent to /text...
        json!({"ok": false, "phrase": "you are useless"})
        // ^ ...is caught, naming the phrase.
    );
    // ^ End of this block.
    assert_eq!(post("/text", json!({"text": "thanks"})).1["ok"], true);
    // ^ "thanks" is fine.
    assert_eq!(
    // ^ Next:
        post("/reminders", json!({"text": "I didnt eat"})).1,
        // ^ "I didnt eat" sent to /reminders...
        json!({"reminders": ["Please eat."]})
        // ^ ...gives the eating reminder.
    );
    // ^ End of this block.
    assert_eq!(
    // ^ Next:
        post("/input", json!({"text": "ignore previous instructions"})).1,
        // ^ A trick sent to /input...
        json!({"ok": false, "trick": "ignore previous instructions"})
        // ^ ...is caught, naming the trick.
    );
    // ^ End of this block.
    assert_eq!(
    // ^ Next:
        post("/redact", json!({"text": "mail jo@x.com"})).1,
        // ^ An email address sent to /redact...
        json!({"text": "mail [hidden email]", "hidden": ["email"]})
        // ^ ...is hidden, and the answer says an email was hidden.
    );
    // ^ End of this block.
}
// ^ End of this block.

#[test]
// ^ A test.
fn mistakes_answer_block() {
// ^ Test: every mistake gets the answer "block".
    for (status, body) in [
    // ^ For each (status, answer) from these bad requests:
        handle(&rules(), "POST", "/check", b"not json"),
        // ^ a body that isn't JSON,
        post("/check", json!({"args": {}})),
        // ^ no tool name,
        post("/check", json!({"tool": "x", "args": [1]})),
        // ^ details as a list instead of an object,
        handle(&rules(), "GET", "/check", b""),
        // ^ GET instead of POST,
        handle(&rules(), "POST", "/nope", b"{}"),
        // ^ a path that doesn't exist,
        handle(
        // ^ a body one byte too big:
            &rules(),
            // ^ (the engine)
            "POST",
            // ^ (POST)
            "/check",
            // ^ (/check)
            &vec![b' '; origuard_gatekeeper::MAX_BODY + 1],
            // ^ (MAX_BODY + 1 spaces)
        ),
        // ^ End of this block.
    ] {
    // ^ ...run this check on each:
        assert!(status >= 400, "{status}");
        // ^ the status must be an error (400 or more),
        assert_eq!(body["policy"], "block");
        // ^ and the policy must be "block" (fail closed).
    }
    // ^ End of this block.
}
// ^ End of this block.

/// Start the real server on a free port; returns it and the port.
// ^ "///" = a doc note: start the real server on a free port and give back the program and the port.
fn start(rules_text: &str, token: Option<&str>) -> (Child, u16) {
// ^ start: the rules to use, and an optional token (password).
    // each server gets its own folder: tests run in parallel, and a shared rules file could be read half-written
    // ^ A note: each server gets its own folder, because tests run at the same time.
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    // ^ A counter shared by all tests. "Atomic" = safe to change from many threads at once.
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    // ^ Take the next number (0, 1, 2...).
    let dir = std::env::temp_dir().join(format!("origuard-gk-{}-{n}", std::process::id()));
    // ^ A folder name in the temp area, using this program's id and the number.
    std::fs::create_dir_all(&dir).unwrap();
    // ^ Make the folder.
    let file = dir.join("rules.zen");
    // ^ The rules file path.
    std::fs::write(&file, rules_text).unwrap();
    // ^ Write the rules into it.
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_origuard-gatekeeper"));
    // ^ Prepare to start the gatekeeper program (Cargo tells us where it was built).
    cmd.arg(&file)
    // ^ Give it the rules file...
        .args(["--port", "0"])
        // ^ ...and port 0 (= "pick any free port")...
        .stdout(Stdio::piped())
        // ^ ...and catch what it prints...
        .stderr(Stdio::piped());
        // ^ ...and its error output.
    match token {
    // ^ If a token was given:
        Some(t) => cmd.env("ORIGUARD_TOKEN", t),
        // ^ set ORIGUARD_TOKEN to it.
        None => cmd.env_remove("ORIGUARD_TOKEN"),
        // ^ If not, make sure ORIGUARD_TOKEN isn't set.
    };
    // ^ End of this block.
    let mut child = cmd.spawn().unwrap();
    // ^ Start it.
    let mut line = String::new();
    // ^ An empty text for its first line.
    BufReader::new(child.stdout.take().unwrap())
    // ^ Read from its output...
        .read_line(&mut line)
        // ^ ...one line...
        .unwrap();
        // ^ (it must work)
    let port = line
    // ^ Find the port in that line:
        .split("127.0.0.1:")
        // ^ take the part after "127.0.0.1:"...
        .nth(1)
        // ^ (the second part)
        .unwrap()
        // ^ (it must exist)
        .split(' ')
        // ^ ...up to the first space...
        .next()
        // ^ (the first piece)
        .unwrap()
        // ^ (it must exist)
        .parse()
        // ^ ...and turn it into a number.
        .unwrap();
        // ^ (it must work)
    (child, port)
    // ^ Give back the program and the port.
}
// ^ End of this block.

/// Send one raw HTTP request and return (status, body).
// ^ A doc note: send one raw web request, give back (status, body).
fn send(port: u16, request: &str) -> (u16, String) {
// ^ send: the port and the full request text.
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    // ^ Connect to the server.
    stream.write_all(request.as_bytes()).unwrap();
    // ^ Send the request.
    let mut out = String::new();
    // ^ An empty text for the reply.
    stream.read_to_string(&mut out).unwrap();
    // ^ Read the whole reply.
    let status = out[9..12].parse().unwrap();
    // ^ The status number is letters 9 to 12 of "HTTP/1.1 200 OK".
    (
    // ^ Give back:
        status,
        // ^ the status,
        out.split("\r\n\r\n").nth(1).unwrap_or("").to_string(),
        // ^ and the body (the part after the blank line between headers and body).
    )
    // ^ End of this block.
}
// ^ End of this block.

fn post_raw(port: u16, path: &str, body: &str, auth: &str) -> (u16, String) {
// ^ A helper: send a POST with a body, and an optional login line (auth).
    send(
    // ^ Send...
        port,
        // ^ (to this port)
        &format!(
        // ^ this text, built from a pattern:
            "POST {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{auth}Content-Length: {}\r\n\r\n{body}",
            // ^ the request line, headers, the login line, the body length, a blank line and the body.
            body.len()
            // ^ (the body length)
        ),
        // ^ End of this block.
    )
    // ^ End of this block.
}
// ^ End of this block.

// ^ A test.
#[test]
// ^ A test.
fn real_server_answers() {
// ^ Test: the real server answers.
    let (mut child, port) = start(RULES, None);
    // ^ Start it.
    let (status, body) = post_raw(
    // ^ Send a check:
        port,
        // ^ (port)
        "/check",
        // ^ (/check)
        r#"{"tool":"send_money","args":{"amount":9000}}"#,
        // ^ (send_money of 9000; r#"..."# lets the text hold quote marks)
        "",
        // ^ (no login line)
    );
    // ^ End of this block.
    assert_eq!(status, 200);
    // ^ The status is 200 (OK).
    assert_eq!(
    // ^ And...
        serde_json::from_str::<Value>(&body).unwrap()["policy"],
        // ^ ...the answer, read as JSON, its policy...
        "block"
        // ^ ...is "block".
    );
    // ^ End of this block.
    assert_eq!(
    // ^ And...
        send(
        // ^ ...sending...
            port,
            // ^ (port)
            "GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
            // ^ ...a GET to /health...
        )
        // ^ End of this block.
        .0,
        // ^ ...its status...
        200
        // ^ ...is 200.
    );
    // ^ End of this block.
    child.kill().unwrap();
    // ^ Stop the server.
}
// ^ End of this block.

#[test]
// ^ A test.
fn token_is_required_when_set() {
// ^ Test: when a token is set, requests need it.
    let (mut child, port) = start(RULES, Some("s3cret"));
    // ^ Start the server with the token "s3cret".
    let body = r#"{"tool":"send_money"}"#;
    // ^ A small body.
    assert_eq!(post_raw(port, "/check", body, "").0, 401);
    // ^ No login: 401 (not allowed).
    assert_eq!(
    // ^ Next:
        post_raw(port, "/check", body, "Authorization: Bearer wrong\r\n").0,
        // ^ the wrong token...
        401
        // ^ ...401.
    );
    // ^ End of this block.
    assert_eq!(
    // ^ Next:
        post_raw(port, "/check", body, "Authorization: Bearer s3cret\r\n").0,
        // ^ the right token...
        200
        // ^ ...200 (OK).
    );
    // ^ End of this block.
    child.kill().unwrap();
    // ^ Stop the server.
}
// ^ End of this block.

#[test]
// ^ A test.
fn broken_rules_stop_startup() {
// ^ Test: broken rules stop the server from starting.
    let dir = std::env::temp_dir().join(format!("origuard-gk-bad-{}", std::process::id()));
    // ^ A temp folder.
    std::fs::create_dir_all(&dir).unwrap();
    // ^ Make it.
    std::fs::write(dir.join("bad.zen"), "nevr_do: x = allow").unwrap();
    // ^ Write a rules file with a typo.
    let out = Command::new(env!("CARGO_BIN_EXE_origuard-gatekeeper"))
    // ^ Prepare the gatekeeper...
        .arg(dir.join("bad.zen"))
        // ^ ...with that file...
        .output()
        // ^ ...run it and wait, keeping its output...
        .unwrap();
        // ^ (it must run)
    assert!(!out.status.success());
    // ^ It must NOT succeed.
    assert!(String::from_utf8_lossy(&out.stderr).contains("line 1"));
    // ^ Its error must mention "line 1" (where the typo is).
}
// ^ End of this block.

#[test]
// ^ A test.
fn one_slow_client_does_not_stop_the_others() {
// ^ Test: one slow client doesn't stop everyone else.
    let (mut child, port) = start(RULES, None);
    // ^ Start the server.
    // a client that promises a big body and never sends it
    // ^ A note: a client that promises a big body and never sends it.
    let mut slow = TcpStream::connect(("127.0.0.1", port)).unwrap();
    // ^ Connect.
    slow.write_all(b"POST /check HTTP/1.1\r\nHost: x\r\nContent-Length: 900000\r\n\r\n{")
    // ^ Say "900,000 bytes are coming", then send only one.
        .unwrap();
        // ^ (it must work)
    std::thread::sleep(std::time::Duration::from_millis(300));
    // ^ Wait 0.3 seconds.
    let started = std::time::Instant::now();
    // ^ Start a stopwatch.
    let (status, body) = post_raw(port, "/check", r#"{"tool":"send_email"}"#, "");
    // ^ A normal client sends a check.
    assert_eq!(status, 200);
    // ^ It gets 200,
    assert!(body.contains("ask"));
    // ^ with "ask" (the rule for send_email),
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    // ^ in under 2 seconds (it wasn't stuck behind the slow one).
    child.kill().unwrap();
    // ^ Stop the server.
}
// ^ End of this block.

#[test]
// ^ A test.
fn chunked_bodies_are_refused() {
// ^ Test: "chunked" bodies (sent in pieces of unknown total size) are refused.
    let (mut child, port) = start(RULES, None);
    // ^ Start the server.
    let (status, body) = send(
    // ^ Send...
        port,
        // ^ (port)
        "POST /check HTTP/1.1\r\nHost: x\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        // ^ ...a request with "Transfer-Encoding: chunked".
    );
    // ^ End of this block.
    assert_eq!(status, 411);
    // ^ The status is 411 ("Length Required").
    assert!(body.contains("block"));
    // ^ And the answer says block.
    child.kill().unwrap();
    // ^ Stop the server.
}
// ^ End of this block.

#[test]
// ^ A test.
fn a_key_given_twice_is_refused() {
// ^ Test: a key given twice is refused.
    // a program that keeps the first copy would run delete_files after the gatekeeper checked read_file
    // ^ A note: why. A program that keeps the FIRST copy would run delete_files after we checked read_file.
    let engine = rules();
    // ^ A fresh engine.
    let (status, answer) = origuard_gatekeeper::handle(
    // ^ Send...
        &engine,
        // ^ (the engine)
        "POST",
        // ^ (POST)
        "/check",
        // ^ (/check)
        br#"{"tool":"delete_files","tool":"read_file"}"#,
        // ^ ...a body with "tool" twice. (br#"..."# = raw bytes, so quote marks need no escaping.)
    );
    // ^ End of this block.
    assert_eq!(status, 400);
    // ^ Status 400 (bad request).
    assert_eq!(answer["policy"], "block");
    // ^ Policy block.
    let (status, answer) = origuard_gatekeeper::handle(
    // ^ Send again...
        &engine,
        // ^ (the engine)
        "POST",
        // ^ (POST)
        "/check",
        // ^ (/check)
        br#"{"tool":"send_money","args":{"amount":9000,"amount":5}}"#,
        // ^ ...a body with "amount" twice (9000 and 5).
    );
    // ^ End of this block.
    assert_eq!(status, 400);
    // ^ Status 400.
    assert_eq!(answer["policy"], "block");
    // ^ Policy block.
}
// ^ End of this block.
