//! Tests for asking a person about "ask" calls in the MCP guard: blue (it works), red (attacks fail) and
//! purple (trickier cases found while testing). The asker is a pretend person, or a small script.

use origuard_core as core;
use origuard_mcp::{command_asker, Asker, Guard};
use serde_json::{json, Value};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// send_money asks, delete_* is blocked, echo is allowed, send_report asks at most twice an hour
const RULES: &str = "default = allow
never_do: delete_* = block
never_do: send_money = ask
never_do: echo = allow
never_do: send_report = ask
never_do: send_report more than 2 per hour = block
never_say: our secret launch date
";

// A tool call line from the pretend AI app
fn call(id: u64, tool: &str, args: Value) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": { "name": tool, "arguments": args } })
    .to_string()
}

// A guard with a pretend person who answers `answer` and remembers what they were asked
fn guard_with(answer: bool) -> (Guard, Arc<Mutex<Vec<(String, Value)>>>) {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&asked);
    let asker: Asker = Box::new(move |tool, args| {
        seen.lock().unwrap().push((tool.to_string(), args.clone()));
        answer
    });
    let guard = Guard::new(core::parse_rules(RULES, "test").unwrap()).with_asker(asker);
    (guard, asked)
}

// The text OriGuard sent back to the AI, if it stopped the call
fn stopped_text(line: &str) -> String {
    let v: Value = serde_json::from_str(line).unwrap();
    v["result"]["content"][0]["text"].as_str().unwrap_or("").to_string()
}

// ---------- blue ----------
#[test]
fn a_yes_lets_the_ask_call_through_unchanged() {
    let (g, asked) = guard_with(true);
    let line = call(1, "send_money", json!({ "amount": 5, "to": "Ada" }));
    let out = g.from_client(&line);
    let sent: Value = serde_json::from_str(&out.to_server.unwrap()).unwrap();
    assert_eq!(sent, serde_json::from_str::<Value>(&line).unwrap());
    // the person saw the tool and its arguments
    let asked = asked.lock().unwrap();
    assert_eq!(asked[0].0, "send_money");
    assert_eq!(asked[0].1, json!({ "amount": 5, "to": "Ada" }));
}

#[test]
fn a_no_stops_it_with_a_plain_reason() {
    let (g, _) = guard_with(false);
    let out = g.from_client(&call(2, "send_money", json!({ "amount": 5 })));
    assert_eq!(out.to_server, None);
    assert!(stopped_text(&out.to_client.unwrap()).contains("said no or didn't answer"));
}

#[test]
fn allowed_tools_never_bother_the_person() {
    let (g, asked) = guard_with(true);
    assert!(g.from_client(&call(3, "echo", json!({ "text": "hi" }))).to_server.is_some());
    assert!(asked.lock().unwrap().is_empty());
}

// ---------- red ----------
#[test]
fn a_blocked_tool_never_reaches_the_person() {
    let (g, asked) = guard_with(true);
    let out = g.from_client(&call(4, "delete_everything", json!({})));
    assert_eq!(out.to_server, None);
    assert!(asked.lock().unwrap().is_empty());
}

#[test]
fn a_banned_phrase_blocks_before_the_person_is_asked() {
    let (g, asked) = guard_with(true);
    let out = g.from_client(&call(5, "send_money", json!({ "note": "our secret launch date" })));
    assert_eq!(out.to_server, None);
    assert!(asked.lock().unwrap().is_empty());
}

#[test]
fn a_crashing_asker_counts_as_no() {
    let asker: Asker = Box::new(|_, _| panic!("the asker broke"));
    let g = Guard::new(core::parse_rules(RULES, "test").unwrap()).with_asker(asker);
    let out = g.from_client(&call(6, "send_money", json!({})));
    assert_eq!(out.to_server, None);
}

#[test]
fn approved_calls_still_count_toward_rate_limits() {
    let (g, asked) = guard_with(true);
    assert!(g.from_client(&call(7, "send_report", json!({}))).to_server.is_some());
    assert!(g.from_client(&call(8, "send_report", json!({}))).to_server.is_some());
    // the third in an hour is blocked by the rate limit, and the person isn't even asked
    assert!(g.from_client(&call(9, "send_report", json!({}))).to_server.is_none());
    assert_eq!(asked.lock().unwrap().len(), 2);
}

#[test]
fn denied_calls_count_too_so_a_flood_of_asks_stops_early() {
    let (g, asked) = guard_with(false);
    for id in 10..15 {
        assert!(g.from_client(&call(id, "send_report", json!({}))).to_server.is_none());
    }
    // only the first two reached the person; the rest were blocked by the rate limit
    assert_eq!(asked.lock().unwrap().len(), 2);
}

#[test]
fn every_call_in_a_batch_is_asked_about_on_its_own() {
    let (g, asked) = guard_with(false);
    let batch = format!(
        "[{},{}]",
        call(20, "send_money", json!({})),
        call(21, "echo", json!({ "text": "x" }))
    );
    let out = g.from_client(&batch);
    // the allowed one goes on, the denied one doesn't
    let sent: Value = serde_json::from_str(&out.to_server.unwrap()).unwrap();
    assert_eq!(sent.as_array().unwrap().len(), 1);
    assert_eq!(asked.lock().unwrap().len(), 1);
}

// ---------- the real asker program (Unix shells only) ----------
#[cfg(unix)]
fn script(body: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    // a new file name for every script, so tests running together don't share one
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let path = std::env::temp_dir().join(format!("origuard-asker-{}-{n}.sh", std::process::id()));
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[cfg(unix)]
fn asks(body: &str, secs: u64) -> bool {
    let ask = command_asker(script(body), Duration::from_secs(secs));
    ask("send_money", &json!({ "amount": 5 }))
}

#[cfg(unix)]
#[test]
fn the_program_gets_the_request_and_only_exactly_yes_counts() {
    // reads the request and says yes only for send_money
    assert!(asks(r#"read line; case "$line" in *'"tool":"send_money"'*) echo yes;; *) echo no;; esac"#, 5));
    assert!(asks("printf yes", 5));
    assert!(asks("printf 'yes\\r\\n'", 5));
    for answer in ["echo no", "echo YES", "echo 'yes please'", "echo ' yes'", "echo yesyesyesyesyesyes",
                   "printf 'yes\\nyes'", "echo y", "true", "echo yes; exit 1", "echo yes; kill -9 $$"] {
        assert!(!asks(answer, 5), "{answer}");
    }
}

#[cfg(unix)]
#[test]
fn a_slow_program_is_stopped_and_counts_as_no() {
    let start = Instant::now();
    assert!(!asks("sleep 30; echo yes", 1));
    assert!(start.elapsed() < Duration::from_secs(5));
}

#[cfg(unix)]
#[test]
fn a_program_that_says_yes_but_never_ends_is_no() {
    let start = Instant::now();
    assert!(!asks("echo yes; sleep 30", 1));
    assert!(start.elapsed() < Duration::from_secs(5));
}

#[cfg(unix)]
#[test]
fn a_program_that_leaves_a_helper_holding_the_output_does_not_stall_the_guard() {
    let start = Instant::now();
    // the helper keeps the output open after the program says yes and ends
    let _ = asks("(sleep 30) & echo yes", 5);
    assert!(start.elapsed() < Duration::from_secs(5));
}

#[cfg(unix)]
#[test]
fn a_program_that_never_reads_a_huge_request_does_not_freeze_the_guard() {
    let ask = command_asker(script("echo yes"), Duration::from_secs(5));
    let start = Instant::now();
    let huge = "x".repeat(5_000_000);
    assert!(ask("send_money", &json!({ "note": huge })));
    assert!(start.elapsed() < Duration::from_secs(5));
}

#[test]
fn a_missing_program_counts_as_no() {
    let ask = command_asker("/no/such/asker".into(), Duration::from_secs(1));
    assert!(!ask("send_money", &json!({})));
}

// ---------- the command line ----------
#[test]
fn bad_ask_settings_stop_startup() {
    let rules = std::env::temp_dir().join(format!("origuard-asker-rules-{}.zen", std::process::id()));
    std::fs::write(&rules, RULES).unwrap();
    for flags in [
        vec!["--ask-timeout", "0"],
        vec!["--ask-timeout", "999999"],
        vec!["--ask-timeout", "soon"],
        vec!["--ask", "a", "--ask", "b"],
        vec!["--ask"],
        vec!["--nope", "x"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_origuard-mcp"))
            .arg(&rules)
            .args(&flags)
            .args(["--", "true"])
            .stdin(Stdio::null())
            .output()
            .expect("run origuard-mcp");
        assert_eq!(out.status.code(), Some(2), "{flags:?}");
    }
    let _ = std::fs::remove_file(&rules);
}
