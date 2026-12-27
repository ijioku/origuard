//! Run: origuard-mcp rules.zen -- <the MCP server's command and its arguments>
//! Example, in an AI app's MCP settings:
//!   "command": "origuard-mcp",
//!   "args": ["rules.zen", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/my/folder"]
//! Add `--lock tools.json` before the `--` to remember the server's tools between runs: the first run saves
//! them, and later a tool that is new or different is held back until a person deletes that file.
//! Add `--ask <program>` to ask a person about "ask" calls: the program gets the call as one line of JSON
//! and must print `yes` (origuard-pro's `origuard-pro-approve` asks on Slack or Telegram). Without it,
//! "ask" calls are stopped. `--ask-timeout <seconds>` sets how long to wait (default 300); no answer is no.
//! The app then talks to the server through OriGuard, which checks every tool call.

use origuard_core as core;
use origuard_mcp::{command_asker, read_line_capped, Guard, ToolBook, MAX_LINE};
use std::io::{BufReader, Write};
use std::process::{exit, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

fn usage() -> ! {
    eprintln!("usage: origuard-mcp <rules.zen> [--lock <tools.json>] [--ask <program>] [--ask-timeout <seconds>] -- <server command> [server arguments...]");
    exit(2);
}

fn main() {
    // signed scopes are checked with the owner's built-in public keys, before any rules are read
    core::scope::set_signature_check(origuard_licence::check_scope);
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(split) = args.iter().position(|a| a == "--") else {
        usage()
    };
    if split + 1 >= args.len() {
        usage();
    }
    // the settings before the "--": the rules file first, then any flags, each with one value
    let (mut lock, mut ask, mut ask_timeout) = (None, None, 300u64);
    let mut flags = args[1..split].iter();
    while let Some(flag) = flags.next() {
        // every flag needs a value, and each flag may appear only once
        let Some(value) = flags.next() else { usage() };
        match flag.as_str() {
            "--lock" if lock.is_none() => lock = Some(std::path::Path::new(value)),
            "--ask" if ask.is_none() => ask = Some(std::path::PathBuf::from(value)),
            // 1 second to 1 day; anything else is a mistake
            "--ask-timeout" => match value.parse::<u64>() {
                Ok(n) if (1..=86_400).contains(&n) => ask_timeout = n,
                _ => usage(),
            },
            _ => usage(),
        }
    }
    if split == 0 {
        usage();
    }
    let path = &args[0];
    let server = &args[split + 1..];

    // broken or missing rules stop startup (fail closed): the server never starts unguarded
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("[ORIGUARD] cannot read {path}: {e}");
        exit(1);
    });
    let rules = core::parse_rules(&text, path).unwrap_or_else(|e| {
        eprintln!("[ORIGUARD] the rules have mistakes:\n{e}");
        exit(1);
    });
    if rules.meaning.is_some() {
        eprintln!("[ORIGUARD] {}", core::MEANING_NEEDS_CHECKER);
        exit(1);
    }
    let guard = match lock {
        None => Guard::new(rules),
        Some(file) => {
            let book = ToolBook::with_file(file).unwrap_or_else(|e| {
                eprintln!("[ORIGUARD] {e}. Fix it, or delete it to accept the tools again.");
                exit(1);
            });
            Guard::with_book(rules, book)
        }
    };
    // with --ask, "ask" calls go to that program; without it, they are stopped
    let guard = match ask {
        Some(program) => {
            guard.with_asker(command_asker(program, std::time::Duration::from_secs(ask_timeout)))
        }
        None => guard,
    };
    // shared by the two directions below
    let guard = Arc::new(guard);

    // start the real MCP server; its error messages go straight to ours
    let mut child = Command::new(&server[0])
        .args(&server[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap_or_else(|e| {
            eprintln!("[ORIGUARD] cannot start {}: {e}", server[0]);
            exit(1);
        });
    // both directions can write to either side, one whole line at a time
    let to_server = Arc::new(Mutex::new(Some(child.stdin.take().expect("server input"))));
    let from_server = child.stdout.take().expect("server output");
    let to_client = Arc::new(Mutex::new(std::io::stdout()));
    let send = |out: &Arc<Mutex<Option<std::process::ChildStdin>>>, line: &str| -> bool {
        let Ok(mut out) = out.lock() else {
            return false;
        };
        match out.as_mut() {
            Some(pipe) => writeln!(pipe, "{line}").and_then(|_| pipe.flush()).is_ok(),
            None => false,
        }
    };

    // server -> app: clean each answer; refuse tricky requests from the server
    let (g, out, back) = (
        Arc::clone(&guard),
        Arc::clone(&to_client),
        Arc::clone(&to_server),
    );
    let server_side = thread::spawn(move || {
        let mut reader = BufReader::new(from_server);
        loop {
            let line = match read_line_capped(&mut reader, MAX_LINE) {
                Ok(Some(Ok(line))) => line,
                Ok(Some(Err(n))) => {
                    eprintln!("[ORIGUARD] dropped a {n}-byte message from the server (too long)");
                    continue;
                }
                _ => break,
            };
            let checked = g.from_server_full(&line);
            if let Some(answer) = checked.to_server {
                let _ = send(&back, &answer);
            }
            if let Some(cleaned) = checked.to_client {
                let Ok(mut out) = out.lock() else { break };
                if writeln!(out, "{cleaned}")
                    .and_then(|_| out.flush())
                    .is_err()
                {
                    break;
                }
            }
        }
    });

    // app -> server: check each message
    let mut reader = std::io::stdin().lock();
    loop {
        let line = match read_line_capped(&mut reader, MAX_LINE) {
            Ok(Some(Ok(line))) => line,
            Ok(Some(Err(n))) => {
                eprintln!("[ORIGUARD] dropped a {n}-byte message from the app (too long)");
                continue;
            }
            _ => break,
        };
        let checked = guard.from_client(&line);
        if let Some(answer) = checked.to_client {
            if let Ok(mut out) = to_client.lock() {
                let _ = writeln!(out, "{answer}").and_then(|_| out.flush());
            }
        }
        if let Some(message) = checked.to_server {
            if !send(&to_server, &message) {
                break;
            }
        }
    }
    // close the server's input so it can finish
    if let Ok(mut pipe) = to_server.lock() {
        pipe.take();
    }
    // then pass on its exit code
    let _ = server_side.join();
    let code = child.wait().ok().and_then(|s| s.code()).unwrap_or(1);
    exit(code);
}
