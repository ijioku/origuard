//! Run: origuard-mcp rules.zen -- <the MCP server's command and its arguments>
//! Example, in an AI app's MCP settings:
//!   "command": "origuard-mcp",
//!   "args": ["rules.zen", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/my/folder"]
//! Add `--lock tools.json` before the `--` to remember the server's tools between runs: the first run saves
//! them, and later a tool that is new or different is held back until a person deletes that file.
//! The app then talks to the server through OriGuard, which checks every tool call.

use origuard_core as core;
use origuard_mcp::{read_line_capped, Guard, ToolBook, MAX_LINE};
use std::io::{BufReader, Write};
use std::process::{exit, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

fn usage() -> ! {
    eprintln!("usage: origuard-mcp <rules.zen> [--lock <tools.json>] -- <server command> [server arguments...]");
    exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(split) = args.iter().position(|a| a == "--") else {
        usage()
    };
    if split + 1 >= args.len() {
        usage();
    }
    let lock = match &args[..split] {
        [_] => None,
        [_, flag, file] if flag == "--lock" => Some(std::path::Path::new(file)),
        _ => usage(),
    };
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
    let guard = Arc::new(match lock {
        None => Guard::new(rules),
        Some(file) => {
            let book = ToolBook::with_file(file).unwrap_or_else(|e| {
                eprintln!("[ORIGUARD] {e}. Fix it, or delete it to accept the tools again.");
                exit(1);
            });
            Guard::with_book(rules, book)
        }
    });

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
