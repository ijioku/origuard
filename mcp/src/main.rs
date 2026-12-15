//! Run: origuard-mcp rules.zen -- <the MCP server's command and its arguments>
//! Example, in an AI app's MCP settings:
//!   "command": "origuard-mcp",
//!   "args": ["rules.zen", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/my/folder"]
//! The app then talks to the server through OriGuard, which checks every tool call.

use origuard_core as core;
use origuard_mcp::Guard;
use std::io::{BufRead, BufReader, Write};
use std::process::{exit, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

fn usage() -> ! {
    eprintln!("usage: origuard-mcp <rules.zen> -- <server command> [server arguments...]");
    exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(split) = args.iter().position(|a| a == "--") else {
        usage()
    };
    if split != 1 || split + 1 >= args.len() {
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
    let guard = Arc::new(Guard::new(rules));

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
    let mut to_server = child.stdin.take().expect("server input");
    let from_server = child.stdout.take().expect("server output");
    // both directions write to the app, one whole line at a time
    let to_client = Arc::new(Mutex::new(std::io::stdout()));

    // server -> app: clean each answer
    let (g, out) = (Arc::clone(&guard), Arc::clone(&to_client));
    let server_side = thread::spawn(move || {
        for line in BufReader::new(from_server).lines() {
            let Ok(line) = line else { break };
            let cleaned = g.from_server(&line);
            let Ok(mut out) = out.lock() else { break };
            if writeln!(out, "{cleaned}")
                .and_then(|_| out.flush())
                .is_err()
            {
                break;
            }
        }
    });

    // app -> server: check each message
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        let checked = guard.from_client(&line);
        if let Some(answer) = checked.to_client {
            if let Ok(mut out) = to_client.lock() {
                let _ = writeln!(out, "{answer}").and_then(|_| out.flush());
            }
        }
        if let Some(message) = checked.to_server {
            if writeln!(to_server, "{message}")
                .and_then(|_| to_server.flush())
                .is_err()
            {
                break;
            }
        }
    }
    // the app hung up: close the server's input so it can finish, then pass on its exit code
    drop(to_server);
    let _ = server_side.join();
    let code = child.wait().ok().and_then(|s| s.code()).unwrap_or(1);
    exit(code);
}
