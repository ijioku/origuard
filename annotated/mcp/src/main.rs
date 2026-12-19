// LEARNING COPY of mcp/src/main.rs. Each "// ^" line explains the code line just above it.

//! Run: origuard-mcp rules.zen -- <the MCP server's command and its arguments>
//! Example, in an AI app's MCP settings:
//!   "command": "origuard-mcp",
//!   "args": ["rules.zen", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/my/folder"]
//! The app then talks to the server through OriGuard, which checks every tool call.

use origuard_core as core;
// ^ Use the engine under the short name "core".
use origuard_mcp::{read_line_capped, Guard, MAX_LINE};
// ^ Borrow the line reader, the Guard and the line-size limit from lib.rs (this package's library).
use std::io::{BufReader, Write};
// ^ BufReader (reads in big scoops, faster) and Write (the ability to write).
use std::process::{exit, Command, Stdio};
// ^ exit, Command (start another program), Stdio (connect its input/output).
use std::sync::{Arc, Mutex};
// ^ Arc (a shared box) and Mutex (a lock).
use std::thread;
// ^ Threads: two jobs at the same time.

fn usage() -> ! {
// ^ Print how to use it, then stop ("!" = never comes back).
    eprintln!("usage: origuard-mcp <rules.zen> -- <server command> [server arguments...]");
    // ^ (the usage line)
    exit(2);
    // ^ (stop with code 2)
}
// ^ End of this block.

fn main() {
// ^ The program starts here. MCP is a standard way for AI apps to use tools on "MCP servers"; this program sits in the middle like a customs officer.
    let args: Vec<String> = std::env::args().skip(1).collect();
    // ^ The words typed after the program's name, as a list.
    let Some(split) = args.iter().position(|a| a == "--") else {
    // ^ Find the "--" that separates our part from the server's command, or else...
        usage()
        // ^ ...show usage.
    };
    // ^ End of this block.
    if split != 1 || split + 1 >= args.len() {
    // ^ "--" must come right after the rules file, and a server command must follow.
        usage();
        // ^ (otherwise show usage)
    }
    // ^ End of this block.
    let path = &args[0];
    // ^ The rules file.
    let server = &args[split + 1..];
    // ^ The server's command and its arguments (everything after "--").

    // broken or missing rules stop startup (fail closed): the server never starts unguarded
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| {
    // ^ Read the rules file, or else...
        eprintln!("[ORIGUARD] cannot read {path}: {e}");
        // ^ ...say why...
        exit(1);
        // ^ ...and stop (the server never starts unguarded).
    });
    // ^ End of this block.
    let rules = core::parse_rules(&text, path).unwrap_or_else(|e| {
    // ^ Read the rules, or else...
        eprintln!("[ORIGUARD] the rules have mistakes:\n{e}");
        // ^ ...print every mistake...
        exit(1);
        // ^ ...and stop.
    });
    // ^ End of this block.
    if rules.meaning.is_some() {
    // ^ protect: meaning in the rules?
        eprintln!("[ORIGUARD] {}", core::MEANING_NEEDS_CHECKER);
        // ^ no meaning checker here: explain...
        exit(1);
        // ^ ...and refuse to start.
    }
    // ^ End of this block.
    let guard = Arc::new(Guard::new(rules));
    // ^ Make the Guard, in a shared box (both directions use it).

    // start the real MCP server; its error messages go straight to ours
    let mut child = Command::new(&server[0])
    // ^ Start the real MCP server program...
        .args(&server[1..])
        // ^ (with its arguments)
        .stdin(Stdio::piped())
        // ^ we will write to its input
        .stdout(Stdio::piped())
        // ^ we will read its output
        .stderr(Stdio::inherit())
        // ^ its error messages go straight to our screen
        .spawn()
        // ^ start it now
        .unwrap_or_else(|e| {
        // ^ or else, if it can't start:
            eprintln!("[ORIGUARD] cannot start {}: {e}", server[0]);
            // ^ say why
            exit(1);
            // ^ and stop
        });
        // ^ End of this block.
    // both directions can write to either side, one whole line at a time
    let to_server = Arc::new(Mutex::new(Some(child.stdin.take().expect("server input"))));
    // ^ The pipe INTO the server, locked and shared (Some = open; becomes None when closed).
    let from_server = child.stdout.take().expect("server output");
    // ^ The pipe OUT OF the server.
    let to_client = Arc::new(Mutex::new(std::io::stdout()));
    // ^ Our own output (to the AI app), locked and shared.
    let send = |out: &Arc<Mutex<Option<std::process::ChildStdin>>>, line: &str| -> bool {
    // ^ A helper: send one line to the server; gives back true if it worked.
        let Ok(mut out) = out.lock() else {
        // ^ take the lock, or else...
            return false;
            // ^ ...fail
        };
        // ^ End of this block.
        match out.as_mut() {
        // ^ is the pipe still open?
            Some(pipe) => writeln!(pipe, "{line}").and_then(|_| pipe.flush()).is_ok(),
            // ^ yes: write the line, push it out, report success
            None => false,
            // ^ closed: fail
        }
        // ^ End of this block.
    };
    // ^ End of this block.

    // server -> app: clean each answer; refuse tricky requests from the server
    let (g, out, back) = (
    // ^ Copies of the shared boxes for the second thread:
        Arc::clone(&guard),
        // ^ (the guard)
        Arc::clone(&to_client),
        // ^ (the app side)
        Arc::clone(&to_server),
        // ^ (the server side)
    );
    // ^ End of this block.
    let server_side = thread::spawn(move || {
    // ^ Thread 1 (server -> app): runs at the same time as the main loop below.
        let mut reader = BufReader::new(from_server);
        // ^ read the server's output in big scoops
        loop {
        // ^ repeat:
            let line = match read_line_capped(&mut reader, MAX_LINE) {
            // ^ read one line (capped in size):
                Ok(Some(Ok(line))) => line,
                // ^ a normal line: use it
                Ok(Some(Err(n))) => {
                // ^ a line that was too long:
                    eprintln!("[ORIGUARD] dropped a {n}-byte message from the server (too long)");
                    // ^ say it was dropped
                    continue;
                    // ^ next line
                }
                // ^ End of this block.
                _ => break,
                // ^ the end (or an error): stop
            };
            // ^ End of this block.
            let checked = g.from_server_full(&line);
            // ^ let the guard check and clean the line
            if let Some(answer) = checked.to_server {
            // ^ anything to send back to the server (a refusal)?
                let _ = send(&back, &answer);
                // ^ send it
            }
            // ^ End of this block.
            if let Some(cleaned) = checked.to_client {
            // ^ anything for the app?
                let Ok(mut out) = out.lock() else { break };
                // ^ take the app lock, or stop
                if writeln!(out, "{cleaned}")
                // ^ write the cleaned line...
                    .and_then(|_| out.flush())
                    // ^ ...push it out...
                    .is_err()
                    // ^ ...and if that fails...
                {
                // ^ The steps for the line above start here.
                    break;
                    // ^ ...stop
                }
                // ^ End of this block.
            }
            // ^ End of this block.
        }
        // ^ End of this block.
    });
    // ^ End of this block.

    // app -> server: check each message
    // ^ The main loop (app -> server): read the app's input.
    let mut reader = std::io::stdin().lock();
    // ^ lock our input for reading
    loop {
    // ^ repeat:
        let line = match read_line_capped(&mut reader, MAX_LINE) {
        // ^ read one line (capped):
            Ok(Some(Ok(line))) => line,
            // ^ a normal line
            Ok(Some(Err(n))) => {
            // ^ too long:
                eprintln!("[ORIGUARD] dropped a {n}-byte message from the app (too long)");
                // ^ say it was dropped
                continue;
                // ^ next line
            }
            // ^ End of this block.
            _ => break,
            // ^ the end: stop
        };
        // ^ End of this block.
        let checked = guard.from_client(&line);
        // ^ let the guard check the line
        if let Some(answer) = checked.to_client {
        // ^ an answer for the app (a stopped call)?
            if let Ok(mut out) = to_client.lock() {
            // ^ take the app lock...
                let _ = writeln!(out, "{answer}").and_then(|_| out.flush());
                // ^ ...write the answer
            }
            // ^ End of this block.
        }
        // ^ End of this block.
        if let Some(message) = checked.to_server {
        // ^ a message for the server?
            if !send(&to_server, &message) {
            // ^ send it; if that fails...
                break;
                // ^ ...stop
            }
            // ^ End of this block.
        }
        // ^ End of this block.
    }
    // ^ End of this block.
    // close the server's input so it can finish
    if let Ok(mut pipe) = to_server.lock() {
    // ^ Close the server's input (take() empties the box), so the server knows we're done.
        pipe.take();
        // ^ (closing it)
    }
    // ^ End of this block.
    // then pass on its exit code
    let _ = server_side.join();
    // ^ Wait for thread 1 to finish.
    let code = child.wait().ok().and_then(|s| s.code()).unwrap_or(1);
    // ^ Wait for the server to finish and take its exit code (1 if unknown).
    exit(code);
    // ^ Exit with the same code.
}
// ^ End of this block.
