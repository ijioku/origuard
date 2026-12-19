// LEARNING COPY of gatekeeper/src/main.rs. Each "// ^" line explains the code line just above it.

//! Run: origuard-gatekeeper rules.zen [--port 7878] [--host 127.0.0.1]
//! Set ORIGUARD_TOKEN to require "Authorization: Bearer <token>" on every request.

use origuard_core as core;
// ^ Use the engine under the short name "core".
use std::net::TcpListener;
// ^ TcpListener = a "phone line" that waits for network connections.
use std::process::exit;
// ^ exit = stop the program with an exit code.

fn usage() -> ! {
// ^ Print how to use the program, then stop. "-> !" means "this function never comes back".
    eprintln!("usage: origuard-gatekeeper <rules.zen> [--port 7878] [--host 127.0.0.1]");
    // ^ Print the usage line to the error screen (eprintln!).
    exit(2);
    // ^ Stop with code 2 (= "used wrongly").
}
// ^ End of this block.

fn main() {
// ^ The program starts here.
    // read the command line
    let mut args = std::env::args().skip(1);
    // ^ The words typed after the program name (skip(1) skips the program's own name).
    let (mut path, mut host, mut port) = (None, "127.0.0.1".to_string(), "7878".to_string());
    // ^ Three boxes: the rules file (none yet), the host (default 127.0.0.1 = this computer only), the port (door number, default 7878).
    while let Some(arg) = args.next() {
    // ^ For each word typed:
        match arg.as_str() {
        // ^ which word is it?
            "--port" => port = args.next().unwrap_or_else(|| usage()),
            // ^ --port: the next word is the port (or show usage if missing)
            "--host" => host = args.next().unwrap_or_else(|| usage()),
            // ^ --host: the next word is the host
            "-h" | "--help" => usage(),
            // ^ -h or --help: show usage
            _ if path.is_none() => path = Some(arg),
            // ^ the first other word is the rules file
            _ => usage(),
            // ^ anything else: show usage
        }
        // ^ End of this block.
    }
    // ^ End of this block.
    let path = path.unwrap_or_else(|| usage());
    // ^ No rules file given? Show usage.

    // broken or missing rules stop startup (fail closed)
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
    // ^ Read the rules file, or else...
        eprintln!("[ORIGUARD] cannot read {path}: {e}");
        // ^ ...print why it couldn't be read...
        exit(1);
        // ^ ...and stop with code 1 (fail closed: no rules, no server).
    });
    // ^ End of this block.
    let rules = core::parse_rules(&text, &path).unwrap_or_else(|e| {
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
        // ^ the gatekeeper has no meaning checker: explain...
        exit(1);
        // ^ ...and refuse to start.
    }
    // ^ End of this block.
    let token = std::env::var("ORIGUARD_TOKEN")
    // ^ Read the ORIGUARD_TOKEN password from the computer's settings...
        .ok()
        // ^ (if it's set)
        .filter(|t| !t.is_empty());
        // ^ (and not empty)

    let address = format!("{host}:{port}");
    // ^ The full address, e.g. "127.0.0.1:7878".
    let listener = TcpListener::bind(&address).unwrap_or_else(|e| {
    // ^ Start listening there, or else...
        eprintln!("[ORIGUARD] cannot listen on {address}: {e}");
        // ^ ...say why it failed...
        exit(1);
        // ^ ...and stop.
    });
    // ^ End of this block.
    if host != "127.0.0.1" && host != "localhost" && token.is_none() {
    // ^ Listening to other computers without a password?
        eprintln!("[ORIGUARD] warning: listening beyond this computer without ORIGUARD_TOKEN");
        // ^ warn loudly (anyone on the network could ask it questions)
    }
    // ^ End of this block.
    // the real port, in case 0 was asked for (the system picks a free one)
    let real = listener
    // ^ The real address being listened on...
        .local_addr()
        // ^ (ask the listener)
        .map_or(address.clone(), |a| a.to_string());
        // ^ (or the one we asked for, if that fails)
    println!("[ORIGUARD] gatekeeper ready on http://{real} with rules from {path}");
    // ^ Say it's ready.
    origuard_gatekeeper::serve(listener, rules, token);
    // ^ Start serving requests forever (the serve function in lib.rs).
}
// ^ End of this block.
