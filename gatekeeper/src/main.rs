//! Run: origuard-gatekeeper rules.zen [--port 7878] [--host 127.0.0.1]
//! Set ORIGUARD_TOKEN to require "Authorization: Bearer <token>" on every request.

use origuard_core as core;
use std::net::TcpListener;
use std::process::exit;

fn usage() -> ! {
    eprintln!("usage: origuard-gatekeeper <rules.zen> [--port 7878] [--host 127.0.0.1]");
    exit(2);
}

fn main() {
    // signed scopes are checked with the owner's built-in public keys, before any rules are read
    core::scope::set_signature_check(origuard_licence::check_scope);
    // read the command line
    let mut args = std::env::args().skip(1);
    let (mut path, mut host, mut port) = (None, "127.0.0.1".to_string(), "7878".to_string());
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--port" => port = args.next().unwrap_or_else(|| usage()),
            "--host" => host = args.next().unwrap_or_else(|| usage()),
            "-h" | "--help" => usage(),
            _ if path.is_none() => path = Some(arg),
            _ => usage(),
        }
    }
    let path = path.unwrap_or_else(|| usage());

    // broken or missing rules stop startup (fail closed)
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        eprintln!("[ORIGUARD] cannot read {path}: {e}");
        exit(1);
    });
    let rules = core::parse_rules(&text, &path).unwrap_or_else(|e| {
        eprintln!("[ORIGUARD] the rules have mistakes:\n{e}");
        exit(1);
    });
    if rules.meaning.is_some() {
        eprintln!("[ORIGUARD] {}", core::MEANING_NEEDS_CHECKER);
        exit(1);
    }
    let token = std::env::var("ORIGUARD_TOKEN")
        .ok()
        .filter(|t| !t.is_empty());

    let address = format!("{host}:{port}");
    let listener = TcpListener::bind(&address).unwrap_or_else(|e| {
        eprintln!("[ORIGUARD] cannot listen on {address}: {e}");
        exit(1);
    });
    if host != "127.0.0.1" && host != "localhost" && token.is_none() {
        eprintln!("[ORIGUARD] warning: listening beyond this computer without ORIGUARD_TOKEN");
    }
    // the real port, in case 0 was asked for (the system picks a free one)
    let real = listener
        .local_addr()
        .map_or(address.clone(), |a| a.to_string());
    println!("[ORIGUARD] gatekeeper ready on http://{real} with rules from {path}");
    origuard_gatekeeper::serve(listener, rules, token);
}
