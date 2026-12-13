//! Run: origuard-gatekeeper rules.zen [--port 7878] [--host 127.0.0.1]
//! Set ORIGUARD_TOKEN to require "Authorization: Bearer <token>" on every request.

use origuard_core as core;
use origuard_gatekeeper::{handle, MAX_BODY};
use std::io::Read;
use std::process::exit;

fn usage() -> ! {
    eprintln!("usage: origuard-gatekeeper <rules.zen> [--port 7878] [--host 127.0.0.1]");
    exit(2);
}

fn main() {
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
    let token = std::env::var("ORIGUARD_TOKEN")
        .ok()
        .filter(|t| !t.is_empty());

    let address = format!("{host}:{port}");
    let server = tiny_http::Server::http(&address).unwrap_or_else(|e| {
        eprintln!("[ORIGUARD] cannot listen on {address}: {e}");
        exit(1);
    });
    if host != "127.0.0.1" && host != "localhost" && token.is_none() {
        eprintln!("[ORIGUARD] warning: listening beyond this computer without ORIGUARD_TOKEN");
    }
    // the real port, in case 0 was asked for (the system picks a free one)
    let real = server
        .server_addr()
        .to_ip()
        .map_or(address.clone(), |a| a.to_string());
    println!("[ORIGUARD] gatekeeper ready on http://{real} with rules from {path}");

    for mut request in server.incoming_requests() {
        let answer = if !authorized(&request, token.as_deref()) {
            (
                401,
                serde_json::json!({ "error": "missing or wrong token", "policy": "block" }),
            )
        } else {
            // read at most one byte past the limit, so oversized bodies are refused
            let mut body = Vec::new();
            let limit = (MAX_BODY + 1) as u64;
            match request.as_reader().take(limit).read_to_end(&mut body) {
                Ok(_) => handle(&rules, request.method().as_str(), request.url(), &body),
                Err(_) => (
                    400,
                    serde_json::json!({ "error": "could not read the request", "policy": "block" }),
                ),
            }
        };
        let (status, value) = answer;
        let header = tiny_http::Header::from_bytes("Content-Type", "application/json")
            .expect("valid header");
        let response = tiny_http::Response::from_string(value.to_string())
            .with_status_code(status)
            .with_header(header);
        let _ = request.respond(response);
    }
}

/// True if no token is set, or the request carries "Authorization: Bearer <token>".
fn authorized(request: &tiny_http::Request, token: Option<&str>) -> bool {
    let Some(token) = token else { return true };
    request.headers().iter().any(|h| {
        h.field.equiv("Authorization")
            && h.value
                .as_str()
                .strip_prefix("Bearer ")
                .is_some_and(|given| given == token)
    })
}
