//! origuard-licence: the owner's tool for licence keys.
//!
//!   origuard-licence keygen <file>            make a key pair; the private key goes in <file> (keep it secret,
//!                                             never commit it), the public key is printed
//!   origuard-licence sign <private key file> <id> <customer> <plan> <features,comma,separated> <expires YYYY-MM-DD>
//!   origuard-licence sign-scope <private key file> <rules file>
//!                                             print the rules file's protect: scope line, signed, to paste back in
//!   origuard-licence check <key> [public key]  check a key (with the built-in public keys, or the one given)
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match a.as_slice() {
        ["keygen", file] => keygen(file),
        ["sign", file, id, to, plan, features, expires] => {
            std::fs::read_to_string(file)
                .map_err(|e| format!("can't read the private key file: {e}"))
                .and_then(|secret| {
                    let features: Vec<&str> =
                        features.split(',').map(str::trim).filter(|f| !f.is_empty()).collect();
                    origuard_licence::sign(&secret, id, to, plan, &features, expires)
                })
                .map(|key| println!("{key}"))
        }
        // sign a rules file's scope line with the private key (owner only, on the owner's PC)
        ["sign-scope", file, rules] => sign_scope(file, rules),
        ["check", key] => show(origuard_licence::check(key, origuard_licence::today())),
        ["check", key, public] => show(origuard_licence::check_with(
            key,
            &[public],
            origuard_licence::today(),
        )),
        _ => Err("usage: origuard-licence keygen <file> | sign <private key file> <id> <customer> <plan> <features> <YYYY-MM-DD> | sign-scope <private key file> <rules file> | check <key> [public key]".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("origuard-licence: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Sign the protect: scope line of a rules file and print the signed line to paste back in.
fn sign_scope(key_file: &str, rules_file: &str) -> Result<(), String> {
    // signing reads the scope without its signature, so a "signed scope required" setting must not stop it here
    std::env::remove_var(origuard_core::scope::REQUIRE_SIGNED);
    // the private key, read from its file on this computer (it is never printed)
    let secret = std::fs::read_to_string(key_file)
        .map_err(|e| format!("can't read the private key file: {e}"))?;
    // the rules file, as text
    let text = std::fs::read_to_string(rules_file)
        .map_err(|e| format!("can't read the rules file: {e}"))?;
    // the rules with any old signature taken off the scope line, so a changed scope can be signed again
    let unsigned: String = text
        .lines()
        .map(
            |line| match line.trim_start().starts_with("protect:") && line.contains("scope") {
                // the part before an old " signed ..." (the signature is always the last word)
                true => strip_old_signature(line),
                // every other line stays as it is
                false => line.to_string(),
            },
        )
        .collect::<Vec<_>>()
        .join("\n");
    // a private key file given as the rules file (the two swapped) is refused without showing any of it
    if looks_like_private_key(&text) {
        return Err("the rules file looks like a private key: give the key file first, then the rules file".into());
    }
    // read the rules the same way the guard will; on a mistake only the count is shown, never the lines,
    // so nothing secret that ended up in the wrong file is ever printed
    let rules = origuard_core::parse_rules(&unsigned, rules_file).map_err(|e| {
        format!("the rules file has {} mistake(s); run `origuard check` on it to see them", e.errors.len())
    })?;
    // a signed scope must have an end date (the guard refuses one without)
    if rules.scope.as_ref().is_some_and(|s| s.ends_on().is_none()) {
        return Err("add an end date to the scope line first, like until 2027-01-31".into());
    }
    // the scope line must be there
    let scope = rules
        .scope
        .ok_or("the rules file has no protect: scope line to sign")?;
    // the exact text the guard checks, and its signature
    let message = origuard_core::scope::signed_message(scope.listed(), scope.ends_on());
    let signature = origuard_licence::sign_scope(&secret, &message)?;
    // the systems, each in quotes, then the end date if there is one
    let systems: Vec<String> = scope.listed().iter().map(|e| format!("\"{e}\"")).collect();
    let until = scope
        .ends_on()
        .map(|d| format!(" until {d}"))
        .unwrap_or_default();
    // the signed line to paste in place of the old scope line
    println!(
        "protect: scope {}{until} signed {signature}",
        systems.join(", ")
    );
    // warn if this key isn't one the guard trusts (built into OriGuard), so the line would be refused
    if !origuard_licence::check_scope(&message, &signature) {
        eprintln!("origuard-licence: warning: this key is not one of the owner keys built into OriGuard, so the guard will refuse this line");
    }
    Ok(())
}

/// A scope line without its old "signed <signature>" ending (unchanged if it has none).
fn strip_old_signature(line: &str) -> String {
    // only look after the last quote, so a host is never cut
    let after_quotes = line.rfind(['"', '\'']).map_or(0, |i| i + 1);
    // the tail with only A-Z made small, so positions match the line byte for byte
    let tail = line[after_quotes..].to_ascii_lowercase();
    // the last word "signed" with any space or tab before and after it
    let at = tail
        .match_indices("signed")
        .map(|(i, _)| i)
        .filter(|&i| i > 0 && tail[..i].ends_with(char::is_whitespace) && tail[i + 6..].starts_with(char::is_whitespace))
        .last();
    match at {
        // keep what came before it
        Some(at) => line[..after_quotes + at].trim_end().to_string(),
        // no old signature
        None => line.to_string(),
    }
}

/// True if a file's text is one line of 43 base64 letters: the shape of an OriGuard private key file.
fn looks_like_private_key(text: &str) -> bool {
    // the text without spaces or line breaks round it
    let t = text.trim();
    // a 32-byte key in base64 without padding is 43 letters of A-Z, a-z, 0-9, - and _
    t.len() == 43 && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn keygen(file: &str) -> Result<(), String> {
    if std::path::Path::new(file).exists() {
        return Err(format!(
            "{file} already exists; not overwriting a private key"
        ));
    }
    let (secret, public) = origuard_licence::keygen()?;
    write_private(file, &secret)?;
    println!("Private key saved in {file}. Keep it secret and backed up, and never commit it.");
    println!("Public key (safe to share, goes into PUBLIC_KEYS): {public}");
    Ok(())
}

#[cfg(unix)]
fn write_private(file: &str, secret: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(file)
        .map_err(|e| e.to_string())?;
    f.write_all(secret.as_bytes()).map_err(|e| e.to_string())
}

#[cfg(not(unix))]
fn write_private(file: &str, secret: &str) -> Result<(), String> {
    std::fs::write(file, secret).map_err(|e| e.to_string())
}

fn show(r: Result<origuard_licence::Licence, String>) -> Result<(), String> {
    let l = r?;
    println!(
        "valid: {} for {} (plan {}, features: {})",
        l.id,
        l.to,
        l.plan,
        if l.features.is_empty() {
            "-".into()
        } else {
            l.features.join(", ")
        }
    );
    Ok(())
}
