//! origuard-licence: the owner's tool for licence keys.
//!
//!   origuard-licence keygen <file>            make a key pair; the private key goes in <file> (keep it secret,
//!                                             never commit it), the public key is printed
//!   origuard-licence sign <private key file> <id> <customer> <plan> <features,comma,separated> <expires YYYY-MM-DD>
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
        ["check", key] => show(origuard_licence::check(key, origuard_licence::today())),
        ["check", key, public] => show(origuard_licence::check_with(
            key,
            &[public],
            origuard_licence::today(),
        )),
        _ => Err("usage: origuard-licence keygen <file> | sign <private key file> <id> <customer> <plan> <features> <YYYY-MM-DD> | check <key> [public key]".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("origuard-licence: {e}");
            ExitCode::FAILURE
        }
    }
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
