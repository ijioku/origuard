// LEARNING COPY of licence/src/main.rs. Each "// ^" line explains the code line just above it.

//! origuard-licence: the owner's tool for licence keys.
//!
//!   origuard-licence keygen <file>            make a key pair; the private key goes in <file> (keep it secret,
//!                                             never commit it), the public key is printed
//!   origuard-licence sign <private key file> <id> <customer> <plan> <features,comma,separated> <expires YYYY-MM-DD>
//!   origuard-licence check <key> [public key]  check a key (with the built-in public keys, or the one given)
use std::process::ExitCode;
// ^ ExitCode = the number a program gives back when it ends (0 = success).

fn main() -> ExitCode {
// ^ The program starts here and gives back an exit code.
    let args: Vec<String> = std::env::args().skip(1).collect();
    // ^ the words typed after the program's name
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    // ^ the same words as borrowed text (easier to match)
    let result = match a.as_slice() {
    // ^ which command was typed?
        ["keygen", file] => keygen(file),
        // ^ "keygen <file>": make a key pair
        ["sign", file, id, to, plan, features, expires] => {
        // ^ "sign ...": make a customer key:
            std::fs::read_to_string(file)
            // ^ read the private key file
                .map_err(|e| format!("can't read the private key file: {e}"))
                // ^ (or error)
                .and_then(|secret| {
                // ^ then:
                    let features: Vec<&str> =
                    // ^ split the features at commas...
                        features.split(',').map(str::trim).filter(|f| !f.is_empty()).collect();
                        // ^ (trim each, drop empty ones)
                    origuard_licence::sign(&secret, id, to, plan, &features, expires)
                    // ^ make the key
                })
                // ^ End of this block.
                .map(|key| println!("{key}"))
                // ^ and print it
        }
        // ^ End of this block.
        ["check", key] => show(origuard_licence::check(key, origuard_licence::today())),
        // ^ "check <key>": check with the built-in public keys
        ["check", key, public] => show(origuard_licence::check_with(
        // ^ "check <key> <public>": check with the given public key...
            key,
            // ^ (the key)
            &[public],
            // ^ (the public key)
            origuard_licence::today(),
            // ^ (today)
        )),
        // ^ End of this block.
        _ => Err("usage: origuard-licence keygen <file> | sign <private key file> <id> <customer> <plan> <features> <YYYY-MM-DD> | check <key> [public key]".into()),
        // ^ anything else: show how to use it
    };
    // ^ End of this block.
    match result {
    // ^ how did it go?
        Ok(()) => ExitCode::SUCCESS,
        // ^ fine: exit code "success"
        Err(e) => {
        // ^ an error:
            eprintln!("origuard-licence: {e}");
            // ^ print it
            ExitCode::FAILURE
            // ^ exit code "failure"
        }
        // ^ End of this block.
    }
    // ^ End of this block.
}
// ^ End of this block.

fn keygen(file: &str) -> Result<(), String> {
// ^ Make a key pair and save the private half.
    if std::path::Path::new(file).exists() {
    // ^ the file already exists?
        return Err(format!(
        // ^ refuse (never overwrite a private key)...
            "{file} already exists; not overwriting a private key"
            // ^ (the message)
        ));
        // ^ End of this block.
    }
    // ^ End of this block.
    let (secret, public) = origuard_licence::keygen()?;
    // ^ make the pair
    write_private(file, &secret)?;
    // ^ save the private half
    println!("Private key saved in {file}. Keep it secret and backed up, and never commit it.");
    // ^ say where it is, and to keep it secret
    println!("Public key (safe to share, goes into PUBLIC_KEYS): {public}");
    // ^ print the public half (safe to share)
    Ok(())
    // ^ done
}
// ^ End of this block.

#[cfg(unix)]
// ^ Only on Mac and Linux ("unix"):
fn write_private(file: &str, secret: &str) -> Result<(), String> {
// ^ save the private key so only you can read it
    use std::io::Write;
    // ^ the ability to write
    use std::os::unix::fs::OpenOptionsExt;
    // ^ the ability to set file permissions
    let mut f = std::fs::OpenOptions::new()
    // ^ open the file...
        .write(true)
        // ^ (for writing)
        .create_new(true)
        // ^ (only if it doesn't exist yet)
        .mode(0o600)
        // ^ (permissions 600 = only the owner can read and write it)
        .open(file)
        // ^ (this file)
        .map_err(|e| e.to_string())?;
        // ^ (or error)
    f.write_all(secret.as_bytes()).map_err(|e| e.to_string())
    // ^ write the key
}
// ^ End of this block.

#[cfg(not(unix))]
// ^ On other systems (Windows):
fn write_private(file: &str, secret: &str) -> Result<(), String> {
// ^ save the private key
    std::fs::write(file, secret).map_err(|e| e.to_string())
    // ^ write it to the file
}
// ^ End of this block.

fn show(r: Result<origuard_licence::Licence, String>) -> Result<(), String> {
// ^ Print a checked licence, or pass on the error.
    let l = r?;
    // ^ the licence (or stop with its error)
    println!(
    // ^ print:
        "valid: {} for {} (plan {}, features: {})",
        // ^ (the line's layout)
        l.id,
        // ^ (id)
        l.to,
        // ^ (who for)
        l.plan,
        // ^ (plan)
        if l.features.is_empty() {
        // ^ (features:)
            "-".into()
            // ^ none: "-"
        } else {
        // ^ Otherwise (if the test above was false), do this instead:
            l.features.join(", ")
            // ^ or the list
        }
        // ^ End of this block.
    );
    // ^ End of this block.
    Ok(())
    // ^ done
}
// ^ End of this block.
