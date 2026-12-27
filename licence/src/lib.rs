//! OriGuard licence keys, checked offline.
//!
//! A key looks like `OG1.<details>.<signature>`. The details are JSON (who it's for, the plan, the paid
//! features, and an expiry date), and the signature is an Ed25519 signature made with the owner's private
//! key, which never leaves the owner's computer. Anyone can check a key with the public key, but nobody
//! can make or change one without the private key: changing one letter of the details breaks the signature.
//!
//! Paid features switch on only with a valid key. A missing, broken, expired or unsigned key switches on
//! nothing (fail closed). The free core never needs a key, and the always-blocked content list ignores keys.

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{json, Value};

/// The owner's public keys (base64). Only keys signed by one of these are accepted.
/// The matching private key stays on the owner's own computer and is never committed.
pub const PUBLIC_KEYS: &[&str] = &[
    // Dozen's key, made with `origuard-licence keygen` on his PC on 23 Dec 2026
    "oop7LTxjXH8yeUxyMflY0z2SUE4hLmmsBK5RAekDrwA",
];

const PREFIX: &str = "OG1.";

/// A checked licence.
#[derive(Debug, Clone, PartialEq)]
pub struct Licence {
    pub id: String,
    pub to: String,
    pub plan: String,
    pub features: Vec<String>,
    /// last valid day, as days since 1970-01-01
    pub expires: i64,
}

impl Licence {
    /// True when this licence switches on `feature`. The owner plan switches on every paid feature.
    pub fn allows(&self, feature: &str) -> bool {
        self.plan == "owner" || self.features.iter().any(|f| f == feature)
    }
}

/// Check `key` against the built-in public keys, on day `today` (days since 1970-01-01).
pub fn check(key: &str, today: i64) -> Result<Licence, String> {
    check_with(key, PUBLIC_KEYS, today)
}

/// Check `key` against the given public keys (base64), on day `today`.
pub fn check_with(key: &str, public_keys: &[&str], today: i64) -> Result<Licence, String> {
    let key = key.trim();
    let rest = key
        .strip_prefix(PREFIX)
        .ok_or("not an OriGuard licence key")?;
    let (details_b64, sig_b64) = rest.split_once('.').ok_or("the key is incomplete")?;
    if sig_b64.contains('.') {
        return Err("the key has extra parts".into());
    }
    let sig_bytes = B64
        .decode(sig_b64)
        .map_err(|_| "the signature is damaged")?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|_| "the signature is damaged")?;
    let signed = format!("{PREFIX}{details_b64}");
    let trusted = public_keys.iter().any(|pk| {
        B64.decode(pk)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .and_then(|b| VerifyingKey::from_bytes(&b).ok())
            .is_some_and(|vk| vk.verify_strict(signed.as_bytes(), &sig).is_ok())
    });
    if !trusted {
        return Err("the key was not signed by the OriGuard owner".into());
    }
    let details = B64
        .decode(details_b64)
        .map_err(|_| "the key details are damaged")?;
    let text = std::str::from_utf8(&details).map_err(|_| "the key details are damaged")?;
    if origuard_has_repeated_keys(text) {
        return Err("the key details are damaged".into());
    }
    let v: Value = serde_json::from_str(text).map_err(|_| "the key details are damaged")?;
    let field = |name: &str| v.get(name).and_then(Value::as_str).map(str::to_string);
    let expires = field("expires")
        .as_deref()
        .and_then(parse_day)
        .ok_or("the key has no valid expiry date")?;
    let licence = Licence {
        id: field("id").ok_or("the key has no id")?,
        to: field("to").ok_or("the key has no owner name")?,
        plan: field("plan").ok_or("the key has no plan")?,
        features: v
            .get("features")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default(),
        expires,
    };
    if today > licence.expires {
        return Err(format!(
            "the key expired on {}",
            field("expires").unwrap_or_default()
        ));
    }
    Ok(licence)
}

/// Repeated JSON keys could let two readers see different details; refuse them.
fn origuard_has_repeated_keys(text: &str) -> bool {
    origuard_core::json_has_duplicate_keys(text)
}

/// Make a key (owner only). `secret` is the 32-byte private key in base64.
pub fn sign(
    secret: &str,
    id: &str,
    to: &str,
    plan: &str,
    features: &[&str],
    expires: &str,
) -> Result<String, String> {
    parse_day(expires).ok_or("the expiry date must look like 2027-12-31")?;
    let bytes = B64
        .decode(secret.trim())
        .map_err(|_| "the private key is damaged")?;
    let bytes = <[u8; 32]>::try_from(bytes).map_err(|_| "the private key is damaged")?;
    let sk = SigningKey::from_bytes(&bytes);
    let details =
        json!({ "id": id, "to": to, "plan": plan, "features": features, "expires": expires });
    let signed = format!("{PREFIX}{}", B64.encode(details.to_string()));
    let sig = sk.sign(signed.as_bytes());
    Ok(format!("{signed}.{}", B64.encode(sig.to_bytes())))
}

/// Sign a scope's text (owner only, on the owner's own computer). `secret` is the private key in base64.
/// Gives the signature in base64, to put at the end of the scope line after the word "signed".
pub fn sign_scope(secret: &str, message: &str) -> Result<String, String> {
    // the private key file's text, read as base64
    let bytes = B64
        .decode(secret.trim())
        .map_err(|_| "the private key is damaged")?;
    // an Ed25519 private key is exactly 32 bytes
    let bytes = <[u8; 32]>::try_from(bytes).map_err(|_| "the private key is damaged")?;
    // sign the exact scope text, and write the signature as base64 (86 letters)
    Ok(B64.encode(
        SigningKey::from_bytes(&bytes)
            .sign(message.as_bytes())
            .to_bytes(),
    ))
}

/// True if one of the given public keys made this signature for this exact scope text.
pub fn check_scope_with(message: &str, signature: &str, public_keys: &[&str]) -> bool {
    // a damaged signature never matches
    let Some(sig) = B64
        .decode(signature)
        .ok()
        .and_then(|b| Signature::from_slice(&b).ok())
    else {
        return false;
    };
    // any one of the owner's keys may have made it; strict checking refuses odd forms of the same signature
    public_keys.iter().any(|pk| {
        B64.decode(pk)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .and_then(|b| VerifyingKey::from_bytes(&b).ok())
            .is_some_and(|vk| vk.verify_strict(message.as_bytes(), &sig).is_ok())
    })
}

/// The scope checker each OriGuard program hands to the engine: the owner's built-in public keys only.
pub fn check_scope(message: &str, signature: &str) -> bool {
    check_scope_with(message, signature, PUBLIC_KEYS)
}

/// A new key pair: (private, public), both base64.
pub fn keygen() -> Result<(String, String), String> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| format!("no randomness available: {e}"))?;
    let sk = SigningKey::from_bytes(&seed);
    Ok((B64.encode(seed), B64.encode(sk.verifying_key().to_bytes())))
}

/// "2027-12-31" -> days since 1970-01-01.
pub fn parse_day(s: &str) -> Option<i64> {
    let mut parts = s.split('-');
    let (y, m, d) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || y.len() != 4 || m.len() != 2 || d.len() != 2 {
        return None;
    }
    let (y, m, d): (i64, i64, i64) = (y.parse().ok()?, m.parse().ok()?, d.parse().ok()?);
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let month_days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1..=12).contains(&m) || d < 1 || d > month_days[(m - 1) as usize] {
        return None;
    }
    // days from civil (Howard Hinnant's method)
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146097 + doe - 719468)
}

/// Today, as days since 1970-01-01 (from the system clock).
pub fn today() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| (d.as_secs() / 86400) as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests;
