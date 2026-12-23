// LEARNING COPY of licence/src/lib.rs. Each "// ^" line explains the code line just above it.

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
// ^ base64 (writing bytes as safe letters), the web-safe kind with no "=" padding, under the short name B64.
use base64::Engine as _;
// ^ Bring in base64's encode/decode abilities ("as _" = we only need the abilities, not the name).
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
// ^ ed25519_dalek: a well-known toolkit for Ed25519 digital signatures. A signature is like a wax seal: only the owner's private stamp can make it, anyone can check it.
use serde_json::{json, Value};
// ^ JSON tools.

/// The owner's public keys (base64). Only keys signed by one of these are accepted. Empty until the owner
/// makes a key pair with `origuard-licence keygen` and adds the public half here, so no key works before that.
pub const PUBLIC_KEYS: &[&str] = &[];
// ^ The list of trusted public keys. Empty (&[]) for now, so NO key works until the owner adds theirs (fail closed).

const PREFIX: &str = "OG1.";
// ^ Every key starts with "OG1." (OriGuard key, version 1).

/// A checked licence.
#[derive(Debug, Clone, PartialEq)]
// ^ Free abilities: print, copy, compare.
pub struct Licence {
// ^ A checked licence: the details inside a valid key.
    pub id: String,
    // ^ the key's id
    pub to: String,
    // ^ who it's for
    pub plan: String,
    // ^ the plan, e.g. "pro" or "owner"
    pub features: Vec<String>,
    // ^ the paid features it switches on
    /// last valid day, as days since 1970-01-01
    pub expires: i64,
    // ^ the last valid day (a day number)
}
// ^ End of this block.

impl Licence {
// ^ Licence's functions:
    /// True when this licence switches on `feature`. The owner plan switches on every paid feature.
    pub fn allows(&self, feature: &str) -> bool {
    // ^ Does this licence switch on this feature?
        self.plan == "owner" || self.features.iter().any(|f| f == feature)
        // ^ yes if it's the owner plan, or the feature is in the list
    }
    // ^ End of this block.
}
// ^ End of this block.

/// Check `key` against the built-in public keys, on day `today` (days since 1970-01-01).
pub fn check(key: &str, today: i64) -> Result<Licence, String> {
// ^ Check a key against the built-in public keys.
    check_with(key, PUBLIC_KEYS, today)
    // ^ (use check_with with the built-in list)
}
// ^ End of this block.

/// Check `key` against the given public keys (base64), on day `today`.
pub fn check_with(key: &str, public_keys: &[&str], today: i64) -> Result<Licence, String> {
// ^ Check a key against a given list of public keys. Gives back the Licence, or a reason it's not valid.
    let key = key.trim();
    // ^ trim spaces
    let rest = key
    // ^ the key must start with "OG1."...
        .strip_prefix(PREFIX)
        // ^ (cut it off)
        .ok_or("not an OriGuard licence key")?;
        // ^ ...or else: error ("?" stops here)
    let (details_b64, sig_b64) = rest.split_once('.').ok_or("the key is incomplete")?;
    // ^ cut the rest at the dot: details, then signature (or error if there's no dot)
    if sig_b64.contains('.') {
    // ^ a second dot in the signature part?
        return Err("the key has extra parts".into());
        // ^ error
    }
    // ^ End of this block.
    let sig_bytes = B64
    // ^ decode the signature...
        .decode(sig_b64)
        // ^ (from base64)
        .map_err(|_| "the signature is damaged")?;
        // ^ (or error)
    let sig = Signature::from_slice(&sig_bytes).map_err(|_| "the signature is damaged")?;
    // ^ ...into a Signature (or error)
    let signed = format!("{PREFIX}{details_b64}");
    // ^ the exact text that was signed: "OG1." + the details
    let trusted = public_keys.iter().any(|pk| {
    // ^ was it sealed by ANY trusted public key?
        B64.decode(pk)
        // ^ decode the public key
            .ok()
            // ^ (if it decoded)
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            // ^ (it must be exactly 32 bytes)
            .and_then(|b| VerifyingKey::from_bytes(&b).ok())
            // ^ (turn it into a public key)
            .is_some_and(|vk| vk.verify_strict(signed.as_bytes(), &sig).is_ok())
            // ^ (and the seal must check out, strictly)
    });
    // ^ End of this block.
    if !trusted {
    // ^ not sealed by a trusted key?
        return Err("the key was not signed by the OriGuard owner".into());
        // ^ error
    }
    // ^ End of this block.
    let details = B64
    // ^ decode the details...
        .decode(details_b64)
        // ^ (from base64)
        .map_err(|_| "the key details are damaged")?;
        // ^ (or error)
    let text = std::str::from_utf8(&details).map_err(|_| "the key details are damaged")?;
    // ^ they must be valid text (or error)
    if origuard_has_repeated_keys(text) {
    // ^ repeated JSON keys?
        return Err("the key details are damaged".into());
        // ^ error (two readers could see different details)
    }
    // ^ End of this block.
    let v: Value = serde_json::from_str(text).map_err(|_| "the key details are damaged")?;
    // ^ read the details as JSON (or error)
    let field = |name: &str| v.get(name).and_then(Value::as_str).map(str::to_string);
    // ^ helper: get a text field by name
    let expires = field("expires")
    // ^ the expiry date...
        .as_deref()
        // ^ (as text)
        .and_then(parse_day)
        // ^ (turned into a day number)
        .ok_or("the key has no valid expiry date")?;
        // ^ (or error)
    let licence = Licence {
    // ^ fill in the Licence:
        id: field("id").ok_or("the key has no id")?,
        // ^ id (or error)
        to: field("to").ok_or("the key has no owner name")?,
        // ^ who it's for (or error)
        plan: field("plan").ok_or("the key has no plan")?,
        // ^ plan (or error)
        features: v
        // ^ the features:
            .get("features")
            // ^ (the "features" field)
            .and_then(Value::as_array)
            // ^ (as a list)
            .map(|a| {
            // ^ (if it is one:)
                a.iter()
                // ^ (walk it)
                    .filter_map(Value::as_str)
                    // ^ (keep text items)
                    .map(str::to_string)
                    // ^ (copied)
                    .collect()
                    // ^ (gathered)
            })
            // ^ End of this block.
            .unwrap_or_default(),
            // ^ (or an empty list)
        expires,
        // ^ the expiry day
    };
    // ^ End of this block.
    if today > licence.expires {
    // ^ today is after the expiry day?
        return Err(format!(
        // ^ error...
            "the key expired on {}",
            // ^ (saying when it expired)
            field("expires").unwrap_or_default()
            // ^ (the date)
        ));
        // ^ End of this block.
    }
    // ^ End of this block.
    Ok(licence)
    // ^ valid: give back the licence
}
// ^ End of this block.

/// Repeated JSON keys could let two readers see different details; refuse them.
fn origuard_has_repeated_keys(text: &str) -> bool {
// ^ Does the JSON have a key twice?
    origuard_core::json_has_duplicate_keys(text)
    // ^ (use the engine's checker)
}
// ^ End of this block.

/// Make a key (owner only). `secret` is the 32-byte private key in base64.
pub fn sign(
// ^ MAKE a key (only the owner can, because it needs the private key).
    secret: &str,
    // ^ the private key (base64)
    id: &str,
    // ^ the key's id
    to: &str,
    // ^ who it's for
    plan: &str,
    // ^ the plan
    features: &[&str],
    // ^ the features
    expires: &str,
    // ^ the expiry date as text
) -> Result<String, String> {
// ^ gives back the new key, or an error
    parse_day(expires).ok_or("the expiry date must look like 2027-12-31")?;
    // ^ the expiry must be a real date
    let bytes = B64
    // ^ decode the private key...
        .decode(secret.trim())
        // ^ (trimmed)
        .map_err(|_| "the private key is damaged")?;
        // ^ (or error)
    let bytes = <[u8; 32]>::try_from(bytes).map_err(|_| "the private key is damaged")?;
    // ^ it must be exactly 32 bytes (or error)
    let sk = SigningKey::from_bytes(&bytes);
    // ^ turn it into a signing key (the private stamp)
    let details =
    // ^ the details as JSON:
        json!({ "id": id, "to": to, "plan": plan, "features": features, "expires": expires });
        // ^ (id, to, plan, features, expires)
    let signed = format!("{PREFIX}{}", B64.encode(details.to_string()));
    // ^ the text to sign: "OG1." + the details in base64
    let sig = sk.sign(signed.as_bytes());
    // ^ stamp it (make the signature)
    Ok(format!("{signed}.{}", B64.encode(sig.to_bytes())))
    // ^ the full key: signed text + "." + the signature in base64
}
// ^ End of this block.

/// A new key pair: (private, public), both base64.
pub fn keygen() -> Result<(String, String), String> {
// ^ Make a new key pair (private stamp + public checker).
    let mut seed = [0u8; 32];
    // ^ 32 empty bytes
    getrandom::fill(&mut seed).map_err(|e| format!("no randomness available: {e}"))?;
    // ^ fill them with truly random bytes from the computer (or error)
    let sk = SigningKey::from_bytes(&seed);
    // ^ make the private key from them
    Ok((B64.encode(seed), B64.encode(sk.verifying_key().to_bytes())))
    // ^ give back both, as base64 text
}
// ^ End of this block.

/// "2027-12-31" -> days since 1970-01-01.
pub fn parse_day(s: &str) -> Option<i64> {
// ^ A date like "2027-12-31" -> a day number (days since 1 Jan 1970).
    let mut parts = s.split('-');
    // ^ cut at "-"
    let (y, m, d) = (parts.next()?, parts.next()?, parts.next()?);
    // ^ year, month and day (or None if missing)
    if parts.next().is_some() || y.len() != 4 || m.len() != 2 || d.len() != 2 {
    // ^ any extra part, or the wrong lengths?
        return None;
        // ^ not a date
    }
    // ^ End of this block.
    let (y, m, d): (i64, i64, i64) = (y.parse().ok()?, m.parse().ok()?, d.parse().ok()?);
    // ^ read the three as numbers (or None)
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    // ^ a leap year? (every 4 years, except every 100, except every 400)
    let month_days = [
    // ^ the days in each month:
        31,
        // ^ January
        if leap { 29 } else { 28 },
        // ^ February: 29 in a leap year, else 28
        31,
        // ^ March
        30,
        // ^ April
        31,
        // ^ May
        30,
        // ^ June
        31,
        // ^ July
        31,
        // ^ August
        30,
        // ^ September
        31,
        // ^ October
        30,
        // ^ November
        31,
        // ^ December
    ];
    // ^ End of this block.
    if !(1..=12).contains(&m) || d < 1 || d > month_days[(m - 1) as usize] {
    // ^ month not 1-12, or day out of range?
        return None;
        // ^ not a date
    }
    // ^ End of this block.
    // days from civil (Howard Hinnant's method)
    let y2 = if m <= 2 { y - 1 } else { y };
    // ^ count from March (so February's odd length falls at the end of the year)
    let era = y2.div_euclid(400);
    // ^ which 400-year era
    let yoe = y2 - era * 400;
    // ^ the year inside that era
    let mp = (m + 9) % 12;
    // ^ the month, counted from March
    let doy = (153 * mp + 2) / 5 + d - 1;
    // ^ the day of the year
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    // ^ the day inside the era
    Some(era * 146097 + doe - 719468)
    // ^ the day number since 1970 (a well-known formula, written once and tested)
}
// ^ End of this block.

/// Today, as days since 1970-01-01 (from the system clock).
pub fn today() -> i64 {
// ^ Today's day number.
    std::time::SystemTime::now()
    // ^ read the clock...
        .duration_since(std::time::UNIX_EPOCH)
        // ^ (time since 1970)
        .map(|d| (d.as_secs() / 86400) as i64)
        // ^ (in whole days: seconds / 86,400)
        .unwrap_or(0)
        // ^ (or 0 if the clock is wrong)
}
// ^ End of this block.

#[cfg(test)]
// ^ Only when testing:
mod tests;
// ^ the tests are in tests.rs
