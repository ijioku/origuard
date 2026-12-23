use super::*;

fn pair() -> (String, String) {
    keygen().unwrap()
}

const DAY_2026_12_15: i64 = 20802;

#[test]
fn dates() {
    assert_eq!(parse_day("1970-01-01"), Some(0));
    assert_eq!(parse_day("2026-12-15"), Some(DAY_2026_12_15));
    assert!(parse_day("2028-02-29").is_some());
    assert_eq!(parse_day("2027-02-29"), None);
    assert_eq!(parse_day("2027-13-01"), None);
    assert_eq!(parse_day("27-1-1"), None);
}

#[test]
fn a_signed_key_works_and_switches_on_only_its_features() {
    let (sk, pk) = pair();
    let key = sign(&sk, "k1", "Acme Ltd", "pro", &["meaning"], "2027-12-31").unwrap();
    let l = check_with(&key, &[&pk], DAY_2026_12_15).unwrap();
    assert_eq!(l.to, "Acme Ltd");
    assert!(l.allows("meaning"));
    assert!(!l.allows("mcp-approvals"));
}

#[test]
fn owner_plan_switches_on_every_paid_feature() {
    let (sk, pk) = pair();
    let key = sign(&sk, "o1", "Owner", "owner", &[], "2030-01-01").unwrap();
    assert!(check_with(&key, &[&pk], DAY_2026_12_15)
        .unwrap()
        .allows("anything"));
}

#[test]
fn attacks_on_keys_are_refused() {
    let (sk, pk) = pair();
    let (other_sk, _) = pair();
    let key = sign(&sk, "k1", "Acme", "pro", &["meaning"], "2027-12-31").unwrap();
    let ok = |k: &str| check_with(k, &[&pk], DAY_2026_12_15).is_ok();
    assert!(ok(&key));
    // signed by someone else's private key
    assert!(!ok(&sign(
        &other_sk,
        "k1",
        "Acme",
        "owner",
        &[],
        "2099-01-01"
    )
    .unwrap()));
    // details changed: plan upgraded to owner, signature kept
    let parts: Vec<&str> = key.split('.').collect();
    let forged = B64
        .encode(r#"{"id":"k1","to":"Acme","plan":"owner","features":[],"expires":"2099-01-01"}"#);
    assert!(!ok(&format!("OG1.{forged}.{}", parts[2])));
    // signature removed, damaged or swapped for zeros
    assert!(!ok(&format!("OG1.{}", parts[1])));
    assert!(!ok(&format!("OG1.{}.", parts[1])));
    assert!(!ok(&format!("OG1.{}.{}", parts[1], B64.encode([0u8; 64]))));
    let mut flipped = parts[2].to_string().into_bytes();
    flipped[5] = if flipped[5] == b'A' { b'B' } else { b'A' };
    assert!(!ok(&format!(
        "OG1.{}.{}",
        parts[1],
        String::from_utf8(flipped).unwrap()
    )));
    // extra parts, wrong prefix, empty, junk
    assert!(!ok(&format!("{key}.extra")));
    assert!(!ok(&key.replacen("OG1.", "OG2.", 1)));
    assert!(!ok(""));
    assert!(!ok("OG1..."));
    // no trusted public keys at all: nothing works
    assert!(check_with(&key, &[], DAY_2026_12_15).is_err());
    // a key signed by anyone but the owner fails against the built-in keys
    assert!(check(&key, DAY_2026_12_15).is_err());
}

#[test]
fn expired_keys_stop_working_the_day_after() {
    let (sk, pk) = pair();
    let key = sign(&sk, "k1", "Acme", "pro", &["meaning"], "2026-12-15").unwrap();
    assert!(check_with(&key, &[&pk], DAY_2026_12_15).is_ok());
    let err = check_with(&key, &[&pk], DAY_2026_12_15 + 1).unwrap_err();
    assert!(err.contains("expired"));
}

#[test]
fn a_bad_expiry_is_refused_when_signing() {
    let (sk, _) = pair();
    assert!(sign(&sk, "k1", "Acme", "pro", &[], "next year").is_err());
}

#[test]
fn more_attacks_on_keys() {
    let (sk, pk) = pair();
    let key = sign(&sk, "k1", "Acme", "pro", &["meaning"], "2027-12-31").unwrap();
    let ok = |k: &str| check_with(k, &[&pk], DAY_2026_12_15).is_ok();
    // a huge key is refused quickly, not a crash
    assert!(!ok(&format!(
        "OG1.{}.{}",
        "A".repeat(5_000_000),
        "B".repeat(100)
    )));
    // spaces around the key are fine; spaces or line breaks inside it are not
    assert!(ok(&format!("  {key}\n")));
    assert!(!ok(&key.replacen('.', ". ", 1)));
    // standard base64 ('+', '/', '=') instead of the URL-safe form is refused
    assert!(!ok(&format!("{key}=")));
    // a feature name with extra spaces or capitals doesn't match
    let l = check_with(&key, &[&pk], DAY_2026_12_15).unwrap();
    assert!(!l.allows("Meaning") && !l.allows(" meaning"));
    // details that add "owner" as a feature don't make it an owner key
    let k2 = sign(&sk, "k2", "Acme", "pro", &["owner"], "2027-12-31").unwrap();
    assert!(!check_with(&k2, &[&pk], DAY_2026_12_15)
        .unwrap()
        .allows("audit"));
    // a public key that is junk, or the wrong length, is ignored rather than trusted
    assert!(check_with(&key, &["junk", "AAAA"], DAY_2026_12_15).is_err());
}

// The built-in owner keys must each be a real Ed25519 public key: a typo would quietly switch every paid
// feature off, so catch it here instead
#[test]
fn built_in_public_keys_are_real_keys() {
    // at least one owner key is built in
    assert!(!PUBLIC_KEYS.is_empty());
    for pk in PUBLIC_KEYS {
        // base64 that turns into exactly 32 bytes
        let bytes = B64.decode(pk).expect("public key is not base64");
        let bytes: [u8; 32] = bytes.try_into().expect("public key is not 32 bytes");
        // and those bytes are a valid point on the curve
        assert!(VerifyingKey::from_bytes(&bytes).is_ok(), "public key is not valid");
    }
    // no key is listed twice
    let mut seen = std::collections::HashSet::new();
    assert!(PUBLIC_KEYS.iter().all(|k| seen.insert(*k)));
}

// A key signed by a stranger, with the owner's plan and every feature written in, is still refused
#[test]
fn a_strangers_owner_key_is_refused_by_the_built_in_keys() {
    let (secret, _public) = pair();
    let key = sign(&secret, "x1", "Mallory", "owner", &[], "2099-01-01").unwrap();
    assert!(check(&key, DAY_2026_12_15).is_err());
}
