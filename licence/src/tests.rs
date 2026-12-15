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
    // no trusted public keys at all: nothing works (the shipped state until the owner adds one)
    assert!(check_with(&key, &[], DAY_2026_12_15).is_err());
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
