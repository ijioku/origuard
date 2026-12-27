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

// a fixed test key (never the owner's): the same 32 bytes every run, so a plain fn can check with it
const TEST_SEED: [u8; 32] = [7; 32];

// the test key's private half, as base64, the way a private key file holds it
fn test_secret() -> String {
    B64.encode(TEST_SEED)
}

// the test key's public half, as base64
fn test_public() -> String {
    B64.encode(SigningKey::from_bytes(&TEST_SEED).verifying_key().to_bytes())
}

// a scope checker that trusts only the test key (handed to the engine in place of the owner's)
fn test_check(message: &str, signature: &str) -> bool {
    check_scope_with(message, signature, &[test_public().as_str()])
}

// a signed scope line for these systems and end date, made with the test key
fn signed_line(systems: &[&str], until: Option<&str>) -> String {
    // the entries as the engine keeps them
    let listed: Vec<String> = systems.iter().map(|s| s.to_string()).collect();
    // the exact text the engine checks, and its signature
    let message = origuard_core::scope::signed_message(&listed, until);
    let signature = sign_scope(&test_secret(), &message).unwrap();
    // the systems in quotes, the end date, then the signature
    let quoted: Vec<String> = systems.iter().map(|s| format!("\"{s}\"")).collect();
    let until = until.map(|d| format!(" until {d}")).unwrap_or_default();
    format!("protect: scope {}{until} signed {signature}", quoted.join(", "))
}

// signing and checking a scope: only the exact text, only the right key
#[test]
fn scope_signatures() {
    // a signature made for one text
    let message = "origuard-scope-v1\napp.client.com\nuntil none";
    let signature = sign_scope(&test_secret(), message).unwrap();
    // matches with the test key, and is 86 base64 letters long
    assert!(check_scope_with(message, &signature, &[test_public().as_str()]));
    assert_eq!(signature.len(), 86);
    // one changed letter in the text, or a signature checked against the owner's key, never matches
    assert!(!check_scope_with(&message.replace("app", "apq"), &signature, &[test_public().as_str()]));
    assert!(!check_scope(message, &signature));
    // a damaged or empty signature never matches
    assert!(!check_scope_with(message, "abc", &[test_public().as_str()]));
    assert!(!check_scope_with(message, "", &[test_public().as_str()]));
    // a broken private key is a clear mistake
    assert!(sign_scope("not a key", message).is_err());
}

// the whole path: a signed line loads, and any change to it stops the rules from loading
#[test]
fn signed_scopes_in_rules() {
    // the engine checks signatures with the test key in this test program
    origuard_core::scope::set_signature_check(test_check);
    // a later checker can't replace it (the first one stays)
    assert!(!origuard_core::scope::set_signature_check(|_, _| true));
    // a properly signed line loads, and the scope says it was signed
    let line = signed_line(&["app.client.com", "10.20.0.0/16"], Some("2999-12-31"));
    let rules = origuard_core::parse_rules(&line, "t").unwrap();
    assert!(rules.scope.as_ref().unwrap().signed);
    // purple team: every way of widening or changing a signed scope stops the rules from loading
    let tampered = [
        // one more system added
        line.replacen("\"app.client.com\"", "\"app.client.com\", \"evil.example\"", 1),
        // a system changed
        line.replacen("10.20.0.0/16", "10.0.0.0/8", 1),
        // a system taken out (fewer systems is still a change to what was signed)
        line.replacen("\"app.client.com\", ", "", 1),
        // the end date moved later
        line.replacen("2999-12-31", "3000-01-01", 1),
        // the end date taken off
        line.replacen(" until 2999-12-31", "", 1),
        // a wildcard swapped in
        line.replacen("app.client.com", "*.client.com", 1),
        // one letter of the signature changed
        {
            let mut l = line.clone();
            let last = l.pop().unwrap();
            l.push(if last == 'A' { 'B' } else { 'A' });
            l
        },
    ];
    for bad in &tampered {
        assert!(origuard_core::parse_rules(bad, "t").is_err(), "loaded: {bad}");
    }
    // capital letters read the same as small ones (entries are kept in small letters), so this still matches
    let upper = line.replacen("app.client.com", "APP.CLIENT.COM", 1);
    assert!(origuard_core::parse_rules(&upper, "t").is_ok());
    // a signature with the wrong length or letters is refused before it is even checked
    let short = format!("{} signed xyz", line.rsplit_once(" signed ").unwrap().0);
    assert!(origuard_core::parse_rules(&short, "t").is_err());
    // review finding: a signed scope with no end date (an old line reused forever) is refused, even with a good signature
    let forever = signed_line(&["app.client.com"], None);
    assert!(origuard_core::parse_rules(&forever, "t").is_err());
    // a tab before "signed" reads the same as a space
    assert!(origuard_core::parse_rules(&line.replacen(" signed ", "\tsigned ", 1), "t").is_ok());
    // with a signed scope required, an unsigned scope or no scope at all stops the rules from loading
    std::env::set_var(origuard_core::scope::REQUIRE_SIGNED, "1");
    let unsigned = origuard_core::parse_rules("protect: scope \"app.client.com\"", "t");
    let missing = origuard_core::parse_rules("default = allow", "t");
    let signed = origuard_core::parse_rules(&line, "t");
    // review finding: "yes" or "true" also turns the setting on, and "0" or "off" turns it off
    std::env::set_var(origuard_core::scope::REQUIRE_SIGNED, "Yes");
    let yes = origuard_core::parse_rules("default = allow", "t");
    std::env::set_var(origuard_core::scope::REQUIRE_SIGNED, "off");
    let off = origuard_core::parse_rules("default = allow", "t");
    std::env::remove_var(origuard_core::scope::REQUIRE_SIGNED);
    assert!(unsigned.is_err() && missing.is_err() && signed.is_ok());
    assert!(yes.is_err() && off.is_ok());
}
