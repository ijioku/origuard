// LEARNING COPY of licence/src/tests.rs. Each "// ^" line explains the code line just above it.

use super::*;
// ^ Use everything from the licence file (the "super" = the file one level up).

fn pair() -> (String, String) {
// ^ A helper: make a new key pair (private, public).
    keygen().unwrap()
    // ^ Make it. .unwrap() = "this must work; crash the test if not".
}
// ^ End of this block.

const DAY_2026_12_15: i64 = 20802;
// ^ A fixed "today": 15 Dec 2026, counted as days since 1 Jan 1970. A fixed date keeps the tests steady.

#[test]
// ^ "#[test]" = the next function is a test.
fn dates() {
// ^ Test: reading dates.
    assert_eq!(parse_day("1970-01-01"), Some(0));
    // ^ 1 Jan 1970 is day 0.
    assert_eq!(parse_day("2026-12-15"), Some(DAY_2026_12_15));
    // ^ 15 Dec 2026 is day 20802.
    assert!(parse_day("2028-02-29").is_some());
    // ^ 29 Feb 2028 is real (a leap year).
    assert_eq!(parse_day("2027-02-29"), None);
    // ^ 29 Feb 2027 isn't real, so it's refused.
    assert_eq!(parse_day("2027-13-01"), None);
    // ^ Month 13 isn't real.
    assert_eq!(parse_day("27-1-1"), None);
    // ^ A short form like "27-1-1" is refused.
}
// ^ End of this block.

#[test]
// ^ A test.
fn a_signed_key_works_and_switches_on_only_its_features() {
// ^ Test: a signed key works and switches on only its own features.
    let (sk, pk) = pair();
    // ^ Make a key pair.
    let key = sign(&sk, "k1", "Acme Ltd", "pro", &["meaning"], "2027-12-31").unwrap();
    // ^ Sign a key for Acme Ltd, plan pro, feature "meaning", ending 31 Dec 2027.
    let l = check_with(&key, &[&pk], DAY_2026_12_15).unwrap();
    // ^ Check it, trusting our public key, on our fixed "today".
    assert_eq!(l.to, "Acme Ltd");
    // ^ It's for Acme Ltd.
    assert!(l.allows("meaning"));
    // ^ "meaning" is switched on.
    assert!(!l.allows("mcp-approvals"));
    // ^ "mcp-approvals" is NOT (it wasn't in the key).
}
// ^ End of this block.

#[test]
// ^ A test.
fn owner_plan_switches_on_every_paid_feature() {
// ^ Test: the owner plan switches on every paid feature.
    let (sk, pk) = pair();
    // ^ Make a key pair.
    let key = sign(&sk, "o1", "Owner", "owner", &[], "2030-01-01").unwrap();
    // ^ Sign an owner key (no feature list needed).
    assert!(check_with(&key, &[&pk], DAY_2026_12_15)
    // ^ Check it...
        .unwrap()
        // ^ ...it must work...
        .allows("anything"));
        // ^ ...and allow any feature name.
}
// ^ End of this block.

#[test]
// ^ A test.
fn attacks_on_keys_are_refused() {
// ^ Test: attacks on keys are refused.
    let (sk, pk) = pair();
    // ^ Our key pair.
    let (other_sk, _) = pair();
    // ^ Someone else's private key.
    let key = sign(&sk, "k1", "Acme", "pro", &["meaning"], "2027-12-31").unwrap();
    // ^ A real key from us.
    let ok = |k: &str| check_with(k, &[&pk], DAY_2026_12_15).is_ok();
    // ^ A helper "ok": does this key pass the check?
    assert!(ok(&key));
    // ^ Our real key passes.
    // signed by someone else's private key
    // ^ A note: a key made with someone else's private stamp.
    assert!(!ok(&sign(
    // ^ It must fail. Sign with the other key...
        &other_sk,
        // ^ (the other private key)
        "k1",
        // ^ (id)
        "Acme",
        // ^ (who for)
        "owner",
        // ^ (plan: owner, to try to get everything)
        &[],
        // ^ (no features)
        "2099-01-01"
        // ^ (ends in 2099)
    )
    // ^ End of this block.
    .unwrap()));
    // ^ ...
    // details changed: plan upgraded to owner, signature kept
    // ^ A note: the details changed to "owner", but the old signature kept.
    let parts: Vec<&str> = key.split('.').collect();
    // ^ Split our real key into its parts.
    let forged = B64
    // ^ Forged details: written by hand and packed in base64 (a way to write data as safe letters)...
        .encode(r#"{"id":"k1","to":"Acme","plan":"owner","features":[],"expires":"2099-01-01"}"#);
        // ^ ...the r#"..."# form lets the text hold quote marks.
    assert!(!ok(&format!("OG1.{forged}.{}", parts[2])));
    // ^ The forged key fails (the signature doesn't fit the new details).
    // signature removed, damaged or swapped for zeros
    // ^ A note: signature removed, emptied or replaced.
    assert!(!ok(&format!("OG1.{}", parts[1])));
    // ^ No signature part: fails.
    assert!(!ok(&format!("OG1.{}.", parts[1])));
    // ^ An empty signature: fails.
    assert!(!ok(&format!("OG1.{}.{}", parts[1], B64.encode([0u8; 64]))));
    // ^ A signature of all zeros: fails.
    let mut flipped = parts[2].to_string().into_bytes();
    // ^ Take a copy of the real signature as bytes.
    flipped[5] = if flipped[5] == b'A' { b'B' } else { b'A' };
    // ^ Change one letter in it (A becomes B, or anything else becomes A).
    assert!(!ok(&format!(
    // ^ That key must fail...
        "OG1.{}.{}",
        // ^ (the pattern)
        parts[1],
        // ^ (the details)
        String::from_utf8(flipped).unwrap()
        // ^ (the changed signature)
    )));
    // ^ End of this block.
    // extra parts, wrong prefix, empty, junk
    // ^ A note: more broken shapes.
    assert!(!ok(&format!("{key}.extra")));
    // ^ An extra part on the end: fails.
    assert!(!ok(&key.replacen("OG1.", "OG2.", 1)));
    // ^ A wrong start (OG2 instead of OG1): fails.
    assert!(!ok(""));
    // ^ An empty key: fails.
    assert!(!ok("OG1..."));
    // ^ Only dots: fails.
    // no trusted public keys at all: nothing works (the shipped state until the owner adds one)
    // ^ A note: with no trusted public key, nothing works. This is how it ships until Dozen adds the real public key.
    assert!(check_with(&key, &[], DAY_2026_12_15).is_err());
    // ^ Check with an empty list of public keys: error.
    assert!(check(&key, DAY_2026_12_15).is_err());
    // ^ The normal check (using the built-in list, empty for now): error.
}
// ^ End of this block.

#[test]
// ^ A test.
fn expired_keys_stop_working_the_day_after() {
// ^ Test: a key works on its last day and stops the day after.
    let (sk, pk) = pair();
    // ^ Make a key pair.
    let key = sign(&sk, "k1", "Acme", "pro", &["meaning"], "2026-12-15").unwrap();
    // ^ A key that ends on 15 Dec 2026.
    assert!(check_with(&key, &[&pk], DAY_2026_12_15).is_ok());
    // ^ On 15 Dec it works.
    let err = check_with(&key, &[&pk], DAY_2026_12_15 + 1).unwrap_err();
    // ^ On 16 Dec it fails. unwrap_err() = "this must be an error; give me the message".
    assert!(err.contains("expired"));
    // ^ The message says "expired".
}
// ^ End of this block.

#[test]
// ^ A test.
fn a_bad_expiry_is_refused_when_signing() {
// ^ Test: a bad end date is refused when making a key.
    let (sk, _) = pair();
    // ^ Make a key pair (we only need the private one; "_" skips the other).
    assert!(sign(&sk, "k1", "Acme", "pro", &[], "next year").is_err());
    // ^ "next year" isn't a date, so signing fails.
}
// ^ End of this block.

#[test]
// ^ A test.
fn more_attacks_on_keys() {
// ^ Test: more attacks.
    let (sk, pk) = pair();
    // ^ Make a key pair.
    let key = sign(&sk, "k1", "Acme", "pro", &["meaning"], "2027-12-31").unwrap();
    // ^ A real key.
    let ok = |k: &str| check_with(k, &[&pk], DAY_2026_12_15).is_ok();
    // ^ The "ok" helper again.
    // a huge key is refused quickly, not a crash
    // ^ A note: a huge key is refused quickly, without a crash.
    assert!(!ok(&format!(
    // ^ It must fail...
        "OG1.{}.{}",
        // ^ (the pattern)
        "A".repeat(5_000_000),
        // ^ (5 million letters of "details")
        "B".repeat(100)
        // ^ (and a fake signature)
    )));
    // ^ End of this block.
    // spaces around the key are fine; spaces or line breaks inside it are not
    // ^ A note: spaces around the key are fine, but not inside it.
    assert!(ok(&format!("  {key}\n")));
    // ^ Spaces and a line break around it: works.
    assert!(!ok(&key.replacen('.', ". ", 1)));
    // ^ A space after the first dot: fails.
    // standard base64 ('+', '/', '=') instead of the URL-safe form is refused
    // ^ A note: the normal base64 form (with = + /) isn't allowed, only the web-safe one.
    assert!(!ok(&format!("{key}=")));
    // ^ An "=" on the end: fails.
    // a feature name with extra spaces or capitals doesn't match
    // ^ A note: feature names must match exactly.
    let l = check_with(&key, &[&pk], DAY_2026_12_15).unwrap();
    // ^ Check the real key.
    assert!(!l.allows("Meaning") && !l.allows(" meaning"));
    // ^ "Meaning" (capital M) or " meaning" (a space) are not switched on.
    // details that add "owner" as a feature don't make it an owner key
    // ^ A note: putting "owner" in the feature list doesn't make it an owner key.
    let k2 = sign(&sk, "k2", "Acme", "pro", &["owner"], "2027-12-31").unwrap();
    // ^ A pro key with a feature called "owner".
    assert!(!check_with(&k2, &[&pk], DAY_2026_12_15)
    // ^ It does NOT allow...
        .unwrap()
        // ^ ...(after checking it)...
        .allows("audit"));
        // ^ ..."audit". Only the owner PLAN unlocks everything.
    // a public key that is junk, or the wrong length, is ignored rather than trusted
    // ^ A note: a junk public key, or one of the wrong length, is ignored, not trusted.
    assert!(check_with(&key, &["junk", "AAAA"], DAY_2026_12_15).is_err());
    // ^ Checking with only junk public keys fails.
}
// ^ End of this block.
