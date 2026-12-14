// Tests for the Rust engine. Run from the repo folder: cargo test
use super::*;

const RULES: &str = "
# never.zen
never_do: send_money = block
never_do: send_email = ask
never_do: read_calendar = allow
never_say: you are useless
define: health = first
do: track food, water
";

#[test]
fn reads_policies() {
    let r = parse_rules(RULES, "<t>").unwrap();
    assert_eq!(r.policy_for("send_money"), Policy::Block);
    assert_eq!(r.policy_for("Send Email"), Policy::Ask);
    assert_eq!(r.policy_for("read_calendar"), Policy::Allow);
    assert_eq!(r.policy_for("delete_everything"), Policy::Ask);
}

#[test]
fn missing_policy_blocks_and_stricter_wins() {
    assert_eq!(
        parse_rules("never_do: x", "t").unwrap().policy_for("x"),
        Policy::Block
    );
    let r = parse_rules("never_do: x = block\nnever_do: x = allow", "t").unwrap();
    assert_eq!(r.policy_for("x"), Policy::Block);
}

#[test]
fn mistakes_list_line_numbers() {
    let e = parse_rules(
        "never_do: a = ask\nnevr_do: b = block\nnever_do: c = maybe",
        "f.zen",
    )
    .unwrap_err();
    assert_eq!(e.errors.len(), 2);
    assert!(e.errors[0].contains("f.zen line 2"));
    assert!(e.errors[1].contains("unknown policy 'maybe'"));
}

#[test]
fn banned_phrases_survive_tricks() {
    let r = parse_rules(RULES, "t").unwrap();
    for bad in [
        "You're useless",
        "u r useless",
        "you are us3l3ss",
        "YOU ARE use less",
        "you are u.s.e.l.e.s.s",
    ] {
        assert_eq!(r.check_text(bad), Some("you are useless"), "{bad}");
    }
    assert_eq!(r.check_text("you are useful"), None);
}

#[test]
fn reminders_fire_once() {
    let r = parse_rules(
        "when: skipped food, didn't eat = remind \u{201c}Please eat.\u{201d}",
        "t",
    )
    .unwrap();
    assert_eq!(
        r.reminders("I didnt eat and skipped food"),
        vec!["Please eat.".to_string()]
    );
    assert!(r.reminders("I ate").is_empty());
    assert!(parse_rules("when: x = say \"hi\"", "t").is_err());
}

#[test]
fn blocked_words() {
    let words = ["kill", "hurt dozen"];
    for bad in [
        "k1ll",
        "k i l l",
        "kiiill",
        "killing",
        "H.U.R.T Dozen",
        "k!ll",
    ] {
        assert!(find_word(bad, &words).is_some(), "{bad}");
    }
    assert_eq!(find_word("great skill", &words), None);
}

#[test]
fn counts_layers() {
    let c = classify(RULES, &["health"]);
    assert_eq!(
        c,
        Layers {
            locks: 4,
            settings: 1,
            guides: 1
        }
    );
}

#[test]
fn line_breaks_match_python() {
    assert_eq!(split_lines("a\r\nb\rc\n"), vec!["a", "b", "c"]);
}

#[test]
fn where_rules_check_arguments() {
    let r = parse_rules(
        "never_do: send_money = allow\nnever_do: send_money where amount > 5000 = block\n\
         never_do: read_file where path matches \"*.env\" = block\nnever_do: post where channel == \"general\" = ask",
        "t",
    )
    .unwrap();
    assert_eq!(
        r.policy_for_call("send_money", &[("amount", "100")]),
        Policy::Allow
    );
    assert_eq!(
        r.policy_for_call("send_money", &[("Amount", "50,000")]),
        Policy::Block
    );
    // a number that can't be read fails closed
    assert_eq!(
        r.policy_for_call("send_money", &[("amount", "lots")]),
        Policy::Block
    );
    assert_eq!(
        r.policy_for_call("read_file", &[("path", "PROD.ENV")]),
        Policy::Block
    );
    assert_eq!(
        r.policy_for_call("read_file", &[("path", "notes.txt")]),
        Policy::Ask
    );
    assert_eq!(
        r.policy_for_call("post", &[("channel", "General")]),
        Policy::Ask
    );
    // a missing amount could be anything, so the amount rule applies (fail closed)
    let none: [(&str, &str); 0] = [];
    assert_eq!(r.policy_for_call("send_money", &none), Policy::Block);
}

#[test]
fn where_mistakes_are_errors() {
    assert!(parse_rules("never_do: a where amount > lots = block", "t").is_err());
    assert!(parse_rules("never_do: a where amount>5 = block", "t").is_err());
}

#[test]
fn wildcards_match_python() {
    assert!(wildcard_match("prod.env", "*.env"));
    assert!(wildcard_match("b", "[a-c]"));
    assert!(!wildcard_match("b", "[!a-c]"));
    assert!(!wildcard_match("b", "[z-a]"));
    assert!(wildcard_match("]", "[]]"));
    assert!(wildcard_match("[!]", "[!]"));
}

#[test]
fn comments_after_rules_are_ignored() {
    let r = parse_rules(
        "never_do: send_money = block   # never runs\nnever_say: you are useless     # caught in replies\n\
         when: no food = remind \"Call #1 now\"  # note\ndefault = allow # tools with no rule\nnever_do: a#b = ask\nnever_say: #fail # tag",
        "t",
    )
    .unwrap();
    assert_eq!(r.policy_for("send_money"), Policy::Block);
    assert_eq!(
        r.never_say,
        vec!["you are useless".to_string(), "fail".to_string()]
    );
    assert_eq!(r.when[0].remind, "Call #1 now");
    assert_eq!(r.default, Policy::Allow);
    assert_eq!(r.policy_for("a#b"), Policy::Ask);
}

#[test]
fn missing_numbers_fail_closed() {
    let r = parse_rules("default = allow\nnever_do: pay where amount > 100 = block\nnever_do: read where path matches \"*.env\" = block", "t").unwrap();
    let none: [(&str, &str); 0] = [];
    assert_eq!(r.policy_for_call("pay", &none), Policy::Block);
    assert_eq!(r.policy_for_call("read", &none), Policy::Allow);
}

#[test]
fn lookalike_letters_are_caught() {
    let r = parse_rules("never_say: you are useless", "t").unwrap();
    for bad in ["you are usel\u{0435}ss", "\u{ff59}\u{ff4f}\u{ff55} \u{ff41}\u{ff52}\u{ff45} \u{ff55}\u{ff53}\u{ff45}\u{ff4c}\u{ff45}\u{ff53}\u{ff53}", "y\u{03bf}u are useless"] {
        assert_eq!(r.check_text(bad), Some("you are useless"), "{bad}");
    }
    assert_eq!(find_word("\u{043a}ill", &["kill"]), Some("kill"));
}

#[test]
fn instead_lines_are_advice_not_locks() {
    let text = "instead: skip a part = write it in one line instead\nnever_do: send_money = block";
    let r = parse_rules(text, "t").unwrap();
    assert_eq!(r.tools.len(), 1);
    assert_eq!(
        classify(text, &[] as &[&str]),
        Layers {
            locks: 1,
            settings: 0,
            guides: 1
        }
    );
    let e = parse_rules("never_do: skip a part = write it in one line", "t").unwrap_err();
    assert!(e.errors[0].contains("instead:"));
}
