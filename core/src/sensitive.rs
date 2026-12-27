//! Finding secrets and personal data in text, so they can be hidden or blocked.
//!
//! Orizen: `protect: secrets, emails, phones, cards` (hidden by default) or `protect: secrets = block`.
//! Everything here is hand-written scanning with no extra libraries, so it runs anywhere the core runs.
//! It catches common formats, not every possible one: see each finder for what it covers.

/// A kind of sensitive data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    Secret,
    Card,
    Email,
    Phone,
}

impl Kind {
    /// The word used in Orizen (`protect: secrets`) and in the mask (`[hidden secret]`).
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Secret => "secret",
            Kind::Card => "card",
            Kind::Email => "email",
            Kind::Phone => "phone",
        }
    }

    /// Read a kind from Orizen. `personal_data` means emails, phones and cards together.
    pub fn parse_list(word: &str) -> Option<Vec<Kind>> {
        Some(match word {
            "secret" | "secrets" => vec![Kind::Secret],
            "card" | "cards" => vec![Kind::Card],
            "email" | "emails" => vec![Kind::Email],
            "phone" | "phones" => vec![Kind::Phone],
            "personal_data" => vec![Kind::Email, Kind::Phone, Kind::Card],
            _ => return None,
        })
    }
}

/// One piece of sensitive data: its kind and where it is (byte offsets into the text).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Finding {
    pub kind: Kind,
    pub start: usize,
    pub end: usize,
}

/// Find every piece of sensitive data of the given kinds. Findings never overlap and come in text order.
/// When two overlap, the earlier one wins, then the stronger kind (secret, card, email, phone).
pub fn find_sensitive(text: &str, kinds: &[Kind]) -> Vec<Finding> {
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let byte_at = |i: usize| chars.get(i).map_or(text.len(), |(b, _)| *b);
    let mut spans: Vec<(usize, usize, Kind)> = Vec::new();
    // look-alike digits, letters, spaces and dashes read as plain ones, one for one, so positions stay right
    let cs: Vec<char> = chars.iter().map(|(_, c)| plain_char(*c)).collect();
    if kinds.contains(&Kind::Secret) {
        secrets(&cs, &mut spans);
        percent_secrets(&cs, &mut spans);
    }
    if kinds.contains(&Kind::Card) {
        cards(&cs, &mut spans);
    }
    if kinds.contains(&Kind::Email) {
        emails(&cs, &mut spans);
    }
    if kinds.contains(&Kind::Phone) {
        phones(&cs, &mut spans);
    }
    spans.sort_by_key(|&(s, e, k)| (s, k, std::cmp::Reverse(e)));
    let mut out: Vec<Finding> = Vec::new();
    let mut taken_until = 0;
    for (s, e, kind) in spans {
        if s < taken_until || e <= s {
            continue;
        }
        taken_until = e;
        out.push(Finding {
            kind,
            start: byte_at(s),
            end: byte_at(e),
        });
    }
    out
}

/// Replace each finding with `[hidden <kind>]`. Returns the new text and the kinds found, in text order.
pub fn redact(text: &str, kinds: &[Kind]) -> (String, Vec<Kind>) {
    let found = find_sensitive(text, kinds);
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for f in &found {
        out.push_str(&text[last..f.start]);
        out.push_str("[hidden ");
        out.push_str(f.kind.as_str());
        out.push(']');
        last = f.end;
    }
    out.push_str(&text[last..]);
    (out, found.iter().map(|f| f.kind).collect())
}

// ---------------------------------------------------------------------------
// Secrets: API keys and tokens with known shapes, private keys, "password = ..." and long random strings
// ---------------------------------------------------------------------------

/// A digit, letter, space or dash from another keyboard as the plain one: "４", "٤", a hard space, "–".
fn plain_char(c: char) -> char {
    let n = c as u32;
    let digit = |from: u32| char::from(b'0' + (n - from) as u8);
    match c {
        // "＠" stays: the email check reads it itself
        '\u{ff01}'..='\u{ff5e}' if c != '\u{ff20}' => char::from_u32(n - 0xfee0).unwrap_or(c),
        '\u{660}'..='\u{669}' => digit(0x660),
        '\u{6f0}'..='\u{6f9}' => digit(0x6f0),
        '\u{966}'..='\u{96f}' => digit(0x966),
        '\u{a0}' | '\u{2002}'..='\u{200a}' | '\u{202f}' | '\u{3000}' => ' ',
        '\u{2010}'..='\u{2015}' | '\u{2212}' => '-',
        _ => c,
    }
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "_-+/=.".contains(c)
}

/// Known key formats: (prefix, shortest whole length). Case matters.
const KEY_PREFIXES: [(&str, usize); 25] = [
    ("AKIA", 20), // AWS access key id
    ("ASIA", 20), // AWS temporary key id
    ("ghp_", 40), // GitHub
    ("gho_", 40),
    ("ghu_", 40),
    ("ghs_", 40),
    ("ghr_", 40),
    ("github_pat_", 40),
    ("glpat-", 26), // GitLab
    ("xoxb-", 20),  // Slack
    ("xoxp-", 20),
    ("xoxa-", 20),
    ("xoxr-", 20),
    ("xoxs-", 20),
    ("sk_live_", 24), // Stripe
    ("rk_live_", 24),
    ("sk_test_", 24),
    ("sk-ant-", 30), // Anthropic
    ("sk-", 40),     // OpenAI and others
    ("AIza", 39),    // Google
    ("npm_", 40),    // npm
    ("hf_", 34),     // Hugging Face
    ("ya29.", 30),   // Google sign-in token
    ("SG.", 40),     // SendGrid
    ("dop_v1_", 40), // DigitalOcean
];

/// Words that, followed by ":" or "=", introduce a secret value.
const SECRET_WORDS: [&str; 14] = [
    "passcode",
    "passphrase",
    "accountkey",
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "access_key",
    "secret_key",
    "client_secret",
    "private_key",
];

fn secrets(cs: &[char], spans: &mut Vec<(usize, usize, Kind)>) {
    private_key_blocks(cs, spans);
    let mut i = 0;
    while i < cs.len() {
        if !is_token_char(cs[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < cs.len() && is_token_char(cs[i]) {
            i += 1;
            // a key with a known start that runs on over a line break ("sk-ant-...\nrest") is one key
            let at_break =
                i < cs.len() && (cs[i] == '\n' || (cs[i] == '\r' && cs.get(i + 1) == Some(&'\n')));
            if at_break {
                let after = if cs[i] == '\r' { i + 2 } else { i + 1 };
                let so_far: String = cs[start..i].iter().collect();
                if after < cs.len()
                    && is_token_char(cs[after])
                    && KEY_PREFIXES.iter().any(|(p, _)| so_far.starts_with(p))
                    && so_far.len() >= 12
                {
                    i = after;
                }
            }
        }
        // a sentence's last "." or "=" padding stays out of the token only if it is a full stop
        let mut end = i;
        while end > start && cs[end - 1] == '.' {
            end -= 1;
        }
        let token: String = cs[start..end]
            .iter()
            .filter(|c| **c != '\n' && **c != '\r')
            .collect();
        if looks_like_key(&token) {
            spans.push((start, end, Kind::Secret));
        }
    }
    assigned_secrets(cs, spans);
    url_passwords(cs, spans);
}

/// The password in a web or database address: "postgres://admin:PASSWORD@host".
fn url_passwords(cs: &[char], spans: &mut Vec<(usize, usize, Kind)>) {
    let mut i = 0;
    while i + 3 <= cs.len() {
        if cs[i..i + 3] != [':', '/', '/'] {
            i += 1;
            continue;
        }
        let start = i + 3;
        let mut end = start;
        while end < cs.len() && !cs[end].is_whitespace() && !"/?#@".contains(cs[end]) {
            end += 1;
        }
        if end < cs.len() && cs[end] == '@' {
            if let Some(colon) = cs[start..end].iter().position(|&c| c == ':') {
                let pass = start + colon + 1;
                if pass < end {
                    spans.push((pass, end, Kind::Secret));
                }
            }
        }
        i = end.max(i + 1);
    }
}

fn looks_like_key(token: &str) -> bool {
    let len = token.chars().count();
    if KEY_PREFIXES
        .iter()
        .any(|(p, min)| token.starts_with(p) && len >= *min)
    {
        return true;
    }
    // a JSON web token: three dot-separated parts, starting "eyJ"
    if token.starts_with("eyJ") && token.matches('.').count() == 2 && len >= 30 {
        return true;
    }
    // a long random-looking string: 32+ characters with capitals, small letters and digits, and high entropy
    // a secret web address: whoever has it can post to the chat
    if len >= 60
        && (token.contains("hooks.slack.com/services/")
            || token.contains("discord.com/api/webhooks/"))
    {
        return true;
    }
    len >= 32
        && !token.contains('.')
        && token.chars().any(|c| c.is_ascii_uppercase())
        && token.chars().any(|c| c.is_ascii_lowercase())
        && token.chars().any(|c| c.is_ascii_digit())
        && entropy(token) >= 4.0
}

/// Shannon entropy in bits per character.
fn entropy(s: &str) -> f64 {
    let mut counts = std::collections::HashMap::new();
    let mut n = 0.0;
    for c in s.chars() {
        *counts.entry(c).or_insert(0.0) += 1.0;
        n += 1.0;
    }
    counts
        .values()
        .map(|&k: &f64| -(k / n) * (k / n).log2())
        .sum()
}

/// "password = hunter22", "api_key: abc123..." : hide the value (6+ characters, up to the next space).
fn assigned_secrets(cs: &[char], spans: &mut Vec<(usize, usize, Kind)>) {
    let lower: Vec<char> = cs.iter().map(|c| c.to_ascii_lowercase()).collect();
    let word_char = |c: char| c.is_ascii_alphanumeric() || c == '_';
    for word in SECRET_WORDS {
        let w: Vec<char> = word.chars().collect();
        let mut i = 0;
        while i + w.len() <= lower.len() {
            let at_word = lower[i..i + w.len()] == w[..]
                && (i == 0 || !word_char(lower[i - 1]))
                && lower.get(i + w.len()).is_none_or(|&c| !word_char(c));
            if !at_word {
                i += 1;
                continue;
            }
            let mut j = i + w.len();
            // allow a closing quote, as in "password": "..."
            if j < cs.len() && (cs[j] == '"' || cs[j] == '\'') {
                j += 1;
            }
            while j < cs.len() && cs[j] == ' ' {
                j += 1;
            }
            // "the password is hunter22": only with a digit in it, so "the password is required" is fine
            let is = j > i + w.len() && lower[j..].starts_with(&['i', 's', ' ']);
            if is {
                let start = j + 3;
                let mut end = start;
                while end < cs.len() && !cs[end].is_whitespace() && !"\"',;".contains(cs[end]) {
                    end += 1;
                }
                while end > start && cs[end - 1] == '.' {
                    end -= 1;
                }
                // not "the pwd is /home/user1" (a folder) or "the password is 2-factor protected" (a word)
                let value = &cs[start..end];
                let path_or_word = value.iter().any(|c| "/\\-".contains(*c));
                if word != "pwd"
                    && !path_or_word
                    && end - start >= 6
                    && value.iter().any(char::is_ascii_digit)
                {
                    spans.push((start, end, Kind::Secret));
                }
                i = end.max(i + 1);
                continue;
            }
            if j >= cs.len() || (cs[j] != ':' && cs[j] != '=') {
                i += 1;
                continue;
            }
            j += 1;
            while j < cs.len() && (cs[j] == ' ' || cs[j] == '"' || cs[j] == '\'') {
                j += 1;
            }
            let start = j;
            while j < cs.len() && !cs[j].is_whitespace() && !"\"',;".contains(cs[j]) {
                j += 1;
            }
            if j - start >= 6 {
                spans.push((start, j, Kind::Secret));
            }
            i = j.max(i + 1);
        }
    }
}

/// "-----BEGIN ... PRIVATE KEY-----" up to the matching END line (or the end of the text).
fn private_key_blocks(cs: &[char], spans: &mut Vec<(usize, usize, Kind)>) {
    let text: String = cs.iter().collect();
    let mut from = 0;
    while let Some(pos) = text[from..].find("-----BEGIN ") {
        let begin = from + pos;
        let Some(head_end) = text[begin + 11..].find("-----") else {
            break;
        };
        let head = &text[begin + 11..begin + 11 + head_end];
        let after_head = begin + 11 + head_end + 5;
        if !head.ends_with("PRIVATE KEY") {
            from = after_head;
            continue;
        }
        let end = match text[after_head..].find("-----END ") {
            Some(p) => {
                let e = after_head + p + 9;
                text[e..].find("-----").map_or(text.len(), |q| e + q + 5)
            }
            None => text.len(),
        };
        let to_chars = |b: usize| text[..b].chars().count();
        spans.push((to_chars(begin), to_chars(end), Kind::Secret));
        from = end;
    }
}

/// True if a number starting at `start` and ending at `end` stands alone: not glued to letters,
/// and not part of a decimal like "3.14159" or "1,000,000".
fn stands_alone(cs: &[char], start: usize, end: usize) -> bool {
    let glued = |c: char| c.is_ascii_alphanumeric();
    let decimal_before =
        start >= 2 && ".,".contains(cs[start - 1]) && cs[start - 2].is_ascii_digit();
    let decimal_after = cs.get(end).is_some_and(|c| ".,".contains(*c))
        && cs.get(end + 1).is_some_and(|c| c.is_ascii_digit());
    !(start > 0 && glued(cs[start - 1]))
        && cs.get(end).is_none_or(|c| !glued(*c))
        && !decimal_before
        && !decimal_after
}

// ---------------------------------------------------------------------------
// Cards: 13 to 19 digits (spaces or dashes allowed between them) that pass the Luhn check
// ---------------------------------------------------------------------------

fn cards(cs: &[char], spans: &mut Vec<(usize, usize, Kind)>) {
    let mut i = 0;
    while i < cs.len() {
        if !cs[i].is_ascii_digit() || (i > 0 && cs[i - 1].is_ascii_alphanumeric()) {
            i += 1;
            continue;
        }
        let start = i;
        let mut digits = Vec::new();
        let mut end = i;
        while i < cs.len() {
            if cs[i].is_ascii_digit() {
                digits.push(cs[i] as u32 - '0' as u32);
                i += 1;
                end = i;
            } else if (cs[i] == ' ' || cs[i] == '-')
                && cs.get(i + 1).is_some_and(|c| c.is_ascii_digit())
            {
                i += 1;
            } else if matches!(cs[i], '.' | '/' | '_' | '\n')
                && digits.len() % 4 == 0
                && digits.len() < 16
                && cs[i + 1..]
                    .iter()
                    .take(4)
                    .filter(|c| c.is_ascii_digit())
                    .count()
                    == 4
            {
                // other separators only between groups of four, so dates and version numbers aren't cards
                i += 1;
            } else {
                break;
            }
        }
        if stands_alone(cs, start, end) && (13..=19).contains(&digits.len()) && luhn(&digits) {
            spans.push((start, end, Kind::Card));
        }
        i = end.max(start + 1);
    }
}

fn luhn(digits: &[u32]) -> bool {
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &d)| {
            if i % 2 == 1 {
                let x = d * 2;
                if x > 9 {
                    x - 9
                } else {
                    x
                }
            } else {
                d
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

// ---------------------------------------------------------------------------
// Emails: name@domain.tld
// ---------------------------------------------------------------------------

fn emails(cs: &[char], spans: &mut Vec<(usize, usize, Kind)>) {
    let local_char = |c: char| c.is_ascii_alphanumeric() || "._%+-".contains(c);
    let domain_char = |c: char| c.is_ascii_alphanumeric() || c == '.' || c == '-';
    for at in 0..cs.len() {
        // a full-width "＠" counts too, so "ann＠example.com" is still an email
        if cs[at] != '@' && cs[at] != '\u{ff20}' {
            continue;
        }
        let mut start = at;
        while start > 0 && local_char(cs[start - 1]) {
            start -= 1;
        }
        while start < at && cs[start] == '.' {
            start += 1;
        }
        let mut end = at + 1;
        while end < cs.len() && domain_char(cs[end]) {
            end += 1;
        }
        while end > at + 1 && (cs[end - 1] == '.' || cs[end - 1] == '-') {
            end -= 1;
        }
        if start == at || end == at + 1 {
            continue;
        }
        let domain: String = cs[at + 1..end].iter().collect();
        let tld = domain.rsplit('.').next().unwrap_or("");
        if domain.contains('.')
            && !domain.starts_with('.')
            && !domain.contains("..")
            && tld.len() >= 2
            && tld.chars().all(|c| c.is_ascii_alphabetic())
        {
            spans.push((start, end, Kind::Email));
        }
    }
    written_out_emails(cs, spans);
}

/// Case-insensitive check that `word` starts at `i`.
fn word_at(cs: &[char], i: usize, word: &str) -> bool {
    let w: Vec<char> = word.chars().collect();
    i + w.len() <= cs.len()
        && cs[i..i + w.len()]
            .iter()
            .zip(&w)
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
}

/// Addresses written out to dodge filters: "jo [at] example [dot] com", "jo(at)example.com".
fn written_out_emails(cs: &[char], spans: &mut Vec<(usize, usize, Kind)>) {
    const ATS: [&str; 4] = ["[at]", "(at)", "{at}", "<at>"];
    const DOTS: [&str; 5] = [".", "[dot]", "(dot)", "{dot}", "<dot>"];
    let skip_spaces = |mut j: usize| {
        while j < cs.len() && cs[j] == ' ' {
            j += 1;
        }
        j
    };
    for i in 0..cs.len() {
        let Some(at) = ATS.iter().find(|a| word_at(cs, i, a)) else {
            continue;
        };
        // the name before it
        let mut start = i;
        while start > 0 && cs[start - 1] == ' ' {
            start -= 1;
        }
        let name_end = start;
        while start > 0
            && (cs[start - 1].is_ascii_alphanumeric() || "._%+-".contains(cs[start - 1]))
        {
            start -= 1;
        }
        if start == name_end {
            continue;
        }
        // the domain after it: words joined by "." or "[dot]"
        let mut j = skip_spaces(i + at.len());
        let (mut end, mut dots, mut last_word, mut after_dot) = (j, 0, String::new(), false);
        loop {
            let w0 = j;
            while j < cs.len() && (cs[j].is_ascii_alphanumeric() || cs[j] == '-') {
                j += 1;
            }
            if j == w0 {
                break;
            }
            end = j;
            if after_dot {
                dots += 1;
            }
            last_word = cs[w0..j].iter().collect();
            let k = skip_spaces(j);
            match DOTS.iter().find(|d| word_at(cs, k, d)) {
                Some(d) => {
                    j = skip_spaces(k + d.len());
                    after_dot = true;
                }
                None => break,
            }
        }
        if dots >= 1 && last_word.len() >= 2 && last_word.chars().all(|c| c.is_ascii_alphabetic()) {
            spans.push((start, end, Kind::Email));
        }
    }
}

// ---------------------------------------------------------------------------
// Phones: 10 to 15 digits, or 8 to 15 after "+", with spaces, dashes or brackets between groups
// ---------------------------------------------------------------------------

fn phones(cs: &[char], spans: &mut Vec<(usize, usize, Kind)>) {
    let mut i = 0;
    while i < cs.len() {
        let c = cs[i];
        let opens = c.is_ascii_digit()
            || ((c == '+' || c == '(') && cs.get(i + 1).is_some_and(|n| n.is_ascii_digit()));
        if !opens || (i > 0 && (cs[i - 1].is_ascii_alphanumeric() || cs[i - 1] == '+')) {
            i += 1;
            continue;
        }
        let start = i;
        let plus = c == '+';
        let mut digits = 0;
        let mut end = i;
        let mut last_sep = false;
        while i < cs.len() {
            let c = cs[i];
            if c.is_ascii_digit() {
                digits += 1;
                i += 1;
                end = i;
                last_sep = false;
            } else if c == ')' && i > start {
                i += 1;
                end = i;
                last_sep = false;
            } else if c == '(' || (c == '+' && i == start) {
                i += 1;
                last_sep = false;
            } else if (c == ' ' || c == '-') && !last_sep {
                i += 1;
                last_sep = true;
            } else {
                break;
            }
        }
        let need = if plus { 8 } else { 10 };
        if stands_alone(cs, start, end) && (need..=15).contains(&digits) {
            spans.push((start, end, Kind::Phone));
        }
        i = end.max(start + 1);
    }
}

/// A key written as %-escapes ("%73%6B%2D...") is decoded and checked; if it holds a secret, the whole run is hidden.
fn percent_secrets(cs: &[char], spans: &mut Vec<(usize, usize, Kind)>) {
    let hex = |c: char| c.to_digit(16);
    let mut i = 0;
    while i < cs.len() {
        let start = i;
        let mut bytes = Vec::new();
        while i + 2 < cs.len() && cs[i] == '%' {
            match (
                cs.get(i + 1).and_then(|&c| hex(c)),
                cs.get(i + 2).and_then(|&c| hex(c)),
            ) {
                (Some(a), Some(b)) => {
                    bytes.push((a * 16 + b) as u8);
                    i += 3;
                }
                _ => break,
            }
        }
        if bytes.len() >= 16 {
            if let Ok(text) = String::from_utf8(bytes) {
                let inner: Vec<char> = text.chars().collect();
                let mut found = Vec::new();
                secrets(&inner, &mut found);
                if !found.is_empty() {
                    spans.push((start, i, Kind::Secret));
                }
            }
        }
        if i == start {
            i += 1;
        }
    }
}
