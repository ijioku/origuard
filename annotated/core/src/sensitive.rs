// LEARNING COPY of core/src/sensitive.rs. Each "// ^" line explains the code line just above it.

//! Finding secrets and personal data in text, so they can be hidden or blocked.
//!
//! Orizen: `protect: secrets, emails, phones, cards` (hidden by default) or `protect: secrets = block`.
//! Everything here is hand-written scanning with no extra libraries, so it runs anywhere the core runs.
//! It catches common formats, not every possible one: see each finder for what it covers.

/// A kind of sensitive data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
// ^ Free abilities, plus Hash (so it can be a dictionary key) and ordering.
pub enum Kind {
// ^ The kinds of private data OriGuard can find. Exactly one of:
    Secret,
    // ^ a password, API key or token
    Card,
    // ^ a bank card number
    Email,
    // ^ an email address
    Phone,
    // ^ a phone number
}
// ^ End of this block.

impl Kind {
// ^ Functions that belong to Kind:
    /// The word used in Orizen (`protect: secrets`) and in the mask (`[hidden secret]`).
    pub fn as_str(self) -> &'static str {
    // ^ Kind -> its name as a word.
        match self {
        // ^ Which kind?
            Kind::Secret => "secret",
            // ^ Secret is "secret"
            Kind::Card => "card",
            // ^ Card is "card"
            Kind::Email => "email",
            // ^ Email is "email"
            Kind::Phone => "phone",
            // ^ Phone is "phone"
        }
        // ^ End of this block.
    }
    // ^ End of this block.

    /// Read a kind from Orizen. `personal_data` means emails, phones and cards together.
    pub fn parse_list(word: &str) -> Option<Vec<Kind>> {
    // ^ A word from a protect: line -> the kinds it means (one word can mean several).
        Some(match word {
        // ^ Wrap the answer in Some (unknown words leave early with None):
            "secret" | "secrets" => vec![Kind::Secret],
            // ^ "secret" or "secrets" = Secret
            "card" | "cards" => vec![Kind::Card],
            // ^ "card" or "cards" = Card
            "email" | "emails" => vec![Kind::Email],
            // ^ "email" or "emails" = Email
            "phone" | "phones" => vec![Kind::Phone],
            // ^ "phone" or "phones" = Phone
            "personal_data" => vec![Kind::Email, Kind::Phone, Kind::Card],
            // ^ "personal_data" = emails, phones and cards together (a bundle, like a meal deal)
            _ => return None,
            // ^ anything else: not a kind we know
        })
        // ^ End of this block.
    }
    // ^ End of this block.
}
// ^ End of this block.

/// One piece of sensitive data: its kind and where it is (byte offsets into the text).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
// ^ Free abilities: copy, print, compare.
pub struct Finding {
// ^ One thing found: what kind, and where it is in the text.
    pub kind: Kind,
    // ^ the kind
    pub start: usize,
    // ^ where it starts (a byte position)
    pub end: usize,
    // ^ where it ends
}
// ^ End of this block.

/// Find every piece of sensitive data of the given kinds. Findings never overlap and come in text order.
/// When two overlap, the earlier one wins, then the stronger kind (secret, card, email, phone).
pub fn find_sensitive(text: &str, kinds: &[Kind]) -> Vec<Finding> {
// ^ Find every piece of private data of the asked-for kinds. Gives back a list of findings.
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    // ^ List each character with its byte position (some characters use several bytes).
    let byte_at = |i: usize| chars.get(i).map_or(text.len(), |(b, _)| *b);
    // ^ A helper: character number i -> its byte position (or the text's end if past it).
    let mut spans: Vec<(usize, usize, Kind)> = Vec::new();
    // ^ The pieces found: (start, end, kind), counted in characters.
    let cs: Vec<char> = chars.iter().map(|(_, c)| *c).collect();
    // ^ Just the characters, for the finders.
    if kinds.contains(&Kind::Secret) {
    // ^ If secrets are wanted...
        secrets(&cs, &mut spans);
        // ^ ...run the secrets finder (it adds to spans; &mut = "you may add to my list").
    }
    // ^ End of this block.
    if kinds.contains(&Kind::Card) {
    // ^ If cards are wanted...
        cards(&cs, &mut spans);
        // ^ ...run the cards finder.
    }
    // ^ End of this block.
    if kinds.contains(&Kind::Email) {
    // ^ If emails are wanted...
        emails(&cs, &mut spans);
        // ^ ...run the emails finder.
    }
    // ^ End of this block.
    if kinds.contains(&Kind::Phone) {
    // ^ If phones are wanted...
        phones(&cs, &mut spans);
        // ^ ...run the phones finder.
    }
    // ^ End of this block.
    spans.sort_by_key(|&(s, e, k)| (s, k, std::cmp::Reverse(e)));
    // ^ Sort by start position (then kind, then longest first), so overlaps can be removed in one pass.
    let mut out: Vec<Finding> = Vec::new();
    // ^ The final findings.
    let mut taken_until = 0;
    // ^ Everything before this position is already claimed by a finding.
    for (s, e, kind) in spans {
    // ^ For each piece, in order:
        if s < taken_until || e <= s {
        // ^ if it overlaps one already kept, or is empty...
            continue;
            // ^ ...skip it (so one key isn't reported twice)
        }
        // ^ End of this block.
        taken_until = e;
        // ^ it claims the text up to its end
        out.push(Finding {
        // ^ keep it as a Finding:
            kind,
            // ^ its kind
            start: byte_at(s),
            // ^ start, as a byte position
            end: byte_at(e),
            // ^ end, as a byte position
        });
        // ^ End of this block.
    }
    // ^ End of this block.
    out
    // ^ The answer.
}
// ^ End of this block.

/// Replace each finding with `[hidden <kind>]`. Returns the new text and the kinds found, in text order.
pub fn redact(text: &str, kinds: &[Kind]) -> (String, Vec<Kind>) {
// ^ Black out the data: "mail me at a@b.com" -> "mail me at [hidden email]". Gives back (new text, kinds hidden).
    let found = find_sensitive(text, kinds);
    // ^ Find everything first.
    let mut out = String::with_capacity(text.len());
    // ^ The new text.
    let mut last = 0;
    // ^ Where the last finding ended.
    for f in &found {
    // ^ For each finding:
        out.push_str(&text[last..f.start]);
        // ^ copy the text between the last finding and this one
        out.push_str("[hidden ");
        // ^ write "[hidden "
        out.push_str(f.kind.as_str());
        // ^ the kind's name
        out.push(']');
        // ^ and "]"
        last = f.end;
        // ^ continue after this finding
    }
    // ^ End of this block.
    out.push_str(&text[last..]);
    // ^ Copy the rest of the text.
    (out, found.iter().map(|f| f.kind).collect())
    // ^ Give back the new text and the list of kinds hidden.
}
// ^ End of this block.

// ---------------------------------------------------------------------------
// Secrets: API keys and tokens with known shapes, private keys, "password = ..." and long random strings
// ---------------------------------------------------------------------------

fn is_token_char(c: char) -> bool {
// ^ Can this character be part of a key or token?
    c.is_ascii_alphanumeric() || "_-+/=.".contains(c)
    // ^ letters, digits, and _ - + / = .
}
// ^ End of this block.

/// Known key formats: (prefix, shortest whole length). Case matters.
const KEY_PREFIXES: [(&str, usize); 22] = [
// ^ A fixed table of 22 known key shapes: (how it starts, how long it must be at least). Like recognising a bank card by its first digits.
    ("AKIA", 20), // AWS access key id
    // ^ Amazon Web Services keys start with AKIA and are 20 long. The lines below follow the same pattern for other companies.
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
];
// ^ End of this block.

/// Words that, followed by ":" or "=", introduce a secret value.
const SECRET_WORDS: [&str; 11] = [
// ^ A fixed list of 11 words that usually come just before a secret (password = ..., api_key: ...). Each line below is one.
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
// ^ End of this block.

fn secrets(cs: &[char], spans: &mut Vec<(usize, usize, Kind)>) {
// ^ The secrets finder.
    private_key_blocks(cs, spans);
    // ^ First, whole private-key blocks (-----BEGIN ... PRIVATE KEY-----).
    let mut i = 0;
    // ^ Position.
    while i < cs.len() {
    // ^ Walk the characters:
        if !is_token_char(cs[i]) {
        // ^ not a token character?
            i += 1;
            // ^ move on
            continue;
            // ^ and try the next one
        }
        // ^ End of this block.
        let start = i;
        // ^ a token starts here
        while i < cs.len() && is_token_char(cs[i]) {
        // ^ walk to its end:
            i += 1;
            // ^ (move on while the characters belong in a token)
            // a key with a known start that runs on over a line break ("sk-ant-...\nrest") is one key
            let at_break =
            // ^ Is the token broken by a line break right here?
                i < cs.len() && (cs[i] == '\n' || (cs[i] == '\r' && cs.get(i + 1) == Some(&'\n')));
                // ^ (a "\n", or a Windows "\r\n")
            if at_break {
            // ^ If so:
                let after = if cs[i] == '\r' { i + 2 } else { i + 1 };
                // ^ where the next line starts
                let so_far: String = cs[start..i].iter().collect();
                // ^ the token so far
                if after < cs.len()
                // ^ if the next line carries on with token characters...
                    && is_token_char(cs[after])
                    // ^ (the next character is a token character)
                    && KEY_PREFIXES.iter().any(|(p, _)| so_far.starts_with(p))
                    // ^ ...and the token so far starts like a known key...
                    && so_far.len() >= 12
                    // ^ ...and is at least 12 long...
                {
                // ^ The steps for the line above start here.
                    i = after;
                    // ^ ...treat the line break as part of the key (keys are sometimes wrapped over lines)
                }
                // ^ End of this block.
            }
            // ^ End of this block.
        }
        // ^ End of this block.
        // a sentence's last "." or "=" padding stays out of the token only if it is a full stop
        let mut end = i;
        // ^ Where the token ends.
        while end > start && cs[end - 1] == '.' {
        // ^ while it ends with "."...
            end -= 1;
            // ^ ...don't count the dot (it's the end of a sentence)
        }
        // ^ End of this block.
        let token: String = cs[start..end]
        // ^ The token as text...
            .iter()
            // ^ (walk its characters)
            .filter(|c| **c != '\n' && **c != '\r')
            // ^ (skipping line breaks)
            .collect();
            // ^ (gather)
        if looks_like_key(&token) {
        // ^ If it looks like a key...
            spans.push((start, end, Kind::Secret));
            // ^ ...record it as a secret.
        }
        // ^ End of this block.
    }
    // ^ End of this block.
    assigned_secrets(cs, spans);
    // ^ Then "password = ..." style secrets.
    url_passwords(cs, spans);
    // ^ Then passwords inside web addresses.
}
// ^ End of this block.

/// The password in a web or database address: "postgres://admin:PASSWORD@host".
fn url_passwords(cs: &[char], spans: &mut Vec<(usize, usize, Kind)>) {
// ^ Find passwords in addresses like https://user:password@example.com.
    let mut i = 0;
    // ^ Position.
    while i + 3 <= cs.len() {
    // ^ Walk the characters (while 3 are left):
        if cs[i..i + 3] != [':', '/', '/'] {
        // ^ not "://"?
            i += 1;
            // ^ move on
            continue;
            // ^ and try again
        }
        // ^ End of this block.
        let start = i + 3;
        // ^ the user part starts after "://"
        let mut end = start;
        // ^ find its end:
        while end < cs.len() && !cs[end].is_whitespace() && !"/?#@".contains(cs[end]) {
        // ^ stop at a space or / ? # @
            end += 1;
            // ^ (move on)
        }
        // ^ End of this block.
        if end < cs.len() && cs[end] == '@' {
        // ^ if it stopped at "@" (so there's a user part)...
            if let Some(colon) = cs[start..end].iter().position(|&c| c == ':') {
            // ^ ...and the user part has a ":"...
                let pass = start + colon + 1;
                // ^ ...the password starts after the ":"
                if pass < end {
                // ^ if the password isn't empty...
                    spans.push((pass, end, Kind::Secret));
                    // ^ ...record it as a secret
                }
                // ^ End of this block.
            }
            // ^ End of this block.
        }
        // ^ End of this block.
        i = end.max(i + 1);
        // ^ Continue after this (always move forward at least one).
    }
    // ^ End of this block.
}
// ^ End of this block.

fn looks_like_key(token: &str) -> bool {
// ^ Does this token look like a key?
    let len = token.chars().count();
    // ^ Its length in characters.
    if KEY_PREFIXES
    // ^ Does it match a known key shape...
        .iter()
        // ^ (walk the table)
        .any(|(p, min)| token.starts_with(p) && len >= *min)
        // ^ (starts with the prefix AND is long enough)
    {
    // ^ The steps for the line above start here.
        return true;
        // ^ yes: it's a key
    }
    // ^ End of this block.
    // a JSON web token: three dot-separated parts, starting "eyJ"
    if token.starts_with("eyJ") && token.matches('.').count() == 2 && len >= 30 {
    // ^ A JWT login token: starts "eyJ", has exactly 2 dots, and is long?
        return true;
        // ^ yes: it's a key
    }
    // ^ End of this block.
    // a long random-looking string: 32+ characters with capitals, small letters and digits, and high entropy
    len >= 32
    // ^ Otherwise, a long random-looking string: 32+ characters...
        && !token.contains('.')
        // ^ ...with no dots...
        && token.chars().any(|c| c.is_ascii_uppercase())
        // ^ ...with capitals...
        && token.chars().any(|c| c.is_ascii_lowercase())
        // ^ ...small letters...
        && token.chars().any(|c| c.is_ascii_digit())
        // ^ ...and digits...
        && entropy(token) >= 4.0
        // ^ ...and high "entropy" (randomness). Real words aren't random enough.
}
// ^ End of this block.

/// Shannon entropy in bits per character.
fn entropy(s: &str) -> f64 {
// ^ Entropy: a score for how random a text is. "aaaa" scores 0; random keys score high. (It counts how evenly the characters are spread.)
    let mut counts = std::collections::HashMap::new();
    // ^ A dictionary: character -> how often it appears.
    let mut n = 0.0;
    // ^ How many characters in total.
    for c in s.chars() {
    // ^ For each character:
        *counts.entry(c).or_insert(0.0) += 1.0;
        // ^ add 1 to its count (make the slot if new)
        n += 1.0;
        // ^ add 1 to the total
    }
    // ^ End of this block.
    counts
    // ^ Then add up, for each character...
        .values()
        // ^ (each count)
        .map(|&k: &f64| -(k / n) * (k / n).log2())
        // ^ -(share) x log2(share): the standard "Shannon entropy" formula
        .sum()
        // ^ (the sum is the score)
}
// ^ End of this block.

/// "password = hunter22", "api_key: abc123..." : hide the value (6+ characters, up to the next space).
fn assigned_secrets(cs: &[char], spans: &mut Vec<(usize, usize, Kind)>) {
// ^ Find "password = hunter2", "api_key: xyz" and the like.
    let lower: Vec<char> = cs.iter().map(|c| c.to_ascii_lowercase()).collect();
    // ^ A lowercase copy of the characters.
    let word_char = |c: char| c.is_ascii_alphanumeric() || c == '_';
    // ^ A helper: is this a word character?
    for word in SECRET_WORDS {
    // ^ For each secret word (password, token...):
        let w: Vec<char> = word.chars().collect();
        // ^ the word as characters
        let mut i = 0;
        // ^ position
        while i + w.len() <= lower.len() {
        // ^ walk the text:
            let at_word = lower[i..i + w.len()] == w[..]
            // ^ is the word here...
                && (i == 0 || !word_char(lower[i - 1]))
                // ^ ...with no letter just before it...
                && lower.get(i + w.len()).is_none_or(|&c| !word_char(c));
                // ^ ...and no letter just after it? (is_none_or = "nothing there, or it passes the test")
            if !at_word {
            // ^ if not...
                i += 1;
                // ^ move on
                continue;
                // ^ and try again
            }
            // ^ End of this block.
            let mut j = i + w.len();
            // ^ the position after the word
            // allow a closing quote, as in "password": "..."
            if j < cs.len() && (cs[j] == '"' || cs[j] == '\'') {
            // ^ skip a closing quote ("password": ...)
                j += 1;
                // ^ (skip it)
            }
            // ^ End of this block.
            while j < cs.len() && cs[j] == ' ' {
            // ^ skip spaces
                j += 1;
                // ^ (skip)
            }
            // ^ End of this block.
            if j >= cs.len() || (cs[j] != ':' && cs[j] != '=') {
            // ^ the next thing must be ":" or "=", or...
                i += 1;
                // ^ ...it's not an assignment: move on
                continue;
                // ^ and try again
            }
            // ^ End of this block.
            j += 1;
            // ^ skip the ":" or "="
            while j < cs.len() && (cs[j] == ' ' || cs[j] == '"' || cs[j] == '\'') {
            // ^ skip spaces and quotes
                j += 1;
                // ^ (skip)
            }
            // ^ End of this block.
            let start = j;
            // ^ the secret value starts here
            while j < cs.len() && !cs[j].is_whitespace() && !"\"',;".contains(cs[j]) {
            // ^ it runs until a space, quote, comma or semicolon
                j += 1;
                // ^ (move on)
            }
            // ^ End of this block.
            if j - start >= 6 {
            // ^ if it is at least 6 characters (shorter is likely not a real secret)...
                spans.push((start, j, Kind::Secret));
                // ^ ...record it as a secret
            }
            // ^ End of this block.
            i = j.max(i + 1);
            // ^ continue after it
        }
        // ^ End of this block.
    }
    // ^ End of this block.
}
// ^ End of this block.

/// "-----BEGIN ... PRIVATE KEY-----" up to the matching END line (or the end of the text).
fn private_key_blocks(cs: &[char], spans: &mut Vec<(usize, usize, Kind)>) {
// ^ Find whole private-key blocks, from -----BEGIN ... PRIVATE KEY----- to -----END ...-----.
    let text: String = cs.iter().collect();
    // ^ The characters back as one text, to search it easily.
    let mut from = 0;
    // ^ Where to search from.
    while let Some(pos) = text[from..].find("-----BEGIN ") {
    // ^ While "-----BEGIN " is found:
        let begin = from + pos;
        // ^ where it begins
        let Some(head_end) = text[begin + 11..].find("-----") else {
        // ^ find the "-----" that closes the header, or else...
            break;
            // ^ ...stop
        };
        // ^ End of this block.
        let head = &text[begin + 11..begin + 11 + head_end];
        // ^ the header words, e.g. "RSA PRIVATE KEY"
        let after_head = begin + 11 + head_end + 5;
        // ^ where the header ends
        if !head.ends_with("PRIVATE KEY") {
        // ^ not a private key (e.g. a public certificate)?
            from = after_head;
            // ^ search after it
            continue;
            // ^ and try again
        }
        // ^ End of this block.
        let end = match text[after_head..].find("-----END ") {
        // ^ find the end of the block:
            Some(p) => {
            // ^ "-----END " found:
                let e = after_head + p + 9;
                // ^ after "-----END "
                text[e..].find("-----").map_or(text.len(), |q| e + q + 5)
                // ^ the block ends after the next "-----" (or at the text's end)
            }
            // ^ End of this block.
            None => text.len(),
            // ^ no END: the rest of the text counts as the key (fail closed)
        };
        // ^ End of this block.
        let to_chars = |b: usize| text[..b].chars().count();
        // ^ a helper: byte position -> character number
        spans.push((to_chars(begin), to_chars(end), Kind::Secret));
        // ^ record the block as a secret
        from = end;
        // ^ search after it
    }
    // ^ End of this block.
}
// ^ End of this block.

/// True if a number starting at `start` and ending at `end` stands alone: not glued to letters,
/// and not part of a decimal like "3.14159" or "1,000,000".
fn stands_alone(cs: &[char], start: usize, end: usize) -> bool {
// ^ Is this number standing on its own? (not glued to letters, and not part of a decimal like 3.14)
    let glued = |c: char| c.is_ascii_alphanumeric();
    // ^ A helper: letters and digits are "glued" characters.
    let decimal_before =
    // ^ Is there a decimal point and a digit just before it?
        start >= 2 && ".,".contains(cs[start - 1]) && cs[start - 2].is_ascii_digit();
        // ^ (the check)
    let decimal_after = cs.get(end).is_some_and(|c| ".,".contains(*c))
    // ^ Is there a decimal point and a digit just after it?
        && cs.get(end + 1).is_some_and(|c| c.is_ascii_digit());
        // ^ (the check)
    !(start > 0 && glued(cs[start - 1]))
    // ^ Not glued at the front...
        && cs.get(end).is_none_or(|c| !glued(*c))
        // ^ ...not glued at the back...
        && !decimal_before
        // ^ ...not after a decimal...
        && !decimal_after
        // ^ ...and not before a decimal.
}
// ^ End of this block.

// ---------------------------------------------------------------------------
// Cards: 13 to 19 digits (spaces or dashes allowed between them) that pass the Luhn check
// ---------------------------------------------------------------------------

fn cards(cs: &[char], spans: &mut Vec<(usize, usize, Kind)>) {
// ^ Find bank card numbers.
    let mut i = 0;
    // ^ Position.
    while i < cs.len() {
    // ^ Walk the characters:
        if !cs[i].is_ascii_digit() || (i > 0 && cs[i - 1].is_ascii_alphanumeric()) {
        // ^ not a digit, or glued to a letter or digit before it?
            i += 1;
            // ^ move on
            continue;
            // ^ try again
        }
        // ^ End of this block.
        let start = i;
        // ^ a number starts here
        let mut digits = Vec::new();
        // ^ its digits
        let mut end = i;
        // ^ where it ends
        while i < cs.len() {
        // ^ walk on:
            if cs[i].is_ascii_digit() {
            // ^ a digit:
                digits.push(cs[i] as u32 - '0' as u32);
                // ^ save its value (the character minus '0' = 0-9)
                i += 1;
                // ^ move on
                end = i;
                // ^ it ends here (so far)
            } else if (cs[i] == ' ' || cs[i] == '-')
            // ^ a space or dash...
                && cs.get(i + 1).is_some_and(|c| c.is_ascii_digit())
                // ^ ...followed by a digit (as in 4111 1111 1111 1111):
            {
            // ^ The steps for the line above start here.
                i += 1;
                // ^ skip it
            } else {
            // ^ Otherwise (if the test above was false), do this instead:
                break;
                // ^ anything else: the number is over
            }
            // ^ End of this block.
        }
        // ^ End of this block.
        if stands_alone(cs, start, end) && (13..=19).contains(&digits.len()) && luhn(&digits) {
        // ^ Stands alone, 13 to 19 digits, and passes the Luhn check?
            spans.push((start, end, Kind::Card));
            // ^ record it as a card
        }
        // ^ End of this block.
        i = end.max(start + 1);
        // ^ continue after it
    }
    // ^ End of this block.
}
// ^ End of this block.

fn luhn(digits: &[u32]) -> bool {
// ^ The Luhn check: a simple sum every real card number passes. It catches typos and random numbers.
    let sum: u32 = digits
    // ^ Add up...
        .iter()
        // ^ (the digits)
        .rev()
        // ^ (from the right)
        .enumerate()
        // ^ (with their position)
        .map(|(i, &d)| {
        // ^ for each digit:
            if i % 2 == 1 {
            // ^ every second digit from the right...
                let x = d * 2;
                // ^ ...is doubled
                if x > 9 {
                // ^ if that's over 9...
                    x - 9
                    // ^ ...subtract 9
                } else {
                // ^ Otherwise (if the test above was false), do this instead:
                    x
                    // ^ otherwise keep it
                }
                // ^ End of this block.
            } else {
            // ^ Otherwise (if the test above was false), do this instead:
                d
                // ^ the other digits stay as they are
            }
            // ^ End of this block.
        })
        // ^ End of this block.
        .sum();
        // ^ (add them all)
    sum.is_multiple_of(10)
    // ^ A real card's total is a multiple of 10.
}
// ^ End of this block.

// ---------------------------------------------------------------------------
// Emails: name@domain.tld
// ---------------------------------------------------------------------------

fn emails(cs: &[char], spans: &mut Vec<(usize, usize, Kind)>) {
// ^ Find email addresses: name@domain.tld.
    let local_char = |c: char| c.is_ascii_alphanumeric() || "._%+-".contains(c);
    // ^ A helper: characters allowed in the name part.
    let domain_char = |c: char| c.is_ascii_alphanumeric() || c == '.' || c == '-';
    // ^ A helper: characters allowed in the domain part.
    for at in 0..cs.len() {
    // ^ For each position:
        if cs[at] != '@' {
        // ^ not "@"?
            continue;
            // ^ try the next one
        }
        // ^ End of this block.
        let mut start = at;
        // ^ walk backwards from "@" to find the name's start:
        while start > 0 && local_char(cs[start - 1]) {
        // ^ while the character before is a name character...
            start -= 1;
            // ^ ...step back
        }
        // ^ End of this block.
        while start < at && cs[start] == '.' {
        // ^ a name can't start with "."...
            start += 1;
            // ^ ...so step forward past dots
        }
        // ^ End of this block.
        let mut end = at + 1;
        // ^ walk forwards from "@" to find the domain's end:
        while end < cs.len() && domain_char(cs[end]) {
        // ^ while it's a domain character...
            end += 1;
            // ^ ...step forward
        }
        // ^ End of this block.
        while end > at + 1 && (cs[end - 1] == '.' || cs[end - 1] == '-') {
        // ^ a domain can't end with "." or "-"...
            end -= 1;
            // ^ ...so step back
        }
        // ^ End of this block.
        if start == at || end == at + 1 {
        // ^ empty name or empty domain?
            continue;
            // ^ not an email
        }
        // ^ End of this block.
        let domain: String = cs[at + 1..end].iter().collect();
        // ^ the domain as text
        let tld = domain.rsplit('.').next().unwrap_or("");
        // ^ the part after the last dot ("com", "ng"): the "top-level domain"
        if domain.contains('.')
        // ^ The domain must have a dot...
            && !domain.starts_with('.')
            // ^ ...not start with a dot...
            && !domain.contains("..")
            // ^ ...have no ".."...
            && tld.len() >= 2
            // ^ ...a top-level part of 2+ letters...
            && tld.chars().all(|c| c.is_ascii_alphabetic())
            // ^ ...made only of letters.
        {
        // ^ The steps for the line above start here.
            spans.push((start, end, Kind::Email));
            // ^ record it as an email
        }
        // ^ End of this block.
    }
    // ^ End of this block.
    written_out_emails(cs, spans);
    // ^ Then emails written out to dodge filters: "bob [at] gmail [dot] com".
}
// ^ End of this block.

/// Case-insensitive check that `word` starts at `i`.
fn word_at(cs: &[char], i: usize, word: &str) -> bool {
// ^ Does this word (any case) start at position i?
    let w: Vec<char> = word.chars().collect();
    // ^ The word as characters.
    i + w.len() <= cs.len()
    // ^ There's room for it...
        && cs[i..i + w.len()]
        // ^ ...and the characters there...
            .iter()
            // ^ (walked)
            .zip(&w)
            // ^ (paired with the word's)
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
            // ^ ...all match, ignoring case.
}
// ^ End of this block.

/// Addresses written out to dodge filters: "jo [at] example [dot] com", "jo(at)example.com".
fn written_out_emails(cs: &[char], spans: &mut Vec<(usize, usize, Kind)>) {
// ^ Find "name [at] domain [dot] com".
    const ATS: [&str; 4] = ["[at]", "(at)", "{at}", "<at>"];
    // ^ The ways people write "@".
    const DOTS: [&str; 5] = [".", "[dot]", "(dot)", "{dot}", "<dot>"];
    // ^ The ways people write ".".
    let skip_spaces = |mut j: usize| {
    // ^ A helper: skip spaces from position j and give back the new position.
        while j < cs.len() && cs[j] == ' ' {
        // ^ while it's a space...
            j += 1;
            // ^ ...move on
        }
        // ^ End of this block.
        j
        // ^ give back the position
    };
    // ^ End of this block.
    for i in 0..cs.len() {
    // ^ For each position:
        let Some(at) = ATS.iter().find(|a| word_at(cs, i, a)) else {
        // ^ does one of the "at" forms start here? If not...
            continue;
            // ^ ...try the next position
        };
        // ^ End of this block.
        // the name before it
        let mut start = i;
        // ^ walk back over spaces before "[at]"
        while start > 0 && cs[start - 1] == ' ' {
        // ^ (while a space is before it)
            start -= 1;
            // ^ (step back)
        }
        // ^ End of this block.
        let name_end = start;
        // ^ the name ends here
        while start > 0
        // ^ walk back over name characters:
            && (cs[start - 1].is_ascii_alphanumeric() || "._%+-".contains(cs[start - 1]))
            // ^ (letters, digits, . _ % + -)
        {
        // ^ The steps for the line above start here.
            start -= 1;
            // ^ (step back)
        }
        // ^ End of this block.
        if start == name_end {
        // ^ no name?
            continue;
            // ^ not an email
        }
        // ^ End of this block.
        // the domain after it: words joined by "." or "[dot]"
        let mut j = skip_spaces(i + at.len());
        // ^ after "[at]", skip spaces
        let (mut end, mut dots, mut last_word, mut after_dot) = (j, 0, String::new(), false);
        // ^ four boxes at once: end so far, how many dots, the last word read, did we just pass a dot?
        loop {
        // ^ read "word [dot] word [dot] word...":
            let w0 = j;
            // ^ where this word starts
            while j < cs.len() && (cs[j].is_ascii_alphanumeric() || cs[j] == '-') {
            // ^ read letters, digits and dashes:
                j += 1;
                // ^ (move on)
            }
            // ^ End of this block.
            if j == w0 {
            // ^ no word here?
                break;
                // ^ stop
            }
            // ^ End of this block.
            end = j;
            // ^ the email ends here so far
            if after_dot {
            // ^ if a dot came before this word...
                dots += 1;
                // ^ ...count it
            }
            // ^ End of this block.
            last_word = cs[w0..j].iter().collect();
            // ^ remember this word
            let k = skip_spaces(j);
            // ^ skip spaces after it
            match DOTS.iter().find(|d| word_at(cs, k, d)) {
            // ^ is a "dot" form next?
                Some(d) => {
                // ^ yes:
                    j = skip_spaces(k + d.len());
                    // ^ skip it and spaces after it
                    after_dot = true;
                    // ^ a word should follow
                }
                // ^ End of this block.
                None => break,
                // ^ no: the address is over
            }
            // ^ End of this block.
        }
        // ^ End of this block.
        if dots >= 1 && last_word.len() >= 2 && last_word.chars().all(|c| c.is_ascii_alphabetic()) {
        // ^ At least one dot, and the last word is 2+ letters (like "com")?
            spans.push((start, end, Kind::Email));
            // ^ record it as an email
        }
        // ^ End of this block.
    }
    // ^ End of this block.
}
// ^ End of this block.

// ---------------------------------------------------------------------------
// Phones: 10 to 15 digits, or 8 to 15 after "+", with spaces, dashes or brackets between groups
// ---------------------------------------------------------------------------

fn phones(cs: &[char], spans: &mut Vec<(usize, usize, Kind)>) {
// ^ Find phone numbers.
    let mut i = 0;
    // ^ Position.
    while i < cs.len() {
    // ^ Walk the characters:
        let c = cs[i];
        // ^ this character
        let opens = c.is_ascii_digit()
        // ^ Can a phone number start here? A digit...
            || ((c == '+' || c == '(') && cs.get(i + 1).is_some_and(|n| n.is_ascii_digit()));
            // ^ ...or "+" or "(" followed by a digit.
        if !opens || (i > 0 && (cs[i - 1].is_ascii_alphanumeric() || cs[i - 1] == '+')) {
        // ^ Can't start, or glued to a letter, digit or "+" before it?
            i += 1;
            // ^ move on
            continue;
            // ^ try again
        }
        // ^ End of this block.
        let start = i;
        // ^ the number starts here
        let plus = c == '+';
        // ^ does it start with "+" (international)?
        let mut digits = 0;
        // ^ how many digits
        let mut end = i;
        // ^ where it ends
        let mut last_sep = false;
        // ^ was the last character a separator?
        while i < cs.len() {
        // ^ walk on:
            let c = cs[i];
            // ^ this character
            if c.is_ascii_digit() {
            // ^ a digit:
                digits += 1;
                // ^ count it
                i += 1;
                // ^ move on
                end = i;
                // ^ it ends here so far
                last_sep = false;
                // ^ not a separator
            } else if c == ')' && i > start {
            // ^ a ")" (not at the start):
                i += 1;
                // ^ move on
                end = i;
                // ^ it ends here so far
                last_sep = false;
                // ^ not a separator
            } else if c == '(' || (c == '+' && i == start) {
            // ^ a "(" or a "+" at the very start:
                i += 1;
                // ^ move on
                last_sep = false;
                // ^ not a separator
            } else if (c == ' ' || c == '-') && !last_sep {
            // ^ a space or dash, but not two in a row:
                i += 1;
                // ^ move on
                last_sep = true;
                // ^ a separator
            } else {
            // ^ Otherwise (if the test above was false), do this instead:
                break;
                // ^ anything else: the number is over
            }
            // ^ End of this block.
        }
        // ^ End of this block.
        let need = if plus { 8 } else { 10 };
        // ^ International numbers need 8+ digits, others 10+.
        if stands_alone(cs, start, end) && (need..=15).contains(&digits) {
        // ^ Stands alone and has between "need" and 15 digits?
            spans.push((start, end, Kind::Phone));
            // ^ record it as a phone number
        }
        // ^ End of this block.
        i = end.max(start + 1);
        // ^ continue after it
    }
    // ^ End of this block.
}
// ^ End of this block.
