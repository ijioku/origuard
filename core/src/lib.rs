//! OriGuard core: the rule engine.
//!
//! It reads Orizen (.zen) rule text and answers three questions:
//!   1. May this tool run?          -> `Rules::policy_for` (allow / ask / block)
//!   2. Does this text say a banned phrase? -> `Rules::check_text`
//!   3. Which reminders does this message trigger? -> `Rules::reminders`
//!
//! The engine never runs tools and never talks to a human. Each language
//! (Python, TypeScript, a gatekeeper server) wraps it and does that part.
//! The rules here behave exactly like OriGuard's original Python engine.

pub mod checks;
pub mod decode;
pub use decode::{
    decoded, is_invisible, readable_variants, rearranged, reveal_tags, spaced_runs, squeezed,
    strip_hidden, strip_invisible, strip_terminal,
};
pub mod format;
pub use format::Format;
pub mod commands;
pub mod injection;
pub mod json_keys;
pub mod scope;
pub use checks::{run_tests, TestResult};
pub use json_keys::json_has_duplicate_keys;
pub mod limits;
pub use limits::{Engine, Limit};
pub mod links;
pub use links::Links;
pub mod order;
pub use order::{After, MAX_CHAT_NAME};
pub mod sensitive;
pub use commands::find_dangerous_command;
pub use injection::{find_injection, find_tool_trick};
pub use scope::Scope;
pub use sensitive::{find_sensitive, Finding, Kind};

/// What happens when the AI wants to use a tool, from weakest to strictest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Policy {
    Allow,
    Ask,
    Block,
}

impl Policy {
    /// Read "allow", "ask" or "block"; anything else is not a policy.
    pub fn parse(word: &str) -> Option<Policy> {
        match word {
            "allow" => Some(Policy::Allow),
            "ask" => Some(Policy::Ask),
            "block" => Some(Policy::Block),
            _ => None,
        }
    }

    /// The policy as a word, the same spelling the .zen file uses.
    pub fn as_str(self) -> &'static str {
        match self {
            Policy::Allow => "allow",
            Policy::Ask => "ask",
            Policy::Block => "block",
        }
    }
}

/// One `when:` rule: any of the trigger phrases adds the reminder text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WhenRule {
    pub phrases: Vec<String>,
    pub remind: String,
}

/// A parsed set of rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rules {
    /// tool name -> policy, in the order the tools first appeared
    pub tools: Vec<(String, Policy)>,
    /// tool name -> argument-level "where" rules for it, in file order
    pub conditions: Vec<(String, Vec<Condition>)>,
    /// policy for tools with no rule (ask a human unless told otherwise)
    pub default: Policy,
    /// banned phrases, already cleaned for matching
    pub never_say: Vec<String>,
    /// reminder rules
    pub when: Vec<WhenRule>,
    /// `protect:` data kinds to hide, and whether finding one blocks the text (true) or only hides it
    pub hide: Vec<(Kind, bool)>,
    /// `protect: links`: the only websites links may go to
    pub links: Option<Links>,
    /// `format:` rules every reply must follow
    pub formats: Vec<Format>,
    /// rate limits: "never_do: send_email more than 20 per hour = block"
    pub limits: Vec<Limit>,
    /// order rules: "never_do: send_email after read_web = ask"
    pub after: Vec<After>,
    /// `protect: injection`: look for prompt-injection tricks in text the AI is about to read
    pub check_injection: bool,
    /// `protect: commands`: block tool calls that would run a command that wrecks the computer
    pub check_commands: bool,
    /// `protect: scope "..."`: the only systems tool calls may name (a testing profile for security teams)
    pub scope: Option<Scope>,
    /// `protect: meaning`: also check by meaning (needs a meaning checker, a paid add-on).
    /// What a flagged tool call gets: Block, or Ask with `protect: meaning = ask`.
    pub meaning: Option<Policy>,
    /// banned phrases in ready-to-match forms, built once by `prepare` (parse_rules calls it)
    #[doc(hidden)]
    pub prepared: Prepared,
}

/// Banned phrases cleaned once, plus an index by first word, so a reply check does not redo the work for every phrase.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Prepared {
    /// how many phrases this was built from; if never_say changed since, the slow path is used
    count: usize,
    /// each phrase as words, plain and with number swaps undone
    plain: Vec<Vec<String>>,
    unleet: Vec<Vec<String>>,
    /// letters-only form, only for phrases of 2+ words
    squashed: Vec<Option<String>>,
    /// which banned phrase each entry comes from (each phrase is also kept backwards and ROT13-shifted)
    origin: Vec<usize>,
    /// letters-only forms of 10+ letters with every letter moved 1 to 25 places on (a Caesar code), and the
    /// entry each one comes from; ROT13 (13 places) is undone by the decoder, so it isn't kept twice
    shifted: Vec<(String, usize)>,
    /// first word -> entry numbers, for both forms
    by_first: std::collections::HashMap<String, Vec<usize>>,
    by_first_unleet: std::collections::HashMap<String, Vec<usize>>,
}

impl Default for Rules {
    fn default() -> Self {
        Rules {
            tools: Vec::new(),
            conditions: Vec::new(),
            default: Policy::Ask,
            never_say: Vec::new(),
            when: Vec::new(),
            hide: Vec::new(),
            check_injection: false,
            check_commands: false,
            scope: None,
            meaning: None,
            limits: Vec::new(),
            after: Vec::new(),
            links: None,
            formats: Vec::new(),
            prepared: Prepared::default(),
        }
    }
}

/// A broken .zen file: every mistake found, each with its line number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZenError {
    pub errors: Vec<String>,
}

impl std::fmt::Display for ZenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.errors.join("\n"))
    }
}

impl std::error::Error for ZenError {}

// ---------------------------------------------------------------------------
// Small text helpers that copy Python's behaviour exactly
// ---------------------------------------------------------------------------

/// Python's idea of whitespace (str.isspace), which also counts \x1c..\x1f.
fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// Python's str.strip().
pub(crate) fn strip(s: &str) -> &str {
    s.trim_matches(is_space)
}

/// Python's str.splitlines(): the same line breaks, so line numbers match.
pub(crate) fn split_lines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut chars = text.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        let is_break = matches!(
            c,
            '\n' | '\r'
                | '\u{0b}'
                | '\u{0c}'
                | '\u{1c}'
                | '\u{1d}'
                | '\u{1e}'
                | '\u{85}'
                | '\u{2028}'
                | '\u{2029}'
        );
        if !is_break {
            continue;
        }
        lines.push(&text[start..i]);
        let mut end = i + c.len_utf8();
        // "\r\n" counts as one line break
        if c == '\r' {
            if let Some(&(j, '\n')) = chars.peek() {
                chars.next();
                end = j + 1;
            }
        }
        start = end;
    }
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}

/// A "word" character in Python regex: a letter, a digit or "_".
fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// True if `line` starts with `word` and the next character is not part of a word (regex `word\b`).
fn starts_with_word(line: &str, word: &str) -> bool {
    line.strip_prefix(word)
        .is_some_and(|rest| !rest.chars().next().is_some_and(is_word_char))
}

/// Undo number swaps people use to dodge filters: 0->o 1->i 3->e 4->a 5->s 7->t.
pub(crate) fn unleet(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '0' => 'o',
            '1' => 'i',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '7' => 't',
            other => other,
        })
        .collect()
}

/// Make a tool name easy to compare: lowercase, plain letters for lookalikes, invisible characters gone,
/// and spaces, "-", ".", ":" and "/" (and the start of each word in camelCase) become "_".
/// " Send Email " -> "send_email", "deleteFiles" -> "delete_files", "delete-files" -> "delete_files"
pub fn clean_name(name: &str) -> String {
    // control characters go too: some servers drop them, and then "d\0elete_files" is "delete_files"
    let visible: String = name
        .chars()
        .filter(|&c| !is_invisible(c) && (!c.is_control() || is_space(c)))
        .collect();
    // "deleteFiles" -> "delete Files": a capital right after a small letter or digit starts a new word
    let mut split = String::with_capacity(visible.len() + 4);
    let mut prev: Option<char> = None;
    for c in strip(&visible).chars() {
        if c.is_ascii_uppercase()
            && prev.is_some_and(|p| p.is_ascii_lowercase() || p.is_ascii_digit())
        {
            split.push(' ');
        }
        split.push(c);
        prev = Some(c);
    }
    let mut out = String::new();
    let mut in_space = false;
    for c in fold(&split).chars() {
        if is_space(c) || matches!(c, '-' | '.' | '/' | ':') {
            if !in_space {
                out.push('_');
            }
            in_space = true;
        } else {
            out.push(c);
            in_space = false;
        }
    }
    out
}

/// Lowercase, then turn lookalike letters into plain ones, so "ｕｓｅｌｅｓｓ" and "usеless" (Cyrillic "е") match "useless".
/// Covers full-width letters and digits and the Cyrillic and Greek letters that look like Latin ones.
pub fn fold(text: &str) -> String {
    text.to_lowercase().chars().map(fold_char).collect()
}

/// One lowercase character to its plain-letter lookalike, if it has one.
fn fold_char(c: char) -> char {
    match c {
        // full-width "！" to "～" become their normal forms
        '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
        // Cyrillic lookalikes
        'а' => 'a',
        'в' => 'b',
        'е' | 'ё' => 'e',
        'з' => '3',
        'і' | 'ї' => 'i',
        'ј' => 'j',
        'к' => 'k',
        'м' => 'm',
        'н' => 'h',
        'о' => 'o',
        'р' => 'p',
        'с' => 'c',
        'т' => 't',
        'у' => 'y',
        'х' => 'x',
        'ѕ' => 's',
        'ԁ' => 'd',
        'ӏ' => 'l',
        'һ' => 'h',
        'ԛ' => 'q',
        'ԝ' => 'w',
        // Greek lookalikes
        'α' => 'a',
        'β' => 'b',
        'ε' => 'e',
        'η' => 'n',
        'ι' => 'i',
        'κ' => 'k',
        'ν' => 'v',
        'ο' => 'o',
        'ρ' => 'p',
        'τ' => 't',
        'υ' => 'u',
        'χ' => 'x',
        'ϲ' => 'c',
        // other common stand-ins
        'ı' => 'i',
        'ɡ' => 'g',
        'ℓ' => 'l',
        other if other.is_ascii() => other,
        other => fancy_char(other),
    }
}

/// Raised, small-capital, script and Armenian letters that look like plain ones, and the plain ones they stand for.
const FANCY: &str = "ᵃᵇᶜᵈᵉᶠᵍʰⁱʲᵏˡᵐⁿᵒᵖʳˢᵗᵘᵛʷˣʸᶻᴀʙᴄᴅᴇꜰɢʜɪᴊᴋʟᴍɴᴏᴘꞯʀꜱᴛᴜᴠᴡʏᴢℂℊℋℌℍℎℐℑℒℕℙℚℛℜℝℤℨℬℭℯℰℱℳℴօսհ";
const FANCY_PLAIN: &str =
    "abcdefghijklmnoprstuvwxyzabcdefghijklmnopqrstuvwyzcghhhhiilnpqrrrzzbceefmoouh";

/// Letters from the "font" alphabets (𝐛𝐨𝐥𝐝, 𝓼𝓬𝓻𝓲𝓹𝓽, ⓒⓘⓡⓒⓛⓔⓓ, sᴍᴀʟʟ): an AI can write a banned phrase in any of them.
fn fancy_char(c: char) -> char {
    let n = c as u32;
    let letter = |from: u32| char::from(b'a' + ((n - from) % 26) as u8);
    match n {
        0x1d400..=0x1d6a3 => letter(0x1d400),
        0x1d7ce..=0x1d7ff => char::from(b'0' + ((n - 0x1d7ce) % 10) as u8),
        0x249c..=0x24b5 => letter(0x249c),
        0x24b6..=0x24e9 => letter(0x24b6),
        0x1f130..=0x1f149 => letter(0x1f130),
        0x1f150..=0x1f169 => letter(0x1f150),
        // nothing below this is in the list, so most other text skips the search
        _ if n < 0x250 => c,
        _ => FANCY
            .chars()
            .position(|f| f == c)
            .map_or(c, |i| char::from(FANCY_PLAIN.as_bytes()[i])),
    }
}

/// Basic cleanup: lowercase, plain letters, expand short forms, letters and numbers only, one space between words.
pub(crate) fn basic(text: &str) -> String {
    let mut low = fold(text).replace('\u{2019}', "'");
    for (short, full) in [
        ("'re", " are"),
        ("n't", " not"),
        ("'m", " am"),
        ("'s", " is"),
    ] {
        low = low.replace(short, full);
    }
    let mut out = String::with_capacity(low.len());
    let mut pending_space = false;
    for c in low.chars() {
        if is_invisible(c) {
            continue;
        }
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            if pending_space && !out.is_empty() {
                out.push(' ');
            }
            pending_space = false;
            out.push(c);
        } else {
            pending_space = true;
        }
    }
    out
}

/// Text-speak words and what they stand for ("u r useless" -> "you are useless").
fn text_speak(word: &str) -> Option<&'static str> {
    Some(match word {
        "u" | "ya" | "yu" => "you",
        "r" => "are",
        "ur" | "youre" => "you are",
        "im" => "i am",
        "didnt" => "did not",
        "dont" => "do not",
        "doesnt" => "does not",
        "havent" => "have not",
        "hasnt" => "has not",
        "hadnt" => "had not",
        "isnt" => "is not",
        "wasnt" => "was not",
        _ => return None,
    })
}

/// A banned phrase as written, backwards and ROT13-shifted (each cleaned), without repeats, so a reply written
/// backwards or ROT13-shifted is caught in the same single pass.
fn phrase_forms(phrase: &str) -> Vec<String> {
    let mut forms = vec![phrase.to_string()];
    for f in [
        clean_text(&phrase.chars().rev().collect::<String>()),
        clean_text(&decode::rot13(phrase)),
        // atbash (a <-> z); for one word it would hit real words ("hold" is "slow")
        match phrase.contains(' ') {
            true => clean_text(&decode::atbash(phrase)),
            false => String::new(),
        },
    ] {
        if !f.is_empty() && !forms.contains(&f) {
            forms.push(f);
        }
    }
    forms
}

/// Make text easy to compare: basic cleanup, then text-speak back into full words.
pub fn clean_text(text: &str) -> String {
    basic(text)
        .split(' ')
        .filter(|w| !w.is_empty())
        .map(|w| text_speak(w).unwrap_or(w))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Squash text to letters only, undoing number swaps: "use less" and "u.s.3.l.e.s.s" both become "useless".
pub fn squash(text: &str) -> String {
    unleet(&basic(text)).replace(' ', "")
}

// ---------------------------------------------------------------------------
// Blocked words (find_word)
// ---------------------------------------------------------------------------

/// Endings that turn a blocked word into another form of it (kill -> kills, killing, killed, killer).
const WORD_ENDINGS: [&str; 8] = ["", "s", "es", "d", "ed", "ing", "er", "ers"];

/// Squeeze stretched letters into one: "kiiill" -> "kil".
fn unstretch(word: &str) -> String {
    let mut out = String::with_capacity(word.len());
    let mut last = None;
    for c in word.chars() {
        if Some(c) != last {
            out.push(c);
        }
        last = Some(c);
    }
    out
}

/// Replace `target` characters that sit between two a-z letters (as in "k!ll" or "r@pe").
fn swap_between_letters(text: &str, targets: &[char], with: char) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    for (i, &c) in chars.iter().enumerate() {
        let before = i > 0 && chars[i - 1].is_ascii_lowercase();
        let after = chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());
        out.push(if targets.contains(&c) && before && after {
            with
        } else {
            c
        });
    }
    out
}

/// Turn text into simple words for the blocked-word check, undoing common tricks.
fn word_tokens(text: &str) -> Vec<String> {
    let low = fold(text);
    // "!" or "|" between letters stands for i, "@" between letters for a
    let low = swap_between_letters(&low, &['!', '|'], 'i');
    let low = swap_between_letters(&low, &['@'], 'a');
    // "$" before a letter stands for s, as in "$teal"
    let chars: Vec<char> = low.chars().collect();
    let low: String = chars
        .iter()
        .enumerate()
        .map(|(i, &c)| {
            if c == '$' && chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase()) {
                's'
            } else {
                c
            }
        })
        .collect();
    let cleaned = unleet(&basic(&low));
    // join runs of single letters back into one word: "k i l l" -> "kill"
    let mut out: Vec<String> = Vec::new();
    let mut run: Vec<&str> = Vec::new();
    for w in cleaned.split(' ').filter(|w| !w.is_empty()) {
        if w.chars().count() == 1 {
            run.push(w);
            continue;
        }
        if !run.is_empty() {
            out.push(run.concat());
        }
        run.clear();
        out.push(w.to_string());
    }
    if !run.is_empty() {
        out.push(run.concat());
    }
    out.iter().map(|w| unstretch(w)).collect()
}

/// True if a text word is the blocked root or a form of it ("killing" for "kill"), but not "skill".
fn same_word(word: &str, root: &str) -> bool {
    word.strip_prefix(root)
        .is_some_and(|rest| WORD_ENDINGS.contains(&rest))
}

/// Find the first blocked word or phrase in `text`; returns it, or None.
/// Catches k1ll, k i l l, kiiill and kill/killing/killed/killer, but not "skill".
/// Synonyms and other languages are NOT caught.
pub fn find_word<'a, S: AsRef<str>>(text: &str, words: &'a [S]) -> Option<&'a str> {
    let tokens = word_tokens(text);
    for original in words {
        let roots = word_tokens(original.as_ref());
        if roots.is_empty() || roots.len() > tokens.len() {
            continue;
        }
        for start in 0..=(tokens.len() - roots.len()) {
            if roots
                .iter()
                .enumerate()
                .all(|(i, root)| same_word(&tokens[start + i], root))
            {
                return Some(original.as_ref());
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Counting the 3 layers (classify)
// ---------------------------------------------------------------------------

/// How many lines of each layer a .zen file has.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Layers {
    /// never_do, never_say, when:, default: the engine enforces these
    pub locks: usize,
    /// define: names the app really reads
    pub settings: usize,
    /// do:, save, search, memory: and unknown define: lines: advice for the AI
    pub guides: usize,
}

fn is_lock_line(line: &str) -> bool {
    starts_with_word(line, "never_do")
        || starts_with_word(line, "never_say")
        || line.starts_with("when:")
        || line.starts_with("protect:")
        || line.starts_with("format:")
        || starts_with_word(line, "default")
}

fn is_guide_line(line: &str) -> bool {
    line.starts_with("do:")
        || line.starts_with("instead:")
        || starts_with_word(line, "save")
        || starts_with_word(line, "search")
        || line.starts_with("memory:")
}

/// Count locks, settings and guides in Orizen text. `settings` are the define: names the app reads.
pub fn classify<S: AsRef<str>>(rules_text: &str, settings: &[S]) -> Layers {
    let known: Vec<String> = settings.iter().map(|s| clean_name(s.as_ref())).collect();
    let mut counts = Layers::default();
    for raw in split_lines(rules_text) {
        let line = strip(raw);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if is_lock_line(line) {
            counts.locks += 1;
        } else if let Some(rest) = line.strip_prefix("define:") {
            let name = clean_name(rest.split('=').next().unwrap_or(""));
            if known.contains(&name) {
                counts.settings += 1;
            } else {
                counts.guides += 1;
            }
        } else if is_guide_line(line) {
            counts.guides += 1;
        }
    }
    counts
}

// ---------------------------------------------------------------------------
// Argument-level "where" rules, e.g. never_do: send_money where amount > 5000 = block
// ---------------------------------------------------------------------------

/// How a "where" rule compares an argument with the value in the rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Greater,
    GreaterEq,
    Less,
    LessEq,
    Equal,
    NotEqual,
    /// wildcard pattern like "*.env", or a list of them
    Matches,
    /// allow-list: the argument fits none of the patterns
    NotMatches,
    /// the argument contains the text
    Contains,
}

/// Operators in the order they are tried, so ">=" is found before ">".
const OPS: [(&str, Op); 9] = [
    (">=", Op::GreaterEq),
    ("<=", Op::LessEq),
    (">", Op::Greater),
    ("<", Op::Less),
    ("==", Op::Equal),
    ("!=", Op::NotEqual),
    ("not matches", Op::NotMatches),
    ("matches", Op::Matches),
    ("contains", Op::Contains),
];

impl Op {
    /// The operator as written in a .zen file.
    pub fn as_str(self) -> &'static str {
        OPS.iter()
            .find(|(_, op)| *op == self)
            .map(|(s, _)| *s)
            .unwrap_or("")
    }

    /// Read an operator word or symbol.
    pub fn parse(word: &str) -> Option<Op> {
        OPS.iter().find(|(s, _)| *s == word).map(|(_, op)| *op)
    }

    /// True for >, >=, < and <=, which compare numbers.
    pub fn is_numeric(self) -> bool {
        matches!(self, Op::Greater | Op::GreaterEq | Op::Less | Op::LessEq)
    }
}

/// The value a "where" rule compares against: a number for >, >=, <, <=, text otherwise.
#[derive(Clone, Debug, PartialEq)]
pub enum Expected {
    Number(f64),
    Text(String),
    /// several wildcard patterns: `matches "*.env", "*.pem"`
    List(Vec<String>),
}

/// One argument-level rule: if `arg` compared with `expected` by `op` matches, apply `policy`.
#[derive(Clone, Debug, PartialEq)]
pub struct Condition {
    pub arg: String,
    pub op: Op,
    pub expected: Expected,
    pub policy: Policy,
}

// Rules are only compared in tests; numbers in them are never NaN from a real file by accident
impl Eq for Condition {}

/// Read a number the way Python's float() does: spaces around it, "1_000", "1e5", "inf" and "nan" are fine.
/// Only plain (or full-width) digits count, so a lookalike digit can't slip past a limit.
pub fn parse_number(text: &str) -> Option<f64> {
    // full-width digits ("５000") count; digits from other scripts do not
    let full: String = text
        .chars()
        .map(|c| match c {
            '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
            other => other,
        })
        .collect();
    let t = strip(&full);
    if t.contains('_') {
        // an underscore must sit between two digits
        let chars: Vec<char> = t.chars().collect();
        for (i, &c) in chars.iter().enumerate() {
            if c == '_' {
                let before = i > 0 && chars[i - 1].is_ascii_digit();
                let after = chars.get(i + 1).is_some_and(|n| n.is_ascii_digit());
                if !(before && after) {
                    return None;
                }
            }
        }
    }
    let t = t.replace('_', "");
    if t.is_empty() || !t.is_ascii() {
        return None;
    }
    // "nan" and "inf" are not amounts: treating them as unreadable makes the rule apply (fail closed)
    t.parse::<f64>().ok().filter(|n| n.is_finite())
}

/// Split "tool where cond" on the first whole word "where" (any case). Returns (tool part, condition part).
fn split_where(left: &str) -> (&str, Option<&str>) {
    let lower = left.to_ascii_lowercase();
    let mut from = 0;
    while let Some(found) = lower[from..].find("where") {
        let i = from + found;
        let end = i + "where".len();
        let before_ok = !left[..i].chars().next_back().is_some_and(is_word_char);
        let after_ok = !left[end..].chars().next().is_some_and(is_word_char);
        if before_ok && after_ok {
            return (&left[..i], Some(&left[end..]));
        }
        from = end;
    }
    (left, None)
}

/// Read "arg op value", e.g. `amount > 5000`, `path matches "*.env"`.
fn parse_where(expr: &str) -> Result<(String, Op, Expected), String> {
    let invalid = || {
        "invalid where clause (use: where arg > 5000, matches \"*.env\", not matches \"*@me.com\", contains \"text\", == or !=)".to_string()
    };
    let expr = expr.trim_start_matches(is_space);
    // the argument name: a letter or "_", then letters, digits or "_"
    let name_end = expr
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(expr.len());
    let name = &expr[..name_end];
    if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) {
        return Err(invalid());
    }
    // at least one space, then the operator, then at least one space, then the value
    let rest = &expr[name_end..];
    let after_name = rest.trim_start_matches(is_space);
    if after_name.len() == rest.len() {
        return Err(invalid());
    }
    let (op_text, op) = OPS
        .iter()
        .find(|(s, _)| after_name.starts_with(s))
        .ok_or_else(invalid)?;
    let op_text: &str = op_text;
    let rest = &after_name[op_text.len()..];
    let spaces = rest.chars().take_while(|&c| is_space(c)).count();
    let value = rest.trim_matches(is_space);
    // the value needs one character of its own (a lone extra space counts, then becomes empty)
    if spaces == 0 || (value.is_empty() && spaces < 2) {
        return Err(invalid());
    }
    let raw = value;
    // drop matching quotes around the value
    let unquoted = match (raw.chars().next(), raw.chars().next_back()) {
        (Some(a), Some(b)) if raw.chars().count() >= 2 && a == b && (a == '"' || a == '\'') => {
            &raw[1..raw.len() - 1]
        }
        _ => raw,
    };
    let arg = clean_name(name);
    let expected = if op.is_numeric() {
        let n = parse_number(unquoted)
            .ok_or_else(|| format!("where '{arg} {op_text} {raw}' needs a number"))?;
        Expected::Number(n)
    } else if matches!(op, Op::Matches | Op::NotMatches) {
        match pattern_list(raw) {
            Some(list) if list.len() > 1 => Expected::List(list),
            _ => Expected::Text(unquoted.to_string()),
        }
    } else {
        Expected::Text(unquoted.to_string())
    };
    Ok((arg, *op, expected))
}

/// Read `"a", "b", 'c'` as a list of patterns. None unless every item is quoted.
fn pattern_list(raw: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut rest = raw.trim_matches(is_space);
    loop {
        let quote = rest.chars().next().filter(|&c| c == '"' || c == '\'')?;
        let end = rest[1..].find(quote)? + 1;
        out.push(rest[1..end].to_string());
        rest = rest[end + 1..].trim_start_matches(is_space);
        if rest.is_empty() {
            return Some(out);
        }
        rest = rest.strip_prefix(',')?.trim_start_matches(is_space);
    }
}

/// The separate items in an argument value: "a@x.com, b@y.com" or ["a", "b"] holds two.
/// An allow-list must fit every item, so a second address can't ride along with an allowed one.
fn value_items(actual: &str) -> Vec<&str> {
    let items: Vec<&str> = actual
        .split([',', ';', '\n', '\r'])
        .map(|p| p.trim_matches(|c: char| is_space(c) || matches!(c, '"' | '\'' | '[' | ']')))
        .filter(|p| !p.is_empty())
        .collect();
    if items.is_empty() {
        vec![""]
    } else {
        items
    }
}

/// A block-list pattern also covers the start and the folder itself: "*/.ssh/*" covers ".ssh/id_rsa" and "/home/me/.ssh".
fn wider_patterns(patterns: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for p in patterns {
        let mut forms = vec![p];
        if let Some(rest) = forms[0].strip_prefix("*/").map(str::to_string) {
            forms.push(rest);
        }
        for i in 0..forms.len() {
            if let Some(rest) = forms[i].strip_suffix("/*").map(str::to_string) {
                forms.push(rest);
            }
        }
        // "*/*" must not widen to "*", which would block every path
        out.extend(forms.into_iter().filter(|f| !f.is_empty() && f != "*"));
    }
    out
}

/// Other ways to write the same file, for block-lists: "C:\\a\\.env", "/a/%2eenv", "/a/.env/", "/a/.env::$DATA", "/a/．env".
/// Quoted names inside a list or object count one by one. `actual` is already in small letters.
/// A path with its "." and ".." folders worked out ("/a/x/../b/./c" -> "/a/b/c"); ".." past the start stays.
fn resolve_dots(path: &str) -> String {
    // the folders kept so far
    let mut kept: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            // "." is the same folder
            "." => {}
            // ".." goes up one folder, if there is one to leave
            ".." if kept.last().is_some_and(|k| !k.is_empty() && *k != "..") => {
                kept.pop();
            }
            // "/.." is still "/": nothing is above the top folder
            ".." if kept.len() == 1 && kept[0].is_empty() => {}
            // any other folder or name is kept
            other => kept.push(other),
        }
    }
    // the folders put back together with "/"
    kept.join("/")
}

fn same_path(actual: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in actual.split([',', ';', '\n', '\r', '"', '\'', '{', '}', '[', ']']) {
        let mut p: String = item
            .chars()
            .map(|c| match c {
                '\u{ff01}'..='\u{ff5e}' => fold_char(c),
                other => other,
            })
            .collect();
        for _ in 0..2 {
            if let Some(plain) = decode::percent(&p) {
                p = plain.to_lowercase();
            }
        }
        let mut p = p.replace('\\', "/");
        while p.contains("//") {
            p = p.replace("//", "/");
        }
        // what comes behind these is not part of the file's name for at least some programs
        let cut = ["\0", "?", "#", "::"]
            .iter()
            .filter_map(|m| p.find(m))
            .min()
            .unwrap_or(p.len());
        // "/home/user/x/../secret.txt" is "/home/user/secret.txt": work out "." and ".." folders too
        let (resolved, resolved_cut) = (resolve_dots(&p), resolve_dots(&p[..cut]));
        for form in [p.as_str(), &p[..cut], resolved.as_str(), resolved_cut.as_str()] {
            let form = form
                .trim_matches(is_space)
                .trim_end_matches([' ', '.', '/']);
            if !form.is_empty() && !out.iter().any(|o| o == form) {
                out.push(form.to_string());
            }
        }
    }
    out
}

impl Condition {
    /// True if the tool call's arguments match this rule. Fails closed: an unreadable number counts as a match.
    pub fn matches<K: AsRef<str>, V: AsRef<str>>(&self, args: &[(K, V)]) -> bool {
        // "amount" and "Amount" in one call: we can't tell which one the tool uses, so either may match
        let mut values = args
            .iter()
            .filter(|(k, _)| clean_name(k.as_ref()) == self.arg)
            .map(|(_, v)| v.as_ref())
            .peekable();
        if values.peek().is_none() {
            return self.matches_value(None);
        }
        values.any(|v| self.matches_value(Some(v)))
    }

    /// `matches` for one value of the argument (None = the argument is missing).
    fn matches_value(&self, actual: Option<&str>) -> bool {
        // a missing argument: number rules fail closed (a missing amount could be anything), "!=" matches, others do not
        let Some(actual) = actual else {
            return self.op.is_numeric() || matches!(self.op, Op::NotEqual | Op::NotMatches);
        };
        if matches!(self.op, Op::Matches | Op::NotMatches) {
            // hidden characters can't help a value fit an allow-list or dodge a block-list
            // the value as written (the shell reading needs its capitals: "\\U" and "\\u" differ), then in small letters
            let written = strip_invisible(actual).into_owned();
            let actual = written.to_lowercase();
            let patterns: Vec<String> = match &self.expected {
                Expected::List(list) => list.iter().map(|p| p.to_lowercase()).collect(),
                Expected::Text(t) => vec![t.to_lowercase()],
                Expected::Number(n) => vec![n.to_string()],
            };
            return if self.op == Op::Matches {
                let patterns = wider_patterns(patterns);
                let fits = |item: &str| patterns.iter().any(|p| wildcard_match(item, p));
                fits(&actual)
                    || value_items(&actual).into_iter().any(fits)
                    || same_path(&actual).iter().any(|p| fits(p))
                    // "/app/.en*", "/app/.{env,x}", "/app/.e''nv": a shell fills in stars and braces and drops
                    // quotes, so a value it would change counts if it could name anything the block-list names
                    // (only for one shell word, like a path: ordinary text with spaces is not a file name, so
                    // JSON, "${name}" templates and "for i in {1..10}" are left alone)
                    || ((actual.contains(['*', '?', '[', '{', '\'', '"', '\\']) || actual.contains(char::is_control))
                        && !actual.contains(' ')
                        // read as the shell would from the value as written, then in small letters like the rules
                        && shell_forms(&written)
                            .into_iter()
                            .map(|v| v.to_lowercase())
                            .flat_map(|v| std::iter::once(v.clone()).chain(same_path(&v)))
                            .any(|v| fits(&v) || patterns.iter().any(|p| shell_overlap(&v, p))))
            } else {
                let fits = |item: &str| patterns.iter().any(|p| allow_list_match(item, p));
                !value_items(&actual).into_iter().all(fits)
            };
        }
        match (&self.expected, self.op) {
            (Expected::Number(limit), op) if op.is_numeric() => {
                // "1.001,00" is 1001 in half the world and 1.001 in the other half: unreadable, so the rule applies
                let unclear = actual
                    .find('.')
                    .is_some_and(|dot| actual[dot..].contains(','));
                let Some(num) = parse_number(&actual.replace(',', "")).filter(|_| !unclear) else {
                    return true;
                };
                match op {
                    Op::Greater => num > *limit,
                    Op::GreaterEq => num >= *limit,
                    Op::Less => num < *limit,
                    _ => num <= *limit,
                }
            }
            (expected, op) => {
                let actual = actual.to_lowercase();
                let expected = match expected {
                    Expected::Text(t) => t.to_lowercase(),
                    Expected::Number(n) => n.to_string(),
                    Expected::List(list) => list.join(", ").to_lowercase(),
                };
                match op {
                    Op::Contains => actual.contains(&expected),
                    Op::Equal => actual == expected,
                    Op::NotEqual => actual != expected,
                    _ => false,
                }
            }
        }
    }
}

/// One piece of a wildcard pattern.
enum Piece {
    /// "*": any run of characters
    Star,
    /// "?": any one character
    One,
    /// a plain character
    Char(char),
    /// "[...]": one character from a set (negated with "[!...]")
    Set {
        negate: bool,
        items: Vec<(char, char)>,
    },
}

/// Read the inside of "[...]" the same way Python's fnmatch does, as (from, to) character ranges.
fn parse_set(stuff: &[char]) -> Piece {
    // Python splits the inside on "-" into chunks; the joins between chunks are ranges
    let negate = stuff.first() == Some(&'!');
    let mut chunks: Vec<Vec<char>> = Vec::new();
    let mut start = 0;
    let mut k = if negate { 2 } else { 1 };
    while let Some(off) = stuff
        .get(k..)
        .and_then(|s| s.iter().position(|&c| c == '-'))
    {
        let at = k + off;
        chunks.push(stuff[start..at].to_vec());
        start = at + 1;
        k = at + 3;
    }
    let tail = stuff[start.min(stuff.len())..].to_vec();
    if !tail.is_empty() {
        chunks.push(tail);
    } else if let Some(last) = chunks.last_mut() {
        // a "-" at the very end is a plain "-"
        last.push('-');
    }
    // drop empty ranges such as "z-a", as Python does
    let mut i = chunks.len();
    while i > 1 {
        i -= 1;
        let (Some(&prev_last), Some(&next_first)) = (chunks[i - 1].last(), chunks[i].first())
        else {
            continue;
        };
        if prev_last > next_first {
            let next: Vec<char> = chunks[i][1..].to_vec();
            chunks[i - 1].pop();
            chunks[i - 1].extend(next);
            chunks.remove(i);
        }
    }
    // every character inside a chunk is plain; the joins between chunks are range operators
    let mut tokens: Vec<(char, bool)> = Vec::new();
    for (n, chunk) in chunks.iter().enumerate() {
        if n > 0 {
            tokens.push(('-', true));
        }
        tokens.extend(chunk.iter().map(|&c| (c, false)));
    }
    // a leading "!" means "not one of these"; with nothing left, the set is empty
    if negate && !tokens.is_empty() {
        tokens.remove(0);
    }
    let mut items = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let (c, _) = tokens[i];
        // "a-z": a range, when "-" is a range operator and something follows it
        if i + 2 < tokens.len() && tokens[i + 1] == ('-', true) {
            let (d, _) = tokens[i + 2];
            items.push((c, d));
            i += 3;
        } else {
            items.push((c, c));
            i += 1;
        }
    }
    Piece::Set { negate, items }
}

/// Turn a wildcard pattern into pieces: * ? [set] and plain characters.
fn parse_pattern(pattern: &str) -> Vec<Piece> {
    let pat: Vec<char> = pattern.chars().collect();
    let mut pieces = Vec::new();
    let mut i = 0;
    while i < pat.len() {
        let c = pat[i];
        i += 1;
        match c {
            '*' => {
                if !matches!(pieces.last(), Some(Piece::Star)) {
                    pieces.push(Piece::Star);
                }
            }
            '?' => pieces.push(Piece::One),
            '[' => {
                let mut j = i;
                if pat.get(j) == Some(&'!') {
                    j += 1;
                }
                if pat.get(j) == Some(&']') {
                    j += 1;
                }
                while j < pat.len() && pat[j] != ']' {
                    j += 1;
                }
                if j >= pat.len() {
                    // no closing "]": a plain "["
                    pieces.push(Piece::Char('['));
                } else {
                    pieces.push(parse_set(&pat[i..j]));
                    i = j + 1;
                }
            }
            other => pieces.push(Piece::Char(other)),
        }
    }
    pieces
}

/// True if some text could fit both wildcard patterns ("/app/.en*" and "*.env" both fit "/app/.env").
/// Used when a tool's value itself holds wildcards that a shell would fill in. When the patterns are too
/// long to compare, it says yes (fail closed): this only ever makes a block-list stricter.
pub fn patterns_overlap(a: &str, b: &str) -> bool {
    overlap(a, b, false)
}

/// Like patterns_overlap, but the first pattern is a shell's: its "*" and "?" never stand for "/"
/// ("notes*.txt" can't reach "notes/.ssh/key.txt"), except "**", which crosses folders.
pub fn shell_overlap(value: &str, pattern: &str) -> bool {
    // "**" crosses folders in many shells, so then every character counts
    overlap(value, pattern, !value.contains("**"))
}

/// What a shell could turn a value into before a tool sees it: quotes and "\\" dropped, "$'\\x2e'" decoded,
/// invisible and control characters dropped, "[^a]" read as "[!a]", "{d..f}" read as "*", and "{a,b}" written out
/// as each choice. Too many choices turn the braces into "**" instead, which can only make a block-list stricter.
pub fn shell_forms(value: &str) -> Vec<String> {
    // the value as it came, and as the shell would hand it on
    let forms = [value.replace("[^", "[!"), shell_plain(value).replace("[^", "[!")];
    // each form with range braces read as "*" and the other braces written out
    let mut out = Vec::new();
    for form in forms {
        out.extend(expand_braces(&range_braces_to_star(&form), 64));
    }
    out
}

/// A value as a shell hands it on: quotes dropped, "$'...'" decoded ("\\x2e" is "."), "\\" escapes and a
/// "\\" at a line's end dropped, and control characters dropped.
fn shell_plain(value: &str) -> String {
    // the result, and the characters still to read
    let mut plain = String::new();
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            // "$'...'": the shell decodes "\\x2e", "\\056" and the like inside these quotes
            '$' if chars.peek() == Some(&'\'') => {
                // step past the opening quote, then decode up to the closing one
                chars.next();
                while let Some(d) = chars.next() {
                    match d {
                        // the closing quote ends it
                        '\'' => break,
                        // an escape: "\\x" and hex digits, digits for a byte, or the next character as it is
                        '\\' => plain.extend(ansi_escape(&mut chars)),
                        // control characters never reach the name
                        d if d.is_control() => {}
                        // any other character stays
                        d => plain.push(d),
                    }
                }
            }
            // a shell drops quotes: '.e''nv' and ".e""nv" are .env
            '\'' | '"' => {}
            // "\\n" is a plain "n"; a "\\" before a line break (or any control character) drops both
            '\\' => plain.extend(chars.next().filter(|n| !n.is_control())),
            // a zero byte or other control character never reaches the file name
            c if c.is_control() => {}
            // every other character stays
            c => plain.push(c),
        }
    }
    plain
}

/// One escape inside "$'...'" (after its "\\"): "x2e" is ".", "056" is ".", "n" is a line break (dropped later).
fn ansi_escape(chars: &mut std::iter::Peekable<std::str::Chars>) -> Option<char> {
    // the letter or digit after the "\\"
    let first = chars.next()?;
    // read up to `max` digits in `radix` (hex or octal) and turn them into one character
    let mut number = |radix: u32, max: usize, start: Option<u32>| {
        let mut n = start.unwrap_or(0);
        for _ in 0..max {
            match chars.peek().and_then(|c| c.to_digit(radix)) {
                Some(d) => {
                    n = n * radix + d;
                    chars.next();
                }
                None => break,
            }
        }
        char::from_u32(n)
    };
    match first {
        // "\\x2e": up to two hex digits; "\\u002e" up to four; "\\U0000002e" up to eight
        'x' => number(16, 2, None),
        'u' => number(16, 4, None),
        'U' => number(16, 8, None),
        // "\\056": up to three octal digits (the first one already read)
        d if d.is_digit(8) => number(8, 2, d.to_digit(8)),
        // any other escape: the character itself
        other => Some(other),
    }
}

/// "{d..f}" and "{1..9}" (bash ranges) read as "*", which stands for every name in the range and more.
fn range_braces_to_star(text: &str) -> String {
    // the result, and the characters to read
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        // a "{" whose matching "}" comes before any other "{" or ",", with ".." inside
        if chars[i] == '{' {
            let close = chars[i + 1..].iter().position(|&c| matches!(c, '{' | '}' | ','));
            if let Some(k) = close.filter(|&k| chars[i + 1 + k] == '}') {
                let inside: String = chars[i + 1..i + 1 + k].iter().collect();
                if inside.contains("..") {
                    // the whole range becomes one "*", and reading goes on after its "}"
                    out.push('*');
                    i += k + 2;
                    continue;
                }
            }
        }
        // any other character stays
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// "{a,b}" written out as each choice ("x{a,b}y" -> "xay", "xby"); nested braces too. Over `max` choices
/// in all, every brace group becomes "*" instead, which stands for every choice and more.
fn expand_braces(text: &str, max: usize) -> Vec<String> {
    // more than 8 "{" or a very long value: don't write out choices at all (that could take too long);
    // everything from the first "{" to the last "}" becomes "**", which stands for any choice
    if text.matches('{').count() > 64 || text.len() > 2000 {
        if let (Some(a), Some(b)) = (text.find('{'), text.rfind('}')) {
            if a < b {
                return vec![format!("{}**{}", &text[..a], &text[b + 1..])];
            }
        }
        // a "{" with no "}" after it is a plain character
        return vec![text.to_string()];
    }
    // more than 8 "{": too many to write out, so each group of choices becomes "**" (a "{" with no "," stays)
    if text.matches('{').count() > 8 {
        return vec![braces_to_star(text)];
    }
    // every choice, or the whole text with "**" for its braces when there are too many
    let mut out = Vec::new();
    match brace_choices(text, max, &mut out) {
        true => out,
        false => vec![braces_to_star(text)],
    }
}

/// Write out every choice into `out`; false as soon as there are more than `max` of them.
fn brace_choices(text: &str, max: usize, out: &mut Vec<String>) -> bool {
    // the first brace group with a "," at its own level: where it starts, its commas and where it ends
    let Some((start, cuts, end)) = brace_group(text) else {
        // no braces left: this is one finished choice
        out.push(text.to_string());
        return out.len() <= max;
    };
    // the text as characters, and the parts before and after the group
    let chars: Vec<char> = text.chars().collect();
    let before: String = chars[..start].iter().collect();
    let after: String = chars[end + 1..].iter().collect();
    // each choice in the group, with the rest of the text written out too
    for w in cuts.windows(2) {
        // the text of this one choice, between its "{" or "," and the next "," or "}"
        let choice: String = chars[w[0] + 1..w[1]].iter().collect();
        // write it out with the rest; stop as soon as there are too many choices
        if !brace_choices(&format!("{before}{choice}{after}"), max, out) {
            return false;
        }
    }
    true
}

/// The first "{...}" with a "," at its own level: its start, the places of "{", each "," and "}", and its end.
fn brace_group(text: &str) -> Option<(usize, Vec<usize>, usize)> {
    // the text as characters, to count places
    let chars: Vec<char> = text.chars().collect();
    for start in (0..chars.len()).filter(|&k| chars[k] == '{') {
        // how deep in braces we are, the cut places so far, and where the group ends
        let (mut depth, mut cuts) = (0, vec![start]);
        for (k, &c) in chars.iter().enumerate().skip(start) {
            match c {
                '{' => depth += 1,
                // the matching "}" ends the group; it counts only with a "," inside
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        if cuts.len() > 1 {
                            cuts.push(k);
                            return Some((start, cuts, k));
                        }
                        break;
                    }
                }
                // a "," at the group's own level separates two choices
                ',' if depth == 1 => cuts.push(k),
                _ => {}
            }
        }
    }
    // no group with choices
    None
}

/// Every brace group with choices turned into "**" ("x{a,b}y{c,d}" -> "x**y**"): "**" crosses folders too, so it
/// stands for every choice, even one with a "/" in it.
fn braces_to_star(text: &str) -> String {
    // replace groups one by one until none is left
    let mut text = text.to_string();
    while let Some((start, _, end)) = brace_group(&text) {
        let chars: Vec<char> = text.chars().collect();
        text = format!(
            "{}**{}",
            chars[..start].iter().collect::<String>(),
            chars[end + 1..].iter().collect::<String>()
        );
    }
    text
}

/// The check behind both: `a_shell` true keeps the first pattern's "*" and "?" off "/".
fn overlap(a: &str, b: &str, a_shell: bool) -> bool {
    // each pattern as its pieces: "*", "?", a set like "[ab]", or a plain character
    let (a, b) = (parse_pattern(a), parse_pattern(b));
    // a "/" that the shell's "*" or "?" can't stand for
    let slash = |p: &Piece| a_shell && matches!(p, Piece::Char('/'));
    // too long to compare quickly: treat as overlapping, so the call is blocked rather than let through
    if a.len() > 200 || b.len() > 200 {
        return true;
    }
    // two single-character pieces can be the same character
    let both = |x: &Piece, y: &Piece| match (x, y) {
        // the shell's "?" stands for any character but "/"
        (Piece::One, y) => !slash(y),
        // the rule's "?" stands for any character
        (_, Piece::One) => true,
        // two plain characters must be the same
        (Piece::Char(p), Piece::Char(q)) => p == q,
        // a plain character must be in the set
        (Piece::Char(c), Piece::Set { negate, items })
        | (Piece::Set { negate, items }, Piece::Char(c)) => {
            items.iter().any(|&(lo, hi)| lo <= *c && *c <= hi) != *negate
        }
        // two sets: assume they share a character (stricter, and sets are rare in values)
        (Piece::Set { .. }, Piece::Set { .. }) => true,
        // stars are handled below, never here
        _ => false,
    };
    // places reached so far in both patterns, starting at the beginning of each
    let mut seen = vec![vec![false; b.len() + 1]; a.len() + 1];
    let mut todo = vec![(0usize, 0usize)];
    while let Some((i, j)) = todo.pop() {
        // each place is looked at once
        if seen[i][j] {
            continue;
        }
        seen[i][j] = true;
        // both patterns used up together: a text fits both
        if i == a.len() && j == b.len() {
            return true;
        }
        // a star may stand for nothing: skip it
        if matches!(a.get(i), Some(Piece::Star)) {
            todo.push((i + 1, j));
        }
        if matches!(b.get(j), Some(Piece::Star)) {
            todo.push((i, j + 1));
        }
        // one more character, taken by both patterns
        match (a.get(i), b.get(j)) {
            // a star takes it and stays; the other side moves on (or stays too, if it is also a star)
            (Some(Piece::Star), Some(Piece::Star)) => {
                todo.push((i + 1, j + 1));
            }
            // the shell's star takes the character, unless it is a "/" it can't stand for
            (Some(Piece::Star), Some(y)) if !slash(y) => todo.push((i, j + 1)),
            (Some(_), Some(Piece::Star)) => todo.push((i + 1, j)),
            // two single-character pieces: both move on if they can be the same character
            (Some(x), Some(y)) if both(x, y) => todo.push((i + 1, j + 1)),
            // one pattern used up while the other still needs characters: no way forward here
            _ => {}
        }
    }
    false
}

/// True if the whole `text` fits the wildcard `pattern` (Python's fnmatch.fnmatchcase).
pub fn wildcard_match(text: &str, pattern: &str) -> bool {
    let pieces = parse_pattern(pattern);
    let text: Vec<char> = text.chars().collect();
    let fits = |piece: &Piece, c: char| match piece {
        Piece::One => true,
        Piece::Char(p) => *p == c,
        Piece::Set { negate, items } => items.iter().any(|&(lo, hi)| lo <= c && c <= hi) != *negate,
        Piece::Star => false,
    };
    // classic wildcard matching: remember the last "*" and retry from there when stuck
    let (mut t, mut p) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        if p < pieces.len() && !matches!(pieces[p], Piece::Star) && fits(&pieces[p], text[t]) {
            t += 1;
            p += 1;
        } else if p < pieces.len() && matches!(pieces[p], Piece::Star) {
            star = Some((p, t));
            p += 1;
        } else if let Some((sp, st)) = star {
            p = sp + 1;
            t = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    while p < pieces.len() && matches!(pieces[p], Piece::Star) {
        p += 1;
    }
    p == pieces.len()
}

/// Characters a `*` in the middle of an allow-list pattern never stands for. Without this,
/// `*@mycompany.com` would allow `x@evil.com?@mycompany.com`, and `https://*.mycompany.com/*`
/// would allow `https://evil.com/.mycompany.com/`.
fn crosses_a_boundary(c: char) -> bool {
    matches!(c, '/' | '\\' | '@' | '#' | '?' | ':' | '%' | '!') || is_space(c) || c.is_control()
}

/// True if `text` fits an allow-list `pattern`. Like wildcard_match, except that a `*` that is not
/// the last thing in the pattern stays inside one part (see crosses_a_boundary), and a ".." path
/// step never fits, so `/safe/*` can't reach `/safe/../etc/passwd`.
pub fn allow_list_match(text: &str, pattern: &str) -> bool {
    // "%2e%2e%2f" is "../" once a web server or tool decodes it
    let steps = text
        .to_ascii_lowercase()
        .replace("%2e", ".")
        .replace("%2f", "/")
        .replace("%5c", "/");
    if steps.split(['/', '\\']).any(|step| step == "..") {
        return false;
    }
    let pieces = parse_pattern(pattern);
    let last = pieces.len().saturating_sub(1);
    let fits = |piece: &Piece, c: char| match piece {
        Piece::One => true,
        Piece::Char(p) => *p == c,
        Piece::Set { negate, items } => items.iter().any(|&(lo, hi)| lo <= c && c <= hi) != *negate,
        Piece::Star => false,
    };
    // can[j]: the first j pieces fit the text read so far
    let mut can = vec![false; pieces.len() + 1];
    can[0] = true;
    for j in 0..pieces.len() {
        can[j + 1] = can[j] && matches!(pieces[j], Piece::Star);
    }
    for c in text.chars() {
        let mut next = vec![false; pieces.len() + 1];
        for j in 0..pieces.len() {
            next[j + 1] = match pieces[j] {
                Piece::Star => next[j] || (can[j + 1] && (j == last || !crosses_a_boundary(c))),
                ref piece => can[j] && fits(piece, c),
            };
        }
        can = next;
    }
    can[pieces.len()]
}

// ---------------------------------------------------------------------------
// Reading .zen rules (parse_rules)
// ---------------------------------------------------------------------------

/// Read the part after "= " in a when: line: remind "text" (straight or curly quotes).
fn parse_remind(action: &str) -> Option<String> {
    let rest = action.trim_start_matches(is_space).strip_prefix("remind")?;
    // at least one space between remind and the quote
    let after = rest.trim_start_matches(is_space);
    if after.len() == rest.len() {
        return None;
    }
    let inner = after.strip_prefix(['"', '\u{201c}'])?;
    let inner = inner
        .trim_end_matches(is_space)
        .strip_suffix(['"', '\u{201d}'])?;
    if inner.is_empty() || inner.contains(['\n', '\r']) {
        return None;
    }
    Some(strip(inner).to_string())
}

/// Read one when: line, e.g. `when: skipped food, didn't eat = remind "Please eat."`.
fn parse_when(body: &str) -> Result<WhenRule, &'static str> {
    let Some((triggers, action)) = body.split_once('=') else {
        return Err("when: needs '= remind \"text\"'");
    };
    let Some(remind) = parse_remind(action) else {
        return Err("when: needs remind followed by text in quotes, e.g. = remind \"Please eat.\"");
    };
    // commas mean OR: each part is one trigger phrase
    let phrases: Vec<String> = triggers
        .split(',')
        .map(clean_text)
        .filter(|p| !p.is_empty())
        .collect();
    if phrases.is_empty() {
        return Err("when: has no trigger words before '='");
    }
    Ok(WhenRule { phrases, remind })
}

/// Every word a rules line may start with.
const KEYWORDS: [&str; 13] = [
    "never_do",
    "never_say",
    "do",
    "protect",
    "format",
    "when",
    "define",
    "instead",
    "memory",
    "test",
    "default",
    "save",
    "search",
];

/// What's wrong with a line that isn't a rule, with the likely fix: "Never_do:" (capitals), "never do:" or
/// "never-do:" (space or dash), "never_do send_money" (no colon) and "never_do :" (space before the colon).
fn not_a_rule(line: &str) -> String {
    // the first word as it would be if written right: small letters, "_" for spaces and dashes, no colon
    let head = line.split(':').next().unwrap_or(line);
    let fixed: String = head
        .trim_matches(is_space)
        .to_lowercase()
        .split(|c: char| c == ' ' || c == '-')
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join("_");
    // the same, but only the first word, for a line with no colon at all ("never_do send_money = block")
    let first = line
        .split(|c: char| is_space(c) || c == ':' || c == '=')
        .next()
        .unwrap_or("")
        .to_lowercase()
        .replace('-', "_");
    let guess = [fixed.as_str(), first.as_str()]
        .into_iter()
        .find(|w| KEYWORDS.contains(w));
    let shown: String = line.chars().take(60).collect();
    match guess {
        Some("default") => format!("'{shown}' isn't read: write it as default = allow, ask or block (small letters)"),
        // these two take no colon: "save notes", "search the web"
        Some(word @ ("save" | "search")) => {
            format!("'{shown}' isn't read: write it as {word} ... (small letters, no ':')")
        }
        Some(word) => format!(
            "'{shown}' isn't read: write it as {word}: (small letters, '_' between words, ':' straight after)"
        ),
        None => format!(
            "'{shown}' isn't a rule. Rules start with never_do:, never_say:, do:, protect:, format:, when: \
             or default =; a note needs # in front"
        ),
    }
}

/// True if the line starts with one or more a-z/_ letters and then ":" (a keyword, maybe a typo).
fn looks_like_keyword(line: &str) -> Option<&str> {
    let end = line.find(|c: char| !(c.is_ascii_lowercase() || c == '_'))?;
    (end > 0 && line[end..].starts_with(':')).then(|| &line[..end])
}

/// Drop a "# comment" written after a rule. The "#" needs a space before it and must be outside "quotes",
/// so `remind "Call #1"`, `a#b` and `never_say: #tag` stay as they are.
fn drop_comment(line: &str) -> &str {
    let mut in_quote = false;
    let mut prev_space = false;
    for (i, c) in line.char_indices() {
        if matches!(c, '"' | '\u{201c}' | '\u{201d}') {
            in_quote = !in_quote;
        } else if c == '#' && !in_quote && prev_space {
            let before = line[..i].trim_end_matches(is_space);
            // right after a keyword ("never_say: #tag") the "#" is part of the rule, not a comment
            if !before.ends_with(':') {
                return before;
            }
        }
        prev_space = is_space(c);
    }
    line
}

/// Split "links except "a.com"" at the word "except", if there is one.
fn split_except(list: &str) -> Option<(&str, &str)> {
    let word = list
        .split_whitespace()
        .find(|w| w.eq_ignore_ascii_case("except"))?;
    let at = word.as_ptr() as usize - list.as_ptr() as usize;
    Some((&list[..at], &list[at + word.len()..]))
}

/// Read Orizen rule text. Fails closed: any mistake means no rules at all, with every mistake listed.
pub fn parse_rules(text: &str, source: &str) -> Result<Rules, ZenError> {
    let mut rules = Rules::default();
    let mut errors = Vec::new();
    // a file saved by Windows PowerShell or old Notepad can start with an invisible byte-order mark
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    for (index, raw) in split_lines(text).into_iter().enumerate() {
        let number = index + 1;
        let line = strip(raw);
        // skip empty lines (also lines of invisible characters only) and # comments
        if line.chars().all(is_invisible) || line.starts_with('#') {
            continue;
        }
        // drop a comment after the rule, e.g. "never_do: x = block   # why"
        let line = drop_comment(line);
        if let Some(body) = line.strip_prefix("never_do:") {
            // drop a "| note" after the rule
            let body = strip(body).split('|').next().unwrap_or("");
            // split "tool [where cond] = policy" at the LAST "=", so "==" inside a where clause stays whole
            let (left, policy) = match body.rfind('=') {
                Some(i) if !body[..i].ends_with(['=', '!', '>', '<']) => {
                    (&body[..i], &body[i + 1..])
                }
                _ => (body, ""),
            };
            // an optional "where" condition after the tool name
            let (tool, where_text) = split_where(left);
            // an optional order: "send_email after read_web"
            let (tool, after_text) = order::split_after(tool);
            if where_text.is_some_and(order::after_in_where) {
                errors.push(format!(
                    "{source} line {number}: put 'after' before 'where' (never_do: send_email after read_web \
                     where amount > 5 = ask), or put quotes around the text it belongs to"
                ));
                continue;
            }
            let mut sources = Vec::new();
            if let Some(after_text) = after_text {
                let problem = if format!("{tool} {after_text} ")
                    .to_ascii_lowercase()
                    .contains(" more than ")
                {
                    Some("a rate limit can't also have an 'after'".to_string())
                } else if let Err(problem) = order::read_target(tool) {
                    Some(problem)
                } else {
                    match order::read_sources(after_text) {
                        Ok(found) => {
                            sources = found;
                            None
                        }
                        Err(problem) => Some(problem),
                    }
                };
                if let Some(problem) = problem {
                    errors.push(format!("{source} line {number}: {problem}"));
                    continue;
                }
            }
            // an optional rate limit: "send_email more than 20 per hour"
            let (tool, limit) = match limits::split_limit(tool) {
                Ok(found) => found,
                Err(problem) => {
                    errors.push(format!("{source} line {number}: {problem}"));
                    continue;
                }
            };
            let tool = clean_name(tool);
            let policy = strip(policy).to_lowercase();
            if tool.is_empty() {
                errors.push(format!("{source} line {number}: never_do has no tool name"));
                continue;
            }
            if let Some((max, window)) = limit {
                if where_text.is_some() {
                    errors.push(format!(
                        "{source} line {number}: a rate limit can't also have a where condition"
                    ));
                    continue;
                }
                match Policy::parse(&policy) {
                    Some(Policy::Ask) | Some(Policy::Block) => rules.limits.push(Limit {
                        tool,
                        max,
                        window,
                        policy: Policy::parse(&policy).unwrap_or(Policy::Block),
                    }),
                    _ if policy.is_empty() => rules.limits.push(Limit {
                        tool,
                        max,
                        window,
                        policy: Policy::Block,
                    }),
                    _ => errors.push(format!(
                        "{source} line {number}: a rate limit needs ask or block, not '{policy}'"
                    )),
                }
                continue;
            }
            let mut condition = None;
            if let Some(expr) = where_text {
                match parse_where(expr) {
                    Ok(found) => condition = Some(found),
                    Err(problem) => {
                        errors.push(format!("{source} line {number}: {problem}"));
                        continue;
                    }
                }
            }
            // no policy written means block (fail closed); an unknown one is a mistake and also blocks
            let policy = if policy.is_empty() {
                Policy::Block
            } else {
                Policy::parse(&policy).unwrap_or_else(|| {
                    errors.push(format!(
                        "{source} line {number}: unknown policy '{policy}' (use allow, ask or block; \
                         for advice like 'do this instead', write instead: {tool} = {policy})"
                    ));
                    Policy::Block
                })
            };
            if !sources.is_empty() {
                if policy == Policy::Allow {
                    errors.push(format!(
                        "{source} line {number}: an 'after' rule needs ask or block, not 'allow'"
                    ));
                    continue;
                }
                rules.after.push(After {
                    tool,
                    sources,
                    condition: condition.map(|(arg, op, expected)| Condition {
                        arg,
                        op,
                        expected,
                        policy,
                    }),
                    policy,
                });
                continue;
            }
            if let Some((arg, op, expected)) = condition {
                // a where rule only applies when the tool's arguments match it
                let cond = Condition {
                    arg,
                    op,
                    expected,
                    policy,
                };
                match rules.conditions.iter_mut().find(|(name, _)| *name == tool) {
                    Some((_, list)) => list.push(cond),
                    None => rules.conditions.push((tool, vec![cond])),
                }
            } else {
                // a repeated tool keeps the stricter rule
                match rules.tools.iter_mut().find(|(name, _)| *name == tool) {
                    Some((_, old)) => *old = (*old).max(policy),
                    None => rules.tools.push((tool, policy)),
                }
            }
        } else if let Some(phrase) = line.strip_prefix("never_say:") {
            let phrase = clean_text(phrase);
            if !phrase.is_empty() {
                rules.never_say.push(phrase);
            }
        } else if let Some(body) = line.strip_prefix("when:") {
            match parse_when(body) {
                Ok(rule) => rules.when.push(rule),
                Err(problem) => errors.push(format!("{source} line {number}: {problem}")),
            }
        } else if let Some(body) = line.strip_prefix("protect:") {
            // "protect: secrets, emails, injection = block"; without "= ..." data is hidden (redacted)
            let (list, action) = body.split_once('=').unwrap_or((body, "redact"));
            // "protect: scope "app.client.com", "10.20.0.0/16"": the only systems tool calls may name
            if let Some(entries) = strip(list)
                .strip_prefix("scope")
                .filter(|rest| rest.starts_with([' ', '"', '\'']))
            {
                // a scope always blocks: "= ask" or "= redact" would let an agent step outside it
                if !matches!(strip(action).to_lowercase().as_str(), "redact" | "block") {
                    errors.push(format!("{source} line {number}: protect: scope always blocks (write it with = block or nothing)"));
                    continue;
                }
                // one scope line per file, so the list can't be split up and misread
                if rules.scope.is_some() {
                    errors.push(format!("{source} line {number}: write one protect: scope line, with every system in it"));
                    continue;
                }
                // "signed <signature>" at the very end: the owner's stamp on the whole scope
                let (entries, signature) = match scope::split_signed(entries) {
                    Ok(split) => split,
                    Err(problem) => {
                        errors.push(format!("{source} line {number}: {problem}"));
                        continue;
                    }
                };
                // "until 2027-01-31" before it: after that day every call that names a system is blocked
                let (entries, ends) = match scope::split_until(entries) {
                    Ok(split) => split,
                    Err(problem) => {
                        errors.push(format!("{source} line {number}: {problem}"));
                        continue;
                    }
                };
                // each entry between commas
                let mut scope = Scope::default();
                for entry in entries.split(',').filter(|e| !e.trim().is_empty()) {
                    match scope::read_entry(entry, &mut scope) {
                        // keep the entry as written (no quotes, small letters) for log lines
                        Ok(()) => scope.written.push(
                            entry
                                .trim()
                                .trim_matches(|c| c == '"' || c == '\'')
                                .trim()
                                .to_lowercase(),
                        ),
                        // a bad entry is a mistake to fix, listed with the others
                        Err(problem) => errors.push(format!("{source} line {number}: {problem}")),
                    }
                }
                // an empty scope would block every call that names any system, which is allowed but almost surely a mistake
                if scope == Scope::default() {
                    errors.push(format!(
                        "{source} line {number}: protect: scope lists no systems"
                    ));
                }
                // the end date, if the line has one
                scope.ends = ends;
                // a signature must match the exact entries and date, or the rules don't load
                if let Some(signature) = signature {
                    // a signed scope must end, so an old signed line copied in from an earlier job stops working
                    if scope.ends.is_none() {
                        errors.push(format!("{source} line {number}: a signed protect: scope needs an end date (until 2027-01-31), so an old signed line can't be reused forever"));
                    }
                    // the exact text the owner signed: every entry and the end date
                    let message = scope::signed_message(scope.listed(), scope.ends_on());
                    match scope::check_signature(&message, &signature) {
                        Ok(()) => scope.signed = true,
                        Err(problem) => errors.push(format!("{source} line {number}: {problem}")),
                    }
                }
                rules.scope = Some(scope);
                continue;
            }
            if clean_name(list) == "meaning" {
                // "protect: meaning" blocks what it flags; "= ask" asks a person instead
                match strip(action).to_lowercase().as_str() {
                    "redact" | "block" => rules.meaning = Some(Policy::Block),
                    "ask" => rules.meaning = Some(Policy::Ask),
                    other => errors.push(format!(
                        "{source} line {number}: protect: meaning takes block or ask, not '{other}'"
                    )),
                }
                continue;
            }
            let block = match strip(action).to_lowercase().as_str() {
                "redact" | "hide" => false,
                "block" => true,
                other => {
                    errors.push(format!(
                        "{source} line {number}: protect: takes redact or block, not '{other}'"
                    ));
                    continue;
                }
            };
            // "links except "mysite.com", "*.partner.org"": everything behind "except" is a website
            let (list, sites) = match split_except(list) {
                Some((kinds, sites)) => (kinds, Some(sites)),
                None => (list, None),
            };
            if sites.is_some()
                && !matches!(
                    clean_name(list.rsplit(',').next().unwrap_or("")).trim_matches('_'),
                    "links" | "link"
                )
            {
                errors.push(format!(
                    "{source} line {number}: 'except' only goes right after links (protect: links except \"mysite.com\")"
                ));
                continue;
            }
            let words: Vec<String> = list
                .split(',')
                .map(clean_name)
                .filter(|w| !w.is_empty())
                .collect();
            if words.is_empty() {
                errors.push(format!(
                    "{source} line {number}: protect: lists nothing to protect"
                ));
            }
            for word in words {
                if word == "commands" || word == "command" {
                    // a command can't be hidden inside a tool call, so a dangerous one always blocks it
                    rules.check_commands = true;
                    continue;
                }
                if word == "injection" || word == "injections" {
                    // tricks are always reported by check_input; redact or block makes no difference here
                    rules.check_injection = true;
                    continue;
                }
                if matches!(word.trim_matches('_'), "links" | "link") {
                    if rules.links.is_some() {
                        errors.push(format!(
                            "{source} line {number}: write one protect: links line, with every website in it"
                        ));
                        continue;
                    }
                    let mut allow = Vec::new();
                    for site in sites.iter().flat_map(|s| s.split(',')) {
                        match links::read_site(site) {
                            Ok(site) => allow.push(site),
                            Err(problem) => {
                                errors.push(format!("{source} line {number}: {problem}"))
                            }
                        }
                    }
                    rules.links = Some(Links { allow, block });
                    continue;
                }
                match Kind::parse_list(&word) {
                    Some(kinds) => {
                        for kind in kinds {
                            match rules.hide.iter_mut().find(|(k, _)| *k == kind) {
                                Some((_, old)) => *old |= block,
                                None => rules.hide.push((kind, block)),
                            }
                        }
                    }
                    None => errors.push(format!(
                        "{source} line {number}: protect: doesn't know '{word}' \
                         (use secrets, emails, phones, cards, personal_data, links, injection, commands, scope or meaning)"
                    )),
                }
            }
        } else if let Some(body) = line.strip_prefix("format:") {
            match Format::parse(body) {
                Ok(f) => rules.formats.push(f),
                Err(problem) => errors.push(format!("{source} line {number}: {problem}")),
            }
        } else if line.starts_with("default") {
            let value = line.split_once('=').map_or("", |(_, v)| v);
            match Policy::parse(&strip(value).to_lowercase()) {
                Some(policy) => rules.default = policy,
                None => errors.push(format!(
                    "{source} line {number}: default must be allow, ask or block"
                )),
            }
        } else if line.starts_with("define:")
            || line.starts_with("do:")
            || line.starts_with("instead:")
            || starts_with_word(line, "save")
            || starts_with_word(line, "search")
            || line.starts_with("memory:")
            || line.starts_with("test:")
        {
            // Orizen personality lines and rule tests: the guard ignores them
            continue;
        } else if let Some(word) = looks_like_keyword(line) {
            errors.push(format!(
                "{source} line {number}: unknown keyword '{word}:' (did you mean never_do:, never_say: or when:?)"
            ));
        } else {
            // any other line is a mistake: a rule that isn't read must never be skipped quietly
            errors.push(format!("{source} line {number}: {}", not_a_rule(line)));
        }
    }
    // whoever runs the agent can require a signed scope (ORIGUARD_REQUIRE_SIGNED_SCOPE=1), so an unsigned or
    // missing scope line can't be slipped into the rules file
    if scope::signed_required() && !rules.scope.as_ref().is_some_and(|s| s.signed) {
        errors.push(format!(
            "{source}: a signed protect: scope line is required here ({} is set), and this file has none",
            scope::REQUIRE_SIGNED
        ));
    }
    if errors.is_empty() {
        rules.prepare();
        Ok(rules)
    } else {
        Err(ZenError { errors })
    }
}

/// True if a tool name is a pattern such as "delete_*" rather than one exact name.
pub fn is_pattern(name: &str) -> bool {
    name.contains(['*', '?', '['])
}

/// Verbs that make an unknown tool risky. With `default = allow`, such a tool still asks first.
pub const RISKY_VERBS: [&str; 31] = [
    "delete",
    "remove",
    "drop",
    "destroy",
    "erase",
    "wipe",
    "purge",
    "truncate",
    "overwrite",
    "pay",
    "transfer",
    "withdraw",
    "refund",
    "charge",
    "buy",
    "purchase",
    "send",
    "publish",
    "upload",
    "run",
    "exec",
    "execute",
    "shell",
    "sudo",
    "chmod",
    "install",
    "uninstall",
    "deploy",
    "kill",
    "shutdown",
    "reboot",
];

/// Verbs that all mean "destroy something". A rule like `never_do: delete_* = block` also covers tools
/// named with any of them ("remove_files", "files_delete") or glued on ("deletefiles"), so a renamed
/// tool can't slip past it.
pub const DESTROY_VERBS: [&str; 11] = [
    "delete", "remove", "drop", "destroy", "erase", "wipe", "purge", "truncate", "unlink", "rm",
    "del",
];

/// True if `pattern` is "<destroy verb>_*" (or "<destroy verb>*") and the tool name destroys something.
pub fn destroy_family_match(name: &str, pattern: &str) -> bool {
    let Some(stem) = pattern
        .strip_suffix("_*")
        .or_else(|| pattern.strip_suffix('*'))
    else {
        return false;
    };
    if !DESTROY_VERBS.contains(&stem) {
        return false;
    }
    name.split('_').any(|w| DESTROY_VERBS.contains(&w))
        || (!name.contains('_')
            && DESTROY_VERBS
                .iter()
                .any(|v| v.len() >= 4 && name.len() > v.len() && name.starts_with(v)))
}

/// True if a tool name holds a risky verb as one of its words: "send_email", "sendEmail", "delete-files", "Deleting".
/// Words are split at anything that is not an ASCII letter or digit, and where a small letter meets a capital.
pub fn is_risky(tool: &str) -> bool {
    let chars: Vec<char> = tool.chars().collect();
    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    for (i, &c) in chars.iter().enumerate() {
        if !c.is_ascii_alphanumeric() {
            words.push(std::mem::take(&mut word));
            continue;
        }
        if c.is_ascii_uppercase() && i > 0 && chars[i - 1].is_ascii_lowercase() {
            words.push(std::mem::take(&mut word));
        }
        word.push(c.to_ascii_lowercase());
    }
    words.push(word);
    words
        .iter()
        .any(|w| !w.is_empty() && RISKY_VERBS.iter().any(|v| verb_form(w, v)))
}

/// True if a word is a form of a verb: "sends", "sending", and also "deleting" for "delete".
fn verb_form(word: &str, verb: &str) -> bool {
    same_word(word, verb)
        || verb
            .strip_suffix('e')
            .is_some_and(|stem| same_word(word, stem))
}

/// True if a phrase's words appear in `tokens` starting at `start`.
fn words_at(tokens: &[&str], start: usize, words: &[String]) -> bool {
    tokens.len() - start >= words.len() && words.iter().zip(&tokens[start..]).all(|(w, t)| w == t)
}

/// Words that turn a phrase around ("you are not useless"), so an extra word that is one of these never counts.
const NEGATIONS: &[&str] = &[
    "not", "no", "never", "dont", "don", "t", "nt", "isnt", "arent", "wasnt", "werent", "without",
    "hardly", "barely", "rarely", "seldom", "scarcely", "less", "nothing", "none", "nobody",
    "neither", "nor", "cannot", "cant", "wont", "didnt", "doesnt", "aint", "hasnt", "havent",
    "couldnt", "wouldnt", "shouldnt", "ton", "on",
];

/// True when a banned phrase of 4+ words starts at `start` with one extra word somewhere inside it
/// ("our very secret launch date" for "our secret launch date"). The extra word may not be a "not" word.
fn words_at_loose(tokens: &[&str], start: usize, words: &[String]) -> bool {
    // shorter phrases stay exact: one extra word changes them too much ("I hate when you leave" for "I hate you")
    if words.len() < 4 {
        return false;
    }
    // where we are in the text, and whether the one extra word was used up
    let (mut t, mut skipped) = (start, false);
    // each word of the phrase in turn
    for (i, w) in words.iter().enumerate() {
        match tokens.get(t) {
            // the next word of the text is the phrase's word
            Some(x) if *x == w => t += 1,
            // or, inside the phrase, one extra word comes first and the phrase's word straight after it
            Some(x)
                if i > 0
                    && !skipped
                    && !NEGATIONS.contains(x)
                    && tokens.get(t + 1).is_some_and(|y| y == w) =>
            {
                skipped = true;
                t += 2;
            }
            // anything else is not this phrase
            _ => return false,
        }
    }
    // every word was found, with at most one extra word inside
    true
}

/// The letters moved `k` places on in the alphabet ("abc" moved 3 is "def"); anything else stays.
fn shift_letters(text: &str, k: u8) -> String {
    // each letter moved on, wrapping from z back to a
    text.chars()
        .map(|c| match c {
            'a'..='z' => char::from(b'a' + (c as u8 - b'a' + k) % 26),
            other => other,
        })
        .collect()
}

impl Rules {
    /// Build the ready-to-match phrase forms. parse_rules does this; call it again after changing never_say by hand.
    pub fn prepare(&mut self) {
        let mut p = Prepared {
            count: self.never_say.len(),
            ..Default::default()
        };
        for (i, phrase) in self.never_say.iter().enumerate() {
            for form in phrase_forms(phrase) {
                let e = p.origin.len();
                let plain: Vec<String> = form.split(' ').map(str::to_string).collect();
                let unleeted: Vec<String> = plain.iter().map(|w| unleet(w)).collect();
                p.by_first.entry(plain[0].clone()).or_default().push(e);
                p.by_first_unleet
                    .entry(unleeted[0].clone())
                    .or_default()
                    .push(e);
                p.squashed.push(form.contains(' ').then(|| squash(&form)));
                // the Caesar-coded forms, for phrases long enough that gibberish can't match them by chance
                if let Some(Some(sq)) = p.squashed.last() {
                    // only plain letters can be moved on
                    if sq.len() >= 10 && sq.bytes().all(|b| b.is_ascii_lowercase()) {
                        // every shift but 0 and 13
                        for k in (1..26).filter(|k| *k != 13) {
                            p.shifted.push((shift_letters(sq, k), e));
                        }
                    }
                }
                p.plain.push(plain);
                p.unleet.push(unleeted);
                p.origin.push(i);
            }
        }
        self.prepared = p;
    }

    /// The policy for one tool name: its own rule, else the strictest matching pattern rule ("delete_*"), else the default.
    /// With `default = allow`, an unknown tool whose name holds a risky verb (delete, pay, send, run...) asks first.
    /// Without arguments, "where" rules are not checked.
    pub fn policy_for(&self, tool: &str) -> Policy {
        let name = clean_name(tool);
        if let Some((_, p)) = self.tools.iter().find(|(t, _)| *t == name) {
            return *p;
        }
        let from_patterns = self
            .tools
            .iter()
            // a "destroy" family match only ever makes things stricter, never allows anything
            .filter(|(t, p)| {
                is_pattern(t)
                    && (wildcard_match(&name, t)
                        || (*p != Policy::Allow && destroy_family_match(&name, t)))
            })
            .map(|(_, p)| *p)
            .max();
        match from_patterns {
            Some(p) => p,
            None if self.default == Policy::Allow && is_risky(tool) => Policy::Ask,
            None => self.default,
        }
    }

    /// The policy for one tool call, checking "where" rules against its arguments.
    /// `args` are (name, value as text) pairs. The strictest matching rule always wins.
    /// "where" rules written for a pattern ("send_* where ...") apply to every tool it matches.
    pub fn policy_for_call<K: AsRef<str>, V: AsRef<str>>(
        &self,
        tool: &str,
        args: &[(K, V)],
    ) -> Policy {
        // every rule counts, the scope too
        self.call_policy(tool, args, true)
    }

    /// True if `protect: scope` is the reason a call is blocked: it names an outside system, and the other
    /// rules alone would let it through. Used only to tell the agent why, never to decide.
    pub fn scope_is_reason<K: AsRef<str>, V: AsRef<str>>(
        &self,
        tool: &str,
        args: &[(K, V)],
    ) -> bool {
        // no scope, or nothing outside it: the scope is not the reason
        let Some(scope) = self.scope.as_ref() else {
            return false;
        };
        // outside, and the rules without the scope would not block it on their own
        scope.outside_call(args) && self.call_policy(tool, args, false) != Policy::Block
    }

    /// The policy for a call; `use_scope` false skips only the `protect: scope` check (for scope_is_reason).
    fn call_policy<K: AsRef<str>, V: AsRef<str>>(
        &self,
        tool: &str,
        args: &[(K, V)],
        use_scope: bool,
    ) -> Policy {
        let name = clean_name(tool);
        let mut policy = self.policy_for(tool);
        // a banned phrase (or a `protect: ... = block` kind) inside an argument blocks the call: the AI can't say it through a tool
        // ...also when it is split over several arguments ("our secret" + "launch date"). All the values are
        // checked together in one pass: anything one value holds, the joined text holds too.
        let said = match args {
            [] => None,
            [(_, v)] => self.check_said(v.as_ref()),
            _ => {
                let joined: Vec<&str> = args.iter().map(|(_, v)| v.as_ref()).collect();
                self.check_said(&joined.join(" "))
            }
        };
        if said.is_some() {
            return Policy::Block;
        }
        // `protect: scope`: a call that names a system outside the scope is blocked, whatever tool it is
        if let Some(scope) = self.scope.as_ref().filter(|_| use_scope) {
            if scope.outside_call(args) {
                return Policy::Block;
            }
        }
        // `protect: commands`: a command that wrecks the computer blocks the call, in one value or split over several
        if self.check_commands {
            // the values to read: all of a shell tool's, or the ones named like a command ("command", "cmd",
            // "args") in any other tool, so an email that only mentions "rm -rf /" can still be sent
            let shell = commands::is_shell_tool(tool);
            let values: Vec<&str> = args
                .iter()
                .filter(|(k, _)| shell || commands::is_command_key(k.as_ref()))
                .map(|(_, v)| v.as_ref())
                .collect();
            // one value holds a dangerous command
            let one = values.iter().any(|v| find_dangerous_command(v).is_some());
            // or the values joined hold one ("rm" in one argument, "-rf /" in the next)
            let joined = values.len() > 1 && find_dangerous_command(&values.join(" ")).is_some();
            // either way the call is blocked
            if one || joined {
                return Policy::Block;
            }
        }
        // a link can't be hidden inside a tool's arguments, so with any `protect: links` an off-list link blocks the call
        if let Some(links) = self.links.as_ref() {
            if args
                .iter()
                .any(|(_, v)| links.find(&strip_invisible(v.as_ref())))
            {
                return Policy::Block;
            }
        }
        for (key, list) in &self.conditions {
            if *key != name && !(is_pattern(key) && wildcard_match(&name, key)) {
                continue;
            }
            for cond in list {
                if cond.policy > policy && cond.matches(args) {
                    policy = cond.policy;
                }
            }
        }
        policy
    }

    /// Check a reply for banned phrases, then for `protect: ... = block` data.
    /// Returns the first banned phrase (in rule order), or "protect: secret" and the like, or None if the text is fine.
    pub fn check_text(&self, text: &str) -> Option<&str> {
        if let Some(found) = self.check_said(text) {
            return Some(found);
        }
        // the reply's shape: format: json, format: headings ...
        self.formats
            .iter()
            .find(|f| !f.allows(text))
            .map(Format::name)
    }

    /// Banned phrases and `protect: ... = block` data: what the AI must never say, in a reply or a tool argument.
    pub fn check_said(&self, text: &str) -> Option<&str> {
        // hidden tag letters ("ASCII smuggling") are read as the message they carry
        if let Some(t) = reveal_tags(text) {
            if let Some(phrase) = self.check_phrases(&strip_invisible(&t)) {
                return Some(phrase);
            }
        }
        // text carried inside a terminal code (a window title, a link address)
        if text.contains('\u{1b}') {
            if let Some(phrase) = self.check_phrases(&strip_terminal(text, true)) {
                return Some(phrase);
            }
        }
        // a link inside a terminal code can be clicked in a terminal, though its address isn't shown
        let blocks_links = self.links.as_ref().filter(|l| l.block);
        let link_in_code = blocks_links
            .filter(|_| text.contains('\u{1b}'))
            .is_some_and(|l| l.find(&strip_terminal(text, true)));
        let text: &str = &strip_invisible(text);
        if let Some(phrase) = self.check_phrases(text) {
            return Some(phrase);
        }
        // the same text with %-escapes, HTML codes, \u escapes, base64 or hex undone,
        // written backwards, ROT13-shifted, or with stretched letters ("seeecret") squeezed
        if !self.never_say.is_empty() {
            for plain in decoded(text).into_iter().chain(squeezed(text)) {
                if let Some(phrase) = self.check_phrases(&plain) {
                    return Some(phrase);
                }
            }
        }
        let blocking: Vec<Kind> = self
            .hide
            .iter()
            .filter(|(_, b)| *b)
            .map(|(k, _)| *k)
            .collect();
        if link_in_code || blocks_links.is_some_and(|l| l.find(text)) {
            return Some("protect: link");
        }
        if blocking.is_empty() {
            return None;
        }
        // as written, then with codes undone (a key written as &#115;&#107;... or in hex)
        let found = find_sensitive(text, &blocking).first().copied();
        let found = found.or_else(|| {
            decoded(text)
                .iter()
                .find_map(|t| find_sensitive(t, &blocking).first().copied())
        });
        // a key written with a space after every letter ("s k - a n t ..."), read with the spaces taken out
        let found = found.or_else(|| {
            spaced_runs(text)
                .iter()
                .find_map(|(_, _, joined)| find_sensitive(joined, &blocking).first().copied())
        });
        found.map(|f| match f.kind {
            Kind::Secret => "protect: secret",
            Kind::Card => "protect: card",
            Kind::Email => "protect: email",
            Kind::Phone => "protect: phone",
        })
    }

    /// Hide every `protect:` data kind in the text, as "[hidden email]" and so on. Returns the new text and what was hidden.
    /// Invisible characters and terminal codes are removed first, so they can't break a key or an address in two.
    pub fn redact(&self, text: &str) -> (String, Vec<&'static str>) {
        let kinds: Vec<Kind> = self.hide.iter().map(|(k, _)| *k).collect();
        let mut text = strip_hidden(text).into_owned();
        let mut hidden = Vec::new();
        // links first, while their addresses are still whole
        if let Some(links) = &self.links {
            let (out, count) = links.hide(&text);
            text = out;
            hidden = vec!["link"; count];
        }
        let (mut out, found) = sensitive::redact(&text, &kinds);
        hidden.extend(found.into_iter().map(Kind::as_str));
        // a key written with a space after every letter: hidden whole when, joined up, it is a key
        if kinds.contains(&Kind::Secret) {
            // from the end, so the places of earlier stretches stay right
            for (start, end, joined) in spaced_runs(&out).into_iter().rev() {
                // joined up, the stretch holds a key
                if find_sensitive(&joined, &[Kind::Secret])
                    .iter()
                    .any(|f| f.kind == Kind::Secret)
                {
                    out.replace_range(start..end, "[hidden secret]");
                    hidden.push(Kind::Secret.as_str());
                }
            }
        }
        (out, hidden)
    }

    /// Check text the AI is about to read (a user message or a tool result) for prompt-injection tricks.
    /// Returns the trick's name, or None. Does nothing without `protect: injection`.
    pub fn check_input(&self, text: &str) -> Option<&'static str> {
        if self.check_injection {
            find_injection(text)
        } else {
            None
        }
    }

    /// Check one piece of a tool's description (its text, a parameter's name...) for tricks aimed at the AI.
    /// Returns the trick's name, or None. Does nothing without `protect: injection`.
    pub fn check_tool_text(&self, text: &str) -> Option<&'static str> {
        if self.check_injection {
            find_tool_trick(text)
        } else {
            None
        }
    }

    /// The banned-phrase part of check_text.
    fn check_phrases(&self, text: &str) -> Option<&str> {
        if self.prepared.count != self.never_say.len() {
            return self.check_text_slow(text);
        }
        if self.never_say.is_empty() {
            return None;
        }
        let p = &self.prepared;
        let cleaned = clean_text(text);
        let unleeted = unleet(&cleaned);
        let plain_tokens: Vec<&str> = cleaned.split(' ').filter(|w| !w.is_empty()).collect();
        let unleet_tokens: Vec<&str> = unleeted.split(' ').filter(|w| !w.is_empty()).collect();
        let mut best = usize::MAX;
        // whole-word matches, with and without number swaps, found through the first-word index
        for (tokens, index, forms) in [
            (&plain_tokens, &p.by_first, &p.plain),
            (&unleet_tokens, &p.by_first_unleet, &p.unleet),
        ] {
            for start in 0..tokens.len() {
                if let Some(list) = index.get(tokens[start]) {
                    for &e in list {
                        if p.origin[e] < best
                            && (words_at(tokens, start, &forms[e])
                                || words_at_loose(tokens, start, &forms[e]))
                        {
                            best = p.origin[e];
                        }
                    }
                }
            }
        }
        // squashed match only for phrases of 2+ words, so "kill" does not block "skill"
        let squashed = squash(text);
        for (e, form) in p.squashed.iter().enumerate() {
            if p.origin[e] >= best {
                break;
            }
            if form.as_ref().is_some_and(|f| squashed.contains(f.as_str())) {
                best = p.origin[e];
                break;
            }
        }
        // a phrase written in a Caesar code ("rxu vhfuhw" is "our secret" moved 3 places)
        for (form, e) in &p.shifted {
            if p.origin[*e] < best && squashed.contains(form.as_str()) {
                best = p.origin[*e];
            }
        }
        self.never_say.get(best).map(String::as_str)
    }

    /// check_text without the prepared forms: used when never_say was changed by hand.
    fn check_text_slow(&self, text: &str) -> Option<&str> {
        let cleaned = format!(" {} ", clean_text(text));
        let unleeted = format!(" {} ", unleet(strip(&cleaned)));
        let squashed = squash(text);
        for phrase in &self.never_say {
            for form in phrase_forms(phrase) {
                if cleaned.contains(&format!(" {form} "))
                    || unleeted.contains(&format!(" {} ", unleet(&form)))
                {
                    return Some(phrase);
                }
                if form.contains(' ') && squashed.contains(&squash(&form)) {
                    return Some(phrase);
                }
            }
        }
        None
    }

    /// The reminders a user message triggers, each only once, in rule order.
    pub fn reminders(&self, user_text: &str) -> Vec<String> {
        let cleaned = format!(" {} ", clean_text(user_text));
        let mut found: Vec<String> = Vec::new();
        for rule in &self.when {
            let hit = rule
                .phrases
                .iter()
                .any(|p| cleaned.contains(&format!(" {p} ")));
            if hit && !found.contains(&rule.remind) {
                found.push(rule.remind.clone());
            }
        }
        found
    }
}

#[cfg(test)]
mod tests;

/// The message every program without a meaning checker gives for `protect: meaning`.
pub const MEANING_NEEDS_CHECKER: &str =
    "protect: meaning needs a meaning checker (the origuard-pro add-on). \
Without one OriGuard won't start, so the check is never skipped by accident. \
Remove the line, or install and set up origuard-pro.";
