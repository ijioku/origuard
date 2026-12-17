// LEARNING COPY of core/src/lib.rs. Each "// ^" line explains the code line just above it.
// The "//!" and "///" lines were already in the real code: they are the author's own notes.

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
// ^ "There is a chapter (module) called checks, in the file checks.rs, and others may use it (pub)."
pub mod decode;
// ^ The decode module: undoes disguises like base64, backwards text and ROT13.
pub use decode::{decoded, is_invisible, readable_variants, rearranged, squeezed, strip_invisible};
// ^ Shortcuts: let people write origuard_core::decoded instead of origuard_core::decode::decoded.
pub mod format;
// ^ The format module: checks a reply's shape (for example "must be JSON").
pub use format::Format;
// ^ Shortcut to the Format type.
pub mod injection;
// ^ The injection module: spots prompt-injection tricks ("ignore all previous rules").
pub mod json_keys;
// ^ The json_keys module: spots JSON with the same key written twice (a known trick).
pub use checks::{run_tests, TestResult};
// ^ Shortcuts to the rule-test runner used by "origuard check".
pub use json_keys::json_has_duplicate_keys;
// ^ Shortcut to the duplicate-key checker.
pub mod limits;
// ^ The limits module: rate limits like "send_email more than 20 per hour".
pub use limits::{Engine, Limit};
// ^ Shortcuts to Engine (rules plus counters) and Limit (one rate limit).
pub mod sensitive;
// ^ The sensitive module: finds secrets, emails, phone numbers and card numbers.
pub use injection::find_injection;
// ^ Shortcut to the injection finder.
pub use sensitive::{find_sensitive, Finding, Kind};
// ^ Shortcuts to the sensitive-data finder and its result types.

/// What happens when the AI wants to use a tool, from weakest to strictest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
// ^ Ask Rust to write these abilities for free: copy it, print it, compare it, and ORDER it.
// ^ Ordering follows the list below, so Allow < Ask < Block. That lets the code pick "the strictest" with max().
pub enum Policy {
// ^ A Policy is exactly ONE of three choices, like a traffic light.
    Allow,
    // ^ Green: the tool may run.
    Ask,
    // ^ Amber: ask a human first.
    Block,
    // ^ Red: never run it.
}
// ^ End of the list of choices.

impl Policy {
// ^ "Here are the functions that belong to Policy."
    /// Read "allow", "ask" or "block"; anything else is not a policy.
    pub fn parse(word: &str) -> Option<Policy> {
    // ^ A function that takes a borrowed word and gives back MAYBE a Policy (Option: Some or None).
        match word {
        // ^ Look at the word and pick the matching branch below.
            "allow" => Some(Policy::Allow),
            // ^ The word "allow" becomes Allow.
            "ask" => Some(Policy::Ask),
            // ^ The word "ask" becomes Ask.
            "block" => Some(Policy::Block),
            // ^ The word "block" becomes Block.
            _ => None,
            // ^ "_" means "anything else": not a policy, so give back None (empty box).
        }
        // ^ End of the match.
    }
    // ^ End of parse.

    /// The policy as a word, the same spelling the .zen file uses.
    pub fn as_str(self) -> &'static str {
    // ^ The opposite of parse: turn a Policy back into its word. 'static = the text is baked into the program.
        match self {
        // ^ Which of the three is this policy?
            Policy::Allow => "allow",
            // ^ Allow is written "allow".
            Policy::Ask => "ask",
            // ^ Ask is written "ask".
            Policy::Block => "block",
            // ^ Block is written "block".
        }
        // ^ End of the match.
    }
    // ^ End of as_str.
}
// ^ End of Policy's functions.

/// One `when:` rule: any of the trigger phrases adds the reminder text.
#[derive(Clone, Debug, PartialEq, Eq)]
// ^ Free abilities: copy (Clone), print (Debug), compare (PartialEq, Eq).
pub struct WhenRule {
// ^ A struct is a form with named fields. This form holds one "when:" rule.
    pub phrases: Vec<String>,
    // ^ A list of trigger phrases, e.g. ["skipped food", "did not eat"].
    pub remind: String,
    // ^ The reminder text to add, e.g. "Please eat."
}
// ^ End of the WhenRule form.

/// A parsed set of rules.
#[derive(Clone, Debug, PartialEq, Eq)]
// ^ Free abilities: copy, print, compare.
pub struct Rules {
// ^ The guard's notebook: everything read from a .zen file, ready to use.
    /// tool name -> policy, in the order the tools first appeared
    pub tools: Vec<(String, Policy)>,
    // ^ A list of pairs: (tool name, its policy), e.g. ("delete_files", Block).
    /// tool name -> argument-level "where" rules for it, in file order
    pub conditions: Vec<(String, Vec<Condition>)>,
    // ^ For each tool name, a list of "where" rules, e.g. send_money where amount > 5000.
    /// policy for tools with no rule (ask a human unless told otherwise)
    pub default: Policy,
    // ^ What to do with a tool the rules never mention.
    /// banned phrases, already cleaned for matching
    pub never_say: Vec<String>,
    // ^ The list of things the AI must never say.
    /// reminder rules
    pub when: Vec<WhenRule>,
    // ^ The list of "when:" reminder rules.
    /// `protect:` data kinds to hide, and whether finding one blocks the text (true) or only hides it
    pub hide: Vec<(Kind, bool)>,
    // ^ Pairs like (Email, false) = hide emails, or (Secret, true) = block any reply with a secret.
    /// `format:` rules every reply must follow
    pub formats: Vec<Format>,
    // ^ The list of shape rules for replies.
    /// rate limits: "never_do: send_email more than 20 per hour = block"
    pub limits: Vec<Limit>,
    // ^ The list of rate limits.
    /// `protect: injection`: look for prompt-injection tricks in text the AI is about to read
    pub check_injection: bool,
    // ^ true or false: should incoming text be checked for tricks?
    /// `protect: meaning`: also check by meaning (needs a meaning checker, a paid add-on).
    /// What a flagged tool call gets: Block, or Ask with `protect: meaning = ask`.
    pub meaning: Option<Policy>,
    // ^ Maybe a policy: None = no meaning check; Some(Block) or Some(Ask) = check, and do this if flagged.
    /// banned phrases in ready-to-match forms, built once by `prepare` (parse_rules calls it)
    #[doc(hidden)]
    // ^ Hide this field from the public documentation: it's an inside detail.
    pub prepared: Prepared,
    // ^ The banned phrases pre-chopped for fast checking (like a pre-sorted index card box).
}
// ^ End of the Rules form.

/// Banned phrases cleaned once, plus an index by first word, so a reply check does not redo the work for every phrase.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
// ^ Default = Rust can make an "empty" one for free (empty lists, zero counts).
pub struct Prepared {
// ^ The fast-lookup index for banned phrases.
    /// how many phrases this was built from; if never_say changed since, the slow path is used
    count: usize,
    // ^ A safety number: if the phrase list size changed, this index is out of date.
    /// each phrase as words, plain and with number swaps undone
    plain: Vec<Vec<String>>,
    // ^ Each phrase split into words, e.g. ["you", "are", "useless"]. A list of lists.
    unleet: Vec<Vec<String>>,
    // ^ The same, with number tricks undone (us3less -> useless).
    /// letters-only form, only for phrases of 2+ words
    squashed: Vec<Option<String>>,
    // ^ Each phrase with spaces removed ("youareuseless"), or None for one-word phrases.
    /// which banned phrase each entry comes from (each phrase is also kept backwards and ROT13-shifted)
    origin: Vec<usize>,
    // ^ For each entry, the number of the original phrase it came from.
    /// first word -> entry numbers, for both forms
    by_first: std::collections::HashMap<String, Vec<usize>>,
    // ^ A HashMap is a dictionary: look up a first word, get the entries that start with it. Very fast.
    by_first_unleet: std::collections::HashMap<String, Vec<usize>>,
    // ^ The same dictionary, for the number-tricks-undone form.
}
// ^ End of the Prepared form.

impl Default for Rules {
// ^ Teach Rust what an "empty" Rules looks like (Default is a trait: a promise of an ability).
    fn default() -> Self {
    // ^ The function that builds it. Self = Rules.
        Rules {
        // ^ Fill in every field of the form:
            tools: Vec::new(),
            // ^ no tool rules yet
            conditions: Vec::new(),
            // ^ no where rules yet
            default: Policy::Ask,
            // ^ unknown tools ask a human (the safe middle choice)
            never_say: Vec::new(),
            // ^ no banned phrases yet
            when: Vec::new(),
            // ^ no reminders yet
            hide: Vec::new(),
            // ^ nothing to hide yet
            check_injection: false,
            // ^ injection check off
            meaning: None,
            // ^ meaning check off
            limits: Vec::new(),
            // ^ no rate limits
            formats: Vec::new(),
            // ^ no format rules
            prepared: Prepared::default(),
            // ^ an empty fast index
        }
        // ^ End of the filled-in form; it is the function's answer.
    }
    // ^ End of default.
}
// ^ End of the Default ability for Rules.

/// A broken .zen file: every mistake found, each with its line number.
#[derive(Clone, Debug, PartialEq, Eq)]
// ^ Free abilities: copy, print, compare.
pub struct ZenError {
// ^ The error report you get when the .zen file has mistakes.
    pub errors: Vec<String>,
    // ^ One message per mistake, e.g. "rules.zen line 4: unknown policy 'maybe'".
}
// ^ End of ZenError.

impl std::fmt::Display for ZenError {
// ^ Display is the trait for "how to show this to a human". Here: how to print the error report.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    // ^ The printing function. f is the "printer"; '_ is a lifetime Rust works out by itself.
        f.write_str(&self.errors.join("\n"))
        // ^ Print all mistakes, one per line ("\n" = new line).
    }
    // ^ End of fmt.
}
// ^ End of Display for ZenError.

impl std::error::Error for ZenError {}
// ^ Say "ZenError is a proper error type", so other Rust code can treat it like any error. Nothing extra to write.

// ---------------------------------------------------------------------------
// Small text helpers that copy Python's behaviour exactly
// ---------------------------------------------------------------------------

/// Python's idea of whitespace (str.isspace), which also counts \x1c..\x1f.
fn is_space(c: char) -> bool {
// ^ A function: is this one character a space? Answers true or false (bool). No "pub", so only this file uses it.
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
    // ^ Yes if Rust calls it whitespace OR (||) it is one of four old "separator" characters Python also counts.
}
// ^ End of is_space.

/// Python's str.strip().
pub(crate) fn strip(s: &str) -> &str {
// ^ Cut spaces off both ends of a text. It hands back a borrowed slice of the same text (no copy made).
    s.trim_matches(is_space)
    // ^ Trim every character that is_space says yes to, from both ends.
}
// ^ End of strip.

/// Python's str.splitlines(): the same line breaks, so line numbers match.
pub(crate) fn split_lines(text: &str) -> Vec<&str> {
// ^ Cut a text into lines. Gives back a list of borrowed slices.
    let mut lines = Vec::new();
    // ^ An empty list that will collect the lines (mut = it will change).
    let mut start = 0;
    // ^ Where the current line starts (a position in the text).
    let mut chars = text.char_indices().peekable();
    // ^ Walk through the text one character at a time, with its position. peekable = we may peek at the next one.
    while let Some((i, c)) = chars.next() {
    // ^ Keep going while there is a next character: i = its position, c = the character.
        let is_break = matches!(
        // ^ matches! answers true if c is one of the characters listed below.
            c,
            // ^ The character we are testing.
            '\n' | '\r'
            // ^ New line, or carriage return ("|" here means "or").
                | '\u{0b}'
                // ^ vertical tab
                | '\u{0c}'
                // ^ form feed (page break)
                | '\u{1c}'
                // ^ file separator
                | '\u{1d}'
                // ^ group separator
                | '\u{1e}'
                // ^ record separator
                | '\u{85}'
                // ^ "next line"
                | '\u{2028}'
                // ^ Unicode line separator
                | '\u{2029}'
                // ^ Unicode paragraph separator
        );
        // ^ End of the list: is_break is now true or false.
        if !is_break {
        // ^ If this character is NOT a line break ("!" means not)...
            continue;
            // ^ ...skip to the next character.
        }
        // ^ End of the if.
        lines.push(&text[start..i]);
        // ^ It IS a break: save the text from start up to here as one line.
        let mut end = i + c.len_utf8();
        // ^ The break itself ends here (some characters take more than one byte).
        // "\r\n" counts as one line break
        if c == '\r' {
        // ^ If the break was a carriage return...
            if let Some(&(j, '\n')) = chars.peek() {
            // ^ ...and the NEXT character is a new line (Windows writes "\r\n")...
                chars.next();
                // ^ ...eat that new line too...
                end = j + 1;
                // ^ ...so both count as ONE break.
            }
            // ^ End of the inner if.
        }
        // ^ End of the outer if.
        start = end;
        // ^ The next line starts right after the break.
    }
    // ^ End of the loop.
    if start < text.len() {
    // ^ If some text is left after the last break...
        lines.push(&text[start..]);
        // ^ ...that is the last line.
    }
    // ^ End of the if.
    lines
    // ^ Give back the list. (In Rust, the last line without ";" is the answer.)
}
// ^ End of split_lines.

/// A "word" character in Python regex: a letter, a digit or "_".
fn is_word_char(c: char) -> bool {
// ^ Is this character part of a word?
    c.is_alphanumeric() || c == '_'
    // ^ Yes if it is a letter or digit, or an underscore.
}
// ^ End of is_word_char.

/// True if `line` starts with `word` and the next character is not part of a word (regex `word\b`).
fn starts_with_word(line: &str, word: &str) -> bool {
// ^ Does the line start with this whole word? ("save" yes in "save x", no in "saved").
    line.strip_prefix(word)
    // ^ Try to cut the word off the front. Gives Some(rest) if it was there, None if not.
        .is_some_and(|rest| !rest.chars().next().is_some_and(is_word_char))
        // ^ True only if it was there AND the next character is not a word character.
}
// ^ End of starts_with_word.

/// Undo number swaps people use to dodge filters: 0->o 1->i 3->e 4->a 5->s 7->t.
pub(crate) fn unleet(text: &str) -> String {
// ^ "Leet speak" writes us3less for useless. This undoes it. Makes a brand-new String.
    text.chars()
    // ^ Walk through the characters (a conveyor belt)...
        .map(|c| match c {
        // ^ ...and at this station, swap each character using the table below.
            '0' => 'o',
            // ^ 0 becomes o
            '1' => 'i',
            // ^ 1 becomes i
            '3' => 'e',
            // ^ 3 becomes e
            '4' => 'a',
            // ^ 4 becomes a
            '5' => 's',
            // ^ 5 becomes s
            '7' => 't',
            // ^ 7 becomes t
            other => other,
            // ^ any other character stays the same
        })
        // ^ End of the swap station.
        .collect()
        // ^ Gather the characters back into one text.
}
// ^ End of unleet.

/// Make a tool name easy to compare: lowercase, plain letters for lookalikes, invisible characters gone,
/// and spaces, "-", "." and "/" (and the start of each word in camelCase) become "_".
/// " Send Email " -> "send_email", "deleteFiles" -> "delete_files", "delete-files" -> "delete_files"
pub fn clean_name(name: &str) -> String {
// ^ Tidy a tool name so that different spellings of the same name look identical.
    let visible: String = name.chars().filter(|&c| !is_invisible(c)).collect();
    // ^ Keep only characters you can see. Invisible ones are a trick to make "delete" not look like "delete".
    // "deleteFiles" -> "delete Files": a capital right after a small letter or digit starts a new word
    let mut split = String::with_capacity(visible.len() + 4);
    // ^ A new empty text, with room reserved up front (a small speed-up).
    let mut prev: Option<char> = None;
    // ^ The character we saw just before; None at the start.
    for c in strip(&visible).chars() {
    // ^ For each character of the name, with spaces cut off both ends:
        if c.is_ascii_uppercase()
        // ^ if it is a capital letter A-Z...
            && prev.is_some_and(|p| p.is_ascii_lowercase() || p.is_ascii_digit())
            // ^ ...AND the one before was a small letter or a digit...
        {
            split.push(' ');
            // ^ ...put a space before it ("deleteFiles" -> "delete Files").
        }
        // ^ End of the if.
        split.push(c);
        // ^ Add the character itself.
        prev = Some(c);
        // ^ Remember it as "the one before" for the next round.
    }
    // ^ End of the loop.
    let mut out = String::new();
    // ^ The final cleaned name goes here.
    let mut in_space = false;
    // ^ Are we in the middle of a run of separators? (so "a  -  b" gives one "_", not several)
    for c in fold(&split).chars() {
    // ^ For each character after fold (lowercase and plain lookalike letters):
        if is_space(c) || c == '-' || c == '.' || c == '/' {
        // ^ If it is a separator (space, dash, dot or slash)...
            if !in_space {
            // ^ ...and we are not already in a run of separators...
                out.push('_');
                // ^ ...write one underscore.
            }
            // ^ End of the inner if.
            in_space = true;
            // ^ Now we are in a run.
        } else {
        // ^ Otherwise (a normal character)...
            out.push(c);
            // ^ ...copy it...
            in_space = false;
            // ^ ...and the run of separators is over.
        }
        // ^ End of the if/else.
    }
    // ^ End of the loop.
    out
    // ^ The answer: the cleaned name.
}
// ^ End of clean_name.

/// Lowercase, then turn lookalike letters into plain ones, so "ｕｓｅｌｅｓｓ" and "usеless" (Cyrillic "е") match "useless".
/// Covers full-width letters and digits and the Cyrillic and Greek letters that look like Latin ones.
pub fn fold(text: &str) -> String {
// ^ "Fold" = flatten many lookalike letters into one plain form.
    text.to_lowercase().chars().map(fold_char).collect()
    // ^ Make it lowercase, run each character through fold_char, and gather the result.
}
// ^ End of fold.

/// One lowercase character to its plain-letter lookalike, if it has one.
fn fold_char(c: char) -> char {
// ^ Swap ONE character for its plain English lookalike.
    match c {
    // ^ Which character is it?
        // full-width "！" to "～" become their normal forms
        '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
        // ^ Wide letters (used in East Asian text) sit at a fixed distance from normal ones: subtract it.
        // Cyrillic lookalikes
        'а' => 'a',
        // ^ Russian "а" looks like English "a"; treat it as "a". The lines below do the same for other letters.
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
        // ^ (end of the Cyrillic table)
        // Greek lookalikes
        'α' => 'a',
        // ^ Greek alpha looks like "a". The lines below are more Greek lookalikes.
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
        // ^ (end of the Greek table)
        // other common stand-ins
        'ı' => 'i',
        // ^ Turkish dotless i
        'ɡ' => 'g',
        // ^ a special "script g"
        'ℓ' => 'l',
        // ^ the curly "litre" l
        other => other,
        // ^ Everything else stays as it is.
    }
    // ^ End of the match; its result is the answer.
}
// ^ End of fold_char.

/// Basic cleanup: lowercase, plain letters, expand short forms, letters and numbers only, one space between words.
pub(crate) fn basic(text: &str) -> String {
// ^ The first cleaning step for any text we compare.
    let mut low = fold(text).replace('\u{2019}', "'");
    // ^ Fold it, and turn the curly apostrophe ’ into a straight one '.
    for (short, full) in [
    // ^ For each pair (short form, full form) in this small table:
        ("'re", " are"),
        // ^ you're -> you are
        ("n't", " not"),
        // ^ don't -> do not
        ("'m", " am"),
        // ^ I'm -> I am
        ("'s", " is"),
        // ^ it's -> it is
    ] {
    // ^ (end of the table; the loop body starts)
        low = low.replace(short, full);
        // ^ Replace every short form with its full form.
    }
    // ^ End of the loop.
    let mut out = String::with_capacity(low.len());
    // ^ The cleaned text goes here.
    let mut pending_space = false;
    // ^ "We skipped something, so put a space before the next letter."
    for c in low.chars() {
    // ^ For each character:
        if is_invisible(c) {
        // ^ If you can't see it...
            continue;
            // ^ ...skip it completely (it doesn't even split words).
        }
        // ^ End of the if.
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
        // ^ If it is a-z or 0-9...
            if pending_space && !out.is_empty() {
            // ^ ...and a space is owed (and we've already written something)...
                out.push(' ');
                // ^ ...write ONE space first.
            }
            // ^ End of the inner if.
            pending_space = false;
            // ^ The space debt is paid.
            out.push(c);
            // ^ Write the character.
        } else {
        // ^ Anything else (punctuation, spaces, emoji)...
            pending_space = true;
            // ^ ...is dropped, but means "a word ended here".
        }
        // ^ End of the if/else.
    }
    // ^ End of the loop.
    out
    // ^ The answer, e.g. "You're USELESS!!" -> "you are useless".
}
// ^ End of basic.

/// Text-speak words and what they stand for ("u r useless" -> "you are useless").
fn text_speak(word: &str) -> Option<&'static str> {
// ^ If the word is chat shorthand, give back the full words; otherwise None.
    Some(match word {
    // ^ Wrap the match's answer in Some (the "_ => return None" line below leaves early instead).
        "u" | "ya" | "yu" => "you",
        // ^ u, ya or yu mean "you". The lines below follow the same pattern.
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
        // ^ Not shorthand: leave the function now with None.
    })
    // ^ End of Some(match ...).
}
// ^ End of text_speak.

/// A banned phrase as written, backwards and ROT13-shifted (each cleaned), without repeats, so a reply written
/// backwards or ROT13-shifted is caught in the same single pass.
fn phrase_forms(phrase: &str) -> Vec<String> {
// ^ Make the disguised versions of a banned phrase too, so disguised replies are caught.
    let mut forms = vec![phrase.to_string()];
    // ^ Start the list with the phrase itself. vec![...] makes a list.
    for f in [
    // ^ For each of these two disguised forms:
        clean_text(&phrase.chars().rev().collect::<String>()),
        // ^ the phrase written backwards (rev = reverse), cleaned
        clean_text(&decode::rot13(phrase)),
        // ^ the phrase in ROT13 (every letter moved 13 places: a->n), cleaned
    ] {
    // ^ (loop body:)
        if !f.is_empty() && !forms.contains(&f) {
        // ^ If it is not empty and not already in the list...
            forms.push(f);
            // ^ ...add it.
        }
        // ^ End of the if.
    }
    // ^ End of the loop.
    forms
    // ^ The answer: 1 to 3 forms of the phrase.
}
// ^ End of phrase_forms.

/// Make text easy to compare: basic cleanup, then text-speak back into full words.
pub fn clean_text(text: &str) -> String {
// ^ The full cleaning used before matching banned phrases.
    basic(text)
    // ^ First the basic cleanup...
        .split(' ')
        // ^ ...cut it into words at each space...
        .filter(|w| !w.is_empty())
        // ^ ...drop empty pieces...
        .map(|w| text_speak(w).unwrap_or(w))
        // ^ ...swap shorthand for full words (or keep the word as it is)...
        .collect::<Vec<_>>()
        // ^ ...gather into a list (Vec<_> = "a list; Rust, you work out of what")...
        .join(" ")
        // ^ ...and glue back together with single spaces.
}
// ^ End of clean_text.

/// Squash text to letters only, undoing number swaps: "use less" and "u.s.3.l.e.s.s" both become "useless".
pub fn squash(text: &str) -> String {
// ^ Remove ALL spaces, to catch phrases broken up with dots or spaces.
    unleet(&basic(text)).replace(' ', "")
    // ^ Clean, undo number tricks, then delete every space.
}
// ^ End of squash.

// ---------------------------------------------------------------------------
// Blocked words (find_word)
// ---------------------------------------------------------------------------

/// Endings that turn a blocked word into another form of it (kill -> kills, killing, killed, killer).
const WORD_ENDINGS: [&str; 8] = ["", "s", "es", "d", "ed", "ing", "er", "ers"];
// ^ A fixed list of 8 word endings, carved in stone (const). [&str; 8] = "exactly 8 texts".

/// Squeeze stretched letters into one: "kiiill" -> "kil".
fn unstretch(word: &str) -> String {
// ^ Remove repeated letters that sit next to each other.
    let mut out = String::with_capacity(word.len());
    // ^ The result goes here.
    let mut last = None;
    // ^ The last character we wrote (none yet).
    for c in word.chars() {
    // ^ For each character:
        if Some(c) != last {
        // ^ If it is different from the last one...
            out.push(c);
            // ^ ...keep it (a repeat is skipped).
        }
        // ^ End of the if.
        last = Some(c);
        // ^ Remember it.
    }
    // ^ End of the loop.
    out
    // ^ The answer.
}
// ^ End of unstretch.

/// Replace `target` characters that sit between two a-z letters (as in "k!ll" or "r@pe").
fn swap_between_letters(text: &str, targets: &[char], with: char) -> String {
// ^ Swap symbols used as letters, but only when they sit between two letters (so "hi!" stays "hi!").
    let chars: Vec<char> = text.chars().collect();
    // ^ Turn the text into a list of characters, so we can look at neighbours by position.
    let mut out = String::with_capacity(text.len());
    // ^ The result goes here.
    for (i, &c) in chars.iter().enumerate() {
    // ^ For each character c at position i (enumerate = also give the position):
        let before = i > 0 && chars[i - 1].is_ascii_lowercase();
        // ^ Is there a letter just before it?
        let after = chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());
        // ^ Is there a letter just after it? (get = safely, in case we are at the end)
        out.push(if targets.contains(&c) && before && after {
        // ^ If it is one of the target symbols, with letters on both sides...
            with
            // ^ ...write the replacement letter...
        } else {
            c
            // ^ ...otherwise keep the character.
        });
        // ^ End of the push.
    }
    // ^ End of the loop.
    out
    // ^ The answer.
}
// ^ End of swap_between_letters.

/// Turn text into simple words for the blocked-word check, undoing common tricks.
fn word_tokens(text: &str) -> Vec<String> {
// ^ "Tokens" = words. This undoes many disguises and gives back a clean list of words.
    let low = fold(text);
    // ^ Lowercase and plain lookalike letters.
    // "!" or "|" between letters stands for i, "@" between letters for a
    let low = swap_between_letters(&low, &['!', '|'], 'i');
    // ^ k!ll -> kill. (Using the same name "low" again just replaces the old box: "shadowing".)
    let low = swap_between_letters(&low, &['@'], 'a');
    // ^ r@pe -> rape.
    // "$" before a letter stands for s, as in "$teal"
    let chars: Vec<char> = low.chars().collect();
    // ^ A list of characters, to look ahead by position.
    let low: String = chars
    // ^ Build a new text from the characters...
        .iter()
        // ^ ...walking through them...
        .enumerate()
        // ^ ...with their positions...
        .map(|(i, &c)| {
        // ^ ...and for each one:
            if c == '$' && chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase()) {
            // ^ if it is "$" followed by a letter...
                's'
                // ^ ...it becomes s...
            } else {
                c
                // ^ ...otherwise it stays.
            }
        })
        // ^ End of the map station.
        .collect();
        // ^ Gather into text.
    let cleaned = unleet(&basic(&low));
    // ^ Basic cleanup, then undo number tricks.
    // join runs of single letters back into one word: "k i l l" -> "kill"
    let mut out: Vec<String> = Vec::new();
    // ^ The final list of words.
    let mut run: Vec<&str> = Vec::new();
    // ^ A run of single letters we are collecting.
    for w in cleaned.split(' ').filter(|w| !w.is_empty()) {
    // ^ For each word:
        if w.chars().count() == 1 {
        // ^ If it is a single letter...
            run.push(w);
            // ^ ...add it to the run...
            continue;
            // ^ ...and go to the next word.
        }
        // ^ End of the if.
        if !run.is_empty() {
        // ^ A longer word ended the run. If the run has letters...
            out.push(run.concat());
            // ^ ...glue them into one word ("k","i","l","l" -> "kill").
        }
        // ^ End of the if.
        run.clear();
        // ^ Empty the run.
        out.push(w.to_string());
        // ^ Add the longer word itself.
    }
    // ^ End of the loop.
    if !run.is_empty() {
    // ^ If the text ended in the middle of a run...
        out.push(run.concat());
        // ^ ...glue that run too.
    }
    // ^ End of the if.
    out.iter().map(|w| unstretch(w)).collect()
    // ^ Finally squeeze stretched letters in every word, and give back the list.
}
// ^ End of word_tokens.

/// True if a text word is the blocked root or a form of it ("killing" for "kill"), but not "skill".
fn same_word(word: &str, root: &str) -> bool {
// ^ Is "word" the root word plus an allowed ending?
    word.strip_prefix(root)
    // ^ Cut the root off the FRONT (so "skill" fails: it doesn't start with "kill")...
        .is_some_and(|rest| WORD_ENDINGS.contains(&rest))
        // ^ ...and what's left must be one of the allowed endings ("", "s", "ing", ...).
}
// ^ End of same_word.

/// Find the first blocked word or phrase in `text`; returns it, or None.
/// Catches k1ll, k i l l, kiiill and kill/killing/killed/killer, but not "skill".
/// Synonyms and other languages are NOT caught.
pub fn find_word<'a, S: AsRef<str>>(text: &str, words: &'a [S]) -> Option<&'a str> {
// ^ <'a, S: AsRef<str>>: 'a is a lifetime label: the answer is borrowed from "words", so it lives as long as they do.
// ^ S is "any type that can be read as text" (String or &str), so callers can pass either kind of list.
    let tokens = word_tokens(text);
    // ^ The text as clean words.
    for original in words {
    // ^ For each blocked word or phrase:
        let roots = word_tokens(original.as_ref());
        // ^ Clean it the same way (so both sides match fairly).
        if roots.is_empty() || roots.len() > tokens.len() {
        // ^ If it is empty, or longer than the whole text...
            continue;
            // ^ ...it can't be there: try the next one.
        }
        // ^ End of the if.
        for start in 0..=(tokens.len() - roots.len()) {
        // ^ Try every starting position in the text where the phrase could fit.
            if roots
            // ^ Check the phrase's words...
                .iter()
                .enumerate()
                // ^ ...one by one, with their number i...
                .all(|(i, root)| same_word(&tokens[start + i], root))
                // ^ ...ALL must match the text's words at the same spot.
            {
                return Some(original.as_ref());
                // ^ Found it: leave now and give back the blocked word.
            }
            // ^ End of the if.
        }
        // ^ End of the inner loop.
    }
    // ^ End of the outer loop.
    None
    // ^ Nothing found.
}
// ^ End of find_word.

// ---------------------------------------------------------------------------
// Counting the 3 layers (classify)
// ---------------------------------------------------------------------------

/// How many lines of each layer a .zen file has.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
// ^ Free abilities, including Default (all counts start at 0).
pub struct Layers {
// ^ A small form with three counters.
    /// never_do, never_say, when:, default: the engine enforces these
    pub locks: usize,
    // ^ How many "lock" lines: hard rules the engine enforces.
    /// define: names the app really reads
    pub settings: usize,
    // ^ How many "setting" lines the app uses.
    /// do:, save, search, memory: and unknown define: lines: advice for the AI
    pub guides: usize,
    // ^ How many "guide" lines: advice only, not enforced.
}
// ^ End of Layers.

fn is_lock_line(line: &str) -> bool {
// ^ Is this line a hard rule (a lock)?
    starts_with_word(line, "never_do")
    // ^ yes if it starts with never_do...
        || starts_with_word(line, "never_say")
        // ^ ...or never_say...
        || line.starts_with("when:")
        // ^ ...or when:...
        || line.starts_with("protect:")
        // ^ ...or protect:...
        || line.starts_with("format:")
        // ^ ...or format:...
        || starts_with_word(line, "default")
        // ^ ...or default.
}
// ^ End of is_lock_line.

fn is_guide_line(line: &str) -> bool {
// ^ Is this line advice (a guide)?
    line.starts_with("do:")
    // ^ yes if it starts with do:...
        || line.starts_with("instead:")
        // ^ ...or instead:...
        || starts_with_word(line, "save")
        // ^ ...or save...
        || starts_with_word(line, "search")
        // ^ ...or search...
        || line.starts_with("memory:")
        // ^ ...or memory:.
}
// ^ End of is_guide_line.

/// Count locks, settings and guides in Orizen text. `settings` are the define: names the app reads.
pub fn classify<S: AsRef<str>>(rules_text: &str, settings: &[S]) -> Layers {
// ^ Count each kind of line in a .zen file. "settings" is the list of define: names the app knows.
    let known: Vec<String> = settings.iter().map(|s| clean_name(s.as_ref())).collect();
    // ^ Clean every known setting name, so they compare fairly.
    let mut counts = Layers::default();
    // ^ Start all three counters at 0.
    for raw in split_lines(rules_text) {
    // ^ For each line of the file:
        let line = strip(raw);
        // ^ Cut spaces off both ends.
        if line.is_empty() || line.starts_with('#') {
        // ^ Empty line, or a "# comment" line...
            continue;
            // ^ ...doesn't count: skip it.
        }
        // ^ End of the if.
        if is_lock_line(line) {
        // ^ A lock?
            counts.locks += 1;
            // ^ Add 1 to locks.
        } else if let Some(rest) = line.strip_prefix("define:") {
        // ^ Or does it start with define:? If so, "rest" is the part after it.
            let name = clean_name(rest.split('=').next().unwrap_or(""));
            // ^ The name is the part before "=", cleaned.
            if known.contains(&name) {
            // ^ If the app knows this name...
                counts.settings += 1;
                // ^ ...it is a setting.
            } else {
                counts.guides += 1;
                // ^ ...otherwise it is only advice.
            }
            // ^ End of the if/else.
        } else if is_guide_line(line) {
        // ^ Or is it a guide line?
            counts.guides += 1;
            // ^ Add 1 to guides.
        }
        // ^ End of the if chain.
    }
    // ^ End of the loop.
    counts
    // ^ Give back the three counts.
}
// ^ End of classify.

// ---------------------------------------------------------------------------
// Argument-level "where" rules, e.g. never_do: send_money where amount > 5000 = block
// ---------------------------------------------------------------------------

/// How a "where" rule compares an argument with the value in the rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
// ^ Free abilities: copy, print, compare.
pub enum Op {
// ^ "Op" = operator: the kind of comparison. Exactly one of these:
    Greater,
    // ^ >
    GreaterEq,
    // ^ >=
    Less,
    // ^ <
    LessEq,
    // ^ <=
    Equal,
    // ^ ==
    NotEqual,
    // ^ !=
    /// wildcard pattern like "*.env", or a list of them
    Matches,
    // ^ fits a pattern ("*" = anything)
    /// allow-list: the argument fits none of the patterns
    NotMatches,
    // ^ does NOT fit any allowed pattern (an allow-list)
    /// the argument contains the text
    Contains,
    // ^ has this text somewhere inside
}
// ^ End of Op.

/// Operators in the order they are tried, so ">=" is found before ">".
const OPS: [(&str, Op); 9] = [
// ^ A fixed table of 9 pairs: (how it's written, which Op). Order matters: ">=" must be tried before ">".
    (">=", Op::GreaterEq),
    // ^ The lines below pair each spelling with its operator, in the same way.
    ("<=", Op::LessEq),
    (">", Op::Greater),
    ("<", Op::Less),
    ("==", Op::Equal),
    ("!=", Op::NotEqual),
    ("not matches", Op::NotMatches),
    // ^ "not matches" before "matches", for the same reason as ">=" before ">".
    ("matches", Op::Matches),
    ("contains", Op::Contains),
];
// ^ End of the table.

impl Op {
// ^ Functions that belong to Op:
    /// The operator as written in a .zen file.
    pub fn as_str(self) -> &'static str {
    // ^ Op -> its spelling.
        OPS.iter()
        // ^ Walk the table...
            .find(|(_, op)| *op == self)
            // ^ ...find the row whose Op is this one...
            .map(|(s, _)| *s)
            // ^ ...take its spelling...
            .unwrap_or("")
            // ^ ...or "" if not found (can't happen, but Rust wants an answer).
    }
    // ^ End of as_str.

    /// Read an operator word or symbol.
    pub fn parse(word: &str) -> Option<Op> {
    // ^ Spelling -> maybe an Op.
        OPS.iter().find(|(s, _)| *s == word).map(|(_, op)| *op)
        // ^ Find the row with this spelling and take its Op (None if no row matches).
    }
    // ^ End of parse.

    /// True for >, >=, < and <=, which compare numbers.
    pub fn is_numeric(self) -> bool {
    // ^ Is this a number comparison?
        matches!(self, Op::Greater | Op::GreaterEq | Op::Less | Op::LessEq)
        // ^ True for the four number operators.
    }
    // ^ End of is_numeric.
}
// ^ End of Op's functions.

/// The value a "where" rule compares against: a number for >, >=, <, <=, text otherwise.
#[derive(Clone, Debug, PartialEq)]
// ^ Free abilities. (No Eq: decimal numbers can be "NaN", which is never equal even to itself.)
pub enum Expected {
// ^ The value in the rule is ONE of:
    Number(f64),
    // ^ a number, e.g. 5000 (it carries the number inside it)
    Text(String),
    // ^ some text, e.g. "*.env"
    /// several wildcard patterns: `matches "*.env", "*.pem"`
    List(Vec<String>),
    // ^ a list of patterns
}
// ^ End of Expected.

/// One argument-level rule: if `arg` compared with `expected` by `op` matches, apply `policy`.
#[derive(Clone, Debug, PartialEq)]
// ^ Free abilities.
pub struct Condition {
// ^ One "where" rule, e.g. amount > 5000 = block.
    pub arg: String,
    // ^ which argument to look at ("amount")
    pub op: Op,
    // ^ how to compare (Greater)
    pub expected: Expected,
    // ^ what to compare with (Number 5000)
    pub policy: Policy,
    // ^ what to do if it matches (Block)
}
// ^ End of Condition.

// Rules are only compared in tests; numbers in them are never NaN from a real file by accident
impl Eq for Condition {}
// ^ Promise Rust that Conditions can be fully compared (safe here: parse_number refuses NaN).

/// Read a number the way Python's float() does: spaces around it, "1_000", "1e5", "inf" and "nan" are fine.
/// Only plain (or full-width) digits count, so a lookalike digit can't slip past a limit.
pub fn parse_number(text: &str) -> Option<f64> {
// ^ Text -> maybe a number.
    // full-width digits ("５000") count; digits from other scripts do not
    let full: String = text
    // ^ Build a new text...
        .chars()
        // ^ ...character by character...
        .map(|c| match c {
        // ^ ...swapping:
            '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
            // ^ wide characters become normal ones (same trick as in fold_char)
            other => other,
            // ^ the rest stay
        })
        // ^ End of the swap.
        .collect();
        // ^ Gather.
    let t = strip(&full);
    // ^ Cut spaces off both ends.
    if t.contains('_') {
    // ^ If it has underscores (people write 1_000 for one thousand)...
        // an underscore must sit between two digits
        let chars: Vec<char> = t.chars().collect();
        // ^ ...list the characters...
        for (i, &c) in chars.iter().enumerate() {
        // ^ ...and for each one:
            if c == '_' {
            // ^ if it is an underscore,
                let before = i > 0 && chars[i - 1].is_ascii_digit();
                // ^ is there a digit before it?
                let after = chars.get(i + 1).is_some_and(|n| n.is_ascii_digit());
                // ^ is there a digit after it?
                if !(before && after) {
                // ^ If not both...
                    return None;
                    // ^ ...it's not a valid number.
                }
                // ^ End of the if.
            }
            // ^ End of the if.
        }
        // ^ End of the loop.
    }
    // ^ End of the if.
    let t = t.replace('_', "");
    // ^ Remove the underscores: "1_000" -> "1000".
    if t.is_empty() || !t.is_ascii() {
    // ^ Empty, or contains non-English characters (like Arabic digits)?
        return None;
        // ^ Not a number we accept.
    }
    // ^ End of the if.
    // "nan" and "inf" are not amounts: treating them as unreadable makes the rule apply (fail closed)
    t.parse::<f64>().ok().filter(|n| n.is_finite())
    // ^ Try to read it as a decimal number; keep it only if it is a real, finite number.
}
// ^ End of parse_number.

/// Split "tool where cond" on the first whole word "where" (any case). Returns (tool part, condition part).
fn split_where(left: &str) -> (&str, Option<&str>) {
// ^ Gives back TWO things (a "tuple"): the tool part and maybe the condition part.
    let lower = left.to_ascii_lowercase();
    // ^ A lowercase copy, so "WHERE" and "Where" are found too.
    let mut from = 0;
    // ^ Where to start searching.
    while let Some(found) = lower[from..].find("where") {
    // ^ While "where" can be found from here onwards:
        let i = from + found;
        // ^ its position in the whole text
        let end = i + "where".len();
        // ^ where it ends
        let before_ok = !left[..i].chars().next_back().is_some_and(is_word_char);
        // ^ The character before it is not a letter (so "nowhere" doesn't count).
        let after_ok = !left[end..].chars().next().is_some_and(is_word_char);
        // ^ The character after it is not a letter (so "whereas" doesn't count).
        if before_ok && after_ok {
        // ^ A whole word "where":
            return (&left[..i], Some(&left[end..]));
            // ^ give back (text before it, Some(text after it)).
        }
        // ^ End of the if.
        from = end;
        // ^ Not a whole word: keep searching after it.
    }
    // ^ End of the loop.
    (left, None)
    // ^ No "where" at all: the whole thing is the tool part.
}
// ^ End of split_where.

/// Read "arg op value", e.g. `amount > 5000`, `path matches "*.env"`.
fn parse_where(expr: &str) -> Result<(String, Op, Expected), String> {
// ^ Gives back a Result: Ok((name, operator, value)) if readable, or Err(message) if not.
    let invalid = || {
    // ^ A closure (a tiny function kept in a box) that makes the standard error message when called.
        "invalid where clause (use: where arg > 5000, matches \"*.env\", not matches \"*@me.com\", contains \"text\", == or !=)".to_string()
        // ^ The message text. \" is a quote mark inside the text.
    };
    // ^ End of the closure.
    let expr = expr.trim_start_matches(is_space);
    // ^ Cut spaces off the front.
    // the argument name: a letter or "_", then letters, digits or "_"
    let name_end = expr
    // ^ Find where the name ends:
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        // ^ the first character that is not a letter, digit or "_"...
        .unwrap_or(expr.len());
        // ^ ...or the very end if there is none.
    let name = &expr[..name_end];
    // ^ The name is everything before that.
    if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) {
    // ^ No name, or it starts with a digit...
        return Err(invalid());
        // ^ ...is a mistake: give back the error.
    }
    // ^ End of the if.
    // at least one space, then the operator, then at least one space, then the value
    let rest = &expr[name_end..];
    // ^ Everything after the name.
    let after_name = rest.trim_start_matches(is_space);
    // ^ ...with spaces cut off the front.
    if after_name.len() == rest.len() {
    // ^ If nothing was cut, there was no space after the name...
        return Err(invalid());
        // ^ ...which is a mistake.
    }
    // ^ End of the if.
    let (op_text, op) = OPS
    // ^ Find the operator:
        .iter()
        // ^ walk the table...
        .find(|(s, _)| after_name.starts_with(s))
        // ^ ...find the first spelling the text starts with...
        .ok_or_else(invalid)?;
        // ^ ...turn "not found" into the error, and "?" leaves the function with it.
    let op_text: &str = op_text;
    // ^ Just a type tidy-up: treat op_text as plain borrowed text.
    let rest = &after_name[op_text.len()..];
    // ^ Everything after the operator.
    let spaces = rest.chars().take_while(|&c| is_space(c)).count();
    // ^ Count the spaces right after the operator.
    let value = rest.trim_matches(is_space);
    // ^ The value, with spaces cut off both ends.
    // the value needs one character of its own (a lone extra space counts, then becomes empty)
    if spaces == 0 || (value.is_empty() && spaces < 2) {
    // ^ No space after the operator, or no value at all...
        return Err(invalid());
        // ^ ...is a mistake.
    }
    // ^ End of the if.
    let raw = value;
    // ^ Keep the value as written (with any quotes).
    // drop matching quotes around the value
    let unquoted = match (raw.chars().next(), raw.chars().next_back()) {
    // ^ Look at the first and last characters together:
        (Some(a), Some(b)) if raw.chars().count() >= 2 && a == b && (a == '"' || a == '\'') => {
        // ^ if they are the same quote mark (" or ') and there are at least 2 characters...
            &raw[1..raw.len() - 1]
            // ^ ...take what's between them.
        }
        // ^ End of that branch.
        _ => raw,
        // ^ Otherwise keep it as it is.
    };
    // ^ End of the match.
    let arg = clean_name(name);
    // ^ Clean the argument name like a tool name.
    let expected = if op.is_numeric() {
    // ^ Decide the kind of value. If it's a number comparison:
        let n = parse_number(unquoted)
        // ^ read the number...
            .ok_or_else(|| format!("where '{arg} {op_text} {raw}' needs a number"))?;
            // ^ ...or stop with an error saying a number is needed.
        Expected::Number(n)
        // ^ The value is that number.
    } else if matches!(op, Op::Matches | Op::NotMatches) {
    // ^ If it's a pattern comparison:
        match pattern_list(raw) {
        // ^ try to read a list of quoted patterns...
            Some(list) if list.len() > 1 => Expected::List(list),
            // ^ ...more than one: it's a List...
            _ => Expected::Text(unquoted.to_string()),
            // ^ ...otherwise a single Text pattern.
        }
        // ^ End of the match.
    } else {
        Expected::Text(unquoted.to_string())
        // ^ Everything else (==, !=, contains) compares text.
    };
    // ^ End of the if chain.
    Ok((arg, *op, expected))
    // ^ Success: give back the three parts.
}
// ^ End of parse_where.

/// Read `"a", "b", 'c'` as a list of patterns. None unless every item is quoted.
fn pattern_list(raw: &str) -> Option<Vec<String>> {
// ^ Text -> maybe a list of patterns.
    let mut out = Vec::new();
    // ^ The patterns found.
    let mut rest = raw.trim_matches(is_space);
    // ^ What's left to read.
    loop {
    // ^ Repeat forever (until a "return" or "?" leaves):
        let quote = rest.chars().next().filter(|&c| c == '"' || c == '\'')?;
        // ^ The next item must start with a quote mark; if not, "?" gives back None.
        let end = rest[1..].find(quote)? + 1;
        // ^ Find the matching closing quote (or give up with None).
        out.push(rest[1..end].to_string());
        // ^ Save what's between the quotes.
        rest = rest[end + 1..].trim_start_matches(is_space);
        // ^ Move past it.
        if rest.is_empty() {
        // ^ Nothing left?
            return Some(out);
            // ^ Done: give back the list.
        }
        // ^ End of the if.
        rest = rest.strip_prefix(',')?.trim_start_matches(is_space);
        // ^ Otherwise a comma must come next (or give up), then spaces.
    }
    // ^ End of the loop.
}
// ^ End of pattern_list.

/// The separate items in an argument value: "a@x.com, b@y.com" or ["a", "b"] holds two.
/// An allow-list must fit every item, so a second address can't ride along with an allowed one.
fn value_items(actual: &str) -> Vec<&str> {
// ^ Split one argument value into its separate items.
    let items: Vec<&str> = actual
    // ^ Build the list:
        .split([',', ';', '\n', '\r'])
        // ^ cut at commas, semicolons and line breaks...
        .map(|p| p.trim_matches(|c: char| is_space(c) || matches!(c, '"' | '\'' | '[' | ']')))
        // ^ ...trim spaces, quotes and square brackets off each piece...
        .filter(|p| !p.is_empty())
        // ^ ...drop empty pieces...
        .collect();
        // ^ ...gather.
    if items.is_empty() {
    // ^ If nothing is left...
        vec![""]
        // ^ ...treat it as one empty item.
    } else {
        items
        // ^ ...otherwise the list.
    }
    // ^ End of the if/else (its value is the answer).
}
// ^ End of value_items.

impl Condition {
// ^ Functions that belong to Condition:
    /// True if the tool call's arguments match this rule. Fails closed: an unreadable number counts as a match.
    pub fn matches<K: AsRef<str>, V: AsRef<str>>(&self, args: &[(K, V)]) -> bool {
    // ^ Does this rule fit this tool call? args = a list of (name, value) pairs, any text type.
        let actual = args
        // ^ Find the argument this rule is about:
            .iter()
            .find(|(k, _)| clean_name(k.as_ref()) == self.arg)
            // ^ the pair whose cleaned name equals the rule's name...
            .map(|(_, v)| v.as_ref());
            // ^ ...and take its value (maybe None if missing).
        // a missing argument: number rules fail closed (a missing amount could be anything), "!=" matches, others do not
        let Some(actual) = actual else {
        // ^ Take the value out, or else (missing):
            return self.op.is_numeric() || matches!(self.op, Op::NotEqual | Op::NotMatches);
            // ^ number rules and "not" rules count as matched (the safe side); others don't.
        };
        // ^ End of let-else.
        if matches!(self.op, Op::Matches | Op::NotMatches) {
        // ^ A pattern rule?
            // hidden characters can't help a value fit an allow-list or dodge a block-list
            let actual = strip_invisible(actual).to_lowercase();
            // ^ Remove invisible characters and lowercase it.
            let patterns: Vec<String> = match &self.expected {
            // ^ Make a list of lowercase patterns, whatever kind the value is:
                Expected::List(list) => list.iter().map(|p| p.to_lowercase()).collect(),
                // ^ a list: lowercase each
                Expected::Text(t) => vec![t.to_lowercase()],
                // ^ one text: a list of one
                Expected::Number(n) => vec![n.to_string()],
                // ^ a number: written as text
            };
            // ^ End of the match.
            return if self.op == Op::Matches {
            // ^ For "matches" (a block-list):
                let fits = |item: &str| patterns.iter().any(|p| wildcard_match(item, p));
                // ^ a closure: does an item fit ANY pattern?
                fits(&actual) || value_items(&actual).into_iter().any(fits)
                // ^ Match if the whole value fits, or ANY one item fits.
            } else {
            // ^ For "not matches" (an allow-list):
                let fits = |item: &str| patterns.iter().any(|p| allow_list_match(item, p));
                // ^ does an item fit any allowed pattern (strict version)?
                !value_items(&actual).into_iter().all(fits)
                // ^ The rule fires unless EVERY item fits (so one bad address can't hide among good ones).
            };
            // ^ End of the if/else; leave with its answer.
        }
        // ^ End of the pattern part.
        match (&self.expected, self.op) {
        // ^ Other rules: look at the value kind and operator together.
            (Expected::Number(limit), op) if op.is_numeric() => {
            // ^ A number rule:
                let Some(num) = parse_number(&actual.replace(',', "")) else {
                // ^ Read the argument as a number (dropping commas, "5,000" -> 5000), or else:
                    return true;
                    // ^ unreadable counts as a match (fail closed: "lots" could be a lot).
                };
                // ^ End of let-else.
                match op {
                // ^ Compare:
                    Op::Greater => num > *limit,
                    // ^ >
                    Op::GreaterEq => num >= *limit,
                    // ^ >=
                    Op::Less => num < *limit,
                    // ^ <
                    _ => num <= *limit,
                    // ^ the only one left: <=
                }
                // ^ End of the compare.
            }
            // ^ End of the number branch.
            (expected, op) => {
            // ^ A text rule:
                let actual = actual.to_lowercase();
                // ^ lowercase the argument
                let expected = match expected {
                // ^ and the rule's value as lowercase text:
                    Expected::Text(t) => t.to_lowercase(),
                    // ^ text as it is
                    Expected::Number(n) => n.to_string(),
                    // ^ a number written out
                    Expected::List(list) => list.join(", ").to_lowercase(),
                    // ^ a list joined with commas
                };
                // ^ End of the match.
                match op {
                // ^ Compare:
                    Op::Contains => actual.contains(&expected),
                    // ^ is it inside?
                    Op::Equal => actual == expected,
                    // ^ identical?
                    Op::NotEqual => actual != expected,
                    // ^ different?
                    _ => false,
                    // ^ anything else: no match
                }
                // ^ End of the compare.
            }
            // ^ End of the text branch.
        }
        // ^ End of the match (its value is the answer).
    }
    // ^ End of matches.
}
// ^ End of Condition's functions.

/// One piece of a wildcard pattern.
enum Piece {
// ^ A pattern like "*.e?v" is cut into pieces. Each piece is ONE of:
    /// "*": any run of characters
    Star,
    // ^ * = any number of any characters
    /// "?": any one character
    One,
    // ^ ? = exactly one character
    /// a plain character
    Char(char),
    // ^ a normal character, which must match exactly
    /// "[...]": one character from a set (negated with "[!...]")
    Set {
    // ^ [abc] or [a-z] = one character from the set:
        negate: bool,
        // ^ true for [!...] = "any character NOT in the set"
        items: Vec<(char, char)>,
        // ^ the ranges, as (from, to) pairs; a single letter is (a, a)
    },
    // ^ End of Set.
}
// ^ End of Piece.

/// Read the inside of "[...]" the same way Python's fnmatch does, as (from, to) character ranges.
fn parse_set(stuff: &[char]) -> Piece {
// ^ Read the characters between [ and ]. This copies Python's fiddly rules exactly, so both engines agree.
    // Python splits the inside on "-" into chunks; the joins between chunks are ranges
    let negate = stuff.first() == Some(&'!');
    // ^ Does it start with "!" (meaning NOT)?
    let mut chunks: Vec<Vec<char>> = Vec::new();
    // ^ Pieces of the set, split at each "-".
    let mut start = 0;
    // ^ Where the current chunk starts.
    let mut k = if negate { 2 } else { 1 };
    // ^ Where to start looking for "-" (skip the first character, and the "!" if any).
    while let Some(off) = stuff
    // ^ While another "-" is found...
        .get(k..)
        // ^ ...in the part from k onwards...
        .and_then(|s| s.iter().position(|&c| c == '-'))
        // ^ ...at distance "off" from k:
    {
        let at = k + off;
        // ^ its real position
        chunks.push(stuff[start..at].to_vec());
        // ^ save the chunk before it
        start = at + 1;
        // ^ the next chunk starts after it
        k = at + 3;
        // ^ look for the next "-" a bit further on (Python's rule: a range takes 3 characters, like a-z)
    }
    // ^ End of the loop.
    let tail = stuff[start.min(stuff.len())..].to_vec();
    // ^ Whatever is left at the end (min = don't go past the end).
    if !tail.is_empty() {
    // ^ If something is left...
        chunks.push(tail);
        // ^ ...it is the last chunk.
    } else if let Some(last) = chunks.last_mut() {
    // ^ If nothing is left, and there is a previous chunk...
        // a "-" at the very end is a plain "-"
        last.push('-');
        // ^ ...the "-" at the end was a real dash: add it.
    }
    // ^ End of the if.
    // drop empty ranges such as "z-a", as Python does
    let mut i = chunks.len();
    // ^ Walk the chunks from the back:
    while i > 1 {
    // ^ while there is a chunk before this one:
        i -= 1;
        // ^ step back one
        let (Some(&prev_last), Some(&next_first)) = (chunks[i - 1].last(), chunks[i].first())
        // ^ take the last character of the previous chunk and the first of this chunk...
        else {
            continue;
            // ^ ...or skip if either chunk is empty.
        };
        // ^ End of let-else.
        if prev_last > next_first {
        // ^ A backwards range like "z-a" holds nothing:
            let next: Vec<char> = chunks[i][1..].to_vec();
            // ^ keep the rest of this chunk,
            chunks[i - 1].pop();
            // ^ drop the range's start,
            chunks[i - 1].extend(next);
            // ^ join the leftovers onto the previous chunk,
            chunks.remove(i);
            // ^ and remove this chunk.
        }
        // ^ End of the if.
    }
    // ^ End of the loop.
    // every character inside a chunk is plain; the joins between chunks are range operators
    let mut tokens: Vec<(char, bool)> = Vec::new();
    // ^ A flat list of (character, is-it-a-range-dash?).
    for (n, chunk) in chunks.iter().enumerate() {
    // ^ For each chunk number n:
        if n > 0 {
        // ^ between chunks...
            tokens.push(('-', true));
            // ^ ...put a range dash.
        }
        // ^ End of the if.
        tokens.extend(chunk.iter().map(|&c| (c, false)));
        // ^ Add the chunk's characters as plain characters.
    }
    // ^ End of the loop.
    // a leading "!" means "not one of these"; with nothing left, the set is empty
    if negate && !tokens.is_empty() {
    // ^ If it starts with "!"...
        tokens.remove(0);
        // ^ ...remove it: it is not part of the set.
    }
    // ^ End of the if.
    let mut items = Vec::new();
    // ^ The final (from, to) ranges.
    let mut i = 0;
    // ^ Position in tokens.
    while i < tokens.len() {
    // ^ Walk the tokens:
        let (c, _) = tokens[i];
        // ^ the character here
        // "a-z": a range, when "-" is a range operator and something follows it
        if i + 2 < tokens.len() && tokens[i + 1] == ('-', true) {
        // ^ If a range dash follows and there is a character after it...
            let (d, _) = tokens[i + 2];
            // ^ ...that is the end of the range...
            items.push((c, d));
            // ^ ...save the range c to d...
            i += 3;
            // ^ ...and skip all three.
        } else {
            items.push((c, c));
            // ^ Otherwise a single character (a range from c to c).
            i += 1;
            // ^ Next.
        }
        // ^ End of the if/else.
    }
    // ^ End of the loop.
    Piece::Set { negate, items }
    // ^ The answer: a Set piece.
}
// ^ End of parse_set.

/// Turn a wildcard pattern into pieces: * ? [set] and plain characters.
fn parse_pattern(pattern: &str) -> Vec<Piece> {
// ^ "*.env" -> [Star, Char('.'), Char('e'), Char('n'), Char('v')].
    let pat: Vec<char> = pattern.chars().collect();
    // ^ The pattern as a list of characters.
    let mut pieces = Vec::new();
    // ^ The pieces found.
    let mut i = 0;
    // ^ Position.
    while i < pat.len() {
    // ^ Walk the pattern:
        let c = pat[i];
        // ^ the character here
        i += 1;
        // ^ move on
        match c {
        // ^ What is it?
            '*' => {
            // ^ A star:
                if !matches!(pieces.last(), Some(Piece::Star)) {
                // ^ unless the last piece was also a star ("**" is the same as "*")...
                    pieces.push(Piece::Star);
                    // ^ ...add a Star.
                }
                // ^ End of the if.
            }
            // ^ End of the star branch.
            '?' => pieces.push(Piece::One),
            // ^ A question mark: add One.
            '[' => {
            // ^ An opening bracket: maybe a set.
                let mut j = i;
                // ^ Look ahead from here:
                if pat.get(j) == Some(&'!') {
                // ^ skip a "!"...
                    j += 1;
                }
                // ^ End of the if.
                if pat.get(j) == Some(&']') {
                // ^ ...and a "]" right at the start (it counts as a normal character)...
                    j += 1;
                }
                // ^ End of the if.
                while j < pat.len() && pat[j] != ']' {
                // ^ ...then find the closing "]".
                    j += 1;
                }
                // ^ End of the loop.
                if j >= pat.len() {
                // ^ No closing bracket found:
                    // no closing "]": a plain "["
                    pieces.push(Piece::Char('['));
                    // ^ treat "[" as a normal character.
                } else {
                    pieces.push(parse_set(&pat[i..j]));
                    // ^ Otherwise read the set between the brackets...
                    i = j + 1;
                    // ^ ...and continue after the "]".
                }
                // ^ End of the if/else.
            }
            // ^ End of the bracket branch.
            other => pieces.push(Piece::Char(other)),
            // ^ Anything else is a plain character.
        }
        // ^ End of the match.
    }
    // ^ End of the loop.
    pieces
    // ^ The answer.
}
// ^ End of parse_pattern.

/// True if the whole `text` fits the wildcard `pattern` (Python's fnmatch.fnmatchcase).
pub fn wildcard_match(text: &str, pattern: &str) -> bool {
// ^ Does the whole text fit the pattern? "secret.env" fits "*.env".
    let pieces = parse_pattern(pattern);
    // ^ Cut the pattern into pieces.
    let text: Vec<char> = text.chars().collect();
    // ^ The text as a list of characters.
    let fits = |piece: &Piece, c: char| match piece {
    // ^ A closure: does ONE character fit ONE (non-star) piece?
        Piece::One => true,
        // ^ ? fits any character
        Piece::Char(p) => *p == c,
        // ^ a plain character must be the same
        Piece::Set { negate, items } => items.iter().any(|&(lo, hi)| lo <= c && c <= hi) != *negate,
        // ^ a set: is c inside any range? (flipped if the set is negated; "!=" on two bools flips)
        Piece::Star => false,
        // ^ stars are handled separately below
    };
    // ^ End of the closure.
    // classic wildcard matching: remember the last "*" and retry from there when stuck
    let (mut t, mut p) = (0, 0);
    // ^ t = position in the text, p = position in the pieces.
    let mut star: Option<(usize, usize)> = None;
    // ^ The last star we passed, and where in the text we were then (a bookmark to go back to).
    while t < text.len() {
    // ^ While text is left to match:
        if p < pieces.len() && !matches!(pieces[p], Piece::Star) && fits(&pieces[p], text[t]) {
        // ^ the current piece is not a star and fits this character:
            t += 1;
            // ^ move on in the text
            p += 1;
            // ^ and in the pattern
        } else if p < pieces.len() && matches!(pieces[p], Piece::Star) {
        // ^ the current piece is a star:
            star = Some((p, t));
            // ^ put a bookmark here (first try: the star matches nothing)
            p += 1;
            // ^ move past the star
        } else if let Some((sp, st)) = star {
        // ^ stuck, but we have a bookmark:
            p = sp + 1;
            // ^ go back to just after the star,
            t = st + 1;
            // ^ and let the star swallow one more character,
            star = Some((sp, st + 1));
            // ^ and move the bookmark.
        } else {
            return false;
            // ^ stuck with no bookmark: no fit.
        }
        // ^ End of the if chain.
    }
    // ^ End of the loop.
    while p < pieces.len() && matches!(pieces[p], Piece::Star) {
    // ^ Text is used up; stars left at the end can match nothing...
        p += 1;
        // ^ ...so skip them.
    }
    // ^ End of the loop.
    p == pieces.len()
    // ^ It fits only if the whole pattern was used.
}
// ^ End of wildcard_match.

/// Characters a `*` in the middle of an allow-list pattern never stands for. Without this,
/// `*@mycompany.com` would allow `x@evil.com?@mycompany.com`, and `https://*.mycompany.com/*`
/// would allow `https://evil.com/.mycompany.com/`.
fn crosses_a_boundary(c: char) -> bool {
// ^ Is this a "fence" character a middle star may not jump over?
    matches!(c, '/' | '\\' | '@' | '#' | '?' | ':') || is_space(c) || c.is_control()
    // ^ Slashes, @, #, ?, :, spaces and control characters are fences.
}
// ^ End of crosses_a_boundary.

/// True if `text` fits an allow-list `pattern`. Like wildcard_match, except that a `*` that is not
/// the last thing in the pattern stays inside one part (see crosses_a_boundary), and a ".." path
/// step never fits, so `/safe/*` can't reach `/safe/../etc/passwd`.
pub fn allow_list_match(text: &str, pattern: &str) -> bool {
// ^ A stricter wildcard check, for allow-lists, where a loose match would let an attacker in.
    // "%2e%2e%2f" is "../" once a web server or tool decodes it
    let steps = text
    // ^ Make a copy of the text where...
        .to_ascii_lowercase()
        // ^ ...it is lowercase...
        .replace("%2e", ".")
        // ^ ...web-encoded dots become dots...
        .replace("%2f", "/")
        // ^ ...web-encoded slashes become slashes...
        .replace("%5c", "/");
        // ^ ...and web-encoded backslashes become slashes.
    if steps.split(['/', '\\']).any(|step| step == "..") {
    // ^ If any folder step is ".." (= "go up one folder", a way to escape the safe folder)...
        return false;
        // ^ ...never allowed.
    }
    // ^ End of the if.
    let pieces = parse_pattern(pattern);
    // ^ Cut the pattern into pieces.
    let last = pieces.len().saturating_sub(1);
    // ^ The number of the last piece (saturating_sub = don't go below 0).
    let fits = |piece: &Piece, c: char| match piece {
    // ^ The same "does one character fit one piece" closure as in wildcard_match.
        Piece::One => true,
        Piece::Char(p) => *p == c,
        Piece::Set { negate, items } => items.iter().any(|&(lo, hi)| lo <= c && c <= hi) != *negate,
        Piece::Star => false,
    };
    // ^ End of the closure.
    // can[j]: the first j pieces fit the text read so far
    let mut can = vec![false; pieces.len() + 1];
    // ^ A row of true/false boxes, one per "how many pieces used". All false to start.
    can[0] = true;
    // ^ Using 0 pieces fits the empty text.
    for j in 0..pieces.len() {
    // ^ Before reading any text, leading stars can match nothing:
        can[j + 1] = can[j] && matches!(pieces[j], Piece::Star);
        // ^ so j+1 pieces fit if j fit and piece j is a star.
    }
    // ^ End of the loop.
    for c in text.chars() {
    // ^ Read the text one character at a time:
        let mut next = vec![false; pieces.len() + 1];
        // ^ the row of boxes after reading this character
        for j in 0..pieces.len() {
        // ^ for each piece j:
            next[j + 1] = match pieces[j] {
            // ^ can j+1 pieces fit, now?
                Piece::Star => next[j] || (can[j + 1] && (j == last || !crosses_a_boundary(c))),
                // ^ A star: either it matches nothing, or it swallows c. A middle star may not swallow a fence character.
                ref piece => can[j] && fits(piece, c),
                // ^ Other pieces: the earlier pieces fit before, and this piece fits c.
            };
            // ^ End of the match.
        }
        // ^ End of the inner loop.
        can = next;
        // ^ This row becomes the current row.
    }
    // ^ End of the loop.
    can[pieces.len()]
    // ^ It fits if ALL pieces fit the whole text.
}
// ^ End of allow_list_match.

// ---------------------------------------------------------------------------
// Reading .zen rules (parse_rules)
// ---------------------------------------------------------------------------

/// Read the part after "= " in a when: line: remind "text" (straight or curly quotes).
fn parse_remind(action: &str) -> Option<String> {
// ^ Read `remind "Please eat."` and give back maybe the text inside the quotes.
    let rest = action.trim_start_matches(is_space).strip_prefix("remind")?;
    // ^ Skip spaces; the word "remind" must come next (or give back None).
    // at least one space between remind and the quote
    let after = rest.trim_start_matches(is_space);
    // ^ Skip spaces after "remind".
    if after.len() == rest.len() {
    // ^ If there were none...
        return None;
        // ^ ...it's not valid ("remind" must be followed by a space).
    }
    // ^ End of the if.
    let inner = after.strip_prefix(['"', '\u{201c}'])?;
    // ^ An opening quote must come next: straight " or curly “ (or give up).
    let inner = inner
    // ^ Then:
        .trim_end_matches(is_space)
        // ^ cut spaces off the end...
        .strip_suffix(['"', '\u{201d}'])?;
        // ^ ...and there must be a closing quote " or ” (or give up).
    if inner.is_empty() || inner.contains(['\n', '\r']) {
    // ^ No text, or text broken over lines...
        return None;
        // ^ ...is not valid.
    }
    // ^ End of the if.
    Some(strip(inner).to_string())
    // ^ The reminder text, trimmed.
}
// ^ End of parse_remind.

/// Read one when: line, e.g. `when: skipped food, didn't eat = remind "Please eat."`.
fn parse_when(body: &str) -> Result<WhenRule, &'static str> {
// ^ Gives back Ok(a WhenRule) or Err(a fixed error message).
    let Some((triggers, action)) = body.split_once('=') else {
    // ^ Cut at the first "=": triggers before it, action after. Or else (no "="):
        return Err("when: needs '= remind \"text\"'");
        // ^ explain what's missing.
    };
    // ^ End of let-else.
    let Some(remind) = parse_remind(action) else {
    // ^ Read the remind part, or else:
        return Err("when: needs remind followed by text in quotes, e.g. = remind \"Please eat.\"");
        // ^ explain the right way to write it.
    };
    // ^ End of let-else.
    // commas mean OR: each part is one trigger phrase
    let phrases: Vec<String> = triggers
    // ^ Make the list of trigger phrases:
        .split(',')
        // ^ cut at commas...
        .map(clean_text)
        // ^ ...clean each one...
        .filter(|p| !p.is_empty())
        // ^ ...drop empty ones...
        .collect();
        // ^ ...gather.
    if phrases.is_empty() {
    // ^ No triggers at all?
        return Err("when: has no trigger words before '='");
        // ^ That's a mistake.
    }
    // ^ End of the if.
    Ok(WhenRule { phrases, remind })
    // ^ Success: the filled-in WhenRule form.
}
// ^ End of parse_when.

/// True if the line starts with one or more a-z/_ letters and then ":" (a keyword, maybe a typo).
fn looks_like_keyword(line: &str) -> Option<&str> {
// ^ Spots lines like "nevr_do:" so typos are reported instead of silently ignored.
    let end = line.find(|c: char| !(c.is_ascii_lowercase() || c == '_'))?;
    // ^ Find the first character that is not a-z or "_" (or give up).
    (end > 0 && line[end..].starts_with(':')).then(|| &line[..end])
    // ^ If there was at least one letter and the next thing is ":", give back the word; otherwise None.
}
// ^ End of looks_like_keyword.

/// Drop a "# comment" written after a rule. The "#" needs a space before it and must be outside "quotes",
/// so `remind "Call #1"`, `a#b` and `never_say: #tag` stay as they are.
fn drop_comment(line: &str) -> &str {
// ^ Remove a note written at the end of a rule line.
    let mut in_quote = false;
    // ^ Are we inside quotes right now?
    let mut prev_space = false;
    // ^ Was the previous character a space?
    for (i, c) in line.char_indices() {
    // ^ For each character c at position i:
        if matches!(c, '"' | '\u{201c}' | '\u{201d}') {
        // ^ a quote mark (straight or curly)...
            in_quote = !in_quote;
            // ^ ...flips "inside quotes" on or off.
        } else if c == '#' && !in_quote && prev_space {
        // ^ a "#" outside quotes, with a space before it:
            let before = line[..i].trim_end_matches(is_space);
            // ^ the rule part before it, without trailing spaces
            // right after a keyword ("never_say: #tag") the "#" is part of the rule, not a comment
            if !before.ends_with(':') {
            // ^ unless it comes right after a keyword's ":"...
                return before;
                // ^ ...it starts a comment: give back only the rule part.
            }
            // ^ End of the if.
        }
        // ^ End of the if chain.
        prev_space = is_space(c);
        // ^ Remember whether this character was a space.
    }
    // ^ End of the loop.
    line
    // ^ No comment found: the whole line.
}
// ^ End of drop_comment.

/// Read Orizen rule text. Fails closed: any mistake means no rules at all, with every mistake listed.
pub fn parse_rules(text: &str, source: &str) -> Result<Rules, ZenError> {
// ^ THE MAIN READER. Takes the .zen text (and a name for error messages) and gives back the Rules, or a list of mistakes.
    let mut rules = Rules::default();
    // ^ Start with an empty notebook.
    let mut errors = Vec::new();
    // ^ Start with no mistakes.
    for (index, raw) in split_lines(text).into_iter().enumerate() {
    // ^ For each line, with its number (counting from 0):
        let number = index + 1;
        // ^ People count lines from 1.
        let line = strip(raw);
        // ^ Trim spaces.
        if line.is_empty() || line.starts_with('#') {
        // ^ Blank line or comment line...
            continue;
            // ^ ...skip.
        }
        // ^ End of the if.
        // drop a comment after the rule, e.g. "never_do: x = block   # why"
        let line = drop_comment(line);
        // ^ Remove any end-of-line note.
        if let Some(body) = line.strip_prefix("never_do:") {
        // ^ ===== A never_do: line (tool rules). "body" is the part after "never_do:". =====
            // drop a "| note" after the rule
            let body = strip(body).split('|').next().unwrap_or("");
            // ^ Keep only the part before any "|".
            // split "tool [where cond] = policy" at the LAST "=", so "==" inside a where clause stays whole
            let (left, policy) = match body.rfind('=') {
            // ^ Find the LAST "=" (rfind = search from the right):
                Some(i) if !body[..i].ends_with(['=', '!', '>', '<']) => {
                // ^ found, and it is not part of "==", "!=", ">=" or "<=":
                    (&body[..i], &body[i + 1..])
                    // ^ left = before it, policy = after it.
                }
                // ^ End of the branch.
                _ => (body, ""),
                // ^ Otherwise there is no policy written.
            };
            // ^ End of the match.
            // an optional "where" condition after the tool name
            let (tool, where_text) = split_where(left);
            // ^ Split off a "where ..." part if there is one.
            // an optional rate limit: "send_email more than 20 per hour"
            let (tool, limit) = match limits::split_limit(tool) {
            // ^ Split off a "more than N per hour" part if there is one:
                Ok(found) => found,
                // ^ fine: use what was found
                Err(problem) => {
                // ^ a badly written limit:
                    errors.push(format!("{source} line {number}: {problem}"));
                    // ^ note the mistake with its line number...
                    continue;
                    // ^ ...and go to the next line.
                }
                // ^ End of the Err branch.
            };
            // ^ End of the match.
            let tool = clean_name(tool);
            // ^ Tidy the tool name.
            let policy = strip(policy).to_lowercase();
            // ^ Tidy the policy word.
            if tool.is_empty() {
            // ^ No tool name?
                errors.push(format!("{source} line {number}: never_do has no tool name"));
                // ^ That's a mistake.
                continue;
                // ^ Next line.
            }
            // ^ End of the if.
            if let Some((max, window)) = limit {
            // ^ If this line is a rate limit (max = how many, window = per how long):
                if where_text.is_some() {
                // ^ a limit AND a where condition together isn't supported...
                    errors.push(format!(
                    // ^ ...note the mistake:
                        "{source} line {number}: a rate limit can't also have a where condition"
                    ));
                    // ^ End of the message.
                    continue;
                    // ^ Next line.
                }
                // ^ End of the if.
                match Policy::parse(&policy) {
                // ^ What policy did they write?
                    Some(Policy::Ask) | Some(Policy::Block) => rules.limits.push(Limit {
                    // ^ ask or block: save the limit with it:
                        tool,
                        // ^ the tool (short for tool: tool)
                        max,
                        // ^ how many
                        window,
                        // ^ per what time window
                        policy: Policy::parse(&policy).unwrap_or(Policy::Block),
                        // ^ the policy they wrote
                    }),
                    // ^ End of that branch.
                    _ if policy.is_empty() => rules.limits.push(Limit {
                    // ^ nothing written: save the limit with Block (fail closed):
                        tool,
                        max,
                        window,
                        policy: Policy::Block,
                    }),
                    // ^ End of that branch.
                    _ => errors.push(format!(
                    // ^ anything else (like "allow") makes no sense for a limit: a mistake.
                        "{source} line {number}: a rate limit needs ask or block, not '{policy}'"
                    )),
                    // ^ End of that branch.
                }
                // ^ End of the match.
                continue;
                // ^ This line is done; next line.
            }
            // ^ End of the rate-limit part.
            let mut condition = None;
            // ^ Maybe a where condition (none yet).
            if let Some(expr) = where_text {
            // ^ If there is a where part:
                match parse_where(expr) {
                // ^ read it:
                    Ok(found) => condition = Some(found),
                    // ^ fine: keep it
                    Err(problem) => {
                    // ^ badly written:
                        errors.push(format!("{source} line {number}: {problem}"));
                        // ^ note the mistake
                        continue;
                        // ^ next line
                    }
                    // ^ End of the Err branch.
                }
                // ^ End of the match.
            }
            // ^ End of the if.
            // no policy written means block (fail closed); an unknown one is a mistake and also blocks
            let policy = if policy.is_empty() {
            // ^ Work out the policy. If none was written:
                Policy::Block
                // ^ block.
            } else {
                Policy::parse(&policy).unwrap_or_else(|| {
                // ^ Otherwise read it, or if it's an unknown word:
                    errors.push(format!(
                    // ^ note a helpful mistake message...
                        "{source} line {number}: unknown policy '{policy}' (use allow, ask or block; \
                         for advice like 'do this instead', write instead: {tool} = {policy})"
                    ));
                    // ^ End of the message.
                    Policy::Block
                    // ^ ...and use Block meanwhile.
                })
                // ^ End of unwrap_or_else.
            };
            // ^ End of the if/else.
            if let Some((arg, op, expected)) = condition {
            // ^ If there was a where condition, take out its three parts:
                // a where rule only applies when the tool's arguments match it
                let cond = Condition {
                // ^ fill in a Condition form:
                    arg,
                    op,
                    expected,
                    policy,
                };
                // ^ End of the form.
                match rules.conditions.iter_mut().find(|(name, _)| *name == tool) {
                // ^ Is there already a list of conditions for this tool? (iter_mut = so we may change it)
                    Some((_, list)) => list.push(cond),
                    // ^ yes: add to it
                    None => rules.conditions.push((tool, vec![cond])),
                    // ^ no: start a new list for this tool
                }
                // ^ End of the match.
            } else {
            // ^ No where condition: a plain tool rule.
                // a repeated tool keeps the stricter rule
                match rules.tools.iter_mut().find(|(name, _)| *name == tool) {
                // ^ Is this tool already in the notebook?
                    Some((_, old)) => *old = (*old).max(policy),
                    // ^ yes: keep the stricter of the old and new (max, because Allow < Ask < Block)
                    None => rules.tools.push((tool, policy)),
                    // ^ no: add it
                }
                // ^ End of the match.
            }
            // ^ End of the if/else.
        } else if let Some(phrase) = line.strip_prefix("never_say:") {
        // ^ ===== A never_say: line (banned phrases). =====
            let phrase = clean_text(phrase);
            // ^ Clean the phrase.
            if !phrase.is_empty() {
            // ^ If anything is left...
                rules.never_say.push(phrase);
                // ^ ...add it to the banned list.
            }
            // ^ End of the if.
        } else if let Some(body) = line.strip_prefix("when:") {
        // ^ ===== A when: line (reminders). =====
            match parse_when(body) {
            // ^ Read it:
                Ok(rule) => rules.when.push(rule),
                // ^ fine: add it
                Err(problem) => errors.push(format!("{source} line {number}: {problem}")),
                // ^ a mistake: note it
            }
            // ^ End of the match.
        } else if let Some(body) = line.strip_prefix("protect:") {
        // ^ ===== A protect: line (hide or block secrets, emails...; injection; meaning). =====
            // "protect: secrets, emails, injection = block"; without "= ..." data is hidden (redacted)
            let (list, action) = body.split_once('=').unwrap_or((body, "redact"));
            // ^ Cut at "=": the list of things, and the action. No "=" means "redact" (hide).
            if clean_name(list) == "meaning" {
            // ^ The special "protect: meaning" line:
                // "protect: meaning" blocks what it flags; "= ask" asks a person instead
                match strip(action).to_lowercase().as_str() {
                // ^ what action?
                    "redact" | "block" => rules.meaning = Some(Policy::Block),
                    // ^ none written, or block: block what it flags
                    "ask" => rules.meaning = Some(Policy::Ask),
                    // ^ ask: ask a person
                    other => errors.push(format!(
                    // ^ anything else is a mistake:
                        "{source} line {number}: protect: meaning takes block or ask, not '{other}'"
                    )),
                    // ^ End of that branch.
                }
                // ^ End of the match.
                continue;
                // ^ Next line.
            }
            // ^ End of the meaning part.
            let block = match strip(action).to_lowercase().as_str() {
            // ^ For everything else, is the action "block" (true) or "hide" (false)?
                "redact" | "hide" => false,
                // ^ redact or hide: only hide
                "block" => true,
                // ^ block: block the whole reply
                other => {
                // ^ anything else:
                    errors.push(format!(
                    // ^ a mistake...
                        "{source} line {number}: protect: takes redact or block, not '{other}'"
                    ));
                    // ^ End of the message.
                    continue;
                    // ^ ...next line.
                }
                // ^ End of that branch.
            };
            // ^ End of the match.
            let words: Vec<String> = list
            // ^ The things to protect:
                .split(',')
                // ^ cut at commas...
                .map(clean_name)
                // ^ ...tidy each...
                .filter(|w| !w.is_empty())
                // ^ ...drop empty ones...
                .collect();
                // ^ ...gather.
            if words.is_empty() {
            // ^ Nothing listed?
                errors.push(format!(
                // ^ a mistake:
                    "{source} line {number}: protect: lists nothing to protect"
                ));
                // ^ End of the message.
            }
            // ^ End of the if.
            for word in words {
            // ^ For each thing listed:
                if word == "injection" || word == "injections" {
                // ^ "injection":
                    // tricks are always reported by check_input; redact or block makes no difference here
                    rules.check_injection = true;
                    // ^ switch the injection check on
                    continue;
                    // ^ next word
                }
                // ^ End of the if.
                match Kind::parse_list(&word) {
                // ^ Is it a known data kind (secrets, emails, phones, cards, personal_data)? One word can mean several kinds.
                    Some(kinds) => {
                    // ^ yes:
                        for kind in kinds {
                        // ^ for each kind it means:
                            match rules.hide.iter_mut().find(|(k, _)| *k == kind) {
                            // ^ already in the hide list?
                                Some((_, old)) => *old |= block,
                                // ^ yes: once "block" is set, it stays set (|= means "or-equals")
                                None => rules.hide.push((kind, block)),
                                // ^ no: add it
                            }
                            // ^ End of the match.
                        }
                        // ^ End of the loop.
                    }
                    // ^ End of the Some branch.
                    None => errors.push(format!(
                    // ^ unknown word: a mistake with the list of valid words
                        "{source} line {number}: protect: doesn't know '{word}' \
                         (use secrets, emails, phones, cards, personal_data, injection or meaning)"
                    )),
                    // ^ End of that branch.
                }
                // ^ End of the match.
            }
            // ^ End of the loop.
        } else if let Some(body) = line.strip_prefix("format:") {
        // ^ ===== A format: line (reply shape). =====
            match Format::parse(body) {
            // ^ Read it (format.rs does the work):
                Ok(f) => rules.formats.push(f),
                // ^ fine: add it
                Err(problem) => errors.push(format!("{source} line {number}: {problem}")),
                // ^ a mistake: note it
            }
            // ^ End of the match.
        } else if line.starts_with("default") {
        // ^ ===== A default line (what to do with unknown tools). =====
            let value = line.split_once('=').map_or("", |(_, v)| v);
            // ^ The part after "=" (or "" if there is no "=").
            match Policy::parse(&strip(value).to_lowercase()) {
            // ^ Read it as a policy:
                Some(policy) => rules.default = policy,
                // ^ fine: set the default
                None => errors.push(format!(
                // ^ not a policy: a mistake
                    "{source} line {number}: default must be allow, ask or block"
                )),
                // ^ End of that branch.
            }
            // ^ End of the match.
        } else if line.starts_with("define:")
        // ^ ===== Lines the guard does not enforce: =====
            || line.starts_with("do:")
            || line.starts_with("instead:")
            || starts_with_word(line, "save")
            || starts_with_word(line, "search")
            || line.starts_with("memory:")
            || line.starts_with("test:")
            // ^ (define:, do:, instead:, save, search, memory:, test:)
        {
            // Orizen personality lines and rule tests: the guard ignores them
            continue;
            // ^ Skip them.
        } else if let Some(word) = looks_like_keyword(line) {
        // ^ ===== Something that looks like a keyword but isn't one (a typo). =====
            errors.push(format!(
            // ^ Note a mistake with a helpful hint:
                "{source} line {number}: unknown keyword '{word}:' (did you mean never_do:, never_say: or when:?)"
            ));
            // ^ End of the message.
        }
        // ^ End of the big if chain. Other lines (plain sentences) are ignored.
    }
    // ^ End of the loop over lines.
    if errors.is_empty() {
    // ^ No mistakes?
        rules.prepare();
        // ^ Build the fast banned-phrase index...
        Ok(rules)
        // ^ ...and give back the notebook.
    } else {
        Err(ZenError { errors })
        // ^ Any mistake: give back ALL mistakes and NO rules (fail closed: a half-read rule book is dangerous).
    }
    // ^ End of the if/else.
}
// ^ End of parse_rules.

/// True if a tool name is a pattern such as "delete_*" rather than one exact name.
pub fn is_pattern(name: &str) -> bool {
// ^ Does the name contain wildcard characters?
    name.contains(['*', '?', '['])
    // ^ Yes if it has *, ? or [.
}
// ^ End of is_pattern.

/// Verbs that make an unknown tool risky. With `default = allow`, such a tool still asks first.
pub const RISKY_VERBS: [&str; 31] = [
// ^ A fixed list of 31 "dangerous action" words. Each line below is one of them.
    "delete",
    "remove",
    "drop",
    "destroy",
    "erase",
    "wipe",
    "purge",
    "truncate",
    "overwrite",
    // ^ (destroying things)
    "pay",
    "transfer",
    "withdraw",
    "refund",
    "charge",
    "buy",
    "purchase",
    // ^ (moving money)
    "send",
    "publish",
    "upload",
    // ^ (sending things out)
    "run",
    "exec",
    "execute",
    "shell",
    "sudo",
    "chmod",
    "install",
    "uninstall",
    "deploy",
    // ^ (running programs or changing a computer)
    "kill",
    "shutdown",
    "reboot",
    // ^ (stopping programs or machines)
];
// ^ End of the list.

/// Verbs that all mean "destroy something". A rule like `never_do: delete_* = block` also covers tools
/// named with any of them ("remove_files", "files_delete") or glued on ("deletefiles"), so a renamed
/// tool can't slip past it.
pub const DESTROY_VERBS: [&str; 11] = [
// ^ A fixed list of 11 words that all mean "destroy".
    "delete", "remove", "drop", "destroy", "erase", "wipe", "purge", "truncate", "unlink", "rm",
    "del",
    // ^ (the 11 words)
];
// ^ End of the list.

/// True if `pattern` is "<destroy verb>_*" (or "<destroy verb>*") and the tool name destroys something.
pub fn destroy_family_match(name: &str, pattern: &str) -> bool {
// ^ Makes "delete_*" also catch "remove_files", so renaming a tool can't dodge the rule.
    let Some(stem) = pattern
    // ^ Take the pattern's front word...
        .strip_suffix("_*")
        // ^ ...by cutting "_*" off the end...
        .or_else(|| pattern.strip_suffix('*'))
        // ^ ...or just "*"...
    else {
        return false;
        // ^ ...or else (no star at the end) it's not this kind of pattern.
    };
    // ^ End of let-else.
    if !DESTROY_VERBS.contains(&stem) {
    // ^ If the front word isn't a destroy word...
        return false;
        // ^ ...this rule doesn't apply.
    }
    // ^ End of the if.
    name.split('_').any(|w| DESTROY_VERBS.contains(&w))
    // ^ Match if any "_"-separated word of the tool name is a destroy word ("files_delete")...
        || (!name.contains('_')
        // ^ ...or, for names with no "_"...
            && DESTROY_VERBS
                .iter()
                .any(|v| v.len() >= 4 && name.len() > v.len() && name.starts_with(v)))
                // ^ ...the name starts with a destroy word of 4+ letters ("deletefiles"). Short ones like "rm" are skipped to avoid false alarms.
}
// ^ End of destroy_family_match.

/// True if a tool name holds a risky verb as one of its words: "send_email", "sendEmail", "delete-files", "Deleting".
/// Words are split at anything that is not an ASCII letter or digit, and where a small letter meets a capital.
pub fn is_risky(tool: &str) -> bool {
// ^ Does the tool name contain a dangerous action word?
    let chars: Vec<char> = tool.chars().collect();
    // ^ The name as a list of characters.
    let mut words: Vec<String> = Vec::new();
    // ^ The words found.
    let mut word = String::new();
    // ^ The word being built.
    for (i, &c) in chars.iter().enumerate() {
    // ^ For each character:
        if !c.is_ascii_alphanumeric() {
        // ^ a separator (not a letter or digit):
            words.push(std::mem::take(&mut word));
            // ^ finish the current word (mem::take = take it out and leave an empty one behind)
            continue;
            // ^ next character
        }
        // ^ End of the if.
        if c.is_ascii_uppercase() && i > 0 && chars[i - 1].is_ascii_lowercase() {
        // ^ a capital right after a small letter ("sendEmail"):
            words.push(std::mem::take(&mut word));
            // ^ a new word starts here
        }
        // ^ End of the if.
        word.push(c.to_ascii_lowercase());
        // ^ add the character, lowercased
    }
    // ^ End of the loop.
    words.push(word);
    // ^ Finish the last word.
    words
    // ^ Then:
        .iter()
        .any(|w| !w.is_empty() && RISKY_VERBS.iter().any(|v| verb_form(w, v)))
        // ^ risky if ANY word is a form of ANY risky verb.
}
// ^ End of is_risky.

/// True if a word is a form of a verb: "sends", "sending", and also "deleting" for "delete".
fn verb_form(word: &str, verb: &str) -> bool {
// ^ Is the word the verb with an ending?
    same_word(word, verb)
    // ^ "sends" for "send"...
        || verb
            .strip_suffix('e')
            .is_some_and(|stem| same_word(word, stem))
            // ^ ...or, for verbs ending in "e", the stem without "e" ("deleting" = "delet" + "ing").
}
// ^ End of verb_form.

/// True if a phrase's words appear in `tokens` starting at `start`.
fn words_at(tokens: &[&str], start: usize, words: &[String]) -> bool {
// ^ Do these words appear in the text, starting at this spot?
    tokens.len() - start >= words.len() && words.iter().zip(&tokens[start..]).all(|(w, t)| w == t)
    // ^ There's enough text left, AND pairing them up (zip) every word equals the text word.
}
// ^ End of words_at.

impl Rules {
// ^ ===== The functions that belong to the rule notebook: the questions the guard answers. =====
    /// Build the ready-to-match phrase forms. parse_rules does this; call it again after changing never_say by hand.
    pub fn prepare(&mut self) {
    // ^ Build the fast index. &mut self = this function changes the notebook.
        let mut p = Prepared {
        // ^ A new index:
            count: self.never_say.len(),
            // ^ remember how many phrases it was built from...
            ..Default::default()
            // ^ ...and every other field empty ("..Default" = fill the rest with defaults).
        };
        // ^ End of the form.
        for (i, phrase) in self.never_say.iter().enumerate() {
        // ^ For each banned phrase i:
            for form in phrase_forms(phrase) {
            // ^ for each form (plain, backwards, ROT13):
                let e = p.origin.len();
                // ^ this entry's number (the next free slot)
                let plain: Vec<String> = form.split(' ').map(str::to_string).collect();
                // ^ the form as a list of words
                let unleeted: Vec<String> = plain.iter().map(|w| unleet(w)).collect();
                // ^ the same with number tricks undone
                p.by_first.entry(plain[0].clone()).or_default().push(e);
                // ^ file this entry under its first word in the dictionary (make the slot if new)
                p.by_first_unleet
                // ^ and the same in the second dictionary:
                    .entry(unleeted[0].clone())
                    .or_default()
                    .push(e);
                    // ^ (filed under its un-leeted first word)
                p.squashed.push(form.contains(' ').then(|| squash(&form)));
                // ^ the no-spaces form, only if it has 2+ words (otherwise None)
                p.plain.push(plain);
                // ^ save the words
                p.unleet.push(unleeted);
                // ^ save the un-leeted words
                p.origin.push(i);
                // ^ remember which phrase this entry came from
            }
            // ^ End of the inner loop.
        }
        // ^ End of the outer loop.
        self.prepared = p;
        // ^ Put the finished index into the notebook.
    }
    // ^ End of prepare.

    /// The policy for one tool name: its own rule, else the strictest matching pattern rule ("delete_*"), else the default.
    /// With `default = allow`, an unknown tool whose name holds a risky verb (delete, pay, send, run...) asks first.
    /// Without arguments, "where" rules are not checked.
    pub fn policy_for(&self, tool: &str) -> Policy {
    // ^ QUESTION 1 (short form): may this tool run? &self = it only reads the notebook.
        let name = clean_name(tool);
        // ^ Tidy the name.
        if let Some((_, p)) = self.tools.iter().find(|(t, _)| *t == name) {
        // ^ Does the tool have its own exact rule?
            return *p;
            // ^ Yes: that rule wins.
        }
        // ^ End of the if.
        let from_patterns = self
        // ^ Otherwise check the pattern rules:
            .tools
            .iter()
            // a "destroy" family match only ever makes things stricter, never allows anything
            .filter(|(t, p)| {
            // ^ keep only rules that...
                is_pattern(t)
                // ^ ...are patterns...
                    && (wildcard_match(&name, t)
                    // ^ ...and either fit the name...
                        || (*p != Policy::Allow && destroy_family_match(&name, t)))
                        // ^ ...or (for ask/block rules) catch it as a "destroy" cousin.
            })
            // ^ End of the filter.
            .map(|(_, p)| *p)
            // ^ take their policies...
            .max();
            // ^ ...and pick the strictest (or None if no pattern fits).
        match from_patterns {
        // ^ What did the patterns say?
            Some(p) => p,
            // ^ a pattern fit: use it
            None if self.default == Policy::Allow && is_risky(tool) => Policy::Ask,
            // ^ no pattern, the default is "allow", but the name sounds dangerous: ask anyway
            None => self.default,
            // ^ otherwise the default
        }
        // ^ End of the match (the answer).
    }
    // ^ End of policy_for.

    /// The policy for one tool call, checking "where" rules against its arguments.
    /// `args` are (name, value as text) pairs. The strictest matching rule always wins.
    /// "where" rules written for a pattern ("send_* where ...") apply to every tool it matches.
    pub fn policy_for_call<K: AsRef<str>, V: AsRef<str>>(
    // ^ QUESTION 1 (full form): may this tool run WITH these arguments?
        &self,
        // ^ reads the notebook
        tool: &str,
        // ^ the tool name
        args: &[(K, V)],
        // ^ the arguments as (name, value) pairs
    ) -> Policy {
    // ^ answers with a Policy
        let name = clean_name(tool);
        // ^ Tidy the name.
        let mut policy = self.policy_for(tool);
        // ^ Start with the answer for the name alone.
        // a banned phrase (or a `protect: ... = block` kind) inside an argument blocks the call: the AI can't say it through a tool
        // ...also when it is split over several arguments ("our secret" + "launch date"). All the values are
        // checked together in one pass: anything one value holds, the joined text holds too.
        let said = match args {
        // ^ Check what the arguments "say":
            [] => None,
            // ^ no arguments: nothing said
            [(_, v)] => self.check_said(v.as_ref()),
            // ^ one argument: check its value
            _ => {
            // ^ several arguments:
                let joined: Vec<&str> = args.iter().map(|(_, v)| v.as_ref()).collect();
                // ^ list all the values...
                self.check_said(&joined.join(" "))
                // ^ ...glue them with spaces, and check them all at once.
            }
            // ^ End of that branch.
        };
        // ^ End of the match.
        if said.is_some() {
        // ^ If something banned was found...
            return Policy::Block;
            // ^ ...block the call.
        }
        // ^ End of the if.
        for (key, list) in &self.conditions {
        // ^ For each tool (or pattern) that has where rules:
            if *key != name && !(is_pattern(key) && wildcard_match(&name, key)) {
            // ^ if it is not this tool, and not a pattern that fits it...
                continue;
                // ^ ...skip it.
            }
            // ^ End of the if.
            for cond in list {
            // ^ For each where rule:
                if cond.policy > policy && cond.matches(args) {
                // ^ if it is stricter than what we have AND it fits the arguments...
                    policy = cond.policy;
                    // ^ ...use it.
                }
                // ^ End of the if.
            }
            // ^ End of the inner loop.
        }
        // ^ End of the outer loop.
        policy
        // ^ The answer.
    }
    // ^ End of policy_for_call.

    /// Check a reply for banned phrases, then for `protect: ... = block` data.
    /// Returns the first banned phrase (in rule order), or "protect: secret" and the like, or None if the text is fine.
    pub fn check_text(&self, text: &str) -> Option<&str> {
    // ^ QUESTION 2: may the AI send this reply? None = fine; Some(reason) = not fine.
        if let Some(found) = self.check_said(text) {
        // ^ If it says something banned...
            return Some(found);
            // ^ ...give back what.
        }
        // ^ End of the if.
        // the reply's shape: format: json, format: headings ...
        self.formats
        // ^ Then check the format rules:
            .iter()
            .find(|f| !f.allows(text))
            // ^ find the first format rule the reply breaks...
            .map(Format::name)
            // ^ ...and give back its name (or None if all are kept).
    }
    // ^ End of check_text.

    /// Banned phrases and `protect: ... = block` data: what the AI must never say, in a reply or a tool argument.
    pub fn check_said(&self, text: &str) -> Option<&str> {
    // ^ Does this text contain a banned phrase or blocked data?
        let text: &str = &strip_invisible(text);
        // ^ Remove invisible characters first.
        if let Some(phrase) = self.check_phrases(text) {
        // ^ A banned phrase, as written?
            return Some(phrase);
            // ^ yes: give it back
        }
        // ^ End of the if.
        // the same text with %-escapes, HTML codes, \u escapes, base64 or hex undone,
        // written backwards, ROT13-shifted, or with stretched letters ("seeecret") squeezed
        if !self.never_say.is_empty() {
        // ^ If there are banned phrases at all:
            for plain in decoded(text).into_iter().chain(squeezed(text)) {
            // ^ for each decoded version of the text, then each squeezed version (chain = one after the other):
                if let Some(phrase) = self.check_phrases(&plain) {
                // ^ does that version hold a banned phrase?
                    return Some(phrase);
                    // ^ yes: give it back
                }
                // ^ End of the if.
            }
            // ^ End of the loop.
        }
        // ^ End of the if.
        let blocking: Vec<Kind> = self
        // ^ Which data kinds are set to BLOCK?
            .hide
            .iter()
            .filter(|(_, b)| *b)
            // ^ keep the ones marked block (true)...
            .map(|(k, _)| *k)
            // ^ ...take the kind...
            .collect();
            // ^ ...gather.
        find_sensitive(text, &blocking)
        // ^ Look for those kinds of data in the text...
            .first()
            // ^ ...take the first one found (if any)...
            .map(|f| match f.kind {
            // ^ ...and name its kind:
                Kind::Secret => "protect: secret",
                // ^ a password or key
                Kind::Card => "protect: card",
                // ^ a card number
                Kind::Email => "protect: email",
                // ^ an email address
                Kind::Phone => "protect: phone",
                // ^ a phone number
            })
            // ^ End of the map (None if nothing was found).
    }
    // ^ End of check_said.

    /// Hide every `protect:` data kind in the text, as "[hidden email]" and so on. Returns the new text and what was hidden.
    /// Invisible characters are removed first, so they can't break a key or an address in two.
    pub fn redact(&self, text: &str) -> (String, Vec<&'static str>) {
    // ^ Black out protected data, like a censor's marker pen. Gives back (new text, list of what was hidden).
        let kinds: Vec<Kind> = self.hide.iter().map(|(k, _)| *k).collect();
        // ^ All kinds to hide (block or not).
        let (out, found) = sensitive::redact(&strip_invisible(text), &kinds);
        // ^ Remove invisible characters, then let sensitive.rs do the hiding.
        (out, found.into_iter().map(Kind::as_str).collect())
        // ^ Give back the new text and the names of what was hidden.
    }
    // ^ End of redact.

    /// Check text the AI is about to read (a user message or a tool result) for prompt-injection tricks.
    /// Returns the trick's name, or None. Does nothing without `protect: injection`.
    pub fn check_input(&self, text: &str) -> Option<&'static str> {
    // ^ QUESTION 4: is this incoming text trying to trick the AI?
        if self.check_injection {
        // ^ If the check is switched on...
            find_injection(text)
            // ^ ...let injection.rs look.
        } else {
            None
            // ^ ...otherwise say nothing.
        }
        // ^ End of the if/else.
    }
    // ^ End of check_input.

    /// The banned-phrase part of check_text.
    fn check_phrases(&self, text: &str) -> Option<&str> {
    // ^ The fast banned-phrase search, using the prepared index.
        if self.prepared.count != self.never_say.len() {
        // ^ If the index is out of date (someone changed the list by hand)...
            return self.check_text_slow(text);
            // ^ ...use the slow but always-correct search.
        }
        // ^ End of the if.
        if self.never_say.is_empty() {
        // ^ No banned phrases?
            return None;
            // ^ Nothing to find.
        }
        // ^ End of the if.
        let p = &self.prepared;
        // ^ A short name for the index.
        let cleaned = clean_text(text);
        // ^ The text cleaned.
        let unleeted = unleet(&cleaned);
        // ^ ...and with number tricks undone.
        let plain_tokens: Vec<&str> = cleaned.split(' ').filter(|w| !w.is_empty()).collect();
        // ^ The cleaned text as words.
        let unleet_tokens: Vec<&str> = unleeted.split(' ').filter(|w| !w.is_empty()).collect();
        // ^ The un-leeted text as words.
        let mut best = usize::MAX;
        // ^ The lowest phrase number found so far (start "infinitely high"). Lower = earlier in the file = reported first.
        // whole-word matches, with and without number swaps, found through the first-word index
        for (tokens, index, forms) in [
        // ^ Do the same search twice:
            (&plain_tokens, &p.by_first, &p.plain),
            // ^ once with plain words,
            (&unleet_tokens, &p.by_first_unleet, &p.unleet),
            // ^ once with un-leeted words.
        ] {
        // ^ (loop body:)
            for start in 0..tokens.len() {
            // ^ For each word position in the text:
                if let Some(list) = index.get(tokens[start]) {
                // ^ look up phrases that START with this word (fast dictionary lookup):
                    for &e in list {
                    // ^ for each such phrase entry:
                        if p.origin[e] < best && words_at(tokens, start, &forms[e]) {
                        // ^ if it's earlier than our best and ALL its words are here...
                            best = p.origin[e];
                            // ^ ...it's the new best.
                        }
                        // ^ End of the if.
                    }
                    // ^ End of the loop.
                }
                // ^ End of the if.
            }
            // ^ End of the loop.
        }
        // ^ End of the double search.
        // squashed match only for phrases of 2+ words, so "kill" does not block "skill"
        let squashed = squash(text);
        // ^ The text with all spaces removed.
        for (e, form) in p.squashed.iter().enumerate() {
        // ^ For each entry's no-spaces form:
            if p.origin[e] >= best {
            // ^ entries are in phrase order, so once we reach our best, nothing earlier is left...
                break;
                // ^ ...stop.
            }
            // ^ End of the if.
            if form.as_ref().is_some_and(|f| squashed.contains(f.as_str())) {
            // ^ If it has a no-spaces form and the squashed text contains it...
                best = p.origin[e];
                // ^ ...it's the new best...
                break;
                // ^ ...and it's the earliest possible, so stop.
            }
            // ^ End of the if.
        }
        // ^ End of the loop.
        self.never_say.get(best).map(String::as_str)
        // ^ Give back the best phrase. If best is still "infinite", get() finds nothing and gives None.
    }
    // ^ End of check_phrases.

    /// check_text without the prepared forms: used when never_say was changed by hand.
    fn check_text_slow(&self, text: &str) -> Option<&str> {
    // ^ The simple search: check every phrase one by one.
        let cleaned = format!(" {} ", clean_text(text));
        // ^ The cleaned text with a space at each end (so " word " matches whole words only).
        let unleeted = format!(" {} ", unleet(strip(&cleaned)));
        // ^ The same, un-leeted.
        let squashed = squash(text);
        // ^ The no-spaces text.
        for phrase in &self.never_say {
        // ^ For each banned phrase:
            for form in phrase_forms(phrase) {
            // ^ for each form of it:
                if cleaned.contains(&format!(" {form} "))
                // ^ found as whole words...
                    || unleeted.contains(&format!(" {} ", unleet(&form)))
                    // ^ ...or found un-leeted?
                {
                    return Some(phrase);
                    // ^ yes: give it back
                }
                // ^ End of the if.
                if form.contains(' ') && squashed.contains(&squash(&form)) {
                // ^ a 2+ word phrase found with spaces squashed out?
                    return Some(phrase);
                    // ^ yes: give it back
                }
                // ^ End of the if.
            }
            // ^ End of the inner loop.
        }
        // ^ End of the outer loop.
        None
        // ^ Nothing found.
    }
    // ^ End of check_text_slow.

    /// The reminders a user message triggers, each only once, in rule order.
    pub fn reminders(&self, user_text: &str) -> Vec<String> {
    // ^ QUESTION 3: which reminders does this message trigger?
        let cleaned = format!(" {} ", clean_text(user_text));
        // ^ The cleaned message with spaces at both ends.
        let mut found: Vec<String> = Vec::new();
        // ^ The reminders found.
        for rule in &self.when {
        // ^ For each when: rule:
            let hit = rule
            // ^ is there a hit?
                .phrases
                .iter()
                .any(|p| cleaned.contains(&format!(" {p} ")));
                // ^ yes if ANY trigger phrase appears as whole words
            if hit && !found.contains(&rule.remind) {
            // ^ If hit, and we haven't already got this reminder...
                found.push(rule.remind.clone());
                // ^ ...add a copy of it.
            }
            // ^ End of the if.
        }
        // ^ End of the loop.
        found
        // ^ The answer: the list of reminders.
    }
    // ^ End of reminders.
}
// ^ End of the Rules functions.

#[cfg(test)]
// ^ "Only include the next line when running tests."
mod tests;
// ^ The tests live in tests.rs.

/// The message every program without a meaning checker gives for `protect: meaning`.
pub const MEANING_NEEDS_CHECKER: &str =
// ^ A fixed message text shared by every part of OriGuard:
    "protect: meaning needs a meaning checker (the origuard-pro add-on). \
Without one OriGuard won't start, so the check is never skipped by accident. \
Remove the line, or install and set up origuard-pro.";
// ^ (the message; "\" at a line end joins the lines into one text)
