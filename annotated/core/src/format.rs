// LEARNING COPY of core/src/format.rs. Each "// ^" line explains the code line just above it.

//! Output-format rules: `format: json` and `format: headings Summary, Answer, Explanation`.
//! A reply that breaks them fails `check_text`.

/// One `format:` rule.
#[derive(Clone, Debug, PartialEq, Eq)]
// ^ Free abilities: copy, print, compare.
pub enum Format {
// ^ A format rule is ONE of these two kinds:
    /// the whole reply must be valid JSON (an object or a list)
    Json,
    // ^ "the reply must be JSON"
    /// each heading must start a line, followed by ":", in this order
    Headings(Vec<String>),
    // ^ "the reply must have these headings, in this order" (it carries the list of names)
}
// ^ End of Format.

impl Format {
// ^ Functions that belong to Format:
    /// Read the text after `format:`.
    pub fn parse(body: &str) -> Result<Format, String> {
    // ^ Read "json" or "headings A, B" into a Format, or give back an error message.
        let body = body.trim();
        // ^ Trim spaces.
        let lower = body.to_ascii_lowercase();
        // ^ A lowercase copy for comparing.
        if lower == "json" {
        // ^ Exactly "json"?
            return Ok(Format::Json);
            // ^ It's the JSON rule.
        }
        // ^ End of the if.
        if let Some(rest) = lower.strip_prefix("headings") {
        // ^ Starts with "headings"? rest = what follows.
            let names: Vec<String> = body[body.len() - rest.len()..]
            // ^ Take the same part from the ORIGINAL text (to keep the capital letters)...
                .split(',')
                // ^ ...cut at commas...
                .map(|h| h.trim().trim_end_matches(':').trim().to_string())
                // ^ ...trim spaces and any ":" at the end of each name...
                .filter(|h| !h.is_empty())
                // ^ ...drop empty ones...
                .collect();
                // ^ ...gather.
            if names.is_empty() {
            // ^ No names given?
                return Err(
                // ^ An error:
                    "format: headings needs heading names, e.g. format: headings Summary, Answer"
                        .into(),
                        // ^ (.into() turns the fixed text into a String)
                );
                // ^ End of the error.
            }
            // ^ End of the if.
            return Ok(Format::Headings(names));
            // ^ It's a headings rule with these names.
        }
        // ^ End of the if.
        Err(format!(
        // ^ Anything else is a mistake:
            "format: doesn't know '{body}' (use json, or headings followed by heading names)"
        ))
        // ^ End of the error.
    }
    // ^ End of parse.

    /// The name check_text reports when the reply breaks this rule.
    pub fn name(&self) -> &'static str {
    // ^ A short name for error reports.
        match self {
        // ^ Which kind?
            Format::Json => "format: json",
            // ^ the JSON rule
            Format::Headings(_) => "format: headings",
            // ^ the headings rule (the "_" ignores the list inside)
        }
        // ^ End of the match.
    }
    // ^ End of name.

    /// True if the reply follows this rule.
    pub fn allows(&self, reply: &str) -> bool {
    // ^ Does the reply keep this rule?
        match self {
        // ^ Which kind?
            Format::Json => {
            // ^ The JSON rule:
                let t = reply.trim();
                // ^ trim spaces
                (t.starts_with('{') || t.starts_with('[')) && is_json(t)
                // ^ it must start with { or [ AND be valid JSON
            }
            // ^ End of that branch.
            Format::Headings(names) => {
            // ^ The headings rule (names = the required headings):
                // the start of each line, without markdown marks like "## " or "**", lowercased
                let starts: Vec<String> = reply
                // ^ make a list of the reply's lines:
                    .lines()
                    // ^ cut into lines
                    .map(|l| {
                    // ^ for each line:
                        l.trim_start_matches(|c: char| c.is_whitespace() || "#*_>-".contains(c))
                        // ^ cut off spaces and markdown marks at the start (# * _ > -)
                            .to_lowercase()
                            // ^ and lowercase it
                    })
                    // ^ End of the map.
                    .collect();
                    // ^ gather
                let mut from = 0;
                // ^ Which line to start looking from (headings must come in order).
                for name in names {
                // ^ For each required heading:
                    let want = name.to_lowercase();
                    // ^ lowercase it
                    let found = starts[from..].iter().position(|l| {
                    // ^ find the first line (from "from" on) that...
                        l.strip_prefix(&want).is_some_and(|rest| {
                        // ^ ...starts with the heading, and after it...
                            rest.trim_start_matches(['*', '_']).starts_with(':')
                            // ^ ...(skipping bold/italic marks) comes a ":"
                        })
                        // ^ End of the test.
                    });
                    // ^ End of the search.
                    match found {
                    // ^ Was it found?
                        Some(i) => from += i + 1,
                        // ^ yes: the next heading must come after this line
                        None => return false,
                        // ^ no: the rule is broken
                    }
                    // ^ End of the match.
                }
                // ^ End of the loop.
                true
                // ^ All headings found in order.
            }
            // ^ End of that branch.
        }
        // ^ End of the match.
    }
    // ^ End of allows.
}
// ^ End of Format's functions.

/// True if the text is exactly one valid JSON value (RFC 8259), with only whitespace around it.
pub fn is_json(text: &str) -> bool {
// ^ A tiny JSON checker. (RFC 8259 is the official JSON rule book.)
    let b = text.as_bytes();
    // ^ The text as bytes.
    let mut i = 0;
    // ^ Our position.
    skip_ws(b, &mut i);
    // ^ Skip spaces at the start. (&mut i = "you may move my position marker".)
    if !value(b, &mut i, 0) {
    // ^ Read one JSON value. If that fails...
        return false;
        // ^ ...it's not JSON.
    }
    // ^ End of the if.
    skip_ws(b, &mut i);
    // ^ Skip spaces at the end.
    i == b.len()
    // ^ Valid only if nothing else is left over.
}
// ^ End of is_json.

fn skip_ws(b: &[u8], i: &mut usize) {
// ^ Move the position marker past any spaces ("ws" = whitespace).
    while *i < b.len() && matches!(b[*i], b' ' | b'\t' | b'\n' | b'\r') {
    // ^ While the byte here is a space, tab or line break ("*i" = the value the marker points to)...
        *i += 1;
        // ^ ...move on.
    }
    // ^ End of the loop.
}
// ^ End of skip_ws.

fn value(b: &[u8], i: &mut usize, depth: usize) -> bool {
// ^ Read one JSON value of any kind. depth = how many brackets deep we are.
    // very deep nesting is refused rather than risking a stack overflow
    if depth > 256 || *i >= b.len() {
    // ^ Too deep (an attacker could send [[[[[[... to crash us), or nothing left...
        return false;
        // ^ ...fail.
    }
    // ^ End of the if.
    match b[*i] {
    // ^ What starts here?
        b'{' => {
        // ^ An object {"key": value, ...}:
            *i += 1;
            // ^ skip the {
            skip_ws(b, i);
            // ^ skip spaces
            if b.get(*i) == Some(&b'}') {
            // ^ an empty object {}?
                *i += 1;
                // ^ skip the }
                return true;
                // ^ fine
            }
            // ^ End of the if.
            loop {
            // ^ Read key: value pairs:
                skip_ws(b, i);
                // ^ skip spaces
                if !string(b, i) {
                // ^ a key must be a text in quotes...
                    return false;
                    // ^ ...or it's broken
                }
                // ^ End of the if.
                skip_ws(b, i);
                // ^ skip spaces
                if b.get(*i) != Some(&b':') {
                // ^ a ":" must come next...
                    return false;
                    // ^ ...or it's broken
                }
                // ^ End of the if.
                *i += 1;
                // ^ skip the :
                skip_ws(b, i);
                // ^ skip spaces
                if !value(b, i, depth + 1) {
                // ^ read the value (one level deeper); if broken...
                    return false;
                    // ^ ...fail
                }
                // ^ End of the if.
                skip_ws(b, i);
                // ^ skip spaces
                match b.get(*i) {
                // ^ What comes next?
                    Some(b',') => *i += 1,
                    // ^ a comma: another pair follows
                    Some(b'}') => {
                    // ^ a }: the object ends
                        *i += 1;
                        // ^ skip it
                        return true;
                        // ^ fine
                    }
                    // ^ End of that branch.
                    _ => return false,
                    // ^ anything else: broken
                }
                // ^ End of the match.
            }
            // ^ End of the loop.
        }
        // ^ End of the object branch.
        b'[' => {
        // ^ A list [value, value, ...]:
            *i += 1;
            // ^ skip the [
            skip_ws(b, i);
            // ^ skip spaces
            if b.get(*i) == Some(&b']') {
            // ^ an empty list []?
                *i += 1;
                // ^ skip the ]
                return true;
                // ^ fine
            }
            // ^ End of the if.
            loop {
            // ^ Read values:
                skip_ws(b, i);
                // ^ skip spaces
                if !value(b, i, depth + 1) {
                // ^ read one value; if broken...
                    return false;
                    // ^ ...fail
                }
                // ^ End of the if.
                skip_ws(b, i);
                // ^ skip spaces
                match b.get(*i) {
                // ^ What comes next?
                    Some(b',') => *i += 1,
                    // ^ a comma: another value follows
                    Some(b']') => {
                    // ^ a ]: the list ends
                        *i += 1;
                        // ^ skip it
                        return true;
                        // ^ fine
                    }
                    // ^ End of that branch.
                    _ => return false,
                    // ^ anything else: broken
                }
                // ^ End of the match.
            }
            // ^ End of the loop.
        }
        // ^ End of the list branch.
        b'"' => string(b, i),
        // ^ A quote: a text.
        b't' => word(b, i, b"true"),
        // ^ "t": must be the word true.
        b'f' => word(b, i, b"false"),
        // ^ "f": must be the word false.
        b'n' => word(b, i, b"null"),
        // ^ "n": must be the word null.
        _ => number(b, i),
        // ^ Anything else must be a number.
    }
    // ^ End of the match.
}
// ^ End of value.

fn word(b: &[u8], i: &mut usize, w: &[u8]) -> bool {
// ^ Is the fixed word w (true/false/null) here?
    if b[*i..].starts_with(w) {
    // ^ If the bytes from here start with it...
        *i += w.len();
        // ^ ...skip past it...
        true
        // ^ ...fine.
    } else {
        false
        // ^ Otherwise broken.
    }
    // ^ End of the if/else.
}
// ^ End of word.

fn string(b: &[u8], i: &mut usize) -> bool {
// ^ Is a valid JSON text (in quotes) here?
    if b.get(*i) != Some(&b'"') {
    // ^ It must start with a quote...
        return false;
        // ^ ...or it's not a text.
    }
    // ^ End of the if.
    *i += 1;
    // ^ Skip the opening quote.
    while *i < b.len() {
    // ^ Walk the bytes:
        match b[*i] {
        // ^ What is this byte?
            b'"' => {
            // ^ the closing quote:
                *i += 1;
                // ^ skip it
                return true;
                // ^ fine
            }
            // ^ End of that branch.
            b'\\' => {
            // ^ a backslash (an escape):
                *i += 1;
                // ^ skip it
                match b.get(*i) {
                // ^ which escape?
                    Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => *i += 1,
                    // ^ one of the simple ones: skip the letter
                    Some(b'u') => {
                    // ^ \u: 4 hex digits must follow
                        if b.len() < *i + 5 || !b[*i + 1..*i + 5].iter().all(u8::is_ascii_hexdigit)
                        // ^ not enough bytes left, or not all 4 are hex digits (0-9, a-f)...
                        {
                            return false;
                            // ^ ...broken
                        }
                        // ^ End of the if.
                        *i += 5;
                        // ^ skip the u and the 4 digits
                    }
                    // ^ End of that branch.
                    _ => return false,
                    // ^ any other escape: broken
                }
                // ^ End of the match.
            }
            // ^ End of the backslash branch.
            c if c < 0x20 => return false,
            // ^ a raw control character (like a real line break) isn't allowed inside JSON text
            _ => *i += 1,
            // ^ any other byte: fine, move on
        }
        // ^ End of the match.
    }
    // ^ End of the loop.
    false
    // ^ The text never closed: broken.
}
// ^ End of string.

fn number(b: &[u8], i: &mut usize) -> bool {
// ^ Is a valid JSON number here? Like -12.5e3.
    let digits = |i: &mut usize| {
    // ^ A helper: skip a run of digits; say whether there was at least one.
        let s = *i;
        // ^ where the run starts
        while *i < b.len() && b[*i].is_ascii_digit() {
        // ^ while there's a digit...
            *i += 1;
            // ^ ...skip it
        }
        // ^ End of the loop.
        *i > s
        // ^ true if we moved at all
    };
    // ^ End of the helper.
    if b.get(*i) == Some(&b'-') {
    // ^ An optional minus sign:
        *i += 1;
        // ^ skip it
    }
    // ^ End of the if.
    match b.get(*i) {
    // ^ The whole-number part:
        Some(b'0') => *i += 1,
        // ^ a single 0 (JSON doesn't allow 007)
        Some(c) if c.is_ascii_digit() => {
        // ^ or a digit 1-9...
            digits(i);
            // ^ ...followed by more digits
        }
        // ^ End of that branch.
        _ => return false,
        // ^ no digit: not a number
    }
    // ^ End of the match.
    if b.get(*i) == Some(&b'.') {
    // ^ An optional decimal point:
        *i += 1;
        // ^ skip it
        if !digits(i) {
        // ^ digits must follow...
            return false;
            // ^ ...or it's broken ("1." is not allowed)
        }
        // ^ End of the if.
    }
    // ^ End of the if.
    if matches!(b.get(*i), Some(b'e' | b'E')) {
    // ^ An optional exponent (e3 = times 1000):
        *i += 1;
        // ^ skip the e
        if matches!(b.get(*i), Some(b'+' | b'-')) {
        // ^ an optional + or -...
            *i += 1;
            // ^ ...skip it
        }
        // ^ End of the if.
        if !digits(i) {
        // ^ digits must follow...
            return false;
            // ^ ...or it's broken
        }
        // ^ End of the if.
    }
    // ^ End of the if.
    true
    // ^ A valid number.
}
// ^ End of number.
