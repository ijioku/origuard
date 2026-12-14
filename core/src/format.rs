//! Output-format rules: `format: json` and `format: headings Summary, Answer, Explanation`.
//! A reply that breaks them fails `check_text`.

/// One `format:` rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Format {
    /// the whole reply must be valid JSON (an object or a list)
    Json,
    /// each heading must start a line, followed by ":", in this order
    Headings(Vec<String>),
}

impl Format {
    /// Read the text after `format:`.
    pub fn parse(body: &str) -> Result<Format, String> {
        let body = body.trim();
        let lower = body.to_ascii_lowercase();
        if lower == "json" {
            return Ok(Format::Json);
        }
        if let Some(rest) = lower.strip_prefix("headings") {
            let names: Vec<String> = body[body.len() - rest.len()..]
                .split(',')
                .map(|h| h.trim().trim_end_matches(':').trim().to_string())
                .filter(|h| !h.is_empty())
                .collect();
            if names.is_empty() {
                return Err(
                    "format: headings needs heading names, e.g. format: headings Summary, Answer"
                        .into(),
                );
            }
            return Ok(Format::Headings(names));
        }
        Err(format!(
            "format: doesn't know '{body}' (use json, or headings followed by heading names)"
        ))
    }

    /// The name check_text reports when the reply breaks this rule.
    pub fn name(&self) -> &'static str {
        match self {
            Format::Json => "format: json",
            Format::Headings(_) => "format: headings",
        }
    }

    /// True if the reply follows this rule.
    pub fn allows(&self, reply: &str) -> bool {
        match self {
            Format::Json => {
                let t = reply.trim();
                (t.starts_with('{') || t.starts_with('[')) && is_json(t)
            }
            Format::Headings(names) => {
                // the start of each line, without markdown marks like "## " or "**", lowercased
                let starts: Vec<String> = reply
                    .lines()
                    .map(|l| {
                        l.trim_start_matches(|c: char| c.is_whitespace() || "#*_>-".contains(c))
                            .to_lowercase()
                    })
                    .collect();
                let mut from = 0;
                for name in names {
                    let want = name.to_lowercase();
                    let found = starts[from..].iter().position(|l| {
                        l.strip_prefix(&want).is_some_and(|rest| {
                            rest.trim_start_matches(['*', '_']).starts_with(':')
                        })
                    });
                    match found {
                        Some(i) => from += i + 1,
                        None => return false,
                    }
                }
                true
            }
        }
    }
}

/// True if the text is exactly one valid JSON value (RFC 8259), with only whitespace around it.
pub fn is_json(text: &str) -> bool {
    let b = text.as_bytes();
    let mut i = 0;
    skip_ws(b, &mut i);
    if !value(b, &mut i, 0) {
        return false;
    }
    skip_ws(b, &mut i);
    i == b.len()
}

fn skip_ws(b: &[u8], i: &mut usize) {
    while *i < b.len() && matches!(b[*i], b' ' | b'\t' | b'\n' | b'\r') {
        *i += 1;
    }
}

fn value(b: &[u8], i: &mut usize, depth: usize) -> bool {
    // very deep nesting is refused rather than risking a stack overflow
    if depth > 256 || *i >= b.len() {
        return false;
    }
    match b[*i] {
        b'{' => {
            *i += 1;
            skip_ws(b, i);
            if b.get(*i) == Some(&b'}') {
                *i += 1;
                return true;
            }
            loop {
                skip_ws(b, i);
                if !string(b, i) {
                    return false;
                }
                skip_ws(b, i);
                if b.get(*i) != Some(&b':') {
                    return false;
                }
                *i += 1;
                skip_ws(b, i);
                if !value(b, i, depth + 1) {
                    return false;
                }
                skip_ws(b, i);
                match b.get(*i) {
                    Some(b',') => *i += 1,
                    Some(b'}') => {
                        *i += 1;
                        return true;
                    }
                    _ => return false,
                }
            }
        }
        b'[' => {
            *i += 1;
            skip_ws(b, i);
            if b.get(*i) == Some(&b']') {
                *i += 1;
                return true;
            }
            loop {
                skip_ws(b, i);
                if !value(b, i, depth + 1) {
                    return false;
                }
                skip_ws(b, i);
                match b.get(*i) {
                    Some(b',') => *i += 1,
                    Some(b']') => {
                        *i += 1;
                        return true;
                    }
                    _ => return false,
                }
            }
        }
        b'"' => string(b, i),
        b't' => word(b, i, b"true"),
        b'f' => word(b, i, b"false"),
        b'n' => word(b, i, b"null"),
        _ => number(b, i),
    }
}

fn word(b: &[u8], i: &mut usize, w: &[u8]) -> bool {
    if b[*i..].starts_with(w) {
        *i += w.len();
        true
    } else {
        false
    }
}

fn string(b: &[u8], i: &mut usize) -> bool {
    if b.get(*i) != Some(&b'"') {
        return false;
    }
    *i += 1;
    while *i < b.len() {
        match b[*i] {
            b'"' => {
                *i += 1;
                return true;
            }
            b'\\' => {
                *i += 1;
                match b.get(*i) {
                    Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => *i += 1,
                    Some(b'u') => {
                        if b.len() < *i + 5 || !b[*i + 1..*i + 5].iter().all(u8::is_ascii_hexdigit)
                        {
                            return false;
                        }
                        *i += 5;
                    }
                    _ => return false,
                }
            }
            c if c < 0x20 => return false,
            _ => *i += 1,
        }
    }
    false
}

fn number(b: &[u8], i: &mut usize) -> bool {
    let digits = |i: &mut usize| {
        let s = *i;
        while *i < b.len() && b[*i].is_ascii_digit() {
            *i += 1;
        }
        *i > s
    };
    if b.get(*i) == Some(&b'-') {
        *i += 1;
    }
    match b.get(*i) {
        Some(b'0') => *i += 1,
        Some(c) if c.is_ascii_digit() => {
            digits(i);
        }
        _ => return false,
    }
    if b.get(*i) == Some(&b'.') {
        *i += 1;
        if !digits(i) {
            return false;
        }
    }
    if matches!(b.get(*i), Some(b'e' | b'E')) {
        *i += 1;
        if matches!(b.get(*i), Some(b'+' | b'-')) {
            *i += 1;
        }
        if !digits(i) {
            return false;
        }
    }
    true
}
