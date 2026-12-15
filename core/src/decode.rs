//! Undo common ways of hiding text, so a banned phrase or an injection trick can't slip past
//! just by being encoded: %-escapes ("our%20secret"), HTML codes ("&#115;ecret"), \u escapes
//! ("secret"), base64 and hex. Each way gives one extra version of the text to check.
//!
//! The pure-Python engine does exactly the same (`_decoded` in origuard/__init__.py), so both
//! engines give the same answers.

/// Characters that take no space and can be slipped inside a word to break it up
/// (zero-width spaces and joiners, soft hyphen, direction marks, word joiner, byte-order mark).
pub fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
}

/// The text without invisible characters.
pub fn strip_invisible(text: &str) -> std::borrow::Cow<'_, str> {
    if text.chars().any(is_invisible) {
        std::borrow::Cow::Owned(text.chars().filter(|&c| !is_invisible(c)).collect())
    } else {
        std::borrow::Cow::Borrowed(text)
    }
}

/// Shortest base64 or hex run worth decoding (shorter ones are usually ordinary words or ids).
const MIN_ENCODED: usize = 16;

/// Most layers of encoding undone ("base64 of base64" is two layers), and most versions kept.
const MAX_LAYERS: usize = 3;
const MAX_VERSIONS: usize = 16;

/// Every decoded version of the text that differs from it, undoing up to three layers of encoding.
pub fn decoded(text: &str) -> Vec<String> {
    let mut all: Vec<String> = Vec::new();
    let mut layer = vec![text.to_string()];
    for _ in 0..MAX_LAYERS {
        let mut next = Vec::new();
        for t in &layer {
            for d in decoded_once(t) {
                if d != text && !all.contains(&d) && all.len() < MAX_VERSIONS {
                    all.push(d.clone());
                    next.push(d);
                }
            }
        }
        if next.is_empty() {
            break;
        }
        layer = next;
    }
    all
}

/// One layer: each way of encoding undone once (at most one version per way).
fn decoded_once(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut add = |t: Option<String>| {
        if let Some(t) = t {
            if t != text && !out.contains(&t) {
                out.push(t);
            }
        }
    };
    if text.contains('%') {
        add(percent(text));
    }
    if text.contains('&') {
        add(Some(html(text)));
    }
    if text.contains("\\u") || text.contains("\\U") {
        add(Some(unicode_escapes(text)));
    }
    add(runs(text, is_base64_char, base64));
    add(runs(text, |c| c.is_ascii_hexdigit(), hex));
    out
}

/// Text is readable if it is all letters, numbers, punctuation and spaces (no control bytes).
fn readable(bytes: Vec<u8>) -> Option<String> {
    let text = String::from_utf8(bytes).ok()?;
    let ok = text
        .chars()
        .all(|c| !c.is_control() || c == '\n' || c == '\r' || c == '\t');
    (ok && !text.trim().is_empty()).then_some(text)
}

fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// "%20" -> " ". None if nothing was decoded or the result isn't readable text.
fn percent(text: &str) -> Option<String> {
    let b = text.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    let mut changed = false;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex_value(b[i + 1]), hex_value(b[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                changed = true;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    if !changed {
        return None;
    }
    String::from_utf8(out).ok()
}

/// "&#115;" "&#x73;" "&amp;" -> the character. Unknown codes stay as they are.
fn html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let end = rest[1..].find(';').map(|e| e + 1).filter(|&e| e <= 10);
        let decoded = end.and_then(|e| {
            let code = &rest[1..e];
            let c = if let Some(n) = code.strip_prefix("#x").or_else(|| code.strip_prefix("#X")) {
                u32::from_str_radix(n, 16).ok().and_then(char::from_u32)
            } else if let Some(n) = code.strip_prefix('#') {
                n.parse::<u32>().ok().and_then(char::from_u32)
            } else {
                match code {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    "nbsp" => Some(' '),
                    _ => None,
                }
            };
            c.map(|c| (c, e + 1))
        });
        match decoded {
            Some((c, used)) => {
                out.push(c);
                rest = &rest[used..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// "s" -> "s" (with surrogate pairs joined). Broken escapes stay as they are.
fn unicode_escapes(text: &str) -> String {
    let cs: Vec<char> = text.chars().collect();
    let code_at = |i: usize| -> Option<u32> {
        if i + 6 > cs.len() || cs[i] != '\\' || (cs[i + 1] != 'u' && cs[i + 1] != 'U') {
            return None;
        }
        let digits: String = cs[i + 2..i + 6].iter().collect();
        if !digits.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(&digits, 16).ok()
    };
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < cs.len() {
        if let Some(hi) = code_at(i) {
            if (0xd800..0xdc00).contains(&hi) {
                if let Some(lo) = code_at(i + 6).filter(|lo| (0xdc00..0xe000).contains(lo)) {
                    if let Some(c) = char::from_u32(0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00))
                    {
                        out.push(c);
                        i += 12;
                        continue;
                    }
                }
            } else if let Some(c) = char::from_u32(hi) {
                out.push(c);
                i += 6;
                continue;
            }
        }
        out.push(cs[i]);
        i += 1;
    }
    out
}

/// Base64 letters. "=" padding is left out, so text glued on with "=" ("x=b3Vy...") doesn't spoil the run.
fn is_base64_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "+/-_".contains(c)
}

/// Replace each long run of `is_char` characters that `decode` turns into readable text.
/// None if no run was decoded.
fn runs(
    text: &str,
    is_char: fn(char) -> bool,
    decode: fn(&str) -> Option<String>,
) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut changed = false;
    let mut start: Option<usize> = None;
    let flush = |out: &mut String, run: &str, changed: &mut bool| match (run.len() >= MIN_ENCODED)
        .then(|| decode(run))
        .flatten()
    {
        Some(d) => {
            out.push(' ');
            out.push_str(&d);
            out.push(' ');
            *changed = true;
        }
        None => out.push_str(run),
    };
    for (i, c) in text.char_indices() {
        if is_char(c) {
            start.get_or_insert(i);
        } else {
            if let Some(s) = start.take() {
                flush(&mut out, &text[s..i], &mut changed);
            }
            out.push(c);
        }
    }
    if let Some(s) = start {
        flush(&mut out, &text[s..], &mut changed);
    }
    changed.then_some(out)
}

/// Standard or URL-safe base64, padding optional.
fn base64(run: &str) -> Option<String> {
    let body = run.trim_end_matches('=');
    if body.contains('=') || body.len() % 4 == 1 {
        return None;
    }
    let mut bits: u32 = 0;
    let mut count = 0;
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    for c in body.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        bits = (bits << 6) | u32::from(v);
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    readable(out)
}

/// Pairs of hex digits, each one byte.
fn hex(run: &str) -> Option<String> {
    if !run.len().is_multiple_of(2) {
        return None;
    }
    let b = run.as_bytes();
    let bytes: Option<Vec<u8>> = b
        .chunks(2)
        .map(|p| Some(hex_value(p[0])? * 16 + hex_value(p[1])?))
        .collect();
    readable(bytes?)
}

/// The text written backwards, ROT13-shifted, and with letters repeated 3+ times squeezed to one and to two
/// ("seeecret" -> "secret", "cooool" -> "col" and "cool"). Only versions that differ from the text.
pub fn rearranged(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut add = |t: String| {
        if t != text && !out.contains(&t) {
            out.push(t);
        }
    };
    add(text.chars().rev().collect());
    add(rot13(text));
    out.extend(squeezed(text).into_iter().filter(|t| t != text));
    out
}

/// ROT13: each English letter moved 13 places ("a" <-> "n").
pub fn rot13(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            'a'..='m' | 'A'..='M' => char::from(c as u8 + 13),
            'n'..='z' | 'N'..='Z' => char::from(c as u8 - 13),
            other => other,
        })
        .collect()
}

/// The text with letters repeated 3+ times squeezed to one and to two ("seeecret" -> "secret" and
/// "seecret"). Empty when nothing is stretched, so ordinary text costs nothing extra.
pub fn squeezed(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for keep in [1, 2] {
        let t = squeeze(text, keep);
        if t != text && !out.contains(&t) {
            out.push(t);
        }
    }
    out
}

/// Runs of the same letter 3 or more long cut down to `keep` letters.
fn squeeze(text: &str, keep: usize) -> String {
    let cs: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < cs.len() {
        let mut j = i;
        while j < cs.len() && cs[j] == cs[i] {
            j += 1;
        }
        let run = j - i;
        let n = if run >= 3 && cs[i].is_alphabetic() {
            keep
        } else {
            run
        };
        out.extend(std::iter::repeat_n(cs[i], n));
        i = j;
    }
    out
}
