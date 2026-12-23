// LEARNING COPY of core/src/decode.rs. Each "// ^" line explains the code line just above it.

//! Undo common ways of hiding text, so a banned phrase or an injection trick can't slip past
//! just by being encoded: %-escapes ("our%20secret"), HTML codes ("&#115;ecret"), \u escapes
//! ("secret"), base64 and hex. Each way gives one extra version of the text to check.
//!
//! The pure-Python engine does exactly the same (`_decoded` in origuard/__init__.py), so both
//! engines give the same answers.

/// Characters that take no space and can be slipped inside a word to break it up
/// (zero-width spaces and joiners, soft hyphen, direction marks, word joiner, byte-order mark).
pub fn is_invisible(c: char) -> bool {
// ^ Is this character invisible? (Some characters take up no space at all; tricksters hide them inside words.)
    matches!(c,
    // ^ True if c is one of the characters listed on the next two lines:
        '\u{ad}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
        // ^ soft hyphen, Mongolian vowel separator, zero-width spaces/joiners, and direction marks...
        | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
        // ^ ...word joiners, more direction marks, and the "byte-order mark".
}
// ^ End of this block.

/// The text without invisible characters.
pub fn strip_invisible(text: &str) -> std::borrow::Cow<'_, str> {
// ^ Remove invisible characters. Cow = "Clone on write": hand back the original text if nothing changes (no copy), or a new cleaned copy.
    if text.chars().any(is_invisible) {
    // ^ If the text has any invisible character...
        std::borrow::Cow::Owned(text.chars().filter(|&c| !is_invisible(c)).collect())
        // ^ ...make a new text without them (Owned = a fresh copy we own).
    } else {
    // ^ Otherwise (if the test above was false), do this instead:
        std::borrow::Cow::Borrowed(text)
        // ^ Otherwise hand back the original text, borrowed (no copying needed: faster).
    }
    // ^ End of this block.
}
// ^ End of this block.

/// Shortest base64 or hex run worth decoding (shorter ones are usually ordinary words or ids).
const MIN_ENCODED: usize = 16;
// ^ Encoded runs shorter than 16 characters are skipped (too likely to be a normal word or id).

/// Most layers of encoding undone ("base64 of base64" is two layers), and most versions kept.
const MAX_LAYERS: usize = 3;
// ^ Undo at most 3 layers of disguise (like opening at most 3 nested boxes).
const MAX_VERSIONS: usize = 16;
// ^ Keep at most 16 decoded versions (so a huge trick can't make us work forever).

/// Every decoded version of the text that differs from it, undoing up to three layers of encoding.
pub fn decoded(text: &str) -> Vec<String> {
// ^ Give back every decoded version of the text: like peeling an onion, layer by layer.
    let mut all: Vec<String> = Vec::new();
    // ^ All versions found so far.
    let mut layer = vec![text.to_string()];
    // ^ The current layer starts as just the text itself.
    for _ in 0..MAX_LAYERS {
    // ^ Repeat up to 3 times ("_" = we don't need the loop counter):
        let mut next = Vec::new();
        // ^ the versions found in this round
        for t in &layer {
        // ^ for each text in the current layer:
            for d in decoded_once(t) {
            // ^ for each way it can be decoded once:
                if d != text && !all.contains(&d) && all.len() < MAX_VERSIONS {
                // ^ if it's new, different from the original, and we have room...
                    all.push(d.clone());
                    // ^ ...remember it (a copy)...
                    next.push(d);
                    // ^ ...and peel it again next round.
                }
                // ^ End of this block.
            }
            // ^ End of this block.
        }
        // ^ End of this block.
        if next.is_empty() {
        // ^ Nothing new this round?
            break;
            // ^ Stop early.
        }
        // ^ End of this block.
        layer = next;
        // ^ The new versions become the next layer.
    }
    // ^ End of this block.
    all
    // ^ The answer: every version found.
}
// ^ End of this block.

/// One layer: each way of encoding undone once (at most one version per way).
fn decoded_once(text: &str) -> Vec<String> {
// ^ Try every decoder once on the text.
    let mut out = Vec::new();
    // ^ The results.
    let mut add = |t: Option<String>| {
    // ^ A helper (closure) that adds a result if there is one and it's new.
        if let Some(t) = t {
        // ^ If the decoder gave something...
            if t != text && !out.contains(&t) {
            // ^ ...and it differs from the text and isn't already in the list...
                out.push(t);
                // ^ ...add it.
            }
            // ^ End of this block.
        }
        // ^ End of this block.
    };
    // ^ End of this block.
    if text.contains('%') {
    // ^ Only if the text has a "%" (web encoding like %20)...
        add(percent(text));
        // ^ ...try the percent decoder.
    }
    // ^ End of this block.
    if text.contains('&') {
    // ^ Only if it has "&" (HTML codes like &amp;)...
        add(Some(html(text)));
        // ^ ...try the HTML decoder.
    }
    // ^ End of this block.
    if text.contains("\\u") || text.contains("\\U") {
    // ^ Only if it has \u or \U (written "\\u" here because a backslash must itself be escaped in Rust text)...
        add(Some(unicode_escapes(text)));
        // ^ ...try the unicode-escape decoder.
    }
    // ^ End of this block.
    add(runs(text, is_base64_char, base64));
    // ^ Try base64 on long runs of base64 letters.
    add(runs(text, |c| c.is_ascii_hexdigit(), hex));
    // ^ Try hex on long runs of hex digits (0-9, a-f).
    out
    // ^ The answer: the decoded versions.
}
// ^ End of this block.

/// Text is readable if it is all letters, numbers, punctuation and spaces (no control bytes).
fn readable(bytes: Vec<u8>) -> Option<String> {
// ^ Turn bytes into text, but only if it's readable (not binary rubbish).
    let text = String::from_utf8(bytes).ok()?;
    // ^ The bytes must be valid text (UTF-8), or give up.
    let ok = text
    // ^ Is every character fine?
        .chars()
        // ^ walk the characters...
        .all(|c| !c.is_control() || c == '\n' || c == '\r' || c == '\t');
        // ^ ...no control characters, except line breaks and tabs.
    (ok && !text.trim().is_empty()).then_some(text)
    // ^ Give back the text only if it's fine and not just spaces (then_some = Some(text) if true, else None).
}
// ^ End of this block.

fn hex_value(c: u8) -> Option<u8> {
// ^ One hex digit -> its value 0-15.
    match c {
    // ^ Which byte?
        b'0'..=b'9' => Some(c - b'0'),
        // ^ '0'-'9' -> 0-9
        b'a'..=b'f' => Some(c - b'a' + 10),
        // ^ 'a'-'f' -> 10-15
        b'A'..=b'F' => Some(c - b'A' + 10),
        // ^ 'A'-'F' -> 10-15
        _ => None,
        // ^ anything else isn't a hex digit
    }
    // ^ End of this block.
}
// ^ End of this block.

/// "%20" -> " ". None if nothing was decoded or the result isn't readable text.
fn percent(text: &str) -> Option<String> {
// ^ Undo web encoding: "%20" means the byte 0x20, a space.
    let b = text.as_bytes();
    // ^ The text as bytes.
    let mut out = Vec::with_capacity(b.len());
    // ^ The decoded bytes.
    let mut i = 0;
    // ^ Our position.
    let mut changed = false;
    // ^ Did we decode anything?
    while i < b.len() {
    // ^ Walk the bytes:
        if b[i] == b'%' && i + 2 < b.len() {
        // ^ a "%" with at least two more bytes after it...
            if let (Some(h), Some(l)) = (hex_value(b[i + 1]), hex_value(b[i + 2])) {
            // ^ ...and both are hex digits (h = high, l = low)...
                out.push(h * 16 + l);
                // ^ ...make one byte from them (h*16 + l)...
                i += 3;
                // ^ ...skip all three...
                changed = true;
                // ^ ...note that something changed...
                continue;
                // ^ ...and go on.
            }
            // ^ End of this block.
        }
        // ^ End of this block.
        out.push(b[i]);
        // ^ Otherwise copy the byte as it is.
        i += 1;
        // ^ Move on.
    }
    // ^ End of this block.
    if !changed {
    // ^ Nothing decoded?
        return None;
        // ^ Then there's no new version.
    }
    // ^ End of this block.
    String::from_utf8(out).ok()
    // ^ The decoded text, if it's valid text.
}
// ^ End of this block.

/// "&#115;" "&#x73;" "&amp;" -> the character. Unknown codes stay as they are.
fn html(text: &str) -> String {
// ^ Undo HTML codes: "&#115;" and "&#x73;" both mean "s", "&amp;" means "&".
    let mut out = String::with_capacity(text.len());
    // ^ The result.
    let mut rest = text;
    // ^ What's left to read.
    while let Some(at) = rest.find('&') {
    // ^ While another "&" is found:
        out.push_str(&rest[..at]);
        // ^ copy the text before it
        rest = &rest[at..];
        // ^ move to the "&"
        let end = rest[1..].find(';').map(|e| e + 1).filter(|&e| e <= 10);
        // ^ find the ";" that ends the code, within 10 characters
        let decoded = end.and_then(|e| {
        // ^ try to decode the code (if a ";" was found):
            let code = &rest[1..e];
            // ^ the code between "&" and ";"
            let c = if let Some(n) = code.strip_prefix("#x").or_else(|| code.strip_prefix("#X")) {
            // ^ "#x..." or "#X...": a hex number
                u32::from_str_radix(n, 16).ok().and_then(char::from_u32)
                // ^ read it as base 16 and turn it into a character
            } else if let Some(n) = code.strip_prefix('#') {
            // ^ "#...": a decimal number
                n.parse::<u32>().ok().and_then(char::from_u32)
                // ^ read it and turn it into a character
            } else {
            // ^ otherwise a named code:
                match code {
                // ^ which name?
                    "amp" => Some('&'),
                    // ^ &amp; is &
                    "lt" => Some('<'),
                    // ^ &lt; is <
                    "gt" => Some('>'),
                    // ^ &gt; is >
                    "quot" => Some('"'),
                    // ^ &quot; is "
                    "apos" => Some('\''),
                    // ^ &apos; is '
                    "nbsp" => Some(' '),
                    // ^ &nbsp; is a space
                    _ => None,
                    // ^ unknown name
                }
                // ^ End of this block.
            };
            // ^ End of this block.
            c.map(|c| (c, e + 1))
            // ^ give back the character and how many bytes the code used
        });
        // ^ End of this block.
        match decoded {
        // ^ Did it decode?
            Some((c, used)) => {
            // ^ yes:
                out.push(c);
                // ^ write the character
                rest = &rest[used..];
                // ^ skip the code
            }
            // ^ End of this block.
            None => {
            // ^ no:
                out.push('&');
                // ^ write the "&" as it is
                rest = &rest[1..];
                // ^ and move past it
            }
            // ^ End of this block.
        }
        // ^ End of this block.
    }
    // ^ End of this block.
    out.push_str(rest);
    // ^ Copy whatever is left after the last "&".
    out
    // ^ The answer.
}
// ^ End of this block.

/// "s" -> "s" (with surrogate pairs joined). Broken escapes stay as they are.
fn unicode_escapes(text: &str) -> String {
// ^ Undo "\u0073"-style escapes (\u + 4 hex digits = one character).
    let cs: Vec<char> = text.chars().collect();
    // ^ The text as a list of characters.
    let code_at = |i: usize| -> Option<u32> {
    // ^ A helper: is there a \uXXXX escape at position i? If so, give back its number.
        if i + 6 > cs.len() || cs[i] != '\\' || (cs[i + 1] != 'u' && cs[i + 1] != 'U') {
        // ^ not enough room, or not a backslash followed by u or U...
            return None;
            // ^ ...no escape here
        }
        // ^ End of this block.
        let digits: String = cs[i + 2..i + 6].iter().collect();
        // ^ the 4 characters after "\u"
        if !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        // ^ they must all be hex digits...
            return None;
            // ^ ...or no escape
        }
        // ^ End of this block.
        u32::from_str_radix(&digits, 16).ok()
        // ^ read them as a base-16 number
    };
    // ^ End of this block.
    let mut out = String::with_capacity(text.len());
    // ^ The result.
    let mut i = 0;
    // ^ Position.
    while i < cs.len() {
    // ^ Walk the characters:
        if let Some(hi) = code_at(i) {
        // ^ is there an escape here?
            if (0xd800..0xdc00).contains(&hi) {
            // ^ Is it the first half of a "surrogate pair"? (Emoji and rare characters are written as TWO escapes, like a two-part ticket.)
                if let Some(lo) = code_at(i + 6).filter(|lo| (0xdc00..0xe000).contains(lo)) {
                // ^ ...then the next escape must be a valid second half:
                    if let Some(c) = char::from_u32(0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00))
                    // ^ join the two halves into one character with this standard formula...
                    {
                    // ^ The steps for the line above start here.
                        out.push(c);
                        // ^ ...write it...
                        i += 12;
                        // ^ ...skip both escapes (12 characters)...
                        continue;
                        // ^ ...go on.
                    }
                    // ^ End of this block.
                }
                // ^ End of this block.
            } else if let Some(c) = char::from_u32(hi) {
            // ^ An ordinary escape: turn it into its character:
                out.push(c);
                // ^ write it
                i += 6;
                // ^ skip the 6 characters
                continue;
                // ^ go on
            }
            // ^ End of this block.
        }
        // ^ End of this block.
        out.push(cs[i]);
        // ^ Not an escape: copy the character.
        i += 1;
        // ^ Move on.
    }
    // ^ End of this block.
    out
    // ^ The answer.
}
// ^ End of this block.

/// Base64 letters. "=" padding is left out, so text glued on with "=" ("x=b3Vy...") doesn't spoil the run.
fn is_base64_char(c: char) -> bool {
// ^ Is this a base64 letter? (Base64 writes any data using 64 safe characters.)
    c.is_ascii_alphanumeric() || "+/-_".contains(c)
    // ^ letters, digits, + / - _
}
// ^ End of this block.

/// Replace each long run of `is_char` characters that `decode` turns into readable text.
/// None if no run was decoded.
fn runs(
// ^ Find long runs of one kind of character and try to decode each run.
    text: &str,
    // ^ the text
    is_char: fn(char) -> bool,
    // ^ a function that says which characters belong in a run
    decode: fn(&str) -> Option<String>,
    // ^ a function that decodes a run (or fails)
) -> Option<String> {
// ^ gives back the new text, or None if nothing was decoded
    let mut out = String::with_capacity(text.len());
    // ^ The result.
    let mut changed = false;
    // ^ Did anything decode?
    let mut start: Option<usize> = None;
    // ^ Where the current run started (none yet).
    let flush = |out: &mut String, run: &str, changed: &mut bool| match (run.len() >= MIN_ENCODED)
    // ^ A helper: finish a run. If it's long enough, try to decode it:
        .then(|| decode(run))
        // ^ (decode only if long enough...)
        .flatten()
        // ^ (...flatten turns "maybe maybe text" into "maybe text")
    {
    // ^ The steps for the line above start here.
        Some(d) => {
        // ^ decoded:
            out.push(' ');
            // ^ put a space before...
            out.push_str(&d);
            // ^ ...the decoded text...
            out.push(' ');
            // ^ ...and a space after (so it doesn't glue onto neighbouring words)
            *changed = true;
            // ^ note the change
        }
        // ^ End of this block.
        None => out.push_str(run),
        // ^ not decoded: copy the run as it was
    };
    // ^ End of this block.
    for (i, c) in text.char_indices() {
    // ^ For each character and its position:
        if is_char(c) {
        // ^ if it belongs in a run...
            start.get_or_insert(i);
            // ^ ...remember where the run started (only if not already in one)
        } else {
        // ^ otherwise:
            if let Some(s) = start.take() {
            // ^ if a run was going on (take = read it and clear it)...
                flush(&mut out, &text[s..i], &mut changed);
                // ^ ...finish it
            }
            // ^ End of this block.
            out.push(c);
            // ^ copy this character
        }
        // ^ End of this block.
    }
    // ^ End of this block.
    if let Some(s) = start {
    // ^ If the text ended during a run...
        flush(&mut out, &text[s..], &mut changed);
        // ^ ...finish that run too.
    }
    // ^ End of this block.
    changed.then_some(out)
    // ^ Give back the new text only if something changed.
}
// ^ End of this block.

/// Standard or URL-safe base64, padding optional.
fn base64(run: &str) -> Option<String> {
// ^ Decode base64: every 4 characters hold 3 bytes (6 bits each).
    let body = run.trim_end_matches('=');
    // ^ Drop "=" padding at the end.
    if body.contains('=') || body.len() % 4 == 1 {
    // ^ An "=" in the middle, or a length that can't be base64...
        return None;
        // ^ ...isn't base64.
    }
    // ^ End of this block.
    let mut bits: u32 = 0;
    // ^ A bit bucket: bits waiting to be turned into bytes.
    let mut count = 0;
    // ^ How many bits are in the bucket.
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    // ^ The decoded bytes (about 3/4 of the length).
    for c in body.bytes() {
    // ^ For each character:
        let v = match c {
        // ^ what 6-bit value is it?
            b'A'..=b'Z' => c - b'A',
            // ^ A-Z = 0-25
            b'a'..=b'z' => c - b'a' + 26,
            // ^ a-z = 26-51
            b'0'..=b'9' => c - b'0' + 52,
            // ^ 0-9 = 52-61
            b'+' | b'-' => 62,
            // ^ + or - = 62
            b'/' | b'_' => 63,
            // ^ / or _ = 63
            _ => return None,
            // ^ anything else: not base64
        };
        // ^ End of this block.
        bits = (bits << 6) | u32::from(v);
        // ^ Shift the bucket left by 6 and add the new 6 bits.
        count += 6;
        // ^ Now 6 more bits are in the bucket.
        if count >= 8 {
        // ^ Once there are 8 or more...
            count -= 8;
            // ^ ...take 8 out...
            out.push((bits >> count) as u8);
            // ^ ...as one byte...
            bits &= (1 << count) - 1;
            // ^ ...and keep only the leftover bits.
        }
        // ^ End of this block.
    }
    // ^ End of this block.
    readable(out)
    // ^ The bytes as text, if readable.
}
// ^ End of this block.

/// Pairs of hex digits, each one byte.
fn hex(run: &str) -> Option<String> {
// ^ Decode hex: every 2 hex digits make one byte ("41" = "A").
    if !run.len().is_multiple_of(2) {
    // ^ An odd number of digits...
        return None;
        // ^ ...can't be hex.
    }
    // ^ End of this block.
    let b = run.as_bytes();
    // ^ The text as bytes.
    let bytes: Option<Vec<u8>> = b
    // ^ Build the bytes:
        .chunks(2)
        // ^ take the digits two at a time,
        .map(|p| Some(hex_value(p[0])? * 16 + hex_value(p[1])?))
        // ^ turn each pair into one byte ("?" gives up if a digit is bad),
        .collect();
        // ^ gather (one bad pair makes the whole thing None).
    readable(bytes?)
    // ^ The bytes as text, if readable.
}
// ^ End of this block.

/// The text written backwards, ROT13-shifted, and with letters repeated 3+ times squeezed to one and to two
/// ("seeecret" -> "secret", "cooool" -> "col" and "cool"). Only versions that differ from the text.
pub fn rearranged(text: &str) -> Vec<String> {
// ^ Other versions of the text: backwards, ROT13, and with stretched letters squeezed.
    let mut out: Vec<String> = Vec::new();
    // ^ The results.
    let mut add = |t: String| {
    // ^ A helper: add a version if it's new and different.
        if t != text && !out.contains(&t) {
        // ^ (if different from the text and not already there...)
            out.push(t);
            // ^ (...add it)
        }
        // ^ End of this block.
    };
    // ^ End of this block.
    add(text.chars().rev().collect());
    // ^ Backwards.
    add(rot13(text));
    // ^ ROT13.
    out.extend(squeezed(text).into_iter().filter(|t| t != text));
    // ^ Squeezed versions (only ones that differ).
    out
    // ^ The answer.
}
// ^ End of this block.

/// ROT13: each English letter moved 13 places ("a" <-> "n").
pub fn rot13(text: &str) -> String {
// ^ ROT13 moves every letter 13 places along the alphabet. Doing it twice gives back the original.
    text.chars()
    // ^ Walk the characters:
        .map(|c| match c {
        // ^ for each one:
            'a'..='m' | 'A'..='M' => char::from(c as u8 + 13),
            // ^ a-m: move forward 13 (a -> n)
            'n'..='z' | 'N'..='Z' => char::from(c as u8 - 13),
            // ^ n-z: move back 13 (n -> a)
            other => other,
            // ^ anything else stays
        })
        // ^ End of this block.
        .collect()
        // ^ gather into text
}
// ^ End of this block.

/// The text with letters repeated 3+ times squeezed to one and to two ("seeecret" -> "secret" and
/// "seecret"). Empty when nothing is stretched, so ordinary text costs nothing extra.
pub fn squeezed(text: &str) -> Vec<String> {
// ^ Squeeze stretched letters, keeping 1 and keeping 2 ("seeecret" -> "secret" and "seecret").
    let mut out: Vec<String> = Vec::new();
    // ^ The results.
    for keep in [1, 2] {
    // ^ Once keeping 1, once keeping 2:
        let t = squeeze(text, keep);
        // ^ squeeze
        if t != text && !out.contains(&t) {
        // ^ if it changed and is new...
            out.push(t);
            // ^ ...add it
        }
        // ^ End of this block.
    }
    // ^ End of this block.
    out
    // ^ The answer (empty if nothing was stretched).
}
// ^ End of this block.

/// Runs of the same letter 3 or more long cut down to `keep` letters.
fn squeeze(text: &str, keep: usize) -> String {
// ^ Cut runs of 3+ of the same letter down to "keep" letters.
    let cs: Vec<char> = text.chars().collect();
    // ^ The text as characters.
    let mut out = String::with_capacity(text.len());
    // ^ The result.
    let mut i = 0;
    // ^ Position.
    while i < cs.len() {
    // ^ Walk the characters:
        let mut j = i;
        // ^ find where this run of the same character ends:
        while j < cs.len() && cs[j] == cs[i] {
        // ^ while the character is the same...
            j += 1;
            // ^ ...move on
        }
        // ^ End of this block.
        let run = j - i;
        // ^ how long the run is
        let n = if run >= 3 && cs[i].is_alphabetic() {
        // ^ if it's 3+ long and a letter...
            keep
            // ^ ...keep "keep" of them...
        } else {
        // ^ Otherwise (if the test above was false), do this instead:
            run
            // ^ ...otherwise keep them all
        };
        // ^ End of this block.
        out.extend(std::iter::repeat_n(cs[i], n));
        // ^ write the character n times
        i = j;
        // ^ jump to the next run
    }
    // ^ End of this block.
    out
    // ^ The answer.
}
// ^ End of this block.

/// Versions of `text` that a meaning model can read more easily, for the paid meaning check: the text itself
/// first, then with hidden characters removed, lookalike letters and digits-for-letters made plain (only
/// when the text is mostly Latin letters, so real Russian or Greek text is left alone), letters spaced out
/// one by one joined again, and every decoded layer (base64, hex and so on) treated the same way.
/// Never more than 8 versions.
pub fn readable_variants(text: &str) -> Vec<String> {
// ^ Versions of the text made easier for the paid meaning model to read (at most 8).
    let mut out = vec![text.to_string()];
    // ^ Start with the text itself.
    let mut add = |t: String| {
    // ^ A helper: add a version if there's room, it isn't blank, and it's new.
        if out.len() < 8 && !t.trim().is_empty() && !out.contains(&t) {
        // ^ (the checks)
            out.push(t);
            // ^ (add it)
        }
        // ^ End of this block.
    };
    // ^ End of this block.
    add(model_readable(text));
    // ^ The text made readable.
    for d in decoded(text) {
    // ^ For each decoded version...
        add(model_readable(&d));
        // ^ ...made readable too.
    }
    // ^ End of this block.
    out
    // ^ The answer.
}
// ^ End of this block.

fn model_readable(text: &str) -> String {
// ^ Make text plainer for a meaning model.
    let visible: String = text.chars().filter(|&c| !is_invisible(c)).collect();
    // ^ Remove invisible characters.
    let letters = visible.chars().filter(|c| c.is_alphabetic()).count();
    // ^ Count all letters.
    let latin = visible.chars().filter(|c| c.is_ascii_alphabetic()).count();
    // ^ Count plain English letters.
    let lookalikes = visible
    // ^ Count lookalike letters (non-English letters that fold into English ones):
        .chars()
        // ^ walk the characters,
        .filter(|&c| c.is_alphabetic() && !c.is_ascii() && crate::fold(&c.to_string()).is_ascii())
        // ^ keep letters that are not plain English but fold into plain English,
        .count();
        // ^ count them.
    // mostly Latin (counting lookalikes as Latin): make lookalikes and digits-for-letters plain
    let folded = if letters > 0 && (latin + lookalikes) * 10 >= letters * 6 {
    // ^ If most letters (60% or more) are English or lookalikes...
        unleet_in_words(&crate::fold(&visible))
        // ^ ...fold lookalikes and undo number swaps inside words...
    } else {
    // ^ Otherwise (if the test above was false), do this instead:
        visible
        // ^ ...otherwise leave it (real Russian or Greek text must stay as it is).
    };
    // ^ End of this block.
    join_spaced_letters(&folded)
    // ^ Finally join spaced-out letters.
}
// ^ End of this block.

/// "d1sr3g4rd" -> "disregard": a digit next to a letter on either side becomes the letter it stands for.
/// Numbers on their own ("3 March", "2027") are left as they are.
fn unleet_in_words(text: &str) -> String {
// ^ Undo number swaps only when a digit touches a letter ("d1sr3g4rd"), so real numbers stay.
    let chars: Vec<char> = text.chars().collect();
    // ^ The text as characters.
    let mut out = String::with_capacity(text.len());
    // ^ The result.
    for (i, &c) in chars.iter().enumerate() {
    // ^ For each character:
        let near_letter = |j: Option<usize>| {
        // ^ a helper: is there a letter at position j (if j exists)?
            j.and_then(|j| chars.get(j))
            // ^ (look it up safely)
                .is_some_and(|n| n.is_alphabetic())
                // ^ (is it a letter?)
        };
        // ^ End of this block.
        if c.is_ascii_digit() && (near_letter(i.checked_sub(1)) || near_letter(Some(i + 1))) {
        // ^ a digit with a letter just before or just after it...
            out.push_str(&crate::unleet(&c.to_string()));
            // ^ ...becomes the letter it stands for
        } else {
        // ^ Otherwise (if the test above was false), do this instead:
            out.push(c);
            // ^ otherwise copy it
        }
        // ^ End of this block.
    }
    // ^ End of this block.
    out
    // ^ The answer.
}
// ^ End of this block.

/// "d i s r e g a r d  w h a t" -> "disregard what": runs of four or more single letters split by single
/// spaces are joined; two or more spaces in a row count as the gap between words.
fn join_spaced_letters(text: &str) -> String {
// ^ Join "d i s r e g a r d" back into "disregard".
    let mut out: Vec<String> = Vec::new();
    // ^ The result pieces.
    for chunk in text.split("  ") {
    // ^ Two spaces in a row mark a real gap between words: cut there first.
        let tokens: Vec<&str> = chunk.split(' ').collect();
        // ^ cut the chunk at single spaces
        let mut words: Vec<String> = Vec::new();
        // ^ the words for this chunk
        let mut run = String::new();
        // ^ a run of single letters being collected
        let mut run_len = 0;
        // ^ how many letters are in the run
        let flush = |run: &mut String, run_len: &mut usize, words: &mut Vec<String>| {
        // ^ a helper: finish a run
            if *run_len >= 4 {
            // ^ 4 or more letters...
                words.push(std::mem::take(run));
                // ^ ...become one word
            } else {
            // ^ Otherwise (if the test above was false), do this instead:
                words.extend(run.chars().map(|c| c.to_string()));
                // ^ fewer: keep them as separate letters (so "a b c" isn't joined by mistake)
                run.clear();
                // ^ empty the run
            }
            // ^ End of this block.
            *run_len = 0;
            // ^ reset the count
        };
        // ^ End of this block.
        for t in tokens {
        // ^ For each piece:
            if t.chars().count() == 1 {
            // ^ a single letter...
                run.push_str(t);
                // ^ ...joins the run
                run_len += 1;
                // ^ count it
            } else {
            // ^ Otherwise (if the test above was false), do this instead:
                flush(&mut run, &mut run_len, &mut words);
                // ^ a longer piece: finish the run...
                words.push(t.to_string());
                // ^ ...and add the piece
            }
            // ^ End of this block.
        }
        // ^ End of this block.
        flush(&mut run, &mut run_len, &mut words);
        // ^ Finish the last run.
        out.push(words.join(" "));
        // ^ Glue this chunk's words with spaces.
    }
    // ^ End of this block.
    out.retain(|w| !w.is_empty());
    // ^ Drop empty pieces.
    out.join(" ")
    // ^ Glue everything with single spaces.
}
// ^ End of this block.
