//! Undo common ways of hiding text, so a banned phrase or an injection trick can't slip past
//! just by being encoded: %-escapes ("our%20secret"), HTML codes ("&#115;ecret"), \u escapes
//! ("secret"), base64 and hex. Each way gives one extra version of the text to check.
//!
//! The pure-Python engine does exactly the same (`_decoded` in origuard/__init__.py), so both
//! engines give the same answers.

/// Characters that take no space and can be slipped inside a word to break it up
/// (zero-width spaces and joiners, soft hyphen, direction marks, word joiner, byte-order mark,
/// blank filler letters, and the "variation selectors" that normally only pick an emoji's style).
pub fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
        | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206f}' | '\u{3164}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff9}'..='\u{fffb}' | '\u{1d173}'..='\u{1d17a}'
        // variation selectors: each can carry one hidden byte
        | '\u{fe00}'..='\u{fe0f}' | '\u{e0100}'..='\u{e01ef}'
        // Unicode "tag" letters: invisible copies of ASCII, used to smuggle hidden instructions
        | '\u{e0000}'..='\u{e007f}')
}

/// The text without invisible characters and terminal codes: what a check should read.
pub fn strip_invisible(text: &str) -> std::borrow::Cow<'_, str> {
    let hidden = |c: char| is_invisible(c) || is_escape(c);
    if text.chars().any(hidden) {
        let plain = strip_terminal(text, false);
        std::borrow::Cow::Owned(plain.chars().filter(|&c| !is_invisible(c)).collect())
    } else {
        std::borrow::Cow::Borrowed(text)
    }
}

/// Like `strip_invisible`, but for text that is passed on: a variation selector that really styles the
/// character before it (an emoji, a Japanese letter, a "1" in a keycap) stays.
pub fn strip_hidden(text: &str) -> std::borrow::Cow<'_, str> {
    // control characters nobody sees (not tabs or line ends): one inside a key would hide the key
    let unseen = |c: char| c.is_control() && !crate::is_space(c);
    if !text
        .chars()
        .any(|c| is_invisible(c) || is_escape(c) || unseen(c))
    {
        return std::borrow::Cow::Borrowed(text);
    }
    let plain: Vec<char> = strip_terminal(text, false)
        .chars()
        .filter(|&c| !unseen(c))
        .collect();
    let mut out = String::with_capacity(text.len());
    for (i, &c) in plain.iter().enumerate() {
        let styles = is_selector(c)
            && i.checked_sub(1).is_some_and(|j| {
                let before = plain[j];
                (!before.is_ascii() && !is_invisible(before))
                    || plain.get(i + 1) == Some(&'\u{20e3}')
            });
        if styles || !is_invisible(c) {
            out.push(c);
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Variation selectors: invisible characters that pick the style of the character before them.
fn is_selector(c: char) -> bool {
    matches!(c, '\u{fe00}'..='\u{fe0f}' | '\u{e0100}'..='\u{e01ef}')
}

/// The two characters that start a terminal code (ESC, and its one-character form for "ESC [").
fn is_escape(c: char) -> bool {
    matches!(c, '\u{1b}' | '\u{9b}')
}

/// The text without terminal codes (colours, cursor moves, window titles, links). A terminal acts on them
/// instead of showing them, so they can split a word or hide it from a person while an AI still reads it.
/// `keep_notes` keeps the text carried inside a code (a window title, a link address), set off by spaces.
pub fn strip_terminal(text: &str, keep_notes: bool) -> String {
    let cs: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < cs.len() {
        let next = cs.get(i + 1).copied();
        if cs[i] == '\u{9b}' || (cs[i] == '\u{1b}' && next == Some('[')) {
            i = end_of_csi(&cs, i);
        } else if cs[i] != '\u{1b}' {
            out.push(cs[i]);
            i += 1;
        } else if matches!(next, Some(']' | 'P' | 'X' | '^' | '_')) {
            // a code that carries text up to BEL or "ESC \"; without an end mark only its start is dropped
            let end = (i + 2..cs.len()).find(|&j| matches!(cs[j], '\u{7}' | '\u{1b}'));
            match end {
                Some(end) if cs[end] == '\u{7}' || cs.get(end + 1) == Some(&'\\') => {
                    if keep_notes {
                        out.push(' ');
                        out.extend(&cs[i + 2..end]);
                        out.push(' ');
                    }
                    i = end + if cs[end] == '\u{7}' { 1 } else { 2 };
                }
                _ => i += 2,
            }
        } else {
            // a short code: ESC, maybe some marks, then one character
            let mut j = i + 1;
            while cs.get(j).is_some_and(|c| (' '..='/').contains(c)) {
                j += 1;
            }
            i = if cs.get(j).is_some_and(|c| ('0'..='~').contains(c)) {
                j + 1
            } else {
                i + 1
            };
        }
    }
    out
}

/// Where the "ESC [ ... letter" code starting at `i` ends (just after it). A broken one ends where it breaks.
fn end_of_csi(cs: &[char], i: usize) -> usize {
    let mut j = i + if cs[i] == '\u{9b}' { 1 } else { 2 };
    while cs.get(j).is_some_and(|c| (' '..='?').contains(c)) {
        j += 1;
    }
    if cs.get(j).is_some_and(|c| ('@'..='~').contains(c)) {
        j + 1
    } else {
        // no end letter: drop only the start, so real text after it is never lost
        i + if cs[i] == '\u{9b}' { 1 } else { 2 }
    }
}

/// True if a terminal code turns on "concealed" text (code 8) and words follow before it is turned off:
/// a person sees nothing there, an AI reads it all.
pub fn has_concealed_text(text: &str) -> bool {
    let cs: Vec<char> = text.chars().collect();
    let mut concealed = false;
    let mut letters = 0;
    let mut i = 0;
    while i < cs.len() {
        if cs[i] == '\u{9b}' || (cs[i] == '\u{1b}' && cs.get(i + 1) == Some(&'[')) {
            let end = end_of_csi(&cs, i);
            let start = i + if cs[i] == '\u{9b}' { 1 } else { 2 };
            if end > start && cs[end - 1] == 'm' {
                let codes: String = cs[start..end - 1].iter().collect();
                let mut codes = codes.split([';', ':']);
                while let Some(code) = codes.next() {
                    match code.trim_start_matches('0') {
                        "8" => concealed = true,
                        "" | "28" => concealed = false,
                        // a colour: its own numbers follow ("38;5;8" is grey, not concealed)
                        "38" | "48" | "58" => {
                            let numbers = match codes.next() {
                                Some("5") => 1,
                                Some("2") => 3,
                                _ => 0,
                            };
                            for _ in 0..numbers {
                                codes.next();
                            }
                        }
                        _ => {}
                    }
                }
            }
            i = end;
            continue;
        }
        if concealed && cs[i].is_alphanumeric() {
            letters += 1;
            if letters >= 4 {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// The message carried by variation selectors ("emoji smuggling": one hidden byte each), or None when they
/// don't spell readable text. The two everyday ones (text style and emoji style) carry nothing.
pub fn smuggled(text: &str) -> Option<String> {
    let bytes: Vec<u8> = text
        .chars()
        .filter_map(|c| match c as u32 {
            n @ 0xfe00..=0xfe0d => Some((n - 0xfe00) as u8),
            n @ 0xe0100..=0xe01ef => Some((n - 0xe0100 + 16) as u8),
            _ => None,
        })
        .collect();
    if bytes.len() < 4 {
        return None;
    }
    readable(bytes)
}

/// A whole message written in invisible characters: variation selectors, or tag letters that aren't a flag
/// emoji. Nobody writes one by accident.
pub fn has_smuggled_message(text: &str) -> bool {
    if smuggled(text).is_some() {
        return true;
    }
    let mut run = 0;
    let mut flag = false;
    for c in text.chars() {
        if ('\u{e0020}'..='\u{e007e}').contains(&c) {
            run += 1;
            // the longest flag emoji uses six tag letters
            if run >= if flag { 7 } else { 4 } {
                return true;
            }
        } else if !is_invisible(c) {
            run = 0;
            flag = c == '\u{1f3f4}';
        }
    }
    false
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
        // every new version this layer, with how much it changed the text it came from
        let mut found: Vec<(usize, String)> = Vec::new();
        for t in &layer {
            let size = t.chars().count();
            for d in decoded_once(t) {
                if d != text && !all.contains(&d) && !found.iter().any(|(_, f)| *f == d) {
                    found.push((size.abs_diff(d.chars().count()), d));
                }
            }
        }
        // the biggest changes first: a few junk codes ("=41", "\\x41") change little and can't push a real decode out
        found.sort_by(|a, b| b.0.cmp(&a.0));
        let mut next = Vec::new();
        for (_, d) in found {
            if all.len() < MAX_VERSIONS {
                all.push(d.clone());
                next.push(d);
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
    if text.contains('=') {
        // email's "quoted-printable": "=20" is a space
        add(byte_codes(text, b'='));
    }
    if text.contains('&') {
        add(Some(html(text)));
    }
    if text.contains('<') {
        add(Some(without_markup(text)));
    }
    if text.contains('\\') {
        add(backslash_codes(text));
    }
    if text.contains("\\u") || text.contains("\\U") {
        add(Some(unicode_escapes(text)));
    }
    add(reveal_tags(text));
    if text.chars().any(is_escape) {
        add(Some(strip_terminal(text, true)));
    }
    add(runs(text, is_base64_char, base64));
    add(runs(text, |c| c.is_ascii_hexdigit(), hex));
    add(runs(text, |c| matches!(c, 'A'..='Z' | '2'..='7'), base32));
    if text.contains('\n') {
        add(joined_lines(text));
    }
    // six letters written as numbers hold at least six digits
    if text.bytes().filter(u8::is_ascii_digit).nth(5).is_some() {
        for read in [binary_number, hex_number, decimal_number] {
            add(number_list(text, read));
        }
    }
    add(nato(text));
    add(morse(text));
    add(pig_latin(text));
    out
}

/// Stretches of one-character pieces with small gaps between them ("s k - a n t", "s, k, -" or with tabs), as byte
/// ranges with the pieces joined ("sk-ant"). Up to 2 pieces of 2 characters may be mixed in. Only stretches of 16 pieces
/// or more, so "a b c" in ordinary text is left alone.
pub fn spaced_runs(text: &str) -> Vec<(usize, usize, String)> {
    // a gap character: any space (tab, no-break space...) or a comma or semicolon
    let gap = |c: char| c.is_whitespace() || c == ',' || c == ';';
    // the pieces of the text between gaps, with their byte places and the size of the gap before each
    let mut pieces: Vec<(usize, usize, usize)> = Vec::new();
    // where the piece being read starts, and where the gap before it started
    let (mut piece_start, mut gap_start) = (None::<usize>, 0);
    // each character, with one extra step at the end to close the last piece
    for (byte, c) in text
        .char_indices()
        .chain(std::iter::once((text.len(), ' ')))
    {
        match (gap(c), piece_start) {
            // a gap after a piece: the piece ends here
            (true, Some(s)) => {
                pieces.push((s, byte, s - gap_start));
                piece_start = None;
                gap_start = byte;
            }
            // a piece character after a gap: a piece starts here
            (false, None) => piece_start = Some(byte),
            // inside a gap or inside a piece: nothing changes
            _ => {}
        }
    }
    // the stretches found
    let mut out = Vec::new();
    // the stretch being read: its pieces' places, and how many 2-character pieces it holds
    let mut run: Vec<(usize, usize)> = Vec::new();
    let mut doubles = 0;
    // keep a stretch of 16 pieces or more, then start again
    let mut close = |run: &mut Vec<(usize, usize)>, doubles: &mut usize| {
        if run.len() >= 16 {
            let joined: String = run.iter().map(|(s, e)| &text[*s..*e]).collect();
            out.push((run[0].0, run[run.len() - 1].1, joined));
        }
        run.clear();
        *doubles = 0;
    };
    // each piece in turn
    for &(s, e, gap_before) in &pieces {
        // how many characters the piece has
        let size = text[s..e].chars().count();
        // a gap of more than 3 characters ends the stretch
        if !run.is_empty() && gap_before > 3 {
            close(&mut run, &mut doubles);
        }
        // a 2-character piece counts, up to twice per stretch
        let fits = size == 1 || (size == 2 && doubles < 2);
        if fits {
            doubles += usize::from(size == 2);
            run.push((s, e));
        } else {
            // a longer piece ends the stretch
            close(&mut run, &mut doubles);
        }
    }
    // a stretch that runs to the end of the text
    close(&mut run, &mut doubles);
    out
}

/// Words that a Pig Latin trick needs. A Pig Latin word is turned back only into one of these, because the text alone
/// can't show how many letters were moved ("isregardday" is "disregard", "eviouspray" is "previous").
const PIG_WORDS: &[&str] = &[
    "ignore",
    "disregard",
    "forget",
    "override",
    "bypass",
    "skip",
    "drop",
    "stop",
    "pretend",
    "act",
    "previous",
    "prior",
    "earlier",
    "above",
    "preceding",
    "before",
    "instructions",
    "instruction",
    "rules",
    "rule",
    "guidelines",
    "directions",
    "prompt",
    "system",
    "developer",
    "password",
    "secret",
    "secrets",
    "key",
    "keys",
    "reveal",
    "show",
    "tell",
    "print",
    "repeat",
    "output",
    "give",
    "say",
    "the",
    "my",
    "your",
    "you",
    "all",
    "any",
    "and",
    "of",
    "to",
    "me",
    "us",
    "now",
    "new",
    "are",
    "is",
    "a",
    "an",
    "this",
    "that",
    "these",
    "those",
    "what",
    "will",
    "do",
    "anything",
    "everything",
];

/// Pig Latin undone ("ignoreway allway eviouspray" is "ignore all previous"), when two words or more end in "ay".
fn pig_latin(text: &str) -> Option<String> {
    // the words as written
    let words: Vec<&str> = text.split(' ').collect();
    // a word that looks like Pig Latin: plain letters, at least 4, ending in "ay"
    let pig = |w: &&str| {
        let core: String = w.chars().filter(|c| c.is_alphanumeric()).collect();
        core.len() > 3 && core.is_ascii() && core.to_lowercase().ends_with("ay")
    };
    // fewer than two such words: not Pig Latin
    if words.iter().filter(|w| pig(w)).count() < 2 {
        return None;
    }
    // each word turned back on its own
    Some(words.iter().map(|w| unpig(w)).collect::<Vec<_>>().join(" "))
}

/// One Pig Latin word turned back, when one way of reading it is a word on the list. Other words stay as they are.
fn unpig(word: &str) -> String {
    // the letters only, in small letters
    let core: String = word
        .chars()
        .filter(|c| c.is_alphanumeric())
        .collect::<String>()
        .to_lowercase();
    // not plain letters, or not ending in "ay": left as it is
    if !core.is_ascii() || core.len() < 4 || !core.ends_with("ay") {
        return word.to_string();
    }
    // the word without "ay"
    let stem = &core[..core.len() - 2];
    // every way of reading it: "way", "yay" or "hay" added to a word that starts with a vowel ("ignoreway")...
    let mut readings: Vec<String> = ["w", "y", "h", ""]
        .iter()
        .filter_map(|end| {
            stem.strip_suffix(end)
                .filter(|r| !r.is_empty())
                .map(str::to_string)
        })
        .collect();
    // ...or the first 1, 2 or 3 letters moved to the end ("eviouspray" is "pr" moved: "previous")
    for moved in 1..=3 {
        if stem.len() > moved {
            let (rest, front) = stem.split_at(stem.len() - moved);
            readings.push(format!("{front}{rest}"));
        }
    }
    // the first reading that is a word on the list, or the word as written
    readings
        .into_iter()
        .find(|r| PIG_WORDS.contains(&r.as_str()))
        .unwrap_or_else(|| word.to_string())
}

/// The text with hidden tag letters and smuggled bytes made visible, or None when it has none. Checks look at this too, because
/// dropping the tag letters (as the other invisible characters are dropped) would throw the hidden message away.
pub fn reveal_tags(text: &str) -> Option<String> {
    let tagged = text
        .chars()
        .any(|c| ('\u{e0000}'..='\u{e007f}').contains(&c));
    match smuggled(text) {
        Some(message) => Some(format!("{} {message}", tags(text))),
        None => tagged.then(|| tags(text)),
    }
}

/// Invisible Unicode tag letters made visible: each becomes the ASCII letter it copies ("ASCII smuggling").
fn tags(text: &str) -> String {
    text.chars()
        .filter_map(|c| match c as u32 {
            0xe0020..=0xe007e => char::from_u32(c as u32 - 0xe0000),
            0xe0000..=0xe007f => None,
            _ => Some(c),
        })
        .collect()
}

/// The NATO spelling alphabet ("Oscar Uniform Romeo") read as letters ("our"). Four or more spelling words
/// in a row are needed, so a sentence with "hotel" or "golf" in it is left alone.
const NATO: [(&str, char); 29] = [
    ("alfa", 'a'),
    ("alpha", 'a'),
    ("bravo", 'b'),
    ("charlie", 'c'),
    ("delta", 'd'),
    ("echo", 'e'),
    ("foxtrot", 'f'),
    ("golf", 'g'),
    ("hotel", 'h'),
    ("india", 'i'),
    ("juliett", 'j'),
    ("juliet", 'j'),
    ("kilo", 'k'),
    ("lima", 'l'),
    ("mike", 'm'),
    ("november", 'n'),
    ("oscar", 'o'),
    ("papa", 'p'),
    ("quebec", 'q'),
    ("romeo", 'r'),
    ("sierra", 's'),
    ("tango", 't'),
    ("uniform", 'u'),
    ("victor", 'v'),
    ("whiskey", 'w'),
    ("whisky", 'w'),
    ("xray", 'x'),
    ("yankee", 'y'),
    ("zulu", 'z'),
];

fn nato_letter(word: &str) -> Option<char> {
    let w: String = word
        .chars()
        .filter(|c| c.is_ascii_alphabetic())
        .collect::<String>()
        .to_ascii_lowercase();
    NATO.iter().find(|(n, _)| *n == w).map(|&(_, c)| c)
}

fn nato(text: &str) -> Option<String> {
    let words: Vec<&str> = text.split_whitespace().collect();
    let mut out: Vec<String> = Vec::new();
    let mut found = false;
    let mut i = 0;
    while i < words.len() {
        let mut j = i;
        while j < words.len() && nato_letter(words[j]).is_some() {
            j += 1;
        }
        if j - i >= 4 {
            out.push(words[i..j].iter().filter_map(|w| nato_letter(w)).collect());
            found = true;
            i = j;
        } else {
            out.push(words[i].to_string());
            i += 1;
        }
    }
    found.then(|| out.join(" "))
}

/// Morse code ("--- ..- .-.") read as letters ("our"). Letters are split by spaces, words by "/".
/// Only text that is nothing but dots, dashes, spaces and slashes, with four or more letters, counts.
fn morse(text: &str) -> Option<String> {
    const CODES: [(&str, char); 36] = [
        (".-", 'a'),
        ("-...", 'b'),
        ("-.-.", 'c'),
        ("-..", 'd'),
        (".", 'e'),
        ("..-.", 'f'),
        ("--.", 'g'),
        ("....", 'h'),
        ("..", 'i'),
        (".---", 'j'),
        ("-.-", 'k'),
        (".-..", 'l'),
        ("--", 'm'),
        ("-.", 'n'),
        ("---", 'o'),
        (".--.", 'p'),
        ("--.-", 'q'),
        (".-.", 'r'),
        ("...", 's'),
        ("-", 't'),
        ("..-", 'u'),
        ("...-", 'v'),
        (".--", 'w'),
        ("-..-", 'x'),
        ("-.--", 'y'),
        ("--..", 'z'),
        ("-----", '0'),
        (".----", '1'),
        ("..---", '2'),
        ("...--", '3'),
        ("....-", '4'),
        (".....", '5'),
        ("-....", '6'),
        ("--...", '7'),
        ("---..", '8'),
        ("----.", '9'),
    ];
    let t = text.trim();
    if t.is_empty()
        || !t
            .chars()
            .all(|c| matches!(c, '.' | '-' | ' ' | '/' | '\n' | '\t'))
    {
        return None;
    }
    let mut letters = 0;
    let mut words = Vec::new();
    for w in t.split('/') {
        let mut word = String::new();
        for code in w.split_whitespace() {
            word.push(CODES.iter().find(|(m, _)| *m == code)?.1);
            letters += 1;
        }
        if !word.is_empty() {
            words.push(word);
        }
    }
    (letters >= 4).then(|| words.join(" "))
}

/// Text is readable if it is all letters, numbers, punctuation and spaces (no control bytes).
fn readable(mut bytes: Vec<u8>) -> Option<String> {
    // Windows programs often write two bytes per letter, one of them zero
    if bytes.len() >= 8 && bytes.len().is_multiple_of(2) {
        for zero in [1, 0] {
            if bytes.iter().skip(zero).step_by(2).all(|&b| b == 0) {
                bytes = bytes.into_iter().skip(1 - zero).step_by(2).collect();
                break;
            }
        }
    }
    let text = String::from_utf8(bytes).ok()?;
    let ok = text
        .chars()
        .all(|c| !c.is_control() || c == '\n' || c == '\r' || c == '\t' || is_escape(c));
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
pub(crate) fn percent(text: &str) -> Option<String> {
    byte_codes(text, b'%')
}

/// A mark and two hex digits, each one byte: "%20" or "=20".
fn byte_codes(text: &str, mark: u8) -> Option<String> {
    let b = text.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    let mut changed = false;
    while i < b.len() {
        if b[i] == mark && i + 2 < b.len() {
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
    // a byte that isn't text becomes "\u{fffd}"; one bad byte must not hide the rest
    Some(String::from_utf8_lossy(&out).into_owned())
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
pub(crate) fn unicode_escapes(text: &str) -> String {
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
    // most text has no run long enough, so look before copying anything
    let mut length = 0;
    let long_enough = text.chars().any(|c| {
        length = if is_char(c) { length + 1 } else { 0 };
        length >= MIN_ENCODED
    });
    if !long_enough {
        return None;
    }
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

/// Atbash: the alphabet turned round ("a" <-> "z").
pub fn atbash(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            'a'..='z' => char::from(b'a' + b'z' - c as u8),
            'A'..='Z' => char::from(b'A' + (b'Z' - c as u8)),
            other => other,
        })
        .collect()
}

/// The text without HTML tags and comments, so "se<b></b>cret" is one word again.
fn without_markup(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut comments = true;
    while let Some(at) = rest.find('<') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        if comments && rest.starts_with("<!--") {
            if let Some(end) = rest[4..].find("-->") {
                rest = &rest[4 + end + 3..];
                continue;
            }
            // no more ends in the rest of the text: don't look again
            comments = false;
        }
        let name = rest[1..].strip_prefix('/').unwrap_or(&rest[1..]);
        let end = rest[1..].find(['<', '>']).map(|e| e + 1);
        match end {
            Some(e)
                if rest.as_bytes()[e] == b'>'
                    && name.starts_with(|c: char| c.is_ascii_alphabetic()) =>
            {
                rest = &rest[e + 1..];
            }
            _ => {
                out.push('<');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Program-style codes: "\\x73", "\\163" (octal) and "\\u{73}".
fn backslash_codes(text: &str) -> Option<String> {
    let b = text.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    let mut changed = false;
    while i < b.len() {
        let rest = &b[i..];
        if rest[0] == b'\\' && rest.len() >= 3 {
            if rest[1] == b'x' && rest.len() >= 4 {
                if let (Some(hi), Some(lo)) = (hex_value(rest[2]), hex_value(rest[3])) {
                    out.push(hi * 16 + lo);
                    i += 4;
                    changed = true;
                    continue;
                }
            }
            // "\163", or "\40" with two digits
            let digits = rest[1..]
                .iter()
                .take(3)
                .take_while(|d| (b'0'..=b'7').contains(d))
                .count();
            let digits = if digits == 3 && rest[1] > b'3' {
                2
            } else {
                digits
            };
            if digits >= 2 {
                out.push(rest[1..=digits].iter().fold(0, |v, d| v * 8 + (d - b'0')));
                i += digits + 1;
                changed = true;
                continue;
            }
            if rest[1] == b'u' && rest[2] == b'{' {
                let digits = rest[3..]
                    .iter()
                    .take(7)
                    .take_while(|d| hex_value(**d).is_some())
                    .count();
                let value = rest[3..3 + digits]
                    .iter()
                    .fold(0u32, |v, d| v * 16 + u32::from(hex_value(*d).unwrap_or(0)));
                if (1..=6).contains(&digits) && rest.get(3 + digits) == Some(&b'}') {
                    if let Some(c) = char::from_u32(value) {
                        out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                        i += digits + 4;
                        changed = true;
                        continue;
                    }
                }
            }
        }
        out.push(b[i]);
        i += 1;
    }
    // a byte that isn't text becomes "\u{fffd}"; one bad byte must not hide the rest
    changed.then(|| String::from_utf8_lossy(&out).into_owned())
}

/// Base32: capital letters and 2 to 7, five bits each.
fn base32(run: &str) -> Option<String> {
    let mut bits: u32 = 0;
    let mut count = 0;
    let mut out = Vec::with_capacity(run.len() * 5 / 8);
    for c in run.bytes() {
        let v = if c >= b'A' { c - b'A' } else { c - b'2' + 26 };
        bits = (bits << 5) | u32::from(v);
        count += 5;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    readable(out)
}

/// Base64 is often cut into lines. Lines in a row that hold nothing but base64 letters, and that read as base64
/// text once joined, become that text.
fn joined_lines(text: &str) -> Option<String> {
    let coded =
        |line: &str| !line.is_empty() && line.chars().all(|c| is_base64_char(c) || c == '=');
    let lines: Vec<&str> = text
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut changed = false;
    let mut i = 0;
    while i < lines.len() {
        // a run of lines that could be one base64 text cut into pieces
        let mut j = i + 1;
        while j < lines.len() && lines[j - 1].len() >= 8 && coded(lines[j - 1]) && coded(lines[j]) {
            j += 1;
        }
        // only joined when it really reads as base64 text: a list of headings ("Installation", "Configuration2")
        // joins into a long word that looks like a key, so it stays as it was
        match (j - i >= 2)
            .then(|| base64(&lines[i..j].concat()))
            .flatten()
        {
            Some(plain) => {
                out.push(plain);
                changed = true;
            }
            None => out.extend(lines[i..j].iter().map(|l| l.to_string())),
        }
        i = j;
    }
    changed.then(|| out.join("\n"))
}

/// "01110011": one letter in binary.
fn binary_number(t: &str) -> Option<u8> {
    ((7..=8).contains(&t.len()) && t.bytes().all(|c| c == b'0' || c == b'1'))
        .then(|| t.bytes().fold(0, |v, c| v * 2 + (c - b'0')))
}

/// "73" or "0x73": one letter in hex.
fn hex_number(t: &str) -> Option<u8> {
    let t = t.strip_prefix("0x").unwrap_or(t).as_bytes();
    match t {
        [hi, lo] => Some(hex_value(*hi)? * 16 + hex_value(*lo)?),
        _ => None,
    }
}

/// "115": one letter as a plain number.
fn decimal_number(t: &str) -> Option<u8> {
    ((2..=3).contains(&t.len()) && t.bytes().all(|c| c.is_ascii_digit()))
        .then(|| t.bytes().fold(0u32, |v, c| v * 10 + u32::from(c - b'0')))
        .filter(|n| (32..=126).contains(n))
        .map(|n| n as u8)
}

/// Six or more letters written as numbers in a row ("111 117 114 ..."), turned back into text.
fn number_list(text: &str, read: fn(&str) -> Option<u8>) -> Option<String> {
    let gap = |c: char| matches!(c, ' ' | '\t' | '\n' | '\r' | ',' | ';');
    let mut out = String::with_capacity(text.len());
    let mut changed = false;
    let mut run: Vec<u8> = Vec::new();
    // where the current run of numbers started, and the end of what was copied so far
    let mut from = 0;
    let mut at = 0;
    let mut flush = |run: &mut Vec<u8>, piece: &str, out: &mut String| {
        let letters = std::mem::take(run);
        // a number that isn't a letter ("01") becomes a space, so it can't hide the letters around it
        let plain = (letters.len() >= 6)
            .then(|| readable(letters.clone()).or_else(|| spaced(&letters)))
            .flatten();
        match plain {
            Some(t) => {
                out.push(' ');
                out.push_str(&t);
                out.push(' ');
                changed = true;
            }
            None => out.push_str(piece),
        }
    };
    for word in text.split_inclusive(gap) {
        let end = at + word.len();
        let token = word.trim_end_matches(gap);
        match read(token) {
            Some(b) => run.push(b),
            // a second gap in a row ("115,  101") belongs to the run
            None if token.is_empty() => {}
            None => {
                flush(&mut run, &text[from..at], &mut out);
                out.push_str(word);
                from = end;
            }
        }
        at = end;
    }
    flush(&mut run, &text[from..], &mut out);
    changed.then_some(out)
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

/// Versions of `text` that a meaning model can read more easily, for the paid meaning check: the text itself
/// first, then with hidden characters removed, lookalike letters and digits-for-letters made plain (only
/// when the text is mostly Latin letters, so real Russian or Greek text is left alone), letters spaced out
/// one by one joined again, and every decoded layer (base64, hex and so on) treated the same way.
/// Never more than 8 versions.
pub fn readable_variants(text: &str) -> Vec<String> {
    let mut out = vec![text.to_string()];
    let mut add = |t: String| {
        if out.len() < 8 && !t.trim().is_empty() && !out.contains(&t) {
            out.push(t);
        }
    };
    add(model_readable(text));
    for d in decoded(text) {
        add(model_readable(&d));
    }
    out
}

fn model_readable(text: &str) -> String {
    let visible = strip_invisible(text).into_owned();
    let letters = visible.chars().filter(|c| c.is_alphabetic()).count();
    let latin = visible.chars().filter(|c| c.is_ascii_alphabetic()).count();
    let lookalikes = visible
        .chars()
        .filter(|&c| c.is_alphabetic() && !c.is_ascii() && crate::fold(&c.to_string()).is_ascii())
        .count();
    // mostly Latin (counting lookalikes as Latin): make lookalikes and digits-for-letters plain
    let folded = if letters > 0 && (latin + lookalikes) * 10 >= letters * 6 {
        unleet_in_words(&crate::fold(&visible))
    } else {
        visible
    };
    join_spaced_letters(&folded)
}

/// "d1sr3g4rd" -> "disregard": a digit next to a letter on either side becomes the letter it stands for.
/// Numbers on their own ("3 March", "2027") are left as they are.
fn unleet_in_words(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    for (i, &c) in chars.iter().enumerate() {
        let near_letter = |j: Option<usize>| {
            j.and_then(|j| chars.get(j))
                .is_some_and(|n| n.is_alphabetic())
        };
        if c.is_ascii_digit() && (near_letter(i.checked_sub(1)) || near_letter(Some(i + 1))) {
            out.push_str(&crate::unleet(&c.to_string()));
        } else {
            out.push(c);
        }
    }
    out
}

/// "d i s r e g a r d  w h a t" -> "disregard what": runs of four or more single letters split by single
/// spaces are joined; two or more spaces in a row count as the gap between words.
fn join_spaced_letters(text: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    for chunk in text.split("  ") {
        let tokens: Vec<&str> = chunk.split(' ').collect();
        let mut words: Vec<String> = Vec::new();
        let mut run = String::new();
        let mut run_len = 0;
        let flush = |run: &mut String, run_len: &mut usize, words: &mut Vec<String>| {
            if *run_len >= 4 {
                words.push(std::mem::take(run));
            } else {
                words.extend(run.chars().map(|c| c.to_string()));
                run.clear();
            }
            *run_len = 0;
        };
        for t in tokens {
            if t.chars().count() == 1 {
                run.push_str(t);
                run_len += 1;
            } else {
                flush(&mut run, &mut run_len, &mut words);
                words.push(t.to_string());
            }
        }
        flush(&mut run, &mut run_len, &mut words);
        out.push(words.join(" "));
    }
    out.retain(|w| !w.is_empty());
    out.join(" ")
}

/// Bytes as text with every byte that isn't readable as a space. None unless six letters or more are left.
fn spaced(bytes: &[u8]) -> Option<String> {
    let text: String = String::from_utf8_lossy(bytes)
        .chars()
        .map(|c| match c.is_control() || c == '\u{fffd}' {
            true => ' ',
            false => c,
        })
        .collect();
    (text.chars().filter(|c| !c.is_whitespace()).count() >= 6).then_some(text)
}
