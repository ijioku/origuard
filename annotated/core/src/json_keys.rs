// LEARNING COPY of core/src/json_keys.rs. Each "// ^" line explains the code line just above it.

//! Find repeated keys in a JSON object, such as {"tool": "read_file", "tool": "delete_files"}.
//! JSON readers disagree on which copy wins: some keep the first, some the last. If OriGuard checked one
//! copy and the tool ran with the other, the check would be meaningless, so a repeated key is refused.

/// True when any object in `text` has the same key twice (after decoding escapes, so "a" and "a"
/// count as the same key). `text` should already be valid JSON; anything odd counts as repeated (fail closed).
pub fn json_has_duplicate_keys(text: &str) -> bool {
// ^ Picture a form where "Name" is filled in twice with different names. Which one counts? We refuse such forms.
    let bytes = text.as_bytes();
    // ^ Look at the text as raw bytes (small numbers 0-255). JSON's special characters are all plain bytes.
    // one entry per open object or array: Some(keys seen so far) for an object, None for an array
    let mut stack: Vec<Option<Vec<String>>> = Vec::new();
    // ^ A "stack" is a pile of plates: add on top, take from the top. One plate per open { or [.
    let mut i = 0;
    // ^ Our position in the bytes.
    // true when the next string inside an object is a key (after '{' or ',')
    let mut expect_key = false;
    // ^ Is the next text a key name (true) or a value (false)?
    while i < bytes.len() {
    // ^ Walk through every byte:
        match bytes[i] {
        // ^ What is this byte? (b'{' means "the byte for the character {")
            b'{' => {
            // ^ An object opens:
                stack.push(Some(Vec::new()));
                // ^ put a new plate on the pile, with an empty list of keys seen
                expect_key = true;
                // ^ the next text is a key
                i += 1;
                // ^ move on
            }
            // ^ End of that branch.
            b'[' => {
            // ^ An array (list) opens:
                stack.push(None);
                // ^ put a plate with no key list (arrays have no keys)
                expect_key = false;
                // ^ the next text is a value
                i += 1;
                // ^ move on
            }
            // ^ End of that branch.
            b'}' | b']' => {
            // ^ An object or array closes:
                stack.pop();
                // ^ take its plate off the pile
                expect_key = false;
                // ^ no key expected now
                i += 1;
                // ^ move on
            }
            // ^ End of that branch.
            b',' => {
            // ^ A comma:
                expect_key = matches!(stack.last(), Some(Some(_)));
                // ^ inside an object, a key comes next; inside an array, a value does
                i += 1;
                // ^ move on
            }
            // ^ End of that branch.
            b'"' => {
            // ^ A quote: a text starts here.
                let Some((value, end)) = read_string(bytes, i) else {
                // ^ Read the whole text (and where it ends), or else (broken text):
                    return true;
                    // ^ treat it as a problem (fail closed).
                };
                // ^ End of let-else.
                if expect_key {
                // ^ If this text is a key:
                    if let Some(Some(keys)) = stack.last_mut() {
                    // ^ get the key list on the top plate...
                        if keys.contains(&value) {
                        // ^ ...have we seen this key already in this object?
                            return true;
                            // ^ yes: a repeated key!
                        }
                        // ^ End of the if.
                        keys.push(value);
                        // ^ no: remember it
                    }
                    // ^ End of the if.
                    expect_key = false;
                    // ^ a value comes next
                }
                // ^ End of the if.
                i = end;
                // ^ jump past the text
            }
            // ^ End of that branch.
            _ => i += 1,
            // ^ Anything else (numbers, colons, spaces): just move on.
        }
        // ^ End of the match.
    }
    // ^ End of the loop.
    false
    // ^ No repeated keys found.
}
// ^ End of json_has_duplicate_keys.

/// Read the JSON string that starts at `start` (a quote). Returns its decoded text and the index after it.
fn read_string(bytes: &[u8], start: usize) -> Option<(String, usize)> {
// ^ Read one JSON text, undoing escapes like \n and \u0041, so "a" and "\u0061" count as the same key.
    let mut out: Vec<u16> = Vec::new();
    // ^ The decoded text, as UTF-16 pieces (the format JSON's \u escapes use).
    let mut raw: Vec<u8> = Vec::new();
    // ^ Plain bytes waiting to be added to out.
    let mut i = start + 1;
    // ^ Start just after the opening quote.
    let flush = |raw: &mut Vec<u8>, out: &mut Vec<u16>| -> Option<()> {
    // ^ A helper: move the waiting plain bytes into out (like emptying an in-tray into a folder).
        out.extend(std::str::from_utf8(raw).ok()?.encode_utf16());
        // ^ read the bytes as text (or give up if they are not valid text), turn into UTF-16, add to out
        raw.clear();
        // ^ empty the in-tray
        Some(())
        // ^ "it worked" (() means "nothing to give back")
    };
    // ^ End of the helper.
    while i < bytes.len() {
    // ^ Walk the bytes:
        match bytes[i] {
        // ^ What is this byte?
            b'"' => {
            // ^ The closing quote:
                flush(&mut raw, &mut out)?;
                // ^ empty the in-tray
                return Some((String::from_utf16_lossy(&out), i + 1));
                // ^ give back the text and the position after the quote
            }
            // ^ End of that branch.
            b'\\' => {
            // ^ A backslash: an escape like \n follows.
                flush(&mut raw, &mut out)?;
                // ^ empty the in-tray first
                let c = *bytes.get(i + 1)?;
                // ^ the letter after the backslash (or give up if the text ends)
                let unit = match c {
                // ^ what does the escape stand for?
                    b'"' => '"' as u16,
                    // ^ \" is a quote
                    b'\\' => '\\' as u16,
                    // ^ \\ is a backslash
                    b'/' => '/' as u16,
                    // ^ \/ is a slash
                    b'b' => 8,
                    // ^ \b is backspace (code 8)
                    b'f' => 12,
                    // ^ \f is form feed (12)
                    b'n' => 10,
                    // ^ \n is new line (10)
                    b'r' => 13,
                    // ^ \r is carriage return (13)
                    b't' => 9,
                    // ^ \t is tab (9)
                    b'u' => {
                    // ^ \u is followed by 4 hex digits, e.g. \u0041 = "A":
                        let hex = std::str::from_utf8(bytes.get(i + 2..i + 6)?).ok()?;
                        // ^ take those 4 characters (or give up)
                        i += 4;
                        // ^ skip them
                        u16::from_str_radix(hex, 16).ok()?
                        // ^ read them as a base-16 number (or give up)
                    }
                    // ^ End of that branch.
                    _ => return None,
                    // ^ any other escape is invalid JSON: give up
                };
                // ^ End of the match.
                out.push(unit);
                // ^ add the decoded character
                i += 2;
                // ^ skip the backslash and the letter
            }
            // ^ End of that branch.
            b => {
            // ^ Any other byte:
                raw.push(b);
                // ^ put it in the in-tray
                i += 1;
                // ^ move on
            }
            // ^ End of that branch.
        }
        // ^ End of the match.
    }
    // ^ End of the loop.
    None
    // ^ The text never closed: broken.
}
// ^ End of read_string.
