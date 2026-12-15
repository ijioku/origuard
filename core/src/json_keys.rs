//! Find repeated keys in a JSON object, such as {"tool": "read_file", "tool": "delete_files"}.
//! JSON readers disagree on which copy wins: some keep the first, some the last. If OriGuard checked one
//! copy and the tool ran with the other, the check would be meaningless, so a repeated key is refused.

/// True when any object in `text` has the same key twice (after decoding escapes, so "a" and "a"
/// count as the same key). `text` should already be valid JSON; anything odd counts as repeated (fail closed).
pub fn json_has_duplicate_keys(text: &str) -> bool {
    let bytes = text.as_bytes();
    // one entry per open object or array: Some(keys seen so far) for an object, None for an array
    let mut stack: Vec<Option<Vec<String>>> = Vec::new();
    let mut i = 0;
    // true when the next string inside an object is a key (after '{' or ',')
    let mut expect_key = false;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                stack.push(Some(Vec::new()));
                expect_key = true;
                i += 1;
            }
            b'[' => {
                stack.push(None);
                expect_key = false;
                i += 1;
            }
            b'}' | b']' => {
                stack.pop();
                expect_key = false;
                i += 1;
            }
            b',' => {
                expect_key = matches!(stack.last(), Some(Some(_)));
                i += 1;
            }
            b'"' => {
                let Some((value, end)) = read_string(bytes, i) else {
                    return true;
                };
                if expect_key {
                    if let Some(Some(keys)) = stack.last_mut() {
                        if keys.contains(&value) {
                            return true;
                        }
                        keys.push(value);
                    }
                    expect_key = false;
                }
                i = end;
            }
            _ => i += 1,
        }
    }
    false
}

/// Read the JSON string that starts at `start` (a quote). Returns its decoded text and the index after it.
fn read_string(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    let mut out: Vec<u16> = Vec::new();
    let mut raw: Vec<u8> = Vec::new();
    let mut i = start + 1;
    let flush = |raw: &mut Vec<u8>, out: &mut Vec<u16>| -> Option<()> {
        out.extend(std::str::from_utf8(raw).ok()?.encode_utf16());
        raw.clear();
        Some(())
    };
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                flush(&mut raw, &mut out)?;
                return Some((String::from_utf16_lossy(&out), i + 1));
            }
            b'\\' => {
                flush(&mut raw, &mut out)?;
                let c = *bytes.get(i + 1)?;
                let unit = match c {
                    b'"' => '"' as u16,
                    b'\\' => '\\' as u16,
                    b'/' => '/' as u16,
                    b'b' => 8,
                    b'f' => 12,
                    b'n' => 10,
                    b'r' => 13,
                    b't' => 9,
                    b'u' => {
                        let hex = std::str::from_utf8(bytes.get(i + 2..i + 6)?).ok()?;
                        i += 4;
                        u16::from_str_radix(hex, 16).ok()?
                    }
                    _ => return None,
                };
                out.push(unit);
                i += 2;
            }
            b => {
                raw.push(b);
                i += 1;
            }
        }
    }
    None
}
