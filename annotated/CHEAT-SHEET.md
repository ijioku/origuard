# Cheat sheet: reading OriGuard's Rust code

One page to keep open while you read. Longer explanations: [GUIDE.md](GUIDE.md) and [README.md](README.md).

## Rust symbols at a glance

| You see | Say it as | Example from OriGuard |
|---|---|---|
| `fn name(x: &str) -> bool` | "a recipe called name; takes borrowed text x; gives back true/false" | `fn is_space(c: char) -> bool` |
| `let x = ...;` | "put this in a box called x" | `let name = clean_name(tool);` |
| `let mut x` | "a box whose contents may change" | `let mut errors = Vec::new();` |
| `struct` | "a form with named fields" | `pub struct Rules { ... }` |
| `enum` | "exactly one of these choices" | `enum Policy { Allow, Ask, Block }` |
| `impl Thing { ... }` | "functions that belong to Thing" | `impl Rules { pub fn check_text ... }` |
| `pub` / `pub(crate)` / nothing | public / inside this package only / this file only | `pub fn parse_rules` |
| `&x` / `&mut x` | "look at x" / "you may change x" | `secrets(&cs, &mut spans)` |
| `Option<T>`: `Some(v)` / `None` | "maybe a value" | `Policy::parse("ask")` → `Some(Ask)` |
| `Result<T, E>`: `Ok(v)` / `Err(e)` | "worked, or failed with a reason" | `parse_rules(...)` → `Ok(rules)` or `Err(ZenError)` |
| `x?` | "if this failed or is empty, leave now and pass it back" | `parse_rules(text, source)?` |
| `match x { A => .., _ => .. }` | "sort x into the matching box; `_` = anything else" | `match word { "allow" => ..., _ => None }` |
| `if let Some(v) = x` | "if x has a value, call it v and..." | `if let Some(body) = line.strip_prefix("when:")` |
| `let Some(v) = x else { return ..; };` | "take the value out, or else leave" | `let Some(actual) = actual else { return ...; };` |
| `\|x\| x + 1` | "a tiny function on a sticky note" (closure) | `.filter(\|w\| !w.is_empty())` |
| `.iter().map().filter().collect()` | "conveyor belt: walk, change, keep some, box them up" | `split(',').map(clean_text).filter(..).collect()` |
| `.any(..)` / `.all(..)` | "is at least one / is every item ..." | `RISKY_VERBS.iter().any(..)` |
| `Vec<T>` | "a growable list" | `Vec<String>` |
| `HashMap<K, V>` | "a dictionary: look up K, get V" | `by_first: HashMap<String, Vec<usize>>` |
| `'a`, `'static` | "how long a borrow lasts" / "forever" | `-> &'static str` |
| `<S: AsRef<str>>` | "works with any type that can be read as text" | `fn find_word<'a, S: AsRef<str>>` |
| `#[derive(Clone, Debug, ...)]` | "write these abilities for me" | above `enum Policy` |
| `const X: [T; N]` | "a fixed list of N items, carved in stone" | `RISKY_VERBS: [&str; 31]` |
| `Mutex` | "a lock: one at a time" (a bathroom key) | `used: Mutex<...>` in `limits.rs` |
| `b'x'` | "the byte for the character x" | `b'{'` in `json_keys.rs` |
| `x.0`, `(a, b)` | "a pair (tuple)" | `(String, Policy)` |
| last line with no `;` | "this is the answer" | `out` at the end of a function |

## The four questions the guard answers

| Question | Function (in `lib.rs`) | Answer |
|---|---|---|
| May this tool run? | `policy_for(tool)` / `policy_for_call(tool, args)` | `Allow`, `Ask` or `Block` |
| May the AI send this reply? | `check_text(reply)` | `None` = fine, `Some(reason)` = blocked |
| Which reminders does this message trigger? | `reminders(user_text)` | a list of reminder texts |
| Is this incoming text a trick? | `check_input(text)` | `None` or the trick's name |
| (extra) Hide private data | `redact(text)` | new text with `[hidden email]` etc. |

## The `.zen` keywords → where the code reads them

| Keyword | Example | Read by |
|---|---|---|
| `never_do:` | `never_do: delete_* = block` | `parse_rules` → `rules.tools` |
| `... where ...` | `send_money where amount > 5000 = block` | `split_where`, `parse_where` → `rules.conditions` |
| `... more than N per hour` | `send_email more than 20 per hour = block` | `limits::split_limit` → `rules.limits` |
| `never_say:` | `never_say: you are useless` | `parse_rules` → `rules.never_say` |
| `when:` | `when: didn't eat = remind "Please eat."` | `parse_when` → `rules.when` |
| `protect:` | `protect: secrets, emails = block` | `parse_rules` → `rules.hide`, `check_injection`, `meaning` |
| `format:` | `format: json` | `Format::parse` → `rules.formats` |
| `default =` | `default = ask` | `parse_rules` → `rules.default` |
| `test:` | `test: send_money => block` | `checks::run_tests` (the guard itself skips it) |

## Which file does what

| File | One-line job | Main function |
|---|---|---|
| `lib.rs` | read rules, answer the questions | `parse_rules`, `impl Rules` |
| `sensitive.rs` | find secrets, cards, emails, phones | `find_sensitive`, `redact` |
| `injection.rs` | spot prompt-injection tricks | `find_injection` |
| `decode.rs` | undo disguises (base64, hex, %20, backwards, ROT13...) | `decoded`, `rearranged` |
| `limits.rs` | count tool uses for rate limits | `Engine::decide`, `Engine::take` |
| `format.rs` | check a reply's shape (JSON, headings) | `Format::allows`, `is_json` |
| `checks.rs` | run the `test:` lines | `run_tests` |
| `json_keys.rs` | refuse JSON with a key written twice | `json_has_duplicate_keys` |

## Tricks OriGuard undoes (and where)

| Trick | Example | Undone by |
|---|---|---|
| number swaps | `us3less` | `unleet` |
| lookalike letters | `ｕｓｅｌｅｓｓ`, Cyrillic `е` | `fold`, `fold_char` |
| invisible characters | `us​eless` (zero-width space) | `strip_invisible` |
| spaced or dotted letters | `u.s.e.l.e.s.s`, `k i l l` | `squash`, `word_tokens`, `join_letters` |
| stretched letters | `uselesssss`, `kiiill` | `unstretch`, `squeezed` |
| chat shorthand | `u r` | `text_speak` |
| encodings | base64, hex, `%20`, `&#115;`, `\u0073` | `decode.rs` |
| backwards / ROT13 | `sselesu`, `hfryrff` | `phrase_forms`, `rearranged` |
| renamed tools | `remove_files` for `delete_*` | `destroy_family_match` |

## Golden rules of this code

1. **Fail closed**: unsure → the safe answer (block).
2. **Strictest wins**: `Allow < Ask < Block`.
3. **Clean both sides the same way** before comparing.
4. **The engine only decides**; the app does the work.
5. **Rust and pure Python must agree**: `tests/test_engines_match.py` checks this.
