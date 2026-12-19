# Study guide: how to read the OriGuard engine code

This guide walks you through the Rust engine in a sensible order, one step at a time.
It goes with the explained copies in this folder (every line has a `// ^` note under it).
For a one-page reminder, see [CHEAT-SHEET.md](CHEAT-SHEET.md).

How to *use* OriGuard (not how it's built) is in
[docs/origuard-study-guide.md](../docs/origuard-study-guide.md) and
[docs/origuard-cheat-sheet.md](../docs/origuard-cheat-sheet.md).

---

## The big idea in one picture

OriGuard works like a **security guard at a company door**:

```mermaid
flowchart LR
    A["The house rules<br/>(.zen file)"] -->|read once| B["Guard's notebook<br/>(Rules)"]
    C["AI wants to do something"] --> D{"Guard checks<br/>the notebook"}
    B --> D
    D -->|allow| E["Go ahead"]
    D -->|ask| F["Ask a human first"]
    D -->|block| G["Stop"]
```

1. **Morning:** the guard reads the house rules once (`parse_rules`).
2. **All day:** whenever the AI wants to run a tool, send a reply, or read a web page, it
   asks the guard, and the guard looks in the notebook.
3. **The guard never does the work itself.** It only says allow, ask or block. The app
   (Python, TypeScript, the gatekeeper server) does the rest.

---

## Your reading path (step by step)

```mermaid
flowchart TD
    S1["Step 1: README.md<br/>map + words list"] --> S2["Step 2: lib.rs top<br/>Policy, Rules (the notebook)"]
    S2 --> S3["Step 3: lib.rs cleaning helpers<br/>strip, fold, clean_name, clean_text"]
    S3 --> S4["Step 4: lib.rs parse_rules<br/>how a .zen file is read"]
    S4 --> S5["Step 5: lib.rs questions<br/>policy_for_call, check_text, reminders"]
    S5 --> S6["Step 6: helper files<br/>sensitive, injection, decode"]
    S6 --> S7["Step 7: small files<br/>limits, format, checks, json_keys"]
```

| Step | File | Find this | What you learn | Time |
|---|---|---|---|---|
| 1 | `README.md` | the whole page | the map, and Rust words in plain English | 15 min |
| 2 | `core/src/lib.rs` | `pub enum Policy`, `pub struct Rules` | what the guard remembers | 20 min |
| 3 | `core/src/lib.rs` | `fn clean_name`, `fn fold`, `fn basic`, `fn clean_text` | how tricks like `us3less` and `ｕｓｅｌｅｓｓ` are undone | 30 min |
| 4 | `core/src/lib.rs` | `pub fn parse_rules` | how each rule line is read, and why one mistake stops everything | 40 min |
| 5 | `core/src/lib.rs` | `impl Rules` (near the end) | the four questions the guard answers | 40 min |
| 6 | `sensitive.rs`, `injection.rs`, `decode.rs` | the `pub fn` at the top of each | finding secrets, spotting tricks, undoing disguises | 1 h |
| 7 | `limits.rs`, `format.rs`, `checks.rs`, `json_keys.rs` | the `pub fn`s | rate limits, reply shapes, rule tests, repeated JSON keys | 45 min |

Tip: in each file, read the `///` lines (the author's notes) first to get the idea,
then go line by line through the `// ^` notes.

---

## One example, followed all the way through

Rule file:

```
never_do: send_money where amount > 5000 = block
never_say: you are useless
```

**A. Reading the rules (morning)** — `parse_rules` in `lib.rs`

| Line | What happens | Where in the code |
|---|---|---|
| `never_do: send_money where amount > 5000 = block` | cut at the last `=` → left `send_money where amount > 5000`, policy `block` | `body.rfind('=')` |
| | split at the word `where` → tool `send_money`, condition `amount > 5000` | `split_where` |
| | read the condition → name `amount`, operator `>`, number `5000` | `parse_where` |
| | save it in `rules.conditions` under `send_money` | `rules.conditions.push(...)` |
| `never_say: you are useless` | clean it → `you are useless`, save in `rules.never_say` | `clean_text` |
| (end) | no mistakes → build the fast phrase index | `rules.prepare()` |

**B. The AI wants to call `send_money(amount="9,000")`** — `policy_for_call`

```mermaid
flowchart TD
    A["send_money(amount='9,000')"] --> B["policy_for: no plain rule,<br/>default = ask"]
    B --> C["check_said on the arguments:<br/>no banned phrase"]
    C --> D["where rule for send_money:<br/>amount > 5000?"]
    D --> E["'9,000' -> drop comma -> 9000<br/>9000 > 5000 = yes"]
    E --> F["block is stricter than ask"]
    F --> G["Answer: BLOCK"]
```

**C. The AI tries to reply `"u r us3less"`** — `check_text` → `check_said` → `check_phrases`

1. `clean_text("u r us3less")` → `basic` makes it `u r us3less`, text-speak turns `u` → `you`, `r` → `are` → `you are us3less`.
2. `unleet` turns `3` → `e` → `you are useless`.
3. The index says phrases starting with `you` include `you are useless`, and `words_at` confirms all 3 words are there.
4. Answer: `Some("you are useless")` → the reply is blocked.

Real-world picture: it's like a teacher who reads a note held up to a mirror and still knows what it says.

---

## Five ideas that show up everywhere

| Idea | What it means | Real-world picture | Where you see it |
|---|---|---|---|
| **Fail closed** | when unsure, pick the safe answer | a door that locks itself in a power cut | `parse_rules` gives no rules if there's any mistake; an unreadable amount counts as "too big" |
| **Clean both sides the same way** | the rule and the text are tidied with the same steps before comparing | weighing two parcels on the same scale | `clean_text`, `clean_name`, `word_tokens` |
| **Strictest wins** | `Allow < Ask < Block`, and `max()` picks the strictest | if any one guard says stop, you stop | `policy_for`, `policy_for_call`, `limits` |
| **Undo disguises first** | decode, un-leet, fold lookalikes, join spaced letters | taking off a mask before checking an ID photo | `decode.rs`, `fold`, `unleet`, `squash` |
| **Build once, use many times** | slow setup work is done once, then lookups are fast | sorting your post into pigeonholes once, then finding a letter instantly | `prepare`, `OnceLock` in `injection.rs` |

---

## Check yourself (answers at the bottom)

1. What three values can a `Policy` be, and which is strictest?
2. Why does `parse_rules` give back NO rules if one line has a mistake?
3. Why doesn't `never_say: kill` block the word "skill"?
4. What does `?` do at the end of a line like `let rules = parse_rules(text, source)?;`
5. In `limits.rs`, why does `take` decide and count in one step?
6. What is the Luhn check in `sensitive.rs` for?

<details>
<summary>Answers</summary>

1. `Allow`, `Ask`, `Block`. `Block` is strictest (the enum is ordered, so `max()` picks it).
2. Fail closed: a half-read rule book could leave a dangerous tool unguarded without anyone noticing.
3. Whole words are compared (`same_word` cuts the root off the *front*), and the squashed letters-only check is only used for phrases of 2+ words.
4. If the call failed, stop this function right here and pass the error back to whoever called it.
5. So two calls arriving at the same moment can't both see "19 of 20 used" and both get through.
6. To tell real card numbers from random long numbers: every real card number passes this simple sum.

</details>

---

## Part 2: the wrappers (Python and TypeScript)

The engine only decides. The wrappers are the **receptionist** who takes the AI's request to the guard,
fetches a human if the guard says "ask", and only then opens the door (runs the tool).

```mermaid
sequenceDiagram
    participant AI
    participant Guard as Guard (Python or JS)
    participant Bridge as Bridge (_native / origuard.node)
    participant Engine as Rust engine
    participant Human
    AI->>Guard: send_money(amount=9000)
    Guard->>Bridge: policy_for("send_money", [("amount","9000")])
    Bridge->>Engine: decide(...)
    Engine-->>Bridge: Block
    Bridge-->>Guard: "block"
    Guard-->>AI: [BLOCKED] ... Not run.
    Note over Guard,Human: If the answer were "ask", Guard would ask the Human first
```

| Step | File | Find this | What you learn |
|---|---|---|---|
| 8 | `bindings/python/src/lib.rs` | `struct Engine`, `#[pymodule]` | how Rust functions are handed to Python |
| 9 | `bindings/node/src/lib.rs` | `#[napi]` | the same for JavaScript |
| 10 | `origuard/__init__.py` | `class Guard`, `def call` | check, ask a human, log, then run the tool |
| 11 | `bindings/node/index.js` | `class Guard`, `async call` | the same in JavaScript |
| 12 | `origuard/cli.py` | `def check` | the `origuard check rules.zen` command |

Good to know: `origuard/__init__.py` also holds a **pure-Python copy of the engine** (used when the Rust
engine can't be loaded). At the bottom of the file, if Rust is available, the Python functions are
swapped for Rust-backed ones. New features (protect:, format:, rate limits) exist only in Rust, so the
Python copy refuses those lines instead of ignoring them (fail closed).

---

## Part 3: the servers and the licence keys

| Step | File | Find this | What you learn |
|---|---|---|---|
| 13 | `gatekeeper/src/main.rs` | `fn main` | starting the web server safely (no rules, no server) |
| 14 | `gatekeeper/src/lib.rs` | `pub fn handle`, `pub fn serve` | answering /check, /text, /input...; time limits; 64-seat waiting room |
| 15 | `mcp/src/main.rs` | `fn main` | sitting between an AI app and an MCP server, two directions at once |
| 16 | `mcp/src/lib.rs` | `fn check_message`, `fn clean_message` | stopping tool calls, cleaning tool results |
| 17 | `licence/src/lib.rs` | `check_with`, `sign` | signed offline keys (a wax seal anyone can check, only the owner can make) |
| 18 | `licence/src/main.rs` | `fn main` | the owner's keygen / sign / check tool |

```mermaid
flowchart LR
    APP["AI app"] -->|tool call| MCP["origuard-mcp<br/>(customs officer)"]
    MCP -->|allowed calls only| SRV["MCP server<br/>(the tools)"]
    SRV -->|tool result| MCP
    MCP -->|secrets hidden,<br/>tricks held back| APP
```

## Part 4: how OriGuard is proved, built and shipped

The code you read in Parts 1 to 3 says **what** OriGuard does. These files answer two other questions:
**how do we know it works?** (tests) and **how does it reach people?** (build files). Think of a restaurant:
the recipes are the code, the taste tester is the tests, and the packing and delivery team is the build files.

| Step | File (inside `annotated/`) | Its job |
|---|---|---|
| 19 | `examples/proof.py` | 12 worked examples: rule, input, expected, actual. Start here, it reads like a story |
| 20 | `core/src/tests.rs` | the engine's own tests: every rule feature, plus 30,000 random "fuzz" texts |
| 21 | `tests/test_red_team.py` | real attacks (disguised phrases, tricks in 8 languages, hidden keys) and the known gaps |
| 22 | `tests/test_engines_match.py` | proves the Rust and plain-Python engines give the same answers on thousands of inputs |
| 23 | `tests/test_guard.py`, `bindings/node/test/guard.test.js` | the Python and JavaScript wrappers, as a user would call them |
| 24 | `gatekeeper/tests/server.rs`, `mcp/tests/proxy.rs` | the servers, started for real and spoken to over a network or pipes |
| 25 | `Cargo.toml` files, `pyproject.toml` | how the pieces fit together and become `pip install origuard` |
| 26 | `bindings/node/build.js`, `pack.js` | how the JavaScript packages are made (made, never uploaded) |
| 27 | `.github/workflows/build.yml` | GitHub's checks: all tests on Windows, Mac and Linux after every change, plus security scans |
| 28 | `bench/meaning/` | the lab where small AI models were tested for the paid meaning check |

```mermaid
flowchart LR
    CODE["You change code"] --> CI["GitHub checks<br/>(build.yml)"]
    CI --> T["Tests on Windows,<br/>Mac and Linux"]
    CI --> S["Security scans"]
    T -->|all green| PKG["Packages made:<br/>wheels, npm, gatekeeper"]
    PKG --> KEEP["Kept for download<br/>(not published)"]
```

One thing found while explaining the tests: in `tests/test_guard.py`, the lines that start the tests when the file is
run directly sit in the middle of the file. Run that way (`python tests/test_guard.py`), the test groups below them are
skipped. GitHub's checks use pytest, which runs them all, so nothing is broken there. Moving those two lines to the end
of the file would fix it.

---

**Now:** do steps 1 and 2 above. **Next:** steps 3 to 5 (the rest of `lib.rs`), then the helper files.
