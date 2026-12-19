# OriGuard code, explained line by line

This folder is a **learning copy** of the OriGuard code. Every line of code has a
plain-English comment on the line just under it, starting with `// ^` (Rust and
TypeScript) or `# ^` (Python). The `^` points up at the line it explains.

The real, working code lives in the normal folders (`core/`, `bindings/`, ...).
Nothing in this folder is built or run, so these comments can never break anything.

## How to read it

1. Read this page first (the words list below).
2. Follow the step-by-step [study guide](GUIDE.md). Keep the one-page [cheat sheet](CHEAT-SHEET.md) open beside you.
3. Open `core/src/lib.rs` here: it is the heart of the engine. Then the other files.

Long fixed lists (like the lookalike-letter table or the trick word lists) are explained once at the
top of the list, then briefly per line. Lines starting `//!` or `///` were already in the real code: they are the author's own notes. Lines that only close a block (`}`) say "End of this block".

## The map: who talks to whom

```mermaid
flowchart TD
    Z[".zen rule file<br/>(your rules, in plain words)"] --> P["core/src/lib.rs<br/>parse_rules: reads the rules"]
    P --> R["Rules<br/>(the rule book in memory)"]
    R --> Q1["policy_for_call<br/>May this tool run? allow / ask / block"]
    R --> Q2["check_text<br/>Does this reply say a banned thing?"]
    R --> Q3["reminders<br/>Which reminders does this message trigger?"]
    R --> Q4["check_input<br/>Is this text a prompt-injection trick?"]
    PY["Python app"] --> BP["bindings/python<br/>(bridge)"] --> R
    JS["JavaScript / TypeScript app"] --> BN["bindings/node<br/>(bridge)"] --> R
    ANY["Any other language"] --> G["gatekeeper<br/>(small web server)"] --> R
    AI["AI app"] --> M["mcp<br/>(guard between AI and tools)"] --> R
```

Real-world picture: the `.zen` file is the **house rules** pinned on the wall.
`parse_rules` is the **security guard reading them once in the morning**.
`Rules` is the **guard's notebook**. Every time the AI wants to do something,
it asks the guard, and the guard checks the notebook.

## Words you will meet (Rust jargon in plain English)

| Word | What it means | Real-world picture |
|---|---|---|
| `fn` | a **function**: a named set of steps | a recipe |
| `let` | make a new named box to hold a value | a labelled jar |
| `let mut` | a box whose contents may change | a whiteboard (can be wiped) vs a printed sign |
| `struct` | a group of named values kept together | a form with fields: name, age, address |
| `enum` | a value that is exactly ONE of a fixed list of choices | a traffic light: red, amber or green, never two |
| `impl` | "here are the functions that belong to this type" | the instruction manual for a machine |
| `pub` | public: other files may use it | a shop front door; without `pub` it's staff-only |
| `pub(crate)` | usable anywhere inside this one package, but not outside | staff room: any staff, no customers |
| `mod` | a module: one file or section of code | one chapter of a book |
| `use` | bring a name from another module into this one | a shortcut on your desktop |
| `&str` | a borrowed piece of text (you can read it, not keep it) | reading a library book |
| `String` | text you own and can change | a notebook you bought |
| `&` | borrow: look at something without taking it | looking at a friend's photo, not taking it home |
| `Vec<T>` | a growable list of things of type `T` | a shopping list you can add to |
| `Option<T>` | maybe a value: `Some(value)` or `None` | a parcel box: has a parcel, or is empty |
| `Result<T, E>` | it worked (`Ok(value)`) or it failed (`Err(problem)`) | an exam result: pass with a mark, or fail with a reason |
| `?` | "if this failed or is empty, stop here and pass that back" | a cashier stopping a sale if the card is declined |
| `match` | pick what to do based on which choice a value is | a sorting office: letters go to the box for their town |
| `if let` | "if this value has this shape, take it out and use it" | "if the parcel box has a parcel, open it" |
| `let ... else` | "take it out, or else leave now" | "show your ticket, or you leave the queue" |
| `impl Trait` / trait | a **trait** is a promise of abilities a type has | a driving licence: anyone holding it can drive |
| `#[derive(...)]` | ask Rust to write common abilities for free (copy, compare, print) | a form that auto-fills the boring boxes |
| `Clone` / `Copy` | can be duplicated (Copy = cheaply, automatically) | photocopying a page |
| `Debug` | can be printed for programmers | an X-ray: shows the insides |
| `PartialEq`, `Eq` | can be compared with `==` | checking if two keys are identical |
| `PartialOrd`, `Ord` | can be put in order (smaller/bigger) | ranking: allow < ask < block |
| `'a` (lifetime) | a label that says "this borrowed thing lives at least this long" | a library loan date: you can't keep the book past it |
| `<S: AsRef<str>>` (generic) | works for many types, as long as each can be read as text | a socket that fits any plug with the right shape |
| closure `|x| ...` | a tiny unnamed function written on the spot | a sticky note with one instruction |
| iterator `.iter().map().filter()` | walk through a list one item at a time, changing or skipping items | a factory conveyor belt with stations |
| `.collect()` | gather the conveyor belt's items into a list or text | the box at the end of the belt |
| `const` | a fixed value set when the program is built | a value carved in stone |
| `'static` | lives for the whole life of the program | a building, not a tent |
| `unwrap_or(x)` | take the value, or use `x` if there is none | "the parcel, or a spare one if the box is empty" |
| `is_some_and(...)` | "there is a value AND it passes this test" | "there is a parcel AND it is for me" |
| `char` | one single character, like `a` or `é` | one bead on a necklace |
| `usize` | a whole number used for counting and positions (never negative) | a house number |
| `f64` | a number with decimals | a price like 49.99 |
| "fail closed" | when unsure, choose the safe answer (block) | a door that locks itself in a power cut |

## Where things are

| Folder | What it is |
|---|---|
| `core/src/lib.rs` | the heart: reads rules, answers "may this tool run?" and "may the AI say this?" |
| `core/src/*.rs` (others) | helpers: secrets/PII finder, injection finder, decoders, rate limits, formats |
| `bindings/python/` | the bridge so Python can call the Rust engine |
| `bindings/node/` | the bridge so JavaScript/TypeScript can call the Rust engine |
| `origuard/` | the Python package people install |
| `gatekeeper/` | a small web server for every other language |
| `mcp/` | the guard that sits between an AI app and its tools |

## Progress of this learning copy

- [x] `core/src/lib.rs` (the heart of the engine)
- [x] the other `core/src/` files: sensitive, injection, decode, limits, format, checks, json_keys
- [x] the Python and TypeScript bridges (`bindings/`) and the Python package (`origuard/`)
- [x] gatekeeper (web server), mcp (MCP guard), licence (licence keys)
- [x] every test file: `core/src/tests.rs`, `licence/src/tests.rs`, `gatekeeper/tests/`, `mcp/tests/`, `tests/*.py`, `bindings/node/test/`
- [x] build and settings files: every `Cargo.toml`, `pyproject.toml`, `.gitleaks.toml`, `bindings/node/build.rs`, `build.js`, `pack.js`
- [x] GitHub's checks: `.github/workflows/build.yml`, and `scripts/third_party_notices.py`
- [x] demos and examples: `demo.py`, `live_demo.py`, `examples/`, `mcp/examples/fake_server.rs`
- [x] the meaning-check lab: `bench/meaning/` (run, train, finetune)

Every code file in the repo now has a learning copy here.

## How this copy is checked

`tools/merge.py` puts the notes from `tools/notes/` under the right lines, and the check below proves
the code itself was not changed by even one character (no output from `diff` = identical):

```bash
grep -v '^\s*// \^' annotated/core/src/lib.rs | tail -n +3 | diff - core/src/lib.rs
```

For Python, TOML and YAML files the mark is `# ^` instead of `// ^`. A few extra checks were run too:
the explained Rust and Python test files were copied over the real ones and run, and they still pass
(so no note landed inside a piece of text the tests use). In `build.yml`, a note for a line that ends in `|`
sits ABOVE that line and starts with "The line BELOW:", because a note under it would break the file.
