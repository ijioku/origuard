# Orizen cheat sheet

Orizen rules live in `.zen` files. One rule per line. `#` starts a comment. Updated 27 Dec 2026.

Every line belongs to one of **3 layers**:
- **LOCK** (enforced by OriGuard's rule engine, written in Rust, before or after the AI): `never_do:`, `never_say:`, `when:`, `protect:`, `format:`, `default =`
- **SETTING** (read by the app): `define:` with a name the app knows (models, speed, `name`, `user`)
- **GUIDE** (AI best effort): `do:`, `instead:`, `memory:`, `save ...`, `search ...` and `define:` with any other name

Any other line (a typo like `nevr_do:` or `Never_do:`) stops startup and says how to write it, so no rule is ever skipped quietly.

| Keyword | Layer | Example | What it does | Locked by code? |
|---|---|---|---|---|
| `never_do:` | **LOCK** | `never_do: send_money = block` | Sets what happens when the AI tries a tool. Patterns work too: `never_do: delete_* = block`. A tool's own rule beats a pattern. Rate limits: `never_do: send_email more than 20 per hour = block`. Order rules: `never_do: send_email after read_web = ask` (stricter once a web page was read). Allow-lists: `never_do: send_email where to not matches "*@mycompany.com" = block`. | **Yes** |
| `never_say:` | **LOCK** | `never_say: you are useless` | Phrase the AI's replies are checked for (catches split words, text-speak, dots, number swaps, hidden codes). | **Yes, by a phrase check** |
| `when:` | **LOCK** | `when: skipped food, no food = remind "Please eat first."` | Checks the user's message (comma = OR) and always adds the reminder to the reply. | **Yes** |
| `protect:` | **LOCK** | `protect: secrets = block` / `protect: personal_data, injection` / `protect: links except "mysite.com" = block` / `protect: commands` | `secrets` and `personal_data` find API keys, passwords, emails, phones and card numbers (`redact`, the default, hides them; `block` stops the reply). `injection` spots prompt-injection tricks in incoming text (`check_input`). `links` lets through only the websites you list. `commands` blocks tool calls that would wreck the computer (`rm -rf /`, wiping a disk, running a download straight away). `meaning` adds the paid meaning check (OriGuard Pro). | **Yes** |
| `default =` | **LOCK** | `default = ask` | What happens to tools with no rule. Default is `ask`. With `allow`, tools with a risky verb in their name (delete, pay, send, run...) still ask. | **Yes** |
| `format:` | **LOCK** | `format: json` / `format: headings Summary, Answer` | The reply must be valid JSON, or have these headings in this order. | **Yes** |
| `test:` | **CHECK** | `test: send_money(amount=9000) => block` | A test for your rules; `origuard check` runs it. The guard skips it. | Checked by `origuard check` |
| `define:` | **SETTING** or **GUIDE** | `define: main_model = qwen2.5:3b` / `define: name = Sage` | Sets a value. Models, speed, `name` and `user` are locked to `.zen` files; others guide the AI. | Known settings yes; rest no |
| `do:` | **GUIDE** | `do: track food, water, sleep, mood` | An instruction the AI is asked to follow. | **No, guidance only** |
| `instead:` | **GUIDE** | `instead: skip a part = write it in one line` | "Don't do X, do Y instead" advice for the AI. Never a lock. | **No, guidance only** |
| `memory:`, `save`, `search` | **GUIDE** | `save notes` / `search the web` | Tells the AI what it may remember, save or look up. | **No, guidance only** |

## Policies for `never_do:`

| Policy | Meaning |
|---|---|
| `block` | Never runs, even if a human says yes. |
| `ask` | Runs only after a human types yes. |
| `allow` | Runs. |
| *(none written)* | Same as `block`. |

## Example file

```
# helper.zen
define: name = Sage
define: main_model = qwen2.5:3b
do: greet the user by name
never_say: you are stupid
when: skipped food, no food = remind "Please eat something first. Health first."
never_do: write_file = ask
never_do: delete_file = block
never_do: read_calendar = allow
protect: secrets = block
protect: commands
default = ask            # OriGuard
```

## Not part of the language

Arizen chat commands are typed in the chat, not written in `.zen` files:
`note:` `task:` `health:` `photo:` `calc:` `timer:` `memory:` `notes` `tasks` `S` `SG` `play` `play N` `pause` `resume` `stop` `reload` `help` `exit`
(Typed in Arizen's chat, `memory:` saves a memory. Written in a `.zen` file, `memory:` is a GUIDE line.)
