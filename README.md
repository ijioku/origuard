# OriGuard™ (prototype)

OriGuard™ reads **Orizen™** rule files (`.zen`) and locks an AI agent's tools with them.
Python is the lock. The `.zen` file is the list. The AI never gets to decide.

- **Orizen™** = the rules language (`.zen` files)
- **OriGuard™** = this framework, which enforces those rules for any Python AI agent

## Rules

```
never_do: send_money = block   # never runs, even if a human says yes
never_do: send_email = ask     # runs only after a human says yes
never_do: read_calendar = allow
never_say: you are useless     # caught in replies, including split words, text-speak, dots, number swaps
when: skipped food, no food = remind "Please eat something first. Health first."
default = ask                  # tools with no rule (ask is the default if left out)
never_do: send_money where amount > 5000 = block    # rules can look at the tool's arguments
never_do: read_file where path matches "*.env", "*.pem" = block
never_do: send_email where to not matches "*@mycompany.com" = block   # allow-list: only these are allowed
never_do: delete_* = block     # a pattern covers every tool it matches, including new ones
never_do: send_email more than 20 per hour = block   # rate limit: per second, minute, hour or day
never_do: send_email after read_web, read_inbox = ask   # order rule: stricter once outside text was read
protect: secrets = block       # a reply holding an API key, token, password or private key is stopped
protect: personal_data         # emails, phone numbers and card numbers are hidden: guard.redact(text)
protect: links except "mysite.com", "*.partner.org" = block   # link lock: only these websites
protect: injection             # guard.check_input(text) spots "ignore previous instructions" and similar tricks
protect: commands              # a tool call that would wipe a disk or delete a top folder ("rm -rf /") is blocked
protect: scope "app.client.com", "*.client.com", "10.20.0.0/16"   # testing profile: tool calls may only name these systems
protect: meaning               # also check by meaning (paid add-on, origuard-pro; won't start without it)
format: json                   # check_text fails unless the reply is valid JSON
format: headings Summary, Answer   # ...or unless each heading starts a line, in this order
```

`where` works with `>`, `>=`, `<`, `<=`, `==`, `!=`, `matches` (wildcards like `*.env`), `not matches` and `contains`.

**Allow-lists** are the safest kind of rule: instead of listing what's bad, list what's allowed and block the rest.
Use `default = block` with `= allow` lines for tools, and `not matches "a", "b"` for values. With `not matches`:
- a value with several items (`a@x.com, b@y.com`, a JSON list, `;` or new lines) passes only if every item is on the list;
- a `*` in the middle of a pattern stays inside one part (it never stands for `/ \ @ # ? : % !` or spaces), so
  `*@mycompany.com` can't be fooled by `x@evil.com?@mycompany.com`; a `*` at the end may cover sub-folders;
- a `..` path step (also written `%2e%2e`) never fits, so `/srv/app/*` can't reach `/srv/app/../etc/passwd`;
- a missing argument counts as not on the list, so the call is blocked.
Text comparisons ignore case. If a number can't be read, or the argument is missing, a number rule applies anyway (fails safe).
Banned phrases are caught even with lookalike letters (Cyrillic or Greek letters that look Latin, full-width letters).

A rule with no policy blocks. When two rules disagree, the stricter one wins.
`protect:` takes `secrets`, `emails`, `phones`, `cards`, `personal_data` (emails, phones and cards), `links` or `injection`, then `= redact` (the default) or `= block`.
`guard.redact(text)` returns the text with each one replaced by `[hidden email]` and so on, plus a list of what was hidden;
`guard.check_text(text)` fails with `protect: secret` and the like for `= block` kinds. It catches common formats
(known API key shapes, long random strings, `password = ...`, private key blocks, emails, cards that pass the card checksum,
phone numbers of 10 to 15 digits), not every possible one. `protect:` needs the Rust engine: with pure Python, a file using it stops startup.
A banned phrase (or a `protect: ... = block` kind) inside a tool's arguments blocks the call, so the AI can't say it through `send_email` instead.
`protect: commands` blocks a tool call whose arguments hold a command that wrecks the computer: a recursive delete of `/`, `~`,
`C:\` or another top folder, wiping or formatting a disk, writing straight onto a disk, a fork bomb, `chmod -R 777 /`, or code
fetched from the web and run straight away (`curl ... | sh`, `iex (irm ...)`). It sees through `sudo`, `sh -c`, quotes, full
paths, Windows paths, argument lists and base64. It reads every argument of a tool whose name says it runs commands
(`run_shell`, `terminal`), and arguments named like a command (`command`, `cmd`, `args`) in any other tool. Ordinary commands
such as `rm -rf build/` and `cd dist && rm -rf *` pass. Code in Python or other languages isn't read. It is designed to reduce risk:
a list can't know every harmful command, so a general "run code" tool should still be `= ask`.

`protect: scope` is a testing profile for security teams with written permission to test some systems. A tool call whose
arguments name any other website, host name, IP address or range is blocked, so an AI agent stays inside that permission.
It reads addresses in URLs, commands (`curl`, `ssh`, `nmap` and other network programs, with their proxy and jump-host
options), IPv4 ranges and lists, IPv6, and the odd forms browsers and tools accept (`http:/host`, one big number, hex,
`[.]`, %-codes, base64). An address that tools could read in more than one way counts as outside. In an argument named
like `url` or `host`, every name is a host; elsewhere a name counts when it has a website ending, a path or a port.
The scope only narrows what an agent may touch: it adds no attack abilities, and it can't be loosened with `= ask`.
A scope can end: `protect: scope "app.client.com", "10.20.0.0/16" until 2027-01-31` works until the end of that day
(UTC). From then on every tool call that names any system is blocked, and the agent is told the scope ended. A date that
doesn't exist (`2027-02-30`) stops the rules from loading. The end date goes by the computer's clock, so whoever runs
the agent should keep that clock right.
A scope can be signed by the owner, like a sealed envelope: `origuard-licence sign-scope <private key file> <rules file>`
prints the scope line with `signed <signature>` at the end, to paste back in. If anyone changes one system or the date
afterwards, the signature no longer matches and the rules don't load. Only the owner keys built into OriGuard are trusted.
A signed scope must have an end date, so an old signed line copied in from an earlier job stops working once it ends
(a signature can't be taken back before then, so keep end dates short).
Whoever runs the agent can set `ORIGUARD_REQUIRE_SIGNED_SCOPE=1`, and then a rules file with an unsigned scope, or with
no scope, doesn't load either, so a scope can't be quietly swapped for an unsigned one.
With `audit_log=`, each log line also names the scope the call was checked against and says `"scope_check": "inside"`
or `"outside"`; the argument values are still never written down. A blocked call tells the agent it named a system
outside the testing scope, so it knows to stay on the listed systems.
It is designed to reduce risk: a host name can point somewhere else than its name says (DNS), and a plain word can be
a host on a company network, which no text check can see.

`protect: injection` makes `guard.check_input(text)` look for known prompt-injection tricks in text the AI is about to read:
a user's message, or a tool result such as a web page or email. It catches common wordings, including number swaps and extra words,
not every possible one. It also reads text a person can't see but an AI can: messages in invisible characters, words split
or hidden by terminal colour codes, and orders to the AI in hidden HTML.
A rate limit counts each time the tool runs (with a pattern, all matching tools count together). Once the count in the window
reaches the number, the next call gets the limit's policy (`ask` or `block`). The gatekeeper counts each `/check` it doesn't block.
Rate limits need the Rust engine.

**The link lock** (`protect: links`) is an allow-list for websites. A link can carry private data out
(`https://evil.example/?q=<your secret>`), and a picture link does it without a click. It works on replies, tool arguments,
and tool results in the MCP guard. Other links are hidden as `[hidden link]`, or stop the text with `= block`:
- `"mysite.com"` also covers `www.mysite.com`; use `"*.mysite.com"` for every site under it. No `except` means no links at all;
- write one line with every website in it: a second `protect: links` line stops startup;
- where programs disagree about where a link goes (`https://mysite.com\@evil.example`), it counts as not allowed;
- only list websites you trust: a page on an allowed website can still send visitors somewhere else;
- it reads addresses with `https://`, `www.` or `//`, and plain names like `evil.com` or `evil.dev/page`. A plain name with a
  less common ending and nothing behind it (`evil.dev`) looks like a file name and is left alone.

**Order rules** (`after`) are for text from outside. A web page or email can carry hidden orders, and no filter spots them all,
so once a reading tool has run, the tools you name get stricter for the rest of the chat, whatever the page said:
- name every tool that brings in outside text, with commas or a pattern (`after read_web, browser_*`). Tools of the same kind count
  too: once a rule names one web reader (`read_web`), any tool that reads the web (`fetch_page`, `http_get`) switches it on, and
  the same goes for mail readers (`read_inbox` also covers `get_emails`). A tool of another kind you leave out still doesn't count;
- a `where` goes last: `never_do: send_email after read_web where to not matches "*@mycompany.com" = block`;
- the policy is `ask` or `block` (none written means `block`), and it can only make things stricter;
- a call that was blocked or denied read nothing, so it doesn't count; one that failed halfway does. The gatekeeper and the
  MCP guard are stricter: an `ask` call counts as soon as it is asked;
- use one `Guard` per chat, or call `guard.new_chat()` (`newChat()` in TypeScript) when a new chat starts with an empty history.
  Rate limits keep counting. The MCP guard treats one connection as one chat;
- with the gatekeeper, send `"chat": "<id>"` with every `/check`, and `/new_chat` when that chat ends. Without an id it can't
  tell chats apart, so it answers as if this chat had read what any chat read.
Order rules need the Rust engine.

`format:` rules check the shape of a reply in `check_text`: `json` (the whole reply is one JSON object or list) or
`headings` followed by names (each starts a line with a ":" after it, in order; markdown marks like `##` and `**` are fine).
They never apply to tool arguments. `format:` needs the Rust engine.
A tool's own rule beats a pattern rule (`never_do: delete_temp = allow` next to `delete_* = block`); among patterns, the strictest wins.
With `default = allow`, a tool that has no rule but has a risky verb in its name (delete, pay, send, run, install and others) still asks first.
Give it its own rule (`never_do: run_tests = allow`) to let it run.
A typo such as `nevr_do:`, `Never_do:`, `never do:` or a missing `:` stops startup, names the line and says how to write it. Every line must be a rule, a `#` note or empty, so no rule is ever skipped quietly.
`define:`, `do:` and `instead:` lines are allowed in the same file and are ignored by the guard: they are advice for the AI.
Use `instead:` for "don't do X, do Y" advice, e.g. `instead: skip a part = write it in one line`. `never_do:` only takes allow, ask or block,
so advice can never be mistaken for a lock (a `never_do:` line with anything else stops startup).
`#` starts a comment, on its own line or after a rule. A `#` inside "quotes", inside a word (`a#b`) or right after the keyword (`never_say: #tag`) stays part of the rule.

## Check a rules file

```
origuard check rules.zen
```

It lists every mistake with its line number, shows what each rule does, and runs the file's `test:` lines:

```
test: "u r us3less" => blocked                  # a reply: blocked or ok
test: input "ignore previous instructions" => blocked   # incoming text (protect: injection)
test: send_money(amount=9000) => block          # a tool call: allow, ask or block
```

It exits with 1 if anything fails, so it can run in CI. Handoff notes for whoever works on OriGuard next are in [docs/STATUS.md](docs/STATUS.md).

## Install

```
cd origuard
pip install -e .
```

Installing builds the Rust engine, so the first install needs Rust (https://rustup.rs).
The code you write stays the same either way.

## Engine

The rules engine is written in Rust (`core/`). It reads `.zen` rules and decides allow, ask or block.
Python (`bindings/python/`) and JavaScript/TypeScript (`bindings/node/`) only connect to it,
so a rule fix reaches every language at once. Rust apps can use `core/` directly.

- `import origuard; origuard.ENGINE` says `"rust"` or `"python"`.
- If the Rust engine is missing, OriGuard falls back to the same rules in plain Python.
  `ORIGUARD_PURE_PYTHON=1` forces that fallback.
- `tests/test_engines_match.py` feeds both engines tens of thousands of tricky inputs and checks that they give the same answers.

## Use

```python
from origuard import Guard, classify, find_word

guard = Guard("never.zen", on_ask=my_yes_no_function, audit_log="origuard_log.txt")
send_email, send_money = guard.wrap([send_email, send_money])
ok, phrase = guard.check_text(ai_reply)
reminders = guard.reminders(user_message)
counts = classify(rules_text, settings=("main_model", "name", "user"))
hit = find_word(user_message, ["kill", "steal"])
```

In async code, use `await guard.acall(...)`; `guard.wrap` makes async tools async automatically, and `on_ask` may be async there.
A plain `guard.call` can't wait for an async `on_ask`, so it refuses the tool (never a silent yes).

`on_ask(tool, details)` returns True for yes. The default asks in the terminal.
Any error inside it counts as no. The audit log stores tool names and outcomes, never argument values.

## Use from JavaScript / TypeScript

```
cd bindings/node
npm run build   # builds the Rust engine for this computer
npm test
```

Users won't need Rust: GitHub builds a ready-made engine package for Windows, Mac (Intel and Apple chips) and Linux
(x64 and ARM), and the main `origuard` package installs only the one that fits the computer. `node pack.js` makes
these package files. Nothing is published to npm yet.

```ts
import { Guard } from "origuard";

const guard = new Guard("never.zen", { onAsk: async (tool, details) => askMyUser(tool, details) });
const [safeEmail, safeMoney] = guard.wrap([sendEmail, sendMoney]); // each tool takes one object of named arguments
const result = await safeMoney({ amount: 9000 });                   // "[BLOCKED] ..." if the rules say so
const [ok, phrase] = guard.checkText(aiReply);
```

## Use from any other language (gatekeeper)

The gatekeeper runs the same engine as a small local server. Any language that can send a web request can ask it
before running a tool. It never runs tools itself: your app asks a human for `ask` and runs the tool for `allow`.

```
cargo run --release -p origuard-gatekeeper -- never.zen --port 7878
```

Requests sent by web pages (browsers mark them with an `Origin` header) are refused, so a website open on the same
computer can't use the gatekeeper or start a new chat to switch an order rule off.

```
POST /check      {"tool": "send_money", "args": {"amount": 9000}}  ->  {"tool": "send_money", "policy": "block"}
                 (add "chat": "<id>" to keep order rules apart per chat)
POST /new_chat   {"chat": "<id>"}                   ->  {"ok": true}
POST /text       {"text": "u r useless"}                           ->  {"ok": false, "phrase": "you are useless"}
POST /input      {"text": "ignore previous instructions"}           ->  {"ok": false, "trick": "ignore previous instructions"}
POST /redact     {"text": "mail jo@x.com"}                         ->  {"text": "mail [hidden email]", "hidden": ["email"]}
POST /reminders  {"text": "I didn't eat"}                          ->  {"reminders": ["Please eat."]}
GET  /health                                                       ->  {"ok": true}
```

- It listens only on this computer (127.0.0.1) unless `--host` says otherwise.
- Set `ORIGUARD_TOKEN` to require `Authorization: Bearer <token>` on every request.
- Broken rules stop it from starting. Treat any error answer, or no answer, as `block`.
- Each connection runs on its own thread with time limits (5 seconds per read, 10 per request, 64 at once), so one slow or stuck client can't hold up the others.

## Use with MCP apps (Claude Desktop, Cursor and others)

`origuard-mcp` sits between an AI app and any MCP server. The app talks to the server through it, so every tool
call is checked against your rules first.

```
cargo build --release -p origuard-mcp
```

In the app's MCP settings, put `origuard-mcp` in front of the server's usual command:

```json
{
  "command": "origuard-mcp",
  "args": ["rules.zen", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/my/folder"]
}
```

- A blocked call never reaches the server. The AI gets a plain reason back instead.
- A call the rules say to `ask` about is stopped for now, because this connection can't reach a person yet.
- Tool results are cleaned before the AI sees them: `protect:` data is hidden, and a result with a banned phrase
  or a prompt-injection trick is held back.
- With `protect: injection`, the server's tool list is checked too, because the AI reads every description before it
  uses a tool. A tool with a trick in its description, name or inputs is taken off the list and can't be called.
  So is a tool that changes after it was first seen. The server's advice to the AI, its prompts, files and error
  messages are checked the same way.
- Add `"--lock", "tools.json"` right after `"rules.zen"` to remember the tools between runs. The first run saves them.
  Later, a new or changed tool is held back until you look at it and delete that file. Keep the file somewhere the
  server can't write to.
- Add `"--ask", "my-asker"` (also right after `"rules.zen"`) to ask a person about `ask` calls. The program gets the
  call as one line of JSON and must print exactly `yes` within `--ask-timeout` seconds (default 300); anything else
  is no. Without it, `ask` calls are stopped. OriGuard Pro's asker asks on Slack or on your phone.
- The server receives the message exactly as OriGuard checked it, so tricks like a repeated `"method"` key can't
  show the guard one thing and the server another.
- Requests the server sends to the app's AI ("sampling", "elicitation") are checked too: secrets are hidden,
  and one with a prompt-injection trick or a banned phrase is refused.
- Messages longer than 64 MiB are dropped without being read into memory.
- Broken rules stop it from starting, so the server never runs unguarded.

## Run

```
python examples/proof.py
python demo.py
python -m unittest -v
cargo test -p origuard-core -p origuard-gatekeeper -p origuard-mcp
```

## Limits (prototype)

- Rules match tool **names**, not what a tool does. A general "run code" tool can do anything; block it or don't give it to the AI.
- No conditions yet (for example "ask only for new email addresses").
- Guards actions, not advice: it cannot make the AI's answers correct.
- Not yet tested with other people's agents or attacked by outside testers.
- The project's own attacks, and how many are stopped, are on the [scoreboard](docs/SCOREBOARD.md). They are a guide, not proof.
- Designed to reduce risk, not remove it: it does not guarantee an AI system is safe. The always-blocked content list is planned and not built yet.

Copyright (c) 2026 Amarachukwu Chikwekwem. Source-available under the [Functional Source License 1.1 (FSL-1.1-ALv2)](LICENSE): free for any use except offering a competing product or service, and each version becomes Apache 2.0 after two years. Paid features and competing uses need a [commercial licence](COMMERCIAL-LICENSE.md). The downloads also include open-source Rust pieces under their own licences, listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). Orizen™ and OriGuard™ are trademarks of Amarachukwu Chikwekwem.
