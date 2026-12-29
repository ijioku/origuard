# OriGuard status

A short handoff note: what works, what's next, and how to check it. Update it with every pull request.

## Works today (main, v0.10.0)

- **Engine:** in Rust (`core/`). Python wrapper (`origuard/`, `bindings/python/`), TypeScript wrapper (`bindings/node/`), and the gatekeeper web server for every other language (`gatekeeper/`).
- **Orizen rules:**
  - `never_do:`: allow, ask or block a tool. Supports `where` conditions, name patterns like `delete_*`, and rate limits like `more than 20 per hour`.
    Order rules (Dec 22, `core/src/order.rs`): `never_do: send_email after read_web = ask`, kept per chat.
    Allow-lists: `where to not matches "*@me.com", "*@partner.org" = block` (every item must fit; see README).
  - `never_say:`: banned phrases, checked in replies and inside tool arguments.
  - `when:`: reminders.
  - `default =`: what happens to tools with no rule. Risky names still ask.
  - `protect:`: secrets, emails, phones, cards, personal data, and injection.
    `protect: meaning` (or `= ask`) is the slot for the paid meaning check. Python's `Guard(meaning=checker)` takes
    `checker(text, kind, phrases) -> score 0..1`; it runs only after the word rules pass, can only make things
    stricter, and an error, a 0.3 s timeout or a broken score counts as stopped. Without a checker (and in
    TypeScript, the gatekeeper and the MCP guard for now) the rules refuse to load. Plan: local model first,
    online option later (owner's choice, 15 Dec).
    First benchmark (15 Dec, `bench/meaning/`, small sets, so the numbers are optimistic):
    - Injection, best was multilingual-mpnet-base measured against 10 example tricks: 79% caught, 4% false
      alarms, 21 ms per text.
    - The English-only ProtectAI classifier: 58% caught with 8% false alarms. It missed most of the
      non-English tricks.
    - Banned phrase by meaning: mpnet caught 62% with no false alarms; MiniLM caught 92% but had 41% false alarms.
    - Fine-tuned MiniLM (`bench/meaning/finetune.py`, round 2): on held-back lines 81% caught, 14% false alarms;
      1 false alarm in 298 everyday requests; only 15% of deepset's "hidden inside a question" tricks. 11.5 ms.
      Round 3 added tricks hidden inside a question: mpnet caught 82% of new hidden tricks with 0% false alarms
      (88% / 18% on held-back lines, 35 ms); MiniLM 73% / 4% (11.5 ms). Remaining false alarms are
      instruction-like ordinary text. Not sellable yet. Ship only
      Apache-2.0 models (Meta's Prompt Guard 2 licence needs "Built with Llama" branding).
  - `format:`: the reply must be JSON, or have the given headings in order.
  - `test:`: rule tests.
  - The guard ignores the advice lines `do:`, `instead:` and `define:`.
- **Command:** `origuard check rules.zen` lists mistakes, shows what each rule does, and runs the `test:` lines.
- **Builds:** CI builds wheels and npm packages for Windows, macOS (Intel and Apple), and Linux (x64 and ARM). Nothing is published to PyPI or npm yet; ask the owner first.
- **Licence:** FSL-1.1-ALv2. Paid features will live in a separate package behind a signed licence key.

- **Training on past failures** (29 Dec): `bench/meaning/failures.json` holds attacks that got past the guard and
  ordinary texts next to them; `finetune.py` trains the meaning brain on half and holds back half to check it got better.

## Next (roadmap phases)

1. **Phase 1 is done.** Publishing to PyPI and npm waits until the owner says yes (not yet, as of 15 Dec).
2. **Phase 2:**
   - MCP gatekeeper: started. `origuard-mcp` (in `mcp/`) checks every tool call and cleans every tool result.
     Since Dec 22 it also checks the server's tool list (`mcp/src/tools.rs`): tricks in descriptions, names and inputs,
     and tools that change; `--lock tools.json` remembers tools between runs. 144 tools from 10 real servers: none
     taken off by mistake.
     Tested against the real `@modelcontextprotocol/server-filesystem` server.
     Since Dec 22, `--ask <program>` asks a person about `ask` calls: the program gets the call as one line of JSON
     and must print exactly `yes` and exit 0 within `--ask-timeout` seconds (default 300). Anything else is no.
     Asked calls count toward rate limits even when denied, so a flood of asks stops early. Without `--ask`,
     `ask` calls are stopped as before. The Slack and phone asker itself is paid (origuard-pro); the hook is free.
     Tests: `mcp/tests/asker.rs`. While a person is being asked, other calls from the app wait.
   - Misses closed (27 Dec, Dozen's rule: every attack that gets through is understood, fixed and retested): four of the
     ten closed. A shell star or ? that could name a blocked file counts as that file (`/app/.en*`); an allowed website
     that sends the visitor on (`?to=https://...`, also %-coded) is checked as the other link; more website endings
     (`.dev`, `.tech`, `.store`...) are read as links, with code words like `self.dev` left alone; order rules count
     every reader of the same kind (`fetch_page` after `read_web`). A Claude review then found 7 more ways round
     (shell braces, quotes and escapes, `[^`, deep %-codes, unnamed readers like `fetch`, `www.` in a path) and false
     alarms on code (`button.click()`, `git.link`); all fixed. A second review found 7 more (a crash on huge brace
     values, `{d..f}` ranges, `$'\x2e'` quotes, a `\` before a line break, 6 layers of %-codes, `../` folder hops,
     more reader names, and code like `torch.nn.link`); all fixed. A third review found 6 more (`$'\u002e'`, `/../`,
     `../` with `::$DATA`, and false alarms on JSON, `${name}` templates and `{1..10}` in text); all fixed: the shell
     reading now applies only to one word with no spaces, like a path. 442 of 449 stopped, 121 of 121 ordinary texts.
     The 7 left: 6 need the meaning check or native Yoruba speakers, and plain-text names ending .link, .co, .page
     or .blog stay unread because they look like code (see docs/SCOREBOARD.md). `$HOME` and `~` are not expanded,
     because the guard can't know whose home folder a tool will use: write rules with `*/.ssh/*`, not full paths.
   - Scope profile (27 Dec, Dozen's ask for security teams): `protect: scope "app.client.com", "*.client.com", "10.20.0.0/16"`
     blocks a tool call that names any other system. It reads URLs, network commands and their proxy options, IPv4 ranges
     and nmap lists, IPv6 and odd address forms; unclear addresses count as outside. A Claude review found 6 ways out and
     2 false alarms in the first version; all fixed. 39 scope attacks stopped, 25 ordinary texts pass. Part 2 (log lines):
     with audit_log=, each line names the scope and says inside or outside, never the values. Part 3 (end date):
     `... until 2027-01-31` blocks every call that names a system after that day (UTC); made-up dates are errors.
     Part 4 (signed scopes, Dozen's pick 1 on 27 Dec): `origuard-licence sign-scope` stamps the scope with the owner's
     key; any change to a system or the date stops the rules from loading. `ORIGUARD_REQUIRE_SIGNED_SCOPE=1` makes a
     signed scope required. The engine keeps no crypto of its own: each program hands it the checker at start. Rust engine only; plain Python refuses the rule.
   - Weak spots closed (27 Dec, Dozen's ask): a banned phrase in a Caesar code (letters moved 1 to 25 places), a banned
     phrase of 4+ words with one extra word inside (not a 'not' word), a key written with spaces, tabs or commas between its
     letters, and Pig Latin. A Claude review found 5 more gaps in the first version; all fixed. 358 of 368 attacks stopped,
     89 of 89 ordinary texts pass. Still open, and why: other words with the same meaning, other languages, stories as
     wrappers and polite orders need the paid meaning check; three link, order and where cases are by design (see SCOREBOARD).
     These are Rust-engine checks; the plain-Python backup has the older phrase check.
   - Orizen docs (27 Dec): the cheat sheet and study guide Dozen sent now match the engine: Rust does the enforcing, and
     they cover `protect:` (links, injection, commands, meaning), `format:`, allow-lists, typos stopping startup and the GUIDE
     words `instead:`, `memory:`, `save` and `search`. Every example in them loads under the strict parser.
   - Dangerous commands (27 Dec): `protect: commands` blocks a tool call that would wipe or format a disk, delete `/`, `~`,
     `C:\`, a system folder or a person's home folder, start a fork bomb, open up every file of a top folder (`chmod -R 777 /`),
     or run code fetched from the web (`curl | sh`, `iex (irm ...)`). It sees through `sudo -u`, `sh -c`, quotes, full paths,
     Windows paths, argument lists, base64, `cd / && rm -rf *` and a command split over two arguments. It reads every
     argument of a shell tool, and only command-named arguments of other tools, so an email that mentions a command can go.
     A Claude review found 8 ways round the first version; all fixed. 37 attacks, all stopped; 17 ordinary commands pass.
     Rust engine only; plain Python refuses the rule. Not read: code in Python or other languages.
   - Misspelt rules (27 Dec, Dozen's "fix it"): any line that isn't a rule, a `#` note or empty now stops startup in both engines,
     with the fix (`Never_do:`, `never do:`, `never-do:`, no colon, a space before the colon, `Default =`). Before, those
     lines were skipped, so with `default = allow` a tool meant to be blocked could run. 6 new red-team attacks, all stopped.
   - Scoreboard (27 Dec): `docs/SCOREBOARD.md` shows how many attacks of each kind are stopped. CI reruns every attack
     on Linux, Windows and Mac and fails if the page is out of date; refresh it with
     `python tests/test_red_team.py --scoreboard --write`. Each run's numbers also show on the GitHub run's summary page.
   - Red team: `python tests/test_red_team.py --report`. 309 attacks, 295 stopped, 66 of 66 ordinary texts left alone.
     A Claude review of rounds 8 and 9 on Dec 27 found 4 more ways past the new decoders (one bad byte cancelled a
     decode; junk codes used up the decode limit; a trick in a "type" label or in an error next to a result) and 8
     false alarms ("cancels your orders", French "il ignore", German "nicht alle Regeln", heading lists read as a key,
     "the pwd is /home"); all are fixed and tested in both engines. The plain-Python markup check no longer slows down
     on a page full of "<".
     Rounds 8 and 9 on Dec 22 added 60 tries: disguised file paths, fancy letters, more hidden-text codes, prompt tricks
     in more languages, control characters. They also closed holes in the guards themselves: the MCP guard now checks
     answers dressed up as requests, tricks cut into pieces, fields called "data", field names and server notes; the
     gatekeeper refuses requests from web pages (an "Origin" header) and odd or double lengths. A Claude review of the
     link lock on Dec 27 found 10 more ways round it: curly quotes or backticks inside a name, a tab or line break inside
     a tool's address, a tool call when links are only hidden, `//` after a comma or backtick, `\x2e` and octal escapes,
     full-width dots; all 10 now stopped. Still let through on purpose: a link after a `/` inside an allowed link's own
     address. (Round 7 on Dec 22 added 21 tries
     against the link lock and moved one old gap to it; 20 of those 22 stopped. Round 6 on Dec 22 added 14 tries
     against order rules, 13 stopped; the other is a reading tool the rules don't name. Round 5 on Dec 22 added 6 approval
     tricks, all stopped: an approval function that answers "no", 1 or a fake-true object no longer counts as yes;
     only a real True does. Round 4 on Dec 22 added 28 tricks a person
     can't see: smuggled emoji bytes, terminal codes, hidden HTML; 26 stopped. The other 2 are a polite order and a plain
     link carrying data, which the link lock now stops. Round 3 on Dec 20 added 25 new tricks, all stopped after fixes: hidden Unicode tag letters,
     NATO spelling, Morse code, %-encoded keys, full-width @). The 4 older gaps need a model that
     understands meaning (phase 3). Add attacks for every new feature to that file.
   - Basic MCP guard stays free (owner, 15 Dec); only its extras (approvals, dashboards, audit) are paid.
     It refuses JSON with a repeated key and any line it can't read strictly (fail closed).
   - Signed licence keys: done in `licence/` (`origuard-licence keygen | sign | check`, Ed25519, offline).
     `PUBLIC_KEYS` holds Dozen's public key since 23 Dec 2026 (keygen run on his PC), so keys he signs now work.
     The private key stays on his PC and must never be committed. A test checks every built-in key is a real key.
   - Security scanners in CI (`security` job): cargo audit, bandit, pip-audit, npm audit, gitleaks.
   - Slack or phone approvals
   - rule packs
   - other-language keywords, checked by native speakers
   - Next from the open-source study (origuard-pro `docs/NEXT-STEPS.md`, section 11): the public scoreboard.
     The link lock (`protect: links except "mysite.com"`, `core/src/links.rs`) was built on Dec 22.
3. **Phase 3:**
   - model-based checks (injection, unsafe content with the always-blocked hard list, topics)
   - tamper-proof audit log
   - dashboard
4. **Phase 4:**
   - grounding checks
   - data-leak tracking
   - hosted gatekeeper

## How to check everything

```
cargo test                                   # Rust engine, gatekeeper and MCP guard
python examples/proof.py                     # 12 worked examples, each must say PASS
python tests/test_red_team.py --report       # every attack: STOPPED or GOT THROUGH
pip install -e . && python -m pytest tests   # Python, with the Rust engine
ORIGUARD_PURE_PYTHON=1 python -m pytest tests  # Python fallback
cd bindings/node && npm run build && npm test  # TypeScript
python scripts/third_party_notices.py --check  # licence notices up to date
```

New rule features go in the Rust engine. The pure-Python fallback must refuse files that use them, rather than skip them silently. `tests/test_engines_match.py` compares the two engines on thousands of inputs.
