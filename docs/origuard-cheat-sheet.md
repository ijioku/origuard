# OriGuard Cheat Sheet

**OriGuard** (`origuard`) enforces Orizen (`.zen`) safety rules for any AI agent. Its rule engine is written in Rust, with Python and TypeScript packages and a gatekeeper server built on it (a pure-Python fallback is kept for older setups).

## Install
```bash
cd origuard
pip install -e .
```

## Quick Start
```python
from origuard import Guard, ZenError, classify, find_word

guard = Guard("never.zen", on_ask=my_yes_no, audit_log="origuard_log.txt")
# Or load from a string:
# guard = Guard(text="never_do: send_money = block")

# 1. Lock tool functions (call wrapped tools with keyword arguments)
send_email, send_money = guard.wrap([send_email, send_money])

# 2. Filter AI replies for banned phrases (catches split words, text-speak, dots, leetspeak)
ok, bad_phrase = guard.check_text(ai_reply)

# 3. Get guaranteed when: reminders triggered by the user's message
reminders = guard.reminders(user_message)

# 4. Count locks / settings / guides honestly
counts = classify(rules_text, settings=("main_model", "name", "user"))

# 5. Match tricked blocked words ("k1ll", "k i l l", "kiiill", "killing") without blocking "skill"
hit = find_word(user_message, ["kill", "steal"])
```

## API Reference

| Function / Method | Returns | What it does |
|---|---|---|
| `Guard(path=..., text=..., on_ask=..., audit_log=...)` | `Guard` | Parses `.zen` rules; raises `ZenError` with line numbers on any syntax mistake. |
| `guard.wrap([fn1, fn2])` | `list[callable]` | Wraps tool functions so every call checks rules first. |
| `guard.call(name, fn, **kwargs)` | Tool result or `[BLOCKED]`/`[DENIED]` | Runs a single tool through the guard. |
| `guard.policy_for(tool_name)` | `"allow"` \| `"ask"` \| `"block"` | Looks up the effective policy without running the tool. |
| `guard.check_text(reply)` | `(bool, str)` | `(True, "")` if clean, or `(False, phrase)` if a `never_say:` phrase matched. |
| `guard.reminders(user_text)` | `list[str]` | List of `when:` reminder strings triggered by `user_text`. |
| `classify(rules_text, settings=())` | `dict` | `{"locks": N, "settings": N, "guides": N}` |
| `find_word(text, words)` | `str` | First matched blocked word (or `""` if none). |

## Tool Outcomes
- **`block`**: Never runs. Returns `[BLOCKED] '<tool>' is forbidden by the rules. Not run.`
- **`ask` + human says no / error / Ctrl+C**: Never runs. Returns `[DENIED] A human said no to '<tool>'. Not run.`
- **`allow`** (or **`ask` + human says yes**): Runs the real function and returns its result.

## Fail-Safe Guarantees
- Unknown keyword typo (e.g. `nevr_do:`) → raises `ZenError` with line number.
- Two conflicting rules for the same tool → **stricter policy always wins** (`block > ask > allow`).
- Tool with no rule → uses `default` (which defaults to **`ask`**).
- Audit log stores **time, tool name, outcome, and argument names only** — never secret values.

## Run Tests & Demos
```bash
cd origuard
python -m unittest -v            # Python tests (Rust: cargo test)
python demo.py                   # Core tool-lock demo
python examples/support_bot.py   # Standalone second-agent demo
```
