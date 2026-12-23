# OriGuard Study Guide (For Developers & Learners)

## 1. What OriGuard Is (ELI5)
Imagine an AI agent is a **smart intern** with access to company buttons: *Read Calendar*, *Send Email*, *Send Money*, *Delete Files*.
You don't just *hope* the intern remembers your rules — you put a **locked glass cover** over the buttons.
- **Orizen (`.zen` files)** = the written rules.
- **OriGuard (`origuard`)** = the **lockbox** sitting between the AI and the real tools: a Rust engine used from Python, TypeScript or the gatekeeper server.

The AI can *ask* to press a button, but **OriGuard decides** whether the button is allowed, needs a human `yes`, or is permanently blocked.

---

## 2. How OriGuard Works (Step by Step)
1. **Load & Verify (Fail-Closed):** `Guard("never.zen")` reads your `.zen` rules. If there is a typo like `nevr_do:` or a broken `when:` line, it raises `ZenError` with the exact line number instead of starting unprotected.
2. **Conflict Resolution:** If two rules mention the same tool (`ask` and `block`), **the stricter rule always wins** (`block > ask > allow`).
3. **Wrap Tools:** `guard.wrap([send_email, send_money])` returns guarded versions of your Python functions.
4. **Enforce Before Execution:** When the AI calls a tool:
   - `block` → stops immediately (`[BLOCKED]`).
   - `ask` → calls `on_ask(tool, details)` (terminal prompt, web button, or WhatsApp approval). Any crash, empty input, or Ctrl+C counts as **no** (`[DENIED]`).
   - `allow` (or approved `ask`) → runs the real function.
5. **Check Replies & Add Reminders:** After the AI answers, `guard.check_text(reply)` catches banned phrases (including split words, text-speak, dots, and number swaps), and `guard.reminders(user_text)` returns any `when:` reminders Python must append.
6. **Privacy-Safe Audit Log:** If `audit_log="origuard_log.txt"` is set, OriGuard writes JSON lines with timestamp, tool name, outcome, and argument *names* — never the private email body or payment details.

---

## 3. Minimal Working Example
```python
from origuard import Guard, classify

RULES = """
never_do: lookup_order = allow
never_do: send_refund = ask
never_do: delete_account = block
never_say: you are stupid
when: damaged item, broken = remind "Please share a photo of the item."
default = ask
"""

def lookup_order(order_id=""): return f"Order {order_id}: shipped"
def send_refund(order_id="", amount=0): return f"Refunded {amount}"
def delete_account(user_id=""): return f"Deleted {user_id}"

guard = Guard(text=RULES, on_ask=lambda tool, details: False, audit_log="origuard_log.txt")
lookup_order, send_refund, delete_account = guard.wrap([lookup_order, send_refund, delete_account])

print(lookup_order(order_id="101"))          # Runs (allowed)
print(send_refund(order_id="101", amount=50)) # [DENIED] (human said no)
print(delete_account(user_id="U1"))          # [BLOCKED] (never runs)
print(guard.check_text("u r stup1d"))        # (False, 'you are stupid')
print(guard.reminders("my item is broken"))  # ['Please share a photo of the item.']
```

See the full standalone second-agent example in `origuard/examples/support_bot.py`.

---

## 4. Honest Limits (Know What OriGuard Does NOT Do)
- **Tool names, not tool internals:** OriGuard locks by tool name. A generic `run_shell` tool can do anything — keep it `block` or `ask`.
- **No per-argument conditions yet:** e.g., *"allow refunds under ₦5,000, ask above"* is not built yet.
- **Synonyms & other languages:** `never_say:` and `find_word()` catch spelling tricks (`k1ll`, `use less`, `u r useless`), not every synonym (`worthless`) or every language. Real safety is `never_do:` (blocking dangerous actions).
- **Status:** Source-available under PolyForm Perimeter 1.0.0 (see LICENSE); paid features under the commercial licence (see COMMERCIAL-LICENSE.md).

---

## 5. Quick Self-Check Quiz
1. What happens if `on_ask` throws an unexpected Python error?
2. Does the audit log save the text of an email the AI tried to send?
3. If `never_do: send_email = allow` appears after `never_do: send_email = block`, which one wins?
4. Why does `find_word("great skill", ["kill"])` return `""` instead of blocking it?
5. How do you install `origuard` locally for another Python project?

<details>
<summary><b>Click to check answers</b></summary>

1. It counts as **no** (`[DENIED]`) — fail-closed.
2. **No.** Only timestamp, tool name, outcome, and argument *names*.
3. **`block` wins** — stricter rules always beat weaker ones.
4. `find_word` matches word stems + allowed endings (`kill`, `killing`, `killed`, `killer`), never prefixes like `skill`.
5. Run `cd origuard` then `pip install -e .`.

</details>

Next: [OriGuard Cheat Sheet](origuard-cheat-sheet.md) · [Orizen Study Guide](orizen-study-guide.md) · [Orizen Cheat Sheet](orizen-cheat-sheet.md)
