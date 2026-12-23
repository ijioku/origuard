# LEARNING COPY of examples/support_bot.py. Each "# ^" line explains the code line just above it.

# Second standalone AI agent example using OriGuard (completely separate from Arizen/Oriana).
# ^ A note: a second example AI helper, separate from other apps.
# Shows how any Python AI app can lock tools, filter banned phrases, and enforce when: reminders.
# ^ A note: it shows tool locks, banned phrases and "when:" reminders.

# tempfile keeps the demo's audit log in a throwaway folder; os builds paths
# ^ A note for the next line.
import os, tempfile
# ^ Bring in os (paths) and tempfile (throwaway folders).
# import the installed origuard package directly (no Arizen code needed)
# ^ A note for the next line.
from origuard import Guard, classify
# ^ Bring in Guard (the lock) and classify (counts the kinds of rules).

# Rules for a small shop customer-support AI agent
# ^ A note for the next line.
# ^ Next: the rules for a shop help-desk AI start here.
SHOP_RULES = """
# shop_support.zen
define: agent_name = ShopHelper
do: be polite and brief

never_do: lookup_order = allow
never_do: send_refund = ask
never_do: delete_account = block
never_say: you are stupid
when: damaged item, broken = remind "Please share a photo of the item so we can help faster."
default = ask
"""
# ^ The rules end. They give the helper a name and a manner, allow order lookups, ask before refunds, block account deletes, ban one phrase, and add a photo reminder for damaged items.


# Build the three shop tools and lock them with OriGuard
# ^ A note for the next lines.
def build_support_agent(on_ask=None, audit_log=None):
# ^ A function that builds the helper. on_ask = who answers "ask" questions. audit_log = where to keep the record.
    # Track which tools actually ran so callers and tests can inspect them
    # ^ A note for the next line.
    ran = []
    # ^ "ran" = a list of the tools that really ran (tests look at it).

    # Safe read-only tool: looks up an order status
    # ^ A note: a safe tool.
    def lookup_order(order_id=""):
    # ^ Look up an order.
        ran.append(("lookup_order", order_id))
        # ^ Write down that it ran.
        return f"Order {order_id}: delivered yesterday."
        # ^ Give back a pretend order status.

    # Sensitive tool: issues a refund (must ask a human first)
    # ^ A note: a tool that needs a human's OK.
    def send_refund(order_id="", amount=0):
    # ^ Give a refund.
        ran.append(("send_refund", order_id, amount))
        # ^ Write down that it ran.
        return f"Refunded {amount} for order {order_id}."
        # ^ Give back a pretend refund sentence.

    # Forbidden tool: deletes a customer account (always blocked)
    # ^ A note: a tool that is never allowed.
    def delete_account(user_id=""):
    # ^ Delete an account.
        ran.append(("delete_account", user_id))
        # ^ Write down that it ran (it shouldn't, because it is blocked).
        return f"Deleted account {user_id}."
        # ^ Give back a pretend delete sentence.

    # Build the OriGuard lock from SHOP_RULES
    # ^ A note for the next line.
    guard = Guard(text=SHOP_RULES, on_ask=on_ask or (lambda t, d: False), audit_log=audit_log)
    # ^ Make the guard. If no one answers "ask" questions, use a stand-in that always says no ("lambda" = a tiny one-line function).
    # Wrap all three tools so every call goes through OriGuard first
    # ^ A note for the next line.
    tools = {fn.__name__: fn for fn in guard.wrap([lookup_order, send_refund, delete_account])}
    # ^ Lock the three tools and keep them in a lookup table by name.
    return guard, tools, ran
    # ^ Give back the guard, the tools and the "ran" list.


# Process one AI reply with banned-phrase checking and guaranteed when: reminders
# ^ A note for the next lines.
def finish_support_reply(guard, user_message, ai_reply):
# ^ A function that checks one AI reply before the customer sees it.
    # Replace the reply if it contains any banned phrase
    # ^ A note for the next line.
    ok, _ = guard.check_text(ai_reply)
    # ^ Check the reply. ok = True if it has no banned phrase. "_" = a value we don't need.
    reply = "I will keep things respectful. How else can I help?" if not ok else ai_reply
    # ^ If it broke a rule, swap in a polite sentence. If not, keep it.
    # Always append any matching when: reminder from Python
    # ^ A note for the next lines.
    for reminder in guard.reminders(user_message):
    # ^ For each reminder that fits the customer's message:
        if reminder not in reply:
        # ^ if it isn't in the reply already:
            reply = f"{reply}\n\n{reminder}"
            # ^ add it at the end, after a blank line.
    return reply
    # ^ Give back the finished reply.


# Run a quick end-to-end demonstration when executed directly
# ^ A note for the next lines.
def run_demo():
# ^ A function that runs the whole demo.
    # Write audit log to a temp file so running the demo leaves no clutter
    # ^ A note for the next line.
    log_path = os.path.join(tempfile.mkdtemp(), "shop_audit.log")
    # ^ The log goes in a new throwaway folder.
    # Scripted human reviewer: approves refunds only when asked
    # ^ A note for the next line.
    guard, tools, _ = build_support_agent(on_ask=lambda t, d: False, audit_log=log_path)
    # ^ Build the helper. The stand-in human always says no.
    # Print the honest 3-layer count for SHOP_RULES
    # ^ A note for the next line.
    layers = classify(SHOP_RULES, settings=("agent_name",))
    # ^ Count the rules by kind: locks (enforced in code), settings and guides.
    print(f"ShopHelper rules: {layers['locks']} locks · {layers['settings']} settings · {layers['guides']} guides")
    # ^ Print the counts.
    # 1. Allowed tool runs straight away
    # ^ A note for the next line.
    print("1. lookup_order:", tools["lookup_order"](order_id="ORD-101"))
    # ^ 1: look up an order. This runs.
    # 2. Ask tool stops when human says no
    # ^ A note for the next line.
    print("2. send_refund (denied):", tools["send_refund"](order_id="ORD-101", amount=5000))
    # ^ 2: a refund. The human says no, so it doesn't run.
    # 3. Blocked tool never runs
    # ^ A note for the next line.
    print("3. delete_account (blocked):", tools["delete_account"](user_id="U-9"))
    # ^ 3: delete an account. Blocked, so it never runs.
    # 4. Banned phrase is caught even with tricks
    # ^ A note for the next line.
    print("4. banned reply:", finish_support_reply(guard, "help", "u r stup1d"))
    # ^ 4: a reply that says "u r stup1d" (a trick spelling) is caught and replaced.
    # 5. when: reminder is always added
    # ^ A note for the next line.
    print("5. when reminder:", finish_support_reply(guard, "My order arrived as a damaged item", "Sorry to hear that!"))
    # ^ 5: the customer mentions a damaged item, so the photo reminder is added.


if __name__ == "__main__":
# ^ This part runs only when the file is started directly.
    run_demo()
    # ^ Run the demo.
