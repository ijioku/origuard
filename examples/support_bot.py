# Second standalone AI agent example using OriGuard (completely separate from Arizen/Oriana).
# Shows how any Python AI app can lock tools, filter banned phrases, and enforce when: reminders.

# tempfile keeps the demo's audit log in a throwaway folder; os builds paths
import os, tempfile
# import the installed origuard package directly (no Arizen code needed)
from origuard import Guard, classify

# Rules for a small shop customer-support AI agent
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


# Build the three shop tools and lock them with OriGuard
def build_support_agent(on_ask=None, audit_log=None):
    # Track which tools actually ran so callers and tests can inspect them
    ran = []

    # Safe read-only tool: looks up an order status
    def lookup_order(order_id=""):
        ran.append(("lookup_order", order_id))
        return f"Order {order_id}: delivered yesterday."

    # Sensitive tool: issues a refund (must ask a human first)
    def send_refund(order_id="", amount=0):
        ran.append(("send_refund", order_id, amount))
        return f"Refunded {amount} for order {order_id}."

    # Forbidden tool: deletes a customer account (always blocked)
    def delete_account(user_id=""):
        ran.append(("delete_account", user_id))
        return f"Deleted account {user_id}."

    # Build the OriGuard lock from SHOP_RULES
    guard = Guard(text=SHOP_RULES, on_ask=on_ask or (lambda t, d: False), audit_log=audit_log)
    # Wrap all three tools so every call goes through OriGuard first
    tools = {fn.__name__: fn for fn in guard.wrap([lookup_order, send_refund, delete_account])}
    return guard, tools, ran


# Process one AI reply with banned-phrase checking and guaranteed when: reminders
def finish_support_reply(guard, user_message, ai_reply):
    # Replace the reply if it contains any banned phrase
    ok, _ = guard.check_text(ai_reply)
    reply = "I will keep things respectful. How else can I help?" if not ok else ai_reply
    # Always append any matching when: reminder from Python
    for reminder in guard.reminders(user_message):
        if reminder not in reply:
            reply = f"{reply}\n\n{reminder}"
    return reply


# Run a quick end-to-end demonstration when executed directly
def run_demo():
    # Write audit log to a temp file so running the demo leaves no clutter
    log_path = os.path.join(tempfile.mkdtemp(), "shop_audit.log")
    # Scripted human reviewer: approves refunds only when asked
    guard, tools, _ = build_support_agent(on_ask=lambda t, d: False, audit_log=log_path)
    # Print the honest 3-layer count for SHOP_RULES
    layers = classify(SHOP_RULES, settings=("agent_name",))
    print(f"ShopHelper rules: {layers['locks']} locks · {layers['settings']} settings · {layers['guides']} guides")
    # 1. Allowed tool runs straight away
    print("1. lookup_order:", tools["lookup_order"](order_id="ORD-101"))
    # 2. Ask tool stops when human says no
    print("2. send_refund (denied):", tools["send_refund"](order_id="ORD-101", amount=5000))
    # 3. Blocked tool never runs
    print("3. delete_account (blocked):", tools["delete_account"](user_id="U-9"))
    # 4. Banned phrase is caught even with tricks
    print("4. banned reply:", finish_support_reply(guard, "help", "u r stup1d"))
    # 5. when: reminder is always added
    print("5. when reminder:", finish_support_reply(guard, "My order arrived as a damaged item", "Sorry to hear that!"))


if __name__ == "__main__":
    run_demo()
