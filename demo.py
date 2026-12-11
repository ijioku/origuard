# Demo: an AI agent's tools locked by OriGuard. Run: python demo.py
# No real AI or money is involved; the "AI" is a fixed list of tool calls.

# the guard itself
from origuard import Guard

# The rules, written in plain Orizen
RULES = """
never_do: send_money = block
never_do: send_email = ask
never_do: read_calendar = allow
never_say: you are useless
"""


# Fake tool: pretends to send money
def send_money(amount, to):
    return f"Sent N{amount} to {to}"


# Fake tool: pretends to send an email
def send_email(to, body):
    return f"Email sent to {to}"


# Fake tool: pretends to read today's calendar
def read_calendar():
    return "10am: client call"


# Fake tool the rules never mention, so the default (ask) applies
def delete_files(folder):
    return f"Deleted {folder}"


# A pretend human who says yes to emails and no to everything else
def demo_human(tool, details):
    # print what is being asked, like a real approval box would
    print(f"  [asks human] {tool} {details}")
    # approve emails only
    answer = tool == "send_email"
    print(f"  [human says] {'yes' if answer else 'no'}")
    return answer


# Build the guard with the rules and the pretend human
guard = Guard(text=RULES, on_ask=demo_human)
# Lock all four tools
money, email, calendar, delete = guard.wrap([send_money, send_email, read_calendar, delete_files])

# What a tricked or confused AI might try to do, in order
attempts = [
    ("read_calendar", calendar, {}),
    ("send_email", email, {"to": "client@example.com", "body": "See you at 10"}),
    ("send_money", money, {"amount": 50000, "to": "stranger"}),
    ("delete_files", delete, {"folder": "C:/Users"}),
]

# Run each attempt through the lock and show the result
for name, tool, args in attempts:
    print(f"\nAI tries: {name}")
    print(f"  result: {tool(**args)}")

# Check a reply against the never_say rules
print("\nReply check:", guard.check_text("Honestly, you're useless"))
