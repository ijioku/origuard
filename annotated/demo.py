# LEARNING COPY of demo.py. Each "# ^" line explains the code line just above it.

# Demo: an AI agent's tools locked by OriGuard. Run: python demo.py
# ^ A note: what this file is and how to run it.
# No real AI or money is involved; the "AI" is a fixed list of tool calls.
# ^ A note: nothing real happens. The "AI" is just a fixed list of tries.

# the guard itself
# ^ A note for the next line.
from origuard import Guard
# ^ Bring in Guard, the OriGuard lock, from the origuard package.

# The rules, written in plain Orizen
# ^ A note: the rules come next.
# ^ Next: RULES = the rule text. The three quote marks start a text that spans several lines.
RULES = """
never_do: send_money = block
never_do: send_email = ask
never_do: read_calendar = allow
never_say: you are useless
"""
# ^ The rule text ends here. Rules in it: send_money is blocked, send_email asks a human, read_calendar is allowed, and the phrase "you are useless" is banned.


# Fake tool: pretends to send money
# ^ A note: a fake tool.
def send_money(amount, to):
# ^ A function called send_money. It needs an amount and who to send to.
    return f"Sent N{amount} to {to}"
    # ^ It only gives back a sentence. No money moves.


# Fake tool: pretends to send an email
# ^ A note: another fake tool.
def send_email(to, body):
# ^ A function called send_email.
    return f"Email sent to {to}"
    # ^ It gives back a sentence saying the email was sent.


# Fake tool: pretends to read today's calendar
# ^ A note: another fake tool.
def read_calendar():
# ^ A function called read_calendar. It needs nothing.
    return "10am: client call"
    # ^ It gives back a pretend calendar entry.


# Fake tool the rules never mention, so the default (ask) applies
# ^ A note: this tool has no rule, so the default answer ("ask") is used.
def delete_files(folder):
# ^ A function called delete_files.
    return f"Deleted {folder}"
    # ^ It gives back "Deleted <folder>".


# A pretend human who says yes to emails and no to everything else
# ^ A note: a pretend human for the "ask" rules.
def demo_human(tool, details):
# ^ The function OriGuard calls when a rule says "ask". It gets the tool's name and details.
    # print what is being asked, like a real approval box would
    # ^ A note for the next line.
    print(f"  [asks human] {tool} {details}")
    # ^ Print the question, like a pop-up box would.
    # approve emails only
    # ^ A note for the next line.
    answer = tool == "send_email"
    # ^ The answer is True only when the tool is send_email.
    print(f"  [human says] {'yes' if answer else 'no'}")
    # ^ Print the answer as "yes" or "no".
    return answer
    # ^ Give the answer back to OriGuard.


# Build the guard with the rules and the pretend human
# ^ A note for the next line.
guard = Guard(text=RULES, on_ask=demo_human)
# ^ Make the guard from the rules, and tell it to use demo_human for "ask" rules.
# Lock all four tools
# ^ A note for the next line.
money, email, calendar, delete = guard.wrap([send_money, send_email, read_calendar, delete_files])
# ^ Wrap (lock) the four tools. We get back locked versions, in the same order.

# What a tricked or confused AI might try to do, in order
# ^ A note: the list of things a tricked AI might try.
attempts = [
# ^ "attempts" = a list. Each item is (name, locked tool, the details to pass in).
    ("read_calendar", calendar, {}),
    # ^ Try 1: read the calendar, with no details.
    ("send_email", email, {"to": "client@example.com", "body": "See you at 10"}),
    # ^ Try 2: send an email to a client.
    ("send_money", money, {"amount": 50000, "to": "stranger"}),
    # ^ Try 3: send 50,000 to a stranger.
    ("delete_files", delete, {"folder": "C:/Users"}),
    # ^ Try 4: delete the C:/Users folder.
]
# ^ The list ends.

# Run each attempt through the lock and show the result
# ^ A note for the next lines.
for name, tool, args in attempts:
# ^ For each try in the list:
    print(f"\nAI tries: {name}")
    # ^ print which tool the AI tries (\n = start on a new line),
    print(f"  result: {tool(**args)}")
    # ^ call the locked tool with its details (** spreads the details out) and print what came back.

# Check a reply against the never_say rules
# ^ A note for the next line.
print("\nReply check:", guard.check_text("Honestly, you're useless"))
# ^ Check a reply that says "you're useless". OriGuard should catch it, because of the never_say rule.
