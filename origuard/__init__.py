# OriGuard: reads Orizen (.zen) safety rules and locks an AI's tools with them.
# Python is the lock. The .zen file is the list of rules. The AI never decides.

# json writes audit log lines; re for text cleanup; time for log timestamps
import json, re, time
# functools.wraps keeps a wrapped tool's real name and help text
from functools import wraps
# Path handles file paths on Windows, Mac and Linux
from pathlib import Path

# The three policies a tool can have, from weakest to strictest
POLICIES = ("allow", "ask", "block")
# Strength of each policy, so the stricter rule always wins
STRENGTH = {"allow": 0, "ask": 1, "block": 2}
# Keywords OriGuard understands; any other "word:" line is an error (when: added for reminder rules)
KNOWN = ("never_do:", "never_say:", "when:", "default")


# The error raised when a .zen file has a mistake, with the line number
class ZenError(ValueError):
    pass


# One parsed set of rules: per-tool policies, the default, and banned phrases
class Rules:
    # Start with an empty rule set that asks about unknown tools
    def __init__(self):
        # tool name -> "allow" / "ask" / "block"
        self.tools = {}
        # what happens to a tool with no rule: ask a human (safe default)
        self.default = "ask"
        # phrases the AI must never say, already cleaned up for matching
        self.never_say = []
        # when: rules, each one is (list of cleaned trigger phrases, reminder text to add)
        self.when = []


# Make a tool name easy to compare: lowercase, spaces to underscores
def clean_name(name):
    # e.g. " Send Email " becomes "send_email"
    return re.sub(r"\s+", "_", str(name).strip().lower())


# Basic cleanup: lowercase, expand short forms, letters and numbers only, one space between words
def _basic(text):
    # lowercase everything so "YOU ARE" matches "you are"
    low = str(text).lower()
    # turn curly apostrophes into plain ones
    low = low.replace("’", "'")
    # expand common short forms so "you're" matches "you are"
    for short, full in (("'re", " are"), ("n't", " not"), ("'m", " am"), ("'s", " is")):
        low = low.replace(short, full)
    # replace anything that is not a letter or number with a space
    low = re.sub(r"[^a-z0-9]+", " ", low)
    # squeeze many spaces into one and trim the ends
    return " ".join(low.split())


# Make text easy to compare: basic cleanup, then text-speak back into full words ("u r useless" -> "you are useless")
def clean_text(text):
    # swap each text-speak word for its full form, leave other words alone
    return " ".join(TEXT_SPEAK.get(word, word) for word in _basic(text).split())


# Text-speak words and what they stand for
TEXT_SPEAK = {"u": "you", "r": "are", "ya": "you", "yu": "you", "ur": "you are", "youre": "you are", "im": "i am",
              # short forms typed without the apostrophe, expanded the same way as "didn't" -> "did not"
              "didnt": "did not", "dont": "do not", "doesnt": "does not", "havent": "have not",
              "hasnt": "has not", "hadnt": "had not", "isnt": "is not", "wasnt": "was not"}
# Number and symbol swaps people use to dodge filters ("us3l3ss"), turned back into letters
LEET = str.maketrans("013457", "oieast")


# Squash text to letters only, undoing number swaps, so "use less" and "u.s.3.l.e.s.s" both become "useless"
def squash(text):
    # basic cleanup only (no text-speak, so dotted single letters stay letters), undo number swaps, drop every space
    return _basic(text).translate(LEET).replace(" ", "")


# Endings that turn a blocked word into another form of it (kill -> kills, killing, killed, killer)
WORD_ENDINGS = ("", "s", "es", "d", "ed", "ing", "er", "ers")


# Squeeze stretched letters into one, so "kiiill" and "kill" both become "kil"
def _unstretch(word):
    # any letter repeated 2+ times in a row becomes a single letter
    return re.sub(r"(.)\1+", r"\1", word)


# Turn text into simple words for the blocked-word check, undoing common tricks
def _word_tokens(text):
    # lowercase so "KILL" matches "kill"
    low = str(text).lower()
    # "!" or "|" between letters stands for i, as in "k!ll"
    low = re.sub(r"(?<=[a-z])[!|](?=[a-z])", "i", low)
    # "@" between letters stands for a, as in "r@pe"
    low = re.sub(r"(?<=[a-z])@(?=[a-z])", "a", low)
    # "$" before a letter stands for s, as in "$teal"
    low = re.sub(r"\$(?=[a-z])", "s", low)
    # basic cleanup, then undo number swaps ("k1ll" -> "kill")
    words = _basic(low).translate(LEET).split()
    # join runs of single letters back into one word, so "k i l l" and "k.i.l.l" become "kill"
    out, run = [], []
    for w in words:
        # a single letter joins the current run
        if len(w) == 1:
            run.append(w)
            continue
        # a longer word ends the run: save the joined run first (only if it had 2+ letters)
        if len(run) > 1:
            out.append("".join(run))
        # a lone single letter stays as it was
        elif run:
            out.append(run[0])
        # start a fresh run, then keep the longer word
        run = []
        out.append(w)
    # save a run left over at the end of the text
    if len(run) > 1:
        out.append("".join(run))
    elif run:
        out.append(run[0])
    # squeeze stretched letters in every word ("kiiill" -> "kil")
    return [_unstretch(w) for w in out]


# True if one text word is the blocked root or a form of it ("killing" for "kill"), but not a different word ("skill")
def _same_word(word, root):
    # the word must start with the root and end with one of the allowed endings
    return word.startswith(root) and word[len(root):] in WORD_ENDINGS


# Find the first blocked word (or phrase) in the text; returns it, or "" if none is found
# Catches k1ll, k i l l, kiiill and kill/killing/killed/killer, but not "skill". Synonyms and other languages are NOT caught.
def find_word(text, words):
    # turn the text into cleaned-up words once
    tokens = _word_tokens(text)
    # check each blocked word or phrase in the order given
    for original in words:
        # clean the blocked word the same way ("hurt dozen" -> ["hurt", "dozen"])
        roots = _word_tokens(original)
        # skip empty entries
        if not roots:
            continue
        # slide along the text looking for the words in a row
        for start in range(len(tokens) - len(roots) + 1):
            # every word of the phrase must match the text word in the same place
            if all(_same_word(tokens[start + i], root) for i, root in enumerate(roots)):
                return original
    # nothing blocked was found
    return ""


# Names of the lock keywords: Python enforces these, the AI cannot skip them
LOCK_LINE = re.compile(r"^(never_do\b|never_say\b|when:|default\b)")
# Guide lines: sent to the AI as advice, followed on a best-effort basis
GUIDE_LINE = re.compile(r"^(do:|save\b|search\b|memory:)")


# Count the 3 layers in Orizen text: locks (Python enforces), settings (define: names the app uses), guides (AI best effort)
def classify(rules_text, settings=()):
    # setting names the app really reads, cleaned for matching (e.g. "main_model", "name")
    known = {clean_name(s) for s in settings}
    # start every layer at zero
    counts = {"locks": 0, "settings": 0, "guides": 0}
    # look at each line of the rules
    for raw in str(rules_text).splitlines():
        # drop spaces at both ends
        line = raw.strip()
        # skip empty lines and # comments
        if not line or line.startswith("#"):
            continue
        # never_do, never_say, when: and default are locks
        if LOCK_LINE.match(line):
            counts["locks"] += 1
        # define: is a setting if the app knows the name, otherwise just a guide for the AI
        elif line.startswith("define:"):
            # the name before "=", e.g. "main_model"
            name = clean_name(line[len("define:"):].split("=", 1)[0])
            counts["settings" if name in known else "guides"] += 1
        # do:, save, search and memory: are guides
        elif GUIDE_LINE.match(line):
            counts["guides"] += 1
    # hand back the three counts
    return counts


# Read one when: line, e.g. when: skipped food, didn't eat = remind "Please eat."; returns (phrases, text) or an error message
def _parse_when(body):
    # the trigger words go before "=", the action after it
    triggers, eq, action = body.partition("=")
    # no "=" at all is a mistake
    if not eq:
        return None, "when: needs '= remind \"text\"'"
    # the action must be remind followed by text in quotes (straight or curly)
    found = re.fullmatch(r'\s*remind\s+["\u201c](.+?)["\u201d]\s*', action)
    # missing remind word or missing quoted text is a mistake
    if not found:
        return None, 'when: needs remind followed by text in quotes, e.g. = remind "Please eat."'
    # commas mean OR: each part is one trigger phrase, cleaned like never_say
    phrases = [clean_text(p) for p in triggers.split(",")]
    # drop parts that were empty after cleaning
    phrases = [p for p in phrases if p]
    # no trigger words is a mistake
    if not phrases:
        return None, "when: has no trigger words before '='"
    # hand back the phrases and the reminder text
    return (phrases, found.group(1).strip()), ""


# Save a tool rule, but never let a later rule make an earlier one weaker
def _set_rule(rules, tool, policy):
    # look up any rule already saved for this tool
    old = rules.tools.get(tool)
    # keep whichever rule is stricter
    if old is None or STRENGTH[policy] > STRENGTH[old]:
        rules.tools[tool] = policy


# Read Orizen rule text and turn it into a Rules object (fails closed)
def parse_rules(text, source="<rules>"):
    # start with an empty rule set
    rules = Rules()
    # collect every mistake so the user sees them all at once
    errors = []
    # go through the text line by line, counting from 1
    for number, raw in enumerate(str(text).splitlines(), start=1):
        # drop spaces at both ends
        line = raw.strip()
        # skip empty lines and # comments
        if not line or line.startswith("#"):
            continue
        # a safety rule: never_do: tool = policy
        if line.startswith("never_do:"):
            # take everything after "never_do:"
            body = line[len("never_do:"):].strip()
            # drop a "| note" written after the rule, e.g. "send_email = ask | show draft"
            body = body.split("|", 1)[0]
            # split "tool = policy" into its two halves (policy may be missing)
            tool, _, policy = body.partition("=")
            # clean both halves
            tool, policy = clean_name(tool), policy.strip().lower()
            # a rule with no tool name is a mistake
            if not tool:
                errors.append(f"{source} line {number}: never_do has no tool name")
                continue
            # no policy written means block (fail closed, never silently allow)
            if not policy:
                policy = "block"
            # an unknown policy is a mistake; block the tool to stay safe
            if policy not in POLICIES:
                errors.append(f"{source} line {number}: unknown policy '{policy}' (use allow, ask or block)")
                policy = "block"
            # save the rule, keeping the stricter one if repeated
            _set_rule(rules, tool, policy)
        # a banned phrase: never_say: phrase
        elif line.startswith("never_say:"):
            # clean the phrase so small spelling changes still match
            phrase = clean_text(line[len("never_say:"):])
            # only save phrases that still have words in them
            if phrase:
                rules.never_say.append(phrase)
        # a reminder rule: when: words = remind "text"
        elif line.startswith("when:"):
            # read the trigger words and the reminder text
            rule, problem = _parse_when(line[len("when:"):])
            # a broken when: line is a mistake with its line number
            if problem:
                errors.append(f"{source} line {number}: {problem}")
            # a good one is saved
            else:
                rules.when.append(rule)
        # what to do with tools that have no rule: default = ask
        elif line.startswith("default"):
            # take the value after "="
            value = line.partition("=")[2].strip().lower()
            # only accept a real policy
            if value in POLICIES:
                rules.default = value
            # anything else is a mistake; keep the safe default
            else:
                errors.append(f"{source} line {number}: default must be allow, ask or block")
        # define:, do:, save, search and memory: are Orizen personality lines; the guard ignores them
        elif re.match(r"^(define:|do:|save\b|search\b|memory:)", line):
            continue
        # any other "word:" line is probably a typo like "nevr_do:"
        elif re.match(r"^[a-z_]+:", line):
            # name the bad keyword in the error
            word = line.split(":", 1)[0]
            errors.append(f"{source} line {number}: unknown keyword '{word}:' (did you mean never_do:, never_say: or when:?)")
    # refuse to start with broken rules, listing every mistake found
    if errors:
        raise ZenError("\n".join(errors))
    # hand back the finished rules
    return rules


# Default way to ask a human: type "yes" in the terminal; anything else means no
def terminal_ask(tool, details):
    # show which tool the AI wants to run
    print(f"\n[ORIGUARD] The AI wants to run: {tool}")
    # show every detail, with hidden control characters made visible
    for key, value in details.items():
        print(f"  {key}: {_visible(value)}")
    # wait for the human; closed input or Ctrl+C counts as no
    try:
        return input("Allow this action? Type 'yes' to confirm: ").strip().lower() == "yes"
    except (EOFError, KeyboardInterrupt):
        return False


# Turn hidden terminal codes into visible text so nothing can hide in the approval box
def _visible(value):
    # keep normal printable characters, show the rest as codes like \x1b
    return "".join(ch if ch in "\n\t" or ch.isprintable() else repr(ch)[1:-1] for ch in str(value))


# The lock itself: checks every tool call against the rules before it runs
class Guard:
    # Load rules from a .zen file path, or from rule text with text=
    def __init__(self, path=None, text=None, on_ask=terminal_ask, audit_log=None):
        # read the file if a path was given
        if path is not None:
            text = Path(path).read_text(encoding="utf-8")
            source = str(path)
        # otherwise use the text given directly
        else:
            source = "<text>"
        # parse the rules (raises ZenError if they are broken)
        self.rules = parse_rules(text or "", source)
        # the function that asks a human yes/no; apps can swap in a button or WhatsApp message
        self.on_ask = on_ask
        # optional file where every decision is written down
        self.audit_log = audit_log

    # Work out the policy for one tool name, without running anything
    def policy_for(self, tool):
        # use the tool's own rule, or the default if it has none
        return self.rules.tools.get(clean_name(tool), self.rules.default)

    # Write one decision to the audit log (tool name and outcome only, never the values)
    def _log(self, tool, outcome, details):
        # do nothing if no log file was chosen
        if not self.audit_log:
            return
        # build the log line: time, tool, outcome, and only the names of the arguments
        entry = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "tool": tool,
                 "outcome": outcome, "arg_names": sorted(details)}
        # add the line to the end of the log file
        with open(self.audit_log, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")

    # Check the rules, ask if needed, and only then run the real tool
    def call(self, tool, func, **kwargs):
        # clean the tool name for matching and logging
        name = clean_name(tool)
        # find out what the rules say
        policy = self.policy_for(name)
        # blocked tools never run, whatever anyone says
        if policy == "block":
            self._log(name, "blocked", kwargs)
            return f"[BLOCKED] '{name}' is forbidden by the rules. Not run."
        # "ask" tools need a clear yes from a human
        if policy == "ask":
            # any error inside the ask step counts as no
            try:
                approved = bool(self.on_ask(name, kwargs))
            except Exception:
                approved = False
            # a no (or anything that is not yes) stops the tool
            if not approved:
                self._log(name, "denied", kwargs)
                return f"[DENIED] A human said no to '{name}'. Not run."
            # remember that a human approved it
            self._log(name, "approved", kwargs)
        # allowed tools run straight away
        else:
            self._log(name, "allowed", kwargs)
        # only now does the real tool run
        return func(**kwargs)

    # Wrap a list of tool functions so every call goes through the guard
    def wrap(self, funcs):
        # build a guarded copy of each function
        return [self._wrap_one(f) for f in funcs]

    # Wrap a single tool function
    def _wrap_one(self, func):
        # keep the original name and help text on the wrapped version
        @wraps(func)
        # the guarded version only takes named arguments, so the approval box can show them
        def guarded(**kwargs):
            return self.call(func.__name__, func, **kwargs)
        # hand back the guarded version
        return guarded

    # Check an AI reply (or user message) for banned phrases; returns (ok, phrase)
    def check_text(self, text):
        # clean the text the same way the phrases were cleaned
        cleaned = f" {clean_text(text)} "
        # the same words with number swaps undone, to catch "us3l3ss"
        unleet = f" {cleaned.strip().translate(LEET)} "
        # the text with every space removed too, to catch "use less" and "u.s.e.l.e.s.s"
        squashed = squash(text)
        # look for each banned phrase
        for phrase in self.rules.never_say:
            # whole-word matches, with and without number swaps
            if f" {phrase} " in cleaned or f" {phrase.translate(LEET)} " in unleet:
                return False, phrase
            # squashed match only for phrases of 2+ words, so "never_say: kill" does not block "skill"
            if " " in phrase and squash(phrase) in squashed:
                return False, phrase
        # nothing banned was found
        return True, ""

    # Find the when: reminders a user message triggers; returns a list of reminder texts (each only once)
    def reminders(self, user_text):
        # clean the message like the trigger phrases were cleaned, with spaces at both ends for whole-word matching
        cleaned = f" {clean_text(user_text)} "
        # collect the matching reminders
        found = []
        # check every when: rule
        for phrases, text in self.rules.when:
            # any one phrase is enough (comma = OR); skip reminders already found
            if any(f" {p} " in cleaned for p in phrases) and text not in found:
                found.append(text)
        # hand back the reminders
        return found
