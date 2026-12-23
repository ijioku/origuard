# LEARNING COPY of origuard/__init__.py. Each "# ^" line explains the code line just above it.

# OriGuard: reads Orizen (.zen) safety rules and locks an AI's tools with them.
# Python is the lock. The .zen file is the list of rules. The AI never decides.

# fnmatch handles wildcard patterns like "*.env"; json writes audit log lines; re for text cleanup; time for log timestamps
import fnmatch, json, math, re, time, unicodedata
# ^ Load Python's ready-made toolboxes: wildcards, JSON, maths, regular expressions (text patterns), time, and Unicode character facts.
# inspect spots async functions; warnings explains a refused async ask
import inspect, warnings
# ^ inspect (look at functions) and warnings (print a warning without stopping).
# functools.wraps keeps a wrapped tool's real name and help text
from functools import wraps
# ^ Borrow "wraps" from functools.
# os reads the ORIGUARD_PURE_PYTHON switch; Path handles file paths on Windows, Mac and Linux
import os
# ^ Load os (to read settings from the computer's environment).
from pathlib import Path
# ^ Borrow Path (file paths that work on every system).

# The rule engine is written in Rust (origuard/_native) and shared with every other language.
# If the Rust engine is missing (or ORIGUARD_PURE_PYTHON=1 is set), the same rules run in plain Python below.
try:
# ^ try = "attempt this block; if an ImportError happens, jump to except".
    if os.environ.get("ORIGUARD_PURE_PYTHON") == "1":
    # ^ If the computer setting ORIGUARD_PURE_PYTHON is "1"...
        raise ImportError("pure Python requested")
        # ^ ...pretend the Rust engine is missing (raise = throw an error on purpose).
    from . import _native
    # ^ Load the Rust engine (from this same folder: the ".").
except ImportError:
# ^ If it couldn't be loaded...
    _native = None
    # ^ ...note that there is no Rust engine (None = nothing).
# Which engine is running: "rust" or "python"
ENGINE = "rust" if _native is not None else "python"
# ^ "rust" if the Rust engine loaded, else "python".

# The three policies a tool can have, from weakest to strictest
POLICIES = ("allow", "ask", "block")
# ^ A tuple (a fixed list) of the three policy words.
# Strength of each policy, so the stricter rule always wins
STRENGTH = {"allow": 0, "ask": 1, "block": 2}
# ^ A dictionary: policy -> strength number (0, 1, 2), so max() can find the strictest.
# Keywords OriGuard understands; any other "word:" line is an error (when: added for reminder rules)
KNOWN = ("never_do:", "never_say:", "when:", "default")
# ^ The old basic keywords (kept for the pure-Python engine).


# The error raised when a .zen file has a mistake, with the line number
# What Guard says when rules use protect: meaning but no meaning checker was given (same words as the Rust engine)
MEANING_NEEDS_CHECKER = ("protect: meaning needs a meaning checker (the origuard-pro add-on). "
# ^ A fixed message, split over 3 lines (Python joins texts in brackets automatically)...
                         "Without one OriGuard won't start, so the check is never skipped by accident. "
                         # ^ (second part)
                         "Remove the line, or install and set up origuard-pro.")
                         # ^ (third part)
_MEANING_POOL = None
# ^ The pool of helper threads for meaning checks: none yet (made when first needed).


# Threads that run meaning checks, so a slow checker can be timed out
def _meaning_pool():
# ^ Get the helper-thread pool, making it the first time.
    global _MEANING_POOL
    # ^ "global" = we mean the one variable for the whole file, not a new local one.
    if _MEANING_POOL is None:
    # ^ Not made yet?
        import concurrent.futures
        # ^ load Python's thread tools (only now, to save start-up time)
        _MEANING_POOL = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="origuard-meaning")
        # ^ make a pool of up to 4 workers (like 4 cashiers), named "origuard-meaning..."
    return _MEANING_POOL
    # ^ Give back the pool.


class ZenError(ValueError):
# ^ The ZenError type: a kind of ValueError (it "inherits" from ValueError, like a child class).
    pass
    # ^ Nothing extra inside ("pass" = do nothing).


# One parsed set of rules: per-tool policies, the default, and banned phrases
class Rules:
# ^ The Rules class: the pure-Python rule notebook (same fields as the Rust Rules).
    # Start with an empty rule set that asks about unknown tools
    def __init__(self):
    # ^ __init__ runs when a new Rules is made. self = the object being made.
        # tool name -> "allow" / "ask" / "block"
        self.tools = {}
        # ^ an empty dictionary
        # tool name -> list of (arg_name, operator, expected_value, policy) conditional rules from "where"
        self.conditions = {}
        # ^ an empty dictionary
        # what happens to a tool with no rule: ask a human (safe default)
        self.default = "ask"
        # ^ unknown tools ask
        # phrases the AI must never say, already cleaned up for matching
        self.never_say = []
        # ^ an empty list
        # when: rules, each one is (list of cleaned trigger phrases, reminder text to add)
        self.when = []
        # ^ an empty list
        # protect: data kinds, each one is (kind, "redact" or "block"); needs the Rust engine
        self.hide = []
        # ^ an empty list
        # rate limits, each one is (tool, most uses, window in seconds, policy); needs the Rust engine
        self.limits = []
        # ^ an empty list
        # protect: injection; needs the Rust engine
        self.check_injection = False
        # ^ off
        # protect: meaning: "" (off), "block" or "ask"; needs a meaning checker (origuard-pro)
        self.meaning = ""
        # ^ off
        # format: rules, as written (e.g. "json"); needs the Rust engine
        self.formats = []
        # ^ an empty list


# Characters that take no space and can be slipped inside a word to break it up (zero-width, soft hyphen, direction marks)
INVISIBLE_RE = re.compile("[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")
# ^ A compiled pattern (regular expression) that matches any invisible character in this list of ranges.


# Make a tool name easy to compare: lowercase, plain letters, invisible characters gone, and spaces, "-", "."
# and "/" (and each new word in camelCase) as "_": " Send Email ", "sendEmail" and "send-email" all become "send_email"
def clean_name(name):
# ^ Tidy a tool name (Python version of the Rust clean_name).
    visible = INVISIBLE_RE.sub("", str(name)).strip()
    # ^ Remove invisible characters, and spaces at both ends.
    split = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", visible)
    # ^ Put a space before a capital that follows a small letter or digit ("deleteFiles" -> "delete Files").
    return re.sub(r"[\s\-./]+", "_", fold(split))
    # ^ Fold lookalikes, then turn runs of spaces, -, . and / into one "_".


# Lookalike letters turned into plain ones, so "ｕｓｅｌｅｓｓ" and "usеless" (Cyrillic "е") match "useless"
FULL_WIDTH = {i: i - 0xFEE0 for i in range(0xFF01, 0xFF5F)}
# ^ A dictionary: wide character number -> normal character number (for the full-width range).
FOLD = dict(FULL_WIDTH)
# ^ Start the fold table as a copy of it.
FOLD.update({ord(k): v for k, v in {
# ^ Add the lookalike letters (ord = a character's number):
    # Cyrillic lookalikes
    "а": "a", "в": "b", "е": "e", "ё": "e", "з": "3", "і": "i", "ї": "i", "ј": "j", "к": "k", "м": "m", "н": "h",
    # ^ (Russian lookalikes)
    "о": "o", "р": "p", "с": "c", "т": "t", "у": "y", "х": "x", "ѕ": "s", "ԁ": "d", "ӏ": "l", "һ": "h", "ԛ": "q",
    # ^ (more)
    "ԝ": "w",
    # ^ (more)
    # Greek lookalikes
    "α": "a", "β": "b", "ε": "e", "η": "n", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u",
    # ^ (Greek lookalikes)
    "χ": "x", "ϲ": "c",
    # ^ (more)
    # other common stand-ins
    "ı": "i", "ɡ": "g", "ℓ": "l"}.items()})
    # ^ (others; .items() turns the inner dictionary into pairs for the loop)


# Lowercase, then plain letters for lookalikes (full-width, Cyrillic, Greek)
def fold(text):
# ^ Fold text.
    return str(text).lower().translate(FOLD)
    # ^ Lowercase, then swap characters using the fold table (translate).


# Basic cleanup: lowercase, plain letters, expand short forms, letters and numbers only, one space between words
def _basic(text):
# ^ Basic cleanup (the _ in the name means "for inside use").
    # lowercase everything so "YOU ARE" matches "you are", and lookalike letters become plain ones
    low = fold(text)
    # ^ fold it
    # turn curly apostrophes into plain ones
    low = low.replace("’", "'")
    # ^ curly apostrophe -> straight
    # expand common short forms so "you're" matches "you are"
    for short, full in (("'re", " are"), ("n't", " not"), ("'m", " am"), ("'s", " is")):
    # ^ for each short form and its full form...
        low = low.replace(short, full)
        # ^ ...replace it
    # invisible characters vanish, so "ki\u200bll" is still one word
    low = INVISIBLE_RE.sub("", low)
    # ^ remove invisible characters
    # replace anything that is not a letter or number with a space
    low = re.sub(r"[^a-z0-9]+", " ", low)
    # ^ everything that isn't a-z or 0-9 becomes a space
    # squeeze many spaces into one and trim the ends
    return " ".join(low.split())
    # ^ split into words and join with single spaces


# Make text easy to compare: basic cleanup, then text-speak back into full words ("u r useless" -> "you are useless")
def clean_text(text):
# ^ Clean text for matching.
    # swap each text-speak word for its full form, leave other words alone
    return " ".join(TEXT_SPEAK.get(word, word) for word in _basic(text).split())
    # ^ Basic cleanup, then each word swapped for its full form if it is text-speak (.get(word, word) = the full form, or the word itself).


# Text-speak words and what they stand for
TEXT_SPEAK = {"u": "you", "r": "are", "ya": "you", "yu": "you", "ur": "you are", "youre": "you are", "im": "i am",
# ^ A dictionary of text-speak words -> full words...
              # short forms typed without the apostrophe, expanded the same way as "didn't" -> "did not"
              "didnt": "did not", "dont": "do not", "doesnt": "does not", "havent": "have not",
              # ^ (more)
              "hasnt": "has not", "hadnt": "had not", "isnt": "is not", "wasnt": "was not"}
              # ^ (more)
# Number and symbol swaps people use to dodge filters ("us3l3ss"), turned back into letters
LEET = str.maketrans("013457", "oieast")
# ^ A swap table: 0->o, 1->i, 3->e, 4->a, 5->s, 7->t.


# Squash text to letters only, undoing number swaps, so "use less" and "u.s.3.l.e.s.s" both become "useless"
def squash(text):
# ^ Squash text to letters only.
    # basic cleanup only (no text-speak, so dotted single letters stay letters), undo number swaps, drop every space
    return _basic(text).translate(LEET).replace(" ", "")
    # ^ clean, swap numbers back, remove spaces


# Endings that turn a blocked word into another form of it (kill -> kills, killing, killed, killer)
WORD_ENDINGS = ("", "s", "es", "d", "ed", "ing", "er", "ers")
# ^ The word endings that still count as the same word.


# Squeeze stretched letters into one, so "kiiill" and "kill" both become "kil"
def _unstretch(word):
# ^ Squeeze stretched letters.
    # any letter repeated 2+ times in a row becomes a single letter
    return re.sub(r"(.)\1+", r"\1", word)
    # ^ A pattern "(.)\1+" = one character followed by itself again; replace the whole run with one.


# Turn text into simple words for the blocked-word check, undoing common tricks
def _word_tokens(text):
# ^ Clean text into words for the blocked-word check.
    # lowercase so "KILL" matches "kill", and lookalike letters become plain ones
    low = fold(text)
    # ^ fold
    # "!" or "|" between letters stands for i, as in "k!ll"
    low = re.sub(r"(?<=[a-z])[!|](?=[a-z])", "i", low)
    # ^ ! or | between letters -> i
    # "@" between letters stands for a, as in "r@pe"
    low = re.sub(r"(?<=[a-z])@(?=[a-z])", "a", low)
    # ^ @ between letters -> a
    # "$" before a letter stands for s, as in "$teal"
    low = re.sub(r"\$(?=[a-z])", "s", low)
    # ^ $ before a letter -> s
    # basic cleanup, then undo number swaps ("k1ll" -> "kill")
    words = _basic(low).translate(LEET).split()
    # ^ clean, swap numbers back, split into words
    # join runs of single letters back into one word, so "k i l l" and "k.i.l.l" become "kill"
    out, run = [], []
    # ^ two empty lists: out (the result) and run (single letters being collected)
    for w in words:
    # ^ for each word:
        # a single letter joins the current run
        if len(w) == 1:
        # ^ a single letter?
            run.append(w)
            # ^ add it to the run
            continue
            # ^ next word
        # a longer word ends the run: save the joined run first (only if it had 2+ letters)
        if len(run) > 1:
        # ^ the run had 2+ letters?
            out.append("".join(run))
            # ^ join them into one word
        # a lone single letter stays as it was
        elif run:
        # ^ just one letter? (elif = "else if")
            out.append(run[0])
            # ^ keep it as it was
        # start a fresh run, then keep the longer word
        run = []
        # ^ empty the run
        out.append(w)
        # ^ keep the longer word
    # save a run left over at the end of the text
    if len(run) > 1:
    # ^ a run of 2+ left at the end?
        out.append("".join(run))
        # ^ join it
    elif run:
    # ^ one letter left?
        out.append(run[0])
        # ^ keep it
    # squeeze stretched letters in every word ("kiiill" -> "kil")
    return [_unstretch(w) for w in out]
    # ^ squeeze every word (a "list comprehension": a one-line loop that builds a list)


# True if one text word is the blocked root or a form of it ("killing" for "kill"), but not a different word ("skill")
def _same_word(word, root):
# ^ Is word the root plus an allowed ending?
    # the word must start with the root and end with one of the allowed endings
    return word.startswith(root) and word[len(root):] in WORD_ENDINGS
    # ^ starts with the root, and what's left is an allowed ending


# Find the first blocked word (or phrase) in the text; returns it, or "" if none is found
# Catches k1ll, k i l l, kiiill and kill/killing/killed/killer, but not "skill". Synonyms and other languages are NOT caught.
def find_word(text, words):
# ^ Find the first blocked word in the text.
    # turn the text into cleaned-up words once
    tokens = _word_tokens(text)
    # ^ clean the text into words
    # check each blocked word or phrase in the order given
    for original in words:
    # ^ for each blocked word:
        # clean the blocked word the same way ("hurt dozen" -> ["hurt", "dozen"])
        roots = _word_tokens(original)
        # ^ clean it the same way
        # skip empty entries
        if not roots:
        # ^ empty?
            continue
            # ^ skip it
        # slide along the text looking for the words in a row
        for start in range(len(tokens) - len(roots) + 1):
        # ^ for each place the phrase could start:
            # every word of the phrase must match the text word in the same place
            if all(_same_word(tokens[start + i], root) for i, root in enumerate(roots)):
            # ^ do all its words match there?
                return original
                # ^ yes: give it back
    # nothing blocked was found
    return ""
    # ^ nothing found: empty text


# Names of the lock keywords: Python enforces these, the AI cannot skip them
LOCK_LINE = re.compile(r"^(never_do\b|never_say\b|when:|protect:|format:|default\b)")
# ^ A pattern for lock lines (^ = at the start; \b = end of a word).
# Guide lines: sent to the AI as advice, followed on a best-effort basis
GUIDE_LINE = re.compile(r"^(do:|instead:|save\b|search\b|memory:)")
# ^ A pattern for guide lines.


# Count the 3 layers in Orizen text: locks (Python enforces), settings (define: names the app uses), guides (AI best effort)
def classify(rules_text, settings=()):
# ^ Count the 3 layers.
    # setting names the app really reads, cleaned for matching (e.g. "main_model", "name")
    known = {clean_name(s) for s in settings}
    # ^ the known setting names, cleaned (a set = a list with no repeats, fast to search)
    # start every layer at zero
    counts = {"locks": 0, "settings": 0, "guides": 0}
    # ^ all counts start at 0
    # look at each line of the rules
    for raw in str(rules_text).splitlines():
    # ^ for each line:
        # drop spaces at both ends
        line = raw.strip()
        # ^ trim spaces
        # skip empty lines and # comments
        if not line or line.startswith("#"):
        # ^ empty or a comment?
            continue
            # ^ skip it
        # never_do, never_say, when: and default are locks
        if LOCK_LINE.match(line):
        # ^ a lock?
            counts["locks"] += 1
            # ^ add 1 to locks
        # define: is a setting if the app knows the name, otherwise just a guide for the AI
        elif line.startswith("define:"):
        # ^ a define: line?
            # the name before "=", e.g. "main_model"
            name = clean_name(line[len("define:"):].split("=", 1)[0])
            # ^ the name before "="
            counts["settings" if name in known else "guides"] += 1
            # ^ a setting if known, else a guide
        # do:, save, search and memory: are guides
        elif GUIDE_LINE.match(line):
        # ^ a guide line?
            counts["guides"] += 1
            # ^ add 1 to guides
    # hand back the three counts
    return counts
    # ^ give back the counts


# Read one when: line, e.g. when: skipped food, didn't eat = remind "Please eat."; returns (phrases, text) or an error message
def _parse_when(body):
# ^ Read one when: line. Gives back (result, error message); one of them is empty.
    # the trigger words go before "=", the action after it
    triggers, eq, action = body.partition("=")
    # ^ cut at the first "=" (eq is "=" if found, "" if not)
    # no "=" at all is a mistake
    if not eq:
    # ^ no "="?
        return None, "when: needs '= remind \"text\"'"
        # ^ error
    # the action must be remind followed by text in quotes (straight or curly)
    found = re.fullmatch(r'\s*remind\s+["\u201c](.+?)["\u201d]\s*', action)
    # ^ the action must look like: remind "text" (the pattern checks this)
    # missing remind word or missing quoted text is a mistake
    if not found:
    # ^ no match?
        return None, 'when: needs remind followed by text in quotes, e.g. = remind "Please eat."'
        # ^ error
    # commas mean OR: each part is one trigger phrase, cleaned like never_say
    phrases = [clean_text(p) for p in triggers.split(",")]
    # ^ cut the triggers at commas and clean each
    # drop parts that were empty after cleaning
    phrases = [p for p in phrases if p]
    # ^ drop empty ones
    # no trigger words is a mistake
    if not phrases:
    # ^ none left?
        return None, "when: has no trigger words before '='"
        # ^ error
    # hand back the phrases and the reminder text
    return (phrases, found.group(1).strip()), ""
    # ^ success: (phrases, the text inside the quotes), no error


# Operators allowed inside a "where" condition on a never_do: rule
WHERE_RE = re.compile(r'^\s*([a-zA-Z_][a-zA-Z0-9_]*)\s+(>=|<=|>|<|==|!=|not matches|matches|contains)\s+(.+?)\s*$')
# ^ The pattern for "where" conditions: a name, an operator, then a value.
# One quoted pattern in a list such as "a", 'b'
PATTERN_ITEM_RE = re.compile(r"\s*(\"[^\"]*\"|'[^']*')\s*(?:,|$)")
# ^ The pattern for one quoted item in a list.


# Read '"a", "b"' as a list of patterns, or None unless every item is quoted
def _pattern_list(raw):
# ^ Read a list of quoted patterns.
    out, pos, raw = [], 0, raw.strip()
    # ^ empty result, position 0, and the text trimmed
    while pos < len(raw):
    # ^ while text is left:
        m = PATTERN_ITEM_RE.match(raw, pos)
        # ^ try to match one quoted item here
        if not m:
        # ^ not a quoted item?
            return None
            # ^ not a list
        out.append(m.group(1)[1:-1])
        # ^ save the item without its quotes ([1:-1] = cut first and last character)
        pos = m.end()
        # ^ move past it
    return out or None
    # ^ the list, or None if empty


# The separate items in an argument value: "a@x.com, b@y.com" or ["a", "b"] holds two.
# An allow-list must fit every item, so a second address can't ride along with an allowed one.
def _value_items(actual):
# ^ Split one argument value into its items.
    items = [re.sub(r"^[\s\"'\[\]]+|[\s\"'\[\]]+$", "", p) for p in re.split(r"[,;\n\r]", actual)]
    # ^ cut at , ; and line breaks, and trim spaces, quotes and brackets off each piece
    items = [p for p in items if p]
    # ^ drop empty ones
    return items or [""]
    # ^ the items, or one empty item


# Characters a "*" in the middle of an allow-list pattern never stands for (see the Rust engine)
def _crosses_a_boundary(c):
# ^ Is this a "fence" character a middle star may not jump over?
    return c in "/\\@#?:" or c.isspace() or unicodedata.category(c) == "Cc"
    # ^ slashes, @, #, ?, :, spaces, or control characters (category "Cc")


# Split a wildcard pattern into "*" and one-character pieces ("?", "[set]" or a plain character)
def _pattern_pieces(pattern):
# ^ Cut a wildcard pattern into pieces.
    pieces, i = [], 0
    # ^ empty list, position 0
    while i < len(pattern):
    # ^ while pattern is left:
        c = pattern[i]
        # ^ this character
        i += 1
        # ^ move on
        if c == "*":
        # ^ a star?
            if not pieces or pieces[-1] != "*":
            # ^ unless the last piece is also a star...
                pieces.append("*")
                # ^ ...add a star
        elif c == "[":
        # ^ an opening bracket?
            j = i
            # ^ look ahead from here
            if j < len(pattern) and pattern[j] == "!":
            # ^ skip a "!"
                j += 1
                # ^ (skip)
            if j < len(pattern) and pattern[j] == "]":
            # ^ skip a "]" at the start
                j += 1
                # ^ (skip)
            while j < len(pattern) and pattern[j] != "]":
            # ^ find the closing "]"
                j += 1
                # ^ (move on)
            if j >= len(pattern):
            # ^ none found?
                pieces.append(("plain", "["))
                # ^ treat "[" as a plain character
            else:
            # ^ otherwise:
                pieces.append(("set", pattern[i - 1:j + 1]))
                # ^ the whole [set] is one piece
                i = j + 1
                # ^ continue after it
        elif c == "?":
        # ^ a question mark?
            pieces.append(("one", c))
            # ^ it matches one character
        else:
        # ^ anything else:
            pieces.append(("plain", c))
            # ^ a plain character
    return pieces
    # ^ give back the pieces


# True if text fits an allow-list pattern: a "*" that isn't last stays inside one part, and ".." never fits
def _allow_list_match(text, pattern):
# ^ The strict allow-list match (same rules as the Rust version).
    # "%2e%2e%2f" is "../" once a web server or tool decodes it
    steps = text.lower().replace("%2e", ".").replace("%2f", "/").replace("%5c", "/")
    # ^ decode web-encoded dots and slashes
    if any(step == ".." for step in re.split(r"[/\\]", steps)):
    # ^ any ".." folder step?
        return False
        # ^ never allowed
    pieces = _pattern_pieces(pattern)
    # ^ cut the pattern into pieces
    last = len(pieces) - 1
    # ^ the number of the last piece

    def fits(piece, c):
    # ^ A small helper inside: does one character fit one (non-star) piece?
        kind, value = piece
        # ^ the piece's kind and value
        if kind == "one":
        # ^ "?"
            return True
            # ^ fits anything
        if kind == "plain":
        # ^ a plain character
            return value == c
            # ^ must be the same
        return fnmatch.fnmatchcase(c, value)
        # ^ a [set]: let fnmatch decide
    can = [True] + [False] * len(pieces)
    # ^ the row of true/false boxes: 0 pieces fit, the rest not yet
    for j, piece in enumerate(pieces):
    # ^ leading stars can match nothing:
        can[j + 1] = can[j] and piece == "*"
        # ^ (so they fit too)
    for c in text:
    # ^ for each character of the text:
        nxt = [False] * (len(pieces) + 1)
        # ^ the next row
        for j, piece in enumerate(pieces):
        # ^ for each piece:
            if piece == "*":
            # ^ a star:
                nxt[j + 1] = nxt[j] or (can[j + 1] and (j == last or not _crosses_a_boundary(c)))
                # ^ it matches nothing, or swallows c (a middle star may not swallow a fence)
            else:
            # ^ other pieces:
                nxt[j + 1] = can[j] and fits(piece, c)
                # ^ the earlier pieces fit and this one fits c
        can = nxt
        # ^ this row becomes the current one
    return can[len(pieces)]
    # ^ fits only if all pieces fit the whole text


# Read a number like Python's float(), but only plain digits (full-width ones count): "５000" works,
# other scripts' digits do not, so a lookalike can't slip past a limit (the Rust engine reads numbers the same way)
def _to_number(text):
# ^ Read a number (fails with an error if it's not a plain, finite number).
    plain = str(text).translate(FULL_WIDTH).strip()
    # ^ wide digits -> normal, then trim
    if not plain.isascii():
    # ^ any non-English characters?
        raise ValueError(f"not a plain number: {text!r}")
        # ^ error (!r shows the text with quotes)
    value = float(plain)
    # ^ read it as a decimal number (Python's float also throws an error if it can't)
    # "nan" and "inf" are not amounts: treating them as unreadable makes the rule apply (fail closed)
    if not math.isfinite(value):
    # ^ not a real, finite number (nan or infinity)?
        raise ValueError(f"not a finite number: {text!r}")
        # ^ error
    return value
    # ^ give back the number


# Parse one "where arg op value" clause; returns (arg, op, value) or an error message
def _parse_where(expr):
# ^ Read one where condition.
    m = WHERE_RE.match(expr)
    # ^ match the pattern
    if not m:
    # ^ no match?
        return None, "invalid where clause (use: where arg > 5000, matches \"*.env\", not matches \"*@me.com\", contains \"text\", == or !=)"
        # ^ error
    arg, op, raw_val = clean_name(m.group(1)), m.group(2).lower(), m.group(3).strip()
    # ^ the name (cleaned), the operator (lowercase), the value (trimmed)
    if op in ("matches", "not matches"):
    # ^ a pattern operator?
        items = _pattern_list(raw_val)
        # ^ try reading a list of patterns
        if items and len(items) > 1:
        # ^ more than one?
            return (arg, op, items), ""
            # ^ success with the list
    # Strip matching surrounding quotes if provided
    if len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ('"', "'"):
    # ^ the value has matching quotes around it?
        val = raw_val[1:-1]
        # ^ take what's inside
    else:
    # ^ otherwise
        val = raw_val
        # ^ keep it as it is
    # Numeric operators must have a valid number in the rule itself
    if op in (">", ">=", "<", "<="):
    # ^ a number operator?
        try:
        # ^ try to read it as a number:
            val = _to_number(val)
            # ^ (read it)
        except ValueError:
        # ^ if that fails...
            return None, f"where '{arg} {op} {raw_val}' needs a number"
            # ^ ...error
    return (arg, op, val), ""
    # ^ success: (name, operator, value), no error


# Check whether a tool's runtime keyword arguments match one parsed "where" condition (fails closed on bad numbers)
def _match_where(cond, kwargs):
# ^ Does one where condition fit the call's arguments? kwargs = the arguments as a dictionary.
    arg, op, expected = cond
    # ^ unpack the condition into its three parts
    # Match argument name case-insensitively
    actual = None
    # ^ the argument's value (none yet)
    found = False
    # ^ was the argument found?
    for k, v in kwargs.items():
    # ^ for each argument name and value:
        if clean_name(k) == arg:
        # ^ the same name, once cleaned?
            actual, found = v, True
            # ^ take its value and note it was found
            break
            # ^ stop looking
    # A missing argument: number rules fail closed (a missing amount could be anything), != matches, others do not
    if not found:
    # ^ missing?
        return op in (">", ">=", "<", "<=", "!=", "not matches")
        # ^ number rules and "not" rules count as matched (fail closed); others don't
    # wildcard rules: every item of the value must fit an allow-list; any item fitting a block-list counts
    if op in ("matches", "not matches"):
    # ^ a pattern rule?
        s_actual = INVISIBLE_RE.sub("", str(actual)).lower()
        # ^ remove invisible characters and lowercase
        patterns = [str(p).lower() for p in (expected if isinstance(expected, list) else [expected])]
        # ^ the pattern(s) as a lowercase list (isinstance checks whether it's already a list)

        def fits(item):
        # ^ helper: does an item fit any pattern?
            return any(fnmatch.fnmatchcase(item, p) for p in patterns)
            # ^ (any pattern fits)

        def allowed(item):
        # ^ helper: does an item fit any allowed pattern (strict)?
            return any(_allow_list_match(item, p) for p in patterns)
            # ^ (any fits)
        if op == "matches":
        # ^ "matches" (a block-list)?
            return fits(s_actual) or any(fits(i) for i in _value_items(s_actual))
            # ^ the whole value or any item fits
        return not all(allowed(i) for i in _value_items(s_actual))
        # ^ "not matches" (an allow-list): fires unless every item fits
    # Numeric comparisons: parse strings like "50000" and fail closed (match) if unparseable
    if op in (">", ">=", "<", "<="):
    # ^ a number rule?
        try:
        # ^ try:
            num = _to_number(str(actual).replace(",", ""))
            # ^ read the value as a number (commas dropped)
        except (ValueError, TypeError):
        # ^ unreadable...
            return True
            # ^ ...counts as matched (fail closed)
        if op == ">":
        # ^ >?
            return num > expected
            # ^ (compare)
        if op == ">=":
        # ^ >=?
            return num >= expected
            # ^ (compare)
        if op == "<":
        # ^ <?
            return num < expected
            # ^ (compare)
        return num <= expected
        # ^ the only one left: <=
    # String and wildcard comparisons (case-insensitive)
    s_actual = str(actual).lower()
    # ^ lowercase the argument
    s_exp = str(expected).lower()
    # ^ lowercase the rule's value
    if op == "contains":
    # ^ contains?
        return s_exp in s_actual
        # ^ is it inside?
    if op == "==":
    # ^ ==?
        return s_actual == s_exp
        # ^ identical?
    if op == "!=":
    # ^ !=?
        return s_actual != s_exp
        # ^ different?
    return False
    # ^ anything else: no match


# True if a tool name is a pattern such as "delete_*" rather than one exact name
def is_pattern(name):
# ^ Does the name have wildcard characters?
    return any(c in name for c in "*?[")
    # ^ true if any of * ? [ is in it


# Verbs that make an unknown tool risky: with default = allow, such a tool still asks first
RISKY_VERBS = ("delete", "remove", "drop", "destroy", "erase", "wipe", "purge", "truncate", "overwrite",
# ^ The risky verbs (same list as the Rust engine)...
               "pay", "transfer", "withdraw", "refund", "charge", "buy", "purchase",
               # ^ (money words)
               "send", "publish", "upload",
               # ^ (sending words)
               "run", "exec", "execute", "shell", "sudo", "chmod", "install", "uninstall", "deploy",
               # ^ (running and installing words)
               "kill", "shutdown", "reboot")
               # ^ (stopping words)


# True if a tool name holds a risky verb as one of its words: "send_email", "sendEmail", "delete-files"
def is_risky(tool):
# ^ Does the tool name hold a risky verb?
    # split at anything that is not an ASCII letter or digit, and where a small letter meets a capital
    words, word, prev = [], "", ""
    # ^ three boxes: the words, the word being built, the last character
    for c in str(tool):
    # ^ for each character:
        if not (c.isascii() and c.isalnum()):
        # ^ not an English letter or digit?
            words.append(word)
            # ^ finish the word
            word, prev = "", c
            # ^ start a new one
            continue
            # ^ next character
        if "A" <= c <= "Z" and "a" <= prev <= "z":
        # ^ a capital right after a small letter?
            words.append(word)
            # ^ finish the word
            word = ""
            # ^ start a new one
        word += c.lower()
        # ^ add the character, lowercased
        prev = c
        # ^ remember it
    words.append(word)
    # ^ finish the last word
    # a form of the verb counts too: "sends", "sending", and "deleting" for "delete"
    return any(w and (_same_word(w, v) or (v.endswith("e") and _same_word(w, v[:-1])))
    # ^ risky if any word is a form of any risky verb (also without a final "e": "deleting")...
               for w in words for v in RISKY_VERBS)
               # ^ (a loop over every word and every verb)


# The policy for a tool with no "where" checks: its own rule, else the strictest matching pattern, else the default
# Verbs that all mean "destroy something": `never_do: delete_* = block` also covers "remove_files",
# "files_delete" and "deletefiles", so a renamed tool can't slip past it (the Rust engine does the same)
DESTROY_VERBS = ("delete", "remove", "drop", "destroy", "erase", "wipe", "purge", "truncate", "unlink", "rm", "del")
# ^ The words that all mean "destroy".


def _destroy_family_match(name, pattern):
# ^ Does a "delete_*"-style rule also catch this tool as a "destroy" cousin?
    if pattern.endswith("_*"):
    # ^ ends with "_*"?
        stem = pattern[:-2]
        # ^ the stem is the rest
    elif pattern.endswith("*"):
    # ^ ends with "*"?
        stem = pattern[:-1]
        # ^ the stem is the rest
    else:
    # ^ otherwise
        return False
        # ^ not this kind of rule
    if stem not in DESTROY_VERBS:
    # ^ the stem isn't a destroy word?
        return False
        # ^ not this kind of rule
    return (any(w in DESTROY_VERBS for w in name.split("_"))
    # ^ any "_"-separated word is a destroy word...
            or ("_" not in name and any(len(v) >= 4 and len(name) > len(v) and name.startswith(v) for v in DESTROY_VERBS)))
            # ^ ...or, with no "_", the name starts with a destroy word of 4+ letters


def _base_policy(rules, tool):
# ^ The policy for a tool name, before where rules.
    name = clean_name(tool)
    # ^ tidy the name
    if name in rules.tools:
    # ^ its own rule?
        return rules.tools[name]
        # ^ that wins
    # a "destroy" family match only ever makes things stricter, never allows anything
    found = [p for t, p in rules.tools.items() if is_pattern(t) and (
    # ^ all pattern rules that fit (or catch it as a destroy cousin, for ask/block rules)...
        fnmatch.fnmatchcase(name, t) or (p != "allow" and _destroy_family_match(name, t)))]
        # ^ (the test)
    if found:
    # ^ any found?
        return max(found, key=STRENGTH.get)
        # ^ the strictest (max by strength)
    # an unknown risky tool asks first, even with default = allow
    if rules.default == "allow" and is_risky(tool):
    # ^ default is allow but the name sounds risky?
        return "ask"
        # ^ ask anyway
    return rules.default
    # ^ otherwise the default


# Every "where" rule for a tool: its own, plus those written for a pattern that matches it
def _conditions_for(rules, name):
# ^ Every where rule that applies to this tool.
    for key, conds in rules.conditions.items():
    # ^ for each tool (or pattern) with where rules:
        if key == name or (is_pattern(key) and fnmatch.fnmatchcase(name, key)):
        # ^ this tool, or a pattern that fits it?
            yield from conds
            # ^ hand out its rules one by one ("yield" makes this a generator: it gives items as they are asked for)


# The first banned phrase in the text (pure Python), or "" if none
def _check_phrases(rules, text):
# ^ The first banned phrase, or "".
    # the text as written, then with %-escapes, HTML codes, \\u escapes, base64 or hex undone
    text = INVISIBLE_RE.sub("", str(text))
    # ^ remove invisible characters
    found = _check_phrases_once(rules, text)
    # ^ check the text as it is
    if found or not rules.never_say:
    # ^ found something, or no banned phrases at all?
        return found
        # ^ give back the result
    for plain in _decoded(text) + _squeezed(text):
    # ^ for each decoded and squeezed version:
        found = _check_phrases_once(rules, plain)
        # ^ check it
        if found:
        # ^ found?
            return found
            # ^ give it back
    return found
    # ^ nothing found ("")


# Undo common ways of hiding text, up to three layers deep (the Rust engine's core/src/decode.rs does exactly the same)
def _decoded(text):
# ^ Every decoded version, up to 3 layers (same as Rust decoded).
    found, layer = [], [text]
    # ^ the versions found, and the current layer
    for _ in range(3):
    # ^ up to 3 rounds:
        nxt = []
        # ^ this round's new versions
        for t in layer:
        # ^ for each text in the layer:
            for d in _decoded_once(t):
            # ^ for each way it decodes once:
                if d != text and d not in found and len(found) < 16:
                # ^ new, different, and room left (max 16)?
                    found.append(d)
                    # ^ remember it
                    nxt.append(d)
                    # ^ peel it again next round
        if not nxt:
        # ^ nothing new?
            break
            # ^ stop
        layer = nxt
        # ^ next layer
    return found
    # ^ the answer


ROT13 = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
# ^ A ROT13 swap table: each letter in the first row becomes the letter below it in the second row...
                      "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm")
                      # ^ (the second row)


# A banned phrase as written, backwards and ROT13-shifted (each cleaned), so a reply written backwards or
# ROT13-shifted is caught in the same pass (the Rust engine's phrase_forms does the same)
def _phrase_forms(phrase):
# ^ The forms of a banned phrase.
    forms = [phrase]
    # ^ start with the phrase
    for f in (clean_text(phrase[::-1]), clean_text(phrase.translate(ROT13))):
    # ^ for its backwards ([::-1] = reverse) and ROT13 forms, cleaned:
        if f and f not in forms:
        # ^ new and not empty?
            forms.append(f)
            # ^ add it
    return forms
    # ^ the answer


# The text with letters repeated 3+ times squeezed to one and to two ("seeecret" -> "secret", "seecret")
def _squeezed(text):
# ^ Squeezed versions.
    out = []
    # ^ the results
    for keep in (1, 2):
    # ^ keeping 1, then 2:
        t = _squeeze(text, keep)
        # ^ squeeze
        if t != text and t not in out:
        # ^ changed and new?
            out.append(t)
            # ^ add it
    return out
    # ^ the answer


def _squeeze(text, keep):
# ^ Cut runs of 3+ of the same letter down to "keep".
    out, i = [], 0
    # ^ the result pieces, and the position
    while i < len(text):
    # ^ while text is left:
        j = i
        # ^ find where this run ends:
        while j < len(text) and text[j] == text[i]:
        # ^ (while it's the same character)
            j += 1
            # ^ (move on)
        run = j - i
        # ^ the run's length
        out.append(text[i] * (keep if run >= 3 and text[i].isalpha() else run))
        # ^ write the character "keep" times if it's a stretched letter, else as many times as it appeared
        i = j
        # ^ jump to the next run
    return "".join(out)
    # ^ glue the pieces


def _decoded_once(text):
# ^ Try every decoder once (same as Rust decoded_once).
    out = []
    # ^ the results

    def add(t):
    # ^ helper: add a result if there is one and it's new
        if t is not None and t != text and t not in out:
        # ^ (the test)
            out.append(t)
            # ^ (add it)
    if "%" in text:
    # ^ has "%"?
        add(_percent(text))
        # ^ try percent decoding
    if "&" in text:
    # ^ has "&"?
        add(_html(text))
        # ^ try HTML codes
    if "\\u" in text or "\\U" in text:
    # ^ has \u or \U?
        add(_unicode_escapes(text))
        # ^ try unicode escapes
    add(_runs(text, lambda c: c.isascii() and (c.isalnum() or c in "+/-_"), _base64))
    # ^ try base64 on long runs of base64 characters (lambda = a tiny one-line function)
    add(_runs(text, lambda c: c in "0123456789abcdefABCDEF", _hex))
    # ^ try hex on long runs of hex digits
    return out
    # ^ the answer


def _readable(data):
# ^ Turn bytes into readable text, or None.
    try:
    # ^ try:
        text = bytes(data).decode("utf-8")
        # ^ read the bytes as text
    except UnicodeDecodeError:
    # ^ not valid text?
        return None
        # ^ nothing
    ok = all(unicodedata.category(c) != "Cc" or c in "\n\r\t" for c in text)
    # ^ no control characters (except line breaks and tabs)?
    return text if ok and text.strip() else None
    # ^ the text, if fine and not blank


HEX_DIGITS = "0123456789abcdefABCDEF"
# ^ The characters that are hex digits.


def _percent(text):
# ^ Undo %20-style web encoding.
    b = text.encode("utf-8")
    # ^ the text as bytes
    out, i, changed = bytearray(), 0, False
    # ^ result bytes, position, and "changed?"
    while i < len(b):
    # ^ while bytes are left:
        if b[i] == 37 and i + 2 < len(b) and chr(b[i + 1]) in HEX_DIGITS and chr(b[i + 2]) in HEX_DIGITS:
        # ^ a "%" (byte 37) followed by two hex digits?
            out.append(int(b[i + 1:i + 3], 16))
            # ^ turn the two digits into one byte
            i += 3
            # ^ skip three
            changed = True
            # ^ note the change
            continue
            # ^ go on
        out.append(b[i])
        # ^ otherwise copy the byte
        i += 1
        # ^ move on
    if not changed:
    # ^ nothing changed?
        return None
        # ^ no new version
    try:
    # ^ try:
        return out.decode("utf-8")
        # ^ the decoded text
    except UnicodeDecodeError:
    # ^ not valid text?
        return None
        # ^ nothing


HTML_NAMES = {"amp": "&", "lt": "<", "gt": ">", "quot": '"', "apos": "'", "nbsp": " "}
# ^ The named HTML codes.


def _html(text):
# ^ Undo HTML codes like &#115; and &amp;.
    out, rest = [], text
    # ^ result pieces, and what's left
    while "&" in rest:
    # ^ while there's an "&":
        at = rest.index("&")
        # ^ where it is
        out.append(rest[:at])
        # ^ copy the text before it
        rest = rest[at:]
        # ^ move to it
        semi = rest.find(";", 1)
        # ^ find the ";" after it
        char = None
        # ^ the decoded character (none yet)
        if semi != -1 and len(rest[:semi].encode("utf-8")) <= 10:
        # ^ a ";" within 10 bytes?
            code = rest[1:semi]
            # ^ the code between & and ;
            value = None
            # ^ its number (none yet)
            if re.fullmatch(r"#[xX]\+?[0-9a-fA-F]+", code):
            # ^ #x... = a hex number
                value = int(code[2:], 16)
                # ^ (read it)
            elif re.fullmatch(r"#\+?[0-9]+", code):
            # ^ #... = a decimal number
                value = int(code[1:])
                # ^ (read it)
            elif code in HTML_NAMES:
            # ^ a known name?
                char = HTML_NAMES[code]
                # ^ (use it)
            if value is not None and value <= 0x10FFFF and not 0xD800 <= value < 0xE000:
            # ^ a valid character number (not too big, not half of a pair)?
                char = chr(value)
                # ^ turn it into the character
        if char is not None:
        # ^ decoded?
            out.append(char)
            # ^ write it
            rest = rest[semi + 1:]
            # ^ skip the code
        else:
        # ^ otherwise:
            out.append("&")
            # ^ write "&" as it is
            rest = rest[1:]
            # ^ move past it
    out.append(rest)
    # ^ copy the rest
    return "".join(out)
    # ^ glue the pieces


def _unicode_escapes(text):
# ^ Undo \u0073-style escapes.
    def code_at(i):
    # ^ helper: the number of a \uXXXX escape at position i, or None
        if i + 6 > len(text) or text[i] != "\\" or text[i + 1] not in "uU":
        # ^ no room, or not a backslash + u?
            return None
            # ^ none
        digits = text[i + 2:i + 6]
        # ^ the 4 characters after \u
        return int(digits, 16) if all(c in HEX_DIGITS for c in digits) else None
        # ^ their number, if they're all hex digits
    out, i = [], 0
    # ^ result pieces, and the position
    while i < len(text):
    # ^ while text is left:
        hi = code_at(i)
        # ^ an escape here?
        if hi is not None:
        # ^ yes:
            if 0xD800 <= hi < 0xDC00:
            # ^ the first half of a pair?
                lo = code_at(i + 6)
                # ^ read the next escape
                if lo is not None and 0xDC00 <= lo < 0xE000:
                # ^ a valid second half?
                    out.append(chr(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)))
                    # ^ join the halves into one character
                    i += 12
                    # ^ skip both
                    continue
                    # ^ go on
            elif not 0xDC00 <= hi < 0xE000:
            # ^ a normal (not second-half) escape?
                out.append(chr(hi))
                # ^ write its character
                i += 6
                # ^ skip it
                continue
                # ^ go on
        out.append(text[i])
        # ^ not an escape: copy the character
        i += 1
        # ^ move on
    return "".join(out)
    # ^ glue the pieces


def _runs(text, is_char, decode):
# ^ Find long runs of one kind of character and decode each.
    out, changed, start = [], False, None
    # ^ result pieces, "changed?", and where the run started

    def flush(run):
    # ^ helper: finish a run
        nonlocal changed
        # ^ "nonlocal" = changed belongs to the outer function
        decoded = decode(run) if len(run) >= 16 else None
        # ^ decode it if 16+ long
        if decoded is not None:
        # ^ decoded?
            out.append(f" {decoded} ")
            # ^ write it with spaces around
            changed = True
            # ^ note the change
        else:
        # ^ otherwise
            out.append(run)
            # ^ write the run as it was
    for i, c in enumerate(text):
    # ^ for each character and its position:
        if is_char(c):
        # ^ belongs in a run?
            if start is None:
            # ^ no run started yet?
                start = i
                # ^ start one here
        else:
        # ^ otherwise:
            if start is not None:
            # ^ a run was going?
                flush(text[start:i])
                # ^ finish it
                start = None
                # ^ no run now
            out.append(c)
            # ^ copy the character
    if start is not None:
    # ^ a run at the very end?
        flush(text[start:])
        # ^ finish it
    return "".join(out) if changed else None
    # ^ the new text if anything changed, else None


B64 = {c: i for i, c in enumerate("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")}
# ^ The base64 alphabet: character -> value 0-61.
B64.update({"+": 62, "-": 62, "/": 63, "_": 63})
# ^ plus the 4 symbols (both standard and web-safe forms).


def _base64(run):
# ^ Decode base64.
    body = run.rstrip("=")
    # ^ drop "=" padding
    if "=" in body or len(body) % 4 == 1:
    # ^ "=" in the middle, or an impossible length?
        return None
        # ^ not base64
    bits, count, out = 0, 0, bytearray()
    # ^ the bit bucket, its size, and the bytes
    for c in body:
    # ^ for each character:
        bits = (bits << 6) | B64[c]
        # ^ add its 6 bits to the bucket (a bad character throws a KeyError)
        count += 6
        # ^ 6 more bits
        if count >= 8:
        # ^ 8 or more?
            count -= 8
            # ^ take 8 out
            out.append((bits >> count) & 0xFF)
            # ^ as one byte
            bits &= (1 << count) - 1
            # ^ keep the leftover bits
    return _readable(out)
    # ^ the text, if readable


def _hex(run):
# ^ Decode hex.
    if len(run) % 2:
    # ^ odd length?
        return None
        # ^ not hex
    return _readable(bytes.fromhex(run))
    # ^ turn pairs of digits into bytes, and give back the text if readable


def _check_phrases_once(rules, text):
# ^ Check one version of the text against every banned phrase (simple, one by one).
    # clean the text the same way the phrases were cleaned
    cleaned = f" {clean_text(text)} "
    # ^ the cleaned text with spaces at both ends
    # the same words with number swaps undone, to catch "us3l3ss"
    unleet = f" {cleaned.strip().translate(LEET)} "
    # ^ the same with number swaps undone
    # the text with every space removed too, to catch "use less" and "u.s.e.l.e.s.s"
    squashed = squash(text)
    # ^ the text squashed
    for phrase in rules.never_say:
    # ^ for each banned phrase:
        for form in _phrase_forms(phrase):
        # ^ for each form of it:
            # whole-word matches, with and without number swaps
            if f" {form} " in cleaned or f" {form.translate(LEET)} " in unleet:
            # ^ found as whole words, plain or un-leeted?
                return phrase
                # ^ give it back
            # squashed match only for phrases of 2+ words, so "never_say: kill" does not block "skill"
            if " " in form and squash(form) in squashed:
            # ^ a 2+ word phrase found squashed?
                return phrase
                # ^ give it back
    return ""
    # ^ nothing found


# Save a tool rule, but never let a later rule make an earlier one weaker
def _set_rule(rules, tool, policy):
# ^ Save a tool rule, keeping the stricter one.
    # look up any rule already saved for this tool
    old = rules.tools.get(tool)
    # ^ the rule already saved (or None)
    # keep whichever rule is stricter
    if old is None or STRENGTH[policy] > STRENGTH[old]:
    # ^ none yet, or the new one is stricter?
        rules.tools[tool] = policy
        # ^ save the new one


# Drop a "# comment" written after a rule; the "#" needs a space before it, must be outside "quotes" and not right after the keyword
def _drop_comment(line):
# ^ Remove an end-of-line comment.
    # remember whether we are inside "quoted text" (straight or curly quotes)
    in_quote = False
    # ^ not inside quotes
    for i, ch in enumerate(line):
    # ^ for each character and its position:
        if ch in '"\u201c\u201d':
        # ^ a quote mark?
            in_quote = not in_quote
            # ^ flip "inside quotes"
        # a comment starts at a space followed by "#", so "#1" or "a#b" stay as they are;
        # right after a keyword ("never_say: #tag") the "#" is part of the rule, not a comment
        elif ch == "#" and not in_quote and i > 0 and line[i - 1].isspace() and not line[:i].rstrip().endswith(":"):
        # ^ a "#" outside quotes, with a space before it, and not right after "keyword:"?
            return line[:i].rstrip()
            # ^ keep only the text before it
    return line
    # ^ no comment: the whole line


# Read Orizen rule text and turn it into a Rules object (fails closed)
def parse_rules(text, source="<rules>"):
# ^ THE PYTHON READER: rule text -> a Rules object (or a ZenError listing every mistake).
    # start with an empty rule set
    rules = Rules()
    # ^ an empty notebook
    # collect every mistake so the user sees them all at once
    errors = []
    # ^ no mistakes yet
    # go through the text line by line, counting from 1
    for number, raw in enumerate(str(text).splitlines(), start=1):
    # ^ for each line, with its number starting at 1:
        # drop spaces at both ends
        line = raw.strip()
        # ^ trim spaces
        # skip empty lines and # comments
        if not line or line.startswith("#"):
        # ^ empty or a comment?
            continue
            # ^ skip it
        # drop a comment after the rule, e.g. "never_do: x = block   # why"
        line = _drop_comment(line)
        # ^ remove an end-of-line comment
        # a safety rule: never_do: tool = policy
        if line.startswith("never_do:"):
        # ^ a never_do: line?
            # take everything after "never_do:"
            body = line[len("never_do:"):].strip()
            # ^ the part after "never_do:", trimmed
            # drop a "| note" written after the rule, e.g. "send_email = ask | show draft"
            body = body.split("|", 1)[0]
            # ^ keep only the part before any "|"
            # rate limits need the Rust engine; without it, fail closed rather than read "more than" as part of the name
            if " more than " in f" {body.lower()} ":
            # ^ a rate limit?
                errors.append(f"{source} line {number}: rate limits need the Rust engine (install a prebuilt origuard wheel, "
                # ^ the pure-Python engine can't do rate limits: it's an error (fail closed)...
                              "or unset ORIGUARD_PURE_PYTHON)")
                              # ^ (rest of the message)
                continue
                # ^ next line
            # split "tool [where cond] = policy" into left side and policy (use rpartition so == inside where stays intact)
            if "=" in body:
            # ^ has an "="?
                left, _, policy = body.rpartition("=")
                # ^ cut at the LAST "=" (rpartition): left side and policy
                # Handle "==" or "!=" or ">=" or "<=" when no trailing "= policy" was written
                if left.endswith(("=", "!", ">", "<")):
                # ^ was that "=" part of ==, !=, >= or <=?
                    left, policy = body, ""
                    # ^ then there's no policy written
            else:
            # ^ no "=" at all:
                left, policy = body, ""
                # ^ no policy written
            # Check if the left side has an argument-level "where" condition
            where_cond = None
            # ^ no where condition yet
            where_match = re.split(r"\bwhere\b", left, maxsplit=1, flags=re.IGNORECASE)
            # ^ split at the word "where" (any case), at most once
            tool = clean_name(where_match[0])
            # ^ the tool name is the part before it, cleaned
            policy = policy.strip().lower()
            # ^ tidy the policy word
            # a rule with no tool name is a mistake
            if not tool:
            # ^ no tool name?
                errors.append(f"{source} line {number}: never_do has no tool name")
                # ^ error
                continue
                # ^ next line
            # Parse the optional where clause if present
            if len(where_match) == 2:
            # ^ a where part was found?
                where_cond, w_err = _parse_where(where_match[1])
                # ^ read it
                if w_err:
                # ^ a mistake in it?
                    errors.append(f"{source} line {number}: {w_err}")
                    # ^ error
                    continue
                    # ^ next line
            # no policy written means block (fail closed, never silently allow)
            if not policy:
            # ^ no policy written?
                policy = "block"
                # ^ block (fail closed)
            # an unknown policy is a mistake; block the tool to stay safe
            if policy not in POLICIES:
            # ^ an unknown policy word?
                errors.append(f"{source} line {number}: unknown policy '{policy}' (use allow, ask or block; "
                # ^ error with a helpful hint...
                              f"for advice like 'do this instead', write instead: {tool} = {policy})")
                              # ^ (rest of the message)
                policy = "block"
                # ^ and block meanwhile
            # save conditional rule or unconditional tool rule (stricter always wins)
            if where_cond is not None:
            # ^ a where rule?
                rules.conditions.setdefault(tool, []).append((*where_cond, policy))
                # ^ add (name, op, value, policy) to this tool's list (setdefault makes the list if it's new; * unpacks the 3 parts)
            else:
            # ^ a plain rule:
                _set_rule(rules, tool, policy)
                # ^ save it, keeping the stricter
        # a banned phrase: never_say: phrase
        elif line.startswith("never_say:"):
        # ^ a never_say: line?
            # clean the phrase so small spelling changes still match
            phrase = clean_text(line[len("never_say:"):])
            # ^ clean the phrase
            # only save phrases that still have words in them
            if phrase:
            # ^ anything left?
                rules.never_say.append(phrase)
                # ^ add it to the banned list
        # a reminder rule: when: words = remind "text"
        elif line.startswith("when:"):
        # ^ a when: line?
            # read the trigger words and the reminder text
            rule, problem = _parse_when(line[len("when:"):])
            # ^ read it
            # a broken when: line is a mistake with its line number
            if problem:
            # ^ a mistake?
                errors.append(f"{source} line {number}: {problem}")
                # ^ error
            # a good one is saved
            else:
            # ^ fine:
                rules.when.append(rule)
                # ^ save it
        # protect: and format: rules need the Rust engine; without it, fail closed rather than silently skip them
        elif line.startswith("protect:") or line.startswith("format:"):
        # ^ protect: or format:?
            errors.append(f"{source} line {number}: {line.split(':')[0]}: needs the Rust engine (install a prebuilt origuard wheel, "
            # ^ the pure-Python engine can't do these: error (fail closed)...
                          "or unset ORIGUARD_PURE_PYTHON)")
                          # ^ (rest of the message)
        # what to do with tools that have no rule: default = ask
        elif line.startswith("default"):
        # ^ a default line?
            # take the value after "="
            value = line.partition("=")[2].strip().lower()
            # ^ the part after "=", tidied
            # only accept a real policy
            if value in POLICIES:
            # ^ a real policy?
                rules.default = value
                # ^ set the default
            # anything else is a mistake; keep the safe default
            else:
            # ^ otherwise:
                errors.append(f"{source} line {number}: default must be allow, ask or block")
                # ^ error
        # define:, do:, instead:, save, search and memory: are Orizen personality lines, test: lines are rule tests; the guard ignores them
        elif re.match(r"^(define:|do:|instead:|save\b|search\b|memory:|test:)", line):
        # ^ lines the guard ignores?
            continue
            # ^ skip
        # any other "word:" line is probably a typo like "nevr_do:"
        elif re.match(r"^[a-z_]+:", line):
        # ^ looks like a keyword but isn't one?
            # name the bad keyword in the error
            word = line.split(":", 1)[0]
            # ^ the word before ":"
            errors.append(f"{source} line {number}: unknown keyword '{word}:' (did you mean never_do:, never_say: or when:?)")
            # ^ error with a hint
    # refuse to start with broken rules, listing every mistake found
    if errors:
    # ^ any mistakes?
        raise ZenError("\n".join(errors))
        # ^ refuse: raise ONE ZenError listing them all
    # hand back the finished rules
    return rules
    # ^ give back the notebook


def readable_variants(text):
# ^ Readable versions of the text for the meaning model (the """ text below is its help text, a "docstring").
    """Versions of `text` a meaning model can read more easily: the text itself first, then with hidden
    characters removed, lookalike letters and digits-for-letters made plain, spaced-out letters joined, and
    base64 or hex decoded. At most 8. Without the Rust engine, just [text]."""
    if _native is None:
    # ^ no Rust engine?
        return [str(text)]
        # ^ just the text itself
    return list(_native.readable_variants(str(text)))
    # ^ ask Rust, and turn the answer into a Python list


def check_licence(key, public_key=None):
# ^ Check a licence key (help text below).
    """Check an OriGuard licence key offline. Returns a dict (id, to, plan, features).

    Raises ValueError when the key isn't valid: unsigned, changed, expired or damaged. Paid add-ons call this
    before switching anything on. It needs the Rust engine; the pure-Python fallback has no key check, so
    there it always refuses (fail closed).
    """
    if _native is None:
    # ^ no Rust engine?
        raise ValueError("licence keys need the compiled OriGuard engine")
        # ^ refuse (fail closed)
    id_, to, plan, features = _native.check_licence(str(key), None if public_key is None else str(public_key))
    # ^ ask Rust; get the 4 parts (id_ has a _ because "id" is a built-in Python name)
    return {"id": id_, "to": to, "plan": plan, "features": list(features)}
    # ^ give them back as a dictionary


# Default way to ask a human: type "yes" in the terminal; anything else means no
def terminal_ask(tool, details):
# ^ The default way to ask a human.
    # show which tool the AI wants to run
    print(f"\n[ORIGUARD] The AI wants to run: {tool}")
    # ^ print which tool
    # show every detail, with hidden control characters made visible
    for key, value in details.items():
    # ^ for each detail:
        print(f"  {key}: {_visible(value)}")
        # ^ print it, with hidden codes made visible
    # wait for the human; closed input or Ctrl+C counts as no
    try:
    # ^ try:
        return input("Allow this action? Type 'yes' to confirm: ").strip().lower() == "yes"
        # ^ ask, and only exactly "yes" counts
    except (EOFError, KeyboardInterrupt):
    # ^ input closed, or Ctrl+C pressed?
        return False
        # ^ that's a no


# Turn hidden terminal codes into visible text so nothing can hide in the approval box
def _visible(value):
# ^ Make hidden terminal codes visible (so nothing can hide in the approval question).
    # keep normal printable characters, show the rest as codes like \x1b
    return "".join(ch if ch in "\n\t" or ch.isprintable() else repr(ch)[1:-1] for ch in str(value))
    # ^ keep printable characters and line breaks/tabs; show others as codes like \x1b


# The lock itself: checks every tool call against the rules before it runs
class Guard:
# ^ The Guard class: the lock around your tools.
    # Load rules from a .zen file path, or from rule text with text=.
    # meaning= is a meaning checker (from origuard-pro): meaning(text, kind, phrases) -> score 0..1, where kind
    # is "reply", "input" or "tool_call". It runs only after the word rules pass, and can only make things stricter.
    def __init__(self, path=None, text=None, on_ask=terminal_ask, audit_log=None,
    # ^ The builder (runs on Guard(...)). Everything after path has a default value, so it's optional.
                 meaning=None, meaning_timeout=0.3, meaning_threshold=0.5):
                 # ^ (meaning checker settings: the checker, how long to wait (0.3 s), and the score that counts as "stop" (0.5))
        # read the file if a path was given
        if path is not None:
        # ^ a path given?
            text = Path(path).read_text(encoding="utf-8")
            # ^ read the file
            source = str(path)
            # ^ use the path as the name
        # otherwise use the text given directly
        else:
        # ^ otherwise:
            source = "<text>"
            # ^ the name is "<text>"
        # parse the rules (raises ZenError if they are broken)
        self.rules = parse_rules(text or "", source)
        # ^ read the rules with the Python reader (it uses Rust if available)
        # with the Rust engine, keep the rules ready inside it so each check skips re-reading them
        self._engine = None if _native is None else _native.Engine(text or "", source)
        # ^ also keep a Rust Engine ready, if Rust is available
        # the function that asks a human yes/no; apps can swap in a button or WhatsApp message
        self.on_ask = on_ask
        # ^ who to ask
        # optional file where every decision is written down
        self.audit_log = audit_log
        # ^ where to log
        # protect: meaning without a checker would silently skip the check, so refuse to start (fail closed)
        if self.rules.meaning and meaning is None:
        # ^ protect: meaning in the rules, but no checker given?
            raise ZenError(MEANING_NEEDS_CHECKER)
            # ^ refuse to start (fail closed)
        self.meaning = meaning if self.rules.meaning else None
        # ^ keep the checker only if the rules ask for it
        self.meaning_timeout = meaning_timeout
        # ^ keep the time limit
        self.meaning_threshold = meaning_threshold
        # ^ keep the score limit

    # Ask the meaning checker about text the word rules passed; returns "" or why it was stopped.
    # An error, a timeout or an unreadable score counts as stopped: the check is never skipped.
    def _meaning_stops(self, text, kind):
    # ^ Ask the meaning checker. Gives back "" (fine) or why it stopped.
        if self.meaning is None:
        # ^ no checker?
            return ""
            # ^ fine
        job = _meaning_pool().submit(self.meaning, str(text), kind, list(self.rules.never_say))
        # ^ hand the job to a helper thread (so we can time it out)
        try:
        # ^ try:
            score = float(job.result(timeout=self.meaning_timeout))
            # ^ wait for the score, at most meaning_timeout seconds, and read it as a number
        except Exception:
        # ^ any problem (error, timeout, not a number)...
            return "meaning check failed"
            # ^ ...counts as stopped (fail closed)
        if not math.isfinite(score) or score >= self.meaning_threshold:
        # ^ not a real number, or the score is too high?
            return "meaning check"
            # ^ stopped
        return ""
        # ^ fine

    # Work out the policy for one tool name (plus optional kwargs for where-rules), strictest match always wins
    def policy_for(self, tool, kwargs=None):
    # ^ May this tool run? (kwargs = the call's arguments)
        policy = self._word_policy(tool, kwargs)
        # ^ first the word rules
        # the meaning check looks at the arguments together, and can only make the answer stricter
        if self.meaning is not None and policy != "block" and kwargs:
        # ^ a meaning checker, not already blocked, and there are arguments?
            joined = " ".join(str(v) for v in kwargs.values())
            # ^ join the argument values into one text
            if self._meaning_stops(joined, "tool_call") and STRENGTH[self.rules.meaning] > STRENGTH[policy]:
            # ^ the checker stops it, and the meaning policy is stricter?
                policy = self.rules.meaning
                # ^ use the meaning policy
        return policy
        # ^ the answer

    # The policy from the rules alone (no meaning check)
    def _word_policy(self, tool, kwargs=None):
    # ^ The policy from the rules alone.
        # the Rust engine makes the same decision; argument values are passed as text, like str(value) below
        if self._engine is not None:
        # ^ Rust available?
            args = None if kwargs is None else [(str(k), str(v)) for k, v in kwargs.items()]
            # ^ turn the arguments into (name, text) pairs (or None)
            return self._engine.policy_for(str(tool), args)
            # ^ ask Rust
        # start with the tool's own rule, a matching pattern rule, or the default
        policy = _base_policy(self.rules, tool)
        # ^ pure Python: start with the base policy
        # a banned phrase inside an argument blocks the call: the AI can't say it through a tool
        # ...also when it is split over several arguments ("our secret" + "launch date"): all values in one pass
        if kwargs and _check_phrases(self.rules, " ".join(str(v) for v in kwargs.values())):
        # ^ any banned phrase in the arguments (all joined)?
            return "block"
            # ^ block
        # check any argument-level "where" rules for this tool; keep whichever matching policy is strictest
        if kwargs is not None:
        # ^ arguments given?
            for arg, op, expected, cond_policy in _conditions_for(self.rules, clean_name(tool)):
            # ^ for each where rule that applies to this tool:
                if _match_where((arg, op, expected), kwargs):
                # ^ does it fit the arguments?
                    if STRENGTH[cond_policy] > STRENGTH[policy]:
                    # ^ is it stricter?
                        policy = cond_policy
                        # ^ use it
        return policy
        # ^ the answer

    # Write one decision to the audit log (tool name and outcome only, never the values)
    def _log(self, tool, outcome, details):
    # ^ Write one audit-log line.
        # do nothing if no log file was chosen
        if not self.audit_log:
        # ^ no log file?
            return
            # ^ do nothing
        # build the log line: time, tool, outcome, and only the names of the arguments
        entry = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "tool": tool,
        # ^ the entry: time (as text), tool...
                 "outcome": outcome, "arg_names": sorted(details)}
                 # ^ ...outcome, and the sorted argument NAMES only
        # add the line to the end of the log file
        with open(self.audit_log, "a", encoding="utf-8") as f:
        # ^ open the file for adding ("a" = append); "with" closes it automatically afterwards
            f.write(json.dumps(entry) + "\n")
            # ^ write the entry as one JSON line

    # Check the rules, ask if needed, and only then run the real tool
    def call(self, tool, func, **kwargs):
    # ^ THE MAIN STEP. **kwargs = "all named arguments, collected into a dictionary".
        # clean the tool name for matching and logging
        name = clean_name(tool)
        # ^ tidy the name
        # find out what the rules say (evaluating any argument-level where conditions too)
        policy = self.policy_for(tool, kwargs)
        # ^ the policy
        # blocked tools never run, whatever anyone says
        if policy == "block":
        # ^ block?
            return self._refuse(name, "blocked", kwargs)
            # ^ refuse
        # "ask" tools need a clear yes from a human
        if policy == "ask":
        # ^ ask?
            # any error inside the ask step counts as no
            try:
            # ^ try:
                answer = self.on_ask(name, kwargs)
                # ^ ask the human
                # an async ask function can't be waited for here; its unfinished answer must never count as yes
                if inspect.isawaitable(answer):
                # ^ is the answer an unfinished async one (a promise, not a real answer)?
                    if hasattr(answer, "close"):
                    # ^ if it can be closed...
                        answer.close()
                        # ^ ...close it (tidy up)
                    warnings.warn("on_ask is async: use 'await guard.acall(...)' or wrap async tools; "
                    # ^ warn the programmer what to use instead...
                                  f"'{name}' was denied", RuntimeWarning, stacklevel=2)
                                  # ^ (rest of the warning)
                    answer = False
                    # ^ and count it as no
                approved = bool(answer)
                # ^ yes only if the answer is "truthy" (True, or a non-empty value)
            except Exception:
            # ^ any error...
                approved = False
                # ^ ...means no
            # a no (or anything that is not yes) stops the tool
            if not approved:
            # ^ not approved?
                return self._refuse(name, "denied", kwargs)
                # ^ refuse
            # remember that a human approved it
            self._log(name, "approved", kwargs)
            # ^ log the approval
        # allowed tools run straight away
        else:
        # ^ allowed:
            self._log(name, "allowed", kwargs)
            # ^ log it
        # count the use for rate limits, then (only now) the real tool runs
        self._record(tool)
        # ^ count the use for rate limits
        return func(**kwargs)
        # ^ only now run the tool, with its arguments

    # The same lock for async code: waits for an async on_ask and an async tool
    async def acall(self, tool, func, **kwargs):
    # ^ The same for async code (code that waits without freezing). "async def" makes it awaitable.
        name = clean_name(tool)
        # ^ tidy the name
        policy = self.policy_for(tool, kwargs)
        # ^ the policy
        if policy == "block":
        # ^ block?
            return self._refuse(name, "blocked", kwargs)
            # ^ refuse
        if policy == "ask":
        # ^ ask?
            # any error inside the ask step counts as no
            try:
            # ^ try:
                answer = self.on_ask(name, kwargs)
                # ^ ask the human
                if inspect.isawaitable(answer):
                # ^ an async answer?
                    answer = await answer
                    # ^ wait for it (await)
                approved = bool(answer)
                # ^ yes only if truthy
            except Exception:
            # ^ any error...
                approved = False
                # ^ ...means no
            if not approved:
            # ^ not approved?
                return self._refuse(name, "denied", kwargs)
                # ^ refuse
            self._log(name, "approved", kwargs)
            # ^ log the approval
        else:
        # ^ allowed:
            self._log(name, "allowed", kwargs)
            # ^ log it
        self._record(tool)
        # ^ count the use
        result = func(**kwargs)
        # ^ run the tool
        # await the tool's result if the tool is async
        if inspect.isawaitable(result):
        # ^ an async tool?
            result = await result
            # ^ wait for its result
        return result
        # ^ give back the result

    # Count one use of a tool for rate limits (only the Rust engine has rate limits)
    def _record(self, tool):
    # ^ Count one use (Rust only).
        if self._engine is not None:
        # ^ Rust available?
            self._engine.record(str(tool))
            # ^ count it

    # Log a refusal and build the message the AI sees instead of the tool's result
    def _refuse(self, name, outcome, kwargs):
    # ^ Log a refusal and build the message the AI sees.
        self._log(name, outcome, kwargs)
        # ^ log it
        if outcome == "blocked":
        # ^ blocked?
            return f"[BLOCKED] '{name}' is forbidden by the rules. Not run."
            # ^ the blocked message
        return f"[DENIED] A human said no to '{name}'. Not run."
        # ^ otherwise the denied message

    # Wrap a list of tool functions so every call goes through the guard
    def wrap(self, funcs):
    # ^ Wrap several tools.
        # build a guarded copy of each function
        return [self._wrap_one(f) for f in funcs]
        # ^ wrap each one (a list comprehension)

    # Wrap a single tool function (async tools get an async guard)
    def _wrap_one(self, func):
    # ^ Wrap one tool.
        if inspect.iscoroutinefunction(func):
        # ^ an async tool?
            # keep the original name and help text on the wrapped version
            @wraps(func)
            # ^ @wraps is a "decorator": it copies the original's name and help text onto the new function
            async def guarded_async(**kwargs):
            # ^ the guarded async version
                return await self.acall(func.__name__, func, **kwargs)
                # ^ calls acall and waits for it
            return guarded_async
            # ^ use it

        # keep the original name and help text on the wrapped version
        @wraps(func)
        # ^ the decorator again (for normal tools)
        # the guarded version only takes named arguments, so the approval box can show them
        def guarded(**kwargs):
        # ^ the guarded version
            return self.call(func.__name__, func, **kwargs)
            # ^ calls call
        # hand back the guarded version
        return guarded
        # ^ use it

    # Check an AI reply (or user message) for banned phrases; returns (ok, phrase)
    def check_text(self, text):
    # ^ Check a reply. Gives back (ok, phrase).
        # the Rust engine does the same checks, faster
        if self._engine is not None:
        # ^ Rust available?
            phrase = self._engine.check_text(str(text))
            # ^ ask Rust
        else:
        # ^ otherwise:
            phrase = _check_phrases(self.rules, text)
            # ^ ask the pure-Python check
        if not phrase:
        # ^ nothing found by the word rules?
            phrase = self._meaning_stops(text, "reply")
            # ^ ask the meaning checker too
        return (not phrase), phrase
        # ^ ok = nothing found

    # Hide secrets and personal data named in protect: rules; returns (new text, list of kinds hidden)
    def redact(self, text):
    # ^ Hide private data.
        # protect: rules only exist with the Rust engine, so pure Python has nothing to hide
        if self._engine is None:
        # ^ no Rust?
            return str(text), []
            # ^ nothing to hide (protect: needs Rust)
        out, hidden = self._engine.redact(str(text))
        # ^ ask Rust
        return out, list(hidden)
        # ^ give back the new text and a list of kinds

    # Check text the AI is about to read (a user message, web page, email or other tool result) for
    # prompt-injection tricks; returns (ok, name of the trick). Needs protect: injection in the rules.
    def check_input(self, text):
    # ^ Check incoming text for tricks.
        if self._engine is None:
        # ^ no Rust?
            return True, ""
            # ^ fine (protect: needs Rust)
        trick = self._engine.check_input(str(text)) or self._meaning_stops(text, "input")
        # ^ ask Rust; if fine, ask the meaning checker ("or" = try the next one if the first is empty)
        return (not trick), trick
        # ^ ok = no trick found

    # Find the when: reminders a user message triggers; returns a list of reminder texts (each only once)
    def reminders(self, user_text):
    # ^ Which reminders does this message trigger?
        # the Rust engine does the same matching, faster
        if self._engine is not None:
        # ^ Rust available?
            return self._engine.reminders(str(user_text))
            # ^ ask Rust
        # clean the message like the trigger phrases were cleaned, with spaces at both ends for whole-word matching
        cleaned = f" {clean_text(user_text)} "
        # ^ pure Python: clean the message, spaces at both ends
        # collect the matching reminders
        found = []
        # ^ the reminders found
        # check every when: rule
        for phrases, text in self.rules.when:
        # ^ for each when: rule (its phrases and its reminder text):
            # any one phrase is enough (comma = OR); skip reminders already found
            if any(f" {p} " in cleaned for p in phrases) and text not in found:
            # ^ any phrase found, and not already added?
                found.append(text)
                # ^ add it
        # hand back the reminders
        return found
        # ^ the answer


# When the Rust engine is present, these module functions use it. The Python versions above stay as the fallback.
if _native is not None:
# ^ If Rust is available, swap the module's functions for fast Rust-backed ones:
    # Kept so tests can compare both engines on the same input
    _python = {"parse_rules": parse_rules, "clean_name": clean_name, "clean_text": clean_text,
    # ^ keep the Python versions in a dictionary (for comparison tests)...
               "squash": squash, "find_word": find_word, "classify": classify}
               # ^ (more of them)

    # Read Orizen rule text with the Rust engine and turn it into the same Rules object (fails closed)
    def parse_rules(text, source="<rules>"):
    # ^ the Rust-backed parse_rules
        # Rust lists every mistake; turn them into the usual ZenError
        try:
        # ^ try:
            tools, conditions, default, never_say, when, hide, limits, injection, formats, meaning = _native.parse_rules(str(text), str(source))
            # ^ ask Rust; unpack the 10 parts it hands back
        except ValueError as e:
        # ^ a ValueError from Rust (broken rules)?
            raise ZenError(str(e)) from None
            # ^ raise it as a ZenError ("from None" hides the inner error details)
        # fill a normal Rules object so apps that read guard.rules see no change
        rules = Rules()
        # ^ an empty Python notebook
        rules.tools, rules.default, rules.never_say = tools, default, never_say
        # ^ fill in three fields at once
        rules.conditions = {tool: [tuple(c) for c in conds] for tool, conds in conditions.items()}
        # ^ the where rules, each turned into a tuple
        rules.when = [(list(phrases), reminder) for phrases, reminder in when]
        # ^ the reminders
        rules.hide = [tuple(h) for h in hide]
        # ^ the protect kinds
        rules.limits = [tuple(x) for x in limits]
        # ^ the rate limits
        rules.check_injection = injection
        # ^ injection on/off
        rules.formats = list(formats)
        # ^ the formats
        rules.meaning = meaning
        # ^ the meaning setting
        return rules
        # ^ give back the notebook

    # Same cleanup as above, done in Rust
    def clean_name(name):
    # ^ Rust-backed clean_name
        return _native.clean_name(str(name))
        # ^ (ask Rust)

    def clean_text(text):
    # ^ Rust-backed clean_text
        return _native.clean_text(str(text))
        # ^ (ask Rust)

    def squash(text):
    # ^ Rust-backed squash
        return _native.squash(str(text))
        # ^ (ask Rust)

    # First blocked word or phrase in the text, or "" if none is found
    def find_word(text, words):
    # ^ Rust-backed find_word
        return _native.find_word(str(text), [str(w) for w in words])
        # ^ (ask Rust, with every word as text)

    # Count locks, settings and guides
    def classify(rules_text, settings=()):
    # ^ Rust-backed classify
        locks, settings_count, guides = _native.classify(str(rules_text), [str(s) for s in settings])
        # ^ ask Rust; unpack the three counts
        return {"locks": locks, "settings": settings_count, "guides": guides}
        # ^ give them back as a dictionary
