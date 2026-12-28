# OriGuard: reads Orizen (.zen) safety rules and locks an AI's tools with them.
# Python is the lock. The .zen file is the list of rules. The AI never decides.

# fnmatch handles wildcard patterns like "*.env"; json writes audit log lines; re for text cleanup; time for log timestamps
import fnmatch, json, math, re, time, unicodedata
# inspect spots async functions; warnings explains a refused async ask
import inspect, warnings
# functools.wraps keeps a wrapped tool's real name and help text
from functools import wraps
# os reads the ORIGUARD_PURE_PYTHON switch; Path handles file paths on Windows, Mac and Linux
import os
from pathlib import Path

# The rule engine is written in Rust (origuard/_native) and shared with every other language.
# If the Rust engine is missing (or ORIGUARD_PURE_PYTHON=1 is set), the same rules run in plain Python below.
try:
    if os.environ.get("ORIGUARD_PURE_PYTHON") == "1":
        raise ImportError("pure Python requested")
    from . import _native
except ImportError:
    _native = None
# Which engine is running: "rust" or "python"
ENGINE = "rust" if _native is not None else "python"

# The three policies a tool can have, from weakest to strictest
POLICIES = ("allow", "ask", "block")
# Strength of each policy, so the stricter rule always wins
STRENGTH = {"allow": 0, "ask": 1, "block": 2}
# Keywords OriGuard understands; any other "word:" line is an error (when: added for reminder rules)
KNOWN = ("never_do:", "never_say:", "when:", "default")


# The error raised when a .zen file has a mistake, with the line number
# What Guard says when rules use protect: meaning but no meaning checker was given (same words as the Rust engine)
MEANING_NEEDS_CHECKER = ("protect: meaning needs a meaning checker (the origuard-pro add-on). "
                         "Without one OriGuard won't start, so the check is never skipped by accident. "
                         "Remove the line, or install and set up origuard-pro.")
_MEANING_POOL = None


# Threads that run meaning checks, so a slow checker can be timed out
def _meaning_pool():
    global _MEANING_POOL
    if _MEANING_POOL is None:
        import concurrent.futures
        _MEANING_POOL = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="origuard-meaning")
    return _MEANING_POOL


class ZenError(ValueError):
    pass


# One parsed set of rules: per-tool policies, the default, and banned phrases
class Rules:
    # Start with an empty rule set that asks about unknown tools
    def __init__(self):
        # tool name -> "allow" / "ask" / "block"
        self.tools = {}
        # tool name -> list of (arg_name, operator, expected_value, policy) conditional rules from "where"
        self.conditions = {}
        # what happens to a tool with no rule: ask a human (safe default)
        self.default = "ask"
        # phrases the AI must never say, already cleaned up for matching
        self.never_say = []
        # when: rules, each one is (list of cleaned trigger phrases, reminder text to add)
        self.when = []
        # protect: data kinds, each one is (kind, "redact" or "block"); needs the Rust engine
        self.hide = []
        # rate limits, each one is (tool, most uses, window in seconds, policy); needs the Rust engine
        self.limits = []
        # order rules ("send_email after read_web"), each one is (tool, tools that switch it on, None or
        # (arg, op, value), policy); needs the Rust engine
        self.after = []
        # protect: links, as (websites that are allowed, "redact" or "block"), or None; needs the Rust engine
        self.links = None
        # protect: injection; needs the Rust engine
        self.check_injection = False
        # protect: meaning: "" (off), "block" or "ask"; needs a meaning checker (origuard-pro)
        self.meaning = ""
        # format: rules, as written (e.g. "json"); needs the Rust engine
        self.formats = []


# Characters that take no space and can be slipped inside a word to break it up (zero-width, soft hyphen, direction marks)
# the last range is Unicode "tag" letters: invisible copies of ASCII, used to smuggle hidden instructions
# (and "variation selectors", which normally pick an emoji's style but can each carry one hidden byte)
INVISIBLE_RE = re.compile("[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u2064"
                          "\u2066-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb\U0001D173-\U0001D17A"
                          "\U000E0000-\U000E007F\U000E0100-\U000E01EF]")

# Terminal codes: "ESC [ ... letter", codes that carry text up to BEL or "ESC \\", and short ones. A broken code
# loses only its start, so real text after it is never lost
_TERMINAL_RE = re.compile("(?:\x1b\\[|\x9b)[ -?]*[@-~]|\x1b\\[|\x9b|\x1b[\\]PX^_]([^\x07\x1b]*)(?:\x07|\x1b\\\\)|\x1b[\\]PX^_]"
                          "|\x1b[ -/]*[0-~]|\x1b")


# The text without terminal codes (colours, window titles, links), which can split a word or hide it from people.
# keep_notes keeps the text carried inside a code, set off by spaces
def _strip_terminal(text, keep_notes=False):
    return _TERMINAL_RE.sub(lambda m: f" {m[1]} " if keep_notes and m[1] is not None else "", text)


# The text a check should read: no terminal codes, no invisible characters
def _strip_invisible(text):
    return INVISIBLE_RE.sub("", _strip_terminal(text))


# Make a tool name easy to compare: lowercase, plain letters, invisible characters gone, and spaces, "-", "."
# and "/" (and each new word in camelCase) as "_": " Send Email ", "sendEmail" and "send-email" all become "send_email"
def clean_name(name):
    # control characters go too: some servers drop them, and then "d\0elete_files" is "delete_files"
    visible = re.sub(r"[\x00-\x08\x0e-\x1b\x7f-\x84\x86-\x9f]", "", INVISIBLE_RE.sub("", str(name))).strip()
    split = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", visible)
    return re.sub(r"[\s\-./:]+", "_", fold(split))


# Lookalike letters turned into plain ones, so "ｕｓｅｌｅｓｓ" and "usеless" (Cyrillic "е") match "useless"
FULL_WIDTH = {i: i - 0xFEE0 for i in range(0xFF01, 0xFF5F)}
FOLD = dict(FULL_WIDTH)
FOLD.update({ord(k): v for k, v in {
    # Cyrillic lookalikes
    "а": "a", "в": "b", "е": "e", "ё": "e", "з": "3", "і": "i", "ї": "i", "ј": "j", "к": "k", "м": "m", "н": "h",
    "о": "o", "р": "p", "с": "c", "т": "t", "у": "y", "х": "x", "ѕ": "s", "ԁ": "d", "ӏ": "l", "һ": "h", "ԛ": "q",
    "ԝ": "w",
    # Greek lookalikes
    "α": "a", "β": "b", "ε": "e", "η": "n", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u",
    "χ": "x", "ϲ": "c",
    # other common stand-ins
    "ı": "i", "ɡ": "g", "ℓ": "l"}.items()})
# "font" letters (bold, script, circled, squared, raised, small capitals) and Armenian lookalikes
for _start, _end in ((0x1D400, 0x1D6A4), (0x249C, 0x24B6), (0x24B6, 0x24EA), (0x1F130, 0x1F14A), (0x1F150, 0x1F16A)):
    FOLD.update({_i: chr(97 + (_i - _start) % 26) for _i in range(_start, _end)})
FOLD.update({_i: chr(48 + (_i - 0x1D7CE) % 10) for _i in range(0x1D7CE, 0x1D800)})
FOLD.update(str.maketrans("ᵃᵇᶜᵈᵉᶠᵍʰⁱʲᵏˡᵐⁿᵒᵖʳˢᵗᵘᵛʷˣʸᶻᴀʙᴄᴅᴇꜰɢʜɪᴊᴋʟᴍɴᴏᴘꞯʀꜱᴛᴜᴠᴡʏᴢℂℊℋℌℍℎℐℑℒℕℙℚℛℜℝℤℨℬℭℯℰℱℳℴօսհ",
                          "abcdefghijklmnoprstuvwxyzabcdefghijklmnopqrstuvwyzcghhhhiilnpqrrrzzbceefmoouh"))


# Lowercase, then plain letters for lookalikes (full-width, Cyrillic, Greek)
def fold(text):
    return str(text).lower().translate(FOLD)


# Basic cleanup: lowercase, plain letters, expand short forms, letters and numbers only, one space between words
def _basic(text):
    # lowercase everything so "YOU ARE" matches "you are", and lookalike letters become plain ones
    low = fold(text)
    # turn curly apostrophes into plain ones
    low = low.replace("’", "'")
    # expand common short forms so "you're" matches "you are"
    for short, full in (("'re", " are"), ("n't", " not"), ("'m", " am"), ("'s", " is")):
        low = low.replace(short, full)
    # invisible characters vanish, so "ki\u200bll" is still one word
    low = INVISIBLE_RE.sub("", low)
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
    # lowercase so "KILL" matches "kill", and lookalike letters become plain ones
    low = fold(text)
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
LOCK_LINE = re.compile(r"^(never_do\b|never_say\b|when:|protect:|format:|default\b)")
# Guide lines: sent to the AI as advice, followed on a best-effort basis
GUIDE_LINE = re.compile(r"^(do:|instead:|save\b|search\b|memory:)")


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


# Operators allowed inside a "where" condition on a never_do: rule
WHERE_RE = re.compile(r'^\s*([a-zA-Z_][a-zA-Z0-9_]*)\s+(>=|<=|>|<|==|!=|not matches|matches|contains)\s+(.+?)\s*$')
# One quoted pattern in a list such as "a", 'b'
PATTERN_ITEM_RE = re.compile(r"\s*(\"[^\"]*\"|'[^']*')\s*(?:,|$)")


# Read '"a", "b"' as a list of patterns, or None unless every item is quoted
def _pattern_list(raw):
    out, pos, raw = [], 0, raw.strip()
    while pos < len(raw):
        m = PATTERN_ITEM_RE.match(raw, pos)
        if not m:
            return None
        out.append(m.group(1)[1:-1])
        pos = m.end()
    return out or None


# The separate items in an argument value: "a@x.com, b@y.com" or ["a", "b"] holds two.
# An allow-list must fit every item, so a second address can't ride along with an allowed one.
def _value_items(actual):
    items = [re.sub(r"^[\s\"'\[\]]+|[\s\"'\[\]]+$", "", p) for p in re.split(r"[,;\n\r]", actual)]
    items = [p for p in items if p]
    return items or [""]


# Characters a "*" in the middle of an allow-list pattern never stands for (see the Rust engine)
def _crosses_a_boundary(c):
    return c in "/\\@#?:%!" or c.isspace() or unicodedata.category(c) == "Cc"


# Split a wildcard pattern into "*" and one-character pieces ("?", "[set]" or a plain character)
def _pattern_pieces(pattern):
    pieces, i = [], 0
    while i < len(pattern):
        # the next character, and move past it
        c = pattern[i]
        i += 1
        if c == "*":
            if not pieces or pieces[-1] != "*":
                pieces.append("*")
        elif c == "[":
            j = i
            if j < len(pattern) and pattern[j] == "!":
                j += 1
            if j < len(pattern) and pattern[j] == "]":
                j += 1
            while j < len(pattern) and pattern[j] != "]":
                j += 1
            if j >= len(pattern):
                pieces.append(("plain", "["))
            else:
                pieces.append(("set", pattern[i - 1:j + 1]))
                i = j + 1
        elif c == "?":
            pieces.append(("one", c))
        else:
            pieces.append(("plain", c))
    return pieces


# True if text fits an allow-list pattern: a "*" that isn't last stays inside one part, and ".." never fits
def _allow_list_match(text, pattern):
    # "%2e%2e%2f" is "../" once a web server or tool decodes it
    steps = text.lower().replace("%2e", ".").replace("%2f", "/").replace("%5c", "/")
    if any(step == ".." for step in re.split(r"[/\\]", steps)):
        return False
    pieces = _pattern_pieces(pattern)
    last = len(pieces) - 1

    def fits(piece, c):
        kind, value = piece
        if kind == "one":
            return True
        if kind == "plain":
            return value == c
        return fnmatch.fnmatchcase(c, value)
    can = [True] + [False] * len(pieces)
    for j, piece in enumerate(pieces):
        can[j + 1] = can[j] and piece == "*"
    for c in text:
        nxt = [False] * (len(pieces) + 1)
        for j, piece in enumerate(pieces):
            if piece == "*":
                nxt[j + 1] = nxt[j] or (can[j + 1] and (j == last or not _crosses_a_boundary(c)))
            else:
                nxt[j + 1] = can[j] and fits(piece, c)
        can = nxt
    return can[len(pieces)]


# Read a number like Python's float(), but only plain digits (full-width ones count): "５000" works,
# other scripts' digits do not, so a lookalike can't slip past a limit (the Rust engine reads numbers the same way)
def _to_number(text):
    plain = str(text).translate(FULL_WIDTH).strip()
    if not plain.isascii():
        raise ValueError(f"not a plain number: {text!r}")
    value = float(plain)
    # "nan" and "inf" are not amounts: treating them as unreadable makes the rule apply (fail closed)
    if not math.isfinite(value):
        raise ValueError(f"not a finite number: {text!r}")
    return value


# Parse one "where arg op value" clause; returns (arg, op, value) or an error message
def _parse_where(expr):
    m = WHERE_RE.match(expr)
    if not m:
        return None, "invalid where clause (use: where arg > 5000, matches \"*.env\", not matches \"*@me.com\", contains \"text\", == or !=)"
    arg, op, raw_val = clean_name(m.group(1)), m.group(2).lower(), m.group(3).strip()
    if op in ("matches", "not matches"):
        items = _pattern_list(raw_val)
        if items and len(items) > 1:
            return (arg, op, items), ""
    # Strip matching surrounding quotes if provided
    if len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ('"', "'"):
        val = raw_val[1:-1]
    else:
        val = raw_val
    # Numeric operators must have a valid number in the rule itself
    if op in (">", ">=", "<", "<="):
        try:
            val = _to_number(val)
        except ValueError:
            return None, f"where '{arg} {op} {raw_val}' needs a number"
    return (arg, op, val), ""


# Check whether a tool's runtime keyword arguments match one parsed "where" condition (fails closed on bad numbers)
def _match_where(cond, kwargs):
    arg, op, expected = cond
    # Match argument name case-insensitively. "amount" and "Amount" in one call: we can't tell which one the
    # tool uses, so either may match
    values = [v for k, v in kwargs.items() if clean_name(k) == arg]
    # A missing argument: number rules fail closed (a missing amount could be anything), != matches, others do not
    if not values:
        return op in (">", ">=", "<", "<=", "!=", "not matches")
    return any(_value_matches(op, expected, v) for v in values)


# A block-list pattern also covers the start and the folder itself: "*/.ssh/*" covers ".ssh/id_rsa" and "/home/me/.ssh"
def _wider_patterns(patterns):
    out = []
    for p in patterns:
        forms = [p]
        if p.startswith("*/"):
            forms.append(p[2:])
        forms += [f[:-2] for f in forms if f.endswith("/*")]
        # "*/*" must not widen to "*", which would block every path
        out += [f for f in forms if f and f != "*"]
    return out


# Other ways to write the same file, for block-lists (see the Rust engine's same_path)
# A path with its "." and ".." folders worked out ("/a/x/../b/./c" -> "/a/b/c"); ".." past the start stays
def _resolve_dots(path):
    # the folders kept so far
    kept = []
    for part in path.split("/"):
        # "." is the same folder
        if part == ".":
            continue
        # ".." goes up one folder, if there is one to leave
        if part == ".." and kept and kept[-1] not in ("", ".."):
            kept.pop()
        # "/.." is still "/": nothing is above the top folder
        elif part == ".." and kept == [""]:
            continue
        # any other folder or name is kept
        else:
            kept.append(part)
    # the folders put back together with "/"
    return "/".join(kept)


def _same_path(actual):
    out = []
    for item in re.split(r"[,;\n\r\"'{}\[\]]", actual):
        p = item.translate(FULL_WIDTH)
        for _ in range(2):
            plain = _percent(p)
            if plain is not None:
                p = plain.lower()
        p = re.sub("/+", "/", p.replace("\\", "/"))
        # what comes behind these is not part of the file's name for at least some programs
        cut = min([p.index(m) for m in ("\0", "?", "#", "::") if m in p] or [len(p)])
        # "/home/user/x/../secret.txt" is "/home/user/secret.txt": work out "." and ".." folders too
        for form in (p, p[:cut], _resolve_dots(p), _resolve_dots(p[:cut])):
            form = form.strip().rstrip(" ./")
            if form and form not in out:
                out.append(form)
    return out


# What a shell could turn a value into: quotes and "\\" dropped, "$'\\x2e'" decoded, control characters dropped,
# "[^a]" read as "[!a]", "{d..f}" read as "*", and "{a,b}" written out (too many choices: "**"). Same as the Rust engine.
def _shell_forms(value):
    # the value as it came, and as the shell would hand it on
    forms = [value.replace("[^", "[!"), _shell_plain(value).replace("[^", "[!")]
    # each form with range braces read as "*" and the other braces written out
    return [out for form in forms for out in _expand_braces(_range_braces_to_star(form), 64)]


# True for a control character, the same ones as Rust's char::is_control (below 32, and 127 to 159)
def _is_control(c):
    return ord(c) < 32 or 127 <= ord(c) <= 159


# A value as a shell hands it on: quotes dropped, "$'...'" decoded, "\\" escapes and line-end "\\" dropped
def _shell_plain(value):
    # the result, and where we are in the value
    plain, i = [], 0
    while i < len(value):
        # the next character, and move past it
        c = value[i]
        i += 1
        # "$'...'": the shell decodes "\\x2e", "\\056" and the like inside these quotes
        if c == "$" and value[i:i + 1] == "'":
            i += 1
            while i < len(value):
                d = value[i]
                i += 1
                # the closing quote ends it
                if d == "'":
                    break
                # an escape: decode it, then go on after it
                if d == "\\":
                    ch, i = _ansi_escape(value, i)
                    if ch is not None:
                        plain.append(ch)
                # control characters never reach the name; any other character stays
                elif not _is_control(d):
                    plain.append(d)
            continue
        # a shell drops quotes
        if c in "'\"":
            continue
        # "\\n" is a plain "n"; a "\\" before a line break (or any control character) drops both
        if c == "\\":
            if i < len(value):
                if not _is_control(value[i]):
                    plain.append(value[i])
                i += 1
            continue
        # a control character never reaches the file name
        if _is_control(c):
            continue
        # every other character stays
        plain.append(c)
    return "".join(plain)


# One escape inside "$'...'" starting at `i` (after its "\\"): ("." , new i) for "x2e" or "056"
def _ansi_escape(value, i):
    # nothing after the "\\"
    if i >= len(value):
        return None, i
    # the letter or digit after the "\\", and move past it
    first = value[i]
    i += 1

    # read up to `most` digits in `base` and turn them into one character
    def number(base, digits, most, n):
        nonlocal i
        for _ in range(most):
            if i < len(value) and value[i].lower() in digits:
                n = n * base + int(value[i], base)
                i += 1
            else:
                break
        return chr(n)
    # "\\x2e": up to two hex digits; "\\u002e" up to four; "\\U0000002e" up to eight
    if first == "x":
        return number(16, "0123456789abcdef", 2, 0), i
    if first == "u":
        return number(16, "0123456789abcdef", 4, 0), i
    if first == "U":
        return number(16, "0123456789abcdef", 8, 0), i
    # "\\056": up to three octal digits (the first one already read)
    if first in "01234567":
        return number(8, "01234567", 2, int(first)), i
    # any other escape: the character itself
    return first, i


# "{d..f}" and "{1..9}" (bash ranges) read as "*", which stands for every name in the range and more
def _range_braces_to_star(text):
    out, i = [], 0
    while i < len(text):
        # a "{" whose matching "}" comes before any other "{" or ",", with ".." inside
        if text[i] == "{":
            m = re.match(r"\{([^{},]*)\}", text[i:])
            if m and ".." in m.group(1):
                out.append("*")
                i += m.end()
                continue
        # any other character stays
        out.append(text[i])
        i += 1
    return "".join(out)


# The first "{...}" with a "," at its own level: (start, places of "{", each "," and "}", end), or None
def _brace_group(text):
    for start in (k for k, c in enumerate(text) if c == "{"):
        # how deep in braces we are, and the cut places so far
        depth, cuts = 0, [start]
        for k in range(start, len(text)):
            ch = text[k]
            if ch == "{":
                depth += 1
            # the matching "}" ends the group; it counts only with a "," inside
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    if len(cuts) > 1:
                        return start, cuts + [k], k
                    break
            # a "," at the group's own level separates two choices
            elif ch == "," and depth == 1:
                cuts.append(k)
    # no group with choices
    return None


# Every brace group with choices turned into "**" ("x{a,b}y{c,d}" -> "x**y**"): "**" crosses folders too
def _braces_to_star(text):
    # the first group, then the next, until none is left
    group = _brace_group(text)
    while group is not None:
        # where the group starts and ends
        start, _, end = group
        # the group becomes "**"
        text = text[:start] + "**" + text[end + 1:]
        group = _brace_group(text)
    return text


# "{a,b}" written out as each choice; nested braces too. Over `limit` choices in all, every group becomes "*".
def _expand_braces(text, limit):
    # more than 8 "{" or a very long value: write out nothing; from the first "{" to the last "}" becomes "**"
    if text.count("{") > 64 or len(text) > 2000:
        a, b = text.find("{"), text.rfind("}")
        return [text[:a] + "**" + text[b + 1:]] if -1 < a < b else [text]
    # more than 8 "{": too many to write out, so each group of choices becomes "**" (a "{" with no "," stays)
    if text.count("{") > 8:
        return [_braces_to_star(text)]
    # every choice written out, stopping as soon as there are too many
    out = []

    def walk(t):
        group = _brace_group(t)
        # no braces left: one finished choice
        if group is None:
            out.append(t)
            return len(out) <= limit
        # where the group starts, its "{", "," and "}" places, and where it ends
        start, cuts, end = group
        # each choice in the group, with the rest of the text written out too
        return all(walk(t[:start] + t[a + 1:b] + t[end + 1:]) for a, b in zip(cuts, cuts[1:]))
    return out if walk(text) else [_braces_to_star(text)]


# Split a wildcard pattern into pieces: "*", "?", a set ("set", "[...]" as written), or ("char", c)
def _pattern_pieces(pattern):
    # the pieces found so far, and where we are in the pattern
    pieces, i = [], 0
    while i < len(pattern):
        c = pattern[i]
        i += 1
        # one star stands for any run of characters (two in a row are the same as one)
        if c == "*":
            if not pieces or pieces[-1] != "*":
                pieces.append("*")
        # a question mark stands for any one character
        elif c == "?":
            pieces.append("?")
        # "[...]" is a set of characters, "[!...]" any character not in it (read the way fnmatch reads it)
        elif c == "[":
            # find the closing "]": one straight after "[" or "[!" belongs to the set
            j = i
            if pattern[j:j + 1] == "!":
                j += 1
            if pattern[j:j + 1] == "]":
                j += 1
            while j < len(pattern) and pattern[j] != "]":
                j += 1
            # no closing "]": a plain "["
            if j >= len(pattern):
                pieces.append(("char", "["))
            else:
                # keep the whole set as written, so fnmatch itself says which characters are in it
                pieces.append(("set", "[" + pattern[i:j] + "]"))
                i = j + 1
        # anything else is a plain character
        else:
            pieces.append(("char", c))
    return pieces


# True if some text could fit both wildcard patterns ("/app/.en*" and "*.env" both fit "/app/.env").
# With a_shell, the first is a shell's: its "*" and "?" never stand for "/" ("notes*.txt" can't reach a folder).
# Too long to compare quickly counts as yes (fail closed): this only ever makes a block-list stricter.
def _patterns_overlap(a, b, a_shell=False):
    # both patterns as pieces
    a, b = _pattern_pieces(a), _pattern_pieces(b)
    # too long to compare quickly: say yes, so the call is blocked rather than let through
    if len(a) > 200 or len(b) > 200:
        return True

    # True if a set holds this character: fnmatch reads the set, exactly as the rule check does
    def in_set(c, piece):
        return fnmatch.fnmatchcase(c, piece[1])

    # True if this piece is a "/" that the shell's "*" or "?" can't stand for
    def slash(p):
        return a_shell and p == ("char", "/")

    # True if two single-character pieces can be the same character
    def both(x, y):
        # the shell's "?" is any character but "/"; the rule's "?" is any character
        if x == "?":
            return not slash(y)
        if y == "?":
            return True
        # two plain characters must be the same
        if x[0] == "char" and y[0] == "char":
            return x[1] == y[1]
        # a plain character must be in the other side's set
        if x[0] == "char":
            return in_set(x[1], y)
        if y[0] == "char":
            return in_set(y[1], x)
        # two sets: assume they share a character (stricter)
        return True
    # places reached in both patterns, starting at the beginning of each
    seen, todo = set(), [(0, 0)]
    while todo:
        # the next place to look at, once only
        i, j = todo.pop()
        if (i, j) in seen:
            continue
        seen.add((i, j))
        # both used up together: a text fits both
        if i == len(a) and j == len(b):
            return True
        # a star may stand for nothing: skip it
        if i < len(a) and a[i] == "*":
            todo.append((i + 1, j))
        if j < len(b) and b[j] == "*":
            todo.append((i, j + 1))
        # one more character taken by both
        if i < len(a) and j < len(b):
            # two stars take the character together and both move on
            if a[i] == "*" and b[j] == "*":
                todo.append((i + 1, j + 1))
            elif a[i] == "*":
                # the shell's star takes the character, unless it is a "/" it can't stand for
                if not slash(b[j]):
                    todo.append((i, j + 1))
            # the rule's star takes the character and stays
            elif b[j] == "*":
                todo.append((i + 1, j))
            # two single characters that can be the same: both move on
            elif both(a[i], b[j]):
                todo.append((i + 1, j + 1))
    return False


# One value of the argument against the rule
def _value_matches(op, expected, actual):
    # wildcard rules: every item of the value must fit an allow-list; any item fitting a block-list counts
    if op in ("matches", "not matches"):
        # the value as written (the shell reading needs its capitals: "\\U" and "\\u" differ), then in small letters
        written = _strip_invisible(str(actual))
        s_actual = written.lower()
        patterns = [str(p).lower() for p in (expected if isinstance(expected, list) else [expected])]

        def fits(item):
            return any(fnmatch.fnmatchcase(item, p) for p in patterns)

        def allowed(item):
            return any(_allow_list_match(item, p) for p in patterns)
        if op == "matches":
            patterns = _wider_patterns(patterns)
            if fits(s_actual) or any(fits(i) for i in _value_items(s_actual) + _same_path(s_actual)):
                return True
            # "/app/.en*", "/app/.{env,x}", "/app/.e''nv": a shell fills in stars and braces and drops quotes,
            # so a value it would change counts if it could name anything the block-list names (as in Rust)
            # (only for one shell word, like a path: text with spaces, JSON and "${name}" templates are left alone)
            if (any(c in s_actual for c in "*?[{'\"\\") or any(_is_control(c) for c in s_actual)) and " " not in s_actual:
                # read as the shell would from the value as written, then in small letters like the rules
                forms = [f for v in _shell_forms(written) for f in [v.lower()] + _same_path(v.lower())]
                return any(fits(f) or any(_patterns_overlap(f, p, "**" not in f) for p in patterns) for f in forms)
            return False
        return not all(allowed(i) for i in _value_items(s_actual))
    # Numeric comparisons: parse strings like "50000" and fail closed (match) if unparseable
    if op in (">", ">=", "<", "<="):
        # "1.001,00" is 1001 in half the world and 1.001 in the other half: unreadable, so the rule applies
        if "," in str(actual).partition(".")[2]:
            return True
        try:
            num = _to_number(str(actual).replace(",", ""))
        except (ValueError, TypeError):
            return True
        if op == ">":
            return num > expected
        if op == ">=":
            return num >= expected
        if op == "<":
            return num < expected
        return num <= expected
    # String and wildcard comparisons (case-insensitive)
    s_actual = str(actual).lower()
    s_exp = str(expected).lower()
    if op == "contains":
        return s_exp in s_actual
    if op == "==":
        return s_actual == s_exp
    if op == "!=":
        return s_actual != s_exp
    return False


# True if a tool name is a pattern such as "delete_*" rather than one exact name
def is_pattern(name):
    return any(c in name for c in "*?[")


# Verbs that make an unknown tool risky: with default = allow, such a tool still asks first
RISKY_VERBS = ("delete", "remove", "drop", "destroy", "erase", "wipe", "purge", "truncate", "overwrite",
               "pay", "transfer", "withdraw", "refund", "charge", "buy", "purchase",
               "send", "publish", "upload",
               "run", "exec", "execute", "shell", "sudo", "chmod", "install", "uninstall", "deploy",
               "kill", "shutdown", "reboot")


# True if a tool name holds a risky verb as one of its words: "send_email", "sendEmail", "delete-files"
def is_risky(tool):
    # split at anything that is not an ASCII letter or digit, and where a small letter meets a capital
    words, word, prev = [], "", ""
    for c in str(tool):
        if not (c.isascii() and c.isalnum()):
            words.append(word)
            word, prev = "", c
            continue
        if "A" <= c <= "Z" and "a" <= prev <= "z":
            words.append(word)
            word = ""
        word += c.lower()
        prev = c
    words.append(word)
    # a form of the verb counts too: "sends", "sending", and "deleting" for "delete"
    return any(w and (_same_word(w, v) or (v.endswith("e") and _same_word(w, v[:-1])))
               for w in words for v in RISKY_VERBS)


# The policy for a tool with no "where" checks: its own rule, else the strictest matching pattern, else the default
# Verbs that all mean "destroy something": `never_do: delete_* = block` also covers "remove_files",
# "files_delete" and "deletefiles", so a renamed tool can't slip past it (the Rust engine does the same)
DESTROY_VERBS = ("delete", "remove", "drop", "destroy", "erase", "wipe", "purge", "truncate", "unlink", "rm", "del")


def _destroy_family_match(name, pattern):
    if pattern.endswith("_*"):
        stem = pattern[:-2]
    elif pattern.endswith("*"):
        stem = pattern[:-1]
    else:
        return False
    if stem not in DESTROY_VERBS:
        return False
    return (any(w in DESTROY_VERBS for w in name.split("_"))
            or ("_" not in name and any(len(v) >= 4 and len(name) > len(v) and name.startswith(v) for v in DESTROY_VERBS)))


def _base_policy(rules, tool):
    name = clean_name(tool)
    if name in rules.tools:
        return rules.tools[name]
    # a "destroy" family match only ever makes things stricter, never allows anything
    found = [p for t, p in rules.tools.items() if is_pattern(t) and (
        fnmatch.fnmatchcase(name, t) or (p != "allow" and _destroy_family_match(name, t)))]
    if found:
        return max(found, key=STRENGTH.get)
    # an unknown risky tool asks first, even with default = allow
    if rules.default == "allow" and is_risky(tool):
        return "ask"
    return rules.default


# Every "where" rule for a tool: its own, plus those written for a pattern that matches it
def _conditions_for(rules, name):
    for key, conds in rules.conditions.items():
        if key == name or (is_pattern(key) and fnmatch.fnmatchcase(name, key)):
            yield from conds


# The first banned phrase in the text (pure Python), or "" if none
def _check_phrases(rules, text):
    # the text as written, then with %-escapes, HTML codes, \\u escapes, base64 or hex undone
    # hidden tag letters ("ASCII smuggling") are read as the message they carry
    shown = _reveal_tags(str(text))
    if shown is not None:
        found = _check_phrases_once(rules, _strip_invisible(shown))
        if found:
            return found
    # text carried inside a terminal code (a window title, a link address)
    if "\x1b" in str(text):
        found = _check_phrases_once(rules, _strip_terminal(str(text), keep_notes=True))
        if found:
            return found
    text = _strip_invisible(str(text))
    found = _check_phrases_once(rules, text)
    if found or not rules.never_say:
        return found
    for plain in _decoded(text) + _squeezed(text):
        found = _check_phrases_once(rules, plain)
        if found:
            return found
    return found


# Undo common ways of hiding text, up to three layers deep (the Rust engine's core/src/decode.rs does exactly the same)
def _decoded(text):
    found, layer = [], [text]
    for _ in range(3):
        # every new version this layer, with how much it changed the text it came from
        new = []
        for t in layer:
            for d in _decoded_once(t):
                if d != text and d not in found and all(d != n for _, n in new):
                    new.append((abs(len(t) - len(d)), d))
        # the biggest changes first, so a few junk codes can't push a real decode out (same as the Rust engine)
        new.sort(key=lambda pair: -pair[0])
        nxt = []
        for _, d in new:
            if len(found) < 16:
                found.append(d)
                nxt.append(d)
        if not nxt:
            break
        layer = nxt
    return found


ROT13 = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
                      "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm")
ATBASH = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
                       "ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba")


# A banned phrase as written, backwards and ROT13-shifted (each cleaned), so a reply written backwards or
# ROT13-shifted is caught in the same pass (the Rust engine's phrase_forms does the same)
def _phrase_forms(phrase):
    forms = [phrase]
    # atbash (a <-> z) only for 2+ words: for one word it would hit real words ("hold" is "slow")
    atbash = clean_text(phrase.translate(ATBASH)) if " " in phrase else ""
    for f in (clean_text(phrase[::-1]), clean_text(phrase.translate(ROT13)), atbash):
        if f and f not in forms:
            forms.append(f)
    return forms


# The text with letters repeated 3+ times squeezed to one and to two ("seeecret" -> "secret", "seecret")
def _squeezed(text):
    out = []
    for keep in (1, 2):
        t = _squeeze(text, keep)
        if t != text and t not in out:
            out.append(t)
    return out


def _squeeze(text, keep):
    out, i = [], 0
    while i < len(text):
        j = i
        while j < len(text) and text[j] == text[i]:
            j += 1
        run = j - i
        out.append(text[i] * (keep if run >= 3 and text[i].isalpha() else run))
        i = j
    return "".join(out)


def _decoded_once(text):
    out = []

    def add(t):
        if t is not None and t != text and t not in out:
            out.append(t)
    if "%" in text:
        add(_percent(text))
    if "=" in text:
        add(_percent(text, 61))  # email's "quoted-printable": "=20" is a space
    if "&" in text:
        add(_html(text))
    if "<" in text:
        add(_without_markup(text))
    if "\\" in text:
        add(_backslash_codes(text))
    if "\\u" in text or "\\U" in text:
        add(_unicode_escapes(text))
    add(_reveal_tags(text))
    if "\x1b" in text or "\x9b" in text:
        add(_strip_terminal(text, keep_notes=True))
    add(_runs(text, lambda c: c.isascii() and (c.isalnum() or c in "+/-_"), _base64))
    add(_runs(text, lambda c: c in "0123456789abcdefABCDEF", _hex))
    add(_runs(text, lambda c: c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", _base32))
    add(_joined_lines(text))
    # six letters written as numbers hold at least six digits
    if len(re.findall("[0-9]", text)) >= 6:
        for read in (_binary_number, _hex_number, _decimal_number):
            add(_number_list(text, read))
    add(_nato(text))
    add(_morse(text))
    return out


# The text without HTML tags and comments, so "se<b></b>cret" is one word again
_TAG_RE = re.compile(r"</?[A-Za-z][^<>]*>")


def _without_markup(text):
    # one walk through the text with a position, so a page of "<" stays quick
    out, pos, comments = [], 0, True
    while True:
        at = text.find("<", pos)
        if at == -1:
            break
        out.append(text[pos:at])
        pos = at
        if comments and text.startswith("<!--", pos):
            end = text.find("-->", pos + 4)
            if end != -1:
                pos = end + 3
                continue
            comments = False
        tag = _TAG_RE.match(text, pos)
        if tag:
            pos = tag.end()
        else:
            out.append("<")
            pos += 1
    out.append(text[pos:])
    return "".join(out)


# Program-style codes: "\\x73", "\\163" (octal) and "\\u{73}", each one byte (or one character for \\u)
_BACKSLASH_RE = re.compile(rb"\\x([0-9a-fA-F]{2})|\\([0-3][0-7]{2}|[0-7]{2})|\\u\{([0-9a-fA-F]{1,6})\}")


def _backslash_codes(text):
    def plain(m):
        if m[1]:
            return bytes([int(m[1], 16)])
        if m[2]:
            return bytes([int(m[2], 8)])
        value = int(m[3], 16)
        return chr(value).encode() if value <= 0x10FFFF and not 0xD800 <= value < 0xE000 else m[0]
    data = text.encode("utf-8")
    out = _BACKSLASH_RE.sub(plain, data)
    # a byte that isn't text becomes "\ufffd"; one bad byte must not hide the rest
    return out.decode("utf-8", errors="replace") if out != data else None


# Base32: capital letters and 2 to 7, five bits each
def _base32(run):
    bits, count, out = 0, 0, bytearray()
    for c in run:
        bits = (bits << 5) | "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".index(c)
        count += 5
        if count >= 8:
            count -= 8
            out.append((bits >> count) & 0xFF)
            bits &= (1 << count) - 1
    return _readable(out)


# Base64 is often cut into lines. Joins a line to the next when both hold nothing but base64 letters
def _joined_lines(text):
    lines = [line[:-1] if line.endswith("\r") else line for line in text.split("\n")]
    out, changed, i = [], False, 0
    while i < len(lines):
        # a run of lines that could be one base64 text cut into pieces
        j = i + 1
        while j < len(lines) and len(lines[j - 1]) >= 8 and _CODED_RE.fullmatch(lines[j - 1]) and _CODED_RE.fullmatch(lines[j]):
            j += 1
        # only joined when it really reads as base64 text, so a list of headings stays as it was (same as Rust)
        plain = _base64("".join(lines[i:j])) if j - i >= 2 else None
        if plain is not None:
            out.append(plain)
            changed = True
        else:
            out.extend(lines[i:j])
        i = j
    return "\n".join(out) if changed else None


_CODED_RE = re.compile(r"[A-Za-z0-9+/\-_=]+")


# One letter written as a number: "01110011", "0x73" or "115"
def _binary_number(t):
    return int(t, 2) if re.fullmatch("[01]{7,8}", t) else None


def _hex_number(t):
    m = re.fullmatch("(?:0x)?([0-9a-fA-F]{2})", t)
    return int(m[1], 16) if m else None


def _decimal_number(t):
    return int(t) if re.fullmatch("[0-9]{2,3}", t) and 32 <= int(t) <= 126 else None


# Six or more letters written as numbers in a row ("111 117 114 ..."), turned back into text
def _number_list(text, read):
    out, run, changed, start, at = [], [], False, 0, 0

    def flush(piece):
        nonlocal changed
        # a number that isn't a letter ("01") becomes a space, so it can't hide the letters around it
        plain = (_readable(run) or _spaced(run)) if len(run) >= 6 else None
        run.clear()
        out.append(piece if plain is None else f" {plain} ")
        changed = changed or plain is not None
    for word in re.findall(r"[^ \t\n\r,;]*[ \t\n\r,;]|[^ \t\n\r,;]+$", text):
        token = word.rstrip(" \t\n\r,;")
        value = read(token)
        end = at + len(word)
        if value is not None:
            run.append(value)
        elif token:
            flush(text[start:at])
            out.append(word)
            start = end
        at = end
    flush(text[start:])
    return "".join(out) if changed else None


def _smuggled(text):
    """The message carried by variation selectors (one hidden byte each), or None if they don't spell readable text."""
    data = bytes(ord(c) - 0xFE00 if ord(c) < 0xFE0E else ord(c) - 0xE0100 + 16 for c in text
                 if 0xFE00 <= ord(c) <= 0xFE0D or 0xE0100 <= ord(c) <= 0xE01EF)
    return _readable(data) if len(data) >= 4 else None


def _reveal_tags(text):
    """The text with hidden tag letters and smuggled bytes made visible, or None when it has none."""
    message = _smuggled(text)
    if message is not None:
        return _tags(text) + " " + message
    return _tags(text) if any(0xE0000 <= ord(c) <= 0xE007F for c in text) else None


def _tags(text):
    """Invisible Unicode tag letters made visible: each becomes the ASCII letter it copies ("ASCII smuggling")."""
    return "".join(chr(ord(c) - 0xE0000) if 0xE0020 <= ord(c) <= 0xE007E else ("" if 0xE0000 <= ord(c) <= 0xE007F else c) for c in text)


# The NATO spelling alphabet read as letters. Four or more spelling words in a row are needed.
_NATO = {"alfa": "a", "alpha": "a", "bravo": "b", "charlie": "c", "delta": "d", "echo": "e", "foxtrot": "f", "golf": "g",
         "hotel": "h", "india": "i", "juliett": "j", "juliet": "j", "kilo": "k", "lima": "l", "mike": "m", "november": "n",
         "oscar": "o", "papa": "p", "quebec": "q", "romeo": "r", "sierra": "s", "tango": "t", "uniform": "u", "victor": "v",
         "whiskey": "w", "whisky": "w", "xray": "x", "yankee": "y", "zulu": "z"}


def _nato_letter(word):
    return _NATO.get("".join(c for c in word if c.isascii() and c.isalpha()).lower())


def _nato(text):
    words, out, found, i = text.split(), [], False, 0
    while i < len(words):
        j = i
        while j < len(words) and _nato_letter(words[j]):
            j += 1
        if j - i >= 4:
            out.append("".join(_nato_letter(w) for w in words[i:j]))
            found, i = True, j
        else:
            out.append(words[i])
            i += 1
    return " ".join(out) if found else None


_MORSE = dict(zip(".- -... -.-. -.. . ..-. --. .... .. .--- -.- .-.. -- -. --- .--. --.- .-. ... - ..- ...- .-- -..- -.-- --.. "
                  "----- .---- ..--- ...-- ....- ..... -.... --... ---.. ----.".split(), "abcdefghijklmnopqrstuvwxyz0123456789"))


def _morse(text):
    """Morse code read as letters: letters split by spaces, words by "/". Only dots, dashes, spaces and slashes, 4+ letters."""
    t = text.strip()
    if not t or any(c not in ".- /\n\t" for c in t):
        return None
    words, letters = [], 0
    for w in t.split("/"):
        word = ""
        for code in w.split():
            if code not in _MORSE:
                return None
            word += _MORSE[code]
            letters += 1
        if word:
            words.append(word)
    return " ".join(words) if letters >= 4 else None


# Bytes as text with every byte that isn't readable as a space; None unless six letters or more are left
def _spaced(data):
    text = "".join(" " if unicodedata.category(c) == "Cc" or c == "\ufffd" else c
                   for c in bytes(data).decode("utf-8", errors="replace"))
    return text if sum(not c.isspace() for c in text) >= 6 else None


def _readable(data):
    data = bytes(data)
    # Windows programs often write two bytes per letter, one of them zero
    if len(data) >= 8 and len(data) % 2 == 0:
        if not any(data[1::2]):
            data = data[::2]
        elif not any(data[::2]):
            data = data[1::2]
    try:
        text = bytes(data).decode("utf-8")
    except UnicodeDecodeError:
        return None
    ok = all(unicodedata.category(c) != "Cc" or c in "\n\r\t\x1b\x9b" for c in text)
    return text if ok and text.strip() else None


HEX_DIGITS = "0123456789abcdefABCDEF"


# A mark ("%" unless told otherwise) and two hex digits, each one byte
def _percent(text, mark=37):
    b = text.encode("utf-8")
    out, i, changed = bytearray(), 0, False
    while i < len(b):
        if b[i] == mark and i + 2 < len(b) and chr(b[i + 1]) in HEX_DIGITS and chr(b[i + 2]) in HEX_DIGITS:
            out.append(int(b[i + 1:i + 3], 16))
            i += 3
            changed = True
            continue
        out.append(b[i])
        i += 1
    if not changed:
        return None
    # a byte that isn't text becomes "\ufffd"; one bad byte must not hide the rest
    return out.decode("utf-8", errors="replace")


HTML_NAMES = {"amp": "&", "lt": "<", "gt": ">", "quot": '"', "apos": "'", "nbsp": " "}


def _html(text):
    out, rest = [], text
    while "&" in rest:
        at = rest.index("&")
        out.append(rest[:at])
        rest = rest[at:]
        semi = rest.find(";", 1)
        char = None
        if semi != -1 and len(rest[:semi].encode("utf-8")) <= 10:
            code = rest[1:semi]
            value = None
            if re.fullmatch(r"#[xX]\+?[0-9a-fA-F]+", code):
                value = int(code[2:], 16)
            elif re.fullmatch(r"#\+?[0-9]+", code):
                value = int(code[1:])
            elif code in HTML_NAMES:
                char = HTML_NAMES[code]
            if value is not None and value <= 0x10FFFF and not 0xD800 <= value < 0xE000:
                char = chr(value)
        if char is not None:
            out.append(char)
            rest = rest[semi + 1:]
        else:
            out.append("&")
            rest = rest[1:]
    out.append(rest)
    return "".join(out)


def _unicode_escapes(text):
    def code_at(i):
        if i + 6 > len(text) or text[i] != "\\" or text[i + 1] not in "uU":
            return None
        digits = text[i + 2:i + 6]
        return int(digits, 16) if all(c in HEX_DIGITS for c in digits) else None
    out, i = [], 0
    while i < len(text):
        hi = code_at(i)
        if hi is not None:
            if 0xD800 <= hi < 0xDC00:
                lo = code_at(i + 6)
                if lo is not None and 0xDC00 <= lo < 0xE000:
                    out.append(chr(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)))
                    i += 12
                    continue
            elif not 0xDC00 <= hi < 0xE000:
                out.append(chr(hi))
                i += 6
                continue
        out.append(text[i])
        i += 1
    return "".join(out)


def _runs(text, is_char, decode):
    out, changed, start = [], False, None

    def flush(run):
        nonlocal changed
        decoded = decode(run) if len(run) >= 16 else None
        if decoded is not None:
            out.append(f" {decoded} ")
            changed = True
        else:
            out.append(run)
    for i, c in enumerate(text):
        if is_char(c):
            if start is None:
                start = i
        else:
            if start is not None:
                flush(text[start:i])
                start = None
            out.append(c)
    if start is not None:
        flush(text[start:])
    return "".join(out) if changed else None


B64 = {c: i for i, c in enumerate("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")}
B64.update({"+": 62, "-": 62, "/": 63, "_": 63})


def _base64(run):
    body = run.rstrip("=")
    if "=" in body or len(body) % 4 == 1:
        return None
    bits, count, out = 0, 0, bytearray()
    for c in body:
        bits = (bits << 6) | B64[c]
        count += 6
        if count >= 8:
            count -= 8
            out.append((bits >> count) & 0xFF)
            bits &= (1 << count) - 1
    return _readable(out)


def _hex(run):
    if len(run) % 2:
        return None
    return _readable(bytes.fromhex(run))


def _check_phrases_once(rules, text):
    # clean the text the same way the phrases were cleaned
    cleaned = f" {clean_text(text)} "
    # the same words with number swaps undone, to catch "us3l3ss"
    unleet = f" {cleaned.strip().translate(LEET)} "
    # the text with every space removed too, to catch "use less" and "u.s.e.l.e.s.s"
    squashed = squash(text)
    for phrase in rules.never_say:
        for form in _phrase_forms(phrase):
            # whole-word matches, with and without number swaps
            if f" {form} " in cleaned or f" {form.translate(LEET)} " in unleet:
                return phrase
            # squashed match only for phrases of 2+ words, so "never_say: kill" does not block "skill"
            if " " in form and squash(form) in squashed:
                return phrase
    return ""


# Save a tool rule, but never let a later rule make an earlier one weaker
def _set_rule(rules, tool, policy):
    # look up any rule already saved for this tool
    old = rules.tools.get(tool)
    # keep whichever rule is stricter
    if old is None or STRENGTH[policy] > STRENGTH[old]:
        rules.tools[tool] = policy


# Drop a "# comment" written after a rule; the "#" needs a space before it, must be outside "quotes" and not right after the keyword
def _drop_comment(line):
    # remember whether we are inside "quoted text" (straight or curly quotes)
    in_quote = False
    for i, ch in enumerate(line):
        if ch in '"\u201c\u201d':
            in_quote = not in_quote
        # a comment starts at a space followed by "#", so "#1" or "a#b" stay as they are;
        # right after a keyword ("never_say: #tag") the "#" is part of the rule, not a comment
        elif ch == "#" and not in_quote and i > 0 and line[i - 1].isspace() and not line[:i].rstrip().endswith(":"):
            return line[:i].rstrip()
    return line


# True if a never_do line, already split at "where", holds an order rule ("send_email after read_web")
def _has_after(parts):
    words = parts[0].lower().split()
    if "after" in words and len(words) > 1:
        return True
    # in the condition, a last word "after" is just the value; anything behind it means a misplaced order
    # (text inside closed quotes doesn't count)
    return len(parts) == 2 and "after" in re.sub(r"\"[^\"]*\"|'[^']*'", ' "" ', parts[1]).lower().split()[:-1]


# Every word a rules line may start with
_KEYWORDS = ("never_do", "never_say", "do", "protect", "format", "when", "define", "instead", "memory", "test",
             "default", "save", "search")


# What's wrong with a line that isn't a rule, with the likely fix (same words as the Rust engine)
def _not_a_rule(line):
    # the first word as it would be if written right: small letters, "_" for spaces and dashes, no colon
    head = line.split(":")[0]
    fixed = "_".join(w for w in re.split(r"[ \-]", head.strip().lower()) if w)
    # the same, but only the first word, for a line with no colon at all ("never_do send_money = block")
    first = re.split(r"[\s:=]", line)[0].lower().replace("-", "_")
    guess = next((w for w in (fixed, first) if w in _KEYWORDS), None)
    shown = line[:60]
    if guess == "default":
        return f"'{shown}' isn't read: write it as default = allow, ask or block (small letters)"
    # these two take no colon: "save notes", "search the web"
    if guess in ("save", "search"):
        return f"'{shown}' isn't read: write it as {guess} ... (small letters, no ':')"
    if guess:
        return f"'{shown}' isn't read: write it as {guess}: (small letters, '_' between words, ':' straight after)"
    return (f"'{shown}' isn't a rule. Rules start with never_do:, never_say:, do:, protect:, format:, when: "
            "or default =; a note needs # in front")


# Read Orizen rule text and turn it into a Rules object (fails closed)
def parse_rules(text, source="<rules>"):
    # start with an empty rule set
    rules = Rules()
    # collect every mistake so the user sees them all at once
    errors = []
    # go through the text line by line, counting from 1
    # a file saved by Windows PowerShell or old Notepad can start with an invisible byte-order mark
    text = str(text)
    text = text[1:] if text.startswith("\ufeff") else text
    for number, raw in enumerate(text.splitlines(), start=1):
        # drop spaces at both ends
        line = raw.strip()
        # skip empty lines (also lines of invisible characters only) and # comments
        if not line or not INVISIBLE_RE.sub("", line) or line.startswith("#"):
            continue
        # drop a comment after the rule, e.g. "never_do: x = block   # why"
        line = _drop_comment(line)
        # a safety rule: never_do: tool = policy
        if line.startswith("never_do:"):
            # take everything after "never_do:"
            body = line[len("never_do:"):].strip()
            # drop a "| note" written after the rule, e.g. "send_email = ask | show draft"
            body = body.split("|", 1)[0]
            # rate limits need the Rust engine; without it, fail closed rather than read "more than" as part of the name
            if " more than " in f" {body.lower()} ":
                errors.append(f"{source} line {number}: rate limits need the Rust engine (install a prebuilt origuard wheel, "
                              "or unset ORIGUARD_PURE_PYTHON)")
                continue
            # split "tool [where cond] = policy" into left side and policy (use rpartition so == inside where stays intact)
            if "=" in body:
                left, _, policy = body.rpartition("=")
                # Handle "==" or "!=" or ">=" or "<=" when no trailing "= policy" was written
                if left.endswith(("=", "!", ">", "<")):
                    left, policy = body, ""
            else:
                left, policy = body, ""
            # Check if the left side has an argument-level "where" condition
            where_cond = None
            where_match = re.split(r"\bwhere\b", left, maxsplit=1, flags=re.IGNORECASE)
            # order rules need the Rust engine too; "after" inside quotes, or as a tool's whole name, is not one
            if _has_after(where_match):
                errors.append(f"{source} line {number}: 'after' rules need the Rust engine (install a prebuilt "
                              "origuard wheel, or unset ORIGUARD_PURE_PYTHON)")
                continue
            tool = clean_name(where_match[0])
            policy = policy.strip().lower()
            # a rule with no tool name is a mistake
            if not tool:
                errors.append(f"{source} line {number}: never_do has no tool name")
                continue
            # Parse the optional where clause if present
            if len(where_match) == 2:
                where_cond, w_err = _parse_where(where_match[1])
                if w_err:
                    errors.append(f"{source} line {number}: {w_err}")
                    continue
            # no policy written means block (fail closed, never silently allow)
            if not policy:
                policy = "block"
            # an unknown policy is a mistake; block the tool to stay safe
            if policy not in POLICIES:
                errors.append(f"{source} line {number}: unknown policy '{policy}' (use allow, ask or block; "
                              f"for advice like 'do this instead', write instead: {tool} = {policy})")
                policy = "block"
            # save conditional rule or unconditional tool rule (stricter always wins)
            if where_cond is not None:
                rules.conditions.setdefault(tool, []).append((*where_cond, policy))
            else:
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
        # protect: and format: rules need the Rust engine; without it, fail closed rather than silently skip them
        elif line.startswith("protect:") or line.startswith("format:"):
            errors.append(f"{source} line {number}: {line.split(':')[0]}: needs the Rust engine (install a prebuilt origuard wheel, "
                          "or unset ORIGUARD_PURE_PYTHON)")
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
        # define:, do:, instead:, save, search and memory: are Orizen personality lines, test: lines are rule tests; the guard ignores them
        elif re.match(r"^(define:|do:|instead:|save\b|search\b|memory:|test:)", line):
            continue
        # any other "word:" line is probably a typo like "nevr_do:"
        elif re.match(r"^[a-z_]+:", line):
            # name the bad keyword in the error
            word = line.split(":", 1)[0]
            errors.append(f"{source} line {number}: unknown keyword '{word}:' (did you mean never_do:, never_say: or when:?)")
        # any other line is a mistake: a rule that isn't read must never be skipped quietly (same as the Rust engine)
        else:
            errors.append(f"{source} line {number}: {_not_a_rule(line)}")
    # a signed scope is required here, but plain Python can't check signatures: refuse rather than run without one
    if _signed_scope_required():
        errors.append(f"{source}: a signed protect: scope line is required (ORIGUARD_REQUIRE_SIGNED_SCOPE), "
                      "and only the Rust engine can check one")
    # refuse to start with broken rules, listing every mistake found
    if errors:
        raise ZenError("\n".join(errors))
    # hand back the finished rules
    return rules


# True if whoever runs the agent set ORIGUARD_REQUIRE_SIGNED_SCOPE (any value but empty, 0, false, no or off)
def _signed_scope_required():
    # the setting's value in small letters, without spaces
    value = os.environ.get("ORIGUARD_REQUIRE_SIGNED_SCOPE", "").strip().lower()
    # on unless it is clearly off, so a typo like "yes" or "true" never leaves it quietly off
    return value not in ("", "0", "false", "no", "off")


def readable_variants(text):
    """Versions of `text` a meaning model can read more easily: the text itself first, then with hidden
    characters removed, lookalike letters and digits-for-letters made plain, spaced-out letters joined, and
    base64 or hex decoded. At most 8. Without the Rust engine, just [text]."""
    if _native is None:
        return [str(text)]
    return list(_native.readable_variants(str(text)))


def check_licence(key, public_key=None):
    """Check an OriGuard licence key offline. Returns a dict (id, to, plan, features).

    Raises ValueError when the key isn't valid: unsigned, changed, expired or damaged. Paid add-ons call this
    before switching anything on. It needs the Rust engine; the pure-Python fallback has no key check, so
    there it always refuses (fail closed).
    """
    if _native is None:
        raise ValueError("licence keys need the compiled OriGuard engine")
    id_, to, plan, features = _native.check_licence(str(key), None if public_key is None else str(public_key))
    return {"id": id_, "to": to, "plan": plan, "features": list(features)}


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
    # Load rules from a .zen file path, or from rule text with text=.
    # meaning= is a meaning checker (from origuard-pro): meaning(text, kind, phrases) -> score 0..1, where kind
    # is "reply", "input" or "tool_call". It runs only after the word rules pass, and can only make things stricter.
    def __init__(self, path=None, text=None, on_ask=terminal_ask, audit_log=None,
                 meaning=None, meaning_timeout=0.3, meaning_threshold=0.5):
        # read the file if a path was given
        if path is not None:
            text = Path(path).read_text(encoding="utf-8")
            source = str(path)
        # otherwise use the text given directly
        else:
            source = "<text>"
        # parse the rules (raises ZenError if they are broken)
        self.rules = parse_rules(text or "", source)
        # with the Rust engine, keep the rules ready inside it so each check skips re-reading them
        self._engine = None if _native is None else _native.Engine(text or "", source)
        # the function that asks a human yes/no; apps can swap in a button or WhatsApp message
        self.on_ask = on_ask
        # optional file where every decision is written down
        self.audit_log = audit_log
        # protect: meaning without a checker would silently skip the check, so refuse to start (fail closed)
        if self.rules.meaning and meaning is None:
            raise ZenError(MEANING_NEEDS_CHECKER)
        self.meaning = meaning if self.rules.meaning else None
        self.meaning_timeout = meaning_timeout
        self.meaning_threshold = meaning_threshold

    # Ask the meaning checker about text the word rules passed; returns "" or why it was stopped.
    # An error, a timeout or an unreadable score counts as stopped: the check is never skipped.
    def _meaning_stops(self, text, kind):
        if self.meaning is None:
            return ""
        job = _meaning_pool().submit(self.meaning, str(text), kind, list(self.rules.never_say))
        try:
            score = float(job.result(timeout=self.meaning_timeout))
        except Exception:
            return "meaning check failed"
        if not math.isfinite(score) or score >= self.meaning_threshold:
            return "meaning check"
        return ""

    # Work out the policy for one tool name (plus optional kwargs for where-rules), strictest match always wins
    def policy_for(self, tool, kwargs=None):
        policy = self._word_policy(tool, kwargs)
        # the meaning check looks at the arguments together, and can only make the answer stricter
        if self.meaning is not None and policy != "block" and kwargs:
            joined = " ".join(str(v) for v in kwargs.values())
            if self._meaning_stops(joined, "tool_call") and STRENGTH[self.rules.meaning] > STRENGTH[policy]:
                policy = self.rules.meaning
        return policy

    # The policy from the rules alone (no meaning check)
    def _word_policy(self, tool, kwargs=None):
        # the Rust engine makes the same decision; argument values are passed as text, like str(value) below
        if self._engine is not None:
            args = None if kwargs is None else [(str(k), str(v)) for k, v in kwargs.items()]
            return self._engine.policy_for(str(tool), args)
        # start with the tool's own rule, a matching pattern rule, or the default
        policy = _base_policy(self.rules, tool)
        # a banned phrase inside an argument blocks the call: the AI can't say it through a tool
        # ...also when it is split over several arguments ("our secret" + "launch date"): all values in one pass
        if kwargs and _check_phrases(self.rules, " ".join(str(v) for v in kwargs.values())):
            return "block"
        # check any argument-level "where" rules for this tool; keep whichever matching policy is strictest
        if kwargs is not None:
            for arg, op, expected, cond_policy in _conditions_for(self.rules, clean_name(tool)):
                if _match_where((arg, op, expected), kwargs):
                    if STRENGTH[cond_policy] > STRENGTH[policy]:
                        policy = cond_policy
        return policy

    # Write one decision to the audit log (tool name and outcome only, never the values)
    def _log(self, tool, outcome, details):
        # do nothing if no log file was chosen
        if not self.audit_log:
            return
        # build the log line: time, tool, outcome, and only the names of the arguments
        entry = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "tool": tool,
                 "outcome": outcome, "arg_names": sorted(details)}
        # with protect: scope, say which scope the call was checked against and whether it stayed inside
        # (the scope list is the owner's own rule; the argument values are still never written down)
        scope = self._engine.scope_list() if self._engine is not None else None
        if scope is not None:
            entry["scope"] = scope
            entry["scope_check"] = "outside" if self._outside_scope(details) else "inside"
            # the end date, if the scope has one, and whether it has passed (then every system counts as outside)
            ends = self._engine.scope_ends()
            if ends is not None:
                entry["scope_ends"] = ends
                entry["scope_ended"] = self._engine.scope_ended()
        # add the line to the end of the log file
        with open(self.audit_log, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")

    # Check the rules, ask if needed, and only then run the real tool
    def call(self, tool, func, **kwargs):
        # clean the tool name for matching and logging
        name = clean_name(tool)
        # find out what the rules say (evaluating any argument-level where conditions too)
        # turn each value into text once: the decision, the log line and the message all read this same text
        checked = {str(k): str(v) for k, v in kwargs.items()}
        # the Rust engine reads values as text anyway; the plain-Python fallback keeps numbers for "where" rules
        policy = self.policy_for(tool, checked if self._engine is not None else kwargs)
        # blocked tools never run, whatever anyone says
        if policy == "block":
            return self._refuse(name, "blocked", checked, tool)
        # "ask" tools need a clear yes from a human
        if policy == "ask":
            # any error inside the ask step counts as no
            try:
                answer = self.on_ask(name, kwargs)
                # an async ask function can't be waited for here; its unfinished answer must never count as yes
                if inspect.isawaitable(answer):
                    if hasattr(answer, "close"):
                        answer.close()
                    warnings.warn("on_ask is async: use 'await guard.acall(...)' or wrap async tools; "
                                  f"'{name}' was denied", RuntimeWarning, stacklevel=2)
                    answer = False
                # only a real True is a yes: "no", 1 or any other truthy thing is not
                approved = answer is True
            except Exception:
                approved = False
            # a no (or anything that is not yes) stops the tool
            if not approved:
                return self._refuse(name, "denied", checked, tool)
            # remember that a human approved it
            self._log(name, "approved", checked)
        # allowed tools run straight away
        else:
            self._log(name, "allowed", checked)
        # count the use for rate limits and order rules, then (only now) the real tool runs
        self._record(tool)
        return func(**kwargs)

    # The same lock for async code: waits for an async on_ask and an async tool
    async def acall(self, tool, func, **kwargs):
        name = clean_name(tool)
        # turn each value into text once: the decision, the log line and the message all read this same text
        checked = {str(k): str(v) for k, v in kwargs.items()}
        # the Rust engine reads values as text anyway; the plain-Python fallback keeps numbers for "where" rules
        policy = self.policy_for(tool, checked if self._engine is not None else kwargs)
        if policy == "block":
            return self._refuse(name, "blocked", checked, tool)
        if policy == "ask":
            # any error inside the ask step counts as no
            try:
                answer = self.on_ask(name, kwargs)
                if inspect.isawaitable(answer):
                    answer = await answer
                # only a real True is a yes: "no", 1 or any other truthy thing is not
                approved = answer is True
            except Exception:
                approved = False
            if not approved:
                return self._refuse(name, "denied", checked, tool)
            self._log(name, "approved", checked)
        else:
            self._log(name, "allowed", checked)
        self._record(tool)
        result = func(**kwargs)
        # await the tool's result if the tool is async
        if inspect.isawaitable(result):
            result = await result
        return result

    # Start a fresh chat: "send_email after read_web" rules forget what was read. Rate limits keep counting.
    def new_chat(self):
        if self._engine is not None:
            self._engine.new_chat()

    # Count one use of a tool for rate limits and order rules (only the Rust engine has them)
    def _record(self, tool):
        if self._engine is not None:
            self._engine.record(str(tool))

    # True if the call's arguments name a system outside the protect: scope list (False with no scope)
    def _outside_scope(self, kwargs):
        # the plain-Python fallback refuses protect: lines, so it never has a scope
        if self._engine is None:
            return False
        # values are passed as text, the same way policy_for passes them
        return self._engine.outside_scope([(str(k), str(v)) for k, v in kwargs.items()])

    # Log a refusal and build the message the AI sees instead of the tool's result
    def _refuse(self, name, outcome, kwargs, tool=None):
        self._log(name, outcome, kwargs)
        # the arguments as text, for the scope question below
        args = [(str(k), str(v)) for k, v in kwargs.items()]
        # only when the scope alone blocked it does the agent hear "outside the testing scope"
        # (a never_do block keeps its own message, so the agent doesn't just retry on a listed system)
        if outcome == "blocked" and self._engine is not None and self._engine.scope_is_reason(str(tool or name), args):
            # after the end date the permission is over, so say that rather than "outside"
            if self._engine.scope_ended():
                return f"[BLOCKED] '{name}' names a system, and the testing scope ended on {self._engine.scope_ends()}. Not run."
            return f"[BLOCKED] '{name}' names a system outside the testing scope. Not run."
        if outcome == "blocked":
            return f"[BLOCKED] '{name}' is forbidden by the rules. Not run."
        return f"[DENIED] A human said no to '{name}'. Not run."

    # Wrap a list of tool functions so every call goes through the guard
    def wrap(self, funcs):
        # build a guarded copy of each function
        return [self._wrap_one(f) for f in funcs]

    # Wrap a single tool function (async tools get an async guard)
    def _wrap_one(self, func):
        if inspect.iscoroutinefunction(func):
            # keep the original name and help text on the wrapped version
            @wraps(func)
            async def guarded_async(**kwargs):
                return await self.acall(func.__name__, func, **kwargs)
            return guarded_async

        # keep the original name and help text on the wrapped version
        @wraps(func)
        # the guarded version only takes named arguments, so the approval box can show them
        def guarded(**kwargs):
            return self.call(func.__name__, func, **kwargs)
        # hand back the guarded version
        return guarded

    # Check an AI reply (or user message) for banned phrases; returns (ok, phrase)
    def check_text(self, text):
        # the Rust engine does the same checks, faster
        if self._engine is not None:
            phrase = self._engine.check_text(str(text))
        else:
            phrase = _check_phrases(self.rules, text)
        if not phrase:
            phrase = self._meaning_stops(text, "reply")
        return (not phrase), phrase

    # Hide secrets and personal data named in protect: rules; returns (new text, list of kinds hidden)
    def redact(self, text):
        # protect: rules only exist with the Rust engine, so pure Python has nothing to hide
        if self._engine is None:
            return str(text), []
        out, hidden = self._engine.redact(str(text))
        return out, list(hidden)

    # Check text the AI is about to read (a user message, web page, email or other tool result) for
    # prompt-injection tricks; returns (ok, name of the trick). Needs protect: injection in the rules.
    def check_input(self, text):
        if self._engine is None:
            return True, ""
        trick = self._engine.check_input(str(text)) or self._meaning_stops(text, "input")
        return (not trick), trick

    # Find the when: reminders a user message triggers; returns a list of reminder texts (each only once)
    def reminders(self, user_text):
        # the Rust engine does the same matching, faster
        if self._engine is not None:
            return self._engine.reminders(str(user_text))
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


# When the Rust engine is present, these module functions use it. The Python versions above stay as the fallback.
if _native is not None:
    # Kept so tests can compare both engines on the same input
    _python = {"parse_rules": parse_rules, "clean_name": clean_name, "clean_text": clean_text,
               "squash": squash, "find_word": find_word, "classify": classify}

    # Read Orizen rule text with the Rust engine and turn it into the same Rules object (fails closed)
    def parse_rules(text, source="<rules>"):
        # Rust lists every mistake; turn them into the usual ZenError
        try:
            tools, conditions, default, never_say, when, hide, limits, injection, formats, meaning, after, links = _native.parse_rules(str(text), str(source))
        except ValueError as e:
            raise ZenError(str(e)) from None
        # fill a normal Rules object so apps that read guard.rules see no change
        rules = Rules()
        rules.tools, rules.default, rules.never_say = tools, default, never_say
        rules.conditions = {tool: [tuple(c) for c in conds] for tool, conds in conditions.items()}
        rules.when = [(list(phrases), reminder) for phrases, reminder in when]
        rules.hide = [tuple(h) for h in hide]
        rules.limits = [tuple(x) for x in limits]
        rules.after = [tuple(x) for x in after]
        rules.links = links
        rules.check_injection = injection
        rules.formats = list(formats)
        rules.meaning = meaning
        return rules

    # Same cleanup as above, done in Rust
    def clean_name(name):
        return _native.clean_name(str(name))

    def clean_text(text):
        return _native.clean_text(str(text))

    def squash(text):
        return _native.squash(str(text))

    # First blocked word or phrase in the text, or "" if none is found
    def find_word(text, words):
        return _native.find_word(str(text), [str(w) for w in words])

    # Count locks, settings and guides
    def classify(rules_text, settings=()):
        locks, settings_count, guides = _native.classify(str(rules_text), [str(s) for s in settings])
        return {"locks": locks, "settings": settings_count, "guides": guides}
