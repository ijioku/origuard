# LEARNING COPY of tests/test_engines_match.py. Each "# ^" line explains the code line just above it.

# Checks that the Rust engine and the plain-Python engine give exactly the same answers.
# ^ A note: this test checks that the Rust engine and the plain-Python engine give exactly the same answers.
# Runs only when the Rust engine is installed (pip install . or maturin develop).
# ^ A note: it runs only when the Rust engine is installed.

# json passes results between the two engines; random makes many test texts; subprocess runs pure Python
# ^ A note: what each tool is for.
import json, os, random, subprocess, sys, unittest
# ^ Bring in json, os, random, subprocess, sys and unittest.
from pathlib import Path
# ^ Path = easy file paths.

# add the project folder to Python's search path
# ^ A note for the next lines.
ROOT = Path(__file__).resolve().parent.parent
# ^ ROOT = the main project folder.
sys.path.insert(0, str(ROOT))
# ^ Look there first for origuard.
import origuard
# ^ Bring in origuard.

# Rule files, including broken ones, so error messages are compared too
# ^ A note: the rule files to test, including broken ones, so error messages are compared too.
RULE_TEXTS = [
# ^ RULE_TEXTS = a list of rule files. Text pieces side by side are joined into one text. \n = a new line.
    "never_do: send_money = block\nnever_do: Send Email = ask | show draft\nnever_do: x\nnever_say: you are useless\n"
    # ^ File 1: many kinds of rules (block, ask, banned phrases, reminders, default, settings)...
    "never_say: shut up\nwhen: skipped food, didn't eat = remind “Please eat.”\nwhen: sad = remind \"Call a friend\"\n"
    # ^ ...
    "default = block\ndefine: health = first\ndo: track food\nsave: notes\nsearch web\nmemory: on",
    # ^ ...
    "nevr_do: a = ask\nnever_do: b = maybe\nwhen: x = say \"hi\"\nwhen: = remind \"t\"\ndefault = sometimes\nnever_do: = block",
    # ^ File 2: full of mistakes (a typo, an unknown answer, an empty name).
    "never_do: a = allow\r\nnever_do: a = block\rnever_do: A = ask\n# comment\n   \ndefaults = allow\nsearching: x",
    # ^ File 3: Windows line ends (\r\n), a repeated rule, a comment and blank lines.
    "never_do: send_money where amount > 5000 = block\nnever_do: send_money = allow\nnever_do: read_file where path matches \"*.env\" = block\n"
    # ^ File 4: "where" rules with numbers, matches, contains, == and !=...
    "never_do: read_file where path contains 'secret' = ask\nnever_do: post where channel == \"general\" = ask\n"
    # ^ ...
    "never_do: post where channel != public = block\nnever_do: pay WHERE amt >= 1_000\nnever_do: pay where amt <= -1e9 = allow\n"
    # ^ ...
    "never_do: x where a ==  = ask\nnever_do: y where a == b\nnever_do: nowhere = allow\nnever_do: z where  q  <  2.5e3  = block",
    # ^ ...including some broken ones.
    "never_do: a where amount > lots = block\nnever_do: b where 9x > 1 = block\nnever_do: c where amount>5 = block\n"
    # ^ File 5: more broken "where" rules...
    "never_do: d where = block\nnever_do: where x > 1 = block\nnever_do: e where a > 1 = sometimes",
    # ^ ...
    "never_do: a = block # note\nnever_do: b#c = ask\nnever_say: shut up   #x\nnever_say: #fail # tag\n"
    # ^ File 6: "#" notes at the end of lines, and "#" inside names and quotes (which must stay)...
    "when: hi = remind \"#1 yes # no\" # c\nwhen: ho = remind \u201cok # fine\u201d #c\ndefault = allow\t# t\nnever_do: d where p contains \" #x\" = block # q",
    # ^ ...
    "never_do: send_email where to not matches \"*@me.com\", '*@partner.org' = block\nnever_do: read_file where path not matches \"/srv/*\" = block\n"
    # ^ File 7: allow-lists ("not matches")...
    "never_do: fetch where url not matches \"https://*.me.com/*\" = block\nnever_do: open where p matches \"*.env\", \"*.pem\" = block\n"
    # ^ ...
    "never_do: bad where to not matches \"a\", b = block\nnever_do: x where y not matches = block\nnever_do: z where q not  matches \"*\" = ask",
    # ^ ...
    "instead: skip a part = write it in one line\ninstead: rename the headings = keep Summary # note\nnever_do: q = block\n"
    # ^ File 8: "instead:" rules, good and broken...
    "insteadx: y\ninstead:\nnever_do: rename the headings = keep Summary",
    # ^ ...
    "when: x = remind \"\"\nwhen: y = remind \"\"\"\nwhen: z = remind  \"a\" b\"  \nwhen: q=remind\"no space\"",
    # ^ File 9: reminders with odd quote marks.
]
# ^ End of the list.

# Hand-written tricky texts
# ^ A note: hand-made tricky texts.
TEXTS = ["you are usel\u0435ss", "\uff59\uff4f\uff55 \uff41\uff52\uff45 useless", "\u043ail\u043b", "ΥΟU ARE USELESS", "5000", "5,001", "1e9", " 4999.5 ", "inf", "nan", "-1", "1_000", "abc", ".env", "prod.env", "my SECRET key",
# ^ Look-alike letters (Cyrillic "е"), wide letters, Greek capitals, numbers in many forms, file names...
         "general", "GENERAL", "public", "b", "", "2500", "-inf", "True", "None", "You're useless", "u r useless", "you are us3l3ss", "YOU ARE use less", "you are u.s.e.l.e.s.s",
         # ^ ...trick spellings like "u r useless" and "us3l3ss"...
         "I didnt eat", "skipped food!!", "k1ll", "k i l l", "kiiill", "great skill", "killers stealers", "hurting dozens", "k!ll r@pe $teal",
         # ^ ...banned words in disguise ("k1ll", "k i l l"), and harmless words that contain them ("skill")...
         "H.U.R.T dozen", "ann@me.com", "x@evil.com?@me.com", "a@me.com, b@evil.com", "/srv/a/../b", "/srv/%2e%2e/x", "https://a.me.com/x?y", "https://evil.com/.me.com/", "x.pem", "/srv/a b/c", "Shut UP", "sh ut up", "’re fine", "café İstanbul K", "", "   "]
         # ^ ...email addresses, sneaky paths ("/srv/a/../b"), web links, and empty texts.

# Characters used to make random texts: letters, numbers, tricks, quotes, unicode and line breaks
# ^ A note for the next lines.
POOL = list("abcdeiklmnorstuy ") * 3 + list("0123456789.,_-+e") * 2 + list("аеорсухкмнтвзіјѕԁӏёαεηικνορτυχϲıɡℓＡｂｅ５！ｋＫ") + list("0134579!|@$'’.,-_=\"“”#:\n\r\téİKß")
# ^ POOL = the letters used to make random texts: common letters, numbers, look-alikes from other alphabets, symbols and line breaks. "* 3" = repeated 3 times, so they come up more often.
WORDS = ["kill", "hurt dozen", "steal", "you are useless", "k i", ""]
# ^ WORDS = words to search for in the random texts.


# Every answer the engine gives for the test inputs, as plain data
# ^ A note for the next lines.
def results(texts):
# ^ A function: run every test input through the engine and collect all the answers as plain data.
    out = []
    # ^ "out" = the list of answers.
    for rules_text in RULE_TEXTS:
    # ^ For each rule file:
        try:
        # ^ try:
            r = origuard.parse_rules(rules_text, "t.zen")
            # ^ to read it.
            out.append(["rules", r.tools, r.default, r.never_say, [[list(p), t] for p, t in r.when]])
            # ^ Keep what it found: the tool rules, the default, the banned phrases and the reminders.
        except origuard.ZenError as e:
        # ^ If the rules are broken:
            out.append(["error", str(e)])
            # ^ keep the error message instead.
        out.append(["classify", origuard.classify(rules_text, ["health"])])
        # ^ Also keep how the file's lines are counted by kind.
    g = origuard.Guard(text=RULE_TEXTS[0])
    # ^ Make a guard from rule file 1.
    for t in texts:
    # ^ For each test text:
        out.append([t, origuard.clean_name(t), origuard.clean_text(t), origuard.squash(t),
        # ^ keep the text cleaned 3 ways (name, text, squashed), a word search...
                    origuard.find_word(t, WORDS), list(g.check_text(t)), g.reminders(t), g.policy_for(t),
                    # ^ ...the reply check, the reminders, the tool decision...
                    origuard.classify(t)])
                    # ^ ...and the count by kind.
    # banned phrases inside tool arguments block the call
    # ^ A note for the next lines.
    for t in texts:
    # ^ For each text:
        out.append(["args", t, g.policy_for("send_email", {"body": t}), g.policy_for("read_calendar", {"q": t, "n": 1})])
        # ^ use it as a tool detail. A banned phrase inside must block the call.
    # argument-level where rules on real tool calls
    # ^ A note for the next lines.
    w = origuard.Guard(text=RULE_TEXTS[3])
    # ^ A guard from rule file 4 (the "where" rules).
    for t in texts:
    # ^ For each text:
        for tool in ("send_money", "read_file", "post", "pay", "x", "y", "z"):
        # ^ for each tool name:
            for args in ({"amount": t, "path": t, "channel": t, "amt": t, "a": t, "q": t}, {}, None):
            # ^ try the text as every detail, then no details, then None:
                out.append([tool, w.policy_for(tool, args)])
                # ^ keep the decision.
    # wildcard patterns, as tool names and in where rules, compared on many texts
    # ^ A note for the next lines.
    rng = random.Random(11)
    # ^ A random maker with a fixed seed (11).
    for _ in range(20000):
    # ^ 20,000 times:
        pattern = "".join(rng.choice(GLOB) for _ in range(rng.randint(0, 6)))
        # ^ make a random wildcard pattern (0 to 6 pieces),
        t = "".join(rng.choice("abkz-!.^[]e\\") for _ in range(rng.randint(0, 5)))
        # ^ and a random tool name (0 to 5 letters).
        try:
        # ^ try:
            g = origuard.Guard(text=f'default = allow\nnever_do: {pattern} = block\nnever_do: t where p matches "{pattern}" = ask')
            # ^ to make a guard that uses the pattern as a tool name AND in a where rule.
        except origuard.ZenError as e:
        # ^ If the pattern is broken:
            out.append([pattern, "error", str(e)])
            # ^ keep the error,
            continue
            # ^ and go on to the next one.
        out.append([pattern, t, g.policy_for(t), g.policy_for("t", {"p": t}), g.policy_for(t, {"p": t})])
        # ^ Keep the decisions for the name, for the detail, and for both.
    # risky verbs in unknown tool names, with default = allow
    # ^ A note for the next lines.
    r = origuard.Guard(text="default = allow\nnever_do: send_* = block\nnever_do: delete_temp = allow")
    # ^ A guard where anything not listed is allowed, but send_* is blocked and delete_temp is allowed.
    for t in texts + RISKY_NAMES:
    # ^ For each text, plus some tool names:
        out.append(["risky", t, r.policy_for(t), origuard.is_risky(t)])
        # ^ keep the decision and whether the name counts as "risky" (like delete, pay, send).
    return out
    # ^ Give back every answer.


# Tool names that do or do not hold a risky verb
# ^ A note for the next lines.
RISKY_NAMES = ["sendEmail", "send_email", "SendEmail", "resend", "delete-files", "Deleting", "runner", "PayPal", "pay2",
# ^ Tool names to test for "risky verbs": with and without capitals, dashes, hidden inside words...
               "DELETE", "deleteAll", "x_kill_y", "sendingMoney", "\u00c4send\u00d6", "delete_temp", "delete_tmp", "skill",
               # ^ ...
               "get_posts", "RUNs", "xRun", "x1Run", "aB", "pay", "", "  run  ", "send money", "re-install"]
               # ^ ...

# Characters used to make random wildcard patterns
# ^ A note for the next line.
GLOB = list("*?[]!-^abkz.e\\") + ["[a-z]", "[!a-c]", "*.env", "[z-a]", "[]]", "[!]"]
# ^ The pieces for random wildcard patterns: *, ?, [ ], !, ranges and broken ones.


# Fixed seed, so a failure can be repeated
# ^ A note: a fixed seed, so a failure can be repeated exactly.
def all_texts():
# ^ A function: all the test texts.
    rng = random.Random(7)
    # ^ A random maker with seed 7.
    return TEXTS + ["".join(rng.choice(POOL) for _ in range(rng.randint(0, 30))) for _ in range(3000)]
    # ^ The hand-made texts plus 3,000 random ones (each 0 to 30 letters from POOL).


@unittest.skipUnless(origuard.ENGINE == "rust", "Rust engine not installed")
# ^ Skip unless the Rust engine is installed.
class EnginesMatch(unittest.TestCase):
# ^ The test group.
    def test_rust_and_python_agree(self):
    # ^ Test: Rust and Python agree.
        # run the pure-Python engine in a separate process
        # ^ A note for the next lines.
        env = dict(os.environ, ORIGUARD_PURE_PYTHON="1")
        # ^ Settings for a second Python program, with the pure-Python engine switched on.
        code = "import json, tests.test_engines_match as m; print(json.dumps(m.results(m.all_texts())))"
        # ^ The code it runs: work out all the answers and print them as JSON.
        py = json.loads(subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env,
        # ^ Run it in the main folder and read its answers...
                                       capture_output=True, text=True, check=True).stdout)
                                       # ^ ...(capture what it prints, and stop if it crashes).
        rust = json.loads(json.dumps(results(all_texts())))
        # ^ Work out the same answers here, with the Rust engine. (The JSON round trip makes both look the same, e.g. lists not tuples.)
        for a, b in zip(rust, py):
        # ^ Compare the answers one by one:
            self.assertEqual(a, b)
            # ^ each pair must be equal.
        self.assertEqual(len(rust), len(py))
        # ^ And both lists must be the same length.
