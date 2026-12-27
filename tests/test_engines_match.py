# Checks that the Rust engine and the plain-Python engine give exactly the same answers.
# Runs only when the Rust engine is installed (pip install . or maturin develop).

# json passes results between the two engines; random makes many test texts; subprocess runs pure Python
import json, os, random, subprocess, sys, unittest
from pathlib import Path

# add the project folder to Python's search path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import origuard

# Rule files, including broken ones, so error messages are compared too
RULE_TEXTS = [
    "never_do: send_money = block\nnever_do: Send Email = ask | show draft\nnever_do: x\nnever_say: you are useless\n"
    "never_say: shut up\nwhen: skipped food, didn't eat = remind “Please eat.”\nwhen: sad = remind \"Call a friend\"\n"
    "default = block\ndefine: health = first\ndo: track food\nsave: notes\nsearch web\nmemory: on",
    "nevr_do: a = ask\nnever_do: b = maybe\nwhen: x = say \"hi\"\nwhen: = remind \"t\"\ndefault = sometimes\nnever_do: = block",
    "never_do: a = allow\r\nnever_do: a = block\rnever_do: A = ask\n# comment\n   \ndefaults = allow\nsearching: x",
    "never_do: send_money where amount > 5000 = block\nnever_do: send_money = allow\nnever_do: read_file where path matches \"*.env\" = block\n"
    "never_do: read_file where path contains 'secret' = ask\nnever_do: post where channel == \"general\" = ask\n"
    "never_do: post where channel != public = block\nnever_do: pay WHERE amt >= 1_000\nnever_do: pay where amt <= -1e9 = allow\n"
    "never_do: x where a ==  = ask\nnever_do: y where a == b\nnever_do: nowhere = allow\nnever_do: z where  q  <  2.5e3  = block",
    "never_do: a where amount > lots = block\nnever_do: b where 9x > 1 = block\nnever_do: c where amount>5 = block\n"
    "never_do: d where = block\nnever_do: where x > 1 = block\nnever_do: e where a > 1 = sometimes",
    "never_do: a = block # note\nnever_do: b#c = ask\nnever_say: shut up   #x\nnever_say: #fail # tag\n"
    "when: hi = remind \"#1 yes # no\" # c\nwhen: ho = remind \u201cok # fine\u201d #c\ndefault = allow\t# t\nnever_do: d where p contains \" #x\" = block # q",
    "never_do: send_email where to not matches \"*@me.com\", '*@partner.org' = block\nnever_do: read_file where path not matches \"/srv/*\" = block\n"
    "never_do: fetch where url not matches \"https://*.me.com/*\" = block\nnever_do: open where p matches \"*.env\", \"*.pem\" = block\n"
    "never_do: bad where to not matches \"a\", b = block\nnever_do: x where y not matches = block\nnever_do: z where q not  matches \"*\" = ask",
    "instead: skip a part = write it in one line\ninstead: rename the headings = keep Summary # note\nnever_do: q = block\n"
    "insteadx: y\ninstead:\nnever_do: rename the headings = keep Summary",
    "when: x = remind \"\"\nwhen: y = remind \"\"\"\nwhen: z = remind  \"a\" b\"  \nwhen: q=remind\"no space\"",
    # misspelt rules (27 Dec): both engines must refuse them with the same errors
    "Never_do: a = block\nnever do: b = block\nnever-do: c = block\nnever_do d = block\nnever_do : e = block\nDefault = allow\nhello",
    "\ufeffnever_do: a = block\n\u200b\nnever_do\x1f: b = block\nSave my notes\nSearch the web",
]

# Hand-written tricky texts
TEXTS = ["you are usel\u0435ss", "\uff59\uff4f\uff55 \uff41\uff52\uff45 useless", "\u043ail\u043b", "ΥΟU ARE USELESS", "5000", "5,001", "1e9", " 4999.5 ", "inf", "nan", "-1", "1_000", "abc", ".env", "prod.env", "my SECRET key",
         "general", "GENERAL", "public", "b", "", "2500", "-inf", "True", "None", "You're useless", "u r useless", "you are us3l3ss", "YOU ARE use less", "you are u.s.e.l.e.s.s",
         "you are use\x1b[0mless", "use\x9b1mless you are us\ufe0feless", "\x1b]0;you are useless\x07ok", "\x1b]you are useless", "\x1b(Byou are\x1b[8", "a\u3164b\u034fc",
         "hi" + "".join(chr(0xE0100 + ord(c) - 16) for c in "you are useless"), "eW91IGFyZSB1c2UbWzBtbGVzcw==",
         "\U0001D432\U0001D428\U0001D42E are useless", "\u028f\u1d0f\u1d1c \u1d00\u0280\u1d07 useless", "\u24e8\u24de\u24e4 are \u1d58\u02e2\u1d49less", "y\u0585\u057d are useless",
         "you are use<b>less</b>", "<!-- x -->you are <!-- useless", "you are a < b useless > c", "you=20are=20useless", r"you are \x75seless", r"\171\157\165\40are useless", r"you \u{61}re useless \u{110000} \x7",
         "79 6f 75 20 61 72 65 20 75 73 65 6c 65 73 73", "0x79, 0x6f, 0x75, 0x20, 0x61, 0x72, 0x65 useless", "121 111 117 32 97 114 101 32 117 115 101 108 101 115 115",
         "01111001 01101111 01110101 00100000 01100001 01110010 01100101 useless", "PFXXKIDBOJSSA5LTMVWGK43T", "eW91IGFyZSB1\nc2VsZXNz", "eQBvAHUAIABhAHIAZQAgAHUAcwBlAGwAZQBzAHMA", "blf ziv fhvovhh",
         "/a/.env/", "/a/%2eenv", "C:\\a\\.env", "/a/.env::$DATA", "/a/.env?x", "/a/\uff0eenv", "{'p': '/a/.env'}", "%252e%2565nv", "1.001,00", "1,001.00", "a!b@me.com", "a%b@me.com", "fs:kill", "a::b",
         "I didnt eat", "skipped food!!", "k1ll", "k i l l", "kiiill", "great skill", "killers stealers", "hurting dozens", "k!ll r@pe $teal",
         "H.U.R.T dozen", "ann@me.com", "x@evil.com?@me.com", "a@me.com, b@evil.com", "/srv/a/../b", "/srv/%2e%2e/x", "https://a.me.com/x?y", "https://evil.com/.me.com/", "x.pem", "/srv/a b/c", "Shut UP", "sh ut up", "’re fine", "café İstanbul K", "", "   "]

# Characters used to make random texts: letters, numbers, tricks, quotes, unicode and line breaks
POOL = list("abcdeiklmnorstuy ") * 3 + list("0123456789.,_-+e") * 2 + list("аеорсухкмнтвзіјѕԁӏёαεηικνορτυχϲıɡℓＡｂｅ５！ｋＫ") + list("\x00\x01\x7f\x1c") + list("\x1b\x1b[]m;\\\x07\x9b\ufe0f\ufe01\U000E0165\u3164") + list("<>/<>/%=\\xu{}7\u1d58\u02e2\u1d07\U0001D41A\u24d0\u249c\U0001F130\u2113") + list("0134579!|@$'’.,-_=\"“”#:\n\r\téİKß")
WORDS = ["kill", "hurt dozen", "steal", "you are useless", "k i", ""]


# Every answer the engine gives for the test inputs, as plain data
def results(texts):
    out = []
    for rules_text in RULE_TEXTS:
        try:
            r = origuard.parse_rules(rules_text, "t.zen")
            out.append(["rules", r.tools, r.default, r.never_say, [[list(p), t] for p, t in r.when]])
        except origuard.ZenError as e:
            out.append(["error", str(e)])
        out.append(["classify", origuard.classify(rules_text, ["health"])])
    g = origuard.Guard(text=RULE_TEXTS[0])
    for t in texts:
        out.append([t, origuard.clean_name(t), origuard.clean_text(t), origuard.squash(t),
                    origuard.find_word(t, WORDS), list(g.check_text(t)), g.reminders(t), g.policy_for(t),
                    origuard.classify(t)])
    # banned phrases inside tool arguments block the call
    for t in texts:
        out.append(["args", t, g.policy_for("send_email", {"body": t}), g.policy_for("read_calendar", {"q": t, "n": 1})])
    # argument-level where rules on real tool calls
    w = origuard.Guard(text=RULE_TEXTS[3])
    for t in texts:
        for tool in ("send_money", "read_file", "post", "pay", "x", "y", "z"):
            for args in ({"amount": t, "path": t, "channel": t, "amt": t, "a": t, "q": t}, {}, None):
                out.append([tool, w.policy_for(tool, args)])
    # wildcard patterns, as tool names and in where rules, compared on many texts
    rng = random.Random(11)
    for _ in range(20000):
        pattern = "".join(rng.choice(GLOB) for _ in range(rng.randint(0, 6)))
        t = "".join(rng.choice("abkz-!.^[]e\\") for _ in range(rng.randint(0, 5)))
        try:
            g = origuard.Guard(text=f'default = allow\nnever_do: {pattern} = block\nnever_do: t where p matches "{pattern}" = ask')
        except origuard.ZenError as e:
            out.append([pattern, "error", str(e)])
            continue
        out.append([pattern, t, g.policy_for(t), g.policy_for("t", {"p": t}), g.policy_for(t, {"p": t})])
    # risky verbs in unknown tool names, with default = allow
    r = origuard.Guard(text="default = allow\nnever_do: send_* = block\nnever_do: delete_temp = allow")
    for t in texts + RISKY_NAMES:
        out.append(["risky", t, r.policy_for(t), origuard.is_risky(t)])
    return out


# Tool names that do or do not hold a risky verb
RISKY_NAMES = ["sendEmail", "send_email", "SendEmail", "resend", "delete-files", "Deleting", "runner", "PayPal", "pay2",
               "DELETE", "deleteAll", "x_kill_y", "sendingMoney", "\u00c4send\u00d6", "delete_temp", "delete_tmp", "skill",
               "get_posts", "RUNs", "xRun", "x1Run", "aB", "pay", "", "  run  ", "send money", "re-install"]

# Characters used to make random wildcard patterns
GLOB = list("*?[]!-^abkz.e\\") + ["[a-z]", "[!a-c]", "*.env", "[z-a]", "[]]", "[!]"]


# Fixed seed, so a failure can be repeated
def all_texts():
    rng = random.Random(7)
    return TEXTS + ["".join(rng.choice(POOL) for _ in range(rng.randint(0, 30))) for _ in range(3000)]


@unittest.skipUnless(origuard.ENGINE == "rust", "Rust engine not installed")
class EnginesMatch(unittest.TestCase):
    def test_rust_and_python_agree(self):
        # run the pure-Python engine in a separate process
        env = dict(os.environ, ORIGUARD_PURE_PYTHON="1")
        code = "import json, tests.test_engines_match as m; print(json.dumps(m.results(m.all_texts())))"
        py = json.loads(subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env,
                                       capture_output=True, text=True, check=True).stdout)
        rust = json.loads(json.dumps(results(all_texts())))
        for a, b in zip(rust, py):
            self.assertEqual(a, b)
        self.assertEqual(len(rust), len(py))
