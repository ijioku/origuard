# LEARNING COPY of tests/test_licence.py. Each "# ^" line explains the code line just above it.

# Licence keys from Python: a good key works; changed, expired, unsigned or junk keys are refused.
# ^ A note: what these tests prove. Good keys work; changed, expired, unsigned or junk keys are refused.
import os, subprocess, sys, tempfile, unittest
# ^ Bring in: os, subprocess (run another program), sys, tempfile, and unittest (Python's built-in test kit).
from pathlib import Path
# ^ Path = easy file paths.

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
# ^ Look for origuard in the main project folder first (this file's folder, one level up).
import origuard
# ^ Bring in origuard.

ROOT = Path(__file__).resolve().parent.parent
# ^ ROOT = the main project folder.
TOOL = ROOT / "target" / "debug" / ("origuard-licence.exe" if os.name == "nt" else "origuard-licence")
# ^ TOOL = the licence program we built (with .exe on Windows, where os.name is "nt").


@unittest.skipUnless(origuard.ENGINE == "rust" and TOOL.exists(), "needs the Rust engine and the origuard-licence tool")
# ^ Skip these tests unless the Rust engine is in use AND the licence program has been built.
class LicenceKeys(unittest.TestCase):
# ^ A group of tests called LicenceKeys. unittest.TestCase = the test kit's base blueprint.
    @classmethod
    # ^ "@classmethod" = this function belongs to the whole group, not one test.
    def setUpClass(cls):
    # ^ setUpClass runs ONCE before all the tests in the group, to prepare.
        cls.dir = tempfile.mkdtemp()
        # ^ Make a throwaway folder.
        secret = os.path.join(cls.dir, "private.key")
        # ^ The path for a new private key (the secret "stamp").
        out = subprocess.run([str(TOOL), "keygen", secret], capture_output=True, text=True, check=True).stdout
        # ^ Run the licence program's keygen to make a key pair, and capture what it prints.
        cls.public = out.split("PUBLIC_KEYS): ")[1].split()[0]
        # ^ Pick the public key out of the printed text (the part after "PUBLIC_KEYS): ").
        sign = lambda *a: subprocess.run([str(TOOL), "sign", secret, *a], capture_output=True, text=True, check=True).stdout.strip()
        # ^ A tiny helper "sign" that runs the program's sign command with our private key and gives back the key text.
        cls.good = sign("k1", "Acme", "pro", "meaning", "2099-12-31")
        # ^ A good key: id k1, for Acme, plan pro, feature "meaning", ends in 2099.
        cls.old = sign("k2", "Acme", "pro", "meaning", "2020-01-01")
        # ^ An old key that ended in 2020 (expired).

    def test_a_good_key(self):
    # ^ Test: a good key works.
        l = origuard.check_licence(self.good, self.public)
        # ^ Check it against our public key.
        self.assertEqual((l["to"], l["plan"], l["features"]), ("Acme", "pro", ["meaning"]))
        # ^ The details must come back right: who it's for, the plan and the features.

    def test_bad_keys_are_refused(self):
    # ^ Test: bad keys are refused.
        head, details, sig = self.good.split(".")
        # ^ Split the good key into its 3 parts: head (OG1), details and signature.
        for bad in [self.old, "", "junk", f"{head}.{details}", f"{head}.{details[:-2]}xx.{sig}", self.good + ".x"]:
        # ^ For each bad key: expired, empty, junk, missing signature, changed details, an extra part:
            with self.assertRaises(ValueError):
            # ^ expect a ValueError (a refusal)...
                origuard.check_licence(bad, self.public)
                # ^ ...when checking it.

    def test_no_built_in_public_key_yet_means_no_key_works(self):
    # ^ Test: with no public key built in yet, no key works (the safe starting state).
        with self.assertRaises(ValueError):
        # ^ Expect a refusal...
            origuard.check_licence(self.good)
            # ^ ...when checking without giving a public key.


if __name__ == "__main__":
# ^ This part runs only when the file is started directly.
    unittest.main()
    # ^ Run the tests.
