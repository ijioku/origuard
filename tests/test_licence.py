# Licence keys from Python: a good key works; changed, expired, unsigned or junk keys are refused.
import os, subprocess, sys, tempfile, unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import origuard

ROOT = Path(__file__).resolve().parent.parent
TOOL = ROOT / "target" / "debug" / ("origuard-licence.exe" if os.name == "nt" else "origuard-licence")


@unittest.skipUnless(origuard.ENGINE == "rust" and TOOL.exists(), "needs the Rust engine and the origuard-licence tool")
class LicenceKeys(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        secret = os.path.join(cls.dir, "private.key")
        out = subprocess.run([str(TOOL), "keygen", secret], capture_output=True, text=True, check=True).stdout
        cls.public = out.split("PUBLIC_KEYS): ")[1].split()[0]
        sign = lambda *a: subprocess.run([str(TOOL), "sign", secret, *a], capture_output=True, text=True, check=True).stdout.strip()
        cls.good = sign("k1", "Acme", "pro", "meaning", "2099-12-31")
        cls.old = sign("k2", "Acme", "pro", "meaning", "2020-01-01")

    def test_a_good_key(self):
        l = origuard.check_licence(self.good, self.public)
        self.assertEqual((l["to"], l["plan"], l["features"]), ("Acme", "pro", ["meaning"]))

    def test_bad_keys_are_refused(self):
        head, details, sig = self.good.split(".")
        for bad in [self.old, "", "junk", f"{head}.{details}", f"{head}.{details[:-2]}xx.{sig}", self.good + ".x"]:
            with self.assertRaises(ValueError):
                origuard.check_licence(bad, self.public)

    def test_no_built_in_public_key_yet_means_no_key_works(self):
        with self.assertRaises(ValueError):
            origuard.check_licence(self.good)


if __name__ == "__main__":
    unittest.main()
