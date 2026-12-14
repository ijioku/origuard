# Builds THIRD-PARTY-NOTICES.md: the open-source Rust pieces that ship inside OriGuard's downloads
# (Python wheels, npm packages, the gatekeeper program) and the licence text each one asks to be passed on.
#   python scripts/third_party_notices.py          -> writes THIRD-PARTY-NOTICES.md
#   python scripts/third_party_notices.py --check  -> fails if the file is out of date (used by CI)
import json, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "THIRD-PARTY-NOTICES.md"
# file names that hold licence or notice text
LICENSE_NAMES = ("license", "licence", "copying", "notice", "unlicense", "copyright")


def shipped_crates():
    # every crate the workspace uses at run time (not build tools or tests)
    meta = json.loads(subprocess.run(["cargo", "metadata", "--format-version", "1", "--locked"], cwd=ROOT,
                                     capture_output=True, text=True, check=True).stdout)
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    ours = {p["id"] for p in meta["packages"] if p["source"] is None}
    seen, todo = set(), list(ours)
    while todo:
        for dep in nodes[todo.pop()]["deps"]:
            runtime = any(k["kind"] is None for k in dep["dep_kinds"])
            if runtime and dep["pkg"] not in seen:
                seen.add(dep["pkg"])
                todo.append(dep["pkg"])
    return sorted((packages[i] for i in seen - ours), key=lambda p: (p["name"], p["version"]))


def licence_files(package):
    folder = Path(package["manifest_path"]).parent
    return sorted(f for f in folder.iterdir() if f.is_file() and f.name.lower().startswith(LICENSE_NAMES))


# Standard MIT text, used when a crate's package ships no licence file of its own
MIT_TEXT = """Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the Software without restriction, including without limitation the
rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit
persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the
Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE
WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE."""


def is_apache(text):
    return "Apache License" in text and "Version 2.0" in text and "TERMS AND CONDITIONS" in text


def build():
    crates = shipped_crates()
    lines = ["# Third-party notices", "",
             "OriGuard's downloads (Python wheels, npm packages and the gatekeeper program) include the open-source",
             "Rust pieces below, compiled in. Each is used under the licence shown; their notices follow.",
             "The Rust standard library is also compiled in (MIT OR Apache-2.0, https://github.com/rust-lang/rust).",
             "OriGuard itself is under LICENSE, not these licences.", "",
             "| Crate | Version | Licence |", "|---|---|---|"]
    lines += [f"| {c['name']} | {c['version']} | {c['license'] or 'see files'} |" for c in crates]
    apache_text, apache_users = None, []
    for c in crates:
        texts = []
        for f in licence_files(c):
            text = f.read_text(encoding="utf-8", errors="replace").strip()
            # the Apache-2.0 text is the same for everyone, so it is printed once at the end
            if is_apache(text):
                apache_text = apache_text or text
                apache_users.append(c["name"])
            else:
                texts.append((f.name, text))
        # no licence file in the package: give the MIT text with the crate's listed authors and source
        if not texts and c["name"] not in apache_users and "MIT" in (c["license"] or ""):
            authors = ", ".join(c.get("authors") or []) or "the " + c["name"] + " authors"
            source = c.get("repository") or ""
            texts.append(("MIT (no licence file in the package)", f"Copyright (c) {authors}\nSource: {source}\n\n{MIT_TEXT}"))
        if texts:
            lines += ["", f"## {c['name']} {c['version']}", ""]
            for name, text in texts:
                lines += [f"### {name}", "", "```", text, "```", ""]
    if apache_text:
        lines += ["", "## Apache License 2.0", "", "Used by: " + ", ".join(sorted(set(apache_users))), "",
                  "```", apache_text, "```"]
    return "\n".join(lines).rstrip() + "\n"


if __name__ == "__main__":
    text = build()
    if "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != text:
            sys.exit("THIRD-PARTY-NOTICES.md is out of date: run python scripts/third_party_notices.py")
        print("THIRD-PARTY-NOTICES.md is up to date")
    else:
        OUT.write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {OUT.name}")
