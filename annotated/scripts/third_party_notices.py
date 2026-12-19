# LEARNING COPY of scripts/third_party_notices.py. Each "# ^" line explains the code line just above it.

# Builds THIRD-PARTY-NOTICES.md: the open-source Rust pieces that ship inside OriGuard's downloads
# ^ A note: this script writes THIRD-PARTY-NOTICES.md, the list of other people's code shipped inside OriGuard...
# (Python wheels, npm packages, the gatekeeper program) and the licence text each one asks to be passed on.
# ^ ...and the licence text each one asks us to pass on (like crediting a photo you use).
#   python scripts/third_party_notices.py          -> writes THIRD-PARTY-NOTICES.md
# ^ How to use it: run it to write the file...
#   python scripts/third_party_notices.py --check  -> fails if the file is out of date (used by CI)
# ^ ...or run it with --check to just test the file is current (GitHub's checks do this).
import json, subprocess, sys
# ^ Bring in tools: json (read JSON data), subprocess (run other programs), sys (command-line words and exit).
from pathlib import Path
# ^ Path = a handy way to work with file and folder paths.

ROOT = Path(__file__).resolve().parent.parent
# ^ ROOT = the main OriGuard folder (this file's folder, then one level up).
OUT = ROOT / "THIRD-PARTY-NOTICES.md"
# ^ OUT = the file we write: THIRD-PARTY-NOTICES.md in the main folder.
# file names that hold licence or notice text
# ^ A note: the next line lists file names that hold licence text.
LICENSE_NAMES = ("license", "licence", "copying", "notice", "unlicense", "copyright")
# ^ If a file name starts with one of these words, it counts as a licence file.


def shipped_crates():
# ^ A function: find every outside Rust package ("crate") that ships inside OriGuard.
    # every crate the workspace uses at run time (not build tools or tests)
    # ^ A note: only run-time pieces count, not build tools or test helpers.
    meta = json.loads(subprocess.run(["cargo", "metadata", "--format-version", "1", "--locked"], cwd=ROOT,
    # ^ Ask Cargo to describe the whole project as JSON ("--locked" = use the exact versions in Cargo.lock)...
                                     capture_output=True, text=True, check=True).stdout)
                                     # ^ ...from the main folder, capture its output as text, and stop with an error if Cargo fails.
    packages = {p["id"]: p for p in meta["packages"]}
    # ^ Make a lookup table: package id -> package details.
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    # ^ Make a lookup table of the "dependency graph" (who uses whom): id -> node.
    ours = {p["id"] for p in meta["packages"] if p["source"] is None}
    # ^ "ours" = our own packages (they have no outside source).
    seen, todo = set(), list(ours)
    # ^ "seen" = crates found so far. "todo" = crates still to look inside. Start with ours.
    while todo:
    # ^ Keep going while there is something left to look inside.
        for dep in nodes[todo.pop()]["deps"]:
        # ^ Take one off the list and look at each crate it uses.
            runtime = any(k["kind"] is None for k in dep["dep_kinds"])
            # ^ Is this used when the program runs? (kind None = normal use, not build or test.)
            if runtime and dep["pkg"] not in seen:
            # ^ If yes, and we haven't seen it yet...
                seen.add(dep["pkg"])
                # ^ ...remember it...
                todo.append(dep["pkg"])
                # ^ ...and add it to the list, to look inside it later (crates use crates too).
    return sorted((packages[i] for i in seen - ours), key=lambda p: (p["name"], p["version"]))
    # ^ Give back every found crate except our own, sorted by name then version.


def licence_files(package):
# ^ A function: find the licence files inside one crate's folder.
    folder = Path(package["manifest_path"]).parent
    # ^ The crate's folder (where its Cargo.toml lives).
    return sorted(f for f in folder.iterdir() if f.is_file() and f.name.lower().startswith(LICENSE_NAMES))
    # ^ Every file whose name starts with a licence word (ignoring capitals), sorted.


# Standard MIT text, used when a crate's package ships no licence file of its own
# ^ A note: the standard MIT licence text, used when a crate didn't include its own licence file.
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
# ^ The text ends here (the three quote marks close it). The lines above are the licence, word for word.


def is_apache(text):
# ^ A function: is this text the Apache 2.0 licence?
    return "Apache License" in text and "Version 2.0" in text and "TERMS AND CONDITIONS" in text
    # ^ Yes if it has all three tell-tale phrases.


def build():
# ^ A function: build the whole notices file as text.
    crates = shipped_crates()
    # ^ Get the list of shipped crates.
    lines = ["# Third-party notices", "",
    # ^ Start the file: a title and a blank line...
             "OriGuard's downloads (Python wheels, npm packages and the gatekeeper program) include the open-source",
             # ^ ...a short explanation of what this file is...
             "Rust pieces below, compiled in. Each is used under the licence shown; their notices follow.",
             # ^ ...
             "The Rust standard library is also compiled in (MIT OR Apache-2.0, https://github.com/rust-lang/rust).",
             # ^ ...the Rust standard library is inside too, and its licence...
             "OriGuard itself is under LICENSE, not these licences.", "",
             # ^ ...OriGuard's own licence is separate. Then a blank line...
             "| Crate | Version | Licence |", "|---|---|---|"]
             # ^ ...and the top of a table: Crate | Version | Licence.
    lines += [f"| {c['name']} | {c['version']} | {c['license'] or 'see files'} |" for c in crates]
    # ^ Add one table row per crate (or "see files" if no licence is listed).
    apache_text, apache_users = None, []
    # ^ apache_text = one copy of the Apache text. apache_users = which crates use it.
    for c in crates:
    # ^ For each crate:
        texts = []
        # ^ its licence texts go here.
        for f in licence_files(c):
        # ^ For each licence file in the crate:
            text = f.read_text(encoding="utf-8", errors="replace").strip()
            # ^ read it (bad characters replaced, not crashing), trimming spaces at the ends.
            # the Apache-2.0 text is the same for everyone, so it is printed once at the end
            # ^ A note: the Apache text is the same for everyone, so it is printed once at the end.
            if is_apache(text):
            # ^ If it's the Apache licence:
                apache_text = apache_text or text
                # ^ keep the first copy we find,
                apache_users.append(c["name"])
                # ^ and remember this crate uses it.
            else:
            # ^ Otherwise:
                texts.append((f.name, text))
                # ^ keep this text to print under the crate.
        # no licence file in the package: give the MIT text with the crate's listed authors and source
        # ^ A note: no licence file at all? Use the MIT text with the crate's authors and source.
        if not texts and c["name"] not in apache_users and "MIT" in (c["license"] or ""):
        # ^ If nothing found, not Apache, and the crate says it is MIT:
            authors = ", ".join(c.get("authors") or []) or "the " + c["name"] + " authors"
            # ^ list the authors, or "the <name> authors" if none are given,
            source = c.get("repository") or ""
            # ^ the crate's code address, if any,
            texts.append(("MIT (no licence file in the package)", f"Copyright (c) {authors}\nSource: {source}\n\n{MIT_TEXT}"))
            # ^ add the MIT text with a copyright line and the source.
        if texts:
        # ^ If this crate has texts to show:
            lines += ["", f"## {c['name']} {c['version']}", ""]
            # ^ add a heading with its name and version,
            for name, text in texts:
            # ^ then for each text:
                lines += [f"### {name}", "", "```", text, "```", ""]
                # ^ a smaller heading with the file name, then the text in a box (```).
    if apache_text:
    # ^ If any crate used Apache:
        lines += ["", "## Apache License 2.0", "", "Used by: " + ", ".join(sorted(set(apache_users))), "",
        # ^ add one Apache section, saying which crates use it...
                  "```", apache_text, "```"]
                  # ^ ...with the text in a box.
    return "\n".join(lines).rstrip() + "\n"
    # ^ Join all lines into one text, trim the end, add one final new line, and give it back.


if __name__ == "__main__":
# ^ This part only runs when the file is started directly (not imported).
    text = build()
    # ^ Build the text.
    if "--check" in sys.argv:
    # ^ If the user asked for --check:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != text:
        # ^ if the file is missing or different from what we just built...
            sys.exit("THIRD-PARTY-NOTICES.md is out of date: run python scripts/third_party_notices.py")
            # ^ ...stop with an error telling how to fix it.
        print("THIRD-PARTY-NOTICES.md is up to date")
        # ^ Otherwise say it is up to date.
    else:
    # ^ If not checking:
        OUT.write_text(text, encoding="utf-8", newline="\n")
        # ^ write the file (always with Linux-style line ends, so it is the same on every computer).
        print(f"wrote {OUT.name}")
        # ^ Say we wrote it.
