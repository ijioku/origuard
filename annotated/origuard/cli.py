# LEARNING COPY of origuard/cli.py. Each "# ^" line explains the code line just above it.

# The origuard command: "origuard check rules.zen" lists every mistake, what each rule does, and runs the file's test: lines.
import argparse, sys
# ^ Load Python's tools for reading command-line words (argparse) and for exiting (sys).
from pathlib import Path
# ^ Path = an easy way to work with file paths.

import origuard
# ^ Load OriGuard itself.

# How a rate-limit window reads in plain words
WINDOWS = {1.0: "second", 60.0: "minute", 3600.0: "hour", 86400.0: "day"}
# ^ A dictionary: window in seconds -> its word.


# Check one .zen file; returns True if the rules load and every test passes
def check(path):
# ^ Check one rule file.
    text = Path(path).read_text(encoding="utf-8")
    # ^ Read the whole file as text.
    try:
    # ^ Try (if an error happens, jump to except):
        rules = origuard.parse_rules(text, str(path))
        # ^ read the rules
    except origuard.ZenError as e:
    # ^ if the rules are broken (a ZenError)...
        print(f"{path}: BROKEN, the guard would refuse to start")
        # ^ ...say the guard would refuse to start...
        print(e)
        # ^ ...print every mistake...
        return False
        # ^ ...and report failure.
    print(f"{path}: rules load")
    # ^ The rules loaded fine.
    # every tool rule with its final policy
    for tool, policy in rules.tools.items():
    # ^ For each tool rule:
        kind = " (pattern)" if origuard.is_pattern(tool) else ""
        # ^ add "(pattern)" if the name has wildcards
        print(f"  never_do {tool}{kind}: {policy}")
        # ^ print it with its policy
    for tool, conds in rules.conditions.items():
    # ^ For each tool with where rules:
        for arg, op, value, policy in conds:
        # ^ for each rule (argument, operator, value, policy):
            print(f"  never_do {tool} where {arg} {op} {value}: {policy}")
            # ^ print it
    for tool, most, window, policy in rules.limits:
    # ^ For each rate limit:
        print(f"  never_do {tool} more than {most} per {WINDOWS.get(window, f'{window}s')}: {policy}")
        # ^ print it, with the window as a word (or as seconds if unusual)
    risky = " (tools with risky names still ask)" if rules.default == "allow" else ""
    # ^ If the default is "allow", add a note that risky names still ask.
    print(f"  any other tool: {rules.default}{risky}")
    # ^ Print the policy for any other tool.
    print(f"  banned phrases: {len(rules.never_say)}, reminders: {len(rules.when)}")
    # ^ Print how many banned phrases and reminders there are.
    for f in rules.formats:
    # ^ For each format rule:
        print(f"  format: {f}")
        # ^ print it
    if rules.hide or rules.check_injection:
    # ^ If anything is protected:
        parts = [f"{kind} ({action})" for kind, action in rules.hide]
        # ^ list each kind with its action
        if rules.check_injection:
        # ^ if the injection check is on...
            parts.append("injection")
            # ^ ...add it to the list
        print(f"  protect: {', '.join(parts)}")
        # ^ print the list
    # the file's own test: lines
    if origuard.ENGINE != "rust":
    # ^ If the engine isn't the Rust one (the pure-Python fallback)...
        print("  tests: skipped (they need the Rust engine)")
        # ^ ...say tests were skipped...
        return True
        # ^ ...and count it as fine.
    results = origuard._native.run_tests(text, str(path))
    # ^ Run the test: lines with the Rust engine.
    failed = [r for r in results if not r[4]]
    # ^ Keep the ones that failed (r[4] = the "passed" part of each result).
    for line, test, expected, got, passed in failed:
    # ^ For each failed test:
        print(f"  FAILED line {line}: {test} => expected {expected or '(nothing written)'}, got {got}")
        # ^ print what was expected and what happened
    if results:
    # ^ If there were any tests at all...
        print(f"  tests: {len(results) - len(failed)} passed, {len(failed)} failed")
        # ^ ...print how many passed and failed.
    return not failed
    # ^ True only if nothing failed.


# Entry point for the "origuard" command
def main(argv=None):
# ^ The "origuard" command starts here. argv = the words typed (None = the real ones).
    parser = argparse.ArgumentParser(prog="origuard", description="Check Orizen rule files.")
    # ^ Describe the command for its --help page.
    sub = parser.add_subparsers(dest="command", required=True)
    # ^ It has sub-commands (like "check"), and one is required.
    c = sub.add_parser("check", help="list mistakes, show what each rule does, and run test: lines")
    # ^ Add the "check" sub-command.
    c.add_argument("files", nargs="+", help=".zen files to check")
    # ^ It takes one or more file names.
    args = parser.parse_args(argv)
    # ^ Read the words that were typed.
    ok = all([check(f) for f in args.files])
    # ^ Check every file (all must pass). The [ ] list makes sure every file is checked, even after a failure.
    return 0 if ok else 1
    # ^ Exit code 0 = success, 1 = failure (other programs read this).


if __name__ == "__main__":
# ^ If this file is run directly (not imported)...
    sys.exit(main())
    # ^ ...run main and exit with its code.
