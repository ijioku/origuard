# The origuard command: "origuard check rules.zen" lists every mistake, what each rule does, and runs the file's test: lines.
import argparse, sys
from pathlib import Path

import origuard

# How a rate-limit window reads in plain words
WINDOWS = {1.0: "second", 60.0: "minute", 3600.0: "hour", 86400.0: "day"}


# Check one .zen file; returns True if the rules load and every test passes
def check(path):
    text = Path(path).read_text(encoding="utf-8")
    try:
        rules = origuard.parse_rules(text, str(path))
    except origuard.ZenError as e:
        print(f"{path}: BROKEN, the guard would refuse to start")
        print(e)
        return False
    print(f"{path}: rules load")
    # every tool rule with its final policy
    for tool, policy in rules.tools.items():
        kind = " (pattern)" if origuard.is_pattern(tool) else ""
        print(f"  never_do {tool}{kind}: {policy}")
    for tool, conds in rules.conditions.items():
        for arg, op, value, policy in conds:
            print(f"  never_do {tool} where {arg} {op} {value}: {policy}")
    for tool, most, window, policy in rules.limits:
        print(f"  never_do {tool} more than {most} per {WINDOWS.get(window, f'{window}s')}: {policy}")
    for tool, sources, cond, policy in rules.after:
        where = " where {} {} {}".format(*cond) if cond else ""
        print(f"  never_do {tool} after {', '.join(sources)}{where}: {policy}")
    risky = " (tools with risky names still ask)" if rules.default == "allow" else ""
    print(f"  any other tool: {rules.default}{risky}")
    print(f"  banned phrases: {len(rules.never_say)}, reminders: {len(rules.when)}")
    for f in rules.formats:
        print(f"  format: {f}")
    if rules.hide or rules.check_injection:
        parts = [f"{kind} ({action})" for kind, action in rules.hide]
        if rules.check_injection:
            parts.append("injection")
        print(f"  protect: {', '.join(parts)}")
    if rules.links:
        sites, action = rules.links
        print(f"  protect: links ({action}), allowed websites: {', '.join(sites) or 'none'}")
    # the file's own test: lines
    if origuard.ENGINE != "rust":
        print("  tests: skipped (they need the Rust engine)")
        return True
    results = origuard._native.run_tests(text, str(path))
    failed = [r for r in results if not r[4]]
    for line, test, expected, got, passed in failed:
        print(f"  FAILED line {line}: {test} => expected {expected or '(nothing written)'}, got {got}")
    if results:
        print(f"  tests: {len(results) - len(failed)} passed, {len(failed)} failed")
    return not failed


# Entry point for the "origuard" command
def main(argv=None):
    parser = argparse.ArgumentParser(prog="origuard", description="Check Orizen rule files.")
    sub = parser.add_subparsers(dest="command", required=True)
    c = sub.add_parser("check", help="list mistakes, show what each rule does, and run test: lines")
    c.add_argument("files", nargs="+", help=".zen files to check")
    args = parser.parse_args(argv)
    ok = all([check(f) for f in args.files])
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
