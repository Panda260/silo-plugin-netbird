#!/usr/bin/env python3
"""Fail on vulnerabilities in the plugin binary that are not known and explained.

Reads govulncheck's JSON output for the main package. Every finding must be
listed in known_vulnerabilities.json with the reason it cannot be fixed here,
and every listed entry must still be found, so the list never outlives the
problem it explains.
"""
import json
from pathlib import Path
import sys


def read_stream(text):
    decoder = json.JSONDecoder()
    index, objects = 0, []
    while True:
        while index < len(text) and text[index].isspace():
            index += 1
        if index >= len(text):
            return objects
        value, index = decoder.raw_decode(text, index)
        objects.append(value)


def findings(objects):
    """Map each vulnerability ID to whether the binary calls affected code."""
    found = {}
    for value in objects:
        finding = value.get("finding")
        if not finding:
            continue
        called = bool(finding["trace"] and finding["trace"][0].get("function"))
        found[finding["osv"]] = found.get(finding["osv"], False) or called
    return found


def check(found, known):
    problems = []
    for osv, called in sorted(found.items()):
        if osv not in known:
            problems.append(f"{osv}: new vulnerability{' in called code' if called else ''}; "
                            "update the dependency or explain it in scripts/known_vulnerabilities.json")
    for osv in sorted(set(known) - set(found)):
        problems.append(f"{osv}: no longer found; remove it from scripts/known_vulnerabilities.json")
    for osv, entry in sorted(known.items()):
        if not entry.get("reason", "").strip():
            problems.append(f"{osv}: listed without a reason")
    return problems


def main(path):
    known = json.loads((Path(__file__).resolve().parent / "known_vulnerabilities.json").read_text(encoding="utf-8"))
    found = findings(read_stream(Path(path).read_text(encoding="utf-8")))
    for osv, called in sorted(found.items()):
        state = "called" if called else "imported"
        print(f"{osv} ({state}): {'known' if osv in known else 'NEW'}")
    problems = check(found, known)
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python3 scripts/audit.py GOVULNCHECK_JSON")
    sys.exit(main(sys.argv[1]))
