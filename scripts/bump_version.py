#!/usr/bin/env python3
"""Raise the plugin version everywhere it is written down.

    bump_version.py            # next patch version, e.g. 0.1.4 -> 0.1.5
    bump_version.py 0.2.0      # an explicit version

Updates manifest.json, the Makefile's VERSION default, main.go's fallback
version and the `make dist` example in docs/DEVELOPMENT.md, then prints the
new version.
"""
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")

# file -> pattern whose group 1 is kept and whose version follows it
PLACES = {
    "manifest.json": re.compile(r'^(  "version": ")[^"]+(?=")', re.M),
    "Makefile": re.compile(r"^(VERSION \?= )\S+$", re.M),
    "main.go": re.compile(r'^(var version = ")[^"]+(?=")', re.M),
    "docs/DEVELOPMENT.md": re.compile(r"(make dist VERSION=)\S+"),
}


def parse(version):
    match = SEMVER.match(version)
    if not match:
        raise ValueError(f"{version!r} is not MAJOR.MINOR.PATCH")
    return tuple(int(part) for part in match.groups())


def next_patch(version):
    major, minor, patch = parse(version)
    return f"{major}.{minor}.{patch + 1}"


def bump(root, new=None):
    current = json.loads((root / "manifest.json").read_text(encoding="utf-8"))["version"]
    new = new or next_patch(current)
    if parse(new) <= parse(current):
        raise ValueError(f"{new} is not above the current version {current}")
    for name, pattern in PLACES.items():
        path = root / name
        text, count = pattern.subn(lambda m: m[1] + new, path.read_text(encoding="utf-8"), count=1)
        if count != 1:
            raise ValueError(f"{name}: version not found")
        path.write_text(text, encoding="utf-8")
    if json.loads((root / "manifest.json").read_text(encoding="utf-8"))["version"] != new:
        raise ValueError("manifest.json: version did not change")
    return new


if __name__ == "__main__":
    try:
        print(bump(ROOT, sys.argv[1] if len(sys.argv) > 1 else None))
    except ValueError as error:
        print(f"bump_version: {error}", file=sys.stderr)
        sys.exit(1)
