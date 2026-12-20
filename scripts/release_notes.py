#!/usr/bin/env python3
"""Write GitHub release notes from the Conventional Commit subjects since the previous release.

    release_notes.py --repo owner/name --tag v0.2.0 [--previous v0.1.0] < subjects

Reads one commit subject per line (git log --format=%s), groups them by type
and prints Markdown. Commits that only update repository.json are left out.
"""
import argparse
import re
import sys

SUBJECT = re.compile(r"^(?P<type>[a-z]+)(?:\((?P<scope>[^)]*)\))?(?P<breaking>!)?: (?P<text>.+)$")
GROUPS = (
    ("feat", "Features"),
    ("fix", "Fixes"),
    ("deps", "Dependencies"),
    ("docs", "Documentation"),
)
SKIP = re.compile(r"^chore: list v\S+ in repository\.json$")


def notes(subjects, repo, tag, previous=None):
    grouped = {title: [] for _, title in GROUPS}
    other, breaking = [], []
    titles = dict(GROUPS)
    for subject in subjects:
        subject = subject.strip()
        if not subject or SKIP.match(subject) or subject.startswith("Merge "):
            continue
        match = SUBJECT.match(subject)
        if not match:
            other.append(subject)
            continue
        text = match["text"]
        if match["scope"]:
            text = f"{match['scope']}: {text}"
        if match["breaking"]:
            breaking.append(text)
        title = titles.get(match["type"])
        (grouped[title] if title else other).append(text)
    out = []
    if breaking:
        out += ["### Breaking changes", ""] + [f"- {line}" for line in breaking] + [""]
    for _, title in GROUPS:
        if grouped[title]:
            out += [f"### {title}", ""] + [f"- {line}" for line in grouped[title]] + [""]
    if other:
        out += ["### Other", ""] + [f"- {line}" for line in other] + [""]
    if not out:
        out = ["No changes since the previous release.", ""]
    if previous:
        out.append(f"**Full Changelog**: https://github.com/{repo}/compare/{previous}...{tag}")
    return "\n".join(out).rstrip() + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--repo", required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--previous")
    args = parser.parse_args(argv)
    sys.stdout.write(notes(sys.stdin.read().splitlines(), args.repo, args.tag, args.previous))


if __name__ == "__main__":
    main()
