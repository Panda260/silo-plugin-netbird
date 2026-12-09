#!/usr/bin/env python3
"""Write repository.json, the plugin repository index Silo installs and updates from.

A Silo administrator adds the raw URL of repository.json on main under
Plugins > Repositories. The index lists one package: the released manifest,
the release's binaries with their SHA-256, checksums.txt, and the Sigstore
bundle. The release workflow runs this after a release is published.

    repo_index.py --repo owner/name --tag v0.2.0 --manifest manifest.json \\
        --checksums checksums.txt --out repository.json
"""
import argparse
import json
from pathlib import Path
import re
import sys

REPO = re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+")
RELEASE = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
CHECKSUM_LINE = re.compile(r"([0-9a-f]{64})  plugin-([a-z0-9]+)-([a-z0-9]+)")
# Silo decodes the index with Go's encoding/json, not protojson, so enums must
# be numbers there (silo.plugin.v1.AdminFormControl).
ADMIN_FORM_CONTROLS = {
    "ADMIN_FORM_CONTROL_UNSPECIFIED": 0, "ADMIN_FORM_CONTROL_TEXT": 1, "ADMIN_FORM_CONTROL_TEXTAREA": 2,
    "ADMIN_FORM_CONTROL_PASSWORD": 3, "ADMIN_FORM_CONTROL_NUMBER": 4, "ADMIN_FORM_CONTROL_SWITCH": 5,
    "ADMIN_FORM_CONTROL_SELECT": 6, "ADMIN_FORM_CONTROL_MULTI_SELECT": 7,
}


def parse_checksums(text):
    """Map "os/arch" to the binary's SHA-256 from a sha256sum listing."""
    sums = {}
    for line in text.splitlines():
        match = CHECKSUM_LINE.fullmatch(line)
        if not match:
            raise ValueError(f"Unexpected checksums.txt line: {line!r}")
        platform = f"{match[2]}/{match[3]}"
        if platform in sums:
            raise ValueError(f"checksums.txt lists {platform} twice")
        sums[platform] = match[1]
    return sums


def numeric_enums(manifest):
    """Return a copy of the manifest with admin form controls as numbers."""
    manifest = json.loads(json.dumps(manifest))
    for schema in manifest.get("global_config_schema", []) + manifest.get("user_config_schema", []):
        for field in schema.get("admin_form", {}).get("fields", []):
            control = field.get("control")
            if isinstance(control, str):
                if control not in ADMIN_FORM_CONTROLS:
                    raise ValueError(f"Unknown admin form control {control!r}")
                field["control"] = ADMIN_FORM_CONTROLS[control]
    return manifest


def release_version(tag):
    match = RELEASE.fullmatch(tag)
    if not match:
        raise ValueError(f"Tag {tag!r} is not a release tag vMAJOR.MINOR.PATCH")
    return tuple(int(part) for part in match.groups())


def build_index(manifest, repo, tag, checksums):
    if not REPO.fullmatch(repo):
        raise ValueError(f"Repository {repo!r} is not owner/name")
    release_version(tag)
    if manifest.get("version") != tag[1:]:
        raise ValueError(f"manifest.json version {manifest.get('version')!r} does not match {tag}")
    sums = parse_checksums(checksums)
    platforms = {f"{p['os']}/{p['arch']}" for p in manifest.get("supported_platforms", [])}
    if set(sums) != platforms:
        raise ValueError(f"checksums.txt lists {sorted(sums)}, the manifest supports {sorted(platforms)}")
    # Release manifests carry "__CHECKSUM__"; the index pins each binary instead.
    manifest = numeric_enums({key: value for key, value in manifest.items() if key != "checksum"})
    repo_url = f"https://github.com/{repo}"
    download = f"{repo_url}/releases/download/{tag}/"
    return {"plugins": [{
        "manifest": manifest,
        "repo_url": repo_url,
        "checksums_url": download + "checksums.txt",
        "bundle_url": download + "plugin.sigstore.json",
        "binaries": {
            platform: {"url": f"{download}plugin-{platform.replace('/', '-')}", "checksum": sums[platform]}
            for platform in sorted(sums)
        },
    }]}


def listed_version(index):
    """The version an existing index lists, or None."""
    try:
        return release_version("v" + index["plugins"][0]["manifest"]["version"])
    except (KeyError, IndexError, TypeError, ValueError):
        return None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--repo", required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--checksums", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)

    index = build_index(json.loads(args.manifest.read_text(encoding="utf-8")),
                        args.repo, args.tag, args.checksums.read_text(encoding="utf-8"))
    if args.out.exists():
        current = listed_version(json.loads(args.out.read_text(encoding="utf-8")))
        if current is not None and current > release_version(args.tag):
            # Releases finishing out of order must not roll servers back.
            print(f"{args.out} already lists a newer version; leaving it unchanged")
            return 0
    args.out.write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ValueError as error:
        print(f"repo_index: {error}", file=sys.stderr)
        sys.exit(1)
