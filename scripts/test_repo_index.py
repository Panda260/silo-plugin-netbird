"""Tests for the plugin repository index Silo installs from."""
import json
from pathlib import Path
import tempfile
import unittest

import repo_index

ROOT = Path(__file__).resolve().parent.parent
SUMS = {"linux/amd64": "a" * 64, "linux/arm64": "b" * 64, "darwin/arm64": "c" * 64}


def checksums(sums=SUMS):
    return "".join(f"{s}  plugin-{p.replace('/', '-')}\n" for p, s in sums.items())


def manifest(version="0.2.0"):
    data = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
    data["version"] = version
    return data


class RepositoryIndexTests(unittest.TestCase):
    def test_index_pins_every_release_binary(self):
        index = repo_index.build_index(manifest(), "owner/silo-plugin-netbird", "v0.2.0", checksums())
        package, = index["plugins"]
        download = "https://github.com/owner/silo-plugin-netbird/releases/download/v0.2.0/"
        self.assertEqual(package["repo_url"], "https://github.com/owner/silo-plugin-netbird")
        self.assertEqual(package["checksums_url"], download + "checksums.txt")
        self.assertEqual(package["bundle_url"], download + "plugin.sigstore.json")
        self.assertEqual(package["binaries"]["linux/arm64"],
                         {"url": download + "plugin-linux-arm64", "checksum": "b" * 64})
        self.assertEqual(set(package["binaries"]), set(SUMS))
        self.assertNotIn("checksum", package["manifest"])
        # Silo reads the index with encoding/json: enums must be numbers.
        controls = [f["control"] for f in package["manifest"]["global_config_schema"][0]["admin_form"]["fields"]]
        self.assertTrue(controls and all(isinstance(c, int) and 1 <= c <= 7 for c in controls), controls)
        self.assertNotIn("ADMIN_FORM_CONTROL", json.dumps(package["manifest"]))
        self.assertEqual(package["manifest"]["plugin_id"], manifest()["plugin_id"])

    def test_index_refuses_mismatched_releases(self):
        cases = {
            "does not match": (manifest("0.1.0"), "owner/name", "v0.2.0", checksums()),
            "not a release tag": (manifest(), "owner/name", "v0.2.0-rc.1", checksums()),
            "not owner/name": (manifest(), "owner/name/x", "v0.2.0", checksums()),
            "the manifest supports": (manifest(), "owner/name", "v0.2.0",
                                      checksums({**SUMS, "freebsd/amd64": "d" * 64})),
            "Unexpected checksums.txt line": (manifest(), "owner/name", "v0.2.0", checksums() + "junk\n"),
        }
        for message, arguments in cases.items():
            with self.subTest(message), self.assertRaisesRegex(ValueError, message):
                repo_index.build_index(*arguments)

    def test_older_release_leaves_newer_index_unchanged(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "checksums.txt").write_text(checksums())
            out = root / "repository.json"
            for version in ("0.3.0", "0.2.0"):
                (root / "manifest.json").write_text(json.dumps(manifest(version)))
                repo_index.main(["--repo", "owner/name", "--tag", f"v{version}",
                                 "--manifest", str(root / "manifest.json"),
                                 "--checksums", str(root / "checksums.txt"), "--out", str(out)])
            listed = json.loads(out.read_text())["plugins"][0]["manifest"]["version"]
            self.assertEqual(listed, "0.3.0")


if __name__ == "__main__":
    unittest.main()
