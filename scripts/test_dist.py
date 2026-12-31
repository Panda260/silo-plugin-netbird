"""Regression tests for installable, license-clean release packages."""
import hashlib
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest import mock

import dist


class DistributionTests(unittest.TestCase):
    def test_notices_include_go_license_when_toolchain_omits_it(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "scripts").mkdir()
            (root / "scripts/GO_LICENSE.txt").write_text("Go copyright and license")
            toolchain = {"GOROOT": str(root / "toolchain"), "GOVERSION": "go1.27.5"}
            with mock.patch.object(dist.subprocess, "check_output", side_effect=["", "", json.dumps(toolchain)]):
                self.assertIn("Go copyright and license", dist.notices(root, {}))
            toolchain["GOVERSION"] = "go1.99.0"
            with mock.patch.object(dist.subprocess, "check_output", side_effect=["", "", json.dumps(toolchain)]):
                with self.assertRaisesRegex(ValueError, "update the bundled license"):
                    dist.notices(root, {})

    def test_notices_refuse_a_dependency_without_license(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            module = root / "module"
            module.mkdir()
            (root / "toolchain").mkdir()
            (root / "toolchain/LICENSE").write_text("Go license")
            toolchain = {"GOROOT": str(root / "toolchain"), "GOVERSION": "go1.27.5"}
            listing = f"example.com/unlicensed|v1.0.0|{module}\n"
            with mock.patch.object(dist.subprocess, "check_output", side_effect=["", listing, json.dumps(toolchain)]):
                with self.assertRaisesRegex(ValueError, "Missing dependency license"):
                    dist.notices(root, {})
            (module / "LICENSE").write_text("BSD-3-Clause")
            with mock.patch.object(dist.subprocess, "check_output", side_effect=["", listing, json.dumps(toolchain)]):
                self.assertIn("=== example.com/unlicensed v1.0.0 ===\nLICENSE\nBSD-3-Clause", dist.notices(root, {}))

    def test_release_notices_merge_all_platforms(self):
        def notices(root, environment):
            system = environment["GOOS"]
            return ("Third-party dependency notices\n"
                    "\n=== example.com/shared v1.0.0 ===\nLICENSE\nshared text\n"
                    f"\n=== example.com/{system} v1.0.0 ===\nLICENSE\n{system} text\n")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "LICENSE").write_text("MIT plugin license")
            with mock.patch.object(dist, "notices", side_effect=notices):
                text = dist.release_notices(root)
        self.assertIn("MIT plugin license", text)
        self.assertEqual(text.count("=== example.com/shared v1.0.0 ===\nLICENSE\nshared text"), 1)
        for system in ("linux", "darwin"):
            self.assertEqual(text.count(f"{system} text"), 1)

    def test_release_refuses_agpl_netbird_and_the_test_harness(self):
        dist.check_linked_packages(["github.com/netbirdio/netbird/client/embed",
                                    "github.com/netbirdio/netbird/shared/management/client/rest",
                                    "github.com/netbirdio/netbird/managementfoo"])
        for package in ("github.com/netbirdio/netbird/management/server",
                        "github.com/netbirdio/netbird/signal",
                        "github.com/netbirdio/netbird/relay/server",
                        "github.com/netbirdio/netbird/combined",
                        "github.com/netbirdio/netbird/proxy/x",
                        "github.com/Panda260/silo-plugin-netbird/internal/nbtest"):
            with self.subTest(package=package), self.assertRaises(ValueError):
                dist.check_linked_packages([package])

    def test_semantic_versions(self):
        for version in ("0.1.0", "1.20.300", "2.0.0-rc.1", "1.0.0-0", "1.0.0-beta-1"):
            dist.validate_version(version)
        for version in ("v1.0.0", "01.0.0", "1.0.0-01", "1.0.0-.", "1.0.0..", "../1.0.0", "1.0.0+local"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                dist.validate_version(version)

    def test_archive_is_reproducible_and_detects_incorrect_artifacts(self):
        binary = b"\x7fELF\x02\x01" + bytes(12) + struct.pack("<H", 62) + b"payload"
        manifest = {"version": "0.1.0", "checksum": hashlib.sha256(binary).hexdigest(),
                    "supported_platforms": [{"os": goos, "arch": goarch} for goos, goarch in dist.PLATFORMS]}
        files = {name: b"license notice" for name in dist.ARCHIVE_FILES}
        files.update({"plugin": binary, "manifest.json": json.dumps(manifest).encode()})
        with tempfile.TemporaryDirectory() as temporary:
            first, second = Path(temporary) / "first.zip", Path(temporary) / "second.zip"
            dist.write_archive(first, files)
            dist.write_archive(second, dict(reversed(list(files.items()))))
            self.assertEqual(first.read_bytes(), second.read_bytes())
            dist.verify_archive(first, "0.1.0", "linux", "amd64")
            with self.assertRaisesRegex(ValueError, "not Linux arm64"):
                dist.verify_archive(first, "0.1.0", "linux", "arm64")
            with self.assertRaisesRegex(ValueError, "version or executable checksum"):
                dist.verify_archive(first, "0.2.0", "linux", "amd64")
            files["plugin"] += b"modified"
            dist.write_archive(second, files)
            with self.assertRaisesRegex(ValueError, "version or executable checksum"):
                dist.verify_archive(second, "0.1.0", "linux", "amd64")


if __name__ == "__main__":
    unittest.main()
