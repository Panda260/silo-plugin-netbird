"""Tests for raising the plugin version in every file that records it."""
import json
from pathlib import Path
import shutil
import tempfile
import unittest

import bump_version

ROOT = Path(__file__).resolve().parent.parent


class BumpVersionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        for name in bump_version.PLACES:
            (self.tmp / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / name, self.tmp / name)

    def current(self):
        return json.loads((self.tmp / "manifest.json").read_text())["version"]

    def test_next_patch_is_written_everywhere(self):
        old = self.current()
        new = bump_version.bump(self.tmp)
        self.assertEqual(new, bump_version.next_patch(old))
        for name in bump_version.PLACES:
            text = (self.tmp / name).read_text()
            self.assertIn(new, text, name)
            self.assertNotIn(old, text, name)

    def test_only_the_version_changes(self):
        old = self.current()
        before = {n: (self.tmp / n).read_text() for n in bump_version.PLACES}
        new = bump_version.bump(self.tmp)
        for name, text in before.items():
            self.assertEqual((self.tmp / name).read_text(), text.replace(old, new, 1), name)

    def test_refuses_a_lower_or_malformed_version(self):
        for bad in ("0.0.1", "1.0", "v9.0.0"):
            with self.subTest(bad), self.assertRaises(ValueError):
                bump_version.bump(self.tmp, bad)


if __name__ == "__main__":
    unittest.main()
