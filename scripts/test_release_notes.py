"""Tests for the release notes written from commit subjects."""
import unittest

import release_notes


class ReleaseNotesTests(unittest.TestCase):
    def test_groups_commits_by_type(self):
        text = release_notes.notes([
            "feat: serve plain HTTP by default",
            "fix(proxy): refuse foreign host names",
            "deps: bump github.com/netbirdio/netbird from 0.84.1 to 0.85.1",
            "chore: list v0.1.3 in repository.json",
            "Merge pull request #4 from someone/branch",
            "tidy the tests",
            "feat!: drop FreeBSD",
        ], "owner/repo", "v0.2.0", "v0.1.0")
        self.assertEqual(text, "\n".join([
            "### Breaking changes", "", "- drop FreeBSD", "",
            "### Features", "", "- serve plain HTTP by default", "- drop FreeBSD", "",
            "### Fixes", "", "- proxy: refuse foreign host names", "",
            "### Dependencies", "", "- bump github.com/netbirdio/netbird from 0.84.1 to 0.85.1", "",
            "### Other", "", "- tidy the tests", "",
            "**Full Changelog**: https://github.com/owner/repo/compare/v0.1.0...v0.2.0",
        ]) + "\n")

    def test_first_release_has_no_comparison(self):
        text = release_notes.notes(["fix: one"], "owner/repo", "v0.1.0")
        self.assertNotIn("Full Changelog", text)
        self.assertEqual(release_notes.notes([], "o/r", "v1.0.0"), "No changes since the previous release.\n")


if __name__ == "__main__":
    unittest.main()
