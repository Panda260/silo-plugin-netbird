"""Regression tests for the vulnerability gate."""
import json
import unittest

import audit


def finding(osv, function=None):
    frame = {"module": "example.com/m", "version": "v1.0.0"}
    if function:
        frame.update(package="example.com/m", function=function)
    return {"finding": {"osv": osv, "trace": [frame]}}


class AuditTests(unittest.TestCase):
    def test_reads_govulncheck_stream(self):
        stream = "\n".join(json.dumps(o, indent=2) for o in (
            {"config": {}}, {"osv": {"id": "GO-1"}}, finding("GO-1"), finding("GO-1", "Parse"), finding("GO-2")))
        self.assertEqual(audit.findings(audit.read_stream(stream)), {"GO-1": True, "GO-2": False})

    def test_known_findings_pass(self):
        known = {"GO-1": {"reason": "fixed upstream later"}}
        self.assertEqual(audit.check({"GO-1": True}, known), [])

    def test_new_finding_fails(self):
        problems = audit.check({"GO-1": True, "GO-2": False}, {"GO-1": {"reason": "x"}})
        self.assertEqual(len(problems), 1)
        self.assertIn("GO-2: new vulnerability", problems[0])

    def test_resolved_or_unexplained_entries_fail(self):
        self.assertIn("no longer found", audit.check({}, {"GO-1": {"reason": "x"}})[0])
        self.assertIn("without a reason", audit.check({"GO-1": False}, {"GO-1": {"reason": " "}})[0])

    def test_listed_entries_are_explained(self):
        known = json.loads((audit.Path(audit.__file__).parent / "known_vulnerabilities.json").read_text())
        for osv, entry in known.items():
            with self.subTest(osv=osv):
                self.assertTrue(entry["reason"].strip())


if __name__ == "__main__":
    unittest.main()
