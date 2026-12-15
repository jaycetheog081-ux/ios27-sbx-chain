#!/usr/bin/env python3
# lang: Python 3 — file: tests/test_matrix.py
import csv
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import matrix  # noqa: E402

CSV = os.path.join(ROOT, "data", "cves.csv")


class MatrixTest(unittest.TestCase):
    def setUp(self):
        with open(CSV) as fh:
            self.rows = list(csv.DictReader(fh))

    def test_required_columns(self):
        for col in ("cve", "component", "vector", "bug_class", "escaped_op",
                    "fixed_in", "poc_public", "notes"):
            self.assertIn(col, self.rows[0])

    def test_rows_are_unique(self):
        cves = [r["cve"] for r in self.rows]
        self.assertEqual(len(cves), len(set(cves)))

    def test_all_fixed_in_known_release(self):
        for r in self.rows:
            self.assertIn(r["fixed_in"], ("27.2", "27.2.1", "27.3"))

    def test_documented_live_counts(self):
        live = {v: 0 for v in matrix.VERSIONS}
        for r in self.rows:
            for v in matrix.VERSIONS:
                if matrix.vkey(v) < matrix.vkey(r["fixed_in"]):
                    live[v] += 1
        self.assertEqual(live, {"27.0.1": 44, "27.1": 44, "27.2": 36,
                                "27.2.1": 36, "27.3": 0})

    def test_top_of_range_has_no_live_cves(self):
        for r in self.rows:
            self.assertFalse(matrix.vkey("27.3") < matrix.vkey(r["fixed_in"]),
                             f"{r['cve']} would be live on 27.3")

    def test_tier_s_present(self):
        by_cve = {r["cve"]: r for r in self.rows}
        self.assertIn("CVE-2026-132466", by_cve)
        self.assertIn("CVE-2026-132413", by_cve)
        self.assertEqual(by_cve["CVE-2026-132466"]["fixed_in"], "27.3")
        self.assertEqual(by_cve["CVE-2026-132413"]["fixed_in"], "27.3")


if __name__ == "__main__":
    unittest.main()
