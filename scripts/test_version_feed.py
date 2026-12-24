#!/usr/bin/env python3
"""Tests for version_feed.py: which PHP branches an advisory is taken to affect."""
import unittest

from version_feed import settle_assumed


def advisory(cve, published, *ranges):
    affected = [{"introduced": i, "fixed": f, **({"assumed": True} if i == "0" else {})} for i, f in ranges]
    return {"cve": cve, "published": published, "affected": affected}


class SettleAssumed(unittest.TestCase):
    def ranges(self, vulns, cve):
        v = next(v for v in settle_assumed(vulns) if v["cve"] == cve)
        return [(r["introduced"], r["fixed"], bool(r.get("assumed"))) for r in v["affected"]]

    def test_a_supported_branch_the_advisory_leaves_out_is_not_affected(self):
        # 8.4 was fixed for something else the same day, so the 8.5 flaw isn't in it.
        vulns = [
            advisory("only-8.5", "2026-11-19", ("0", "8.5.13")),
            advisory("both", "2026-11-19", ("0", "8.4.28"), ("8.5.0", "8.5.13")),
        ]
        self.assertEqual(self.ranges(vulns, "only-8.5"), [("8.5.0", "8.5.13", False)])

    def test_a_later_fix_shows_the_branch_was_supported(self):
        vulns = [
            advisory("only-8.5", "2026-11-19", ("0", "8.5.13")),
            advisory("later", "2026-12-17", ("0", "8.2.37"), ("8.3.0", "8.3.38")),
        ]
        self.assertEqual(self.ranges(vulns, "only-8.5"), [("8.5.0", "8.5.13", False)])

    def test_a_branch_past_its_end_of_life_stays_assumed(self):
        # The last fix in 8.1 came before the advisory: nothing says whether 8.1 has the flaw.
        vulns = [
            advisory("old", "2025-07-03", ("8.1.0", "8.1.33")),
            advisory("new", "2026-12-17", ("0", "8.2.37"), ("8.3.0", "8.3.38")),
        ]
        self.assertEqual(self.ranges(vulns, "new"), [("0", "8.2.37", True), ("8.3.0", "8.3.38", False)])


if __name__ == "__main__":
    unittest.main()
