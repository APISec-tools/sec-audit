import json
import tempfile
import unittest
from pathlib import Path

from tests.test_findings import STRONG12, TLS13_SUITES, make
from tlsscan.compare import CompareError, compare, load_baseline
from tlsscan.constants import TLS12, TLS13
from tlsscan.findings import evaluate
from tlsscan.report import render_html, render_text, to_json
from tlsscan.scanner import HttpInfo


def report(r):
    return to_json(r, evaluate(r))


class CompareTests(unittest.TestCase):
    def setUp(self):
        self.before = make({TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: STRONG12 + [0xC013]},
                           groups={0x11EC: False, 0x001D: True},
                           http=HttpInfo("HTTP/1.1 200 OK", [("Server", "nginx/1.25.3")]))

    def changes(self, after, baseline=None):
        return compare(baseline or report(self.before), "base.json", after, evaluate(after))

    def test_fixed_improved_unchanged(self):
        after = make({TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: STRONG12},
                     groups={0x11EC: False, 0x001D: True},
                     http=HttpInfo("HTTP/1.1 200 OK", [("Server", "nginx")]))
        c = self.changes(after)
        self.assertEqual([x.id for x in c.fixed], ["cbc"])
        self.assertEqual([(x.id, x.before, x.after) for x in c.improved],
                         [("server-header", "red", "orange")])
        self.assertEqual([x.id for x in c.unchanged], ["pqc"])
        self.assertEqual(c.worse, [])

    def test_worse_and_new(self):
        after = make({TLS10 := 0x0301, TLS12, TLS13},
                     {TLS13: TLS13_SUITES, TLS12: STRONG12 + [0xC013], TLS10: [0xC013]},
                     groups={0x11EC: False, 0x001D: True},
                     http=HttpInfo("HTTP/1.1 200 OK", [("Server", "nginx/1.25.3")]))
        c = self.changes(after)
        self.assertIn(("legacy-protocols", "green", "red"),
                      [(x.id, x.before, x.after) for x in c.worse])

    def test_not_evaluated_is_not_fixed(self):
        after = make({TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: STRONG12})
        after.sections = {"versions"}
        c = self.changes(after)
        self.assertEqual(c.fixed, [])
        self.assertEqual({x.id for x in c.not_rechecked}, {"cbc", "pqc", "server-header"})

    def test_target_mismatch_warns(self):
        base = report(self.before)
        base["target"]["port"] = 8443
        self.assertIn("8443", self.changes(self.before, base).warnings[0])

    def test_rendered_in_all_formats(self):
        c = self.changes(self.before)
        f = evaluate(self.before)
        self.assertIn("CHANGES SINCE BASELINE", render_text(self.before, f, colour=False,
                                                             brief=True, cmp=c))
        self.assertIn("Changes since baseline", render_html(self.before, f, cmp=c))
        self.assertEqual(to_json(self.before, f, cmp=c)["comparison"]["unchanged"][0]["after"],
                         "red")

    def test_bad_baseline_files(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "x.json")
            p.write_text("not json")
            with self.assertRaises(CompareError):
                load_baseline(p)
            p.write_text(json.dumps({"tool": "other"}))
            with self.assertRaises(CompareError):
                load_baseline(p)
        with self.assertRaises(CompareError):
            load_baseline("/nonexistent/baseline.json")


if __name__ == "__main__":
    unittest.main()
