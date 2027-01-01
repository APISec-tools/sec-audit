import json
import tempfile
import unittest
from pathlib import Path
from typing import ClassVar

from tests.test_findings import STRONG12, TLS13_SUITES, http_info, make
from tlsscan.compare import ADDED_WITH_CHECKS_LIST, CompareError, compare, load_baseline
from tlsscan.constants import TLS12, TLS13
from tlsscan.findings import FINDING_IDS, Finding, Severity, evaluate
from tlsscan.report import render_html, render_summary, to_json


def report(r):
    return to_json(r, evaluate(r))


class CompareTests(unittest.TestCase):
    def setUp(self):
        self.before = make({TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: STRONG12 + [0xC013]},
                           groups={0x11EC: False, 0x001D: True},
                           http=http_info(headers=[("Server", "nginx/1.25.3")]))

    def changes(self, after, baseline=None):
        return compare(baseline or report(self.before), "base.json", after, evaluate(after))

    def test_an_unusable_baseline_is_a_compare_error(self):
        """Any file may be passed in: every way it can be unusable is a CompareError
        (exit 3 with a message), never an exception that loses the run."""
        from unittest import mock

        import tlsscan.compare as compare_module
        with tempfile.TemporaryDirectory() as d:
            cases = {"latin1.json": (b'{"findings": [], "x": "\xe9"}', "not UTF-8"),
                     "deep.json": (b"[" * 100_000 + b"]" * 100_000, "nested too deeply"),
                     "list.json": (b"[]", "no 'findings' list"),
                     "big.json": (b'{"findings": []}', "larger than 16 MiB")}
            for name, (data, says) in cases.items():
                with self.subTest(name), mock.patch.object(
                        compare_module, "MAX_REPORT_SIZE", 10 if name == "big.json" else 1 << 24):
                    path = Path(d) / name
                    path.write_bytes(data)
                    with self.assertRaises(CompareError) as cm:
                        load_baseline(path)
                    self.assertIn(says, str(cm.exception))

    def test_fixed_improved_unchanged(self):
        after = make({TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: STRONG12},
                     groups={0x11EC: False, 0x001D: True},
                     http=http_info(headers=[("Server", "nginx")]))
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
                     http=http_info(headers=[("Server", "nginx/1.25.3")]))
        c = self.changes(after)
        self.assertIn(("legacy-protocols", "green", "red"),
                      [(x.id, x.before, x.after) for x in c.worse])

    def test_now_not_applicable_is_fixed(self):
        """Red or orange then, nothing to judge now (TLS 1.2 turned off): what was wrong
        is gone, so it is fixed, never "not re-checked"."""
        after = make({TLS13}, {TLS13: TLS13_SUITES}, groups={0x11EC: True})
        c = self.changes(after)
        fixed = {x.id: x for x in c.fixed}
        self.assertEqual((fixed["cbc"].before, fixed["cbc"].after), ("orange", "green"))
        self.assertIn("not applicable", fixed["cbc"].title)
        self.assertNotIn("cbc", [x.id for x in c.not_rechecked])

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

    def test_hand_edited_baseline_cannot_reach_the_terminal(self):
        """The baseline is a file the user passes in: its text is cleaned like server
        text before any report prints it (date, target, finding ids and titles)."""
        base = report(self.before)
        base["started"] = "\x1b[2J\x1b[H"
        base["target"].update(host="evil\x1b[2J", port="\x9b31m", scheme="ftp\x1b")
        for f in base["findings"]:
            if f["id"] == "cbc":
                f["title"] = "CBC \x1b]0;pwned\x07"
        base["findings"].append({"id": "\x1b[2Jbogus", "severity": "orange", "title": "x\x1b"})
        base["findings"].append({"id": ["not", "a", "string"], "severity": "red"})
        after = make({TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: STRONG12})
        after.sections = {"versions"}  # cbc is not re-checked: its old title is shown
        c = self.changes(after, base)
        self.assertIn("CBC \\x1b]0;pwned\\x07", [x.title for x in c.not_rechecked])
        self.assertIn("\\x1b[2Jbogus", [x.id for x in c.not_rechecked])
        self.assertEqual(c.baseline_scanned, "\\x1b[2J\\x1b[H")
        f = evaluate(after)
        text = render_summary(after, f, colour=False, cmp=c)
        self.assertIn("evil\\x1b[2J:\\x9b31m", text)
        self.assertTrue(all(ch.isprintable() or ch == "\n" for ch in text))

        def strings(v):
            if isinstance(v, dict):
                for x in v.values():
                    yield from strings(x)
            elif isinstance(v, list):
                for x in v:
                    yield from strings(x)
            elif isinstance(v, str):
                yield v
        self.assertTrue(all(s.isprintable() for s in strings(to_json(after, f, cmp=c)["comparison"])))
        self.assertNotIn("\x1b", render_html(after, f, cmp=c))

    def test_rendered_in_all_formats(self):
        c = self.changes(self.before)
        f = evaluate(self.before)
        self.assertIn("CHANGES SINCE BASELINE", render_summary(self.before, f, colour=False, cmp=c))
        self.assertIn("Changes since baseline", render_html(self.before, f, cmp=c))
        self.assertEqual(to_json(self.before, f, cmp=c)["comparison"]["unchanged"][0]["after"],
                         "red")

    # --- third review: baselines that did not check everything --------------------

    def test_pqc_only_baseline_does_not_make_cipher_problems_worse(self):
        """A --tests pqc baseline saw only the groups part of mozilla-intermediate: a
        cipher suite outside the profile, found by a full rescan, is a new check."""
        after = make({TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: STRONG12 + [0xC0AD]},
                     groups={0x11EC: True, 0x001D: True})
        self.assertEqual(evaluate(after)[0].severity.colour, "orange")
        base_scan = make({TLS12, TLS13}, groups={0x11EC: True, 0x001D: True})
        base_scan.sections = {"groups"}
        baseline = report(base_scan)
        self.assertNotIn("mozilla-intermediate", {f["id"] for f in baseline["findings"]})
        c = self.changes(after, baseline)
        self.assertEqual(c.worse, [])
        self.assertIn("mozilla-intermediate", [x.id for x in c.new_checks])

        # The same finding against a baseline that did run the cipher test is worse.
        full = make({TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: STRONG12},
                    groups={0x11EC: True, 0x001D: True})
        self.assertIn("mozilla-intermediate", [x.id for x in self.changes(after, report(full)).worse])

    def test_baseline_of_a_server_that_was_down(self):
        """The first scan reached no handshake: nothing was checked, so nothing found
        now is worse, and no-tls counts as fixed."""
        down = make(set())
        baseline = report(down)
        self.assertEqual([f["id"] for f in baseline["findings"]], ["no-tls"])
        c = self.changes(self.before, baseline)
        self.assertEqual(c.worse, [])
        self.assertEqual({x.id for x in c.new_checks},
                         {f.id for f in evaluate(self.before) if f.severity.colour != "green"})
        self.assertEqual([(x.id, x.before, x.after) for x in c.fixed], [("no-tls", "red", "green")])
        self.assertIn("reached no TLS handshake", c.warnings[0])

    # --- checks the tlsscan that wrote the baseline did not have --------------------

    def _with_new_finding(self, fid="hsts"):
        """This scan's findings with `fid` orange, as a newer rule would give."""
        return [f for f in evaluate(self.before) if f.id != fid] + \
            [Finding(fid, Severity.COULD, f"{fid} problem")]

    def _old_baseline(self):
        """A report from a tlsscan before the `checks` list: none of its ids either."""
        baseline = report(self.before)
        del baseline["checks"]
        baseline["findings"] = [f for f in baseline["findings"]
                                if f["id"] not in ADDED_WITH_CHECKS_LIST]
        return baseline

    def test_report_lists_the_checks_it_can_evaluate(self):
        self.assertEqual(report(self.before)["checks"], sorted(FINDING_IDS))

    def test_baseline_without_checks_list_did_not_have_the_new_checks(self):
        baseline = self._old_baseline()
        for fid in ADDED_WITH_CHECKS_LIST:
            with self.subTest(fid=fid):
                c = compare(baseline, "base.json", self.before, self._with_new_finding(fid))
                self.assertEqual(c.worse, [])
                self.assertEqual([x.id for x in c.new_checks], [fid])

    def test_baseline_whose_checks_list_names_the_id_makes_it_worse(self):
        baseline = report(self.before)
        baseline["checks"] = sorted(FINDING_IDS | {"hsts"})
        c = compare(baseline, "base.json", self.before, self._with_new_finding())
        self.assertEqual([x.id for x in c.worse], ["hsts"])
        self.assertEqual(c.new_checks, [])

    def test_id_missing_from_the_baseline_checks_list_is_a_new_check(self):
        """A check added after the baseline was written, whatever its id."""
        baseline = report(self.before)
        c = compare(baseline, "base.json", self.before, self._with_new_finding("future-check"))
        self.assertEqual([x.id for x in c.new_checks], ["future-check"])
        baseline["checks"].append("future-check")
        c = compare(baseline, "base.json", self.before, self._with_new_finding("future-check"))
        self.assertEqual([x.id for x in c.worse], ["future-check"])

    def test_malformed_baseline_lists_do_not_raise(self):
        for field, value in [("checks", "hsts"), ("checks", {"hsts": 1}), ("checks", [["hsts"], 1]),
                             ("checks", None), ("sections", [{"http": 1}, ["certs"]]),
                             ("sections", "http"), ("unknown", [{"id": ["x"]}, "y", 3]),
                             ("unknown", {"id": "x"})]:
            with self.subTest(field=field, value=value):
                baseline = report(self.before)
                baseline[field] = value
                c = compare(baseline, "base.json", self.before, self._with_new_finding())
                self.assertIn("hsts", [x.id for x in c.worse + c.new_checks])

    # --- parts of a finding the baseline did or did not see --------------------------

    DHE = STRONG12 + [0x009E]
    X448: ClassVar[dict[int, bool]] = {0x11EC: True, 0x001D: True, 0x001E: True}
    GOOD_GROUPS: ClassVar[dict[int, bool]] = {0x11EC: True, 0x001D: True}

    def mozilla(self, before, after):
        """Which lists hold mozilla-intermediate, as {list: (before, after)}. Each scan
        is (TLS 1.2 suites, groups, sections or None for all, has a checks list)."""
        def scan(ciphers, groups, sections):
            r = make({TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: ciphers}, groups=groups)
            if sections:
                r.sections = set(sections)
                r.ciphers = r.ciphers if "ciphers" in sections else {}
                r.groups = r.groups if "groups" in sections else {}
            return r
        baseline = report(scan(*before[:3]))
        if not before[3]:
            del baseline["checks"]
        c = self.changes(scan(*after), baseline).to_dict()
        return {name: (x["before"], x["after"]) for name, items in c.items()
                if isinstance(items, list) for x in items
                if isinstance(x, dict) and x["id"] == "mozilla-intermediate"}

    def test_regression_in_the_part_a_partial_baseline_checked_is_worse(self):
        good = self.GOOD_GROUPS
        self.assertEqual(self.mozilla((STRONG12, good, ["ciphers"], True), (self.DHE, good, None)),
                         {"worse": ("green", "orange")})
        self.assertEqual(self.mozilla((STRONG12, good, ["groups"], True),
                                      (STRONG12, self.X448, None)), {"worse": (None, "orange")})
        # The part it did not check is still a new check.
        self.assertEqual(self.mozilla((STRONG12, good, ["ciphers"], True),
                                      (STRONG12, self.X448, None)),
                         {"new_checks": ("green", "orange")})

    def test_fixed_problem_is_not_hidden_by_one_the_baseline_could_not_see(self):
        both = {"fixed": ("orange", "green"), "new_checks": (None, "orange")}
        self.assertEqual(self.mozilla((self.DHE, self.GOOD_GROUPS, None, False),
                                      (STRONG12, self.X448, None)), both)
        self.assertEqual(self.mozilla((self.DHE, self.GOOD_GROUPS, ["ciphers"], True),
                                      (STRONG12, self.X448, None)), both)
        # Not fixed: DHE is still there, or the baseline did check the groups.
        for before, after in (((self.DHE, self.GOOD_GROUPS, None, False), (self.DHE, self.X448, None)),
                              ((self.DHE, self.X448, None, True), (STRONG12, self.X448, None))):
            self.assertEqual(self.mozilla(before, after), {"unchanged": ("orange", "orange")})

    def test_problem_whose_test_did_not_run_again_is_not_called_fixed(self):
        self.assertEqual(self.mozilla((self.DHE, self.GOOD_GROUPS, ["ciphers"], True),
                                      (STRONG12, self.X448, ["groups"])),
                         {"not_rechecked": ("orange", None), "new_checks": (None, "orange")})

    def test_better_only_because_a_test_did_not_run_is_not_fixed(self):
        """The baseline flagged x448; a rescan without the groups test is green."""
        for checks_list in (True, False):
            self.assertEqual(self.mozilla((STRONG12, self.X448, None, checks_list),
                                          (STRONG12, self.X448, ["ciphers"])),
                             {"not_rechecked": ("orange", None)})
        # Every test it was built from ran again: fixed.
        self.assertEqual(self.mozilla((STRONG12, self.X448, None, True),
                                      (STRONG12, self.GOOD_GROUPS, None)),
                         {"fixed": ("orange", "green")})
        self.assertEqual(self.mozilla((self.DHE, self.GOOD_GROUPS, ["ciphers"], True),
                                      (STRONG12, self.GOOD_GROUPS, ["ciphers"])),
                         {"fixed": ("orange", "green")})

    def test_unanswered_compression_check_is_not_a_baseline(self):
        suites = {TLS13: TLS13_SUITES, TLS12: STRONG12}
        silent = make({TLS12, TLS13}, suites, renegotiation=None, compression=None)
        c = self.changes(make({TLS12, TLS13}, suites, compression=1), report(silent))
        self.assertEqual(c.worse, [])
        self.assertIn("compression", [x.id for x in c.new_checks])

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
