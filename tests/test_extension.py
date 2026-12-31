"""The extension interface (tlsscan/extension.py): a tool built on tlsscan adds its
rules, unknowns, report sections, comparison and fixes to a scan result. A small
dummy extension stands for prodscan here, so these tests need no prodscan."""

import json
import unittest
from dataclasses import dataclass, field
from datetime import UTC, datetime

from tlsscan.compare import compare
from tlsscan.constants import TLS12
from tlsscan.extension import HtmlContext, SummaryContext
from tlsscan.findings import Finding, Severity, Unknown, evaluate, unknowns
from tlsscan.kb import KnowledgeBase, annotate, parse_fixes
from tlsscan.report import render_html, render_summary, to_json
from tlsscan.scanner import ScanResult

SECTION, SECTION2 = "dummy", "dummy2"


def rule_dummy(r: ScanResult) -> Finding | None:
    if SECTION not in r.sections:
        return None
    ext = r.extensions["dummy"]
    return Finding("dummy-bad", Severity.MUST if ext.bad else Severity.OK, "Dummy check",
                   "<b>detail</b>")


def rule_dummy_merged(r: ScanResult) -> Finding | None:
    """Built from both sections, as bad as the worst of those that ran (like a
    network probe merged with a configuration review)."""
    ext = r.extensions["dummy"]
    if not ext.merged:
        return None
    seen = [bad for section, bad in ((SECTION, ext.merged_a), (SECTION2, ext.merged_b))
            if section in r.sections and bad is not None]
    if not seen:
        return None
    return Finding("dummy-merged", Severity.MUST if any(seen) else Severity.OK, "Merged")


@dataclass
class Changes:
    note: str

    def to_dict(self) -> dict:
        return {"dummy_changes": [self.note]}

    def render_summary(self, ctx: SummaryContext) -> None:
        ctx.write("  dummy change: " + self.note)

    def render_html(self, ctx: HtmlContext) -> None:
        ctx.write("<p>dummy change: " + self.note + "</p>")


@dataclass
class Dummy:
    bad: bool = True
    merged: bool = False     # whether dummy-merged is raised at all
    merged_a: bool | None = False  # what each section says about it (None: nothing)
    merged_b: bool | None = False
    name: str = "dummy"
    tool: tuple[str, str] = ("dummytool", "9.9")
    title: str = "Dummy report"
    finding_ids: frozenset[str] = frozenset({"dummy-bad", "dummy-merged"})
    finding_sections: dict = field(default_factory=lambda: {
        "dummy-bad": {SECTION}, "dummy-merged": {SECTION, SECTION2}})
    finding_inputs: dict = field(default_factory=lambda: {
        "dummy-merged": {SECTION, SECTION2}})
    rules: tuple = (rule_dummy, rule_dummy_merged)
    css: str = ".dummy{color:red}"

    def unknowns(self, r):
        return [Unknown("dummy-other", "Dummy: unknown", "it could not tell")]

    def to_json(self, r, findings):
        return {"seen": sorted(f.id for f in findings if f.id.startswith("dummy-"))}

    def render_summary(self, r, ctx):
        ctx.write("DUMMY SUMMARY")

    def html_nav(self, r):
        return [("dummy", "Dummy section")]

    def finding_html(self, r, f, ctx):
        return f"<p class='dummy-link'>dummy ties {f.id}</p>"

    def render_overview(self, r, ctx):
        ctx.write("<p>DUMMY OVERVIEW <a href='#dummy'>go</a></p>")

    def render_html(self, r, ctx):
        f = ctx.findings.get("dummy-bad")
        nums = [ctx.fix_numbers[fx.key()] for fx in f.product_fixes] if f else []
        ctx.write("<h2>Dummy section</h2>" + " ".join(f"#{n}" for n in nums))

    def compare(self, baseline, cmp):
        cmp.warnings.append("dummy warning")
        # The findings' part is complete when the extension's is made
        return Changes("from " + str(baseline.get("started"))
                       + " worse " + ",".join(c.id for c in cmp.worse))


def result(ext=None, sections=("versions", SECTION)) -> ScanResult:
    now = datetime.now(UTC)
    r = ScanResult(host="h.test", port=443, ip="192.0.2.1", sni="h.test",
                   sections=set(sections), started=now, finished=now)
    r.protocols = {TLS12: True}
    if ext is not None:
        r.extensions[ext.name] = ext
    return r


def kb_with_dummy_fix() -> tuple[KnowledgeBase, object]:
    kb = KnowledgeBase.load([])
    product = kb.products["python"]
    errors = []
    fixes = parse_fixes([{"id": "dummy-fix", "findings": ["dummy-bad"], "title": "Fix it",
                          "steps": "Do it.", "source": "https://example.test/fix"}],
                        product, lambda where, msg: errors.append(msg), {"dummy-bad"})
    assert not errors, errors
    kb.add_fixes("python", fixes)
    return kb, kb.select("python", 443)


class PlainScanTests(unittest.TestCase):
    def test_no_extension_changes_nothing(self):
        r = result(sections=("versions",))
        findings = evaluate(r)
        data = to_json(r, findings)
        self.assertEqual(data["tool"], {"name": "tlsscan", "version": data["tool"]["version"]})
        self.assertNotIn("dummy", data)
        self.assertIn("<title>TLS report:", render_html(r, findings))


class ExtensionTests(unittest.TestCase):
    def test_rules_and_unknowns_run(self):
        r = result(Dummy())
        self.assertIn("dummy-bad", {f.id for f in evaluate(r)})
        self.assertIn("dummy-other", {u.id for u in unknowns(r)})
        # Without its section, its rule says nothing, like tlsscan's own
        self.assertNotIn("dummy-bad", {f.id for f in evaluate(result(Dummy(), ("versions",)))})

    def test_offline_result_has_no_no_tls_finding(self):
        """A result that ran none of tlsscan's sections is not a failed handshake."""
        r = result(Dummy(), sections=(SECTION,))
        r.protocols = {}
        r.scheme = ""
        ids = {f.id for f in evaluate(r)}
        self.assertEqual(ids, {"dummy-bad"})
        self.assertIn("offline review", render_summary(r, evaluate(r), colour=False))

    def test_json_block_checks_and_tool(self):
        r = result(Dummy())
        data = to_json(r, evaluate(r))
        self.assertEqual(data["dummy"], {"seen": ["dummy-bad"]})
        self.assertIn("dummy-bad", data["checks"])
        self.assertEqual(data["tool"]["name"], "dummytool")
        self.assertEqual(data["tool"]["version"], "9.9")
        self.assertIn("tlsscan", data["tool"])
        json.dumps(data)

    def test_section_and_fix_numbers_in_html(self):
        kb, sel = kb_with_dummy_fix()
        r = result(Dummy())
        findings = evaluate(r)
        annotate(findings, kb, sel)
        f = next(f for f in findings if f.id == "dummy-bad")
        self.assertEqual([fx.id for fx in f.product_fixes], ["dummy-fix"])
        page = render_html(r, findings, sel)
        # The section comes before "How to fix", and names the fix's number there
        number = page.split("<h2>Dummy section</h2>")[1][:4].split("<")[0].strip()
        self.assertRegex(number, r"^#\d+$")
        howto = page.index("<h2 id='howto' class='howto'>How to fix")
        # Its navigation entry sits in the bar, between tlsscan's own
        nav = page.split("<nav class='jump'>")[1].split("</nav>")[0]
        self.assertLess(nav.index("href='#dummy'>Dummy section</a>"), nav.index("href='#howto'"))
        # ... set apart from them by a separator on each side
        sep = "<span class='sep' aria-hidden='true'></span>"
        self.assertIn(f"{sep}<a href='#dummy'>Dummy section</a>{sep}", nav)
        # Its link from the card of a red finding, not from a green one
        card = page.split("id='finding-dummy-bad'")[1].split("<div class='card")[0]
        self.assertIn("<p class='dummy-link'>dummy ties dummy-bad</p>", card)
        self.assertEqual(page.count("class='dummy-link'"),
                         sum(1 for x in findings if x.severity != Severity.OK))
        # Its overview sits right under the verdict, before every finding
        overview = page.index("DUMMY OVERVIEW")
        self.assertLess(page.index("<section class='verdict'>"), overview)
        self.assertLess(overview, page.index("<h2 id='group-"))
        self.assertLess(page.index("<h2>Dummy section</h2>"), howto)
        self.assertIn(f"<h3>{number} Fix it</h3>", page[howto:])
        self.assertIn("dummytool 9.9 (tlsscan", render_summary(r, findings, colour=False))
        self.assertIn(".dummy{color:red}", page)
        self.assertIn("<title>Dummy report:", page)

    def test_compare_uses_the_extension_sections_and_part(self):
        r = result(Dummy())
        findings = evaluate(r)
        baseline = to_json(result(Dummy(bad=False)), evaluate(result(Dummy(bad=False))))
        cmp = compare(baseline, "before.json", r, findings)
        self.assertEqual([c.id for c in cmp.worse], ["dummy-bad"])
        self.assertIn("dummy warning", cmp.warnings)
        self.assertEqual(cmp.to_dict()["dummy_changes"],
                         ["from " + baseline["started"] + " worse dummy-bad"])
        self.assertIn("dummy change: from", render_summary(r, findings, colour=False, cmp=cmp))
        self.assertIn("<p>dummy change: from", render_html(r, findings, cmp=cmp))
        # A baseline that did not run the extension's section did not check its finding
        plain = to_json(result(sections=("versions",)), evaluate(result(sections=("versions",))))
        cmp = compare(plain, "plain.json", r, findings)
        self.assertEqual([c.id for c in cmp.new_checks], ["dummy-bad"])


class MergedFindingCompareTests(unittest.TestCase):
    """An extension's finding built from two sections (finding_inputs) is judged
    again with only the sections the baseline ran."""

    def compare(self, before: Dummy, before_sections, now: Dummy, now_sections):
        before.merged = now.merged = True
        then = result(before, before_sections)
        baseline = to_json(then, evaluate(then))
        r = result(now, now_sections)
        return compare(baseline, "before.json", r, evaluate(r))

    @staticmethod
    def ids(changes):
        return [c.id for c in changes if c.id == "dummy-merged"]

    def test_red_only_through_a_section_the_baseline_did_not_run_is_a_new_check(self):
        cmp = self.compare(Dummy(), (SECTION,), Dummy(merged_b=True), (SECTION, SECTION2))
        self.assertEqual(self.ids(cmp.new_checks), ["dummy-merged"])
        self.assertEqual(self.ids(cmp.worse), [])

    def test_red_through_a_section_the_baseline_ran_is_worse(self):
        cmp = self.compare(Dummy(), (SECTION,), Dummy(merged_a=True, merged_b=True),
                           (SECTION, SECTION2))
        self.assertEqual(self.ids(cmp.worse), ["dummy-merged"])

    def test_green_without_the_section_that_made_it_red_is_not_rechecked(self):
        cmp = self.compare(Dummy(merged_b=True), (SECTION, SECTION2), Dummy(), (SECTION,))
        self.assertEqual(self.ids(cmp.not_rechecked), ["dummy-merged"])
        self.assertEqual(self.ids(cmp.fixed), [])

    def test_same_colour_from_another_section_is_fixed_and_a_new_check(self):
        cmp = self.compare(Dummy(merged_a=True), (SECTION,), Dummy(merged_b=True),
                           (SECTION, SECTION2))
        self.assertEqual(self.ids(cmp.fixed), ["dummy-merged"])
        self.assertEqual(self.ids(cmp.new_checks), ["dummy-merged"])
        self.assertEqual(self.ids(cmp.unchanged), [])

    def test_same_colour_while_the_baseline_part_measured_nothing_is_not_fixed(self):
        """Its section ran, but measured nothing this time (a probe not asked for): what
        the baseline flagged was not re-checked, and the rest is a new check."""
        cmp = self.compare(Dummy(merged_a=True), (SECTION,), Dummy(merged_a=None, merged_b=True),
                           (SECTION, SECTION2))
        self.assertEqual(self.ids(cmp.fixed), [])
        self.assertEqual(self.ids(cmp.not_rechecked), ["dummy-merged"])
        self.assertEqual(self.ids(cmp.new_checks), ["dummy-merged"])
        self.assertEqual([c.after for c in cmp.not_rechecked if c.id == "dummy-merged"], [None])

    def test_worse_while_the_baseline_part_measured_nothing_is_a_new_check(self):
        cmp = self.compare(Dummy(), (SECTION,), Dummy(merged_a=None, merged_b=True),
                           (SECTION, SECTION2))
        self.assertEqual(self.ids(cmp.new_checks), ["dummy-merged"])
        self.assertEqual(self.ids(cmp.worse), [])

    def test_absent_from_a_baseline_that_ran_neither_section_is_a_new_check(self):
        cmp = self.compare(Dummy(), ("versions",), Dummy(merged_b=True), (SECTION, SECTION2))
        self.assertEqual(self.ids(cmp.new_checks), ["dummy-merged"])


class AddFixesTests(unittest.TestCase):
    def test_duplicate_and_unknown_product_are_refused(self):
        kb, _ = kb_with_dummy_fix()
        fx = kb.products["python"].fixes[-1]
        from tlsscan.kb import KBError
        with self.assertRaises(KBError):
            kb.add_fixes("python", [fx])
        with self.assertRaises(KBError):
            kb.add_fixes("no-such-product", [])

    def test_parse_fixes_checks_ids_against_those_given(self):
        kb = KnowledgeBase.load([])
        errors = []
        parse_fixes([{"id": "f", "findings": ["cbc"], "title": "T", "steps": "S",
                      "source": "https://example.test"}], kb.products["python"],
                    lambda where, msg: errors.append(msg), {"dummy-bad"})
        self.assertIn("unknown finding id 'cbc'", " ".join(errors))


if __name__ == "__main__":
    unittest.main()
