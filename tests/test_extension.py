"""The extension interface (tlsscan/extension.py): a tool built on tlsscan adds its
rules, unknowns, report sections, comparison and fixes to a scan result. A small
dummy extension stands for prodscan here, so these tests need no prodscan."""

import json
import unittest
from dataclasses import dataclass, field
from datetime import UTC, datetime

from tlsscan.compare import compare
from tlsscan.constants import TLS12
from tlsscan.extension import HtmlContext, TextContext
from tlsscan.findings import Finding, Severity, Unknown, evaluate, unknowns
from tlsscan.kb import KnowledgeBase, annotate, parse_fixes
from tlsscan.report import render_html, render_text, to_json
from tlsscan.scanner import ScanResult

SECTION = "dummy"


def rule_dummy(r: ScanResult) -> Finding | None:
    if SECTION not in r.sections:
        return None
    ext = r.extensions["dummy"]
    return Finding("dummy-bad", Severity.MUST if ext.bad else Severity.OK, "Dummy check",
                   "<b>detail</b>")


@dataclass
class Changes:
    note: str

    def to_dict(self) -> dict:
        return {"dummy_changes": [self.note]}

    def render_text(self, ctx: TextContext) -> None:
        ctx.write("  dummy change: " + self.note)

    def render_html(self, ctx: HtmlContext) -> None:
        ctx.write("<p>dummy change: " + self.note + "</p>")


@dataclass
class Dummy:
    bad: bool = True
    name: str = "dummy"
    tool: tuple[str, str] = ("dummytool", "9.9")
    title: str = "Dummy report"
    finding_ids: frozenset[str] = frozenset({"dummy-bad"})
    finding_sections: dict = field(default_factory=lambda: {"dummy-bad": {SECTION}})
    rules: tuple = (rule_dummy,)
    css: str = ".dummy{color:red}"

    def unknowns(self, r):
        return [Unknown("dummy-other", "Dummy: unknown", "it could not tell")]

    def to_json(self, r, findings):
        return {"seen": sorted(f.id for f in findings if f.id.startswith("dummy-"))}

    def render_text(self, r, ctx):
        f = ctx.findings.get("dummy-bad")
        nums = [ctx.fix_numbers[fx.key()] for fx in f.product_fixes] if f else []
        ctx.write("DUMMY SECTION " + " ".join(f"#{n}" for n in nums))

    def render_html(self, r, ctx):
        f = ctx.findings.get("dummy-bad")
        nums = [ctx.fix_numbers[fx.key()] for fx in f.product_fixes] if f else []
        ctx.write("<h2>Dummy section</h2>" + " ".join(f"#{n}" for n in nums))

    def compare(self, baseline, warnings):
        warnings.append("dummy warning")
        return Changes("from " + str(baseline.get("started")))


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
        self.assertIn("offline review", render_text(r, evaluate(r), colour=False))

    def test_json_block_checks_and_tool(self):
        r = result(Dummy())
        data = to_json(r, evaluate(r))
        self.assertEqual(data["dummy"], {"seen": ["dummy-bad"]})
        self.assertIn("dummy-bad", data["checks"])
        self.assertEqual(data["tool"]["name"], "dummytool")
        self.assertEqual(data["tool"]["version"], "9.9")
        self.assertIn("tlsscan", data["tool"])
        json.dumps(data)

    def test_sections_and_fix_numbers_in_text_and_html(self):
        kb, sel = kb_with_dummy_fix()
        r = result(Dummy())
        findings = evaluate(r)
        annotate(findings, kb, sel)
        f = next(f for f in findings if f.id == "dummy-bad")
        self.assertEqual([fx.id for fx in f.product_fixes], ["dummy-fix"])
        text = render_text(r, findings, colour=False, sel=sel)
        # The section comes before "How to fix", and names the fix's number there
        self.assertLess(text.index("DUMMY SECTION"), text.index("HOW TO FIX"))
        number = text.split("DUMMY SECTION ")[1].split("\n")[0]
        self.assertRegex(number, r"^#\d+$")
        self.assertIn(f"{number} Fix it", text.replace("  ", " "))
        self.assertIn("dummytool 9.9 (tlsscan", text)
        page = render_html(r, findings, sel)
        self.assertIn("<h2>Dummy section</h2>" + number, page)
        self.assertIn(".dummy{color:red}", page)
        self.assertIn("<title>Dummy report:", page)

    def test_compare_uses_the_extension_sections_and_part(self):
        r = result(Dummy())
        findings = evaluate(r)
        baseline = to_json(result(Dummy(bad=False)), evaluate(result(Dummy(bad=False))))
        cmp = compare(baseline, "before.json", r, findings)
        self.assertEqual([c.id for c in cmp.worse], ["dummy-bad"])
        self.assertIn("dummy warning", cmp.warnings)
        self.assertEqual(cmp.to_dict()["dummy_changes"], ["from " + baseline["started"]])
        self.assertIn("dummy change: from", render_text(r, findings, colour=False, cmp=cmp))
        self.assertIn("<p>dummy change: from", render_html(r, findings, cmp=cmp))
        # A baseline that did not run the extension's section did not check its finding
        plain = to_json(result(sections=("versions",)), evaluate(result(sections=("versions",))))
        cmp = compare(plain, "plain.json", r, findings)
        self.assertEqual([c.id for c in cmp.new_checks], ["dummy-bad"])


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
