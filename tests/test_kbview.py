"""The knowledge base as an HTML catalogue (tlsscan --kb-html), and the ids and
accept tables the HTML report shows on each finding."""

import contextlib
import io
import re
import tempfile
import unittest
from pathlib import Path

from tests.test_kb import weak_scan, write
from tests.workdir import in_temp_dir
from tlsscan.cli import EXIT_ERROR, EXIT_OK, main
from tlsscan.findings import FINDING_IDS, evaluate
from tlsscan.kb import BUILTIN_DIR, KnowledgeBase, annotate
from tlsscan.kbview import render_kb_html
from tlsscan.report import render_html


class CatalogueTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kb = KnowledgeBase.load(dirs=[BUILTIN_DIR])
        cls.page = render_kb_html(cls.kb)

    def test_every_product_and_fix_is_listed(self):
        for p in self.kb.products.values():
            self.assertIn(f"id='product-{p.id}'", self.page)
            for fx in p.fixes:
                self.assertIn(f"id='fix-{p.id}-{fx.id}'", self.page)
                self.assertIn(f"<code class='fid'>{fx.id}</code>", self.page)

    def test_every_finding_id_is_indexed(self):
        index = self.page.split("id='findings'")[1]
        for fid in FINDING_IDS:
            self.assertIn(f"<td><code>{fid}</code></td>", index)

    def test_the_index_links_every_product_and_every_link_lands(self):
        index = self.page.split("<nav class='index'")[1].split("</nav>")[0]
        names = re.findall(r"<a class='name' href='#([^']+)'", index)
        self.assertEqual(names, [f"product-{p.id}" for p in sorted(
            self.kb.products.values(), key=lambda p: (p.kind != "product", p.name.lower()))]
            + ["findings"])
        anchors = set(re.findall(r" id='([^']+)'", self.page))
        self.assertEqual(set(re.findall(r"href='#([^']+)'", self.page)) - anchors, set())

    def test_filters_match_what_the_cards_say(self):
        """Every product button filters something, and every card says which product
        section holds it: the script only compares the two."""
        buttons = re.findall(r"<button class='filter-btn[^']*' data-value='([^']+)'", self.page)
        self.assertEqual(buttons[0], "all")
        for p in self.kb.products.values():
            self.assertIn(p.id, buttons)
            section = self.page.split(f"<section class='product' data-product='{p.id}'>")[1]
            section = section.split("<section")[0]
            cards = re.findall(r"<div class='card' id='fix-([^']+)'[^>]*data-product='([^']+)'",
                               section)
            self.assertEqual({pid for _, pid in cards}, {p.id} if p.fixes or p.extends else set())

    def test_every_card_is_shown_without_the_script(self):
        self.assertNotRegex(self.page, r"class='[^']*\bhidden\b")
        self.assertEqual(self.page.count("<script>"), 1)
        self.assertIn(".controls{display:none", self.page)   # no dead buttons without it

    def test_inherited_fixes_name_their_file(self):
        child = next(p for p in self.kb.products.values() if p.extends and p.kind == "product")
        parent = self.kb.products[child.extends[0]]
        section = self.page.split(f"id='product-{child.id}'")[1].split("<section")[0]
        if parent.fixes:
            self.assertIn("<span class='detail-label'>From</span><span class='detail-value'>"
                          f"{parent.name}", section)

    def test_hostile_knowledge_base_text_is_escaped(self):
        with tempfile.TemporaryDirectory() as d:
            write(Path(d), "evil.toml", """
                [product]
                id = "evil"
                name = "<img src=x onerror=alert(1)>"

                [[fixes]]
                id = "f"
                findings = ["legacy-protocols"]
                title = "<script>alert(1)</script>"
                snippet = "</code></pre><script>alert(2)</script>"
                source = "https://example.test/\\"><script>alert(3)</script>"
                """)
            kb = KnowledgeBase.load(dirs=[Path(d)])
        self.assertEqual(kb.errors, [])
        page = render_kb_html(kb)
        self.assertEqual(page.count("<script>"), 1)   # the page's own, last
        self.assertNotIn("<script>", page.split("<script>")[0] + page.split("</script>")[1])
        self.assertNotIn("<img", page)
        self.assertIn("&lt;script&gt;alert(1)", page)

    def test_links_are_web_links_only(self):
        from tlsscan.kbview import links
        self.assertEqual(links(["javascript:alert(1)"]), "javascript:alert(1)")
        self.assertIn("href='https://a.test/?q=&lt;'", links(["https://a.test/?q=<"]))
        with tempfile.TemporaryDirectory() as d:
            write(Path(d), "js.toml", '[product]\nid = "js"\nname = "JS"\n'
                                      'docs = ["javascript:alert(4)"]\n')
            kb = KnowledgeBase.load(dirs=[Path(d)])
        self.assertIn("'docs' must be a list of URLs", kb.errors[0])


class CatalogueCliTests(unittest.TestCase):
    def cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_to_a_file_or_stdout(self):
        with in_temp_dir() as d:
            code, out, _ = self.cli("--kb-html", "kb.html")
            self.assertEqual(code, EXIT_OK)
            self.assertIn("Written: ", out)
            self.assertTrue((d / "kb.html").read_text().startswith("<!DOCTYPE html>"))
        code, out, _ = self.cli("--kb-html", "-")
        self.assertEqual(code, EXIT_OK)
        self.assertTrue(out.startswith("<!DOCTYPE html>"))

    def test_a_broken_knowledge_base_writes_nothing(self):
        with tempfile.TemporaryDirectory() as d, in_temp_dir() as cwd:
            write(Path(d), "bad.toml", "[product]\nid = 'x'\n")
            code, _, err = self.cli("--kb", d, "--kb-html", "kb.html")
            self.assertEqual(code, EXIT_ERROR)
            self.assertIn("knowledge base", err)
            self.assertFalse((cwd / "kb.html").exists())

    def test_a_directory_is_refused(self):
        with in_temp_dir():
            Path("d").mkdir()
            code, _, err = self.cli("--kb-html", "d")
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("directory", err)


class FindingIdTests(unittest.TestCase):
    """Each finding of the HTML report shows its id; a red or orange one that is not
    accepted shows the table that would accept it."""

    def test_ids_and_accept_tables(self):
        findings = evaluate(weak_scan())
        page = render_html(weak_scan(), findings)
        for f in findings:
            card = page.split(f"id='finding-{f.id}'")[1].split("<div class='card")[0]
            self.assertIn(f"<code class='fid'>{f.id}</code>", card)
            table = f'[findings."{f.id}"]'
            if f.severity.colour == "green":
                self.assertNotIn(table, card)
            else:
                self.assertIn(table, card)
                self.assertIn("the --attest file", card)

    def test_an_accepted_finding_shows_no_accept_table(self):
        from datetime import date

        from tlsscan.accept import Acceptance, apply_acceptances
        from tlsscan.findings import Severity
        findings = evaluate(weak_scan())
        bad = next(f for f in findings if f.severity == Severity.MUST)
        apply_acceptances(findings, {bad.id: Acceptance(
            bad.id, Severity.MUST, "ciso", date(2026, 12, 1), date(2027, 6, 1), "why")},
            date(2026, 12, 30))
        page = render_html(weak_scan(), findings)
        card = page.split(f"id='finding-{bad.id}'")[1].split("<div class='card")[0]
        self.assertNotIn("To accept this risk", card)

    def test_fixes_still_link_from_the_card(self):
        kb = KnowledgeBase.load(dirs=[BUILTIN_DIR])
        findings = evaluate(weak_scan())
        sel = kb.select("wso2-is", 9443)
        annotate(findings, kb, sel)
        page = render_html(weak_scan(), findings, sel)
        self.assertIn("href='#fix-1'", page)


class WebLinkTests(unittest.TestCase):
    """Links taken from a knowledge base are written only for http(s) URLs, wherever
    they appear, whatever the loader checked (it could change, or be bypassed)."""

    EVIL = "javascript:alert(1)"

    def test_web_link(self):
        from tlsscan.report import web_link
        self.assertEqual(web_link(self.EVIL), self.EVIL)
        self.assertEqual(web_link(" JAVASCRIPT:x", "a <b>"), "a &lt;b&gt;")
        self.assertEqual(web_link("https://a.test/?q='<", "t"),
                         "<a href='https://a.test/?q=&#x27;&lt;' rel='noopener noreferrer'>t</a>")

    def test_fix_sources_in_the_report(self):
        import dataclasses
        kb = KnowledgeBase.load(dirs=[BUILTIN_DIR])
        findings = evaluate(weak_scan())
        sel = kb.select("wso2-is", 9443)
        annotate(findings, kb, sel)
        for f in findings:
            f.product_fixes = [dataclasses.replace(fx, source=self.EVIL, more_sources=())
                               for fx in f.product_fixes]
        self.assertTrue(any(f.product_fixes for f in findings))
        page = render_html(weak_scan(), findings, sel)
        self.assertIn(f"Source: {self.EVIL}", page)
        self.assertNotIn("href='javascript", page)

    def test_only_the_helper_writes_a_link_from_a_variable(self):
        """Every href built from a value goes through web_link, except in-page anchors,
        the fleet index's links to the report files it wrote itself, and file_link's to
        the earlier report a recompute found beside --from."""
        root = Path(__file__).resolve().parent.parent
        allowed = {("tlsscan/report.py", "web_link"), ("prodscan/bulk.py", "rel"),
                   ("tlsscan/report.py", "path")}
        for path in [*root.glob("tlsscan/*.py"), *root.glob("prodscan/*.py")]:
            rel = str(path.relative_to(root))
            for m in re.finditer(r"href='\{(?:e\()?(\w+)", path.read_text()):
                if (rel, m.group(1)) == ("tlsscan/report.py", "url"):
                    continue    # inside web_link itself
                self.assertIn((rel, m.group(1)), allowed, f"{rel}: href from {m.group(1)}")


class UnknownIdHintTests(unittest.TestCase):
    def test_hints(self):
        from tlsscan.accept import unknown_id_hint, unknown_key
        self.assertEqual(unknown_id_hint("cbcc", FINDING_IDS), "; did you mean cbc?")
        far = unknown_id_hint("prod_setup.paths", FINDING_IDS)
        self.assertIn("the HTML report shows each finding's id", far)
        self.assertIn("product is a top-level key", unknown_key("product", {"product"}))
        self.assertEqual(unknown_key("colour"), "unknown key 'colour'")
        self.assertEqual(unknown_key("\x1b"), "unknown key '\\x1b'")


if __name__ == "__main__":
    unittest.main()
