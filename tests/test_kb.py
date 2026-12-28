import tempfile
import textwrap
import unittest
from datetime import UTC, datetime
from pathlib import Path

from tlsscan.constants import TLS10, TLS12, TLS13, cipher_by_code
from tlsscan.findings import Severity, evaluate
from tlsscan.kb import ACTIONABLE, BUILTIN_DIR, KBError, KnowledgeBase, annotate
from tlsscan.report import render_html, render_text, to_json
from tlsscan.scanner import SECTIONS, ScanResult

WSO2_PRODUCTS = ("wso2-apim", "wso2-is", "wso2-integrator-ballerina")

MINIMAL = """
[product]
id = "{id}"
name = "{name}"

[[fixes]]
id = "fix-1"
findings = ["legacy-protocols"]
title = "{title}"
steps = "Do the thing."
source = "https://example.test/docs"
"""


def write(dirpath: Path, name: str, text: str) -> Path:
    path = dirpath / name
    path.write_text(textwrap.dedent(text), encoding="utf-8")
    return path


def weak_scan(port: int = 9443) -> ScanResult:
    r = ScanResult("example.test", port, "192.0.2.1", "example.test", set(SECTIONS),
                   started=datetime.now(UTC), finished=datetime.now(UTC))
    r.protocols = {TLS13: False, TLS12: True, TLS10: True}
    r.ciphers = {TLS12: [cipher_by_code(c) for c in (0xC02F, 0xC013, 0x009C)]}
    r.server_order = {TLS12: True}
    return r


class BuiltinKnowledgeBaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kb = KnowledgeBase.load(dirs=[BUILTIN_DIR])

    def test_builtin_files_validate(self):
        self.assertEqual(self.kb.errors, [])

    def test_wso2_products_cover_every_actionable_finding(self):
        for pid in WSO2_PRODUCTS:
            with self.subTest(pid):
                self.assertIn(pid, self.kb.products)
                self.assertEqual(self.kb.coverage_gaps(pid), set())

    def test_python_covers_every_actionable_finding(self):
        self.assertEqual(self.kb.coverage_gaps("python"), set())

    def test_wso2_cipher_lists_are_mozilla_intermediate(self):
        import re

        from tlsscan.constants import CIPHERS, MOZILLA_TLS12, MOZILLA_TLS13
        expected = [CIPHERS[c].name for c in MOZILLA_TLS13 + MOZILLA_TLS12]
        checked = 0
        for pid in WSO2_PRODUCTS:
            for fx in self.kb.products[pid].fixes:
                names = re.findall(r"TLS_[A-Z0-9_]+", fx.snippet)
                if len(names) > 3:  # a cipher list, not a passing mention
                    checked += 1
                    self.assertEqual(names, expected, f"{pid}:{fx.id}")
        self.assertEqual(checked, 4)  # APIM Tomcat + PassThrough, IS, Ballerina

    def test_apim_keystore_steps_end_in_a_jks_file(self):
        """API Manager supports only JKS keystores, but keytool (since JDK 9) and openssl
        make PKCS12 ones: steps that lead to a PKCS12 file must convert it."""
        fx = next(f for f in self.kb.products["wso2-apim"].fixes if f.id == "apim-tls-keystore")
        self.assertIn('type = "JKS"', fx.snippet)
        self.assertIn('file_name = "tls_keystore.jks"', fx.snippet)
        self.assertIn("keytool fix", fx.steps)  # the route that produces tls.p12
        self.assertIn("-srcstoretype PKCS12 -destkeystore tls_keystore.jks -deststoretype JKS",
                      fx.steps)
        self.assertIn("key password must equal the keystore password", fx.steps)
        # Every APIM fix that configures a keystore file names a JKS one
        for f in self.kb.products["wso2-apim"].fixes:
            if "[keystore." in f.snippet:
                self.assertNotIn("PKCS12", f.snippet, f.id)

    def test_every_fix_cites_a_source(self):
        for p in self.kb.products.values():
            for fx in p.fixes:
                for src in fx.sources:
                    self.assertTrue(src.startswith("https://"), f"{p.id}:{fx.id}")

    def test_java_fix_cites_each_release_it_applies_to(self):
        fx = next(f for f in self.kb.products["java-jsse"].fixes
                  if f.id == "jsse-disabled-algorithms")
        self.assertEqual([s.split("/")[4] for s in fx.sources], ["jdk21u", "jdk25u", "jdk"])
        groups = next(f for f in self.kb.products["java-jsse"].fixes if f.id == "jsse-named-groups")
        # JDK 25 at its last release without X25519MLKEM768: later ones have their own default
        self.assertEqual([s.split("/")[4:7] for s in groups.sources],
                         [["jdk21u", "blob", "master"], ["jdk25u", "blob", "jdk-25.0.4-ga"]])

    def test_component_picked_by_port(self):
        sel = self.kb.select("wso2-apim", 8243)
        self.assertEqual([c.id for c in sel.components], ["gateway"])
        ids = [fx.id for fx in self.kb.fixes_for(sel, "cbc")]
        self.assertIn("apim-passthru-tls", ids)
        self.assertNotIn("apim-tomcat-tls", ids)

    def test_unknown_port_shows_all_components(self):
        sel = self.kb.select("wso2-apim", 443)
        self.assertEqual(len(sel.components), 2)
        self.assertIn("all components", sel.note)

    def test_explicit_component(self):
        sel = self.kb.select("wso2-apim:management", 8243)
        self.assertEqual([c.id for c in sel.components], ["management"])

    def test_bad_selection_errors(self):
        with self.assertRaisesRegex(KBError, "did you mean wso2-apim"):
            self.kb.select("wso2-apm", 443)
        with self.assertRaisesRegex(KBError, "no component 'nope'"):
            self.kb.select("wso2-apim:nope", 443)

    def test_inherited_fixes_come_after_own(self):
        sel = self.kb.select("wso2-is", 9443)
        fixes = self.kb.fixes_for(sel, "legacy-protocols")
        self.assertEqual(fixes[0].id, "is-tomcat-tls")
        self.assertFalse(fixes[0].inherited)
        self.assertTrue(all(fx.inherited for fx in fixes[1:]))
        self.assertTrue(any(fx.product_id == "java-jsse" for fx in fixes[1:]))

    def test_annotate_only_non_green_findings(self):
        findings = evaluate(weak_scan())
        sel = self.kb.select("wso2-is", 9443)
        annotate(findings, self.kb, sel)
        for f in findings:
            if f.severity == Severity.OK:
                self.assertEqual(f.product_fixes, [])
            else:
                self.assertTrue(f.product_fixes, f.id)

    def test_reports_show_each_fix_once(self):
        findings = evaluate(weak_scan())
        sel = self.kb.select("wso2-is", 9443)
        annotate(findings, self.kb, sel)
        text = render_text(weak_scan(), findings, colour=False, sel=sel)
        self.assertEqual(text.count("ciphers = \"TLS_AES_128_GCM_SHA256"), 1)
        self.assertIn("HOW TO FIX ON WSO2 IDENTITY SERVER", text)
        j = to_json(weak_scan(), findings, sel)
        keys = [f"{fx['product']}:{fx['id']}" for fx in j["product_fixes"]]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertEqual(j["target"]["product"]["id"], "wso2-is")
        self.assertIn("wso2-is:is-tomcat-tls",
                      next(f for f in j["findings"] if f["id"] == "cbc")["product_fixes"])


class LoaderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def load(self, *dirs):
        return KnowledgeBase.load(dirs=list(dirs) or [self.dir])

    def test_later_directory_overrides_by_id(self):
        a, b = self.dir / "a", self.dir / "b"
        a.mkdir(), b.mkdir()
        write(a, "x.toml", MINIMAL.format(id="nexus", name="Nexus", title="built-in"))
        write(b, "x.toml", MINIMAL.format(id="nexus", name="Nexus", title="internal"))
        kb = self.load(a, b)
        self.assertEqual(kb.errors, [])
        self.assertEqual(kb.products["nexus"].fixes[0].title, "internal")
        self.assertEqual(kb.products["nexus"].overrides, [a / "x.toml"])

    def test_user_file_can_extend_builtin_stack(self):
        write(self.dir, "nexus.toml", """
            [product]
            id = "nexus"
            name = "Sonatype Nexus"
            extends = ["java-jsse"]
            """)
        kb = self.load(BUILTIN_DIR, self.dir)
        self.assertEqual(kb.errors, [])
        sel = kb.select("nexus", 8443)
        self.assertTrue(all(fx.inherited for fx in kb.fixes_for(sel, "pqc")))
        self.assertIn("jsse-pqc", [fx.id for fx in kb.fixes_for(sel, "pqc")])

    def test_extends_cycle_and_unknown_parent(self):
        write(self.dir, "a.toml", '[product]\nid = "a"\nname = "A"\nextends = ["b"]\n')
        write(self.dir, "b.toml", '[product]\nid = "b"\nname = "B"\nextends = ["a"]\n')
        write(self.dir, "c.toml", '[product]\nid = "c"\nname = "C"\nextends = ["ghost"]\n')
        errors = "\n".join(self.load().errors)
        self.assertIn("extends cycle", errors)
        self.assertIn("extends unknown product 'ghost'", errors)

    def test_readable_errors_for_broken_entries(self):
        write(self.dir, "bad.toml", """
            [product]
            id = "bad"
            name = "Bad"
            colour = "blue"

            [[components]]
            id = "web"
            name = "Web"
            ports = [70000]

            [[fixes]]
            id = "f1"
            findings = ["legacy-protocol"]
            title = "No source and a typo"
            component = "api"
            steps = "x"

            [[fixes]]
            id = "f2"
            findings = ["cbc"]
            title = "No steps or snippet"
            source = "docs page"
            """)
        errors = "\n".join(self.load().errors)
        for expected in ("unknown key 'colour'", "ports", "did you mean 'legacy-protocols'",
                         "'source' is required", "component 'api' is not defined",
                         "fixes[1] (f2)", "must be a URL", "give at least one of"):
            self.assertIn(expected, errors)
        self.assertTrue(all(e.startswith(str(self.dir / "bad.toml")) for e in self.load().errors))

    def test_several_sources(self):
        write(self.dir, "multi.toml", """
            [product]
            id = "multi"
            name = "Multi"

            [[fixes]]
            id = "f"
            findings = ["legacy-protocols"]
            title = "Same setting in two releases"
            steps = "x"
            source = ["https://example.test/v1", "https://example.test/v2?a=1&b=<2>"]
            """)
        kb = self.load()
        self.assertEqual(kb.errors, [])
        [fx] = kb.products["multi"].fixes
        self.assertEqual(fx.source, "https://example.test/v1")  # the first is the main one
        self.assertEqual(fx.sources, ("https://example.test/v1", "https://example.test/v2?a=1&b=<2>"))
        d = fx.to_dict()
        self.assertEqual((d["source"], d["sources"]), (fx.source, list(fx.sources)))
        findings = evaluate(weak_scan())
        sel = kb.select("multi", 443)
        annotate(findings, kb, sel)
        text = render_text(weak_scan(), findings, colour=False, sel=sel)
        self.assertIn("Sources: https://example.test/v1\n", text)
        self.assertIn("         https://example.test/v2?a=1&b=<2>\n", text)
        html = render_html(weak_scan(), findings, sel)
        self.assertIn("Sources: <a href='https://example.test/v1'", html)
        self.assertIn("https://example.test/v2?a=1&amp;b=&lt;2&gt;</a>", html)
        self.assertEqual(to_json(weak_scan(), findings, sel)["product_fixes"][0]["sources"],
                         list(fx.sources))

    def test_bad_source_lists(self):
        for value, expected in (("[]", "'source' is required"),
                                ('["https://example.test/a", 3]', "'source' is required"),
                                ('["https://example.test/a", "javascript:alert(1)"]',
                                 "must be a URL")):
            with self.subTest(value=value):
                write(self.dir, "bad.toml", f"""
                    [product]
                    id = "bad"
                    name = "Bad"

                    [[fixes]]
                    id = "f"
                    findings = ["legacy-protocols"]
                    title = "t"
                    steps = "x"
                    source = {value}
                    """)
                kb = self.load()
                self.assertIn(expected, "\n".join(kb.errors))
                self.assertEqual(kb.products["bad"].fixes, [])

    def test_unparseable_toml(self):
        write(self.dir, "broken.toml", "[product\nid=")
        self.assertIn("cannot parse", self.load().errors[0])

    def test_html_escapes_knowledge_base_content(self):
        write(self.dir, "evil.toml", """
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
        kb = self.load()
        self.assertEqual(kb.errors, [])
        findings = evaluate(weak_scan())
        sel = kb.select("evil", 443)
        annotate(findings, kb, sel)
        out = render_html(weak_scan(), findings, sel)
        self.assertNotIn("<script>", out)
        self.assertNotIn("<img", out)
        self.assertIn("&lt;script&gt;alert(1)", out)


class CoverageHelperTests(unittest.TestCase):
    def test_actionable_ids_exclude_no_tls(self):
        self.assertNotIn("no-tls", ACTIONABLE)
        self.assertIn("pqc", ACTIONABLE)


if __name__ == "__main__":
    unittest.main()
