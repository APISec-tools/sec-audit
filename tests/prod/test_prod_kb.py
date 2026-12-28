"""prodscan's knowledge base: [prod_setup] profiles, [[prod_checks]] catalogues and
the prod-* fixes, built in and user-supplied, on top of tlsscan's products."""

import tempfile
import textwrap
import unittest
from pathlib import Path

from prodscan.findings import PROD_FINDING_IDS
from prodscan.kb import BUILTIN_DIR, PROD_SECTIONS, ProdKB
from tlsscan.findings import FINDING_IDS, Finding, Severity
from tlsscan.kb import BUILTIN_DIR as TLS_BUILTIN_DIR
from tlsscan.kb import KnowledgeBase, annotate

PROD_PRODUCTS = ("wso2-apim", "wso2-is")


def write(dirpath: Path, name: str, text: str) -> Path:
    path = dirpath / name
    path.write_text(textwrap.dedent(text), encoding="utf-8")
    return path


BASE = """
[product]
id = "base"
name = "Base platform"
kind = "stack"

[prod_setup]
base_port = 9443
guidelines = ["https://example.test/guidelines"]
config_rules = "wso2-is"

[[prod_setup.ports]]
port = 9443
role = "tls"
name = "HTTPS"
source = "https://example.test/ports"

[[prod_setup.ports]]
port = 9763
role = "plain-http"
name = "HTTP"
source = "https://example.test/ports"

[[prod_setup.paths]]
path = "/carbon/"
roles = ["admin"]
name = "Console"
source = "https://example.test/contexts"

[prod_setup.default_cert]
subject = { CN = "localhost", O = "Vendor" }
source = "https://example.test/keystores"

[[prod_checks]]
id = "keystores"
section = "runtime"
title = "Change the default keystores"
source = "https://example.test/base#keystores"
verified_by = ["prod-default-keystore"]
manual = "Remove the default certificate from the truststore."
vm = "keytool -list ..."

[[prod_checks]]
id = "ssh"
section = "os"
title = "Harden SSH"
source = "https://example.test/base#ssh"
manual = "Disable root login."

[[prod_checks]]
id = "failover"
section = "network"
title = "Failover"
source = "https://example.test/base#failover"
manual = "Two nodes."
"""

# The tlsscan products the test files name: prodscan takes their names and components
TLS_PRODUCTS = {"child": 'name = "Child product"\n\n[[components]]\nid = "gateway"\n'
                         'name = "Gateway"\nports = [8243]\n',
                "x": 'name = "X"\n', "a": 'name = "A"\n', "b": 'name = "B"\n',
                "c": 'name = "C"\n'}

CHILD = """
[product]
id = "child"
extends = ["base"]

[prod_setup]
guidelines = ["https://example.test/child-guidelines"]

[[prod_setup.ports]]
port = 9763
role = "plain-http"
name = "HTTP servlet"
severity = "orange"
source = "https://example.test/child-ports"

[[prod_setup.paths]]
path = "/publisher/"
roles = ["admin", "portal"]
name = "Publisher"
source = "https://example.test/contexts"

[prod_setup.default_cert]
sha256 = ["30:31:1C:84:50:3C:95:5D:08:4D:90:93:C1:71:B8:2D:ED:E7:C6:CB:98:DD:D3:DA:2B:02:01:C2:E0:BC:67:F7"]
source = "https://example.test/keystores"

[[prod_checks]]
id = "keystores"
source = "https://example.test/child#keystores"

[[prod_checks]]
id = "ssh"
disabled = true

[[prod_checks]]
id = "gateway-tls"
section = "runtime"
title = "Gateway TLS"
source = "https://example.test/child#tls"
verified_by = ["cbc"]
component = "gateway"

[[fixes]]
id = "child-keystores"
findings = ["prod-default-keystore"]
title = "Replace the keystores"
steps = "Do it."
source = "https://example.test/child#keystores"
"""


class BuiltinProdCatalogueTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kb = ProdKB.load(dirs=[BUILTIN_DIR])

    def test_builtin_files_validate(self):
        self.assertEqual(self.kb.errors, [])

    def test_shared_wso2_file_is_a_stack(self):
        carbon = self.kb.products["wso2-carbon"]
        self.assertEqual(carbon.kind, "stack")
        for pid in PROD_PRODUCTS:
            self.assertIn("wso2-carbon", self.kb.products[pid].extends)

    def test_every_prod_finding_is_measured_by_some_check(self):
        used = {fid for pid in PROD_PRODUCTS
                for c in self.kb.prod_checks(pid) for fid in c.verified_by}
        self.assertEqual(used & PROD_FINDING_IDS, PROD_FINDING_IDS)
        self.assertEqual(PROD_FINDING_IDS & FINDING_IDS, set())  # tlsscan has none of them

    def test_every_file_names_a_tlsscan_product_or_is_a_stack(self):
        tls = KnowledgeBase.load(dirs=[TLS_BUILTIN_DIR])
        for p in self.kb.products.values():
            with self.subTest(p.id):
                if p.kind == "stack":
                    self.assertIsNone(p.tls)
                    self.assertEqual(p.fixes, [])
                else:
                    self.assertEqual(tls.products[p.id].kind, "product")
                    self.assertEqual(p.name, tls.products[p.id].name)

    def test_prod_fixes_join_the_tlsscan_products(self):
        """annotate() and the reports' fix numbering see the prod-* fixes."""
        for pid in PROD_PRODUCTS:
            with self.subTest(pid):
                sel = self.kb.select(pid, 9443)
                f = Finding("prod-tryit" if pid == "wso2-apim" else "prod-sensitive-query",
                            Severity.MUST, "t")
                annotate([f], self.kb.tls, sel)
                self.assertTrue(f.product_fixes)
                self.assertTrue(all(fx.product_id == pid for fx in f.product_fixes))

    def test_every_prod_finding_a_product_measures_has_a_fix(self):
        for pid in PROD_PRODUCTS:
            with self.subTest(pid):
                self.assertEqual(self.kb.prod_coverage_gaps(pid), set())

    def test_checks_are_complete_and_cite_their_own_vendor_page(self):
        hosts = {"wso2-apim": "https://apim.docs.wso2.com/", "wso2-is": "https://is.docs.wso2.com/"}
        for pid in PROD_PRODUCTS:
            checks = self.kb.prod_checks(pid)
            self.assertEqual(len({c.id for c in checks}), len(checks))
            sections = [c.section for c in checks]
            self.assertEqual(sections, sorted(sections, key=PROD_SECTIONS.index))
            self.assertEqual(set(sections), set(PROD_SECTIONS))
            for c in checks:
                with self.subTest(pid=pid, check=c.id):
                    self.assertTrue(c.source.startswith(hosts[pid]), c.source)
                    self.assertTrue(c.verified_by or c.manual)
                    if c.vm or c.k8s:
                        self.assertTrue(c.manual)

    def test_product_specific_checks(self):
        apim = {c.id: c for c in self.kb.prod_checks("wso2-apim")}
        is_ = {c.id: c for c in self.kb.prod_checks("wso2-is")}
        self.assertEqual(apim["strong-tls"].component, "management")
        self.assertEqual(apim["passthru-ciphers"].component, "gateway")
        self.assertIn("tryit", apim)
        self.assertNotIn("tryit", is_)
        self.assertNotIn("dh-key-size", is_)  # disabled: not in IS's guidelines
        self.assertIn("dh-key-size", apim)
        self.assertIn("sensitive-query", is_)
        # The override changed the source and kept the shared text
        self.assertEqual(is_["ssh"].manual, apim["ssh"].manual)
        self.assertNotEqual(is_["ssh"].source, apim["ssh"].source)

    def test_update_level_command_never_prints_the_whole_file(self):
        """updates/config.json also holds the update tool's access tokens."""
        c = next(c for c in self.kb.prod_checks("wso2-apim") if c.id == "security-updates")
        self.assertIn("grep '\"update-level\"'", c.vm)
        self.assertNotIn("cat ", c.vm)

    def test_applies_if_says_when_the_check_applies(self):
        # The template prints "Applies only if <applies_if>": a negative condition
        # there would turn the advice upside down.
        for pid in PROD_PRODUCTS:
            for c in self.kb.prod_checks(pid):
                if c.applies_if:
                    with self.subTest(c.id):
                        text = f" {c.applies_if.lower()} "
                        for word in (" no ", " not ", " neither ", " nor ", " without "):
                            self.assertNotIn(word, text)

    def test_profiles(self):
        apim = self.kb.prod_profile("wso2-apim")
        is_ = self.kb.prod_profile("wso2-is")
        self.assertEqual(apim.base_port, 9443)
        self.assertEqual({p.port for p in apim.ports_with("tls")}, {9443, 8243})
        self.assertEqual({p.port: p.severity for p in apim.ports_with("plain-http")},
                         {9763: "red", 8280: "red"})
        self.assertIn("/services/", {p.path for p in apim.paths_with("admin")})
        self.assertEqual({p.path for p in apim.paths_with("portal")},
                         {"/publisher/", "/admin/", "/devportal/"})
        self.assertEqual({p.path for p in is_.paths_with("portal")}, {"/console", "/myaccount"})
        self.assertIn("/console", {p.path for p in is_.paths_with("admin")})
        self.assertFalse(apim.frame_ancestors_none_breaks)
        self.assertTrue(is_.frame_ancestors_none_breaks)
        self.assertEqual(apim.credentials_probe.path, "/api/am/admin/v4/settings")
        self.assertEqual(is_.credentials_probe.path, "/scim2/Me")
        for profile in (apim, is_):
            subjects = [dict(c.subject) for c in profile.default_certs if c.subject]
            self.assertIn({"CN": "localhost", "O": "WSO2", "OU": "WSO2"}, subjects)
            self.assertTrue(any(c.sha256 for c in profile.default_certs))
            for c in profile.default_certs:
                self.assertTrue(all(len(f) == 64 for f in c.sha256))
        self.assertEqual((apim.config_rules, is_.config_rules), ("wso2-apim", "wso2-is"))
        self.assertIsNone(self.kb.prod_profile("nginx"))

    def test_probe_paths_carry_no_parameters(self):
        for pid in PROD_PRODUCTS:
            profile = self.kb.prod_profile(pid)
            for path in [p.path for p in profile.paths] + [profile.credentials_probe.path]:
                self.assertTrue(path.startswith("/"))
                self.assertNotIn("?", path)


class ProdLoaderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name) / "prodscan"
        self.tls_dir = Path(self.tmp.name) / "tlsscan"
        self.dir.mkdir()
        self.tls_dir.mkdir()
        for pid, rest in TLS_PRODUCTS.items():
            write(self.tls_dir, f"{pid}.toml", f'[product]\nid = "{pid}"\n{rest}')

    def tearDown(self):
        self.tmp.cleanup()

    def load(self):
        return ProdKB.load(dirs=[self.dir], tls=KnowledgeBase.load(dirs=[self.tls_dir]))

    def errors(self) -> str:
        return "\n".join(self.load().errors)

    def test_inheritance_override_and_disable(self):
        write(self.dir, "base.toml", BASE)
        write(self.dir, "child.toml", CHILD)
        kb = self.load()
        self.assertEqual(kb.errors, [])
        checks = {c.id: c for c in kb.prod_checks("child")}
        self.assertEqual(list(checks), ["keystores", "gateway-tls", "failover"])
        ks = checks["keystores"]
        self.assertEqual(ks.source, "https://example.test/child#keystores")  # overridden
        self.assertEqual(ks.title, "Change the default keystores")         # inherited
        self.assertEqual(ks.verified_by, ("prod-default-keystore",))
        self.assertEqual(ks.vm, "keytool -list ...")
        self.assertEqual(ks.product_id, "child")
        self.assertEqual(checks["gateway-tls"].component, "gateway")
        # The parent's own catalogue is unchanged
        self.assertEqual([c.id for c in kb.prod_checks("base")], ["keystores", "ssh", "failover"])

    def test_profile_merge(self):
        write(self.dir, "base.toml", BASE)
        write(self.dir, "child.toml", CHILD)
        profile = self.load().prod_profile("child")
        self.assertEqual(profile.base_port, 9443)
        self.assertEqual(profile.guidelines, ["https://example.test/guidelines",
                                              "https://example.test/child-guidelines"])
        http = profile.ports_with("plain-http")
        self.assertEqual([(p.port, p.severity, p.name) for p in http],
                         [(9763, "orange", "HTTP servlet")])  # the child's entry wins
        self.assertEqual([p.path for p in profile.paths], ["/carbon/", "/publisher/"])
        self.assertEqual([p.path for p in profile.paths_with("portal")], ["/publisher/"])
        self.assertEqual(len(profile.default_certs), 2)
        self.assertEqual(profile.default_certs[1].sha256[0][:8], "30311C84")
        self.assertEqual(profile.config_rules, "wso2-is")  # inherited

    def test_coverage_gap_for_a_measured_prod_finding(self):
        write(self.dir, "base.toml", BASE)
        write(self.dir, "child.toml", CHILD[:CHILD.index("[[fixes]]")])
        kb = self.load()
        self.assertEqual(kb.errors, [])
        self.assertEqual(kb.prod_coverage_gaps("child"), {"prod-default-keystore"})
        self.assertEqual(kb.tls.coverage_gaps("child") & PROD_FINDING_IDS, set())

    def test_coverage_follows_the_chain_reports_use(self):
        """Fixes reach a report along tlsscan's extends, not prodscan's: a prodscan file
        that extends another product inherits its checks but not its fixes."""
        write(self.tls_dir, "mine.toml", '[product]\nid = "mine"\nname = "Mine"\nextends = ["x"]\n')
        write(self.dir, "base.toml", BASE)
        write(self.dir, "child.toml", CHILD)
        write(self.dir, "mine.toml", '[product]\nid = "mine"\nextends = ["child"]\n')
        kb = self.load()
        self.assertEqual(kb.errors, [])
        self.assertIn("keystores", {c.id for c in kb.prod_checks("mine")})
        sel = kb.select("mine", 9443)
        self.assertEqual(kb.tls.fixes_for(sel, "prod-default-keystore"), [])
        self.assertEqual(kb.prod_coverage_gaps("mine"), {"prod-default-keystore"})
        # Once tlsscan's product extends the one holding the fix, reports show it
        write(self.tls_dir, "mine.toml", '[product]\nid = "mine"\nname = "Mine"\nextends = ["child"]\n')
        kb = self.load()
        sel = kb.select("mine", 9443)
        self.assertEqual([fx.id for fx in kb.tls.fixes_for(sel, "prod-default-keystore")],
                         ["child-keystores"])
        self.assertEqual(kb.prod_coverage_gaps("mine"), set())

    def test_name_and_components_come_from_tlsscan(self):
        write(self.dir, "base.toml", BASE)
        write(self.dir, "child.toml", CHILD)
        kb = self.load()
        child = kb.products["child"]
        self.assertEqual(child.name, "Child product")
        self.assertEqual([c.id for c in child.components], ["gateway"])
        fx = kb.tls.products["child"].fixes[-1]
        self.assertEqual((fx.id, fx.product_name), ("child-keystores", "Child product"))

    def test_product_must_be_a_tlsscan_product(self):
        write(self.dir, "y.toml", """
            [product]
            id = "chlid"

            [[components]]
            id = "gateway"
            """)
        errors = self.errors()
        self.assertIn("'chlid' is not a product of tlsscan's knowledge base (did you mean "
                      "'child'?)", errors)
        self.assertIn("unknown table 'components' (product details belong in tlsscan's", errors)

    def test_a_stack_has_a_name_and_no_fixes(self):
        write(self.dir, "s.toml", """
            [product]
            id = "s"
            kind = "stack"

            [[fixes]]
            id = "f"
            findings = ["prod-tryit"]
            title = "T"
            steps = "S"
            source = "https://example.test/s"
            """)
        self.assertIn("'name' is required for a stack", self.errors())
        write(self.dir, "s.toml", """
            [product]
            id = "s"
            kind = "stack"
            name = "S"

            [[fixes]]
            id = "f"
            findings = ["prod-tryit"]
            title = "T"
            steps = "S"
            source = "https://example.test/s"
            """)
        self.assertIn("a stack holds no [[fixes]]", self.errors())

    def test_a_fix_id_tlsscan_has_is_refused(self):
        (self.tls_dir / "x.toml").write_text(textwrap.dedent("""
            [product]
            id = "x"
            name = "X"

            [[fixes]]
            id = "f"
            findings = ["cbc"]
            title = "T"
            steps = "S"
            source = "https://example.test/x"
            """), encoding="utf-8")
        write(self.dir, "x.toml", """
            [product]
            id = "x"

            [[fixes]]
            id = "f"
            findings = ["prod-tryit"]
            title = "T"
            steps = "S"
            source = "https://example.test/x"
            """)
        kb = self.load()
        self.assertIn("fixes (f): tlsscan's knowledge base already has a fix of this id",
                      "\n".join(kb.errors))
        self.assertEqual([fx.id for fx in kb.tls.products["x"].fixes], ["f"])

    def test_incomplete_and_inconsistent_checks(self):
        write(self.dir, "base.toml", BASE)
        write(self.dir, "x.toml", """
            [product]
            id = "x"
            name = "X"
            extends = ["base"]

            [[prod_checks]]
            id = "nothing"
            section = "runtime"
            title = "Nothing verifies it"
            source = "https://example.test/x"

            [[prod_checks]]
            id = "commands"
            section = "os"
            title = "Commands without a manual part"
            source = "https://example.test/x"
            verified_by = ["cbc"]
            vm = "ps"

            [[prod_checks]]
            id = "no-title"
            section = "runtime"
            source = "https://example.test/x"
            manual = "Do it."

            [[prod_checks]]
            id = "ghost"
            disabled = true

            [[prod_checks]]
            id = "typo"
            section = "kernel"
            title = "Typo"
            source = "docs page"
            verified_by = ["prod-default-keystor", "cbc", "cbc"]
            component = "api"
            colour = "blue"
            """)
        errors = self.errors()
        for expected in ("(nothing): give 'verified_by', 'manual' or both",
                         "(commands): 'vm' and 'k8s' are commands for the manual part",
                         "(no-title): 'title' is required",
                         "(ghost): disables a check that no file it extends defines",
                         "'section' must be one of runtime, os, network",
                         "did you mean 'prod-default-keystore'",
                         "lists a finding id twice",
                         "component 'api' is not one of the product's",
                         "unknown key 'colour'",
                         "must be a URL to the guideline"):
            self.assertIn(expected, errors)

    def test_disabled_entry_takes_only_id(self):
        write(self.dir, "base.toml", BASE)
        write(self.dir, "x.toml", """
            [product]
            id = "x"
            name = "X"
            extends = ["base"]

            [[prod_checks]]
            id = "ssh"
            disabled = true
            title = "Half disabled"
            """)
        self.assertIn("a disabled check takes only 'id' and 'notes'", self.errors())

    def test_checks_need_a_profile_with_base_port_and_tls_port(self):
        write(self.dir, "a.toml", """
            [product]
            id = "a"
            name = "A"

            [[prod_checks]]
            id = "c"
            section = "os"
            title = "C"
            source = "https://example.test/a"
            manual = "Do it."
            """)
        write(self.dir, "b.toml", """
            [product]
            id = "b"
            name = "B"

            [prod_setup]
            guidelines = ["https://example.test/b"]

            [[prod_checks]]
            id = "c"
            section = "os"
            title = "C"
            source = "https://example.test/b"
            manual = "Do it."
            """)
        write(self.dir, "c.toml", """
            [product]
            id = "c"
            name = "C"

            [prod_setup]
            base_port = 443

            [[prod_checks]]
            id = "c"
            section = "os"
            title = "C"
            source = "https://example.test/c"
            manual = "Do it."
            """)
        errors = self.errors()
        self.assertIn("a.toml: has prod checks but no [prod_setup]", errors)
        self.assertIn("b.toml: [prod_setup] needs 'base_port'", errors)
        self.assertIn("c.toml: [prod_setup] lists no port with role \"tls\"", errors)

    def test_profile_entries_are_validated(self):
        write(self.dir, "x.toml", """
            [product]
            id = "x"
            name = "X"

            [prod_setup]
            base_port = 70000
            guidelines = ["not a url"]
            frame_ancestors_none_breaks = "yes"
            config_rules = "wso2-esb"
            colour = "blue"

            [[prod_setup.ports]]
            port = 9443
            role = "https"
            name = "HTTPS"
            source = "https://example.test/p"

            [[prod_setup.ports]]
            port = 9763
            role = "plain-http"
            name = "HTTP"
            severity = "yellow"
            source = "https://example.test/p"

            [[prod_setup.paths]]
            path = "/carbon/?x=1"
            roles = ["admin"]
            name = "Console"
            source = "https://example.test/p"

            [[prod_setup.paths]]
            path = "/console"
            roles = ["admin", "dashboard"]
            name = "Console"
            source = "https://example.test/p"

            [prod_setup.default_cert]
            subject = { CN = "localhost", EMAIL = "x@example.test" }
            sha256 = ["not hex"]
            source = "https://example.test/p"

            [prod_setup.credentials_probe]
            path = "/scim2/Me"
            username = "ad:min"
            password = ""
            source = "https://example.test/p"
            """)
        errors = self.errors()
        for expected in ("'base_port' must be a port number",
                         "'guidelines' must be a list of URLs",
                         "'frame_ancestors_none_breaks' must be true or false",
                         "'config_rules' must be one of wso2-apim, wso2-is",
                         "[prod_setup]: unknown key 'colour'",
                         "'role' must be one of tls, plain-http, internal",
                         "'severity' must be \"red\" or \"orange\"",
                         "'path' must start with '/' and have no query string",
                         "'roles' must be a list of one or more of admin, portal",
                         "'subject' must be a table of name attributes",
                         "'sha256' must be a list of SHA-256 fingerprints",
                         "'username' must be the product's published default, without ':'",
                         "'password' must be the product's published default"):
            self.assertIn(expected, errors)

    def test_fixes_may_name_prod_findings(self):
        write(self.dir, "x.toml", """
            [product]
            id = "x"
            name = "X"

            [[fixes]]
            id = "f"
            findings = ["prod-tryit", "prod-tryyt", "cbc"]
            title = "T"
            steps = "S"
            source = "https://example.test/x"
            """)
        errors = self.errors()
        self.assertNotIn("unknown finding id 'prod-tryit'", errors)
        self.assertIn("unknown finding id 'prod-tryyt' (did you mean 'prod-tryit'?)", errors)
        # TLS findings' fixes belong in tlsscan's knowledge base
        self.assertIn("unknown finding id 'cbc'", errors)


if __name__ == "__main__":
    unittest.main()
