"""Fleet inventories (tlsscan/inventory.py): everything is checked, and every problem
listed at once, before anything is sent."""

import contextlib
import os
import socket
import tempfile
import textwrap
import time
import tomllib
import unittest
from datetime import date
from pathlib import Path
from unittest import mock

from tests.prod.test_configreview import APIM_SHIPPED
from prodscan.inventory import TEMPLATE, InventoryError, load_inventory, sections_of
from prodscan.kb import ProdKB

KB = ProdKB.load()


@contextlib.contextmanager
def no_network():
    """Fail the test on any socket or name lookup."""
    def refuse(*_a, **_kw):
        raise AssertionError("network used")
    with mock.patch.object(socket, "socket", refuse), \
            mock.patch.object(socket, "create_connection", refuse), \
            mock.patch.object(socket, "getaddrinfo", refuse):
        yield


class Dir:
    def __init__(self, test: unittest.TestCase):
        tmp = tempfile.TemporaryDirectory()
        test.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)

    def write(self, rel: str, text: str) -> Path:
        p = self.path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(text), encoding="utf-8")
        return p


def load(d: Dir, text: str, **kw):
    path = d.write("fleet.toml", text)
    with no_network():
        return load_inventory(path, KB, **kw)


def problems(d: Dir, text: str) -> list[str]:
    with no_network(), self_raises() as cm:
        load_inventory(d.write("fleet.toml", text), KB)
    return cm.exception.errors


@contextlib.contextmanager
def self_raises():
    class CM:
        exception = None
    cm = CM()
    try:
        yield cm
    except InventoryError as e:
        cm.exception = e
    else:
        raise AssertionError("InventoryError not raised")


class TemplateTests(unittest.TestCase):
    def test_template_is_a_valid_inventory(self):
        d = Dir(self)
        tomllib.loads(TEMPLATE)
        inv = load(d, TEMPLATE)
        self.assertEqual([s.name for s in inv.systems], ["apim-prod", "is-staging"])
        apim, is_ = inv.systems
        self.assertEqual([t.report for t in apim.targets],
                         ["apim-prod-management", "apim-prod-gateway"])
        self.assertLessEqual({"prodsetup", "certs", "ciphers"}, apim.sections)
        self.assertEqual(is_.sections, {"prodsetup", "certs"})
        self.assertEqual(inv.runs_dir, d.path / "reports")


class ValidationTests(unittest.TestCase):
    def test_every_problem_is_listed_at_once(self):
        d = Dir(self)
        errors = problems(d, """
            [defaults]
            report_dir = "reports"
            formats = ["html"]
            timout = 5
            api_token = "x"

            [[systems]]
            name = "a"
            product = "wso2-apimm"
            targets = ["https://a.test"]

            [[systems]]
            name = "a"
            targets = ["ftp://b.test", { url = "https://b.test", component = "gateway" }]

            [[systems]]
            name = "c"
            product = "wso2-apim"
            config = "missing/deployment.toml"
            password = "x"
            targets = [{ url = "https://c.test:9443", component = "nope" }]

            [[systems]]
            name = "d"
            product = "wso2-is"
            report = "../d"
            targets = ["https://d.test"]
            """)
        text = "\n".join(errors)
        for expected in ("'report_dir' must end with /{date}",
                         "needs \"json\" in 'formats'",
                         "unknown key 'timout' (did you mean timeout?)",
                         "'api_token': an inventory holds no secrets",
                         "unknown product 'wso2-apimm': products with a production checklist "
                         "are wso2-apim, wso2-is (did you mean wso2-apim?)",
                         "systems[1] (a): 'product' is required (wso2-apim, wso2-is)",
                         "system 'a' is defined twice",
                         "ftp",
                         "config: ",
                         "'password': an inventory holds no secrets",
                         "nope",
                         "'report' must be a relative path"):
            self.assertIn(expected, text)
        self.assertNotIn("secret value", text)

    def test_every_system_needs_a_product_and_https(self):
        d = Dir(self)
        errors = "\n".join(problems(d, """
            [[systems]]
            name = "a"
            outside = true
            targets = ["https://a.test"]

            [[systems]]
            name = "b"
            product = "wso2-apim"
            tests = ["all", "prod-setup"]
            targets = ["imaps://b.test"]

            [[systems]]
            name = "c"
            product = "nginx"
            targets = ["https://c.test"]
            """))
        self.assertIn("systems[0] (a): 'product' is required (wso2-apim, wso2-is)", errors)
        self.assertIn("systems[1] (b): 'tests': prod-setup is not a test to list", errors)
        self.assertIn("systems[1] (b) targets[0]: imaps:// does not carry HTTP", errors)
        # A product of tlsscan's knowledge base, but with no production checklist
        self.assertIn("systems[2] (c): unknown product 'nginx': products with a production "
                      "checklist are", errors)

    def test_report_paths_must_not_collide(self):
        d = Dir(self)
        errors = "\n".join(problems(d, """
            [defaults]
            tests = ["certs"]

            [[systems]]
            name = "a"
            product = "wso2-is"
            report = "same"
            targets = ["https://a.test"]

            [[systems]]
            name = "b"
            product = "wso2-is"
            report = "SAME"
            targets = ["https://b.test"]

            [[systems]]
            name = "summary"
            product = "wso2-is"
            targets = ["https://c.test"]
            """))
        self.assertIn("is also the report of a https://a.test", errors)
        self.assertIn("would replace the run's own summary.json", errors)

    def test_types_are_checked(self):
        d = Dir(self)
        errors = "\n".join(problems(d, """
            [defaults]
            parallel = true
            [[systems]]
            name = "a"
            timeout = "5"
            tags = [1]
            targets = "https://a.test"
            """))
        self.assertIn("'parallel' must be an integer", errors)
        self.assertIn("'timeout' must be a number", errors)
        self.assertIn("'tags' must be a list of strings", errors)
        self.assertIn("'targets' must list at least one target", errors)

    def test_a_url_with_a_user_name_or_password_is_refused_unquoted(self):
        """The URL is shown in reports and errors: one carrying credentials is refused,
        never quoted, even when it is also invalid (a port out of range)."""
        for url in ("https://admin:S3cretPw@a.test:9443", "https://admin@a.test",
                    "https://admin:S3cretPw@a.test:99999"):
            with self.subTest(url):
                errors = problems(Dir(self), textwrap.dedent(f"""
                    [[systems]]
                    name = "a"
                    product = "wso2-is"
                    targets = ["{url}"]
                    """))
                self.assertEqual(len(errors), 1, errors)
                self.assertIn("'url': an inventory holds no secrets", errors[0])
                self.assertNotIn("S3cretPw", errors[0])
                self.assertNotIn("admin", errors[0])

    def test_unreadable_file(self):
        d = Dir(self)
        for text, expected in (("[[systems]\n", "not valid TOML"), ("", "no [[systems]]")):
            with self.subTest(expected):
                self.assertIn(expected, "\n".join(problems(d, text)))


class SettingsTests(unittest.TestCase):
    def test_defaults_paths_and_overrides(self):
        d = Dir(self)
        d.write("copies/apim/deployment.toml", APIM_SHIPPED)
        inv = load(d, """
            [defaults]
            tests = ["all"]
            timeout = 9
            deployment = "k8s"
            parallel = 3

            [[systems]]
            name = "apim"
            product = "wso2-apim"
            config = "copies/apim/deployment.toml"
            targets = [{ url = "https://h.test:9443", component = "management" },
                       { url = "https://h.test:8243", component = "gateway" },
                       { url = "https://other.test:9443" }]

            [[systems]]
            name = "site"
            product = "wso2-is"
            tests = "versions"
            timeout = 2
            workers = 2
            deployment = "vm"
            targets = ["https://www.test"]
            """)
        apim, site = inv.systems
        self.assertEqual(inv.parallel, 3)
        self.assertEqual(apim.config, str(d.path / "copies/apim/deployment.toml"))
        self.assertIsNotNone(apim.prod.config)
        self.assertEqual((apim.timeout, apim.deployment), (9.0, "k8s"))
        self.assertEqual(apim.prod.deployment, "k8s")
        self.assertEqual((site.timeout, site.deployment), (2.0, "vm"))
        # workers left out: not set, so the internal-port probes are not limited
        self.assertEqual((apim.workers, site.workers), (None, 2))
        # The probes and the certificate checks always run
        self.assertEqual(site.sections, {"versions", "certs", "prodsetup"})
        # The probes run once per host: on its first target
        self.assertIn("prodsetup", sections_of(apim, apim.targets[0]))
        self.assertNotIn("prodsetup", sections_of(apim, apim.targets[1]))
        self.assertIn("prodsetup", sections_of(apim, apim.targets[2]))
        self.assertEqual([t.report for t in apim.targets],
                         ["apim-management", "apim-gateway", "apim-target-3"])

    def test_old_config_copy_is_a_warning(self):
        d = Dir(self)
        cfg = d.write("deployment.toml", APIM_SHIPPED)
        old = time.time() - 40 * 86400
        os.utime(cfg, (old, old))
        inv = load(d, """
            [defaults]
            max_config_age_days = 30
            [[systems]]
            name = "apim"
            product = "wso2-apim"
            config = "deployment.toml"
            targets = ["https://h.test"]
            """)
        self.assertTrue(any("days old" in w for w in inv.systems[0].warnings))
        self.assertIn("days old", inv.systems[0].prod.config.notes[0])

    def test_select_by_name_and_tags(self):
        d = Dir(self)
        inv = load(d, """
            [[systems]]
            name = "a"
            product = "wso2-is"
            tags = ["prod", "eu"]
            targets = ["https://a.test"]
            [[systems]]
            name = "b"
            product = "wso2-is"
            tags = ["prod"]
            targets = ["https://b.test"]
            """)
        self.assertEqual([s.name for s in inv.select(tags=["prod"])], ["a", "b"])
        self.assertEqual([s.name for s in inv.select(tags=["prod", "eu"])], ["a"])
        self.assertEqual([s.name for s in inv.select(["b"])], ["b"])
        with self.assertRaises(InventoryError) as cm:
            inv.select(["c", "aa"])
        self.assertIn("no system 'aa' (did you mean a?)", str(cm.exception))
        with self.assertRaises(InventoryError):
            inv.select(tags=["staging"])

    def test_only_the_chosen_systems_have_their_files_read(self):
        """--select and --tag leave out systems whose files may not exist yet, but every
        system is still checked: a typo anywhere stops the run."""
        d = Dir(self)
        d.write("is.toml", 'product = "wso2-is"\n')
        text = """
            [[systems]]
            name = "apim"
            product = "wso2-apim"
            tags = ["later"]
            config = "missing/deployment.toml"
            attest = "missing/attest.toml"
            cafile = "missing/ca.pem"
            targets = ["https://apim.test"]
            [[systems]]
            name = "is"
            product = "wso2-is"
            attest = "is.toml"
            targets = ["https://is.test"]
            """
        for kw in ({"names": ["is"]}, {"names": ["is"], "tags": []}):
            inv = load(d, text, **kw)
            self.assertEqual([s.name for s in inv.chosen], ["is"])
            self.assertIsNotNone(inv.chosen[0].prod.attestations)
            self.assertIsNone(inv.systems[0].prod)   # never read
        # Chosen, or with no selection, the missing files are problems
        for kw in ({"names": ["apim"]}, {"tags": ["later"]}, {}):
            with self.subTest(kw), no_network(), self_raises() as cm:
                load_inventory(d.write("fleet.toml", text), KB, **kw)
            msg = "\n".join(cm.exception.errors)
            self.assertIn("systems[0] (apim): attest: cannot read", msg)
            self.assertIn("'cafile'", msg)
        # A system left out is still checked
        with no_network(), self_raises() as cm:
            load_inventory(d.write("fleet.toml", text.replace('tags = ["later"]',
                                                              'tagz = ["later"]')),
                           KB, names=["is"])
        self.assertIn("systems[0] (apim): unknown key 'tagz' (did you mean tags?)",
                      cm.exception.errors)

    def test_run_dir_name(self):
        from datetime import UTC, datetime
        d = Dir(self)
        inv = load(d, '[[systems]]\nname = "a"\nproduct = "wso2-is"\n'
                      'targets = ["https://a.test"]\n')
        when = datetime(2026, 12, 26, 15, 9, 0, tzinfo=UTC)
        self.assertEqual(inv.run_dir(when), d.path / "reports" / "2026-12-26T150900Z")
        self.assertEqual(date(2026, 12, 26), when.date())


if __name__ == "__main__":
    unittest.main()
