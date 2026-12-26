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

from tests.test_configreview import APIM_SHIPPED
from tlsscan.inventory import TEMPLATE, InventoryError, load_inventory, sections_of
from tlsscan.kb import KnowledgeBase

KB = KnowledgeBase.load([])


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
        self.assertEqual([s.name for s in inv.systems], ["apim-prod", "public-site"])
        apim = inv.systems[0]
        self.assertEqual([t.report for t in apim.targets],
                         ["apim-prod-management", "apim-prod-gateway"])
        self.assertIn("prod-setup", apim.tests)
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
            report = "../d"
            targets = ["https://d.test"]
            """)
        text = "\n".join(errors)
        for expected in ("'report_dir' must end with /{date}",
                         "needs \"json\" in 'formats'",
                         "unknown key 'timout' (did you mean timeout?)",
                         "'api_token': an inventory holds no secrets",
                         "unknown product 'wso2-apimm' (did you mean wso2-apim?)",
                         "system 'a' is defined twice",
                         "ftp",
                         "'component' needs the system's 'product'",
                         "config: ",
                         "'password': an inventory holds no secrets",
                         "nope",
                         "'report' must be a relative path"):
            self.assertIn(expected, text)
        self.assertNotIn("secret value", text)

    def test_prod_setup_needs_a_product_and_https(self):
        d = Dir(self)
        errors = "\n".join(problems(d, """
            [[systems]]
            name = "a"
            tests = ["prod-setup"]
            outside = true
            targets = ["https://a.test"]

            [[systems]]
            name = "b"
            product = "wso2-apim"
            tests = "prod-setup"
            targets = ["imaps://b.test"]

            [[systems]]
            name = "c"
            outside = true
            targets = ["https://c.test"]
            """))
        self.assertIn("systems[0] (a): tests = prod-setup: needs 'product'", errors)
        self.assertIn("does not carry HTTP", errors)
        self.assertIn("systems[2] (c): 'outside': only with the prod-setup test", errors)

    def test_report_paths_must_not_collide(self):
        d = Dir(self)
        errors = "\n".join(problems(d, """
            [[systems]]
            name = "a"
            report = "same"
            targets = ["https://a.test"]

            [[systems]]
            name = "b"
            report = "SAME"
            targets = ["https://b.test"]

            [[systems]]
            name = "summary"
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
            tests = ["all", "prod-setup"]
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
            tests = "versions,certs"
            timeout = 2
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
        self.assertEqual(site.sections, {"versions", "certs"})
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
            tags = ["prod", "eu"]
            targets = ["https://a.test"]
            [[systems]]
            name = "b"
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

    def test_run_dir_name(self):
        from datetime import UTC, datetime
        d = Dir(self)
        inv = load(d, '[[systems]]\nname = "a"\ntargets = ["https://a.test"]\n')
        when = datetime(2026, 12, 26, 15, 9, 0, tzinfo=UTC)
        self.assertEqual(inv.run_dir(when), d.path / "reports" / "2026-12-26T150900Z")
        self.assertEqual(date(2026, 12, 26), when.date())


if __name__ == "__main__":
    unittest.main()
