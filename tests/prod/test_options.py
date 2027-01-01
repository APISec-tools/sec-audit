"""prodscan's reports list the settings of the run and where each came from: the
command line, the inventory (the system's table, its target, or [defaults]), or the
default. A fleet system that overrides [defaults] shows it."""

import json
import unittest
from pathlib import Path

from prodscan import bulk
from prodscan.kb import ProdKB
from prodscan.run import INV_DEFAULTS, INV_SYSTEM, INV_TARGET
from tests.prod.test_bulk import T0, fake_network
from tests.prod.test_configreview import IS_SHIPPED
from tests.prod.test_inventory import Dir, load
from tests.prod.test_prod_cli import Files, Run, probes, scan_result
from tlsscan.cli import RECOMPUTE_DEFAULT, RECOMPUTE_GIVEN
from tests.test_options import options, options_block
from tlsscan.scanner import FROM_COMMAND_LINE, FROM_DEFAULT

KB = ProdKB.load()


class SingleRunTests(unittest.TestCase):
    def test_every_setting_with_where_it_came_from(self):
        run = Run("https://h.test:9443", "--product", "wso2-apim", "--outside", "--tests",
                  "certs", "--no-color", result=scan_result(), prod=probes(outside=True))
        _, out, _ = run()
        o = options(run.json)
        self.assertEqual(list(o), ["product", "tests", "outside", "port_offset",
                                   "try_default_credentials", "config", "attest", "with",
                                   "deployment", "compare", "sni", "cafile", "timeout",
                                   "workers"])
        self.assertEqual(o["product"], ("wso2-apim", FROM_COMMAND_LINE))
        self.assertEqual(o["tests"], ("certs", FROM_COMMAND_LINE))
        self.assertEqual(o["outside"], ("yes", FROM_COMMAND_LINE))
        self.assertEqual(o["port_offset"], ("0", "worked out from the scanned port"))
        self.assertEqual(o["try_default_credentials"], ("no", FROM_DEFAULT))
        self.assertEqual(o["deployment"], ("vm and k8s", FROM_DEFAULT))
        self.assertEqual(o["workers"][1], FROM_DEFAULT)
        line = options_block(out)
        self.assertIn("tests certs", line)
        self.assertIn("outside yes (command line)", line)
        self.assertNotIn("timeout", line)
        self.assertIn("<h2 id='options'>Run options</h2>", run.reports["html"])

    def test_an_offline_review_has_no_scan_settings(self):
        files = Files()
        self.addCleanup(files.close)
        run = Run("--product", "wso2-is", "--config", files.write("d.toml", IS_SHIPPED))
        run()
        o = options(run.json)
        self.assertEqual(list(o), ["product", "config", "attest", "with", "deployment",
                                   "compare"])
        self.assertEqual(o["config"][1], FROM_COMMAND_LINE)

    def test_a_recompute_keeps_the_scan_settings(self):
        files = Files()
        self.addCleanup(files.close)
        before = str(files.dir / "before.json")
        Run("https://h.test:9443", "--product", "wso2-apim", "--tests", "certs", "--json",
            before, result=scan_result(), prod=probes())()
        attest = files.write("a.toml", 'product = "wso2-apim"\n')
        run = Run("--from", before, "--attest", attest)
        run()
        o = options(run.json)
        self.assertEqual(o["tests"], ("certs", FROM_COMMAND_LINE))
        self.assertEqual(o["attest"], (attest, RECOMPUTE_GIVEN))
        self.assertEqual(o["with"], ("none", RECOMPUTE_DEFAULT))


FLEET = """
[defaults]
tests = ["all"]
timeout = 3

[[systems]]
name = "a"
product = "wso2-is"
targets = ["https://a.test:9443"]

[[systems]]
name = "b"
product = "wso2-is"
config = "deployment.toml"
tests = ["certs"]
outside = true
targets = [{ url = "https://b.test:9443", sni = "b.example" }]
"""


class FleetTests(unittest.TestCase):
    def test_a_system_that_overrides_the_defaults_shows_it(self):
        d = Dir(self)
        d.write("deployment.toml", IS_SHIPPED)
        inv = load(d, FLEET)
        with fake_network():
            fleet = bulk.run_fleet(inv, inv.systems, KB, now=T0)
        a, b = ({**options(json.loads((fleet.run_dir / s.targets[0].reports["json"])
                                      .read_text()))} for s in fleet.systems)
        self.assertEqual(a["tests"], ("all", INV_DEFAULTS))
        self.assertEqual(b["tests"], ("certs", INV_SYSTEM))
        self.assertEqual(a["timeout"], b["timeout"], ("3 s", INV_DEFAULTS))
        self.assertEqual(b["outside"], ("yes", INV_SYSTEM))
        self.assertEqual(a["outside"], ("no", FROM_DEFAULT))
        self.assertEqual(b["sni"], ("b.example", INV_TARGET))
        self.assertEqual(b["config"], (str(Path(d.path / "deployment.toml")), INV_SYSTEM))
        self.assertEqual(a["compare"], ("none: no earlier report", FROM_DEFAULT))
        self.assertEqual(a["product"], ("wso2-is", INV_SYSTEM))


if __name__ == "__main__":
    unittest.main()
