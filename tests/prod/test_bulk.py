"""Fleet runs (tlsscan/bulk.py): systems run on their own, one completion report per
system, run directories that are never reused, comparison with the previous run,
and a dry run that sends nothing."""

import contextlib
import io
import json
import unittest
from datetime import UTC, datetime, timedelta
from unittest import mock

from tests.prod.test_configreview import APIM_SHIPPED
from tests.prod.test_inventory import Dir, load, no_network
from tests.prod.test_prod_cli import probes
from prodscan import bulk
from prodscan.cli import EXIT_ERROR, EXIT_MUST, EXIT_OK, main
from tlsscan.constants import TLS12
from prodscan.inventory import load_inventory
from prodscan.kb import ProdKB
from tlsscan.scanner import ScanError, ScanResult

KB = ProdKB.load()
T0 = datetime(2026, 12, 26, 15, 0, 0, tzinfo=UTC)

FLEET = """
[defaults]
tests = ["all"]

[[systems]]
name = "apim"
product = "wso2-apim"
tags = ["prod"]
config = "deployment.toml"
attest = "attest.toml"
targets = [{ url = "https://apim.test:9443", component = "management" },
           { url = "https://apim.test:8243", component = "gateway" }]

[[systems]]
name = "down"
product = "wso2-is"
tests = ["versions"]
targets = ["https://down.test"]
"""

ATTEST = '[checks."os-user"]\nstatus = "{status}"\nby = "ops"\ndate = 2026-12-20\n'


class FakeScanner:
    """Stands for Scanner: down.test cannot be reached, the rest speak TLS 1.2."""
    made: list = []

    def __init__(self, host, port, sni=None, timeout=5.0, workers=4, progress=None,
                 cafile=None, scheme="https"):
        if host == "down.test":
            raise ScanError(f"{host}:{port}: connect: <refused>")
        self.host, self.port, self.sni, self.ip = host, port, sni or host, "192.0.2.1"
        FakeScanner.made.append(self)

    def scan(self, sections):
        self.sections = set(sections)
        now = datetime.now(UTC)
        r = ScanResult(host=self.host, port=self.port, ip=self.ip, sni=self.sni,
                       sections=set(sections), started=now, finished=now)
        r.protocols = {TLS12: True}
        return r


@contextlib.contextmanager
def fake_network():
    FakeScanner.made = []
    prober = mock.Mock()
    prober.return_value.run.side_effect = lambda *a, **kw: probes()
    with mock.patch.object(bulk, "Scanner", FakeScanner), \
            mock.patch("prodscan.run.ProdProber", prober):
        yield prober


class FleetTests(unittest.TestCase):
    def setUp(self):
        self.d = Dir(self)
        self.d.write("deployment.toml", APIM_SHIPPED)
        self.d.write("attest.toml", ATTEST.format(status="not-done"))
        self.inv = load(self.d, FLEET)

    def run_fleet(self, when=T0, systems=None):
        with fake_network() as prober:
            fleet = bulk.run_fleet(self.inv, systems or self.inv.systems, KB, now=when)
        return fleet, prober

    def test_one_unreachable_system_does_not_stop_the_others(self):
        fleet, _ = self.run_fleet()
        self.assertEqual(fleet.code, EXIT_ERROR)  # a partial fleet never passes
        apim, down = fleet.systems
        self.assertEqual(apim.verdict, "red")
        self.assertEqual(down.verdict, "error")
        self.assertIn("refused", down.targets[0].error)
        summary = json.loads((fleet.run_dir / "summary.json").read_text())
        self.assertEqual([s["name"] for s in summary["systems"]], ["apim", "down"])
        self.assertEqual(summary["exit_code"], EXIT_ERROR)
        index = (fleet.run_dir / "index.html").read_text()
        self.assertIn("&lt;refused&gt;", index)
        self.assertNotIn("<refused>", index)
        self.assertIn("href='apim-management.json'", index)
        self.assertIn("exit 3", bulk.render_table(fleet))

    def test_a_system_gets_one_completion_report(self):
        fleet, prober = self.run_fleet(systems=self.inv.systems[:1])
        self.assertEqual(fleet.code, EXIT_MUST)
        self.assertEqual(prober.return_value.run.call_count, 1)  # once for the host
        self.assertEqual([s.port for s in FakeScanner.made], [9443, 8243])
        mgmt = json.loads((fleet.run_dir / "apim-management.json").read_text())
        gw = json.loads((fleet.run_dir / "apim-gateway.json").read_text())
        self.assertEqual(mgmt["prod_setup"]["checks"], gw["prod_setup"]["checks"])
        # The configuration review is reported once, with the first target
        self.assertIn("config", mgmt["sections"])
        self.assertNotIn("config", gw["sections"])
        self.assertTrue((fleet.run_dir / "apim-gateway.html").is_file())
        # The probes are told where the offset comes from
        kw = prober.return_value.run.call_args.kwargs
        # the copy sets no [server] offset: the product's default, 0
        self.assertEqual((kw["offset"], kw["offset_from"]), (0, "deployment.toml"))

    def test_second_run_compares_with_the_first_and_keeps_it(self):
        first, _ = self.run_fleet(T0, self.inv.systems[:1])
        kept = {p.name: p.read_bytes() for p in first.run_dir.iterdir()}
        self.d.write("attest.toml", ATTEST.format(status="done"))
        self.inv = load_inventory(self.d.path / "fleet.toml", KB)
        second, _ = self.run_fleet(T0 + timedelta(hours=1), self.inv.systems[:1])
        self.assertNotEqual(first.run_dir, second.run_dir)
        self.assertEqual({p.name: p.read_bytes() for p in first.run_dir.iterdir()}, kept)
        apim = second.systems[0]
        self.assertEqual(apim.targets[0].baseline,
                         str(first.run_dir / "apim-management.json"))
        self.assertEqual(apim.changes()["progress"], 1)  # os-user: to do -> attested
        report = json.loads((second.run_dir / "apim-management.json").read_text())
        change = {c["id"]: c for c in report["comparison"]["prod_checks"]}["os-user"]
        self.assertEqual((change["before"], change["after"]), ("to-do", "attested"))

    def test_a_run_directory_is_never_reused(self):
        self.run_fleet(T0, self.inv.systems[:1])
        with self.assertRaises(FileExistsError):
            self.run_fleet(T0, self.inv.systems[:1])

    def test_dry_run_sends_nothing(self):
        with no_network():
            text = bulk.dry_run(self.inv, self.inv.systems)
        self.assertIn("nothing is sent", text)
        self.assertIn("TLS handshake (certificate read): 8243", text)
        self.assertIn("probed once for the host, with https://apim.test:9443", text)
        self.assertNotIn("default credentials", text)  # not opted in
        self.assertFalse((self.d.path / "reports").exists())


class CliTests(unittest.TestCase):
    def setUp(self):
        self.d = Dir(self)
        self.path = str(self.d.write("fleet.toml", '[[systems]]\nname = "a"\n'
                                                   'product = "wso2-is"\n'
                                                   'targets = ["https://a.test"]\n'))

    def cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main(list(argv))
            except SystemExit as e:
                code = e.code
        return code, out.getvalue(), err.getvalue()

    def test_single_run_options_are_refused(self):
        for extra in (["https://a.test"], ["--tests", "pqc"], ["--product", "wso2-is"],
                      ["--timeout", "2"]):
            with self.subTest(extra):
                code, _, err = self.cli("--inventory", self.path, *extra)
                self.assertEqual(code, EXIT_ERROR)
                self.assertIn("cannot be given here", err)

    def test_fleet_options_need_an_inventory(self):
        code, _, err = self.cli("--dry-run")
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("only with --inventory", err)

    def test_template_and_dry_run(self):
        code, out, _ = self.cli("--inventory-template")
        self.assertEqual(code, EXIT_OK)
        self.assertIn("[[systems]]", out)
        with no_network():
            code, out, _ = self.cli("--inventory", self.path, "--dry-run")
        self.assertEqual(code, EXIT_OK)
        self.assertIn("https://a.test:443", out)

    def test_bad_inventory_exits_3(self):
        bad = str(self.d.write("bad.toml", '[[systems]]\nname = "a"\n'))
        code, _, err = self.cli("--inventory", bad)
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("'targets' must list at least one target", err)


if __name__ == "__main__":
    unittest.main()
