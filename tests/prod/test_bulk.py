"""Fleet runs (tlsscan/bulk.py): systems run on their own, one completion report per
system, run directories that are never reused, comparison with the previous run,
and a dry run that sends nothing."""

import contextlib
import io
import json
import re
import shutil
import unittest
from datetime import UTC, date, datetime, timedelta
from unittest import mock

from tests.prod.test_configreview import APIM_HARDENED, APIM_SHIPPED
from tests.prod.test_inventory import Dir, load, no_network
from tests.prod.test_prod_cli import acceptances, probes
from prodscan import bulk
from prodscan.cli import EXIT_ERROR, EXIT_MUST, EXIT_OK, main
from tlsscan.constants import TLS12
from prodscan.inventory import load_inventory
from prodscan.kb import ProdKB
from prodscan.prodsetup import USER_AGENT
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
                 cafile=None, scheme="https", user_agent=None):
        if host == "down.test":
            raise ScanError(f"{host}:{port}: connect: <refused>")
        assert isinstance(workers, int), "the TLS tests always get a number of workers"
        assert user_agent == USER_AGENT, "tlsscan's GET / says prodscan in a fleet run too"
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
        # One completion: the same statuses and reasons in both reports
        self.assertEqual([(c["id"], c["status"], c["reason"]) for c in mgmt["prod_setup"]["checks"]],
                         [(c["id"], c["status"], c["reason"]) for c in gw["prod_setup"]["checks"]])
        # but each report calls only its own target's findings "this scan": the probes
        # ran with the management target, so the gateway's report names it
        def row(report):
            return next(m for c in report["prod_setup"]["checks"] for m in c["verified_by"]
                        if m["id"] == "prod-plain-http" and m["severity"] is not None)
        self.assertEqual((row(mgmt)["from"], row(mgmt)["this_run"]), ("this scan", True))
        self.assertEqual((row(gw)["from"], row(gw)["this_run"]),
                         ("https://apim.test:9443", True))
        page = (fleet.run_dir / "apim-gateway.html").read_text()
        self.assertNotIn("href='#finding-prod-plain-http'", page)
        self.assertIn("<code>prod-plain-http</code> <small>from https://apim.test:9443</small>",
                      page)
        self.assertIn("href='#finding-prod-plain-http'",
                      (fleet.run_dir / "apim-management.html").read_text())
        # The configuration review is reported once, with the first target
        self.assertIn("config", mgmt["sections"])
        self.assertNotIn("config", gw["sections"])
        self.assertTrue((fleet.run_dir / "apim-gateway.html").is_file())
        # The probes are told where the offset comes from
        kw = prober.return_value.run.call_args.kwargs
        # the copy sets no [server] offset: the product's default, 0
        self.assertEqual((kw["offset"], kw["offset_from"]), (0, "deployment.toml"))

    def test_the_probes_move_to_the_next_target_of_a_host_that_answers(self):
        """The probes are planned with a host's first target; when it cannot be
        reached, the next target of the host runs them, as the configuration review
        does, rather than every probe finding staying "not measured"."""
        class Scanner(FakeScanner):
            def __init__(self, host, port, **kw):
                if port == 9443:
                    raise ScanError(f"{host}:{port}: connect: timed out")
                super().__init__(host, port, **kw)
        prober = mock.Mock()
        prober.return_value.run.side_effect = lambda *a, **kw: probes()
        with mock.patch.object(bulk, "Scanner", Scanner), \
                mock.patch("prodscan.run.ProdProber", prober):
            fleet = bulk.run_fleet(self.inv, self.inv.systems[:1], KB, now=T0)
        self.assertEqual(prober.return_value.run.call_count, 1)
        gw = json.loads((fleet.run_dir / "apim-gateway.json").read_text())
        self.assertIn("prodsetup", gw["sections"])
        self.assertIn("config", gw["sections"])
        self.assertIsNotNone(gw["prod_setup"]["probes"])

    def test_a_corrupted_previous_report_does_not_lose_the_run(self):
        """The previous run's report is read back for the comparison: one that is not
        UTF-8 is an error of the comparison, and this run's reports are still written."""
        first, _ = self.run_fleet(T0, self.inv.systems[:1])
        (first.run_dir / "apim-management.json").write_bytes(b'{"findings": [], "x": "\xff"}')
        second, _ = self.run_fleet(T0 + timedelta(hours=1), self.inv.systems[:1])
        apim = second.systems[0]
        # The comparison failed, so the system is not concluded (exit 3), but its scans
        # are kept: each target has its verdict and its reports
        self.assertEqual(apim.verdict, "error")
        self.assertEqual(apim.targets[0].verdict, "red")
        self.assertTrue(any("previous report" in e and "not UTF-8" in e for e in apim.errors),
                        apim.errors)
        self.assertFalse(any("internal error" in e for e in apim.errors))
        self.assertTrue((second.run_dir / "apim-management.json").is_file())
        self.assertTrue((second.run_dir / "apim-gateway.json").is_file())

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

    def test_accepted_risks_of_a_system(self):
        """The system's attestation file accepts every red and orange finding of its
        targets: the system passes; once the acceptances expire, it fails again and the
        comparison says why."""
        first, _ = self.run_fleet(T0, self.inv.systems[:1])
        bad = {f["id"] for n in ("apim-management", "apim-gateway")
               for f in json.loads((first.run_dir / f"{n}.json").read_text())["findings"]
               if f["severity"] != "green"}
        today = date.today()
        self.d.write("attest.toml", acceptances(sorted(bad)))
        self.inv = load_inventory(self.d.path / "fleet.toml", KB)
        second, _ = self.run_fleet(T0 + timedelta(hours=1), self.inv.systems[:1])
        self.assertEqual(second.code, EXIT_OK)
        summary = json.loads((second.run_dir / "summary.json").read_text())
        accepted = summary["systems"][0]["completion"]["accepted_risk"]
        self.assertIn("admin-credentials", accepted)
        self.assertIn("accepted", bulk.render_table(second))

        self.d.write("attest.toml", acceptances(sorted(bad), given=today - timedelta(days=60),
                                                expires=today - timedelta(days=1)))
        self.inv = load_inventory(self.d.path / "fleet.toml", KB)
        third, _ = self.run_fleet(T0 + timedelta(hours=2), self.inv.systems[:1])
        self.assertEqual(third.code, EXIT_MUST)
        apim = third.systems[0]
        self.assertGreaterEqual(apim.changes()["acceptance_ended"], 1)
        report = json.loads((third.run_dir / "apim-management.json").read_text())
        change = {c["id"]: c for c in report["comparison"]["prod_checks"]}["admin-credentials"]
        self.assertEqual(change["kind"], "acceptance-ended")
        self.assertIn("expired", change["note"])
        ended = {c["id"] for c in report["comparison"]["no_longer_accepted"]}
        self.assertIn("prod-default-credentials", ended)

    def test_a_system_judges_its_check_changes_with_every_target(self):
        """The completion is the system's: new evidence on the first target (the
        review, which the first run did not have) does not hide that the plain-HTTP
        port of the other host now answers."""
        two_hosts = """
[[systems]]
name = "apim"
product = "wso2-apim"
{config}
targets = ["https://a.test:9443", "https://b.test:9443"]
"""
        def probes_for(open_on):
            def prober(host, *a, **kw):
                made = mock.Mock()
                def run(*a, **kw):
                    pr = probes()
                    pr.plain_http[0].open = host == open_on
                    return pr
                made.run.side_effect = run
                return made
            return prober

        def run(when, config, open_on):
            self.d.write("fleet.toml", two_hosts.format(config=config))
            inv = load_inventory(self.d.path / "fleet.toml", KB)
            FakeScanner.made = []
            with mock.patch.object(bulk, "Scanner", FakeScanner), \
                    mock.patch("prodscan.run.ProdProber", side_effect=probes_for(open_on)):
                return bulk.run_fleet(inv, inv.systems, KB, now=when)

        run(T0, "", None)
        second = run(T0 + timedelta(hours=1), 'config = "deployment.toml"', "b.test")
        apim = second.systems[0]
        a, b = (json.loads((second.run_dir / f"{n}.json").read_text())["comparison"]
                for n in ("apim-target-1", "apim-target-2"))
        self.assertIn("prod-plain-http", [c["id"] for c in a["new_checks"]])
        self.assertIn("prod-plain-http", [c["id"] for c in b["worse"]])
        # Both targets' reports, and the summary, call it a regression
        for cmp in (a, b):
            kinds = {c["id"]: c["kind"] for c in cmp["prod_checks"]}
            self.assertEqual(kinds["open-ports"], "regress")
        self.assertGreaterEqual(apim.changes()["regress"], 1)

    def test_a_review_that_moved_to_another_target_still_regresses(self):
        """Run N-1 reviews the configuration with target A; run N, A is down, so B
        carries the review. A secret added in plain text since is a regression of the
        system, though B's own previous report had no review."""
        two_hosts = """
[[systems]]
name = "apim"
product = "wso2-apim"
config = "deployment.toml"
targets = ["https://a.test:9443", "https://b.test:9443"]
"""
        def run(when, config, down=()):
            self.d.write("deployment.toml", config)
            self.d.write("fleet.toml", two_hosts)
            inv = load_inventory(self.d.path / "fleet.toml", KB)

            class Scanner(FakeScanner):
                def __init__(self, host, port, **kw):
                    if host in down:
                        raise ScanError(f"{host}:{port}: connect: refused")
                    super().__init__(host, port, **kw)
            with mock.patch.object(bulk, "Scanner", Scanner), \
                    mock.patch("prodscan.run.ProdProber") as prober:
                prober.return_value.run.side_effect = lambda *a, **kw: probes()
                return bulk.run_fleet(inv, inv.systems, KB, now=when)

        first = run(T0, APIM_HARDENED)
        a = json.loads((first.run_dir / "apim-target-1.json").read_text())
        self.assertIn("config", a["sections"])
        status = {c["id"]: c["status"] for c in a["prod_setup"]["checks"]}
        self.assertEqual(status["secure-vault"], "verified")
        leaked = APIM_HARDENED + '\n[custom.integration]\nclient_secret = "abc123"\n'
        second = run(T0 + timedelta(hours=1), leaked, down={"a.test"})
        b = json.loads((second.run_dir / "apim-target-2.json").read_text())
        self.assertIn("config", b["sections"])
        # B's own previous report had no review: a new check for B
        self.assertIn("prod-plaintext-secrets", [c["id"] for c in b["comparison"]["new_checks"]])
        # but the system had reviewed it: the check regressed
        kinds = {c["id"]: c["kind"] for c in b["comparison"]["prod_checks"]}
        self.assertEqual(kinds["secure-vault"], "regress")
        self.assertGreaterEqual(second.systems[0].changes()["regress"], 1)

    def shown(self, *, quiet=False, parallel=1):
        out = io.StringIO()
        with fake_network():
            bulk.run_fleet(self.inv, self.inv.systems, KB, parallel=parallel, now=T0,
                           console=bulk.FleetConsole(out, quiet=quiet))
        return out.getvalue().splitlines()

    def test_the_console_shows_each_target_its_steps_and_each_verdict(self):
        lines = self.shown()
        self.assertRegex(lines[0], r"^prodscan fleet run 2026-12-26T150000Z: 2 systems, "
                                   r"3 targets, reports in .*2026-12-26T150000Z$")
        self.assertEqual(lines[1], "apim [1/2] https://apim.test:9443 (management)")
        self.assertRegex(lines[2], r"^  done connecting +\d\.\d s$")
        self.assertEqual(lines[3], "apim [2/2] https://apim.test:8243 (gateway)")
        self.assertRegex(lines[5], r"^apim: red in \d\.\d s$")
        self.assertEqual(lines[6], "down [1/1] https://down.test:443")
        self.assertIn("down: https://down.test:443: ", lines[7])
        self.assertRegex(lines[8], r"^down: error in \d\.\d s$")

    def test_quiet_shows_one_line_per_target_and_the_verdicts(self):
        lines = self.shown(quiet=True)
        self.assertEqual([re.sub(r"\d\.\d s", "T", line) for line in lines],
                         ["apim: testing https://apim.test:9443 (management)",
                          "apim: testing https://apim.test:8243 (gateway)",
                          "apim: red in T",
                          "down: testing https://down.test:443",
                          lines[4],
                          "down: error in T"])
        self.assertIn("refused", lines[4])

    def test_systems_in_parallel_prefix_every_line(self):
        lines = self.shown(parallel=2)
        for line in lines[1:]:
            self.assertRegex(line, r"^(apim|down): ")
        apim = [line for line in lines if line.startswith("apim: ")]
        self.assertEqual(apim[0], "apim: [1/2] https://apim.test:9443 (management)")
        self.assertRegex(apim[1], r"^apim:   done connecting")
        self.assertRegex(apim[-1], r"^apim: red in ")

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
                      ["--timeout", "2"], ["--json"], ["--json", "-"], ["--html", "r.html"],
                      ["--compare", "r.json"], ["--kb-html", "kb.html"],
                      ["--attest-html", "a.html"], ["--attest-template"], ["--check-kb"],
                      ["--list-products"], ["--from", "r.json"], ["--with", "r.json"]):
            with self.subTest(extra):
                with mock.patch.object(bulk, "run_fleet",
                                       side_effect=AssertionError("the fleet ran")):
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

    def test_fleet_run_prints_its_progress_then_the_table(self):
        for quiet in (False, True):
            with self.subTest(quiet=quiet):
                with fake_network():
                    code, out, err = self.cli("--inventory", self.path, "--no-color",
                                              *(["-q"] if quiet else []))
                self.assertEqual(code, EXIT_MUST, err)  # the shipped defaults
                lines = out.splitlines()
                if quiet:
                    self.assertEqual(lines[0], "a: testing https://a.test:443")
                    self.assertRegex(lines[1], r"^a: \w+ in ")
                else:
                    self.assertTrue(lines[0].startswith("prodscan fleet run "))
                    self.assertIn("a [1/1] https://a.test:443", lines)
                self.assertIn("exit ", out.rsplit("\n\n", 1)[-1])  # the table comes last
                self.assertEqual(err, "")
                runs = list((self.d.path / "reports").iterdir())
                self.assertEqual(len(runs), 1)
                self.assertTrue((runs[0] / "summary.json").exists())
                shutil.rmtree(self.d.path / "reports")  # the next run, in the same second

    def test_bad_inventory_exits_3(self):
        bad = str(self.d.write("bad.toml", '[[systems]]\nname = "a"\n'))
        code, _, err = self.cli("--inventory", bad)
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("'targets' must list at least one target", err)


if __name__ == "__main__":
    unittest.main()
