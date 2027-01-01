"""The command line of prodscan: the production-setup options (--config,
--attest, --attest-template, --with, --outside, --port-offset,
--try-default-credentials), what the run prints (its progress, then a summary), the
completion report in JSON and HTML files, and the per-check --compare."""

import contextlib
import io
import json
import os
import re
import tempfile
import tomllib
import unittest
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from unittest import mock

from tests.prod.test_configreview import APIM_SHIPPED, IS_SHIPPED
from prodscan.cli import EXIT_ERROR, EXIT_MUST, EXIT_OK, main
from tlsscan.constants import TLS12
from prodscan.prodsetup import USER_AGENT, CredentialsResult, PortProbe, ProdSetupResult
from tlsscan.scanner import ScanResult

# A value no knowledge-base text contains, in keys the review flags (a plain-text
# secret, a datastore user): it must never reach a report
SECRET = "Sentinel-9f3a-value"
WITH_SECRETS = APIM_SHIPPED + f"""
[custom.integration]
client_secret = "{SECRET}"

[database.reporting_db]
url = "jdbc:postgresql://db.test:5432/rep"
username = "{SECRET}"
password = "{SECRET}"
"""


class Run:
    """main() with its output captured, in a temporary working directory (where the
    reports go by default); the scanner fails the test if it is used, unless a scan
    result is given. A bare --json becomes --json -: the JSON report on stdout, the
    progress and the summary on stderr."""

    def __init__(self, *argv, result=None, prod=None, existing=()):
        self.existing = existing  # files already in the working directory
        self.argv = []
        for i, x in enumerate(argv):
            bare = x == "--json" and (i + 1 == len(argv) or argv[i + 1].startswith("-"))
            self.argv += ["--json", "-"] if bare else [x]
        self.result, self.prod = result, prod
        self.cwd = None

    def __call__(self):
        out, err = io.StringIO(), io.StringIO()
        scanner = mock.Mock(host="h.test", ip="127.0.0.1", port=9443, sni="h.test")
        scanner.scan.side_effect = (lambda sections: self.result) if self.result \
            else AssertionError("scanned")
        prober = mock.Mock()
        prober.return_value.run.side_effect = (lambda *a, **kw: self.prod) if self.prod \
            else AssertionError("probed")
        tmp = tempfile.TemporaryDirectory()
        self.cwd = Path(tmp.name)
        here = os.getcwd()
        try:
            os.chdir(tmp.name)
            for name in self.existing:
                Path(name).write_text("earlier run")
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                    mock.patch("prodscan.cli.Scanner", return_value=scanner) as scanner_class, \
                    mock.patch("prodscan.run.ProdProber", prober):
                code = main(self.argv)
            self.reports = {f.suffix[1:]: f.read_text(encoding="utf-8")
                            for f in self.cwd.glob("prodscan-*")}
            self.written = [f.relative_to(self.cwd) for f in self.cwd.iterdir()]
        finally:
            os.chdir(here)
            tmp.cleanup()
        self.scanner, self.prober = scanner, prober
        self.scanner_class = scanner_class
        return code, out.getvalue(), err.getvalue()

    @property
    def json(self) -> dict:
        """The JSON report written under its default name."""
        return json.loads(self.reports["json"])


def scan_result(host="h.test") -> ScanResult:
    now = datetime.now(UTC)
    r = ScanResult(host=host, port=9443, ip="127.0.0.1", sni=host, sections={"versions"},
                   started=now, finished=now)
    r.protocols = {TLS12: True}
    return r


def probes(outside=False) -> ProdSetupResult:
    pr = ProdSetupResult(offset=0, offset_from="the scanned port", outside=outside,
                         paths_port=9443, scanned_port=9443)
    pr.plain_http = [PortProbe(9763, 9763, "http", "HTTP servlet transport", open=True,
                               http_status="HTTP/1.1 302 Found")]
    pr.credentials = CredentialsResult("/api/am/admin/v4/settings", "admin",
                                       status="HTTP/1.1 401", code=401)
    return pr


class Files:
    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def write(self, name, text) -> str:
        path = self.dir / name
        path.write_text(text, encoding="utf-8")
        return str(path)

    def close(self):
        self.tmp.cleanup()


class UsageTests(unittest.TestCase):
    """Wrong combinations stop before any connection, with exit 3."""

    def setUp(self):
        self.files = Files()
        self.addCleanup(self.files.close)

    def usage_error(self, argv: list[str]) -> str:
        with self.assertRaises(SystemExit) as cm, \
                contextlib.redirect_stderr(io.StringIO()) as err:
            main(argv)
        self.assertEqual(cm.exception.code, EXIT_ERROR)
        return err.getvalue()

    def test_product_is_required(self):
        for argv in (["https://h.test"], ["--config", "deployment.toml"],
                     ["--attest-template"]):
            with self.subTest(argv):
                self.assertIn("--product is required", self.usage_error(argv))

    def test_scan_options_need_a_target(self):
        for opt in (["--outside"], ["--port-offset", "4"], ["--try-default-credentials"],
                    ["--tests", "certs"], ["--sni", "h.test"]):
            with self.subTest(opt):
                err = self.usage_error(["--product", "wso2-apim", "--config", "d.toml", *opt])
                self.assertIn("only with a target", err)

    def test_prod_setup_is_not_a_test(self):
        """The probes always run: --tests picks tlsscan's TLS tests only."""
        err = self.usage_error(["https://h.test", "--product", "wso2-apim", "--tests",
                                "versions,prod-setup"])
        self.assertIn("unknown test(s) prod-setup", err)

    def test_offline_needs_an_input(self):
        self.assertIn("give a target to scan, or --config",
                      self.usage_error(["--product", "wso2-apim"]))

    def test_product_without_a_checklist(self):
        code, _, err = Run("https://h.test", "--product", "python")()
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("no production-setup checklist", err)
        self.assertIn("wso2-apim", err)

    def test_bad_attestation_stops_before_the_scan(self):
        path = self.files.write("a.toml", '[checks."no-such-check"]\nstatus = "done"\n')
        code, _, err = Run("https://h.test", "--product", "wso2-apim", "--attest", path)()
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("--attest", err)

    def test_unreadable_config_stops_before_the_scan(self):
        path = self.files.write("deployment.toml", "[server\nhostname = 1\n")
        code, _, err = Run("https://h.test", "--product", "wso2-apim", "--config", path)()
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("--config", err)
        self.assertNotIn("hostname", err)  # no file content in the message

    def test_report_of_another_host_is_refused(self):
        other = self.files.write("gw.json", json.dumps(
            {"target": {"host": "other.test", "product": {"id": "wso2-apim"}},
             "findings": []}))
        code, _, err = Run("https://h.test", "--product", "wso2-apim", "--with", other)()
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("other.test", err)

    def test_a_with_report_that_is_not_utf8_exits_3_with_a_message(self):
        bad = self.files.dir / "bad.json"
        bad.write_bytes(b'{"findings": [], "x": "\xff"}')
        code, _, err = Run("https://h.test", "--product", "wso2-apim", "--with", str(bad))()
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("--with:", err)
        self.assertIn("not UTF-8", err)
        self.assertNotIn("Traceback", err)

    def test_hand_edited_report_cannot_reach_the_terminal(self):
        """Text from a --with report is cleaned before it is printed, in errors (stderr)
        and in the report's "(from ...)" labels (stdout)."""
        other = self.files.write("gw.json", json.dumps(
            {"target": {"host": "other\x1b[2J.test", "product": {"id": "wso2-apim"}},
             "findings": []}))
        code, _, err = Run("https://h.test", "--product", "wso2-apim", "--with", other)()
        self.assertEqual(code, EXIT_ERROR)
        self.assertNotIn("\x1b", err)
        self.assertIn("other\\x1b[2J.test", err)
        crafted = self.files.write("gw2.json", json.dumps(
            {"target": {"host": "h.test", "product": {"id": "wso2-apim",
                                                  "components": ["gateway"]}},
             "started": "\x1b[2J\x1b[H", "sections": ["ciphers"],
             "findings": [{"id": "cbc", "severity": "orange"}]}))
        run = Run("https://h.test", "--product", "wso2-apim", "--with", crafted,
                  "--no-color", result=scan_result(), prod=probes())
        _, out, err = run()
        self.assertIn("gw2.json (\\x1b[2J\\x1b[H)", run.reports["json"].replace("\\\\", "\\"))
        for text in (out, err, *run.reports.values()):
            self.assertTrue(all(ch.isprintable() or ch in "\n" for ch in text))

    def test_prod_setup_needs_an_http_scheme(self):
        code, _, err = Run("imaps://h.test", "--product", "wso2-apim")()
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("does not carry HTTP", err)


class TemplateTests(unittest.TestCase):
    def test_template_parses_and_needs_no_target(self):
        code, out, _ = Run("--product", "wso2-is", "--attest-template")()
        self.assertEqual(code, EXIT_OK)
        data = tomllib.loads(out)
        self.assertEqual(data["product"], "wso2-is")
        self.assertTrue(all(c["status"] == "not-done" for c in data["checks"].values()))


class OfflineTests(unittest.TestCase):
    """--product with --config, --attest or --with, and no target: nothing is sent."""

    def setUp(self):
        self.files = Files()
        self.addCleanup(self.files.close)
        self.config = self.files.write("deployment.toml", APIM_SHIPPED)

    def test_config_review_alone(self):
        code, out, _ = Run("--product", "wso2-apim", "--config", self.config, "--json")()
        self.assertEqual(code, EXIT_MUST)  # admin/admin, H2, shipped keystore password
        data = json.loads(out)
        self.assertEqual(data["sections"], ["config"])
        self.assertEqual(data["verdict"], "red")
        self.assertNotIn("no-tls", {f["id"] for f in data["findings"]})
        prod = data["prod_setup"]
        self.assertEqual(prod["product"], "wso2-apim")
        self.assertIsNone(prod["probes"])
        self.assertEqual(prod["config"]["path"], self.config)
        statuses = {c["id"]: c["status"] for c in prod["checks"]}
        self.assertEqual(statuses["admin-credentials"], "failed")
        # Network checks are left to do, with the command that would measure them
        reason = next(c["reason"] for c in prod["checks"] if c["id"] == "hsts")
        self.assertIn("--tests", reason)

    def test_no_secret_value_in_any_output(self):
        config = self.files.write("secrets.toml", WITH_SECRETS)
        for fmt in ([], ["--json"]):  # both reports in files; the JSON one on stdout
            with self.subTest(fmt):
                run = Run("--product", "wso2-apim", "--config", config, "--no-color", *fmt)
                _, out, err = run()
                reports = [out] if fmt else [*run.reports.values()]
                self.assertTrue(reports)
                for report in reports:
                    self.assertIn("custom.integration.client_secret", report)  # the key path is
                for text in (out, err, *reports):
                    self.assertNotIn(SECRET, text)

    def test_attestations_alone_are_no_verdict(self):
        path = self.files.write("a.toml", '[checks."os-user"]\nstatus = "done"\n'
                                          'by = "ops"\ndate = 2026-12-20\n')
        run = Run("--product", "wso2-apim", "--attest", path, "--no-color")
        code, out, _ = run()
        self.assertEqual(code, EXIT_ERROR)  # nothing measured
        self.assertIn("UNKNOWN", out)
        self.assertIn("offline review", out)
        self.assertIn("checks to do", out)
        self.assertEqual(run.json["prod_setup"]["summary"]["total"]["attested"], 1)

    def test_summary_on_stdout_and_both_reports_by_default(self):
        run = Run("--product", "wso2-apim", "--config", self.config, "--no-color")
        code, out, err = run()
        self.assertEqual(code, EXIT_MUST)
        self.assertEqual(set(run.reports), {"html", "json"})  # under their default names
        self.assertIn("PRODUCTION SETUP: WSO2 API MANAGER", out)
        self.assertIn("[failed] Change the default admin credentials  (admin-credentials)", out)
        self.assertIn("[MUST] Default administrator credentials  (prod-default-credentials)", out)
        for ext in ("html", "json"):
            self.assertRegex(out, rf"Report: .*prodscan-offline-wso2-apim-\d{{8}}T\d{{6}}Z\.{ext}")
        self.assertNotIn("Kubernetes: ", out)  # the to-do details are in the reports
        checks = {c["id"]: c for c in run.json["prod_setup"]["checks"]}
        self.assertEqual(checks["admin-credentials"]["status"], "failed")
        self.assertTrue(checks["security-updates"]["k8s"])
        self.assertEqual(err, "")

    def test_naming_one_report_writes_only_that_one(self):
        for fmt, written in (("--html", {"html"}), ("--json", {"json"})):
            with self.subTest(fmt):
                run = Run("--product", "wso2-apim", "--config", self.config, fmt, "x." + fmt[2:])
                run()
                self.assertEqual(set(run.reports), set())  # no default name used
                self.assertEqual({f.suffix[1:] for f in run.written}, written)


def acceptances(findings, *, given=None, expires=None) -> str:
    """[findings.<id>] tables accepting these finding ids at red."""
    given = given or date.today()
    expires = expires or given + timedelta(days=30)
    return "".join(f'[findings."{fid}"]\nseverity = "red"\nby = "ciso"\n'
                   f'date = {given.isoformat()}\nexpires = {expires.isoformat()}\n'
                   f'reason = "accepted \\u001b[2J for the test"\nticket = "SEC-1"\n\n'
                   for fid in findings)


class AcceptedRiskTests(unittest.TestCase):
    """Findings accepted in the attestation file no longer count toward the exit code."""

    def setUp(self):
        self.files = Files()
        self.addCleanup(self.files.close)
        self.config = self.files.write("deployment.toml", APIM_SHIPPED)
        _, out, _ = Run("--product", "wso2-apim", "--config", self.config, "--json")()
        self.bad = [f["id"] for f in json.loads(out)["findings"] if f["severity"] != "green"]

    def run_with(self, text, *fmt):
        path = self.files.write("a.toml", text)
        self.run = Run("--product", "wso2-apim", "--config", self.config, "--attest", path, *fmt)
        return self.run()

    def test_accepted_findings_do_not_count(self):
        code, _, _ = self.run_with(acceptances(self.bad[1:]))
        self.assertNotEqual(code, EXIT_OK)  # one is left
        code, out, _ = self.run_with(acceptances(self.bad), "--json")
        self.assertEqual(code, EXIT_OK)
        data = json.loads(out)
        self.assertEqual(data["verdict"], "green")
        self.assertEqual(data["counts"]["accepted"], len(self.bad))
        statuses = {c["id"]: c for c in data["prod_setup"]["checks"]}
        self.assertEqual(statuses["admin-credentials"]["status"], "accepted-risk")
        self.assertIn("prod-default-credentials",
                      statuses["admin-credentials"]["accepted_findings"])
        self.assertGreater(data["prod_setup"]["summary"]["total"]["accepted-risk"], 0)

    def test_expired_acceptances_count_again(self):
        today = date.today()
        code, out, _ = self.run_with(acceptances(self.bad, given=today - timedelta(days=60),
                                                 expires=today - timedelta(days=1)),
                                     "--no-color")
        self.assertEqual(code, EXIT_MUST)
        self.assertIn("not accepted any more: the acceptance by ciso expired", out)
        ended = [c for c in self.run.json["prod_setup"]["checks"] if c["acceptance_ended"]]
        self.assertTrue(ended)

    def test_the_reason_is_cleaned(self):
        _, out, err = self.run_with(acceptances(self.bad), "--no-color")
        self.assertIn("accepted \\x1b[2J for the test",
                      self.run.reports["json"].replace("\\\\", "\\"))
        for text in (out, err, *self.run.reports.values()):
            self.assertTrue(all(ch.isprintable() or ch in "\n" for ch in text))

    def test_a_bad_acceptance_stops_before_the_scan(self):
        path = self.files.write("a.toml", '[findings.hsts]\nseverity = "red"\n')
        code, _, err = Run("https://h.test", "--product", "wso2-apim", "--attest", path)()
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("[findings.hsts]: needs by, date, expires, reason", err)

    def test_the_template_shows_how_and_still_loads(self):
        _, out, _ = Run("--product", "wso2-apim", "--attest-template")()
        self.assertIn('status = \"accepted-risk\"', out)
        self.assertIn('# [findings."prod-plain-http"]', out)
        code, _, _ = self.run_with(out)
        self.assertEqual(code, EXIT_MUST)


class ScanTests(unittest.TestCase):
    """A scan of a target: the probes run after tlsscan's TLS sections."""

    def setUp(self):
        self.files = Files()
        self.addCleanup(self.files.close)
        self.config = self.files.write("deployment.toml",
                                       APIM_SHIPPED.replace('[server]\n',
                                                            '[server]\noffset = 4\n', 1))

    def test_workers_limit_the_port_probes_only_when_given(self):
        """Not given, --workers leaves the TLS tests at 4 and lets the prober probe
        every internal port at once; given, it limits both."""
        for argv, scanner_workers, prober_workers in (((), 4, None), (("--workers", "2"), 2, 2)):
            with self.subTest(argv=argv):
                run = Run("https://h.test", "--product", "wso2-apim", *argv,
                          result=scan_result(), prod=probes())
                run()
                self.assertEqual(run.scanner_class.call_args.kwargs["workers"], scanner_workers)
                # tlsscan's GET / says prodscan too
                self.assertEqual(run.scanner_class.call_args.kwargs["user_agent"], USER_AGENT)
                self.assertEqual(run.prober.call_args.kwargs["workers"], prober_workers)

    def test_probes_get_the_options_and_the_config_offset(self):
        run = Run("https://h.test:9447", "--product", "wso2-apim:management", "--tests",
                  "versions", "--config", self.config, "--outside",
                  "--try-default-credentials", "--json", result=scan_result(),
                  prod=probes(outside=True))
        code, out, _ = run()
        self.assertEqual(code, EXIT_MUST)
        sections = run.scanner.scan.call_args.args[0]
        self.assertNotIn("prodsetup", sections)
        self.assertIn("certs", sections)
        kw = run.prober.return_value.run.call_args.kwargs
        self.assertEqual((kw["offset"], kw["offset_from"]), (4, "deployment.toml"))
        self.assertTrue(kw["outside"])
        self.assertTrue(kw["try_credentials"])
        data = json.loads(out)
        self.assertIn("prodsetup", data["sections"])
        self.assertIn("config", data["sections"])
        self.assertTrue(data["prod_setup"]["outside"])
        self.assertEqual(data["prod_setup"]["probes"]["credentials"]["accepted"], False)
        self.assertEqual(data["target"]["product"]["components"], ["management"])

    def target_run(self, *extra, config=None):
        run = Run("https://h.test", "--product", "wso2-apim", "--config", config or self.config,
                  "--no-color", *extra, result=scan_result(), prod=probes())
        return run, *run()

    def test_progress_then_the_summary_then_the_reports(self):
        run, code, out, err = self.target_run()
        self.assertEqual(code, EXIT_MUST)
        lines = out.splitlines()
        self.assertEqual(lines[0], "prodscan: WSO2 API Manager at https://h.test:443")
        self.assertRegex(lines[1], r"^  read .*deployment\.toml \(configuration copy, "
                                   r"modified \d{4}-\d\d-\d\d\)$")
        self.assertRegex(lines[2], r"^  done connecting +\d\.\d s$")
        self.assertIn("Overall: MUST CHANGE", out)
        self.assertIn("PRODUCTION SETUP: WSO2 API MANAGER", out)
        self.assertRegex(out, r"\nDone in \d\.\d s\.\nReport: .*\.html\nReport: .*\.json\n$")
        self.assertEqual(set(run.reports), {"html", "json"})
        self.assertEqual(err, "")

    def test_quiet_prints_the_summary_and_the_report_paths(self):
        _, code, out, err = self.target_run("-q")
        self.assertEqual(code, EXIT_MUST)
        self.assertRegex(out.split("\n", 1)[0], r"^prodscan \S+ \(tlsscan \S+\)  https://")
        self.assertNotIn("done connecting", out)
        self.assertNotIn("(configuration copy", out)
        self.assertIn("Overall: MUST CHANGE", out)
        self.assertEqual(len(re.findall(r"^Report: ", out, re.M)), 2)
        self.assertEqual(err, "")

    def test_a_report_on_stdout_moves_the_rest_to_stderr(self):
        run, code, out, err = self.target_run("--json")  # --json -
        self.assertEqual(code, EXIT_MUST)
        self.assertEqual(json.loads(out)["verdict"], "red")  # stdout is the JSON alone
        self.assertEqual(run.reports, {})                     # and no file is written
        self.assertIn("done connecting", err)
        self.assertIn("Overall: MUST CHANGE", err)
        self.assertNotIn("Report: ", err)

    def test_a_default_name_in_use_stops_before_the_scan(self):
        stem = "prodscan-h.test-443-20261230T101502Z"
        run = Run("https://h.test", "--product", "wso2-apim", result=scan_result(),
                  prod=probes(), existing=[f"{stem}.json"])
        with mock.patch("prodscan.cli.default_stem", return_value=stem):
            code, _, err = run()
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn(f"--json: {stem}.json exists already", err)
        self.assertEqual(run.reports, {"json": "earlier run"})  # left as it was
        run.scanner.scan.assert_not_called()
        run.prober.return_value.run.assert_not_called()

    def test_no_secret_value_in_the_progress_or_the_summary(self):
        config = self.files.write("secrets.toml", WITH_SECRETS)
        for extra in ([], ["-q"], ["--json"]):
            with self.subTest(extra):
                run, _, out, err = self.target_run(*extra, config=config)
                for text in (out, err, *run.reports.values()):
                    self.assertNotIn(SECRET, text)

    def test_port_offset_option_wins(self):
        run = Run("https://h.test:9447", "--product", "wso2-apim",
                  "--config", self.config, "--port-offset", "7", "--json",
                  result=scan_result(), prod=probes())
        run()
        kw = run.prober.return_value.run.call_args.kwargs
        self.assertEqual((kw["offset"], kw["offset_from"]), (7, "--port-offset"))

    def test_no_offset_given(self):
        run = Run("https://h.test", "--product", "wso2-apim",
                  "--json", result=scan_result(), prod=probes())
        run()
        self.assertIsNone(run.prober.return_value.run.call_args.kwargs["offset"])

    def test_with_report_counts_and_compare_shows_check_changes(self):
        first = Run("https://h.test", "--product", "wso2-apim",
                    "--json", result=scan_result(), prod=probes())
        _, out, _ = first()
        before = self.files.write("before.json", out)
        before_status = {c["id"]: c["status"] for c in json.loads(out)["prod_setup"]["checks"]}
        # the one credentials request got a 401
        self.assertEqual(before_status["admin-credentials"], "verified")

        attest = self.files.write("a.toml", '[checks."os-user"]\nstatus = "done"\n'
                                            'by = "ops"\ndate = 2026-12-20\n')
        second = Run("https://h.test", "--product", "wso2-apim",
                     "--config", self.config, "--attest", attest, "--compare", before,
                     "--with", before, "--json", result=scan_result(), prod=probes())
        _, out, _ = second()
        changes = {c["id"]: c for c in json.loads(out)["comparison"]["prod_checks"]}
        self.assertEqual((changes["os-user"]["before"], changes["os-user"]["after"],
                          changes["os-user"]["kind"]), ("to-do", "attested", "progress"))
        # deployment.toml still has admin/admin: measured, so it fails, but only through
        # the review, which the baseline did not have: no regression
        self.assertEqual((changes["admin-credentials"]["after"],
                          changes["admin-credentials"]["kind"]), ("failed", "new-evidence"))
        checks = {c["id"]: c for c in json.loads(out)["prod_setup"]["checks"]}
        sources = {m["from"] for c in checks.values() for m in c["verified_by"] if m["from"]}
        self.assertIn("this scan", sources)

    def compare_plain_http(self, first_open: bool, then_open: bool) -> tuple[dict, str]:
        """An Identity Server scanned without a configuration copy, then with one
        that leaves plain HTTP on (the shipped default), its port answering or not."""
        def is_probes(open_):
            pr = ProdSetupResult(offset=0, offset_from="the scanned port", outside=False,
                                 paths_port=9443, scanned_port=9443)
            pr.plain_http = [PortProbe(9763, 9763, "plain-http", "HTTP servlet transport",
                                       "red", open_, "accepts connections" if open_
                                       else "no answer (filtered)")]
            return pr
        first = Run("https://h.test", "--product", "wso2-is", "--json",
                    result=scan_result(), prod=is_probes(first_open))
        _, out, _ = first()
        before = self.files.write("before.json", out)
        config = self.files.write("is.toml", IS_SHIPPED)
        args = ("https://h.test", "--product", "wso2-is", "--config", config,
                "--compare", before)
        _, out, _ = Run(*args, "--json", result=scan_result(), prod=is_probes(then_open))()
        _, text, _ = Run(*args, "--no-color", result=scan_result(),
                         prod=is_probes(then_open))()
        return json.loads(out)["comparison"], text

    def test_a_firewalled_transport_the_new_review_finds_on_is_no_regression(self):
        """The port was filtered both times (a firewall): only the review, which the
        baseline did not have, says the transport is on."""
        cmp, text = self.compare_plain_http(False, False)
        self.assertIn("prod-plain-http", [c["id"] for c in cmp["new_checks"]])
        self.assertNotIn("prod-plain-http", [c["id"] for c in cmp["worse"]])
        changes = {c["id"]: c for c in cmp["prod_checks"]}
        self.assertEqual((changes["disable-http"]["before"], changes["disable-http"]["after"],
                          changes["disable-http"]["kind"]),
                         ("verified", "failed", "new-evidence"))
        self.assertNotIn("regress", [c["kind"] for c in cmp["prod_checks"]])
        self.assertIn("check new-evidence", text)
        self.assertNotIn("check regress", text)

    def test_a_transport_that_now_answers_is_a_regression(self):
        cmp, _ = self.compare_plain_http(False, True)
        self.assertIn("prod-plain-http", [c["id"] for c in cmp["worse"]])
        changes = {c["id"]: c for c in cmp["prod_checks"]}
        self.assertEqual(changes["disable-http"]["kind"], "regress")

    def test_a_login_not_tried_again_is_not_fixed(self):
        """The baseline's login with the default credentials worked; this run reviews
        a configuration that still has them, without trying the login: what the
        baseline saw was not re-checked, and the review's part is a new check."""
        accepted = probes()
        accepted.credentials = CredentialsResult("/api/am/admin/v4/settings", "admin",
                                                 status="HTTP/1.1 200", code=200)
        _, out, _ = Run("https://h.test", "--product", "wso2-apim", "--json",
                        result=scan_result(), prod=accepted)()
        self.assertIn(("prod-default-credentials", "red"),
                      {(f["id"], f["severity"]) for f in json.loads(out)["findings"]})
        before = self.files.write("before.json", out)
        not_tried = probes()
        not_tried.credentials = None
        _, out, _ = Run("https://h.test", "--product", "wso2-apim", "--config", self.config,
                        "--compare", before, "--json", result=scan_result(), prod=not_tried)()
        cmp = json.loads(out)["comparison"]
        ids = {k: [c["id"] for c in cmp[k]] for k in ("fixed", "unchanged", "not_rechecked",
                                                      "new_checks")}
        self.assertNotIn("prod-default-credentials", ids["fixed"])
        self.assertIn("prod-default-credentials", ids["not_rechecked"])
        self.assertIn("prod-default-credentials", ids["new_checks"])

    def test_compare_with_a_baseline_without_prod_setup(self):
        plain = self.files.write("plain.json", json.dumps(
            {"target": {"host": "h.test", "port": 9443}, "findings": [], "sections": []}))
        run = Run("https://h.test", "--product", "wso2-apim",
                  "--compare", plain, "--no-color", result=scan_result(), prod=probes())
        code, out, _ = run()
        self.assertIn("no production-setup report", out)

    def test_compare_warning_cleans_the_baseline_product(self):
        other = self.files.write("other.json", json.dumps(
            {"target": {"host": "h.test", "port": 9443}, "findings": [], "sections": [],
             "prod_setup": {"product": "evil\x1b[2J", "checks": []}}))
        run = Run("https://h.test", "--product", "wso2-apim",
                  "--compare", other, "--no-color", result=scan_result(), prod=probes())
        _, out, _ = run()
        self.assertIn("is for evil\\x1b[2J, not wso2-apim", out)
        self.assertNotIn("\x1b", out)

    def test_html_escapes_attestation_notes(self):
        attest = self.files.write("a.toml", '[checks."os-user"]\nstatus = "done"\n'
                                            'by = "<b>ops</b>"\ndate = 2026-12-20\n'
                                            'note = "<script>alert(1)</script>"\n')
        html_file = str(self.files.dir / "r.html")
        Run("https://h.test", "--product", "wso2-apim",
            "--attest", attest, "--html", html_file, "--no-color", result=scan_result(),
            prod=probes())()
        html = Path(html_file).read_text(encoding="utf-8")
        self.assertNotIn("<script>alert", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("class='bar'", html)


if __name__ == "__main__":
    unittest.main()
