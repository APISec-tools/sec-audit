"""The production-setup options of the command line (--tests prod-setup, --config,
--attest, --attest-template, --with, --outside, --port-offset,
--try-default-credentials), the completion report in text, JSON and HTML, and the
per-check --compare."""

import contextlib
import io
import json
import tempfile
import tomllib
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest import mock

from tests.test_configreview import APIM_SHIPPED
from tlsscan.cli import EXIT_ERROR, EXIT_MUST, EXIT_OK, main
from tlsscan.constants import TLS12
from tlsscan.prodsetup import CredentialsResult, PortProbe, ProdSetupResult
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
    """main() with its output captured; the scanner fails the test if it is used,
    unless a scan result is given."""

    def __init__(self, *argv, result=None, prod=None):
        self.argv = list(argv)
        self.result, self.prod = result, prod

    def __call__(self):
        out, err = io.StringIO(), io.StringIO()
        scanner = mock.Mock(host="h.test", ip="127.0.0.1", port=9443, sni="h.test")
        scanner.scan.side_effect = (lambda sections: self.result) if self.result \
            else AssertionError("scanned")
        prober = mock.Mock()
        prober.return_value.run.side_effect = (lambda *a, **kw: self.prod) if self.prod \
            else AssertionError("probed")
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch("tlsscan.cli.Scanner", return_value=scanner), \
                mock.patch("tlsscan.runner.ProdProber", prober):
            code = main(self.argv)
        self.scanner, self.prober = scanner, prober
        return code, out.getvalue(), err.getvalue()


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

    def test_options_need_a_product(self):
        for argv in (["https://h.test", "--tests", "prod-setup"],
                     ["--config", "deployment.toml"], ["--attest-template"]):
            with self.subTest(argv), self.assertRaises(SystemExit) as cm, \
                    contextlib.redirect_stderr(io.StringIO()) as err:
                main(argv)
            self.assertEqual(cm.exception.code, EXIT_ERROR)
            self.assertIn("need --product", err.getvalue())

    def test_probe_options_need_the_test(self):
        for opt in (["--outside"], ["--port-offset", "4"], ["--try-default-credentials"]):
            with self.subTest(opt), self.assertRaises(SystemExit) as cm, \
                    contextlib.redirect_stderr(io.StringIO()) as err:
                main(["https://h.test", "--product", "wso2-apim", *opt])
            self.assertEqual(cm.exception.code, EXIT_ERROR)
            self.assertIn("only with --tests prod-setup", err.getvalue())

    def test_product_without_a_checklist(self):
        code, _, err = Run("https://h.test", "--product", "python", "--tests",
                           "prod-setup")()
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("no production-setup checklist", err)
        self.assertIn("wso2-apim", err)

    def test_bad_attestation_stops_before_the_scan(self):
        path = self.files.write("a.toml", '[checks."no-such-check"]\nstatus = "done"\n')
        code, _, err = Run("https://h.test", "--product", "wso2-apim", "--tests",
                           "prod-setup", "--attest", path)()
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
        code, _, err = Run("https://h.test", "--product", "wso2-apim", "--tests",
                           "prod-setup", "--with", other)()
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("other.test", err)

    def test_prod_setup_needs_an_http_scheme(self):
        code, _, err = Run("imaps://h.test", "--product", "wso2-apim", "--tests",
                           "prod-setup")()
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
        html_file = str(self.files.dir / "r.html")
        for fmt in (["--json"], ["--no-color"], ["--no-color", "--html", html_file]):
            with self.subTest(fmt):
                _, out, err = Run("--product", "wso2-apim", "--config", config, *fmt)()
                self.assertIn("custom.integration.client_secret", out)  # the key path is
                for text in (out, err):
                    self.assertNotIn(SECRET, text)
        html = Path(html_file).read_text(encoding="utf-8")
        self.assertNotIn(SECRET, html)
        self.assertIn("Production setup", html)

    def test_attestations_alone_are_no_verdict(self):
        path = self.files.write("a.toml", '[checks."os-user"]\nstatus = "done"\n'
                                          'by = "ops"\ndate = 2026-12-20\n')
        code, out, _ = Run("--product", "wso2-apim", "--attest", path, "--no-color")()
        self.assertEqual(code, EXIT_ERROR)  # nothing measured
        self.assertIn("UNKNOWN", out)
        self.assertIn("offline review", out)
        self.assertIn("Attested (1)", out)
        self.assertIn("To do (", out)

    def test_text_report_sections(self):
        code, out, _ = Run("--product", "wso2-apim", "--config", self.config,
                           "--no-color")()
        self.assertEqual(code, EXIT_MUST)
        self.assertIn("PRODUCTION SETUP: WSO2 API MANAGER", out)
        self.assertIn("Failed (", out)
        self.assertRegex(out, r"prod-default-credentials: red; how to fix: #\d+")
        _, brief, _ = Run("--product", "wso2-apim", "--config", self.config,
                          "--no-color", "--brief")()
        self.assertNotIn("Kubernetes: ", brief)
        self.assertIn("Kubernetes: ", out)


class ScanTests(unittest.TestCase):
    """A scan with --tests prod-setup: the probes run after the TLS sections."""

    def setUp(self):
        self.files = Files()
        self.addCleanup(self.files.close)
        self.config = self.files.write("deployment.toml",
                                       APIM_SHIPPED.replace('[server]\n',
                                                            '[server]\noffset = 4\n', 1))

    def test_probes_get_the_options_and_the_config_offset(self):
        run = Run("https://h.test:9447", "--product", "wso2-apim:management", "--tests",
                  "versions,prod-setup", "--config", self.config, "--outside",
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

    def test_port_offset_option_wins(self):
        run = Run("https://h.test:9447", "--product", "wso2-apim", "--tests", "prod-setup",
                  "--config", self.config, "--port-offset", "7", "--json",
                  result=scan_result(), prod=probes())
        run()
        kw = run.prober.return_value.run.call_args.kwargs
        self.assertEqual((kw["offset"], kw["offset_from"]), (7, "--port-offset"))

    def test_no_offset_given(self):
        run = Run("https://h.test", "--product", "wso2-apim", "--tests", "prod-setup",
                  "--json", result=scan_result(), prod=probes())
        run()
        self.assertIsNone(run.prober.return_value.run.call_args.kwargs["offset"])

    def test_with_report_counts_and_compare_shows_check_changes(self):
        first = Run("https://h.test", "--product", "wso2-apim", "--tests", "prod-setup",
                    "--json", result=scan_result(), prod=probes())
        _, out, _ = first()
        before = self.files.write("before.json", out)
        before_status = {c["id"]: c["status"] for c in json.loads(out)["prod_setup"]["checks"]}
        # the one credentials request got a 401
        self.assertEqual(before_status["admin-credentials"], "verified")

        attest = self.files.write("a.toml", '[checks."os-user"]\nstatus = "done"\n'
                                            'by = "ops"\ndate = 2026-12-20\n')
        second = Run("https://h.test", "--product", "wso2-apim", "--tests", "prod-setup",
                     "--config", self.config, "--attest", attest, "--compare", before,
                     "--with", before, "--json", result=scan_result(), prod=probes())
        _, out, _ = second()
        changes = {c["id"]: c for c in json.loads(out)["comparison"]["prod_checks"]}
        self.assertEqual((changes["os-user"]["before"], changes["os-user"]["after"],
                          changes["os-user"]["kind"]), ("to-do", "attested", "progress"))
        # deployment.toml still has admin/admin: measured, so it fails
        self.assertEqual((changes["admin-credentials"]["after"],
                          changes["admin-credentials"]["kind"]), ("failed", "regress"))
        checks = {c["id"]: c for c in json.loads(out)["prod_setup"]["checks"]}
        sources = {m["from"] for c in checks.values() for m in c["verified_by"] if m["from"]}
        self.assertIn("this scan", sources)

    def test_compare_with_a_baseline_without_prod_setup(self):
        plain = self.files.write("plain.json", json.dumps(
            {"target": {"host": "h.test", "port": 9443}, "findings": [], "sections": []}))
        run = Run("https://h.test", "--product", "wso2-apim", "--tests", "prod-setup",
                  "--compare", plain, "--no-color", result=scan_result(), prod=probes())
        code, out, _ = run()
        self.assertIn("no production-setup report", out)

    def test_html_escapes_attestation_notes(self):
        attest = self.files.write("a.toml", '[checks."os-user"]\nstatus = "done"\n'
                                            'by = "<b>ops</b>"\ndate = 2026-12-20\n'
                                            'note = "<script>alert(1)</script>"\n')
        html_file = str(self.files.dir / "r.html")
        Run("https://h.test", "--product", "wso2-apim", "--tests", "prod-setup",
            "--attest", attest, "--html", html_file, "--no-color", result=scan_result(),
            prod=probes())()
        html = Path(html_file).read_text(encoding="utf-8")
        self.assertNotIn("<script>alert", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("class='bar'", html)


if __name__ == "__main__":
    unittest.main()
