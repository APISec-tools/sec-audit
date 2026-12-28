"""The command line of prodscan: the production-setup options (--config,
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

from tests.prod.test_configreview import APIM_SHIPPED, IS_SHIPPED
from prodscan.cli import EXIT_ERROR, EXIT_MUST, EXIT_OK, main
from tlsscan.constants import TLS12
from prodscan.prodsetup import CredentialsResult, PortProbe, ProdSetupResult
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
                mock.patch("prodscan.cli.Scanner", return_value=scanner), \
                mock.patch("prodscan.run.ProdProber", prober):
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
        for fmt in ([], ["--json"]):
            with self.subTest(fmt=fmt):
                _, out, err = Run("https://h.test", "--product", "wso2-apim", "--with", crafted,
                                  "--no-color", *fmt, result=scan_result(), prod=probes())()
                self.assertIn("gw2.json (\\x1b[2J\\x1b[H)", out.replace("\\\\", "\\"))
                for text in (out, err):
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
    """A scan of a target: the probes run after tlsscan's TLS sections."""

    def setUp(self):
        self.files = Files()
        self.addCleanup(self.files.close)
        self.config = self.files.write("deployment.toml",
                                       APIM_SHIPPED.replace('[server]\n',
                                                            '[server]\noffset = 4\n', 1))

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
