import contextlib
import io
import unittest
import unittest.mock

from tlsscan import cli
from tlsscan.target import SCHEMES, TargetError, parse_target


class ParseTargetTests(unittest.TestCase):
    def test_scheme_gives_the_default_port(self):
        for scheme, port in (("https", 443), ("ldaps", 636), ("ftps", 990), ("smtps", 465),
                             ("imaps", 993), ("pop3s", 995), ("mqtts", 8883)):
            with self.subTest(scheme):
                t = parse_target(f"{scheme}://host.example")
                self.assertEqual((t.scheme.name, t.host, t.port), (scheme, "host.example", port))

    def test_only_https_and_wss_carry_http(self):
        self.assertEqual({s.name for s in SCHEMES.values() if s.http}, {"https", "wss"})

    def test_port_path_case_and_userinfo(self):
        t = parse_target("HTTPS://User@Example.COM:8443/login?x=1")
        self.assertEqual((t.scheme.name, t.host, t.port), ("https", "example.com", 8443))
        self.assertEqual(str(t), "https://example.com:8443")

    def test_port_option_overrides(self):
        self.assertEqual(parse_target("https://example.com:8443", port=9443).port, 9443)
        self.assertEqual(parse_target("ldaps://ldap.example", port=3269).port, 3269)

    def test_ipv6(self):
        t = parse_target("https://[2001:DB8::1]:8443")
        self.assertEqual((t.host, t.port, str(t)), ("2001:db8::1", 8443, "https://[2001:db8::1]:8443"))
        for bad in ("https://[example.com]", "https://[2001:db8::1"):
            with self.subTest(bad), self.assertRaises(TargetError):
                parse_target(bad)

    def test_scheme_is_required(self):
        for bare in ("example.com", "example.com:443", "10.0.0.5"):
            with self.subTest(bare), self.assertRaises(TargetError) as cm:
                parse_target(bare)
            self.assertIn("give the protocol", str(cm.exception))
            self.assertIn("https://", str(cm.exception))

    def test_plain_http_is_a_mistake(self):
        with self.assertRaises(TargetError) as cm:
            parse_target("http://example.com")
        self.assertIn("Did you mean https://", str(cm.exception))

    def test_starttls_protocols_point_at_the_implicit_variant(self):
        cases = {"ftp": "ftps:// (port 990)", "smtp": "smtps:// (port 465)",
                 "imap": "imaps:// (port 993)", "ldap": "ldaps:// (port 636)"}
        for scheme, hint in cases.items():
            with self.subTest(scheme), self.assertRaises(TargetError) as cm:
                parse_target(f"{scheme}://host.example")
            self.assertIn("does not support yet", str(cm.exception))
            self.assertIn(hint, str(cm.exception))
        with self.assertRaises(TargetError) as cm:
            parse_target("postgres://db.example")
        self.assertNotIn("use ", str(cm.exception))

    def test_tls_scheme_needs_a_port(self):
        with self.assertRaises(TargetError) as cm:
            parse_target("tls://host.example")
        self.assertIn("port", str(cm.exception))
        self.assertEqual(parse_target("tls://host.example:5000").port, 5000)
        self.assertEqual(parse_target("tls://host.example", port=5000).port, 5000)

    def test_bad_targets(self):
        for bad in ("gopher://host", "https://", "https://:443", "https://host:99999",
                    "https://host:0", "https://host:abc"):
            with self.subTest(bad), self.assertRaises(TargetError):
                parse_target(bad)
        with self.assertRaises(TargetError):
            parse_target("https://host", port=70000)


class FakeScanner:
    """Records the sections the CLI asks for; the scan itself fails (exit 3)."""
    seen = None

    def __init__(self, host, port, **kw):
        FakeScanner.seen = {"host": host, "port": port, "scheme": kw.get("scheme")}

    def scan(self, sections):
        FakeScanner.seen["sections"] = set(sections)
        raise cli.ScanError("stop here")


class SchemeSectionsTests(unittest.TestCase):
    def run_cli(self, *argv):
        FakeScanner.seen = None
        err = io.StringIO()
        with unittest.mock.patch.object(cli, "Scanner", FakeScanner), contextlib.redirect_stderr(err), \
                contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(list(argv))
        return code, FakeScanner.seen, err.getvalue()

    def test_https_runs_the_header_check(self):
        _, seen, _ = self.run_cli("https://example.test")
        self.assertIn("http", seen["sections"])
        self.assertEqual((seen["host"], seen["port"], seen["scheme"]), ("example.test", 443, "https"))

    def test_non_http_scheme_skips_the_header_check(self):
        for argv in (["ldaps://ldap.test"], ["ftps://ftp.test", "--tests", "all"],
                     ["tls://mq.test:5000"]):
            with self.subTest(argv):
                _, seen, _ = self.run_cli(*argv)
                self.assertNotIn("http", seen["sections"])
                self.assertIn("certs", seen["sections"])

    def test_explicit_http_test_on_a_non_http_scheme_exits_3(self):
        code, seen, err = self.run_cli("ldaps://ldap.test", "--tests", "http,certs")
        self.assertEqual(code, cli.EXIT_ERROR)
        self.assertIsNone(seen)
        self.assertIn("ldaps:// (LDAP over TLS) does not carry HTTP", err)

    def test_bad_target_exits_3_before_scanning(self):
        for target in ("example.test", "http://example.test", "ftp://example.test"):
            with self.subTest(target):
                code, seen, err = self.run_cli(target)
                self.assertEqual(code, cli.EXIT_ERROR)
                self.assertIsNone(seen)
                self.assertTrue(err.startswith("tlsscan: "))

    def test_no_http_option_is_gone(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
            cli.main(["https://example.test", "--no-http"])
        self.assertEqual(cm.exception.code, cli.EXIT_ERROR)

    def test_readme_explains_skipping_the_header_check(self):
        """The readme says how to skip the header check on an HTTPS port, and does not
        mention the removed --no-http option: nobody used it."""
        from pathlib import Path

        from tlsscan.cli import parse_tests, sections_for
        from tlsscan.scanner import SECTIONS
        readme = (Path(__file__).parent.parent / "readme.md").read_text(encoding="utf-8")
        self.assertNotIn("no-http", readme)
        self.assertIn("A non-HTTP scheme skips the header check by itself", readme)
        self.assertIn("`--tests versions,ciphers,pqc,certs`", readme)
        self.assertEqual(sections_for(parse_tests("versions,ciphers,pqc,certs")),
                         set(SECTIONS) - {"http"})


class SchemeReportTests(unittest.TestCase):
    def setUp(self):
        from tests.test_findings import make
        from tlsscan.constants import TLS12
        from tlsscan.findings import evaluate
        self.r = make({TLS12})
        self.r.scheme, self.r.port = "ldaps", 636
        self.r.sections.discard("http")
        self.f = evaluate(self.r)

    def test_reports_show_the_scheme(self):
        from tlsscan.report import render_html, render_summary, to_json
        self.assertIn("ldaps://example.test:636", render_summary(self.r, self.f, colour=False))
        self.assertIn("TLS report: ldaps://example.test:636", render_html(self.r, self.f))
        target = to_json(self.r, self.f)["target"]
        self.assertEqual((target["scheme"], target["port"]), ("ldaps", 636))

    def test_compare_warns_when_the_scheme_changes(self):
        from tlsscan.compare import compare
        from tlsscan.report import to_json
        baseline = to_json(self.r, self.f)
        self.assertEqual(compare(baseline, "b.json", self.r, self.f).warnings, [])
        baseline["target"]["scheme"] = "tls"
        self.assertIn("baseline scanned tls://, this scan ldaps://",
                      compare(baseline, "b.json", self.r, self.f).warnings)
        del baseline["target"]["scheme"]  # reports from before schemes were required
        self.assertEqual(compare(baseline, "b.json", self.r, self.f).warnings, [])


if __name__ == "__main__":
    unittest.main()
