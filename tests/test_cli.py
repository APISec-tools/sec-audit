import argparse
import contextlib
import io
import unittest

from tlsscan.cli import TESTS, build_parser, parse_tests, sections_for
from tlsscan.scanner import SECTIONS
from tests.workdir import in_temp_dir, reports


class TestsOptionTests(unittest.TestCase):
    def test_combines_tests(self):
        self.assertEqual(parse_tests("pqc,versions"), {"pqc", "versions"})
        self.assertEqual(sections_for({"pqc", "versions"}), {"groups", "versions"})

    def test_spaces_case_and_duplicates(self):
        self.assertEqual(parse_tests(" PQC, http ,pqc"), {"pqc", "http"})
        self.assertEqual(parse_tests("pqc http"), {"pqc", "http"})

    def test_all_means_every_section(self):
        self.assertEqual(sections_for(parse_tests("all")), set(SECTIONS))
        self.assertEqual(sections_for(set(TESTS)), set(SECTIONS))

    def test_ciphers_implies_versions(self):
        self.assertEqual(sections_for({"ciphers"}), {"versions", "ciphers"})

    def test_certs_is_its_own_category(self):
        self.assertEqual(parse_tests("certs"), {"certs"})
        self.assertEqual(sections_for({"certs", "pqc"}), {"certs", "groups"})
        self.assertIn("certs", sections_for(parse_tests("all")))

    def test_unknown_test_is_rejected(self):
        with self.assertRaises(argparse.ArgumentTypeError) as cm:
            parse_tests("pqc,tls")
        self.assertIn("tls", str(cm.exception))
        with self.assertRaises(argparse.ArgumentTypeError):
            parse_tests(",")

    def test_parser_reports_bad_value(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit):
            build_parser().parse_args(["example.com", "--tests", "nope"])
        self.assertIn("choose from versions, ciphers, pqc, http, certs or all", err.getvalue())


class ExitCodeTests(unittest.TestCase):
    """0, 1 and 2 are verdicts: a usage error or a crash must exit 3, never look like one."""

    def test_usage_error_exits_3(self):
        from tlsscan.cli import EXIT_ERROR, main
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
            main(["https://example.test", "--no-such-option"])
        self.assertEqual(cm.exception.code, EXIT_ERROR)

    def run_cli(self, *argv):
        """main() with the scanner replaced: these must fail before any connection."""
        import unittest.mock

        from tlsscan.cli import main
        with contextlib.redirect_stderr(io.StringIO()) as err, \
                unittest.mock.patch("tlsscan.cli.Scanner", side_effect=AssertionError("scanned")):
            code = main(list(argv))
        return code, err.getvalue()

    def test_empty_cafile_is_refused(self):
        """--cafile "$CA_BUNDLE" with the variable unset: verifying against the system
        store instead would pass a chain the internal CA never checked."""
        from tlsscan.cli import EXIT_ERROR
        for value in ("", "  "):
            with self.subTest(repr(value)):
                code, err = self.run_cli("https://example.test", "--cafile", value)
                self.assertEqual(code, EXIT_ERROR)
                self.assertIn("tlsscan: --cafile: the path is empty", err)

    def test_invalid_host_or_sni_gives_a_message_not_a_traceback(self):
        from tlsscan.cli import EXIT_ERROR
        long_label = "a" * 64
        cases = [("https://a..b",), (f"https://{long_label}.test",),
                 ("https://localhost", "--sni", "a..b"),
                 ("https://localhost", "--sni", long_label + ".test"),
                 ("https://localhost", "--sni", "a." * 130),
                 # two trailing dots: an empty last label, not a fully qualified name
                 ("https://a..",), ("https://example.com..",),
                 ("https://localhost", "--sni", "a..")]
        for argv in cases:
            with self.subTest(argv):
                code, err = self.run_cli(*argv)
                self.assertEqual(code, EXIT_ERROR)
                self.assertNotIn("Traceback", err)
                self.assertNotIn("internal error", err)
                self.assertIn("is not a valid host name", err)
                self.assertTrue(err.startswith("tlsscan: "), err)

    def test_valid_names_still_pass(self):
        from tlsscan.target import host_name_error
        for name in ("example.com", "example.com.", "bücher.example", "a" * 63 + ".test",
                     "192.0.2.1", "2001:db8::1", "exa_mple.test"):
            self.assertIsNone(host_name_error(name), name)

    def test_unreadable_cafile_exits_3(self):
        from tlsscan.cli import EXIT_ERROR, main
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(["https://example.test", "--cafile", "/nonexistent/ca.pem"]), EXIT_ERROR)
        self.assertIn("--cafile", err.getvalue())

    def test_cafile_without_a_certificate_exits_3(self):
        """A bad --cafile must stop the scan: otherwise trust is only "unknown" and the
        verdict can be green without the chain ever being verified."""
        import ssl
        import tempfile
        from pathlib import Path

        from tests import x509_builder
        from tlsscan.cli import EXIT_ERROR, check_cafile, main
        with tempfile.TemporaryDirectory() as d:
            files = {"garbage.pem": "not a certificate\n", "empty.pem": "",
                     "ok.pem": ssl.DER_cert_to_PEM_cert(x509_builder.certificate(issuer=None))}
            for name, text in files.items():
                (Path(d) / name).write_text(text)
            for name in ("garbage.pem", "empty.pem"):
                with self.subTest(name), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(main(["https://example.test", "--cafile", str(Path(d) / name)]),
                                     EXIT_ERROR)
            self.assertIsNone(check_cafile(str(Path(d) / "ok.pem")))
            self.assertIn("not a file", check_cafile(d))

    def test_internal_error_exits_3(self):
        import unittest.mock

        from tlsscan import cli
        with unittest.mock.patch.object(cli, "_main", side_effect=ValueError("boom")), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(["https://example.test"]), cli.EXIT_ERROR)
        self.assertIn("internal error", err.getvalue())


class HelpAndSuggestionTests(unittest.TestCase):
    """No arguments shows the help; a misspelling gets a "did you mean". Every one of
    these is still a usage error: exit 3, and no connection is made."""

    def run_cli(self, *argv):
        import unittest.mock

        from tlsscan.cli import main
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                unittest.mock.patch("tlsscan.cli.Scanner", side_effect=AssertionError("scanned")):
            try:
                code = main(list(argv))
            except SystemExit as e:
                code = e.code
        return code, out.getvalue(), err.getvalue()

    def test_no_arguments_prints_the_help_not_an_error(self):
        from tlsscan.cli import EXIT_ERROR
        code, out, err = self.run_cli()
        self.assertEqual(err, "")
        self.assertTrue(out.startswith("usage: tlsscan"), out)
        for part in ("examples:", "tests (--tests, default all):", "exit codes:", "scan:",
                     "output (the reports always go to files", "Only scan servers you own"):
            self.assertIn(part, out)

        # "tlsscan $TARGET" with the variable unset in CI must not pass as green.
        self.assertEqual(code, EXIT_ERROR)

    def test_no_argv_reads_sys_argv(self):
        """main() with no list (the console script) still sees the real arguments."""
        import unittest.mock

        from tlsscan.cli import EXIT_ERROR, main
        with unittest.mock.patch("sys.argv", ["tlsscan", "https://x.test", "--jsno"]), \
                contextlib.redirect_stderr(io.StringIO()) as err, \
                self.assertRaises(SystemExit) as cm:
            main()
        self.assertEqual(cm.exception.code, EXIT_ERROR)
        self.assertIn("did you mean --json?", err.getvalue())

    def test_options_without_a_target_still_give_an_error(self):
        from tlsscan.cli import EXIT_ERROR
        code, _out, err = self.run_cli("--json")
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("a target is required, e.g. tlsscan https://example.com", err)

    def test_misspelled_options_are_suggested(self):
        from tlsscan.cli import EXIT_ERROR
        cases = {("--tset", "pqc"): "did you mean --tests?",
                 ("--jsno",): "did you mean --json?",
                 ("--nocolor=1",): "did you mean --no-color?",
                 ("--verison",): "did you mean --version?",
                 ("json",): "did you mean --json?",
                 ("pqc",): "did you mean --tests pqc?",
                 ("--jsno", "--nocolr"): "did you mean --json for --jsno, --no-color for --nocolr?",
                 ("https://y.test",): "(tlsscan scans one target per run)"}
        for extra, hint in cases.items():
            with self.subTest(extra):
                code, _, err = self.run_cli("https://x.test", *extra)
                self.assertEqual(code, EXIT_ERROR)
                self.assertIn(f"unrecognized arguments: {' '.join(extra)}", err)
                self.assertIn(hint, err)

    def test_nothing_is_suggested_without_a_close_match(self):
        _code, _, err = self.run_cli("https://x.test", "--zzzzzz")
        self.assertIn("unrecognized arguments: --zzzzzz\n", err)

    def test_test_names_and_finding_ids_get_hints(self):
        with self.assertRaises(argparse.ArgumentTypeError) as cm:
            parse_tests("cert,hsts,renegociation,zzz")
        msg = str(cm.exception)
        self.assertIn("cert (did you mean certs?)", msg)
        self.assertIn("hsts (a finding, checked by the http test)", msg)
        self.assertIn("renegociation (did you mean the finding renegotiation? It is checked "
                      "by the versions or ciphers test)", msg)
        self.assertIn(", zzz; choose from", msg)

    def test_every_finding_is_checked_by_some_test(self):
        from tlsscan.cli import tests_checking
        from tlsscan.findings import FINDING_SECTIONS
        for fid in FINDING_SECTIONS:
            self.assertTrue(tests_checking(fid), fid)
        self.assertEqual(tests_checking("hsts"), ["http"])
        self.assertEqual(tests_checking("pqc"), ["pqc"])

    def test_the_help_describes_every_test(self):
        from tlsscan.cli import TEST_HELP
        self.assertEqual(list(TEST_HELP), list(TESTS))

    def test_an_option_typed_as_the_target(self):
        from tlsscan.cli import EXIT_ERROR
        for word, hint in (("list-products", "--list-products"), ("help", "--help"),
                           ("versoin", "--version"), ("check-kb", "--check-kb")):
            with self.subTest(word):
                code, _, err = self.run_cli(word)
                self.assertEqual(code, EXIT_ERROR)
                self.assertIn(f"{word!r} is not a target", err)
                self.assertIn(f"did you mean {hint}?", err)

    def test_a_bare_host_still_gets_the_scheme_hint(self):
        for word in ("localhost", "example.com", "localhost:8443", "server"):
            with self.subTest(word):
                code, _, err = self.run_cli(word)
                self.assertEqual(code, 3)
                self.assertNotIn("is not a target", err)
                self.assertIn("give the protocol with the target", err)

    def test_misspelled_or_broken_schemes(self):
        from tlsscan.target import TargetError, parse_target
        cases = {"htps://example.com": "Did you mean https://example.com?",
                 "ldpas://ldap.test:636": "Did you mean ldaps://ldap.test:636?",
                 "https:/example.com": "did you mean https://example.com?",
                 "https//example.com": "did you mean https://example.com?",
                 "HTTPS:example.com": "did you mean https://example.com?",
                 "ldap:/ldap.test": "did you mean ldap://ldap.test?"}
        for target, hint in cases.items():
            with self.subTest(target), self.assertRaises(TargetError) as cm:
                parse_target(target)
            self.assertIn(hint, str(cm.exception))
        with self.assertRaises(TargetError) as cm:
            parse_target("zzzz://example.com")
        self.assertNotIn("Did you mean", str(cm.exception))

    def test_protocols_without_a_scheme_point_to_tls(self):
        """IRC and SIP have no scheme of their own: tls:// with the port, never a
        close but wrong scheme such as smtps:// for sips://."""
        from tlsscan.target import TargetError, parse_target
        cases = {"ircs://irc.test": "tls://irc.test:6697",
                 "sips://sip.test": "tls://sip.test:5061",
                 "SIPS://sip.test:5071": "tls://sip.test:5071",
                 "nntps://news.test": "tls://news.test:563"}
        for target, hint in cases.items():
            with self.subTest(target), self.assertRaises(TargetError) as cm:
                parse_target(target)
            self.assertIn(f"e.g. {hint}", str(cm.exception))
            self.assertNotIn("smtps", str(cm.exception))
        self.assertEqual(parse_target("tls://irc.test:6697").port, 6697)
        # nntp:// (STARTTLS) still names its implicit-TLS form.
        with self.assertRaises(TargetError) as cm:
            parse_target("nntp://news.test")
        self.assertIn("use tls://news.test:563", str(cm.exception))

    def test_misspelled_component_is_suggested(self):
        from tlsscan.kb import KBError, KnowledgeBase
        kb = KnowledgeBase.load([])
        with self.assertRaises(KBError) as cm:
            kb.select("wso2-apim:gatewya", 443)
        self.assertIn("did you mean wso2-apim:gateway?", str(cm.exception))


class ReferenceReportTests(unittest.TestCase):
    """The configuration of a third-party reference report, built by hand: that
    server belongs to a third party, so it is never scanned."""

    def result(self):
        from datetime import timedelta

        from tests import x509_builder as b
        from tests.test_findings import TLS13_SUITES, http_info, make
        from tlsscan.constants import TLS12, TLS13
        from tlsscan.scanner import CertCheck
        from tlsscan.x509 import parse_certificate
        r = make({TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: [0xC02F, 0xC030, 0xCCA8]},
                 groups={0x11EC: False, 0x001D: True, 0x0017: True, 0x0018: True,
                         0x0019: True, 0x001E: False, 0x0100: False},
                 weak_first={TLS12: 0xC02F},
                 http=http_info(hsts="max-age=31536000"))
        leaf = parse_certificate(b.certificate(key=b.spki("rsa", 2048), days=365,
                                               not_before=r.started - timedelta(days=100)))
        ca = parse_certificate(b.certificate(cn="Reference CA", san_dns=(),
                                             sig=b.SHA384_RSA, key=b.spki("rsa", 4096)))
        r.cert = CertCheck(info=leaf, trusted=True, intermediates=[ca])
        return r

    def test_findings_and_exit_code(self):
        import unittest.mock

        from tlsscan.cli import EXIT_COULD, main
        from tlsscan.findings import evaluate
        r = self.result()
        colours = {f.id: f.severity.colour for f in evaluate(r)}
        self.assertEqual({fid for fid, c in colours.items() if c != "green"},
                         {"pqc", "mozilla-intermediate"})
        for fid in ("hsts", "renegotiation", "compression", "cert-signature", "cert-key"):
            self.assertEqual(colours[fid], "green", fid)
        moz = {f.id: f for f in evaluate(r)}["mozilla-intermediate"]
        self.assertEqual(moz.evidence, ["TLS 1.3 group: secp521r1"])
        scanner = unittest.mock.Mock()
        scanner.scan.return_value = r
        with contextlib.redirect_stdout(io.StringIO()), in_temp_dir(), \
                unittest.mock.patch("tlsscan.cli.Scanner", return_value=scanner):
            self.assertEqual(main(["https://example.test", "--no-color"]), EXIT_COULD)


class OutputTests(unittest.TestCase):
    """The reports go to files; stdout shows the progress, then a summary."""

    def run_cli(self, *argv, existing=()):
        import unittest.mock

        from tlsscan.cli import main
        scanner = unittest.mock.Mock()
        scanner.scan.return_value = ReferenceReportTests().result()
        out, err = io.StringIO(), io.StringIO()
        with in_temp_dir() as d, contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err), \
                unittest.mock.patch("tlsscan.cli.Scanner", return_value=scanner) as cls:
            for name in existing:
                (d / name).write_text("earlier run")
            try:
                code = main(["https://example.test", "--no-color", *argv])
            except SystemExit as e:
                code = e.code
            self.reports, self.files = reports(d), sorted(f.name for f in d.iterdir())
        self.scanner = cls
        return code, out.getvalue(), err.getvalue()

    def test_a_bare_html_or_json_writes_only_that_report_under_its_default_name(self):
        for option, suffix in (("--html", ".html"), ("--json", ".json")):
            code, _, err = self.run_cli(option)
            self.assertEqual(len(self.files), 1, err)
            self.assertRegex(self.files[0],
                             rf"^tlsscan-example\.test-443-\d{{8}}T\d{{6}}Z\{suffix}$")

    def test_both_reports_and_a_summary_by_default(self):
        from tlsscan.cli import EXIT_COULD
        code, out, err = self.run_cli()
        self.assertEqual(code, EXIT_COULD)
        self.assertEqual(set(self.reports), {"html", "json"})
        lines = out.splitlines()
        self.assertEqual(lines[0], "tlsscan: https://example.test:443")
        self.assertRegex(lines[1], r"^  done connecting +\d\.\d s$")
        self.assertIn("Overall: COULD CHANGE", out)
        self.assertIn("(mozilla-intermediate)", out)
        self.assertNotIn("Cipher suites", out)  # the detail tables are in the reports
        self.assertRegex(out, r"\nDone in \d\.\d s\.\nReport: .*tlsscan-example\.test-443-"
                              r"\d{8}T\d{6}Z\.html\nReport: .*\.json\n$")
        self.assertEqual(err, "")
        import json
        self.assertEqual(json.loads(self.reports["json"])["verdict"], "orange")

    def test_quiet_and_named_reports(self):
        code, out, _ = self.run_cli("-q", "--html", "r.html")
        self.assertEqual(self.files, ["r.html"])
        self.assertTrue(out.startswith("tlsscan "), out[:60])  # the summary's first line
        self.assertNotIn("done ", out)
        self.assertRegex(out, r"Report: .*r\.html\n$")

    def test_a_report_on_stdout_moves_the_rest_to_stderr(self):
        import json
        _, out, err = self.run_cli("--json", "-")
        self.assertEqual(json.loads(out)["verdict"], "orange")
        self.assertEqual(self.files, [])
        self.assertIn("done connecting", err)
        self.assertIn("Overall: COULD CHANGE", err)

    def test_a_default_name_in_use_stops_before_the_scan(self):
        import unittest.mock

        from tlsscan.cli import EXIT_ERROR
        stem = "tlsscan-example.test-443-20261230T101502Z"
        with unittest.mock.patch("tlsscan.cli.default_stem", return_value=stem):
            code, _, err = self.run_cli(existing=[f"{stem}.html"])
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn(f"--html: {stem}.html exists already", err)
        self.scanner.assert_not_called()

    def test_brief_is_gone(self):
        from tlsscan.cli import EXIT_ERROR
        code, _, err = self.run_cli("--brief")
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("unrecognized arguments: --brief", err)


if __name__ == "__main__":
    unittest.main()
