import argparse
import contextlib
import io
import unittest

from tlsscan.cli import TESTS, build_parser, parse_tests, sections_for
from tlsscan.scanner import SECTIONS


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
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                main(["https://example.test", "--no-such-option"])
        self.assertEqual(cm.exception.code, EXIT_ERROR)

    def run_cli(self, *argv):
        """main() with the scanner replaced: these must fail before any connection."""
        from unittest import mock

        from tlsscan.cli import main
        with contextlib.redirect_stderr(io.StringIO()) as err, \
                mock.patch("tlsscan.cli.Scanner", side_effect=AssertionError("scanned")):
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
        from unittest import mock

        from tlsscan import cli
        with mock.patch.object(cli, "_main", side_effect=ValueError("boom")), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(["https://example.test"]), cli.EXIT_ERROR)
        self.assertIn("internal error", err.getvalue())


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
        from unittest import mock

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
        scanner = mock.Mock()
        scanner.scan.return_value = r
        with contextlib.redirect_stdout(io.StringIO()), \
                mock.patch("tlsscan.cli.Scanner", return_value=scanner):
            self.assertEqual(main(["https://example.test", "--no-color"]), EXIT_COULD)


if __name__ == "__main__":
    unittest.main()
