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
        self.assertIn("choose from versions, ciphers, pqc, http or all", err.getvalue())


if __name__ == "__main__":
    unittest.main()
