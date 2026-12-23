"""Text from the scanned server must not reach the terminal or other tools unescaped."""

import json
import unittest

from tlsscan.constants import TLS12, TLS13
from tlsscan.findings import evaluate
from tlsscan.report import render_text, to_json
from tlsscan.scanner import HttpInfo, clean_server_text, parse_response_head

from tests.test_findings import make

HOSTILE = (b"HTTP/1.1 200 OK\x1b[2J\r\n"
           b"Server: nginx\x1b]0;owned\x07\x1b[2K\x9b31m\x00\x7f\xa0\xad\\x1b\r\n"
           b"X-Powered-By: " + b"A" * 5000 + b"\r\n"
           b"Content-Type: text/html\r\n\r\nbody")


class CleanServerTextTests(unittest.TestCase):
    def test_controls_become_visible_escapes(self):
        s = clean_server_text("a\x1bb\x07c\x9bd\x00e\x7ff\xa0g\xadh")
        self.assertEqual(s, r"a\x1bb\x07c\x9bd\x00e\x7ff\xa0g\xadh")
        self.assertTrue(s.isprintable())

    def test_backslash_is_escaped_so_output_is_unambiguous(self):
        self.assertEqual(clean_server_text("\\x1b"), r"\\x1b")
        self.assertNotEqual(clean_server_text("\\x1b"), clean_server_text("\x1b"))

    def test_ordinary_values_are_unchanged(self):
        for v in ("nginx/1.25.3", "Apache", "ATS/9.2.17", "Microsoft-IIS/10.0", "café"):
            self.assertEqual(clean_server_text(v), v)

    def test_length_is_capped(self):
        s = clean_server_text("A" * 5000)
        self.assertEqual(len(s), 201)
        self.assertTrue(s.endswith("…"))
        self.assertLessEqual(len(clean_server_text("\x1b" * 5000)), 201)


class ParseResponseHeadTests(unittest.TestCase):
    def test_hostile_response_is_cleaned(self):
        info = parse_response_head(HOSTILE)
        self.assertEqual(info.code, 200)
        self.assertEqual(info.status, r"HTTP/1.1 200 OK\x1b[2J")
        headers = dict(info.headers)
        self.assertEqual(headers["Server"],
                         r"nginx\x1b]0;owned\x07\x1b[2K\x9b31m\x00\x7f\xa0\xad\\x1b")
        self.assertEqual(len(headers["X-Powered-By"]), 201)
        self.assertNotIn("Content-Type", headers)

    def test_status_code_needs_ascii_digits(self):
        # '²' passes str.isdigit() but int() rejects it: this used to crash the scan
        for status in ("HTTP/1.1 \u00b200 OK", "HTTP/1.1 5\u00b3 x", "HTTP/1.1 \u00b9"):
            self.assertIsNone(HttpInfo(status=status).code, status)
        info = parse_response_head(b"HTTP/1.1 \xb200 OK\r\nServer: x/1.0\r\n\r\n")
        self.assertIsNone(info.code)
        r = make({TLS12, TLS13}, http=info)
        findings = evaluate(r)  # must not raise
        self.assertIn("server-header", {f.id for f in findings})
        self.assertEqual(HttpInfo(status="HTTP/1.1 503 Service Unavailable").code, 503)

    def test_number_of_headers_is_capped(self):
        data = b"HTTP/1.1 200 OK\r\n" + b"X-Powered-By: x\r\n" * 1000 + b"\r\n"
        self.assertEqual(len(parse_response_head(data).headers), 16)

    def test_not_http(self):
        self.assertIsNotNone(parse_response_head(b"\x15\x03\x03\x00\x02\x02\x28").error)

    def test_reports_contain_no_control_characters(self):
        r = make({TLS12, TLS13}, http=parse_response_head(HOSTILE))
        findings = evaluate(r)
        ids = {f.id for f in findings}
        self.assertIn("server-header", ids)
        # ensure_ascii=False: otherwise json.dumps escapes control characters itself and hides a leak
        for out in (render_text(r, findings, colour=False),
                    json.dumps(to_json(r, findings), ensure_ascii=False)):
            bad = [c for c in out if not c.isprintable() and c not in "\n"]
            self.assertEqual(bad, [], repr(sorted(set(bad))))


if __name__ == "__main__":
    unittest.main()
