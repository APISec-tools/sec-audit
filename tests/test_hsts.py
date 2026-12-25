import json
import unittest
import unittest.mock

from tests.test_findings import STRONG12, TLS13_SUITES, by_id, http_info, make
from tlsscan import scanner
from tlsscan.constants import HSTS_MIN_AGE, MOZILLA_HSTS_MIN_AGE, TLS12, TLS13
from tlsscan.findings import Severity, evaluate, unknowns
from tlsscan.hsts import MAX_AGE_LIMIT, parse_hsts
from tlsscan.report import render_html, render_text, to_json
from tlsscan.scanner import parse_response_head, read_response_head


class ParseHstsTests(unittest.TestCase):
    def valid(self, value):
        p = parse_hsts(value)
        self.assertTrue(p.valid, (value, p.problem))
        return p

    def invalid(self, value, text=""):
        p = parse_hsts(value)
        self.assertFalse(p.valid, value)
        self.assertIn(text, p.problem)
        return p

    def test_usual_values(self):
        p = self.valid("max-age=31536000; includeSubDomains; preload")
        self.assertEqual((p.max_age, p.include_subdomains, p.preload), (31536000, True, True))
        p = self.valid("max-age=63072000")
        self.assertEqual((p.max_age, p.include_subdomains, p.preload), (63072000, False, False))

    def test_names_are_case_insensitive_and_order_does_not_matter(self):
        p = self.valid("INCLUDESUBDOMAINS;Max-Age=300")
        self.assertEqual((p.max_age, p.include_subdomains), (300, True))

    def test_quoted_value_and_whitespace(self):
        self.assertEqual(self.valid('max-age="15552000"').max_age, 15552000)
        self.assertEqual(self.valid(' max-age = 600 ;\tincludeSubDomains ').max_age, 600)
        self.assertEqual(self.valid('max-age="6\\00"').max_age, 600)  # quoted-pair

    def test_empty_directives_are_allowed(self):
        self.assertEqual(self.valid(";;max-age=1;;").max_age, 1)

    def test_unknown_directives_are_ignored(self):
        p = self.valid('max-age=10; report-uri="https://x.example/r; a"; future=token')
        self.assertEqual(p.max_age, 10)

    def test_max_age_is_required_and_must_be_digits(self):
        self.invalid("", "no max-age")
        self.invalid("includeSubDomains", "no max-age")
        for value in ("max-age", "max-age=", "max-age=-1", "max-age=1.5", "max-age=1e9",
                      'max-age=""', "max-age=٣٠٠", "max-age=３００", "max-age=²"):
            with self.subTest(value):
                self.assertFalse(parse_hsts(value).valid)

    def test_repeated_directive_makes_it_invalid(self):
        self.invalid("max-age=1; max-age=2", "more than once")
        self.invalid("max-age=1; includeSubDomains; INCLUDESUBDOMAINS", "more than once")

    def test_syntax_errors(self):
        self.invalid('max-age="300', "not closed")
        self.invalid("max-age=300 extra", "after the max-age")
        self.invalid("max-age=300, includeSubDomains", "after the max-age")
        self.invalid("=300", "directive name")
        self.invalid("max-age=300; includeSubDomains=yes", "takes no value")

    def test_huge_max_age_does_not_raise(self):
        """int() refuses strings of more than 4300 digits."""
        self.assertEqual(self.valid("max-age=" + "9" * 50000).max_age, MAX_AGE_LIMIT)
        self.assertEqual(self.valid("max-age=" + "0" * 50000 + "7").max_age, 7)

    def test_problem_text_is_clean(self):
        for value in ("max-age=1;\x1b[2J", "\x9b31m", "max-age=1 \u202e", "x" * 5000 + "=\x00"):
            with self.subTest(repr(value[:12])):
                p = parse_hsts(value)
                self.assertFalse(p.valid)
                self.assertTrue(p.problem.isprintable(), repr(p.problem))
                self.assertLess(len(p.problem), 120)


class ResponseHeadTests(unittest.TestCase):
    def test_first_header_only(self):
        h = parse_response_head(b"HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=600\r\n"
                                b"Strict-Transport-Security: max-age=0\r\n\r\n")
        self.assertEqual((h.hsts, h.hsts_policy.max_age), ("max-age=600", 600))

    def test_hsts_is_not_a_leaky_header(self):
        h = parse_response_head(b"HTTP/1.1 200 OK\r\nSTRICT-TRANSPORT-SECURITY: max-age=600\r\n"
                                b"Server: webserver\r\n\r\n")
        self.assertEqual(h.headers, [("Server", "webserver")])
        self.assertEqual(h.hsts, "max-age=600")

    def test_absent(self):
        h = parse_response_head(b"HTTP/1.1 200 OK\r\nServer: x\r\n\r\n")
        self.assertIsNone(h.hsts)
        self.assertIsNone(h.hsts_policy)

    def test_long_valid_header_is_parsed_before_it_is_cut_for_display(self):
        value = "max-age=63072000; " + "; ".join(f"ext{i}=v" for i in range(60))
        h = parse_response_head(b"HTTP/1.1 200 OK\r\nStrict-Transport-Security: "
                                + value.encode() + b"\r\n\r\n")
        self.assertTrue(h.hsts_policy.valid)
        self.assertLessEqual(len(h.hsts), 201)


def scan(hsts="max-age=63072000", status="HTTP/1.1 200 OK", host="example.test", sni=None,
         headers=()):
    r = make({TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: STRONG12}, groups={0x11EC: True},
             http=http_info(status, headers, hsts=hsts))
    r.host, r.sni = host, sni if sni is not None else host
    return r


def hsts(r):
    return by_id(evaluate(r)).get("hsts")


class HstsRuleTests(unittest.TestCase):
    def test_two_years_is_green_without_remarks(self):
        f = hsts(scan())
        self.assertEqual(f.severity, Severity.OK)
        self.assertIn("730 days", f.title)
        self.assertEqual(f.detail, "")

    def test_between_ssl_labs_and_mozilla_minimum_is_green_with_a_note(self):
        for age in (HSTS_MIN_AGE, 31536000, MOZILLA_HSTS_MIN_AGE - 1):
            with self.subTest(age):
                f = hsts(scan(f"max-age={age}"))
                self.assertEqual(f.severity, Severity.OK)
                self.assertIn(str(MOZILLA_HSTS_MIN_AGE), f.detail)

    def test_short_max_age_is_orange(self):
        for age, shown in ((HSTS_MIN_AGE - 1, "180 days"), (300, "300 seconds"), (1, "1 second")):
            with self.subTest(age):
                f = hsts(scan(f"max-age={age}"))
                self.assertEqual(f.severity, Severity.COULD)
                self.assertIn("short", f.title)
                self.assertIn(shown, f.title)

    def test_missing_invalid_and_switched_off_are_orange(self):
        cases = {None: "No HSTS header", "max-age=1; max-age=2": "invalid",
                 "includeSubDomains": "invalid", "max-age=0": "switched off"}
        for value, title in cases.items():
            with self.subTest(value):
                f = hsts(scan(value))
                self.assertEqual(f.severity, Severity.COULD)
                self.assertIn(title, f.title)
        self.assertIn("more than once", hsts(scan("max-age=1; max-age=2")).detail)

    def test_fix_is_cautious(self):
        fix = hsts(scan(None)).fix
        self.assertIn("certificate is trusted", fix)
        self.assertIn("short max-age", fix)
        self.assertIn("Leave out includeSubDomains and preload", fix)
        self.assertNotIn("max-age=63072000; includeSubDomains", fix)

    def test_error_status_mentions_success_only_headers(self):
        f = hsts(scan(None, status="HTTP/1.1 404 Not Found"))
        self.assertEqual(f.severity, Severity.COULD)
        self.assertIn("always", f.detail)
        self.assertNotIn("always", hsts(scan(None)).detail)

    def test_gateway_error_without_header_is_unknown(self):
        for status in ("HTTP/1.1 502 Bad Gateway", "HTTP/1.1 503 Service Unavailable",
                       "HTTP/1.1 504 Gateway Timeout"):
            with self.subTest(status):
                r = scan(None, status=status)
                self.assertIsNone(hsts(r))
                self.assertIn("hsts", [u.id for u in unknowns(r)])
        r = scan("max-age=600", status="HTTP/1.1 503 Service Unavailable")
        self.assertEqual(hsts(r).severity, Severity.COULD)
        self.assertNotIn("hsts", [u.id for u in unknowns(r)])

    def test_failed_request_is_unknown(self):
        r = scan()
        r.http = http_info(error="no HTTP response to GET / (the port may not serve HTTPS)")
        self.assertIsNone(hsts(r))
        self.assertIn("hsts", [u.id for u in unknowns(r)])

    def test_ip_targets_get_no_hsts_finding(self):
        """Browsers ignore HSTS from an IP address (RFC 6797, 8.1.1)."""
        for host, sni in (("192.0.2.1", ""), ("2001:db8::1", ""), ("example.test", "192.0.2.1")):
            with self.subTest(host=host, sni=sni):
                r = scan(None, host=host, sni=sni)
                self.assertIsNone(hsts(r))
                self.assertNotIn("hsts", [u.id for u in unknowns(r)])
        self.assertIsNotNone(hsts(scan(None, host="192.0.2.1", sni="example.test")))

    def test_not_an_http_scheme(self):
        r = scan(None)
        r.scheme, r.http = "ldaps", None
        r.sections.discard("http")
        self.assertIsNone(hsts(r))
        self.assertNotIn("hsts", [u.id for u in unknowns(r)])

    def test_hsts_never_affects_the_server_header_finding(self):
        for value in (None, "max-age=63072000", "max-age=0", "garbage"):
            with self.subTest(value):
                f = by_id(evaluate(scan(value)))["server-header"]
                self.assertEqual(f.severity, Severity.OK)
                self.assertIn("No Server", f.title)

    def test_reports(self):
        r = scan("max-age=31536000; includeSubDomains")
        findings = evaluate(r)
        j = to_json(r, findings)["http"]["hsts"]
        self.assertEqual(j, {"value": "max-age=31536000; includeSubDomains", "valid": True,
                             "problem": None, "max_age": 31536000,
                             "include_subdomains": True, "preload": False})
        self.assertIn("Strict-Transport-Security: max-age=31536000",
                      render_text(r, findings, colour=False))
        self.assertIn("max-age=31536000", render_html(r, findings))
        self.assertIsNone(to_json(scan(None), evaluate(scan(None)))["http"]["hsts"])

    def test_hostile_value_stays_harmless(self):
        raw = (b"HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=1\x1b]0;owned\x07"
               b"<script>x</script>\x9b31m\r\n\r\n")
        r = scan()
        r.http = parse_response_head(raw)
        findings = evaluate(r)
        self.assertEqual(hsts(r).severity, Severity.COULD)
        for out in (render_text(r, findings, colour=False),
                    json.dumps(to_json(r, findings), ensure_ascii=False)):
            bad = [c for c in out if not c.isprintable() and c != "\n"]
            self.assertEqual(bad, [], repr(sorted(set(bad))))
        page = render_html(r, findings)
        self.assertNotIn("<script>x", page)


class CutOffResponseTests(unittest.TestCase):
    """Sixth review: a response head that never ended proves nothing about its headers."""

    PARTIAL = b"HTTP/1.1 200 OK\r\nServer: x\r\nStrict-Transport-Security: max-age=6307"

    def test_cut_off_head_is_an_error_whatever_stopped_it(self):
        cases = {"timeout": (self.PARTIAL, "The read operation timed out"),
                 "close": (self.PARTIAL, None),
                 "size limit": (b"HTTP/1.1 200 OK\r\n" + b"X-Filler: y\r\n" * 6000, None)}
        for name, (data, failure) in cases.items():
            with self.subTest(name):
                h = parse_response_head(data, failure)
                self.assertTrue(h.cut_off)
                self.assertIn("cut off before the end of its headers", h.error)
                self.assertIsNone(h.hsts_policy)  # max-age=6307 must not be believed
        self.assertIn("The read operation timed out",
                      parse_response_head(self.PARTIAL, "The read operation timed out").error)
        self.assertIn("64 KB", parse_response_head(cases["size limit"][0]).error)

    def test_cut_off_head_makes_both_header_checks_unknown(self):
        r = scan()
        r.http = parse_response_head(self.PARTIAL)
        f = by_id(evaluate(r))
        self.assertNotIn("hsts", f)
        self.assertNotIn("server-header", f)
        u = {x.id: x for x in unknowns(r)}
        self.assertEqual(set(u), {"server-header", "hsts"})
        self.assertIn("cuts its responses short", u["server-header"].detail)
        self.assertNotIn("scheme of its protocol", u["server-header"].detail)

    def test_complete_head_still_parses_and_a_later_failure_is_ignored(self):
        h = parse_response_head(self.PARTIAL + b"\r\n\r\nbody", "connection reset")
        self.assertIsNone(h.error)
        self.assertEqual(h.hsts_policy.max_age, 6307)

    def test_bare_lf_line_endings_are_accepted(self):
        """RFC 9112, section 2.2: a recipient MAY treat a single LF as a line end."""
        for data in (b"HTTP/1.1 200 OK\nServer: nginx\nStrict-Transport-Security: max-age=600\n\n",
                     b"HTTP/1.1 200 OK\r\nServer: nginx\nStrict-Transport-Security: max-age=600\r\n\n"):
            with self.subTest(data):
                h = parse_response_head(data)
                self.assertIsNone(h.error)
                self.assertEqual(h.status, "HTTP/1.1 200 OK")
                self.assertEqual(h.headers, [("Server", "nginx")])
                self.assertEqual(h.hsts_policy.max_age, 600)

    def test_header_on_the_last_complete_line_is_read_whole(self):
        """The CR of the last complete line stayed on the value: a valid policy was
        reported as invalid."""
        for eol in (b"\r\n", b"\n"):
            for rest in (b"", b"Server: ngi"):
                with self.subTest(eol=eol, rest=rest):
                    h = parse_response_head(eol.join([
                        b"HTTP/1.1 200 OK", b"Strict-Transport-Security: max-age=63072000",
                        rest]), "timed out")
                    self.assertTrue(h.cut_off)
                    self.assertEqual(h.hsts, "max-age=63072000")
                    self.assertTrue(h.hsts_policy.valid, h.hsts_policy.problem)

    def test_garbage_after_an_interim_response_is_not_called_cut_off(self):
        interim = b"HTTP/1.1 103 Early Hints\r\n\r\n"
        h = parse_response_head(interim + b"garbage\r\n\r\n")
        self.assertFalse(h.cut_off)
        self.assertIn("not HTTP", h.error)
        for rest in (b"", b"HTT"):  # nothing yet, or the start of the final response
            with self.subTest(rest):
                self.assertTrue(parse_response_head(interim + rest).cut_off)

    def test_not_http_is_still_reported_as_such(self):
        h = parse_response_head(b"\x15\x03\x03\x00\x02\x02\x28")
        self.assertIn("no HTTP response", h.error)
        self.assertFalse(h.cut_off)

    def test_complete_lines_before_the_cut_are_judged(self):
        """A version that did arrive is disclosed, whatever happened next."""
        r = scan()
        r.http = parse_response_head(b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n"
                                     b"Strict-Transport-Security: max-age=600\r\nX-A: b")
        self.assertTrue(r.http.cut_off)
        f = by_id(evaluate(r))
        self.assertEqual(f["server-header"].severity, Severity.MUST)
        self.assertEqual(f["hsts"].severity, Severity.COULD)
        self.assertEqual(unknowns(r), [])

    def test_only_the_missing_header_is_unknown(self):
        r = scan()
        r.http = parse_response_head(b"HTTP/1.1 503 x\r\nServer: nginx/1.18.0\r\nStrict-Tr")
        self.assertEqual(by_id(evaluate(r))["server-header"].severity, Severity.MUST)
        self.assertEqual([u.id for u in unknowns(r)], ["hsts"])

    def test_the_line_that_was_cut_is_not_used(self):
        for data in (b"HTTP/1.1 200 OK\r\nServer: nginx/1.1", b"HTTP/1.1 200 OK\r\nServer: nginx/1.1\r",
                     b"HTTP/1.1 20"):
            with self.subTest(data):
                self.assertEqual(parse_response_head(data).headers, [])


class InterimResponseTests(unittest.TestCase):
    EARLY = b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n"
    FINAL = (b"HTTP/1.1 200 OK\r\nServer: nginx/1.1\r\n"
             b"Strict-Transport-Security: max-age=63072000\r\n\r\n")

    def test_final_response_is_the_one_judged(self):
        for data in (self.EARLY + self.FINAL,
                     b"HTTP/1.1 100 Continue\r\n\r\n" + self.EARLY + self.FINAL):
            h = parse_response_head(data)
            self.assertIsNone(h.error)
            self.assertEqual((h.code, h.headers), (200, [("Server", "nginx/1.1")]))
            self.assertEqual(h.hsts_policy.max_age, 63072000)

    def test_interim_response_alone_proves_nothing(self):
        for rest in (b"", b"HT", b"junk\r\n\r\n"):
            with self.subTest(rest):
                r = scan()
                r.http = parse_response_head(self.EARLY + rest)
                self.assertEqual(r.http.cut_off, not rest.startswith(b"junk"))
                self.assertEqual({u.id for u in unknowns(r)}, {"server-header", "hsts"})

    def test_switching_protocols_is_final(self):
        self.assertEqual(parse_response_head(b"HTTP/1.1 101 X\r\n\r\n\x00\x01").code, 101)

    def read(self, raw, size):
        pieces = [raw[i:i + size] for i in range(0, len(raw), size)]
        data = bytearray()
        read_response_head(lambda _n: pieces.pop(0) if pieces else b"", data)
        return bytes(data)

    def test_reader_continues_to_the_final_head_and_stops_there(self):
        raw = self.EARLY + self.FINAL
        for size in (1, 2, 3, 7, len(self.EARLY)):
            with self.subTest(size):
                self.assertEqual(self.read(raw + b"b" * 5000, size)[:len(raw)], raw)
                self.assertLess(len(self.read(raw + b"b" * 5000, size)), len(raw) + size)
        lf = b"HTTP/1.1 200 OK\nServer: x\n\n"
        self.assertEqual(self.read(lf + b"body", 1), lf)

    def test_one_byte_pieces_are_not_searched_again_and_again(self):
        """The whole buffer was searched after every read: 14 s of CPU for 64 KB."""
        searched = 0

        class Counting:
            def search(self, data, pos=0):
                nonlocal searched
                searched += len(data) - pos
                return pattern.search(data, pos)
        pattern = scanner._HEAD_END
        with unittest.mock.patch.object(scanner, "_HEAD_END", Counting()):
            data = self.read(b"HTTP/1.1 200 OK\r\nX: " + b"a" * 70000, 1)
        self.assertEqual(len(data), 64 * 1024)
        self.assertLess(searched, 5 * len(data))


if __name__ == "__main__":
    unittest.main()
