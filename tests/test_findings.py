import unittest
from datetime import UTC, datetime
from typing import ClassVar

from tlsscan.constants import SSL3, TLS10, TLS11, TLS12, TLS13, cipher_by_code
from tlsscan.findings import Severity, evaluate, not_applicable, unknowns, verdict
from tlsscan.hsts import parse_hsts
from tlsscan.report import render_html, render_summary, to_json
from tlsscan.scanner import SECTIONS, HttpInfo, ScanResult

STRONG12 = [0xC02F, 0xC030, 0xCCA8]
TLS13_SUITES = [0x1301, 0x1302, 0x1303]


def make(protocols, ciphers=None, groups=None, weak_first=None, dh_bits=None, order=None,
         http=None, cert=None, renegotiation=True, compression=0):
    """A ScanResult. renegotiation and compression are what the TLS <= 1.2 hello saw,
    and are dropped (as the scanner does) when the server speaks TLS 1.3 only."""
    r = ScanResult("example.test", 443, "192.0.2.1", "example.test", set(SECTIONS),
                   started=datetime.now(UTC), finished=datetime.now(UTC))
    r.protocols = {v: v in protocols for v in (TLS13, TLS12, TLS11, TLS10, SSL3)}
    if any(r.protocols[v] for v in (TLS12, TLS11, TLS10, SSL3)):
        r.secure_renegotiation, r.compression = renegotiation, compression
    r.ciphers = {v: [cipher_by_code(c) for c in cs] for v, cs in (ciphers or {}).items()}
    r.server_order = order or {v: True for v in r.ciphers}
    r.weak_first_pick = {v: cipher_by_code(c) for v, c in (weak_first or {}).items()}
    r.groups = groups or {}
    r.dh_bits = dh_bits
    r.http = http
    r.cert = cert
    return r


GOOD_HSTS = "max-age=63072000"


def http_info(status="HTTP/1.1 200 OK", headers=(), error=None, hsts=GOOD_HSTS):
    """An HTTP response as the scanner records it; by default with a green HSTS header."""
    if error is not None:
        return HttpInfo(error=error)
    return HttpInfo(status, list(headers), hsts=hsts,
                    hsts_policy=None if hsts is None else parse_hsts(hsts))


def by_id(findings):
    return {f.id: f for f in findings}


class FindingsTests(unittest.TestCase):
    def test_modern_server_is_all_green(self):
        r = make({TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: STRONG12},
                 groups={0x11EC: True, 0x001D: True}, weak_first={TLS12: 0xC02F})
        f = evaluate(r)
        self.assertEqual(verdict(f), Severity.OK, [x.title for x in f if x.severity])
        self.assertIn("X25519MLKEM768", by_id(f)["pqc"].title)

    def test_no_pqc_is_orange(self):
        r = make({TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: STRONG12},
                 groups={0x11EC: False, 0x001D: True})
        f = by_id(evaluate(r))
        self.assertEqual(f["pqc"].severity, Severity.COULD)
        self.assertEqual(verdict(list(f.values())), Severity.COULD)

    def test_obsolete_kyber_only_is_orange(self):
        r = make({TLS13}, {TLS13: TLS13_SUITES}, groups={0x11EC: False, 0x6399: True})
        f = by_id(evaluate(r))["pqc"]
        self.assertEqual(f.severity, Severity.COULD)
        self.assertIn("obsolete", f.title)

    def test_legacy_protocols_are_red(self):
        r = make({TLS10, TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: STRONG12, TLS10: [0xC013]},
                 groups={0x11EC: True})
        f = by_id(evaluate(r))["legacy-protocols"]
        self.assertEqual(f.severity, Severity.MUST)
        self.assertEqual(f.evidence, ["TLS 1.0"])

    def test_3des_and_rc4_are_red(self):
        r = make({TLS12}, {TLS12: [0xC02F, 0x000A, 0x0005]})
        f = by_id(evaluate(r))
        self.assertEqual(f["3des"].severity, Severity.MUST)
        self.assertEqual(f["insecure-ciphers"].severity, Severity.MUST)
        self.assertIn("RC4", f["insecure-ciphers"].detail)

    def test_rsa_kex_and_cbc_are_orange(self):
        r = make({TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: [0xC02F, 0x009C, 0xC013]},
                 groups={0x11EC: True})
        f = by_id(evaluate(r))
        self.assertEqual(f["forward-secrecy"].severity, Severity.COULD)
        self.assertEqual(f["cbc"].severity, Severity.COULD)

    def test_what_has_nothing_to_judge_is_not_applicable(self):
        """A TLS 1.3-only server has no CBC suite, no DHE and no weaker suite to be
        steered to: not applicable, measured, never green and never silent (a
        guideline check that relies on them would stay to do with "no verdict")."""
        r = make({TLS13}, {TLS13: TLS13_SUITES}, groups={0x11EC: True})
        f = by_id(evaluate(r))
        na = {n.id: n for n in not_applicable(r)}
        self.assertEqual(set(na), {"cbc", "dh-params", "server-order", "renegotiation",
                                   "compression"})
        self.assertFalse(set(na) & set(f))           # never a finding as well
        self.assertIn("TLS 1.2 is off", na["cbc"].detail)
        # Something to judge: a finding, not "not applicable"
        r = make({TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: [0xC02F, 0xC013]},
                 weak_first={TLS12: 0xC02F})
        self.assertFalse({"cbc", "server-order"} & {n.id for n in not_applicable(r)})
        # Without the ciphers test: nothing judged of the suites, either way (the
        # versions test still shows that TLS 1.3 has no renegotiation or compression)
        r = make({TLS13}, {TLS13: TLS13_SUITES})
        r.sections.discard("ciphers")
        self.assertEqual({n.id for n in not_applicable(r)}, {"renegotiation", "compression"})
        # An RC4-only TLS 1.2: weak, not "nothing to judge"
        r = make({TLS12}, {TLS12: [0xC011, 0x0005]}, weak_first={TLS12: 0x0005})
        self.assertNotIn("server-order", {n.id for n in not_applicable(r)})

    def test_reports_list_not_applicable_apart_from_the_verdict(self):
        import json
        import tempfile
        from pathlib import Path

        from tlsscan.findings import FINDING_IDS
        from tlsscan.recompute import load_report
        r = make({TLS13}, {TLS13: TLS13_SUITES}, groups={0x11EC: True})
        f = evaluate(r)
        data = to_json(r, f)
        self.assertEqual({n["id"] for n in data["not_applicable"]},
                         {"cbc", "dh-params", "server-order", "renegotiation", "compression"})
        self.assertEqual(data["counts"]["not_applicable"], 5)
        self.assertEqual(data["verdict"], "green")
        self.assertFalse({n["id"] for n in data["not_applicable"]}
                         & {x["id"] for x in data["findings"]})
        self.assertIn("· 5 not applicable", render_summary(r, f, colour=False))
        page = render_html(r, f)
        self.assertIn("<h2 id='not-applicable' class='grey'>", page)
        self.assertIn("href='#not-applicable'", page)
        self.assertIn("<div class='card none' id='finding-cbc'>", page)
        # A recompute keeps them; a report from before the field has none, and an id
        # that is also a finding, or no finding id at all, is dropped
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "r.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            again = load_report(path, "tlsscan", FINDING_IDS)
            self.assertEqual([n.id for n in not_applicable(again)],
                             [n["id"] for n in data["not_applicable"]])
            data["not_applicable"] += [{"id": "tls13", "detail": "x"}, {"id": "nope"}]
            path.write_text(json.dumps(data), encoding="utf-8")
            self.assertEqual(len(not_applicable(load_report(path, "tlsscan", FINDING_IDS))), 5)
            del data["not_applicable"]
            path.write_text(json.dumps(data), encoding="utf-8")
            self.assertEqual(not_applicable(load_report(path, "tlsscan", FINDING_IDS)), [])

    def test_rc4_only_server_makes_no_false_ok_claims(self):
        # Regression: FS/AEAD/order "OK" lines used to appear for an RC4-only TLS 1.2.
        r = make({TLS12}, {TLS12: [0xC011, 0x0005]}, weak_first={TLS12: 0x0005})
        f = by_id(evaluate(r))
        self.assertEqual(f["forward-secrecy"].severity, Severity.COULD)
        self.assertNotIn("cbc", f)
        self.assertNotIn("server-order", f)

    def test_client_steering_to_weak_suite_is_orange(self):
        r = make({TLS12}, {TLS12: [0xC02F, 0xC013]}, weak_first={TLS12: 0xC013},
                 order={TLS12: False})
        self.assertEqual(by_id(evaluate(r))["server-order"].severity, Severity.COULD)

    def test_server_preferring_strong_is_green(self):
        r = make({TLS12}, {TLS12: [0xC02F, 0xC013]}, weak_first={TLS12: 0xC02F},
                 order={TLS12: False})
        self.assertEqual(by_id(evaluate(r))["server-order"].severity, Severity.OK)

    def test_weak_dh_is_red(self):
        r = make({TLS12}, {TLS12: [0x009E]}, dh_bits=1024)
        self.assertEqual(by_id(evaluate(r))["dh-params"].severity, Severity.MUST)

    def test_no_tls_at_all(self):
        r = make(set())
        r.notes.append("No protocol version was accepted.")
        f = evaluate(r)
        self.assertEqual([x.id for x in f], ["no-tls"])
        self.assertEqual(verdict(f), Severity.MUST)

    def test_findings_sorted_red_orange_green(self):
        r = make({TLS10, TLS12}, {TLS12: [0xC02F, 0x009C], TLS10: [0xC013]})
        sev = [f.severity for f in evaluate(r)]
        self.assertEqual(sev, sorted(sev, reverse=True))


class MozillaProfileTests(unittest.TestCase):
    MOZ12: ClassVar[list[int]] = [0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8]

    def test_exact_intermediate_list_is_green(self):
        r = make({TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: self.MOZ12},
                 groups={0x11EC: True, 0x001D: True, 0x0017: True, 0x0018: True})
        f = by_id(evaluate(r))["mozilla-intermediate"]
        self.assertEqual(f.severity, Severity.OK)
        self.assertIn("Intermediate (6.0)", f.title)

    def test_tls13_only_matches_modern(self):
        r = make({TLS13}, {TLS13: TLS13_SUITES}, groups={0x11EC: True})
        self.assertIn("Modern", by_id(evaluate(r))["mozilla-intermediate"].title)

    def test_dhe_aead_suites_are_orange(self):
        # JDK 21 default: DHE_RSA GCM/ChaCha20 pass every other rule
        r = make({TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: STRONG12 + [0x009E, 0xCCAA]},
                 groups={0x11EC: True}, weak_first={TLS12: 0xC02F})
        f = by_id(evaluate(r))
        self.assertEqual(f["forward-secrecy"].severity, Severity.OK)
        m = f["mozilla-intermediate"]
        self.assertEqual(m.severity, Severity.COULD)
        self.assertEqual(m.evidence, ["TLS 1.2: TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
                                      "TLS 1.2: TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256"])
        self.assertIn("D(HE)at", m.detail)

    def test_ffdhe_groups_in_tls13_are_orange(self):
        r = make({TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: self.MOZ12},
                 groups={0x11EC: True, 0x001D: True, 0x0100: True, 0x0101: False})
        m = by_id(evaluate(r))["mozilla-intermediate"]
        self.assertEqual(m.severity, Severity.COULD)
        self.assertEqual(m.evidence, ["TLS 1.3 group: ffdhe2048"])

    def test_curves_outside_the_profile_are_orange_but_not_called_dhe(self):
        for code, name in ((0x0019, "secp521r1"), (0x001E, "x448")):
            with self.subTest(name):
                r = make({TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: self.MOZ12},
                         groups={0x11EC: True, 0x001D: True, code: True})
                m = by_id(evaluate(r))["mozilla-intermediate"]
                self.assertEqual(m.severity, Severity.COULD)
                self.assertEqual(m.evidence, [f"TLS 1.3 group: {name}"])
                self.assertNotIn("DHE", m.detail)
                self.assertIn("not weak", m.detail)

    def test_curve_and_ffdhe_give_both_reasons(self):
        r = make({TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: self.MOZ12},
                 groups={0x11EC: True, 0x0019: True, 0x0100: True})
        m = by_id(evaluate(r))["mozilla-intermediate"]
        self.assertEqual(len(m.evidence), 2)
        self.assertIn("D(HE)at", m.detail)
        self.assertIn("not weak", m.detail)

    def test_post_quantum_groups_are_left_to_the_pqc_rule(self):
        r = make({TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: self.MOZ12},
                 groups={0x11EC: False, 0x11EB: True, 0x6399: True, 0x001D: True})
        self.assertEqual(by_id(evaluate(r))["mozilla-intermediate"].severity, Severity.OK)

    def test_unsupported_groups_do_not_count(self):
        r = make({TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: self.MOZ12},
                 groups={0x11EC: True, 0x0019: False, 0x001E: False})
        self.assertEqual(by_id(evaluate(r))["mozilla-intermediate"].severity, Severity.OK)

    def test_rare_ciphers_and_ccm8_explained(self):
        r = make({TLS12, TLS13}, {TLS13: TLS13_SUITES + [0x1305], TLS12: STRONG12 + [0xC061]})
        m = by_id(evaluate(r))["mozilla-intermediate"]
        self.assertEqual(len(m.evidence), 2)
        self.assertIn("8-byte", m.detail)
        self.assertIn("Camellia", m.detail)

    def test_only_weak_deviations_leave_it_to_other_rules(self):
        r = make({TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: STRONG12 + [0xC013]})
        f = by_id(evaluate(r))
        self.assertEqual(f["cbc"].severity, Severity.COULD)
        self.assertNotIn("mozilla-intermediate", f)


class RenegotiationCompressionRuleTests(unittest.TestCase):
    def findings(self, protocols=(TLS12, TLS13), **kw):
        r = make(set(protocols), {TLS13: TLS13_SUITES, TLS12: STRONG12},
                 groups={0x11EC: True}, **kw)
        return r, by_id(evaluate(r))

    def test_modern_server_is_green(self):
        r, f = self.findings()
        self.assertEqual(f["renegotiation"].severity, Severity.OK)
        self.assertEqual(f["compression"].severity, Severity.OK)
        self.assertEqual(unknowns(r), [])

    def test_unaccepted_compression_hello_is_not_called_a_refusal(self):
        """The first hello may only have timed out."""
        r, _ = self.findings(renegotiation=True, compression=None)
        u, = unknowns(r)
        self.assertEqual(u.id, "compression")
        self.assertIn("did not accept", u.detail)
        self.assertIn("rescan", u.detail)
        self.assertIn("If it persists, the server refuses", u.detail)

    def test_mozilla_reasons_start_a_sentence(self):
        r = make({TLS13}, {TLS13: TLS13_SUITES}, groups={0x11EC: True, 0x001E: True})
        f = {x.id: x for x in evaluate(r)}["mozilla-intermediate"]
        self.assertIn("leaves them out. The elliptic curves", f.detail)

    def test_no_renegotiation_info_is_red_without_claiming_more(self):
        _, f = self.findings(renegotiation=False)
        x = f["renegotiation"]
        self.assertEqual(x.severity, Severity.MUST)
        self.assertIn("does not signal", x.title)
        self.assertIn("CVE-2009-3555", x.detail)
        self.assertIn("does not attempt a renegotiation", x.detail)
        self.assertEqual(x.evidence, ["TLS 1.2: no renegotiation_info in the ServerHello"])

    def test_compression_is_red(self):
        for method, name in ((1, "DEFLATE"), (64, "LZS")):
            with self.subTest(name):
                x = self.findings(compression=method)[1]["compression"]
                self.assertEqual(x.severity, Severity.MUST)
                self.assertIn(name, x.title)
                self.assertIn("CVE-2012-4929", x.detail)

    def test_tls13_only_is_not_applicable_not_absent(self):
        """Not applicable, not green, and not silent: --compare would otherwise report
        "not re-checked" once TLS 1.2 is turned off to fix it."""
        r, f = self.findings(protocols=(TLS13,), renegotiation=None, compression=None)
        self.assertNotIn("renegotiation", f)
        self.assertNotIn("compression", f)
        na = {n.id: n for n in not_applicable(r)}
        self.assertIn("TLS 1.3 has no renegotiation", na["renegotiation"].detail)
        self.assertIn("TLS 1.3 has no compression", na["compression"].detail)
        self.assertEqual(unknowns(r), [])
        # No version accepted at all: nothing measured (no-tls says so), not "not applicable"
        r, f = self.findings(protocols=(), renegotiation=None, compression=None)
        self.assertFalse({"renegotiation", "compression"} & {n.id for n in not_applicable(r)})

    def test_highest_legacy_version_is_named(self):
        r = make({TLS10}, {TLS10: [0xC013]}, renegotiation=False, compression=1)
        f = by_id(evaluate(r))
        self.assertTrue(f["renegotiation"].evidence[0].startswith("TLS 1.0"))
        self.assertTrue(f["compression"].evidence[0].startswith("TLS 1.0"))

    def test_undetermined_is_unknown(self):
        r, f = self.findings(renegotiation=None, compression=None)
        self.assertNotIn("renegotiation", f)
        self.assertNotIn("compression", f)
        self.assertEqual([u.id for u in unknowns(r)], ["renegotiation", "compression"])
        r, f = self.findings(compression=None)
        self.assertEqual(f["renegotiation"].severity, Severity.OK)
        self.assertNotIn("compression", f)
        self.assertEqual([u.id for u in unknowns(r)], ["compression"])

    def test_unoffered_method_is_unknown_and_not_called_a_refusal(self):
        r, f = self.findings(compression=99)
        self.assertNotIn("compression", f)
        self.assertEqual(f["renegotiation"].severity, Severity.OK)
        [u] = unknowns(r)
        self.assertEqual(u.id, "compression")
        self.assertIn("chose compression method 99, which tlsscan did not offer", u.detail)
        self.assertNotIn("refused", u.detail)
        self.assertNotIn("accepted", u.detail)

    def test_not_run_without_versions(self):
        r = make({TLS12}, {TLS12: STRONG12}, renegotiation=False, compression=1)
        r.sections = {"certs", "http"}
        f = by_id(evaluate(r))
        self.assertNotIn("renegotiation", f)
        self.assertNotIn("compression", f)
        self.assertEqual(unknowns(r), [])

    def test_disabling_tls12_counts_as_fixed(self):
        from tlsscan.compare import compare
        before = make({TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: STRONG12},
                      renegotiation=False, compression=1)
        after = make({TLS13}, {TLS13: TLS13_SUITES})
        c = compare(to_json(before, evaluate(before)), "b.json", after, evaluate(after))
        self.assertEqual({x.id for x in c.fixed} & {"renegotiation", "compression"},
                         {"renegotiation", "compression"})
        self.assertEqual(c.not_rechecked, [])


class ServerHeaderTests(unittest.TestCase):
    def scan(self, *headers, error=None, status="HTTP/1.1 200 OK", hsts=GOOD_HSTS):
        http = http_info(status, headers, error, hsts)
        return make({TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: STRONG12}, http=http)

    def finding(self, *headers, error=None, status="HTTP/1.1 200 OK"):
        return by_id(evaluate(self.scan(*headers, error=error, status=status))).get("server-header")

    def test_gateway_error_without_headers_is_unknown_not_green(self):
        for status in ("HTTP/1.1 502 Bad Gateway", "HTTP/1.1 503 Service Unavailable",
                       "HTTP/1.1 504 Gateway Timeout"):
            with self.subTest(status):
                r = self.scan(status=status)
                self.assertNotIn("server-header", by_id(evaluate(r)))
                [u] = unknowns(r)
                self.assertIn("unknown", u.title)

    def test_gateway_error_with_generic_value_is_unknown(self):
        r = self.scan(("Server", "webserver"), status="HTTP/1.1 503 Service Unavailable")
        self.assertNotIn("server-header", by_id(evaluate(r)))
        self.assertEqual(len(unknowns(r)), 1)

    def test_gateway_error_that_leaks_is_still_reported(self):
        r = self.scan(("Server", "nginx/1.25.3"), status="HTTP/1.1 503 Service Unavailable")
        f = by_id(evaluate(r))["server-header"]
        self.assertEqual(f.severity, Severity.MUST)
        self.assertIn("in front of the application", f.detail)
        self.assertEqual(unknowns(r), [])

    def test_other_errors_are_real_responses(self):
        for status in ("HTTP/1.1 404 Not Found", "HTTP/1.1 500 Internal Server Error"):
            with self.subTest(status):
                self.assertEqual(self.finding(status=status).severity, Severity.OK)

    def test_failed_request_is_unknown(self):
        r = self.scan(error="no HTTP response to GET /")
        self.assertIn("not checked", unknowns(r)[0].title)

    def test_unknown_shown_everywhere_but_not_in_verdict(self):
        r = self.scan(status="HTTP/1.1 503 Service Unavailable")
        f = evaluate(r)
        without_http = self.scan(status="HTTP/1.1 503 Service Unavailable")
        without_http.http = None
        self.assertEqual(verdict(f), verdict(evaluate(without_http)))
        summary = render_summary(r, f, colour=False)
        self.assertIn("1 unknown", summary)
        self.assertIn("[?] ", summary)
        self.assertIn("card grey", render_html(r, f))
        j = to_json(r, f)
        self.assertEqual(j["counts"]["unknown"], 1)
        self.assertEqual(j["unknown"][0]["id"], "server-header")

    def test_only_unknown_results_give_unknown_overall(self):
        r = self.scan(status="HTTP/1.1 503 Service Unavailable", hsts=None)
        r.sections = {"http"}
        f = evaluate(r)
        self.assertEqual(f, [])
        self.assertEqual([u.id for u in unknowns(r)], ["server-header", "hsts"])
        self.assertIn("Overall: UNKNOWN", render_summary(r, f, colour=False))
        self.assertEqual(to_json(r, f)["verdict"], "unknown")
        self.assertIn("pill grey", render_html(r, f))

    def test_missing_header_is_green(self):
        f = self.finding()
        self.assertEqual(f.severity, Severity.OK)
        self.assertIn("No Server", f.title)

    def test_generic_value_is_green(self):
        f = self.finding(("Server", "webserver"))
        self.assertEqual(f.severity, Severity.OK)
        self.assertEqual(f.evidence, ["Server: webserver"])

    def test_product_name_is_orange(self):
        for value in ("WSO2 Carbon Server", "WSO2 IS server", "ballerina", "nginx", "Apache"):
            with self.subTest(value):
                self.assertEqual(self.finding(("Server", value)).severity, Severity.COULD)

    def test_version_is_red(self):
        for value in ("nginx/1.25.3", "Apache/2.4.58 (Ubuntu)", "Jetty(9.4.8.v20171121)",
                      "Microsoft-IIS/10.0", "ATS/9.2.17"):
            with self.subTest(value):
                self.assertEqual(self.finding(("Server", value)).severity, Severity.MUST)

    def test_powered_by_headers(self):
        self.assertEqual(self.finding(("X-Powered-By", "ASP.NET")).severity, Severity.COULD)
        f = self.finding(("Server", "webserver"), ("X-Powered-By", "PHP/7.1.22"),
                         ("X-AspNet-Version", "4.0.30319"))
        self.assertEqual(f.severity, Severity.MUST)
        self.assertEqual(f.evidence, ["X-Powered-By: PHP/7.1.22", "X-AspNet-Version: 4.0.30319"])

    def test_no_finding_when_not_http(self):
        self.assertIsNone(self.finding(error="no HTTP response"))

    def test_report_escapes_header_values(self):
        http = http_info(headers=[("Server", "<script>x</script>/1.0")])
        r = make({TLS13}, {TLS13: TLS13_SUITES}, http=http)
        out = render_html(r, evaluate(r))
        self.assertNotIn("<script>x", out)
        self.assertEqual(to_json(r, evaluate(r))["http"]["headers"][0]["name"], "Server")


class RenderTests(unittest.TestCase):
    def setUp(self):
        self.r = make({TLS10, TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: [0xC02F, 0x000A]},
                      groups={0x11EC: True, 0x001D: True})
        self.r.host = "<script>alert(1)</script>"
        self.f = evaluate(self.r)

    def test_html_escapes_and_has_all_colours(self):
        out = render_html(self.r, self.f)
        self.assertNotIn("<script>alert(1)</script>", out)
        self.assertIn("&lt;script&gt;", out)
        for colour in ("card red", "card orange", "card green"):
            self.assertIn(colour, out)

    def test_plain_text_labels(self):
        out = render_summary(self.r, self.f, colour=False)
        self.assertIn("[MUST]", out)
        self.assertNotIn("\033[", out)
        self.assertIn("\033[", render_summary(self.r, self.f, colour=True))

    def test_json_shape(self):
        j = to_json(self.r, self.f)
        self.assertEqual(j["verdict"], "red")
        self.assertTrue(j["pqc"]["supported"])
        self.assertEqual(j["protocols"]["TLS 1.0"], True)


if __name__ == "__main__":
    unittest.main()
