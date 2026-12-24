import json
import unittest
from dataclasses import replace
from datetime import timedelta

from tlsscan.compare import compare
from tlsscan.constants import TLS12, TLS13
from tlsscan.findings import CERT_FINDING_IDS, Severity, evaluate, unknowns, verdict
from tlsscan.report import render_html, render_text, to_json
from tlsscan.scanner import CertCheck, trust_from_verify_error
from tlsscan.x509 import parse_certificate

from tests import x509_builder as b
from tests.test_findings import STRONG12, TLS13_SUITES, make


def scan(info=None, **check):
    """A modern TLS server; `info` and `check` describe its certificate."""
    r = make({TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: STRONG12},
             groups={0x11EC: True}, weak_first={TLS12: 0xC02F})
    if info is None:
        info = good(r.started)
    r.cert = CertCheck(info=info, **{"trusted": True, **check})
    return r


def good(now, **kw):
    """ECDSA P-256, SHA-256, 90 days, valid for example.test, 60 days left."""
    c = parse_certificate(b.certificate(key=b.spki("ec"), sig=b.ECDSA_SHA256,
                                        not_before=now.replace(microsecond=0) - timedelta(days=30),
                                        days=90))
    return replace(c, **kw)


def cert_findings(r):
    return {f.id: f for f in evaluate(r) if f.id in CERT_FINDING_IDS}


class CertificateRuleTests(unittest.TestCase):
    def test_good_certificate_is_all_green(self):
        f = cert_findings(scan())
        self.assertEqual(set(f), CERT_FINDING_IDS)
        self.assertTrue(all(x.severity == Severity.OK for x in f.values()),
                        [x.title for x in f.values() if x.severity])
        self.assertIn("60 days left", f["cert-expiry"].title)

    def test_not_run_without_certs_section(self):
        r = scan()
        r.sections.discard("certs")
        self.assertEqual(cert_findings(r), {})
        self.assertEqual(unknowns(r), [])

    # --- expiry -----------------------------------------------------------------

    def expiry(self, left: timedelta, nb_back: timedelta = timedelta(days=60)):
        r = scan()
        r.cert.info = replace(r.cert.info, not_before=r.started - nb_back,
                              not_after=r.started + left)
        return cert_findings(r)["cert-expiry"]

    def test_countdown_starts_30_days_before_expiry(self):
        f = self.expiry(timedelta(days=30))
        self.assertEqual(f.severity, Severity.COULD)
        self.assertIn("expires in 30 days", f.title)
        f = self.expiry(timedelta(days=30, hours=1))
        self.assertEqual(f.severity, Severity.OK)
        self.assertIn("31 days left", f.title)
        self.assertIn("expires in 2 days", self.expiry(timedelta(days=1, hours=1)).title)
        self.assertIn("expires within a day", self.expiry(timedelta(hours=3)).title)

    def test_expired_is_red(self):
        f = self.expiry(-timedelta(days=3, hours=2))
        self.assertEqual(f.severity, Severity.MUST)
        self.assertIn("expired on", f.title)
        self.assertIn("3 days ago", f.title)
        self.assertIn("1 day ago", self.expiry(-timedelta(days=1, hours=1)).title)

    def test_not_yet_valid_is_red(self):
        f = self.expiry(timedelta(days=90), nb_back=-timedelta(days=2))
        self.assertEqual(f.severity, Severity.MUST)
        self.assertIn("not valid yet", f.title)

    # --- lifespan -----------------------------------------------------------------

    def lifespan(self, days: float):
        r = scan()
        r.cert.info = replace(r.cert.info, not_before=r.started - timedelta(days=1),
                              not_after=r.started - timedelta(days=1) + timedelta(days=days))
        return cert_findings(r)["cert-lifespan"]

    def test_lifespan_over_366_days_is_orange(self):
        self.assertEqual(self.lifespan(366).severity, Severity.OK)
        self.assertIn("recommends 90", self.lifespan(366).detail)
        self.assertEqual(self.lifespan(90).detail, "")
        f = self.lifespan(367)
        self.assertEqual(f.severity, Severity.COULD)
        self.assertIn("367 days", f.title)

    # --- key and signature -------------------------------------------------------------

    def test_key_tiers(self):
        cases = [
            (dict(key_type="RSA", key_bits=1024), Severity.MUST),
            (dict(key_type="RSA", key_bits=2047), Severity.MUST),
            (dict(key_type="RSA", key_bits=2048), Severity.OK),
            (dict(key_type="RSA", key_bits=4096), Severity.OK),
            (dict(key_type="RSA-PSS", key_bits=2048), Severity.COULD),
            (dict(key_type="EC", key_bits=256, curve="prime256v1"), Severity.OK),
            (dict(key_type="EC", key_bits=384, curve="secp384r1"), Severity.OK),
            (dict(key_type="EC", key_bits=521, curve="secp521r1"), Severity.COULD),
            (dict(key_type="EC", key_bits=None, curve="1.2.3"), Severity.COULD),
            (dict(key_type="Ed25519", key_bits=None, curve=None), Severity.COULD),
            (dict(key_type="DSA", key_bits=2048, curve=None), Severity.MUST),
            (dict(key_type="1.2.3.4", key_bits=None, curve=None), Severity.COULD),
        ]
        for kw, sev in cases:
            with self.subTest(kw):
                r = scan()
                r.cert.info = replace(r.cert.info, **{"curve": None, **kw})
                self.assertEqual(cert_findings(r)["cert-key"].severity, sev)

    def test_signature_tiers(self):
        cases = [("sha256WithRSAEncryption", Severity.OK), ("ecdsa-with-SHA512", Severity.OK),
                 ("sha1WithRSAEncryption", Severity.MUST), ("md5WithRSAEncryption", Severity.MUST),
                 ("ecdsa-with-SHA1", Severity.MUST), ("sha384WithRSAEncryption", Severity.COULD),
                 ("RSASSA-PSS", Severity.COULD), ("1.2.3.4", Severity.COULD)]
        for sig, sev in cases:
            with self.subTest(sig):
                r = scan()
                r.cert.info = replace(r.cert.info, sig_alg=sig)
                self.assertEqual(cert_findings(r)["cert-signature"].severity, sev)

    # --- host name ------------------------------------------------------------------

    def test_hostname_uses_sni_then_host(self):
        r = scan()
        r.sni = "other.test"
        f = cert_findings(r)["cert-hostname"]
        self.assertEqual(f.severity, Severity.MUST)
        self.assertIn("other.test", f.title)
        self.assertIn("subjectAltName: example.test", f.evidence)
        r.sni = ""  # no SNI sent: check the host name
        self.assertEqual(cert_findings(r)["cert-hostname"].severity, Severity.OK)

    def test_common_name_only_is_red(self):
        r = scan(info=replace(good(scan().started), san_dns=[], subject_cn="example.test"))
        f = cert_findings(r)["cert-hostname"]
        self.assertEqual(f.severity, Severity.MUST)
        self.assertIn("Common Name", f.title)

    # --- trust ---------------------------------------------------------------------

    def test_trust_outcomes(self):
        cases = [
            (dict(trusted=True), Severity.OK, "trusted"),
            (dict(trusted=True, verify_code=10, verify_message="certificate has expired"),
             Severity.OK, "checked separately"),
            (dict(trusted=False, verify_code=18, verify_message="self-signed certificate"),
             Severity.MUST, "self-signed"),
            (dict(trusted=False, verify_code=20,
                  verify_message="unable to get local issuer certificate"),
             Severity.MUST, "missing intermediate"),
            (dict(trusted=False, verify_code=26, verify_message="unsuitable certificate purpose"),
             Severity.MUST, "unsuitable certificate purpose"),
        ]
        for check, sev, text in cases:
            with self.subTest(check):
                f = cert_findings(scan(**check))["cert-trust"]
                self.assertEqual(f.severity, sev)
                self.assertIn(text, f.title)

    def test_cafile_is_named(self):
        f = cert_findings(scan(trust_store="/etc/corp-ca.pem"))["cert-trust"]
        self.assertIn("/etc/corp-ca.pem", f.detail)

    def test_default_wso2_certificate_is_recognised(self):
        der = b.certificate(cn="localhost", o="WSO2", issuer=None, san_dns=("localhost",))
        r = scan(info=parse_certificate(der), trusted=False, verify_code=18,
                 verify_message="self-signed certificate")
        f = cert_findings(r)["cert-trust"]
        self.assertTrue(any("wso2carbon" in e for e in f.evidence))
        r = scan(info=parse_certificate(b.certificate(cn="localhost", o="Acme", issuer=None)),
                 trusted=False, verify_code=18, verify_message="self-signed certificate")
        self.assertFalse(any("wso2carbon" in e for e in cert_findings(r)["cert-trust"].evidence))

    # --- unknowns and verdicts -----------------------------------------------------------

    def test_trust_not_determined_is_unknown(self):
        r = scan(trusted=None, trust_error="Python found no CA certificates", store_problem=True)
        self.assertNotIn("cert-trust", cert_findings(r))
        self.assertEqual([u.id for u in unknowns(r)], ["cert-trust"])
        self.assertIn("--cafile", unknowns(r)[0].detail)
        self.assertEqual(len(cert_findings(r)), 5)  # the other checks still ran

    def test_certificate_not_retrieved_is_unknown(self):
        r = scan()
        r.cert = CertCheck(error="TLS handshake for the certificate failed: reset")
        self.assertEqual(cert_findings(r), {})
        self.assertEqual([u.id for u in unknowns(r)], ["certificate"])

    def test_certs_only_failure_gives_no_verdict(self):
        r = scan()
        r.sections = {"certs"}
        r.cert = CertCheck(error="the server sent no certificate")
        self.assertEqual(evaluate(r), [])
        self.assertEqual(to_json(r, evaluate(r))["verdict"], "unknown")

    def test_red_certificate_makes_verdict_red(self):
        r = scan(trusted=False, verify_code=18, verify_message="self-signed certificate")
        self.assertEqual(verdict(evaluate(r)), Severity.MUST)

    def test_compare_with_a_baseline_that_checked_certificates(self):
        """The baseline ran the certs test and had no cert-trust problem: a red one
        now is a regression."""
        r = scan(trusted=False, verify_code=18, verify_message="self-signed certificate")
        findings = evaluate(r)
        old = to_json(r, findings)
        old["findings"] = [f for f in old["findings"] if f["id"] not in CERT_FINDING_IDS]
        cmp = compare(old, "before.json", r, findings)
        self.assertEqual([c.id for c in cmp.worse], ["cert-trust"])
        self.assertEqual(cmp.new_checks, [])


class ReviewRegressionTests(unittest.TestCase):
    """Issues found in review of the certificate checks."""

    def test_date_error_on_a_valid_leaf_means_an_expired_ca(self):
        r = scan()
        leaf, now = r.cert.info, r.started
        for code in (9, 10):
            self.assertFalse(trust_from_verify_error(code, leaf, now, store_empty=False))
        expired = replace(leaf, not_after=now - timedelta(days=1))
        self.assertTrue(trust_from_verify_error(10, expired, now, store_empty=False))
        f = cert_findings(scan(trusted=False, verify_code=10,
                               verify_message="certificate has expired"))["cert-trust"]
        self.assertEqual(f.severity, Severity.MUST)
        self.assertIn("CA certificate in the chain has expired", f.title)
        self.assertIn("outdated intermediate", f.detail)

    def test_self_signed_is_red_even_with_an_empty_ca_store(self):
        leaf, now = good(scan().started), scan().started
        self.assertIs(trust_from_verify_error(18, leaf, now, store_empty=True), False)
        self.assertIsNone(trust_from_verify_error(20, leaf, now, store_empty=True))
        self.assertIs(trust_from_verify_error(20, leaf, now, store_empty=False), False)

    def test_oiw_sha1_and_pss_sha1_are_red(self):
        for sig in ("sha1WithRSA", "md5WithRSA", "RSASSA-PSS with SHA-1"):
            with self.subTest(sig):
                r = scan()
                r.cert.info = replace(r.cert.info, sig_alg=sig)
                self.assertEqual(cert_findings(r)["cert-signature"].severity, Severity.MUST)
        r = scan()
        r.cert.info = replace(r.cert.info, sig_alg="RSASSA-PSS with SHA-256")
        self.assertEqual(cert_findings(r)["cert-signature"].severity, Severity.COULD)

    def test_unknown_signature_is_not_called_unbroken(self):
        r = scan()
        r.cert.info = replace(r.cert.info, sig_alg="1.2.3.4")
        f = cert_findings(r)["cert-signature"]
        self.assertIn("not recognised", f.title)
        self.assertNotIn("not broken", f.detail)

    def test_short_ec_keys_are_red(self):
        cases = [(b.spki("ec", curve="1.2.840.10045.3.1.1"), Severity.MUST),  # P-192
                 (b.spki("ec", curve="1.3.132.0.1"), Severity.MUST),          # sect163k1
                 (b.spki("ec", curve="1.3.132.0.33"), Severity.COULD)]        # P-224
        for key, sev in cases:
            info = parse_certificate(b.certificate(key=key))
            with self.subTest(info.curve):
                self.assertEqual(cert_findings(scan(info=info))["cert-key"].severity, sev)

    def test_client_certificate_required_is_explained(self):
        r = scan(trusted=None, client_cert_required=True,
                 trust_error="the server requires a client certificate and tlsscan has none")
        u = unknowns(r)
        self.assertEqual([x.id for x in u], ["cert-trust"])
        self.assertIn("client certificate", u[0].title)
        self.assertNotIn("--cafile", u[0].detail)
        self.assertEqual(len(cert_findings(r)), 5)
        self.assertTrue(to_json(r, evaluate(r))["certificate"]["client_cert_required"])
        self.assertIn("Client cert", render_text(r, evaluate(r), colour=False))


class SecondReviewRegressionTests(unittest.TestCase):
    """Issues found in the second review of the certificate checks."""

    def test_pss_with_md5_or_another_broken_hash_is_red(self):
        for h in ("MD2", "MD4", "MD5", "SHA-1"):
            with self.subTest(h):
                r = scan()
                r.cert.info = replace(r.cert.info, sig_alg=f"RSASSA-PSS with {h}")
                f = cert_findings(r)["cert-signature"]
                self.assertEqual(f.severity, Severity.MUST)
                self.assertIn("broken hash", f.title)
        info = parse_certificate(b.certificate(sig=b.RSA_PSS,
                                               sig_params=b.pss_params("1.2.840.113549.2.5")))
        self.assertEqual(info.sig_alg, "RSASSA-PSS with MD5")
        self.assertEqual(cert_findings(scan(info=info))["cert-signature"].severity, Severity.MUST)

    def test_pss_with_an_unknown_hash_is_not_called_unbroken(self):
        info = parse_certificate(b.certificate(sig=b.RSA_PSS, sig_params=b.pss_params("1.2.3.4")))
        self.assertEqual(info.sig_alg, "RSASSA-PSS with 1.2.3.4")
        f = cert_findings(scan(info=info))["cert-signature"]
        self.assertEqual(f.severity, Severity.COULD)
        self.assertIn("not recognised", f.title)
        self.assertNotIn("not broken", f.detail)

    def test_every_small_named_curve_is_red(self):
        for curve_oid, name in (("1.3.132.0.7", "secp112r2"), ("1.3.132.0.29", "secp128r2"),
                                ("1.2.840.10045.3.1.2", "prime192v2"),
                                ("1.2.840.10045.3.1.3", "prime192v3"),
                                ("1.3.132.0.4", "sect113r1"), ("1.3.132.0.24", "sect193r1"),
                                ("1.2.840.10045.3.0.5", "c2tnb191v1"),
                                ("1.3.36.3.3.2.8.1.1.4", "brainpoolP192t1")):
            with self.subTest(name):
                info = parse_certificate(b.certificate(key=b.spki("ec", curve=curve_oid)))
                self.assertEqual(info.curve, name)
                self.assertEqual(cert_findings(scan(info=info))["cert-key"].severity,
                                 Severity.MUST)
        # Large enough but outside Mozilla: orange, as before
        for curve_oid in ("1.2.840.10045.3.1.4", "1.3.36.3.3.2.8.1.1.8"):  # prime239v1, P256t1
            info = parse_certificate(b.certificate(key=b.spki("ec", curve=curve_oid)))
            self.assertEqual(cert_findings(scan(info=info))["cert-key"].severity, Severity.COULD)

    def test_explicit_curve_parameters_are_sized(self):
        small = parse_certificate(b.certificate(key=b.explicit_ec_spki(order_bits=192)))
        self.assertEqual((small.curve, small.key_bits), ("explicit parameters", 192))
        self.assertEqual(cert_findings(scan(info=small))["cert-key"].severity, Severity.MUST)
        p256 = parse_certificate(b.certificate(key=b.explicit_ec_spki(order_bits=256)))
        f = cert_findings(scan(info=p256))["cert-key"]
        self.assertEqual(f.severity, Severity.COULD)
        self.assertIn("RFC 5480 (section 2.1.1)", f.detail)
        self.assertNotIn("CVE", f.detail)

    def compare_with(self, edit):
        """A baseline of this red-certificate scan, changed by `edit`, compared with it."""
        r = scan(trusted=False, verify_code=18, verify_message="self-signed certificate")
        findings = evaluate(r)
        old = to_json(r, findings)
        old["findings"] = [f for f in old["findings"] if f["id"] not in CERT_FINDING_IDS]
        edit(old)
        return compare(old, "before.json", r, findings)

    def test_compare_with_a_baseline_from_before_the_certs_test(self):
        """Baselines written before the certs test existed have no "certs" section:
        their certificate problems are not regressions."""
        def drop_certs(old):
            old["sections"].remove("certs")
            old.pop("certificate")
        cmp = self.compare_with(drop_certs)
        self.assertEqual(cmp.worse, [])
        self.assertEqual([(c.id, c.before, c.after) for c in cmp.new_checks],
                         [("cert-trust", None, "red")])
        self.assertEqual(cmp.to_dict()["new_checks"][0]["id"], "cert-trust")
        r = scan(trusted=False, verify_code=18, verify_message="self-signed certificate")
        text = render_text(r, evaluate(r), colour=False, brief=True, cmp=cmp)
        self.assertIn("new check", text)
        self.assertIn("not checked → red", text)
        self.assertIn("not checked", render_html(r, evaluate(r), cmp=cmp))

    def test_compare_with_a_baseline_that_had_no_certificate_result(self):
        def unknown_certificate(old):
            old["unknown"] = [{"id": "certificate", "title": "Certificate: not checked",
                               "detail": "timeout"}]
        cmp = self.compare_with(unknown_certificate)
        self.assertEqual(cmp.worse, [])
        self.assertEqual([c.id for c in cmp.new_checks], ["cert-trust"])

    def test_every_finding_id_says_which_sections_evaluate_it(self):
        from tlsscan.findings import FINDING_IDS, FINDING_SECTIONS
        from tlsscan.scanner import SECTIONS
        self.assertEqual(set(FINDING_SECTIONS), FINDING_IDS - {"no-tls"})
        for fid, sections in FINDING_SECTIONS.items():
            self.assertLessEqual(sections, set(SECTIONS), fid)


class ThirdReviewRegressionTests(unittest.TestCase):
    """Issues found in the third (code and security) review."""

    def expiry(self, lifespan_days: float, left_days: float):
        r = scan()
        r.cert.info = replace(r.cert.info,
                              not_before=r.started - timedelta(days=lifespan_days - left_days),
                              not_after=r.started + timedelta(days=left_days))
        return cert_findings(r)["cert-expiry"]

    def test_short_lived_certificates_are_not_always_orange(self):
        """A 6-day certificate warns in its last third (2 days), not for its whole life."""
        self.assertEqual(self.expiry(6, 5).severity, Severity.OK)
        self.assertEqual(self.expiry(6, 2.5).severity, Severity.OK)
        f = self.expiry(6, 1.5)
        self.assertEqual(f.severity, Severity.COULD)
        self.assertIn("a third of this certificate's 6-day lifespan", f.detail)
        # 45-day certificates: a third is 15 days
        self.assertEqual(self.expiry(45, 20).severity, Severity.OK)
        self.assertEqual(self.expiry(45, 14).severity, Severity.COULD)
        # 90 days and longer keep the 30-day countdown
        self.assertEqual(self.expiry(90, 31).severity, Severity.OK)
        f = self.expiry(90, 30)
        self.assertEqual(f.severity, Severity.COULD)
        self.assertIn("30 days before expiry", f.detail)

    def test_cafile_advice_only_when_the_ca_store_is_the_problem(self):
        store = scan(trusted=None, store_problem=True,
                     trust_error="Python found no CA certificates to verify the chain with")
        self.assertIn("--cafile", unknowns(store)[0].detail)
        for error in ("the verifying handshake got a different certificate",
                      "the verifying handshake failed: [SSL] reset"):
            with self.subTest(error):
                u = unknowns(scan(trusted=None, trust_error=error))
                self.assertEqual([x.id for x in u], ["cert-trust"])
                self.assertNotIn("--cafile", u[0].detail)
                self.assertNotIn("SSL_CERT_FILE", u[0].detail)

    def test_certificate_rows_line_up_in_text(self):
        r = scan(trusted=None, client_cert_required=True,
                 trust_error="the server asks for a client certificate")
        text = render_text(r, evaluate(r), colour=False)
        block = text.split("CERTIFICATE\n", 1)[1].split("\n\n", 1)[0].splitlines()
        columns = {}
        for label in ("Subject", "Alt names", "Key", "Trust", "Client cert"):
            line = next(x for x in block if x.startswith("  " + label + " "))
            after = line[2 + len(label):]
            columns[label] = 2 + len(label) + len(after) - len(after.lstrip())
        self.assertEqual(len(set(columns.values())), 1, columns)


class CertificateRenderTests(unittest.TestCase):
    def test_details_in_every_renderer(self):
        r = scan()
        findings = evaluate(r)
        text = render_text(r, findings, colour=False)
        self.assertIn("CERTIFICATE", text)
        self.assertIn("EC prime256v1 (256 bits)", text)
        self.assertIn("trusted (system CA store)", text)
        page = render_html(r, findings)
        self.assertIn("<h4>Certificate</h4>", page)
        j = to_json(r, findings)["certificate"]
        self.assertEqual(j["hostname_match"], "san")
        self.assertEqual(j["days_left"], 60)
        self.assertEqual((j["key_type"], j["curve"]), ("EC", "prime256v1"))
        self.assertEqual(j["trust"]["trusted"], True)
        self.assertIsNone(to_json(make({TLS12}), [])["certificate"])

    def test_many_alt_names_are_capped_in_text(self):
        r = scan(info=replace(good(scan().started),
                              san_dns=[f"h{i}.example.test" for i in range(25)]))
        text = render_text(r, evaluate(r), colour=False)
        self.assertIn("… and 15 more", text)

    def test_hostile_certificate_names_stay_harmless(self):
        der = b.certificate(cn="<script>alert(1)</script>\x1b]0;owned\x07",
                            o="\x9b31m", san_dns=("<img src=x>\x1b[2J",))
        r = scan(info=parse_certificate(der), trusted=False, verify_code=18,
                 verify_message="self-signed certificate")
        findings = evaluate(r)
        for out in (render_text(r, findings, colour=False),
                    json.dumps(to_json(r, findings), ensure_ascii=False)):
            bad = [c for c in out if not c.isprintable() and c not in "\n"]
            self.assertEqual(bad, [], repr(sorted(set(bad))))
        page = render_html(r, findings)
        self.assertNotIn("<script>", page)
        self.assertNotIn("<img", page)


if __name__ == "__main__":
    unittest.main()
