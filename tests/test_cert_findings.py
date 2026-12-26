import json
import unittest
from dataclasses import replace
from datetime import timedelta

from tests import x509_builder as b
from tests.test_findings import STRONG12, TLS13_SUITES, make
from tlsscan.compare import compare
from tlsscan.constants import TLS12, TLS13
from tlsscan.findings import CERT_FINDING_IDS, Severity, evaluate, unknowns, verdict
from tlsscan.report import render_html, render_text, to_json
from tlsscan.scanner import CertCheck, trust_from_verify_error
from tlsscan.x509 import parse_certificate


def scan(info=None, **check):
    """A modern TLS server; `info` and `check` describe its certificate."""
    r = make({TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: STRONG12},
             groups={0x11EC: True}, weak_first={TLS12: 0xC02F})
    if info is None:
        info = good(r.started)
    r.cert = CertCheck(info=info, **{"trusted": True, "intermediates_checked": True, **check})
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
            ({"key_type": "RSA", "key_bits": 1024}, Severity.MUST),
            ({"key_type": "RSA", "key_bits": 2047}, Severity.MUST),
            ({"key_type": "RSA", "key_bits": 2048}, Severity.OK),
            ({"key_type": "RSA", "key_bits": 4096}, Severity.OK),
            ({"key_type": "RSA-PSS", "key_bits": 2048}, Severity.COULD),
            ({"key_type": "EC", "key_bits": 256, "curve": "prime256v1"}, Severity.OK),
            ({"key_type": "EC", "key_bits": 384, "curve": "secp384r1"}, Severity.OK),
            ({"key_type": "EC", "key_bits": 521, "curve": "secp521r1"}, Severity.COULD),
            ({"key_type": "EC", "key_bits": None, "curve": "1.2.3"}, Severity.COULD),
            ({"key_type": "Ed25519", "key_bits": None, "curve": None}, Severity.COULD),
            ({"key_type": "DSA", "key_bits": 2048, "curve": None}, Severity.MUST),
            ({"key_type": "1.2.3.4", "key_bits": None, "curve": None}, Severity.COULD),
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
            ({"trusted": True}, Severity.OK, "trusted"),
            ({"trusted": True, "verify_code": 10, "verify_message": "certificate has expired"},
             Severity.OK, "checked separately"),
            ({"trusted": False, "verify_code": 18, "verify_message": "self-signed certificate"},
             Severity.MUST, "self-signed"),
            ({"trusted": False, "verify_code": 20,
                  "verify_message": "unable to get local issuer certificate"},
             Severity.MUST, "missing intermediate"),
            ({"trusted": False, "verify_code": 26, "verify_message": "unsuitable certificate purpose"},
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
        from tlsscan.scanner import EXTRA_SECTIONS, SECTIONS
        self.assertEqual(set(FINDING_SECTIONS), FINDING_IDS - {"no-tls"})
        for fid, sections in FINDING_SECTIONS.items():
            self.assertLessEqual(sections, set(SECTIONS) | set(EXTRA_SECTIONS), fid)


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


class RsaExponentRuleTests(unittest.TestCase):
    def key(self, exponent, bits=2048):
        r = scan(info=parse_certificate(b.certificate(key=b.spki("rsa", bits, exponent=exponent))))
        return r, cert_findings(r)["cert-key"]

    def test_exponent_one_is_red(self):
        r, f = self.key(1)
        self.assertEqual(f.severity, Severity.MUST)
        self.assertIn("exponent 1", f.title)
        self.assertIn("anyone can forge", f.detail)
        self.assertEqual(verdict(evaluate(r)), Severity.MUST)

    def test_invalid_exponents_are_red(self):
        for e in (0, -3, 2, 65536):
            with self.subTest(e=e):
                f = self.key(e)[1]
                self.assertEqual(f.severity, Severity.MUST)
                self.assertIn("RFC 8017", f.detail)
                self.assertNotIn("forge", f.detail)

    def test_usual_and_unknown_exponents_stay_green(self):
        for e in (65537, 3, 1 << 64 | 1):  # the last is too big to store: unknown
            with self.subTest(e=e):
                self.assertEqual(self.key(e)[1].severity, Severity.OK)

    def test_invalid_exponents_too_big_to_store_are_red(self):
        for e in (1 << 64, 1 << 20000, -(1 << 64) - 1):
            with self.subTest(bits=e.bit_length()):
                r, f = self.key(e)
                self.assertEqual(f.severity, Severity.MUST)
                self.assertIn("invalid public exponent of over 64 bits", f.title)
                json.dumps(to_json(r, evaluate(r)))

    def test_exponent_one_on_a_short_key_names_the_exponent(self):
        self.assertIn("exponent 1", self.key(1, bits=1024)[1].title)

    def test_exponent_in_reports(self):
        r, _ = self.key(65537)
        findings = evaluate(r)
        self.assertEqual(to_json(r, findings)["certificate"]["key_exponent"], 65537)
        self.assertIn("RSA 2048 bits, exponent 65537", render_text(r, findings, colour=False))
        r, _ = self.key(1 << 20000)
        self.assertIsNone(to_json(r, evaluate(r))["certificate"]["key_exponent"])
        json.dumps(to_json(r, evaluate(r)))


def intermediate(**kw):
    """A CA certificate between the server's and the root: RSA 2048, SHA-256."""
    return parse_certificate(b.certificate(cn=kw.pop("cn", "Test Intermediate CA"),
                                           san_dns=(), **kw))


class IntermediateCertificateTests(unittest.TestCase):
    def findings(self, *cas, leaf=None):
        return cert_findings(scan(info=leaf, intermediates=list(cas)))

    def test_sha1_intermediate_is_red(self):
        f = self.findings(intermediate(sig=b.SHA1_RSA))["cert-signature"]
        self.assertEqual(f.severity, Severity.MUST)
        self.assertIn("Intermediate certificate signed with a broken hash", f.title)
        self.assertIn("Intermediate certificate: CN=Test Intermediate CA", f.evidence)
        self.assertIn("intermediate certificate your CA issues now", f.fix)
        self.assertNotIn("Get a new certificate", f.fix)  # the server's own can stay

    def test_weak_intermediate_key_is_red(self):
        for key, title in ((b.spki("rsa", 1024), "Weak key in an intermediate certificate"),
                           (b.spki("rsa", exponent=1), "public exponent 1")):
            with self.subTest(title):
                f = self.findings(intermediate(key=key))["cert-key"]
                self.assertEqual(f.severity, Severity.MUST)
                self.assertIn(title, f.title)
                self.assertIn("Intermediate certificate: CN=Test Intermediate CA", f.evidence)

    def test_mozilla_leaf_lists_do_not_apply_to_cas(self):
        """sha384WithRSAEncryption and RSA 4096 are normal for CAs: green."""
        f = self.findings(intermediate(sig=b.SHA384_RSA, key=b.spki("rsa", 4096)),
                          intermediate(key=b.spki("ec", curve=b.P521), sig=b.ECDSA_SHA384))
        self.assertEqual(f["cert-signature"].severity, Severity.OK)
        self.assertEqual(f["cert-key"].severity, Severity.OK)

    def test_red_intermediate_wins_over_an_orange_leaf(self):
        leaf = replace(good(scan().started), sig_alg="sha384WithRSAEncryption")
        f = self.findings(intermediate(sig=b.SHA1_RSA), leaf=leaf)["cert-signature"]
        self.assertEqual(f.severity, Severity.MUST)
        self.assertIn("Intermediate", f.title)

    def test_red_leaf_and_intermediate_report_both(self):
        leaf = replace(good(scan().started), sig_alg="sha1WithRSAEncryption")
        f = self.findings(intermediate(sig=b.SHA1_RSA), leaf=leaf)["cert-signature"]
        self.assertEqual(f.severity, Severity.MUST)
        self.assertTrue(f.title.startswith("Certificate signed with a broken hash"))
        self.assertIn("Intermediate certificate: CN=Test Intermediate CA", f.evidence)
        self.assertIn("Get a new certificate", f.fix)
        self.assertIn("intermediate certificate your CA issues now", f.fix)

    def test_several_bad_intermediates_are_counted(self):
        f = self.findings(intermediate(sig=b.SHA1_RSA, cn="A"),
                          intermediate(sig=b.SHA1_RSA, cn="B"))["cert-signature"]
        self.assertIn("(and 1 more)", f.title)
        self.assertIn("Intermediate certificate: CN=B", f.evidence)

    def test_reports_list_intermediates_and_notes(self):
        r = scan(intermediates=[intermediate(sig=b.SHA1_RSA)],
                 chain_notes=[("an intermediate certificate could not be read (truncated), "
                              "so it was not checked")])
        findings = evaluate(r)
        text = render_text(r, findings, colour=False)
        self.assertIn("CN=Test Intermediate CA  (RSA 2048 bits, sha1WithRSAEncryption)", text)
        self.assertIn("could not be read", text)
        j = to_json(r, findings)["certificate"]
        self.assertEqual(j["intermediates"][0]["signature_algorithm"], "sha1WithRSAEncryption")
        self.assertEqual(len(j["chain_notes"]), 1)
        self.assertIn("Test Intermediate CA", render_html(r, findings))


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


class FourthReviewRegressionTests(unittest.TestCase):
    """Intermediates that went unchecked must not pass for checked ones."""

    CAVEAT = "the intermediate certificates were not checked"

    def test_green_and_orange_results_say_the_intermediates_were_not_checked(self):
        orange = replace(good(scan().started), sig_alg="sha384WithRSAEncryption")
        for info, colour in ((None, Severity.OK), (orange, Severity.COULD)):
            with self.subTest(colour):
                f = cert_findings(scan(info=info, intermediates_checked=False))
                self.assertEqual(f["cert-signature"].severity, colour)
                self.assertIn(self.CAVEAT, f["cert-signature"].detail)
                self.assertIn(self.CAVEAT, f["cert-key"].detail)
                checked = cert_findings(scan(info=info))
                self.assertNotIn(self.CAVEAT, checked["cert-signature"].detail)
                self.assertNotIn(self.CAVEAT, checked["cert-key"].detail)

    def test_a_red_result_needs_no_caveat(self):
        leaf = replace(good(scan().started), sig_alg="sha1WithRSAEncryption")
        f = cert_findings(scan(info=leaf, intermediates_checked=False))["cert-signature"]
        self.assertEqual(f.severity, Severity.MUST)
        self.assertNotIn(self.CAVEAT, f.detail)

    def compare(self, now, ca_sig=b.SHA1_RSA):
        """A baseline that saw a weak intermediate, compared with the scan `now`."""
        before = scan(intermediates=[intermediate(sig=ca_sig)])
        old = to_json(before, evaluate(before))
        return compare(old, "before.json", now, evaluate(now))

    def test_compare_does_not_call_an_unchecked_intermediate_fixed(self):
        cmp = self.compare(scan(intermediates_checked=False))
        self.assertEqual(cmp.fixed, [])
        [ch] = cmp.not_rechecked
        self.assertEqual((ch.id, ch.before, ch.after), ("cert-signature", "red", None))
        self.assertIn("Intermediate certificate signed with a broken hash", ch.title)

    def test_compare_calls_a_checked_chain_fixed(self):
        cmp = self.compare(scan())
        self.assertEqual([c.id for c in cmp.fixed], ["cert-signature"])
        self.assertEqual(cmp.not_rechecked, [])

    def test_compare_keeps_a_red_result_without_the_intermediates(self):
        leaf = replace(good(scan().started), sig_alg="sha1WithRSAEncryption")
        cmp = self.compare(scan(info=leaf, intermediates_checked=False))
        self.assertEqual([c.id for c in cmp.unchanged], ["cert-signature"])
        self.assertEqual(cmp.not_rechecked, [])

    def test_json_says_whether_the_intermediates_were_checked(self):
        for checked in (True, False):
            r = scan(intermediates_checked=checked)
            self.assertIs(to_json(r, evaluate(r))["certificate"]["intermediates_checked"],
                          checked)


class FifthReviewRegressionTests(unittest.TestCase):
    """A baseline that could not check its intermediates did not see their problems:
    finding one now is a new check, not a regression."""

    SHA1_CA = staticmethod(lambda: intermediate(sig=b.SHA1_RSA))

    def compare(self, before, now, edit=None):
        old = to_json(before, evaluate(before))
        if edit:
            edit(old)
        return compare(old, "before.json", now, evaluate(now))

    @staticmethod
    def lists(cmp):
        return {name: [c.id for c in getattr(cmp, name)] for name in ("worse", "new_checks")
                if getattr(cmp, name)}

    def test_renewed_certificate_on_a_weak_chain_is_a_new_check(self):
        """The review's case: an expired certificate hid the SHA-1 intermediate, then
        a renewal let the chain be read."""
        expired = scan(intermediates_checked=False)
        renewed = scan(intermediates=[self.SHA1_CA()])
        cmp = self.compare(expired, renewed)
        self.assertEqual(self.lists(cmp), {"new_checks": ["cert-signature"]})
        [ch] = cmp.new_checks
        self.assertEqual((ch.before, ch.after), ("green", "red"))

    def test_server_certificate_that_got_worse_stays_worse(self):
        sha1_leaf = replace(good(scan().started), sig_alg="sha1WithRSAEncryption")
        for cas in ([], [self.SHA1_CA()]):
            with self.subTest(intermediates=len(cas)):
                cmp = self.compare(scan(intermediates_checked=False),
                                   scan(info=sha1_leaf, intermediates=cas))
                self.assertEqual(self.lists(cmp), {"worse": ["cert-signature"]})

    def test_orange_server_certificate_and_a_red_intermediate_is_a_new_check(self):
        orange = replace(good(scan().started), sig_alg="sha384WithRSAEncryption")
        cmp = self.compare(scan(info=orange, intermediates_checked=False),
                           scan(info=orange, intermediates=[self.SHA1_CA()]))
        self.assertEqual(self.lists(cmp), {"new_checks": ["cert-signature"]})

    def test_a_baseline_that_checked_its_chain_sees_a_regression(self):
        cmp = self.compare(scan(), scan(intermediates=[self.SHA1_CA()]))
        self.assertEqual(self.lists(cmp), {"worse": ["cert-signature"]})

    def test_only_an_explicit_true_says_the_baseline_saw_its_chain(self):
        """Sixth review: reports from the previous tlsscan have no such field and never
        checked intermediates, so an upgrade must not look like a server regression
        (the skill would propose restoring backups). Anything but `true` counts as
        not checked, so a malformed value cannot turn an old problem into a
        regression either."""
        def drop(old):
            old["certificate"].pop("intermediates_checked")
        edits = {"older tlsscan": drop,
                 "string": lambda old: old["certificate"].update(intermediates_checked="true"),
                 "null": lambda old: old["certificate"].update(intermediates_checked=None),
                 "certificate not an object": lambda old: old.update(certificate=["x"])}
        for name, edit in edits.items():
            with self.subTest(name):
                cmp = self.compare(scan(), scan(intermediates=[self.SHA1_CA()]), edit)
                self.assertEqual(self.lists(cmp), {"new_checks": ["cert-signature"]})

    def test_other_findings_are_unaffected(self):
        cmp = self.compare(scan(intermediates_checked=False),
                           scan(trusted=False, verify_code=20, intermediates_checked=False,
                                verify_message="unable to get local issuer certificate"))
        self.assertEqual(self.lists(cmp), {"worse": ["cert-trust"]})

    def test_expired_chain_note_reads_as_one_sentence(self):
        from tlsscan.scanner import _unchecked_chain_note
        note = _unchecked_chain_note(CertCheck(trusted=True))
        self.assertEqual(note.count(", so "), 1)
        self.assertIn("outside its validity dates", note)


class SixthReviewRegressionTests(unittest.TestCase):
    def compare(self, before, now, edit=None):
        old = to_json(before, evaluate(before))
        if edit:
            edit(old)
        return compare(old, "before.json", now, evaluate(now))

    @staticmethod
    def lists(cmp):
        names = ("fixed", "improved", "unchanged", "worse", "not_rechecked", "new_checks")
        return {n: [c.id for c in getattr(cmp, n)] for n in names if getattr(cmp, n)}

    # 1. The trust anchor's key counts; its signature does not.

    def test_weak_trust_anchor_key_is_red(self):
        root = intermediate(cn="Weak Root", key=b.spki("rsa", 1024), sig=b.SHA1_RSA)
        f = cert_findings(scan(trust_anchor=root))
        key = f["cert-key"]
        self.assertEqual(key.severity, Severity.MUST)
        self.assertEqual(key.title, "Weak key in the trust anchor: RSA 1024 bits")
        self.assertIn("Trust anchor: CN=Weak Root", key.evidence)
        self.assertIn("Replace the trust anchor", key.fix)
        self.assertNotIn("Install the intermediate", key.fix)
        # A root's own SHA-1 self-signature is not relied on by anyone.
        self.assertEqual(f["cert-signature"].severity, Severity.OK)

    def test_weak_intermediate_and_anchor_give_both_fixes(self):
        root = intermediate(cn="Weak Root", key=b.spki("rsa", 1024))
        ca = intermediate(key=b.spki("rsa", 1024))
        key = cert_findings(scan(intermediates=[ca], trust_anchor=root))["cert-key"]
        self.assertIn("intermediate certificate", key.title)
        self.assertIn("(and 1 more)", key.title)
        self.assertIn("Install the intermediate", key.fix)
        self.assertIn("Replace the trust anchor", key.fix)

    def test_strong_trust_anchor_is_shown_and_green(self):
        r = scan(trust_anchor=intermediate(cn="Good Root"))
        self.assertEqual(cert_findings(r)["cert-key"].severity, Severity.OK)
        anchor = to_json(r, evaluate(r))["certificate"]["trust_anchor"]
        self.assertEqual((anchor["subject"], anchor["key_bits"]), ("CN=Good Root", 2048))
        self.assertIn("Trust anchor", render_text(r, evaluate(r), colour=False))
        self.assertIsNone(to_json(scan(), evaluate(scan()))["certificate"]["trust_anchor"])

    # 3. A real fix of the server's own certificate on an unverified chain.

    def test_fix_on_an_unverified_chain_is_fixed_when_the_baseline_saw_no_ca(self):
        weak = replace(good(scan().started), key_type="RSA", key_bits=1024, curve=None)
        strong = replace(weak, key_bits=2048)
        untrusted = {"trusted": False, "verify_code": 20, "intermediates_checked": False}
        cmp = self.compare(scan(info=weak, **untrusted), scan(info=strong, **untrusted))
        self.assertEqual(self.lists(cmp), {"fixed": ["cert-key"], "unchanged": ["cert-trust"]})

    def test_orange_baseline_comes_from_the_server_certificate(self):
        orange = replace(good(scan().started), sig_alg="sha384WithRSAEncryption")
        cmp = self.compare(scan(info=orange, intermediates=[intermediate()]),
                           scan(intermediates_checked=False))
        self.assertEqual(self.lists(cmp), {"fixed": ["cert-signature"]})

    def test_red_baseline_that_read_a_weak_ca_still_is_not_rechecked(self):
        for name, cas in (("intermediate", {"intermediates": [intermediate(sig=b.SHA1_RSA)]}),
                          ("anchor", {"trust_anchor": intermediate(key=b.spki("rsa", 1024))})):
            with self.subTest(name):
                cmp = self.compare(scan(**cas), scan(intermediates_checked=False))
                self.assertNotIn("fixed", self.lists(cmp))
                self.assertTrue(self.lists(cmp)["not_rechecked"])

    def test_fixed_server_key_is_not_hidden_by_a_weak_ca_the_baseline_did_not_see(self):
        weak = replace(good(scan().started), key_type="RSA", key_bits=1024, curve=None)
        weak_ca = intermediate(key=b.spki("rsa", 1024))
        cmp = self.compare(scan(info=weak, intermediates_checked=False),
                           scan(intermediates=[weak_ca]))
        self.assertEqual(self.lists(cmp), {"fixed": ["cert-key"], "new_checks": ["cert-key"]})

    def test_weak_ca_a_partly_checked_baseline_did_read_is_unchanged(self):
        """The baseline read this CA certificate but not all of the chain: the red may
        have come from it, so nothing says it was fixed."""
        weak_ca = intermediate(key=b.spki("rsa", 1024))
        cmp = self.compare(scan(intermediates=[weak_ca], intermediates_checked=False),
                           scan(intermediates=[weak_ca]))
        self.assertEqual(self.lists(cmp), {"unchanged": ["cert-key"]})

    # 4. and 5. What the baseline could not see is never "worse".

    def full_scan(self, groups=None, tls12=STRONG12):
        return make({TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: tls12},
                    groups=groups or {0x11EC: True}, weak_first={TLS12: 0xC02F})

    def test_groups_section_missing_from_the_baseline_is_a_new_check(self):
        def ciphers_only(old):
            old["sections"] = ["versions", "ciphers"]
        cmp = self.compare(self.full_scan(), self.full_scan({0x11EC: True, 0x001E: True}),
                           ciphers_only)
        self.assertEqual(self.lists(cmp), {"new_checks": ["mozilla-intermediate"]})

    def drop_checks(self, old):
        """A report from the tlsscan before this one: no `checks` list, no
        intermediates_checked or trust_anchor fields."""
        old.pop("checks")
        old["certificate"].pop("intermediates_checked")
        old["certificate"].pop("trust_anchor")

    def test_previous_tlsscan_did_not_flag_curves_or_exponents(self):
        exponent_one = replace(good(scan().started), key_type="RSA", key_bits=2048,
                               curve=None, key_exponent=1)
        cases = {"x448": (self.full_scan(), self.full_scan({0x11EC: True, 0x001E: True}),
                          "mozilla-intermediate"),
                 "exponent 1": (scan(), scan(info=exponent_one), "cert-key"),
                 "weak anchor": (scan(), scan(trust_anchor=intermediate(
                     key=b.spki("rsa", 1024))), "cert-key")}
        for name, (before, now, fid) in cases.items():
            with self.subTest(name):
                before.cert = before.cert or scan().cert
                now.cert = now.cert or scan().cert
                cmp = self.compare(before, now, self.drop_checks)
                self.assertEqual(self.lists(cmp), {"new_checks": [fid]})

    def test_real_regressions_against_the_previous_tlsscan_stay_worse(self):
        before, aria = self.full_scan(), self.full_scan(tls12=STRONG12 + [0xC061])
        before.cert = aria.cert = scan().cert
        cmp = self.compare(before, aria, self.drop_checks)
        self.assertEqual(self.lists(cmp), {"worse": ["mozilla-intermediate"]})
        weak = replace(good(scan().started), key_type="RSA", key_bits=1024, curve=None)
        cmp = self.compare(scan(), scan(info=weak), self.drop_checks)
        self.assertEqual(self.lists(cmp), {"worse": ["cert-key"]})

    def test_anchor_unseen_by_a_baseline_without_the_field_is_a_new_check(self):
        weak_root = intermediate(key=b.spki("rsa", 1024))
        def no_anchor_field(old):
            old["certificate"].pop("trust_anchor")
        cmp = self.compare(scan(), scan(trust_anchor=weak_root), no_anchor_field)
        self.assertEqual(self.lists(cmp), {"new_checks": ["cert-key"]})
        cmp = self.compare(scan(), scan(trust_anchor=weak_root))  # it had one: a regression
        self.assertEqual(self.lists(cmp), {"worse": ["cert-key"]})
