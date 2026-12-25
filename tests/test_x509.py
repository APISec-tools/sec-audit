import unittest
from datetime import UTC, datetime

from tests import x509_builder as b
from tlsscan.x509 import CertInfo, X509Error, matches_hostname, parse_certificate


class ParseTests(unittest.TestCase):
    def test_rsa_certificate_fields(self):
        nb = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
        c = parse_certificate(b.certificate(cn="example.test", o="Example", not_before=nb,
                                            days=90, san_dns=("example.test", "*.example.test"),
                                            san_ip=("192.0.2.7", "2001:db8::1")))
        self.assertEqual(c.subject, "O=Example, CN=example.test")
        self.assertEqual((c.subject_cn, c.subject_org), ("example.test", "Example"))
        self.assertEqual(c.issuer, "O=Test, CN=Test CA")
        self.assertFalse(c.self_issued)
        self.assertEqual(c.san_dns, ["example.test", "*.example.test"])
        self.assertEqual(c.san_ip, ["192.0.2.7", "2001:db8::1"])
        self.assertEqual(c.not_before, nb)
        self.assertEqual(c.not_after, datetime(2026, 4, 2, 3, 4, 5, tzinfo=UTC))
        self.assertEqual(round(c.lifespan_days), 90)
        self.assertEqual((c.key_type, c.key_bits, c.curve), ("RSA", 2048, None))
        self.assertEqual(c.sig_alg, "sha256WithRSAEncryption")
        self.assertEqual(c.serial, "1234ABCD")
        self.assertEqual(len(c.sha256.split(":")), 32)

    def test_key_types(self):
        cases = [
            (b.spki("rsa", 1024), ("RSA", 1024, None)),
            (b.spki("rsa", 4096), ("RSA", 4096, None)),
            (b.spki("ec", curve=b.P256), ("EC", 256, "prime256v1")),
            (b.spki("ec", curve=b.P384), ("EC", 384, "secp384r1")),
            (b.spki("ec", curve=b.P521), ("EC", 521, "secp521r1")),
            (b.spki("ec", curve="1.2.3.4.5"), ("EC", None, "1.2.3.4.5")),
            (b.spki("ed25519"), ("Ed25519", None, None)),
            (b.spki("dsa", 1024), ("DSA", 1024, None)),
        ]
        for key, expected in cases:
            with self.subTest(expected):
                c = parse_certificate(b.certificate(key=key))
                self.assertEqual((c.key_type, c.key_bits, c.curve), expected)

    def test_signature_names_and_unknown_oid(self):
        for sig, expected in ((b.SHA1_RSA, "sha1WithRSAEncryption"),
                              (b.ECDSA_SHA384, "ecdsa-with-SHA384"),
                              ("1.2.3.4", "1.2.3.4")):
            self.assertEqual(parse_certificate(b.certificate(sig=sig)).sig_alg, expected)

    def test_generalized_time_and_far_future(self):
        nb = datetime(2049, 6, 1, tzinfo=UTC)
        c = parse_certificate(b.certificate(not_before=nb, days=365 * 30))
        self.assertEqual(c.not_before, nb)
        self.assertEqual(c.not_after.year, 2079)
        c = parse_certificate(b.certificate(not_before=datetime(2026, 1, 1, tzinfo=UTC),
                                            generalized=True))
        self.assertEqual(c.not_before.year, 2026)

    def test_utc_time_years_before_1950_window(self):
        # RFC 5280: YY >= 50 is 19YY
        c = parse_certificate(b.certificate(not_before=datetime(1999, 1, 1, tzinfo=UTC),
                                            days=10))
        self.assertEqual(c.not_before.year, 1999)

    def test_self_issued_and_no_extensions(self):
        c = parse_certificate(b.certificate(cn="localhost", o="WSO2", issuer=None,
                                            extensions=False))
        self.assertTrue(c.self_issued)
        self.assertEqual((c.san_dns, c.san_ip), ([], []))

    def test_bmp_string_names(self):
        c = parse_certificate(b.certificate(cn="bücher.example", cn_tag=0x1E))
        self.assertEqual(c.subject_cn, "bücher.example")

    def test_hostile_names_are_cleaned(self):
        c = parse_certificate(b.certificate(cn="evil\x1b]0;owned\x07" + "A" * 500,
                                            san_dns=("x\x1b[2J.example",)))
        for text in (c.subject, c.subject_cn, *c.san_dns):
            self.assertTrue(text.isprintable(), repr(text))
        self.assertIn(r"\x1b]0;owned\x07", c.subject_cn)
        self.assertLessEqual(len(c.subject_cn), 201)


class ReviewRegressionTests(unittest.TestCase):
    """Issues found in review of the certificate checks."""

    def test_long_valid_host_names_still_match(self):
        host = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 56]) + ".test"  # 253 characters
        self.assertEqual(len(host), 253)
        c = parse_certificate(b.certificate(san_dns=(host,)))
        self.assertEqual(c.san_dns, [host])
        self.assertEqual(matches_hostname(host, c), "san")

    def test_every_alt_name_is_kept(self):
        names = tuple(f"h{i}.example.test" for i in range(5000))
        c = parse_certificate(b.certificate(san_dns=names))
        self.assertEqual(len(c.san_dns), 5000)
        self.assertEqual(matches_hostname("h4999.example.test", c), "san")

    def test_oiw_sha1_and_pss_hashes_are_named(self):
        cases = [("1.3.14.3.2.29", None, "sha1WithRSA"),
                 ("1.3.14.3.2.3", None, "md5WithRSA"),
                 (b.RSA_PSS, b.pss_params(None), "RSASSA-PSS with SHA-1"),
                 (b.RSA_PSS, b.pss_params(b.SHA256), "RSASSA-PSS with SHA-256")]
        for sig, params, expected in cases:
            with self.subTest(expected):
                c = parse_certificate(b.certificate(sig=sig, sig_params=params))
                self.assertEqual(c.sig_alg, expected)

    def test_names_are_escaped_once_and_capped_at_200(self):
        c = parse_certificate(b.certificate(cn="a\x1bb"))
        self.assertEqual(c.subject, r"CN=a\x1bb")
        self.assertEqual(c.issuer, "O=Test, CN=Test CA")
        c = parse_certificate(b.certificate(cn="x", o="O" * 300))
        self.assertEqual(len(c.subject), 201)
        self.assertTrue(c.subject.endswith("…"))


class SecondReviewRegressionTests(unittest.TestCase):
    """Issues found in the second review of the certificate checks."""

    def test_huge_unknown_algorithm_identifiers_are_refused(self):
        """An unknown OID is shown as it is: a hostile one must not flood the report
        (or cost quadratic time to decode)."""
        huge = "1.2." + ".".join(["999999999"] * 2000)           # ~10 kB encoded
        long_arc = "1.2." + "9" * 3000                             # one 3000-digit arc
        unknown_key = b.seq(b.seq(b.oid(huge), b.tlv(0x05, b"")), b.tlv(0x03, b"\x00\x01"))
        cases = {"signature": {"sig": huge}, "one long arc": {"sig": long_arc},
                 "curve": {"key": b.spki("ec", curve=huge)}, "key type": {"key": unknown_key}}
        for label, kw in cases.items():
            with self.subTest(label), self.assertRaises(X509Error):
                parse_certificate(b.certificate(**kw))

    def test_ordinary_unknown_identifiers_are_still_shown(self):
        # 2.25.<UUID as a 128-bit integer>: one of the longest OIDs in real use
        uuid_oid = "2.25.329800735698586629295641978511506172918"
        c = parse_certificate(b.certificate(sig=uuid_oid, key=b.spki("ec", curve=uuid_oid)))
        self.assertEqual((c.sig_alg, c.curve), (uuid_oid, uuid_oid))
        self.assertLessEqual(len(c.key_label()), 80)

    def test_explicit_curve_parameters_give_the_order_size(self):
        for bits in (160, 256, 384):
            c = parse_certificate(b.certificate(key=b.explicit_ec_spki(order_bits=bits)))
            self.assertEqual((c.key_type, c.curve, c.key_bits),
                             ("EC", "explicit parameters", bits))


class RsaExponentTests(unittest.TestCase):
    def exponent(self, e):
        return parse_certificate(b.certificate(key=b.spki("rsa", exponent=e))).key_exponent

    def test_exponent_is_read(self):
        for e in (65537, 3, 1, (1 << 64) - 1):
            with self.subTest(e=e):
                self.assertEqual(self.exponent(e), e)

    def test_huge_exponent_is_not_stored(self):
        """It would reach the JSON report: Python refuses to print an integer of more
        than 4300 digits (ValueError), which would crash the scan."""
        for e in (1 << 64, 1 << 20000):
            with self.subTest(bits=e.bit_length()):
                c = parse_certificate(b.certificate(key=b.spki("rsa", exponent=e)))
                self.assertIsNone(c.key_exponent)
                self.assertEqual((c.key_type, c.key_bits), ("RSA", 2048))

    def test_missing_exponent_raises_x509error(self):
        with self.assertRaises(X509Error):
            parse_certificate(b.certificate(key=b.spki("rsa", exponent=None)))

    def test_other_key_types_have_no_exponent(self):
        for key in (b.spki("ec"), b.spki("ed25519"), b.spki("dsa", 2048)):
            self.assertIsNone(parse_certificate(b.certificate(key=key)).key_exponent)


class MalformedInputTests(unittest.TestCase):
    """Bytes from the server: anything malformed must raise X509Error, nothing else."""

    def setUp(self):
        self.der = b.certificate(san_dns=("a.example", "b.example"), san_ip=("192.0.2.1",))

    def test_every_truncation(self):
        for n in range(len(self.der)):
            with self.assertRaises(X509Error, msg=n):
                parse_certificate(self.der[:n])

    def test_every_byte_flip(self):
        for i in range(len(self.der)):
            for v in (0x00, 0x80, 0xFF, self.der[i] ^ 0x01):
                data = self.der[:i] + bytes([v]) + self.der[i + 1:]
                try:
                    parse_certificate(data)
                except X509Error:
                    pass  # the only exception allowed: any other fails the test

    def test_garbage(self):
        for data in (b"", b"\x30", b"\x30\x84\xff\xff\xff\xff", b"\x30\x80\x00\x00",
                     b"\x1f\x01\x00", b"hello", b"\x30\x00", self.der + b"\x00"):
            with self.assertRaises(X509Error, msg=data[:8]):
                parse_certificate(data)


def info(dns=(), ips=(), cn=""):
    return CertInfo(subject="", issuer="", subject_cn=cn, subject_org="",
                    san_dns=list(dns), san_ip=list(ips))


class HostnameTests(unittest.TestCase):
    def test_exact_case_and_trailing_dot(self):
        c = info(["Example.TEST"])
        for host in ("example.test", "EXAMPLE.test", "example.test."):
            self.assertEqual(matches_hostname(host, c), "san", host)
        self.assertIsNone(matches_hostname("www.example.test", c))

    def test_wildcard_covers_exactly_one_label(self):
        c = info(["*.example.test"])
        self.assertEqual(matches_hostname("www.example.test", c), "san")
        for host in ("example.test", "a.b.example.test", ".example.test"):
            self.assertIsNone(matches_hostname(host, c), host)

    def test_bad_wildcards_never_match(self):
        for pattern in ("*", "*.test", "w*.example.test", "www.*.test", "*.*.example.test"):
            self.assertIsNone(matches_hostname("www.example.test", info([pattern])), pattern)

    def test_ip_targets_match_ip_sans_only(self):
        c = info(["192.0.2.1"], ["192.0.2.7", "2001:db8::1"])
        self.assertEqual(matches_hostname("192.0.2.7", c), "san")
        self.assertEqual(matches_hostname("2001:DB8::1", c), "san")
        self.assertEqual(matches_hostname("[2001:db8::1]", c), "san")
        self.assertIsNone(matches_hostname("192.0.2.1", c))  # a DNS SAN is not an IP SAN

    def test_common_name_only(self):
        self.assertEqual(matches_hostname("example.test", info(cn="example.test")), "cn-only")
        self.assertEqual(matches_hostname("www.example.test", info(cn="*.example.test")),
                         "cn-only")
        self.assertIsNone(matches_hostname("other.test", info(cn="example.test")))

    def test_internationalised_names_use_a_labels(self):
        c = info(["xn--bcher-kva.example"])
        self.assertEqual(matches_hostname("bücher.example", c), "san")


if __name__ == "__main__":
    unittest.main()
