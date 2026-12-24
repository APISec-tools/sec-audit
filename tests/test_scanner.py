"""Text from the scanned server must not reach the terminal or other tools unescaped;
and end-to-end certificate scans of a local server."""

import json
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from tlsscan.constants import LEGACY_CIPHERS, TLS12, TLS13
from tlsscan.findings import Severity, evaluate, unknowns
from tlsscan.probe import Alert, ServerHello
from tlsscan.report import render_text, to_json
from tlsscan.scanner import (
    CHUNK,
    OP_LEGACY_SERVER_CONNECT,
    HttpInfo,
    Scanner,
    _no_system_cas,
    _permissive_context,
    clean_server_text,
    parse_response_head,
)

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


def server_context(certfile: str, keyfile: str, require_client_cert: bool = False,
                   ciphers: str | None = None) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile, keyfile)
    if require_client_cert:
        # TLS 1.2: the handshake fails before the client can finish it
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=certfile)
    if ciphers is not None:
        # TLS 1.2 suites in the server's order (TLS 1.3 would ignore the list)
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers(ciphers)
        ctx.options |= ssl.OP_CIPHER_SERVER_PREFERENCE
    return ctx


class LocalServer:
    """A TLS server on 127.0.0.1 that completes handshakes and closes. With several
    contexts, connection n uses contexts[n % len(contexts)]."""

    def __init__(self, certfile: str, keyfile: str, require_client_cert: bool = False,
                 contexts: list[ssl.SSLContext] | None = None):
        self.contexts = contexts or [server_context(certfile, keyfile, require_client_cert)]
        self.connections = 0
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return  # closed
            ctx = self.contexts[self.connections % len(self.contexts)]
            self.connections += 1
            threading.Thread(target=self._handle, args=(conn, ctx), daemon=True).start()

    def _handle(self, conn, ctx):
        conn.settimeout(5)
        try:
            with ctx.wrap_socket(conn, server_side=True):
                pass
        except (OSError, ssl.SSLError):
            pass
        finally:
            conn.close()

    def close(self):
        self.sock.close()


@unittest.skipUnless(shutil.which("openssl"), "needs the openssl command")
class CertificateScanTests(unittest.TestCase):
    """End to end against a local server with a throwaway self-signed certificate."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = Path(cls.tmp.name)
        try:
            cls.cert, cls.key = cls.make_certificate(d, "cert")
            cls.cert2, cls.key2 = cls.make_certificate(d, "other")
        except subprocess.CalledProcessError as e:
            cls.tmp.cleanup()
            raise unittest.SkipTest(f"openssl could not make a test certificate: {e.stderr!r}")
        cls.server = LocalServer(cls.cert, cls.key)
        cls.mtls_server = LocalServer(cls.cert, cls.key, require_client_cert=True)
        cls.servers = [cls.server, cls.mtls_server]

    @staticmethod
    def make_certificate(d: Path, stem: str) -> tuple[str, str]:
        """A self-signed EC P-256 certificate for localhost: (cert path, key path)."""
        cert, key = str(d / f"{stem}.pem"), str(d / f"{stem}-key.pem")
        subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout",
                        "-out", key], check=True, capture_output=True)
        subprocess.run(["openssl", "req", "-new", "-x509", "-key", key, "-out", cert,
                        "-days", "200", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost"],
                       check=True, capture_output=True)
        return cert, key

    @classmethod
    def tearDownClass(cls):
        for server in cls.servers:
            server.close()
        cls.tmp.cleanup()

    def start(self, *contexts: ssl.SSLContext) -> LocalServer:
        server = LocalServer("", "", contexts=list(contexts))
        self.servers.append(server)
        return server

    def check_certificate(self, server: LocalServer, **kw):
        """Only the certificate check: its two handshakes are the server's
        connections 0 and 1."""
        return Scanner("localhost", server.port, timeout=3, workers=1, **kw).check_certificate()

    def scan(self, server=None, **kw):
        port = (server or self.server).port
        result = Scanner("localhost", port, timeout=3, workers=1, **kw).scan(["certs"])
        return result, {f.id: f for f in evaluate(result)}

    def test_self_signed_certificate(self):
        result, f = self.scan()
        info = result.cert.info
        self.assertEqual((info.key_type, info.curve), ("EC", "prime256v1"))
        self.assertEqual(info.san_dns, ["localhost"])
        self.assertTrue(info.self_issued)
        self.assertEqual(f["cert-trust"].severity, Severity.MUST)
        self.assertEqual(result.cert.verify_code, 18)  # self-signed leaf
        self.assertEqual(f["cert-hostname"].severity, Severity.OK)
        self.assertEqual(f["cert-key"].severity, Severity.OK)
        self.assertEqual(f["cert-lifespan"].severity, Severity.OK)
        self.assertEqual(f["cert-expiry"].severity, Severity.OK)

    def test_cafile_makes_it_trusted(self):
        result, f = self.scan(cafile=self.cert)
        self.assertTrue(result.cert.trusted)
        self.assertEqual(f["cert-trust"].severity, Severity.OK)
        self.assertIn(self.cert, f["cert-trust"].detail)

    def test_wrong_name(self):
        _, f = self.scan(sni="other.test")
        self.assertEqual(f["cert-hostname"].severity, Severity.MUST)

    def test_self_signed_is_red_even_without_system_cas(self):
        with mock.patch("tlsscan.scanner._no_system_cas", return_value=True):
            result, f = self.scan()
        self.assertFalse(result.cert.trusted)
        self.assertEqual(f["cert-trust"].severity, Severity.MUST)

    def test_client_certificate_required(self):
        """TLS 1.2 server that requires a client certificate: the certificate is read
        from the raw handshake, so its checks still run; trust is unknown."""
        result, f = self.scan(server=self.mtls_server)
        self.assertIsNone(result.cert.error)
        self.assertTrue(result.cert.client_cert_required)
        self.assertEqual(result.cert.info.san_dns, ["localhost"])
        self.assertEqual(f["cert-hostname"].severity, Severity.OK)
        self.assertEqual(f["cert-key"].severity, Severity.OK)
        self.assertNotIn("cert-trust", f)
        self.assertEqual([u.id for u in unknowns(result)], ["cert-trust"])
        self.assertIn("ALERT_HANDSHAKE_FAILURE", result.cert.trust_error)  # the real error

    # --- second review --------------------------------------------------------------

    def anonymous_context(self) -> ssl.SSLContext:
        try:
            return server_context(self.cert, self.key, ciphers="aNULL:@SECLEVEL=0")
        except ssl.SSLError:
            self.skipTest("this OpenSSL has no anonymous cipher suites")

    def test_anonymous_verifying_handshake_is_not_trust(self):
        """The certificate comes from one handshake; the verifying one is answered with
        an anonymous suite, which has no certificate to verify. It used to count as
        trusted, so a self-signed certificate came out all green."""
        server = self.start(server_context(self.cert, self.key), self.anonymous_context())
        check = self.check_certificate(server)
        self.assertIsNotNone(check.info)
        self.assertIsNot(check.trusted, True)
        # Refused outright: tlsscan no longer offers anonymous suites at all (the check
        # that the verified certificate is the checked one would also catch it).
        self.assertIn("verifying handshake failed", check.trust_error)

    def test_server_preferring_anonymous_suites_still_shows_its_certificate(self):
        try:
            ctx = server_context(self.cert, self.key,
                                 ciphers="aNULL:ECDHE-ECDSA-AES128-GCM-SHA256:@SECLEVEL=0")
        except ssl.SSLError:
            self.skipTest("this OpenSSL has no anonymous cipher suites")
        check = self.check_certificate(self.start(ctx))
        self.assertIsNotNone(check.info, check.error)
        self.assertIs(check.trusted, False)
        self.assertEqual(check.verify_code, 18)

    def test_verified_certificate_must_be_the_checked_one(self):
        """A server that serves two certificates in turn: the second one verifies
        against --cafile, the first (the one checked) does not."""
        server = self.start(server_context(self.cert, self.key),
                            server_context(self.cert2, self.key2))
        check = self.check_certificate(server, cafile=self.cert2)
        self.assertIsNone(check.trusted)
        self.assertIn("different certificate", check.trust_error)
        self.assertEqual([u.id for u in unknowns(make_cert_result(check))], ["cert-trust"])

    def test_optional_client_certificate_does_not_hide_the_real_error(self):
        """The first handshake fails for another reason (here a reset) on a server that
        asks for an optional client certificate: that is not "client certificate
        required", and the chain is still verified."""
        der = Path(self.cert).read_text()
        der = ssl.PEM_cert_to_DER_cert(der)
        scanner = Scanner("localhost", self.server.port, timeout=3, workers=1)
        hello = ServerHello(TLS12, 0xC02B, certificates=[der], cert_request=True)
        calls = []

        def handshake(ctx):
            calls.append(ctx.verify_mode)
            if len(calls) == 1:
                raise ConnectionResetError(54, "Connection reset by peer")
            return der
        with mock.patch.object(scanner, "_handshake", handshake), \
                mock.patch.object(scanner, "_raw_certificate", return_value=hello):
            check = scanner.check_certificate(TLS12)
        self.assertFalse(check.client_cert_required)
        self.assertEqual(calls, [ssl.CERT_NONE, ssl.CERT_REQUIRED])  # chain verified
        self.assertTrue(check.trusted)

        # A certificate alert after a CertificateRequest does mean "required", and the
        # report keeps the server's error.
        alert = ssl.SSLError(1, "[SSL: TLSV13_ALERT_CERTIFICATE_REQUIRED] certificate required")
        alert.reason = "TLSV13_ALERT_CERTIFICATE_REQUIRED"
        with mock.patch.object(scanner, "_handshake", side_effect=alert), \
                mock.patch.object(scanner, "_raw_certificate", return_value=hello):
            check = scanner.check_certificate(TLS12)
        self.assertTrue(check.client_cert_required)
        self.assertIn("CERTIFICATE_REQUIRED", check.trust_error)


def make_cert_result(check):
    r = make({TLS12, TLS13})
    r.sections.add("certs")
    r.cert = check
    return r


class SecondReviewScannerTests(unittest.TestCase):
    """Scanner issues found in the second review of the certificate checks."""

    def test_old_servers_without_secure_renegotiation_are_reached(self):
        """OpenSSL 3 refuses servers without RFC 5746 unless told otherwise; every
        handshake tlsscan completes uses this context."""
        ctx = _permissive_context()
        self.assertTrue(ctx.options & OP_LEGACY_SERVER_CONNECT)
        if hasattr(ssl, "OP_LEGACY_SERVER_CONNECT"):
            self.assertEqual(OP_LEGACY_SERVER_CONNECT, ssl.OP_LEGACY_SERVER_CONNECT)

    def test_no_anonymous_suites_in_completed_handshakes(self):
        names = [c["name"] for c in _permissive_context().get_ciphers()]
        self.assertTrue(names)
        self.assertFalse([n for n in names if "ADH" in n or "AECDH" in n or "-anon" in n])

    def test_raw_certificate_read_retries_in_chunks(self):
        """A server that refuses big ClientHellos: the raw read (for servers that
        require a client certificate) must split the list like the other probes."""
        from tests.x509_builder import certificate
        der = certificate()
        offered = []

        def send(version, codes, **kw):
            offered.append(list(codes))
            if len(codes) > CHUNK:
                return Alert(2, 40)
            if 0xC02F not in codes:
                return Alert(2, 40)
            return ServerHello(version, 0xC02F, certificates=[der], cert_request=True)
        with mock.patch.object(Scanner, "_resolve", return_value="127.0.0.1"):
            scanner = Scanner("example.test", 443)
        with mock.patch.object(scanner, "_send", send):
            hello = scanner._raw_certificate(TLS12)
        self.assertIsNotNone(hello)
        self.assertEqual(hello.certificates, [der])
        self.assertGreater(len(offered), 1)
        anonymous = {c.code for c in LEGACY_CIPHERS if c.anonymous}
        self.assertFalse(anonymous & set().union(*map(set, offered)))

    def test_https_error_messages_are_cleaned(self):
        """OpenSSL errors can quote what the server sent; they reach the report."""
        with mock.patch.object(Scanner, "_resolve", return_value="127.0.0.1"):
            scanner = Scanner("example.test", 443)
        hostile = ssl.SSLError(1, "[SSL] alert \x1b]0;owned\x07\x9b31m " + "x" * 500)
        with mock.patch("tlsscan.scanner.socket.create_connection", side_effect=hostile):
            info = scanner.check_http()
        self.assertTrue(info.error.startswith("HTTPS request failed: "))
        self.assertTrue(info.error.isprintable(), repr(info.error))
        self.assertIn(r"\x1b]0;owned\x07", info.error)
        self.assertLessEqual(len(info.error), len("HTTPS request failed: ") + 201)
        r = make({TLS12, TLS13}, http=info)
        for out in (render_text(r, evaluate(r), colour=False),
                    json.dumps(to_json(r, evaluate(r)), ensure_ascii=False)):
            self.assertFalse([c for c in out if not c.isprintable() and c != "\n"])

    def test_ca_folder_with_only_a_placeholder_counts_as_empty(self):
        """Homebrew keeps a .keepme file in its empty certs folder."""
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # no CA loaded
        with tempfile.TemporaryDirectory() as empty, tempfile.TemporaryDirectory() as full:
            Path(empty, ".keepme").touch()
            Path(empty, "README").touch()
            Path(full, "1a2b3c4d.0").touch()
            for capath, expected in ((empty, True), (full, False),
                                     (os.pathsep.join([empty, full]), False),
                                     ("/nonexistent", True), (None, True)):
                paths = ssl.get_default_verify_paths()._replace(capath=capath)
                with self.subTest(capath), \
                        mock.patch("tlsscan.scanner.ssl.get_default_verify_paths",
                                   return_value=paths):
                    self.assertIs(_no_system_cas(ctx), expected)


if __name__ == "__main__":
    unittest.main()
