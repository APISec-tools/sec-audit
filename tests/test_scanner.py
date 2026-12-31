"""Text from the scanned server must not reach the terminal or other tools unescaped;
and end-to-end certificate scans of a local server."""

import json
import os
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import unittest
import unittest.mock
from pathlib import Path

from tests.test_findings import make
from tlsscan.constants import LEGACY_CIPHERS, TLS12, TLS13
from tlsscan.findings import Severity, evaluate, unknowns
from tlsscan.probe import MAX_CERTIFICATES, Alert, ServerHello
from tlsscan.report import render_summary, to_json
from tlsscan import __version__
from tlsscan.scanner import (
    CHUNK,
    USER_AGENT,
    OP_LEGACY_SERVER_CONNECT,
    HttpInfo,
    Scanner,
    _no_system_cas,
    permissive_context,
    clean_server_text,
    get_head,
    parse_response_head,
    read_intermediates,
    read_trust_anchor,
    verified_chain,
)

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
        for out in (render_summary(r, findings, colour=False),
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
            pass  # the client may hang up or fail the handshake: both are expected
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
        # No CA certificate vouches for it, so there are no intermediates to miss.
        self.assertTrue(result.cert.intermediates_checked)
        self.assertEqual(result.cert.chain_notes, [])
        self.assertNotIn("not checked", f["cert-signature"].detail)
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
        with unittest.mock.patch("tlsscan.scanner._no_system_cas", return_value=True):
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
            raise unittest.SkipTest("this OpenSSL has no anonymous cipher suites") from None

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
            raise unittest.SkipTest("this OpenSSL has no anonymous cipher suites") from None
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

        def handshake(ctx, on_open=None):
            calls.append(ctx.verify_mode)
            if len(calls) == 1:
                raise ConnectionResetError(54, "Connection reset by peer")
            return der
        with unittest.mock.patch.object(scanner, "_handshake", handshake), \
                unittest.mock.patch.object(scanner, "_raw_certificate", return_value=hello):
            check = scanner.check_certificate(TLS12)
        self.assertFalse(check.client_cert_required)
        self.assertEqual(calls, [ssl.CERT_NONE, ssl.CERT_REQUIRED])  # chain verified
        self.assertTrue(check.trusted)

        # A certificate alert after a CertificateRequest does mean "required", and the
        # report keeps the server's error.
        alert = ssl.SSLError(1, "[SSL: TLSV13_ALERT_CERTIFICATE_REQUIRED] certificate required")
        alert.reason = "TLSV13_ALERT_CERTIFICATE_REQUIRED"
        with unittest.mock.patch.object(scanner, "_handshake", side_effect=alert), \
                unittest.mock.patch.object(scanner, "_raw_certificate", return_value=hello):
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
        ctx = permissive_context()
        self.assertTrue(ctx.options & OP_LEGACY_SERVER_CONNECT)
        if hasattr(ssl, "OP_LEGACY_SERVER_CONNECT"):
            self.assertEqual(OP_LEGACY_SERVER_CONNECT, ssl.OP_LEGACY_SERVER_CONNECT)

    def test_no_anonymous_suites_in_completed_handshakes(self):
        names = [c["name"] for c in permissive_context().get_ciphers()]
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
        with unittest.mock.patch.object(Scanner, "_resolve", return_value="127.0.0.1"):
            scanner = Scanner("example.test", 443)
        with unittest.mock.patch.object(scanner, "_send", send):
            hello = scanner._raw_certificate(TLS12)
        self.assertIsNotNone(hello)
        self.assertEqual(hello.certificates, [der])
        self.assertGreater(len(offered), 1)
        anonymous = {c.code for c in LEGACY_CIPHERS if c.anonymous}
        self.assertFalse(anonymous & set().union(*map(set, offered)))

    def test_https_error_messages_are_cleaned(self):
        """OpenSSL errors can quote what the server sent; they reach the report."""
        with unittest.mock.patch.object(Scanner, "_resolve", return_value="127.0.0.1"):
            scanner = Scanner("example.test", 443)
        hostile = ssl.SSLError(1, "[SSL] alert \x1b]0;owned\x07\x9b31m " + "x" * 500)
        with unittest.mock.patch("tlsscan.scanner.socket.create_connection", side_effect=hostile):
            info = scanner.check_http()
        self.assertTrue(info.error.startswith("HTTPS request failed: "))
        self.assertTrue(info.error.isprintable(), repr(info.error))
        self.assertIn(r"\x1b]0;owned\x07", info.error)
        self.assertLessEqual(len(info.error), len("HTTPS request failed: ") + 201)
        r = make({TLS12, TLS13}, http=info)
        for out in (render_summary(r, evaluate(r), colour=False),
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
                        unittest.mock.patch("tlsscan.scanner.ssl.get_default_verify_paths",
                                   return_value=paths):
                    self.assertIs(_no_system_cas(ctx), expected)


class VerifiedChainTests(unittest.TestCase):
    def setUp(self):
        from tests import x509_builder as b
        self.leaf = b.certificate()
        self.ca = b.certificate(cn="Intermediate", san_dns=(), sig=b.SHA1_RSA)
        self.root = b.certificate(cn="Root", issuer=None, san_dns=(), sig=b.SHA1_RSA)

    def test_server_certificate_and_trust_anchor_are_left_out(self):
        """A SHA-1 root is fine: nothing relies on its signature."""
        infos, notes = read_intermediates([self.leaf, self.ca, self.root])
        self.assertEqual([i.subject_cn for i in infos], ["Intermediate"])
        self.assertEqual(notes, [])
        for chain in ([self.leaf], [self.leaf, self.root], []):
            self.assertEqual(read_intermediates(chain), ([], []))

    def test_trust_anchor_is_read_for_its_key(self):
        anchor, notes = read_trust_anchor([self.leaf, self.ca, self.root])
        self.assertEqual((anchor.subject_cn, notes), ("Root", []))
        anchor, _ = read_trust_anchor([self.leaf, self.root])
        self.assertEqual(anchor.subject_cn, "Root")
        for chain in ([self.leaf], [], None):  # a lone server certificate is judged anyway
            self.assertEqual(read_trust_anchor(chain), (None, []))
        anchor, notes = read_trust_anchor([self.leaf, self.root[:40]])
        self.assertIsNone(anchor)
        self.assertIn("trust anchor could not be read", notes[0])

    def test_unreadable_intermediate_becomes_a_note(self):
        infos, notes = read_intermediates([self.leaf, self.ca[:40], self.ca, self.root])
        self.assertEqual(len(infos), 1)
        self.assertIn("could not be read", notes[0])

    def test_number_of_intermediates_is_capped(self):
        infos, notes = read_intermediates([self.leaf] + [self.ca] * 40 + [self.root])
        self.assertEqual(len(infos), MAX_CERTIFICATES)
        self.assertIn(f"first {MAX_CERTIFICATES} of 40", notes[0])

    def test_no_chain_api_is_a_note_not_an_error(self):
        infos, notes = read_intermediates(None)
        self.assertEqual(infos, [])
        self.assertIn("not checked", notes[0])

    def test_verified_chain_from_each_python_api(self):
        class Cert:  # the certificate objects of the private API (3.10 to 3.12)
            def __init__(self, der):
                self.der = der

            def public_bytes(self, fmt):
                return self.der
        public = unittest.mock.Mock(spec=["get_verified_chain"])
        public.get_verified_chain.return_value = [self.leaf, self.root]
        self.assertEqual(verified_chain(public), [self.leaf, self.root])
        private = unittest.mock.Mock(spec=["_sslobj"])
        private._sslobj.get_verified_chain.return_value = [Cert(self.leaf), Cert(self.root)]
        self.assertEqual(verified_chain(private), [self.leaf, self.root])
        self.assertIsNone(verified_chain(unittest.mock.Mock(spec=[])))
        empty = unittest.mock.Mock(spec=["get_verified_chain"])
        empty.get_verified_chain.return_value = []  # Python 3.13+ when there is no chain
        self.assertIsNone(verified_chain(empty))  # not checked, rather than nothing to check
        broken = unittest.mock.Mock(spec=["get_verified_chain"])
        broken.get_verified_chain.side_effect = ssl.SSLError("no chain")
        self.assertIsNone(verified_chain(broken))
        odd = unittest.mock.Mock(spec=["get_verified_chain"])
        odd.get_verified_chain.return_value = [object()]
        self.assertIsNone(verified_chain(odd))

@unittest.skipUnless(shutil.which("openssl"), "needs the openssl command")
class IntermediateChainLocalTests(unittest.TestCase):
    """Root, an intermediate signed with SHA-1, a leaf: tlsscan must flag the
    intermediate, which @SECLEVEL=0 lets the verifying handshake accept."""

    @staticmethod
    def openssl(*args, cwd):
        subprocess.run(["openssl", *args], check=True, capture_output=True, cwd=cwd)

    def make_chain(self, d: str, intermediate_digest: str, expired_leaf: bool = False,
                   weak_root: bool = False, ca_name: str = "Test Intermediate",
                   weak_int: bool = False) -> tuple[str, str, str]:
        o = self.openssl
        if weak_root:
            o("genrsa", "-out", "root.key", "1024", cwd=d)
        else:
            o("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "root.key", cwd=d)
        o("req", "-new", "-x509", "-key", "root.key", "-out", "root.pem", "-days", "30",
          "-subj", "/CN=Test Root", "-addext", "basicConstraints=critical,CA:TRUE",
          "-addext", "keyUsage=critical,keyCertSign,cRLSign", cwd=d)
        if weak_int:
            o("genrsa", "-out", "int.key", "1024", cwd=d)
        else:
            o("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "int.key", cwd=d)
        o("req", "-new", "-key", "int.key", "-out", "int.csr", "-subj", f"/CN={ca_name}",
          cwd=d)
        Path(d, "int.ext").write_text("basicConstraints=critical,CA:TRUE,pathlen:0\n"
                                      "keyUsage=critical,keyCertSign,cRLSign\n")
        o("x509", "-req", "-in", "int.csr", "-CA", "root.pem", "-CAkey", "root.key",
          "-CAcreateserial", "-out", "int.pem", "-days", "30", f"-{intermediate_digest}",
          "-extfile", "int.ext", cwd=d)
        o("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "leaf.key", cwd=d)
        o("req", "-new", "-key", "leaf.key", "-out", "leaf.csr", "-subj", "/CN=localhost", cwd=d)
        Path(d, "leaf.ext").write_text("subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n")
        if expired_leaf:
            # `openssl ca` can backdate a certificate in LibreSSL and OpenSSL alike.
            Path(d, "index.txt").write_text("")
            Path(d, "serial").write_text("1000\n")
            Path(d, "ca.cnf").write_text(
                "[ca]\ndefault_ca = test\n[test]\ndatabase = index.txt\nnew_certs_dir = .\n"
                "serial = serial\ndefault_md = sha256\npolicy = any\n"
                "[any]\ncommonName = supplied\n")
            o("ca", "-batch", "-config", "ca.cnf", "-cert", "int.pem", "-keyfile", "int.key",
              "-in", "leaf.csr", "-out", "leaf.pem", "-notext", "-extfile", "leaf.ext",
              "-startdate", "20200101000000Z", "-enddate", "20200201000000Z", cwd=d)
        else:
            o("x509", "-req", "-in", "leaf.csr", "-CA", "int.pem", "-CAkey", "int.key",
              "-CAcreateserial", "-out", "leaf.pem", "-days", "20", "-sha256",
              "-extfile", "leaf.ext", cwd=d)
        o("req", "-new", "-x509", "-key", "root.key", "-out", "other-root.pem", "-days", "30",
          "-subj", "/CN=Unrelated Root", "-addext", "basicConstraints=critical,CA:TRUE", cwd=d)
        chain = Path(d, "chain.pem")
        chain.write_text(Path(d, "leaf.pem").read_text() + Path(d, "int.pem").read_text())
        return str(chain), str(Path(d, "leaf.key")), str(Path(d, "root.pem"))

    def scan(self, digest, expired_leaf=False, trust_anchor="root.pem", weak_root=False,
             **chain_options):
        with tempfile.TemporaryDirectory() as d:
            try:
                chain, key, _ = self.make_chain(d, digest, expired_leaf, weak_root,
                                                **chain_options)
            except subprocess.CalledProcessError as e:
                raise unittest.SkipTest(
                    f"openssl could not make the test chain: {e.stderr!r}") from e
            root = str(Path(d, trust_anchor))
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")  # or it refuses to send a weak CA
            ctx.load_cert_chain(chain, key)
            server = LocalServer("", "", contexts=[ctx])
            try:
                result = Scanner("localhost", server.port, timeout=3, workers=1,
                                 cafile=root).scan(["certs"])
            finally:
                server.close()
        return result, {f.id: f for f in evaluate(result)}

    def test_sha1_intermediate_is_red(self):
        result, f = self.scan("sha1")
        self.assertTrue(result.cert.trusted)
        self.assertEqual([i.subject_cn for i in result.cert.intermediates], ["Test Intermediate"])
        self.assertEqual(f["cert-trust"].severity, Severity.OK)
        self.assertEqual(f["cert-signature"].severity, Severity.MUST)
        self.assertIn("Intermediate", f["cert-signature"].title)

    def test_scan_goes_on_without_the_chain_api(self):
        for patched in (unittest.mock.patch("tlsscan.scanner.verified_chain", return_value=None),
                        unittest.mock.patch.object(ssl.SSLSocket, "get_verified_chain",
                                          side_effect=RuntimeError("private API changed"),
                                          create=True)):
            with self.subTest(patched), patched:
                result, f = self.scan("sha1")
                self.assertTrue(result.cert.trusted)
                self.assertEqual(result.cert.intermediates, [])
                self.assertIn("not checked", result.cert.chain_notes[0])
                self.assertEqual(f["cert-signature"].severity, Severity.OK)

    def test_expired_leaf_does_not_hide_a_sha1_intermediate(self):
        """OpenSSL fails the verifying handshake on the leaf's dates before tlsscan can
        read the chain: the intermediates are unchecked, and the report says so."""
        result, f = self.scan("sha1", expired_leaf=True)
        self.assertTrue(result.cert.trusted)  # chain trusted, leaf expired
        self.assertEqual(result.cert.verify_code, 10)
        self.assertEqual(result.cert.intermediates, [])
        self.assertFalse(result.cert.intermediates_checked)
        self.assertEqual(len(result.cert.chain_notes), 1)
        self.assertIn("outside its validity dates", result.cert.chain_notes[0])
        self.assertIn("intermediate certificates were not checked", result.cert.chain_notes[0])
        self.assertEqual(f["cert-expiry"].severity, Severity.MUST)
        self.assertEqual(f["cert-signature"].severity, Severity.OK)
        self.assertIn("intermediate certificates were not checked", f["cert-signature"].detail)

    def test_ca_with_the_name_of_the_certificate_it_signed_is_not_overlooked(self):
        """Issuer and subject are the same name, but another certificate signed it:
        the weak CA must be flagged, or the report must say that it was not checked."""
        same_name = {"ca_name": "localhost", "weak_int": True, "trust_anchor": "int.pem"}
        result, f = self.scan("sha256", **same_name)
        self.assertTrue(result.cert.info.self_issued)
        self.assertTrue(result.cert.trusted, result.cert.trust_error)
        self.assertEqual(f["cert-key"].severity, Severity.MUST)

        result, f = self.scan("sha256", expired_leaf=True, **same_name)
        self.assertTrue(result.cert.info.self_issued)
        self.assertEqual((result.cert.trusted, result.cert.verify_code), (True, 10))
        self.assertFalse(result.cert.intermediates_checked)
        self.assertEqual(len(result.cert.chain_notes), 1)
        self.assertIn("were not checked", f["cert-key"].detail)

    def test_untrusted_chain_says_the_intermediates_were_not_checked(self):
        result, f = self.scan("sha1", trust_anchor="other-root.pem")
        self.assertIs(result.cert.trusted, False)
        self.assertFalse(result.cert.intermediates_checked)
        self.assertEqual(result.cert.chain_notes,
                         [("the chain did not verify, so the intermediate certificates "
                          "were not checked")])
        self.assertEqual(f["cert-trust"].severity, Severity.MUST)
        self.assertIn("intermediate certificates were not checked", f["cert-signature"].detail)

    def test_verified_chain_counts_as_checked(self):
        result, _ = self.scan("sha256")
        self.assertTrue(result.cert.intermediates_checked)
        self.assertEqual(result.cert.chain_notes, [])
        self.assertEqual(result.cert.trust_anchor.subject_cn, "Test Root")

    def test_weak_trust_anchor_is_red(self):
        """Sixth review: an RSA-1024 root given with --cafile came out green."""
        result, f = self.scan("sha256", weak_root=True)
        self.assertTrue(result.cert.trusted)
        self.assertEqual((result.cert.trust_anchor.key_type, result.cert.trust_anchor.key_bits),
                         ("RSA", 1024))
        self.assertEqual(f["cert-key"].severity, Severity.MUST)
        self.assertIn("trust anchor", f["cert-key"].title)
        self.assertIn("Trust anchor: CN=Test Root", f["cert-key"].evidence)

    def test_sha256_intermediate_is_green(self):
        result, f = self.scan("sha256")
        self.assertEqual(len(result.cert.intermediates), 1)
        self.assertEqual(f["cert-signature"].severity, Severity.OK)
        self.assertEqual(f["cert-key"].severity, Severity.OK)


@unittest.skipUnless(shutil.which("openssl"), "needs the openssl command")
class CutOffHttpResponseLocalTests(unittest.TestCase):
    """Sixth review: a server that stops mid-headers gave "No HSTS header" (orange)
    and "No Server header" (green). Both must be unknown."""

    HEAD = b"HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=6307"

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        cls.cert, cls.key = CertificateScanTests.make_certificate(Path(cls.dir.name), "cert")

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def serve(self, ending: str) -> HttpInfo:
        ctx = server_context(self.cert, self.key)
        sock = socket.create_server(("127.0.0.1", 0))
        done = threading.Event()

        def handle():
            conn, _ = sock.accept()
            with conn, ctx.wrap_socket(conn, server_side=True) as tls:
                data = b""
                while b"\r\n\r\n" not in data:
                    data += tls.recv(4096)
                tls.sendall(self.HEAD)
                if ending == "stall":
                    done.wait(10)
                elif ending == "reset":
                    # Give the client time to read the partial head first: on Linux a
                    # reset discards data not yet read, and the client then has nothing
                    # (an honest "request failed", not the cut-off case tested here).
                    # Well under the scanner's 1 s timeout, which would test "stall".
                    done.wait(0.3)
                    tls.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        thread = threading.Thread(target=handle, daemon=True)
        thread.start()
        try:
            scanner = Scanner("localhost", sock.getsockname()[1], timeout=1, workers=1)
            return scanner.check_http()
        finally:
            done.set()
            thread.join(5)
            sock.close()

    def test_cut_off_response_is_an_error(self):
        for ending in ("close", "stall", "reset"):
            with self.subTest(ending):
                info = self.serve(ending)
                self.assertTrue(info.cut_off, info)
                self.assertIn("cut off before the end of its headers", info.error)
                self.assertIsNone(info.hsts_policy)
                r = make({TLS12, TLS13}, http=info)
                ids = {f.id for f in evaluate(r)}
                self.assertFalse({"hsts", "server-header"} & ids)
                self.assertEqual({u.id for u in unknowns(r)}, {"server-header", "hsts"})


class UserAgentTests(unittest.TestCase):
    """tlsscan's requests say tlsscan; a tool built on it can say its own name."""

    def request_sent(self, **kw) -> bytes:
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        got = []

        def handle():
            conn, _ = sock.accept()
            with conn:
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                got.append(data)
                conn.sendall(b"HTTP/1.1 204 No Content\r\n\r\n")
        thread = threading.Thread(target=handle, daemon=True)
        thread.start()
        try:
            get_head("127.0.0.1", sock.getsockname()[1], host="h.test", timeout=2, tls=False,
                     **kw)
        finally:
            thread.join(5)
            sock.close()
        return got[0]

    def test_get_head_says_tlsscan_unless_told_otherwise(self):
        self.assertIn(f"\r\nUser-Agent: tlsscan/{__version__}\r\n".encode(),
                      self.request_sent())
        sent = self.request_sent(user_agent="other/1.0")
        self.assertIn(b"\r\nUser-Agent: other/1.0\r\n", sent)
        self.assertNotIn(b"tlsscan", sent)

    def test_the_scanner_passes_its_own_to_the_http_check(self):
        for kw, expected in (({}, USER_AGENT), ({"user_agent": "other/1.0"}, "other/1.0")):
            with self.subTest(kw), \
                    unittest.mock.patch.object(Scanner, "_resolve", return_value="127.0.0.1"), \
                    unittest.mock.patch("tlsscan.scanner.get_head",
                                        return_value=(b"", "refused")) as get:
                Scanner("example.test", 443, **kw).check_http()
            self.assertEqual(get.call_args.kwargs["user_agent"], expected)


def offline_scanner() -> Scanner:
    with unittest.mock.patch.object(Scanner, "_resolve", return_value="127.0.0.1"):
        return Scanner("example.test", 443)


class RenegotiationCompressionScannerTests(unittest.TestCase):
    """Hand-built replies: a modern OpenSSL cannot be made to misbehave reliably."""

    def check(self, answer):
        """check_renegotiation_and_compression against `answer(compression)`, which
        returns the ServerHello (or Alert) for the methods offered."""
        offered = []

        def send(version, codes, **kw):
            methods = tuple(kw.get("compression", (0,)))
            offered.append(methods)
            reply = answer(methods)
            if isinstance(reply, ServerHello):
                reply.version, reply.cipher = version, codes[0]
            return reply
        scanner = offline_scanner()
        with unittest.mock.patch.object(scanner, "_send", send):
            return scanner.check_renegotiation_and_compression(TLS12), offered

    def test_compressing_server_without_renegotiation_info(self):
        result, offered = self.check(lambda m: ServerHello(0, 0, compression=1))
        self.assertEqual(result, (False, 1))
        self.assertEqual(offered, [(1, 64, 0)])

    def test_modern_server(self):
        result, _ = self.check(lambda m: ServerHello(0, 0, secure_renegotiation=True))
        self.assertEqual(result, (True, 0))

    def test_hello_with_compression_refused_then_retried_with_null_only(self):
        def answer(methods):
            if methods != (0,):
                return Alert(2, 47)  # illegal_parameter
            return ServerHello(0, 0, secure_renegotiation=True)
        result, offered = self.check(answer)
        self.assertEqual(result, (True, None))
        self.assertEqual(offered[0], (1, 64, 0))
        self.assertEqual(offered[-1], (0,))

    def test_no_answer_at_all(self):
        result, _ = self.check(lambda m: Alert(2, 40))
        self.assertEqual(result, (None, None))

    def test_method_that_was_not_offered_is_passed_on_as_chosen(self):
        """Not as "refused": findings explains an unoffered method on its own."""
        result, offered = self.check(lambda m: ServerHello(0, 0, compression=99,
                                                           secure_renegotiation=True))
        self.assertEqual(result, (True, 99))
        self.assertEqual(offered, [(1, 64, 0)])  # no retry: the first hello was answered

    def test_scan_runs_it_only_for_versions_and_a_legacy_version(self):
        def scan(sections, protocols):
            scanner = offline_scanner()
            first = ServerHello(TLS13, 0x1301)
            with unittest.mock.patch.object(scanner, "_send", return_value=first), \
                    unittest.mock.patch.object(scanner, "check_version", lambda v: protocols.get(v, False)), \
                    unittest.mock.patch.object(scanner, "check_renegotiation_and_compression",
                                      return_value=(False, 1)) as check:
                result = scanner.scan(sections)
            return result, check
        result, check = scan(["versions"], {TLS13: True, TLS12: True})
        check.assert_called_once_with(TLS12)
        self.assertEqual((result.secure_renegotiation, result.compression), (False, 1))
        _, check = scan(["versions"], {TLS13: True})  # TLS 1.3 only
        check.assert_not_called()
        _, check = scan(["certs"], {TLS12: True})
        check.assert_not_called()


@unittest.skipUnless(shutil.which("openssl"), "needs the openssl command")
class RenegotiationCompressionLocalTests(unittest.TestCase):
    def test_python_ssl_server_is_green(self):
        with tempfile.TemporaryDirectory() as d:
            cert, key = CertificateScanTests.make_certificate(Path(d), "cert")
            server = LocalServer(cert, key)
        try:
            result = Scanner("localhost", server.port, timeout=3, workers=1).scan(["versions"])
        finally:
            server.close()
        self.assertEqual((result.secure_renegotiation, result.compression), (True, 0))
        f = {x.id: x for x in evaluate(result)}
        self.assertEqual(f["renegotiation"].severity, Severity.OK)
        self.assertEqual(f["compression"].severity, Severity.OK)


if __name__ == "__main__":
    unittest.main()
